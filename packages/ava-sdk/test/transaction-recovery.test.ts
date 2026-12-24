import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { createPublicClient, custom, type Address, type Hex } from 'viem';
import { AvaReceiptError, AvaServiceError, submissionFailure, verifyNonceReplacement } from '../src/index.ts';

test('only explicit local relay rejections have known safe codes', () => {
  for (const [status, code] of [[400, 'invalid_request'], [400, 'invalid_transaction'], [409, 'transaction_conflict'],
    [401, 'bearer_token_required'], [403, 'local_host_required'], [403, 'relay_disabled_read_only'], [429, 'work_queue_full']] as const) {
    assert.deepEqual(submissionFailure(new AvaServiceError('http', code, status)), { status: 'relay-rejected', code });
  }
  for (const error of [new AvaServiceError('http', 'SECRET', 400), new AvaServiceError('http', 'invalid_request', 500),
    new AvaServiceError('http', 'relay_disabled_read_only', 500),
    new AvaServiceError('transport', 'SECRET'), new AvaServiceError('malformed_response', 'SECRET')]) {
    assert.deepEqual(submissionFailure(error), { status: 'submission-uncertain', code: 'relay_unavailable' });
  }
  assert.equal(submissionFailure(new Error('SECRET')), undefined);
});

const hash = (value: string): Hex => `0x${value.repeat(64)}`;
const originalHash = hash('1'), replacementHash = hash('2'), blockHash = hash('3'), headHash = hash('4');
const account: Address = '0x1111111111111111111111111111111111111111';
const other: Address = '0x2222222222222222222222222222222222222222';
const input = { chainId: 31337, account, nonce: 7, originalHash, replacementHash };
function fixture() {
  const state = { chainId: '0x7a69', receipt: true, transaction: true, from: account, receiptFrom: account,
    nonce: '0x7', txHash: replacementHash, receiptHash: replacementHash, txBlock: blockHash as Hex | null, receiptBlock: blockHash,
    blockNumber: '0x2a', receiptNumber: '0x2a', txIndex: '0x1', receiptIndex: '0x1', canonical: blockHash,
    status: '0x1', headCanonical: headHash, transactions: [originalHash, replacementHash] as Hex[], fail: '', headReads: 0 };
  const client = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    if (state.fail === method) throw new Error('SECRET RPC failure');
    if (method === 'eth_chainId') return state.chainId;
    if (method === 'eth_getBlockByNumber') {
      const [number] = params as [string, boolean];
      if (number === 'latest') return { number: '0x2b', hash: headHash, timestamp: '0x1' };
      if (number === '0x2b') { state.headReads++; return { number: '0x2b', hash: state.headCanonical, timestamp: '0x1' }; }
      if (number === '0x2a') return { number: '0x2a', hash: state.canonical, timestamp: '0x1', transactions: state.transactions };
      throw new Error('SECRET unexpected block');
    }
    if (method === 'eth_getTransactionReceipt') return state.receipt ? {
      transactionHash: state.receiptHash, from: state.receiptFrom, to: other, blockHash: state.receiptBlock,
      blockNumber: state.receiptNumber, transactionIndex: state.receiptIndex, status: state.status,
      logs: [], cumulativeGasUsed: '0x5208', gasUsed: '0x5208', effectiveGasPrice: '0x1',
      logsBloom: `0x${'00'.repeat(256)}`, contractAddress: null, type: '0x2',
    } : null;
    if (method === 'eth_getTransactionByHash') return state.transaction ? {
      hash: state.txHash, from: state.from, to: other, nonce: state.nonce, blockHash: state.txBlock,
      blockNumber: state.blockNumber, transactionIndex: state.txIndex, type: '0x2', chainId: state.chainId,
      gas: '0x5208', value: '0x0', input: '0x', maxFeePerGas: '0x2', maxPriorityFeePerGas: '0x1',
    } : null;
    throw new Error(`SECRET unexpected method ${method}`);
  } }, { retryCount: 0 }) });
  return { client, state };
}

test('mined same-actor same-nonce replacement is verified, including a revert', async () => {
  const f = fixture();
  assert.deepEqual(await verifyNonceReplacement(f.client, input), { transactionHash: replacementHash, from: account,
    nonce: 7, blockNumber: 42n, blockHash, status: 'success' });
  f.state.status = '0x0';
  assert.equal((await verifyNonceReplacement(f.client, input)).status, 'reverted');
  assert.equal(f.state.headReads, 2);
});

test('refuses missing, pending, mismatched, orphaned and unavailable evidence then recovers', async () => {
  const cases: [string, (state: ReturnType<typeof fixture>['state']) => void, string][] = [
    ['chain', s => { s.chainId = '0x1'; }, 'chain_mismatch'],
    ['receipt missing', s => { s.receipt = false; }, 'not_mined'],
    ['transaction missing', s => { s.transaction = false; }, 'not_mined'],
    ['pending transaction', s => { s.txBlock = null; }, 'not_mined'],
    ['different actor', s => { s.from = other; }, 'receipt_mismatch'],
    ['receipt actor', s => { s.receiptFrom = other; }, 'receipt_mismatch'],
    ['nonce', s => { s.nonce = '0x8'; }, 'receipt_mismatch'],
    ['tx hash', s => { s.txHash = hash('5'); }, 'receipt_mismatch'],
    ['receipt hash', s => { s.receiptHash = hash('5'); }, 'receipt_mismatch'],
    ['tx block', s => { s.txBlock = hash('5'); }, 'receipt_mismatch'],
    ['block number', s => { s.blockNumber = '0x29'; }, 'receipt_mismatch'],
    ['transaction index', s => { s.txIndex = '0x2'; }, 'receipt_mismatch'],
    ['missing block transaction', s => { s.transactions = [originalHash]; }, 'receipt_mismatch'],
    ['different block transaction', s => { s.transactions = [originalHash, hash('5')]; }, 'receipt_mismatch'],
    ['non-hash block transaction', s => {
      s.transactions = [originalHash, { hash: replacementHash }] as unknown as Hex[];
    }, 'receipt_mismatch'],
    ['beyond captured head', s => { s.blockNumber = s.receiptNumber = '0x2c'; }, 'not_confirmed'],
    ['orphan', s => { s.canonical = hash('5'); }, 'orphaned'],
    ['head reorg', s => { s.headCanonical = hash('5'); }, 'orphaned'],
    ['provider failure', s => { s.fail = 'eth_getTransactionByHash'; }, 'rpc_unavailable'],
    ['invalid status', s => { s.status = '0x2'; }, 'invalid_receipt'],
  ];
  for (const [name, mutate, code] of cases) {
    const f = fixture(); mutate(f.state);
    await assert.rejects(verifyNonceReplacement(f.client, input), error => {
      assert(error instanceof AvaReceiptError, name);
      assert.equal(error.code, code, name);
      assert.equal(error.cause, undefined);
      assert(!String(error).includes('SECRET'));
      return true;
    });
    const repaired = fixture();
    assert.equal((await verifyNonceReplacement(repaired.client, input)).transactionHash, replacementHash, name);
  }
});

test('rejects identical hash and malformed inputs and captures intent before asynchronous reads', async () => {
  const f = fixture();
  for (const bad of [{ ...input, replacementHash: originalHash }, { ...input, nonce: -1 },
    { ...input, replacementHash: '0x12' as Hex }, { ...input, account: '0x12' as Address }]) {
    await assert.rejects(verifyNonceReplacement(f.client, bad), error => error instanceof AvaReceiptError && error.code === 'invalid_request');
  }
  const mutable = { ...input };
  const pending = verifyNonceReplacement(f.client, mutable);
  mutable.account = other;
  mutable.nonce = 10;
  assert.equal((await pending).from, account);
});

test('verifyNonceReplacement maps mid-verification reorg (CanonicalSnapshotChanged) to orphaned', async () => {
  let latestRead = false;
  let receiptRead = false;
  const client = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    if (method === 'eth_chainId') return '0x7a69';
    if (method === 'eth_getBlockByNumber') {
      const [number] = params as [string, boolean];
      if (number === 'latest') {
        latestRead = true;
        return { number: '0x2b', hash: headHash, timestamp: '0x1' };
      }
      if (number === '0x2b') {
        return { number: '0x2b', hash: receiptRead ? hash('9') : headHash, timestamp: '0x1' };
      }
      if (number === '0x2a') {
        return { number: '0x2a', hash: blockHash, timestamp: '0x1', transactions: [originalHash, replacementHash] };
      }
    }
    if (method === 'eth_getTransactionReceipt') {
      receiptRead = true;
      return {
        transactionHash: replacementHash, from: account, to: other, blockHash,
        blockNumber: '0x2a', transactionIndex: '0x1', status: '0x1',
        logs: [], cumulativeGasUsed: '0x5208', gasUsed: '0x5208', effectiveGasPrice: '0x1',
        logsBloom: `0x${'00'.repeat(256)}`, contractAddress: null, type: '0x2',
      };
    }
    if (method === 'eth_getTransactionByHash') {
      return {
        hash: replacementHash, from: account, to: other, nonce: '0x7', blockHash,
        blockNumber: '0x2a', transactionIndex: '0x1', type: '0x2', chainId: '0x7a69',
        gas: '0x5208', value: '0x0', input: '0x', maxFeePerGas: '0x2', maxPriorityFeePerGas: '0x1',
      };
    }
    throw new Error(`Unexpected method ${method}`);
  } }, { retryCount: 0 }) });
  await assert.rejects(verifyNonceReplacement(client, input), error =>
    error instanceof AvaReceiptError && error.code === 'orphaned' && error.cause === undefined);
  assert.equal(latestRead, true);
  assert.equal(receiptRead, true);
});

test('nonce replacement checks share the block lookup when the receipt block is also the head', async () => {
  // Hold the chain, head, receipt and transaction reads until all four have started.
  let wave1InFlight = 0;
  let peakWave1InFlight = 0;
  let releaseWave1!: () => void;
  const wave1Gate = new Promise<void>(resolve => { releaseWave1 = resolve; });
  const waitWave1Barrier = async () => {
    wave1InFlight += 1;
    peakWave1InFlight = Math.max(peakWave1InFlight, wave1InFlight);
    if (wave1InFlight === 4) releaseWave1();
    await wave1Gate;
    wave1InFlight -= 1;
  };
  let sameBlockReads = 0;
  let block0x2aHash: Hex = blockHash;
  let block0x2aTxs: Hex[] = [originalHash, replacementHash];
  let head0x2aHash: Hex = blockHash;

  const client = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    if (method === 'eth_chainId') {
      await waitWave1Barrier();
      return '0x7a69';
    }
    if (method === 'eth_getBlockByNumber') {
      const [number] = params as [string, boolean];
      if (number === 'latest') {
        await waitWave1Barrier();
        return { number: '0x2a', hash: head0x2aHash, timestamp: '0x1' };
      }
      if (number === '0x2a') {
        sameBlockReads += 1;
        return { number: '0x2a', hash: block0x2aHash, timestamp: '0x1', transactions: block0x2aTxs };
      }
    }
    if (method === 'eth_getTransactionReceipt') {
      await waitWave1Barrier();
      return {
        transactionHash: replacementHash, from: account, to: other, blockHash,
        blockNumber: '0x2a', transactionIndex: '0x1', status: '0x1',
        logs: [], cumulativeGasUsed: '0x5208', gasUsed: '0x5208', effectiveGasPrice: '0x1',
        logsBloom: `0x${'00'.repeat(256)}`, contractAddress: null, type: '0x2',
      };
    }
    if (method === 'eth_getTransactionByHash') {
      await waitWave1Barrier();
      return {
        hash: replacementHash, from: account, to: other, nonce: '0x7', blockHash,
        blockNumber: '0x2a', transactionIndex: '0x1', type: '0x2', chainId: '0x7a69',
        gas: '0x5208', value: '0x0', input: '0x', maxFeePerGas: '0x2', maxPriorityFeePerGas: '0x1',
      };
    }
    throw new Error(`Unexpected method ${method}`);
  } }, { retryCount: 0 }) });

  const verified = await verifyNonceReplacement(client, input);
  assert.deepEqual(verified, {
    transactionHash: replacementHash, from: account, nonce: 7,
    blockNumber: 42n, blockHash, status: 'success',
  });
  assert.equal(peakWave1InFlight, 4, 'read the chain ID, latest block, receipt and transaction concurrently');
  assert.equal(sameBlockReads, 1, 'same-block placement and head check must merge into 1 getBlock call');

  // One block read is enough to detect an orphaned receipt when the receipt block is the head.
  sameBlockReads = 0;
  head0x2aHash = hash('9');
  await assert.rejects(verifyNonceReplacement(client, input), error =>
    error instanceof AvaReceiptError && error.code === 'orphaned');
  assert.equal(sameBlockReads, 1);

  // One block read is enough to detect a missing transaction when the receipt block is the head.
  sameBlockReads = 0;
  head0x2aHash = blockHash;
  block0x2aTxs = [originalHash];
  await assert.rejects(verifyNonceReplacement(client, input), error =>
    error instanceof AvaReceiptError && error.code === 'receipt_mismatch');
  assert.equal(sameBlockReads, 1);
});

test('verifyNonceReplacement parallelizes older-block placement and head verification while preserving error precedence', async () => {
  const reorgedHeadHash = hash('9');
  let wave2InFlight = 0;
  let peakWave2InFlight = 0;
  let releaseWave2!: () => void;
  let wave2Gate = new Promise<void>(resolve => { releaseWave2 = resolve; });
  let block42Hash: Hex = blockHash;
  let block43Hash: Hex = reorgedHeadHash;

  const resetWave2 = () => {
    wave2InFlight = 0;
    peakWave2InFlight = 0;
    wave2Gate = new Promise<void>(resolve => { releaseWave2 = resolve; });
  };

  const client = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    if (method === 'eth_chainId') return '0x7a69';
    if (method === 'eth_getBlockByNumber') {
      const [number] = params as [string, boolean];
      if (number === 'latest') {
        return { number: '0x2b', hash: headHash, timestamp: '0x1' };
      }
      if (number === '0x2a' || number === '0x2b') {
        wave2InFlight += 1;
        peakWave2InFlight = Math.max(peakWave2InFlight, wave2InFlight);
        if (wave2InFlight === 2) releaseWave2();
        await wave2Gate;
        wave2InFlight -= 1;
        if (number === '0x2a') {
          return { number: '0x2a', hash: block42Hash, timestamp: '0x1', transactions: [originalHash, replacementHash] };
        }
        return { number: '0x2b', hash: block43Hash, timestamp: '0x1' };
      }
    }
    if (method === 'eth_getTransactionReceipt') {
      return {
        transactionHash: replacementHash, from: account, to: other, blockHash,
        blockNumber: '0x2a', transactionIndex: '0x1', status: '0x1',
        logs: [], cumulativeGasUsed: '0x5208', gasUsed: '0x5208', effectiveGasPrice: '0x1',
        logsBloom: `0x${'00'.repeat(256)}`, contractAddress: null, type: '0x2',
      };
    }
    if (method === 'eth_getTransactionByHash') {
      return {
        hash: replacementHash, from: account, to: other, nonce: '0x7', blockHash,
        blockNumber: '0x2a', transactionIndex: '0x1', type: '0x2', chainId: '0x7a69',
        gas: '0x5208', value: '0x0', input: '0x', maxFeePerGas: '0x2', maxPriorityFeePerGas: '0x1',
      };
    }
    throw new Error(`Unexpected method ${method}`);
  } }, { retryCount: 0 }) });

  // Head reorg is caught while block 42 placement and block 43 head checks overlap concurrently (-1 RTT).
  await assert.rejects(
    verifyNonceReplacement(client, input),
    error => error instanceof AvaReceiptError && error.code === 'orphaned' && error.cause === undefined,
  );
  assert.equal(peakWave2InFlight, 2, 'block 42 placement and block 43 head confirmation must run concurrently');

  // Placement error takes precedence over head mismatch when both fail in parallel.
  resetWave2();
  block42Hash = null as unknown as Hex;
  block43Hash = reorgedHeadHash;
  await assert.rejects(
    verifyNonceReplacement(client, input),
    error => error instanceof AvaReceiptError && error.code === 'invalid_receipt',
  );
  assert.equal(peakWave2InFlight, 2);
});

test('verifyNonceReplacement refreshes head when a block mines between parallel latest and receipt reads', async () => {
  let latestCalls = 0;
  const newerBlockHash = hash('9');
  const client = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    if (method === 'eth_chainId') return '0x7a69';
    if (method === 'eth_getBlockByNumber') {
      const [num] = params as [string, boolean];
      if (num === 'latest') {
        latestCalls += 1;
        return latestCalls === 1
          ? { number: '0x2a', hash: blockHash, timestamp: '0x1' }
          : { number: '0x2b', hash: newerBlockHash, timestamp: '0x2' };
      }
      if (num === '0x2b') {
        return { number: '0x2b', hash: newerBlockHash, timestamp: '0x2', transactions: [originalHash, replacementHash] };
      }
      throw new Error(`Unexpected block ${num}`);
    }
    if (method === 'eth_getTransactionReceipt') {
      return {
        transactionHash: replacementHash, from: account, to: other, blockHash: newerBlockHash,
        blockNumber: '0x2b', transactionIndex: '0x1', status: '0x1',
        logs: [], cumulativeGasUsed: '0x5208', gasUsed: '0x5208', effectiveGasPrice: '0x1',
        logsBloom: `0x${'00'.repeat(256)}`, contractAddress: null, type: '0x2',
      };
    }
    if (method === 'eth_getTransactionByHash') {
      return {
        hash: replacementHash, from: account, to: other, nonce: '0x7', blockHash: newerBlockHash,
        blockNumber: '0x2b', transactionIndex: '0x1', type: '0x2', chainId: '0x7a69',
        gas: '0x5208', value: '0x0', input: '0x', maxFeePerGas: '0x2', maxPriorityFeePerGas: '0x1',
      };
    }
    throw new Error(`Unexpected method ${method}`);
  } }, { retryCount: 0 }) });

  const verified = await verifyNonceReplacement(client, input);
  assert.equal(latestCalls, 2);
  assert.equal(verified.blockNumber, 43n);
  assert.equal(verified.blockHash, newerBlockHash);
});

test('verifyNonceReplacement classifies malformed RPC transaction and receipt fields as terminal errors instead of rpc_unavailable', async () => {
  const baseReceipt = {
    transactionHash: replacementHash,
    from: account,
    to: other,
    blockHash,
    blockNumber: 42n,
    transactionIndex: 1,
    status: 'success',
    logs: [],
  };
  const baseTx = {
    hash: replacementHash,
    from: account,
    to: other,
    nonce: 7,
    blockHash,
    blockNumber: 42n,
    transactionIndex: 1,
    chainId: 31337,
  };
  const makeClient = (tx: unknown, receipt: unknown) => ({
    getChainId: async () => 31337,
    getBlock: async ({ blockTag, blockNumber }: { blockTag?: string; blockNumber?: bigint } = {}) => {
      if (blockTag === 'latest' || blockNumber === 43n) return { number: 43n, hash: headHash, timestamp: 1n };
      return { number: 42n, hash: blockHash, timestamp: 1n, transactions: [originalHash, replacementHash] };
    },
    getTransaction: async () => tx,
    getTransactionReceipt: async () => receipt,
  }) as unknown as Parameters<typeof verifyNonceReplacement>[0];

  for (const [label, tx, receipt, expectedCode] of [
    ['missing tx.hash', { ...baseTx, hash: undefined }, baseReceipt, 'receipt_mismatch'],
    ['non-string tx.from', { ...baseTx, from: 123 }, baseReceipt, 'receipt_mismatch'],
    ['missing receipt.transactionHash', baseTx, { ...baseReceipt, transactionHash: undefined }, 'receipt_mismatch'],
    ['non-string receipt.from', baseTx, { ...baseReceipt, from: null }, 'receipt_mismatch'],
    ['non-string receipt.to', baseTx, { ...baseReceipt, to: 123 }, 'receipt_mismatch'],
    ['non-string receipt.blockHash', baseTx, { ...baseReceipt, blockHash: 123 }, 'invalid_receipt'],
  ] as const) {
    await assert.rejects(
      verifyNonceReplacement(makeClient(tx, receipt), input),
      error => error instanceof AvaReceiptError && error.code === expectedCode,
      label,
    );
  }
});

test('verifyNonceReplacement rejects malformed head block fields without querying undefined block heights', async () => {
  const baseReceipt = {
    transactionHash: replacementHash, from: account, to: other, blockHash,
    blockNumber: 42n, transactionIndex: 1, status: 'success', logs: [],
  };
  const baseTx = {
    hash: replacementHash, from: account, to: other, nonce: 7, blockHash,
    blockNumber: 42n, transactionIndex: 1, chainId: 31337,
  };
  for (const [label, initialHead, refreshedHead, recheckNumber, recheckHash] of [
    ['missing initial head number', { number: undefined, hash: headHash, timestamp: 1n }, undefined, 43n, headHash],
    ['negative initial head number', { number: -1n, hash: headHash, timestamp: 1n }, undefined, 43n, headHash],
    ['malformed initial head hash', { number: 43n, hash: '0x1234', timestamp: 1n }, undefined, 43n, headHash],
    ['missing refreshed head number', { number: 41n, hash: headHash, timestamp: 1n }, { number: undefined, hash: headHash, timestamp: 2n }, 43n, headHash],
    ['malformed recheck head hash', { number: 43n, hash: headHash, timestamp: 1n }, undefined, 43n, '0x1234'],
    ['mismatched recheck head number', { number: 43n, hash: headHash, timestamp: 1n }, undefined, 42n, headHash],
  ] as const) {
    let latestCalls = 0;
    const requestedHeights: unknown[] = [];
    const client = {
      getChainId: async () => 31337,
      getBlock: async ({ blockTag, blockNumber }: { blockTag?: string; blockNumber?: bigint } = {}) => {
        if (blockTag === 'latest') {
          latestCalls += 1;
          return latestCalls === 1 ? initialHead : refreshedHead;
        }
        requestedHeights.push(blockNumber);
        if (blockNumber === 42n) return { number: 42n, hash: blockHash, timestamp: 1n, transactions: [originalHash, replacementHash] };
        return { number: recheckNumber, hash: recheckHash, timestamp: 1n };
      },
      getTransaction: async () => baseTx,
      getTransactionReceipt: async () => baseReceipt,
    } as unknown as Parameters<typeof verifyNonceReplacement>[0];
    await assert.rejects(
      verifyNonceReplacement(client, input),
      error => error instanceof AvaReceiptError && error.code === 'rpc_unavailable',
      label,
    );
    assert.equal(requestedHeights.includes(undefined), false, `${label}: must not request undefined blockNumber`);
  }
});
