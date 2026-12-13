import assert from 'node:assert/strict';
import { test } from 'node:test';
import { encodeEventTopics, parseAbi, TransactionNotFoundError, TransactionReceiptNotFoundError,
  type PublicClient } from 'viem';
import { observeBroadcastIntent } from '../src/index.ts';

const actor = '0x0000000000000000000000000000000000000001' as const;
const target = '0x0000000000000000000000000000000000000002' as const;
const emitter = '0x0000000000000000000000000000000000000003' as const;
const hash = `0x${'11'.repeat(32)}` as const;
const blockHash = `0x${'22'.repeat(32)}` as const;
const headHash = `0x${'33'.repeat(32)}` as const;
const expected = { chainId: 31337, account: actor, call: { to: target, data: '0x1122', value: 7n } } as const;

function rpc() {
  const state = {
    chainId: 31337,
    tx: { hash, from: actor, to: target, value: 7n, input: '0x1122', chainId: 31337, blockNumber: 42n as bigint | null,
      blockHash: blockHash as string | null, transactionIndex: 0 as number | null },
    receipt: { transactionHash: hash, from: actor, to: target, blockNumber: 42n,
      blockHash, transactionIndex: 0, status: 'success', logs: [] as unknown[] },
    block: { number: 42n, hash: blockHash, timestamp: 100n, transactions: [hash] },
    head: { number: 43n, hash: headHash, timestamp: 101n, transactions: [] },
    currentHeadHash: headHash,
    transactionMissing: false, receiptMissing: false, outage: false,
  };
  const client = {
    getChainId: async () => { if (state.outage) throw new Error('provider detail'); return state.chainId; },
    getTransaction: async () => {
      if (state.transactionMissing) throw new TransactionNotFoundError({ hash });
      return state.tx;
    },
    getTransactionReceipt: async () => {
      if (state.receiptMissing) throw new TransactionReceiptNotFoundError({ hash });
      return state.receipt;
    },
    getBlock: async ({ blockNumber }: { blockNumber?: bigint }) => {
      if (blockNumber === undefined) return state.head;
      return blockNumber === 43n ? { ...state.head, hash: state.currentHeadHash } : state.block;
    },
  } as unknown as PublicClient;
  return { state, client };
}

test('a mined payment binds the exact call, transaction and receipt and allows no event', async () => {
  const { client, state } = rpc();
  assert.deepEqual(await observeBroadcastIntent(client, hash, expected), {
    status: 'confirmed', hash, receipt: state.receipt,
    point: { blockHash, requireCanonical: true }, confirmations: 2,
  });
  for (const changed of [
    { ...expected, account: emitter },
    { ...expected, call: { ...expected.call, to: emitter } },
    { ...expected, call: { ...expected.call, data: '0x1123' as const } },
    { ...expected, call: { ...expected.call, value: 8n } },
  ]) {
    assert.deepEqual(await observeBroadcastIntent(client, hash, changed),
      { status: 'mismatch', code: 'intent_mismatch', hash });
  }
  assert.equal((await observeBroadcastIntent(client, hash, { ...expected, chainId: 1 })).status, 'mismatch');
  state.tx.chainId = 1;
  assert.equal((await observeBroadcastIntent(client, hash, expected)).status, 'mismatch');
  state.tx.chainId = 31337;
  state.tx.hash = headHash;
  assert.deepEqual(await observeBroadcastIntent(client, hash, expected),
    { status: 'mismatch', code: 'intent_mismatch', hash });
  state.tx.hash = hash;
  state.receipt.transactionHash = headHash;
  assert.deepEqual(await observeBroadcastIntent(client, hash, expected),
    { status: 'mismatch', code: 'receipt_mismatch', hash });
  state.receipt.transactionHash = hash;
  assert.equal((await observeBroadcastIntent(client, hash, expected)).status, 'confirmed');
});

test('wallet observations distinguish pending, failed, unavailable and reorganized results', async () => {
  const { client, state } = rpc();
  assert.deepEqual(await observeBroadcastIntent(client, hash, { ...expected, confirmations: 3 }),
    { status: 'pending', code: 'not_confirmed', hash });
  const mined = { ...state.tx };
  Object.assign(state.tx, { blockNumber: null, transactionIndex: null, blockHash: null });
  assert.deepEqual(await observeBroadcastIntent(client, hash, expected), { status: 'pending', code: 'not_mined', hash });
  Object.assign(state.tx, mined);
  state.transactionMissing = true;
  assert.deepEqual(await observeBroadcastIntent(client, hash, expected),
    { status: 'unavailable', code: 'transaction_missing', hash });
  state.transactionMissing = false;
  state.receiptMissing = true;
  assert.deepEqual(await observeBroadcastIntent(client, hash, expected),
    { status: 'unavailable', code: 'receipt_missing', hash });
  state.receiptMissing = false;
  state.outage = true;
  assert.deepEqual(await observeBroadcastIntent(client, hash, expected),
    { status: 'unavailable', code: 'rpc_unavailable', hash });
  state.outage = false;
  state.receipt.status = 'reverted';
  state.block.hash = headHash;
  assert.equal((await observeBroadcastIntent(client, hash, expected)).status, 'orphaned');
  state.block.hash = blockHash;
  assert.equal((await observeBroadcastIntent(client, hash, expected)).status, 'reverted');
  state.receipt.status = 'success';
  state.block.transactions = [];
  assert.equal((await observeBroadcastIntent(client, hash, expected)).status, 'mismatch');
  state.block.transactions = [hash];
  state.currentHeadHash = blockHash;
  assert.equal((await observeBroadcastIntent(client, hash, expected)).status, 'orphaned');
  state.currentHeadHash = headHash;
  assert.equal((await observeBroadcastIntent(client, hash, expected)).status, 'confirmed');
});

test('malformed block identity is unavailable, and the intact payment can still be confirmed', async () => {
  const { client, state } = rpc();
  state.block.hash = '0x12';
  assert.deepEqual(await observeBroadcastIntent(client, hash, expected),
    { status: 'unavailable', code: 'rpc_unavailable', hash });
  state.block.hash = blockHash;
  assert.equal((await observeBroadcastIntent(client, hash, expected)).status, 'confirmed');
});

test('an optional log must be from the exact emitter in the same verified receipt', async () => {
  const { client, state } = rpc();
  const abi = parseAbi(['event Paid(uint256 indexed id)']);
  const event = { emitter, abi, eventName: 'Paid' };
  const log = { address: target, topics: encodeEventTopics({ abi, eventName: 'Paid', args: { id: 7n } }),
    data: '0x', blockNumber: 42n, blockHash, transactionHash: hash, transactionIndex: 0, logIndex: 5, removed: false };
  state.receipt.logs = [log];
  const read = (options = event) => observeBroadcastIntent(client, hash, { ...expected, event: options });
  assert.deepEqual(await read(), { status: 'mismatch', code: 'event_missing', hash });
  state.receipt.logs = [log, { ...log, address: emitter }];
  const found = await read();
  assert.equal(found.status, 'confirmed');
  if (found.status === 'confirmed') {
    assert.deepEqual(found.event?.args, { id: 7n });
    assert.equal(found.event?.logIndex, 5);
  }
  state.receipt.logs = [{ ...log, address: emitter, removed: true }];
  assert.deepEqual(await read(), { status: 'mismatch', code: 'receipt_mismatch', hash });
});

test('the observation freezes the request before RPC yields and rejects malformed input', async () => {
  const { client } = rpc();
  const mutable = { ...expected, call: { ...expected.call, value: 8n } };
  const observed = observeBroadcastIntent(client, hash, mutable);
  mutable.call.value = 7n;
  assert.deepEqual(await observed, { status: 'mismatch', code: 'intent_mismatch', hash });
  assert.deepEqual(await observeBroadcastIntent(client, hash, { ...expected, confirmations: 0 }),
    { status: 'mismatch', code: 'invalid_request', hash });
});
