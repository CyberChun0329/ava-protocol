import assert from 'node:assert/strict';
import test from 'node:test';
import {
  getWalletBatchStatus,
  sendWalletBatchCalls,
  waitForWalletBatchCalls,
  type Eip5792WalletProvider,
} from '../src/wallet-batch.ts';

test('waitForWalletBatchCalls enforces timeoutMs and AbortSignal when wallet_getCallsStatus stalls', async () => {
  const stalledWallet: Eip5792WalletProvider = {
    request: () => new Promise(() => {}),
  };

  const t0 = Date.now();
  await assert.rejects(
    () => waitForWalletBatchCalls(stalledWallet, 'batch-timeout', { timeoutMs: 30, pollIntervalMs: 10 }),
    /Timed out waiting for EIP-5792 batch confirmation/,
  );
  assert.ok(Date.now() - t0 < 250, 'stalled wallet_getCallsStatus must time out promptly');

  const controller = new AbortController();
  const pending = waitForWalletBatchCalls(stalledWallet, 'batch-abort', {
    timeoutMs: 5_000,
    pollIntervalMs: 10,
    signal: controller.signal,
  });
  setTimeout(() => controller.abort(), 20);
  const t1 = Date.now();
  await assert.rejects(() => pending, /Batch wait aborted/);
  assert.ok(Date.now() - t1 < 250, 'stalled wallet_getCallsStatus must abort promptly');
});

test('sendWalletBatchCalls and getWalletBatchStatus reject sparse arrays', async () => {
  const validCall = {
    to: '0x0000000000000000000000000000000000000001' as const,
    data: '0x1234' as const,
  };
  let requestCalls = 0;
  const sendWallet: Eip5792WalletProvider = {
    request: async () => {
      requestCalls += 1;
      return 'batch-1';
    },
  };
  const sparseCalls = new Array<typeof validCall>(2);
  sparseCalls[1] = validCall;
  await assert.rejects(
    () => sendWalletBatchCalls(sendWallet, sparseCalls, { chainId: 1 }),
    /Invalid batch call target or calldata/,
  );
  await assert.rejects(
    () => sendWalletBatchCalls(sendWallet, new Array<typeof validCall>(1), { chainId: 1 }),
    /Invalid batch call target or calldata/,
  );
  assert.equal(requestCalls, 0);

  const hash = `0x${'ab'.repeat(32)}` as const;
  const validReceipt = {
    transactionHash: hash,
    blockHash: hash,
    blockNumber: '0x1',
    status: '0x1',
  };
  const sparseReceipts = new Array<typeof validReceipt>(2);
  sparseReceipts[0] = validReceipt;

  for (const receipts of [new Array<typeof validReceipt>(1), sparseReceipts]) {
    const statusWallet: Eip5792WalletProvider = {
      request: async () => ({ id: 'batch-1', status: 200, receipts }),
    };
    await assert.rejects(
      () => getWalletBatchStatus(statusWallet, 'batch-1'),
      /Invalid receipt in wallet_getCallsStatus response/,
    );
  }
});

test('waitForWalletBatchCalls uses monotonic clock when Date.now jumps backwards', async t => {
  let monoNow = 500;
  let wallNow = 1_700_000_000_000;
  t.mock.method(performance, 'now', () => monoNow);
  t.mock.method(Date, 'now', () => wallNow);
  let calls = 0;
  const wallet: Eip5792WalletProvider = {
    request: async () => {
      calls += 1;
      monoNow += 60;
      wallNow -= 300_000;
      return { id: 'batch-mono', status: 100, receipts: [] };
    },
  };
  await assert.rejects(
    () => waitForWalletBatchCalls(wallet, 'batch-mono', { timeoutMs: 50, pollIntervalMs: 10 }),
    /Timed out waiting for EIP-5792 batch confirmation/,
  );
  assert.equal(calls, 1);
});
