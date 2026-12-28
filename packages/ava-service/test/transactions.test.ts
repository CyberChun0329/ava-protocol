import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { resolve } from 'node:path';
import { BaseError, createPublicClient, createTestClient, custom, encodeFunctionData, http, keccak256,
  parseTransaction, serializeTransaction, stringToHex, toHex, TransactionReceiptNotFoundError,
  type Abi, type Address, type Hex, type PublicClient } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { foundry } from 'viem/chains';
import { AvaServiceClient, AvaServiceError, AvaTransactionFlow } from '@ava-protocol/sdk';
import { buildAvaService } from '../src/server.ts';
import { AvaTransactions, TransactionConflictError, TransactionValidationError } from '../src/transactions.js';
import { WorkQueueFullError } from '../src/work-queue.ts';
import { artifact, deployLocalCore, localChain, type LocalChain } from '../src/local-chain.ts';

// Ephemeral test account funded on Anvil in before().
const account = privateKeyToAccount(generatePrivateKey());
let local: LocalChain;
let client: PublicClient;
let chain: ReturnType<typeof createTestClient>;
let address: Address;
let abi: Abi;
let directory: string;
const key = (s: string) => keccak256(stringToHex(s));
const options = (file: string) => ({ client, databasePath: resolve(directory, file), allowedTargets: [address] });

before(async () => {
  const parent = resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp');
  await mkdir(parent, { recursive: true });
  directory = await mkdtemp(resolve(parent, 'transactions-test-'));
  local = await localChain();
  client = local.client;
  const transport = http(local.rpcUrl, { retryCount: 0, timeout: 1000 });
  chain = createTestClient({ mode: 'anvil', transport });
  await chain.setBalance({ address: account.address, value: 10_000_000_000_000_000_000_000n });
  const appRegistry = await artifact('AVAApplicationRegistry');
  abi = appRegistry.abi;
  const wallet = local.wallets[0];
  const hash = await wallet.deployContract({ abi, bytecode: appRegistry.bytecode.object,
    args: [account.address], account: wallet.account, chain: foundry });
  address = (await client.waitForTransactionReceipt({ hash })).contractAddress!;
});
after(async () => {
  try { await local?.close(); }
  finally { if (directory) await rm(directory, { recursive: true, force: true }); }
});

async function signed(
  name: string,
  overrides: {
    chainId?: number;
    nonce?: number;
    to?: Address;
    data?: Hex;
    maxFeePerGas?: bigint;
    maxPriorityFeePerGas?: bigint;
  } = {},
) {
  const nonce = overrides.nonce ?? await client.getTransactionCount({ address: account.address, blockTag: 'pending' });
  const data = overrides.data ?? encodeFunctionData({ abi, functionName: 'registerApplication',
    args: [key(name), key('identity'), key('authority'), account.address, `local:${name}`] });
  return account.signTransaction({ type: 'eip1559', chainId: overrides.chainId ?? 31337,
    nonce, to: overrides.to ?? address, data, gas: 800_000n,
    maxFeePerGas: overrides.maxFeePerGas ?? 20_000_000_000n,
    maxPriorityFeePerGas: overrides.maxPriorityFeePerGas ?? 1_000_000_000n });
}

async function submitConfirmed(manager: AvaTransactions, idempotencyKey: string, raw: Hex) {
  const submitted = await manager.submit(idempotencyKey, raw);
  if (submitted.status === 'confirmed') return submitted;
  assert.equal(submitted.status, 'pending');
  await client.waitForTransactionReceipt({ hash: submitted.hash });
  return (await manager.get(idempotencyKey))!;
}

test('signed submission is idempotent across aliases and reopening, and conflicts cannot replace it', async () => {
  const opts = options('idempotent.sqlite');
  const manager = new AvaTransactions(opts);
  const before = await client.getTransactionCount({ address: account.address });
  const raw = await signed('idempotent');
  const first = await submitConfirmed(manager, 'first', raw);
  assert.equal(first.status, 'confirmed');
  assert.equal(first.from.toLowerCase(), account.address.toLowerCase());
  assert.equal(first.nonce, String(before));
  assert.equal(first.confirmations, 1);
  assert.equal((await manager.submit('first', raw)).hash, first.hash);
  assert.equal((await manager.submit('alias', raw)).hash, first.hash);
  assert.equal((await manager.get('alias'))?.key, 'alias');
  assert.equal(await client.getTransactionCount({ address: account.address }), before + 1);
  await assert.rejects(manager.submit('first', await signed('changed-key')), /idempotency/i);
  await assert.rejects(manager.submit('replacement', await signed('changed-nonce', { nonce: before })), /nonce/i);
  manager.close();
  const reopened = new AvaTransactions(opts);
  assert.equal((await reopened.get('first'))?.hash, first.hash);
  assert.equal((await reopened.submit('first', raw)).status, 'confirmed');
  assert.equal(await client.getTransactionCount({ address: account.address }), before + 1);
  reopened.close();
});

test('canonical success waits for confirmation depth and execution reverts remain distinct', async () => {
  const manager = new AvaTransactions({ ...options('depth.sqlite'), confirmations: 2 });
  const first = await manager.submit('depth', await signed('depth'));
  assert.equal(first.status, 'pending');
  assert.equal(first.confirmations, 1);
  await chain.mine({ blocks: 1 });
  const confirmed = await manager.get('depth');
  assert.equal(confirmed?.status, 'confirmed');
  assert.equal(confirmed.confirmations, 2);
  const duplicate = await manager.submit('revert', await signed('depth'));
  assert.equal(duplicate.status, 'pending');
  assert.match(duplicate.error!, /execution reverted/i);
  await chain.mine({ blocks: 1 });
  const reverted = await manager.get('revert');
  assert.equal(reverted?.status, 'reverted');
  assert.notEqual(reverted.hash, confirmed.hash);
  assert.equal((await client.getTransactionReceipt({ hash: reverted.hash })).status, 'reverted');
  manager.close();
});

test('an accepted transaction whose broadcast response was lost is recoverable after reopening', async () => {
  let lost = false;
  let receiptUnavailable = false;
  const privateDiagnostic = 'endpoint ?token=SYNTHETIC_SECRET private=Alice';
  const opts = options('lost-response.sqlite');
  const boundaryClient = rpcBoundary(async (method, run) => {
    if (receiptUnavailable && method === 'eth_getTransactionReceipt') throw new BaseError(privateDiagnostic);
    if (method === 'eth_sendRawTransaction' && !lost) {
      const reader = new AvaTransactions(opts);
      const durable = await reader.get('uncertain');
      assert.equal(durable?.status, 'unknown', 'identity is visible to another connection before broadcast');
      assert.equal(durable.nonce, String(before));
      assert.equal(await client.getTransactionCount({ address: account.address }), before);
      reader.close();
    }
    const response = await run();
    if (method === 'eth_sendRawTransaction' && !lost) {
      lost = true;
      throw new BaseError(privateDiagnostic);
    }
    return response;
  });
  const manager = new AvaTransactions({ ...opts, client: boundaryClient });
  const raw = await signed('lost-response');
  const before = await client.getTransactionCount({ address: account.address });
  const submitted = await manager.submit('uncertain', raw);
  assert.equal(lost, true, 'expected simulated lost broadcast response to trigger');
  assert.equal(submitted.status, 'unknown');
  assert.match(submitted.error!, /broadcast outcome unknown/i);
  assert(!JSON.stringify(submitted).includes('SYNTHETIC_SECRET'));
  assert(!JSON.stringify(submitted).includes('Alice'));
  assert.equal(submitted.hash, keccak256(raw));
  const receipt = await client.waitForTransactionReceipt({ hash: submitted.hash, pollingInterval: 25, timeout: 10_000 });
  assert.equal(receipt.status, 'success');
  assert.equal(await client.getTransactionCount({ address: account.address }), before + 1);
  assert(!JSON.stringify(submitted).includes(raw.slice(0, 120)), 'records do not expose serialized signed bytes');
  manager.close();
  const persisted = await readFile(opts.databasePath);
  assert(!persisted.includes(Buffer.from('SYNTHETIC_SECRET')), 'durable records must not store provider credentials');
  assert(!persisted.includes(Buffer.from('private=Alice')), 'durable records must not store private diagnostics');
  receiptUnavailable = true;
  const reopened = new AvaTransactions({ ...opts, client: boundaryClient });
  const unavailable = await reopened.get('uncertain');
  assert.equal(unavailable?.status, 'unknown');
  assert.equal(unavailable.hash, submitted.hash);
  assert(!JSON.stringify(unavailable).includes('SYNTHETIC_SECRET'));
  assert(!JSON.stringify(unavailable).includes('Alice'));
  receiptUnavailable = false;
  const recovered = await reopened.submit('uncertain', raw);
  assert.equal(recovered.status, 'confirmed');
  assert.equal(recovered.hash, submitted.hash);
  assert.equal(await client.getTransactionCount({ address: account.address }), before + 1);
  reopened.close();
});

test('delayed inclusion after a lost broadcast response confirms once without rebroadcasting', async () => {
  let lost = false;
  let broadcasts = 0;
  let mineTimer: ReturnType<typeof setTimeout> | undefined;
  const opts = options('lost-response-delayed-mining.sqlite');
  const boundaryClient = rpcBoundary(async (method, run) => {
    if (method === 'eth_sendRawTransaction') broadcasts += 1;
    const response = await run();
    if (method === 'eth_sendRawTransaction' && !lost) {
      lost = true;
      mineTimer = setTimeout(() => { void chain.mine({ blocks: 1 }).catch(() => {}); }, 80);
      mineTimer.unref();
      throw new BaseError('simulated broadcast timeout');
    }
    return response;
  });
  let manager: AvaTransactions | undefined = new AvaTransactions({ ...opts, client: boundaryClient });
  let reopened: AvaTransactions | undefined;
  let receiptObserved = false;
  try {
    await chain.setAutomine(false);
    const raw = await signed('lost-response-delayed');
    const before = await client.getTransactionCount({ address: account.address });
    const submitted = await manager.submit('uncertain-delayed', raw);
    assert.equal(lost, true);
    assert.equal(broadcasts, 1);
    assert.equal(submitted.status, 'unknown');
    assert.equal(submitted.hash, keccak256(raw));
    const receipt = await client.waitForTransactionReceipt({ hash: submitted.hash, pollingInterval: 25, timeout: 10_000 });
    receiptObserved = true;
    assert.equal(receipt.status, 'success');
    assert.equal(await client.getTransactionCount({ address: account.address }), before + 1);
    manager.close();
    manager = undefined;
    reopened = new AvaTransactions({ ...opts, client: boundaryClient });
    const recovered = await reopened.submit('uncertain-delayed', raw);
    assert.equal(recovered.status, 'confirmed');
    assert.equal(recovered.hash, submitted.hash);
    assert.equal(broadcasts, 1, 'recovery after delayed inclusion must not rebroadcast');
    assert.equal(await client.getTransactionCount({ address: account.address }), before + 1);
  } finally {
    if (mineTimer) clearTimeout(mineTimer);
    reopened?.close();
    manager?.close();
    if (lost && !receiptObserved) {
      await chain.mine({ blocks: 1 }).catch(() => {});
    }
    await chain.setAutomine(true);
  }
});

test('operator recovers an unaccepted transaction by broadcasting the original signed bytes', async () => {
  const opts = options('manual-recovery.sqlite');
  const balance = await client.getBalance({ address: account.address });
  const nonce = await client.getTransactionCount({ address: account.address });
  const raw = await signed('manual-recovery', { nonce });
  let broadcasts = 0;
  const boundaryClient = rpcBoundary((method, run) => {
    if (method === 'eth_sendRawTransaction') broadcasts++;
    return run();
  });
  const manager = new AvaTransactions({ ...opts, client: boundaryClient });
  try {
    await chain.setBalance({ address: account.address, value: 0n });
    const first = await manager.submit('original', raw);
    assert.equal(first.status, 'unknown');
    assert.equal(first.hash, keccak256(raw));
    assert.equal(broadcasts, 1);
    assert.equal(await client.getTransactionCount({ address: account.address }), nonce);
    assert.equal((await manager.submit('original', raw)).status, 'unknown');
    assert.equal((await manager.submit('alias', raw)).hash, first.hash);
    await assert.rejects(manager.submit('replacement', await signed('different-bytes', { nonce })), /nonce/i);
    assert.equal(broadcasts, 1, 'retries and conflicting bytes do not rebroadcast');
    await chain.setBalance({ address: account.address, value: balance });
    assert.equal(await client.sendRawTransaction({ serializedTransaction: raw }), first.hash);
    await client.waitForTransactionReceipt({ hash: first.hash });
    const recovered = await manager.get('original');
    assert.equal(recovered?.hash, first.hash);
    assert.equal(recovered.status, 'confirmed');
    assert.equal((await manager.get('alias'))?.hash, first.hash);
  } finally {
    await chain.setBalance({ address: account.address, value: balance });
    manager.close();
  }
});

test('relay checks the anchor and exact receipt position before confirming a saved transaction', async () => {
  let fault = '';
  let broadcasts = 0;
  const observed = rpcBoundary(async (method, run) => {
    if (method === 'eth_sendRawTransaction') broadcasts++;
    const value = await run();
    if (method === 'eth_getBlockByNumber') {
      const block = value as { number: Hex };
      if (fault === 'anchor' && block.number === '0x0') return { ...block, number: '0x1' };
      if (fault === 'height' && block.number !== '0x0') return { ...block, number: '0x0' };
    }
    if (method === 'eth_getTransactionReceipt' && value) {
      if (fault === 'missing-receipt') return null;
      if (fault === 'unavailable') throw new Error('receipt lookup failed');
      if (fault === 'position') return { ...value, transactionIndex: '0xff' };
      if (fault === 'sender') return { ...value, from: address };
      if (fault === 'target') return { ...value, to: account.address };
    }
    return value;
  });
  const manager = new AvaTransactions({ ...options('position.sqlite'), client: observed });
  try {
    const raw = await signed('placement');
    const saved = await submitConfirmed(manager, 'placement', raw);
    const replacement = await signed('placement', {
      nonce: Number(saved.nonce), maxFeePerGas: 30_000_000_000n, maxPriorityFeePerGas: 2_000_000_000n,
    });
    for (const mode of ['height', 'position', 'sender', 'target', 'anchor', 'missing-receipt', 'unavailable']) {
      fault = mode;
      const stale = await manager.get('placement');
      assert.equal(stale?.status, 'unknown', fault);
      assert.equal(stale.confirmations, 0);
      assert.equal(stale.blockHash, undefined);
      assert.equal((await manager.submit('placement', raw)).status, 'unknown');
      await assert.rejects(manager.replace('placement', replacement), /verification unavailable/);
      assert.equal(broadcasts, 1);
      fault = '';
      const recovered = await manager.recover('placement', raw);
      assert.equal(recovered?.status, 'confirmed');
      assert.equal(recovered.hash, saved.hash);
    }
    assert.equal(broadcasts, 1);
  } finally { manager.close(); }
});

test('receipt disappearance and a stale orphan receipt cannot retain confirmed status after reorg', async () => {
  const opts = options('reorg.sqlite');
  const manager = new AvaTransactions(opts);
  const snapshot = await chain.snapshot();
  const original = await submitConfirmed(manager, 'reorg', await signed('orphaned'));
  assert.equal(original.status, 'confirmed');
  const rawRequest = client.transport.request as (args: { method: string; params?: unknown }) => Promise<unknown>;
  const oldReceipt = await rawRequest({ method: 'eth_getTransactionReceipt', params: [original.hash] });
  await chain.revert({ id: snapshot });
  const replacement = await client.sendRawTransaction({ serializedTransaction: await signed('replacement-chain-block') });
  await client.waitForTransactionReceipt({ hash: replacement });
  const orphan = await manager.get('reorg');
  assert.equal(orphan?.hash, original.hash);
  assert.equal(orphan.status, 'unknown');
  assert.equal(orphan.confirmations, 0);
  assert.equal(orphan.blockHash, undefined);
  manager.close();
  const staleClient = rpcBoundary((method, run) => method === 'eth_getTransactionReceipt'
    ? Promise.resolve(oldReceipt) : run());
  const stale = new AvaTransactions({ ...opts, client: staleClient });
  const checked = await stale.get('reorg');
  assert.equal(checked?.status, 'pending');
  assert.equal(checked.confirmations, 0);
  assert.equal(checked.blockHash, undefined);
  assert.match(checked.error!, /canonical chain/i);
  stale.close();
});

test('receipt RPC failure withdraws confirmed status and recovers when verification is available again', async () => {
  let unavailable = false;
  const boundaryClient = rpcBoundary((method, run) => {
    if (unavailable && method === 'eth_getTransactionReceipt') throw new Error('Receipt RPC unavailable');
    return run();
  });
  const manager = new AvaTransactions({ ...options('receipt-outage.sqlite'), client: boundaryClient });
  const original = await submitConfirmed(manager, 'receipt-outage', await signed('receipt-outage'));
  assert.equal(original.status, 'confirmed');
  unavailable = true;
  const uncertain = await manager.get('receipt-outage');
  assert.equal(uncertain?.status, 'unknown');
  assert.equal(uncertain.hash, original.hash);
  assert.equal(uncertain.confirmations, 0);
  assert.equal(uncertain.blockNumber, undefined);
  assert.match(uncertain.error!, /verification unavailable/i);
  unavailable = false;
  assert.equal((await manager.get('receipt-outage'))?.status, 'confirmed');
  manager.close();
});

test('unsafe keys, malformed or unsigned payloads, wrong chains, creation and unknown targets are rejected before broadcast', async () => {
  const manager = new AvaTransactions(options('validation.sqlite'));
  const before = await client.getTransactionCount({ address: account.address });
  const good = await signed('invalid-input');
  await assert.rejects(manager.submit('', good), /idempotency/i);
  await assert.rejects(manager.submit('.', good), /idempotency/i);
  await assert.rejects(manager.submit('..', good), /idempotency/i);
  await assert.rejects(manager.recover('.', good), /idempotency/i);
  await assert.rejects(manager.get('..'), /idempotency/i);
  await assert.rejects(manager.submit('a'.repeat(129), good), /idempotency/i);
  await assert.rejects(manager.submit('bad\nkey', good), /idempotency/i);
  await assert.rejects(manager.submit('invalid', '0x123' as Hex), /invalid/i);
  await assert.rejects(manager.submit('oversize', `0x${'ff'.repeat(128 * 1024 + 1)}`), /128 KiB/i);
  await assert.rejects(manager.submit('wrong-chain', await signed('wrong-chain', { chainId: 1 })), /chain 31337/i);
  const legacy = await account.signTransaction({ type: 'legacy', nonce: before, to: address,
    gas: 100_000n, gasPrice: 2_000_000_000n });
  await assert.rejects(manager.submit('unprotected', legacy), /chain 31337/i);
  const creation = await account.signTransaction({ type: 'eip1559', chainId: 31337, nonce: before,
    data: '0x00', gas: 100_000n, maxFeePerGas: 2_000_000_000n, maxPriorityFeePerGas: 1n });
  await assert.rejects(manager.submit('creation', creation), /creation/i);
  await assert.rejects(manager.submit('unknown-target', await signed('unknown-target', { to: account.address })), /allowedTargets/i);
  const unsigned = serializeTransaction({ type: 'eip1559', chainId: 31337, nonce: before,
    to: address, gas: 100_000n, maxFeePerGas: 2_000_000_000n, maxPriorityFeePerGas: 1n });
  await assert.rejects(manager.submit('unsigned', unsigned), /signature/i);
  assert.equal(await manager.get('wrong-chain'), undefined);
  assert.equal(await client.getTransactionCount({ address: account.address }), before);
  manager.close();
  const eoa = new AvaTransactions({ ...options('eoa.sqlite'), allowedTargets: [account.address] });
  await assert.rejects(eoa.submit('eoa', await signed('eoa', { to: account.address })), /deployed contract/i);
  assert.equal(await eoa.get('eoa'), undefined);
  eoa.close();
});

test('EIP-7702 delegated EOA targets are rejected before broadcast', async () => {
  const delegationCode = `0xef0100${'11'.repeat(20)}` as Hex;
  let broadcasts = 0;
  const boundaryClient = rpcBoundary((method, run) => {
    if (method === 'eth_getCode') return Promise.resolve(delegationCode);
    if (method === 'eth_sendRawTransaction') broadcasts++;
    return run();
  });
  const manager = new AvaTransactions({ ...options('delegated-eoa.sqlite'), client: boundaryClient });
  try {
    const raw = await signed('delegated-eoa');
    await assert.rejects(
      () => manager.submit('delegated-eoa', raw),
      err => err instanceof TransactionValidationError && err.message === 'Transaction target is not a deployed contract',
    );
    assert.equal(await manager.get('delegated-eoa'), undefined);
    assert.equal(broadcasts, 0);
  } finally {
    manager.close();
  }
});

test('persisted chain genesis, allowed targets and confirmation policy cannot silently change', async () => {
  const opts = options('context.sqlite');
  const manager = new AvaTransactions(opts);
  await manager.submit('context', await signed('context'));
  manager.close();
  assert.throws(() => new AvaTransactions({ ...opts, confirmations: 2 }), /policy/i);
  assert.throws(() => new AvaTransactions({ ...opts, allowedTargets: [account.address] }), /target set/i);
  const differentGenesis = rpcBoundary(async (method, run) => {
    const result = await run();
    return method === 'eth_getBlockByNumber'
      ? { ...result as object, hash: `0x${'ff'.repeat(32)}` } : result;
  });
  const mismatch = new AvaTransactions({ ...opts, client: differentGenesis });
  await assert.rejects(mismatch.get('context'), /different chain genesis/i);
  mismatch.close();
  const wrongNode = rpcBoundary((method, run) => method === 'eth_chainId' ? Promise.resolve('0x1') : run());
  const wrongChain = new AvaTransactions({ ...options('wrong-node.sqlite'), client: wrongNode });
  await assert.rejects(wrongChain.submit('wrong-node', await signed('wrong-node')), /local chain 31337/i);
  wrongChain.close();
});

test('broadcast errors cannot expose raw signed bytes through returned records', async () => {
  const raw = await signed('error-redaction');
  const boundaryClient = rpcBoundary((method, run) => {
    if (method === 'eth_sendRawTransaction') throw new Error(`Transport rejected ${raw}`);
    return run();
  });
  const manager = new AvaTransactions({ ...options('error-redaction.sqlite'), client: boundaryClient });
  const result = await manager.submit('redacted', raw);
  assert.equal(result.status, 'unknown');
  assert(!JSON.stringify(result).includes(raw.slice(0, 120)), 'error text must omit raw signed payloads');
  manager.close();
});

test('same-key retries during a chain RPC outage preserve identity and withdraw stale confirmation', async () => {
  let unavailable = false;
  const boundaryClient = rpcBoundary((method, run) => {
    if (unavailable && method === 'eth_chainId') throw new BaseError('endpoint ?token=SYNTHETIC_CHAIN_SECRET private=Alice');
    return run();
  });
  const manager = new AvaTransactions({ ...options('chain-outage.sqlite'), client: boundaryClient });
  const raw = await signed('chain-outage');
  const original = await submitConfirmed(manager, 'chain-outage', raw);
  assert.equal(original.status, 'confirmed');
  unavailable = true;
  const retried = await manager.submit('chain-outage', raw);
  assert.equal(retried.hash, original.hash);
  assert.equal(retried.status, 'unknown');
  assert.equal(retried.confirmations, 0);
  assert.match(retried.error!, /verification unavailable/i);
  assert(!JSON.stringify(retried).includes('SYNTHETIC_CHAIN_SECRET'));
  assert(!JSON.stringify(retried).includes('Alice'));
  await assert.rejects(manager.submit('chain-outage', await signed('conflicting-outage')), /idempotency/i);
  const observed = await manager.get('chain-outage');
  assert.equal(observed?.status, 'unknown');
  assert(!JSON.stringify(observed).includes('SYNTHETIC_CHAIN_SECRET'));
  assert(!JSON.stringify(observed).includes('Alice'));
  unavailable = false;
  assert.equal((await manager.get('chain-outage'))?.status, 'confirmed');
  manager.close();
});

test('transaction lookup outages expose only a safe diagnostic and recover the original hash after reopening', async () => {
  let unavailable = false;
  const boundaryClient = rpcBoundary((method, run) => {
    if (unavailable && method === 'eth_getTransactionReceipt') return Promise.resolve(null);
    if (unavailable && method === 'eth_getTransactionByHash') {
      throw new BaseError('endpoint ?token=SYNTHETIC_LOOKUP_SECRET private=Alice');
    }
    return run();
  });
  const opts = { ...options('lookup-outage.sqlite'), client: boundaryClient };
  const manager = new AvaTransactions(opts);
  const raw = await signed('lookup-outage');
  const original = await submitConfirmed(manager, 'lookup-outage', raw);
  assert.equal(original.status, 'confirmed');
  unavailable = true;
  manager.close();
  const reopened = new AvaTransactions(opts);
  try {
    const observed = await reopened.get('lookup-outage');
    assert.equal(observed?.hash, original.hash);
    assert.equal(observed.status, 'unknown');
    assert.equal(observed.confirmations, 0);
    assert.equal(observed.blockHash, undefined);
    assert.match(observed.error!, /transaction lookup unavailable/i);
    assert(!JSON.stringify(observed).includes('SYNTHETIC_LOOKUP_SECRET'));
    assert(!JSON.stringify(observed).includes('Alice'));
    unavailable = false;
    const recovered = await reopened.submit('lookup-outage', raw);
    assert.equal(recovered.hash, original.hash);
    assert.equal(recovered.nonce, original.nonce);
    assert.equal(recovered.status, 'confirmed');
    assert.equal(recovered.error, undefined);
    assert.equal(await client.getTransactionCount({ address: account.address }), Number(original.nonce) + 1);
  } finally { reopened.close(); }
});

test('transactions mined between missing receipt and lookup resolve canonically while persistent receipt absence stays unknown', async () => {
  let dropFirstReceipt = true;
  let receiptCalls = 0;
  const raceClient = rpcBoundary(async (method, run) => {
    if (method === 'eth_sendRawTransaction') {
      const txHash = await run() as Hex;
      await client.waitForTransactionReceipt({ hash: txHash });
      return txHash;
    }
    if (method === 'eth_getTransactionReceipt') {
      receiptCalls++;
      if (dropFirstReceipt) {
        dropFirstReceipt = false;
        return null;
      }
    }
    return run();
  });
  const manager = new AvaTransactions({ ...options('mine-race.sqlite'), client: raceClient });
  try {
    const raw = await signed('mine-race');
    const submitted = await manager.submit('mine-race', raw);
    assert.equal(submitted.status, 'confirmed');
    assert.equal(submitted.error, undefined);
    assert.equal(receiptCalls, 2);
  } finally {
    manager.close();
  }

  let alwaysNullCalls = 0;
  const inconsistentClient = rpcBoundary(async (method, run) => {
    if (method === 'eth_sendRawTransaction') {
      const txHash = await run() as Hex;
      await client.waitForTransactionReceipt({ hash: txHash });
      return txHash;
    }
    if (method === 'eth_getTransactionReceipt') {
      alwaysNullCalls++;
      return null;
    }
    return run();
  });
  const inconsistent = new AvaTransactions({ ...options('inconsistent-receipt.sqlite'), client: inconsistentClient });
  try {
    const raw = await signed('inconsistent-receipt');
    const submitted = await inconsistent.submit('inconsistent-receipt', raw);
    assert.equal(submitted.status, 'unknown');
    assert.equal(submitted.error, 'Receipt verification unavailable');
    assert.equal(alwaysNullCalls, 2);
  } finally {
    inconsistent.close();
  }
});

test('protected legacy and EIP-2930 calls retain the caller signature and execute normally', async () => {
  const manager = new AvaTransactions(options('transaction-types.sqlite'));
  for (const type of ['legacy', 'eip2930'] as const) {
    const nonce = await client.getTransactionCount({ address: account.address });
    const transaction = { chainId: 31337, nonce, to: address,
      data: encodeFunctionData({ abi, functionName: 'registerApplication',
        args: [key(type), key('identity'), key('authority'), account.address, `local:${type}`] }),
      gas: 800_000n, gasPrice: 2_000_000_000n };
    const raw = await account.signTransaction(type === 'legacy'
      ? { ...transaction, type: 'legacy' } : { ...transaction, type: 'eip2930', accessList: [] });
    const result = await submitConfirmed(manager, type, raw);
    assert.equal(result.status, 'confirmed');
    assert.equal((await client.getTransaction({ hash: result.hash })).type, type);
  }
  manager.close();
});

test('submit refuses to alias a superseded transaction hash after replace', async () => {
  const nonce = await client.getTransactionCount({ address: account.address, blockTag: 'pending' });
  const rawTx1 = await signed('superseded-alias-1', {
    nonce,
    maxFeePerGas: 20_000_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
  });
  const rawTx2 = await signed('superseded-alias-2', {
    nonce,
    maxFeePerGas: 40_000_000_000n,
    maxPriorityFeePerGas: 2_000_000_000n,
  });
  const hash1 = keccak256(rawTx1);
  const hash2 = keccak256(rawTx2);
  let broadcasts = 0;
  const boundaryClient = rpcBoundary((method, run) => {
    if (method === 'eth_sendRawTransaction') {
      broadcasts++;
      throw new Error('simulated broadcast drop');
    }
    return run();
  });
  const manager = new AvaTransactions({ ...options('superseded-alias.sqlite'), client: boundaryClient });
  try {
    const first = await manager.submit('k1', rawTx1);
    assert.equal(first.hash, hash1);
    assert.equal(first.status, 'unknown');

    const replaced = await manager.replace('k1', rawTx2);
    assert.equal(replaced.hash, hash2);
    assert.equal(replaced.status, 'unknown');
    assert.equal(broadcasts, 2);

    // Submitting superseded bytes under a fresh key returns a conflict.
    await assert.rejects(
      () => manager.submit('k2', rawTx1),
      err => err instanceof TransactionConflictError && /nonce/i.test(err.message),
    );
    assert.equal(await manager.get('k2'), undefined);
    await assert.rejects(
      () => manager.recover('k2', rawTx1),
      err => err instanceof TransactionValidationError,
    );
    assert.equal(broadcasts, 2, 'rejected alias must never bind k2 or enable recover rebroadcast');
    assert.equal((await manager.get('k1'))?.hash, hash2);
  } finally {
    manager.close();
  }
});

test('concurrent replace and submit of replacement bytes serialize on origin lock without clobbering confirmed status', async () => {
  const opts = options('replace-submit-race.sqlite');
  const nonce = await client.getTransactionCount({ address: account.address, blockTag: 'pending' });
  const rawTx1 = await signed('race-tx-1', {
    nonce,
    maxFeePerGas: 20_000_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
  });
  const rawTx2 = await signed('race-tx-2', {
    nonce,
    maxFeePerGas: 40_000_000_000n,
    maxPriorityFeePerGas: 2_000_000_000n,
  });
  const hash2 = keccak256(rawTx2);

  let inReplaceBroadcast = false;
  let receiptOverlapDuringBroadcast = false;
  const rawRequest = client.transport.request as (args: { method: string; params?: unknown }) => Promise<unknown>;
  const boundaryClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_getTransactionReceipt' && inReplaceBroadcast) {
          receiptOverlapDuringBroadcast = true;
        }
        if (method === 'eth_sendRawTransaction') {
          const sentRaw = Array.isArray(params) && typeof params[0] === 'string' ? params[0].toLowerCase() : '';
          if (sentRaw === rawTx1.toLowerCase()) {
            throw new Error('drop initial tx so replacement can proceed');
          }
          if (sentRaw === rawTx2.toLowerCase()) {
            inReplaceBroadcast = true;
            try {
              const txHash = await rawRequest({ method, params }) as Hex;
              await client.waitForTransactionReceipt({ hash: txHash });
              await new Promise(resolveTimer => setTimeout(resolveTimer, 80));
              throw new Error('simulated broadcast timeout after on-chain confirmation');
            } finally {
              inReplaceBroadcast = false;
            }
          }
        }
        return rawRequest({ method, params });
      },
    }, { retryCount: 0 }),
  });

  const manager = new AvaTransactions({ ...opts, client: boundaryClient });
  try {
    const first = await manager.submit('k1', rawTx1);
    assert.equal(first.status, 'unknown');

    // Launch replace('k1', rawTx2) and submit('k2', rawTx2) simultaneously before H2 exists in SQLite.
    const [replaceResult, submitResult] = await Promise.all([
      manager.replace('k1', rawTx2),
      manager.submit('k2', rawTx2),
    ]);

    assert.equal(receiptOverlapDuringBroadcast, false, 'submit must serialize behind replace on origin lock H1');
    assert.equal(replaceResult.hash, hash2);
    assert.equal(submitResult.hash, hash2);
    assert.equal(submitResult.status, 'confirmed');

    // Read SQLite before refreshing the record to verify that replacement preserved the confirmed status.
    const inspectDb = new DatabaseSync(opts.databasePath, { readOnly: true });
    try {
      const row = inspectDb.prepare('SELECT status, error FROM t_transactions WHERE hash = ?').get(hash2) as {
        status: string;
        error: string | null;
      };
      assert.equal(row.status, 'confirmed');
      assert.equal(row.error, null);
    } finally {
      inspectDb.close();
    }

    const k1Final = await manager.get('k1');
    const k2Final = await manager.get('k2');
    assert.equal(k1Final?.hash, hash2);
    assert.equal(k1Final?.status, 'confirmed');
    assert.equal(k2Final?.hash, hash2);
    assert.equal(k2Final?.status, 'confirmed');
  } finally {
    manager.close();
  }
});

test('concurrent submit and recover of a replaced transaction serialize on origin lock without RPC overlap', async () => {
  const opts = options('recover-origin-lock-race.sqlite');
  const nonce = await client.getTransactionCount({ address: account.address, blockTag: 'pending' });
  const rawTx1 = await signed('recover-race-1', {
    nonce,
    maxFeePerGas: 20_000_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
  });
  const rawTx2 = await signed('recover-race-2', {
    nonce,
    maxFeePerGas: 40_000_000_000n,
    maxPriorityFeePerGas: 2_000_000_000n,
  });
  const hash2 = keccak256(rawTx2);

  let dropTx2Broadcast = true;
  let delayedSubmitLookup = false;
  let inSubmitLookup = false;
  let overlapDuringSubmit = false;
  let broadcastsAfterArm = 0;
  const rawRequest = client.transport.request as (args: { method: string; params?: unknown }) => Promise<unknown>;
  const boundaryClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (inSubmitLookup && (method === 'eth_sendRawTransaction' || method === 'eth_getTransactionReceipt' || method === 'eth_getCode')) {
          overlapDuringSubmit = true;
        }
        if (method === 'eth_sendRawTransaction') {
          const sentRaw = Array.isArray(params) && typeof params[0] === 'string' ? params[0].toLowerCase() : '';
          if (sentRaw === rawTx1.toLowerCase()) {
            throw new Error('drop initial tx so replacement can proceed');
          }
          if (sentRaw === rawTx2.toLowerCase() && dropTx2Broadcast) {
            throw new Error('drop replacement broadcast so recover can resend');
          }
          broadcastsAfterArm++;
          const txHash = await rawRequest({ method, params }) as Hex;
          await client.waitForTransactionReceipt({ hash: txHash });
          return txHash;
        }
        if (!dropTx2Broadcast && !delayedSubmitLookup && method === 'eth_getTransactionByHash') {
          delayedSubmitLookup = true;
          inSubmitLookup = true;
          try {
            await new Promise(resolveTimer => setTimeout(resolveTimer, 80));
            return await rawRequest({ method, params });
          } finally {
            inSubmitLookup = false;
          }
        }
        return rawRequest({ method, params });
      },
    }, { retryCount: 0 }),
  });

  const manager = new AvaTransactions({ ...opts, client: boundaryClient });
  try {
    const first = await manager.submit('k1', rawTx1);
    assert.equal(first.status, 'unknown');
    const replaced = await manager.replace('k1', rawTx2);
    assert.equal(replaced.hash, hash2);
    assert.equal(replaced.status, 'unknown');

    // Start submission and recovery before key k2 is written. The operations share the origin hash H1 as their queue key.
    dropTx2Broadcast = false;
    const [submitResult, recoverResult] = await Promise.all([
      manager.submit('k2', rawTx2),
      manager.recover('k2', rawTx2),
    ]);

    assert.equal(overlapDuringSubmit, false, 'recover must serialize behind submit on origin lock H1');
    assert.equal(broadcastsAfterArm, 1);
    assert.equal(submitResult.hash, hash2);
    assert.equal(submitResult.status, 'unknown');
    assert.equal(recoverResult.hash, hash2);
    assert.equal(recoverResult.status, 'confirmed');

    const k1Final = await manager.get('k1');
    const k2Final = await manager.get('k2');
    assert.equal(k1Final?.hash, hash2);
    assert.equal(k1Final?.status, 'confirmed');
    assert.equal(k2Final?.hash, hash2);
    assert.equal(k2Final?.status, 'confirmed');
  } finally {
    manager.close();
  }
});

test('pre-queue bounded admission rejects new submit with WorkQueueFullError without decoding or broadcasting', async () => {
  const opts = options('prequeue-bounded.sqlite');
  const nonce = await client.getTransactionCount({ address: account.address, blockTag: 'pending' });
  const rawTx1 = await signed('prequeue-1', { nonce });
  const rawTx2 = await signed('prequeue-2', { nonce: nonce + 1 });

  let broadcasts = 0;
  let markBroadcastEntered!: () => void;
  const broadcastEntered = new Promise<void>(resolveEntered => { markBroadcastEntered = resolveEntered; });
  let releaseBroadcast!: () => void;
  const broadcastGate = new Promise<void>(resolveGate => { releaseBroadcast = resolveGate; });

  const boundaryClient = rpcBoundary(async (method, run) => {
    if (method === 'eth_sendRawTransaction') {
      broadcasts++;
      markBroadcastEntered();
      await broadcastGate;
    }
    return run();
  });

  const manager = new AvaTransactions({
    ...opts,
    client: boundaryClient,
    concurrency: 1,
    maxPending: 0,
  });
  try {
    const firstPromise = manager.submit('in-flight', rawTx1);
    await broadcastEntered;

    // A malformed payload with valid hex framing is rejected because the queue is full before signature decoding starts.
    await assert.rejects(
      () => manager.submit('malformed-while-full', '0xdeadbeef' as Hex),
      err => err instanceof WorkQueueFullError,
    );
    await assert.rejects(
      () => manager.submit('valid-while-full', rawTx2),
      err => err instanceof WorkQueueFullError,
    );
    assert.equal(broadcasts, 1, 'rejected submissions must never broadcast');

    releaseBroadcast();
    let first = await firstPromise;
    if (first.status === 'pending') {
      await client.waitForTransactionReceipt({ hash: first.hash });
      first = (await manager.get('in-flight'))!;
    }
    assert.equal(first.status, 'confirmed');
    assert.equal(broadcasts, 1);
    assert.equal(await manager.get('valid-while-full'), undefined);
    assert.equal(await manager.get('malformed-while-full'), undefined);
  } finally {
    releaseBroadcast();
    await manager.drain();
    manager.close();
  }
});

test('drain() started immediately after a fresh submit() waits through decode, broadcast, and SQLite write before close()', async () => {
  const opts = options('drain-fresh-submit.sqlite');
  const raw = await signed('drain-fresh');

  let drained = false;
  let drainedDuringBroadcast = false;
  const boundaryClient = rpcBoundary(async (method, run) => {
    if (method === 'eth_sendRawTransaction') {
      await new Promise(resolveTimer => setTimeout(resolveTimer, 60));
      drainedDuringBroadcast = drained;
    }
    return run();
  });

  const manager = new AvaTransactions({ ...opts, client: boundaryClient });
  let closed = false;
  try {
    const submitPromise = manager.submit('drain-fresh', raw);
    const drainPromise = manager.drain().then(() => { drained = true; });
    await drainPromise;
    manager.close();
    closed = true;

    const submitted = await submitPromise;
    assert.equal(drainedDuringBroadcast, false, 'drain() must not resolve before post-decode broadcast and SQLite writes finish');
    assert.ok(submitted.status === 'confirmed' || submitted.status === 'pending', `unexpected status ${submitted.status}`);
    if (submitted.status === 'pending') {
      await client.waitForTransactionReceipt({ hash: submitted.hash });
    }

    const reopened = new AvaTransactions(opts);
    try {
      const persisted = await reopened.get('drain-fresh');
      assert.equal(persisted?.hash, submitted.hash);
      assert.equal(persisted?.status, 'confirmed');
    } finally {
      reopened.close();
    }
  } finally {
    if (!closed) {
      await manager.drain();
      manager.close();
    }
  }
});

test('after restart the HTTP relay retains replacement confirmation and rejects conflicting recovery', async () => {
  const core = await deployLocalCore(local);
  const proposeHash = await local.wallets[0]!.writeContract({
    address: core.addresses.applications,
    abi,
    functionName: 'proposeAdmin',
    args: [account.address],
    account: local.wallets[0]!.account,
    chain: foundry,
  });
  await client.waitForTransactionReceipt({ hash: proposeHash });
  const acceptHash = await client.sendRawTransaction({
    serializedTransaction: await signed('accept-admin', {
      to: core.addresses.applications,
      data: encodeFunctionData({ abi, functionName: 'acceptAdmin' }),
    }),
  });
  await client.waitForTransactionReceipt({ hash: acceptHash });
  const dbPath = resolve(directory, 'http-replace-restart.sqlite');
  const token = 'tx-replace-restart-token-32-chars-minimum';
  const txKey = 'http-replace-restart-key';

  const nonce = await client.getTransactionCount({ address: account.address, blockTag: 'pending' });
  const originalRaw = await signed('http-replace-orig', {
    nonce,
    to: core.addresses.applications,
    maxFeePerGas: 20_000_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
  });
  const replacementRaw = await signed('http-replace-bump', {
    nonce,
    to: core.addresses.applications,
    maxFeePerGas: 40_000_000_000n,
    maxPriorityFeePerGas: 2_000_000_000n,
  });
  const originalHash = keccak256(originalRaw);
  const replacementHash = keccak256(replacementRaw);
  assert.notEqual(originalHash, replacementHash);

  let originalBroadcasts = 0;
  let replacementBroadcasts = 0;
  const rawRequest = client.transport.request as (args: { method: string; params?: unknown }) => Promise<unknown>;
  const boundaryClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_sendRawTransaction') {
          const sentRaw = Array.isArray(params) && typeof params[0] === 'string' ? params[0].toLowerCase() : '';
          if (sentRaw === originalRaw.toLowerCase()) {
            originalBroadcasts++;
            throw new Error('drop original tx so replacement can proceed');
          }
          if (sentRaw === replacementRaw.toLowerCase()) {
            replacementBroadcasts++;
            const txHash = await rawRequest({ method, params }) as Hex;
            await client.waitForTransactionReceipt({ hash: txHash });
            return txHash;
          }
        }
        return rawRequest({ method, params });
      },
    }, { retryCount: 0 }),
  });

  let service1: Awaited<ReturnType<typeof buildAvaService>> | undefined;
  let service2: Awaited<ReturnType<typeof buildAvaService>> | undefined;
  try {
    // Start the HTTP service with a SQLite database and submit the original signed transaction.
    service1 = await buildAvaService({
      client: boundaryClient,
      sdk: core.sdk,
      databasePath: dbPath,
      token,
      confirmations: 1,
      readFreshness: 'cached',
    });
    const baseUrl1 = await service1.app.listen({ host: '127.0.0.1', port: 0 });
    const svc1 = new AvaServiceClient(baseUrl1, token);

    const submitted = await svc1.submit(txKey, originalRaw);
    assert.equal(submitted.key, txKey);
    assert.equal(submitted.hash, originalHash);
    assert.equal(submitted.status, 'unknown');
    assert.equal(originalBroadcasts, 1);
    assert.equal(replacementBroadcasts, 0);

    // Replace the transaction through the HTTP endpoint and observe its receipt through RPC.
    const replaced = await svc1.replaceTransaction(txKey, replacementRaw);
    assert.equal(replaced.key, txKey);
    assert.equal(replaced.hash, replacementHash);
    assert.equal(replaced.status, 'confirmed');
    assert.equal(originalBroadcasts, 1);
    assert.equal(replacementBroadcasts, 1);

    // Reopen the service with the same SQLite file.
    await service1.app.close();
    service1 = undefined;

    service2 = await buildAvaService({
      client: boundaryClient,
      sdk: core.sdk,
      databasePath: dbPath,
      token,
      confirmations: 1,
      readFreshness: 'cached',
    });
    const baseUrl2 = await service2.app.listen({ host: '127.0.0.1', port: 0 });
    const svc2 = new AvaServiceClient(baseUrl2, token);
    const flow = new AvaTransactionFlow({
      sdk: core.sdk,
      client: boundaryClient,
      service: svc2,
    });

    // After restart, observation accepts and confirms the replacement hash.
    const observedAfterRestart = await flow.observe({
      key: txKey,
      hash: originalHash,
      acceptedHashes: [replacementHash],
    });
    assert.equal(observedAfterRestart.key, txKey);
    assert.equal(observedAfterRestart.outcome, 'confirmed');
    assert.equal(observedAfterRestart.hash, replacementHash);
    assert.equal(observedAfterRestart.transaction.status, 'confirmed');
    assert.equal(observedAfterRestart.transaction.hash, replacementHash);

    // Recovering with the original bytes returns HTTP 409 transaction_conflict.
    await assert.rejects(
      () => flow.recover({
        key: txKey,
        serializedTransaction: originalRaw,
        expectedHash: originalHash,
        acceptedHashes: [replacementHash],
      }),
      (err: unknown) => err instanceof AvaServiceError
        && err.kind === 'http'
        && err.status === 409
        && err.code === 'transaction_conflict',
    );
    assert.equal(originalBroadcasts, 1, 'rejected recovery must never rebroadcast superseded bytes');
    assert.equal(replacementBroadcasts, 1, 'rejected recovery must never rebroadcast replacement bytes');

    // The next observation still confirms the replacement hash.
    const observedFollowUp = await flow.observe({
      key: txKey,
      hash: originalHash,
      acceptedHashes: [replacementHash],
    });
    assert.equal(observedFollowUp.key, txKey);
    assert.equal(observedFollowUp.outcome, 'confirmed');
    assert.equal(observedFollowUp.hash, replacementHash);
    assert.equal(observedFollowUp.transaction.status, 'confirmed');
    assert.equal(observedFollowUp.transaction.hash, replacementHash);
    assert.equal(originalBroadcasts, 1);
    assert.equal(replacementBroadcasts, 1);
  } finally {
    await service2?.app.close();
    await service1?.app.close();
  }
});

test('update skips no-op SQLite writes on unchanged polls and bindChain tolerates reordered context JSON keys', async () => {
  const opts = options('noop-update-context.sqlite');
  const manager = new AvaTransactions(opts);
  let raw: Hex;
  let confirmedAt: string;
  try {
    raw = await signed('noop-update');
    const confirmed = await submitConfirmed(manager, 'noop-key', raw);
    assert.equal(confirmed.status, 'confirmed');
    confirmedAt = confirmed.updatedAt;
    await new Promise(resolveTimer => setTimeout(resolveTimer, 20));
    const polled = await manager.get('noop-key');
    assert.equal(polled?.status, 'confirmed');
    assert.equal(polled?.updatedAt, confirmedAt, 'unchanged poll must skip SQLite write and keep updatedAt');
  } finally {
    manager.close();
  }

  // Rewrite context JSON with reordered object keys to verify field-based compatibility comparison.
  const db = new DatabaseSync(opts.databasePath);
  let genesisHash: Hex;
  try {
    const row = db.prepare("SELECT value FROM t_meta WHERE id = 'context'").get() as { value: string };
    const ctx = JSON.parse(row.value) as { chainId: number; genesisHash: Hex; targets: string[]; confirmations: number };
    genesisHash = ctx.genesisHash;
    db.prepare("UPDATE t_meta SET value = ? WHERE id = 'context'").run(JSON.stringify({
      confirmations: ctx.confirmations,
      targets: ctx.targets,
      genesisHash: ctx.genesisHash,
      chainId: ctx.chainId,
    }));
  } finally {
    db.close();
  }

  const reopened = new AvaTransactions(opts);
  try {
    reopened.bindChain(31337, genesisHash!);
    assert.equal((await reopened.get('noop-key'))?.updatedAt, confirmedAt);
  } finally {
    reopened.close();
  }
});

describe('mock-RPC transaction tests', { concurrency: true }, () => {
test('noncanonical high-s signatures are rejected before broadcast', async () => {
  const manager = new AvaTransactions(options('high-s.sqlite'));
  const raw = await signed('high-s', { nonce: 0 });
  const parsed = parseTransaction(raw);
  assert.equal(parsed.type, 'eip1559');
  const highS = toHex(0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n - BigInt(parsed.s!), { size: 32 });
  const malleated = serializeTransaction(parsed, { r: parsed.r!, s: highS, yParity: parsed.yParity! === 0 ? 1 : 0 });
  await assert.rejects(manager.submit('high-s', malleated), /signature/i);
  assert.equal(await manager.get('high-s'), undefined);
  manager.close();
});

test('replace enforces MAX_REPLACEMENTS_PER_NONCE = 64 inside the write transaction', async () => {
  const opts = { ...options('replace-cap.sqlite'), minReplacementBumpPercent: 0 };
  const target = address;
  const genesis = { number: 0n, hash: `0x${'00'.repeat(32)}` as Hex };
  const block1 = { number: 1n, hash: `0x${'11'.repeat(32)}` as Hex };
  const mockClient = {
    getChainId: async () => 31337,
    getCode: async () => '0x6001',
    getBlockNumber: async () => 1n,
    getBlock: async ({ blockNumber }: { blockNumber?: bigint }) => (blockNumber === 0n ? genesis : block1),
    sendRawTransaction: async ({ serializedTransaction }: { serializedTransaction: Hex }) => keccak256(serializedTransaction),
    getTransaction: async ({ hash }: { hash: Hex }) => ({ hash }),
    getTransactionReceipt: async ({ hash }: { hash: Hex }) => {
      throw new TransactionReceiptNotFoundError({ hash });
    },
  } as unknown as PublicClient;

  const manager = new AvaTransactions({ ...opts, client: mockClient });
  try {
    const signStep = (step: number) => account.signTransaction({
      type: 'eip1559',
      chainId: 31337,
      nonce: 0,
      to: target,
      gas: 21_000n,
      maxFeePerGas: 100n + BigInt(step),
      maxPriorityFeePerGas: 100n + BigInt(step),
    });
    await manager.submit('cap-key', await signStep(0));
    let lastRaw: Hex = '0x';
    for (let step = 1; step <= 64; step += 1) {
      lastRaw = await signStep(step);
      const replaced = await manager.replace('cap-key', lastRaw);
      assert.equal(replaced.hash, keccak256(lastRaw));
    }
    // Retrying the active 64th replacement remains allowed.
    assert.equal((await manager.replace('cap-key', lastRaw)).hash, keccak256(lastRaw));

    const overCapRaw = await signStep(65);
    await assert.rejects(
      () => manager.replace('cap-key', overCapRaw),
      err => err instanceof TransactionConflictError && /too many replacement/i.test(err.message),
    );
    const db = new DatabaseSync(opts.databasePath, { readOnly: true });
    try {
      const count = (db.prepare('SELECT COUNT(*) AS count FROM t_transactions').get() as { count: number }).count;
      assert.equal(count, 65, '1 original + 64 replacements max');
    } finally {
      db.close();
    }
  } finally {
    manager.close();
  }
});

test('bindChain and ensureContext reject coercible non-string genesis hashes', async () => {
  const validHash = `0x${'ab'.repeat(32)}` as Hex;
  const manager = new AvaTransactions(options('bindchain-non-string.sqlite'));
  try {
    for (const badHash of [[validHash], { toString: () => validHash }, 123, null]) {
      assert.throws(
        () => manager.bindChain(31337, badHash as Hex),
        TransactionValidationError,
      );
    }
  } finally {
    manager.close();
  }

  for (const [label, badHash] of [['arr', [validHash]], ['obj', { toString: () => validHash }]] as const) {
    const badGenesisClient = {
      getChainId: async () => 31337,
      getCode: async () => '0x6001',
      getBlock: async () => ({ number: 0n, hash: badHash }),
    } as unknown as PublicClient;
    const badManager = new AvaTransactions({
      ...options(`ensure-context-non-string-${label}.sqlite`),
      client: badGenesisClient,
    });
    try {
      const raw = await signed(`ensure-context-non-string-${label}`, { nonce: 0 });
      await assert.rejects(
        () => badManager.submit(`ensure-context-non-string-${label}`, raw),
        /^Error: Chain anchor verification unavailable$/,
      );
    } finally {
      badManager.close();
    }
  }
});

test('observeRow polls replacement receipts in waves of 4 and stops immediately after a canonical match in wave 1', async () => {
  const opts = { ...options('wave-exit.sqlite'), minReplacementBumpPercent: 0 };
  const target = address;
  const genesis = { number: 0n, hash: `0x${'00'.repeat(32)}` as Hex, transactions: [] as Hex[] };
  const block1 = { number: 1n, hash: `0x${'11'.repeat(32)}` as Hex, transactions: [] as Hex[] };
  const signStep = (step: number) => account.signTransaction({
    type: 'eip1559',
    chainId: 31337,
    nonce: 0,
    to: target,
    gas: 21_000n,
    maxFeePerGas: 100n + BigInt(step),
    maxPriorityFeePerGas: 100n + BigInt(step),
  });
  const raws: Hex[] = [];
  const hashes: Hex[] = [];
  for (let step = 0; step <= 8; step++) {
    const raw = await signStep(step);
    raws.push(raw);
    hashes.push(keccak256(raw));
  }
  // Replacement step 5 is the 3rd-newest superseded hash (inside wave 1 of size 4: steps 7, 6, 5, 4).
  const canonicalHash = hashes[5]!;
  block1.transactions = [canonicalHash];
  let receiptCalls: Hex[] = [];
  let matchWave1 = false;
  const mockClient = {
    getChainId: async () => 31337,
    getCode: async () => '0x6001',
    getBlockNumber: async () => 1n,
    getBlock: async ({ blockNumber }: { blockNumber?: bigint }) => (blockNumber === 0n ? genesis : block1),
    sendRawTransaction: async ({ serializedTransaction }: { serializedTransaction: Hex }) => keccak256(serializedTransaction),
    getTransaction: async ({ hash }: { hash: Hex }) => ({ hash }),
    getTransactionReceipt: async ({ hash }: { hash: Hex }) => {
      receiptCalls.push(hash);
      if (matchWave1 && hash.toLowerCase() === canonicalHash.toLowerCase()) {
        return {
          status: 'success',
          transactionHash: canonicalHash,
          transactionIndex: 0,
          from: account.address,
          to: target,
          blockNumber: 1n,
          blockHash: block1.hash,
        };
      }
      throw new TransactionReceiptNotFoundError({ hash });
    },
  } as unknown as PublicClient;

  const manager = new AvaTransactions({ ...opts, client: mockClient });
  try {
    await manager.submit('wave-key', raws[0]!);
    for (let step = 1; step <= 8; step++) {
      await manager.replace('wave-key', raws[step]!);
    }
    receiptCalls = [];
    matchWave1 = true;
    const observed = await manager.get('wave-key');
    assert.equal(observed?.status, 'confirmed');
    assert.equal(observed?.hash, canonicalHash);
    // 1 active receipt check + 1 wave of 4 newest superseded hashes (wave 2 with steps 3..0 must never be polled).
    assert.equal(receiptCalls.length, 5, `Expected 1 active + 4 wave-1 receipt polls, got ${receiptCalls.length}`);
    assert.equal(
      receiptCalls.filter(h => h.toLowerCase() === hashes[8]!.toLowerCase()).length,
      1,
      'active hash must be excluded from replacementHashes',
    );
    for (let older = 0; older <= 3; older++) {
      assert.equal(
        receiptCalls.some(h => h.toLowerCase() === hashes[older]!.toLowerCase()),
        false,
        `wave 2 hash step ${older} must not be polled when wave 1 matched`,
      );
    }
  } finally {
    manager.close();
  }
});
});

function rpcBoundary(intercept: (method: string, run: () => Promise<unknown>) => Promise<unknown>): PublicClient {
  const request = client.transport.request as (args: { method: string; params?: unknown }) => Promise<unknown>;
  return createPublicClient({ cacheTime: 0, transport: custom({
    request: ({ method, params }) => intercept(method, () => request({ method, params })),
  }, { retryCount: 0 }) });
}
