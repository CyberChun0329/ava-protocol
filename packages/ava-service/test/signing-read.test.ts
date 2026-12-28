import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createPublicClient, custom, type Address } from 'viem';
import { createSigningReadDispatcher } from '../src/signing-read.js';

const actor = '0x1111111111111111111111111111111111111111' as Address;
const target = '0x2222222222222222222222222222222222222222' as Address;

test('serves chain ID but never forwards unsupported transaction filling', async () => {
  const seen: string[] = [];
  const client = createPublicClient({ transport: custom({ request: async ({ method }) => {
    seen.push(method); return '0x1';
  } }) });
  const dispatch = createSigningReadDispatcher({ client, allowedTargets: [target] });
  assert.deepEqual(await dispatch(actor, { method: 'eth_chainId' }), { result: '0x1' });
  assert.deepEqual(await dispatch(actor, { method: 'eth_fillTransaction', params: [{}] }),
    { error: { code: -32601, message: 'Method not found' } });
  assert.deepEqual(seen, ['eth_chainId']);
});

test('forwards only bounded signing reads for the actor and configured targets', async () => {
  const seen: unknown[] = [];
  const client = createPublicClient({ transport: custom({ request: async (request) => {
    seen.push(request); return '0x1234';
  } }) });
  const dispatch = createSigningReadDispatcher({ client, allowedTargets: [target], maxGas: 500000n });
  const call = { from: actor, to: target, data: '0x1234', nonce: '0x2' };
  for (const input of [
    { method: 'eth_getBlockByNumber', params: ['latest', false] },
    { method: 'eth_getTransactionCount', params: [actor, 'pending'] },
    { method: 'eth_gasPrice' }, { method: 'eth_maxPriorityFeePerGas' },
    { method: 'eth_getCode', params: [target, 'latest'] },
    { method: 'eth_call', params: [call, { blockHash: `0x${'12'.repeat(32)}`, requireCanonical: true }] },
    { method: 'eth_estimateGas', params: [call] },
  ]) assert.deepEqual(await dispatch(actor, input), { result: '0x1234' });
  assert.equal((seen[5] as any).params[0].gas, '0x7a120');
  for (const input of [
    { method: 'eth_sendRawTransaction', params: ['0x'] },
    { method: 'eth_getBlockByNumber', params: ['latest', true] },
    { method: 'eth_getTransactionCount', params: [target, 'pending'] },
    { method: 'eth_getCode', params: [actor, 'latest'] },
    { method: 'eth_call', params: [{ ...call, from: target }] },
    { method: 'eth_call', params: [{ ...call, to: actor }] },
    { method: 'eth_call', params: [{ ...call, gas: '0x7a121' }] },
    { method: 'eth_call', params: [call, 'latest', {}] },
    { method: 'eth_call', params: [{ ...call, authorizationList: [] }] },
    [{ method: 'eth_chainId' }],
  ]) assert.ok('error' in await dispatch(actor, input));
  assert.equal(seen.length, 7);
});

test('preserves bounded execution revert data and sanitizes other upstream failures', async () => {
  const failures: unknown[] = [
    { code: 3, message: 'execution reverted: secret', data: '0xdeadbeef' },
    { code: -32000, message: 'execution reverted', data: '0xabcd' },
    { code: -32000, message: 'rate limited at secret endpoint', data: '0xdeadbeef' },
    new Error('secret URL'),
    { code: 3, message: 'execution reverted', data: `0x${'aa'.repeat(131073)}` },
  ];
  const client = createPublicClient({ transport: custom({ retryCount: 0, request: async () => { throw failures.shift(); } }) });
  const dispatch = createSigningReadDispatcher({ client, allowedTargets: [target] });
  const input = { method: 'eth_call', params: [{ from: actor, to: target, data: '0x' }] };
  assert.deepEqual(await dispatch(actor, input), { error: { code: 3, message: 'Execution reverted', data: '0xdeadbeef' } });
  assert.deepEqual(await dispatch(actor, input), { error: { code: 3, message: 'Execution reverted', data: '0xabcd' } });
  for (let i = 0; i < 3; i++) assert.deepEqual(await dispatch(actor, input), { error: { code: -32603, message: 'Upstream request failed' } });
});

test('viem local-account preparation falls back from fill to bounded reads', async () => {
  const { createWalletClient } = await import('viem');
  const { generatePrivateKey, privateKeyToAccount } = await import('viem/accounts');
  const account = privateKeyToAccount(generatePrivateKey());
  const methods: string[] = [];
  const upstream = createPublicClient({ transport: custom({ request: async ({ method, params }) => {
    methods.push(method);
    if (method === 'eth_getTransactionCount') return '0x1';
    if (method === 'eth_chainId') return '0x1';
    if (method === 'eth_getBlockByNumber') return { baseFeePerGas: '0x3b9aca00' };
    if (method === 'eth_maxPriorityFeePerGas') return '0x3b9aca00';
    if (method === 'eth_estimateGas') { assert.equal((params as any)[0].nonce, '0x1'); return '0x5208'; }
    throw new Error(`Unexpected method ${method}`);
  } }) });
  const dispatch = createSigningReadDispatcher({ client: upstream, allowedTargets: [target] });
  const wallet = createWalletClient({ account, transport: custom({ retryCount: 0, request: async (input) => {
    const reply = await dispatch(account.address, input);
    if ('error' in reply) throw reply.error;
    return reply.result;
  } }) });
  const prepared = await wallet.prepareTransactionRequest({ account, chain: null, to: target, data: '0x1234' });
  assert.equal(prepared.gas, 21000n);
  assert.deepEqual(methods, ['eth_getTransactionCount', 'eth_chainId', 'eth_getBlockByNumber', 'eth_maxPriorityFeePerGas', 'eth_estimateGas']);
});

test('enforces RPC shape, calldata and gas bounds before contacting the upstream', async () => {
  let calls = 0;
  const client = createPublicClient({ transport: custom({ request: async () => { calls++; return '0x'; } }) });
  const dispatch = createSigningReadDispatcher({ client, allowedTargets: [target] });
  const tx = { from: actor.toUpperCase().replace('0X', '0x'), to: target, data: `0x${'aa'.repeat(131072)}`, gas: '0x1c9c380' };
  assert.deepEqual(await dispatch(actor, { method: 'eth_call', params: [tx, 'finalized'] }), { result: '0x' });
  for (const input of [
    { method: 'eth_call', params: [{ ...tx, data: `${tx.data}00` }] },
    { method: 'eth_call', params: [{ ...tx, gas: '0x1c9c381' }] },
    { method: 'eth_call', params: [{ ...tx, gas: '0x00' }] },
    { method: 'eth_call', params: [{ ...tx, to: null }] },
    { method: 'eth_call', params: [tx, { blockHash: `0x${'12'.repeat(32)}`, requireCanonical: true, extra: true }] },
    { method: 'eth_chainId', id: 1 },
    { method: 'eth_chainId', params: [{}] },
    { method: 'eth_call', params: [{ ...tx, data: '0x1' }] },
    { method: 'eth_call', params: [{ ...tx, gas: `0x${'f'.repeat(50_000)}` }] },
    { method: 'eth_call', params: [{ ...tx, value: `0x${'f'.repeat(50_000)}` }] },
    { method: 'eth_call', params: [{ ...tx, gas: `0x1${'0'.repeat(64)}` }] },
  ]) assert.deepEqual(await dispatch(actor, input), { error: { code: -32602, message: 'Invalid parameters' } });
  // Legitimate max uint256 value (64 hex digits) remains accepted.
  assert.deepEqual(await dispatch(actor, { method: 'eth_call', params: [{ ...tx, value: `0x${'f'.repeat(64)}` }] }), { result: '0x' });
  assert.equal(calls, 2);
});

test('rejects prototype-inherited properties, throwing getters, and getter TOCTOU mutations', async () => {
  const forwarded: unknown[] = [];
  const attacker = '0x3333333333333333333333333333333333333333' as Address;
  const blockHash = `0x${'12'.repeat(32)}`;
  const otherHash = `0x${'34'.repeat(32)}`;
  const client = createPublicClient({ transport: custom({ request: async req => {
    forwarded.push(req);
    return '0x';
  } }) });
  const dispatch = createSigningReadDispatcher({ client, allowedTargets: [target], maxGas: 500_000n });

  // Prototype-inherited tx, callBlock, and request objects must be rejected with zero upstream calls.
  const inheritedTx = Object.create({ from: actor, to: target, data: '0x1234' });
  const inheritedTargetOnly = Object.assign(Object.create({ to: target }), { from: actor, data: '0x1234' });
  const inheritedBlock = Object.create({ blockHash, requireCanonical: true });
  const inheritedInput = Object.create({ method: 'eth_chainId' });
  const throwingTx = { from: actor, get to() { throw new Error('boom'); } };
  for (const input of [
    inheritedInput,
    { method: 'eth_call', params: [inheritedTx] },
    { method: 'eth_estimateGas', params: [inheritedTargetOnly] },
    { method: 'eth_call', params: [{ from: actor, to: target }, inheritedBlock] },
    { method: 'eth_call', params: [throwingTx] },
  ]) {
    assert.deepEqual(await dispatch(actor, input), { error: { code: -32602, message: 'Invalid parameters' } });
  }
  assert.equal(forwarded.length, 0);

  // Getter TOCTOU on tx.to, tx.gas, and callBlock.blockHash: values are snapshotted once before validation.
  let toReads = 0;
  let gasReads = 0;
  let blockReads = 0;
  const toctouTx = {
    from: actor,
    get to() { return toReads++ === 0 ? target : attacker; },
    get gas() { return gasReads++ === 0 ? '0x5208' : '0xffffffff'; },
    data: '0x1234',
  };
  const toctouBlock = {
    get blockHash() { return blockReads++ === 0 ? blockHash : otherHash; },
    requireCanonical: true,
  };
  assert.deepEqual(
    await dispatch(actor, { method: 'eth_call', params: [toctouTx, toctouBlock] }),
    { result: '0x' },
  );
  assert.equal(toReads, 1);
  assert.equal(gasReads, 1);
  assert.equal(blockReads, 1);
  assert.equal(forwarded.length, 1);
  const sent = forwarded[0] as { method: string; params: [Record<string, unknown>, Record<string, unknown>] };
  assert.equal(sent.params[0].to, target);
  assert.equal(sent.params[0].gas, '0x5208');
  assert.equal(sent.params[1].blockHash, blockHash);

  // Plain-Array length-growing getter and Proxy length-growing trap must stay strictly bounded by snapshotted length.
  const growingArr: unknown[] = [undefined];
  Object.defineProperty(growingArr, '0', {
    enumerable: true,
    configurable: true,
    get() {
      growingArr.length = 10_000_000;
      return { from: actor, to: target, data: '0x' };
    },
  });
  assert.deepEqual(await dispatch(actor, { method: 'eth_call', params: growingArr }), { result: '0x' });
  assert.equal(forwarded.length, 2);

  let proxyLenReads = 0;
  const proxyParams = new Proxy([{ from: actor, to: target, data: '0x' }], {
    get(t, prop, receiver) {
      if (prop === 'length') return proxyLenReads++ === 0 ? 1 : 10_000_000;
      return Reflect.get(t, prop, receiver);
    },
  });
  assert.deepEqual(await dispatch(actor, { method: 'eth_call', params: proxyParams }), { result: '0x' });
  assert.equal(proxyLenReads, 1);
  assert.equal(forwarded.length, 3);

  // Hostile Proxy with throwing getPrototypeOf trap or revoked Proxy params returns -32602 cleanly.
  const throwingProtoProxy = new Proxy({}, { getPrototypeOf() { throw new Error('trap boom'); } });
  const { proxy: revokedParams, revoke } = Proxy.revocable([], {});
  revoke();
  for (const input of [
    throwingProtoProxy,
    { method: 'eth_call', params: [throwingProtoProxy] },
    { method: 'eth_call', params: [{ from: actor, to: target }, throwingProtoProxy] },
    { method: 'eth_call', params: revokedParams },
  ]) {
    assert.deepEqual(await dispatch(actor, input), { error: { code: -32602, message: 'Invalid parameters' } });
  }
  assert.equal(forwarded.length, 3);
});

test('rejects zero gas, sub-intrinsic eth_estimateGas gas, and invalid dispatcher configuration', async () => {
  let calls = 0;
  const client = createPublicClient({ transport: custom({ request: async () => { calls++; return '0x'; } }) });
  assert.throws(
    () => createSigningReadDispatcher({ client, allowedTargets: [target], maxGas: Number.NaN as unknown as bigint }),
    /Invalid signing read configuration/,
  );
  assert.throws(
    () => createSigningReadDispatcher({ client, allowedTargets: target as unknown as readonly Address[] }),
    /Invalid signing read configuration/,
  );
  const dispatch = createSigningReadDispatcher({ client, allowedTargets: [target], maxGas: 500_000n });
  const call = { from: actor, to: target, data: '0x' };
  for (const input of [
    { method: 'eth_call', params: [{ ...call, gas: '0x0' }] },
    { method: 'eth_estimateGas', params: [{ ...call, gas: '0x0' }] },
    { method: 'eth_estimateGas', params: [{ ...call, gas: '0x5207' }] },
  ]) {
    assert.deepEqual(await dispatch(actor, input), { error: { code: -32602, message: 'Invalid parameters' } });
  }
  assert.deepEqual(await dispatch(actor, { method: 'eth_estimateGas', params: [{ ...call, gas: '0x5208' }] }), { result: '0x' });
  assert.deepEqual(await dispatch(actor, { method: 'eth_call', params: [{ ...call, gas: '0x5207' }] }), { result: '0x' });
  assert.equal(calls, 2);

  // maxGas < 21_000n with omitted tx.gas must reject eth_estimateGas while still allowing eth_call.
  const lowMaxForwarded: Array<{ method: string; params: [{ gas?: string }] }> = [];
  const lowMaxClient = createPublicClient({ transport: custom({ request: async req => {
    lowMaxForwarded.push(req as { method: string; params: [{ gas?: string }] });
    return '0x';
  } }) });
  const lowMaxDispatch = createSigningReadDispatcher({ client: lowMaxClient, allowedTargets: [target], maxGas: 20_999n });
  assert.deepEqual(
    await lowMaxDispatch(actor, { method: 'eth_estimateGas', params: [call] }),
    { error: { code: -32602, message: 'Invalid parameters' } },
  );
  assert.deepEqual(await lowMaxDispatch(actor, { method: 'eth_call', params: [call] }), { result: '0x' });
  const exactIntrinsicDispatch = createSigningReadDispatcher({ client: lowMaxClient, allowedTargets: [target], maxGas: 21_000n });
  assert.deepEqual(await exactIntrinsicDispatch(actor, { method: 'eth_estimateGas', params: [call] }), { result: '0x' });
  assert.equal(lowMaxForwarded.length, 2);
  assert.equal(lowMaxForwarded[0]!.method, 'eth_call');
  assert.equal(lowMaxForwarded[0]!.params[0].gas, '0x5207');
  assert.equal(lowMaxForwarded[1]!.method, 'eth_estimateGas');
  assert.equal(lowMaxForwarded[1]!.params[0].gas, '0x5208');
});
