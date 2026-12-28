import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createPublicClient, custom, encodeErrorResult, encodeFunctionResult, zeroHash, type Address } from 'viem';
import { AvaSdk, avaAbis, type CoreAddresses } from '../src/index.ts';

const addresses = Object.fromEntries(Object.keys(avaAbis).map((name, i) =>
  [name, `0x${(i + 1).toString(16).padStart(40, '0')}` as Address])) as CoreAddresses;

test('support distinguishes RPC uncertainty from an EVM refusal and recovers without changing the request', async () => {
  let mode: 'fault' | 'refusal' | 'valid' = 'fault';
  const client = createPublicClient({ transport: custom({ request: async ({ method }) => {
    assert.equal(method, 'eth_call');
    if (mode === 'fault') throw { code: -32603, message: 'SYNTHETIC_PRIVATE_PROVIDER_ERROR' };
    if (mode === 'refusal') throw { code: 3, message: 'execution reverted SYNTHETIC_PRIVATE_REASON',
      data: encodeErrorResult({ abi: avaAbis.requests, errorName: 'InvalidState', args: [7n] }) };
    return encodeFunctionResult({ abi: avaAbis.requests, functionName: 'validateCurrentSupport', result: zeroHash });
  } }, { retryCount: 0 }) });
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  await assert.rejects(sdk.support(client, 7n), error => {
    assert(error instanceof Error);
    assert.equal(error.name, 'AvaReadError');
    assert.equal((error as Error & { code: string }).code, 'read_unavailable');
    assert.equal(error.cause, undefined);
    assert(!String(error).includes('SYNTHETIC_PRIVATE'));
    return true;
  });
  mode = 'refusal';
  assert.deepEqual(await sdk.support(client, 7n), { usable: false, reason: 'contract_reverted', errorName: 'InvalidState' });
  mode = 'valid';
  assert.deepEqual(await sdk.support(client, 7n), { usable: true });
});

test('readRejection classifies truncated standard reverts and legacy -32000 execution reverted errors', async () => {
  const { BaseError, ContractFunctionRevertedError } = await import('viem');
  const { readRejection } = await import('../src/index.ts');

  // Truncated Error(string) (0x08c379a0), Panic(uint256) (0x4e487b71), and ABI-known custom-error selectors without RPC code 3
  for (const raw of ['0x08c379a0', '0x4e487b71', '0xdeadbeef', '0xdeadbeef1234'] as const) {
    const decodeErr = new Error('truncated');
    decodeErr.name = 'AbiDecodingDataSizeTooSmallError';
    const reverted = new ContractFunctionRevertedError({ abi: avaAbis.requests, functionName: 'validateCurrentSupport' });
    Object.defineProperty(reverted, 'raw', { value: raw });
    Object.defineProperty(reverted, 'cause', { value: decodeErr });
    const outer = new BaseError('execution failed', { cause: reverted });
    assert.deepEqual(readRejection(outer), { reason: 'contract_reverted' });
  }
  for (const invalidRaw of ['0x', '0x1234', '0x08c379a0zz', '0x08c379a0f'] as const) {
    const decodeErr = new Error('truncated');
    decodeErr.name = 'AbiDecodingDataSizeTooSmallError';
    const reverted = new ContractFunctionRevertedError({ abi: avaAbis.requests, functionName: 'validateCurrentSupport' });
    Object.defineProperty(reverted, 'raw', { value: invalidRaw });
    Object.defineProperty(reverted, 'cause', { value: decodeErr });
    assert.equal(readRejection(new BaseError('execution failed', { cause: reverted })), undefined);
  }

  // Legacy -32000 "execution reverted"
  const legacyRpc = Object.assign(new Error('execution reverted: denied'), { code: -32000 });
  const legacyReverted = new ContractFunctionRevertedError({ abi: avaAbis.requests, functionName: 'validateCurrentSupport' });
  Object.defineProperty(legacyReverted, 'cause', { value: legacyRpc });
  const legacyOuter = new BaseError('call failed', { cause: legacyReverted });
  assert.deepEqual(readRejection(legacyOuter), { reason: 'contract_reverted' });

  // Non-revert -32000 stays unclassified (read_unavailable)
  const nonRevertRpc = Object.assign(new Error('header not found'), { code: -32000 });
  const nonRevertWrap = new ContractFunctionRevertedError({ abi: avaAbis.requests, functionName: 'validateCurrentSupport' });
  Object.defineProperty(nonRevertWrap, 'cause', { value: nonRevertRpc });
  assert.equal(readRejection(new BaseError('call failed', { cause: nonRevertWrap })), undefined);
});

test('non-2xx HTTP and transport/non-revert RPC faults are never classified as contract_reverted', async () => {
  const {
    BaseError, ContractFunctionRevertedError, ExecutionRevertedError,
    HttpRequestError, RpcRequestError, TimeoutError,
  } = await import('viem');
  const {
    AvaExtensions, AvaReadError, ExplainTargetNotFoundError,
    explainRequestOnChain, readRejection, verifyInstallation,
  } = await import('../src/index.ts');

  const revertData = encodeErrorResult({ abi: avaAbis.requests, errorName: 'InvalidState', args: [7n] });
  const unknownRefData = encodeErrorResult({ abi: avaAbis.requests, errorName: 'UnknownReference', args: [7n] });

  // (a) HTTP 502/503 RpcRequestError with decoded revert data (code: 3 and code: -32603) wrapped in ContractFunctionRevertedError.
  for (const status of [502, 503] as const) {
    for (const code of [3, -32603] as const) {
      const rpcErr = new RpcRequestError({
        body: {},
        error: { code, message: 'execution reverted', data: revertData },
        url: 'https://rpc.invalid',
      });
      Object.defineProperty(rpcErr, 'status', { value: status, configurable: true });
      const reverted = new ContractFunctionRevertedError({
        abi: avaAbis.requests,
        data: revertData,
        functionName: 'validateCurrentSupport',
      });
      Object.defineProperty(reverted, 'cause', { value: rpcErr, configurable: true });
      const outer = new BaseError('call failed', { cause: reverted });
      assert.equal(readRejection(outer), undefined, `status=${status} code=${code} must not classify as contract_reverted`);
      assert.equal(readRejection(rpcErr), undefined, `direct RpcRequestError status=${status} code=${code}`);
    }
  }

  // (b) ExecutionRevertedError wrapping HttpRequestError, TimeoutError, or non-2xx RpcRequestError.
  const non2xxRpc = new RpcRequestError({
    body: {},
    error: { code: 3, message: 'execution reverted', data: revertData },
    url: 'https://rpc.invalid',
  });
  Object.defineProperty(non2xxRpc, 'status', { value: 502, configurable: true });
  for (const cause of [
    new HttpRequestError({ url: 'https://rpc.invalid', status: 502 }),
    new TimeoutError({ url: 'https://rpc.invalid', body: {} }),
    non2xxRpc,
  ]) {
    const execRev = new ExecutionRevertedError({ cause });
    assert.equal(readRejection(execRev), undefined, `ExecutionRevertedError(${cause.name}) must not be contract_reverted`);
    const wrapped = new ContractFunctionRevertedError({
      abi: avaAbis.requests,
      functionName: 'validateCurrentSupport',
    });
    Object.defineProperty(wrapped, 'cause', { value: execRev, configurable: true });
    assert.equal(readRejection(new BaseError('call failed', { cause: wrapped })), undefined);
  }

  // End-to-end through sdk.support(), verifyInstallation(), and explainRequestOnChain():
  const makeNon2xxFault = (code: 3 | -32603, status: 502 | 503, data: `0x${string}`) => {
    const rpcErr = new RpcRequestError({
      body: {},
      error: { code, message: 'execution reverted', data },
      url: 'https://rpc.invalid',
    });
    Object.defineProperty(rpcErr, 'status', { value: status, configurable: true });
    const reverted = new ContractFunctionRevertedError({
      abi: avaAbis.requests,
      data,
      functionName: 'getRequest',
    });
    Object.defineProperty(reverted, 'cause', { value: rpcErr, configurable: true });
    return new BaseError('proxy bad gateway', { cause: reverted });
  };

  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const extensions = new AvaExtensions(sdk, {});
  const blockHash = `0x${'ab'.repeat(32)}` as const;

  for (const [status, code] of [[502, 3], [503, -32603]] as const) {
    const faultClient = createPublicClient({
      cacheTime: 0,
      transport: custom({
        request: async ({ method }) => {
          if (method === 'eth_chainId') return '0x7a69';
          if (method === 'eth_getCode') return '0x6000';
          if (method === 'eth_getBlockByNumber' || method === 'eth_getBlockByHash') {
            return { number: '0x2a', hash: blockHash, parentHash: zeroHash, timestamp: '0x1', transactions: [] };
          }
          throw makeNon2xxFault(code, status, unknownRefData);
        },
      }, { retryCount: 0 }),
    });

    await assert.rejects(
      sdk.support(faultClient, 7n),
      error => error instanceof AvaReadError && error.code === 'read_unavailable',
      `sdk.support status=${status} code=${code}`,
    );

    const readiness = await verifyInstallation(extensions, faultClient, {
      appId: `0x${'a1'.repeat(32)}`,
      workflowKey: `0x${'b2'.repeat(32)}`,
      activePackageId: 1n,
    }, { blockHash, requireCanonical: true });
    assert.equal(readiness.ready, false);
    const appFinding = readiness.findings.find(f => f.check === 'application');
    assert.ok(appFinding, 'application finding expected');
    assert.equal(appFinding.status, 'unavailable', `verifyInstallation status=${status} code=${code}`);
    assert.equal(appFinding.detail, 'read_unavailable');

    await assert.rejects(
      explainRequestOnChain(faultClient, sdk, 7n),
      error => !(error instanceof ExplainTargetNotFoundError),
      `explainRequestOnChain status=${status} code=${code}`,
    );
  }
});
