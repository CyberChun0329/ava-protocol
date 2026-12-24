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

  // Truncated Error(string) (0x08c379a0) and Panic(uint256) (0x4e487b71) without RPC code 3
  for (const raw of ['0x08c379a0', '0x4e487b71'] as const) {
    const decodeErr = new Error('truncated');
    decodeErr.name = 'AbiDecodingDataSizeTooSmallError';
    const reverted = new ContractFunctionRevertedError({ abi: avaAbis.requests, functionName: 'validateCurrentSupport' });
    Object.defineProperty(reverted, 'raw', { value: raw });
    Object.defineProperty(reverted, 'cause', { value: decodeErr });
    const outer = new BaseError('execution failed', { cause: reverted });
    assert.deepEqual(readRejection(outer), { reason: 'contract_reverted' });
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
