import assert from 'node:assert/strict';
import { test } from 'node:test';
import { AvaServiceClient, AvaServiceError } from '../src/service-client.js';

// Keccak-256 of the fixture's two bytes, ab cd.
const originalHash = '0xdbe576b4818846aa77e82f4ed5fa78f92766b141f282d36703886d196df39322' as const;
const baseRecord: {
  key: string;
  hash: `0x${string}`;
  from: `0x${string}`;
  to: `0x${string}`;
  nonce: string;
  status: 'unknown' | 'pending' | 'confirmed';
  confirmations: number;
  updatedAt: string;
} = {
  key: 'original:key',
  hash: originalHash,
  from: '0x1111111111111111111111111111111111111111',
  to: '0x2222222222222222222222222222222222222222',
  nonce: '0',
  status: 'unknown',
  confirmations: 0,
  updatedAt: '2026-10-25T00:00:00Z',
};

test('submission and explicit recovery accept only the original key and signed bytes', async t => {
  const original = { ...baseRecord };
  let response = original, requests = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    requests++;
    return Response.json(response);
  });
  const service = new AvaServiceClient('http://localhost:3000');
  for (const send of [service.submit.bind(service), service.recoverSubmit.bind(service)]) {
    for (const mismatched of [{ ...original, key: 'other' }, { ...original, hash: `0x${'11'.repeat(32)}` as const }]) {
      response = mismatched;
      await assert.rejects(send(original.key, '0xabcd'), error => error instanceof AvaServiceError
        && error.kind === 'malformed_response' && error.code === 'transaction_identity_mismatch');
    }
    response = original;
    assert.deepEqual(await send(original.key, '0xabcd'), original);
  }
  assert.equal(requests, 6);
});

test('explicit recovery posts original bytes at the existing key with bearer and cancellation context', async t => {
  const signal = new AbortController().signal;
  const transaction = { ...baseRecord };
  let requests = 0;
  t.mock.method(globalThis, 'fetch', async (url: URL, request: RequestInit) => {
    requests++;
    assert.equal(url.pathname, '/v1/transactions/original%3Akey/recover');
    assert.equal(request.method, 'POST');
    assert.equal(request.signal, signal);
    assert.equal((request.headers as Record<string, string>).authorization, 'Bearer synthetic-local-token');
    assert.equal(request.body, JSON.stringify({ serializedTransaction: '0xabcd' }));
    return Response.json(transaction);
  });
  const result = await new AvaServiceClient('http://localhost:3000', 'synthetic-local-token')
    .recoverSubmit('original:key', '0xabcd', { signal });
  assert.deepEqual(result, transaction);
  assert.equal(requests, 1);
});

test('explicit recovery preserves safe HTTP errors and never retries a failed request', async t => {
  let requests = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    requests++;
    return Response.json({ error: 'transaction_conflict', diagnostic: 'SYNTHETIC_PRIVATE_RESPONSE' }, { status: 409 });
  });
  await assert.rejects(new AvaServiceClient('http://localhost:3000', 'SYNTHETIC_PRIVATE_TOKEN')
    .recoverSubmit('original', '0xabcd'), error => {
    assert(error instanceof AvaServiceError);
    assert.equal(error.kind, 'http');
    assert.equal(error.code, 'transaction_conflict');
    assert.equal(error.status, 409);
    assert.doesNotMatch(`${error} ${JSON.stringify(error)}`, /SYNTHETIC_PRIVATE|0xabcd/);
    return true;
  });
  assert.equal(requests, 1);
});

test('pre-cancelled explicit recovery sends no bytes and exposes no private cancellation reason', async t => {
  let requests = 0;
  t.mock.method(globalThis, 'fetch', async () => { requests++; return Response.json({}); });
  const controller = new AbortController(); controller.abort(new Error('SYNTHETIC_PRIVATE_ABORT'));
  await assert.rejects(new AvaServiceClient('http://localhost:3000').recoverSubmit('original', '0xabcd',
    { signal: controller.signal }), error => error instanceof AvaServiceError
      && error.kind === 'cancelled' && error.code === 'request_cancelled'
      && !`${error} ${JSON.stringify(error)}`.includes('SYNTHETIC_PRIVATE'));
  assert.equal(requests, 0);
});

test('submit and recoverSubmit validate TransactionRecord fields and recoverSubmit accepts fee-replaced acceptedHashes', async t => {
  const replacementHash = `0x${'44'.repeat(32)}` as const;
  const service = new AvaServiceClient('http://localhost:3000');
  // Malformed record (missing fields or confirmed with 0 confirmations) fails closed.
  for (const bad of [
    { key: 'original:key', hash: originalHash, status: 'unknown' },
    { ...baseRecord, status: 'confirmed', confirmations: 0, blockNumber: '1', blockHash: replacementHash },
  ]) {
    t.mock.method(globalThis, 'fetch', async () => Response.json(bad));
    await assert.rejects(service.submit('original:key', '0xabcd'), error =>
      error instanceof AvaServiceError && error.kind === 'malformed_response');
    await assert.rejects(service.recoverSubmit('original:key', '0xabcd'), error =>
      error instanceof AvaServiceError && error.kind === 'malformed_response');
    t.mock.restoreAll();
  }

  // recoverSubmit accepts a replacement hash when listed in options.acceptedHashes (snapshotted before await).
  const replaced = { ...baseRecord, hash: replacementHash, status: 'pending' as const };
  const acceptedHashes: `0x${string}`[] = [replacementHash];
  t.mock.method(globalThis, 'fetch', async () => {
    acceptedHashes.length = 0;
    return Response.json(replaced);
  });
  assert.deepEqual(await service.recoverSubmit('original:key', '0xabcd', { acceptedHashes }), replaced);

  // Unknown replacement hashes outside acceptedHashes are still rejected.
  t.mock.method(globalThis, 'fetch', async () => Response.json(replaced));
  await assert.rejects(
    service.recoverSubmit('original:key', '0xabcd', { acceptedHashes: [`0x${'55'.repeat(32)}`] }),
    error => error instanceof AvaServiceError && error.kind === 'malformed_response' && error.code === 'transaction_identity_mismatch',
  );
});
