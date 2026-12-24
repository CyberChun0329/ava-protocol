import assert from 'node:assert/strict';
import test from 'node:test';
import { createServer } from 'node:http';
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import { zeroHash } from 'viem';
import { AvaServiceClient, AvaServiceError } from '../src/index.ts';
import type { JsonWire, QueryHealth, QueryEvent, TransactionRecord, ServicePage,
  GovernedObjectWire, RecognitionWire, RequestWire, CorrectionCaseWire } from '../src/index.ts';

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
type Assert<T extends true> = T;
type HealthResult = Assert<Equal<Awaited<ReturnType<AvaServiceClient['health']>>, QueryHealth>>;
type SyncResult = Assert<Equal<Awaited<ReturnType<AvaServiceClient['sync']>>, QueryHealth>>;
type EventsResult = Assert<Equal<Awaited<ReturnType<AvaServiceClient['events']>>, ServicePage<QueryEvent>>>;
type ObjectsResult = Assert<Equal<Awaited<ReturnType<AvaServiceClient['objects']>>, ServicePage<GovernedObjectWire>>>;
type RecognitionsResult = Assert<Equal<Awaited<ReturnType<AvaServiceClient['recognitions']>>, ServicePage<RecognitionWire>>>;
type RequestsResult = Assert<Equal<Awaited<ReturnType<AvaServiceClient['requests']>>, ServicePage<RequestWire>>>;
type CorrectionsResult = Assert<Equal<Awaited<ReturnType<AvaServiceClient['corrections']>>, ServicePage<CorrectionCaseWire>>>;
type SubmitResult = Assert<Equal<Awaited<ReturnType<AvaServiceClient['submit']>>, TransactionRecord>>;
type TransactionResult = Assert<Equal<Awaited<ReturnType<AvaServiceClient['transaction']>>, TransactionRecord>>;
type RawResult = Assert<Equal<Awaited<ReturnType<AvaServiceClient['call']>>, unknown>>;
type RequestId = Assert<Equal<RequestWire['record']['id'], `${bigint}`>>;
type CorrectionOrigins = Assert<Equal<NonNullable<CorrectionCaseWire['originRecord']>['family'], 'source' | 'request' | 'procedure'>>;

test('service redirects never forward credentials or calls and a direct healthy request still works', async () => {
  let redirect = true, forwarded = 0;
  const server = createServer((request, response) => {
    if (request.url === '/forwarded') forwarded++;
    if (redirect && request.url !== '/forwarded') {
      response.writeHead(307, { location: '/forwarded' }); response.end();
    } else {
      response.setHeader('content-type', 'application/json');
      response.end(JSON.stringify({ status: 'synced', confirmations: 1 }));
    }
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  const client = new AvaServiceClient(`http://127.0.0.1:${(server.address() as AddressInfo).port}`, 'private-credential');
  try {
    await assert.rejects(client.health(), error => error instanceof AvaServiceError
      && error.kind === 'transport' && !JSON.stringify(error).includes('private-credential'));
    assert.equal(forwarded, 0);
    redirect = false;
    assert.deepEqual(await client.health(), { status: 'synced', confirmations: 1 });
  } finally { await new Promise<void>(resolve => server.close(() => resolve())); }
});

// Compile-time contract checks: JSON wire integers differ from native contract reads.
const wireExample: JsonWire<{ id: bigint; nested: readonly [bigint, { amount: bigint | null }] }> = {
  id: '9007199254740993', nested: ['2', { amount: null }],
};
// @ts-expect-error Wire integers are strings, never native bigint.
const nativeWireId: JsonWire<bigint> = 1n;
// @ts-expect-error Query status does not promise a transaction outcome.
const transactionAsHealth: QueryHealth['status'] = 'confirmed';
// @ts-expect-error Confirmed and reverted remain distinct transaction statuses.
const unknownTransactionStatus: TransactionRecord['status'] = 'succeeded';
// @ts-expect-error A list of objects contains the raw governed object, not recognition state.
type ObjectState = GovernedObjectWire['state'];

test('successful pages retain their own snapshot and raw JSON wire records', async t => {
  const client = new AvaServiceClient('http://localhost:3000');
  t.mock.method(globalThis, 'fetch', async () => Response.json({
    asOf: { status: 'not_synced', confirmations: 2 }, items: [],
  }));
  assert.deepEqual(await client.objects('0x01'), {
    asOf: { status: 'not_synced', confirmations: 2 }, items: [],
  });
  t.mock.restoreAll();

  t.mock.method(globalThis, 'fetch', async (url: URL) => {
    assert.equal(url.pathname, '/v1/events');
    assert.equal(url.searchParams.get('after'), 'opaque+cursor/=');
    return Response.json({ asOf: { status: 'synced', confirmations: 2, indexedBlock: '12',
      indexedBlockHash: `0x${'12'.repeat(32)}` }, items: [{ source: 'custom', address: `0x${'ab'.repeat(20)}`, event: 'ApplicationEvent',
      args: { value: '9007199254740993', custom: { enabled: true } }, blockNumber: '12',
      blockHash: `0x${'12'.repeat(32)}`, parentHash: `0x${'11'.repeat(32)}`, transactionHash: `0x${'33'.repeat(32)}`, logIndex: 3 }], nextCursor: 'next' });
  });
  const page = await client.events('after=opaque%2Bcursor%2F%3D');
  assert.equal(page.asOf.indexedBlock, '12');
  assert.equal(page.items[0]?.args.value, '9007199254740993');
  assert.deepEqual(page.items[0]?.args.custom, { enabled: true });
  assert.equal(page.nextCursor, 'next');
});

test('app history endpoints preserve their filters, opaque cursors and request signal', async t => {
  const client = new AvaServiceClient('http://localhost:3000');
  const after = 'opaque&cursor?+';
  const signal = new AbortController().signal;
  const page = { asOf: { status: 'synced', confirmations: 2, indexedBlock: '42', indexedBlockHash: zeroHash },
    items: [], nextCursor: 'next' };
  const fetch = t.mock.method(globalThis, 'fetch', async () => Response.json(page));
  for (const kind of ['objects', 'recognitions', 'requests', 'corrections'] as const) {
    assert.deepEqual(await client[kind](zeroHash, { limit: 1, after, signal }), page, kind);
    const [target, request] = fetch.mock.calls.at(-1)!.arguments;
    const url = new URL(String(target));
    assert.equal(url.pathname, `/v1/${kind}`, kind);
    assert.deepEqual(Object.fromEntries(url.searchParams), { appId: zeroHash, limit: '1', after }, kind);
    assert.equal(request?.method, 'GET', kind);
    assert.equal(request?.signal, signal, kind);

    await client[kind](zeroHash);
    const [withoutPagination, defaultRequest] = fetch.mock.calls.at(-1)!.arguments;
    const defaultUrl = new URL(String(withoutPagination));
    assert.equal(defaultUrl.pathname, `/v1/${kind}`, kind);
    assert.deepEqual(Object.fromEntries(defaultUrl.searchParams), { appId: zeroHash }, kind);
    assert.equal(defaultRequest?.method, 'GET', kind);
  }
});

test('HTTP failures retain the service code and status without exposing request secrets', async t => {
  const cases = [
    [403, 'local_host_required'],
    [401, 'bearer_token_required'],
    [400, 'invalid_request'],
    [400, 'invalid_cursor'],
    [400, 'invalid_transaction'],
    [409, 'transaction_conflict'],
    [404, 'transaction_not_found'],
    [503, 'chain_or_query_unavailable'],
  ] as const;
  for (const [status, code] of cases) {
    t.mock.method(globalThis, 'fetch', async () => Response.json({ error: code }, { status }));
    const client = new AvaServiceClient('http://localhost:3000', 'private-test-token');
    await assert.rejects(client.submit('operation', '0xabcd'), error => {
      assert.ok(error instanceof AvaServiceError);
      assert.equal(error.kind, 'http');
      assert.equal(error.status, status);
      assert.equal(error.code, code);
      assert.match(error.message, new RegExp(String(status)));
      assert.doesNotMatch(JSON.stringify(error), /private-test-token|0xabcd/);
      return true;
    });
    t.mock.restoreAll();
  }
});

test('unrecognized HTTP error bodies are discarded and a later known service rejection remains actionable', async t => {
  const client = new AvaServiceClient('http://localhost:3000', 'private-test-token');
  for (const error of ['Bearer private-test-token; transaction 0xabcdef', 'private_provider_credential']) {
    t.mock.method(globalThis, 'fetch', async () => Response.json({ error }, { status: 503 }));
    await assert.rejects(client.submit('operation', '0xabcdef'), failure => {
      assert(failure instanceof AvaServiceError);
      assert.equal(failure.code, 'http_error');
      assert.equal(failure.status, 503);
      assert.doesNotMatch(`${failure.message} ${JSON.stringify(failure)}`, /private|abcdef|Bearer/);
      return true;
    });
  }
  t.mock.method(globalThis, 'fetch', async () => Response.json({ error: 'work_queue_full' }, { status: 429 }));
  await assert.rejects(client.submit('operation', '0xabcdef'), failure =>
    failure instanceof AvaServiceError && failure.code === 'work_queue_full' && failure.status === 429);
});

test('network failures expose a structured transport error without retaining the provider cause', async t => {
  t.mock.method(globalThis, 'fetch', async () => {
    throw new Error('connection refused at http://private-provider/?token=credential');
  });
  await assert.rejects(new AvaServiceClient('http://localhost:3000').sync(), error => {
    assert.ok(error instanceof AvaServiceError);
    assert.equal(error.kind, 'transport');
    assert.equal(error.code, 'transport_error');
    assert.equal(error.status, undefined);
    assert.equal(error.cause, undefined);
    assert.doesNotMatch(`${error.message} ${JSON.stringify(error)}`, /private-provider|credential|refused/);
    return true;
  });
});

test('non-JSON replies distinguish HTTP failure from malformed success', async t => {
  for (const [status, kind, code] of [
    [502, 'http', 'http_error'],
    [200, 'malformed_response', 'malformed_response'],
  ] as const) {
    t.mock.method(globalThis, 'fetch', async () => new Response('<html>upstream unavailable</html>', { status }));
    await assert.rejects(new AvaServiceClient('http://localhost:3000').health(), error => {
      assert.ok(error instanceof AvaServiceError);
      assert.equal(error.kind, kind);
      assert.equal(error.status, status);
      assert.equal(error.code, code);
      assert.doesNotMatch(error.message, /<html>|upstream/);
      return true;
    });
    t.mock.restoreAll();
  }
});

test('body transport failure keeps the known status without being labelled malformed JSON', async t => {
  t.mock.method(globalThis, 'fetch', async () => new Response(new ReadableStream({
    start(controller) { controller.error(new Error('SECRET-body-network-failure')); },
  }), { status: 200 }));
  await assert.rejects(new AvaServiceClient('http://localhost:3000').health(), error => {
    assert(error instanceof AvaServiceError);
    assert.equal(error.kind, 'transport');
    assert.equal(error.status, 200);
    assert.equal(error.code, 'transport_error');
    assert.equal(error.cause, undefined);
    assert.equal(JSON.stringify(error).includes('SECRET'), false);
    return true;
  });
});

test('a pre-aborted request is cancelled without sending or exposing its reason', async t => {
  let sent = false;
  t.mock.method(globalThis, 'fetch', async () => { sent = true; return Response.json({}); });
  const controller = new AbortController();
  controller.abort(new Error('SYNTHETIC_PRIVATE_ABORT_REASON'));
  await assert.rejects(new AvaServiceClient('http://localhost:3000').health({ signal: controller.signal }), error => {
    assert(error instanceof AvaServiceError);
    assert.equal(error.kind, 'cancelled');
    assert.equal(error.code, 'request_cancelled');
    assert.equal(error.cause, undefined);
    assert(!JSON.stringify(error).includes('SYNTHETIC_PRIVATE'));
    return true;
  });
  assert.equal(sent, false);
});

test('cancellation interrupts response body reading, retains known status and permits a later query', async t => {
  const controller = new AbortController();
  let started!: () => void;
  const reading = new Promise<void>(resolve => { started = resolve; });
  t.mock.method(globalThis, 'fetch', async (_url: unknown, options: RequestInit) => new Response(new ReadableStream({
    start(stream) {
      options.signal!.addEventListener('abort', () => stream.error(options.signal!.reason), { once: true });
      started();
    },
  }), { status: 200 }));
  const service = new AvaServiceClient('http://localhost:3000');
  const pending = service.health({ signal: controller.signal });
  await reading;
  controller.abort(new Error('SYNTHETIC_PRIVATE_BODY_REASON'));
  await assert.rejects(pending, error => error instanceof AvaServiceError && error.kind === 'cancelled'
    && error.code === 'request_cancelled' && error.status === 200 && error.cause === undefined);
  t.mock.method(globalThis, 'fetch', async () => Response.json({ status: 'synced', confirmations: 1 }));
  assert.equal((await service.health()).status, 'synced');
});

test('raw requests, transaction commands, health, sync and raw events forward the signal outside the URL', async t => {
  const controller = new AbortController(), options = { signal: controller.signal };
  t.mock.method(globalThis, 'fetch', async (url: URL, request: RequestInit) => {
    assert.equal(request.signal, controller.signal);
    assert.equal(url.searchParams.has('signal'), false);
    const tx = {
      key: 'operation',
      hash: '0xbc36789e7a1e281436464229828f817d6612f7b477d66591ff96a9e064bcc98a',
      from: '0x1111111111111111111111111111111111111111',
      to: '0x2222222222222222222222222222222222222222',
      nonce: '0',
      status: 'pending',
      confirmations: 0,
      updatedAt: '2026-10-25T00:00:00Z',
    };
    if (url.pathname === '/v1/transactions' || url.pathname === '/v1/transactions/operation') return Response.json(tx);
    if (url.pathname === '/v1/events') return Response.json({ asOf: { status: 'not_synced', confirmations: 2 }, items: [] });
    return Response.json({});
  });
  const service = new AvaServiceClient('http://localhost:3000');
  await service.call('/health', undefined, options);
  await service.submit('operation', '0x00', options);
  await service.transaction('operation', options);
  await service.sync(options);
  await service.health(options);
  await service.events('', options);
});

test('a caller deadline is distinguishable without exposing its arbitrary timeout message', async () => {
  const controller = new AbortController();
  controller.abort(new DOMException('SYNTHETIC_PRIVATE_TIMEOUT', 'TimeoutError'));
  await assert.rejects(new AvaServiceClient('http://localhost:3000').health({ signal: controller.signal }), error =>
    error instanceof AvaServiceError && error.kind === 'cancelled' && error.code === 'request_timeout'
      && !String(error).includes('SYNTHETIC_PRIVATE'));
});

test('typed cross-event scalar pages reject wrong asset and source rows then allow the next legal page', async t => {
  const source = 'ResearchRegistry', address = `0x${'11'.repeat(20)}` as const, blockHash = `0x${'22'.repeat(32)}` as const;
  const query = { source, expectedSourceAddress: address, arg: { name: 'assetId', value: '1' }, limit: 2,
    at: { blockNumber: '3', blockHash } };
  const rows = [
    { source, address, event: 'Created', args: { assetId: '1' }, blockNumber: '2', blockHash,
      parentHash: blockHash, transactionHash: blockHash, logIndex: 1 },
    { source, address, event: 'Updated', args: { assetId: '1' }, blockNumber: '2', blockHash,
      parentHash: blockHash, transactionHash: blockHash, logIndex: 2 },
  ];
  const page = { asOf: { status: 'synced', confirmations: 1, indexedBlock: '3', indexedBlockHash: blockHash }, items: rows };
  let result: unknown = page;
  t.mock.method(globalThis, 'fetch', async (url: URL) => {
    assert.equal(url.searchParams.has('event'), false);
    assert.equal(url.searchParams.get('argName'), 'assetId');
    assert.equal(url.searchParams.get('argValue'), '1');
    return Response.json(result);
  });
  const client = new AvaServiceClient('http://localhost:3000');
  assert.deepEqual((await client.events(query)).items.map(item => item.event), ['Created', 'Updated']);
  for (const changed of [{ ...rows[0], args: { assetId: '2' } }, { ...rows[0], source: 'OtherRegistry' },
    { ...rows[0], address: `0x${'33'.repeat(20)}` }]) {
    result = { ...page, items: [changed] };
    await assert.rejects(client.events(query), error => error instanceof AvaServiceError && error.kind === 'malformed_response');
  }
  result = page;
  assert.equal((await client.events(query)).items.length, 2);
});

test('AvaServiceClient applies per-request deadlines and retries GET on 503 only when explicitly enabled', async t => {
  const service = new AvaServiceClient('http://localhost:3000');
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    calls++;
    if (calls < 3) return Response.json({ error: 'chain_or_query_unavailable' }, { status: 503 });
    return Response.json({ status: 'synced', confirmations: 1 });
  });
  const ok = await service.health({ maxRetries: 2, retryBaseDelayMs: 5 });
  assert.equal(ok.status, 'synced');
  assert.equal(calls, 3);

  // Retries apply to GET requests. This POST fails after one attempt.
  let postCalls = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    postCalls++;
    return Response.json({ error: 'chain_or_query_unavailable' }, { status: 503 });
  });
  await assert.rejects(
    () => service.sync({ maxRetries: 3, retryBaseDelayMs: 5 }),
    (err: unknown) => err instanceof AvaServiceError && err.status === 503,
  );
  assert.equal(postCalls, 1);

  // Per-request timeoutMs aborts hanging requests with request_timeout.
  t.mock.method(globalThis, 'fetch', async (_url: URL, init?: RequestInit) =>
    new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true });
    }),
  );
  await assert.rejects(
    () => service.health({ timeoutMs: 20 }),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'cancelled' && err.code === 'request_timeout',
  );

  // Retry a 503 from a proxy even when its response body is not JSON.
  let htmlCalls = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    htmlCalls++;
    if (htmlCalls === 1) return new Response('<html>503 Service Unavailable</html>', { status: 503 });
    return Response.json({ status: 'synced', confirmations: 1 });
  });
  assert.equal((await service.health({ maxRetries: 1, retryBaseDelayMs: 5 })).status, 'synced');
  assert.equal(htmlCalls, 2);

  // Reject dot segments in batch IDs before forming a URL, and reject unknown response enum values.
  await assert.rejects(() => service.offchainBatch('..'), TypeError);
  await assert.rejects(() => service.releaseOffchainBatch('.'), TypeError);
  const digest = `0x${'ab'.repeat(32)}` as const;
  t.mock.method(globalThis, 'fetch', async () => Response.json({
    digest, substrate: 'bogus-tier', appId: digest, workflowKey: digest,
  }));
  await assert.rejects(
    () => service.offchainReceipt(digest),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response',
  );
});

test('AvaServiceClient enforces origin/scheme/credential safety and validates prepareOffchainBatch wire replies', async t => {
  assert.throws(() => new AvaServiceClient('http://user:pass@localhost:3000'), /credentials/i);
  assert.throws(() => new AvaServiceClient('file:///etc/passwd'), /HTTP or HTTPS/i);
  assert.throws(() => new AvaServiceClient('http://remote.example:8787'), /HTTPS/i);
  assert.doesNotThrow(() => new AvaServiceClient('https://remote.example:8787'));
  assert.doesNotThrow(() => new AvaServiceClient('http://remote.example:8787', undefined, { allowInsecureHttp: true }));
  assert.doesNotThrow(() => new AvaServiceClient('http://[::1]:8787'));

  let fetched = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    fetched++;
    return Response.json({});
  });
  const client = new AvaServiceClient('http://localhost:3000', 'secret-token');
  for (const badPath of ['//evil.example/v1/health', 'https://evil.example/v1/health', 'http://127.0.0.1:9999/health']) {
    await assert.rejects(() => client.call(badPath), TypeError);
  }
  assert.equal(fetched, 0, 'cross-origin or protocol-relative paths must never invoke fetch');

  const h = `0x${'ab'.repeat(32)}` as const;
  t.mock.method(globalThis, 'fetch', async () => Response.json({
    batchId: 'batch-1',
    appId: h,
    workflowKey: h,
    packageId: '1',
    merkleRoot: h,
    leafCount: 2,
    windowStart: '10',
    windowEnd: '20',
    digests: [h], // length mismatch with leafCount=2
    call: { to: `0x${'11'.repeat(20)}`, data: '0x1234' },
  }));
  await assert.rejects(
    () => client.prepareOffchainBatch({ appId: h, workflowKey: h, packageId: 1n, roleKey: h, authorityId: h }),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response',
  );
  // Reject the wrong application scope or an inverted block range.
  const otherHash = `0x${'cd'.repeat(32)}` as const;
  t.mock.method(globalThis, 'fetch', async () => Response.json({
    batchId: 'batch-2',
    appId: otherHash,
    workflowKey: h,
    packageId: '1',
    merkleRoot: h,
    leafCount: 1,
    windowStart: '20',
    windowEnd: '10',
    digests: [h],
    call: { to: `0x${'11'.repeat(20)}`, data: '0x1234' },
  }));
  await assert.rejects(
    () => client.prepareOffchainBatch({ appId: h, workflowKey: h, packageId: 1n, roleKey: h, authorityId: h }),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response',
  );
  // Valid response succeeds for both string and bigint packageId inputs.
  t.mock.method(globalThis, 'fetch', async () => Response.json({
    batchId: 'batch-ok',
    appId: h,
    workflowKey: h,
    packageId: '1',
    merkleRoot: h,
    leafCount: 1,
    windowStart: '10',
    windowEnd: '20',
    digests: [h],
    call: { to: `0x${'11'.repeat(20)}`, data: '0x1234' },
  }));
  const okFromString = await client.prepareOffchainBatch({ appId: h, workflowKey: h, packageId: '1', roleKey: h, authorityId: h });
  assert.equal(okFromString.batchId, 'batch-ok');
  assert.equal(okFromString.packageId, '1');
  // Malformed URL must not retain embedded credentials on error.
  assert.throws(
    () => new AvaServiceClient('http://user:SUPER_SECRET_PASS@[invalid'),
    (err: unknown) => err instanceof TypeError && !JSON.stringify(err).includes('SUPER_SECRET_PASS'),
  );
});

test('delegation queries reject conflicting filters and malformed replies while preserving mandate_not_found', async t => {
  const client = new AvaServiceClient('http://localhost:3000');
  const appId = `0x${'ab'.repeat(32)}` as const;
  const delegate = `0x${'22'.repeat(20)}` as const;
  const blockHash = `0x${'cd'.repeat(32)}` as const;
  const txHash = `0x${'ef'.repeat(32)}` as const;
  const delegationAddr = `0x${'33'.repeat(20)}` as const;

  await assert.rejects(() => client.delegationMandate(0n), TypeError);
  await assert.rejects(() => client.delegationMandate('abc'), TypeError);
  await assert.rejects(() => client.delegationExecutions({ mandateId: 0n }), TypeError);
  await assert.rejects(() => client.delegationExecutions({ delegate: '0x1234' as `0x${string}` }), TypeError);
  await assert.rejects(() => client.delegationExecutions({ appId: '0x1234' as `0x${string}` }), TypeError);
  // The client and server both require at most one of mandateId and delegate.
  await assert.rejects(
    () => client.delegationExecutions({ mandateId: 1n, delegate } as unknown as Parameters<AvaServiceClient['delegationExecutions']>[0]),
    TypeError,
  );

  t.mock.method(globalThis, 'fetch', async () => Response.json({ error: 'mandate_not_found' }, { status: 404 }));
  await assert.rejects(
    () => client.delegationMandate(99n),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'http' && err.status === 404 && err.code === 'mandate_not_found',
  );

  // A mismatched mandate ID or malformed asOf yields malformed_response.
  t.mock.method(globalThis, 'fetch', async () => Response.json({
    asOf: { status: 'synced', confirmations: 1 },
    mandate: { id: '2' },
    active: true,
    currentPrincipalEpoch: '0',
    events: [],
  }));
  await assert.rejects(
    () => client.delegationMandate(1n),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response',
  );

  t.mock.method(globalThis, 'fetch', async () => Response.json({
    asOf: { status: 'bogus', confirmations: 1 },
    mandate: { id: '1' },
    active: true,
    currentPrincipalEpoch: '0',
    events: [],
  }));
  await assert.rejects(
    () => client.delegationMandate(1n),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response',
  );

  // Return malformed_response for an execution with the wrong event name or delegate.
  t.mock.method(globalThis, 'fetch', async () => Response.json({
    asOf: { status: 'synced', confirmations: 1, indexedBlock: '10', indexedBlockHash: blockHash },
    items: [{
      source: 'delegation',
      address: delegationAddr,
      event: 'MandateGranted',
      args: { appId, mandateId: '1', delegate },
      blockNumber: '10',
      blockHash,
      parentHash: zeroHash,
      transactionHash: txHash,
      logIndex: 0,
    }],
  }));
  await assert.rejects(
    () => client.delegationExecutions({ appId, mandateId: 1n }),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response',
  );

  // Valid delegationMandate + separate mandateId and delegate delegationExecutions queries preserve exact query params & validate items.
  const execItem = {
    source: 'delegation',
    address: delegationAddr,
    event: 'DelegatedActionExecuted',
    args: { appId, mandateId: '1', delegate },
    blockNumber: '10',
    blockHash,
    parentHash: zeroHash,
    transactionHash: txHash,
    logIndex: 0,
  };
  const fetchMock = t.mock.method(globalThis, 'fetch', async (url: URL) => {
    if (url.pathname === '/v1/delegation/mandates/1') {
      return Response.json({
        asOf: { status: 'synced', confirmations: 1, indexedBlock: '10', indexedBlockHash: blockHash },
        mandate: { id: '1', appId, delegate },
        active: true,
        currentPrincipalEpoch: '0',
        events: [execItem],
      });
    }
    assert.equal(url.pathname, '/v1/delegation/executions');
    return Response.json({
      asOf: { status: 'synced', confirmations: 1, indexedBlock: '10', indexedBlockHash: blockHash },
      items: [execItem],
    });
  });
  const m = await client.delegationMandate(1n);
  assert.equal(m.mandate.id, '1');
  assert.equal(m.active, true);
  assert.equal(m.events.length, 1);

  const byMandate = await client.delegationExecutions({ appId, mandateId: 1n, limit: 10 });
  assert.equal(byMandate.items.length, 1);
  assert.deepEqual(
    Object.fromEntries(new URL(String(fetchMock.mock.calls[1]!.arguments[0])).searchParams),
    { appId, mandateId: '1', limit: '10' },
  );

  const byDelegate = await client.delegationExecutions({ appId, delegate, limit: 10 });
  assert.equal(byDelegate.items.length, 1);
  assert.deepEqual(
    Object.fromEntries(new URL(String(fetchMock.mock.calls[2]!.arguments[0])).searchParams),
    { appId, delegate, limit: '10' },
  );
  assert.equal(fetchMock.mock.calls.length, 3);
});

test('observeTransaction supports dual-in-flight acceptedHashes and rejects invalid or unrelated hashes', async t => {
  const client = new AvaServiceClient('http://localhost:3000');
  const tx1 = `0x${'11'.repeat(32)}` as const;
  const tx2 = `0x${'22'.repeat(32)}` as const;
  const tx3 = `0x${'33'.repeat(32)}` as const;
  const blockHash = `0x${'aa'.repeat(32)}` as const;
  const from = `0x${'44'.repeat(20)}` as const;
  const to = `0x${'55'.repeat(20)}` as const;

  let fetchCalls = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    fetchCalls += 1;
    if (fetchCalls === 1) {
      return Response.json({
        key: 'op-replace',
        hash: tx2,
        from,
        to,
        nonce: '7',
        status: 'pending',
        confirmations: 0,
        updatedAt: '2026-01-01T00:00:00.000Z',
      });
    }
    // The original transaction was mined first and now appears under the same relay key.
    return Response.json({
      key: 'op-replace',
      hash: tx1,
      from,
      to,
      nonce: '7',
      status: 'confirmed',
      blockNumber: '12',
      blockHash,
      confirmations: 1,
      updatedAt: '2026-01-01T00:00:01.000Z',
    });
  });

  const observed = await client.observeTransaction(
    { key: 'op-replace', hash: tx2 },
    { acceptedHashes: [tx1, tx2], pollIntervalMs: 5, timeoutMs: 2_000 },
  );
  assert.equal(observed.status, 'confirmed');
  assert.equal(observed.hash, tx1);
  assert.equal(fetchCalls, 2);

  // Without acceptedHashes, observing tx2 when service returns promoted tx1 still rejects identity mismatch.
  t.mock.method(globalThis, 'fetch', async () => Response.json({
    key: 'op-replace',
    hash: tx1,
    from,
    to,
    nonce: '7',
    status: 'confirmed',
    blockNumber: '12',
    blockHash,
    confirmations: 1,
    updatedAt: '2026-01-01T00:00:01.000Z',
  }));
  await assert.rejects(
    () => client.observeTransaction({ key: 'op-replace', hash: tx2 }, { pollIntervalMs: 5, timeoutMs: 500 }),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response' && err.code === 'transaction_identity_mismatch',
  );

  // An unrelated hash tx3 is rejected even when acceptedHashes: [tx1, tx2] is supplied.
  t.mock.method(globalThis, 'fetch', async () => Response.json({
    key: 'op-replace',
    hash: tx3,
    from,
    to,
    nonce: '7',
    status: 'confirmed',
    blockNumber: '12',
    blockHash,
    confirmations: 1,
    updatedAt: '2026-01-01T00:00:01.000Z',
  }));
  await assert.rejects(
    () => client.observeTransaction({ key: 'op-replace', hash: tx2 }, { acceptedHashes: [tx1, tx2], pollIntervalMs: 5, timeoutMs: 500 }),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response' && err.code === 'transaction_identity_mismatch',
  );

  // Invalid hex in acceptedHashes throws TypeError upfront before issuing any fetch.
  let badCalls = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    badCalls += 1;
    return Response.json({});
  });
  await assert.rejects(
    () => client.observeTransaction({ key: 'op-replace', hash: tx2 }, { acceptedHashes: [tx1, '0x1234'] }),
    TypeError,
  );
  await assert.rejects(
    () => client.observeTransaction(
      { key: 'op-replace', hash: tx2 },
      { acceptedHashes: 'not-an-array' as unknown as readonly `0x${string}`[] },
    ),
    TypeError,
  );
  assert.equal(badCalls, 0);
});

test('oversized service responses cancel the stream and fail with malformed_response without retrying GET', async t => {
  const client = new AvaServiceClient('http://localhost:3000');
  const maxBytes = 8 * 1024 * 1024;

  // Content-Length pre-check rejects immediately without retries.
  let clCalls = 0;
  let clCancelled = false;
  t.mock.method(globalThis, 'fetch', async () => {
    clCalls += 1;
    return new Response(new ReadableStream({
      pull(controller) { controller.enqueue(new Uint8Array(1024)); },
      cancel() { clCancelled = true; },
    }), { status: 200, headers: { 'content-length': String(maxBytes + 1) } });
  });
  await assert.rejects(
    () => client.health({ maxRetries: 3, retryBaseDelayMs: 1 }),
    (err: unknown) => err instanceof AvaServiceError
      && err.kind === 'malformed_response'
      && err.code === 'malformed_response'
      && err.status === 200,
  );
  assert.equal(clCalls, 1);
  assert.equal(clCancelled, true);
  t.mock.restoreAll();

  // Streamed response without Content-Length exceeding 8 MiB cancels and bypasses GET retries.
  let streamCalls = 0;
  let streamCancelled = false;
  const chunk = new Uint8Array(1024 * 1024);
  t.mock.method(globalThis, 'fetch', async () => {
    streamCalls += 1;
    let count = 0;
    return new Response(new ReadableStream({
      pull(controller) {
        count += 1;
        controller.enqueue(chunk);
        if (count > 10) controller.close();
      },
      cancel() { streamCancelled = true; },
    }), { status: 200 });
  });
  await assert.rejects(
    () => client.health({ maxRetries: 3, retryBaseDelayMs: 1 }),
    (err: unknown) => err instanceof AvaServiceError
      && err.kind === 'malformed_response'
      && err.code === 'malformed_response'
      && err.status === 200,
  );
  assert.equal(streamCalls, 1);
  assert.equal(streamCancelled, true);
  t.mock.restoreAll();

  // Minimal mock Response without ReadableStream enforces UTF-8 byte cap via text() without retries.
  let mockCalls = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    mockCalls += 1;
    return {
      ok: true,
      status: 200,
      headers: new Headers(),
      body: null,
      text: async () => 'x'.repeat(maxBytes + 1),
    } as unknown as Response;
  });
  await assert.rejects(
    () => client.health({ maxRetries: 3, retryBaseDelayMs: 1 }),
    (err: unknown) => err instanceof AvaServiceError
      && err.kind === 'malformed_response'
      && err.code === 'malformed_response'
      && err.status === 200,
  );
  assert.equal(mockCalls, 1);
});

test('service client releases response body locks and rejects uppercase 0X hex prefixes', async t => {
  const client = new AvaServiceClient('http://localhost:3000');

  // Release the stream reader after completion, oversized cancellation or a stream error.
  let okResponse!: Response;
  t.mock.method(globalThis, 'fetch', async () => {
    okResponse = new Response(JSON.stringify({ status: 'synced', confirmations: 1 }), { status: 200 });
    return okResponse;
  });
  await client.health();
  assert.equal(okResponse.body?.locked, false);

  let errResponse!: Response;
  t.mock.method(globalThis, 'fetch', async () => {
    errResponse = new Response(new ReadableStream({
      start(controller) { controller.error(new Error('stream_broken')); },
    }), { status: 200 });
    return errResponse;
  });
  await assert.rejects(() => client.health(), (err: unknown) => err instanceof AvaServiceError && err.kind === 'transport');
  assert.equal(errResponse.body?.locked, false);

  let bigResponse!: Response;
  const chunk = new Uint8Array(1024 * 1024);
  t.mock.method(globalThis, 'fetch', async () => {
    let n = 0;
    bigResponse = new Response(new ReadableStream({
      pull(controller) {
        n += 1;
        controller.enqueue(chunk);
        if (n > 10) controller.close();
      },
    }), { status: 200 });
    return bigResponse;
  });
  await assert.rejects(() => client.health(), (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response');
  assert.equal(bigResponse.body?.locked, false);
  t.mock.restoreAll();

  // The bytes32, address and byte string validators reject uppercase 0X prefixes.
  const upperHash = `0X${'ab'.repeat(32)}` as `0x${string}`;
  const upperAddr = `0X${'11'.repeat(20)}` as `0x${string}`;
  await assert.rejects(() => client.offchainReceipt(upperHash), TypeError);
  await assert.rejects(() => client.delegationExecutions({ appId: upperHash }), TypeError);
  await assert.rejects(() => client.delegationExecutions({ delegate: upperAddr }), TypeError);
  await assert.rejects(() => client.observeTransaction({ key: 'k', hash: upperHash }), TypeError);

  const validHash = `0x${'ab'.repeat(32)}` as const;
  t.mock.method(globalThis, 'fetch', async () => Response.json({
    batchId: 'batch-upper',
    appId: validHash,
    workflowKey: validHash,
    packageId: '1',
    merkleRoot: validHash,
    leafCount: 1,
    windowStart: '10',
    windowEnd: '20',
    digests: [validHash],
    call: { to: `0x${'11'.repeat(20)}`, data: '0X1234' },
  }));
  await assert.rejects(
    () => client.prepareOffchainBatch({ appId: validHash, workflowKey: validHash, packageId: 1n, roleKey: validHash, authorityId: validHash }),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response',
  );
});

test('service client rejects dot-segment and empty transaction keys before issuing fetch', async t => {
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    calls += 1;
    return Response.json({});
  });
  const client = new AvaServiceClient('http://localhost:3000');
  const validHash = `0x${'11'.repeat(32)}` as const;
  for (const badKey of ['', '.', '..']) {
    await assert.rejects(() => client.submit(badKey, '0x1234'), TypeError);
    await assert.rejects(() => client.recoverSubmit(badKey, '0x1234'), TypeError);
    await assert.rejects(() => client.replaceTransaction(badKey, '0x1234'), TypeError);
    await assert.rejects(() => client.transaction(badKey), TypeError);
    await assert.rejects(() => client.observeTransaction({ key: badKey, hash: validHash }), TypeError);
  }
  assert.equal(calls, 0);
});

test('events validates string/default wire replies and query bounds, and prepareOffchainBatch validates inputs before POSTing', async t => {
  let fetchCalls = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    fetchCalls += 1;
    return Response.json({ invalid: true });
  });
  const client = new AvaServiceClient('http://localhost:3000');
  const validHash = `0x${'11'.repeat(32)}` as const;

  // 1. events() default/string path runs eventPage wire validation.
  await assert.rejects(
    () => client.events(),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response',
  );
  await assert.rejects(
    () => client.events('limit=10'),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response',
  );
  assert.equal(fetchCalls, 2);

  // 2. events(query) and delegationExecutions(filter) reject invalid bounds BEFORE issuing GET.
  fetchCalls = 0;
  for (const badQuery of [
    { limit: NaN },
    { limit: 0 },
    { limit: 101 },
    { fromBlock: 'not-a-block' },
    { at: { blockNumber: 'bad', blockHash: validHash } },
    { before: { blockNumber: 'bad', logIndex: 0 } },
  ] as const) {
    await assert.rejects(() => client.events(badQuery as never), (err: unknown) => err instanceof TypeError || err instanceof RangeError);
  }
  for (const badLimit of [NaN, -1, 0, 101, 1.5] as const) {
    await assert.rejects(
      () => client.delegationExecutions({ limit: badLimit }),
      (err: unknown) => err instanceof RangeError && err.message === 'Invalid limit',
    );
  }
  assert.equal(fetchCalls, 0);

  // 3. prepareOffchainBatch validates inputs BEFORE sending mutating POST.
  for (const badInput of [
    { appId: validHash, workflowKey: validHash, packageId: 0n, roleKey: validHash, authorityId: validHash },
    { appId: validHash, workflowKey: validHash, packageId: '0', roleKey: validHash, authorityId: validHash },
    { appId: validHash, workflowKey: validHash, packageId: 'abc', roleKey: validHash, authorityId: validHash },
    { appId: '0x1234', workflowKey: validHash, packageId: 1n, roleKey: validHash, authorityId: validHash },
    { appId: validHash, workflowKey: '0x1234', packageId: 1n, roleKey: validHash, authorityId: validHash },
  ] as const) {
    await assert.rejects(() => client.prepareOffchainBatch(badInput as never), TypeError);
  }
  assert.equal(fetchCalls, 0);

  // 4. submit/recoverSubmit/replaceTransaction validate non-empty hex bytes BEFORE issuing POST.
  for (const badRaw of ['', '0x', '0x123', 'not-hex', null] as const) {
    await assert.rejects(() => client.submit('op-1', badRaw as never), TypeError);
    await assert.rejects(() => client.recoverSubmit('op-1', badRaw as never), TypeError);
    await assert.rejects(() => client.replaceTransaction('op-1', badRaw as never), TypeError);
  }
  assert.equal(fetchCalls, 0);

  // 5. events(queryString) strips a leading '?' cleanly without producing double '??'.
  const seenUrls: string[] = [];
  t.mock.method(globalThis, 'fetch', async (url: URL) => {
    seenUrls.push(`${url.pathname}${url.search}`);
    return Response.json({ asOf: { status: 'synced', confirmations: 1 }, items: [] });
  });
  await client.events('?limit=5&order=asc');
  await client.events('?');
  assert.deepEqual(seenUrls, ['/v1/events?limit=5&order=asc', '/v1/events']);
});

test('cached events and delegation queries accept unavailable asOf snapshots while pinned events reject them', async t => {
  const client = new AvaServiceClient('http://localhost:3000');
  const appId = `0x${'ab'.repeat(32)}` as const;
  const delegate = `0x${'22'.repeat(20)}` as const;
  const delegationAddr = `0x${'33'.repeat(20)}` as const;
  const blockHash = `0x${'cd'.repeat(32)}` as const;
  const txHash = `0x${'ef'.repeat(32)}` as const;
  const asOf = {
    status: 'unavailable' as const,
    confirmations: 1,
    indexedBlock: '10',
    indexedBlockHash: blockHash,
    error: 'chain_or_query_unavailable',
  };
  const execItem = {
    source: 'delegation',
    address: delegationAddr,
    event: 'DelegatedActionExecuted',
    args: { appId, mandateId: '1', delegate },
    blockNumber: '10',
    blockHash,
    parentHash: zeroHash,
    transactionHash: txHash,
    logIndex: 0,
  };

  t.mock.method(globalThis, 'fetch', async (url: URL) => {
    if (url.pathname === '/v1/delegation/mandates/1') {
      return Response.json({
        asOf,
        mandate: { id: '1', appId, delegate },
        active: true,
        currentPrincipalEpoch: '0',
        events: [execItem],
      });
    }
    return Response.json({ asOf, items: [execItem] });
  });

  const eventsPage = await client.events();
  assert.equal(eventsPage.asOf.status, 'unavailable');
  assert.equal(eventsPage.asOf.error, 'chain_or_query_unavailable');
  assert.equal(eventsPage.asOf.indexedBlock, '10');
  assert.equal(eventsPage.asOf.indexedBlockHash, blockHash);
  assert.equal(eventsPage.items.length, 1);

  const executionsPage = await client.delegationExecutions({ appId, mandateId: 1n });
  assert.equal(executionsPage.asOf.status, 'unavailable');
  assert.equal(executionsPage.asOf.error, 'chain_or_query_unavailable');
  assert.equal(executionsPage.items.length, 1);

  const mandate = await client.delegationMandate(1n);
  assert.equal(mandate.asOf.status, 'unavailable');
  assert.equal(mandate.asOf.error, 'chain_or_query_unavailable');
  assert.equal(mandate.mandate.id, '1');
  assert.equal(mandate.events.length, 1);

  await assert.rejects(
    () => client.events({ at: { blockNumber: '10', blockHash } }),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response' && err.code === 'malformed_response',
  );
});

test('events(queryString) enforces all parsed query bounds and rejects duplicate keys or inherited arg names', async t => {
  const client = new AvaServiceClient('http://localhost:3000');
  const sourceAddr = `0x${'33'.repeat(20)}` as const;
  const appId = `0x${'ab'.repeat(32)}` as const;
  const blockHash = `0x${'cd'.repeat(32)}` as const;
  const txHash = `0x${'ef'.repeat(32)}` as const;
  const validItem = {
    source: 'delegation',
    address: sourceAddr,
    event: 'DelegatedActionExecuted',
    args: { appId, assetId: '7' },
    blockNumber: '10',
    blockHash,
    parentHash: zeroHash,
    transactionHash: txHash,
    logIndex: 1,
  };
  const validPage = {
    asOf: { status: 'synced', confirmations: 1, indexedBlock: '10', indexedBlockHash: blockHash },
    items: [validItem],
  };

  // Duplicate or half-specified query string keys fail locally before HTTP.
  let fetchCalls = 0;
  t.mock.method(globalThis, 'fetch', async () => { fetchCalls++; return Response.json(validPage); });
  for (const badQs of [
    'source=a&source=b',
    'argName=assetId',
    'argValue=7',
    'atBlock=10',
    'atHash=' + blockHash,
    'beforeBlock=10',
    'beforeLogIndex=2',
    'fromBlock=-1',
    'order=sideways',
    '??limit=10&fromBlock=5',
    `source=delegation#&atBlock=10&atHash=${blockHash}`,
    'source=delegation\t&limit=10',
    'fromblock=5',
    'beforeBlock=10&beforeLogIndex=9007199254740993',
  ]) {
    await assert.rejects(() => client.events(badQs), TypeError, badQs);
  }
  assert.equal(fetchCalls, 0);

  // Full string query parses every bound and rejects mismatched server rows.
  const qs = `source=delegation&expectedSourceAddress=${sourceAddr}&event=DelegatedActionExecuted&appId=${appId}&fromBlock=5&argName=assetId&argValue=7&beforeBlock=10&beforeLogIndex=2&atBlock=10&atHash=${blockHash}`;
  let response: unknown = validPage;
  t.mock.method(globalThis, 'fetch', async () => Response.json(response));
  assert.equal((await client.events(qs)).items.length, 1);

  for (const mutated of [
    { ...validPage, items: [{ ...validItem, source: 'other' }] },
    { ...validPage, items: [{ ...validItem, address: `0x${'44'.repeat(20)}` }] },
    { ...validPage, items: [{ ...validItem, event: 'OtherEvent' }] },
    { ...validPage, items: [{ ...validItem, args: { appId: `0x${'11'.repeat(32)}`, assetId: '7' } }] },
    { ...validPage, items: [{ ...validItem, blockNumber: '4' }] },
    { ...validPage, items: [{ ...validItem, args: { appId, assetId: '8' } }] },
    { ...validPage, items: [{ ...validItem, logIndex: 2 }] },
    { ...validPage, items: [{ ...validItem, blockHash: `0x${'99'.repeat(32)}` }] },
  ]) {
    response = mutated;
    await assert.rejects(() => client.events(qs), error => error instanceof AvaServiceError && error.kind === 'malformed_response');
  }

  // Prototype-chain arg names such as toString/constructor cannot satisfy arg matching.
  response = validPage;
  for (const protoKey of ['toString', 'constructor', 'valueOf']) {
    const protoValue = String((Object.prototype as Record<string, unknown>)[protoKey]);
    await assert.rejects(
      () => client.events({ arg: { name: protoKey, value: protoValue } }),
      error => error instanceof AvaServiceError && error.kind === 'malformed_response',
      protoKey,
    );
    await assert.rejects(
      () => client.events(`argName=${protoKey}&argValue=${encodeURIComponent(protoValue)}`),
      error => error instanceof AvaServiceError && error.kind === 'malformed_response',
      `qs:${protoKey}`,
    );
  }
});

test('replaceTransaction accepts promoted sibling hashes in acceptedHashes and rejects unlisted or omitted hashes', async t => {
  const client = new AvaServiceClient('http://localhost:3000', 'synthetic-local-token');
  const replacementRaw = '0xabcd' as const;
  // Keccak-256 of 0xabcd.
  const replacementHash = '0xdbe576b4818846aa77e82f4ed5fa78f92766b141f282d36703886d196df39322' as const;
  const originalHash = `0x${'ab'.repeat(32)}` as const;
  const originalHashUpper = `0x${'AB'.repeat(32)}` as const;
  const unrelatedHash = `0x${'33'.repeat(32)}` as const;
  const blockHash = `0x${'aa'.repeat(32)}` as const;
  const baseRecord = {
    key: 'op:replace',
    from: '0x1111111111111111111111111111111111111111',
    to: '0x2222222222222222222222222222222222222222',
    nonce: '7',
    updatedAt: '2026-10-25T00:00:00Z',
  } as const;
  const promotedOriginal = {
    ...baseRecord,
    hash: originalHash,
    status: 'confirmed' as const,
    blockNumber: '12',
    blockHash,
    confirmations: 1,
  };

  // Accepts a 200 OK promoted sibling hash H1 when listed in options.acceptedHashes (case-insensitive & snapshotted before await).
  const acceptedHashes: `0x${string}`[] = [originalHashUpper];
  let postedUrl = '';
  let postedMethod = '';
  let postedBody = '';
  t.mock.method(globalThis, 'fetch', async (url: URL, init?: RequestInit) => {
    postedUrl = url.pathname;
    postedMethod = init?.method ?? '';
    postedBody = String(init?.body ?? '');
    acceptedHashes.length = 0;
    return Response.json(promotedOriginal);
  });
  const promoted = await client.replaceTransaction('op:replace', replacementRaw, { acceptedHashes });
  assert.deepEqual(promoted, promotedOriginal);
  assert.equal(postedUrl, '/v1/transactions/op%3Areplace/replace');
  assert.equal(postedMethod, 'POST');
  assert.equal(postedBody, JSON.stringify({ serializedTransaction: replacementRaw }));

  // Also accepts the replacement's own hash H2 without needing acceptedHashes (or with an empty list).
  const pendingReplacement = {
    ...baseRecord,
    hash: replacementHash,
    status: 'pending' as const,
    confirmations: 0,
  };
  t.mock.method(globalThis, 'fetch', async () => Response.json(pendingReplacement));
  assert.deepEqual(await client.replaceTransaction('op:replace', replacementRaw), pendingReplacement);
  assert.deepEqual(await client.replaceTransaction('op:replace', replacementRaw, { acceptedHashes: [] }), pendingReplacement);

  // Rejects a promoted hash H1 when acceptedHashes is omitted or empty.
  t.mock.method(globalThis, 'fetch', async () => Response.json(promotedOriginal));
  await assert.rejects(
    () => client.replaceTransaction('op:replace', replacementRaw),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response' && err.code === 'transaction_identity_mismatch',
  );
  await assert.rejects(
    () => client.replaceTransaction('op:replace', replacementRaw, { acceptedHashes: [] }),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response' && err.code === 'transaction_identity_mismatch',
  );

  // Rejects an unlisted hash H3 even when acceptedHashes: [H1] is supplied.
  t.mock.method(globalThis, 'fetch', async () => Response.json({ ...promotedOriginal, hash: unrelatedHash }));
  await assert.rejects(
    () => client.replaceTransaction('op:replace', replacementRaw, { acceptedHashes: [originalHash] }),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response' && err.code === 'transaction_identity_mismatch',
  );

  // Invalid or non-array acceptedHashes fail upfront with TypeError before issuing fetch.
  let badCalls = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    badCalls += 1;
    return Response.json(promotedOriginal);
  });
  await assert.rejects(
    () => client.replaceTransaction('op:replace', replacementRaw, { acceptedHashes: ['0x1234'] }),
    TypeError,
  );
  await assert.rejects(
    () => client.replaceTransaction('op:replace', replacementRaw, { acceptedHashes: originalHash as unknown as readonly `0x${string}`[] }),
    TypeError,
  );
  assert.equal(badCalls, 0);
});

test('service client cancels stalled response bodies on timeout/abort instead of hanging or reporting malformed_response', async t => {
  const client = new AvaServiceClient('http://localhost:3000');

  // Stream ignores fetch signal; readBoundedText must wire effectiveSignal to cancel the reader and classify timeout.
  let cancelledTimeoutStream = false;
  t.mock.method(globalThis, 'fetch', async () => new Response(new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('{"partial":'));
    },
    cancel() {
      cancelledTimeoutStream = true;
    },
  }), { status: 200 }));
  await assert.rejects(
    () => client.health({ timeoutMs: 25 }),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'cancelled'
      && err.code === 'request_timeout' && err.status === 200,
  );
  assert.equal(cancelledTimeoutStream, true);

  // Caller abort on a stalled stream cancels reader and reports request_cancelled (not malformed_response).
  const ac = new AbortController();
  let streamStarted!: () => void;
  const started = new Promise<void>(resolve => { streamStarted = resolve; });
  let cancelledAbortStream = false;
  t.mock.method(globalThis, 'fetch', async () => new Response(new ReadableStream<Uint8Array>({
    start() { streamStarted(); },
    cancel() { cancelledAbortStream = true; },
  }), { status: 200 }));
  const pending = client.health({ signal: ac.signal });
  await started;
  ac.abort();
  await assert.rejects(
    () => pending,
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'cancelled'
      && err.code === 'request_cancelled' && err.status === 200,
  );
  assert.equal(cancelledAbortStream, true);

  // A 503 response arriving after timeoutMs has elapsed must fail with request_timeout instead of retrying.
  let attempts = 0;
  t.mock.method(globalThis, 'fetch', async (_url: URL, init?: RequestInit) => {
    attempts += 1;
    await new Promise<void>(resolve => {
      if (init?.signal?.aborted) resolve();
      else init?.signal?.addEventListener('abort', () => resolve(), { once: true });
    });
    return Response.json({ error: 'chain_or_query_unavailable' }, { status: 503 });
  });
  await assert.rejects(
    () => client.health({ timeoutMs: 15, maxRetries: 2, retryBaseDelayMs: 5 }),
    (err: unknown) => err instanceof AvaServiceError && err.kind === 'cancelled'
      && err.code === 'request_timeout' && err.status === 503,
  );
  assert.equal(attempts, 1);
});
