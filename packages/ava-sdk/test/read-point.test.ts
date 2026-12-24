import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createPublicClient, custom, encodeFunctionResult, keccak256, parseAbi, toHex } from 'viem';
import { AvaReadError, CanonicalSnapshotChanged, resolveReadPoint, withCanonicalSnapshot } from '../src/index.ts';

const blockHash = keccak256(toHex('canonical block 42'));
const abi = parseAbi(['function value() view returns (uint256)']);
const address = '0x0000000000000000000000000000000000000001';
function rpc() {
  const state = { headHash: blockHash, canonicalHash: blockHash, canonicalNumber: '0x2a', failHead: false, failCheck: false };
  const client = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    if (method === 'eth_getBlockByNumber') {
      const latest = (params as string[])[0] === 'latest';
      if (latest ? state.failHead : state.failCheck) throw new Error('PRIVATE_RPC_SECRET');
      return { hash: latest ? state.headHash : state.canonicalHash, number: latest ? '0x2a' : state.canonicalNumber,
        timestamp: '0x640', transactions: [] };
    }
    assert.equal(method, 'eth_call');
    assert.deepEqual((params as unknown[])[1], { blockHash, requireCanonical: true });
    return encodeFunctionResult({ abi, functionName: 'value', result: 7n });
  } }, { retryCount: 0 }) });
  return { client, state };
}

test('read points reject malformed caller input and unusable heads before pinning a helper', async () => {
  const { client, state } = rpc();
  for (const invalid of [-1n, { blockHash, requireCanonical: false }, { blockHash: '0x00', requireCanonical: true }]) {
    await assert.rejects(resolveReadPoint(client, invalid as never), TypeError);
  }
  state.headHash = '0x01';
  await assert.rejects(resolveReadPoint(client), { code: 'read_unavailable' });
  state.headHash = blockHash;
  assert.deepEqual(await resolveReadPoint(client), { blockHash, requireCanonical: true });
});

test('a canonical aggregate shares its hash point and exposes block metadata', async () => {
  const { client } = rpc();
  const result = await withCanonicalSnapshot(client, async ({ point, blockNumber, blockHash: hash, timestamp }) => ({
    blockNumber, hash, timestamp,
    values: await Promise.all([0, 1].map(() => client.readContract({ address, abi, functionName: 'value', ...point }))),
  }));
  assert.deepEqual(result, { blockNumber: 42n, hash: blockHash, timestamp: 1600n, values: [7n, 7n] });
});

test('a reorg refuses the assembled result, then a new canonical aggregate can succeed', async () => {
  const { client, state } = rpc();
  state.canonicalHash = keccak256(toHex('replacement block'));
  await assert.rejects(withCanonicalSnapshot(client, async () => 'must not escape'), CanonicalSnapshotChanged);
  // A mid-read callback throw caused by a reorg also classifies as CanonicalSnapshotChanged.
  await assert.rejects(
    withCanonicalSnapshot(client, async () => { throw Object.assign(new Error('header not found'), { code: -32603 }); }),
    CanonicalSnapshotChanged,
  );
  state.canonicalHash = blockHash;
  assert.equal(await withCanonicalSnapshot(client, async () => 'recovered'), 'recovered');
});

test('a canonical aggregate rejects a confirmation returned for a different height', async () => {
  const { client, state } = rpc();
  state.canonicalNumber = '0x29';
  await assert.rejects(withCanonicalSnapshot(client, async () => 7), { code: 'read_unavailable' });
});

test('head and completion failures are safe read errors, while callback classifications survive', async () => {
  const { client, state } = rpc();
  for (const field of ['failHead', 'failCheck'] as const) {
    state[field] = true;
    await assert.rejects(withCanonicalSnapshot(client, async () => 7), error => {
      assert(error instanceof Error);
      assert.equal(error.message, 'AVA read unavailable');
      assert.equal(error.cause, undefined);
      return true;
    });
    state[field] = false;
  }
  const classified = Object.assign(new Error('application refusal'), { code: 'not_admissible' });
  await assert.rejects(withCanonicalSnapshot(client, async () => { throw classified; }), error => error === classified);
  assert.equal(await withCanonicalSnapshot(client, async () => 9), 9);
});

test('withPinnedReadPoint validates invalid read points before spreading or calling RPC', async () => {
  const { withPinnedReadPoint } = await import('../src/read-point.ts');
  let rpcCalls = 0;
  const client = createPublicClient({ transport: custom({ request: async () => {
    rpcCalls += 1;
    return '0x1';
  } }, { retryCount: 0 }) });
  for (const invalid of [null, 'latest', 42, -1n, { blockHash, requireCanonical: false }] as const) {
    await assert.rejects(withPinnedReadPoint(client, 31337, invalid as never, async () => 1), TypeError);
  }
  assert.equal(rpcCalls, 0);
});

test('withPinnedReadPoint classifies a mid-read throw during a bigint height reorg as CanonicalSnapshotChanged', async () => {
  const { withPinnedReadPoint } = await import('../src/read-point.ts');
  const replacementHash = keccak256(toHex('replacement block 42'));
  let canonicalHash = blockHash;
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByNumber') {
          return { hash: canonicalHash, number: '0x2a', timestamp: '0x640', transactions: [] };
        }
        throw new Error(`Unexpected RPC method: ${method}`);
      },
    }, { retryCount: 0 }),
  });

  await assert.rejects(
    withPinnedReadPoint(client, 31337, 42n, async point => {
      assert.deepEqual(point, { blockHash, requireCanonical: true });
      canonicalHash = replacementHash;
      throw new Error('non-canonical block hash');
    }),
    CanonicalSnapshotChanged,
  );

  // When the height remains canonical, a non-reorg callback failure propagates unchanged.
  canonicalHash = blockHash;
  const callbackError = new Error('transient read error');
  await assert.rejects(
    withPinnedReadPoint(client, 31337, 42n, async () => { throw callbackError; }),
    err => err === callbackError,
  );
});

test('withPinnedReadPoint classifies a mid-read reorg on implicit latest (point === undefined) as CanonicalSnapshotChanged', async () => {
  const { withPinnedReadPoint, withVerifiedCanonicalSnapshot } = await import('../src/read-point.ts');
  const replacementHash = keccak256(toHex('replacement head 42'));
  let headHash = blockHash;
  let canonicalHash = blockHash;
  let chainIdHex = '0x7a69';
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return chainIdHex;
        if (method === 'eth_getBlockByNumber') {
          const tag = (params as [string])[0];
          return {
            hash: tag === 'latest' ? headHash : canonicalHash,
            number: '0x2a',
            timestamp: '0x640',
            transactions: [],
          };
        }
        throw new Error(`Unexpected RPC method: ${method}`);
      },
    }, { retryCount: 0 }),
  });

  // Mid-read failure during a reorg on point === undefined must surface CanonicalSnapshotChanged.
  await assert.rejects(
    withPinnedReadPoint(client, 31337, undefined, async pinned => {
      assert.deepEqual(pinned, { blockHash, requireCanonical: true });
      canonicalHash = replacementHash;
      throw new Error('header not found');
    }),
    CanonicalSnapshotChanged,
  );

  // withVerifiedCanonicalSnapshot enforces chain mismatch precedence and reorg detection.
  canonicalHash = blockHash;
  chainIdHex = '0x1';
  await assert.rejects(
    withVerifiedCanonicalSnapshot(client, 31337, async () => 'unreachable'),
    (err: unknown) => err instanceof Error && err.name === 'AvaReadError',
  );
  chainIdHex = '0x7a69';
  canonicalHash = replacementHash;
  await assert.rejects(
    withVerifiedCanonicalSnapshot(client, 31337, async () => 'must not escape'),
    CanonicalSnapshotChanged,
  );
  canonicalHash = blockHash;
  assert.equal(await withVerifiedCanonicalSnapshot(client, 31337, async snap => snap.blockNumber), 42n);
});

test('multi-wave bigint height reads pin and detect mid-read reorgs across Core and optional verifiers', async () => {
  const { AvaSdk, AvaExtensions, avaAbis, verifyOptionalExtensions } = await import('../src/index.ts');
  const { decodeFunctionData } = await import('viem');
  const addr = (n: number) => `0x${n.toString(16).padStart(40, '0')}` as const;
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, i) => [name, addr(i + 1)]),
  ) as ConstructorParameters<typeof AvaSdk>[0]['addresses'];
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const depsAddr = addr(90);
  const replacementHash = keccak256(toHex('reorged height 42'));

  const makeReorgClient = () => {
    let reorged = false;
    return createPublicClient({
      cacheTime: 0,
      transport: custom({
        request: async ({ method, params }) => {
          if (method === 'eth_chainId') return '0x7a69';
          if (method === 'eth_getBlockByNumber') {
            return { hash: reorged ? replacementHash : blockHash, number: '0x2a', timestamp: '0x640', transactions: [] };
          }
          // Any contract/code call triggers the mid-read reorg before returning valid minimal data or failing.
          reorged = true;
          if (method === 'eth_getCode') return '0x6000';
          const [{ to, data }] = params as [{ to: `0x${string}`; data: `0x${string}` }];
          if (to.toLowerCase() === addresses.kernel.toLowerCase()) {
            const decoded = decodeFunctionData({ abi: avaAbis.kernel, data });
            if (decoded.functionName === 'DEPENDENCIES') {
              return encodeFunctionResult({ abi: avaAbis.kernel, functionName: 'DEPENDENCIES', result: depsAddr });
            }
          }
          throw Object.assign(new Error('header not found'), { code: -32603 });
        },
      }, { retryCount: 0 }),
    });
  };

  await assert.rejects(sdk.verify(makeReorgClient(), 42n), CanonicalSnapshotChanged);
  await assert.rejects(sdk.objectDependencies(makeReorgClient(), 1n, 42n), CanonicalSnapshotChanged);
  await assert.rejects(sdk.recognition(makeReorgClient(), 1n, 42n), CanonicalSnapshotChanged);
  await assert.rejects(sdk.request(makeReorgClient(), 1n, 42n), CanonicalSnapshotChanged);
  await assert.rejects(sdk.correctionCase(makeReorgClient(), 1n, 42n), CanonicalSnapshotChanged);
  await assert.rejects(new AvaExtensions(sdk, {}).verify(makeReorgClient(), 42n), CanonicalSnapshotChanged);
  await assert.rejects(
    verifyOptionalExtensions(sdk.deployment, makeReorgClient(), { crossKernelAnchor: addr(105) }, { point: 42n }),
    CanonicalSnapshotChanged,
  );
});

test('CanonicalSnapshotChanged is exported from root entry with distinct name and backward-compatible AvaReadError identity', async () => {
  const direct = new CanonicalSnapshotChanged();
  assert.ok(direct instanceof CanonicalSnapshotChanged);
  assert.ok(direct instanceof AvaReadError);
  assert.equal(direct.name, 'CanonicalSnapshotChanged');
  assert.equal(direct.code, 'read_unavailable');

  const { client, state } = rpc();
  state.canonicalHash = keccak256(toHex('replacement root export block'));
  await assert.rejects(
    withCanonicalSnapshot(client, async () => 'must not escape'),
    (error: unknown) => {
      assert.ok(error instanceof CanonicalSnapshotChanged);
      assert.ok(error instanceof AvaReadError);
      assert.equal(error.name, 'CanonicalSnapshotChanged');
      assert.equal(error.code, 'read_unavailable');
      return true;
    },
  );
});
