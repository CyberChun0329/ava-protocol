import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { dirname, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createPublicClient, createWalletClient, custom, decodeFunctionData, encodeFunctionResult, http,
  keccak256, stringToHex, zeroHash, type Abi, type Address, type Chain, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { AvaSdk, AvaReadError, avaAbis, readPermissionState,
  type CoreAddresses, type ReadPoint } from '../src/index.ts';
import { CanonicalSnapshotChanged } from '../src/read-point.ts';

const address = (n: number) => `0x${n.toString(16).padStart(40, '0')}` as Address;
const hash = (byte: string) => `0x${byte.repeat(32)}` as Hex;
const addresses = Object.fromEntries(Object.keys(avaAbis).map((name, i) => [name, address(i + 1)])) as CoreAddresses;
const account = address(50), appId = hash('21'), roleKey = hash('22');
// Assigned by the registry, independently of account/app/role derivation.
const subjectId = hash('f3'), actionKey = hash('31'), otherAction = hash('32');
const query = { account, appId, roleKey, actionKeys: [actionKey, otherAction] };

function fixture() {
  const state = {
    chainId: 31337, head: hash('41'), snapshots: 0,
    canonical: subjectId, context: { subjectId, account, appId, roleKey, active: true },
    identityLink: addresses.identities, authorityLink: addresses.authority,
    allowed: new Map<Hex, boolean>([[actionKey, true], [otherAction, false]]),
    permissionStates: new Map<string, readonly [boolean, bigint]>([
      [`${appId}:${roleKey}:${actionKey}`, [true, 3n]],
      [`${appId}:${roleKey}:${otherAction}`, [false, 0n]],
    ]),
    calls: [] as { name: string; args: readonly unknown[]; point: unknown }[],
    expectedPoint: undefined as unknown,
    fail: undefined as string | undefined,
    malformed: undefined as string | undefined,
    beforeChain: undefined as (() => void) | undefined,
  };
  const client = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    if (state.fail === method) throw new Error('RPC https://secret-token:password@private.invalid');
    if (method === 'eth_chainId') {
      state.beforeChain?.();
      return `0x${state.chainId.toString(16)}`;
    }
    if (method === 'eth_getBlockByNumber') {
      assert.deepEqual(params, ['latest', false]);
      state.snapshots++;
      return { hash: state.head, number: '0x2a', transactions: [] };
    }
    assert.equal(method, 'eth_call');
    const [call, point] = params as [{ to: Address; data: Hex }, unknown];
    assert.deepEqual(point, state.expectedPoint ?? { blockHash: state.head, requireCanonical: true });
    const name = Object.keys(addresses).find(key => addresses[key as keyof CoreAddresses] === call.to) as keyof CoreAddresses;
    assert.ok(name, `Unexpected target ${call.to}`);
    const abi = avaAbis[name];
    const decoded = decodeFunctionData({ abi, data: call.data });
    const args = decoded.args ?? [];
    state.calls.push({ name: decoded.functionName, args, point });
    if (state.fail === decoded.functionName) throw new Error('RPC https://secret-token:password@private.invalid');
    if (state.malformed === decoded.functionName) return '0x1234';
    let result: unknown;
    switch (decoded.functionName) {
      case 'IDENTITY_REGISTRY': result = state.identityLink; break;
      case 'AUTHORITY_MATRIX': result = state.authorityLink; break;
      case 'subjectOf': assert.deepEqual(args, [account, appId, roleKey]); result = state.canonical; break;
      case 'getSubjectContext': assert.deepEqual(args, [subjectId]); result = state.context; break;
      case 'isAuthorised':
        assert.deepEqual(args.slice(0, 3), [account, appId, roleKey]);
        result = state.allowed.get(args[3] as Hex) ?? false; break;
      case 'permissionState':
        result = state.permissionStates.get(`${args[0]}:${args[1]}:${args[2]}`) ?? [false, 0n]; break;
      default: assert.fail(`Unexpected read ${decoded.functionName}`);
    }
    return encodeFunctionResult({ abi, functionName: decoded.functionName, result: result as never });
  } }, { retryCount: 0 }) });
  return { sdk: new AvaSdk({ chainId: 31337, addresses: { ...addresses } }), client, state };
}

test('canonical actor context preserves the assigned ID and each requested permission at one point', async () => {
  const { sdk, client, state } = fixture();
  assert.deepEqual(await sdk.actorContext(client, query), {
    account, appId, roleKey, subjectId, authority: { roleKey, authorityId: subjectId },
    permissions: [{ actionKey, allowed: true }, { actionKey: otherAction, allowed: false }],
    point: { blockHash: hash('41'), requireCanonical: true },
  });
  assert.equal(state.snapshots, 1);
  assert.equal(state.calls.filter(call => call.name === 'isAuthorised').length, 2);
});

test('missing or deactivated canonical identity returns null and false permissions', async () => {
  const { sdk, client, state } = fixture();
  // Core subjectOf returns zero for both missing and deactivated assignments.
  state.canonical = zeroHash;
  const missing = await sdk.actorContext(client, query);
  assert.equal(missing.subjectId, null);
  assert.equal(missing.authority, null);
  assert.deepEqual(missing.permissions, [{ actionKey, allowed: false }, { actionKey: otherAction, allowed: false }]);
  state.canonical = subjectId;
  assert.equal((await sdk.actorContext(client, query)).subjectId, subjectId);
  state.canonical = zeroHash;
  state.context.active = false;
  const deactivated = await sdk.actorContext(client, query);
  assert.equal(deactivated.subjectId, null);
  assert.equal(deactivated.authority, null);
  assert.ok(deactivated.permissions.every(permission => !permission.allowed));
});

test('a wrong RPC chain is unavailable rather than an identity or permission result', async () => {
  const { sdk, client, state } = fixture();
  state.chainId = 1;
  await assert.rejects(sdk.actorContext(client, query), AvaReadError);
  assert.equal(state.calls.length, 0);
  state.chainId = 31337;
  assert.equal((await sdk.actorContext(client, query)).subjectId, subjectId);
});

test('Kernel identity and authority links must match before records are joined', async t => {
  for (const link of ['identityLink', 'authorityLink'] as const) await t.test(link, async () => {
    const { sdk, client, state } = fixture();
    state[link] = address(99);
    await assert.rejects(sdk.actorContext(client, query), AvaReadError);
    assert.ok(!state.calls.some(call => ['getSubjectContext', 'isAuthorised'].includes(call.name)));
    state[link] = link === 'identityLink' ? addresses.identities : addresses.authority;
    assert.equal((await sdk.actorContext(client, query)).subjectId, subjectId);
  });
});

test('a nonzero canonical ID requires the same active subject context', async t => {
  const changes = { subjectId: zeroHash, account: address(99), appId: hash('91'), roleKey: hash('92'), active: false };
  for (const field of Object.keys(changes) as (keyof typeof changes)[]) await t.test(field, async () => {
    const { sdk, client, state } = fixture();
    state.context = { ...state.context, [field]: changes[field] };
    await assert.rejects(sdk.actorContext(client, query), AvaReadError);
    state.context = { subjectId, account, appId, roleKey, active: true };
    assert.equal((await sdk.actorContext(client, query)).subjectId, subjectId);
  });
});

test('fresh contexts observe permission revoke and restore without changing identity or past results', async () => {
  const { sdk, client, state } = fixture();
  const initial = await sdk.actorContext(client, query);
  state.allowed.set(actionKey, false);
  state.head = hash('42');
  const revoked = await sdk.actorContext(client, query);
  assert.equal(revoked.subjectId, subjectId);
  assert.deepEqual(revoked.authority, initial.authority);
  assert.equal(revoked.permissions[0].allowed, false);
  assert.deepEqual(revoked.point, { blockHash: hash('42'), requireCanonical: true });
  assert.equal(initial.permissions[0].allowed, true);
  state.allowed.set(actionKey, true);
  state.head = hash('43');
  const restored = await sdk.actorContext(client, query);
  assert.equal(restored.subjectId, subjectId);
  assert.equal(restored.permissions[0].allowed, true);
  assert.equal(revoked.permissions[0].allowed, false);
  assert.equal(state.snapshots, 3);
});

test('explicit genesis and canonical hash points never acquire a latest snapshot', async () => {
  const h = heightFixture();
  const genesis = await h.sdk.actorContext(h.client, query, 0n);
  assert.deepEqual(genesis.point, { blockHash: h.state.block0.hash, requireCanonical: true });
  const getBlockCalls = h.state.rpcLog.filter(r => r.method === 'eth_getBlockByNumber');
  assert.deepEqual(getBlockCalls.map(r => r.params), [['0x0', false], ['0x0', false]]);

  const { sdk, client, state } = fixture();
  const point: ReadPoint = { blockHash: hash('44'), requireCanonical: true };
  state.expectedPoint = { ...point };
  assert.deepEqual((await sdk.actorContext(client, query, point)).point, point);
  assert.equal(state.snapshots, 0);
});

test('actor query scalars, action list, chain and explicit point are captured before awaiting RPC', async () => {
  const { sdk, client, state } = fixture();
  const callerQuery = { ...query, actionKeys: [...query.actionKeys] };
  const callerPoint = { blockHash: hash('44'), requireCanonical: true as const };
  state.expectedPoint = { ...callerPoint };
  state.beforeChain = () => {
    callerQuery.account = address(99);
    callerQuery.appId = hash('91');
    callerQuery.roleKey = hash('92');
    callerQuery.actionKeys.splice(0, 2, hash('93'));
    callerPoint.blockHash = hash('94');
    sdk.deployment.chainId = 1;
    sdk.deployment.addresses.identities = address(98);
  };
  const captured = await sdk.actorContext(client, callerQuery, callerPoint);
  assert.deepEqual(captured, {
    account, appId, roleKey, subjectId, authority: { roleKey, authorityId: subjectId },
    permissions: [{ actionKey, allowed: true }, { actionKey: otherAction, allowed: false }],
    point: { blockHash: hash('44'), requireCanonical: true },
  });
});

test('transport failures at every read are safe errors and a later valid query recovers', async t => {
  for (const stage of ['eth_chainId', 'eth_getBlockByNumber', 'IDENTITY_REGISTRY', 'AUTHORITY_MATRIX',
    'subjectOf', 'getSubjectContext', 'isAuthorised']) await t.test(stage, async () => {
    const { sdk, client, state } = fixture();
    state.fail = stage;
    await assert.rejects(sdk.actorContext(client, query), error => {
      assert.ok(error instanceof AvaReadError);
      assert.equal(error.code, 'read_unavailable');
      assert.equal(error.message, 'AVA read unavailable');
      assert.equal(error.cause, undefined);
      assert.doesNotMatch(String(error.stack) + JSON.stringify(error), /secret-token|password|private\.invalid/);
      return true;
    });
    state.fail = undefined;
    assert.equal((await sdk.actorContext(client, query)).permissions[0].allowed, true);
  });
});

test('malformed registry and matrix responses cannot become business absence or denial', async t => {
  for (const stage of ['IDENTITY_REGISTRY', 'AUTHORITY_MATRIX', 'subjectOf', 'getSubjectContext', 'isAuthorised']) {
    await t.test(stage, async () => {
      const { sdk, client, state } = fixture();
      state.malformed = stage;
      await assert.rejects(sdk.actorContext(client, query), AvaReadError);
      state.malformed = undefined;
      assert.equal((await sdk.actorContext(client, query)).subjectId, subjectId);
    });
  }
});

test('callers can query identity without actions or preserve repeated requested actions', async () => {
  const { sdk, client, state } = fixture();
  const identity = await sdk.actorContext(client, { account, appId, roleKey });
  assert.equal(identity.subjectId, subjectId);
  assert.deepEqual(identity.permissions, []);
  assert.ok(!state.calls.some(call => call.name === 'isAuthorised'));
  const repeated = await sdk.actorContext(client, { ...query, actionKeys: [actionKey, otherAction, actionKey] });
  assert.deepEqual(repeated.permissions, [
    { actionKey, allowed: true }, { actionKey: otherAction, allowed: false }, { actionKey, allowed: true },
  ]);
  assert.equal(state.calls.filter(call => call.name === 'isAuthorised').length, 2);
  state.allowed.set(actionKey, false);
  const fresh = await sdk.actorContext(client, { ...query, actionKeys: [actionKey] });
  assert.equal(fresh.permissions[0].allowed, false);
  assert.equal(repeated.permissions[2].allowed, true);
});

const permissionQuery = { appId, roleKey, actionKey };

test('readPermissionState returns factual allowed and revocationEpoch at one canonical point', async () => {
  const { sdk, client, state } = fixture();
  const viaMethod = await sdk.readPermissionState(client, permissionQuery);
  assert.deepEqual(viaMethod, {
    appId, roleKey, actionKey, allowed: true, revocationEpoch: 3n,
    point: { blockHash: hash('41'), requireCanonical: true },
  });
  assert.equal(state.snapshots, 1);
  assert.deepEqual(state.calls.map(c => c.name), ['AUTHORITY_MATRIX', 'permissionState']);

  const explicitPoint: ReadPoint = { blockHash: hash('44'), requireCanonical: true };
  state.expectedPoint = { ...explicitPoint };
  const viaStandalone = await readPermissionState(sdk, client, { appId, roleKey, actionKey: otherAction }, explicitPoint);
  assert.deepEqual(viaStandalone, {
    appId, roleKey, actionKey: otherAction, allowed: false, revocationEpoch: 0n,
    point: explicitPoint,
  });
  assert.equal(state.snapshots, 1);
});

test('readActorContext and readPermissionState batch wave-1 reads concurrently to eliminate extra RTTs', async () => {
  const { sdk, state } = fixture();
  let inFlight = 0;
  let peakInFlight = 0;
  let wave1Names: string[] = [];
  let releaseBarrier!: () => void;
  let barrierTarget = 0;
  let barrierGate = Promise.resolve();
  const armBarrier = (n: number) => {
    inFlight = 0;
    peakInFlight = 0;
    wave1Names = [];
    barrierTarget = n;
    barrierGate = new Promise<void>(resolve => { releaseBarrier = resolve; });
  };
  const concurrentClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return `0x${state.chainId.toString(16)}`;
        if (method === 'eth_getBlockByNumber') return { hash: state.head, number: '0x2a', transactions: [] };
        assert.equal(method, 'eth_call');
        const [call] = params as [{ to: Address; data: Hex }];
        const name = Object.keys(addresses).find(k => addresses[k as keyof CoreAddresses] === call.to) as keyof CoreAddresses;
        const abi = avaAbis[name] as Abi;
        const decoded = decodeFunctionData({ abi, data: call.data });
        if (barrierTarget > 0 && wave1Names.length < barrierTarget) {
          wave1Names.push(decoded.functionName);
          inFlight += 1;
          peakInFlight = Math.max(peakInFlight, inFlight);
          if (inFlight === barrierTarget) releaseBarrier();
          await barrierGate;
          inFlight -= 1;
        }
        const results: Record<string, unknown> = {
          IDENTITY_REGISTRY: state.identityLink,
          AUTHORITY_MATRIX: state.authorityLink,
          subjectOf: state.canonical,
          getSubjectContext: state.context,
          isAuthorised: state.allowed.get((decoded.args?.[3] ?? actionKey) as Hex) ?? false,
          permissionState: [true, 3n],
        };
        return encodeFunctionResult({ abi, functionName: decoded.functionName, result: results[decoded.functionName] as never });
      },
    }, { retryCount: 0 }),
  });

  // 1. readActorContext wave 1 batches IDENTITY_REGISTRY + AUTHORITY_MATRIX + subjectOf concurrently (3 in flight),
  //    and wave 2 batches getSubjectContext + isAuthorised concurrently (3 in flight for 2 actions).
  armBarrier(3);
  const ctx = await sdk.actorContext(concurrentClient, query);
  assert.equal(ctx.subjectId, subjectId);
  assert.equal(peakInFlight, 3);
  assert.deepEqual([...wave1Names].sort(), ['AUTHORITY_MATRIX', 'IDENTITY_REGISTRY', 'subjectOf']);

  // Verify wave 2 concurrency (getSubjectContext + deduplicated isAuthorised in one wave).
  let wave2InFlight = 0;
  let wave2Peak = 0;
  const wave2Names: string[] = [];
  let releaseWave2!: () => void;
  const wave2Gate = new Promise<void>(resolve => { releaseWave2 = resolve; });
  const wave2Client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return `0x${state.chainId.toString(16)}`;
        if (method === 'eth_getBlockByNumber') return { hash: state.head, number: '0x2a', transactions: [] };
        assert.equal(method, 'eth_call');
        const [call] = params as [{ to: Address; data: Hex }];
        const name = Object.keys(addresses).find(k => addresses[k as keyof CoreAddresses] === call.to) as keyof CoreAddresses;
        const abi = avaAbis[name] as Abi;
        const decoded = decodeFunctionData({ abi, data: call.data });
        if (decoded.functionName === 'getSubjectContext' || decoded.functionName === 'isAuthorised') {
          wave2Names.push(decoded.functionName);
          wave2InFlight += 1;
          wave2Peak = Math.max(wave2Peak, wave2InFlight);
          if (wave2InFlight === 3) releaseWave2();
          await wave2Gate;
          wave2InFlight -= 1;
        }
        const results: Record<string, unknown> = {
          IDENTITY_REGISTRY: state.identityLink,
          AUTHORITY_MATRIX: state.authorityLink,
          subjectOf: state.canonical,
          getSubjectContext: state.context,
          isAuthorised: state.allowed.get((decoded.args?.[3] ?? actionKey) as Hex) ?? false,
        };
        return encodeFunctionResult({ abi, functionName: decoded.functionName, result: results[decoded.functionName] as never });
      },
    }, { retryCount: 0 }),
  });
  const ctx2 = await sdk.actorContext(wave2Client, query);
  assert.equal(ctx2.subjectId, subjectId);
  assert.equal(wave2Peak, 3);
  assert.deepEqual([...wave2Names].sort(), ['getSubjectContext', 'isAuthorised', 'isAuthorised']);

  // 2. readPermissionState batches AUTHORITY_MATRIX + permissionState in 1 wave (2 in flight, 2 RTT -> 1 RTT).
  armBarrier(2);
  const perm = await sdk.readPermissionState(concurrentClient, permissionQuery);
  assert.equal(perm.allowed, true);
  assert.equal(perm.revocationEpoch, 3n);
  assert.equal(peakInFlight, 2);
  assert.deepEqual([...wave1Names].sort(), ['AUTHORITY_MATRIX', 'permissionState']);
});

test('readPermissionState fails closed on chain mismatch, AUTHORITY_MATRIX mismatch, bad inputs, transport and malformed responses', async t => {
  await t.test('wrong RPC chain', async () => {
    const { sdk, client, state } = fixture();
    state.chainId = 1;
    await assert.rejects(sdk.readPermissionState(client, permissionQuery), AvaReadError);
    assert.equal(state.calls.length, 0);
    state.chainId = 31337;
    assert.equal((await sdk.readPermissionState(client, permissionQuery)).revocationEpoch, 3n);
  });

  await t.test('AUTHORITY_MATRIX link mismatch', async () => {
    const { sdk, client, state } = fixture();
    state.authorityLink = address(99);
    await assert.rejects(sdk.readPermissionState(client, permissionQuery), AvaReadError);
    state.authorityLink = addresses.authority;
    assert.equal((await sdk.readPermissionState(client, permissionQuery)).allowed, true);
  });

  await t.test('invalid bytes32 query fields', async () => {
    const { sdk, client, state } = fixture();
    for (const bad of [
      { appId: '0x123' as Hex, roleKey, actionKey },
      { appId, roleKey: '0xzzzz' as Hex, actionKey },
      { appId, roleKey, actionKey: '' as Hex },
    ]) {
      await assert.rejects(sdk.readPermissionState(client, bad), AvaReadError);
    }
    assert.equal(state.calls.length, 0);
    assert.equal(state.snapshots, 0);
  });

  await t.test('query scalars, chain and explicit point captured before awaiting RPC', async () => {
    const { sdk, client, state } = fixture();
    const callerQuery = { ...permissionQuery };
    const callerPoint = { blockHash: hash('45'), requireCanonical: true as const };
    state.expectedPoint = { ...callerPoint };
    state.beforeChain = () => {
      callerQuery.appId = hash('91');
      callerQuery.roleKey = hash('92');
      callerQuery.actionKey = hash('93');
      callerPoint.blockHash = hash('94');
      sdk.deployment.chainId = 1;
      sdk.deployment.addresses.authority = address(98);
    };
    assert.deepEqual(await sdk.readPermissionState(client, callerQuery, callerPoint), {
      appId, roleKey, actionKey, allowed: true, revocationEpoch: 3n,
      point: { blockHash: hash('45'), requireCanonical: true },
    });
  });

  for (const stage of ['eth_chainId', 'eth_getBlockByNumber', 'AUTHORITY_MATRIX', 'permissionState']) {
    await t.test(`transport failure at ${stage}`, async () => {
      const { sdk, client, state } = fixture();
      state.fail = stage;
      await assert.rejects(sdk.readPermissionState(client, permissionQuery), error => {
        assert.ok(error instanceof AvaReadError);
        assert.equal(error.code, 'read_unavailable');
        assert.equal(error.message, 'AVA read unavailable');
        assert.equal(error.cause, undefined);
        assert.doesNotMatch(String(error.stack) + JSON.stringify(error), /secret-token|password|private\.invalid/);
        return true;
      });
      state.fail = undefined;
      assert.equal((await sdk.readPermissionState(client, permissionQuery)).allowed, true);
    });
  }

  for (const stage of ['AUTHORITY_MATRIX', 'permissionState']) {
    await t.test(`malformed response at ${stage}`, async () => {
      const { sdk, client, state } = fixture();
      state.malformed = stage;
      await assert.rejects(sdk.readPermissionState(client, permissionQuery), AvaReadError);
      state.malformed = undefined;
      assert.equal((await sdk.readPermissionState(client, permissionQuery)).revocationEpoch, 3n);
    });
  }
});

interface HeightBlockState {
  number: bigint;
  hash: Hex;
  identityLink: Address;
  authorityLink: Address;
  subjectId: Hex;
  contextActive: boolean;
  allowed: boolean;
  revocationEpoch: bigint;
}

function heightFixture() {
  const block0: HeightBlockState = {
    number: 0n,
    hash: hash('01'),
    identityLink: addresses.identities,
    authorityLink: addresses.authority,
    subjectId,
    contextActive: true,
    allowed: true,
    revocationEpoch: 0n,
  };
  const block42A: HeightBlockState = {
    number: 42n,
    hash: hash('c1'),
    identityLink: addresses.identities,
    authorityLink: addresses.authority,
    subjectId,
    contextActive: true,
    allowed: true,
    revocationEpoch: 1n,
  };
  const block42B: HeightBlockState = {
    number: 42n,
    hash: hash('c2'),
    identityLink: addresses.identities,
    authorityLink: addresses.authority,
    subjectId,
    contextActive: true,
    allowed: false,
    revocationEpoch: 2n,
  };
  const canonicalByHeight = new Map<bigint, HeightBlockState>([
    [0n, block0],
    [42n, block42A],
  ]);
  const blocksByHash = new Map<Hex, HeightBlockState>([
    [block0.hash, block0],
    [block42A.hash, block42A],
    [block42B.hash, block42B],
  ]);
  const state = {
    chainId: 31337,
    latest: block42A,
    canonicalByHeight,
    blocksByHash,
    block0,
    block42A,
    block42B,
    strictRequireCanonical: false,
    overrideBlockNumberHex: undefined as Hex | undefined,
    malformed: undefined as string | undefined,
    onEthCall: undefined as ((functionName: string, callIndex: number) => void) | undefined,
    rpcLog: [] as { method: string; params: unknown }[],
    ethCallCount: 0,
  };
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        state.rpcLog.push({ method, params });
        if (method === 'eth_chainId') return `0x${state.chainId.toString(16)}`;
        if (method === 'eth_getBlockByNumber') {
          const [tag] = params as [string, boolean];
          const block = tag === 'latest'
            ? state.latest
            : state.canonicalByHeight.get(BigInt(tag));
          if (!block) return null;
          return {
            hash: block.hash,
            number: state.overrideBlockNumberHex ?? `0x${block.number.toString(16)}`,
            transactions: [],
          };
        }
        assert.equal(method, 'eth_call');
        const [call, blockParam] = params as [{ to: Address; data: Hex }, string | { blockHash: Hex; requireCanonical?: boolean }];
        const name = Object.keys(addresses).find(key => addresses[key as keyof CoreAddresses] === call.to) as keyof CoreAddresses;
        assert.ok(name, `Unexpected target ${call.to}`);
        const abi = avaAbis[name] as Abi;
        const decoded = decodeFunctionData({ abi, data: call.data });
        const args = decoded.args ?? [];
        const callIndex = state.ethCallCount++;
        let block: HeightBlockState | undefined;
        if (typeof blockParam === 'string') {
          block = blockParam === 'latest' ? state.latest : state.canonicalByHeight.get(BigInt(blockParam));
        } else if (blockParam && typeof blockParam === 'object' && 'blockHash' in blockParam) {
          block = state.blocksByHash.get(blockParam.blockHash);
          if (state.strictRequireCanonical && block) {
            const live = state.canonicalByHeight.get(block.number);
            if (!live || live.hash.toLowerCase() !== blockParam.blockHash.toLowerCase()) {
              throw new Error('non-canonical block hash');
            }
          }
        }
        assert.ok(block, `Unknown block parameter ${JSON.stringify(blockParam)}`);
        if (state.malformed === decoded.functionName) return '0x1234';
        let result: unknown;
        switch (decoded.functionName) {
          case 'IDENTITY_REGISTRY': result = block.identityLink; break;
          case 'AUTHORITY_MATRIX': result = block.authorityLink; break;
          case 'subjectOf': result = block.subjectId; break;
          case 'getSubjectContext':
            result = { subjectId: block.subjectId, account, appId, roleKey, active: block.contextActive };
            break;
          case 'isAuthorised':
            result = args[3] === actionKey ? block.allowed : false;
            break;
          case 'permissionState':
            result = [block.allowed, block.revocationEpoch];
            break;
          default: assert.fail(`Unexpected read ${decoded.functionName}`);
        }
        state.onEthCall?.(decoded.functionName, callIndex);
        return encodeFunctionResult({ abi, functionName: decoded.functionName, result: result as never });
      },
    }, { retryCount: 0 }),
  });
  return { sdk: new AvaSdk({ chainId: 31337, addresses: { ...addresses } }), client, state };
}

test('bigint block heights reject same-height reorgs and succeed on retry for readPermissionState and readActorContext', async t => {
  await t.test('readPermissionState rejects same-height reorg at 42n (permissive node -> CanonicalSnapshotChanged) and succeeds on retry', async () => {
    const { sdk, client, state } = heightFixture();
    state.onEthCall = fnName => {
      if (fnName === 'AUTHORITY_MATRIX') state.canonicalByHeight.set(42n, state.block42B);
    };
    await assert.rejects(sdk.readPermissionState(client, permissionQuery, 42n), err => {
      assert.ok(err instanceof CanonicalSnapshotChanged);
      assert.ok(err instanceof AvaReadError);
      assert.equal(err.code, 'read_unavailable');
      return true;
    });

    // Retry after reorg settles at block 42B succeeds with consistent facts from 42B
    state.onEthCall = undefined;
    const settled = await sdk.readPermissionState(client, permissionQuery, 42n);
    assert.deepEqual(settled, {
      appId, roleKey, actionKey, allowed: false, revocationEpoch: 2n,
      point: { blockHash: state.block42B.hash, requireCanonical: true },
    });
  });

  await t.test('readPermissionState rejects same-height reorg at 42n (strict requireCanonical node) and succeeds on retry', async () => {
    const { sdk, client, state } = heightFixture();
    state.strictRequireCanonical = true;
    state.onEthCall = fnName => {
      if (fnName === 'AUTHORITY_MATRIX') state.canonicalByHeight.set(42n, state.block42B);
    };
    await assert.rejects(sdk.readPermissionState(client, permissionQuery, 42n), CanonicalSnapshotChanged);

    state.onEthCall = undefined;
    const settled = await sdk.readPermissionState(client, permissionQuery, 42n);
    assert.deepEqual(settled, {
      appId, roleKey, actionKey, allowed: false, revocationEpoch: 2n,
      point: { blockHash: state.block42B.hash, requireCanonical: true },
    });
  });

  await t.test('readActorContext rejects same-height reorg at 42n (permissive node, strict node, and zeroHash early return) and succeeds on retry', async () => {
    const { sdk, client, state } = heightFixture();
    state.onEthCall = fnName => {
      if (fnName === 'subjectOf') state.canonicalByHeight.set(42n, state.block42B);
    };
    await assert.rejects(sdk.actorContext(client, query, 42n), err => {
      assert.ok(err instanceof CanonicalSnapshotChanged);
      assert.ok(err instanceof AvaReadError);
      return true;
    });

    // Retry after reorg settles at block 42B succeeds with consistent facts from 42B
    state.onEthCall = undefined;
    const settled = await sdk.actorContext(client, query, 42n);
    assert.deepEqual(settled, {
      account, appId, roleKey, subjectId, authority: { roleKey, authorityId: subjectId },
      permissions: [{ actionKey, allowed: false }, { actionKey: otherAction, allowed: false }],
      point: { blockHash: state.block42B.hash, requireCanonical: true },
    });

    // Strict requireCanonical node rejects mid-read
    const strict = heightFixture();
    strict.state.strictRequireCanonical = true;
    strict.state.onEthCall = fnName => {
      if (fnName === 'subjectOf') strict.state.canonicalByHeight.set(42n, strict.state.block42B);
    };
    await assert.rejects(strict.sdk.actorContext(strict.client, query, 42n), CanonicalSnapshotChanged);

    // Even early-return subjectId === zeroHash confirms canonical height before returning
    const zeroCase = heightFixture();
    zeroCase.state.block42A.subjectId = zeroHash;
    zeroCase.state.onEthCall = fnName => {
      if (fnName === 'subjectOf') zeroCase.state.canonicalByHeight.set(42n, zeroCase.state.block42B);
    };
    await assert.rejects(zeroCase.sdk.actorContext(zeroCase.client, query, 42n), CanonicalSnapshotChanged);
  });

  await t.test('normal historical bigint height 42n pins all eth_calls to blockHash and confirms height', async () => {
    const { sdk, client, state } = heightFixture();
    const perm = await sdk.readPermissionState(client, permissionQuery, 42n);
    assert.deepEqual(perm, {
      appId, roleKey, actionKey, allowed: true, revocationEpoch: 1n,
      point: { blockHash: state.block42A.hash, requireCanonical: true },
    });
    const permEthCalls = state.rpcLog.filter(r => r.method === 'eth_call');
    assert.equal(permEthCalls.length, 2);
    for (const call of permEthCalls) {
      assert.deepEqual((call.params as unknown[])[1], { blockHash: state.block42A.hash, requireCanonical: true });
    }

    state.rpcLog.length = 0;
    const actor = await sdk.actorContext(client, query, 42n);
    assert.deepEqual(actor.point, { blockHash: state.block42A.hash, requireCanonical: true });
    assert.equal(actor.permissions[0]!.allowed, true);
    const actorEthCalls = state.rpcLog.filter(r => r.method === 'eth_call');
    for (const call of actorEthCalls) {
      assert.deepEqual((call.params as unknown[])[1], { blockHash: state.block42A.hash, requireCanonical: true });
    }
  });

  await t.test('height 0n is read explicitly as 0x0 and never confused with latest', async () => {
    const { sdk, client, state } = heightFixture();
    const perm0 = await sdk.readPermissionState(client, permissionQuery, 0n);
    assert.deepEqual(perm0, {
      appId, roleKey, actionKey, allowed: true, revocationEpoch: 0n,
      point: { blockHash: state.block0.hash, requireCanonical: true },
    });
    assert.deepEqual(
      state.rpcLog.filter(r => r.method === 'eth_getBlockByNumber').map(r => r.params),
      [['0x0', false], ['0x0', false]],
    );
    assert.ok(!state.rpcLog.some(r => r.method === 'eth_getBlockByNumber' && (r.params as unknown[])[0] === 'latest'));

    state.rpcLog.length = 0;
    const actor0 = await sdk.actorContext(client, query, 0n);
    assert.deepEqual(actor0.point, { blockHash: state.block0.hash, requireCanonical: true });
    assert.deepEqual(
      state.rpcLog.filter(r => r.method === 'eth_getBlockByNumber').map(r => r.params),
      [['0x0', false], ['0x0', false]],
    );
  });

  await t.test('bigint height fails closed on wrong chainId, AUTHORITY_MATRIX mismatch, wrong block number, negative height, and malformed responses', async () => {
    // Wrong chainId
    {
      const { sdk, client, state } = heightFixture();
      state.chainId = 1;
      await assert.rejects(sdk.readPermissionState(client, permissionQuery, 42n), AvaReadError);
      assert.equal(state.rpcLog.filter(r => r.method === 'eth_call').length, 0);
      await assert.rejects(sdk.actorContext(client, query, 42n), AvaReadError);
    }
    // Mismatched AUTHORITY_MATRIX link
    {
      const { sdk, client, state } = heightFixture();
      state.block42A.authorityLink = address(99);
      await assert.rejects(sdk.readPermissionState(client, permissionQuery, 42n), AvaReadError);
      await assert.rejects(sdk.actorContext(client, query, 42n), AvaReadError);
    }
    // Malformed response
    {
      const { sdk, client, state } = heightFixture();
      state.malformed = 'permissionState';
      await assert.rejects(sdk.readPermissionState(client, permissionQuery, 42n), AvaReadError);
      state.malformed = 'getSubjectContext';
      await assert.rejects(sdk.actorContext(client, query, 42n), AvaReadError);
    }
    // Wrong returned block number from RPC
    {
      const { sdk, client, state } = heightFixture();
      state.overrideBlockNumberHex = '0x29';
      await assert.rejects(sdk.readPermissionState(client, permissionQuery, 42n), AvaReadError);
      await assert.rejects(sdk.actorContext(client, query, 42n), AvaReadError);
    }
    // Negative bigint height makes zero RPCs and fails closed
    {
      const { sdk, client, state } = heightFixture();
      await assert.rejects(sdk.readPermissionState(client, permissionQuery, -1n), AvaReadError);
      await assert.rejects(sdk.actorContext(client, query, -1n), AvaReadError);
      assert.equal(state.rpcLog.length, 0);
    }
  });

  await t.test('exact RPC counts confirm zero extra RPCs on default and explicit blockHash read points', async () => {
    const countMethods = (log: { method: string }[]) => {
      const counts: Record<string, number> = {};
      for (const entry of log) counts[entry.method] = (counts[entry.method] ?? 0) + 1;
      return counts;
    };

    // 1. Default (undefined): readPermissionState = 4 RPCs, readActorContext = 8 RPCs
    {
      const { sdk, client, state } = heightFixture();
      await sdk.readPermissionState(client, permissionQuery);
      assert.deepEqual(countMethods(state.rpcLog), {
        eth_chainId: 1,
        eth_getBlockByNumber: 1,
        eth_call: 2,
      });
      state.rpcLog.length = 0;
      await sdk.actorContext(client, query);
      assert.deepEqual(countMethods(state.rpcLog), {
        eth_chainId: 1,
        eth_getBlockByNumber: 1,
        eth_call: 6,
      });
    }

    // 2. Explicit { blockHash, requireCanonical: true }: readPermissionState = 3 RPCs (0 getBlock), readActorContext = 7 RPCs (0 getBlock)
    {
      const { sdk, client, state } = heightFixture();
      const explicitHash: ReadPoint = { blockHash: state.block42A.hash, requireCanonical: true };
      await sdk.readPermissionState(client, permissionQuery, explicitHash);
      assert.deepEqual(countMethods(state.rpcLog), {
        eth_chainId: 1,
        eth_call: 2,
      });
      state.rpcLog.length = 0;
      await sdk.actorContext(client, query, explicitHash);
      assert.deepEqual(countMethods(state.rpcLog), {
        eth_chainId: 1,
        eth_call: 6,
      });
    }

    // 3. Explicit bigint height (42n): readPermissionState = 5 RPCs (pin + confirm), readActorContext = 9 RPCs (pin + confirm)
    {
      const { sdk, client, state } = heightFixture();
      await sdk.readPermissionState(client, permissionQuery, 42n);
      assert.deepEqual(countMethods(state.rpcLog), {
        eth_chainId: 1,
        eth_getBlockByNumber: 2,
        eth_call: 2,
      });
      state.rpcLog.length = 0;
      await sdk.actorContext(client, query, 42n);
      assert.deepEqual(countMethods(state.rpcLog), {
        eth_chainId: 1,
        eth_getBlockByNumber: 2,
        eth_call: 6,
      });
    }
  });
});

const ANVIL_ROOT = privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80');
const FORGE_OUT = resolve(dirname(fileURLToPath(import.meta.url)), '../../..', '.build/out');

interface ForgeArtifact {
  abi: Abi;
  bytecode: Hex;
  linkReferences: Record<string, Record<string, { start: number; length: number }[]>>;
}

async function loadForgeArtifact(solFile: string, contractName: string): Promise<ForgeArtifact> {
  const path = resolve(FORGE_OUT, solFile, `${contractName}.json`);
  assert.ok(existsSync(path), `Missing forge artifact ${path}; run forge build first`);
  const parsed = JSON.parse(await readFile(path, 'utf8')) as {
    abi: Abi;
    bytecode: { object: Hex; linkReferences?: Record<string, Record<string, { start: number; length: number }[]>> };
  };
  return { abi: parsed.abi, bytecode: parsed.bytecode.object, linkReferences: parsed.bytecode.linkReferences ?? {} };
}

function linkBytecode(artifact: ForgeArtifact, linked: Record<string, Address>): Hex {
  let hex = artifact.bytecode.startsWith('0x') ? artifact.bytecode.slice(2) : artifact.bytecode;
  for (const [srcPath, libs] of Object.entries(artifact.linkReferences)) {
    for (const [libName, refs] of Object.entries(libs)) {
      const target = linked[`${srcPath}:${libName}`];
      assert.ok(target, `Missing linked library ${srcPath}:${libName}`);
      const clean = target.slice(2).toLowerCase();
      for (const { start, length } of refs) {
        assert.equal(length, 20);
        hex = hex.slice(0, start * 2) + clean + hex.slice(start * 2 + 40);
      }
    }
  }
  assert.equal(hex.includes('__$'), false, 'Unresolved link placeholder');
  return `0x${hex}` as Hex;
}

async function getFreePort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') return reject(new Error('Failed to bind ephemeral port'));
      srv.close(err => (err ? reject(err) : resolvePort(addr.port)));
    });
  });
}

async function waitForAnvil(rpcUrl: string, expectedChainId: number): Promise<void> {
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
      });
      if (res.ok) {
        const body = (await res.json()) as { result?: Hex };
        if (body.result && Number(BigInt(body.result)) === expectedChainId) return;
      }
    } catch {}
    await new Promise(r => setTimeout(r, 50));
  }
  throw new Error(`Timed out waiting for Anvil at ${rpcUrl}`);
}

test('readPermissionState observes exact live AVAAuthorityMatrix transitions and pinned points on Anvil', async () => {
  const port = await getFreePort();
  const rpcUrl = `http://127.0.0.1:${port}`;
  const anvil = spawn(
    'anvil',
    ['--host', '127.0.0.1', '--port', String(port), '--chain-id', '31337', '--hardfork', 'cancun', '--silent'],
    { stdio: ['ignore', 'ignore', 'pipe'] },
  );
  let stderr = '';
  anvil.stderr.on('data', chunk => { stderr += chunk.toString('utf8'); });

  const stopAnvil = async () => {
    if (anvil.exitCode !== null) return;
    await new Promise<void>(resolveExit => {
      const timer = setTimeout(() => {
        try { anvil.kill('SIGKILL'); } catch {}
        resolveExit();
      }, 3_000);
      anvil.once('exit', () => { clearTimeout(timer); resolveExit(); });
      try { anvil.kill('SIGTERM'); } catch { clearTimeout(timer); resolveExit(); }
    });
  };

  try {
    await waitForAnvil(rpcUrl, 31337);
    const chain: Chain = {
      id: 31337,
      name: 'anvil-permission-state',
      nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
      rpcUrls: { default: { http: [rpcUrl] } },
    };
    const publicClient = createPublicClient({ cacheTime: 0, chain, transport: http(rpcUrl) });
    const walletClient = createWalletClient({ account: ANVIL_ROOT, chain, transport: http(rpcUrl) });

    const [
      correctionLibArt, objValLibArt, reqCompLibArt, reqSupportLibArt, challengeValLibArt,
      applicationsArt, identitiesArt, authorityArt, packagesArt, disclosureArt,
      evidenceArt, routerArt, kernelArt, requestsArt, challengesArt,
    ] = await Promise.all([
      loadForgeArtifact('AVACorrectionDeployment.sol', 'AVACorrectionDeployment'),
      loadForgeArtifact('AVAGovernedObjectValidation.sol', 'AVAGovernedObjectValidation'),
      loadForgeArtifact('AVARequestAllocation.sol', 'AVARequestCompensation'),
      loadForgeArtifact('AVARequestSupportDeployment.sol', 'AVARequestSupportDeployment'),
      loadForgeArtifact('AVAChallengePolicyValidation.sol', 'AVAChallengePolicyValidation'),
      loadForgeArtifact('AVAApplicationRegistry.sol', 'AVAApplicationRegistry'),
      loadForgeArtifact('AVAIdentityRegistry.sol', 'AVAIdentityRegistry'),
      loadForgeArtifact('AVAAuthorityMatrix.sol', 'AVAAuthorityMatrix'),
      loadForgeArtifact('AVACoreRulePackageRegistry.sol', 'AVACoreRulePackageRegistry'),
      loadForgeArtifact('AVADisclosurePolicyRegistry.sol', 'AVADisclosurePolicyRegistry'),
      loadForgeArtifact('AVAEvidenceRegistry.sol', 'AVAEvidenceRegistry'),
      loadForgeArtifact('AVAWorkflowPolicyRouter.sol', 'AVAWorkflowPolicyRouter'),
      loadForgeArtifact('AVAGovernanceKernel.sol', 'AVAGovernanceKernel'),
      loadForgeArtifact('AVARequestAllocation.sol', 'AVARequestAllocation'),
      loadForgeArtifact('AVAChallengeExtension.sol', 'AVAChallengeExtension'),
    ]);

    const deploy = async (artifact: ForgeArtifact, args: readonly unknown[] = [], linked: Record<string, Address> = {}): Promise<Address> => {
      const hash = await walletClient.deployContract({
        abi: artifact.abi,
        bytecode: linkBytecode(artifact, linked),
        args: args as never,
      });
      const receipt = await publicClient.waitForTransactionReceipt({ hash });
      assert.equal(receipt.status, 'success');
      assert.ok(receipt.contractAddress);
      return receipt.contractAddress;
    };

    const linked: Record<string, Address> = {
      'src/core/AVACorrectionDeployment.sol:AVACorrectionDeployment': await deploy(correctionLibArt),
      'src/core/AVAGovernedObjectValidation.sol:AVAGovernedObjectValidation': await deploy(objValLibArt),
      'src/extensions/requests/AVARequestAllocation.sol:AVARequestCompensation': await deploy(reqCompLibArt),
      'src/extensions/requests/AVARequestSupportDeployment.sol:AVARequestSupportDeployment': await deploy(reqSupportLibArt),
      'src/extensions/challenge/AVAChallengePolicyValidation.sol:AVAChallengePolicyValidation': await deploy(challengeValLibArt),
    };

    const applications = await deploy(applicationsArt, [ANVIL_ROOT.address]);
    const identities = await deploy(identitiesArt, [applications]);
    const authority = await deploy(authorityArt, [applications, identities]);
    const packages = await deploy(packagesArt, [applications, authority]);
    const disclosure = await deploy(disclosureArt, [applications, authority]);
    const evidence = await deploy(evidenceArt, [authority, identities, packages, disclosure]);
    const router = await deploy(routerArt, [packages, evidence, disclosure]);
    const kernel = await deploy(kernelArt, [authority, identities, packages, evidence, disclosure, router], linked);
    const requests = await deploy(requestsArt, [kernel], linked);
    const challenges = await deploy(challengesArt, [kernel, authority, identities, packages, evidence], linked);

    const liveSdk = new AvaSdk({
      chainId: 31337,
      addresses: { applications, identities, authority, packages, disclosure, evidence, kernel, requests, challenges },
    });

    const liveApp = keccak256(stringToHex('ava.sdk.permission-epoch.app'));
    const liveRole = keccak256(stringToHex('ava.sdk.permission-epoch.role'));
    const liveAction = keccak256(stringToHex('ava.sdk.permission-epoch.action'));
    const liveQuery = { appId: liveApp, roleKey: liveRole, actionKey: liveAction };

    const regHash = await walletClient.writeContract({
      address: applications,
      abi: avaAbis.applications,
      functionName: 'registerApplication',
      args: [liveApp, keccak256(stringToHex('id')), keccak256(stringToHex('auth')), ANVIL_ROOT.address, 'local:perm-epoch'],
    });
    assert.equal((await publicClient.waitForTransactionReceipt({ hash: regHash })).status, 'success');

    const writePermission = async (allowed: boolean) => {
      const txHash = await walletClient.writeContract({
        address: authority,
        abi: avaAbis.authority,
        functionName: 'setPermission',
        args: [liveApp, liveRole, liveAction, allowed],
      });
      const receipt = await publicClient.waitForTransactionReceipt({ hash: txHash });
      assert.equal(receipt.status, 'success');
      return receipt;
    };

    // 1. Initial state: { allowed: false, revocationEpoch: 0n }
    const s0 = await liveSdk.readPermissionState(publicClient, liveQuery);
    assert.equal(s0.allowed, false);
    assert.equal(s0.revocationEpoch, 0n);

    // 2. First grant: { allowed: true, revocationEpoch: 0n }
    const r1 = await writePermission(true);
    const s1 = await liveSdk.readPermissionState(publicClient, liveQuery);
    assert.equal(s1.allowed, true);
    assert.equal(s1.revocationEpoch, 0n);

    // 3. Repeated grant: { allowed: true, revocationEpoch: 0n }
    await writePermission(true);
    const s2 = await liveSdk.readPermissionState(publicClient, liveQuery);
    assert.equal(s2.allowed, true);
    assert.equal(s2.revocationEpoch, 0n);

    // 4. Real revoke: { allowed: false, revocationEpoch: 1n }
    await writePermission(false);
    const s3 = await liveSdk.readPermissionState(publicClient, liveQuery);
    assert.equal(s3.allowed, false);
    assert.equal(s3.revocationEpoch, 1n);

    // 5. Repeated revoke: { allowed: false, revocationEpoch: 1n }
    await writePermission(false);
    const s4 = await liveSdk.readPermissionState(publicClient, liveQuery);
    assert.equal(s4.allowed, false);
    assert.equal(s4.revocationEpoch, 1n);

    // 6. Restore: { allowed: true, revocationEpoch: 1n }
    await writePermission(true);
    const s5 = await liveSdk.readPermissionState(publicClient, liveQuery);
    assert.equal(s5.allowed, true);
    assert.equal(s5.revocationEpoch, 1n);

    // 7. Same-batch [revoke, restore]: { allowed: true, revocationEpoch: 2n }
    const batchHash = await walletClient.writeContract({
      address: authority,
      abi: avaAbis.authority,
      functionName: 'setPermissions',
      args: [liveApp, [
        { roleKey: liveRole, actionKey: liveAction, allowed: false },
        { roleKey: liveRole, actionKey: liveAction, allowed: true },
      ]],
    });
    assert.equal((await publicClient.waitForTransactionReceipt({ hash: batchHash })).status, 'success');
    const s6 = await readPermissionState(liveSdk, publicClient, liveQuery);
    assert.equal(s6.allowed, true);
    assert.equal(s6.revocationEpoch, 2n);

    // Historical pinned-point read preserves earlier snapshot state
    const pinnedEarly = await liveSdk.readPermissionState(publicClient, liveQuery, s1.point);
    assert.equal(pinnedEarly.allowed, true);
    assert.equal(pinnedEarly.revocationEpoch, 0n);
    assert.deepEqual(pinnedEarly.point, s1.point);

    // Historical bigint block-height read pins to the exact canonical block hash of r1
    const byHeight = await liveSdk.readPermissionState(publicClient, liveQuery, r1.blockNumber);
    assert.equal(byHeight.allowed, true);
    assert.equal(byHeight.revocationEpoch, 0n);
    assert.deepEqual(byHeight.point, { blockHash: r1.blockHash, requireCanonical: true });

    // Fail closed when configured authority address does not match kernel.AUTHORITY_MATRIX()
    const mismatchedSdk = new AvaSdk({
      chainId: 31337,
      addresses: { ...liveSdk.deployment.addresses, authority: identities },
    });
    await assert.rejects(mismatchedSdk.readPermissionState(publicClient, liveQuery), AvaReadError);
  } catch (err) {
    if (stderr) throw new Error(`${err instanceof Error ? err.message : String(err)}\nAnvil stderr: ${stderr}`);
    throw err;
  } finally {
    await stopAnvil();
  }
});

test('readActorContext validates inputs before RPC and deduplicates mixed-case actionKeys', async () => {
  const { sdk, client, state } = fixture();
  state.canonical = zeroHash;
  for (const bad of [
    null,
    { account: 'not-an-address', appId, roleKey },
    { account, appId: '0x1234', roleKey },
    { account, appId, roleKey: '0xzzzz' },
    { account, appId, roleKey, actionKeys: 'not-an-array' },
    { account, appId, roleKey, actionKeys: ['0x1234'] },
  ]) {
    await assert.rejects(sdk.actorContext(client, bad as never), AvaReadError);
  }
  assert.equal(state.calls.length, 0);
  assert.equal(state.snapshots, 0);

  // Mixed-case duplicates of the same actionKey must issue a single isAuthorised call and preserve requested entries.
  state.canonical = subjectId;
  const upperAction = `0x${actionKey.slice(2).toUpperCase()}` as Hex;
  const result = await sdk.actorContext(client, { account, appId, roleKey, actionKeys: [actionKey, upperAction] });
  assert.deepEqual(result.permissions, [
    { actionKey, allowed: true },
    { actionKey: upperAction, allowed: true },
  ]);
  assert.equal(state.calls.filter(c => c.name === 'isAuthorised').length, 1);
});
