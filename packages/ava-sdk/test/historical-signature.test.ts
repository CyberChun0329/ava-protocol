import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createPublicClient, custom, decodeFunctionData, encodeErrorResult, hashMessage, parseAbi, toHex, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import * as sdk from '../src/index.ts';

const saved = { blockNumber: 41n, blockHash: `0x${'ab'.repeat(32)}` as Hex, timestamp: 100n };
const review = { blockNumber: 42n, blockHash: `0x${'cd'.repeat(32)}` as Hex, timestamp: 102n };
const point = { blockHash: saved.blockHash, requireCanonical: true };
const wallet = privateKeyToAccount(generatePrivateKey());
const message = 'I confirm this archived record.';
const contract = '0x0000000000000000000000000000000000001122';
const contractSignature = '0xab00cd';
const contractWallet = parseAbi(['function isValidSignature(bytes32 hash, bytes signature) view returns (bytes4)']);
const differentHash = `0x${'ef'.repeat(32)}` as Hex;

function rpc() {
  const blocks = new Map([saved, review].map(block => [toHex(block.blockNumber), {
    hash: block.blockHash, number: toHex(block.blockNumber), timestamp: toHex(block.timestamp), transactions: [],
  }]));
  const state: { code: Hex; magic: string; offchainRequests: number; call?: () => Hex } = {
    code: '0x', magic: '1626ba7e', offchainRequests: 0,
  };
  const client = createPublicClient({ cacheTime: 0, ccipRead: { async request() {
    state.offchainRequests++;
    return '0x';
  } }, transport: custom({ request: async ({ method, params }) => {
    if (method === 'eth_getCode') {
      assert.deepEqual(params, [state.code === '0x' ? wallet.address : contract, point]);
      return state.code;
    }
    if (method === 'eth_call') {
      const [request, block] = params as [{ to: string; data: Hex }, unknown];
      assert.equal(request.to, contract);
      assert.deepEqual(block, point);
      assert.deepEqual(decodeFunctionData({ abi: contractWallet, data: request.data }), {
        functionName: 'isValidSignature',
        args: ['0x33f9042dced2ca65a82a9016c84b4ff8487f9e0a5c3044b341119354d52b4e0c', contractSignature],
      });
      return state.call ? state.call() : `0x${state.magic}${'0'.repeat(56)}`;
    }
    assert.equal(method, 'eth_getBlockByNumber');
    return blocks.get((params as [Hex])[0]) ?? null;
  } }, { retryCount: 0 }) });
  return { client, blocks, state };
}

test('a saved canonical checkpoint reopens a hash-pinned read point within the review checkpoint', async () => {
  const { client } = rpc();
  assert.deepEqual(await sdk.readHistoricalCheckpoint(client, saved, review), { ...saved, point });
  assert.deepEqual(await sdk.readHistoricalCheckpoint(client, saved, saved), { ...saved, point });
});

test('an EOA signature verifies only the exact message and signer at its historical block', async () => {
  const { client } = rpc();
  const signature = await wallet.signMessage({ message });
  const input = { account: wallet.address, message, signature, checkpoint: saved };
  assert.equal(await sdk.verifyHistoricalMessageSignature(client, input), true);
  assert.equal(await sdk.verifyHistoricalMessageSignature(client, { ...input, message: `${message} Edited` }), false);
  const otherSigner = privateKeyToAccount(generatePrivateKey());
  assert.equal(await sdk.verifyHistoricalMessageSignature(client, {
    ...input, signature: await otherSigner.signMessage({ message }),
  }), false);
});

test('an ERC-1271 wallet accepts only the magic value from the same hash as the code read', async () => {
  const { client, state } = rpc();
  state.code = '0x6000';
  const input = { account: contract, message, signature: contractSignature, checkpoint: saved } as const;
  assert.equal(await sdk.verifyHistoricalMessageSignature(client, input), true);
  state.magic = 'ffffffff';
  assert.equal(await sdk.verifyHistoricalMessageSignature(client, input), false);
});

test('a reported ERC-1271 revert is invalid while an RPC failure remains unavailable', async () => {
  const { client, state } = rpc();
  state.code = '0x6000';
  const input = { account: contract, message, signature: contractSignature, checkpoint: saved } as const;
  state.call = () => { throw Object.assign(new Error('execution reverted'), { code: 3, data: '0x' }); };
  assert.equal(await sdk.verifyHistoricalMessageSignature(client, input), false);
  state.call = () => { throw Object.assign(new Error('PRIVATE_RPC_SECRET'), { code: -32603 }); };
  await assert.rejects(sdk.verifyHistoricalMessageSignature(client, input), {
    name: 'AvaHistoricalVerificationError', code: 'read_unavailable', message: 'AVA historical verification read_unavailable',
  });
  delete state.call;
  assert.equal(await sdk.verifyHistoricalMessageSignature(client, input), true);
});

test('ERC-1271 verification never dispatches an offchain lookup or a callback at another block', async () => {
  const { client, state } = rpc();
  state.code = '0x6000';
  const abi = parseAbi(['error OffchainLookup(address sender, string[] urls, bytes callData, bytes4 callbackFunction, bytes extraData)']);
  const data = encodeErrorResult({ abi, errorName: 'OffchainLookup',
    args: [contract, ['https://example.invalid/{data}'], '0xab', '0x12345678', '0x'] });
  state.call = () => { throw Object.assign(new Error('execution reverted'), { code: 3, data }); };
  assert.equal(await sdk.verifyHistoricalMessageSignature(client, {
    account: contract, message, signature: contractSignature, checkpoint: saved,
  }), false);
  assert.equal(state.offchainRequests, 0);
});

test('historical checkpoint checks distinguish incoherent metadata, stale hashes, and missing reads', async () => {
  const { client, blocks } = rpc();
  await assert.rejects(sdk.readHistoricalCheckpoint(client, { ...saved, timestamp: 103n }, review),
    { code: 'outside_review' });
  await assert.rejects(sdk.readHistoricalCheckpoint(client, review, saved), { code: 'outside_review' });
  await assert.rejects(sdk.readHistoricalCheckpoint(client, { ...saved, timestamp: 99n }, review),
    { code: 'checkpoint_mismatch' });
  await assert.rejects(sdk.readHistoricalCheckpoint(client, saved, { ...review, blockHash: differentHash }),
    { code: 'orphaned' });
  await assert.rejects(sdk.readHistoricalCheckpoint(client, { ...saved, blockHash: differentHash }, review),
    { code: 'orphaned' });
  blocks.delete(toHex(saved.blockNumber));
  await assert.rejects(sdk.readHistoricalCheckpoint(client, saved, review), { code: 'read_unavailable' });
});

test('a confirmed reorg invalidates a saved signature before or during wallet reads', async () => {
  const { client, state, blocks } = rpc();
  const number = toHex(saved.blockNumber);
  const original = blocks.get(number)!;
  const replacement = { ...original, hash: differentHash };
  state.code = '0x6000';
  const input = { account: contract, message, signature: contractSignature, checkpoint: saved } as const;
  blocks.set(number, replacement);
  await assert.rejects(sdk.verifyHistoricalMessageSignature(client, input), { code: 'orphaned' });
  for (const fail of [false, true]) {
    blocks.set(number, original);
    state.call = () => {
      blocks.set(number, replacement);
      if (fail) throw Object.assign(new Error('rpc rejected canonical block'), { code: -32603 });
      return `0x1626ba7e${'0'.repeat(56)}`;
    };
    await assert.rejects(sdk.verifyHistoricalMessageSignature(client, input), { code: 'orphaned' });
  }
});

test('historical verification snapshots caller data before an asynchronous read', async () => {
  const { client } = rpc();
  const input = { account: wallet.address, message, signature: await wallet.signMessage({ message }), checkpoint: { ...saved } };
  const result = sdk.verifyHistoricalMessageSignature(client, input);
  input.message = 'Different message';
  input.checkpoint.blockHash = differentHash;
  assert.equal(await result, true);
});

test('EOA historical verification rejects high-s malleable and non-27/28 signatures and supports EIP-7702 delegated EOAs', async () => {
  const { client, state } = rpc();
  const canonicalSig = await wallet.signMessage({ message });
  const r = canonicalSig.slice(2, 66);
  const s = BigInt(`0x${canonicalSig.slice(66, 130)}`);
  const v = Number.parseInt(canonicalSig.slice(130, 132), 16);
  const secp256k1N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const highS = (secp256k1N - s).toString(16).padStart(64, '0');
  const flippedV = (v === 27 ? 28 : 27).toString(16).padStart(2, '0');
  const malleableSig = `0x${r}${highS}${flippedV}` as Hex;
  const zeroVSig = `0x${r}${canonicalSig.slice(66, 130)}${(v - 27).toString(16).padStart(2, '0')}` as Hex;

  assert.equal(await sdk.verifyHistoricalMessageSignature(client, {
    account: wallet.address, message, signature: malleableSig, checkpoint: saved,
  }), false);
  assert.equal(await sdk.verifyHistoricalMessageSignature(client, {
    account: wallet.address, message, signature: zeroVSig, checkpoint: saved,
  }), false);

  // EIP-7702 delegated EOA carries 0xef0100<20-byte-delegate> code while retaining valid EOA ECDSA signatures.
  const delegatedCode = `0xef0100${'11'.repeat(20)}` as Hex;
  let erc1271Calls = 0;
  const delegatedClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_getCode') return delegatedCode;
        if (method === 'eth_call') {
          erc1271Calls++;
          return `0x${state.magic}${'0'.repeat(56)}`;
        }
        assert.equal(method, 'eth_getBlockByNumber');
        const num = (params as [Hex])[0];
        return num === toHex(saved.blockNumber)
          ? { hash: saved.blockHash, number: toHex(saved.blockNumber), timestamp: toHex(saved.timestamp), transactions: [] }
          : null;
      },
    }, { retryCount: 0 }),
  });
  assert.equal(await sdk.verifyHistoricalMessageSignature(delegatedClient, {
    account: wallet.address, message, signature: canonicalSig, checkpoint: saved,
  }), true);
  assert.equal(erc1271Calls, 0, 'EIP-7702 EOA signature should verify via ECDSA without ERC-1271 fallback');
  // Non-EOA contract signature on the same delegated address still falls back to ERC-1271.
  assert.equal(await sdk.verifyHistoricalMessageSignature(delegatedClient, {
    account: wallet.address, message, signature: contractSignature, checkpoint: saved,
  }), true);
  assert.equal(erc1271Calls, 1);
});

test('verifyHistoricalDigestSignature enforces invalid_input checks and verifies EOA and ERC-1271 digest signatures', async () => {
  const { client, state } = rpc();
  const digest = hashMessage(message);
  const eoaSig = await wallet.signMessage({ message });

  for (const invalid of [
    null,
    'not-an-object',
    { account: 'not-an-address', digest, signature: eoaSig, checkpoint: saved },
    { account: wallet.address, digest: '0x1234', signature: eoaSig, checkpoint: saved },
    { account: wallet.address, digest: `0x${'gg'.repeat(32)}`, signature: eoaSig, checkpoint: saved },
    { account: wallet.address, digest, signature: 'not-hex', checkpoint: saved },
    { account: wallet.address, digest, signature: '0x123', checkpoint: saved },
    { account: wallet.address, digest, signature: eoaSig, checkpoint: null },
  ]) {
    await assert.rejects(
      sdk.verifyHistoricalDigestSignature(client, invalid as unknown as sdk.HistoricalDigestInput),
      { name: 'AvaHistoricalVerificationError', code: 'invalid_input' },
    );
  }

  assert.equal(await sdk.verifyHistoricalDigestSignature(client, {
    account: wallet.address, digest, signature: eoaSig, checkpoint: saved,
  }), true);
  assert.equal(await sdk.verifyHistoricalDigestSignature(client, {
    account: wallet.address, digest: differentHash, signature: eoaSig, checkpoint: saved,
  }), false);

  state.code = '0x6000';
  assert.equal(await sdk.verifyHistoricalDigestSignature(client, {
    account: contract, digest, signature: contractSignature, checkpoint: saved,
  }), true);
  state.magic = 'ffffffff';
  assert.equal(await sdk.verifyHistoricalDigestSignature(client, {
    account: contract, digest, signature: contractSignature, checkpoint: saved,
  }), false);
});

test('readHistoricalCheckpoint brackets historical reads sequentially between boundary checks to reject single-reorg forks', async () => {
  const blocks = new Map([saved, review].map(block => [toHex(block.blockNumber), {
    hash: block.blockHash, number: toHex(block.blockNumber), timestamp: toHex(block.timestamp), transactions: [],
  }]));
  const trace: string[] = [];
  let inFlight = 0;
  let maxInFlight = 0;
  const sequentialClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        assert.equal(method, 'eth_getBlockByNumber');
        const num = (params as [Hex])[0];
        const label = num === toHex(review.blockNumber) ? 'boundary' : 'historical';
        inFlight += 1;
        maxInFlight = Math.max(maxInFlight, inFlight);
        trace.push(`start:${label}`);
        try {
          await new Promise<void>(resolve => setTimeout(resolve, 10));
          return blocks.get(num) ?? null;
        } finally {
          trace.push(`end:${label}`);
          inFlight -= 1;
        }
      },
    }, { retryCount: 0 }),
  });

  const snapshot = await sdk.readHistoricalCheckpoint(sequentialClient, saved, review);
  assert.deepEqual(snapshot, { ...saved, point });
  assert.equal(maxInFlight, 1, 'boundary -> historical -> boundary checks must not overlap');
  assert.deepEqual(trace, [
    'start:boundary', 'end:boundary',
    'start:historical', 'end:historical',
    'start:boundary', 'end:boundary',
  ]);

  // A single monotonic reorg from Fork A (has saved) to Fork B (has review) must fail on the leading boundary check.
  let fork: 'A' | 'B' = 'A';
  const reorgClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ params }) => {
        const num = (params as [Hex])[0];
        if (num === toHex(review.blockNumber)) {
          return {
            hash: fork === 'A' ? differentHash : review.blockHash,
            number: toHex(review.blockNumber),
            timestamp: toHex(review.timestamp),
            transactions: [],
          };
        }
        fork = 'B';
        return {
          hash: saved.blockHash,
          number: toHex(saved.blockNumber),
          timestamp: toHex(saved.timestamp),
          transactions: [],
        };
      },
    }, { retryCount: 0 }),
  });
  await assert.rejects(
    sdk.readHistoricalCheckpoint(reorgClient, saved, review),
    { name: 'AvaHistoricalVerificationError', code: 'orphaned' },
  );
});

test('ERC-1271 fallback returning 0x or truncated bytes evaluates to false instead of read_unavailable', async () => {
  const { client, state } = rpc();
  state.code = '0x6000';
  const input = { account: contract, message, signature: contractSignature, checkpoint: saved } as const;

  // Empty fallback (0x -> ContractFunctionZeroDataError) returns false.
  state.call = () => '0x';
  assert.equal(await sdk.verifyHistoricalMessageSignature(client, input), false);

  // Truncated non-empty fallback (< 32 bytes -> AbiDecodingDataSizeTooSmallError) returns false.
  state.call = () => '0x1234';
  assert.equal(await sdk.verifyHistoricalMessageSignature(client, input), false);

  // Genuine RPC transport failure still classifies as read_unavailable.
  state.call = () => { throw Object.assign(new Error('upstream timeout'), { code: -32603 }); };
  await assert.rejects(sdk.verifyHistoricalMessageSignature(client, input), {
    name: 'AvaHistoricalVerificationError', code: 'read_unavailable',
  });
});

test('ERC-1271 historical verification preserves prototype-wrapped and class-instance PublicClients while keeping ccipRead disabled', async () => {
  const { client, state } = rpc();
  state.code = '0x6000';
  const input = { account: contract, message, signature: contractSignature, checkpoint: saved } as const;

  // 1. Prototype-wrapped client via Object.create(client) has no own `request` / `transport` / `chain`.
  const protoWrapped = Object.create(client) as typeof client;
  assert.equal(Object.hasOwn(protoWrapped, 'request'), false);
  assert.equal(await sdk.verifyHistoricalMessageSignature(protoWrapped, input), true);
  state.magic = 'ffffffff';
  assert.equal(await sdk.verifyHistoricalMessageSignature(protoWrapped, input), false);
  state.magic = '1626ba7e';

  // 1b. Frozen client with non-writable own properties also works without throwing on property shadowing.
  const frozenClient = Object.freeze({ ...client }) as typeof client;
  assert.equal(await sdk.verifyHistoricalMessageSignature(frozenClient, input), true);

  // 2. Class-instance client where request/getBlock/getCode/transport/ccipRead live on the prototype.
  class ClassPublicClient {
    get chain() { return client.chain; }
    get transport() { return client.transport; }
    get ccipRead() { return client.ccipRead; }
    request(args: Parameters<typeof client.request>[0]) { return client.request(args); }
    getBlock(args: Parameters<typeof client.getBlock>[0]) { return client.getBlock(args); }
    getCode(args: Parameters<typeof client.getCode>[0]) { return client.getCode(args); }
  }
  const instanceClient = new ClassPublicClient() as unknown as typeof client;
  assert.equal(Object.hasOwn(instanceClient, 'request'), false);
  assert.equal(await sdk.verifyHistoricalMessageSignature(instanceClient, input), true);

  // OffchainLookup revert still does NOT dispatch inherited ccipRead on prototype-wrapped or class-instance clients.
  const abi = parseAbi(['error OffchainLookup(address sender, string[] urls, bytes callData, bytes4 callbackFunction, bytes extraData)']);
  const data = encodeErrorResult({
    abi,
    errorName: 'OffchainLookup',
    args: [contract, ['https://example.invalid/{data}'], '0xab', '0x12345678', '0x'],
  });
  state.call = () => { throw Object.assign(new Error('execution reverted'), { code: 3, data }); };
  assert.equal(await sdk.verifyHistoricalMessageSignature(protoWrapped, input), false);
  assert.equal(await sdk.verifyHistoricalMessageSignature(instanceClient, input), false);
  assert.equal(state.offchainRequests, 0);
  // Original clients remain unmutated.
  assert.equal(Object.hasOwn(protoWrapped, 'ccipRead'), false);
  assert.equal(Object.hasOwn(instanceClient, 'ccipRead'), false);
});

test('verifyHistoricalDigestSignature inside withCanonicalSnapshot skips redundant checkpoint RPCs while preserving reorg detection and standalone checks', async () => {
  const erc6492Magic = '6492'.repeat(16);
  const erc6492Sig = `0x${'ab'.repeat(40)}${erc6492Magic}` as Hex;
  const digest = hashMessage(message);
  const eoaSig = await wallet.signMessage({ message });

  let latestBlock = {
    hash: saved.blockHash,
    number: toHex(saved.blockNumber),
    timestamp: toHex(saved.timestamp),
    transactions: [] as Hex[],
  };
  let byNumberBlock = latestBlock;
  let getBlockByNumberCalls = 0;
  let codeValue: Hex = '0x6000';
  let onCall: (() => Hex | Promise<Hex>) | undefined;

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_getBlockByNumber') {
          getBlockByNumberCalls += 1;
          const tag = (params as [string])[0];
          return tag === 'latest' ? latestBlock : byNumberBlock;
        }
        if (method === 'eth_getCode') return codeValue;
        if (method === 'eth_call') {
          if (onCall) return onCall();
          const [req] = params as [{ to?: string; data: Hex }];
          return req.to ? `0x1626ba7e${'0'.repeat(56)}` : '0x01';
        }
        throw new Error(`Unexpected method ${method}`);
      },
    }, { retryCount: 0 }),
  });

  // 1. Inside withCanonicalSnapshot: EOA, ERC-1271, and ERC-6492 each use only 2 getBlock calls total (latest + trailing confirm).
  let escapedSnapshot!: sdk.CanonicalSnapshot;
  getBlockByNumberCalls = 0;
  const eoaOk = await sdk.withCanonicalSnapshot(client, async snap => {
    escapedSnapshot = snap;
    return sdk.verifyHistoricalDigestSignature(client, {
      account: wallet.address, digest, signature: eoaSig, checkpoint: snap,
    });
  });
  assert.equal(eoaOk, true);
  assert.equal(getBlockByNumberCalls, 2);

  getBlockByNumberCalls = 0;
  const erc1271Ok = await sdk.withCanonicalSnapshot(client, snap =>
    sdk.verifyHistoricalDigestSignature(client, {
      account: contract, digest, signature: contractSignature, checkpoint: snap,
    }),
  );
  assert.equal(erc1271Ok, true);
  assert.equal(getBlockByNumberCalls, 2);

  getBlockByNumberCalls = 0;
  const erc6492Ok = await sdk.withCanonicalSnapshot(client, snap =>
    sdk.verifyHistoricalDigestSignature(client, {
      account: contract, digest, signature: erc6492Sig, checkpoint: snap, allowCounterfactualErc6492: true,
    }),
  );
  assert.equal(erc6492Ok, true);
  assert.equal(getBlockByNumberCalls, 2);

  // Conflicting timestamp on the trailing height read rejects the outer withCanonicalSnapshot with AvaReadError (2 getBlock calls).
  byNumberBlock = { ...latestBlock, timestamp: toHex(saved.timestamp + 2n) };
  getBlockByNumberCalls = 0;
  await assert.rejects(
    sdk.withCanonicalSnapshot(client, snap =>
      sdk.verifyHistoricalDigestSignature(client, {
        account: wallet.address, digest, signature: eoaSig, checkpoint: snap,
      }),
    ),
    error => error instanceof sdk.AvaReadError && error.name === 'AvaReadError',
  );
  assert.equal(getBlockByNumberCalls, 2);
  byNumberBlock = latestBlock;

  // 2. Reorg during ERC-1271 or ERC-6492 verification (including mid-read RPC error) inside withCanonicalSnapshot fails closed with CanonicalSnapshotChanged.
  for (const allow6492 of [false, true]) {
    for (const failRpc of [false, true]) {
      byNumberBlock = latestBlock;
      onCall = () => {
        byNumberBlock = { ...latestBlock, hash: differentHash };
        if (failRpc) throw Object.assign(new Error('block pruned on reorg'), { code: -32603 });
        return allow6492 ? '0x01' : `0x1626ba7e${'0'.repeat(56)}`;
      };
      await assert.rejects(
        sdk.withCanonicalSnapshot(client, snap =>
          sdk.verifyHistoricalDigestSignature(client, {
            account: contract,
            digest,
            signature: allow6492 ? erc6492Sig : contractSignature,
            checkpoint: snap,
            allowCounterfactualErc6492: allow6492,
          }),
        ),
        error => error instanceof sdk.CanonicalSnapshotChanged,
      );
    }
  }
  onCall = undefined;

  // 3. Detached/un-awaited verification started inside withCanonicalSnapshot that outlives the callback still runs trailing checkpoint recheck and rejects on reorg.
  for (const allow6492 of [false, true]) {
    byNumberBlock = latestBlock;
    let releaseCall!: () => void;
    const callGate = new Promise<void>(resolve => { releaseCall = resolve; });
    onCall = async () => {
      await callGate;
      return allow6492 ? '0x01' : `0x1626ba7e${'0'.repeat(56)}`;
    };
    const detached = await sdk.withCanonicalSnapshot(client, async snap => ({
      pending: sdk.verifyHistoricalDigestSignature(client, {
        account: contract,
        digest,
        signature: allow6492 ? erc6492Sig : contractSignature,
        checkpoint: snap,
        allowCounterfactualErc6492: allow6492,
      }),
    }));
    // Reorg occurs AFTER withCanonicalSnapshot finished its own trailing confirmCanonicalSnapshot.
    byNumberBlock = { ...latestBlock, hash: differentHash };
    releaseCall();
    await assert.rejects(detached.pending, { name: 'AvaHistoricalVerificationError', code: 'orphaned' });
  }
  onCall = undefined;

  // 4. Different PublicClient inside withCanonicalSnapshot still performs full leading and trailing checkpoint checks.
  byNumberBlock = latestBlock;
  let otherClientBlockCalls = 0;
  const otherClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method }) => {
        if (method === 'eth_getBlockByNumber') {
          otherClientBlockCalls += 1;
          return byNumberBlock;
        }
        if (method === 'eth_getCode') return codeValue;
        if (method === 'eth_call') return `0x1626ba7e${'0'.repeat(56)}`;
        throw new Error(`Unexpected method ${method}`);
      },
    }, { retryCount: 0 }),
  });
  getBlockByNumberCalls = 0;
  const crossClientOk = await sdk.withCanonicalSnapshot(client, snap =>
    sdk.verifyHistoricalDigestSignature(otherClient, {
      account: contract, digest, signature: contractSignature, checkpoint: snap,
    }),
  );
  assert.equal(crossClientOk, true);
  assert.equal(getBlockByNumberCalls, 2);
  assert.equal(otherClientBlockCalls, 2, 'different PublicClient must run leading and trailing checkpoint checks');

  // 5. Reusing the escaped snapshot AFTER withCanonicalSnapshot returns, or passing a shallow clone, runs full checkpoint verification.
  byNumberBlock = { ...latestBlock, hash: differentHash };
  await assert.rejects(
    sdk.verifyHistoricalDigestSignature(client, {
      account: contract, digest, signature: contractSignature, checkpoint: escapedSnapshot,
    }),
    { name: 'AvaHistoricalVerificationError', code: 'orphaned' },
  );

  byNumberBlock = latestBlock;
  getBlockByNumberCalls = 0;
  const clonedOk = await sdk.withCanonicalSnapshot(client, snap =>
    sdk.verifyHistoricalDigestSignature(client, {
      account: contract, digest, signature: contractSignature, checkpoint: { ...snap },
    }),
  );
  assert.equal(clonedOk, true);
  assert.equal(getBlockByNumberCalls, 4, 'cloned snapshot must still perform leading and trailing checkpoint checks');
});

test('counterfactual ERC-6492 accepts only 0x01/0x00 and rejects malformed output and non-revert RPC errors', async () => {
  const erc6492Sig = `0x${'12'.repeat(64)}${'6492'.repeat(16)}` as Hex;
  const digest = hashMessage(message);
  let respond!: () => unknown;
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method }) => {
        if (method === 'eth_getBlockByNumber') {
          return { hash: saved.blockHash, number: toHex(saved.blockNumber), timestamp: toHex(saved.timestamp), transactions: [] };
        }
        if (method === 'eth_getCode') return '0x';
        assert.equal(method, 'eth_call');
        return respond();
      },
    }, { retryCount: 0 }),
  });
  const input = {
    account: contract,
    digest,
    signature: erc6492Sig,
    checkpoint: saved,
    allowCounterfactualErc6492: true,
  } as const;

  respond = () => '0x01';
  assert.equal(await sdk.verifyHistoricalDigestSignature(client, input), true);
  respond = () => '0x00';
  assert.equal(await sdk.verifyHistoricalDigestSignature(client, input), false);
  respond = () => { throw Object.assign(new Error('execution reverted: bad sig'), { code: -32000 }); };
  assert.equal(await sdk.verifyHistoricalDigestSignature(client, input), false);

  for (const badResult of ['0x', '0x02', '0x0001', '0X01', null, 1]) {
    respond = () => badResult;
    await assert.rejects(
      sdk.verifyHistoricalDigestSignature(client, input),
      { name: 'AvaHistoricalVerificationError', code: 'read_unavailable' },
    );
  }
  for (const nonRevert of [
    Object.assign(new Error('execution reverted'), { code: -32603 }),
    Object.assign(new Error('header not found: execution reverted'), { code: -32000 }),
  ]) {
    respond = () => { throw nonRevert; };
    await assert.rejects(
      sdk.verifyHistoricalDigestSignature(client, input),
      { name: 'AvaHistoricalVerificationError', code: 'read_unavailable' },
    );
  }
});

test('verifyHistoricalDigestSignature returns read_unavailable on non-2xx revert payloads for ERC-1271 and ERC-6492', async () => {
  const { BaseError, ContractFunctionRevertedError, RpcRequestError } = await import('viem');
  const erc6492Sig = `0x${'12'.repeat(64)}${'6492'.repeat(16)}` as Hex;
  const digest = hashMessage(message);
  let codeValue: Hex = '0x6000';
  let callError!: unknown;

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method }) => {
        if (method === 'eth_getBlockByNumber') {
          return { hash: saved.blockHash, number: toHex(saved.blockNumber), timestamp: toHex(saved.timestamp), transactions: [] };
        }
        if (method === 'eth_getCode') return codeValue;
        assert.equal(method, 'eth_call');
        throw callError;
      },
    }, { retryCount: 0 }),
  });

  const revertData = encodeErrorResult({ abi: parseAbi(['error Error(string)']), errorName: 'Error', args: ['bad sig'] });
  const makeNon2xxRpc = (status: 502 | 503, code: 3 | -32603) => {
    const rpcErr = new RpcRequestError({
      body: {},
      error: { code, message: 'execution reverted', data: revertData },
      url: 'https://rpc.invalid',
    });
    Object.defineProperty(rpcErr, 'status', { value: status, configurable: true });
    return rpcErr;
  };

  for (const status of [502, 503] as const) {
    for (const code of [3, -32603] as const) {
      const rpcErr = makeNon2xxRpc(status, code);
      const wrapped = new ContractFunctionRevertedError({
        abi: contractWallet,
        data: revertData,
        functionName: 'isValidSignature',
      });
      Object.defineProperty(wrapped, 'cause', { value: rpcErr, configurable: true });

      // ERC-1271 path
      codeValue = '0x6000';
      for (const err of [rpcErr, new BaseError('proxy fault', { cause: wrapped })]) {
        callError = err;
        await assert.rejects(
          sdk.verifyHistoricalDigestSignature(client, {
            account: contract, digest, signature: contractSignature, checkpoint: saved,
          }),
          { name: 'AvaHistoricalVerificationError', code: 'read_unavailable' },
        );
      }

      // Counterfactual ERC-6492 path (both BaseError and raw non-BaseError object)
      codeValue = '0x';
      for (const err of [
        rpcErr,
        new BaseError('proxy fault', { cause: wrapped }),
        Object.assign(new Error('execution reverted'), { code: 3, status }),
      ]) {
        callError = err;
        await assert.rejects(
          sdk.verifyHistoricalDigestSignature(client, {
            account: contract, digest, signature: erc6492Sig, checkpoint: saved, allowCounterfactualErc6492: true,
          }),
          { name: 'AvaHistoricalVerificationError', code: 'read_unavailable' },
        );
      }
    }
  }
});
