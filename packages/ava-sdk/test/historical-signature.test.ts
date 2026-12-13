import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createPublicClient, custom, decodeFunctionData, encodeErrorResult, hashMessage, parseAbi, toHex, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import * as sdk from '../src/index.ts';

const saved = { blockNumber: 41n, blockHash: `0x${'ab'.repeat(32)}` as Hex, timestamp: 100n };
const review = { blockNumber: 42n, blockHash: `0x${'cd'.repeat(32)}` as Hex, timestamp: 102n };
const point = { blockHash: saved.blockHash, requireCanonical: true };
const wallet = privateKeyToAccount(`0x${'42'.repeat(32)}`);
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
  const otherSigner = privateKeyToAccount(`0x${'43'.repeat(32)}`);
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
