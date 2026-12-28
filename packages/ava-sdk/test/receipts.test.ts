import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createPublicClient, custom, encodeAbiParameters, encodeEventTopics, parseAbi, toHex,
  type Abi, type Address, type Hex, type PublicClient } from 'viem';
import { readCanonicalEvent, readCreatedId, readCreatedIdPair, AvaReceiptError, type CreatedIdInput } from '../src/receipts.ts';
import type { CreatedBytes32IdInput, CreatedIdReceipt } from '../src/index.ts';

const abi = parseAbi(['event Created(uint256 indexed id, address owner)']);
const emitter = '0x0000000000000000000000000000000000000020' as Address;
const actor = '0x0000000000000000000000000000000000000030' as Address;
const hash = `0x${'11'.repeat(32)}` as const, blockHash = `0x${'22'.repeat(32)}` as const;
const input = { chainId: 31337, emitter, abi, eventName: 'Created', idField: 'id', confirmations: 2 };
function rpc() {
  const log = { address: emitter, data: encodeAbiParameters([{ type: 'address' }], [actor]),
    topics: encodeEventTopics({ abi, eventName: 'Created', args: { id: 7n } }),
    blockHash: blockHash as string | null, blockNumber: '0x2a', transactionHash: hash as Hex, transactionIndex: '0x0', logIndex: '0x3', removed: false };
  const headHash = `0x${'44'.repeat(32)}` as Hex;
  const state = { chainId: '0x7a69', head: '0x2b', headHash: headHash as string | null, headCanonical: headHash as string | null,
    canonical: blockHash as string | null,
    canonicalNumber: '0x2a' as string | null, transactions: [hash] as string[], missing: false, unavailable: false,
    chainIdGate: undefined as Promise<void> | undefined,
    receipt: { transactionHash: hash as Hex, blockHash: blockHash as string | null, blockNumber: '0x2a', from: actor, to: emitter,
      transactionIndex: '0x0' as string | null, contractAddress: null, cumulativeGasUsed: '0x5208', gasUsed: '0x5208',
      effectiveGasPrice: '0x1', logsBloom: `0x${'00'.repeat(256)}`, status: '0x1', type: '0x2', logs: [log] } };
  const client = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    if (state.unavailable) throw new Error('SECRET-provider-context');
    if (method === 'eth_chainId') { await state.chainIdGate; return state.chainId; }
    if (method === 'eth_blockNumber') return state.head;
    if (method === 'eth_getBlockByNumber') {
      const [tag] = params as [string, boolean];
      if (tag === 'latest') {
        return { number: state.head, hash: state.head === '0x2a' ? state.canonical : state.headHash, timestamp: '0x1', transactions: [] };
      }
      if (tag === state.head && tag !== '0x2a') {
        return { number: state.head, hash: state.headCanonical, timestamp: '0x1', transactions: [] };
      }
      return { number: state.canonicalNumber, hash: state.canonical, timestamp: '0x1', transactions: state.transactions };
    }
    assert.equal(method, 'eth_getTransactionReceipt');
    return state.missing ? null : state.receipt;
  } }, { retryCount: 0 }) });
  return { client, state, log };
}

test('canonical event exposes decoded fields and exact log identity', async () => {
  const { client, state, log } = rpc();
  const eventInput = { chainId: input.chainId, emitter, abi, eventName: 'Created', confirmations: 2 };
  const expected = { chainId: 31337, emitter, eventName: 'Created', transactionHash: hash,
    blockHash, blockNumber: 42n, logIndex: 3, confirmations: 2, args: { id: 7n, owner: actor } };
  assert.deepEqual(await readCanonicalEvent(client, hash, eventInput), expected);
  const second = { ...log, logIndex: '0x4', topics: encodeEventTopics({ abi, eventName: 'Created', args: { id: 12n } }) };
  state.receipt.logs = [log, second];
  await assert.rejects(readCanonicalEvent(client, hash, eventInput), { code: 'event_ambiguous' });
  assert.deepEqual(await readCanonicalEvent(client, hash, { ...eventInput, logIndex: 4 }),
    { ...expected, logIndex: 4, args: { id: 12n, owner: actor } });
  state.receipt.logs = [{ ...log, data: '0x' }, second];
  assert.deepEqual(await readCanonicalEvent(client, hash, { ...eventInput, logIndex: 4 }),
    { ...expected, logIndex: 4, args: { id: 12n, owner: actor } });
  await assert.rejects(readCanonicalEvent(client, hash, { ...eventInput, logIndex: 3 }), { code: 'invalid_receipt' });
  await assert.rejects(readCanonicalEvent(client, hash, eventInput), { code: 'invalid_receipt' });
  state.receipt.logs = [second, { ...log, logIndex: second.logIndex }];
  await assert.rejects(readCanonicalEvent(client, hash, { ...eventInput, logIndex: 4 }), { code: 'event_ambiguous' });
  state.receipt.logs = [log, second];
  await assert.rejects(readCanonicalEvent(client, hash, { ...eventInput, logIndex: 5 }), { code: 'event_missing' });
  await assert.rejects(readCanonicalEvent(client, hash, { ...eventInput, logIndex: -1 }), { code: 'invalid_request' });
});

test('event readers preserve confirmation depth and log selection from adapter getters', async () => {
  const { client, state } = rpc();
  const { confirmations, ...fields } = input;
  const request = Object.assign(Object.create({ get confirmations() { return confirmations; } }), fields);
  state.head = '0x2a';
  await assert.rejects(readCreatedId(client, hash, request), { code: 'not_confirmed' });
  state.head = '0x2b';
  assert.equal((await readCreatedId(client, hash, Object.create(input))).id, 7n);
  const otherLog = Object.assign(Object.create({ get logIndex() { return 4; } }), fields);
  await assert.rejects(readCanonicalEvent(client, hash, otherLog), { code: 'event_missing' });
});

test('canonical events and created IDs reject the same failed receipt observations', async () => {
  for (const mode of ['pending', 'reverted', 'depth', 'orphaned', 'wrong-chain', 'wrong-log', 'bad-status'] as const) {
    const { client, state, log } = rpc();
    const codes = { pending: 'not_mined', reverted: 'reverted', depth: 'not_confirmed', orphaned: 'orphaned',
      'wrong-chain': 'chain_mismatch', 'wrong-log': 'receipt_mismatch', 'bad-status': 'invalid_receipt' };
    if (mode === 'pending') state.missing = true;
    if (mode === 'reverted') state.receipt.status = '0x0';
    if (mode === 'depth') state.head = '0x2a';
    if (mode === 'orphaned') state.canonical = hash;
    if (mode === 'wrong-chain') state.chainId = '0x1';
    if (mode === 'wrong-log') log.removed = true;
    if (mode === 'bad-status') state.receipt.status = '0x99';
    await assert.rejects(readCanonicalEvent(client, hash, input), { code: codes[mode] }, mode);
    await assert.rejects(readCreatedId(client, hash, input), error =>
      error instanceof AvaReceiptError && error.code === codes[mode], mode);
  }
});

test('a unique event from the expected emitter returns its actual ID and canonical provenance', async () => {
  const { client, state, log } = rpc();
  state.receipt.logs.unshift({ ...log, address: actor });
  const receipt = await readCreatedId(client, hash, input);
  const numericId: bigint = receipt.id;
  assert.equal(numericId, 7n);
  assert.deepEqual(receipt, {
    id: 7n, transactionHash: hash, blockHash, blockNumber: 42n,
    emitter, eventName: 'Created', logIndex: 3, confirmations: 2,
  });
});

test('a single created ID needs a valid receipt log index', async () => {
  const { client, state, log } = rpc();
  for (const logIndex of ['invalid', '-1', '0x20000000000000']) {
    state.receipt.logs = [{ ...log, logIndex }];
    await assert.rejects(readCreatedId(client, hash, input), { code: 'receipt_mismatch' });
  }
  state.receipt.logs = [{ ...log, logIndex: '0x0' }];
  assert.equal((await readCreatedId(client, hash, input)).logIndex, 0);
});

test('a pair requires two distinct canonical IDs from the emitter and follows log order', async () => {
  const { client, state, log } = rpc();
  const second = { ...log, logIndex: '0x4',
    topics: encodeEventTopics({ abi, eventName: 'Created', args: { id: 12n } }) };
  state.receipt.logs = [second, { ...log, address: actor }, log];
  const pair = await readCreatedIdPair(client, hash, input);
  assert.deepEqual(pair.map(item => [item.id, item.logIndex, item.blockHash]),
    [[7n, 3, blockHash], [12n, 4, blockHash]]);
  await assert.rejects(readCreatedId(client, hash, input), { code: 'event_ambiguous' });

  state.receipt.logs = [log];
  await assert.rejects(readCreatedIdPair(client, hash, input), { code: 'event_missing' });
  state.receipt.logs = [log, { ...second, logIndex: log.logIndex }];
  await assert.rejects(readCreatedIdPair(client, hash, input), { code: 'event_ambiguous' });
  state.receipt.logs = [log, { ...second, topics: log.topics }];
  await assert.rejects(readCreatedIdPair(client, hash, input), { code: 'event_ambiguous' });
  state.receipt.logs = [log, { ...second, blockHash: hash }];
  await assert.rejects(readCreatedIdPair(client, hash, input), { code: 'receipt_mismatch' });
  state.receipt.logs = [log, second];
  assert.deepEqual((await readCreatedIdPair(client, hash, input)).map(item => item.id), [7n, 12n]);
});

test('an explicit bytes32 ID is returned as typed hex with canonical receipt provenance', async () => {
  const { client, state, log } = rpc();
  const bytes32Abi = parseAbi(['event Created(bytes32 indexed id, address owner)']);
  const id = `0x${'Ab'.repeat(32)}` as Hex;
  const canonicalId = id.toLowerCase() as Hex;
  state.receipt.logs = [{ ...log, topics: encodeEventTopics({ abi: bytes32Abi, eventName: 'Created', args: { id } }) }];
  const opaqueInput: CreatedBytes32IdInput = { ...input, abi: bytes32Abi, idType: 'bytes32' };
  const receipt = await readCreatedId(client, hash, opaqueInput);
  const opaqueId: Hex = receipt.id;
  assert.equal(opaqueId, canonicalId);
  assert.deepEqual(receipt, {
    id: canonicalId, transactionHash: hash, blockHash, blockNumber: 42n,
    emitter, eventName: 'Created', logIndex: 3, confirmations: 2,
  });
});

test('a nonindexed bytes32 input is preserved and numeric mode never accepts hex IDs', async () => {
  const { client, state, log } = rpc();
  const nonindexedAbi = parseAbi(['event TermConfigured(bytes32 termId, bool active)']);
  const id = `0x${'cd'.repeat(32)}` as Hex;
  state.receipt.logs = [{ ...log,
    data: encodeAbiParameters([{ type: 'bytes32' }, { type: 'bool' }], [id, true]),
    topics: encodeEventTopics({ abi: nonindexedAbi, eventName: 'TermConfigured' }) }];
  const nonindexedInput: CreatedBytes32IdInput = { ...input, abi: nonindexedAbi,
    eventName: 'TermConfigured', idField: 'termId', idType: 'bytes32' };
  const receipt = await readCreatedId(client, hash, nonindexedInput);
  const opaqueId: Hex = receipt.id;
  assert.equal(opaqueId, id);
  await assert.rejects(readCreatedId(client, hash, { ...nonindexedInput, idType: 'uint' }), error =>
    error instanceof AvaReceiptError && error.code === 'invalid_id');
});

test('bytes32 mode requires one ABI field typed exactly bytes32 and only permits zero by opt-in', async () => {
  const { client, state, log } = rpc();
  const zero = `0x${'00'.repeat(32)}` as Hex;
  const bytes32Abi = parseAbi(['event Created(bytes32 indexed id, address owner)']);
  state.receipt.logs = [{ ...log, topics: encodeEventTopics({ abi: bytes32Abi, eventName: 'Created', args: { id: zero } }) }];
  const bytes32Input: CreatedBytes32IdInput = { ...input, abi: bytes32Abi, idType: 'bytes32' };
  await assert.rejects(readCreatedId(client, hash, bytes32Input), error =>
    error instanceof AvaReceiptError && error.code === 'invalid_id');
  assert.equal((await readCreatedId(client, hash, { ...bytes32Input, allowZeroId: true })).id, zero);

  const wrongTypes = [
    parseAbi(['event Created(uint256 indexed id, address owner)']),
    parseAbi(['event Created(address indexed id, address owner)']),
    parseAbi(['event Created(bytes id, address owner)']),
    parseAbi(['event Created(string id, address owner)']),
  ];
  for (const abi of wrongTypes) await assert.rejects(
    readCreatedId(client, hash, { ...bytes32Input, abi }), error =>
      error instanceof AvaReceiptError && error.code === 'invalid_request');
  const missing = parseAbi(['event Created(bytes32 indexed other, address owner)']);
  await assert.rejects(readCreatedId(client, hash, { ...bytes32Input, abi: missing }), error =>
    error instanceof AvaReceiptError && error.code === 'invalid_request');
  const duplicateName = [{ type: 'event', name: 'Created', anonymous: false, inputs: [
    { name: 'id', type: 'bytes32', indexed: true }, { name: 'id', type: 'bytes32', indexed: false },
  ] }] as unknown as Abi;
  await assert.rejects(readCreatedId(client, hash, { ...bytes32Input, abi: duplicateName }), error =>
    error instanceof AvaReceiptError && error.code === 'invalid_request');
});

test('bytes32 mode rejects duplicate matching events, foreign emitters and receipt-block mismatches', async () => {
  const { client, state, log } = rpc();
  const bytes32Abi = parseAbi(['event Created(bytes32 indexed id, address owner)']);
  const id = `0x${'ef'.repeat(32)}` as Hex;
  log.topics = encodeEventTopics({ abi: bytes32Abi, eventName: 'Created', args: { id } });
  const bytes32Input: CreatedBytes32IdInput = { ...input, abi: bytes32Abi, idType: 'bytes32' };
  state.receipt.logs = [log, { ...log, logIndex: '0x4' }];
  await assert.rejects(readCreatedId(client, hash, bytes32Input), error =>
    error instanceof AvaReceiptError && error.code === 'event_ambiguous');
  state.receipt.logs = [{ ...log, address: actor }];
  await assert.rejects(readCreatedId(client, hash, bytes32Input), error =>
    error instanceof AvaReceiptError && error.code === 'event_missing');
  state.receipt.logs = [{ ...log, blockHash: `0x${'33'.repeat(32)}` }];
  await assert.rejects(readCreatedId(client, hash, bytes32Input), error =>
    error instanceof AvaReceiptError && error.code === 'receipt_mismatch');
});

test('opaque receipt inputs are snapshotted before RPC and a later valid request still works', async () => {
  const { client, state, log } = rpc();
  const abi = structuredClone(parseAbi(['event TermConfigured(bytes32 indexed termId, address owner)']));
  const id = `0x${'42'.repeat(32)}` as Hex;
  log.topics = encodeEventTopics({ abi, eventName: 'TermConfigured', args: { termId: id } });
  state.receipt.logs = [log];
  let resume!: () => void;
  state.chainIdGate = new Promise<void>(resolve => { resume = resolve; });
  const mutableInput: CreatedBytes32IdInput = { ...input, abi,
    eventName: 'TermConfigured', idField: 'termId', idType: 'bytes32' };
  const observed = readCreatedId(client, hash, mutableInput);
  mutableInput.chainId = 1;
  mutableInput.emitter = actor;
  mutableInput.eventName = 'Redirected';
  mutableInput.idField = 'redirectedId';
  const mutableEvent = abi[0] as unknown as { name: string; inputs: { name: string }[] };
  mutableEvent.name = 'Redirected';
  mutableEvent.inputs[0].name = 'redirectedId';
  resume();
  const receipt = await observed;
  assert.equal(receipt.id, id);
  assert.equal(receipt.emitter, emitter);
  assert.equal(receipt.eventName, 'TermConfigured');

  const nextInput: CreatedBytes32IdInput = { ...input,
    abi: parseAbi(['event TermConfigured(bytes32 indexed termId, address owner)']),
    eventName: 'TermConfigured', idField: 'termId', idType: 'bytes32' };
  assert.equal((await readCreatedId(client, hash, nextInput)).id, id);
});

test('unknown ID modes and uncloneable ABI inputs fail as invalid requests while extraneous non-cloneable outer fields are ignored', async () => {
  const { client, state } = rpc();
  state.unavailable = true;
  const invalidMode = { ...input, idType: 'string' } as unknown as CreatedIdInput;
  await assert.rejects(readCreatedId(client, hash, invalidMode), error =>
    error instanceof AvaReceiptError && error.code === 'invalid_request');
  const uncloneableAbi = { ...input, abi: [{ ...abi[0], privateContext: () => 'SECRET' }] } as unknown as CreatedIdInput;
  await assert.rejects(readCreatedId(client, hash, uncloneableAbi), error => {
    assert(error instanceof AvaReceiptError);
    assert.equal(error.code, 'invalid_request');
    assert.equal(String(error).includes('SECRET'), false);
    return true;
  });
  // Extraneous non-cloneable properties outside the request schema are ignored instead of tripping structuredClone.
  state.unavailable = false;
  const withOuterCallback = { ...input, signal: new AbortController().signal, onMeta: () => 'ignored' } as unknown as CreatedIdInput;
  assert.equal((await readCreatedId(client, hash, withOuterCallback)).id, 7n);
});

function assertReceiptOverloads(client: PublicClient, numericInput: CreatedIdInput,
  opaqueInput: CreatedBytes32IdInput, unionInput: CreatedIdInput | CreatedBytes32IdInput) {
  const numeric: Promise<CreatedIdReceipt> = readCreatedId(client, hash, numericInput);
  const opaque: Promise<CreatedIdReceipt<Hex>> = readCreatedId(client, hash, opaqueInput);
  const union: Promise<CreatedIdReceipt<bigint | Hex>> = readCreatedId(client, hash, unionInput);
  return [numeric, opaque, union];
}
void assertReceiptOverloads;

function assertOpaqueModeIsNotAssignableToNumeric(opaqueInput: CreatedBytes32IdInput) {
  // @ts-expect-error bytes32 mode must stay discriminated from numeric ID callers
  const numericInput: CreatedIdInput = opaqueInput;
  // @ts-expect-error only the declared numeric and opaque ID modes are accepted
  const unknownMode: CreatedIdInput = { ...input, idType: 'string' };
  return [numericInput, unknownMode];
}
void assertOpaqueModeIsNotAssignableToNumeric;

test('missing, ambiguous and non-ID events are rejected rather than selecting a convenient number', async () => {
  const { client, state, log } = rpc();
  state.receipt.logs = [{ ...log, address: actor }];
  await assert.rejects(readCreatedId(client, hash, input), error => error instanceof AvaReceiptError && error.code === 'event_missing');
  state.receipt.logs = [log, { ...log, logIndex: '0x4', topics: encodeEventTopics({ abi, eventName: 'Created', args: { id: 8n } }) }];
  await assert.rejects(readCreatedId(client, hash, input), error => error instanceof AvaReceiptError && error.code === 'event_ambiguous');
  state.receipt.logs = [log];
  await assert.rejects(readCreatedId(client, hash, { ...input, idField: 'owner' }), error => error instanceof AvaReceiptError && error.code === 'invalid_id');
});

test('RPC failure preserves a structured unavailable result without provider error details', async () => {
  const { client, state } = rpc();
  state.unavailable = true;
  await assert.rejects(readCreatedId(client, hash, input), error => {
    assert(error instanceof AvaReceiptError);
    assert.equal(error.code, 'rpc_unavailable');
    assert.equal(String(error).includes('SECRET'), false);
    assert.equal(error.cause, undefined);
    return true;
  });
});

test('custom narrow integer IDs are normalised and wide IDs never lose precision', async () => {
  const { client, state, log } = rpc();
  const small = parseAbi(['event Created(uint32 indexed id, address owner)']);
  state.receipt.logs = [{ ...log, topics: encodeEventTopics({ abi: small, eventName: 'Created', args: { id: 7 } }) }];
  assert.equal((await readCreatedId(client, hash, { ...input, abi: small })).id, 7n);
  const wide = 9007199254740993n;
  state.receipt.logs = [{ ...log, topics: encodeEventTopics({ abi, eventName: 'Created', args: { id: wide } }) }];
  assert.equal((await readCreatedId(client, hash, input)).id, wide);
});

test('zero-based application IDs require an explicit opt-in and preserve receipt provenance', async () => {
  const { client, state, log } = rpc();
  const small = parseAbi(['event Created(uint64 indexed id, address owner)']);
  state.receipt.logs = [{ ...log, topics: encodeEventTopics({ abi: small, eventName: 'Created', args: { id: 0n } }) }];
  await assert.rejects(readCreatedId(client, hash, { ...input, abi: small }), error =>
    error instanceof AvaReceiptError && error.code === 'invalid_id');
  const result = await readCreatedId(client, hash, { ...input, abi: small, allowZeroId: true });
  assert.equal(result.id, 0n);
  assert.equal(result.transactionHash, hash);
  assert.equal(result.blockHash, blockHash);
  state.receipt.logs = [log];
  assert.equal((await readCreatedId(client, hash, input)).id, 7n);
});

test('a malformed matching event cannot be skipped to manufacture a unique ID', async () => {
  const { client, state, log } = rpc();
  state.receipt.logs = [log, { ...log, logIndex: '0x4', data: '0x' }];
  await assert.rejects(readCreatedId(client, hash, input), error =>
    error instanceof AvaReceiptError && error.code === 'invalid_receipt');
});

test('readEvents checks receipt inclusion and block hashes while accepting mixed-case hex', async () => {
  const eventInput = { chainId: input.chainId, emitter, abi, eventName: 'Created', confirmations: 2 };

  // Two missing hashes cannot establish that a receipt belongs to a canonical block.
  {
    const { client, state } = rpc();
    state.receipt.blockHash = null;
    state.canonical = null;
    await assert.rejects(readCanonicalEvent(client, hash, eventInput), { code: 'invalid_receipt' });
    await assert.rejects(readCreatedId(client, hash, input), { code: 'invalid_receipt' });
  }

  // Reject receipt transaction indices that are absent, negative or unsafe integers.
  {
    const { client, state, log } = rpc();
    for (const txIndex of [null, '-1'] as const) {
      state.receipt.transactionIndex = txIndex;
      await assert.rejects(readCanonicalEvent(client, hash, eventInput), { code: 'invalid_receipt' });
      await assert.rejects(readCreatedId(client, hash, input), { code: 'invalid_receipt' });
    }
    const unsafeIndexClient = {
      getChainId: async () => input.chainId,
      getTransactionReceipt: async () => ({
        transactionHash: hash,
        blockHash,
        blockNumber: 42n,
        transactionIndex: Number.MAX_SAFE_INTEGER + 1,
        status: 'success',
        logs: [{ ...log, blockNumber: 42n, transactionIndex: 0, logIndex: 3 }],
      }),
      getBlock: async ({ blockTag }: { blockTag?: string } = {}) =>
        blockTag === 'latest'
          ? { number: 43n, hash: `0x${'44'.repeat(32)}`, timestamp: 1n, transactions: [] }
          : { number: 42n, hash: blockHash, timestamp: 1n, transactions: [hash] },
    } as unknown as PublicClient;
    await assert.rejects(readCanonicalEvent(unsafeIndexClient, hash, eventInput), { code: 'invalid_receipt' });
    await assert.rejects(readCreatedId(unsafeIndexClient, hash, input), { code: 'invalid_receipt' });
  }

  // A missing block hash leaves the receipt's canonicality unknown.
  {
    const { client, state } = rpc();
    state.canonical = null;
    await assert.rejects(readCanonicalEvent(client, hash, eventInput), { code: 'rpc_unavailable' });
    await assert.rejects(readCreatedId(client, hash, input), { code: 'rpc_unavailable' });
  }

  // A matching block hash still requires the correct height and transaction at the reported index.
  {
    const { client, state } = rpc();
    state.transactions = [];
    await assert.rejects(readCanonicalEvent(client, hash, eventInput), { code: 'receipt_mismatch' });
    await assert.rejects(readCreatedId(client, hash, input), { code: 'receipt_mismatch' });

    state.transactions = [blockHash];
    await assert.rejects(readCanonicalEvent(client, hash, eventInput), { code: 'receipt_mismatch' });
    await assert.rejects(readCreatedId(client, hash, input), { code: 'receipt_mismatch' });

    state.transactions = [hash];
    state.canonicalNumber = '0x2b';
    await assert.rejects(readCanonicalEvent(client, hash, eventInput), { code: 'receipt_mismatch' });
    await assert.rejects(readCreatedId(client, hash, input), { code: 'receipt_mismatch' });
  }

  // Compare hashes without regard to case across the receipt, block and log.
  {
    const { client, state, log } = rpc();
    const receiptBlockHash = `0x${'AaBb'.repeat(16)}` as Hex;
    const canonicalBlockHash = `0x${'aAbB'.repeat(16)}` as Hex;
    const logBlockHash = `0x${'aabb'.repeat(16)}` as Hex;
    const mixedTxHash = `0x${'CcDd'.repeat(16)}` as Hex;
    const lowerTxHash = mixedTxHash.toLowerCase() as Hex;
    const upperTxHash = `0x${'CCDD'.repeat(16)}` as Hex;
    state.receipt.transactionHash = mixedTxHash;
    state.receipt.blockHash = receiptBlockHash;
    state.canonical = canonicalBlockHash;
    state.transactions = [upperTxHash];
    state.receipt.logs = [{ ...log, transactionHash: lowerTxHash, blockHash: logBlockHash }];

    const ev = await readCanonicalEvent(client, lowerTxHash, eventInput);
    assert.equal(ev.blockHash, receiptBlockHash);
    assert.deepEqual(ev.args, { id: 7n, owner: actor });

    const created = await readCreatedId(client, lowerTxHash, input);
    assert.equal(created.id, 7n);
    assert.equal(created.blockHash, receiptBlockHash);
  }
});

test('unconfirmed or orphaned reverted receipts reject with not_confirmed / orphaned before reverted', async () => {
  const eventInput = { chainId: input.chainId, emitter, abi, eventName: 'Created', confirmations: 2 };

  // Check confirmation depth before reporting a revert.
  {
    const { client, state } = rpc();
    state.receipt.status = '0x0';
    state.head = '0x2a';
    await assert.rejects(readCanonicalEvent(client, hash, eventInput), { code: 'not_confirmed' });
    await assert.rejects(readCreatedId(client, hash, input), error =>
      error instanceof AvaReceiptError && error.code === 'not_confirmed');
  }

  // A revert in an orphaned block is reported as orphaned.
  {
    const { client, state } = rpc();
    state.receipt.status = '0x0';
    state.canonical = hash;
    await assert.rejects(readCanonicalEvent(client, hash, eventInput), { code: 'orphaned' });
    await assert.rejects(readCreatedId(client, hash, input), error =>
      error instanceof AvaReceiptError && error.code === 'orphaned');
  }

  // Report a revert from a confirmed canonical receipt.
  {
    const { client, state } = rpc();
    state.receipt.status = '0x0';
    await assert.rejects(readCanonicalEvent(client, hash, eventInput), { code: 'reverted' });
    await assert.rejects(readCreatedId(client, hash, input), error =>
      error instanceof AvaReceiptError && error.code === 'reverted');
  }

  // Check confirmation and canonicality before validating the receipt status.
  {
    const { client, state } = rpc();
    state.receipt.status = '0x2';
    state.head = '0x2a';
    await assert.rejects(readCanonicalEvent(client, hash, eventInput), { code: 'not_confirmed' });
    await assert.rejects(readCreatedId(client, hash, input), error =>
      error instanceof AvaReceiptError && error.code === 'not_confirmed');
  }
  {
    const { client, state } = rpc();
    state.receipt.status = '0x2';
    state.canonical = hash;
    await assert.rejects(readCanonicalEvent(client, hash, eventInput), { code: 'orphaned' });
    await assert.rejects(readCreatedId(client, hash, input), error =>
      error instanceof AvaReceiptError && error.code === 'orphaned');
  }
});

test('malformed receipt blockNumber/logs classify as invalid_receipt and AvaSdk.createdId validates inputs before RPCs', async () => {
  // 1. Non-bigint / negative blockNumber and non-array logs classify as invalid_receipt (not rpc_unavailable).
  for (const badReceipt of [
    { transactionHash: hash, blockHash, blockNumber: null, transactionIndex: 0, status: 'success', logs: [] },
    { transactionHash: hash, blockHash, blockNumber: -1n, transactionIndex: 0, status: 'success', logs: [] },
    { transactionHash: hash, blockHash, blockNumber: 42n, transactionIndex: 0, status: 'success', logs: null },
  ]) {
    const malformedClient = {
      getChainId: async () => input.chainId,
      getTransactionReceipt: async () => badReceipt,
      getBlock: async ({ blockTag }: { blockTag?: string } = {}) =>
        blockTag === 'latest'
          ? { number: 43n, hash: `0x${'44'.repeat(32)}`, timestamp: 1n, transactions: [] }
          : { number: 42n, hash: blockHash, timestamp: 1n, transactions: [hash] },
    } as unknown as PublicClient;
    await assert.rejects(readCreatedId(malformedClient, hash, input), error =>
      error instanceof AvaReceiptError && error.code === 'invalid_receipt');
  }

  // 2. AvaSdk.createdId for corrections/execution validates hash, eventName, idField, confirmations BEFORE any RPC.
  const { AvaSdk, avaAbis } = await import('../src/index.ts');
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, idx) => [name, `0x${(idx + 1).toString(16).padStart(40, '0')}`]),
  ) as never;
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  let rpcCalls = 0;
  const noRpcClient = {
    getChainId: async () => { rpcCalls++; return 31337; },
    getBlock: async () => { rpcCalls++; return null; },
    getTransactionReceipt: async () => { rpcCalls++; return null; },
  } as unknown as PublicClient;
  for (const source of ['corrections', 'execution'] as const) {
    const validEvent = source === 'corrections' ? 'CaseAccepted' : 'AttemptStarted';
    const validField = source === 'corrections' ? 'caseId' : 'attemptId';
    await assert.rejects(
      sdk.createdId(noRpcClient, '0x1234' as Hex, { source, eventName: validEvent, idField: validField }),
      error => error instanceof AvaReceiptError && error.code === 'invalid_request',
    );
    await assert.rejects(
      sdk.createdId(noRpcClient, hash, { source, eventName: 'NoSuchEvent', idField: validField }),
      error => error instanceof AvaReceiptError && error.code === 'invalid_request',
    );
    await assert.rejects(
      sdk.createdId(noRpcClient, hash, { source, eventName: validEvent, idField: 'wrongField' }),
      error => error instanceof AvaReceiptError && error.code === 'invalid_request',
    );
    await assert.rejects(
      sdk.createdId(noRpcClient, hash, { source, eventName: validEvent, idField: validField }, 0),
      error => error instanceof AvaReceiptError && error.code === 'invalid_request',
    );
  }
  assert.equal(rpcCalls, 0);

  // 3. A reverted receipt whose blockNumber exceeds the Wave-1 latest head must fetch fresh latest and report reverted.
  const helperAddr = `0x${'ee'.repeat(20)}` as Address;
  let latestCalls = 0;
  const revertedLaggingClient = {
    getChainId: async () => 31337,
    getTransactionReceipt: async () => ({
      transactionHash: hash, blockHash, blockNumber: 43n, transactionIndex: 0, status: 'reverted', logs: [],
    }),
    getBlock: async ({ blockTag, blockNumber }: { blockTag?: string; blockNumber?: bigint } = {}) => {
      if (blockTag === 'latest') {
        latestCalls += 1;
        return latestCalls === 1
          ? { number: 42n, hash: `0x${'42'.repeat(32)}`, timestamp: 1n, transactions: [] }
          : { number: 43n, hash: blockHash, timestamp: 1n, transactions: [hash] };
      }
      if (blockNumber === 42n) return { number: 42n, hash: `0x${'42'.repeat(32)}`, timestamp: 1n, transactions: [] };
      if (blockNumber === 43n) return { number: 43n, hash: blockHash, timestamp: 1n, transactions: [hash] };
      return null;
    },
    getCode: async () => '0x6000',
    readContract: async ({ functionName }: { functionName: string }) => {
      if (functionName === 'CORRECTIONS') return helperAddr;
      if (functionName === 'GOVERNANCE_KERNEL') return sdk.deployment.addresses.kernel;
      throw new Error(`unexpected ${functionName}`);
    },
  } as unknown as PublicClient;
  await assert.rejects(
    sdk.createdId(revertedLaggingClient, hash, { source: 'corrections', eventName: 'CaseAccepted', idField: 'caseId' }, 1),
    error => error instanceof AvaReceiptError && error.code === 'reverted',
  );
  assert.equal(latestCalls, 2);
});

test('readEvents re-confirms canonical head hash to reject split-brain confirmation-depth reorgs', async () => {
  const eventInput = { chainId: input.chainId, emitter, abi, eventName: 'Created', confirmations: 2 };
  // 1. Head reorgs between latest read and canonical head re-confirmation -> orphaned.
  {
    const { client, state } = rpc();
    state.headCanonical = `0x${'99'.repeat(32)}`;
    await assert.rejects(readCanonicalEvent(client, hash, eventInput), { code: 'orphaned' });
    await assert.rejects(readCreatedId(client, hash, input), { code: 'orphaned' });
  }
  // 2. Missing head hash on re-confirmation -> rpc_unavailable.
  {
    const { client, state } = rpc();
    state.headCanonical = null;
    await assert.rejects(readCanonicalEvent(client, hash, eventInput), { code: 'rpc_unavailable' });
  }
  // 3. Same-block head reorg (confirmations: 1) detects orphaned without an extra block fetch.
  {
    const { client, state } = rpc();
    let blockCalls = 0;
    const wrapped = createPublicClient({
      cacheTime: 0,
      transport: custom({
        request: async req => {
          if (req.method === 'eth_getBlockByNumber') {
            blockCalls += 1;
            const [tag] = req.params as [string, boolean];
            if (tag === 'latest') return { number: '0x2a', hash: `0x${'99'.repeat(32)}`, timestamp: '0x1', transactions: [] };
          }
          return client.request(req as never);
        },
      }, { retryCount: 0 }),
    });
    state.head = '0x2a';
    await assert.rejects(readCanonicalEvent(wrapped, hash, { ...eventInput, confirmations: 1 }), { code: 'orphaned' });
    assert.equal(blockCalls, 2);
  }
});

test('AvaSdk.createdId detects reorgs during helper verification across equal, lagging, and ahead heads', async () => {
  const { AvaSdk, avaAbis, correctionsAbi } = await import('../src/index.ts');
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, idx) => [name, `0x${(idx + 1).toString(16).padStart(40, '0')}`]),
  ) as never;
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const helperAddr = `0x${'ee'.repeat(20)}` as Address;
  const hashA = `0x${'aa'.repeat(32)}` as Hex;
  const hashB = `0x${'bb'.repeat(32)}` as Hex;
  const hashC = `0x${'cc'.repeat(32)}` as Hex;
  const makeLog = (bHash: Hex, bNum: bigint) => ({
    address: helperAddr,
    topics: encodeEventTopics({
      abi: correctionsAbi,
      eventName: 'CaseAccepted',
      args: { caseId: 7n, origin: sdk.deployment.addresses.requests, originCaseId: 11n },
    }),
    data: encodeAbiParameters([{ type: 'uint8' }], [1]),
    blockHash: bHash,
    blockNumber: bNum,
    transactionHash: hash,
    transactionIndex: 0,
    logIndex: 0,
    removed: false,
  });

  // 1. head.number === receipt.blockNumber: reorg happens during helper getCode/GOVERNANCE_KERNEL reads.
  {
    let reorged = false;
    let block42Reads = 0;
    const client = {
      getChainId: async () => 31337,
      getTransactionReceipt: async () => ({
        transactionHash: hash, blockHash: hashA, blockNumber: 42n, transactionIndex: 0,
        status: 'success', logs: [makeLog(hashA, 42n)],
      }),
      getBlock: async ({ blockTag, blockNumber }: { blockTag?: string; blockNumber?: bigint } = {}) => {
        if (blockTag === 'latest') return { number: 42n, hash: reorged ? hashB : hashA, timestamp: 1n, transactions: [hash] };
        if (blockNumber === 42n) {
          block42Reads += 1;
          return { number: 42n, hash: reorged ? hashB : hashA, timestamp: 1n, transactions: reorged ? [] : [hash] };
        }
        return null;
      },
      getCode: async () => {
        reorged = true;
        return '0x6000';
      },
      readContract: async ({ functionName }: { functionName: string }) => {
        if (functionName === 'CORRECTIONS') return helperAddr;
        if (functionName === 'GOVERNANCE_KERNEL') return sdk.deployment.addresses.kernel;
        throw new Error(`unexpected ${functionName}`);
      },
    } as unknown as PublicClient;

    await assert.rejects(
      sdk.createdId(client, hash, { source: 'corrections', eventName: 'CaseAccepted', idField: 'caseId' }, 1),
      error => error instanceof AvaReceiptError && error.code === 'orphaned',
    );
    assert.equal(block42Reads, 1, 'head.number === receipt.blockNumber must not prefetch block 42 before helper verification');
  }

  // 2. head.number < receipt.blockNumber: Wave-1 helper block (42) reorgs during helper verification even while receipt block (43) is canonical.
  {
    let reorged = false;
    let latestCalls = 0;
    const client = {
      getChainId: async () => 31337,
      getTransactionReceipt: async () => ({
        transactionHash: hash, blockHash: hashC, blockNumber: 43n, transactionIndex: 0,
        status: 'success', logs: [makeLog(hashC, 43n)],
      }),
      getBlock: async ({ blockTag, blockNumber }: { blockTag?: string; blockNumber?: bigint } = {}) => {
        if (blockTag === 'latest') {
          latestCalls += 1;
          return latestCalls === 1
            ? { number: 42n, hash: hashA, timestamp: 1n, transactions: [] }
            : { number: 43n, hash: hashC, timestamp: 1n, transactions: [hash] };
        }
        if (blockNumber === 42n) return { number: 42n, hash: reorged ? hashB : hashA, timestamp: 1n, transactions: [] };
        if (blockNumber === 43n) return { number: 43n, hash: hashC, timestamp: 1n, transactions: [hash] };
        return null;
      },
      getCode: async () => '0x6000',
      readContract: async ({ functionName }: { functionName: string }) => {
        if (functionName === 'CORRECTIONS') return helperAddr;
        if (functionName === 'GOVERNANCE_KERNEL') {
          reorged = true;
          return sdk.deployment.addresses.kernel;
        }
        throw new Error(`unexpected ${functionName}`);
      },
    } as unknown as PublicClient;

    await assert.rejects(
      sdk.createdId(client, hash, { source: 'corrections', eventName: 'CaseAccepted', idField: 'caseId' }, 1),
      error => error instanceof AvaReceiptError && error.code === 'orphaned',
    );
  }

  // 3. head.number > receipt.blockNumber: reorg of head (43) during helper reads is detected by post-helper canonicality check.
  {
    let reorged = false;
    const client = {
      getChainId: async () => 31337,
      getTransactionReceipt: async () => ({
        transactionHash: hash, blockHash: hashA, blockNumber: 42n, transactionIndex: 0,
        status: 'success', logs: [makeLog(hashA, 42n)],
      }),
      getBlock: async ({ blockTag, blockNumber }: { blockTag?: string; blockNumber?: bigint } = {}) => {
        if (blockTag === 'latest') return { number: 43n, hash: reorged ? hashB : hashC, timestamp: 1n, transactions: [] };
        if (blockNumber === 42n) return { number: 42n, hash: hashA, timestamp: 1n, transactions: [hash] };
        if (blockNumber === 43n) return { number: 43n, hash: reorged ? hashB : hashC, timestamp: 1n, transactions: [] };
        return null;
      },
      getCode: async () => {
        reorged = true;
        return '0x6000';
      },
      readContract: async ({ functionName }: { functionName: string }) => {
        if (functionName === 'CORRECTIONS') return helperAddr;
        if (functionName === 'GOVERNANCE_KERNEL') return sdk.deployment.addresses.kernel;
        throw new Error(`unexpected ${functionName}`);
      },
    } as unknown as PublicClient;

    await assert.rejects(
      sdk.createdId(client, hash, { source: 'corrections', eventName: 'CaseAccepted', idField: 'caseId' }, 1),
      error => error instanceof AvaReceiptError && error.code === 'orphaned',
    );
  }
});

test('malformed receipt transactionHash and log entries classify as invalid_receipt or receipt_mismatch instead of rpc_unavailable', async () => {
  const validLog = {
    address: emitter,
    data: encodeAbiParameters([{ type: 'address' }], [actor]),
    topics: encodeEventTopics({ abi, eventName: 'Created', args: { id: 7n } }),
    blockHash,
    blockNumber: 42n,
    transactionHash: hash,
    transactionIndex: 0,
    logIndex: 3,
    removed: false,
  };
  const makeClient = (receipt: unknown) => ({
    getChainId: async () => input.chainId,
    getTransactionReceipt: async () => receipt,
    getBlock: async ({ blockTag, blockNumber }: { blockTag?: string; blockNumber?: bigint } = {}) =>
      blockTag === 'latest' || blockNumber === 43n
        ? { number: 43n, hash: `0x${'44'.repeat(32)}`, timestamp: 1n, transactions: [] }
        : { number: 42n, hash: blockHash, timestamp: 1n, transactions: [hash] },
  }) as unknown as PublicClient;

  const baseReceipt = {
    transactionHash: hash,
    blockHash,
    blockNumber: 42n,
    transactionIndex: 0,
    status: 'success',
    logs: [validLog],
  };

  for (const [label, receipt, expectedCode] of [
    ['non-string transactionHash', { ...baseReceipt, transactionHash: null }, 'invalid_receipt'],
    ['missing transactionHash', { ...baseReceipt, transactionHash: undefined }, 'invalid_receipt'],
    ['null log entry', { ...baseReceipt, logs: [null] }, 'invalid_receipt'],
    ['non-string log.address', { ...baseReceipt, logs: [{ ...validLog, address: 123 }] }, 'invalid_receipt'],
    ['non-array log.topics', { ...baseReceipt, logs: [{ ...validLog, topics: null }] }, 'invalid_receipt'],
    ['non-string log.topics[0]', { ...baseReceipt, logs: [{ ...validLog, topics: [123] }] }, 'invalid_receipt'],
    ['non-string log.blockHash', { ...baseReceipt, logs: [{ ...validLog, blockHash: 42 }] }, 'receipt_mismatch'],
    ['non-string log.transactionHash', { ...baseReceipt, logs: [{ ...validLog, transactionHash: 42 }] }, 'receipt_mismatch'],
  ] as const) {
    const client = makeClient(receipt);
    await assert.rejects(
      readCanonicalEvent(client, hash, { chainId: input.chainId, emitter, abi, eventName: 'Created', confirmations: 2 }),
      error => error instanceof AvaReceiptError && error.code === expectedCode,
      `readCanonicalEvent: ${label}`,
    );
    await assert.rejects(
      readCreatedId(client, hash, input),
      error => error instanceof AvaReceiptError && error.code === expectedCode,
      `readCreatedId: ${label}`,
    );
  }
});

test('readEvents rejects post-read confirmed head block with mismatched block number', async () => {
  const { client, state } = rpc();
  const wrappedClient = Object.assign(Object.create(client), {
    getBlock: async (params?: Parameters<typeof client.getBlock>[0]) => {
      if (params && 'blockNumber' in params && params.blockNumber === 0x2bn) {
        return { number: 0x2an, hash: state.headHash, transactions: [] };
      }
      return client.getBlock(params);
    },
  }) as typeof client;
  await assert.rejects(
    readCreatedId(wrappedClient, hash, input),
    error => error instanceof AvaReceiptError && error.code === 'rpc_unavailable',
  );
  await assert.rejects(
    readCanonicalEvent(wrappedClient, hash, { chainId: input.chainId, emitter, abi, eventName: 'Created', confirmations: 2 }),
    error => error instanceof AvaReceiptError && error.code === 'rpc_unavailable',
  );
});

test('readEvents prevents single-reorg fork-mixing by fetching latest before canonical block', async () => {
  const forkABlock42 = `0x${'a2'.repeat(32)}` as Hex;
  const forkBBlock42 = `0x${'b2'.repeat(32)}` as Hex;
  const forkBHead43 = `0x${'b3'.repeat(32)}` as Hex;
  const order: string[] = [];
  const log = {
    address: emitter,
    data: encodeAbiParameters([{ type: 'address' }], [actor]),
    topics: encodeEventTopics({ abi, eventName: 'Created', args: { id: 7n } }),
    blockHash: forkABlock42,
    blockNumber: 42n,
    transactionHash: hash,
    transactionIndex: 0,
    logIndex: 3,
    removed: false,
  };
  let releaseReceipt!: () => void;
  const receiptGate = new Promise<void>(resolve => { releaseReceipt = resolve; });
  let receiptEnded = false;
  let latestStartedDuringWave1 = false;
  const waveClient = {
    getChainId: async () => input.chainId,
    getTransactionReceipt: async () => {
      order.push('receipt-start');
      await receiptGate;
      receiptEnded = true;
      order.push('receipt-end');
      return {
        transactionHash: hash,
        blockHash: forkABlock42,
        blockNumber: 42n,
        transactionIndex: 0,
        status: 'success',
        logs: [log],
      };
    },
    getBlock: async ({ blockTag, blockNumber }: { blockTag?: string; blockNumber?: bigint }) => {
      if (blockTag === 'latest') {
        latestStartedDuringWave1 = !receiptEnded;
        order.push('latest');
        if (!receiptEnded) releaseReceipt();
        return { number: 43n, hash: forkBHead43, timestamp: 1n, transactions: [] };
      }
      if (blockNumber === 42n) {
        order.push('block42');
        // After latest (on fork B) resolved, the single reorg is visible when querying block 42.
        return { number: 42n, hash: forkBBlock42, transactions: [] };
      }
      if (blockNumber === 43n) {
        order.push('block43');
        return { number: 43n, hash: forkBHead43, timestamp: 1n, transactions: [] };
      }
      return null;
    },
  } as unknown as PublicClient;

  // Release receiptGate after a timer so the old code fails on the assertion instead of hanging.
  const timer = setTimeout(() => releaseReceipt(), 20);
  try {
    await assert.rejects(
      readCreatedId(waveClient, hash, input),
      error => error instanceof AvaReceiptError && error.code === 'orphaned',
    );
  } finally {
    clearTimeout(timer);
  }
  assert.equal(latestStartedDuringWave1, true, 'latest must start in Wave 1 before receipt resolves');
  assert.ok(
    order.indexOf('latest') < order.indexOf('block42'),
    `expected latest strictly before block42, got ${JSON.stringify(order)}`,
  );
});

test('scanReceiptEvents rejects logs whose transactionIndex does not match receipt.transactionIndex', async () => {
  const { observeBroadcastIntent } = await import('../src/receipts.ts');
  const eventInput = { chainId: input.chainId, emitter, abi, eventName: 'Created', confirmations: 2 };

  for (const badTxIndex of ['0x1', null] as const) {
    const { client, state, log } = rpc();
    state.receipt.logs = [{ ...log, transactionIndex: badTxIndex as unknown as string }];

    await assert.rejects(
      readCanonicalEvent(client, hash, eventInput),
      error => error instanceof AvaReceiptError && error.code === 'receipt_mismatch',
      `readCanonicalEvent badTxIndex=${String(badTxIndex)}`,
    );
    await assert.rejects(
      readCreatedId(client, hash, input),
      error => error instanceof AvaReceiptError && error.code === 'receipt_mismatch',
      `readCreatedId badTxIndex=${String(badTxIndex)}`,
    );
  }

  // observeBroadcastIntent with event verification must also report receipt_mismatch on mismatched log.transactionIndex.
  const { state, log } = rpc();
  const txClient = {
    getChainId: async () => input.chainId,
    getTransaction: async () => ({
      hash,
      from: actor,
      to: emitter,
      input: '0x1234',
      value: 0n,
      chainId: input.chainId,
      blockNumber: 42n,
      blockHash,
      transactionIndex: 0,
    }),
    getTransactionReceipt: async () => ({
      transactionHash: hash,
      from: actor,
      to: emitter,
      blockHash,
      blockNumber: 42n,
      transactionIndex: 0,
      status: 'success',
      logs: [{ ...log, blockNumber: 42n, transactionIndex: 1, logIndex: 3 }],
    }),
    getBlock: async ({ blockTag, blockNumber }: { blockTag?: string; blockNumber?: bigint } = {}) =>
      blockTag === 'latest' || blockNumber === 43n
        ? { number: 43n, hash: state.headHash, timestamp: 1n, transactions: [] }
        : { number: 42n, hash: blockHash, timestamp: 1n, transactions: [hash] },
  } as unknown as PublicClient;

  const obs = await observeBroadcastIntent(txClient, hash, {
    chainId: input.chainId,
    account: actor,
    call: { to: emitter, data: '0x1234' },
    confirmations: 2,
    event: { emitter, abi, eventName: 'Created' },
  });
  assert.deepEqual(obs, { hash, status: 'mismatch', code: 'receipt_mismatch' });
});
