import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  createPublicClient, createWalletClient, custom, encodeAbiParameters, encodeEventTopics, keccak256, parseAbi,
  zeroHash, type Address, type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { foundry } from 'viem/chains';
import {
  AvaSdk, AvaExtensions, AvaReceiptError, AvaServiceError, AvaTransactionFlow, avaAbis, avaExtensionAbis,
  submissionFailure, type CoreAddresses, type TransactionRecord,
} from '../src/index.ts';

const address = (n: number) => `0x${n.toString(16).padStart(40, '0')}` as Address;
const addresses = Object.fromEntries(Object.keys(avaAbis).map((name, i) => [name, address(i + 1)])) as CoreAddresses;
const decisionsAddress = address(20);
const appContractAddress = address(30);
const account = privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80');
const blockHash = `0x${'55'.repeat(32)}` as Hex;

const appAbi = parseAbi([
  'event WorkOrderCreated(uint256 indexed orderId, address indexed creator)',
]);

function mockClient(receiptLogs: (hash: Hex) => unknown[] = () => []) {
  let signCount = 0;
  let lastReceiptHash: Hex | undefined;
  const transport = custom({
    request: async ({ method, params }) => {
      if (method === 'eth_chainId') return '0x7a69';
      if (method === 'eth_call') return '0x';
      if (method === 'eth_getTransactionCount') return '0x0';
      if (method === 'eth_estimateGas') return '0x186a0';
      if (method === 'eth_maxPriorityFeePerGas') return '0x1';
      if (method === 'eth_blockNumber') return '0x2';
      if (method === 'eth_getBlockByNumber') {
        const [num] = params as [string];
        return {
          number: num === 'latest' ? '0x2' : num,
          hash: blockHash,
          baseFeePerGas: '0x1',
          transactions: lastReceiptHash ? [lastReceiptHash] : [],
        };
      }
      if (method === 'eth_getTransactionReceipt') {
        const [hash] = params as [Hex];
        lastReceiptHash = hash;
        return {
          transactionHash: hash,
          blockHash,
          blockNumber: '0x1',
          from: account.address,
          to: addresses.evidence,
          transactionIndex: '0x0',
          contractAddress: null,
          cumulativeGasUsed: '0x5208',
          gasUsed: '0x5208',
          effectiveGasPrice: '0x1',
          logsBloom: `0x${'00'.repeat(256)}`,
          status: '0x1',
          type: '0x2',
          logs: receiptLogs(hash),
        };
      }
      throw new Error(`Unexpected RPC ${method}`);
    },
  }, { retryCount: 0 });
  const client = createPublicClient({ cacheTime: 0, transport });
  const wallet = createWalletClient({
    account: {
      ...account,
      signTransaction: async tx => {
        signCount++;
        return account.signTransaction(tx);
      },
    },
    chain: foundry,
    transport,
  });
  return { client, wallet, signCount: () => signCount };
}

function makeRecord(key: string, hash: Hex, status: TransactionRecord['status'] = 'confirmed'): TransactionRecord {
  return {
    key,
    hash,
    from: account.address,
    to: addresses.evidence,
    nonce: '0',
    status,
    confirmations: status === 'confirmed' || status === 'reverted' ? 2 : 0,
    ...(status === 'confirmed' || status === 'reverted' ? { blockNumber: '1', blockHash } : {}),
    updatedAt: '2026-12-07T00:00:00.000Z',
  };
}

test('execute calls onSigned before submission and reads IDs created by Core, extensions and applications', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const extensions = new AvaExtensions(sdk, { decisions: decisionsAddress });
  const evidenceEvent = avaAbis.evidence.find(i => i.type === 'event' && i.name === 'EvidenceRegistered')!;
  const decisionEvent = avaExtensionAbis.decisions.find(i => i.type === 'event' && i.name === 'RequestOpened')!;
  const workOrderEvent = appAbi[0];

  const { client, wallet, signCount } = mockClient(hash => [
    {
      address: addresses.evidence,
      topics: encodeEventTopics({ abi: [evidenceEvent], eventName: 'EvidenceRegistered', args: { evidenceId: 11n, appId: zeroHash, packageId: 1n } }),
      data: encodeAbiParameters([{ type: 'bytes32' }, { type: 'bytes32' }, { type: 'bytes32' }, { type: 'address' }], [zeroHash, zeroHash, zeroHash, account.address]),
      blockHash, blockNumber: '0x1', transactionHash: hash, transactionIndex: '0x0', logIndex: '0x0', removed: false,
    },
    {
      address: decisionsAddress,
      topics: encodeEventTopics({ abi: [decisionEvent], eventName: 'RequestOpened', args: { requestId: 22n, requestHash: zeroHash, creator: account.address } }),
      data: '0x',
      blockHash, blockNumber: '0x1', transactionHash: hash, transactionIndex: '0x0', logIndex: '0x1', removed: false,
    },
    {
      address: appContractAddress,
      topics: encodeEventTopics({ abi: [workOrderEvent], eventName: 'WorkOrderCreated', args: { orderId: 33n, creator: account.address } }),
      data: '0x',
      blockHash, blockNumber: '0x1', transactionHash: hash, transactionIndex: '0x0', logIndex: '0x2', removed: false,
    },
  ]);

  const events: string[] = [];
  const service = {
    submit: async (key: string, serialized: Hex) => {
      events.push(`submit:${key}`);
      return makeRecord(key, keccak256(serialized), 'pending');
    },
    recoverSubmit: async () => { throw new Error('recoverSubmit must not be called by execute'); },
    observeTransaction: async ({ key, hash }: Pick<TransactionRecord, 'key' | 'hash'>) => {
      events.push(`observe:${key}`);
      return makeRecord(key, hash, 'confirmed');
    },
  };

  const flow = new AvaTransactionFlow({ sdk, client, service, extensions, defaultPollIntervalMs: 10 });
  const call = sdk.allocate(1n, { roleKey: zeroHash, authorityId: zeroHash });

  // Extract an ID emitted by a Core contract.
  const coreResult = await flow.execute({
    wallet, key: 'flow:1', call,
    onSigned: signed => {
      events.push(`signed:${signed.key}`);
      assert.equal(signed.hash, keccak256(signed.serializedTransaction));
    },
    createdId: { kind: 'core', source: 'evidence', eventName: 'EvidenceRegistered', idField: 'evidenceId' },
  });
  assert.deepEqual(events, ['signed:flow:1', 'submit:flow:1', 'observe:flow:1']);
  assert.equal(coreResult.outcome, 'confirmed');
  assert.equal(coreResult.originalHash, keccak256(coreResult.serializedTransaction));
  assert.equal(coreResult.hash, coreResult.originalHash);
  assert.equal(coreResult.createdId?.id, 11n);
  assert.equal(signCount(), 1);

  // Extract an ID emitted by an extension.
  const extResult = await flow.execute({
    wallet, key: 'peer:2', call,
    onSigned: () => {},
    createdId: { kind: 'extension', source: 'decisions', eventName: 'RequestOpened', idField: 'requestId' },
  });
  assert.equal(extResult.outcome, 'confirmed');
  assert.equal(extResult.createdId?.id, 22n);

  // Extract an ID emitted by the configured application contract.
  const appResult = await flow.execute({
    wallet, key: 'work:3', call,
    onSigned: () => {},
    createdId: { kind: 'contract', emitter: appContractAddress, abi: appAbi, eventName: 'WorkOrderCreated', idField: 'orderId' },
  });
  assert.equal(appResult.outcome, 'confirmed');
  assert.equal(appResult.createdId?.id, 33n);
  assert.equal(signCount(), 3);
});

test('a created ID and its transaction must come from the same block, including after a reorg', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const hash = keccak256('0x1234');
  const { client } = mockClient(() => [{
    address: appContractAddress,
    topics: encodeEventTopics({ abi: appAbi, eventName: 'WorkOrderCreated', args: { orderId: 33n, creator: account.address } }),
    data: '0x', blockHash, blockNumber: '0x1', transactionHash: hash,
    transactionIndex: '0x0', logIndex: '0x0', removed: false,
  }]);
  const input = {
    key: 'order:33', hash,
    createdId: { kind: 'contract' as const, emitter: appContractAddress, abi: appAbi, eventName: 'WorkOrderCreated', idField: 'orderId' },
  };
  const receipt = makeRecord(input.key, hash);
  const unexpected = async (): Promise<never> => { throw new Error('observation cannot resubmit'); };
  const flow = new AvaTransactionFlow({ sdk, client, service: {
    submit: unexpected, recoverSubmit: unexpected, observeTransaction: async () => Object.create(receipt),
  } });
  for (const [height, block] of [['1', zeroHash], ['2', blockHash]] as const) {
    receipt.blockNumber = height;
    receipt.blockHash = block;
    await assert.rejects(flow.observe(input), e => e instanceof AvaReceiptError && e.code === 'receipt_mismatch');
  }
  receipt.blockNumber = '1';
  const observed = flow.observe(input);
  input.createdId.emitter = addresses.evidence;
  const result = await observed;
  assert.equal(result.createdId?.id, 33n);
  assert.deepEqual(result.transaction, receipt);
  receipt.blockNumber = '9';
  assert.equal(result.transaction.blockNumber, '1');
});

test('signing and recovery keep the original key, persistence callback and allowed hashes', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const { wallet, client } = mockClient();
  const replacement = keccak256('0xabcd');
  const keys: string[] = [];
  const flow = new AvaTransactionFlow({ sdk, client, service: {
    submit: async (key, raw) => makeRecord(key, keccak256(raw)),
    recoverSubmit: async key => makeRecord(key, replacement),
    observeTransaction: async ({ key }) => makeRecord(key, replacement),
  } });
  const input = {
    key: 'order:original', wallet, call: sdk.allocate(1n, { roleKey: zeroHash, authorityId: zeroHash }),
    onSigned: ({ key }: { key: string }) => { keys.push(key); },
  };
  const signing = flow.execute(input);
  input.key = 'order:other';
  input.onSigned = () => { keys.push('wrong callback'); };
  const signed = await signing;
  assert.deepEqual(keys, ['order:original']);
  assert.equal(signed.key, 'order:original');

  const recovery = { key: signed.key, serializedTransaction: signed.serializedTransaction, acceptedHashes: [] as Hex[] };
  const pending = flow.recover(recovery);
  recovery.acceptedHashes.push(replacement);
  await assert.rejects(pending, e => e instanceof AvaServiceError && e.code === 'transaction_identity_mismatch');
  assert.equal((await flow.recover(recovery)).hash, replacement);
});

test('custom observers must return terminal records with a confirmed block', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const { client } = mockClient();
  const tx = makeRecord('order:observed', keccak256('0x12'));
  const unused = async (): Promise<never> => { throw new Error('unexpected submit'); };
  const flow = new AvaTransactionFlow({ sdk, client, service: {
    submit: unused, recoverSubmit: unused, observeTransaction: async () => tx,
  } });
  const input = { key: tx.key, hash: tx.hash };
  tx.confirmations = 0;
  await assert.rejects(flow.observe(input), e => e instanceof AvaServiceError && e.code === 'malformed_response');
  tx.confirmations = 1;
  delete tx.blockHash;
  await assert.rejects(flow.observe(input), e => e instanceof AvaServiceError && e.code === 'malformed_response');
  tx.blockHash = blockHash;
  assert.equal((await flow.observe(input)).outcome, 'confirmed');
});

test('after a failed submission the caller can use the bytes captured by onSigned without signing again', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const { client, wallet, signCount } = mockClient();
  let observedCalls = 0, recoverCalls = 0;
  let captured: { key: string; hash: Hex; serializedTransaction: Hex } | undefined;

  const service = {
    submit: async () => { throw new AvaServiceError('transport', 'transport_error'); },
    recoverSubmit: async (key: string, serialized: Hex) => {
      recoverCalls++;
      return makeRecord(key, keccak256(serialized), 'pending');
    },
    observeTransaction: async ({ key, hash }: Pick<TransactionRecord, 'key' | 'hash'>) => {
      observedCalls++;
      return makeRecord(key, hash, 'confirmed');
    },
  };

  const flow = new AvaTransactionFlow({ sdk, client, service });
  const call = sdk.allocate(1n, { roleKey: zeroHash, authorityId: zeroHash });

  await assert.rejects(
    flow.execute({
      wallet, key: 'flow:uncertain', call,
      onSigned: signed => { captured = signed; },
    }),
    error => {
      assert.deepEqual(submissionFailure(error), { status: 'submission-uncertain', code: 'relay_unavailable' });
      return true;
    },
  );
  assert.equal(signCount(), 1, 'must sign exactly once and never auto-resign');
  assert.equal(observedCalls, 0, 'must not observe after failed submit');
  assert.ok(captured, 'onSigned captured exact original bytes before submit');

  // Explicit recovery with mismatched expectedHash is refused before contacting the service.
  await assert.rejects(
    flow.recover({
      key: captured.key,
      serializedTransaction: captured.serializedTransaction,
      expectedHash: `0x${'99'.repeat(32)}`,
    }),
    error => error instanceof AvaServiceError && error.kind === 'malformed_response' && error.code === 'transaction_identity_mismatch',
  );
  assert.equal(recoverCalls, 0);

  // Explicit recovery with original bytes succeeds without touching the wallet.
  const recovered = await flow.recover({
    key: captured.key,
    serializedTransaction: captured.serializedTransaction,
    expectedHash: captured.hash,
  });
  assert.equal(signCount(), 1, 'recovery never re-signs');
  assert.equal(recoverCalls, 1);
  assert.equal(observedCalls, 1);
  assert.equal(recovered.outcome, 'confirmed');
  assert.equal(recovered.hash, captured.hash);
});

test('observation skips created IDs on revert and missing extensions block signing', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const { client, wallet, signCount } = mockClient();
  const txHash = `0x${'77'.repeat(32)}` as Hex;
  let submitCalls = 0, recoverCalls = 0;

  const service = {
    submit: async () => { submitCalls++; throw new Error('unexpected'); },
    recoverSubmit: async () => { recoverCalls++; throw new Error('unexpected'); },
    observeTransaction: async ({ key, hash }: Pick<TransactionRecord, 'key' | 'hash'>) => makeRecord(key, hash, 'reverted'),
  };

  const flow = new AvaTransactionFlow({ sdk, client, service });
  const observed = await flow.observe({
    key: 'peer:reverted',
    hash: txHash,
    createdId: { kind: 'core', source: 'evidence', eventName: 'EvidenceRegistered', idField: 'evidenceId' },
  });
  assert.equal(observed.outcome, 'reverted');
  assert.equal(observed.createdId, undefined);
  assert.equal(submitCalls, 0);
  assert.equal(recoverCalls, 0);

  // Require an onSigned callback before asking the wallet to sign.
  await assert.rejects(
    flow.execute({
      wallet, key: 'peer:no-capture',
      call: sdk.allocate(1n, { roleKey: zeroHash, authorityId: zeroHash }),
      onSigned: undefined as never,
    }),
    TypeError,
  );
  assert.equal(signCount(), 0, 'missing onSigned must fail before signing');

  // Reject an extension event query before signing or submitting if the extension client is absent.
  await assert.rejects(
    flow.execute({
      wallet, key: 'peer:no-ext',
      call: sdk.allocate(1n, { roleKey: zeroHash, authorityId: zeroHash }),
      onSigned: () => {},
      createdId: { kind: 'extension', source: 'decisions', eventName: 'RequestOpened', idField: 'requestId' },
    }),
    error => error instanceof AvaReceiptError && error.code === 'invalid_request',
  );
  // Reject missing contracts, unknown events and unknown ID fields before signing.
  const partialExtFlow = new AvaTransactionFlow({ sdk, client, service, extensions: new AvaExtensions(sdk, {}) });
  for (const badSpec of [
    { kind: 'extension' as const, source: 'decisions' as const, eventName: 'RequestOpened', idField: 'requestId' },
    { kind: 'core' as const, source: 'evidence' as const, eventName: 'NonExistentEvent', idField: 'evidenceId' },
    { kind: 'core' as const, source: 'evidence' as const, eventName: 'EvidenceRegistered', idField: 'wrongField' },
    { kind: 'contract' as const, emitter: appContractAddress, abi: appAbi, eventName: 'WorkOrderCreated', idField: 'creator' },
    { kind: 'contract' as const, emitter: appContractAddress, abi: [{ ...appAbi[0], inputs: null }] as never,
      eventName: 'WorkOrderCreated', idField: 'orderId' },
    { kind: 'contract' as const, emitter: appContractAddress, abi: [{ ...appAbi[0], metadata: () => {} }] as never,
      eventName: 'WorkOrderCreated', idField: 'orderId' },
    { kind: 'contract' as const, emitter: appContractAddress, abi: appAbi, eventName: 'WorkOrderCreated', idField: 'orderId',
      idType: null as never },
    { kind: 'contract' as const, emitter: appContractAddress, abi: appAbi, eventName: 'WorkOrderCreated', idField: 'missing' },
  ]) {
    await assert.rejects(
      partialExtFlow.execute({
        wallet, key: 'peer:bad-spec',
        call: sdk.allocate(1n, { roleKey: zeroHash, authorityId: zeroHash }),
        onSigned: () => {},
        createdId: badSpec,
      }),
      error => error instanceof AvaReceiptError && error.code === 'invalid_request',
    );
  }
  assert.equal(signCount(), 0, 'invalid createdId spec must fail before signing');
});

test('AvaTransactionFlow supports lazy post-sign key allocation and pending cancel/timeout to later observe parity', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const { client, wallet, signCount } = mockClient();
  let sequence = 0;
  let captured: { key: string; hash: Hex; serializedTransaction: Hex } | undefined;
  let submitCalls = 0;
  let observePhase: 'cancel' | 'timeout' | 'confirmed' = 'cancel';

  const service = {
    submit: async (key: string, serialized: Hex) => {
      submitCalls++;
      return makeRecord(key, keccak256(serialized), 'pending');
    },
    recoverSubmit: async () => { throw new Error('recoverSubmit must not run during observation'); },
    observeTransaction: async ({ key, hash }: Pick<TransactionRecord, 'key' | 'hash'>) => {
      if (observePhase === 'cancel') throw new AvaServiceError('cancelled', 'observation_cancelled');
      if (observePhase === 'timeout') throw new AvaServiceError('cancelled', 'observation_timeout');
      return makeRecord(key, hash, 'confirmed');
    },
  };

  // A failed simulation leaves the key callback unused.
  const failingClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_call') throw { code: 3, message: 'execution reverted', data: '0x' };
        throw new Error(method);
      },
    }, { retryCount: 0 }),
  });
  const failingFlow = new AvaTransactionFlow({ sdk, client: failingClient, service });
  await assert.rejects(failingFlow.execute({
    wallet,
    key: () => `flow:${++sequence}`,
    call: sdk.allocate(1n, { roleKey: zeroHash, authorityId: zeroHash }),
    onSigned: () => {},
  }));
  assert.equal(sequence, 0, 'failed sign must not burn sequence key');

  // After cancellation or timeout, observation can recover the confirmation of the same transaction.
  const flow = new AvaTransactionFlow({ sdk, client, service });
  await assert.rejects(
    flow.execute({
      wallet,
      key: () => `flow:${++sequence}`,
      call: sdk.allocate(1n, { roleKey: zeroHash, authorityId: zeroHash }),
      onSigned: signed => { captured = signed; },
    }),
    error => error instanceof AvaServiceError && error.kind === 'cancelled' && error.code === 'observation_cancelled',
  );
  assert.equal(sequence, 1);
  assert.equal(signCount(), 1);
  assert.equal(submitCalls, 1);
  assert.ok(captured);

  observePhase = 'timeout';
  await assert.rejects(
    flow.observe({ key: captured.key, hash: captured.hash }),
    error => error instanceof AvaServiceError && error.kind === 'cancelled' && error.code === 'observation_timeout',
  );

  observePhase = 'confirmed';
  const confirmed = await flow.observe({ key: captured.key, hash: captured.hash });
  assert.equal(confirmed.outcome, 'confirmed');
  assert.equal(confirmed.hash, captured.hash);
  assert.equal(signCount(), 1, 'pending observation recovery must never re-sign');
  assert.equal(submitCalls, 1, 'pending observation recovery must never re-submit');
});

test('AvaTransactionFlow forwards timeoutMs and defaultTimeoutMs to submit and recoverSubmit', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const { client, wallet } = mockClient();
  const seenSubmitTimeouts: Array<number | undefined> = [];
  const seenRecoverTimeouts: Array<number | undefined> = [];
  const service = {
    submit: async (key: string, serialized: Hex, options?: { timeoutMs?: number }) => {
      seenSubmitTimeouts.push(options?.timeoutMs);
      return makeRecord(key, keccak256(serialized), 'pending');
    },
    recoverSubmit: async (key: string, serialized: Hex, options?: { timeoutMs?: number }) => {
      seenRecoverTimeouts.push(options?.timeoutMs);
      return makeRecord(key, keccak256(serialized), 'pending');
    },
    observeTransaction: async ({ key, hash }: Pick<TransactionRecord, 'key' | 'hash'>) => makeRecord(key, hash, 'confirmed'),
  };
  const flow = new AvaTransactionFlow({ sdk, client, service, defaultTimeoutMs: 4500 });
  const call = sdk.allocate(1n, { roleKey: zeroHash, authorityId: zeroHash });
  let captured!: { key: string; hash: Hex; serializedTransaction: Hex };
  await flow.execute({ wallet, key: 'timeout-default', call, onSigned: s => { captured = s; } });
  await flow.execute({ wallet, key: 'timeout-override', call, timeoutMs: 1200, onSigned: () => {} });
  await flow.recover({ key: captured.key, serializedTransaction: captured.serializedTransaction });
  await flow.recover({ key: captured.key, serializedTransaction: captured.serializedTransaction, timeoutMs: 900 });
  assert.deepEqual(seenSubmitTimeouts, [4500, 1200]);
  assert.deepEqual(seenRecoverTimeouts, [4500, 900]);
});

test('observation forwards retry settings and accepts confirmed or reverted replacement hashes', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const evidenceEvent = avaAbis.evidence.find(i => i.type === 'event' && i.name === 'EvidenceRegistered')!;
  const primaryHash = `0x${'11'.repeat(32)}` as Hex;
  const replacementHash = `0x${'aB'.repeat(32)}` as Hex;
  const replacementLower = replacementHash.toLowerCase() as Hex;
  const unexpectedHash = `0x${'cc'.repeat(32)}` as Hex;

  const { client, wallet } = mockClient(hash => [
    {
      address: addresses.evidence,
      topics: encodeEventTopics({ abi: [evidenceEvent], eventName: 'EvidenceRegistered', args: { evidenceId: 44n, appId: zeroHash, packageId: 1n } }),
      data: encodeAbiParameters([{ type: 'bytes32' }, { type: 'bytes32' }, { type: 'bytes32' }, { type: 'address' }], [zeroHash, zeroHash, zeroHash, account.address]),
      blockHash, blockNumber: '0x1', transactionHash: hash, transactionIndex: '0x0', logIndex: '0x0', removed: false,
    },
  ]);

  const seenObserveOpts: Array<{
    acceptedHashes?: readonly Hex[];
    maxRetries?: number;
    retryBaseDelayMs?: number;
  }> = [];
  let observeOutcome: { hash: Hex; status: TransactionRecord['status'] } = { hash: replacementHash, status: 'confirmed' };
  let submitTerminal: { hash: Hex; status: TransactionRecord['status'] } | undefined;
  let recoverTerminal: { hash: Hex; status: TransactionRecord['status'] } | undefined;

  const service = {
    submit: async (key: string, serialized: Hex) =>
      submitTerminal
        ? makeRecord(key, submitTerminal.hash, submitTerminal.status)
        : makeRecord(key, keccak256(serialized), 'pending'),
    recoverSubmit: async (key: string, serialized: Hex) =>
      recoverTerminal
        ? makeRecord(key, recoverTerminal.hash, recoverTerminal.status)
        : makeRecord(key, keccak256(serialized), 'pending'),
    observeTransaction: async (
      { key }: Pick<TransactionRecord, 'key' | 'hash'>,
      options?: { acceptedHashes?: readonly Hex[]; maxRetries?: number; retryBaseDelayMs?: number },
    ) => {
      seenObserveOpts.push({
        acceptedHashes: options?.acceptedHashes,
        maxRetries: options?.maxRetries,
        retryBaseDelayMs: options?.retryBaseDelayMs,
      });
      return makeRecord(key, observeOutcome.hash, observeOutcome.status);
    },
  };

  const flow = new AvaTransactionFlow({ sdk, client, service });
  const createdId = { kind: 'core' as const, source: 'evidence' as const, eventName: 'EvidenceRegistered', idField: 'evidenceId' };
  const call = sdk.allocate(1n, { roleKey: zeroHash, authorityId: zeroHash });

  // Observation matches an allowed replacement hash without regard to case and reads its created ID.
  const obsConfirmed = await flow.observe({
    key: 'flow:obs-confirmed',
    hash: primaryHash,
    acceptedHashes: [replacementLower],
    maxRetries: 3,
    retryBaseDelayMs: 250,
    createdId,
  });
  assert.equal(obsConfirmed.outcome, 'confirmed');
  assert.equal(obsConfirmed.hash, replacementHash);
  assert.equal(obsConfirmed.createdId?.id, 44n);
  assert.equal(obsConfirmed.createdId?.transactionHash, replacementHash);

  // A reverted replacement is still attributed to its own hash.
  observeOutcome = { hash: replacementHash, status: 'reverted' };
  const obsReverted = await flow.observe({
    key: 'flow:obs-reverted',
    hash: primaryHash,
    acceptedHashes: [replacementLower],
    maxRetries: 2,
    retryBaseDelayMs: 125,
    createdId,
  });
  assert.equal(obsReverted.outcome, 'reverted');
  assert.equal(obsReverted.hash, replacementHash);
  assert.equal(obsReverted.createdId, undefined);

  // Observation rejects unrelated transaction hashes.
  observeOutcome = { hash: unexpectedHash, status: 'confirmed' };
  await assert.rejects(
    flow.observe({
      key: 'flow:obs-unexpected',
      hash: primaryHash,
      acceptedHashes: [replacementLower],
    }),
    error => error instanceof AvaServiceError && error.kind === 'malformed_response' && error.code === 'transaction_identity_mismatch',
  );

  // A pending submission passes the allowed hashes and retry settings to observation.
  observeOutcome = { hash: replacementHash, status: 'confirmed' };
  let captured!: { key: string; hash: Hex; serializedTransaction: Hex };
  const execObserved = await flow.execute({
    wallet,
    key: 'flow:exec-observed',
    call,
    onSigned: s => { captured = s; },
    acceptedHashes: [replacementLower],
    maxRetries: 4,
    retryBaseDelayMs: 300,
    createdId,
  });
  assert.equal(execObserved.outcome, 'confirmed');
  assert.equal(execObserved.hash, replacementHash);
  assert.equal(execObserved.originalHash, captured.hash);
  assert.equal(execObserved.createdId?.id, 44n);

  // execute returns a confirmed replacement directly from the submit response.
  const observeCallsBeforeFastPath = seenObserveOpts.length;
  submitTerminal = { hash: replacementHash, status: 'confirmed' };
  const execFast = await flow.execute({
    wallet,
    key: 'flow:exec-fast',
    call,
    onSigned: () => {},
    acceptedHashes: [replacementLower],
    createdId,
  });
  assert.equal(execFast.outcome, 'confirmed');
  assert.equal(execFast.hash, replacementHash);
  assert.equal(seenObserveOpts.length, observeCallsBeforeFastPath);
  submitTerminal = undefined;

  // A pending recovery passes observation settings through and can settle on the allowed replacement.
  const recObserved = await flow.recover({
    key: captured.key,
    serializedTransaction: captured.serializedTransaction,
    expectedHash: captured.hash,
    acceptedHashes: [replacementLower],
    maxRetries: 5,
    retryBaseDelayMs: 400,
    createdId,
  });
  assert.equal(recObserved.outcome, 'confirmed');
  assert.equal(recObserved.hash, replacementHash);
  assert.equal(recObserved.originalHash, captured.hash);
  assert.equal(recObserved.createdId?.id, 44n);

  // recover returns the reverted replacement directly from the relay response.
  const observeCallsBeforeRecoverFast = seenObserveOpts.length;
  recoverTerminal = { hash: replacementHash, status: 'reverted' };
  const recFast = await flow.recover({
    key: captured.key,
    serializedTransaction: captured.serializedTransaction,
    acceptedHashes: [replacementLower],
  });
  assert.equal(recFast.outcome, 'reverted');
  assert.equal(recFast.hash, replacementHash);
  assert.equal(seenObserveOpts.length, observeCallsBeforeRecoverFast);
  recoverTerminal = undefined;

  // Submission and recovery both reject unrelated transaction hashes.
  observeOutcome = { hash: unexpectedHash, status: 'confirmed' };
  await assert.rejects(
    flow.execute({
      wallet,
      key: 'flow:exec-unexpected',
      call,
      onSigned: () => {},
      acceptedHashes: [replacementLower],
    }),
    error => error instanceof AvaServiceError && error.kind === 'malformed_response' && error.code === 'transaction_identity_mismatch',
  );
  await assert.rejects(
    flow.recover({
      key: captured.key,
      serializedTransaction: captured.serializedTransaction,
      acceptedHashes: [replacementLower],
    }),
    error => error instanceof AvaServiceError && error.kind === 'malformed_response' && error.code === 'transaction_identity_mismatch',
  );

  // Verify exact forwarded options for observe(), execute(), and recover().
  assert.deepEqual(seenObserveOpts.slice(0, 5), [
    { acceptedHashes: [replacementLower], maxRetries: 3, retryBaseDelayMs: 250 },
    { acceptedHashes: [replacementLower], maxRetries: 2, retryBaseDelayMs: 125 },
    { acceptedHashes: [replacementLower], maxRetries: undefined, retryBaseDelayMs: undefined },
    { acceptedHashes: [replacementLower], maxRetries: 4, retryBaseDelayMs: 300 },
    { acceptedHashes: [replacementLower], maxRetries: 5, retryBaseDelayMs: 400 },
  ]);
});

test('AvaTransactionFlow rejects dot-segment transaction keys across execute, recover, and observe', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const { client, wallet, signCount } = mockClient();
  let serviceCalls = 0;
  const service = {
    submit: async () => { serviceCalls++; throw new Error('unexpected submit'); },
    recoverSubmit: async () => { serviceCalls++; throw new Error('unexpected recoverSubmit'); },
    observeTransaction: async () => { serviceCalls++; throw new Error('unexpected observeTransaction'); },
  };
  const flow = new AvaTransactionFlow({ sdk, client, service });
  const call = sdk.allocate(1n, { roleKey: zeroHash, authorityId: zeroHash });
  const txHash = `0x${'11'.repeat(32)}` as Hex;

  for (const badKey of ['.', '..']) {
    await assert.rejects(
      flow.execute({ wallet, key: badKey, call, onSigned: () => {} }),
      TypeError,
    );
    await assert.rejects(
      flow.recover({ key: badKey, serializedTransaction: '0x1234' }),
      TypeError,
    );
    await assert.rejects(
      flow.observe({ key: badKey, hash: txHash }),
      TypeError,
    );
  }
  assert.equal(signCount(), 0, 'static dot-segment keys must fail before signing');

  let onSignedCalls = 0;
  for (const badKey of ['.', '..']) {
    await assert.rejects(
      flow.execute({
        wallet,
        key: () => badKey,
        call,
        onSigned: () => { onSignedCalls++; },
      }),
      TypeError,
    );
  }
  assert.equal(onSignedCalls, 0);
  assert.equal(serviceCalls, 0);
});

test('AvaTransactionFlow distinguishes originalHash from settled replacement hash and requires observe-first after restart', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const evidenceEvent = avaAbis.evidence.find(i => i.type === 'event' && i.name === 'EvidenceRegistered')!;
  const settledHash = `0x${'dE'.repeat(32)}` as Hex;
  let unreplacedHash: Hex | undefined;
  const { client, wallet, signCount } = mockClient(hash => (
    hash.toLowerCase() === settledHash.toLowerCase()
    || (unreplacedHash !== undefined && hash.toLowerCase() === unreplacedHash.toLowerCase())
      ? [{
          address: addresses.evidence,
          topics: encodeEventTopics({ abi: [evidenceEvent], eventName: 'EvidenceRegistered', args: { evidenceId: 77n, appId: zeroHash, packageId: 1n } }),
          data: encodeAbiParameters([{ type: 'bytes32' }, { type: 'bytes32' }, { type: 'bytes32' }, { type: 'address' }], [zeroHash, zeroHash, zeroHash, account.address]),
          blockHash, blockNumber: '0x1', transactionHash: hash, transactionIndex: '0x0', logIndex: '0x0', removed: false,
        }]
      : []
  ));

  // Model the relay binding: recovery of original bytes conflicts while the key points to a replacement.
  const activeByKey = new Map<string, { hash: Hex; status: TransactionRecord['status'] }>();
  let recoverCalls = 0;
  const service = {
    submit: async (key: string, serialized: Hex) => {
      const txHash = keccak256(serialized);
      activeByKey.set(key, { hash: txHash, status: 'pending' });
      return makeRecord(key, txHash, 'pending');
    },
    recoverSubmit: async (key: string, serialized: Hex) => {
      recoverCalls++;
      const active = activeByKey.get(key);
      if (!active) throw new AvaServiceError('http', 'transaction_not_found', 404);
      const incomingHash = keccak256(serialized);
      if (active.hash.toLowerCase() !== incomingHash.toLowerCase()) {
        throw new AvaServiceError('http', 'transaction_conflict', 409);
      }
      return makeRecord(key, active.hash, active.status);
    },
    observeTransaction: async ({ key }: Pick<TransactionRecord, 'key' | 'hash'>) => {
      const active = activeByKey.get(key);
      if (!active) throw new AvaServiceError('http', 'transaction_not_found', 404);
      if (key === 'flow:replace-persist' && active.status === 'pending') {
        activeByKey.set(key, { hash: settledHash, status: 'confirmed' });
      } else if (active.status === 'pending') {
        activeByKey.set(key, { hash: active.hash, status: 'confirmed' });
      }
      const current = activeByKey.get(key)!;
      return makeRecord(key, current.hash, current.status);
    },
  };

  const flow = new AvaTransactionFlow({ sdk, client, service });
  const createdId = { kind: 'core' as const, source: 'evidence' as const, eventName: 'EvidenceRegistered', idField: 'evidenceId' };
  const call = sdk.allocate(1n, { roleKey: zeroHash, authorityId: zeroHash });

  // The result identifies the confirmed replacement and retains the hash of the saved original bytes.
  const res = await flow.execute({
    wallet,
    key: 'flow:replace-persist',
    call,
    onSigned: () => {},
    acceptedHashes: [settledHash],
    createdId,
  });
  assert.equal(res.outcome, 'confirmed');
  assert.equal(res.hash, settledHash);
  assert.equal(res.originalHash, keccak256(res.serializedTransaction));
  assert.notEqual(res.originalHash.toLowerCase(), res.hash.toLowerCase());
  assert.equal(res.createdId?.id, 77n);
  assert.equal(res.createdId?.transactionHash, settledHash);

  // Save the transaction identity and simulate a restart.
  const persisted = {
    key: res.key,
    originalHash: res.originalHash,
    settledHash: res.hash,
    serializedTransaction: res.serializedTransaction,
  };
  const restartedFlow = new AvaTransactionFlow({ sdk, client, service });

  // A restarted caller can observe with either the saved identity and allowed replacement or the settled hash.
  const observedViaOriginal = await restartedFlow.observe({
    key: persisted.key,
    hash: persisted.originalHash,
    acceptedHashes: [persisted.settledHash],
    createdId,
  });
  assert.equal(observedViaOriginal.outcome, 'confirmed');
  assert.equal(observedViaOriginal.hash, persisted.settledHash);
  assert.equal(observedViaOriginal.createdId?.id, 77n);
  assert.equal(observedViaOriginal.createdId?.transactionHash, persisted.settledHash);

  const observedViaSettled = await restartedFlow.observe({
    key: persisted.key,
    hash: persisted.settledHash,
    createdId,
  });
  assert.equal(observedViaSettled.outcome, 'confirmed');
  assert.equal(observedViaSettled.hash, persisted.settledHash);
  assert.equal(observedViaSettled.createdId?.id, 77n);
  assert.equal(observedViaSettled.createdId?.transactionHash, persisted.settledHash);
  assert.equal(recoverCalls, 0);

  // Reject the settled hash before calling the relay because it does not match the original signed bytes.
  await assert.rejects(
    restartedFlow.recover({
      key: persisted.key,
      serializedTransaction: persisted.serializedTransaction,
      expectedHash: persisted.settledHash,
      acceptedHashes: [persisted.settledHash],
      createdId,
    }),
    error => error instanceof AvaServiceError && error.kind === 'malformed_response' && error.code === 'transaction_identity_mismatch',
  );
  assert.equal(recoverCalls, 0);

  // Recovery gets HTTP 409 transaction_conflict after replacement. The settled transaction remains observable.
  await assert.rejects(
    restartedFlow.recover({
      key: persisted.key,
      serializedTransaction: persisted.serializedTransaction,
      expectedHash: persisted.originalHash,
      acceptedHashes: [persisted.settledHash],
      createdId,
    }),
    error => error instanceof AvaServiceError && error.kind === 'http' && error.status === 409 && error.code === 'transaction_conflict',
  );
  assert.equal(recoverCalls, 1);

  const observedAfterConflict = await restartedFlow.observe({
    key: persisted.key,
    hash: persisted.originalHash,
    acceptedHashes: [persisted.settledHash],
    createdId,
  });
  assert.equal(observedAfterConflict.outcome, 'confirmed');
  assert.equal(observedAfterConflict.hash, persisted.settledHash);
  assert.equal(observedAfterConflict.createdId?.id, 77n);
  assert.equal(observedAfterConflict.createdId?.transactionHash, persisted.settledHash);
  assert.equal(signCount(), 1);

  // Recovery succeeds while the key points to the original signed transaction.
  const unreplacedRes = await flow.execute({
    wallet,
    key: 'flow:unreplaced-persist',
    call,
    onSigned: signed => { unreplacedHash = signed.hash; },
    createdId,
  });
  assert.equal(unreplacedRes.outcome, 'confirmed');
  assert.equal(unreplacedRes.hash, unreplacedRes.originalHash);
  assert.equal(signCount(), 2);

  const recoveredUnreplaced = await restartedFlow.recover({
    key: unreplacedRes.key,
    serializedTransaction: unreplacedRes.serializedTransaction,
    expectedHash: unreplacedRes.originalHash,
    createdId,
  });
  assert.equal(signCount(), 2);
  assert.equal(recoverCalls, 2);
  assert.equal(recoveredUnreplaced.outcome, 'confirmed');
  assert.equal(recoveredUnreplaced.originalHash, unreplacedRes.originalHash);
  assert.equal(recoveredUnreplaced.hash, unreplacedRes.originalHash);
  assert.equal(recoveredUnreplaced.createdId?.id, 77n);
  assert.equal(recoveredUnreplaced.createdId?.transactionHash, unreplacedRes.originalHash);
});

test('execute rejects invalid timeoutMs and pollIntervalMs before signing, onSigned, or submitting', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const { client, wallet, signCount } = mockClient();
  let onSignedCalls = 0;
  let submitCalls = 0;
  const service = {
    submit: async () => { submitCalls++; throw new Error('must not submit'); },
    recoverSubmit: async () => { submitCalls++; throw new Error('must not recover'); },
    observeTransaction: async () => { throw new Error('must not observe'); },
  };
  const flow = new AvaTransactionFlow({ sdk, client, service });
  const call = { to: addresses.evidence, data: '0x1234' as Hex };
  for (const bad of [{ timeoutMs: -5 }, { timeoutMs: NaN }, { pollIntervalMs: 0 }, { pollIntervalMs: -1 }] as const) {
    await assert.rejects(
      flow.execute({
        wallet, key: 'bad-timing', call, ...bad,
        onSigned: () => { onSignedCalls++; },
      }),
      RangeError,
    );
  }
  assert.equal(signCount(), 0);
  assert.equal(onSignedCalls, 0);
  assert.equal(submitCalls, 0);
});

test('AvaTransactionFlow.recover forwards acceptedHashes to service.recoverSubmit and survives fee replacement', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const { client, wallet } = mockClient();
  const replacementHash = `0x${'cc'.repeat(32)}` as Hex;
  let captured: { key: string; hash: Hex; serializedTransaction: Hex } | undefined;
  let forwardedAcceptedHashes: readonly Hex[] | undefined;

  const service = {
    submit: async () => { throw new AvaServiceError('transport', 'transport_error'); },
    recoverSubmit: async (key: string, _serialized: Hex, options?: { acceptedHashes?: readonly Hex[] }) => {
      forwardedAcceptedHashes = options?.acceptedHashes;
      return makeRecord(key, replacementHash, 'pending');
    },
    observeTransaction: async ({ key }: Pick<TransactionRecord, 'key' | 'hash'>) => makeRecord(key, replacementHash, 'confirmed'),
  };

  const flow = new AvaTransactionFlow({ sdk, client, service });
  await assert.rejects(
    flow.execute({
      wallet,
      key: 'flow:fee-replaced-recover',
      call: sdk.allocate(1n, { roleKey: zeroHash, authorityId: zeroHash }),
      onSigned: signed => { captured = signed; },
    }),
  );
  assert.ok(captured);

  const recovered = await flow.recover({
    key: captured.key,
    serializedTransaction: captured.serializedTransaction,
    expectedHash: captured.hash,
    acceptedHashes: [replacementHash],
  });
  assert.deepEqual(forwardedAcceptedHashes, [replacementHash]);
  assert.equal(recovered.outcome, 'confirmed');
  assert.equal(recovered.originalHash, captured.hash);
  assert.equal(recovered.hash, replacementHash);
});
