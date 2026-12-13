import assert from 'node:assert/strict';
import test from 'node:test';
import {
  concatHex,
  encodeAbiParameters,
  encodeEventTopics,
  keccak256,
  parseAbi,
  parseAbiParameters,
  stringToHex,
  toHex,
  zeroAddress,
  zeroHash,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  AvaSdk,
  buildPaymasterCapability,
  buildReceiptMerkleBatch,
  getWalletCapabilities,
  hashReceiptLeaf,
  hashReceiptNode,
  offchainReceiptHash,
  OffchainReceiptKind,
  parseSignedOffchainReceipt,
  prepareOffchainReceipt,
  readCanonicalEvents,
  readContractsCanonicalSettled,
  readCreatedIds,
  resolveActionSubstrate,
  sendBrowserTransaction,
  sendWalletBatchCalls,
  serializeSignedOffchainReceipt,
  signedEvidenceDigest,
  signOffchainReceipt,
  validateWorkflowSubstratePolicy,
  verifyOffchainReceiptSignature,
  verifyReceiptMerkleProof,
  type OffchainReceipt,
  type OffchainReceiptDomain,
  type SignedEvidenceRegistration,
  type WorkflowSubstratePolicy,
} from '../src/index.ts';

const TEST_ACCOUNT = privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80');
const OTHER_ACCOUNT = privateKeyToAccount('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
const ANCHOR_ADDR = '0x0000000000000000000000000000000000000a01' as Address;
const EVIDENCE_ADDR = '0x0000000000000000000000000000000000000e01' as Address;
const APP_ID = keccak256(toHex('ava.offchain.sdk.test.app'));
const WORKFLOW_KEY = keccak256(toHex('ava.offchain.sdk.test.workflow'));

function sampleReceipt(nonceLabel: string): OffchainReceipt {
  return {
    version: 'ava.offchain-receipt.v1',
    kind: OffchainReceiptKind.Attestation,
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: keccak256(toHex('role.reviewer')),
    actionKey: keccak256(toHex('action.attest')),
    authorityId: keccak256(toHex('auth.reviewer.1')),
    signer: TEST_ACCOUNT.address,
    subjectId: keccak256(toHex('subject.reviewer.1')),
    commitment: keccak256(toHex(`commit:${nonceLabel}`)),
    scopeHash: keccak256(toHex(`scope:${nonceLabel}`)),
    parentReceiptHash: zeroHash,
    issuedAt: 1_700_000_000n,
    expiresAt: 1_700_086_400n,
    nonce: keccak256(toHex(`nonce:${nonceLabel}`)),
    uri: `ava://offchain/${nonceLabel}`,
  };
}

test('merkle-batch builds deterministic domain-separated proofs across 1..7 leaves and rejects tampering', () => {
  assert.throws(() => buildReceiptMerkleBatch([]), /At least one receipt digest/);

  for (const count of [1, 2, 3, 4, 5, 7]) {
    const digests = Array.from({ length: count }, (_, i) => keccak256(toHex(`leaf:${count}:${i}`)));
    const tree = buildReceiptMerkleBatch(digests);
    assert.equal(tree.leaves.length, count);
    assert.equal(tree.leaves[0], hashReceiptLeaf(digests[0]!));

    for (let i = 0; i < count; i += 1) {
      const proof = tree.getProof(i);
      assert.equal(verifyReceiptMerkleProof(digests[i]!, proof, tree.root), true, `count=${count} idx=${i}`);
      assert.equal(
        verifyReceiptMerkleProof(keccak256(toHex(`forged:${count}:${i}`)), proof, tree.root),
        false,
      );
      if (proof.length > 0) {
        const corrupted = [...proof];
        corrupted[0] = keccak256(toHex('corrupted-sibling'));
        assert.equal(verifyReceiptMerkleProof(digests[i]!, corrupted, tree.root), false);
      }
    }
    assert.throws(() => tree.getProof(-1), RangeError);
    assert.throws(() => tree.getProof(count), RangeError);
  }

  // The leaf and internal node hashes use distinct input prefixes.
  const d0 = keccak256(toHex('sep-a'));
  const d1 = keccak256(toHex('sep-b'));
  assert.notEqual(hashReceiptLeaf(d0), d0);
  assert.equal(hashReceiptNode(d0, d1), hashReceiptNode(d1, d0));
});

test('offchain-receipt EIP-712 hashing matches exact Solidity abi.encode formula and verifies signatures', async () => {
  const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: ANCHOR_ADDR };
  const receipt = sampleReceipt('r1');
  const sdkDigest = offchainReceiptHash(domain, receipt);

  // Compute the digest independently using the Solidity field order.
  const domainTypeHash = keccak256(stringToHex('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'));
  const domainSeparator = keccak256(encodeAbiParameters(
    parseAbiParameters('bytes32,bytes32,bytes32,uint256,address'),
    [domainTypeHash, keccak256(stringToHex('AVA Offchain Receipt')), keccak256(stringToHex('1')), 31337n, ANCHOR_ADDR],
  ));
  const receiptTypeHash = keccak256(stringToHex(
    'OffchainReceipt(uint8 kind,bytes32 appId,bytes32 workflowKey,uint256 packageId,bytes32 roleKey,bytes32 actionKey,bytes32 authorityId,address signer,bytes32 subjectId,bytes32 commitment,bytes32 scopeHash,bytes32 parentReceiptHash,uint64 issuedAt,uint64 expiresAt,bytes32 nonce,string uri)',
  ));
  const structHash = keccak256(encodeAbiParameters(
    parseAbiParameters('bytes32,uint8,bytes32,bytes32,uint256,bytes32,bytes32,bytes32,address,bytes32,bytes32,bytes32,bytes32,uint64,uint64,bytes32,bytes32'),
    [
      receiptTypeHash, receipt.kind, receipt.appId, receipt.workflowKey, receipt.packageId,
      receipt.roleKey, receipt.actionKey, receipt.authorityId, receipt.signer, receipt.subjectId,
      receipt.commitment, receipt.scopeHash, receipt.parentReceiptHash, receipt.issuedAt, receipt.expiresAt,
      receipt.nonce, keccak256(stringToHex(receipt.uri)),
    ],
  ));
  const expectedSolidityDigest = keccak256(concatHex(['0x1901', domainSeparator, structHash]));
  assert.equal(sdkDigest, expectedSolidityDigest);

  // Sign, serialize, parse roundtrip.
  const signed = await signOffchainReceipt(
    { signTypedData: args => TEST_ACCOUNT.signTypedData(args as Parameters<typeof TEST_ACCOUNT.signTypedData>[0]) },
    domain,
    receipt,
  );
  assert.equal(signed.digest, expectedSolidityDigest);
  const wire = serializeSignedOffchainReceipt(signed);
  const parsed = parseSignedOffchainReceipt(wire);
  assert.equal(parsed.digest, signed.digest);
  assert.equal(parsed.receipt.packageId, 1n);

  // Parsing rejects a tampered digest.
  const tampered = JSON.parse(wire) as Record<string, unknown>;
  tampered.digest = keccak256(toHex('tampered'));
  assert.throws(() => parseSignedOffchainReceipt(JSON.stringify(tampered)), /digest mismatch/);
  // Parsing and serialization reject empty signatures. Serialization also rejects a mismatched digest.
  const emptySig = JSON.parse(wire) as Record<string, unknown>;
  emptySig.signature = '0x';
  assert.throws(() => parseSignedOffchainReceipt(JSON.stringify(emptySig)), /Invalid signature/);
  assert.throws(() => serializeSignedOffchainReceipt({ ...signed, signature: '0x' }), /Invalid signature/);
  assert.throws(() => serializeSignedOffchainReceipt({ ...signed, digest: keccak256(toHex('wrong-digest')) }), /digest mismatch/);

  // Verify EOA signature against a mock PublicClient (canonical checkpoint + empty EOA bytecode).
  const checkpoint = { blockNumber: 1n, blockHash: `0x${'11'.repeat(32)}` as Hex, timestamp: 1_700_000_100n };
  const mockClient = {
    getBlock: async () => ({ number: checkpoint.blockNumber, hash: checkpoint.blockHash, timestamp: checkpoint.timestamp }),
    getCode: async () => '0x',
  } as unknown as PublicClient;
  assert.equal(await verifyOffchainReceiptSignature(mockClient, parsed, checkpoint), true);

  // Verification rejects a mismatched signer.
  const wrongSignerSigned = await signOffchainReceipt(
    { signTypedData: args => OTHER_ACCOUNT.signTypedData(args as Parameters<typeof OTHER_ACCOUNT.signTypedData>[0]) },
    domain,
    receipt,
  );
  assert.equal(await verifyOffchainReceiptSignature(mockClient, wrongSignerSigned, checkpoint), false);

  // Reject zero hashes in required fields. The optional scope and parent hashes can be zero.
  assert.throws(() => offchainReceiptHash(domain, { ...receipt, subjectId: zeroHash }), /Invalid bytes32/);
  assert.throws(() => offchainReceiptHash(domain, { ...receipt, commitment: zeroHash }), /Invalid bytes32/);
  assert.throws(() => offchainReceiptHash(domain, { ...receipt, nonce: zeroHash }), /Invalid bytes32/);
  assert.throws(() => offchainReceiptHash(domain, { ...receipt, packageId: 1n << 256n }), /Invalid offchain receipt packageId/);
  assert.ok(offchainReceiptHash(domain, { ...receipt, scopeHash: zeroHash, parentReceiptHash: zeroHash }));
});

test('signedEvidenceDigest matches exact Solidity AVAEvidenceRegistry.signedEvidenceDigest formula', () => {
  const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: EVIDENCE_ADDR };
  const registration: SignedEvidenceRegistration = {
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 2n,
    roleKey: keccak256(toHex('role.source')),
    subjectId: keccak256(toHex('subject.source')),
    commitment: keccak256(toHex('evidence.commit')),
    evidenceTypeHash: keccak256(toHex('evidence.type')),
    disclosurePolicyId: 3n,
    authorityId: keccak256(toHex('auth.source')),
    uri: 'ava://signed-evidence/42',
    signer: TEST_ACCOUNT.address,
    deadline: 1_700_003_600n,
    nonce: keccak256(toHex('ev-nonce-42')),
  };
  const sdkDigest = signedEvidenceDigest(domain, registration);

  const domainTypeHash = keccak256(stringToHex('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'));
  const domainSeparator = keccak256(encodeAbiParameters(
    parseAbiParameters('bytes32,bytes32,bytes32,uint256,address'),
    [domainTypeHash, keccak256(stringToHex('AVA Evidence Registry')), keccak256(stringToHex('1')), 31337n, EVIDENCE_ADDR],
  ));
  const typeHash = keccak256(stringToHex(
    'SignedEvidenceRegistration(bytes32 appId,bytes32 workflowKey,uint256 packageId,bytes32 roleKey,bytes32 subjectId,bytes32 commitment,bytes32 evidenceTypeHash,uint256 disclosurePolicyId,bytes32 authorityId,string uri,address signer,uint64 deadline,bytes32 nonce)',
  ));
  const structHash = keccak256(encodeAbiParameters(
    parseAbiParameters('bytes32,bytes32,bytes32,uint256,bytes32,bytes32,bytes32,bytes32,uint256,bytes32,bytes32,address,uint64,bytes32'),
    [
      typeHash, registration.appId, registration.workflowKey, registration.packageId, registration.roleKey, registration.subjectId,
      registration.commitment, registration.evidenceTypeHash, registration.disclosurePolicyId, registration.authorityId,
      keccak256(stringToHex(registration.uri)), registration.signer, registration.deadline, registration.nonce,
    ],
  ));
  const expected = keccak256(concatHex(['0x1901', domainSeparator, structHash]));
  assert.equal(sdkDigest, expected);

  // Reject package and disclosure policy IDs above the uint256 limit.
  assert.throws(() => signedEvidenceDigest(domain, { ...registration, packageId: 1n << 256n }), /Invalid packageId/);
  assert.throws(() => signedEvidenceDigest(domain, { ...registration, disclosurePolicyId: 1n << 256n }), /Invalid disclosurePolicyId/);
});

test('workflow policy selects the tier and routes multi-party work, Allocations and disputes to L2', () => {
  const draftAction = keccak256(toHex('draft.save'));
  const reviewAction = keccak256(toHex('review.note'));
  const unknownAction = keccak256(toHex('unknown.action'));
  const allocAction = keccak256(toHex('allocation.approve'));

  const policy: WorkflowSubstratePolicy = {
    version: 'ava.substrate-policy.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    fallbackTier: 'anchored-receipt',
    rules: [
      { actionKey: draftAction, defaultTier: 'offchain-db' },
      { actionKey: reviewAction, defaultTier: 'signed-receipt', maxAnchorLagSeconds: 600 },
      { actionKey: allocAction, defaultTier: 'onchain' },
    ],
  };
  validateWorkflowSubstratePolicy(policy);

  // Base policy routing without escalation triggers.
  assert.equal(resolveActionSubstrate(policy, { actionKey: draftAction }).tier, 'offchain-db');
  assert.equal(resolveActionSubstrate(policy, { actionKey: draftAction }).escalated, false);
  assert.equal(resolveActionSubstrate(policy, { actionKey: reviewAction }).tier, 'signed-receipt');
  assert.equal(resolveActionSubstrate(policy, { actionKey: reviewAction }).maxAnchorLagSeconds, 600);
  assert.equal(resolveActionSubstrate(policy, { actionKey: unknownAction }).tier, 'anchored-receipt');
  assert.equal(resolveActionSubstrate(policy, { actionKey: unknownAction }).reason, 'fallback_default');
  assert.equal(resolveActionSubstrate(policy, { actionKey: allocAction }).tier, 'onchain');

  // A triggered escalation selects onchain despite the off-chain defaults.
  for (const [trigger, expectedReason] of [
    [{ multiPartyRecognisedStateChange: true }, 'multi_party'],
    [{ triggersAllocationGate: true }, 'allocation_gate'],
    [{ entersDisputeOrCorrection: true }, 'dispute'],
  ] as const) {
    const decision = resolveActionSubstrate(policy, { actionKey: draftAction, ...trigger });
    assert.equal(decision.tier, 'onchain');
    assert.equal(decision.escalated, true);
    assert.equal(decision.reason, expectedReason);
  }

  // Reject unknown tiers and duplicate action keys.
  assert.throws(() => validateWorkflowSubstratePolicy({
    ...policy,
    fallbackTier: 'INVALID' as never,
  }));
  assert.throws(() => validateWorkflowSubstratePolicy({
    ...policy,
    rules: [
      { actionKey: draftAction, defaultTier: 'offchain-db' },
      { actionKey: draftAction, defaultTier: 'onchain' },
    ],
  }), /Duplicate actionKey/);
});

test('prepareOffchainReceipt generates a nonce by default and rejects invalid input', () => {
  const preparedA = prepareOffchainReceipt({
    kind: OffchainReceiptKind.Attestation,
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: keccak256(toHex('role.reviewer')),
    actionKey: keccak256(toHex('action.attest')),
    authorityId: keccak256(toHex('auth.reviewer.1')),
    signer: TEST_ACCOUNT.address,
    subjectId: keccak256(toHex('subject.reviewer.1')),
    commitment: keccak256(toHex('commit:prep')),
  });
  const preparedB = prepareOffchainReceipt({
    kind: OffchainReceiptKind.Attestation,
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: keccak256(toHex('role.reviewer')),
    actionKey: keccak256(toHex('action.attest')),
    authorityId: keccak256(toHex('auth.reviewer.1')),
    signer: TEST_ACCOUNT.address,
    subjectId: keccak256(toHex('subject.reviewer.1')),
    commitment: keccak256(toHex('commit:prep')),
  });
  assert.equal(preparedA.version, 'ava.offchain-receipt.v1');
  assert.equal(preparedA.scopeHash, zeroHash);
  assert.equal(preparedA.parentReceiptHash, zeroHash);
  assert.notEqual(preparedA.nonce, zeroHash);
  assert.notEqual(preparedA.nonce, preparedB.nonce);
  assert.throws(() => prepareOffchainReceipt({ ...preparedA, commitment: zeroHash }), /Invalid bytes32/);
});

test('browser wallet helpers: getWalletCapabilities, buildPaymasterCapability, sendBrowserTransaction, and settled reads', async () => {
  const caps = await getWalletCapabilities(
    {
      request: async ({ method }) => {
        assert.equal(method, 'wallet_getCapabilities');
        return { '0x14A34': { atomic: { status: 'supported' }, paymasterService: { supported: true } } };
      },
    },
    TEST_ACCOUNT.address,
    84532,
  );
  assert.equal(caps.paymasterService?.supported, true);
  assert.equal(caps.atomic?.status, 'supported');

  const pm = buildPaymasterCapability({ url: 'https://paymaster.example/rpc', context: { policyId: 'p-1' } });
  assert.equal(pm.paymasterService.url, 'https://paymaster.example/rpc');
  assert.deepEqual(pm.paymasterService.context, { policyId: 'p-1' });
  assert.ok(buildPaymasterCapability({ url: 'http://127.0.0.1:4337/rpc' }).paymasterService.url);
  assert.throws(() => buildPaymasterCapability({ url: 'http://remote.example/rpc' }), /HTTPS/);
  assert.throws(() => buildPaymasterCapability({ url: 'https://user:pass@paymaster.example/rpc' }), /credentials/);

  const txHash = keccak256(toHex('browser-tx'));
  const blockHash = keccak256(toHex('browser-block'));
  const headHash = keccak256(toHex('browser-head'));
  const call = { to: ANCHOR_ADDR, data: '0x12345678' as Hex, value: 0n };
  let simulated = false;
  let readCallCount = 0;
  const mockClient = {
    getChainId: async () => 31337,
    getTransaction: async () => ({
      hash: txHash, chainId: 31337, from: TEST_ACCOUNT.address, to: ANCHOR_ADDR,
      input: call.data, value: 0n, nonce: 7, blockNumber: 5n, blockHash, transactionIndex: 0,
    }),
    getTransactionReceipt: async () => ({
      transactionHash: txHash, from: TEST_ACCOUNT.address, to: ANCHOR_ADDR,
      blockNumber: 5n, blockHash, transactionIndex: 0, status: 'success', logs: [],
    }),
    getBlockNumber: async () => 6n,
    getBlock: async (args?: { blockNumber?: bigint; blockTag?: string }) =>
      args?.blockNumber === 5n
        ? { number: 5n, hash: blockHash, timestamp: 1_700_000_000n, transactions: [txHash] }
        : { number: 6n, hash: headHash, timestamp: 1_700_000_012n, transactions: [] },
    call: async () => {
      if (++readCallCount === 2) throw new Error('revert');
      return { data: '0x0000000000000000000000000000000000000000000000000000000000000001' };
    },
  } as unknown as PublicClient;

  const observed = await sendBrowserTransaction(
    mockClient,
    {
      request: async ({ method }) => {
        if (method === 'eth_chainId') return '0x7a69';
        assert.equal(method, 'eth_sendTransaction');
        return txHash;
      },
    },
    {
      chainId: 31337,
      account: TEST_ACCOUNT.address,
      call,
      sdk: { deployment: { chainId: 31337 }, simulate: async () => { simulated = true; } } as never,
    },
  );
  assert.equal(simulated, true);
  assert.equal(observed.hash, txHash);
  assert.equal(observed.status, 'confirmed');

  // A wallet on the wrong chain never receives eth_sendTransaction.
  let wrongChainSent = false;
  await assert.rejects(
    () => sendBrowserTransaction(
      mockClient,
      {
        request: async ({ method }) => {
          if (method === 'eth_chainId') return '0x1';
          wrongChainSent = true;
          return txHash;
        },
      },
      { chainId: 31337, account: TEST_ACCOUNT.address, call },
    ),
    /Wallet chain mismatch/,
  );
  assert.equal(wrongChainSent, false);

  // sendWalletBatchCalls validates paymasterService capabilities even when passed directly.
  await assert.rejects(
    () => sendWalletBatchCalls(
      { request: async () => 'batch-id' },
      [call],
      { chainId: 84532, capabilities: { paymasterService: { url: 'http://remote.example/rpc' } } },
    ),
    /HTTPS/,
  );
  await assert.rejects(
    () => sendWalletBatchCalls(
      { request: async () => 'batch-id' },
      [call],
      { chainId: 84532, capabilities: { paymasterService: { url: 'https://user:pass@paymaster.example/rpc' } } },
    ),
    /credentials/,
  );
  // AvaSdk rejects zeroAddress multicallAddress upfront.
  const dummyAddr = '0x0000000000000000000000000000000000000001' as Address;
  assert.throws(
    () => new AvaSdk({
      chainId: 31337,
      addresses: {
        applications: dummyAddr, identities: dummyAddr, authority: dummyAddr, packages: dummyAddr,
        disclosure: dummyAddr, evidence: dummyAddr, kernel: dummyAddr, requests: dummyAddr, challenges: dummyAddr,
      },
    }, { multicallAddress: zeroAddress }),
    /Invalid multicallAddress/,
  );

  // Settled batch reads isolate per-call failures cleanly.
  const settled = await readContractsCanonicalSettled(
    mockClient,
    [
      { address: ANCHOR_ADDR, abi: [{ type: 'function', name: 'ok', inputs: [], outputs: [{ type: 'uint256' }], stateMutability: 'view' }], functionName: 'ok' },
      { address: ANCHOR_ADDR, abi: [{ type: 'function', name: 'bad', inputs: [], outputs: [{ type: 'uint256' }], stateMutability: 'view' }], functionName: 'bad' },
    ],
    5n,
  );
  assert.equal(settled.length, 2);
  assert.equal(settled[0]!.status, 'success');
  assert.equal(settled[0]!.result, 1n);
  assert.equal(settled[1]!.status, 'failure');
});

test('readCreatedIds and readCanonicalEvents decode multi-event batch receipts in canonical log order', async () => {
  const abi = parseAbi(['event EvidenceRegistered(uint256 indexed evidenceId, bytes32 commitment)']);
  const txHash = keccak256(toHex('batch-ev-tx'));
  const blockHash = keccak256(toHex('batch-ev-block'));
  const makeLog = (id: bigint, logIndex: number) => ({
    address: ANCHOR_ADDR,
    topics: encodeEventTopics({ abi, eventName: 'EvidenceRegistered', args: { evidenceId: id } }),
    data: encodeAbiParameters([{ type: 'bytes32' }], [keccak256(toHex(`ev-${id}`))]),
    blockNumber: 12n,
    blockHash,
    transactionHash: txHash,
    transactionIndex: 0,
    logIndex,
    removed: false,
  });
  const batchClient = {
    getChainId: async () => 31337,
    getTransactionReceipt: async () => ({
      transactionHash: txHash,
      blockNumber: 12n,
      blockHash,
      transactionIndex: 0,
      status: 'success',
      // Deliberately out of order to verify canonical logIndex sorting.
      logs: [makeLog(12n, 5), makeLog(10n, 1), makeLog(11n, 3)],
    }),
    getBlockNumber: async () => 14n,
    getBlock: async () => ({ number: 12n, hash: blockHash, transactions: [txHash] }),
  } as unknown as PublicClient;

  const ids = await readCreatedIds(batchClient, txHash, {
    chainId: 31337,
    emitter: ANCHOR_ADDR,
    abi,
    eventName: 'EvidenceRegistered',
    idField: 'evidenceId',
    minCount: 2,
    maxCount: 5,
  });
  assert.deepEqual(ids.map(item => item.id), [10n, 11n, 12n]);
  assert.deepEqual(ids.map(item => item.logIndex), [1, 3, 5]);

  const events = await readCanonicalEvents(batchClient, txHash, {
    chainId: 31337,
    emitter: ANCHOR_ADDR,
    abi,
    eventName: 'EvidenceRegistered',
    minCount: 3,
    maxCount: 3,
  });
  assert.equal(events.length, 3);
  assert.deepEqual(events.map(e => (e.args as { evidenceId: bigint }).evidenceId), [10n, 11n, 12n]);

  await assert.rejects(
    () => readCreatedIds(batchClient, txHash, {
      chainId: 31337, emitter: ANCHOR_ADDR, abi, eventName: 'EvidenceRegistered', idField: 'evidenceId', maxCount: 2,
    }),
    { code: 'event_ambiguous' },
  );
  await assert.rejects(
    () => readCanonicalEvents(batchClient, txHash, {
      chainId: 31337, emitter: ANCHOR_ADDR, abi, eventName: 'EvidenceRegistered', minCount: 4,
    }),
    { code: 'event_missing' },
  );
});
