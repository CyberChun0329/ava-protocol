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
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  AvaHistoricalVerificationError,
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
  withCanonicalSnapshot,
  type OffchainReceipt,
  type OffchainReceiptDomain,
  type SignedEvidenceRegistration,
  type WorkflowSubstratePolicy,
} from '../src/index.ts';

const TEST_ACCOUNT = privateKeyToAccount(generatePrivateKey());
const OTHER_ACCOUNT = privateKeyToAccount(generatePrivateKey());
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

  // Proof depth is bounded at 64 to prevent synchronous keccak256 DoS on untrusted proofs.
  const sibling = keccak256(toHex('merkle-depth-sibling'));
  const foldRoot = (digest: Hex, proof: readonly Hex[]) =>
    proof.reduce((acc, item) => hashReceiptNode(acc, item), hashReceiptLeaf(digest));

  const proof64 = Array.from({ length: 64 }, () => sibling);
  const root64 = foldRoot(d0, proof64);
  assert.equal(verifyReceiptMerkleProof(d0, proof64, root64), true);

  const proof65 = Array.from({ length: 65 }, () => sibling);
  const root65 = foldRoot(d0, proof65);
  assert.equal(verifyReceiptMerkleProof(d0, proof65, root65), false);

  const poisonedProof65 = new Array<Hex>(65);
  Object.defineProperty(poisonedProof65, 0, {
    enumerable: true,
    get() {
      throw new Error('must not read or hash proof elements when proof.length > 64');
    },
  });
  assert.equal(verifyReceiptMerkleProof(d0, poisonedProof65, root65), false);

  const sparse1: Hex[] = [];
  sparse1.length = 1;
  assert.throws(() => buildReceiptMerkleBatch(sparse1), /Invalid bytes32 receiptDigests\[0\]/);

  const sparse2: Hex[] = [];
  sparse2.length = 2;
  sparse2[1] = d0;
  assert.throws(() => buildReceiptMerkleBatch(sparse2), /Invalid bytes32 receiptDigests\[0\]/);

  // Sparse proofs must not fall through to prototype slots, and custom iterators must be ignored.
  const protoProof: Hex[] = [];
  Object.setPrototypeOf(protoProof, Object.assign(Object.create(Array.prototype), { 0: sibling }));
  protoProof.length = 1;
  assert.equal(verifyReceiptMerkleProof(d0, protoProof, hashReceiptNode(hashReceiptLeaf(d0), sibling)), false);

  const iteratorProof: Hex[] = [sibling];
  let iteratorCalls = 0;
  Object.defineProperty(iteratorProof, Symbol.iterator, {
    value() {
      iteratorCalls += 1;
      throw new Error('custom Symbol.iterator must not be invoked');
    },
  });
  assert.equal(verifyReceiptMerkleProof(d0, iteratorProof, hashReceiptNode(hashReceiptLeaf(d0), sibling)), true);
  assert.equal(iteratorCalls, 0);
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

  // Serialization picks only known receipt fields (no extra properties or bigint serialization failures).
  const withExtra = {
    ...signed,
    receipt: { ...signed.receipt, extraSecret: 'must-not-leak', extraBigInt: 99n } as OffchainReceipt,
  };
  const cleanWire = serializeSignedOffchainReceipt(withExtra);
  assert.equal(cleanWire.includes('extraSecret'), false);
  assert.equal(cleanWire.includes('extraBigInt'), false);

  // Verify EOA signature against a mock PublicClient (canonical checkpoint + empty EOA bytecode).
  const checkpoint = { blockNumber: 1n, blockHash: `0x${'11'.repeat(32)}` as Hex, timestamp: 1_700_000_100n };
  const mockClient = {
    getChainId: async () => 31337,
    getBlock: async () => ({ number: checkpoint.blockNumber, hash: checkpoint.blockHash, timestamp: checkpoint.timestamp }),
    getCode: async () => '0x',
  } as unknown as PublicClient;
  assert.equal(await verifyOffchainReceiptSignature(mockClient, parsed, checkpoint), true);

  // Verification overlaps getChainId with historical verification and rejects a receipt for a different chain even if checkpoint lookup fails.
  const mainnetClient = {
    getChainId: async () => 1,
    getBlock: async () => { throw new Error('checkpoint lookup unavailable'); },
    getCode: async () => '0x',
  } as unknown as PublicClient;
  assert.equal(await verifyOffchainReceiptSignature(mainnetClient, parsed, checkpoint), false);

  // Verification returns false cleanly on non-string or missing digest values instead of throwing TypeError.
  for (const badDigest of [undefined, null, 123, {}] as const) {
    assert.equal(
      await verifyOffchainReceiptSignature(mockClient, { ...parsed, digest: badDigest as unknown as Hex }, checkpoint),
      false,
    );
  }

  // RPC failure while checking chain ID reports read_unavailable via AvaHistoricalVerificationError.
  const failingChainClient = {
    getChainId: async () => { throw new Error('rpc down'); },
    getBlock: async () => ({ number: checkpoint.blockNumber, hash: checkpoint.blockHash, timestamp: checkpoint.timestamp }),
    getCode: async () => '0x',
  } as unknown as PublicClient;
  await assert.rejects(
    () => verifyOffchainReceiptSignature(failingChainClient, parsed, checkpoint),
    (err: unknown) => err instanceof AvaHistoricalVerificationError && err.code === 'read_unavailable',
  );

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
    getBlock: async () => ({ number: 12n, hash: blockHash, timestamp: 1n, transactions: [txHash] }),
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

test('signOffchainReceipt snapshots validated domain and receipt so in-flight caller mutations cannot corrupt the signed envelope', async () => {
  const mutableDomain = { chainId: 31337, verifyingContract: ANCHOR_ADDR };
  const mutableReceipt = { ...sampleReceipt('inflight-mutation') };
  const expectedDigest = offchainReceiptHash(mutableDomain, mutableReceipt);

  let releaseSign!: () => void;
  const signGate = new Promise<void>(resolve => { releaseSign = resolve; });
  const pending = signOffchainReceipt(
    {
      signTypedData: async args => {
        await signGate;
        // Even if the signer inspects or mutates its typedData parameter after signing, the returned envelope stays intact.
        const signature = await TEST_ACCOUNT.signTypedData(args as Parameters<typeof TEST_ACCOUNT.signTypedData>[0]);
        (args.domain as { chainId: number }).chainId = 1;
        (args.message as { uri: string }).uri = 'ava://mutated-in-signer';
        return signature;
      },
    },
    mutableDomain,
    mutableReceipt,
  );

  // Mutate caller-owned objects while signTypedData is in flight.
  mutableDomain.chainId = 99999;
  mutableDomain.verifyingContract = EVIDENCE_ADDR;
  mutableReceipt.uri = 'ava://mutated-by-caller';
  mutableReceipt.packageId = 999n;
  mutableReceipt.commitment = keccak256(toHex('mutated-commitment'));
  releaseSign();

  const signed = await pending;
  assert.equal(signed.digest, expectedDigest);
  assert.equal(signed.domain.chainId, 31337);
  assert.equal(signed.domain.verifyingContract, ANCHOR_ADDR);
  assert.equal(signed.receipt.version, 'ava.offchain-receipt.v1');
  assert.equal(signed.receipt.uri, 'ava://offchain/inflight-mutation');
  assert.equal(signed.receipt.packageId, 1n);
  assert.equal(offchainReceiptHash(signed.domain, signed.receipt), signed.digest);

  // Serialization and verification succeed against the snapped envelope.
  const wire = serializeSignedOffchainReceipt(signed);
  const parsed = parseSignedOffchainReceipt(wire);
  assert.equal(parsed.digest, expectedDigest);

  const checkpoint = { blockNumber: 1n, blockHash: `0x${'11'.repeat(32)}` as Hex, timestamp: 1_700_000_100n };
  const mockClient = {
    getChainId: async () => 31337,
    getBlock: async () => ({ number: checkpoint.blockNumber, hash: checkpoint.blockHash, timestamp: checkpoint.timestamp }),
    getCode: async () => '0x',
  } as unknown as PublicClient;
  assert.equal(await verifyOffchainReceiptSignature(mockClient, signed, checkpoint), true);
});

test('verifyOffchainReceiptSignature snapshots signature, checkpoint, and options before getChainId resolves', async () => {
  const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: ANCHOR_ADDR };
  const receipt = sampleReceipt('verify-toctou');
  const validSigned = await signOffchainReceipt(
    { signTypedData: args => TEST_ACCOUNT.signTypedData(args as Parameters<typeof TEST_ACCOUNT.signTypedData>[0]) },
    domain,
    receipt,
  );
  const wrongSignerSigned = await signOffchainReceipt(
    { signTypedData: args => OTHER_ACCOUNT.signTypedData(args as Parameters<typeof OTHER_ACCOUNT.signTypedData>[0]) },
    domain,
    receipt,
  );

  // Start verification with an invalid signature, then swap in a valid signature while getChainId is in flight.
  const mutableEnvelope = { ...wrongSignerSigned };
  const mutableCheckpoint = { blockNumber: 5n, blockHash: `0x${'22'.repeat(32)}` as Hex, timestamp: 1_700_000_500n };
  const mutableOptions = { allowCounterfactualErc6492: false };
  let releaseChainId!: () => void;
  const chainIdGate = new Promise<void>(resolve => { releaseChainId = resolve; });
  const observedBlocks: bigint[] = [];
  const client = {
    getChainId: async () => {
      await chainIdGate;
      return 31337;
    },
    getBlock: async ({ blockNumber }: { blockNumber?: bigint }) => {
      if (blockNumber !== undefined) observedBlocks.push(blockNumber);
      return { number: 5n, hash: `0x${'22'.repeat(32)}` as Hex, timestamp: 1_700_000_500n };
    },
    getCode: async () => '0x',
  } as unknown as PublicClient;

  const pending = verifyOffchainReceiptSignature(client, mutableEnvelope, mutableCheckpoint, mutableOptions);
  mutableEnvelope.signature = validSigned.signature;
  mutableCheckpoint.blockNumber = 999n;
  mutableOptions.allowCounterfactualErc6492 = true;
  releaseChainId();

  assert.equal(await pending, false);
  assert.deepEqual(observedBlocks, [5n, 5n]);

  // ERC-6492-wrapped signature: flipping allowCounterfactualErc6492 in flight cannot enable or disable simulation.
  const erc6492Sig = concatHex([validSigned.signature, `0x${'6492'.repeat(16)}` as Hex]);
  const erc6492Envelope = { ...validSigned, signature: erc6492Sig };
  for (const initialAllow of [false, true] as const) {
    let releaseGate!: () => void;
    const gate = new Promise<void>(resolve => { releaseGate = resolve; });
    let ethCallCount = 0;
    const erc6492Client = {
      getChainId: async () => { await gate; return 31337; },
      getBlock: async () => ({ number: 5n, hash: `0x${'22'.repeat(32)}` as Hex, timestamp: 1_700_000_500n }),
      getCode: async () => '0x',
      request: async ({ method }: { method: string }) => {
        if (method === 'eth_call') {
          ethCallCount += 1;
          return '0x01';
        }
        throw new Error(`Unexpected RPC method: ${method}`);
      },
    } as unknown as PublicClient;
    const opts = { allowCounterfactualErc6492: initialAllow };
    const p = verifyOffchainReceiptSignature(erc6492Client, erc6492Envelope, { blockNumber: 5n, blockHash: `0x${'22'.repeat(32)}` as Hex, timestamp: 1_700_000_500n }, opts);
    opts.allowCounterfactualErc6492 = !initialAllow;
    releaseGate();
    assert.equal(await p, initialAllow);
    assert.equal(ethCallCount, initialAllow ? 1 : 0);
  }

  // Preserves active CanonicalSnapshot WeakMap identity inside withCanonicalSnapshot (no extra getBlock checks).
  let snapshotGetBlockCalls = 0;
  const snapshotClient = {
    getChainId: async () => 31337,
    getBlock: async () => {
      snapshotGetBlockCalls += 1;
      return { number: 5n, hash: `0x${'22'.repeat(32)}` as Hex, timestamp: 1_700_000_500n };
    },
    getCode: async () => '0x',
  } as unknown as PublicClient;
  const verifiedInSnapshot = await withCanonicalSnapshot(snapshotClient, async snapshot => {
    const before = snapshotGetBlockCalls;
    const ok = await verifyOffchainReceiptSignature(snapshotClient, validSigned, snapshot);
    assert.equal(snapshotGetBlockCalls, before, 'managed CanonicalSnapshot must avoid redundant getBlock checks');
    return ok;
  });
  assert.equal(verifiedInSnapshot, true);
  assert.equal(snapshotGetBlockCalls, 2);
});
