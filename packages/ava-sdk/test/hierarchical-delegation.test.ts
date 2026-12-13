import assert from 'node:assert/strict';
import test from 'node:test';
import {
  concatHex,
  decodeAbiParameters,
  encodeAbiParameters,
  hashDomain,
  keccak256,
  recoverAddress,
  stringToHex,
  zeroAddress,
  zeroHash,
  type Address,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  DELEGATED_L1_SIGNATURE_MAGIC,
  DelegatedL1PreimageKind,
  HIERARCHICAL_DELEGATED_L1_SIGNATURE_MAGIC,
  HIERARCHICAL_DELEGATION_EIP712_NAME,
  HIERARCHICAL_DELEGATION_EIP712_VERSION,
  HierarchicalL1PreimageKind,
  MAX_HIERARCHICAL_DELEGATION_DEPTH,
  decodeDelegatedL1Signature,
  decodeHierarchicalL1SignatureEnvelope,
  delegatedExecutionDigest,
  delegatedL1SignatureDigest,
  encodeDelegatedL1Signature,
  encodeHierarchicalL1SignatureEnvelope,
  hierarchicalDelegationDomain,
  hierarchicalExecutionDigest,
  hierarchicalL1SignatureDigest,
  signHierarchicalExecution,
  signHierarchicalL1Signature,
} from '../src/index.ts';

const DELEGATE_ACCOUNT = privateKeyToAccount('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
const ROOT_PRINCIPAL_ACCOUNT = '0x0000000000000000000000000000000000007701' as Address;
const HIERARCHICAL_CONTRACT = '0x000000000000000000000000000000000000d002' as Address;
const TARGET_CONTRACT = '0x000000000000000000000000000000000000e001' as Address;
const ANCHOR_CONTRACT = '0x000000000000000000000000000000000000a001' as Address;
const CHAIN_ID = 31337;

const EIP712_DOMAIN_TYPEHASH = keccak256(
  stringToHex('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'),
);
const HIERARCHICAL_L1_SIGNATURE_TYPEHASH = keccak256(
  stringToHex('HierarchicalL1Signature(address rootPrincipalAccount,uint256 mandateId,uint8 depth,bytes32 targetDigest)'),
);
const HIERARCHICAL_EXECUTION_TYPEHASH = keccak256(
  stringToHex(
    'HierarchicalExecution(address rootPrincipalAccount,uint256 mandateId,uint8 depth,address target,bytes32 callHash,uint64 deadline,bytes32 nonce)',
  ),
);

function solidityDomainSeparator(chainId: number, verifyingContract: Address): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: 'bytes32' }, { type: 'bytes32' }, { type: 'bytes32' }, { type: 'uint256' }, { type: 'address' }],
      [
        EIP712_DOMAIN_TYPEHASH,
        keccak256(stringToHex('AVA Hierarchical Delegation')),
        keccak256(stringToHex('1')),
        BigInt(chainId),
        verifyingContract,
      ],
    ),
  );
}

function toEip712TypedDataHash(domainSeparator: Hex, structHash: Hex): Hex {
  return keccak256(concatHex(['0x1901', domainSeparator, structHash]));
}

test('constants, EIP-712 domain separator, and magic prefix match AVAHierarchicalDelegation.sol byte-for-byte', () => {
  assert.equal(HIERARCHICAL_DELEGATION_EIP712_NAME, 'AVA Hierarchical Delegation');
  assert.equal(HIERARCHICAL_DELEGATION_EIP712_VERSION, '1');
  assert.equal(MAX_HIERARCHICAL_DELEGATION_DEPTH, 4);

  const expectedMagic = keccak256(stringToHex('ava.hierarchical-delegated-l1-signature.v1')).slice(0, 18);
  assert.equal(HIERARCHICAL_DELEGATED_L1_SIGNATURE_MAGIC, expectedMagic);
  assert.match(HIERARCHICAL_DELEGATED_L1_SIGNATURE_MAGIC, /^0x[0-9a-f]{16}$/);
  assert.notEqual(
    HIERARCHICAL_DELEGATED_L1_SIGNATURE_MAGIC.toLowerCase(),
    DELEGATED_L1_SIGNATURE_MAGIC.toLowerCase(),
    'v2 L1 magic must stay strictly distinct from v1 magic',
  );

  const domain = hierarchicalDelegationDomain(CHAIN_ID, HIERARCHICAL_CONTRACT);
  assert.deepEqual(domain, {
    name: 'AVA Hierarchical Delegation',
    version: '1',
    chainId: CHAIN_ID,
    verifyingContract: HIERARCHICAL_CONTRACT,
  });

  const expectedSeparator = solidityDomainSeparator(CHAIN_ID, HIERARCHICAL_CONTRACT);
  const viemSeparator = hashDomain({
    domain: { ...domain, chainId: BigInt(domain.chainId) },
    types: {
      EIP712Domain: [
        { name: 'name', type: 'string' },
        { name: 'version', type: 'string' },
        { name: 'chainId', type: 'uint256' },
        { name: 'verifyingContract', type: 'address' },
      ],
    },
  });
  assert.equal(viemSeparator, expectedSeparator);
});

test('hierarchical L1 signatures recover the delegate and match the contract digest', async () => {
  const domain = hierarchicalDelegationDomain(CHAIN_ID, HIERARCHICAL_CONTRACT);
  const targetDigest = keccak256(stringToHex('hierarchical.l1.target-digest.1'));
  const domainSeparator = solidityDomainSeparator(CHAIN_ID, HIERARCHICAL_CONTRACT);

  for (const depth of [0, 1, 2, 3, 4]) {
    const payload = {
      rootPrincipalAccount: ROOT_PRINCIPAL_ACCOUNT,
      mandateId: 42n,
      depth,
      targetDigest,
    } as const;

    const structHash = keccak256(
      encodeAbiParameters(
        [{ type: 'bytes32' }, { type: 'address' }, { type: 'uint256' }, { type: 'uint8' }, { type: 'bytes32' }],
        [HIERARCHICAL_L1_SIGNATURE_TYPEHASH, ROOT_PRINCIPAL_ACCOUNT, 42n, depth, targetDigest],
      ),
    );
    const expectedDigest = toEip712TypedDataHash(domainSeparator, structHash);
    assert.equal(hierarchicalL1SignatureDigest(domain, payload), expectedDigest);
  }

  // Depth is cryptographically bound into the digest.
  const digestDepth0 = hierarchicalL1SignatureDigest(domain, {
    rootPrincipalAccount: ROOT_PRINCIPAL_ACCOUNT,
    mandateId: 42n,
    depth: 0,
    targetDigest,
  });
  const digestDepth2 = hierarchicalL1SignatureDigest(domain, {
    rootPrincipalAccount: ROOT_PRINCIPAL_ACCOUNT,
    mandateId: 42n,
    depth: 2,
    targetDigest,
  });
  assert.notEqual(digestDepth0, digestDepth2);

  // Strictly isolated from v1 AVADelegationRegistry digest even on the same verifyingContract.
  const v1Digest = delegatedL1SignatureDigest(
    { chainId: CHAIN_ID, verifyingContract: HIERARCHICAL_CONTRACT },
    { principalAccount: ROOT_PRINCIPAL_ACCOUNT, mandateId: 42n, targetDigest },
  );
  assert.notEqual(digestDepth0, v1Digest);

  // Recover the account that signed the delegated payload.
  const signature = await signHierarchicalL1Signature(DELEGATE_ACCOUNT, domain, {
    rootPrincipalAccount: ROOT_PRINCIPAL_ACCOUNT,
    mandateId: 42n,
    depth: 2,
    targetDigest,
  });
  assert.equal(signature.length, 132);
  const recovered = await recoverAddress({ hash: digestDepth2, signature });
  assert.equal(recovered.toLowerCase(), DELEGATE_ACCOUNT.address.toLowerCase());
});

test('hierarchical execution signatures recover the delegate and match the contract digest', async () => {
  const domain = hierarchicalDelegationDomain(CHAIN_ID, HIERARCHICAL_CONTRACT);
  const callHash = keccak256(stringToHex('hierarchical.l2.calldata.1'));
  const nonce = keccak256(stringToHex('hierarchical.l2.nonce.1'));
  const deadline = 1_700_003_600n;
  const payload = {
    rootPrincipalAccount: ROOT_PRINCIPAL_ACCOUNT,
    mandateId: 7n,
    depth: 3,
    target: TARGET_CONTRACT,
    callHash,
    deadline,
    nonce,
  } as const;

  const domainSeparator = solidityDomainSeparator(CHAIN_ID, HIERARCHICAL_CONTRACT);
  const structHash = keccak256(
    encodeAbiParameters(
      [
        { type: 'bytes32' },
        { type: 'address' },
        { type: 'uint256' },
        { type: 'uint8' },
        { type: 'address' },
        { type: 'bytes32' },
        { type: 'uint64' },
        { type: 'bytes32' },
      ],
      [
        HIERARCHICAL_EXECUTION_TYPEHASH,
        ROOT_PRINCIPAL_ACCOUNT,
        7n,
        3,
        TARGET_CONTRACT,
        callHash,
        deadline,
        nonce,
      ],
    ),
  );
  const expectedDigest = toEip712TypedDataHash(domainSeparator, structHash);
  const digest = hierarchicalExecutionDigest(domain, payload);
  assert.equal(digest, expectedDigest);

  // Strictly isolated from v1 DelegatedExecution digest.
  const v1Digest = delegatedExecutionDigest(
    { chainId: CHAIN_ID, verifyingContract: HIERARCHICAL_CONTRACT },
    {
      principalAccount: ROOT_PRINCIPAL_ACCOUNT,
      mandateId: 7n,
      target: TARGET_CONTRACT,
      callHash,
      deadline,
      nonce,
    },
  );
  assert.notEqual(digest, v1Digest);

  const signature = await signHierarchicalExecution(DELEGATE_ACCOUNT, domain, payload);
  assert.equal(signature.length, 132);
  const recovered = await recoverAddress({ hash: digest, signature });
  assert.equal(recovered.toLowerCase(), DELEGATE_ACCOUNT.address.toLowerCase());
});

test('L1 envelope encode/decode matches Solidity ABI verbatim and enforces v1/v2 cross-domain isolation', async () => {
  const domain = hierarchicalDelegationDomain(CHAIN_ID, HIERARCHICAL_CONTRACT);
  const targetDigest = keccak256(stringToHex('hierarchical.l1.receipt.digest'));
  const delegateSignature = await signHierarchicalL1Signature(DELEGATE_ACCOUNT, domain, {
    rootPrincipalAccount: ROOT_PRINCIPAL_ACCOUNT,
    mandateId: 11n,
    depth: 2,
    targetDigest,
  });
  const encodedPreimage = encodeAbiParameters([{ type: 'bytes32' }], [targetDigest]);

  for (const [kind, verifyingContract] of [
    [HierarchicalL1PreimageKind.OffchainReceipt, ANCHOR_CONTRACT],
    [HierarchicalL1PreimageKind.SignedEvidenceRegistration, TARGET_CONTRACT],
  ] as const) {
    const v2Envelope = encodeHierarchicalL1SignatureEnvelope({
      mandateId: 11n,
      verifyingContract,
      kind,
      encodedPreimage,
      delegateSignature,
    });

    assert.ok(v2Envelope.startsWith(HIERARCHICAL_DELEGATED_L1_SIGNATURE_MAGIC));
    // Verify raw ABI tuple after 8-byte magic matches AVAHierarchicalDelegation.isValidHierarchicalL1Signature().
    const [rawMandateId, rawVerifyingContract, rawKind, rawPreimage, rawDelegateSig] = decodeAbiParameters(
      [{ type: 'uint256' }, { type: 'address' }, { type: 'uint8' }, { type: 'bytes' }, { type: 'bytes' }],
      `0x${v2Envelope.slice(18)}` as Hex,
    );
    assert.equal(rawMandateId, 11n);
    assert.equal(rawVerifyingContract.toLowerCase(), verifyingContract.toLowerCase());
    assert.equal(rawKind, kind);
    assert.equal(rawPreimage, encodedPreimage);
    assert.equal(rawDelegateSig, delegateSignature);

    const decoded = decodeHierarchicalL1SignatureEnvelope(v2Envelope);
    assert.ok(decoded !== null);
    assert.equal(decoded.mandateId, 11n);
    assert.equal(decoded.verifyingContract.toLowerCase(), verifyingContract.toLowerCase());
    assert.equal(decoded.kind, kind);
    assert.equal(decoded.encodedPreimage, encodedPreimage);
    assert.equal(decoded.delegateSignature, delegateSignature);

    // The v1 decoder rejects a v2 envelope.
    assert.equal(decodeDelegatedL1Signature(v2Envelope), null);
  }

  // The v2 decoder rejects a v1 envelope.
  const v1Envelope = encodeDelegatedL1Signature({
    mandateId: 11n,
    verifyingContract: ANCHOR_CONTRACT,
    kind: DelegatedL1PreimageKind.OffchainReceipt,
    encodedPreimage,
    delegateSignature,
  });
  assert.equal(decodeHierarchicalL1SignatureEnvelope(v1Envelope), null);
  assert.ok(decodeDelegatedL1Signature(v1Envelope) !== null);

  // Plain 65-byte EOA signature and malformed v2-prefixed envelopes return null without throwing.
  assert.equal(decodeHierarchicalL1SignatureEnvelope(delegateSignature), null);
  assert.equal(
    decodeHierarchicalL1SignatureEnvelope(concatHex([HIERARCHICAL_DELEGATED_L1_SIGNATURE_MAGIC, `0x${'00'.repeat(80)}`])),
    null,
  );
  assert.equal(
    decodeHierarchicalL1SignatureEnvelope(
      concatHex([
        HIERARCHICAL_DELEGATED_L1_SIGNATURE_MAGIC,
        encodeAbiParameters(
          [{ type: 'uint256' }, { type: 'address' }, { type: 'uint8' }, { type: 'bytes' }, { type: 'bytes' }],
          [11n, ANCHOR_CONTRACT, 0, encodedPreimage, delegateSignature],
        ),
      ]),
    ),
    null,
  );
  assert.equal(
    decodeHierarchicalL1SignatureEnvelope(
      concatHex([
        HIERARCHICAL_DELEGATED_L1_SIGNATURE_MAGIC,
        encodeAbiParameters(
          [{ type: 'uint256' }, { type: 'address' }, { type: 'uint8' }, { type: 'bytes' }, { type: 'bytes' }],
          [0n, ANCHOR_CONTRACT, 1, encodedPreimage, delegateSignature],
        ),
      ]),
    ),
    null,
  );
});

test('hierarchical mandates reject malformed addresses and hashes, depths over four and nonpositive IDs', () => {
  const domain = hierarchicalDelegationDomain(CHAIN_ID, HIERARCHICAL_CONTRACT);
  const validHash = keccak256(stringToHex('valid.bytes32'));

  assert.throws(() => hierarchicalDelegationDomain(0, HIERARCHICAL_CONTRACT), /chainId/);
  assert.throws(() => hierarchicalDelegationDomain(-1, HIERARCHICAL_CONTRACT), /chainId/);
  assert.throws(() => hierarchicalDelegationDomain(1.5, HIERARCHICAL_CONTRACT), /chainId/);
  assert.throws(() => hierarchicalDelegationDomain(CHAIN_ID, zeroAddress), /verifyingContract/);
  assert.throws(() => hierarchicalDelegationDomain(CHAIN_ID, '0x1234' as Address), /verifyingContract/);

  assert.throws(
    () => hierarchicalL1SignatureDigest(
      { name: 'AVA Agent Delegation' as never, chainId: CHAIN_ID, verifyingContract: HIERARCHICAL_CONTRACT },
      { rootPrincipalAccount: ROOT_PRINCIPAL_ACCOUNT, mandateId: 1n, depth: 0, targetDigest: validHash },
    ),
    /domain name/,
  );

  assert.throws(
    () => hierarchicalL1SignatureDigest(domain, {
      rootPrincipalAccount: zeroAddress,
      mandateId: 1n,
      depth: 0,
      targetDigest: validHash,
    }),
    /rootPrincipalAccount/,
  );
  assert.throws(
    () => hierarchicalL1SignatureDigest(domain, {
      rootPrincipalAccount: ROOT_PRINCIPAL_ACCOUNT,
      mandateId: 0n,
      depth: 0,
      targetDigest: validHash,
    }),
    /mandateId/,
  );
  assert.throws(
    () => hierarchicalL1SignatureDigest(domain, {
      rootPrincipalAccount: ROOT_PRINCIPAL_ACCOUNT,
      mandateId: -5n,
      depth: 0,
      targetDigest: validHash,
    }),
    /mandateId/,
  );
  for (const badDepth of [-1, 5, 1.5, Number.NaN]) {
    assert.throws(
      () => hierarchicalL1SignatureDigest(domain, {
        rootPrincipalAccount: ROOT_PRINCIPAL_ACCOUNT,
        mandateId: 1n,
        depth: badDepth,
        targetDigest: validHash,
      }),
      /depth/,
    );
  }
  assert.throws(
    () => hierarchicalL1SignatureDigest(domain, {
      rootPrincipalAccount: ROOT_PRINCIPAL_ACCOUNT,
      mandateId: 1n,
      depth: 0,
      targetDigest: zeroHash,
    }),
    /targetDigest/,
  );
  assert.throws(
    () => hierarchicalL1SignatureDigest(domain, {
      rootPrincipalAccount: ROOT_PRINCIPAL_ACCOUNT,
      mandateId: 1n,
      depth: 0,
      targetDigest: '0x1234' as Hex,
    }),
    /targetDigest/,
  );

  assert.throws(
    () => hierarchicalExecutionDigest(domain, {
      rootPrincipalAccount: ROOT_PRINCIPAL_ACCOUNT,
      mandateId: 1n,
      depth: 5,
      target: TARGET_CONTRACT,
      callHash: validHash,
      deadline: 1_700_003_600n,
      nonce: validHash,
    }),
    /depth/,
  );
  assert.throws(
    () => hierarchicalExecutionDigest(domain, {
      rootPrincipalAccount: ROOT_PRINCIPAL_ACCOUNT,
      mandateId: 1n,
      depth: 1,
      target: zeroAddress,
      callHash: validHash,
      deadline: 1_700_003_600n,
      nonce: validHash,
    }),
    /target/,
  );
  assert.throws(
    () => hierarchicalExecutionDigest(domain, {
      rootPrincipalAccount: ROOT_PRINCIPAL_ACCOUNT,
      mandateId: 1n,
      depth: 1,
      target: TARGET_CONTRACT,
      callHash: zeroHash,
      deadline: 1_700_003_600n,
      nonce: validHash,
    }),
    /callHash/,
  );
  assert.throws(
    () => hierarchicalExecutionDigest(domain, {
      rootPrincipalAccount: ROOT_PRINCIPAL_ACCOUNT,
      mandateId: 1n,
      depth: 1,
      target: TARGET_CONTRACT,
      callHash: validHash,
      deadline: -1n,
      nonce: validHash,
    }),
    /deadline/,
  );
  assert.throws(
    () => hierarchicalExecutionDigest(domain, {
      rootPrincipalAccount: ROOT_PRINCIPAL_ACCOUNT,
      mandateId: 1n,
      depth: 1,
      target: TARGET_CONTRACT,
      callHash: validHash,
      deadline: 1_700_003_600n,
      nonce: zeroHash,
    }),
    /nonce/,
  );

  assert.throws(
    () => encodeHierarchicalL1SignatureEnvelope({
      mandateId: 0n,
      verifyingContract: ANCHOR_CONTRACT,
      kind: HierarchicalL1PreimageKind.OffchainReceipt,
      encodedPreimage: '0x1234',
      delegateSignature: '0x5678',
    }),
    /mandateId/,
  );
  assert.throws(
    () => encodeHierarchicalL1SignatureEnvelope({
      mandateId: 1n,
      verifyingContract: zeroAddress,
      kind: HierarchicalL1PreimageKind.OffchainReceipt,
      encodedPreimage: '0x1234',
      delegateSignature: '0x5678',
    }),
    /verifyingContract/,
  );
  assert.throws(
    () => encodeHierarchicalL1SignatureEnvelope({
      mandateId: 1n,
      verifyingContract: ANCHOR_CONTRACT,
      kind: HierarchicalL1PreimageKind.None,
      encodedPreimage: '0x1234',
      delegateSignature: '0x5678',
    }),
    /preimage kind/,
  );
  assert.throws(
    () => encodeHierarchicalL1SignatureEnvelope({
      mandateId: 1n,
      verifyingContract: ANCHOR_CONTRACT,
      kind: HierarchicalL1PreimageKind.OffchainReceipt,
      encodedPreimage: '0x',
      delegateSignature: '0x5678',
    }),
    /encodedPreimage/,
  );
  assert.throws(
    () => encodeHierarchicalL1SignatureEnvelope({
      mandateId: 1n,
      verifyingContract: ANCHOR_CONTRACT,
      kind: HierarchicalL1PreimageKind.OffchainReceipt,
      encodedPreimage: '0x1234',
      delegateSignature: '0x',
    }),
    /delegateSignature/,
  );
});
