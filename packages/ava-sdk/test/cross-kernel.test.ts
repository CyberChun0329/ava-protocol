import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { dirname, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  concatHex,
  createPublicClient,
  createWalletClient,
  encodeAbiParameters,
  http,
  keccak256,
  recoverAddress,
  stringToHex,
  zeroAddress,
  zeroHash,
  type Abi,
  type Address,
  type Chain,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  CROSS_KERNEL_ANCHOR_EIP712_NAME,
  CROSS_KERNEL_ANCHOR_EIP712_VERSION,
  CROSS_KERNEL_FOREIGN_EVIDENCE_DOMAIN,
  CROSS_KERNEL_LEAF_DOMAIN,
  CROSS_KERNEL_MAX_QUORUM_SIGNERS,
  CROSS_KERNEL_REVOCATION_KEY_DOMAIN,
  CROSS_KERNEL_SOURCE_KEY_DOMAIN,
  CROSS_KERNEL_STATE_ANCHOR_TYPEHASH,
  CROSS_KERNEL_UPSTREAM_REVOCATION_TYPEHASH,
  CrossKernelProofFailureReason,
  DEFAULT_CROSS_KERNEL_FOREIGN_EVIDENCE_TYPE,
  RecognitionStatus,
  buildCrossKernelStateTree,
  computeCrossKernelSourceKey,
  computeForeignEvidenceCommitment,
  computeForeignRecognitionLeafHash,
  computeForeignRecognitionMerkleLeafNode,
  crossKernelAnchorDomain,
  crossKernelAnchorDomainSeparator,
  crossKernelStateAnchorDigest,
  crossKernelUpstreamRevocationDigest,
  signCrossKernelStateAnchor,
  signCrossKernelUpstreamRevocation,
  verifyCrossKernelMerkleProof,
  type ForeignRecognitionLeaf,
} from '../src/index.ts';

const ANCHORER_ACCOUNT = privateKeyToAccount('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
const ANCHOR_CONTRACT = '0x000000000000000000000000000000000000c001' as Address;
const SOURCE_KERNEL = '0x000000000000000000000000000000000000b001' as Address;
const LOCAL_CHAIN_ID = 31337;
const SOURCE_CHAIN_ID = 10n;
const LOCAL_APP_ID = keccak256(stringToHex('ava.test.crosskernel.local-app'));
const SOURCE_APP_ID = keccak256(stringToHex('ava.test.crosskernel.source-app'));
const FINALITY_RULE_HASH = keccak256(stringToHex('ava.finality.l1-finalized.v1'));
const SOURCE_BLOCK_HASH = keccak256(stringToHex('source.block.hash.100'));
const STATE_ROOT = keccak256(stringToHex('source.state.root.100'));
const REASON_HASH = keccak256(stringToHex('upstream.withdrawal.case-9'));

const EIP712_DOMAIN_TYPEHASH = keccak256(
  stringToHex('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'),
);

function solidityDomainSeparator(chainId: number, verifyingContract: Address): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: 'bytes32' }, { type: 'bytes32' }, { type: 'bytes32' }, { type: 'uint256' }, { type: 'address' }],
      [
        EIP712_DOMAIN_TYPEHASH,
        keccak256(stringToHex('AVA Cross-Kernel Anchor')),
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

/** Exact port of AVACrossKernelAnchor.verifyMerkleProof() assembly loop. */
function solidityVerifyMerkleProof(leafHash: Hex, proof: readonly Hex[], root: Hex): boolean {
  let computed = keccak256(concatHex(['0x01', leafHash]));
  for (const sibling of proof) {
    const a = computed.toLowerCase() as Hex;
    const b = sibling.toLowerCase() as Hex;
    computed = a <= b
      ? keccak256(concatHex(['0x02', a, b]))
      : keccak256(concatHex(['0x02', b, a]));
  }
  return computed.toLowerCase() === root.toLowerCase();
}

function makeLeaf(id: bigint, overrides: Partial<ForeignRecognitionLeaf> = {}): ForeignRecognitionLeaf {
  return {
    sourceChainId: SOURCE_CHAIN_ID,
    sourceKernel: SOURCE_KERNEL,
    sourceAppId: SOURCE_APP_ID,
    sourceRecognisedStateId: id,
    sourceTransitionId: id * 10n + 1n,
    sourceObjectId: id * 100n + 2n,
    sourceStatus: RecognitionStatus.Vested,
    sourceStateCommitment: keccak256(stringToHex(`state.commitment.${id}`)),
    sourceRulePackageHash: keccak256(stringToHex(`rule.package.${id}`)),
    ...overrides,
  };
}

test('cross-kernel constants, types and signature domains match the Solidity contracts', () => {
  assert.equal(CROSS_KERNEL_ANCHOR_EIP712_NAME, 'AVA Cross-Kernel Anchor');
  assert.equal(CROSS_KERNEL_ANCHOR_EIP712_VERSION, '1');
  assert.equal(CROSS_KERNEL_MAX_QUORUM_SIGNERS, 32);

  assert.equal(
    CROSS_KERNEL_STATE_ANCHOR_TYPEHASH,
    keccak256(
      stringToHex(
        'CrossKernelStateAnchor(bytes32 localAppId,uint256 sourceChainId,address sourceKernel,uint64 sourceBlockNumber,bytes32 sourceBlockHash,bytes32 stateRoot,bytes32 finalityRuleHash,uint64 sourceTimestamp,uint64 anchorSequence)',
      ),
    ),
  );
  assert.equal(
    CROSS_KERNEL_UPSTREAM_REVOCATION_TYPEHASH,
    keccak256(
      stringToHex(
        'CrossKernelUpstreamRevocation(bytes32 localAppId,uint256 sourceChainId,address sourceKernel,uint256 sourceRecognisedStateId,uint256 sourceTransitionId,uint64 revokedAtSourceBlock,bytes32 revocationReasonHash,uint64 revocationSequence)',
      ),
    ),
  );
  assert.equal(CROSS_KERNEL_SOURCE_KEY_DOMAIN, keccak256(stringToHex('ava.extension.crosskernel.source-key.v1')));
  assert.equal(CROSS_KERNEL_LEAF_DOMAIN, keccak256(stringToHex('ava.extension.crosskernel.recognition-leaf.v1')));
  assert.equal(
    CROSS_KERNEL_REVOCATION_KEY_DOMAIN,
    keccak256(stringToHex('ava.extension.crosskernel.revocation-key.v1')),
  );
  assert.equal(
    CROSS_KERNEL_FOREIGN_EVIDENCE_DOMAIN,
    keccak256(stringToHex('ava.extension.crosskernel.evidence-commitment.v1')),
  );
  assert.equal(
    DEFAULT_CROSS_KERNEL_FOREIGN_EVIDENCE_TYPE,
    keccak256(stringToHex('ava.evidence.crosskernel.recognition.v1')),
  );

  assert.deepEqual(CrossKernelProofFailureReason, {
    None: 0,
    AnchorNotFound: 1,
    AnchorAppMismatch: 2,
    AnchorInactive: 3,
    SourceDisabled: 4,
    FinalityRuleChanged: 5,
    FreshnessWindowExceeded: 6,
    UpstreamRevoked: 7,
    FreshnessExpired: 8,
    SyncConfirmationExpired: 9,
  });

  const domain = crossKernelAnchorDomain(LOCAL_CHAIN_ID, ANCHOR_CONTRACT);
  assert.deepEqual(domain, {
    name: 'AVA Cross-Kernel Anchor',
    version: '1',
    chainId: LOCAL_CHAIN_ID,
    verifyingContract: ANCHOR_CONTRACT,
  });
  assert.equal(
    crossKernelAnchorDomainSeparator(domain),
    solidityDomainSeparator(LOCAL_CHAIN_ID, ANCHOR_CONTRACT),
  );
});

test('state anchor signatures match the contract digest', async () => {
  const domain = crossKernelAnchorDomain(LOCAL_CHAIN_ID, ANCHOR_CONTRACT);
  const payload = {
    localAppId: LOCAL_APP_ID,
    sourceChainId: SOURCE_CHAIN_ID,
    sourceKernel: SOURCE_KERNEL,
    sourceBlockNumber: 12_345_678n,
    sourceBlockHash: SOURCE_BLOCK_HASH,
    stateRoot: STATE_ROOT,
    finalityRuleHash: FINALITY_RULE_HASH,
    sourceTimestamp: 1_750_000_000n,
    anchorSequence: 4n,
  } as const;

  const expectedStructHash = keccak256(
    encodeAbiParameters(
      [
        { type: 'bytes32' },
        { type: 'bytes32' },
        { type: 'uint256' },
        { type: 'address' },
        { type: 'uint64' },
        { type: 'bytes32' },
        { type: 'bytes32' },
        { type: 'bytes32' },
        { type: 'uint64' },
        { type: 'uint64' },
      ],
      [
        CROSS_KERNEL_STATE_ANCHOR_TYPEHASH,
        payload.localAppId,
        payload.sourceChainId,
        payload.sourceKernel,
        payload.sourceBlockNumber,
        payload.sourceBlockHash,
        payload.stateRoot,
        payload.finalityRuleHash,
        payload.sourceTimestamp,
        payload.anchorSequence,
      ],
    ),
  );
  const expectedDigest = toEip712TypedDataHash(
    solidityDomainSeparator(LOCAL_CHAIN_ID, ANCHOR_CONTRACT),
    expectedStructHash,
  );
  const digest = crossKernelStateAnchorDigest(domain, payload);
  assert.equal(digest, expectedDigest);

  // Recover the account that signed the anchor.
  const sig = await signCrossKernelStateAnchor(ANCHORER_ACCOUNT, domain, payload);
  assert.equal(sig.length, 132);
  const recovered = await recoverAddress({ hash: digest, signature: sig });
  assert.equal(recovered.toLowerCase(), ANCHORER_ACCOUNT.address.toLowerCase());
});

test('revocation signatures match the anchor digest for both a specific transition and a wildcard', async () => {
  const domain = crossKernelAnchorDomain(LOCAL_CHAIN_ID, ANCHOR_CONTRACT);
  const domainSep = solidityDomainSeparator(LOCAL_CHAIN_ID, ANCHOR_CONTRACT);

  for (const sourceTransitionId of [0n, 7n]) {
    const payload = {
      localAppId: LOCAL_APP_ID,
      sourceChainId: SOURCE_CHAIN_ID,
      sourceKernel: SOURCE_KERNEL,
      sourceRecognisedStateId: 42n,
      sourceTransitionId,
      revokedAtSourceBlock: 12_345_900n,
      revocationReasonHash: REASON_HASH,
      revocationSequence: 3n,
    } as const;

    const expectedStructHash = keccak256(
      encodeAbiParameters(
        [
          { type: 'bytes32' },
          { type: 'bytes32' },
          { type: 'uint256' },
          { type: 'address' },
          { type: 'uint256' },
          { type: 'uint256' },
          { type: 'uint64' },
          { type: 'bytes32' },
          { type: 'uint64' },
        ],
        [
          CROSS_KERNEL_UPSTREAM_REVOCATION_TYPEHASH,
          payload.localAppId,
          payload.sourceChainId,
          payload.sourceKernel,
          payload.sourceRecognisedStateId,
          payload.sourceTransitionId,
          payload.revokedAtSourceBlock,
          payload.revocationReasonHash,
          payload.revocationSequence,
        ],
      ),
    );
    const expectedDigest = toEip712TypedDataHash(domainSep, expectedStructHash);
    const digest = crossKernelUpstreamRevocationDigest(domain, payload);
    assert.equal(digest, expectedDigest);

    const sig = await signCrossKernelUpstreamRevocation(ANCHORER_ACCOUNT, domain, payload);
    const recovered = await recoverAddress({ hash: digest, signature: sig });
    assert.equal(recovered.toLowerCase(), ANCHORER_ACCOUNT.address.toLowerCase());
  }
});

test('SDK source keys, recognition leaves and evidence commitments match Solidity', () => {
  // Use large uint256 (> Number.MAX_SAFE_INTEGER) to verify full bigint fidelity.
  const largeChainId = (1n << 80n) + 10n;
  const sourceKey = computeCrossKernelSourceKey(LOCAL_APP_ID, largeChainId, SOURCE_KERNEL);
  const expectedSourceKey = keccak256(
    encodeAbiParameters(
      [{ type: 'bytes32' }, { type: 'bytes32' }, { type: 'uint256' }, { type: 'address' }],
      [CROSS_KERNEL_SOURCE_KEY_DOMAIN, LOCAL_APP_ID, largeChainId, SOURCE_KERNEL],
    ),
  );
  assert.equal(sourceKey, expectedSourceKey);

  const leaf = makeLeaf(99n, {
    sourceChainId: largeChainId,
    sourceRecognisedStateId: (1n << 96n) + 7n,
    sourceTransitionId: (1n << 96n) + 8n,
    sourceObjectId: (1n << 96n) + 9n,
    sourceStatus: RecognitionStatus.Restored,
  });

  const leafHash = computeForeignRecognitionLeafHash(leaf);
  const expectedLeafHash = keccak256(
    encodeAbiParameters(
      [
        { type: 'bytes32' },
        { type: 'uint256' },
        { type: 'address' },
        { type: 'bytes32' },
        { type: 'uint256' },
        { type: 'uint256' },
        { type: 'uint256' },
        { type: 'uint8' },
        { type: 'bytes32' },
        { type: 'bytes32' },
      ],
      [
        CROSS_KERNEL_LEAF_DOMAIN,
        leaf.sourceChainId,
        leaf.sourceKernel,
        leaf.sourceAppId,
        leaf.sourceRecognisedStateId,
        leaf.sourceTransitionId,
        leaf.sourceObjectId,
        leaf.sourceStatus,
        leaf.sourceStateCommitment,
        leaf.sourceRulePackageHash,
      ],
    ),
  );
  assert.equal(leafHash, expectedLeafHash);

  const merkleNode = computeForeignRecognitionMerkleLeafNode(leaf);
  assert.equal(merkleNode, keccak256(concatHex(['0x01', expectedLeafHash])));

  const commitment = computeForeignEvidenceCommitment(LOCAL_APP_ID, leaf, FINALITY_RULE_HASH);
  const expectedCommitment = keccak256(
    encodeAbiParameters(
      [
        { type: 'bytes32' },
        { type: 'bytes32' },
        { type: 'uint256' },
        { type: 'address' },
        { type: 'bytes32' },
        { type: 'uint256' },
        { type: 'uint256' },
        { type: 'uint256' },
        { type: 'uint8' },
        { type: 'bytes32' },
        { type: 'bytes32' },
        { type: 'bytes32' },
      ],
      [
        CROSS_KERNEL_FOREIGN_EVIDENCE_DOMAIN,
        LOCAL_APP_ID,
        leaf.sourceChainId,
        leaf.sourceKernel,
        leaf.sourceAppId,
        leaf.sourceRecognisedStateId,
        leaf.sourceTransitionId,
        leaf.sourceObjectId,
        leaf.sourceStatus,
        leaf.sourceStateCommitment,
        leaf.sourceRulePackageHash,
        FINALITY_RULE_HASH,
      ],
    ),
  );
  assert.equal(commitment, expectedCommitment);
});

test('cross-kernel Merkle proofs match the TypeScript port of the Solidity verifier', () => {
  for (const count of [1, 2, 3, 5]) {
    const leaves = Array.from({ length: count }, (_, i) => makeLeaf(BigInt(i + 1)));
    const tree = buildCrossKernelStateTree(leaves);

    assert.equal(tree.leafHashes.length, count);
    assert.equal(tree.merkleLeaves.length, count);

    for (let i = 0; i < count; i++) {
      const proof = tree.getProof(i);
      const leaf = leaves[i]!;
      const leafHash = tree.leafHashes[i]!;

      assert.equal(verifyCrossKernelMerkleProof(leaf, proof, tree.root), true);
      assert.equal(verifyCrossKernelMerkleProof(leafHash, proof, tree.root), true);
      assert.equal(solidityVerifyMerkleProof(leafHash, proof, tree.root), true);

      // Changing the leaf or root invalidates the proof.
      const tamperedLeaf = { ...leaf, sourceTransitionId: leaf.sourceTransitionId + 1n };
      assert.equal(verifyCrossKernelMerkleProof(tamperedLeaf, proof, tree.root), false);
      assert.equal(verifyCrossKernelMerkleProof(leaf, proof, keccak256(stringToHex('wrong.root'))), false);
    }
  }
});

test('invalid signing domains and out-of-range fields reject the signing request', async () => {
  const domain = crossKernelAnchorDomain(LOCAL_CHAIN_ID, ANCHOR_CONTRACT);
  const validLeaf = makeLeaf(1n);

  // Domain validation
  assert.throws(() => crossKernelAnchorDomain(0, ANCHOR_CONTRACT), /chainId/);
  assert.throws(() => crossKernelAnchorDomain(1.5, ANCHOR_CONTRACT), /chainId/);
  assert.throws(() => crossKernelAnchorDomain(LOCAL_CHAIN_ID, zeroAddress), /verifyingContract/);
  assert.throws(
    () => crossKernelAnchorDomainSeparator({ name: 'Wrong Name' as never, chainId: LOCAL_CHAIN_ID, verifyingContract: ANCHOR_CONTRACT }),
    /domain name/,
  );
  assert.throws(
    () => crossKernelAnchorDomainSeparator({ version: '2' as never, chainId: LOCAL_CHAIN_ID, verifyingContract: ANCHOR_CONTRACT }),
    /domain version/,
  );

  // Anchor payload validation + async signer rejects Promise rather than throwing synchronously
  const validAnchor = {
    localAppId: LOCAL_APP_ID,
    sourceChainId: SOURCE_CHAIN_ID,
    sourceKernel: SOURCE_KERNEL,
    sourceBlockNumber: 1n,
    sourceBlockHash: SOURCE_BLOCK_HASH,
    stateRoot: STATE_ROOT,
    finalityRuleHash: FINALITY_RULE_HASH,
    sourceTimestamp: 1_750_000_000n,
    anchorSequence: 1n,
  };
  assert.throws(() => crossKernelStateAnchorDigest(domain, { ...validAnchor, localAppId: zeroHash }), /localAppId/);
  assert.throws(() => crossKernelStateAnchorDigest(domain, { ...validAnchor, sourceChainId: 0n }), /sourceChainId/);
  assert.throws(() => crossKernelStateAnchorDigest(domain, { ...validAnchor, sourceKernel: zeroAddress }), /sourceKernel/);
  assert.throws(() => crossKernelStateAnchorDigest(domain, { ...validAnchor, sourceBlockNumber: 0n }), /sourceBlockNumber/);
  assert.throws(() => crossKernelStateAnchorDigest(domain, { ...validAnchor, sourceBlockNumber: 1n << 64n }), /sourceBlockNumber/);
  assert.throws(() => crossKernelStateAnchorDigest(domain, { ...validAnchor, stateRoot: zeroHash }), /stateRoot/);
  assert.throws(() => crossKernelStateAnchorDigest(domain, { ...validAnchor, anchorSequence: 0n }), /anchorSequence/);
  await assert.rejects(
    () => signCrossKernelStateAnchor(ANCHORER_ACCOUNT, domain, { ...validAnchor, stateRoot: zeroHash }),
    /stateRoot/,
  );

  // Revocation payload validation
  const validRev = {
    localAppId: LOCAL_APP_ID,
    sourceChainId: SOURCE_CHAIN_ID,
    sourceKernel: SOURCE_KERNEL,
    sourceRecognisedStateId: 1n,
    sourceTransitionId: 0n,
    revokedAtSourceBlock: 10n,
    revocationReasonHash: REASON_HASH,
    revocationSequence: 1n,
  };
  assert.throws(() => crossKernelUpstreamRevocationDigest(domain, { ...validRev, sourceRecognisedStateId: 0n }), /sourceRecognisedStateId/);
  assert.throws(() => crossKernelUpstreamRevocationDigest(domain, { ...validRev, sourceTransitionId: -1n }), /sourceTransitionId/);
  assert.throws(() => crossKernelUpstreamRevocationDigest(domain, { ...validRev, revocationReasonHash: zeroHash }), /revocationReasonHash/);
  await assert.rejects(
    () => signCrossKernelUpstreamRevocation(ANCHORER_ACCOUNT, domain, { ...validRev, revocationSequence: 0n }),
    /revocationSequence/,
  );

  // Source key, leaf, commitment, and tree validation
  assert.throws(() => computeCrossKernelSourceKey(zeroHash, SOURCE_CHAIN_ID, SOURCE_KERNEL), /localAppId/);
  assert.throws(() => computeCrossKernelSourceKey(LOCAL_APP_ID, 0n, SOURCE_KERNEL), /sourceChainId/);
  assert.throws(() => computeCrossKernelSourceKey(LOCAL_APP_ID, SOURCE_CHAIN_ID, zeroAddress), /sourceKernel/);
  assert.throws(() => computeForeignRecognitionLeafHash({ ...validLeaf, sourceStatus: 10 }), /sourceStatus/);
  assert.throws(() => computeForeignRecognitionLeafHash({ ...validLeaf, sourceObjectId: 0n }), /sourceObjectId/);
  assert.throws(() => computeForeignEvidenceCommitment(LOCAL_APP_ID, validLeaf, zeroHash), /finalityRuleHash/);
  assert.throws(() => buildCrossKernelStateTree([]), /At least one/);
});

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
const BUILD_OUT = resolve(REPO_ROOT, '.build/out');
const ROOT_ADMIN = privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80');

interface ForgeArtifact {
  readonly abi: Abi;
  readonly bytecode: Hex;
  readonly linkReferences: Record<string, Record<string, readonly { readonly start: number; readonly length: number }[]>>;
}

async function loadForgeArtifact(solFile: string, contractName: string): Promise<ForgeArtifact> {
  const artifactPath = resolve(BUILD_OUT, solFile, `${contractName}.json`);
  assert.ok(existsSync(artifactPath), `Missing compiled artifact ${artifactPath}`);
  const parsed = JSON.parse(await readFile(artifactPath, 'utf8')) as {
    abi: Abi;
    bytecode: { object: Hex; linkReferences?: ForgeArtifact['linkReferences'] };
  };
  return {
    abi: parsed.abi,
    bytecode: parsed.bytecode.object,
    linkReferences: parsed.bytecode.linkReferences ?? {},
  };
}

function linkArtifactBytecode(artifact: ForgeArtifact, linked: Record<string, Address>): Hex {
  let hex = artifact.bytecode.startsWith('0x') ? artifact.bytecode.slice(2) : artifact.bytecode;
  for (const [srcPath, libs] of Object.entries(artifact.linkReferences)) {
    for (const [libName, refs] of Object.entries(libs)) {
      const addr = linked[`${srcPath}:${libName}`];
      assert.ok(addr, `Missing linked library ${srcPath}:${libName}`);
      const cleanAddr = addr.slice(2).toLowerCase();
      for (const { start, length } of refs) {
        assert.equal(length, 20);
        hex = hex.slice(0, start * 2) + cleanAddr + hex.slice(start * 2 + 40);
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

test('SDK signatures and Merkle proofs work with anchor submission and revocation on Anvil', async () => {
  const port = await getFreePort();
  const rpcUrl = `http://127.0.0.1:${port}`;
  const anvil = spawn(
    'anvil',
    ['--host', '127.0.0.1', '--port', String(port), '--chain-id', String(LOCAL_CHAIN_ID), '--hardfork', 'cancun', '--silent'],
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
    await waitForAnvil(rpcUrl, LOCAL_CHAIN_ID);

    const chain: Chain = {
      id: LOCAL_CHAIN_ID,
      name: 'anvil-cross-kernel',
      nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
      rpcUrls: { default: { http: [rpcUrl] } },
    };
    const publicClient = createPublicClient({ chain, transport: http(rpcUrl) });
    const walletClient = createWalletClient({ account: ROOT_ADMIN, chain, transport: http(rpcUrl) });

    const [
      correctionLibArt,
      objValidationLibArt,
      applicationsArt,
      identitiesArt,
      authorityArt,
      packagesArt,
      disclosureArt,
      evidenceArt,
      routerArt,
      kernelArt,
      anchorArt,
      policyArt,
    ] = await Promise.all([
      loadForgeArtifact('AVACorrectionDeployment.sol', 'AVACorrectionDeployment'),
      loadForgeArtifact('AVAGovernedObjectValidation.sol', 'AVAGovernedObjectValidation'),
      loadForgeArtifact('AVAApplicationRegistry.sol', 'AVAApplicationRegistry'),
      loadForgeArtifact('AVAIdentityRegistry.sol', 'AVAIdentityRegistry'),
      loadForgeArtifact('AVAAuthorityMatrix.sol', 'AVAAuthorityMatrix'),
      loadForgeArtifact('AVACoreRulePackageRegistry.sol', 'AVACoreRulePackageRegistry'),
      loadForgeArtifact('AVADisclosurePolicyRegistry.sol', 'AVADisclosurePolicyRegistry'),
      loadForgeArtifact('AVAEvidenceRegistry.sol', 'AVAEvidenceRegistry'),
      loadForgeArtifact('AVAWorkflowPolicyRouter.sol', 'AVAWorkflowPolicyRouter'),
      loadForgeArtifact('AVAGovernanceKernel.sol', 'AVAGovernanceKernel'),
      loadForgeArtifact('AVACrossKernelAnchor.sol', 'AVACrossKernelAnchor'),
      loadForgeArtifact('AVACrossKernelEvidencePolicy.sol', 'AVACrossKernelEvidencePolicy'),
    ]);

    const deploy = async (artifact: ForgeArtifact, args: readonly unknown[] = [], linked: Record<string, Address> = {}): Promise<Address> => {
      const hash = await walletClient.deployContract({
        abi: artifact.abi,
        bytecode: linkArtifactBytecode(artifact, linked),
        args: args as never,
      });
      const receipt = await publicClient.waitForTransactionReceipt({ hash });
      assert.equal(receipt.status, 'success');
      assert.ok(receipt.contractAddress);
      return receipt.contractAddress;
    };

    const write = async (address: Address, abi: Abi, functionName: string, args: readonly unknown[]) => {
      const hash = await walletClient.writeContract({ address, abi, functionName, args: args as never });
      const receipt = await publicClient.waitForTransactionReceipt({ hash });
      assert.equal(receipt.status, 'success', `${functionName} reverted`);
      return receipt;
    };

    // Deploy minimal real Core prerequisites + AVACrossKernelAnchor + AVACrossKernelEvidencePolicy.
    const linked: Record<string, Address> = {
      'src/core/AVACorrectionDeployment.sol:AVACorrectionDeployment': await deploy(correctionLibArt),
      'src/core/AVAGovernedObjectValidation.sol:AVAGovernedObjectValidation': await deploy(objValidationLibArt),
    };
    const applications = await deploy(applicationsArt, [ROOT_ADMIN.address]);
    const identities = await deploy(identitiesArt, [applications]);
    const authority = await deploy(authorityArt, [applications, identities]);
    const packages = await deploy(packagesArt, [applications, authority]);
    const disclosure = await deploy(disclosureArt, [applications, authority]);
    const evidence = await deploy(evidenceArt, [authority, identities, packages, disclosure]);
    const router = await deploy(routerArt, [packages, evidence, disclosure]);
    const kernel = await deploy(kernelArt, [authority, identities, packages, evidence, disclosure, router], linked);
    const anchor = await deploy(anchorArt, [kernel]);
    const policy = await deploy(policyArt, [anchor, zeroHash, false, zeroAddress, zeroAddress, zeroAddress]);

    // Register local application, configure foreign source, and authorise ANCHORER_ACCOUNT.
    await write(applications, applicationsArt.abi, 'registerApplication', [
      LOCAL_APP_ID,
      keccak256(stringToHex('ava.crosskernel.test.app-identity')),
      keccak256(stringToHex('ava.crosskernel.test.app-authority')),
      ROOT_ADMIN.address,
      'test://ava-crosskernel',
    ]);
    await write(anchor, anchorArt.abi, 'configureSource', [[
      LOCAL_APP_ID,
      SOURCE_CHAIN_ID,
      SOURCE_KERNEL,
      FINALITY_RULE_HASH,
      3600n,
      false,
      0n,
      1,
    ]]);
    await write(anchor, anchorArt.abi, 'setAnchorer', [
      LOCAL_APP_ID,
      SOURCE_CHAIN_ID,
      SOURCE_KERNEL,
      ANCHORER_ACCOUNT.address,
      true,
    ]);

    const domain = crossKernelAnchorDomain(LOCAL_CHAIN_ID, anchor);
    const leaves = [makeLeaf(1n), makeLeaf(2n), makeLeaf(3n)];
    const targetLeaf = leaves[1]!;
    const tree = buildCrossKernelStateTree(leaves);
    const proof = tree.getProof(1);

    // Compare SDK digests with the deployed contract's digests.
    const [
      solDomainSep,
      solAnchorTypeHash,
      solRevTypeHash,
      solSourceKey,
      solLeafHash,
      solMerkleLeafNode,
      solEvidenceCommitment,
    ] = await Promise.all([
      publicClient.readContract({ address: anchor, abi: anchorArt.abi, functionName: 'domainSeparator' }),
      publicClient.readContract({ address: anchor, abi: anchorArt.abi, functionName: 'STATE_ANCHOR_TYPEHASH' }),
      publicClient.readContract({ address: anchor, abi: anchorArt.abi, functionName: 'UPSTREAM_REVOCATION_TYPEHASH' }),
      publicClient.readContract({ address: anchor, abi: anchorArt.abi, functionName: 'computeSourceKey', args: [LOCAL_APP_ID, SOURCE_CHAIN_ID, SOURCE_KERNEL] }),
      publicClient.readContract({ address: anchor, abi: anchorArt.abi, functionName: 'computeLeafHash', args: [targetLeaf] }),
      publicClient.readContract({ address: anchor, abi: anchorArt.abi, functionName: 'computeMerkleLeafNode', args: [targetLeaf] }),
      publicClient.readContract({ address: policy, abi: policyArt.abi, functionName: 'computeForeignEvidenceCommitment', args: [LOCAL_APP_ID, targetLeaf, FINALITY_RULE_HASH] }),
    ]);

    assert.equal(solDomainSep, crossKernelAnchorDomainSeparator(domain));
    assert.equal(solAnchorTypeHash, CROSS_KERNEL_STATE_ANCHOR_TYPEHASH);
    assert.equal(solRevTypeHash, CROSS_KERNEL_UPSTREAM_REVOCATION_TYPEHASH);
    assert.equal(solSourceKey, computeCrossKernelSourceKey(LOCAL_APP_ID, SOURCE_CHAIN_ID, SOURCE_KERNEL));
    assert.equal(solLeafHash, computeForeignRecognitionLeafHash(targetLeaf));
    assert.equal(solMerkleLeafNode, computeForeignRecognitionMerkleLeafNode(targetLeaf));
    assert.equal(solEvidenceCommitment, computeForeignEvidenceCommitment(LOCAL_APP_ID, targetLeaf, FINALITY_RULE_HASH));

    // Submit an anchor signed by the SDK to the deployed contract.
    const latestBlock = await publicClient.getBlock();
    const anchorPayload = {
      localAppId: LOCAL_APP_ID,
      sourceChainId: SOURCE_CHAIN_ID,
      sourceKernel: SOURCE_KERNEL,
      sourceBlockNumber: 12_345_678n,
      sourceBlockHash: SOURCE_BLOCK_HASH,
      stateRoot: tree.root,
      finalityRuleHash: FINALITY_RULE_HASH,
      sourceTimestamp: latestBlock.timestamp,
      anchorSequence: 1n,
    } as const;

    const solAnchorDigest = await publicClient.readContract({
      address: anchor,
      abi: anchorArt.abi,
      functionName: 'anchorDigest',
      args: [anchorPayload],
    });
    assert.equal(solAnchorDigest, crossKernelStateAnchorDigest(domain, anchorPayload));

    const anchorSig = await signCrossKernelStateAnchor(ANCHORER_ACCOUNT, domain, anchorPayload);
    await write(anchor, anchorArt.abi, 'submitAnchor', [anchorPayload, [ANCHORER_ACCOUNT.address], [anchorSig]]);

    // Verify the SDK proof on-chain and compare the returned leaf hash.
    const [expiresAt, finalityRuleHash, verifiedLeafHash] = (await publicClient.readContract({
      address: anchor,
      abi: anchorArt.abi,
      functionName: 'verifyForeignLeafInclusion',
      args: [LOCAL_APP_ID, 1n, targetLeaf, proof, 600n],
    })) as readonly [bigint, Hex, Hex];
    assert.equal(expiresAt, latestBlock.timestamp + 600n);
    assert.equal(finalityRuleHash, FINALITY_RULE_HASH);
    assert.equal(verifiedLeafHash, computeForeignRecognitionLeafHash(targetLeaf));

    const [liveBefore, reasonBefore] = (await publicClient.readContract({
      address: anchor,
      abi: anchorArt.abi,
      functionName: 'evaluateForeignProof',
      args: [LOCAL_APP_ID, 1n, targetLeaf.sourceRecognisedStateId, targetLeaf.sourceTransitionId, expiresAt],
    })) as readonly [boolean, number];
    assert.equal(liveBefore, true);
    assert.equal(reasonBefore, CrossKernelProofFailureReason.None);

    // Record an SDK-signed upstream revocation on-chain and check that it revokes the foreign state.
    const revocationPayload = {
      localAppId: LOCAL_APP_ID,
      sourceChainId: SOURCE_CHAIN_ID,
      sourceKernel: SOURCE_KERNEL,
      sourceRecognisedStateId: targetLeaf.sourceRecognisedStateId,
      sourceTransitionId: targetLeaf.sourceTransitionId,
      revokedAtSourceBlock: 12_345_679n,
      revocationReasonHash: REASON_HASH,
      revocationSequence: 1n,
    } as const;

    const solRevDigest = await publicClient.readContract({
      address: anchor,
      abi: anchorArt.abi,
      functionName: 'revocationDigest',
      args: [revocationPayload],
    });
    assert.equal(solRevDigest, crossKernelUpstreamRevocationDigest(domain, revocationPayload));

    const revocationSig = await signCrossKernelUpstreamRevocation(ANCHORER_ACCOUNT, domain, revocationPayload);
    await write(anchor, anchorArt.abi, 'recordUpstreamRevocation', [revocationPayload, [ANCHORER_ACCOUNT.address], [revocationSig]]);

    const revoked = await publicClient.readContract({
      address: anchor,
      abi: anchorArt.abi,
      functionName: 'isForeignRecognitionRevoked',
      args: [LOCAL_APP_ID, SOURCE_CHAIN_ID, SOURCE_KERNEL, targetLeaf.sourceRecognisedStateId, targetLeaf.sourceTransitionId],
    });
    assert.equal(revoked, true);

    const [liveAfter, reasonAfter] = (await publicClient.readContract({
      address: anchor,
      abi: anchorArt.abi,
      functionName: 'evaluateForeignProof',
      args: [LOCAL_APP_ID, 1n, targetLeaf.sourceRecognisedStateId, targetLeaf.sourceTransitionId, expiresAt],
    })) as readonly [boolean, number];
    assert.equal(liveAfter, false);
    assert.equal(reasonAfter, CrossKernelProofFailureReason.UpstreamRevoked);
  } catch (err) {
    if (stderr) throw new Error(`${err instanceof Error ? err.message : String(err)}\nAnvil stderr: ${stderr}`);
    throw err;
  } finally {
    await stopAnvil();
  }
});
