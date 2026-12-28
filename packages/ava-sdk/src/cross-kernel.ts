import {
  domainSeparator,
  encodeAbiParameters,
  hashTypedData,
  keccak256,
  type Address,
  type Hex,
} from 'viem';
import {
  buildReceiptMerkleBatch,
  hashReceiptLeaf,
  verifyReceiptMerkleProof,
  type ReceiptMerkleBatch,
} from './merkle-batch.js';
import {
  assertNonZeroAddress,
  assertNonZeroBytes32,
  BYTES32_PARAM as B32,
  hashStr,
  MAX_UINT256 as MAX_U256,
  MAX_UINT64 as MAX_U64,
  normalizeEip712Domain,
  parseFields,
  type FieldSpec,
} from './validation.js';

/** Exact EIP-712 domain name matching AVACrossKernelAnchor.eip712Domain(). */
export const CROSS_KERNEL_ANCHOR_EIP712_NAME = 'AVA Cross-Kernel Anchor' as const;

/** Exact EIP-712 domain version matching AVACrossKernelAnchor.eip712Domain(). */
export const CROSS_KERNEL_ANCHOR_EIP712_VERSION = '1' as const;

/** Hard quorum signer cap matching AVACrossKernelAnchor.MAX_QUORUM_SIGNERS. */
export const CROSS_KERNEL_MAX_QUORUM_SIGNERS = 32 as const;

const ANCHOR_FIELDS = /*#__PURE__*/ parseFields(
  'blocalAppId usourceChainId asourceKernel 6sourceBlockNumber bsourceBlockHash bstateRoot bfinalityRuleHash 6sourceTimestamp 6anchorSequence',
);
const REVOCATION_FIELDS = /*#__PURE__*/ parseFields(
  'blocalAppId usourceChainId asourceKernel usourceRecognisedStateId usourceTransitionId 6revokedAtSourceBlock brevocationReasonHash 6revocationSequence',
);
const LEAF_FIELDS = /*#__PURE__*/ parseFields(
  'usourceChainId asourceKernel bsourceAppId usourceRecognisedStateId usourceTransitionId usourceObjectId esourceStatus bsourceStateCommitment bsourceRulePackageHash',
);

export const CROSS_KERNEL_STATE_ANCHOR_EIP712_TYPES: {
  readonly CrossKernelStateAnchor: readonly [
    { readonly name: 'localAppId'; readonly type: 'bytes32' },
    { readonly name: 'sourceChainId'; readonly type: 'uint256' },
    { readonly name: 'sourceKernel'; readonly type: 'address' },
    { readonly name: 'sourceBlockNumber'; readonly type: 'uint64' },
    { readonly name: 'sourceBlockHash'; readonly type: 'bytes32' },
    { readonly name: 'stateRoot'; readonly type: 'bytes32' },
    { readonly name: 'finalityRuleHash'; readonly type: 'bytes32' },
    { readonly name: 'sourceTimestamp'; readonly type: 'uint64' },
    { readonly name: 'anchorSequence'; readonly type: 'uint64' },
  ];
} = { CrossKernelStateAnchor: ANCHOR_FIELDS as never };

export const CROSS_KERNEL_UPSTREAM_REVOCATION_EIP712_TYPES: {
  readonly CrossKernelUpstreamRevocation: readonly [
    { readonly name: 'localAppId'; readonly type: 'bytes32' },
    { readonly name: 'sourceChainId'; readonly type: 'uint256' },
    { readonly name: 'sourceKernel'; readonly type: 'address' },
    { readonly name: 'sourceRecognisedStateId'; readonly type: 'uint256' },
    { readonly name: 'sourceTransitionId'; readonly type: 'uint256' },
    { readonly name: 'revokedAtSourceBlock'; readonly type: 'uint64' },
    { readonly name: 'revocationReasonHash'; readonly type: 'bytes32' },
    { readonly name: 'revocationSequence'; readonly type: 'uint64' },
  ];
} = { CrossKernelUpstreamRevocation: REVOCATION_FIELDS as never };

const deriveTypeHash = (name: string, fields: readonly FieldSpec[]): Hex =>
  hashStr(`${name}(${fields.map(f => `${f.type} ${f.name}`).join(',')})`);

/** Exact EIP-712 typehash matching AVACrossKernelAnchor.STATE_ANCHOR_TYPEHASH. */
export const CROSS_KERNEL_STATE_ANCHOR_TYPEHASH: Hex = /*#__PURE__*/ deriveTypeHash(
  'CrossKernelStateAnchor',
  ANCHOR_FIELDS,
);

/** Exact EIP-712 typehash matching AVACrossKernelAnchor.UPSTREAM_REVOCATION_TYPEHASH. */
export const CROSS_KERNEL_UPSTREAM_REVOCATION_TYPEHASH: Hex = /*#__PURE__*/ deriveTypeHash(
  'CrossKernelUpstreamRevocation',
  REVOCATION_FIELDS,
);

const SOURCE_KEY_FIELDS = /*#__PURE__*/ ANCHOR_FIELDS.slice(0, 3);
const SOURCE_KEY_PARAMS = /*#__PURE__*/ (() => [B32, ...SOURCE_KEY_FIELDS])();
const LEAF_HASH_PARAMS = /*#__PURE__*/ (() => [B32, ...LEAF_FIELDS])();
const FOREIGN_EVIDENCE_PARAMS = /*#__PURE__*/ (() => [B32, B32, ...LEAF_FIELDS, B32])();

const CK_DOMAIN = 'ava.extension.crosskernel.';

/** Exact domain tag matching AVACrossKernelAnchor.SOURCE_KEY_DOMAIN. */
export const CROSS_KERNEL_SOURCE_KEY_DOMAIN: Hex = /*#__PURE__*/ hashStr(`${CK_DOMAIN}source-key.v1`);

/** Exact domain tag matching AVACrossKernelAnchor.LEAF_DOMAIN. */
export const CROSS_KERNEL_LEAF_DOMAIN: Hex = /*#__PURE__*/ hashStr(`${CK_DOMAIN}recognition-leaf.v1`);

/** Exact domain tag matching AVACrossKernelAnchor.REVOCATION_KEY_DOMAIN. */
export const CROSS_KERNEL_REVOCATION_KEY_DOMAIN: Hex = /*#__PURE__*/ hashStr(`${CK_DOMAIN}revocation-key.v1`);

/** Exact domain tag matching AVACrossKernelEvidencePolicy.FOREIGN_EVIDENCE_DOMAIN. */
export const CROSS_KERNEL_FOREIGN_EVIDENCE_DOMAIN: Hex = /*#__PURE__*/ hashStr(`${CK_DOMAIN}evidence-commitment.v1`);

/** Exact default evidence type hash matching AVACrossKernelEvidencePolicy.DEFAULT_FOREIGN_EVIDENCE_TYPE. */
export const DEFAULT_CROSS_KERNEL_FOREIGN_EVIDENCE_TYPE: Hex = /*#__PURE__*/ hashStr(
  'ava.evidence.crosskernel.recognition.v1',
);

/** Exact enum values matching AVACrossKernelAnchor.ProofFailureReason. */
export const CrossKernelProofFailureReason = {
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
} as const;

export type CrossKernelProofFailureReasonValue =
  typeof CrossKernelProofFailureReason[keyof typeof CrossKernelProofFailureReason];

export interface CrossKernelAnchorDomain {
  readonly name: typeof CROSS_KERNEL_ANCHOR_EIP712_NAME;
  readonly version: typeof CROSS_KERNEL_ANCHOR_EIP712_VERSION;
  readonly chainId: number;
  readonly verifyingContract: Address;
}

export interface CrossKernelAnchorDomainInput {
  readonly name?: typeof CROSS_KERNEL_ANCHOR_EIP712_NAME;
  readonly version?: typeof CROSS_KERNEL_ANCHOR_EIP712_VERSION;
  readonly chainId: number;
  readonly verifyingContract: Address;
}

export interface CrossKernelStateAnchorPayload {
  readonly localAppId: Hex;
  readonly sourceChainId: bigint;
  readonly sourceKernel: Address;
  readonly sourceBlockNumber: bigint;
  readonly sourceBlockHash: Hex;
  readonly stateRoot: Hex;
  readonly finalityRuleHash: Hex;
  readonly sourceTimestamp: bigint;
  readonly anchorSequence: bigint;
}

export interface CrossKernelUpstreamRevocationPayload {
  readonly localAppId: Hex;
  readonly sourceChainId: bigint;
  readonly sourceKernel: Address;
  readonly sourceRecognisedStateId: bigint;
  readonly sourceTransitionId: bigint;
  readonly revokedAtSourceBlock: bigint;
  readonly revocationReasonHash: Hex;
  readonly revocationSequence: bigint;
}

export interface ForeignRecognitionLeaf {
  readonly sourceChainId: bigint;
  readonly sourceKernel: Address;
  readonly sourceAppId: Hex;
  readonly sourceRecognisedStateId: bigint;
  readonly sourceTransitionId: bigint;
  readonly sourceObjectId: bigint;
  readonly sourceStatus: number;
  readonly sourceStateCommitment: Hex;
  readonly sourceRulePackageHash: Hex;
}

export interface CrossKernelStateTree {
  readonly root: Hex;
  readonly leafHashes: readonly Hex[];
  readonly merkleLeaves: readonly Hex[];
  getProof(index: number): Hex[];
}

const failInvalid = (label: string): never => {
  throw new Error(`Invalid ${label}`);
};

const abiHash = (params: readonly { readonly type: string }[], vals: readonly unknown[]): Hex =>
  keccak256(encodeAbiParameters(params as never, vals as never));

const validate = <T>(
  payload: unknown,
  fields: readonly FieldSpec[],
  out: unknown[] | Record<string, unknown>,
  allowZero?: string,
): T => {
  if (!payload || typeof payload !== 'object') failInvalid('payload');
  const rec = payload as Record<string, unknown>;
  const isArr = Array.isArray(out);
  for (const { name, type } of fields) {
    const v = rec[name];
    if (type === 'bytes32') assertNonZeroBytes32(v, name);
    else if (type === 'address') assertNonZeroAddress(v as Address, name);
    else if (type === 'uint8') {
      if (!Number.isSafeInteger(v) || (v as number) < 0 || (v as number) > 9) failInvalid(name);
    } else if (
      typeof v !== 'bigint'
      || v < (name === allowZero ? 0n : 1n)
      || v > (type === 'uint64' ? MAX_U64 : MAX_U256)
    ) {
      failInvalid(`${type} ${name}`);
    }
    if (isArr) out.push(v);
    else out[name] = v;
  }
  return out as T;
};

/** Build a validated EIP-712 domain matching AVACrossKernelAnchor.domainSeparator(). */
export function crossKernelAnchorDomain(
  chainId: number,
  verifyingContract: Address,
): CrossKernelAnchorDomain {
  return normalizeEip712Domain(
    { chainId, verifyingContract },
    CROSS_KERNEL_ANCHOR_EIP712_NAME,
    CROSS_KERNEL_ANCHOR_EIP712_VERSION,
    'cross-kernel anchor',
  );
}

const normalizeAnchorDomain = (domain: CrossKernelAnchorDomainInput): CrossKernelAnchorDomain =>
  normalizeEip712Domain(
    domain,
    CROSS_KERNEL_ANCHOR_EIP712_NAME,
    CROSS_KERNEL_ANCHOR_EIP712_VERSION,
    'cross-kernel anchor',
  );

const buildTypedData = <
  P extends 'CrossKernelStateAnchor' | 'CrossKernelUpstreamRevocation',
  T extends Record<P, readonly FieldSpec[]>,
  M extends object,
>(
  domain: CrossKernelAnchorDomainInput,
  types: T,
  primaryType: P,
  payload: M,
  allowZero?: string,
) => ({
  domain: normalizeAnchorDomain(domain),
  types,
  primaryType,
  message: validate<M>(payload, types[primaryType], {}, allowZero),
}) as const;

/** Compute the exact EIP-712 domain separator matching AVACrossKernelAnchor.domainSeparator(). */
export function crossKernelAnchorDomainSeparator(domain: CrossKernelAnchorDomainInput): Hex {
  return domainSeparator({ domain: normalizeAnchorDomain(domain) });
}

/** Build the canonical EIP-712 typed-data payload matching AVACrossKernelAnchor.anchorDigest(). */
export function crossKernelStateAnchorTypedData(
  domain: CrossKernelAnchorDomainInput,
  payload: CrossKernelStateAnchorPayload,
) {
  return buildTypedData(domain, CROSS_KERNEL_STATE_ANCHOR_EIP712_TYPES, 'CrossKernelStateAnchor', payload);
}

/** Compute the exact EIP-712 digest matching AVACrossKernelAnchor.anchorDigest(). */
export function crossKernelStateAnchorDigest(
  domain: CrossKernelAnchorDomainInput,
  payload: CrossKernelStateAnchorPayload,
): Hex {
  return hashTypedData(crossKernelStateAnchorTypedData(domain, payload));
}

/** Sign a CrossKernelStateAnchor payload using any viem-compatible account or wallet client. */
export async function signCrossKernelStateAnchor(
  wallet: { signTypedData: (typedData: ReturnType<typeof crossKernelStateAnchorTypedData>) => Promise<Hex> },
  domain: CrossKernelAnchorDomainInput,
  payload: CrossKernelStateAnchorPayload,
): Promise<Hex> {
  return wallet.signTypedData(crossKernelStateAnchorTypedData(domain, payload));
}

/** Build the canonical EIP-712 typed-data payload matching AVACrossKernelAnchor.revocationDigest(). */
export function crossKernelUpstreamRevocationTypedData(
  domain: CrossKernelAnchorDomainInput,
  payload: CrossKernelUpstreamRevocationPayload,
) {
  return buildTypedData(
    domain,
    CROSS_KERNEL_UPSTREAM_REVOCATION_EIP712_TYPES,
    'CrossKernelUpstreamRevocation',
    payload,
    'sourceTransitionId',
  );
}

/** Compute the exact EIP-712 digest matching AVACrossKernelAnchor.revocationDigest(). */
export function crossKernelUpstreamRevocationDigest(
  domain: CrossKernelAnchorDomainInput,
  payload: CrossKernelUpstreamRevocationPayload,
): Hex {
  return hashTypedData(crossKernelUpstreamRevocationTypedData(domain, payload));
}

/** Sign a CrossKernelUpstreamRevocation payload using any viem-compatible account or wallet client. */
export async function signCrossKernelUpstreamRevocation(
  wallet: { signTypedData: (typedData: ReturnType<typeof crossKernelUpstreamRevocationTypedData>) => Promise<Hex> },
  domain: CrossKernelAnchorDomainInput,
  payload: CrossKernelUpstreamRevocationPayload,
): Promise<Hex> {
  return wallet.signTypedData(crossKernelUpstreamRevocationTypedData(domain, payload));
}

/** Compute the exact source key matching AVACrossKernelAnchor.computeSourceKey(). */
export function computeCrossKernelSourceKey(
  localAppId: Hex,
  sourceChainId: bigint,
  sourceKernel: Address,
): Hex {
  return abiHash(
    SOURCE_KEY_PARAMS,
    validate({ localAppId, sourceChainId, sourceKernel }, SOURCE_KEY_FIELDS, [CROSS_KERNEL_SOURCE_KEY_DOMAIN]),
  );
}

/** Compute the exact recognition leaf hash matching AVACrossKernelAnchor.computeLeafHash(). */
export function computeForeignRecognitionLeafHash(leaf: ForeignRecognitionLeaf): Hex {
  return abiHash(LEAF_HASH_PARAMS, validate(leaf, LEAF_FIELDS, [CROSS_KERNEL_LEAF_DOMAIN]));
}

/** Compute the domain-separated Merkle leaf node (`0x01 || leafHash`) matching AVACrossKernelAnchor.computeMerkleLeafNode(). */
export function computeForeignRecognitionMerkleLeafNode(leaf: ForeignRecognitionLeaf): Hex {
  return hashReceiptLeaf(computeForeignRecognitionLeafHash(leaf));
}

/** Compute the exact foreign evidence commitment matching AVACrossKernelEvidencePolicy.computeForeignEvidenceCommitment(). */
export function computeForeignEvidenceCommitment(
  localAppId: Hex,
  leaf: ForeignRecognitionLeaf,
  finalityRuleHash: Hex,
): Hex {
  assertNonZeroBytes32(localAppId, 'localAppId');
  const values = validate<unknown[]>(leaf, LEAF_FIELDS, [CROSS_KERNEL_FOREIGN_EVIDENCE_DOMAIN, localAppId]);
  assertNonZeroBytes32(finalityRuleHash, 'finalityRuleHash');
  values.push(finalityRuleHash);
  return abiHash(FOREIGN_EVIDENCE_PARAMS, values);
}

/** Build a deterministic sorted-pair Merkle tree over foreign recognition leaves matching AVACrossKernelAnchor.verifyMerkleProof(). */
export function buildCrossKernelStateTree(leaves: readonly ForeignRecognitionLeaf[]): CrossKernelStateTree {
  let leafHashes: Hex[] = [];
  if (Array.isArray(leaves)) {
    leafHashes = new Array<Hex>(leaves.length);
    for (let i = 0; i < leaves.length; i += 1) {
      if (!Object.hasOwn(leaves, i)) failInvalid(`leaves[${i}]`);
      leafHashes[i] = computeForeignRecognitionLeafHash(leaves[i]!);
    }
  }
  const batch: ReceiptMerkleBatch = buildReceiptMerkleBatch(leafHashes);
  return {
    root: batch.root,
    leafHashes: batch.digests,
    merkleLeaves: batch.leaves,
    getProof: batch.getProof,
  };
}

/** Verify a sorted-pair domain-separated Merkle proof matching AVACrossKernelAnchor.verifyMerkleProof(). */
export function verifyCrossKernelMerkleProof(
  leafOrHash: ForeignRecognitionLeaf | Hex,
  proof: readonly Hex[],
  root: Hex,
): boolean {
  let leafHash: Hex;
  if (typeof leafOrHash === 'string') {
    leafHash = leafOrHash;
  } else {
    try {
      leafHash = computeForeignRecognitionLeafHash(leafOrHash);
    } catch {
      return false;
    }
  }
  return verifyReceiptMerkleProof(leafHash, proof, root);
}
