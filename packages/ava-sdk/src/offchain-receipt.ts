import { hashTypedData, zeroHash, type Address, type Hex, type PublicClient } from 'viem';
import {
  AvaHistoricalVerificationError,
  verifyHistoricalDigestSignature,
  type HistoricalCheckpoint,
} from './historical-signature.js';
import { isActiveCanonicalSnapshot } from './read-point.js';
import {
  assertPositiveBigInt,
  assertUint64,
  isBytes32Hex,
  isNonEmptyHexBytes,
  isNonZeroAddress,
  isNonZeroBytes32,
  isRecord,
  parseBigIntField,
  parseFields,
  randomBytes32,
  type FieldSpec,
} from './validation.js';

export const OffchainReceiptKind = {
  None: 0,
  Evidence: 1,
  Recognition: 2,
  Attestation: 3,
} as const;
export type OffchainReceiptKindValue = typeof OffchainReceiptKind[keyof typeof OffchainReceiptKind];

export interface OffchainReceiptDomain {
  readonly chainId: number;
  readonly verifyingContract: Address;
}

export interface OffchainReceipt {
  readonly version: 'ava.offchain-receipt.v1';
  readonly kind: OffchainReceiptKindValue;
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly packageId: bigint;
  readonly roleKey: Hex;
  readonly actionKey: Hex;
  readonly authorityId: Hex;
  readonly signer: Address;
  readonly subjectId: Hex;
  readonly commitment: Hex;
  readonly scopeHash: Hex;
  readonly parentReceiptHash: Hex;
  readonly issuedAt: bigint;
  readonly expiresAt: bigint;
  readonly nonce: Hex;
  readonly uri: string;
}

export interface SignedOffchainReceipt {
  readonly domain: OffchainReceiptDomain;
  readonly receipt: OffchainReceipt;
  readonly signature: Hex;
  readonly digest: Hex;
}

export interface SignedEvidenceRegistration {
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly packageId: bigint;
  readonly roleKey: Hex;
  readonly subjectId: Hex;
  readonly commitment: Hex;
  readonly evidenceTypeHash: Hex;
  readonly disclosurePolicyId: bigint;
  readonly authorityId: Hex;
  readonly uri: string;
  readonly signer: Address;
  readonly deadline: bigint;
  readonly nonce: Hex;
}

const RECEIPT_FIELDS = /*#__PURE__*/ parseFields(
  'ekind bappId bworkflowKey upackageId broleKey bactionKey bauthorityId asigner bsubjectId bcommitment bscopeHash bparentReceiptHash 6issuedAt 6expiresAt bnonce suri',
);
const EVIDENCE_FIELDS = /*#__PURE__*/ parseFields(
  'bappId bworkflowKey upackageId broleKey bsubjectId bcommitment bevidenceTypeHash udisclosurePolicyId bauthorityId suri asigner 6deadline bnonce',
);

export const OFFCHAIN_RECEIPT_EIP712_TYPES: {
  readonly OffchainReceipt: readonly [
    { readonly name: 'kind'; readonly type: 'uint8' },
    { readonly name: 'appId'; readonly type: 'bytes32' },
    { readonly name: 'workflowKey'; readonly type: 'bytes32' },
    { readonly name: 'packageId'; readonly type: 'uint256' },
    { readonly name: 'roleKey'; readonly type: 'bytes32' },
    { readonly name: 'actionKey'; readonly type: 'bytes32' },
    { readonly name: 'authorityId'; readonly type: 'bytes32' },
    { readonly name: 'signer'; readonly type: 'address' },
    { readonly name: 'subjectId'; readonly type: 'bytes32' },
    { readonly name: 'commitment'; readonly type: 'bytes32' },
    { readonly name: 'scopeHash'; readonly type: 'bytes32' },
    { readonly name: 'parentReceiptHash'; readonly type: 'bytes32' },
    { readonly name: 'issuedAt'; readonly type: 'uint64' },
    { readonly name: 'expiresAt'; readonly type: 'uint64' },
    { readonly name: 'nonce'; readonly type: 'bytes32' },
    { readonly name: 'uri'; readonly type: 'string' },
  ];
} = { OffchainReceipt: RECEIPT_FIELDS as never };

export const SIGNED_EVIDENCE_EIP712_TYPES: {
  readonly SignedEvidenceRegistration: readonly [
    { readonly name: 'appId'; readonly type: 'bytes32' },
    { readonly name: 'workflowKey'; readonly type: 'bytes32' },
    { readonly name: 'packageId'; readonly type: 'uint256' },
    { readonly name: 'roleKey'; readonly type: 'bytes32' },
    { readonly name: 'subjectId'; readonly type: 'bytes32' },
    { readonly name: 'commitment'; readonly type: 'bytes32' },
    { readonly name: 'evidenceTypeHash'; readonly type: 'bytes32' },
    { readonly name: 'disclosurePolicyId'; readonly type: 'uint256' },
    { readonly name: 'authorityId'; readonly type: 'bytes32' },
    { readonly name: 'uri'; readonly type: 'string' },
    { readonly name: 'signer'; readonly type: 'address' },
    { readonly name: 'deadline'; readonly type: 'uint64' },
    { readonly name: 'nonce'; readonly type: 'bytes32' },
  ];
} = { SignedEvidenceRegistration: EVIDENCE_FIELDS as never };

const pickFields = <T extends object>(src: object, fields: readonly FieldSpec[]): { readonly [K in keyof T]: T[K] } => {
  const out: Record<string, unknown> = {};
  const rec = src as Record<string, unknown>;
  for (const { name } of fields) out[name] = rec[name];
  return out as { readonly [K in keyof T]: T[K] };
};

function assertDomain(domain: OffchainReceiptDomain): void {
  if (!domain || !Number.isSafeInteger(domain.chainId) || domain.chainId < 1 || !isNonZeroAddress(domain.verifyingContract)) {
    throw new Error('Invalid EIP-712 domain');
  }
}

export function assertValidOffchainReceipt(receipt: OffchainReceipt): void {
  if (!receipt || receipt.version !== 'ava.offchain-receipt.v1') throw new Error('Invalid offchain receipt version');
  if (receipt.kind !== OffchainReceiptKind.Evidence && receipt.kind !== OffchainReceiptKind.Recognition
    && receipt.kind !== OffchainReceiptKind.Attestation) {
    throw new Error('Invalid offchain receipt kind');
  }
  if (![receipt.appId, receipt.workflowKey, receipt.roleKey, receipt.actionKey,
    receipt.authorityId, receipt.subjectId, receipt.commitment, receipt.nonce].every(isNonZeroBytes32)
    || !isBytes32Hex(receipt.scopeHash) || !isBytes32Hex(receipt.parentReceiptHash)) {
    throw new Error('Invalid bytes32 field in offchain receipt');
  }
  if (!isNonZeroAddress(receipt.signer)) throw new Error('Invalid offchain receipt signer');
  assertPositiveBigInt(receipt.packageId, 'offchain receipt packageId');
  assertUint64(receipt.issuedAt, 'issuedAt');
  assertUint64(receipt.expiresAt, 'expiresAt');
  if (receipt.expiresAt !== 0n && receipt.expiresAt < receipt.issuedAt) {
    throw new Error('Offchain receipt expiresAt precedes issuedAt');
  }
  if (typeof receipt.uri !== 'string') throw new Error('Invalid offchain receipt uri');
}

export interface PrepareOffchainReceiptInput {
  readonly kind: OffchainReceiptKindValue;
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly packageId: bigint;
  readonly roleKey: Hex;
  readonly actionKey: Hex;
  readonly authorityId: Hex;
  readonly signer: Address;
  readonly subjectId: Hex;
  readonly commitment: Hex;
  readonly scopeHash?: Hex;
  readonly parentReceiptHash?: Hex;
  readonly issuedAt?: bigint;
  readonly expiresAt?: bigint;
  readonly nonce?: Hex;
  readonly uri?: string;
}

/** Build a validated v1 OffchainReceipt with default random nonce, current issuedAt, and zero scope/parent hashes. */
export function prepareOffchainReceipt(input: PrepareOffchainReceiptInput): OffchainReceipt {
  const receipt: OffchainReceipt = {
    ...pickFields<Omit<OffchainReceipt, 'version'>>(input, RECEIPT_FIELDS),
    version: 'ava.offchain-receipt.v1',
    scopeHash: input.scopeHash ?? zeroHash,
    parentReceiptHash: input.parentReceiptHash ?? zeroHash,
    issuedAt: input.issuedAt ?? BigInt(Math.floor(Date.now() / 1000)),
    expiresAt: input.expiresAt ?? 0n,
    nonce: input.nonce ?? randomBytes32(),
    uri: input.uri ?? '',
  };
  assertValidOffchainReceipt(receipt);
  return receipt;
}

/** Build the canonical EIP-712 typed-data payload matching AVAOffchainAnchorExtension.sol. */
export function offchainReceiptTypedData(domain: OffchainReceiptDomain, receipt: OffchainReceipt) {
  assertDomain(domain);
  assertValidOffchainReceipt(receipt);
  return {
    domain: {
      name: 'AVA Offchain Receipt' as const,
      version: '1' as const,
      chainId: domain.chainId,
      verifyingContract: domain.verifyingContract,
    },
    types: OFFCHAIN_RECEIPT_EIP712_TYPES,
    primaryType: 'OffchainReceipt' as const,
    message: pickFields<Omit<OffchainReceipt, 'version'>>(receipt, RECEIPT_FIELDS),
  } as const;
}

/** Compute the exact EIP-712 digest matching AVAOffchainAnchorExtension.receiptDigest(). */
export function offchainReceiptHash(domain: OffchainReceiptDomain, receipt: OffchainReceipt): Hex {
  return hashTypedData(offchainReceiptTypedData(domain, receipt));
}

/** Sign an L1 OffchainReceipt using any viem-compatible account or wallet client supporting signTypedData. */
export async function signOffchainReceipt(
  signer: { signTypedData: (typedData: ReturnType<typeof offchainReceiptTypedData>) => Promise<Hex> },
  domain: OffchainReceiptDomain,
  receipt: OffchainReceipt,
): Promise<SignedOffchainReceipt> {
  const typedData = offchainReceiptTypedData(domain, receipt);
  const pinnedDomain: OffchainReceiptDomain = {
    chainId: typedData.domain.chainId,
    verifyingContract: typedData.domain.verifyingContract,
  };
  const pinnedReceipt: OffchainReceipt = {
    version: 'ava.offchain-receipt.v1',
    ...typedData.message,
  };
  const digest = hashTypedData(typedData);
  const signature = await signer.signTypedData(typedData);
  return { domain: pinnedDomain, receipt: pinnedReceipt, signature, digest };
}

/** Verify an L1 OffchainReceipt signature at a canonical historical checkpoint (EOA / ERC-1271 / optional ERC-6492). */
export async function verifyOffchainReceiptSignature(
  client: PublicClient,
  signed: SignedOffchainReceipt,
  checkpoint: HistoricalCheckpoint,
  options: { allowCounterfactualErc6492?: boolean } = {},
): Promise<boolean> {
  if (!signed || typeof signed !== 'object') throw new Error('Invalid offchain receipt envelope');
  const typedData = offchainReceiptTypedData(signed.domain, signed.receipt);
  const expectedDigest = hashTypedData(typedData);
  if (typeof signed.digest !== 'string' || signed.digest.toLowerCase() !== expectedDigest.toLowerCase()) return false;
  const signature = signed.signature;
  const allowCounterfactualErc6492 = options?.allowCounterfactualErc6492;
  const pinnedCheckpoint = isActiveCanonicalSnapshot(client, checkpoint)
    ? checkpoint
    : checkpoint && typeof checkpoint === 'object'
      ? { blockNumber: checkpoint.blockNumber, blockHash: checkpoint.blockHash, timestamp: checkpoint.timestamp }
      : checkpoint;
  let chainId: number;
  try {
    chainId = await client.getChainId();
  } catch {
    throw new AvaHistoricalVerificationError('read_unavailable');
  }
  if (chainId !== typedData.domain.chainId) return false;
  return verifyHistoricalDigestSignature(client, {
    account: typedData.message.signer,
    digest: expectedDigest,
    signature,
    checkpoint: pinnedCheckpoint,
    allowCounterfactualErc6492,
  });
}

/** Build the canonical EIP-712 typed-data payload matching AVAEvidenceRegistry.signedEvidenceDigest(). */
export function signedEvidenceTypedData(domain: OffchainReceiptDomain, registration: SignedEvidenceRegistration) {
  assertDomain(domain);
  if (![registration.appId, registration.workflowKey, registration.roleKey, registration.subjectId,
    registration.commitment, registration.evidenceTypeHash, registration.authorityId, registration.nonce].every(isNonZeroBytes32)) {
    throw new Error('Invalid bytes32 field in signed evidence registration');
  }
  if (!isNonZeroAddress(registration.signer)) {
    throw new Error('Invalid signer in signed evidence registration');
  }
  assertPositiveBigInt(registration.packageId, 'packageId in signed evidence registration');
  assertPositiveBigInt(registration.disclosurePolicyId, 'disclosurePolicyId in signed evidence registration');
  assertUint64(registration.deadline, 'deadline');
  if (typeof registration.uri !== 'string') throw new Error('Invalid uri in signed evidence registration');
  return {
    domain: {
      name: 'AVA Evidence Registry' as const,
      version: '1' as const,
      chainId: domain.chainId,
      verifyingContract: domain.verifyingContract,
    },
    types: SIGNED_EVIDENCE_EIP712_TYPES,
    primaryType: 'SignedEvidenceRegistration' as const,
    message: pickFields<SignedEvidenceRegistration>(registration, EVIDENCE_FIELDS),
  } as const;
}

/** Compute the exact EIP-712 digest matching AVAEvidenceRegistry.signedEvidenceDigest(). */
export function signedEvidenceDigest(domain: OffchainReceiptDomain, registration: SignedEvidenceRegistration): Hex {
  return hashTypedData(signedEvidenceTypedData(domain, registration));
}

/** Serialize a SignedOffchainReceipt (encoding bigint fields as decimal strings). */
export function serializeSignedOffchainReceipt(signed: SignedOffchainReceipt): string {
  const expectedDigest = offchainReceiptHash(signed.domain, signed.receipt);
  if (!isNonEmptyHexBytes(signed.signature) || !isBytes32Hex(signed.digest)) {
    throw new Error('Invalid signature or digest in offchain receipt envelope');
  }
  if (signed.digest.toLowerCase() !== expectedDigest.toLowerCase()) {
    throw new Error('Offchain receipt digest mismatch');
  }
  const clean = pickFields<Omit<OffchainReceipt, 'version'>>(signed.receipt, RECEIPT_FIELDS);
  return JSON.stringify({
    domain: { chainId: signed.domain.chainId, verifyingContract: signed.domain.verifyingContract },
    receipt: {
      version: signed.receipt.version,
      ...clean,
      packageId: clean.packageId.toString(),
      issuedAt: clean.issuedAt.toString(),
      expiresAt: clean.expiresAt.toString(),
    },
    signature: signed.signature,
    digest: expectedDigest,
  });
}

/** Parse a signed receipt, validate its fields and check that its digest matches the receipt data. */
export function parseSignedOffchainReceipt(serialized: string): SignedOffchainReceipt {
  let raw: unknown;
  try { raw = JSON.parse(serialized); } catch { throw new Error('Malformed offchain receipt JSON'); }
  if (!isRecord(raw)) throw new Error('Invalid offchain receipt envelope');
  const { domain: dom, receipt: rec, signature, digest } = raw;
  if (!isRecord(dom) || !isRecord(rec)) {
    throw new Error('Missing domain or receipt in offchain receipt envelope');
  }
  if (!isNonEmptyHexBytes(signature) || !isBytes32Hex(digest)) {
    throw new Error('Invalid signature or digest in offchain receipt envelope');
  }
  const domain: OffchainReceiptDomain = {
    chainId: dom.chainId as number,
    verifyingContract: dom.verifyingContract as Address,
  };
  const receipt: OffchainReceipt = {
    ...pickFields<Omit<OffchainReceipt, 'version'>>(rec, RECEIPT_FIELDS),
    version: rec.version as 'ava.offchain-receipt.v1',
    packageId: parseBigIntField(rec.packageId, 'packageId'),
    issuedAt: parseBigIntField(rec.issuedAt, 'issuedAt'),
    expiresAt: parseBigIntField(rec.expiresAt, 'expiresAt'),
  };
  const expectedDigest = offchainReceiptHash(domain, receipt);
  if (digest.toLowerCase() !== expectedDigest.toLowerCase()) {
    throw new Error('Offchain receipt digest mismatch');
  }
  return { domain, receipt, signature, digest: expectedDigest };
}
