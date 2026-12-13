import {
  hashTypedData,
  keccak256,
  stringToHex,
  type Address,
  type Hex,
} from 'viem';
import { decodeL1Envelope, encodeL1Envelope } from './delegation-envelope.js';
import {
  assertNonZeroAddress,
  assertNonZeroBytes32,
  assertPositiveBigInt,
  assertUint64,
  normalizeEip712Domain,
} from './validation.js';

/** Exact EIP-712 domain name matching AVAHierarchicalDelegation.eip712Domain(). */
export const HIERARCHICAL_DELEGATION_EIP712_NAME = 'AVA Hierarchical Delegation' as const;

/** Exact EIP-712 domain version matching AVAHierarchicalDelegation.eip712Domain(). */
export const HIERARCHICAL_DELEGATION_EIP712_VERSION = '1' as const;

/** Hard depth cap matching AVAHierarchicalDelegation.MAX_DELEGATION_DEPTH (depths 0..4). */
export const MAX_HIERARCHICAL_DELEGATION_DEPTH = 4 as const;

/** Exact 8-byte L1 ERC-1271 envelope prefix matching AVAHierarchicalDelegation.DELEGATED_SIG_MAGIC. */
export const HIERARCHICAL_DELEGATED_L1_SIGNATURE_MAGIC: Hex = /*#__PURE__*/ keccak256(
  /*#__PURE__*/ stringToHex('ava.hierarchical-delegated-l1-signature.v1'),
).slice(0, 18) as Hex;

/** Exact enum values matching AVAHierarchicalDelegation.L1PreimageKind. */
export const HierarchicalL1PreimageKind = {
  None: 0,
  OffchainReceipt: 1,
  SignedEvidenceRegistration: 2,
} as const;
export type HierarchicalL1PreimageKindValue =
  typeof HierarchicalL1PreimageKind[keyof typeof HierarchicalL1PreimageKind];

const HIERARCHICAL_COMMON_FIELDS = [
  { name: 'rootPrincipalAccount', type: 'address' },
  { name: 'mandateId', type: 'uint256' },
  { name: 'depth', type: 'uint8' },
] as const;

export const HIERARCHICAL_L1_SIGNATURE_EIP712_TYPES = {
  HierarchicalL1Signature: [
    ...HIERARCHICAL_COMMON_FIELDS,
    { name: 'targetDigest', type: 'bytes32' },
  ],
} as const;

export const HIERARCHICAL_EXECUTION_EIP712_TYPES = {
  HierarchicalExecution: [
    ...HIERARCHICAL_COMMON_FIELDS,
    { name: 'target', type: 'address' },
    { name: 'callHash', type: 'bytes32' },
    { name: 'deadline', type: 'uint64' },
    { name: 'nonce', type: 'bytes32' },
  ],
} as const;

export interface HierarchicalDelegationDomain {
  readonly name: typeof HIERARCHICAL_DELEGATION_EIP712_NAME;
  readonly version: typeof HIERARCHICAL_DELEGATION_EIP712_VERSION;
  readonly chainId: number;
  readonly verifyingContract: Address;
}

export interface HierarchicalDelegationDomainInput {
  readonly name?: typeof HIERARCHICAL_DELEGATION_EIP712_NAME;
  readonly version?: typeof HIERARCHICAL_DELEGATION_EIP712_VERSION;
  readonly chainId: number;
  readonly verifyingContract: Address;
}

export interface HierarchicalL1SignaturePayload {
  readonly rootPrincipalAccount: Address;
  readonly mandateId: bigint;
  readonly depth: number;
  readonly targetDigest: Hex;
}

export interface HierarchicalExecutionPayload {
  readonly rootPrincipalAccount: Address;
  readonly mandateId: bigint;
  readonly depth: number;
  readonly target: Address;
  readonly callHash: Hex;
  readonly deadline: bigint;
  readonly nonce: Hex;
}

export interface HierarchicalL1SignatureEnvelopeInput {
  readonly mandateId: bigint;
  readonly verifyingContract: Address;
  readonly kind: HierarchicalL1PreimageKindValue;
  readonly encodedPreimage: Hex;
  readonly delegateSignature: Hex;
}

export interface DecodedHierarchicalL1SignatureEnvelope {
  readonly mandateId: bigint;
  readonly verifyingContract: Address;
  readonly kind: HierarchicalL1PreimageKindValue;
  readonly encodedPreimage: Hex;
  readonly delegateSignature: Hex;
}

function assertHierarchicalDepth(depth: number): void {
  if (!Number.isSafeInteger(depth) || depth < 0 || depth > MAX_HIERARCHICAL_DELEGATION_DEPTH) {
    throw new Error(`Invalid hierarchical delegation depth: expected integer in 0..${MAX_HIERARCHICAL_DELEGATION_DEPTH}`);
  }
}

/** Build a validated EIP-712 domain matching AVAHierarchicalDelegation.domainSeparator(). */
export function hierarchicalDelegationDomain(
  chainId: number,
  verifyingContract: Address,
): HierarchicalDelegationDomain {
  return normalizeEip712Domain(
    { chainId, verifyingContract },
    HIERARCHICAL_DELEGATION_EIP712_NAME,
    HIERARCHICAL_DELEGATION_EIP712_VERSION,
    'hierarchical delegation',
  );
}

function normalizeHierarchicalDomain(domain: HierarchicalDelegationDomainInput): HierarchicalDelegationDomain {
  return normalizeEip712Domain(
    domain,
    HIERARCHICAL_DELEGATION_EIP712_NAME,
    HIERARCHICAL_DELEGATION_EIP712_VERSION,
    'hierarchical delegation EIP-712',
  );
}

function validateHierarchicalBase(
  domain: HierarchicalDelegationDomainInput,
  rootPrincipalAccount: Address,
  mandateId: bigint,
  depth: number,
): HierarchicalDelegationDomain {
  const normalizedDomain = normalizeHierarchicalDomain(domain);
  assertNonZeroAddress(rootPrincipalAccount, 'rootPrincipalAccount');
  assertPositiveBigInt(mandateId, 'mandateId');
  assertHierarchicalDepth(depth);
  return normalizedDomain;
}

/** Build the canonical EIP-712 typed-data payload matching AVAHierarchicalDelegation.hierarchicalL1Digest(). */
export function hierarchicalL1SignatureTypedData(
  domain: HierarchicalDelegationDomainInput,
  payload: HierarchicalL1SignaturePayload,
) {
  const { rootPrincipalAccount, mandateId, depth, targetDigest } = payload;
  const normalizedDomain = validateHierarchicalBase(domain, rootPrincipalAccount, mandateId, depth);
  assertNonZeroBytes32(targetDigest, 'targetDigest');
  return {
    domain: normalizedDomain,
    types: HIERARCHICAL_L1_SIGNATURE_EIP712_TYPES,
    primaryType: 'HierarchicalL1Signature' as const,
    message: { rootPrincipalAccount, mandateId, depth, targetDigest },
  } as const;
}

/** Compute the exact EIP-712 digest matching AVAHierarchicalDelegation.hierarchicalL1Digest(). */
export function hierarchicalL1SignatureDigest(
  domain: HierarchicalDelegationDomainInput,
  payload: HierarchicalL1SignaturePayload,
): Hex {
  return hashTypedData(hierarchicalL1SignatureTypedData(domain, payload));
}

/** Sign an L1 HierarchicalL1Signature typed-data payload using any viem-compatible account or wallet client. */
export async function signHierarchicalL1Signature(
  wallet: { signTypedData: (typedData: ReturnType<typeof hierarchicalL1SignatureTypedData>) => Promise<Hex> },
  domain: HierarchicalDelegationDomainInput,
  payload: HierarchicalL1SignaturePayload,
): Promise<Hex> {
  const typedData = hierarchicalL1SignatureTypedData(domain, payload);
  return wallet.signTypedData(typedData);
}

/**
 * Wrap a hierarchical delegate L1 signature into the exact ERC-1271 envelope expected by
 * AVAHierarchicalDelegatedAccount.isValidSignature() -> AVAHierarchicalDelegation.isValidHierarchicalL1Signature().
 */
export function encodeHierarchicalL1SignatureEnvelope(input: HierarchicalL1SignatureEnvelopeInput): Hex {
  return encodeL1Envelope(HIERARCHICAL_DELEGATED_L1_SIGNATURE_MAGIC, input, 'Invalid hierarchical L1 preimage kind');
}

/**
 * Decode an AVAHierarchicalDelegatedAccount ERC-1271 L1 signature envelope.
 * Returns null for non-matching magic (including v1 envelopes), EOA signatures, or malformed payloads.
 */
export function decodeHierarchicalL1SignatureEnvelope(
  signature: Hex,
): DecodedHierarchicalL1SignatureEnvelope | null {
  return decodeL1Envelope(HIERARCHICAL_DELEGATED_L1_SIGNATURE_MAGIC, signature);
}

/** Build the canonical EIP-712 typed-data payload matching AVAHierarchicalDelegation.hierarchicalExecutionDigest(). */
export function hierarchicalExecutionTypedData(
  domain: HierarchicalDelegationDomainInput,
  payload: HierarchicalExecutionPayload,
) {
  const { rootPrincipalAccount, mandateId, depth, target, callHash, deadline, nonce } = payload;
  const normalizedDomain = validateHierarchicalBase(domain, rootPrincipalAccount, mandateId, depth);
  assertNonZeroAddress(target, 'target');
  assertNonZeroBytes32(callHash, 'callHash');
  assertUint64(deadline, 'deadline');
  assertNonZeroBytes32(nonce, 'nonce');
  return {
    domain: normalizedDomain,
    types: HIERARCHICAL_EXECUTION_EIP712_TYPES,
    primaryType: 'HierarchicalExecution' as const,
    message: { rootPrincipalAccount, mandateId, depth, target, callHash, deadline, nonce },
  } as const;
}

/** Compute the exact EIP-712 digest matching AVAHierarchicalDelegation.hierarchicalExecutionDigest(). */
export function hierarchicalExecutionDigest(
  domain: HierarchicalDelegationDomainInput,
  payload: HierarchicalExecutionPayload,
): Hex {
  return hashTypedData(hierarchicalExecutionTypedData(domain, payload));
}

/** Sign an L2 HierarchicalExecution typed-data payload using any viem-compatible account or wallet client. */
export async function signHierarchicalExecution(
  wallet: { signTypedData: (typedData: ReturnType<typeof hierarchicalExecutionTypedData>) => Promise<Hex> },
  domain: HierarchicalDelegationDomainInput,
  payload: HierarchicalExecutionPayload,
): Promise<Hex> {
  const typedData = hierarchicalExecutionTypedData(domain, payload);
  return wallet.signTypedData(typedData);
}
