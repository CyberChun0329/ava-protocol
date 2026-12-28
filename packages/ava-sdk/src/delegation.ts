import {
  encodeAbiParameters,
  encodeFunctionData,
  hashTypedData,
  isAddress,
  keccak256,
  parseAbi,
  zeroHash,
  type Address,
  type ContractFunctionArgs,
  type Hex,
} from 'viem';
import type { delegationAbi } from './abi.js';
import { decodeL1Envelope, encodeL1Envelope } from './delegation-envelope.js';
import type { AvaCall } from './index.js';
import {
  OFFCHAIN_RECEIPT_EIP712_TYPES,
  SIGNED_EVIDENCE_EIP712_TYPES,
  offchainReceiptTypedData,
  signedEvidenceTypedData,
  type OffchainReceipt,
  type OffchainReceiptDomain,
  type SignedEvidenceRegistration,
  type SignedOffchainReceipt,
} from './offchain-receipt.js';
import {
  assertNonZeroAddress,
  assertNonZeroBytes32,
  assertPositiveBigInt,
  assertUint64,
  hashStr,
  isBytes32Hex,
  isHexString,
  isNonEmptyHexBytes,
  normalizeEip712Domain,
  randomBytes32,
} from './validation.js';

export const DelegatedL1PreimageKind = {
  None: 0,
  OffchainReceipt: 1,
  SignedEvidenceRegistration: 2,
} as const;
export type DelegatedL1PreimageKindValue =
  typeof DelegatedL1PreimageKind[keyof typeof DelegatedL1PreimageKind];

/** Precomputed 8-byte prefix of keccak256('ava.delegated-l1-signature.v1'). */
export const DELEGATED_L1_SIGNATURE_MAGIC = '0x0c159a3d1040159c' as Hex;

const SCOPE_DECISION_REQUEST = /*#__PURE__*/ hashStr('ava.delegation.scope.decision-request.v1');

/** Exact 4-byte selectors matching AVADelegationRegistry constants. */
export const DELEGATION_SELECTORS = {
  offchainReceipt: '0x2477f284',
  signedEvidence: '0xb6fd642e',
  registerEvidence: '0x0825cab2',
  registerGovernedObject: '0xaded99b7',
  decisionChoose: '0x0d680744',
  createRequest: '0x6c78a1c3',
  createSupportedRequest: '0x021e7229',
} as const;

export const DELEGATED_L1_SIGNATURE_EIP712_TYPES = {
  DelegatedL1Signature: [
    { name: 'principalAccount', type: 'address' },
    { name: 'mandateId', type: 'uint256' },
    { name: 'targetDigest', type: 'bytes32' },
  ],
} as const;

export const DELEGATED_EXECUTION_EIP712_TYPES = {
  DelegatedExecution: [
    { name: 'principalAccount', type: 'address' },
    { name: 'mandateId', type: 'uint256' },
    { name: 'target', type: 'address' },
    { name: 'callHash', type: 'bytes32' },
    { name: 'deadline', type: 'uint64' },
    { name: 'nonce', type: 'bytes32' },
  ],
} as const;

const OFFCHAIN_RECEIPT_PREIMAGE_PARAMS = /*#__PURE__*/ (() => [{
  type: 'tuple',
  components: OFFCHAIN_RECEIPT_EIP712_TYPES.OffchainReceipt,
}] as const)();

const SIGNED_EVIDENCE_PREIMAGE_PARAMS = /*#__PURE__*/ (() => [
  { type: 'tuple', components: SIGNED_EVIDENCE_EIP712_TYPES.SignedEvidenceRegistration.slice(0, 10) },
  { type: 'address' },
  { type: 'uint64' },
  { type: 'bytes32' },
] as const)();

export interface DelegationDomain {
  readonly chainId: number;
  readonly verifyingContract: Address;
}

export type DelegatableActionInput = ContractFunctionArgs<
  typeof delegationAbi,
  'nonpayable',
  'configureDelegatableAction'
>[0];

export type MandateInput = ContractFunctionArgs<
  typeof delegationAbi,
  'nonpayable',
  'grantMandate'
>[0];

export interface SignedDelegatedExecution {
  readonly domain: DelegationDomain;
  readonly principalAccount: Address;
  readonly mandateId: bigint;
  readonly target: Address;
  readonly data: Hex;
  readonly callHash: Hex;
  readonly deadline: bigint;
  readonly nonce: Hex;
  readonly digest: Hex;
  readonly signature: Hex;
}

export interface DecodedDelegatedL1Signature {
  readonly mandateId: bigint;
  readonly verifyingContract: Address;
  readonly kind: DelegatedL1PreimageKindValue;
  readonly encodedPreimage: Hex;
  readonly delegateSignature: Hex;
}

function normalizeDelegationDomain(domain: DelegationDomain) {
  return normalizeEip712Domain(domain, 'AVA Agent Delegation', '1', 'delegation EIP-712');
}

/** Exact scopeHash helper matching AVADelegationRegistry.decisionRequestScopeHash(requestId). */
export function decisionRequestScopeHash(requestId: bigint): Hex {
  assertPositiveBigInt(requestId, 'requestId');
  return keccak256(encodeAbiParameters([{ type: 'bytes32' }, { type: 'uint256' }], [SCOPE_DECISION_REQUEST, requestId]));
}

/** Build the canonical EIP-712 typed-data payload matching AVADelegationRegistry.delegatedL1Digest(). */
export function delegatedL1SignatureTypedData(
  domain: DelegationDomain,
  input: { readonly principalAccount: Address; readonly mandateId: bigint; readonly targetDigest: Hex },
) {
  const normalizedDomain = normalizeDelegationDomain(domain);
  const { principalAccount, mandateId, targetDigest } = input;
  assertNonZeroAddress(principalAccount, 'principalAccount');
  assertPositiveBigInt(mandateId, 'mandateId');
  assertNonZeroBytes32(targetDigest, 'targetDigest');
  return {
    domain: normalizedDomain,
    types: DELEGATED_L1_SIGNATURE_EIP712_TYPES,
    primaryType: 'DelegatedL1Signature' as const,
    message: { principalAccount, mandateId, targetDigest },
  } as const;
}

export function delegatedL1SignatureDigest(
  domain: DelegationDomain,
  input: { readonly principalAccount: Address; readonly mandateId: bigint; readonly targetDigest: Hex },
): Hex {
  return hashTypedData(delegatedL1SignatureTypedData(domain, input));
}

/** Build the canonical EIP-712 typed-data payload matching AVADelegationRegistry.delegatedExecutionDigest(). */
export function delegatedExecutionTypedData(
  domain: DelegationDomain,
  input: {
    readonly principalAccount: Address;
    readonly mandateId: bigint;
    readonly target: Address;
    readonly callHash: Hex;
    readonly deadline: bigint;
    readonly nonce: Hex;
  },
) {
  const normalizedDomain = normalizeDelegationDomain(domain);
  const { principalAccount, mandateId, target, callHash, deadline, nonce } = input;
  assertNonZeroAddress(principalAccount, 'principalAccount');
  assertPositiveBigInt(mandateId, 'mandateId');
  assertNonZeroAddress(target, 'target');
  assertNonZeroBytes32(callHash, 'callHash');
  assertUint64(deadline, 'deadline');
  assertNonZeroBytes32(nonce, 'nonce');
  return {
    domain: normalizedDomain,
    types: DELEGATED_EXECUTION_EIP712_TYPES,
    primaryType: 'DelegatedExecution' as const,
    message: { principalAccount, mandateId, target, callHash, deadline, nonce },
  } as const;
}

export function delegatedExecutionDigest(
  domain: DelegationDomain,
  input: {
    readonly principalAccount: Address;
    readonly mandateId: bigint;
    readonly target: Address;
    readonly callHash: Hex;
    readonly deadline: bigint;
    readonly nonce: Hex;
  },
): Hex {
  return hashTypedData(delegatedExecutionTypedData(domain, input));
}

/** Wrap a delegated agent off-chain receipt signature into the ERC-1271 envelope expected by AVADelegatedAccount.isValidSignature(). */
export function encodeDelegatedL1Signature(input: {
  readonly mandateId: bigint;
  readonly verifyingContract: Address;
  readonly kind: DelegatedL1PreimageKindValue;
  readonly encodedPreimage: Hex;
  readonly delegateSignature: Hex;
}): Hex {
  return encodeL1Envelope(DELEGATED_L1_SIGNATURE_MAGIC, input, 'Invalid delegated L1 preimage kind');
}

/** Decode an AVADelegatedAccount ERC-1271 off-chain receipt signature envelope for auditing or indexing. Returns null if not a valid delegated envelope. */
export function decodeDelegatedL1Signature(signature: Hex): DecodedDelegatedL1Signature | null {
  return decodeL1Envelope(DELEGATED_L1_SIGNATURE_MAGIC, signature);
}

async function signDelegatedL1Payload(
  delegateSigner: { signTypedData: (typedData: ReturnType<typeof delegatedL1SignatureTypedData>) => Promise<Hex> },
  delegationDomain: DelegationDomain,
  verifyingContract: Address,
  principalAccount: Address,
  mandateId: bigint,
  kind: DelegatedL1PreimageKindValue,
  digest: Hex,
  encodedPreimage: Hex,
): Promise<Hex> {
  const typedData = delegatedL1SignatureTypedData(delegationDomain, {
    principalAccount,
    mandateId,
    targetDigest: digest,
  });
  const delegateSignature = await delegateSigner.signTypedData(typedData);
  return encodeDelegatedL1Signature({
    mandateId,
    verifyingContract,
    kind,
    encodedPreimage,
    delegateSignature,
  });
}

async function signDelegatedL1Artifact<T extends { readonly signer: Address }>(
  delegateSigner: { signTypedData: (typedData: ReturnType<typeof delegatedL1SignatureTypedData>) => Promise<Hex> },
  delegationDomain: DelegationDomain,
  targetDomain: OffchainReceiptDomain,
  targetLabel: string,
  mandateId: bigint,
  item: T,
  kind: DelegatedL1PreimageKindValue,
  buildPreimage: (pinnedDomain: OffchainReceiptDomain, pinnedItem: T) => { digest: Hex; encodedPreimage: Hex },
): Promise<{ readonly domain: OffchainReceiptDomain; readonly item: T; readonly digest: Hex; readonly signature: Hex }> {
  const pinnedDomain: OffchainReceiptDomain = {
    chainId: targetDomain.chainId,
    verifyingContract: targetDomain.verifyingContract,
  };
  if (delegationDomain.chainId !== pinnedDomain.chainId) {
    throw new Error(`Delegation domain chainId does not match ${targetLabel} domain chainId`);
  }
  const pinnedItem: T = { ...item };
  const { digest, encodedPreimage } = buildPreimage(pinnedDomain, pinnedItem);
  const signature = await signDelegatedL1Payload(
    delegateSigner,
    delegationDomain,
    pinnedDomain.verifyingContract,
    pinnedItem.signer,
    mandateId,
    kind,
    digest,
    encodedPreimage,
  );
  return { domain: pinnedDomain, item: pinnedItem, digest, signature };
}

/**
 * Sign an off-chain receipt using a delegated AI agent key under an AVADelegatedAccount mandate.
 * The returned SignedOffchainReceipt is directly accepted by verifyOffchainReceiptSignature,
 * off-chain receipt stores, and AVAOffchainAnchorExtension.materializeAnchoredReceipt.
 */
export async function signDelegatedOffchainReceipt(
  delegateSigner: { signTypedData: (typedData: ReturnType<typeof delegatedL1SignatureTypedData>) => Promise<Hex> },
  delegationDomain: DelegationDomain,
  receiptDomain: OffchainReceiptDomain,
  mandateId: bigint,
  receipt: OffchainReceipt,
): Promise<SignedOffchainReceipt> {
  const { domain, item, digest, signature } = await signDelegatedL1Artifact(
    delegateSigner,
    delegationDomain,
    receiptDomain,
    'receipt',
    mandateId,
    receipt,
    DelegatedL1PreimageKind.OffchainReceipt,
    (pinnedDomain, pinnedReceipt) => {
      const receiptTypedData = offchainReceiptTypedData(pinnedDomain, pinnedReceipt);
      return {
        digest: hashTypedData(receiptTypedData),
        encodedPreimage: encodeAbiParameters(OFFCHAIN_RECEIPT_PREIMAGE_PARAMS, [receiptTypedData.message]),
      };
    },
  );
  return { domain, receipt: item, signature, digest };
}

/**
 * Sign an off-chain SignedEvidenceRegistration using a delegated AI agent key under an AVADelegatedAccount mandate.
 * The returned signature is directly accepted by AVAEvidenceRegistry.registerSignedEvidence.
 */
export async function signDelegatedSignedEvidence(
  delegateSigner: { signTypedData: (typedData: ReturnType<typeof delegatedL1SignatureTypedData>) => Promise<Hex> },
  delegationDomain: DelegationDomain,
  evidenceDomain: OffchainReceiptDomain,
  mandateId: bigint,
  registration: SignedEvidenceRegistration,
): Promise<{ readonly digest: Hex; readonly signature: Hex; readonly registration: SignedEvidenceRegistration }> {
  const { item, digest, signature } = await signDelegatedL1Artifact(
    delegateSigner,
    delegationDomain,
    evidenceDomain,
    'evidence',
    mandateId,
    registration,
    DelegatedL1PreimageKind.SignedEvidenceRegistration,
    (pinnedDomain, pinnedRegistration) => {
      const evidenceTypedData = signedEvidenceTypedData(pinnedDomain, pinnedRegistration);
      const msg = evidenceTypedData.message;
      return {
        digest: hashTypedData(evidenceTypedData),
        encodedPreimage: encodeAbiParameters(SIGNED_EVIDENCE_PREIMAGE_PARAMS, [msg, msg.signer, msg.deadline, msg.nonce]),
      };
    },
  );
  return { digest, signature, registration: item };
}

/** Sign an on-chain relayed delegated execution payload with an AI agent key. */
export async function signDelegatedExecution(
  delegateSigner: { signTypedData: (typedData: ReturnType<typeof delegatedExecutionTypedData>) => Promise<Hex> },
  domain: DelegationDomain,
  input: {
    readonly principalAccount: Address;
    readonly mandateId: bigint;
    readonly call: AvaCall;
    readonly deadline: bigint;
    readonly nonce?: Hex;
  },
): Promise<SignedDelegatedExecution> {
  const pinnedDomain: DelegationDomain = { chainId: domain.chainId, verifyingContract: domain.verifyingContract };
  const principalAccount = input.principalAccount;
  const mandateId = input.mandateId;
  const target = input.call.to;
  const data = input.call.data;
  const deadline = input.deadline;
  assertNonPayableCall({ to: target, data, value: input.call.value }, true);
  const nonce = input.nonce ?? randomBytes32();
  const callHash = keccak256(data);
  const typedData = delegatedExecutionTypedData(pinnedDomain, {
    principalAccount,
    mandateId,
    target,
    callHash,
    deadline,
    nonce,
  });
  const digest = hashTypedData(typedData);
  const signature = await delegateSigner.signTypedData(typedData);
  return {
    domain: pinnedDomain,
    principalAccount,
    mandateId,
    target,
    data,
    callHash,
    deadline,
    nonce,
    digest,
    signature,
  };
}

function assertNonPayableCall(call: AvaCall, requireSelector: boolean): void {
  assertNonZeroAddress(call.to, 'target');
  if (!isHexString(call.data) || (requireSelector && call.data.length < 10)) {
    throw new Error(requireSelector
      ? 'Delegated call data must include a 4-byte selector'
      : 'Invalid call data hex');
  }
  if (call.value !== undefined && call.value !== 0n) {
    throw new Error('Delegated account calls are non-payable and cannot carry ETH value');
  }
}

function assertValidMandateInput(input: MandateInput): void {
  assertNonZeroBytes32(input.appId, 'appId');
  assertNonZeroBytes32(input.workflowKey, 'workflowKey');
  assertNonZeroBytes32(input.roleKey, 'roleKey');
  assertNonZeroBytes32(input.actionKey, 'actionKey');
  assertNonZeroBytes32(input.principalSubjectId, 'principalSubjectId');
  assertNonZeroAddress(input.delegate, 'delegate');
  assertNonZeroAddress(input.target, 'target');
  if (!isHexString(input.selector) || input.selector.length !== 10 || input.selector === '0x00000000') {
    throw new Error('Invalid selector');
  }
  if (!isBytes32Hex(input.scopeHash) || !isBytes32Hex(input.exactCallHash)) {
    throw new Error('Invalid bytes32 scopeHash or exactCallHash');
  }
  if (!isAddress(input.policyModule)) throw new Error('Invalid policyModule address');
  assertUint64(input.validAfter, 'validAfter');
  assertUint64(input.validUntil, 'validUntil');
  if (input.validUntil <= input.validAfter) throw new Error('Mandate validUntil must exceed validAfter');
  if (!Number.isSafeInteger(input.maxUses) || input.maxUses < 0 || input.maxUses > 0xffffffff) {
    throw new Error('Invalid maxUses');
  }
  if (typeof input.allowOffchainReceipts !== 'boolean') {
    throw new Error('Invalid allowOffchainReceipts');
  }
  if (input.allowOffchainReceipts) {
    if (input.maxUses !== 0 || input.exactCallHash !== zeroHash) {
      throw new Error('Off-chain receipt mandates require maxUses=0 and zero exactCallHash');
    }
  } else if (input.maxUses === 0) {
    throw new Error('On-chain execution mandates require positive maxUses');
  }
}

const delegationCallsAbi = /*#__PURE__*/ parseAbi([
  'struct MandateInput { bytes32 appId; bytes32 workflowKey; bytes32 roleKey; bytes32 actionKey; bytes32 principalSubjectId; address delegate; address target; bytes4 selector; bytes32 scopeHash; bytes32 exactCallHash; address policyModule; uint64 validAfter; uint64 validUntil; uint32 maxUses; bool allowOffchainReceipts; }',
  'function execute(address, bytes) returns (bytes)',
  'function grantMandate(MandateInput) returns (uint)',
  'function revokeMandate(uint, bytes32)',
  'function bumpPrincipalEpoch() returns (uint64)',
  'function renounceMandate(uint, bytes32)',
  'function executeDelegated(uint, address, bytes) returns (bytes)',
  'function executeDelegatedWithSignature(uint, address, bytes, uint64, bytes32, bytes) returns (bytes)',
]);

const encodeDelegationCall = (to: Address, functionName: string, args: readonly unknown[]): AvaCall => ({
  to,
  data: encodeFunctionData({ abi: delegationCallsAbi, functionName: functionName as never, args: args as never }),
});

export function buildDelegatedAccountExecuteCall(principalAccount: Address, call: AvaCall): AvaCall {
  assertNonZeroAddress(principalAccount, 'principalAccount');
  assertNonPayableCall(call, false);
  return encodeDelegationCall(principalAccount, 'execute', [call.to, call.data]);
}

export function buildGrantMandateCall(principalAccount: Address, input: MandateInput): AvaCall {
  assertNonZeroAddress(principalAccount, 'principalAccount');
  assertValidMandateInput(input);
  return encodeDelegationCall(principalAccount, 'grantMandate', [input]);
}

export function buildRevokeMandateCall(principalAccount: Address, mandateId: bigint, reasonHash: Hex): AvaCall {
  assertNonZeroAddress(principalAccount, 'principalAccount');
  assertPositiveBigInt(mandateId, 'mandateId');
  assertNonZeroBytes32(reasonHash, 'reasonHash');
  return encodeDelegationCall(principalAccount, 'revokeMandate', [mandateId, reasonHash]);
}

export function buildBumpPrincipalEpochCall(principalAccount: Address): AvaCall {
  assertNonZeroAddress(principalAccount, 'principalAccount');
  return encodeDelegationCall(principalAccount, 'bumpPrincipalEpoch', []);
}

export function buildRenounceMandateCall(delegationRegistry: Address, mandateId: bigint, reasonHash: Hex): AvaCall {
  assertNonZeroAddress(delegationRegistry, 'delegationRegistry');
  assertPositiveBigInt(mandateId, 'mandateId');
  assertNonZeroBytes32(reasonHash, 'reasonHash');
  return encodeDelegationCall(delegationRegistry, 'renounceMandate', [mandateId, reasonHash]);
}

export function buildDelegatedExecutionCall(principalAccount: Address, mandateId: bigint, call: AvaCall): AvaCall {
  assertNonZeroAddress(principalAccount, 'principalAccount');
  assertPositiveBigInt(mandateId, 'mandateId');
  assertNonPayableCall(call, true);
  return encodeDelegationCall(principalAccount, 'executeDelegated', [mandateId, call.to, call.data]);
}

export function buildRelayedDelegatedExecutionCall(signed: SignedDelegatedExecution): AvaCall {
  assertNonZeroAddress(signed.principalAccount, 'principalAccount');
  assertPositiveBigInt(signed.mandateId, 'mandateId');
  assertNonPayableCall({ to: signed.target, data: signed.data }, true);
  assertUint64(signed.deadline, 'deadline');
  assertNonZeroBytes32(signed.nonce, 'nonce');
  if (!isNonEmptyHexBytes(signed.signature)) {
    throw new Error('Invalid delegated execution signature');
  }
  if (!isBytes32Hex(signed.callHash) || keccak256(signed.data) !== signed.callHash.toLowerCase()) {
    throw new Error('Delegated execution callHash mismatch');
  }
  return encodeDelegationCall(signed.principalAccount, 'executeDelegatedWithSignature', [
    signed.mandateId, signed.target, signed.data, signed.deadline, signed.nonce, signed.signature,
  ]);
}
