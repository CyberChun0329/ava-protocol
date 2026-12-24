import { keccak256, parseTransaction, recoverAddress, serializeTransaction,
  type Address, type Hex, type TransactionSerializable } from 'viem';
import type { AvaCall } from './index.js';
import { AvaSigningError } from './signing-errors.js';
import { isIntInRange, SECP256K1_HALF_N } from './validation.js';

/** Transaction types supported by simulation and signed-intent verification. */
export function isSupportedTransactionType(type: string | undefined): boolean {
  return type === 'legacy' || type === 'eip2930' || type === 'eip1559';
}

export function matchesCall(call: { to?: Address | null; data?: Hex; value?: bigint }, expected: AvaCall): boolean {
  return call.to?.toLowerCase() === expected.to.toLowerCase()
    && (call.data ?? '0x').toLowerCase() === expected.data.toLowerCase()
    && (call.value ?? 0n) === (expected.value ?? 0n);
}

/** Check the signed encoding and recovered sender, and compare the unsigned payload when supplied. */
export async function verifyCanonicalSignedPayload(
  serialized: Hex,
  expected: { chainId: number; account: Address; call: AvaCall; unsignedPayload?: Hex },
): Promise<{ transaction: ReturnType<typeof parseTransaction>; from: Address }> {
  const transaction = parseTransaction(serialized);
  if (!isSupportedTransactionType(transaction.type) || !transaction.r || !transaction.s) {
    throw new Error('unsupported or unsigned transaction');
  }
  if (transaction.s.length > 66 || BigInt(transaction.s) > SECP256K1_HALF_N) {
    throw new Error('noncanonical signature');
  }
  const signature = { r: transaction.r, s: transaction.s, v: transaction.v!, yParity: transaction.yParity! };
  if (serializeTransaction(transaction, signature).toLowerCase() !== serialized.toLowerCase()) {
    throw new Error('noncanonical serialization');
  }
  const { r: _r, s: _s, v: _v, yParity: _parity, ...unsigned } = transaction;
  const unsignedPayload = serializeTransaction(unsigned as TransactionSerializable);
  if (expected.unsignedPayload !== undefined && unsignedPayload.toLowerCase() !== expected.unsignedPayload.toLowerCase()) {
    throw new Error('unsigned payload mismatch');
  }
  if (!isIntInRange(expected.chainId, 1) || transaction.chainId !== expected.chainId || !matchesCall(transaction, expected.call)) {
    throw new Error('intent mismatch');
  }
  const from = await recoverAddress({ hash: keccak256(unsignedPayload), signature });
  if (from.toLowerCase() !== expected.account.toLowerCase()) {
    throw new Error('intent mismatch');
  }
  return { transaction, from };
}

/** Verify signed bytes against an expected intent without signing or submitting them. */
export async function verifySignedIntent(serialized: Hex, expected: { chainId: number; account: Address; call: AvaCall }):
  Promise<{ hash: Hex; from: Address; to: Address; nonce: number }> {
  try {
    const expectedChainId = expected.chainId;
    const expectedAccount = expected.account;
    const expectedCall = {
      to: expected.call.to,
      data: expected.call.data,
      value: expected.call.value ?? 0n,
    };
    const { transaction, from } = await verifyCanonicalSignedPayload(serialized, {
      chainId: expectedChainId,
      account: expectedAccount,
      call: expectedCall,
    });
    if (!Number.isSafeInteger(transaction.nonce) || transaction.nonce! < 0) {
      throw new Error();
    }

    // Reject changes to the expected chain, account or call while recovering the signer.
    if (expected.chainId !== expectedChainId
      || expected.account.toLowerCase() !== expectedAccount.toLowerCase()
      || typeof expected.call.data !== 'string'
      || !matchesCall(expected.call, expectedCall)) {
      throw new Error();
    }
    return { hash: keccak256(serialized), from, to: transaction.to!, nonce: transaction.nonce! };
  } catch {
    throw new AvaSigningError('signing', 'intent_mismatch');
  }
}
