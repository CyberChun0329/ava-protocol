import { concatHex, decodeAbiParameters, encodeAbiParameters, type Address, type Hex } from 'viem';
import {
  assertNonZeroAddress,
  assertPositiveBigInt,
  isHexString,
  isNonEmptyHexBytes,
} from './validation.js';

export const L1_ENVELOPE_PARAMS = [
  { type: 'uint256' },
  { type: 'address' },
  { type: 'uint8' },
  { type: 'bytes' },
  { type: 'bytes' },
] as const;

export interface L1SignatureEnvelopeInput {
  readonly mandateId: bigint;
  readonly verifyingContract: Address;
  readonly kind: number;
  readonly encodedPreimage: Hex;
  readonly delegateSignature: Hex;
}

export function encodeL1Envelope(
  magic: Hex,
  input: L1SignatureEnvelopeInput,
  invalidKindMessage: string,
): Hex {
  const { mandateId, verifyingContract, kind, encodedPreimage, delegateSignature } = input;
  assertPositiveBigInt(mandateId, 'mandateId');
  assertNonZeroAddress(verifyingContract, 'verifyingContract');
  if (kind !== 1 && kind !== 2) {
    throw new Error(invalidKindMessage);
  }
  if (!isNonEmptyHexBytes(encodedPreimage)) {
    throw new Error('Invalid encodedPreimage');
  }
  if (!isNonEmptyHexBytes(delegateSignature)) {
    throw new Error('Invalid delegateSignature');
  }
  return concatHex([
    magic,
    encodeAbiParameters(L1_ENVELOPE_PARAMS, [mandateId, verifyingContract, kind, encodedPreimage, delegateSignature]),
  ]);
}

export interface DecodedL1Envelope {
  readonly mandateId: bigint;
  readonly verifyingContract: Address;
  readonly kind: 1 | 2;
  readonly encodedPreimage: Hex;
  readonly delegateSignature: Hex;
}

export function decodeL1Envelope(
  magic: Hex,
  signature: Hex,
): DecodedL1Envelope | null {
  if (typeof signature !== 'string' || signature.length <= 132 || signature.slice(0, 18).toLowerCase() !== magic || !isHexString(signature)) {
    return null;
  }
  const payload = `0x${signature.slice(18)}` as Hex;
  let decoded: readonly [bigint, Address, number, Hex, Hex];
  try {
    decoded = decodeAbiParameters(L1_ENVELOPE_PARAMS, payload);
  } catch {
    return null;
  }
  const [mandateId, verifyingContract, kindRaw, encodedPreimage, delegateSignature] = decoded;
  if (kindRaw !== 1 && kindRaw !== 2) return null;
  if (mandateId < 1n || !isNonEmptyHexBytes(encodedPreimage) || !isNonEmptyHexBytes(delegateSignature)) return null;
  try { assertNonZeroAddress(verifyingContract, ''); } catch { return null; }
  return { mandateId, verifyingContract, kind: kindRaw, encodedPreimage, delegateSignature };
}
