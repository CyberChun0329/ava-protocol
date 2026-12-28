import { keccak256, type Hex } from 'viem';
import { isBytes32Hex } from './validation.js';

function normalizeBytes32(value: Hex, label: string): Hex {
  if (!isBytes32Hex(value)) throw new Error(`Invalid bytes32 ${label}`);
  return value.toLowerCase() as Hex;
}

function hashLeafNormalized(digest: Hex): Hex {
  return keccak256(`0x01${digest.slice(2)}` as Hex);
}

function hashNodeNormalized(a: Hex, b: Hex): Hex {
  return keccak256((a <= b ? `0x02${a.slice(2)}${b.slice(2)}` : `0x02${b.slice(2)}${a.slice(2)}`) as Hex);
}

/** Domain-separated Merkle leaf hash matching AVAOffchainAnchorExtension.sol (0x01 || digest). */
export function hashReceiptLeaf(receiptDigest: Hex): Hex {
  return hashLeafNormalized(normalizeBytes32(receiptDigest, 'receiptDigest'));
}

/** Domain-separated sorted-pair Merkle node hash matching AVAOffchainAnchorExtension.sol (0x02 || min || max). */
export function hashReceiptNode(left: Hex, right: Hex): Hex {
  return hashNodeNormalized(normalizeBytes32(left, 'left node'), normalizeBytes32(right, 'right node'));
}

export interface ReceiptMerkleBatch {
  readonly root: Hex;
  readonly digests: readonly Hex[];
  readonly leaves: readonly Hex[];
  getProof(index: number): Hex[];
}

/** Build a deterministic domain-separated sorted Merkle tree over non-empty bytes32 receipt digests. */
export function buildReceiptMerkleBatch(receiptDigests: readonly Hex[]): ReceiptMerkleBatch {
  if (!Array.isArray(receiptDigests) || receiptDigests.length === 0) {
    throw new Error('At least one receipt digest is required to build a Merkle batch');
  }
  const digests = new Array<Hex>(receiptDigests.length);
  const leaves = new Array<Hex>(receiptDigests.length);
  for (let i = 0; i < receiptDigests.length; i += 1) {
    if (!Object.hasOwn(receiptDigests, i)) {
      throw new Error(`Invalid bytes32 receiptDigests[${i}]`);
    }
    const digest = normalizeBytes32(receiptDigests[i]!, `receiptDigests[${i}]`);
    digests[i] = digest;
    leaves[i] = hashLeafNormalized(digest);
  }
  const levels: Hex[][] = [leaves];

  while (levels[levels.length - 1]!.length > 1) {
    const current = levels[levels.length - 1]!;
    const next = new Array<Hex>((current.length + 1) >>> 1);
    for (let i = 0, j = 0; i < current.length; i += 2, j += 1) {
      next[j] = i + 1 < current.length ? hashNodeNormalized(current[i]!, current[i + 1]!) : current[i]!;
    }
    levels.push(next);
  }

  const root = levels[levels.length - 1]![0]!;

  function getProof(index: number): Hex[] {
    if (!Number.isSafeInteger(index) || index < 0 || index >= leaves.length) {
      throw new RangeError('Merkle leaf index out of bounds');
    }
    const proof: Hex[] = [];
    let cursor = index;
    for (let level = 0; level < levels.length - 1; level += 1) {
      const nodes = levels[level]!;
      const siblingIndex = cursor % 2 === 0 ? cursor + 1 : cursor - 1;
      if (siblingIndex < nodes.length) proof.push(nodes[siblingIndex]!);
      cursor = Math.floor(cursor / 2);
    }
    return proof;
  }

  Object.freeze(digests);
  Object.freeze(leaves);
  return { root, digests, leaves, getProof };
}

const MAX_RECEIPT_MERKLE_PROOF_LENGTH = 64;

/** Verify a sorted domain-separated Merkle inclusion proof for a receipt digest against a batch root. */
export function verifyReceiptMerkleProof(receiptDigest: Hex, proof: readonly Hex[], root: Hex): boolean {
  if (!isBytes32Hex(receiptDigest) || !isBytes32Hex(root) || !Array.isArray(proof)) {
    return false;
  }
  const len = proof.length;
  if (!Number.isSafeInteger(len) || len < 0 || len > MAX_RECEIPT_MERKLE_PROOF_LENGTH) return false;
  let computed = hashLeafNormalized(receiptDigest.toLowerCase() as Hex);
  for (let i = 0; i < len; i += 1) {
    if (!Object.hasOwn(proof, i)) return false;
    const sibling = proof[i];
    if (!isBytes32Hex(sibling)) return false;
    computed = hashNodeNormalized(computed, sibling.toLowerCase() as Hex);
  }
  return computed === (root.toLowerCase() as Hex);
}
