import assert from 'node:assert/strict';
import test from 'node:test';
import { keccak256, toHex, type Hex } from 'viem';
import { hashReceiptLeaf, hashReceiptNode, verifyReceiptMerkleProof } from '../src/merkle-batch.ts';

test('verifyReceiptMerkleProof caches proof.length once and ignores getter-mutated length', () => {
  const digest = keccak256(toHex('leaf:length-cache'));
  const sibling = keccak256(toHex('sibling:length-cache'));
  const root = hashReceiptNode(hashReceiptLeaf(digest), sibling);

  let lengthReads = 0;
  const proxyProof = new Proxy<Hex[]>([sibling], {
    get(target, prop, receiver) {
      if (prop === 'length') {
        lengthReads += 1;
        return lengthReads === 1 ? 1 : 1000;
      }
      return Reflect.get(target, prop, receiver);
    },
  });

  assert.equal(verifyReceiptMerkleProof(digest, proxyProof, root), true);
  assert.equal(lengthReads, 1, 'proof.length must be read only once');

  // A getter on proof[0] mutating proof.length must not extend the loop beyond the validated length.
  const mutatingProof: Hex[] = [sibling];
  let mutatedReads = 0;
  Object.defineProperty(mutatingProof, 0, {
    enumerable: true,
    get() {
      mutatedReads += 1;
      mutatingProof.length = 2;
      mutatingProof[1] = sibling;
      return sibling;
    },
  });
  assert.equal(verifyReceiptMerkleProof(digest, mutatingProof, root), true);
  assert.equal(mutatedReads, 1);
});

test('verifyReceiptMerkleProof rejects non-safe-integer, negative, and oversized proof lengths', () => {
  const digest = keccak256(toHex('leaf:bad-length'));
  const root = hashReceiptLeaf(digest);
  for (const badLen of [Number.NaN, -1, 1.5, Number.POSITIVE_INFINITY, 65]) {
    const badProof = new Proxy<Hex[]>([], {
      get(target, prop, receiver) {
        if (prop === 'length') return badLen;
        return Reflect.get(target, prop, receiver);
      },
    });
    assert.equal(verifyReceiptMerkleProof(digest, badProof, root), false, `length=${String(badLen)}`);
  }
});
