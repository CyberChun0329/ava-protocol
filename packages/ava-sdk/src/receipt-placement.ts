import type { Hex, PublicClient, Transaction, TransactionReceipt } from 'viem';
import { isBytes32Hex } from './validation.js';

export const isBlockHash = isBytes32Hex;

/** Check that the transaction and receipt agree on identity, sender, recipient and block position. */
export function receiptMatchesTransaction(transaction: Transaction, receipt: TransactionReceipt, hash: Hex): boolean {
  if (
    typeof receipt?.transactionHash !== 'string'
    || typeof receipt.from !== 'string'
    || typeof receipt.blockHash !== 'string'
    || typeof transaction?.from !== 'string'
  ) {
    return false;
  }
  const receiptTo = receipt.to ?? null;
  const txTo = transaction.to ?? null;
  if ((receiptTo !== null && typeof receiptTo !== 'string') || (txTo !== null && typeof txTo !== 'string')) {
    return false;
  }
  return receipt.transactionHash.toLowerCase() === hash.toLowerCase()
    && receipt.from.toLowerCase() === transaction.from.toLowerCase()
    && (receiptTo === null ? txTo === null : txTo !== null && receiptTo.toLowerCase() === txTo.toLowerCase())
    && receipt.blockNumber === transaction.blockNumber
    && typeof transaction.blockHash === 'string'
    && receipt.blockHash.toLowerCase() === transaction.blockHash.toLowerCase()
    && receipt.transactionIndex === transaction.transactionIndex;
}

type PlacementBlock = {
  readonly hash?: Hex | null;
  readonly number?: bigint | null;
  readonly transactions?: readonly unknown[];
};

/** Check a receipt against a block fetched by height with transaction hashes. The caller verifies the chain and depth. */
export function classifyReceiptPlacement(block: PlacementBlock | null | undefined, receipt: TransactionReceipt) {
  if (!block || !isBlockHash(block.hash)) return 'block_hash_unavailable';
  if (typeof block.number !== 'bigint' || block.number < 0n || block.number !== receipt.blockNumber) return 'block_height_mismatch';
  if (!isBlockHash(receipt.blockHash)) return 'block_hash_unavailable';
  if (block.hash.toLowerCase() !== receipt.blockHash.toLowerCase()) return 'orphaned';
  if (!Number.isSafeInteger(receipt.transactionIndex) || receipt.transactionIndex < 0) return 'transaction_not_in_block';
  const included = block.transactions?.[receipt.transactionIndex];
  return isBlockHash(included) && isBlockHash(receipt.transactionHash) && included.toLowerCase() === receipt.transactionHash.toLowerCase()
    ? 'canonical' : 'transaction_not_in_block';
}

/** Read the canonical block at the receipt height and verify the receipt position. */
export async function readReceiptPlacement(client: PublicClient, receipt: TransactionReceipt) {
  const block = await client.getBlock({ blockNumber: receipt.blockNumber });
  return classifyReceiptPlacement(block, receipt);
}
