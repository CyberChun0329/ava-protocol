import { AvaServiceError } from './service-client.js';
import { BaseError, isAddress, TransactionNotFoundError, TransactionReceiptNotFoundError,
  type Address, type Hex, type PublicClient } from 'viem';
import { AvaReceiptError } from './receipts.js';
import { classifyReceiptPlacement, isBlockHash, readReceiptPlacement, receiptMatchesTransaction } from './receipt-placement.js';

const KNOWN_REJECTION_CODES: Readonly<Record<number, readonly string[]>> = {
  400: ['invalid_request', 'invalid_transaction'],
  409: ['transaction_conflict'],
  401: ['bearer_token_required'],
  403: ['local_host_required', 'relay_disabled_read_only'],
  429: ['work_queue_full'],
};

/** A rejection applies to this relay attempt. The transaction may have been broadcast elsewhere. */
export function submissionFailure(error: unknown):
  { status: 'relay-rejected'; code: string } | { status: 'submission-uncertain'; code: 'relay_unavailable' } | undefined {
  if (!(error instanceof AvaServiceError)) return undefined;
  if (error.kind === 'http' && error.status !== undefined && KNOWN_REJECTION_CODES[error.status]?.includes(error.code)) {
    return { status: 'relay-rejected', code: error.code };
  }
  return { status: 'submission-uncertain', code: 'relay_unavailable' };
}

const isValidHead = (head: { hash?: unknown; number?: unknown; timestamp?: unknown } | null | undefined): head is { hash: Hex; number: bigint; timestamp: bigint } =>
  isBlockHash(head?.hash) && typeof head.number === 'bigint' && head.number >= 0n && typeof head.timestamp === 'bigint';

/** Check the candidate’s canonical inclusion against the original sender and nonce supplied by the caller. */
export async function verifyNonceReplacement(client: PublicClient,
  input: { chainId: number; account: Address; nonce: number; originalHash: Hex; replacementHash: Hex }):
  Promise<{ transactionHash: Hex; from: Address; nonce: number; blockNumber: bigint; blockHash: Hex; status: 'success' | 'reverted' }> {
  if (!input || typeof input !== 'object') throw new AvaReceiptError('invalid_request');
  const request = {
    chainId: input.chainId,
    account: input.account,
    nonce: input.nonce,
    originalHash: input.originalHash,
    replacementHash: input.replacementHash,
  };
  if (!Number.isSafeInteger(request.chainId) || request.chainId < 1 || !isAddress(request.account)) {
    throw new AvaReceiptError('invalid_request');
  }
  if (!Number.isSafeInteger(request.nonce) || request.nonce < 0
      || !isBlockHash(request.originalHash) || !isBlockHash(request.replacementHash)
      || request.originalHash.toLowerCase() === request.replacementHash.toLowerCase()) {
    throw new AvaReceiptError('invalid_request');
  }
  try {
    const [chainIdRes, headRes, receiptRes, transactionRes] = await Promise.allSettled([
      Promise.resolve().then(() => client.getChainId()),
      Promise.resolve().then(() => client.getBlock({ blockTag: 'latest' })),
      Promise.resolve().then(() => client.getTransactionReceipt({ hash: request.replacementHash })),
      Promise.resolve().then(() => client.getTransaction({ hash: request.replacementHash })),
    ]);
    if (chainIdRes.status === 'rejected') throw chainIdRes.reason;
    if (chainIdRes.value !== request.chainId) throw new AvaReceiptError('chain_mismatch');
    if (headRes.status === 'rejected') throw new AvaReceiptError('rpc_unavailable');
    let head = headRes.value;
    if (!isValidHead(head)) {
      throw new AvaReceiptError('rpc_unavailable');
    }
    if (receiptRes.status === 'rejected') throw receiptRes.reason;
    if (transactionRes.status === 'rejected') throw transactionRes.reason;
    const receipt = receiptRes.value;
    const transaction = transactionRes.value;

    if (!transaction || typeof transaction !== 'object') {
      throw new AvaReceiptError('receipt_mismatch');
    }
    if (transaction.blockNumber === null || transaction.blockHash === null || transaction.transactionIndex === null) {
      throw new AvaReceiptError('not_mined');
    }
    if (!receipt || typeof receipt !== 'object'
        || !isBlockHash(receipt.blockHash) || typeof receipt.blockNumber !== 'bigint' || receipt.blockNumber < 0n
        || !Number.isSafeInteger(receipt.transactionIndex) || receipt.transactionIndex < 0
        || (receipt.status !== 'success' && receipt.status !== 'reverted')) {
      throw new AvaReceiptError('invalid_receipt');
    }

    if (typeof transaction.hash !== 'string' || typeof transaction.from !== 'string'
        || transaction.hash.toLowerCase() !== request.replacementHash.toLowerCase()
        || transaction.from.toLowerCase() !== request.account.toLowerCase()
        || transaction.nonce !== request.nonce
        || (transaction.chainId !== undefined && transaction.chainId !== request.chainId)
        || !receiptMatchesTransaction(transaction, receipt, request.replacementHash)) {
      throw new AvaReceiptError('receipt_mismatch');
    }

    if (receipt.blockNumber > head.number) {
      head = await client.getBlock({ blockTag: 'latest' });
      if (!isValidHead(head)) {
        throw new AvaReceiptError('rpc_unavailable');
      }
      if (receipt.blockNumber > head.number) throw new AvaReceiptError('not_confirmed');
    }

    const checkPlacement = (placement: ReturnType<typeof classifyReceiptPlacement>) => {
      if (placement === 'block_hash_unavailable' || placement === 'block_height_mismatch') {
        throw new AvaReceiptError('invalid_receipt');
      }
      if (placement === 'orphaned') throw new AvaReceiptError('orphaned');
      if (placement !== 'canonical') throw new AvaReceiptError('receipt_mismatch');
    };
    let headHash: Hex | null | undefined;
    if (receipt.blockNumber === head.number) {
      const block = await client.getBlock({ blockNumber: receipt.blockNumber });
      checkPlacement(classifyReceiptPlacement(block, receipt));
      headHash = block?.hash;
    } else {
      const [placementRes, headBlockRes] = await Promise.allSettled([
        readReceiptPlacement(client, receipt),
        client.getBlock({ blockNumber: head.number }),
      ]);
      if (placementRes.status === 'rejected') throw placementRes.reason;
      checkPlacement(placementRes.value);
      if (headBlockRes.status === 'rejected') throw headBlockRes.reason;
      const headBlock = headBlockRes.value;
      if (!isBlockHash(headBlock?.hash) || headBlock.number !== head.number) {
        throw new AvaReceiptError('rpc_unavailable');
      }
      headHash = headBlock.hash;
    }
    if (!isBlockHash(headHash)) throw new AvaReceiptError('rpc_unavailable');
    if (headHash.toLowerCase() !== head.hash.toLowerCase()) throw new AvaReceiptError('orphaned');

    return { transactionHash: receipt.transactionHash, from: transaction.from, nonce: transaction.nonce,
      blockNumber: receipt.blockNumber, blockHash: receipt.blockHash, status: receipt.status };
  } catch (error) {
    if (error instanceof AvaReceiptError) throw error;
    const isMissingTransaction = (item: unknown) =>
      item instanceof TransactionNotFoundError || item instanceof TransactionReceiptNotFoundError;
    if (isMissingTransaction(error) || (error instanceof BaseError && error.walk(isMissingTransaction))) {
      throw new AvaReceiptError('not_mined');
    }
    throw new AvaReceiptError('rpc_unavailable');
  }
}
