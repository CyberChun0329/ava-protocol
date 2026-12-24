import { decodeFunctionResult, encodeFunctionData, keccak256, parseAbi, parseTransaction,
  type Hex, type PublicClient } from 'viem';
import { readPair } from './helper-scope.js';
import { isBytes32Hex } from './validation.js';

// Base's documented EIP-7825 per-transaction limit, not its block gas limit.
export const BASE_TRANSACTION_GAS_CAP = 16_777_216n;
export const baseFeeOracleAbi = /*#__PURE__*/ parseAbi([
  'function getL1Fee(bytes transaction) view returns (uint256)',
  'function getOperatorFee(uint256 gasUsed) view returns (uint256)',
]);
const oracle = '0x420000000000000000000000000000000000000F';
const cap = (gasLimit: bigint) => gasLimit <= BASE_TRANSACTION_GAS_CAP ? 'within' as const : 'above' as const;

/** Read the actual signed transaction and receipt before removing the local chain. */
export async function transactionSample(client: Pick<PublicClient, 'getRawTransaction' | 'getTransactionReceipt' | 'getChainId'>,
  hash: Hex, step: string) {
  const [rawTransaction, receipt, chainId] = await Promise.all([
    client.getRawTransaction({ hash }), client.getTransactionReceipt({ hash }), client.getChainId(),
  ]);
  const expectedHash = hash.toLowerCase();
  if (keccak256(rawTransaction).toLowerCase() !== expectedHash || receipt.transactionHash.toLowerCase() !== expectedHash) {
    throw new Error('Transaction identity mismatch');
  }
  const tx = parseTransaction(rawTransaction);
  if (tx.chainId !== chainId || tx.gas === undefined || receipt.gasUsed > tx.gas) throw new Error('Transaction envelope/receipt mismatch');
  return { step, hash, status: receipt.status, chainId, blockHash: receipt.blockHash, blockNumber: receipt.blockNumber,
    rawTransaction, to: tx.to, selector: tx.data?.slice(0, 10), gas: receipt.gasUsed, gasLimit: tx.gas,
    calldataBytes: ((tx.data?.length ?? 2) - 2) / 2, serializedBytes: (rawTransaction.length - 2) / 2,
    maxFeePerGas: tx.maxFeePerGas, maxPriorityFeePerGas: tx.maxPriorityFeePerGas, gasPrice: tx.gasPrice,
    localPaidExecutionWei: receipt.gasUsed * receipt.effectiveGasPrice, baseGasCap: cap(tx.gas) };
}
export type TransactionCostSample = Awaited<ReturnType<typeof transactionSample>>;
type FeeInput = Pick<TransactionCostSample, 'rawTransaction' | 'chainId' | 'gas' | 'gasLimit'> &
  Partial<Pick<TransactionCostSample, 'maxFeePerGas' | 'maxPriorityFeePerGas' | 'gasPrice'>>;

/**
 * Estimate Base fees for local execution samples. Use gas from the local receipt and the original
 * signed fee terms. Read both oracle fees at the same canonical Base block.
 */
export async function baseCostQuote<T extends FeeInput>(client: Pick<PublicClient, 'getChainId' | 'getBlock' | 'request'>,
  samples: readonly T[]) {
  const [chainIdRes, blockRes] = await Promise.allSettled([
    client.getChainId(),
    client.getBlock(),
  ]);
  if (chainIdRes.status === 'rejected') throw chainIdRes.reason;
  if (chainIdRes.value !== 8453) throw new Error('Base mainnet read-only quote requires chain 8453');
  if (blockRes.status === 'rejected') throw blockRes.reason;
  const block = blockRes.value;
  if (!isBytes32Hex(block?.hash) || typeof block.number !== 'bigint' || block.number < 0n
    || typeof block.baseFeePerGas !== 'bigint' || block.baseFeePerGas < 0n) {
    throw new Error('Incomplete Base fee snapshot');
  }
  const baseFee = block.baseFeePerGas;
  const read = async (functionName: 'getL1Fee' | 'getOperatorFee', value: Hex | bigint): Promise<bigint> => {
    const data = functionName === 'getL1Fee'
      ? encodeFunctionData({ abi: baseFeeOracleAbi, functionName, args: [value as Hex] })
      : encodeFunctionData({ abi: baseFeeOracleAbi, functionName, args: [value as bigint] });
    const result = await client.request({ method: 'eth_call', params: [{ to: oracle, data },
      { blockHash: block.hash, requireCanonical: true }] } as never) as Hex;
    const fee = decodeFunctionResult({ abi: baseFeeOracleAbi, functionName, data: result });
    if (typeof fee !== 'bigint') throw new Error('Invalid Base oracle fee');
    return fee;
  };
  const quote = async (sample: T) => {
    const effectiveGasPrice = sample.maxFeePerGas !== undefined
      ? (sample.maxFeePerGas < baseFee + (sample.maxPriorityFeePerGas ?? 0n)
        ? sample.maxFeePerGas : baseFee + (sample.maxPriorityFeePerGas ?? 0n)) : sample.gasPrice;
    const metadata = { sourceChainId: sample.chainId, baseGasCap: cap(sample.gasLimit), effectiveGasPrice };
    try {
      const [l1DataFeeWei, operatorFeeWei] = await readPair(
        read('getL1Fee', sample.rawTransaction), read('getOperatorFee', sample.gas),
      );
      const executionFeeWei = effectiveGasPrice === undefined ? undefined : sample.gas * effectiveGasPrice;
      const status = metadata.baseGasCap === 'above' ? 'above_transaction_cap' as const
        : effectiveGasPrice === undefined || effectiveGasPrice < baseFee ? 'fee_terms_insufficient' as const : 'quoted' as const;
      return { ...metadata, status, l1DataFeeWei, operatorFeeWei, executionFeeWei,
        projectedFeeWei: status === 'quoted' ? executionFeeWei! + l1DataFeeWei + operatorFeeWei : undefined };
    } catch (error) {
      // Report an unavailable quote and omit transport details that could contain credentials.
      return { ...metadata, status: 'oracle_unavailable' as const,
        errorType: error instanceof Error ? error.name : 'UnknownError' };
    }
  };
  // At most four samples may have oracle reads in flight.
  const results: Awaited<ReturnType<typeof quote>>[] = new Array(samples.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(4, samples.length) }, async () => {
    while (next < samples.length) { const index = next++; results[index] = await quote(samples[index]); }
  }));
  return { chainId: 8453, blockNumber: block.number, blockHash: block.hash, baseFeePerGas: baseFee,
    oracle, transactionGasCap: BASE_TRANSACTION_GAS_CAP, samples: results,
    limits: 'Projection only: original local signed bytes and fee terms, local gasUsed; no Base execution, inclusion or finality measurement.' };
}
