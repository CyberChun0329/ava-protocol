import { BaseError, getCreate2Address, isAddress, keccak256, TransactionNotFoundError,
  TransactionReceiptNotFoundError, type Address, type Hex, type PublicClient } from 'viem';
import type { FoundryBroadcast } from './deployment.js';
import { CanonicalSnapshotChanged, withCanonicalSnapshot } from './read-point.js';
import { unwrapSettled } from './helper-scope.js';
import { AvaReceiptError, type ReceiptErrorCode } from './receipts.js';
import { hasDeployedContractCode, isBytes32Hex as bytes32, isHexString as bytes, MAX_UINT256 } from './validation.js';

// Runtime returned by the creation code in Arachnid's published deployment transaction:
// https://github.com/Arachnid/deterministic-deployment-proxy#deployment-transaction
const create2Proxy = '0x4e59b44847b379578588920ca78fbf26c0b4956c' as Address;
const create2Runtime = '0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3';
const address = (value: unknown): value is Address => typeof value === 'string' && isAddress(value);
const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
function fail(code: ReceiptErrorCode): never {
  throw new AvaReceiptError(code);
}
export function quantity(value: unknown): bigint | undefined {
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) && value >= 0 ? BigInt(value) : undefined;
  }
  if (typeof value !== 'string' || value.length > 78 || !/^(?:[0-9]{1,78}|0x[0-9a-fA-F]{1,64})$/.test(value)) {
    return undefined;
  }
  try {
    const parsed = BigInt(value);
    return parsed <= MAX_UINT256 ? parsed : undefined;
  } catch { return undefined; }
}

/** Verify each broadcast against a common chain head. For child contracts, check only for code at the declared address. */
export async function verifyFoundryBroadcasts(runs: readonly FoundryBroadcast[], chainId: number,
  verification: { client: PublicClient; confirmations?: number }): Promise<readonly FoundryBroadcast[]> {
  const required = verification?.confirmations ?? 1;
  if (!verification?.client || !Number.isSafeInteger(chainId) || chainId < 1
      || !Number.isSafeInteger(required) || required < 1 || !Array.isArray(runs)) {
    fail('invalid_request');
  }
  const client = verification.client;
  for (const run of runs) {
    if (!Array.isArray(run?.transactions) || !Array.isArray(run.receipts) || run.pending?.length) {
      fail('invalid_request');
    }
    if (quantity(run.chain) !== BigInt(chainId)) fail('chain_mismatch');
  }
  try {
    const chainIdRead = Promise.allSettled([(async () => client.getChainId())()]);
    const assertChainId = async () => {
      const [chainIdRes] = await chainIdRead;
      if (chainIdRes.status === 'rejected') throw chainIdRes.reason;
      if (chainIdRes.value !== chainId) fail('chain_mismatch');
    };
    try {
      return await withCanonicalSnapshot(client, async ({ blockNumber: head }) => {
        await assertChainId();
      const seen = new Set<string>();
      const verifiedCreate2ProxyBlocks = new Set<string>();
      const blocksByNumber = new Map<bigint, PromiseSettledResult<Awaited<ReturnType<PublicClient['getBlock']>>>>();
      const codesByKey = new Map<string, PromiseSettledResult<Hex | undefined>>();
      let previous: { blockNumber: bigint; index: number } | undefined;
      const verified: FoundryBroadcast[] = [];
      const parseTxHeader = (declaration: FoundryBroadcast['transactions'][number] | undefined, seenSet: Set<string>) => {
        const hash = declaration?.hash;
        const fields = declaration?.transaction;
        const declaredNonce = fields ? quantity(fields.nonce) : undefined;
        const declaredValue = fields ? quantity(fields.value ?? 0) : undefined;
        if (!fields || !bytes32(hash) || seenSet.has(hash.toLowerCase()) || !address(fields.from)
            || declaredNonce === undefined || declaredValue === undefined
            || !bytes(fields.input) || (declaration.additionalContracts !== undefined
              && !Array.isArray(declaration.additionalContracts))) return undefined;
        return { declaration, hash, fields, from: fields.from, input: fields.input, declaredNonce, declaredValue };
      };
      type ParsedTxHeader = NonNullable<ReturnType<typeof parseTxHeader>>;

      // Fetch transactions and receipts together. Stop at the first invalid header or missing receipt reference.
      const seenPrefetch = new Set<string>();
      const prefetchable: { runIdx: number; idx: number; parsed: ParsedTxHeader }[] = [];
      let stopPrefetch = false;
      for (let runIdx = 0; runIdx < runs.length && !stopPrefetch; runIdx++) {
        const run = runs[runIdx]!;
        const declaredReceipts = new Set<string>();
        for (const receipt of run.receipts) {
          if (!bytes32(receipt?.transactionHash) || declaredReceipts.has(receipt.transactionHash.toLowerCase())) {
            stopPrefetch = true;
            break;
          }
          declaredReceipts.add(receipt.transactionHash.toLowerCase());
        }
        if (stopPrefetch) break;
        for (let idx = 0; idx < run.transactions.length; idx++) {
          const parsed = parseTxHeader(run.transactions[idx], seenPrefetch);
          if (!parsed) { stopPrefetch = true; break; }
          const lowerHash = parsed.hash.toLowerCase();
          seenPrefetch.add(lowerHash);
          if (!declaredReceipts.has(lowerHash)) { stopPrefetch = true; break; }
          prefetchable.push({ runIdx, idx, parsed });
        }
      }
      const txSettledList = await Promise.all(
        prefetchable.map(({ parsed }) => Promise.allSettled([
          (async () => client.getTransaction({ hash: parsed.hash }))(),
          (async () => client.getTransactionReceipt({ hash: parsed.hash }))(),
        ])),
      );
      const txByRun: Map<number, { parsed: ParsedTxHeader; settled: (typeof txSettledList)[number] }>[] =
        runs.map(() => new Map());
      for (let i = 0; i < prefetchable.length; i++) {
        const item = prefetchable[i]!;
        txByRun[item.runIdx]!.set(item.idx, { parsed: item.parsed, settled: txSettledList[i]! });
      }

      // Share block and code reads across runs. Code at the same address can change between blocks.
      const blocksToFetch: bigint[] = [];
      const pendingBlocks = new Set<bigint>();
      const codeTargets: { key: string; target: Address; blockHash: Hex }[] = [];
      const pendingCodeKeys = new Set<string>();
      const queueCode = (target: unknown, blockHash: Hex) => {
        if (!address(target)) return;
        const key = `${blockHash.toLowerCase()}:${target.toLowerCase()}`;
        if (codesByKey.has(key) || pendingCodeKeys.has(key)) return;
        pendingCodeKeys.add(key);
        codeTargets.push({ key, target, blockHash });
      };
      for (let i = 0; i < prefetchable.length; i++) {
        const { declaration } = prefetchable[i]!.parsed;
        const [, receiptRes] = txSettledList[i]!;
        if (receiptRes.status !== 'fulfilled' || !receiptRes.value || typeof receiptRes.value !== 'object') continue;
        const r = receiptRes.value;
        const blockInRange = typeof r.blockNumber === 'bigint' && r.blockNumber >= 0n && r.blockNumber <= head;
        if (blockInRange && !blocksByNumber.has(r.blockNumber) && !pendingBlocks.has(r.blockNumber)) {
          pendingBlocks.add(r.blockNumber);
          blocksToFetch.push(r.blockNumber);
        }
        if (r.status === 'success' && blockInRange && bytes32(r.blockHash)) {
          if (declaration.transactionType === 'CREATE') {
            queueCode(declaration.contractAddress, r.blockHash);
          } else if (declaration.transactionType === 'CREATE2') {
            queueCode(create2Proxy, r.blockHash);
            queueCode(declaration.contractAddress, r.blockHash);
          }
          for (const child of declaration.additionalContracts ?? []) {
            if (child && (child.transactionType === 'CREATE' || child.transactionType === 'CREATE2')) {
              queueCode(child.address, r.blockHash);
            }
          }
        }
      }
      const [fetchedBlocks, fetchedCodes] = await Promise.all([
        Promise.allSettled(blocksToFetch.map(async blockNumber => client.getBlock({ blockNumber }))),
        Promise.allSettled(codeTargets.map(async ({ target, blockHash }) =>
          client.getCode({ address: target, blockHash, requireCanonical: true }))),
      ]);
      blocksToFetch.forEach((bn, i) => blocksByNumber.set(bn, fetchedBlocks[i]!));
      codeTargets.forEach(({ key }, i) => codesByKey.set(key, fetchedCodes[i]!));

      // Report the first error in declaration order, regardless of which read finished first.
      for (let runIdx = 0; runIdx < runs.length; runIdx++) {
        const run = runs[runIdx]!;
        const receipts: FoundryBroadcast['receipts'][number][] = [];
        const declaredReceipts = new Set<string>();
        for (const receipt of run.receipts) {
          if (!bytes32(receipt?.transactionHash) || declaredReceipts.has(receipt.transactionHash.toLowerCase())) {
            fail('receipt_mismatch');
          }
          declaredReceipts.add(receipt.transactionHash.toLowerCase());
        }
        const txByIdx = txByRun[runIdx]!;
        for (let idx = 0; idx < run.transactions.length; idx++) {
          const prefetched = txByIdx.get(idx);
          let parsed: ParsedTxHeader;
          if (prefetched) {
            parsed = prefetched.parsed;
            seen.add(parsed.hash.toLowerCase());
          } else {
            const fresh = parseTxHeader(run.transactions[idx], seen);
            if (!fresh) fail('invalid_request');
            parsed = fresh;
            seen.add(parsed.hash.toLowerCase());
            if (!declaredReceipts.has(parsed.hash.toLowerCase())) fail('receipt_mismatch');
          }
          const { declaration, hash, fields, from: declaredFrom, input: declaredInput, declaredNonce, declaredValue } = parsed;
          const [txRes, receiptRes] = prefetched?.settled ?? await Promise.allSettled([
            (async () => client.getTransaction({ hash }))(),
            (async () => client.getTransactionReceipt({ hash }))(),
          ]);
          const tx = unwrapSettled(txRes);
          const receipt = unwrapSettled(receiptRes);
          if (tx.blockNumber === null || tx.blockHash === null || tx.transactionIndex === null) fail('not_mined');
          if (!bytes32(receipt.blockHash) || typeof receipt.blockNumber !== 'bigint' || receipt.blockNumber < 0n
              || !Number.isSafeInteger(receipt.transactionIndex) || receipt.transactionIndex < 0
              || (receipt.status !== 'success' && receipt.status !== 'reverted')) fail('invalid_receipt');
          if (receipt.status === 'reverted') fail('reverted');
          if (!same(tx.hash, hash) || !same(receipt.transactionHash, hash) || !same(tx.from, declaredFrom)
              || !same(receipt.from, tx.from) || !Number.isSafeInteger(tx.nonce) || tx.nonce < 0 || BigInt(tx.nonce) !== declaredNonce
              || !same(tx.input, declaredInput) || tx.value !== declaredValue
              || !same(tx.blockHash, receipt.blockHash) || tx.blockNumber !== receipt.blockNumber
              || tx.transactionIndex !== receipt.transactionIndex
              || (tx.to?.toLowerCase() ?? null) !== (receipt.to?.toLowerCase() ?? null)
              || (tx.chainId !== undefined && tx.chainId !== chainId)
              || (fields.chainId !== undefined && quantity(fields.chainId) !== BigInt(chainId))) {
            fail('receipt_mismatch');
          }
          if (previous && (receipt.blockNumber < previous.blockNumber
              || (receipt.blockNumber === previous.blockNumber && receipt.transactionIndex <= previous.index))) {
            fail('receipt_mismatch');
          }
          previous = { blockNumber: receipt.blockNumber, index: receipt.transactionIndex };
          if (receipt.blockNumber > head || head - receipt.blockNumber + 1n < BigInt(required)) {
            fail('not_confirmed');
          }
          const blockRes = blocksByNumber.get(receipt.blockNumber);
          const block = blockRes
            ? unwrapSettled(blockRes)
            : await client.getBlock({ blockNumber: receipt.blockNumber });
          if (!bytes32(block.hash) || block.number !== receipt.blockNumber) fail('invalid_receipt');
          if (!same(block.hash, receipt.blockHash)) fail('orphaned');
          const included = block.transactions[receipt.transactionIndex];
          if (!bytes32(included) || !same(included, hash)) fail('receipt_mismatch');
          const point = { blockHash: receipt.blockHash, requireCanonical: true as const };
          const readCode = async (target: Address): Promise<Hex | undefined> => {
            const key = `${receipt.blockHash.toLowerCase()}:${target.toLowerCase()}`;
            const cached = codesByKey.get(key);
            return cached ? unwrapSettled(cached) : client.getCode({ address: target, ...point });
          };
          const hasCode = async (target: string) => {
            if (!address(target)) fail('invalid_request');
            const code = await readCode(target);
            if (!hasDeployedContractCode(code)) fail('receipt_mismatch');
          };
          if (declaration.transactionType === 'CREATE') {
            if (tx.to !== null || fields.to != null || !address(declaration.contractAddress)
                || !receipt.contractAddress || !same(receipt.contractAddress, declaration.contractAddress)) {
              fail('receipt_mismatch');
            }
            await hasCode(declaration.contractAddress);
          } else if (declaration.transactionType === 'CREATE2') {
            if (receipt.contractAddress !== null || !tx.to || !same(tx.to, create2Proxy)
                || (fields.to != null && !same(fields.to, create2Proxy))
                || !address(declaration.contractAddress) || fields.input.length <= 66) {
              fail('receipt_mismatch');
            }
            const derived = getCreate2Address({ from: create2Proxy, salt: fields.input.slice(0, 66) as Hex,
              bytecodeHash: keccak256(`0x${fields.input.slice(66)}` as Hex) });
            if (!same(derived, declaration.contractAddress)) fail('receipt_mismatch');
            const blockKey = receipt.blockHash.toLowerCase();
            if (!verifiedCreate2ProxyBlocks.has(blockKey)) {
              const proxyCode = await readCode(create2Proxy);
              if (!proxyCode || !same(proxyCode, create2Runtime)) fail('receipt_mismatch');
              verifiedCreate2ProxyBlocks.add(blockKey);
            }
            await hasCode(declaration.contractAddress);
          } else if (declaration.transactionType === 'CALL') {
            const declaredTarget = fields.to ?? declaration.contractAddress;
            if (receipt.contractAddress !== null || !address(declaredTarget) || !tx.to || !same(tx.to, declaredTarget)
                || (declaration.contractAddress != null && !same(declaration.contractAddress, tx.to))) {
              fail('receipt_mismatch');
            }
          } else fail('invalid_request');
          // Code presence verifies neither the creator nor the declared child name.
          const children = declaration.additionalContracts ?? [];
          const childTargets: Address[] = [];
          for (const child of children) {
            if (!child) fail('invalid_request');
            if (child.transactionType === 'CREATE' || child.transactionType === 'CREATE2') {
              if (!address(child.address)) fail('invalid_request');
              childTargets.push(child.address);
            }
          }
          for (const target of childTargets) {
            await hasCode(target);
          }
          for (const log of receipt.logs) {
            if (log.removed || !log.blockHash || !same(log.blockHash, receipt.blockHash)
                || log.blockNumber !== receipt.blockNumber || !log.transactionHash || !same(log.transactionHash, hash)
                || log.transactionIndex !== receipt.transactionIndex || !Number.isSafeInteger(log.logIndex)
                || log.logIndex < 0) {
              fail('receipt_mismatch');
            }
          }
          receipts.push({ transactionHash: receipt.transactionHash, status: '0x1', logs: receipt.logs });
        }
        verified.push({ ...run, receipts });
      }
      return verified;
      });
    } catch (error) {
      await assertChainId();
      throw error;
    }
  } catch (error) {
    if (error instanceof AvaReceiptError) throw error;
    if (error instanceof CanonicalSnapshotChanged) fail('orphaned');
    const missing = (item: unknown) => item instanceof TransactionNotFoundError || item instanceof TransactionReceiptNotFoundError;
    if (missing(error) || (error instanceof BaseError && error.walk(missing))) fail('not_mined');
    fail('rpc_unavailable');
  }
}
