import {
  AbiDecodingDataSizeTooSmallError,
  BaseError,
  ContractFunctionZeroDataError,
  encodeDeployData,
  erc6492SignatureValidatorAbi,
  erc6492SignatureValidatorByteCode,
  hashMessage,
  hashTypedData,
  isAddress,
  parseAbi,
  recoverAddress,
  type Address,
  type Hex,
  type PublicClient,
  type TypedDataDefinition,
} from 'viem';
import { readContract } from 'viem/actions';
import { isLegacyExecutionRevert, isNonRevertRpcOrHttpFault, readRejection } from './read-errors.js';
import { isActiveCanonicalSnapshot, type CanonicalSnapshot } from './read-point.js';
import { isBytes32Hex, isHexString, isNonEmptyHexBytes, SECP256K1_HALF_N } from './validation.js';

const contractWallet = /*#__PURE__*/ parseAbi(['function isValidSignature(bytes32,bytes) view returns (bytes4)']);
const ERC6492_MAGIC_SUFFIX = /*#__PURE__*/ '6492'.repeat(16);

/** Saved block number, hash and timestamp for the chain served by the client. */
export interface HistoricalCheckpoint {
  readonly blockNumber: bigint;
  readonly blockHash: Hex;
  readonly timestamp: bigint;
}

export interface HistoricalSignatureInput {
  readonly account: Address;
  readonly message: string;
  readonly signature: Hex;
  readonly checkpoint: HistoricalCheckpoint;
  /** Verify ERC-6492 signatures by simulating deployment at the checkpoint. */
  readonly allowCounterfactualErc6492?: boolean;
}

export interface HistoricalTypedDataInput {
  readonly account: Address;
  readonly typedData: TypedDataDefinition;
  readonly signature: Hex;
  readonly checkpoint: HistoricalCheckpoint;
  /** Verify ERC-6492 signatures by simulating deployment at the checkpoint. */
  readonly allowCounterfactualErc6492?: boolean;
}

export interface HistoricalDigestInput {
  readonly account: Address;
  readonly digest: Hex;
  readonly signature: Hex;
  readonly checkpoint: HistoricalCheckpoint;
  /** Verify ERC-6492 signatures by simulating deployment at the checkpoint. */
  readonly allowCounterfactualErc6492?: boolean;
}

export type HistoricalVerificationErrorCode = 'invalid_input' | 'outside_review' | 'checkpoint_mismatch'
  | 'orphaned' | 'read_unavailable';

export class AvaHistoricalVerificationError extends Error {
  readonly name = 'AvaHistoricalVerificationError';
  constructor(readonly code: HistoricalVerificationErrorCode) { super(`AVA historical verification ${code}`); }
}

function fail(code: HistoricalVerificationErrorCode): never {
  throw new AvaHistoricalVerificationError(code);
}

function checkpointSnapshot(input: HistoricalCheckpoint): CanonicalSnapshot {
  const { blockNumber, blockHash, timestamp } = input ?? {};
  if (typeof blockNumber !== 'bigint' || blockNumber < 0n || !isBytes32Hex(blockHash)
    || typeof timestamp !== 'bigint' || timestamp < 0n) {
    fail('invalid_input');
  }
  const normalizedHash = blockHash.toLowerCase() as Hex;
  const point = Object.freeze({ blockHash: normalizedHash, requireCanonical: true as const });
  return Object.freeze({ blockNumber, blockHash: normalizedHash, timestamp, point });
}

function assertCheckpointMatches(checkpoint: HistoricalCheckpoint, canonical: { blockHash: Hex; timestamp: bigint }) {
  if (canonical.blockHash.toLowerCase() !== checkpoint.blockHash) fail('orphaned');
  if (canonical.timestamp !== checkpoint.timestamp) fail('checkpoint_mismatch');
}

async function assertCanonicalCheckpoint(client: PublicClient, checkpoint: HistoricalCheckpoint): Promise<void> {
  let block;
  try {
    block = await client.getBlock({ blockNumber: checkpoint.blockNumber });
  } catch {
    fail('read_unavailable');
  }
  if (block?.number !== checkpoint.blockNumber || !isBytes32Hex(block.hash)
    || typeof block.timestamp !== 'bigint' || block.timestamp < 0n) {
    fail('read_unavailable');
  }
  assertCheckpointMatches(checkpoint, { blockHash: block.hash, timestamp: block.timestamp });
}

/**
 * Recheck both checkpoints against the canonical chain. The saved block number and timestamp
 * must not exceed the review block's.
 */
export async function readHistoricalCheckpoint(client: PublicClient, saved: HistoricalCheckpoint,
  review: HistoricalCheckpoint): Promise<CanonicalSnapshot> {
  const historical = checkpointSnapshot(saved);
  const boundary = checkpointSnapshot(review);
  if (historical.blockNumber > boundary.blockNumber || historical.timestamp > boundary.timestamp) {
    fail('outside_review');
  }
  if (historical.blockNumber === boundary.blockNumber) {
    await assertCanonicalCheckpoint(client, boundary);
    assertCheckpointMatches(historical, boundary);
  } else {
    // Strictly sequential bracketing (boundary -> historical -> boundary) ensures no single reorg can accept a non-ancestor pair.
    await assertCanonicalCheckpoint(client, boundary);
    await assertCanonicalCheckpoint(client, historical);
    await assertCanonicalCheckpoint(client, boundary);
  }
  return historical;
}

async function verifyEoaDigest(
  digest: Hex,
  account: Address,
  signature: Hex,
): Promise<boolean> {
  if (signature.length !== 132) return false;
  // Match OpenZeppelin ECDSA.tryRecover: require canonical low-s and v in {27, 28}.
  const s = BigInt(`0x${signature.slice(66, 130)}`);
  const v = Number.parseInt(signature.slice(130, 132), 16);
  if (s === 0n || s > SECP256K1_HALF_N || (v !== 27 && v !== 28)) return false;
  try {
    const recovered = await recoverAddress({ hash: digest, signature });
    return recovered.toLowerCase() === account.toLowerCase();
  } catch {
    return false;
  }
}

async function verifyContractDigest(client: PublicClient, address: Address, digest: Hex,
  signature: Hex, point: CanonicalSnapshot['point']): Promise<boolean> {
  // Disable CCIP Read to keep ERC-1271 verification at the checkpoint.
  const onChainClient = Object.create(client, {
    call: { value: undefined, enumerable: true, configurable: true, writable: true },
    ccipRead: { value: false as const, enumerable: true, configurable: true, writable: true },
  }) as PublicClient;
  try {
    const magic = await readContract(onChainClient, { address, abi: contractWallet,
      functionName: 'isValidSignature', args: [digest, signature], ...point });
    return magic === '0x1626ba7e';
  } catch (error) {
    if (
      readRejection(error)
      || (error instanceof BaseError && !error.walk(isNonRevertRpcOrHttpFault) && Boolean(error.walk(cause =>
        cause instanceof ContractFunctionZeroDataError || cause instanceof AbiDecodingDataSizeTooSmallError)))
    ) {
      return false;
    }
    throw error;
  }
}

function isErc6492Wrapped(signature: Hex): boolean {
  return signature.length > 66 && signature.toLowerCase().endsWith(ERC6492_MAGIC_SUFFIX);
}

function isRawEthCallRevert(error: unknown): boolean {
  if (error instanceof BaseError) return readRejection(error) !== undefined;
  let foundRevert = false;
  let current: unknown = error;
  for (let depth = 0; depth < 4 && current && typeof current === 'object'; depth += 1) {
    if (isNonRevertRpcOrHttpFault(current)) return false;
    const rec = current as Record<string, unknown>;
    if (rec.code === 3 || isLegacyExecutionRevert(rec)) foundRevert = true;
    current = rec.cause;
  }
  return foundRevert;
}

async function verifyCounterfactualErc6492Digest(
  client: PublicClient,
  address: Address,
  digest: Hex,
  signature: Hex,
  point: CanonicalSnapshot['point'],
): Promise<boolean> {
  const data = encodeDeployData({
    abi: erc6492SignatureValidatorAbi,
    bytecode: erc6492SignatureValidatorByteCode,
    args: [address, digest, signature],
  });
  let result: unknown;
  try {
    // Simulate against the canonical block hash.
    result = await client.request({
      method: 'eth_call',
      params: [{ data }, point],
    } as Parameters<PublicClient['request']>[0]);
  } catch (error) {
    if (isRawEthCallRevert(error)) return false;
    throw error;
  }
  if (result === '0x01') return true;
  if (result === '0x00') return false;
  fail('read_unavailable');
}

async function verifyHistoricalAtCheckpoint(
  client: PublicClient,
  account: Address,
  signature: Hex,
  checkpoint: HistoricalCheckpoint,
  allowCounterfactualErc6492: boolean | undefined,
  digest: Hex,
): Promise<boolean> {
  const snapshot = checkpointSnapshot(checkpoint);
  // Inside an active `withCanonicalSnapshot(client, ...)`, entry and trailing canonical checks are already guaranteed.
  const managedSnapshot = isActiveCanonicalSnapshot(client, checkpoint);
  const erc6492Wrapped = isErc6492Wrapped(signature);
  const useErc6492 = allowCounterfactualErc6492 === true && erc6492Wrapped;

  if (useErc6492) {
    if (managedSnapshot) {
      let valid: boolean | undefined;
      try {
        valid = await verifyCounterfactualErc6492Digest(client, account, digest, signature, snapshot.point);
      } catch {
        // Re-check whether the snapshot is still managed before classifying read_unavailable.
      }
      if (!isActiveCanonicalSnapshot(client, checkpoint)) await assertCanonicalCheckpoint(client, snapshot);
      if (valid === undefined) fail('read_unavailable');
      return valid;
    }
    const [checkpointRes, erc6492Res] = await Promise.allSettled([
      assertCanonicalCheckpoint(client, snapshot),
      verifyCounterfactualErc6492Digest(client, account, digest, signature, snapshot.point),
    ]);
    if (checkpointRes.status === 'rejected') throw checkpointRes.reason;
    const valid = erc6492Res.status === 'fulfilled' ? erc6492Res.value : undefined;
    await assertCanonicalCheckpoint(client, snapshot);
    if (valid === undefined) fail('read_unavailable');
    return valid;
  }

  // Try local signer recovery first so a valid 65-byte EOA signature needs only a block check.
  const is65Byte = signature.length === 132;
  if (is65Byte && await verifyEoaDigest(digest, account, signature)) {
    if (!isActiveCanonicalSnapshot(client, checkpoint)) await assertCanonicalCheckpoint(client, snapshot);
    return true;
  }

  // Read code alongside the checkpoint check. Start ERC-1271 early for signatures that can use it directly.
  const deferContract = is65Byte || erc6492Wrapped;
  const [checkpointRes, codeRes, contractRes] = await Promise.allSettled([
    managedSnapshot ? Promise.resolve() : assertCanonicalCheckpoint(client, snapshot),
    Promise.resolve().then(() => client.getCode({ address: account, ...snapshot.point })),
    deferContract ? Promise.resolve(undefined) : verifyContractDigest(client, account, digest, signature, snapshot.point),
  ]);
  if (checkpointRes.status === 'rejected') throw checkpointRes.reason;
  let valid: boolean | undefined;
  if (codeRes.status === 'fulfilled') {
    const code = codeRes.value;
    if (code === undefined || code === '0x') {
      valid = false;
    } else if (isNonEmptyHexBytes(code)) {
      if (deferContract) {
        try {
          // Try ERC-1271 for deployed wallets and EOAs with delegated code.
          valid = await verifyContractDigest(client, account, digest, signature, snapshot.point);
        } catch {
          // The canonical recheck below takes precedence over a wallet read failure.
        }
      } else if (contractRes.status === 'fulfilled') {
        valid = contractRes.value;
      }
    }
  }
  if (!isActiveCanonicalSnapshot(client, checkpoint)) await assertCanonicalCheckpoint(client, snapshot);
  if (valid === undefined) fail('read_unavailable');
  return valid;
}

const isValidAccountAndSig = (account: unknown, signature: unknown): boolean =>
  typeof account === 'string' && isAddress(account) && isHexString(signature);

/**
 * Verify a signature over a 32-byte digest at the saved block. ERC-1271 wallet code and calls use the
 * same block hash. An orphaned checkpoint or failed read raises `AvaHistoricalVerificationError`.
 */
export async function verifyHistoricalDigestSignature(client: PublicClient,
  input: HistoricalDigestInput): Promise<boolean> {
  const { account, digest, signature, checkpoint, allowCounterfactualErc6492 } = input ?? {};
  if (!isValidAccountAndSig(account, signature) || !isBytes32Hex(digest)) fail('invalid_input');
  return verifyHistoricalAtCheckpoint(client, account, signature, checkpoint, allowCounterfactualErc6492, digest);
}

/** Hash an EIP-191 message and verify its signature at the saved block. */
export async function verifyHistoricalMessageSignature(client: PublicClient,
  input: HistoricalSignatureInput): Promise<boolean> {
  const { account, message, signature, checkpoint, allowCounterfactualErc6492 } = input ?? {};
  if (!isValidAccountAndSig(account, signature) || typeof message !== 'string') fail('invalid_input');
  return verifyHistoricalAtCheckpoint(client, account, signature, checkpoint, allowCounterfactualErc6492, hashMessage(message));
}

/** Hash EIP-712 typed data and verify its signature at the saved block. */
export async function verifyHistoricalTypedDataSignature(client: PublicClient,
  input: HistoricalTypedDataInput): Promise<boolean> {
  const { account, typedData, signature, checkpoint, allowCounterfactualErc6492 } = input ?? {};
  if (!isValidAccountAndSig(account, signature) || !typedData || typeof typedData !== 'object') fail('invalid_input');
  let digest: Hex;
  try {
    digest = hashTypedData(typedData);
  } catch {
    fail('invalid_input');
  }
  return verifyHistoricalAtCheckpoint(client, account, signature, checkpoint, allowCounterfactualErc6492, digest);
}
