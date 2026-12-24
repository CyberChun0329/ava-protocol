import type { Hex } from 'viem';

export const LOCAL_CHAIN_ID = 31337;
export const ADDRESS_HEX = /^0x[0-9a-fA-F]{40}$/;
export const BYTES32_HEX = /^0x[0-9a-fA-F]{64}$/;
export const HEX_BYTES_RE = /^0x(?:[0-9a-fA-F]{2})+$/;
export const MAX_UINT256 = (1n << 256n) - 1n;
export const UINT256_DECIMAL_RE = /^(0|[1-9][0-9]{0,77})$/;
export const UINT256_HEX_RE = /^0x[0-9a-fA-F]{1,64}$/;

/** Parse a canonical base-10 uint256 string (no leading zeros except "0", <= 2^256 - 1). */
export function parseUint256Decimal(value: unknown): bigint | undefined {
  if (typeof value !== 'string' || value.length > 78 || !UINT256_DECIMAL_RE.test(value)) {
    return undefined;
  }
  const parsed = BigInt(value);
  return parsed <= MAX_UINT256 ? parsed : undefined;
}

/** Parse a bounded hex uint256 string (0x followed by 1..64 hex digits, <= 2^256 - 1). */
export function parseUint256Hex(value: unknown): bigint | undefined {
  if (typeof value !== 'string' || value.length > 66 || !UINT256_HEX_RE.test(value)) {
    return undefined;
  }
  return BigInt(value);
}

/** Compare block hash bytes while preserving the wire and stored representations. */
export function sameBlockHash(left: unknown, right: string): boolean {
  return typeof left === 'string' && (left === right || left.toLowerCase() === right.toLowerCase());
}

/** Local and testnet chain IDs eligible for relay without the allowMainnetRelay override. */
export const NON_MAINNET_RELAY_CHAIN_IDS: ReadonlySet<number> = new Set([
  31337,    // Local Anvil / Foundry
  84532,    // Base Sepolia
  11155111, // Ethereum Sepolia
  17000,    // Ethereum Holesky
  421614,   // Arbitrum Sepolia
  11155420, // Optimism Sepolia
  80002,    // Polygon Amoy
]);

export type FinalityTag = 'latest' | 'safe' | 'finalized';

export interface ServiceChainPolicy {
  /** Chain ID that the SDK deployment and RPC must both report. */
  chainId: number;
  /** Expected hash of block zero, or of chainAnchorBlock when configured. Required on chains other than 31337. */
  expectedGenesisHash?: Hex;
  /** Optional finalized anchor block height for EIP-4444 history-pruned RPCs (default 0n). Non-zero values require expectedGenesisHash. */
  chainAnchorBlock?: bigint;
  /** Optional L1/L2 finality block tag bounding the sync target alongside confirmations (default 'latest'). */
  finalityTag?: FinalityTag;
  /** Defaults to 'relay' on chain 31337 and 'read-only' on other chains. */
  mode?: 'read-only' | 'relay';
  /** Required to relay on any chain outside the built-in allowlist. */
  allowMainnetRelay?: boolean;
}

export interface ResolvedChainPin {
  expectedGenesisHash?: Hex;
  chainAnchorBlock: bigint;
}

/** Validate and normalize genesis hash and EIP-4444 anchor height pinning across service components. */
export function normalizeChainPin(
  options: { expectedGenesisHash?: Hex; chainAnchorBlock?: bigint },
  createError: (message: string) => Error = message => new Error(message),
): ResolvedChainPin {
  if (options.expectedGenesisHash !== undefined && !BYTES32_HEX.test(options.expectedGenesisHash)) {
    throw createError('Invalid expectedGenesisHash');
  }
  const expectedGenesisHash = options.expectedGenesisHash?.toLowerCase() as Hex | undefined;
  const chainAnchorBlock = options.chainAnchorBlock ?? 0n;
  if (typeof chainAnchorBlock !== 'bigint' || chainAnchorBlock < 0n) {
    throw createError('Invalid chainAnchorBlock');
  }
  if (chainAnchorBlock > 0n && expectedGenesisHash === undefined) {
    throw createError('Non-zero chainAnchorBlock requires explicit expectedGenesisHash pinning');
  }
  return { expectedGenesisHash, chainAnchorBlock };
}

export function resolveChainPolicy(policy?: ServiceChainPolicy): {
  chainId: number;
  mode: 'read-only' | 'relay';
  expectedGenesisHash?: Hex;
  chainAnchorBlock: bigint;
  finalityTag: FinalityTag;
} {
  const chainId = policy ? policy.chainId : LOCAL_CHAIN_ID;
  if (!Number.isSafeInteger(chainId) || chainId < 1) {
    throw new Error('Invalid chainPolicy chainId');
  }
  const mode: 'read-only' | 'relay' = policy
    ? (policy.mode ?? (chainId === LOCAL_CHAIN_ID ? 'relay' : 'read-only'))
    : 'relay';
  if (mode !== 'read-only' && mode !== 'relay') {
    throw new Error('chainPolicy mode must be read-only or relay');
  }
  const finalityTag: FinalityTag = policy?.finalityTag ?? 'latest';
  if (finalityTag !== 'latest' && finalityTag !== 'safe' && finalityTag !== 'finalized') {
    throw new Error('chainPolicy finalityTag must be latest, safe, or finalized');
  }
  const { expectedGenesisHash, chainAnchorBlock } = normalizeChainPin({
    expectedGenesisHash: policy?.expectedGenesisHash,
    chainAnchorBlock: policy?.chainAnchorBlock,
  });
  if (chainId !== LOCAL_CHAIN_ID && expectedGenesisHash === undefined) {
    throw new Error('Non-local chain requires explicit expectedGenesisHash pinning');
  }
  if (mode === 'relay' && !NON_MAINNET_RELAY_CHAIN_IDS.has(chainId) && policy?.allowMainnetRelay !== true) {
    throw new Error('Relay outside the built-in chain allowlist requires allowMainnetRelay: true');
  }
  return { chainId, mode, expectedGenesisHash, chainAnchorBlock, finalityTag };
}
