import { BaseError, ContractFunctionRevertedError, ExecutionRevertedError } from 'viem';

export class AvaReadError extends Error {
  readonly name: string = 'AvaReadError';
  readonly code = 'read_unavailable';
  constructor() { super('AVA read unavailable'); }
}

const LEGACY_REVERT_KEYS = ['message', 'shortMessage', 'details'] as const;
const EXECUTION_REVERTED_RE = /^execution reverted(?:\b|$)/i;
const TRUNCATED_STD_REVERT_RE = /^0x(?:08c379a0|4e487b71)/i;
const TRUNCATED_CAUSE_NAMES = /*#__PURE__*/ new Set([
  'AbiDecodingZeroDataError',
  'AbiDecodingDataSizeTooSmallError',
  'SliceOffsetOutOfBoundsError',
]);

export function isLegacyExecutionRevert(item: unknown): boolean {
  if (!item || typeof item !== 'object' || !('code' in item) || item.code !== -32000) return false;
  return LEGACY_REVERT_KEYS.some(key => {
    const val = (item as Record<string, unknown>)[key];
    return typeof val === 'string' && EXECUTION_REVERTED_RE.test(val);
  });
}

const isReportedRevert = (item: unknown): boolean => {
  if (item instanceof ExecutionRevertedError) {
    return !item.walk(c => !!c && typeof c === 'object' && 'code' in c && typeof c.code === 'number'
      && c.code !== 3 && !isLegacyExecutionRevert(c));
  }
  return (!!item && typeof item === 'object' && 'code' in item && item.code === 3)
    || isLegacyExecutionRevert(item);
};

/**
 * Classify a Viem error as a contract rejection when the RPC reports an EVM revert
 * or Viem decoded ABI revert data. Viem uses the same wrapper for some RPC failures.
 */
export function readRejection(error: unknown) {
  if (!(error instanceof BaseError)) return undefined;
  const reverted = error.walk(item => item instanceof ContractFunctionRevertedError);
  if (!(reverted instanceof ContractFunctionRevertedError)) {
    return error.walk(isReportedRevert) ? { reason: 'contract_reverted' as const } : undefined;
  }
  const reported = error.walk(isReportedRevert);
  // Viem can omit RPC code 3 when a standard Error(string) or Panic(uint256) payload is truncated.
  const truncatedStd = reverted.cause instanceof Error
    && TRUNCATED_CAUSE_NAMES.has(reverted.cause.name)
    && typeof reverted.raw === 'string'
    && TRUNCATED_STD_REVERT_RE.test(reverted.raw);
  if (!reverted.data && !reported && !truncatedStd) return undefined;
  return { reason: 'contract_reverted' as const,
    ...(reverted.data ? { errorName: reverted.data.errorName } : {}) };
}
