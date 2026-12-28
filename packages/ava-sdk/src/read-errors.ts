import { BaseError, ContractFunctionRevertedError, ExecutionRevertedError, HttpRequestError, TimeoutError, UnknownRpcError } from 'viem';

export class AvaReadError extends Error {
  readonly name: string = 'AvaReadError';
  readonly code = 'read_unavailable';
  constructor() { super('AVA read unavailable'); }
}

const LEGACY_REVERT_KEYS = ['message', 'shortMessage', 'details'] as const;
const EXECUTION_REVERTED_RE = /^execution reverted(?:\b|$)/i;
const TRUNCATED_REVERT_SELECTOR_RE = /^0x(?:[\da-fA-F]{2}){4,}$/;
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

export function hasNon2xxStatus(item: unknown): boolean {
  if (!item || typeof item !== 'object' || !('status' in item)) return false;
  const status = (item as { status?: unknown }).status;
  return typeof status === 'number' && !(status >= 200 && status <= 299);
}

export function isNonRevertRpcOrHttpFault(item: unknown): boolean {
  if (item instanceof HttpRequestError || item instanceof TimeoutError || hasNon2xxStatus(item)) {
    return true;
  }
  if (item instanceof UnknownRpcError) return false;
  return !!item && typeof item === 'object' && 'code' in item && typeof item.code === 'number'
    && item.code !== 3 && !isLegacyExecutionRevert(item);
}

const isReportedRevert = (item: unknown): boolean => {
  if (item instanceof ExecutionRevertedError) {
    return !item.walk(isNonRevertRpcOrHttpFault);
  }
  if (isNonRevertRpcOrHttpFault(item)) return false;
  return (!!item && typeof item === 'object' && 'code' in item && item.code === 3)
    || isLegacyExecutionRevert(item);
};

/**
 * Classify a Viem error as a contract rejection when the RPC reports an EVM revert
 * or Viem decoded ABI revert data. Viem uses the same wrapper for some RPC failures.
 */
export function readRejection(error: unknown) {
  if (!(error instanceof BaseError)) return undefined;
  if (error.walk(isNonRevertRpcOrHttpFault)) return undefined;
  const reverted = error.walk(item => item instanceof ContractFunctionRevertedError);
  if (!(reverted instanceof ContractFunctionRevertedError)) {
    return error.walk(isReportedRevert) ? { reason: 'contract_reverted' as const } : undefined;
  }
  const reported = error.walk(isReportedRevert);
  // Viem can omit RPC code 3 when a decoded revert payload (Error, Panic, or ABI custom error) is truncated.
  const truncatedRevert = reverted.cause instanceof Error
    && TRUNCATED_CAUSE_NAMES.has(reverted.cause.name)
    && typeof reverted.raw === 'string'
    && TRUNCATED_REVERT_SELECTOR_RE.test(reverted.raw);
  if (!reverted.data && !reported && !truncatedRevert) return undefined;
  return { reason: 'contract_reverted' as const,
    ...(reverted.data ? { errorName: reverted.data.errorName } : {}) };
}
