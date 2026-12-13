import { BaseError, ContractFunctionRevertedError } from 'viem';

export class AvaReadError extends Error {
  readonly name = 'AvaReadError';
  readonly code = 'read_unavailable';
  constructor() { super('AVA read unavailable'); }
}

/**
 * Classify a Viem error as a contract rejection when the RPC reports an EVM revert
 * or Viem decoded ABI revert data. Viem uses the same wrapper for some RPC failures.
 */
export function readRejection(error: unknown) {
  if (!(error instanceof BaseError)) return undefined;
  const reverted = error.walk(item => item instanceof ContractFunctionRevertedError);
  if (!(reverted instanceof ContractFunctionRevertedError)) return undefined;
  const reported = error.walk(item => !!item && typeof item === 'object' && 'code' in item && item.code === 3);
  if (!reverted.data && !reported) return undefined;
  return { reason: 'contract_reverted' as const,
    ...(reverted.data ? { errorName: reverted.data.errorName } : {}) };
}
