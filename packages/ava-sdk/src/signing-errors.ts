import { BaseError, ContractFunctionRevertedError, HttpRequestError,
  RpcError, RpcRequestError, TimeoutError, UserRejectedRequestError, decodeErrorResult,
  type Abi, type Hex } from 'viem';
import { hasNon2xxStatus, isLegacyExecutionRevert, isNonRevertRpcOrHttpFault, readRejection } from './read-errors.js';

export type SigningStage = 'chain' | 'simulation' | 'preparation' | 'signing';
export type SigningErrorCode = 'chain_mismatch' | 'contract_reverted' | 'transport_error'
  | 'rpc_error' | 'signer_rejected' | 'intent_mismatch' | 'unknown';

/** Safe metadata only. No original cause, provider text, revert arguments or signed bytes. */
export class AvaSigningError extends Error {
  readonly name = 'AvaSigningError';
  constructor(readonly stage: SigningStage, readonly code: SigningErrorCode, readonly errorName?: string) {
    super(`AVA ${stage}: ${code}${errorName ? ` (${errorName})` : ''}`);
  }
}

const HEX_DATA_RE = /^0x[0-9a-fA-F]+$/;

const codeIs = (item: unknown, code: number) => !!item && typeof item === 'object' && 'code' in item && item.code === code;
const extractHexData = (raw: unknown): Hex | undefined => {
  const data = raw && typeof raw === 'object' && 'data' in raw ? (raw as { data: unknown }).data : raw;
  return typeof data === 'string' && HEX_DATA_RE.test(data) ? data as Hex : undefined;
};

export async function signingStep<T>(stage: SigningStage, abi: Abi, operation: () => Promise<T>): Promise<T> {
  try { return await operation(); }
  catch (error) {
    if (error instanceof AvaSigningError) throw error;
    const find = (predicate: (item: unknown) => boolean): unknown => {
      if (error instanceof BaseError) return error.walk(predicate);
      const seen = new Set<unknown>();
      for (let current: unknown = error; current !== undefined && current !== null && !seen.has(current);) {
        seen.add(current);
        if (predicate(current)) return current;
        current = typeof current === 'object' && 'cause' in current ? (current as { cause?: unknown }).cause : undefined;
      }
      return undefined;
    };
    if (find(item => item instanceof UserRejectedRequestError || codeIs(item, 4001))) {
      throw new AvaSigningError(stage, 'signer_rejected');
    }
    if (find(item => item instanceof HttpRequestError || item instanceof TimeoutError || hasNon2xxStatus(item))) {
      throw new AvaSigningError(stage, 'transport_error');
    }
    const isContractRevert = error instanceof BaseError
      ? readRejection(error) !== undefined
      : !isNonRevertRpcOrHttpFault(error) && (codeIs(error, 3) || isLegacyExecutionRevert(error));
    if (isContractRevert) {
      let errorName: string | undefined;
      const reverted = find(item => item instanceof ContractFunctionRevertedError);
      let data = reverted instanceof ContractFunctionRevertedError ? extractHexData(reverted.raw) : undefined;
      if (!data) {
        const withData = find(item => !!item && typeof item === 'object' && 'data' in item
          && extractHexData((item as { data: unknown }).data) !== undefined);
        if (withData) data = extractHexData((withData as { data: unknown }).data);
      }
      if (data) {
        try { errorName = decodeErrorResult({ abi, data }).errorName; } catch { /* Unknown selector remains a revert. */ }
      }
      throw new AvaSigningError(stage, 'contract_reverted', errorName);
    }
    if (find(item => item instanceof RpcError || item instanceof RpcRequestError)) {
      throw new AvaSigningError(stage, 'rpc_error');
    }
    if (find(item => item instanceof BaseError && item.name === 'ChainMismatchError')) {
      throw new AvaSigningError(stage, 'chain_mismatch');
    }
    if (stage === 'preparation' && find(item => item instanceof BaseError
        && (item.name === 'MaxFeePerGasTooLowError'
          || item.name === 'TipAboveFeeCapError'
          || item.name === 'FeeCapTooHighError'
          || item.name === 'Eip1559FeesNotSupportedError'
          || item.name === 'IntegerOutOfRangeError'))) {
      throw new AvaSigningError(stage, 'intent_mismatch');
    }
    throw new AvaSigningError(stage, 'unknown');
  }
}
