import type { Address, Hex, PublicClient } from 'viem';
import { ADDRESS_HEX, BYTES32_HEX } from './chain-policy.ts';

type Reply = { result: unknown } | { error: { code: number; message: string; data?: Hex } };
const invalid = { error: { code: -32602, message: 'Invalid parameters' } } as const;
const missing = { error: { code: -32601, message: 'Method not found' } } as const;
const QUANTITY_HEX_RE = /^0x(?:0|[1-9a-fA-F][0-9a-fA-F]{0,63})$/;
const OPTIONAL_HEX_BYTES_RE = /^0x(?:[0-9a-fA-F]{2})*$/;
const EXECUTION_REVERTED_RE = /^execution reverted(?:\b|$)/i;
const address = (value: unknown): value is Address => typeof value === 'string' && ADDRESS_HEX.test(value);
const quantity = (value: unknown): value is Hex =>
  typeof value === 'string' && value.length <= 66 && QUANTITY_HEX_RE.test(value);
const record = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const isPlainRecord = (value: unknown): value is Record<string, unknown> => {
  if (!record(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
};
const BLOCK_TAGS = new Set(['latest', 'earliest', 'pending', 'safe', 'finalized']);
const ALLOWED_METHODS = new Set([
  'eth_chainId', 'eth_getBlockByNumber', 'eth_getTransactionCount', 'eth_gasPrice',
  'eth_maxPriorityFeePerGas', 'eth_call', 'eth_estimateGas', 'eth_getCode',
]);
const CALL_BLOCK_KEYS = new Set(['blockHash', 'requireCanonical']);
const INPUT_KEYS = new Set(['method', 'params']);
const TX_KEYS = new Set(['from', 'to', 'data', 'value', 'gas', 'gasPrice', 'maxFeePerGas', 'maxPriorityFeePerGas', 'nonce']);
const TX_QUANTITY_KEYS = ['value', 'gas', 'gasPrice', 'maxFeePerGas', 'maxPriorityFeePerGas', 'nonce'] as const;
const snapshotPlain = (value: unknown, allowed: ReadonlySet<string>): Record<string, unknown> | undefined => {
  try {
    if (!isPlainRecord(value)) return undefined;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value)) {
      if (!allowed.has(key)) return undefined;
      out[key] = value[key];
    }
    return out;
  } catch {
    return undefined;
  }
};
const blockTag = (value: unknown) => quantity(value) || (typeof value === 'string' && BLOCK_TAGS.has(value));
const sanitizeCallBlock = (value: unknown): unknown => {
  if (blockTag(value)) return value;
  const snap = snapshotPlain(value, CALL_BLOCK_KEYS);
  if (!snap || typeof snap.blockHash !== 'string' || !BYTES32_HEX.test(snap.blockHash)
    || (snap.requireCanonical !== undefined && typeof snap.requireCanonical !== 'boolean')) {
    return undefined;
  }
  return snap;
};

export function createSigningReadDispatcher({ client, allowedTargets, maxGas = 30_000_000n }: {
  client: Pick<PublicClient, 'request'>; allowedTargets: readonly Address[]; maxGas?: bigint;
}): (actor: Address, input: unknown) => Promise<Reply> {
  if (maxGas <= 0n || maxGas >= 2n ** 256n || !allowedTargets.every(address)) throw new Error('Invalid signing read configuration');
  const targets = new Set(allowedTargets.map(value => value.toLowerCase()));
  const defaultGasHex = `0x${maxGas.toString(16)}`;
  const target = (value: unknown) => address(value) && targets.has(value.toLowerCase());
  return async (actor, input) => {
    const req = snapshotPlain(input, INPUT_KEYS);
    if (!req || typeof req.method !== 'string') return invalid;
    const method = req.method;
    if (!ALLOWED_METHODS.has(method)) return missing;
    if (!address(actor)) return invalid;
    let params: unknown[];
    try {
      if (req.params !== undefined && !Array.isArray(req.params)) return invalid;
      const rawParams = (req.params ?? []) as unknown[];
      const len = rawParams.length;
      if (!Number.isInteger(len) || len < 0 || len > 2) return invalid;
      params = [];
      for (let i = 0; i < len; i++) params.push(rawParams[i]);
    } catch {
      return invalid;
    }
    let forwarded = params;
    switch (method) {
      case 'eth_chainId':
      case 'eth_gasPrice':
      case 'eth_maxPriorityFeePerGas':
        if (params.length !== 0) return invalid;
        break;
      case 'eth_getBlockByNumber':
        if (params.length !== 2 || !blockTag(params[0]) || params[1] !== false) return invalid;
        break;
      case 'eth_getTransactionCount':
        if (params.length !== 2 || !address(params[0]) || params[0].toLowerCase() !== actor.toLowerCase() || !blockTag(params[1])) return invalid;
        break;
      case 'eth_getCode':
        if (params.length !== 2 || !target(params[0]) || !blockTag(params[1])) return invalid;
        break;
      case 'eth_call':
      case 'eth_estimateGas': {
        if (params.length < 1 || params.length > 2) return invalid;
        const tx = snapshotPlain(params[0], TX_KEYS);
        if (!tx ||
          !address(tx.from) || tx.from.toLowerCase() !== actor.toLowerCase() || !target(tx.to) ||
          (tx.data !== undefined && (typeof tx.data !== 'string' || tx.data.length > 262146 || !OPTIONAL_HEX_BYTES_RE.test(tx.data))) ||
          TX_QUANTITY_KEYS.some(key => tx[key] !== undefined && !quantity(tx[key])) ||
          (tx.gas !== undefined && BigInt(tx.gas as string) > maxGas)) return invalid;
        if (params.length === 2) {
          const second = method === 'eth_call' ? sanitizeCallBlock(params[1]) : (blockTag(params[1]) ? params[1] : undefined);
          if (second === undefined) return invalid;
          forwarded = [{ ...tx, gas: tx.gas ?? defaultGasHex }, second];
        } else {
          forwarded = [{ ...tx, gas: tx.gas ?? defaultGasHex }];
        }
        break;
      }
      default:
        return missing;
    }
    try {
      return {
        result: await (client as { request: (request: { method: string; params: unknown[] }, options: { retryCount: number }) => Promise<unknown> })
          .request({ method, params: forwarded }, { retryCount: 0 }),
      };
    } catch (error) {
      if (method === 'eth_call' || method === 'eth_estimateGas') {
        let cause: unknown = error;
        for (let i = 0; i < 8 && record(cause); i++, cause = cause.cause) {
          if ((cause.code === 3 || (cause.code === -32000 && typeof cause.message === 'string' && EXECUTION_REVERTED_RE.test(cause.message))) &&
            typeof cause.data === 'string' && cause.data.length <= 262146 && OPTIONAL_HEX_BYTES_RE.test(cause.data)) {
            return { error: { code: 3, message: 'Execution reverted', data: cause.data as Hex } };
          }
        }
      }
      return { error: { code: -32603, message: 'Upstream request failed' } };
    }
  };
}
