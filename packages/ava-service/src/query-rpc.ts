import { keccak256, type Address, type Hex } from 'viem';

export const ZERO_BLOOM = `0x${'00'.repeat(256)}`;
export const BLOOM_HEX = /^0x[0-9a-fA-F]{512}$/;

const TRANSIENT_RPC_RE = /\b(?:http(?:\s+status)?|status(?:\s+code)?|error(?:\s+code)?)\s*[:=]?\s*(429|503)\b|\b(?:too many requests|service unavailable)\b|rate.?limit|rate exceeded|request count exceeded|compute units/i;
const OUTAGE_STATUS_CODES = new Set([401, 403, 408, 500, 502, 504]);
const OUTAGE_ERR_CODES = new Set(['ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'ENOTFOUND', 'EAI_AGAIN']);
const OUTAGE_TEXT_RE = /\b(?:http(?:\s+status)?|status(?:\s+code)?)\s*[:=]?\s*(401|403|408|500|502|504)\b|\b(?:bad gateway|gateway timeout|internal server error|unauthorized|forbidden|request timeout)\b|ECONNREFUSED|ECONNRESET|ETIMEDOUT|timed?\s*out/i;
const RANGE_LIMIT_RE = /block range|range getLogs|range exceeds|exceeds max|more than .* results|response size exceeded|too many(?! requests)|limited to|not supported|query returned more than/i;
const INVALID_PARAMS_RANGE_RE = /range|block|log|unsupported|not supported|limit|exceed/i;

const ERROR_TEXT_KEYS = ['message', 'shortMessage', 'details'] as const;

export function isTransientRateLimitError(error: unknown): boolean {
  let current: unknown = error;
  for (let depth = 0; depth < 4 && current && typeof current === 'object'; depth += 1) {
    const rec = current as Record<string, unknown>;
    if (rec.status === 429 || rec.status === 503 || rec.code === 429) return true;
    for (const key of ERROR_TEXT_KEYS) {
      if (typeof rec[key] === 'string' && TRANSIENT_RPC_RE.test(rec[key] as string)) return true;
    }
    current = rec.cause;
  }
  return typeof error === 'string' && TRANSIENT_RPC_RE.test(error);
}

export function isRangeLimitError(error: unknown): boolean {
  if (typeof error === 'string') {
    return !TRANSIENT_RPC_RE.test(error) && !OUTAGE_TEXT_RE.test(error) && RANGE_LIMIT_RE.test(error);
  }
  let matched = false;
  let current: unknown = error;
  for (let depth = 0; depth < 4 && current && typeof current === 'object'; depth += 1) {
    const rec = current as Record<string, unknown>;
    if (
      rec.status === 429 || rec.status === 503 || rec.code === 429
      || (typeof rec.status === 'number' && OUTAGE_STATUS_CODES.has(rec.status))
      || rec.code === -32603
      || (typeof rec.code === 'string' && OUTAGE_ERR_CODES.has(rec.code))
    ) {
      return false;
    }
    let hasInvalidParamsRangeText = false;
    for (const key of ERROR_TEXT_KEYS) {
      const text = rec[key];
      if (typeof text !== 'string') continue;
      if (TRANSIENT_RPC_RE.test(text) || OUTAGE_TEXT_RE.test(text)) return false;
      if (RANGE_LIMIT_RE.test(text)) matched = true;
      if (INVALID_PARAMS_RANGE_RE.test(text)) hasInvalidParamsRangeText = true;
    }
    if ((rec.code === -32005 || rec.code === -32602) && hasInvalidParamsRangeText) {
      matched = true;
    }
    current = rec.cause;
  }
  return matched;
}

export interface BloomProbe {
  readonly offset: number;
  readonly mask: number;
}

/** Pre-compute Ethereum yellow-paper 2048-bit logsBloom byte offsets and bitmasks once per watched address. */
export function compileBloomProbes(address: Address): readonly BloomProbe[] {
  const hashHex = keccak256(address.toLowerCase() as Hex).slice(2);
  const probes: BloomProbe[] = [];
  for (let i = 0; i < 6; i += 2) {
    const bitIndex = ((parseInt(hashHex.slice(i * 2, i * 2 + 2), 16) << 8)
      | parseInt(hashHex.slice(i * 2 + 2, i * 2 + 4), 16)) & 2047;
    const bytePos = 255 - (bitIndex >> 3);
    probes.push({ offset: 2 + bytePos * 2, mask: 1 << (bitIndex & 7) });
  }
  return probes;
}

function hexNibble(code: number): number {
  if (code <= 57) return code - 48;
  return code >= 97 ? code - 87 : code - 55;
}

/** Test whether a block's log bloom can contain any watched address. A positive result requires a log read. */
export function anyProbeMatchesBloom(bloomHex: string, compiledProbes: readonly (readonly BloomProbe[])[]): boolean {
  if (bloomHex === ZERO_BLOOM) return false;
  for (const probes of compiledProbes) {
    let matched = true;
    for (const { offset, mask } of probes) {
      const byte = (hexNibble(bloomHex.charCodeAt(offset)) << 4) | hexNibble(bloomHex.charCodeAt(offset + 1));
      if ((byte & mask) === 0) {
        matched = false;
        break;
      }
    }
    if (matched) return true;
  }
  return false;
}
