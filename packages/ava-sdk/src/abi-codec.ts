import { deepFreeze } from './validation.js';

const ABI_MUTABILITIES = ['view', 'nonpayable', 'pure', 'payable'] as const;

function decParam(
  p: unknown,
  ev: boolean,
  types: readonly string[],
  structs?: readonly unknown[],
  params?: readonly string[],
): Record<string, unknown> {
  if (typeof p === 'string') {
    const idx = ev && p.endsWith('*');
    const raw = idx ? p.slice(0, -1) : p;
    const s = raw.includes(':') ? raw : params![Number(raw)]!;
    const c = s.lastIndexOf(':');
    const name = s.slice(0, c);
    const type = types[Number(s.slice(c + 1))]!;
    return ev ? { name, type, indexed: idx } : { name, type };
  }
  if (!Array.isArray(p)) return p as Record<string, unknown>;
  const [name, t, comps, idx] = p as [string, number, unknown, number?];
  const out: Record<string, unknown> = { name, type: types[t]!, components: decParams(comps, false, types, structs, params) };
  if (ev) out.indexed = !!idx;
  return out;
}

function decParams(
  spec: unknown,
  ev: boolean,
  types: readonly string[],
  structs?: readonly unknown[],
  params?: readonly string[],
): Record<string, unknown>[] {
  if (spec === '' || spec === undefined || spec === null) return [];
  const resolved = typeof spec === 'number' ? structs![spec] : spec;
  if (!resolved) return [];
  const list = typeof resolved === 'string' ? resolved.split(',') : (resolved as unknown[]);
  return list.map(p => decParam(p, ev, types, structs, params));
}

export function decodeAbi<T>(
  rows: readonly unknown[],
  types: readonly string[],
  structs?: readonly unknown[],
  params?: readonly string[],
): T {
  return deepFreeze(rows.map(row => {
    if (!Array.isArray(row)) return row;
    const [k, a, b, c] = row;
    if (k < 4) return { type: 'function', name: a, inputs: decParams(b, false, types, structs, params), outputs: decParams(c, false, types, structs, params), stateMutability: ABI_MUTABILITIES[k]! };
    if (k < 6) return { type: 'event', name: a, inputs: decParams(b, true, types, structs, params), anonymous: k === 5 };
    if (k === 6) return { type: 'error', name: a, inputs: decParams(b, false, types, structs, params) };
    return { type: 'constructor', inputs: decParams(a, false, types, structs, params), stateMutability: k === 8 ? 'payable' : 'nonpayable' };
  })) as T;
}
