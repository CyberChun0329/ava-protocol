import assert from 'node:assert/strict';
import { zeroAddress, type Abi, type AbiFunction, type AbiParameter } from 'viem';

export function emptyForParam(p: AbiParameter): unknown {
  if (p.type.endsWith('[]')) return [];
  if ('components' in p) return Object.fromEntries(p.components.map(c => [c.name, emptyForParam(c)]));
  if (p.type === 'address') return zeroAddress;
  if (p.type === 'bool') return false;
  if (p.type === 'string') return '';
  if (p.type === 'bytes') return '0x';
  if (p.type.startsWith('bytes')) return `0x${'00'.repeat(Number(p.type.slice(5)))}`;
  return 0n;
}

export function defaultResult(abi: Abi, functionName: string): unknown {
  const item = abi.find((i): i is AbiFunction => i.type === 'function' && i.name === functionName);
  assert.ok(item, `missing ABI function ${functionName}`);
  const vals = item.outputs.map(emptyForParam);
  return vals.length === 1 ? vals[0] : vals;
}
