import { createHash } from 'node:crypto';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { parser } from 'stream-json';
import { pick } from 'stream-json/filters/pick.js';
import { streamValues } from 'stream-json/streamers/stream-values.js';
import { parseUint256Decimal, parseUint256Hex } from './chain-policy.ts';

const BLOCK_INDEX_RE = /^\d+$/;

function isBlockIndex(segment: string | number | null | undefined): boolean {
  return (typeof segment === 'number' && Number.isInteger(segment) && segment >= 0)
    || (typeof segment === 'string' && BLOCK_INDEX_RE.test(segment));
}

/** Inspect a local Anvil dump without assembling its account/history trees or one file-sized string. */
export async function inspectAnvilState(source: Readable, head?: bigint) {
  const hash = createHash('sha256');
  let genesisTimestamp: bigint | undefined;
  let bestBlockNumber: bigint | undefined;
  let containsHead = false;
  const pickedKinds: ('best' | 'header')[] = [];
  let pickedKindIdx = 0;
  await pipeline(
    source,
    async function* (chunks: AsyncIterable<Buffer | Uint8Array | string>) {
      for await (const chunk of chunks) {
        hash.update(chunk);
        yield chunk;
      }
    },
    parser.asStream({ streamValues: false }),
    pick.asStream({
      filter: stack => {
        if (stack.length === 1 && stack[0] === 'best_block_number') {
          pickedKinds.push('best');
          return true;
        }
        if (stack.length === 3 && stack[0] === 'blocks' && isBlockIndex(stack[1]) && stack[2] === 'header') {
          pickedKinds.push('header');
          return true;
        }
        return false;
      },
    }),
    streamValues.asStream({ numberAsString: true }),
    async values => {
      for await (const { value } of values) {
        const kind = pickedKinds[pickedKindIdx++];
        if (pickedKindIdx === pickedKinds.length) {
          pickedKinds.length = 0;
          pickedKindIdx = 0;
        } else if (pickedKindIdx >= 1024 && pickedKindIdx * 2 >= pickedKinds.length) {
          pickedKinds.splice(0, pickedKindIdx);
          pickedKindIdx = 0;
        }
        if (kind === 'best') {
          const parsedBest = parseUint256Decimal(value);
          if (parsedBest !== undefined) bestBlockNumber = parsedBest;
          continue;
        }
        if (kind !== 'header' || !value || typeof value !== 'object' || Array.isArray(value)) {
          continue;
        }
        const number = parseUint256Hex(value.number);
        if (number === undefined) continue;
        if (number === head) containsHead = true;
        if (number === 0n) {
          const parsedTimestamp = parseUint256Hex(value.timestamp);
          if (parsedTimestamp !== undefined) genesisTimestamp = parsedTimestamp;
        }
      }
    },
  );
  return { sha256: hash.digest('hex'), genesisTimestamp, bestBlockNumber, containsHead };
}
