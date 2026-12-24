import { createHash } from 'node:crypto';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { parser } from 'stream-json';
import { pick } from 'stream-json/filters/pick.js';
import { streamValues } from 'stream-json/streamers/stream-values.js';
import { parseUint256Decimal, parseUint256Hex } from './chain-policy.ts';

/** Inspect a local Anvil dump without assembling its account/history trees or one file-sized string. */
export async function inspectAnvilState(source: Readable, head?: bigint) {
  const hash = createHash('sha256');
  let genesisTimestamp: bigint | undefined;
  let bestBlockNumber: bigint | undefined;
  let containsHead = false;
  await pipeline(
    source,
    async function* (chunks: AsyncIterable<Buffer | Uint8Array | string>) {
      for await (const chunk of chunks) {
        hash.update(chunk);
        yield chunk;
      }
    },
    parser.asStream({ streamValues: false }),
    pick.asStream({ filter: /^(best_block_number|blocks\.\d+\.header)$/ }),
    streamValues.asStream({ numberAsString: true }),
    async values => {
      for await (const { value } of values) {
        const parsedBest = parseUint256Decimal(value);
        if (parsedBest !== undefined) {
          bestBlockNumber = parsedBest;
          continue;
        }
        if (!value || typeof value !== 'object') {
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
