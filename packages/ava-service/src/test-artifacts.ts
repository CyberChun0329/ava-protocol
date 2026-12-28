import { createHash, randomUUID } from 'node:crypto';
import { createReadStream, createWriteStream } from 'node:fs';
import { link, lstat, mkdir, readdir, readFile, rm, rmdir, unlink } from 'node:fs/promises';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { createGzip, createGunzip } from 'node:zlib';

export const artifactLimitBytes = 31_000_000_000;

const DISK_WALK_CONCURRENCY = 32;

async function measureDiskUsageBytes(roots: readonly string[]): Promise<number> {
  const seenInodes = new Set<string>();
  const stack: string[] = [...roots];
  let total = 0;
  let active = 0;
  let hasError = false;
  let firstError: unknown;

  await new Promise<void>((resolveWalk, rejectWalk) => {
    const finishIfIdle = () => {
      if (active === 0 && (hasError || stack.length === 0)) {
        if (hasError) rejectWalk(firstError);
        else resolveWalk();
      }
    };
    const visit = async (current: string) => {
      let stats;
      try {
        stats = await lstat(current);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') return;
        throw error;
      }
      if (hasError) return;
      const inodeKey = `${stats.dev}:${stats.ino}`;
      if (seenInodes.has(inodeKey)) return;
      seenInodes.add(inodeKey);
      const entryBytes = typeof stats.blocks === 'number' && Number.isFinite(stats.blocks) && stats.blocks >= 0
        ? stats.blocks * 512
        : stats.size;
      total += entryBytes;
      if (stats.isDirectory()) {
        let entries: string[];
        try {
          entries = await readdir(current);
        } catch (error) {
          const code = (error as NodeJS.ErrnoException).code;
          if (code === 'ENOENT' || code === 'ENOTDIR') return;
          throw error;
        }
        if (hasError) return;
        for (const name of entries) {
          stack.push(join(current, name));
        }
      }
    };
    const pump = () => {
      if (hasError) {
        finishIfIdle();
        return;
      }
      while (active < DISK_WALK_CONCURRENCY && stack.length > 0) {
        const current = stack.pop()!;
        active += 1;
        void visit(current).then(
          () => {
            active -= 1;
            pump();
          },
          (error) => {
            if (!hasError) {
              hasError = true;
              firstError = error;
            }
            active -= 1;
            finishIfIdle();
          },
        );
      }
      finishIfIdle();
    };
    pump();
  });
  return total;
}

/** Check disk usage in .local and .tmp without deleting previous results. */
export async function assertArtifactCapacity(projectRoot: string, limitBytes = artifactLimitBytes) {
  const bytes = await measureDiskUsageBytes([
    resolve(projectRoot, '.local'),
    resolve(projectRoot, '.tmp'),
  ]);
  if (!Number.isSafeInteger(bytes) || bytes >= limitBytes) {
    throw new Error(`Artifact capacity reached (${bytes} bytes; limit ${limitBytes} bytes). Existing data was preserved; review .local and .tmp before starting another check.`);
  }
  return bytes;
}

function isInsideDirectory(candidate: string, base: string): boolean {
  const rel = relative(base, candidate);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

/** Standalone checks share three directories. A failed run keeps its directory for inspection. */
export async function beginTestArtifacts(projectRoot: string, limitBytes = artifactLimitBytes) {
  const previous = process.env.AVA_TEST_OUTPUT_ROOT;
  if (previous) {
    const directory = resolve(previous);
    if (
      isInsideDirectory(directory, resolve(projectRoot, '.local'))
      || isInsideDirectory(directory, resolve(projectRoot, '.tmp'))
    ) {
      await assertArtifactCapacity(projectRoot, limitBytes);
    }
    await mkdir(directory, { recursive: true, mode: 0o700 });
    return { directory, owned: false, finish: async () => {} };
  }
  await assertArtifactCapacity(projectRoot, limitBytes);
  const parent = resolve(projectRoot, '.tmp/test-runs');
  await mkdir(parent, { recursive: true, mode: 0o700 });
  let directory: string | undefined;
  for (let i = 1; i <= 3; i++) {
    const candidate = resolve(parent, `run-${i}`);
    try {
      await mkdir(candidate, { mode: 0o700 });
      directory = candidate;
      break;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
  }
  if (!directory) {
    throw new Error('3 retained or active test runs occupy .tmp/test-runs. Review them before starting another check; no evidence was removed.');
  }
  console.log(`Test artifacts: ${directory}`);
  process.env.AVA_TEST_OUTPUT_ROOT = directory;
  const ownedDirectory = directory;
  let finishing: Promise<void> | undefined;
  return {
    directory: ownedDirectory,
    owned: true,
    finish(passed: boolean) {
      return finishing ??= (async () => {
        try {
          if (passed) {
            await rm(ownedDirectory, { recursive: true, force: true, maxRetries: 3 });
          } else {
            try {
              await rmdir(ownedDirectory);
            } catch (error) {
              const code = (error as NodeJS.ErrnoException).code;
              if (code === 'ENOTEMPTY' || code === 'EEXIST') {
                console.error(`Check artifacts retained for diagnosis: ${ownedDirectory}`);
              } else if (code !== 'ENOENT') {
                throw error;
              }
            }
          }
        } finally {
          if (process.env.AVA_TEST_OUTPUT_ROOT === ownedDirectory) {
            if (previous === undefined) delete process.env.AVA_TEST_OUTPUT_ROOT;
            else process.env.AVA_TEST_OUTPUT_ROOT = previous;
          }
        }
      })();
    },
  };
}

/** Compact a closed synthetic test checkpoint without changing its exact replay bytes. */
async function archiveState(statePath: string) {
  const before = await lstat(statePath);
  if (!before.isFile()) throw new Error('Test checkpoint must be a regular file');
  const checkpointPath = `${statePath}.checkpoint.json`;
  const checkpointBytes = await readFile(checkpointPath);
  const checkpoint: unknown = JSON.parse(checkpointBytes.toString('utf8'));
  // Keep this module self-contained (no sibling imports) for isolated launcher fixtures.
  if (checkpoint === null || typeof checkpoint !== 'object' || Array.isArray(checkpoint)
    || !('status' in checkpoint) || checkpoint.status !== 'saved'
    || !('sha256' in checkpoint) || typeof checkpoint.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(checkpoint.sha256)) {
    throw new Error('Test checkpoint is not sealed');
  }
  const temporary = `${statePath}.gz.${randomUUID()}.tmp`;
  try {
    const originalHash = createHash('sha256');
    await pipeline(
      createReadStream(statePath),
      async function* (chunks: AsyncIterable<Buffer | Uint8Array | string>) {
        for await (const chunk of chunks) {
          originalHash.update(chunk);
          yield chunk;
        }
      },
      createGzip(),
      createWriteStream(temporary, { flags: 'wx', mode: 0o600 }),
    );
    const restoredHash = createHash('sha256');
    await pipeline(createReadStream(temporary), createGunzip(), async chunks => {
      for await (const chunk of chunks) restoredHash.update(chunk);
    });
    if (originalHash.digest('hex') !== checkpoint.sha256 || restoredHash.digest('hex') !== checkpoint.sha256) {
      throw new Error('Test archive does not match its checkpoint');
    }
    const after = await lstat(statePath);
    if (before.ino !== after.ino || before.size !== after.size || before.mtimeMs !== after.mtimeMs
      || !checkpointBytes.equals(await readFile(checkpointPath))) {
      throw new Error('Test checkpoint changed while archiving');
    }
    // An exclusive link publishes the complete archive without replacing an existing one.
    await link(temporary, `${statePath}.gz`);
    await unlink(statePath);
  } finally {
    await rm(temporary, { force: true });
  }
}

/** Close test resources and archive/clean artifacts only after a passing run. */
export async function finishTestArtifacts({ passed, close, statePath, consumer }: {
  passed: boolean;
  close: () => Promise<unknown>;
  statePath?: string;
  consumer?: string;
}) {
  await close();
  if (!passed) return;
  if (statePath) await archiveState(statePath);
  if (consumer) await rm(resolve(consumer, 'node_modules'), { recursive: true, force: true, maxRetries: 3 });
}

