import { constants as fsConstants } from 'node:fs';
import { lstat, open, readlink, realpath } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

const MAX_SYMLINK_HOPS = 64;

function isOutside(rootDirectory: string, targetPath: string): boolean {
  const delta = relative(rootDirectory, targetPath);
  return delta === '..' || delta.startsWith(`..${sep}`) || isAbsolute(delta);
}

function splitRawSegments(rawPath: string): string[] {
  return rawPath.split(sep).filter(Boolean);
}

function stripAbsolutePrefix(rawPath: string, prefix: string): string[] | undefined {
  const normalizedRaw = sep === '/' ? rawPath.replace(/\/+/g, '/') : rawPath;
  const cleanPrefix = prefix.length > 1 && prefix.endsWith(sep) ? prefix.slice(0, -1) : prefix;
  if (normalizedRaw === cleanPrefix) return [];
  const prefixWithSep = cleanPrefix === sep ? sep : `${cleanPrefix}${sep}`;
  if (normalizedRaw.startsWith(prefixWithSep)) {
    return splitRawSegments(normalizedRaw.slice(prefixWithSep.length));
  }
  return undefined;
}

/**
 * If realpath() fails, walk the POSIX path one component at a time to check containment.
 * Expand each symlink before resolving the next `..`, as the kernel does.
 */
async function escapesProjectOnUnresolvedPath(
  rootDirectory: string,
  cwd: string,
  inputPath: string,
): Promise<boolean> {
  let pending: string[];
  if (isAbsolute(inputPath)) {
    const stripped = stripAbsolutePrefix(inputPath, rootDirectory) ?? stripAbsolutePrefix(inputPath, cwd);
    if (stripped === undefined) return true;
    pending = stripped;
  } else {
    pending = splitRawSegments(inputPath);
  }
  let current = rootDirectory;
  let symlinkHops = 0;

  while (pending.length > 0) {
    const part = pending.shift()!;
    if (part === '.') continue;
    if (part === '..') {
      current = dirname(current);
      if (isOutside(rootDirectory, current)) return true;
      continue;
    }
    const next = join(current, part);
    let info;
    try {
      info = await lstat(next);
    } catch (error) {
      const code = (error as { code?: unknown } | null)?.code;
      if (code === 'ENOENT' || code === 'ENOTDIR') {
        return isOutside(rootDirectory, resolve(next, ...pending));
      }
      return true;
    }
    if (!info.isSymbolicLink()) {
      current = next;
      continue;
    }
    symlinkHops += 1;
    if (symlinkHops > MAX_SYMLINK_HOPS) return true;
    let linkTarget: string;
    try {
      linkTarget = await readlink(next);
    } catch {
      return true;
    }
    if (isAbsolute(linkTarget)) {
      const stripped = stripAbsolutePrefix(linkTarget, rootDirectory) ?? stripAbsolutePrefix(linkTarget, cwd);
      if (stripped === undefined) return true;
      current = rootDirectory;
      if (stripped.length > 0) pending.unshift(...stripped);
    } else {
      const targetParts = splitRawSegments(linkTarget);
      if (targetParts.length > 0) pending.unshift(...targetParts);
    }
  }
  return isOutside(rootDirectory, current);
}

/** Resolve a file path and enforce symlink-safe containment inside process.cwd(). */
export async function resolveContainedProjectPath(
  inputPath: string,
  errorMessage: string,
): Promise<{ rootDirectory: string; target: string }> {
  const cwd = process.cwd();
  const rootDirectory = await realpath(cwd);
  let target: string;
  try {
    target = await realpath(inputPath);
  } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    if (code === 'ELOOP' || await escapesProjectOnUnresolvedPath(rootDirectory, cwd, inputPath)) {
      throw new Error(errorMessage);
    }
    throw error;
  }
  if (isOutside(rootDirectory, target)) {
    throw new Error(errorMessage);
  }
  return { rootDirectory, target };
}

export class BoundedFileReadError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'BoundedFileReadError';
  }
}

/** Open and read a regular UTF-8 file with O_NONBLOCK (and optional O_NOFOLLOW) up to maxBytes. */
export async function readBoundedRegularFile(
  filePath: string,
  maxBytes: number,
  options: { readonly noFollow?: boolean; readonly errorMessage?: string } = {},
): Promise<string> {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw new RangeError('maxBytes must be a nonnegative safe integer');
  }
  const flags = fsConstants.O_RDONLY
    | (options.noFollow ? (fsConstants.O_NOFOLLOW ?? 0) : 0)
    | (fsConstants.O_NONBLOCK ?? 0);
  const rejectMessage = options.errorMessage ?? 'Path must be a regular file within size limit';
  let handle: Awaited<ReturnType<typeof open>>;
  try {
    handle = await open(filePath, flags);
  } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    if (code === 'ELOOP' || code === 'EISDIR' || code === 'ENXIO' || code === 'EOPNOTSUPP') {
      throw new BoundedFileReadError(rejectMessage, { cause: error });
    }
    throw error;
  }
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.size > maxBytes) {
      throw new BoundedFileReadError(rejectMessage);
    }
    const chunks: Buffer[] = [];
    let total = 0;
    const scratch = Buffer.allocUnsafe(Math.min(64 * 1024, maxBytes + 1));
    while (true) {
      const { bytesRead } = await handle.read(scratch, 0, scratch.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        throw new BoundedFileReadError(rejectMessage);
      }
      chunks.push(Buffer.from(scratch.subarray(0, bytesRead)));
    }
    return Buffer.concat(chunks, total).toString('utf8');
  } finally {
    await handle.close();
  }
}
