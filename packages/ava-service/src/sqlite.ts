import { DatabaseSync } from 'node:sqlite';

export interface WalDatabaseOptions {
  /** Use synchronous 'NORMAL' for rebuildable indexes by default and 'FULL' for primary state stores. */
  readonly synchronous?: 'NORMAL' | 'FULL';
}

/** Open a SQLite database with the standard WAL durability and concurrency pragmas. */
export function openWalDatabase(databasePath: string, options?: WalDatabaseOptions): DatabaseSync {
  const synchronous = options?.synchronous ?? 'NORMAL';
  if (synchronous !== 'NORMAL' && synchronous !== 'FULL') {
    throw new RangeError(`Invalid SQLite synchronous mode: ${String(synchronous)}`);
  }
  const db = new DatabaseSync(databasePath);
  try {
    db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = ${synchronous};
    `);
  } catch (error) {
    try { db.close(); } catch { /* ignore close error during failed open */ }
    throw error;
  }
  return db;
}

/** Try to truncate the WAL on the final open handle before close. */
export function tryCheckpointWalTruncate(db: DatabaseSync): void {
  try {
    db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  } catch {
    /* Continue closing the database if the checkpoint fails. */
  }
}

/** Run a synchronous write in one BEGIN IMMEDIATE transaction and roll it back on error. */
export function inImmediateTxn<T>(db: DatabaseSync, action: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = action();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    try { db.exec('ROLLBACK'); } catch { /* already rolled back */ }
    throw error;
  }
}

/** Prepare and cache a SQLite statement in a bounded LRU map. */
export function prepareCachedStatement(
  db: DatabaseSync,
  cache: Map<string, ReturnType<DatabaseSync['prepare']>>,
  sql: string,
  maxSize: number,
): ReturnType<DatabaseSync['prepare']> {
  if (!Number.isSafeInteger(maxSize) || maxSize < 0) {
    throw new RangeError('maxSize must be a non-negative safe integer');
  }
  if (maxSize === 0) return db.prepare(sql);
  const hit = cache.get(sql);
  if (hit) {
    cache.delete(sql);
    cache.set(sql, hit);
    return hit;
  }
  const stmt = db.prepare(sql);
  while (cache.size >= maxSize) {
    const oldest = cache.keys().next().value;
    if (oldest === undefined) break;
    cache.delete(oldest);
  }
  cache.set(sql, stmt);
  return stmt;
}

/** Encode a JSON-serializable pagination cursor payload as base64url. */
export function encodeCursorPayload(payload: unknown): string {
  return Buffer.from(JSON.stringify(payload)).toString('base64url');
}

/** Decode a base64url JSON cursor. Invalid or oversized cursors throw. */
export function decodeCursorPayload(raw: string, maxLength: number): unknown {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > maxLength) {
    throw new Error('Invalid cursor length');
  }
  return JSON.parse(Buffer.from(raw, 'base64url').toString('utf8'));
}
