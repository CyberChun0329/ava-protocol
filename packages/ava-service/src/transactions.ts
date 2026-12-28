import type { DatabaseSync } from 'node:sqlite';
import { getAddress, isAddress, keccak256, parseTransaction, recoverTransactionAddress, serializeTransaction,
  TransactionNotFoundError, TransactionReceiptNotFoundError, zeroAddress,
  type Address, type Hex, type PublicClient, type TransactionSerialized } from 'viem';

import { classifyReceiptPlacement, hasDeployedContractCode, type TransactionRecord } from '@ava-protocol/sdk';
import { CONTROL_CHAR_RE, HEX_BYTES_RE, MAX_SAFE_BIGINT, isBytes32Hex, normalizeChainPin, parseUint256Hex, sameBlockHash } from './chain-policy.ts';
import { inImmediateTxn, openWalDatabase } from './sqlite.ts';
import { WorkQueue } from './work-queue.ts';
export type { TransactionRecord } from '@ava-protocol/sdk';

export class TransactionValidationError extends Error {}
export class TransactionConflictError extends Error {}

const SECP256K1_HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;
const MAX_RAW_TX_HEX_LEN = 2 + 128 * 1024 * 2;
const REPLACEMENT_RECEIPT_CONCURRENCY = 4;
const MAX_REPLACEMENTS_PER_NONCE = 64;

type StoredTransaction = {
  hash: Hex; raw: Hex; sender: Address; target: Address; nonce: string;
  status: TransactionRecord['status']; block_number: string | null; block_hash: Hex | null;
  confirmations: number; error: string | null; updated_at: string; superseded_by?: string | null;
};
type TransactionObservation = {
  record: TransactionRecord;
  row: StoredTransaction;
  unavailable?: 'chain' | 'transaction';
};
type Context = { chainId: number; genesisHash: Hex; anchorBlock?: string; targets: string[]; confirmations: number };

function effectiveMaxFee(parsed: ReturnType<typeof parseTransaction>): bigint {
  if (parsed.type === 'eip1559') return parsed.maxFeePerGas ?? 0n;
  return parsed.gasPrice ?? 0n;
}

function effectivePriorityFee(parsed: ReturnType<typeof parseTransaction>): bigint {
  if (parsed.type === 'eip1559') return parsed.maxPriorityFeePerGas ?? 0n;
  return parsed.gasPrice ?? 0n;
}

/** Relays caller-signed bytes and tracks chain receipts. The caller owns signing and intent verification. */
export class AvaTransactions {
  private readonly client: PublicClient;
  private readonly db: DatabaseSync;
  private readonly targets: string[];
  private readonly targetSet: ReadonlySet<string>;
  private readonly requiredConfirmations: number;
  private readonly chainId: number;
  private readonly expectedGenesisHash?: Hex;
  private readonly chainAnchorBlock: bigint;
  private readonly allowSourceExpansion: boolean;
  private readonly minReplacementBumpPercent: number;
  private readonly operations: WorkQueue;
  private readonly stmtContext: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtInsertContext: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtUpdateContext: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtLookup: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtByHash: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtInsertKey: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtUpdateKeyHash: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtRootHash: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtCountSenderNonceOthers: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtSenderNonceHashes: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtBySenderNonce: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtInsertTx: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtUpdateStatus: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtUpdateFull: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtSupersedeOthers: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtClearSuperseded: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtRebindSenderNonceKeys: ReturnType<DatabaseSync['prepare']>;
  private boundGenesisHash?: Hex;
  private inFlightOps = 0;
  private readonly drainWaiters = new Set<() => void>();

  constructor(options: { client: PublicClient; databasePath: string; allowedTargets: Address[]; confirmations?: number;
    concurrency?: number; maxPending?: number; allowSourceExpansion?: boolean;
    chainId?: number; expectedGenesisHash?: Hex; chainAnchorBlock?: bigint;
    minReplacementBumpPercent?: number }) {
    this.operations = new WorkQueue(options.concurrency ?? 8, options.maxPending ?? 64);
    this.client = options.client;
    this.requiredConfirmations = options.confirmations ?? 1;
    this.chainId = options.chainId ?? 31337;
    if (!Number.isSafeInteger(this.chainId) || this.chainId < 1) {
      throw new TransactionValidationError('chainId must be a positive safe integer');
    }
    this.minReplacementBumpPercent = options.minReplacementBumpPercent ?? 10;
    if (!Number.isSafeInteger(this.minReplacementBumpPercent) || this.minReplacementBumpPercent < 0 || this.minReplacementBumpPercent > 1000) {
      throw new TransactionValidationError('minReplacementBumpPercent must be an integer between 0 and 1000');
    }
    const pin = normalizeChainPin(
      { expectedGenesisHash: options.expectedGenesisHash, chainAnchorBlock: options.chainAnchorBlock },
      message => new TransactionValidationError(message),
    );
    this.expectedGenesisHash = pin.expectedGenesisHash;
    this.chainAnchorBlock = pin.chainAnchorBlock;
    this.allowSourceExpansion = options.allowSourceExpansion === true;
    if (!Number.isSafeInteger(this.requiredConfirmations) || this.requiredConfirmations < 1) {
      throw new TransactionValidationError('confirmations must be a positive safe integer');
    }
    if (!options.allowedTargets.length || options.allowedTargets.some(target =>
      !isAddress(target) || target.toLowerCase() === zeroAddress)) {
      throw new TransactionValidationError('allowedTargets must contain nonzero contract addresses');
    }
    this.targets = [...new Set(options.allowedTargets.map(target => getAddress(target).toLowerCase()))].sort();
    this.targetSet = new Set(this.targets);
    this.db = openWalDatabase(options.databasePath, { synchronous: 'FULL' });
    try {
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS t_meta (id TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS t_transactions (
          hash TEXT PRIMARY KEY, raw TEXT NOT NULL, sender TEXT NOT NULL,
          target TEXT NOT NULL, nonce TEXT NOT NULL, status TEXT NOT NULL,
          block_number TEXT, block_hash TEXT, confirmations INTEGER NOT NULL DEFAULT 0,
          error TEXT, updated_at TEXT NOT NULL, superseded_by TEXT
        );
        CREATE TABLE IF NOT EXISTS t_keys (key TEXT PRIMARY KEY, hash TEXT NOT NULL);
      `);
      this.migrateLegacyTransactionsTable();
      this.db.exec(`
        CREATE INDEX IF NOT EXISTS t_transactions_sender_nonce ON t_transactions(sender, nonce);
        CREATE INDEX IF NOT EXISTS t_keys_hash ON t_keys(hash);
      `);
      this.stmtContext = this.db.prepare("SELECT value FROM t_meta WHERE id = 'context'");
      this.stmtInsertContext = this.db.prepare("INSERT OR IGNORE INTO t_meta (id, value) VALUES ('context', ?)");
      this.stmtUpdateContext = this.db.prepare("UPDATE t_meta SET value = ? WHERE id = 'context'");
      this.stmtLookup = this.db.prepare('SELECT t.* FROM t_transactions t JOIN t_keys k ON t.hash = k.hash WHERE k.key = ?');
      this.stmtByHash = this.db.prepare('SELECT * FROM t_transactions WHERE hash = ?');
      this.stmtInsertKey = this.db.prepare('INSERT OR IGNORE INTO t_keys (key, hash) VALUES (?, ?)');
      this.stmtUpdateKeyHash = this.db.prepare('UPDATE t_keys SET hash = ? WHERE key = ?');
      this.stmtRootHash = this.db.prepare('SELECT hash FROM t_transactions WHERE sender = ? AND nonce = ? ORDER BY rowid ASC LIMIT 1');
      this.stmtCountSenderNonceOthers = this.db.prepare('SELECT COUNT(*) AS count FROM t_transactions WHERE sender = ? AND nonce = ? AND hash != ?');
      this.stmtSenderNonceHashes = this.db.prepare('SELECT hash FROM t_transactions WHERE sender = ? AND nonce = ? AND hash != ? ORDER BY rowid DESC');
      this.stmtBySenderNonce = this.db.prepare('SELECT * FROM t_transactions WHERE sender = ? AND nonce = ? AND superseded_by IS NULL');
      this.stmtInsertTx = this.db.prepare(`INSERT OR IGNORE INTO t_transactions
        (hash, raw, sender, target, nonce, status, updated_at, superseded_by) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`);
      this.stmtUpdateStatus = this.db.prepare('UPDATE t_transactions SET status = ?, error = ?, updated_at = ? WHERE hash = ?');
      this.stmtUpdateFull = this.db.prepare(`UPDATE t_transactions
        SET status = ?, block_number = ?, block_hash = ?, confirmations = ?, error = ?, updated_at = ?
        WHERE hash = ?`);
      this.stmtSupersedeOthers = this.db.prepare('UPDATE t_transactions SET superseded_by = ? WHERE sender = ? AND nonce = ? AND hash != ?');
      this.stmtClearSuperseded = this.db.prepare('UPDATE t_transactions SET superseded_by = NULL WHERE hash = ?');
      this.stmtRebindSenderNonceKeys = this.db.prepare(
        'UPDATE t_keys SET hash = ? WHERE hash IN (SELECT hash FROM t_transactions WHERE sender = ? AND nonce = ?)',
      );
      const context = this.context();
      if (context) {
        this.assertContextCompatible(context, this.expectedGenesisHash);
      }
    } catch (error) {
      try { this.db.close(); } catch { /* ignore */ }
      throw error;
    }
  }

  submit(idempotencyKey: string, serializedTransaction: Hex, options: { signal?: AbortSignal } = {}): Promise<TransactionRecord> {
    return this.trackOp(async () => {
      const { raw, hash } = this.parseSignedInput(idempotencyKey, serializedTransaction);
      let decoded: { parsed: ReturnType<typeof parseTransaction>; from: Address; to: Address } | undefined;
      const initial = this.resolveSubmitState(idempotencyKey, hash);
      let lockKey = initial.lockKey;
      // Decode a new submission under bounded admission before selecting its sender-and-nonce queue key.
      if (initial.kind === 'none') {
        decoded = await this.operations.run(() => this.decodeAndValidateSigned(raw), { signal: options.signal });
        const origin = this.stmtRootHash.get(decoded.from, String(decoded.parsed.nonce)) as { hash: Hex } | undefined;
        if (origin) lockKey = origin.hash;
      }
      while (true) {
        const outcome = await this.forTransaction(
          lockKey,
          () => this.submitSigned(idempotencyKey, raw, hash, lockKey, decoded),
          options.signal,
        );
        if (outcome.kind === 'done') return outcome.record;
        lockKey = outcome.lockKey;
      }
    });
  }

  /** Refresh the existing key and resend its exact signed bytes if the chain context permits recovery. */
  recover(idempotencyKey: string, serializedTransaction: Hex, options: { signal?: AbortSignal } = {}): Promise<TransactionRecord> {
    return this.trackOp(async () => {
      const { raw, hash } = this.parseSignedInput(idempotencyKey, serializedTransaction);
      let { lockKey } = this.resolveSubmitState(idempotencyKey, hash);
      while (true) {
        const outcome = await this.forTransaction(
          lockKey,
          () => this.recoverLocked(idempotencyKey, raw, hash, lockKey),
          options.signal,
        );
        if (outcome.kind === 'done') return outcome.record;
        lockKey = outcome.lockKey;
      }
    });
  }

  private async recoverLocked(
    idempotencyKey: string,
    raw: Hex,
    hash: Hex,
    heldLockKey: Hex,
  ): Promise<{ kind: 'done'; record: TransactionRecord } | { kind: 'relock'; lockKey: Hex }> {
    const existing = this.lookup(idempotencyKey);
    if (!existing) throw new TransactionValidationError('Recovery requires an existing transaction key');
    const canonicalLock = this.lockKeyForRow(existing);
    if (canonicalLock !== heldLockKey) {
      return { kind: 'relock', lockKey: canonicalLock };
    }
    return { kind: 'done', record: await this.recoverLockedRow(idempotencyKey, existing, raw, hash) };
  }

  private async recoverLockedRow(idempotencyKey: string, existing: StoredTransaction, raw: Hex, hash: Hex): Promise<TransactionRecord> {
    if (existing.raw !== raw || existing.hash !== hash) {
      throw new TransactionConflictError('Recovery requires the original signed bytes and transaction hash');
    }
    const { record: observed, row: latestRow, unavailable } = await this.observeRow(idempotencyKey, existing);
    // Explicit recovery can only resend the same bytes, and only on the bound chain.
    if (unavailable === 'chain') return observed;
    // A pending record with a block hash already has a canonical receipt. Wait for the required depth.
    if (observed.status === 'confirmed' || observed.status === 'reverted' || observed.blockHash) return observed;
    await this.assertDeployedTarget(latestRow.target);
    return this.broadcast(idempotencyKey, latestRow);
  }

  /**
   * Replace an unmined transaction at a higher fee for the same sender, nonce and target. The caller checks
   * calldata and value. Track both hashes so the canonical receipt determines the key and its aliases.
   */
  replace(idempotencyKey: string, serializedTransaction: Hex, options: { signal?: AbortSignal } = {}): Promise<TransactionRecord> {
    return this.trackOp(async () => {
      const { raw, hash: newHash } = this.parseSignedInput(idempotencyKey, serializedTransaction);
      const initial = this.lookup(idempotencyKey);
      if (!initial) throw new TransactionValidationError('Replacement requires an existing transaction key');
      const lockKey = this.lockKeyForRow(initial);
      return this.forTransaction(lockKey, async () => {
        const looked = this.lookup(idempotencyKey);
        if (!looked) throw new TransactionValidationError('Replacement requires an existing transaction key');
        // Apply fee and receipt checks to the currently active transaction for this sender and nonce, including through aliases.
        const existing = (this.stmtBySenderNonce.get(looked.sender, looked.nonce) as StoredTransaction | undefined) ?? looked;
        if (existing.raw === raw || existing.hash === newHash) {
          if (looked.hash !== existing.hash) {
            this.stmtUpdateKeyHash.run(existing.hash, idempotencyKey);
          }
          return this.recoverLockedRow(idempotencyKey, existing, raw, newHash);
        }
        const { parsed: nextParsed, from, to } = await this.decodeAndValidateSigned(raw);
        if (from.toLowerCase() !== existing.sender.toLowerCase()
          || String(nextParsed.nonce) !== existing.nonce
          || to.toLowerCase() !== existing.target.toLowerCase()) {
          throw new TransactionConflictError('Replacement transaction must match original sender, nonce, and target');
        }
        const prevParsed = parseTransaction(existing.raw as TransactionSerialized);
        const prevMax = effectiveMaxFee(prevParsed);
        const nextMax = effectiveMaxFee(nextParsed);
        const prevPriority = effectivePriorityFee(prevParsed);
        const nextPriority = effectivePriorityFee(nextParsed);
        const bump = BigInt(this.minReplacementBumpPercent);
        const minNextMax = (prevMax * (100n + bump) + 99n) / 100n;
        const minNextPriority = (prevPriority * (100n + bump) + 99n) / 100n;
        if (nextMax <= prevMax || nextMax < minNextMax
          || nextPriority <= prevPriority || nextPriority < minNextPriority) {
          throw new TransactionValidationError(
            `Replacement transaction must strictly increase fee parameters by at least ${this.minReplacementBumpPercent}%`,
          );
        }
        const { record: observed, unavailable } = await this.observeRow(idempotencyKey, existing);
        if (unavailable) throw new Error('Transaction verification unavailable');
        if (observed.status === 'confirmed' || observed.status === 'reverted' || observed.blockHash) {
          throw new TransactionConflictError('Transaction is already mined and cannot be replaced');
        }
        await this.assertDeployedTarget(to);
        const nextRow: StoredTransaction = {
          hash: newHash, raw, sender: from, target: to, nonce: String(nextParsed.nonce),
          status: 'unknown', block_number: null, block_hash: null, confirmations: 0,
          error: null, updated_at: new Date().toISOString(), superseded_by: null,
        };
        inImmediateTxn(this.db, () => {
          const activeNow = this.stmtBySenderNonce.get(existing.sender, existing.nonce) as StoredTransaction | undefined;
          if (!activeNow || activeNow.hash !== existing.hash) {
            throw new TransactionConflictError('Transaction state changed concurrently during replacement');
          }
          if (this.stmtByHash.get(newHash)) {
            throw new TransactionConflictError('Replacement transaction hash already exists');
          }
          const priorCount = Number((this.stmtCountSenderNonceOthers.get(existing.sender, existing.nonce, existing.hash) as { count: number }).count);
          if (priorCount >= MAX_REPLACEMENTS_PER_NONCE) {
            throw new TransactionConflictError('Too many replacement transactions for this sender nonce');
          }
          this.stmtInsertTx.run(nextRow.hash, nextRow.raw, nextRow.sender, nextRow.target, nextRow.nonce, nextRow.status, nextRow.updated_at);
          this.promoteActiveHash(newHash, existing.sender, existing.nonce, false);
        });
        return this.broadcast(idempotencyKey, nextRow);
      }, options.signal);
    });
  }

  private migrateLegacyTransactionsTable(): void {
    const stmtSchema = this.db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 't_transactions'");
    const readSchema = () => stmtSchema.get() as { sql?: string } | undefined;
    const needsMigration = (sql: string | undefined) => {
      if (!sql) return undefined;
      const hasLegacyUnique = /UNIQUE\s*\(\s*sender\s*,\s*nonce\s*\)/i.test(sql);
      const hasSuperseded = /\bsuperseded_by\b/i.test(sql);
      return (!hasLegacyUnique && hasSuperseded) ? undefined : { hasSuperseded };
    };
    if (!needsMigration(readSchema()?.sql)) return;
    inImmediateTxn(this.db, () => {
      const migration = needsMigration(readSchema()?.sql);
      if (!migration) return;
      this.db.exec(`
        CREATE TABLE t_transactions_v2 (
          hash TEXT PRIMARY KEY, raw TEXT NOT NULL, sender TEXT NOT NULL,
          target TEXT NOT NULL, nonce TEXT NOT NULL, status TEXT NOT NULL,
          block_number TEXT, block_hash TEXT, confirmations INTEGER NOT NULL DEFAULT 0,
          error TEXT, updated_at TEXT NOT NULL, superseded_by TEXT
        );
        INSERT INTO t_transactions_v2 (
          hash, raw, sender, target, nonce, status, block_number, block_hash, confirmations, error, updated_at, superseded_by
        )
        SELECT hash, raw, sender, target, nonce, status, block_number, block_hash, confirmations, error, updated_at, ${migration.hasSuperseded ? 'superseded_by' : 'NULL'}
        FROM t_transactions;
        DROP TABLE t_transactions;
        ALTER TABLE t_transactions_v2 RENAME TO t_transactions;
      `);
    });
  }

  private async decodeAndValidateSigned(raw: Hex): Promise<{ parsed: ReturnType<typeof parseTransaction>; from: Address; to: Address }> {
    let parsed: ReturnType<typeof parseTransaction>;
    let from: Address;
    try {
      parsed = parseTransaction(raw);
      if (parsed.type !== 'legacy' && parsed.type !== 'eip2930' && parsed.type !== 'eip1559') {
        throw new TransactionValidationError('Only legacy, EIP-2930 and EIP-1559 signed calls are supported');
      }
      // Check canonical low-s encoding before recovering the sender address.
      const r = parseUint256Hex(parsed.r);
      const s = parseUint256Hex(parsed.s);
      if (r === undefined || r === 0n || s === undefined || s === 0n || s > SECP256K1_HALF_N
        || serializeTransaction(parsed, { r: parsed.r!, s: parsed.s!, v: parsed.v!, yParity: parsed.yParity! }).toLowerCase() !== raw) {
        throw new Error('Noncanonical signature or encoding');
      }
      from = await recoverTransactionAddress({ serializedTransaction: raw as TransactionSerialized });
    } catch (error) {
      if (error instanceof TransactionValidationError) throw error;
      throw new TransactionValidationError('Transaction must contain a valid recoverable signature');
    }
    if (parsed.chainId !== this.chainId) throw new TransactionValidationError(`Signed transaction must be protected for chain ${this.chainId}`);
    if (!parsed.to || !isAddress(parsed.to) || !this.targetSet.has(parsed.to.toLowerCase())) {
      throw new TransactionValidationError('Contract creation and targets outside allowedTargets are forbidden');
    }
    if (!Number.isSafeInteger(parsed.nonce) || parsed.nonce! < 0) {
      throw new TransactionValidationError('Transaction nonce is invalid');
    }
    if (parsed.type === 'eip1559' && (parsed.maxPriorityFeePerGas ?? 0n) > (parsed.maxFeePerGas ?? 0n)) {
      throw new TransactionValidationError('maxPriorityFeePerGas cannot exceed maxFeePerGas');
    }
    return { parsed, from: getAddress(from), to: getAddress(parsed.to) };
  }

  private async submitSigned(
    idempotencyKey: string,
    raw: Hex,
    hash: Hex,
    heldLockKey: Hex,
    preDecoded?: { parsed: ReturnType<typeof parseTransaction>; from: Address; to: Address },
  ): Promise<{ kind: 'done'; record: TransactionRecord } | { kind: 'relock'; lockKey: Hex }> {
    const state = this.resolveSubmitState(
      idempotencyKey,
      hash,
      preDecoded ? { sender: preDecoded.from, nonce: String(preDecoded.parsed.nonce) } : undefined,
    );
    if (state.lockKey !== heldLockKey) {
      return { kind: 'relock', lockKey: state.lockKey };
    }
    if (state.kind === 'by_key') {
      const existing = state.row;
      if (existing.raw !== raw) {
        throw new TransactionConflictError('Idempotency key already belongs to different signed bytes');
      }
      return { kind: 'done', record: (await this.observeRow(idempotencyKey, existing)).record };
    }
    if (state.kind === 'by_hash') {
      const same = state.row;
      this.assertNotSupersededHash(same);
      const { record } = await this.observeRow(idempotencyKey, same, 'alias');
      return { kind: 'done', record };
    }
    let decoded = preDecoded;
    if (!decoded) {
      decoded = await this.decodeAndValidateSigned(raw);
      const decodedLock = this.lockKeyForRow({ hash, sender: decoded.from, nonce: String(decoded.parsed.nonce) });
      if (decodedLock !== heldLockKey) {
        return { kind: 'relock', lockKey: decodedLock };
      }
    }
    const { parsed, from, to } = decoded;
    const nonce = String(parsed.nonce);
    // Short-circuit guaranteed local sender/nonce conflicts before firing any chain RPCs.
    const sameNonce = this.stmtBySenderNonce.get(from, nonce) as StoredTransaction | undefined;
    if (sameNonce && sameNonce.raw !== raw) {
      throw new TransactionConflictError('Sender nonce already belongs to different signed bytes');
    }
    const [contextResult, targetResult] = await Promise.allSettled([
      this.ensureContext(),
      this.assertDeployedTarget(to),
    ]);
    if (contextResult.status === 'rejected') throw contextResult.reason;
    if (targetResult.status === 'rejected') throw targetResult.reason;
    const row: StoredTransaction = { hash, raw, sender: from, target: to,
      nonce, status: 'unknown', block_number: null, block_hash: null,
      confirmations: 0, error: null, updated_at: new Date().toISOString() };
    // Persist identity and signed bytes before broadcasting to RPC.
    const persisted = this.persist(idempotencyKey, row, heldLockKey);
    if (persisted.status === 'relock') {
      return { kind: 'relock', lockKey: persisted.lockKey };
    }
    if (persisted.status === 'existing') {
      return { kind: 'done', record: (await this.observeRow(idempotencyKey, persisted.row, 'verified')).record };
    }
    return { kind: 'done', record: await this.broadcast(idempotencyKey, row) };
  }

  private async broadcast(idempotencyKey: string, row: StoredTransaction): Promise<TransactionRecord> {
    let updated: StoredTransaction;
    try {
      const returnedHash = await this.client.sendRawTransaction({ serializedTransaction: row.raw });
      if (returnedHash.toLowerCase() !== row.hash) throw new Error('RPC returned a different transaction hash');
      updated = this.update(row, { status: 'pending', error: null });
    } catch {
      return this.record(idempotencyKey, this.update(row, { status: 'unknown', error: 'Broadcast outcome unknown' }));
    }
    return (await this.observeRow(idempotencyKey, updated, 'verified')).record;
  }

  async get(idempotencyKey: string, options: { signal?: AbortSignal } = {}): Promise<TransactionRecord | undefined> {
    this.validateKey(idempotencyKey);
    const row = this.lookup(idempotencyKey);
    if (!row) return undefined;
    return this.forTransaction(this.lockKeyForRow(row), async () => {
      const current = this.lookup(idempotencyKey)!;
      return (await this.observeRow(idempotencyKey, current)).record;
    }, options.signal);
  }

  /**
   * Use the origin hash as the shared queue key for all operations on the sender and nonce, including aliases.
   */
  private lockKeyForRow(row: Pick<StoredTransaction, 'hash' | 'sender' | 'nonce'>): Hex {
    const origin = this.stmtRootHash.get(row.sender, row.nonce) as { hash: Hex } | undefined;
    return origin?.hash ?? row.hash;
  }

  private resolveSubmitState(
    idempotencyKey: string,
    hash: Hex,
    senderNonce?: Pick<StoredTransaction, 'sender' | 'nonce'>,
  ):
    | { kind: 'by_key'; lockKey: Hex; row: StoredTransaction }
    | { kind: 'by_hash'; lockKey: Hex; row: StoredTransaction }
    | { kind: 'by_nonce'; lockKey: Hex }
    | { kind: 'none'; lockKey: Hex } {
    const byKey = this.lookup(idempotencyKey);
    if (byKey) return { kind: 'by_key', lockKey: this.lockKeyForRow(byKey), row: byKey };
    const byHash = this.stmtByHash.get(hash) as StoredTransaction | undefined;
    if (byHash) return { kind: 'by_hash', lockKey: this.lockKeyForRow(byHash), row: byHash };
    if (senderNonce) {
      const origin = this.stmtRootHash.get(senderNonce.sender, senderNonce.nonce) as { hash: Hex } | undefined;
      if (origin) return { kind: 'by_nonce', lockKey: origin.hash };
    }
    return { kind: 'none', lockKey: hash };
  }

  private assertNotSupersededHash(row: StoredTransaction): void {
    if (row.superseded_by !== null && row.superseded_by !== undefined) {
      throw new TransactionConflictError('Sender nonce already belongs to different signed bytes');
    }
    const activeForNonce = this.stmtBySenderNonce.get(row.sender, row.nonce) as StoredTransaction | undefined;
    if (activeForNonce && activeForNonce.hash !== row.hash) {
      throw new TransactionConflictError('Sender nonce already belongs to different signed bytes');
    }
  }

  /** Include admission and queue-key changes when waiting for active operations to drain. */
  private async trackOp<T>(fn: () => Promise<T>): Promise<T> {
    this.inFlightOps++;
    try {
      return await fn();
    } finally {
      this.inFlightOps--;
      if (this.inFlightOps === 0 && this.drainWaiters.size > 0) {
        for (const resolve of this.drainWaiters) resolve();
        this.drainWaiters.clear();
      }
    }
  }

  /** One owner orders every status write for a hash, including aliases and broadcast replies. */
  private async forTransaction<T>(hash: Hex, operation: () => Promise<T>, signal?: AbortSignal): Promise<T> {
    return this.operations.run(operation, { key: hash, signal });
  }

  async drain(): Promise<void> {
    while (true) {
      if (this.inFlightOps > 0) {
        await new Promise<void>(resolve => { this.drainWaiters.add(resolve); });
        continue;
      }
      await this.operations.idle();
      if (this.inFlightOps === 0) return;
    }
  }
  close(): void { this.db.close(); }

  private parseSignedInput(idempotencyKey: string, serializedTransaction: Hex): { raw: Hex; hash: Hex } {
    this.validateKey(idempotencyKey);
    const raw = this.signedBytes(serializedTransaction);
    return { raw, hash: keccak256(raw) };
  }

  private validateKey(key: string): void {
    if (typeof key !== 'string' || !key.trim() || key === '.' || key === '..'
      || Buffer.byteLength(key) > 128 || CONTROL_CHAR_RE.test(key)) {
      throw new TransactionValidationError('Idempotency key must be nonempty, not "." or "..", at most 128 UTF-8 bytes, without control characters');
    }
  }

  private signedBytes(serializedTransaction: Hex): Hex {
    if (typeof serializedTransaction !== 'string' || !HEX_BYTES_RE.test(serializedTransaction)
      || serializedTransaction.length > MAX_RAW_TX_HEX_LEN) {
      throw new TransactionValidationError('Invalid signed transaction or payload exceeds 128 KiB');
    }
    return serializedTransaction.toLowerCase() as Hex;
  }

  private context(): Context | undefined {
    const row = this.stmtContext.get() as { value: string } | undefined;
    return row ? JSON.parse(row.value) as Context : undefined;
  }

  private assertContextCompatible(existing: Context, expectedGenesisHash?: Hex): boolean {
    const expectedAnchor = this.chainAnchorBlock === 0n ? undefined : this.chainAnchorBlock.toString();
    if (expectedGenesisHash && !sameBlockHash(existing.genesisHash, expectedGenesisHash)) {
      throw new TransactionValidationError('Database belongs to a different chain genesis');
    }
    if (existing.chainId !== this.chainId || existing.anchorBlock !== expectedAnchor) {
      throw new TransactionValidationError('Database belongs to a different chain genesis, target set, or confirmation policy');
    }
    const targetsMatch = existing.targets.length === this.targets.length
      && existing.targets.every((target, index) => target === this.targets[index]);
    const validExpansion = this.allowSourceExpansion
      && existing.targets.every(target => this.targetSet.has(target));
    if (existing.confirmations !== this.requiredConfirmations || (!targetsMatch && !validExpansion)) {
      throw new TransactionValidationError('Database target set or confirmation policy does not match');
    }
    return !targetsMatch;
  }

  /** Bind the relay to the chain identity already verified by the service index. */
  bindChain(chainId: number, genesisHash: Hex): void {
    if (chainId !== this.chainId || !isBytes32Hex(genesisHash)) {
      throw new TransactionValidationError('Invalid chain identity');
    }
    if (this.expectedGenesisHash && !sameBlockHash(genesisHash, this.expectedGenesisHash)) {
      throw new TransactionValidationError('Chain genesis hash does not match configured expectedGenesisHash');
    }
    if (sameBlockHash(this.boundGenesisHash, genesisHash)) return;
    const current: Context = {
      chainId, genesisHash,
      anchorBlock: this.chainAnchorBlock === 0n ? undefined : this.chainAnchorBlock.toString(),
      targets: this.targets, confirmations: this.requiredConfirmations,
    };
    const serialized = JSON.stringify(current);
    inImmediateTxn(this.db, () => {
      let existing = this.context();
      if (!existing) {
        existing = this.stmtInsertContext.run(serialized).changes ? current : this.context();
      }
      if (!existing) {
        throw new TransactionValidationError('Database belongs to a different chain genesis');
      }
      if (existing !== current && this.assertContextCompatible(existing, genesisHash)) {
        this.stmtUpdateContext.run(serialized);
      }
    });
    this.boundGenesisHash = genesisHash;
  }

  private async ensureContext(): Promise<void> {
    const [chainResult, genesisResult] = await Promise.allSettled([
      this.client.getChainId(), this.client.getBlock({ blockNumber: this.chainAnchorBlock }),
    ]);
    if (chainResult.status === 'rejected') throw chainResult.reason;
    const chainId = chainResult.value;
    if (chainId !== this.chainId) {
      throw new TransactionValidationError(
        this.chainId === 31337
          ? 'Relay only supports local chain 31337'
          : `Relay only supports configured chain ${this.chainId}`,
      );
    }
    if (genesisResult.status === 'rejected') throw genesisResult.reason;
    const genesis = genesisResult.value;
    if (genesis?.number !== this.chainAnchorBlock || !isBytes32Hex(genesis.hash)) {
      throw new Error('Chain anchor verification unavailable');
    }
    this.bindChain(chainId, genesis.hash);
  }

  private lookup(key: string): StoredTransaction | undefined {
    return this.stmtLookup.get(key) as StoredTransaction | undefined;
  }

  private saveAlias(key: string, row: StoredTransaction): void {
    if (this.stmtInsertKey.run(key, row.hash).changes === 0 && this.lookup(key)?.raw !== row.raw) {
      throw new TransactionConflictError('Idempotency key already belongs to different signed bytes');
    }
  }

  private persist(
    key: string,
    row: StoredTransaction,
    heldLockKey: Hex,
  ): { status: 'inserted' } | { status: 'existing'; row: StoredTransaction } | { status: 'relock'; lockKey: Hex } {
    return inImmediateTxn(this.db, () => {
      const existing = this.lookup(key);
      if (existing) {
        if (existing.raw !== row.raw) {
          throw new TransactionConflictError('Idempotency key already belongs to different signed bytes');
        }
        const canonicalLock = this.lockKeyForRow(existing);
        if (canonicalLock !== heldLockKey) return { status: 'relock', lockKey: canonicalLock };
        return { status: 'existing', row: existing };
      }
      const origin = this.stmtRootHash.get(row.sender, row.nonce) as { hash: Hex } | undefined;
      if (origin && origin.hash !== heldLockKey) {
        return { status: 'relock', lockKey: origin.hash };
      }
      const sameHash = this.stmtByHash.get(row.hash) as StoredTransaction | undefined;
      if (sameHash) {
        this.assertNotSupersededHash(sameHash);
        this.saveAlias(key, sameHash);
        return { status: 'existing', row: sameHash };
      }
      const sameNonce = this.stmtBySenderNonce.get(row.sender, row.nonce) as StoredTransaction | undefined;
      if (sameNonce && sameNonce.raw !== row.raw) {
        throw new TransactionConflictError('Sender nonce already belongs to different signed bytes');
      }
      const inserted = this.stmtInsertTx.run(row.hash, row.raw, row.sender, row.target, row.nonce, row.status, row.updated_at).changes;
      this.saveAlias(key, row);
      return inserted === 1 ? { status: 'inserted' } : { status: 'existing', row: this.lookup(key)! };
    });
  }

  private replacementHashes(row: StoredTransaction): Hex[] {
    const rows = this.stmtSenderNonceHashes.all(row.sender, row.nonce, row.hash) as { hash: Hex }[];
    return rows.map(r => r.hash);
  }

  private async assertDeployedTarget(address: Address): Promise<void> {
    const code = await this.client.getCode({ address });
    if (!hasDeployedContractCode(code)) throw new TransactionValidationError('Transaction target is not a deployed contract');
  }

  private promoteActiveHash(activeHash: Hex, sender: Address, nonce: string, clearSuperseded: boolean): void {
    if (clearSuperseded) this.stmtClearSuperseded.run(activeHash);
    this.stmtSupersedeOthers.run(activeHash, sender, nonce, activeHash);
    this.stmtRebindSenderNonceKeys.run(activeHash, sender, nonce);
  }

  private async evaluateCandidateReceipt(
    key: string,
    row: StoredTransaction,
    candidateHash: Hex,
    receiptResult: PromiseSettledResult<Awaited<ReturnType<PublicClient['getTransactionReceipt']>>>,
  ): Promise<
    | { kind: 'matched'; observation: TransactionObservation }
    | { kind: 'orphaned' }
    | { kind: 'unavailable' }
    | { kind: 'not_found' }
  > {
    if (receiptResult.status === 'rejected') {
      return receiptResult.reason instanceof TransactionReceiptNotFoundError
        ? { kind: 'not_found' }
        : { kind: 'unavailable' };
    }
    try {
      const receipt = receiptResult.value;
      if ((receipt.status !== 'success' && receipt.status !== 'reverted')
        || receipt.transactionHash.toLowerCase() !== candidateHash
        || receipt.from.toLowerCase() !== row.sender.toLowerCase()
        || receipt.to?.toLowerCase() !== row.target.toLowerCase()) {
        throw new Error('Receipt identity or status unavailable');
      }
      const [tipResult, canonicalResult] = await Promise.allSettled([
        this.client.getBlockNumber({ cacheTime: 0 }), this.client.getBlock({ blockNumber: receipt.blockNumber }),
      ]);
      if (tipResult.status === 'rejected') throw tipResult.reason;
      if (canonicalResult.status === 'rejected') throw canonicalResult.reason;
      const tip = tipResult.value;
      const canonical = canonicalResult.value;
      const placement = classifyReceiptPlacement(canonical, receipt);
      if (placement === 'orphaned') return { kind: 'orphaned' };
      if (placement !== 'canonical' || tip < receipt.blockNumber) throw new Error('Receipt placement unavailable');
      const depth = tip - receipt.blockNumber + 1n;
      const confirmations = Number(depth > MAX_SAFE_BIGINT ? MAX_SAFE_BIGINT : depth);
      const settled = confirmations >= this.requiredConfirmations;
      const values = {
        status: settled ? (receipt.status === 'success' ? 'confirmed' as const : 'reverted' as const) : 'pending' as const,
        block_number: receipt.blockNumber.toString(),
        block_hash: receipt.blockHash,
        confirmations,
        error: receipt.status === 'reverted' ? 'Transaction execution reverted' : null,
      };
      if (candidateHash === row.hash) {
        const updated = this.update(row, values);
        return { kind: 'matched', observation: { record: this.record(key, updated), row: updated } };
      }
      // A canonical receipt for a superseded hash restores that hash for all keys and aliases.
      const now = new Date().toISOString();
      inImmediateTxn(this.db, () => {
        this.stmtUpdateFull.run(
          values.status, values.block_number, values.block_hash, values.confirmations, values.error, now, candidateHash,
        );
        this.promoteActiveHash(candidateHash, row.sender, row.nonce, true);
      });
      const promoted = this.lookup(key)!;
      return { kind: 'matched', observation: { record: this.record(key, promoted), row: promoted } };
    } catch {
      // Another hash at this nonce may still have a verifiable receipt.
      return { kind: 'unavailable' };
    }
  }

  private async observeRow(
    key: string,
    row: StoredTransaction,
    mode: 'existing' | 'alias' | 'verified' = 'existing',
    retryMinedReceipt = true,
  ): Promise<TransactionObservation> {
    // A fresh submission already checked the chain. A new alias needs that check before we bind its key.
    // Check the active hash first so the common path avoids querying or polling superseded replacement hashes.
    const [context, activeReceipt] = await Promise.allSettled([
      mode === 'verified' ? undefined : this.ensureContext(),
      this.client.getTransactionReceipt({ hash: row.hash }),
    ] as const);
    if (context.status === 'rejected') {
      if (mode === 'alias' || context.reason instanceof TransactionValidationError) throw context.reason;
      return this.unverified(key, row, 'Chain verification unavailable', 'chain');
    }
    if (mode === 'alias') this.saveAlias(key, row);

    let orphaned = false;
    let unavailable = false;
    const activeOutcome = await this.evaluateCandidateReceipt(key, row, row.hash, activeReceipt);
    if (activeOutcome.kind === 'matched') return activeOutcome.observation;
    if (activeOutcome.kind === 'orphaned') orphaned = true;
    else if (activeOutcome.kind === 'unavailable') unavailable = true;

    const replacements = this.replacementHashes(row);
    if (replacements.length > 0) {
      for (let offset = 0; offset < replacements.length; offset += REPLACEMENT_RECEIPT_CONCURRENCY) {
        const wave = replacements.slice(offset, offset + REPLACEMENT_RECEIPT_CONCURRENCY);
        const waveReceipts = await Promise.allSettled(
          wave.map(async hash => this.client.getTransactionReceipt({ hash })),
        );
        for (let i = 0; i < wave.length; i++) {
          const outcome = await this.evaluateCandidateReceipt(key, row, wave[i]!, waveReceipts[i]!);
          if (outcome.kind === 'matched') return outcome.observation;
          if (outcome.kind === 'unavailable') unavailable = true;
        }
      }
    }
    if (unavailable) return this.unverified(key, row, 'Receipt verification unavailable');
    let current: StoredTransaction;
    if (orphaned) {
      current = this.uncertain(row, 'Receipt is not on the current canonical chain', 'pending');
    } else {
      try {
        const transaction = await this.client.getTransaction({ hash: row.hash });
        if (transaction.hash.toLowerCase() !== row.hash) {
          return this.unverified(key, row, 'Receipt verification unavailable');
        }
        if (transaction.blockHash != null || transaction.blockNumber != null) {
          // A transaction mined between the receipt check and lookup needs one bounded receipt re-read.
          return retryMinedReceipt
            ? this.observeRow(key, row, 'verified', false)
            : this.unverified(key, row, 'Receipt verification unavailable');
        }
        current = this.uncertain(row, 'Transaction has no canonical receipt yet', 'pending');
      } catch (error) {
        if (!(error instanceof TransactionNotFoundError)) return this.unverified(key, row, 'Transaction lookup unavailable');
        current = this.uncertain(row, 'Transaction is not currently visible to the node');
      }
    }
    return { record: this.record(key, current), row: current };
  }

  private unverified(
    key: string, row: StoredTransaction, reason: string, unavailable: 'chain' | 'transaction' = 'transaction',
  ): TransactionObservation {
    const current = this.uncertain(row, reason);
    return { record: this.record(key, current), row: current, unavailable };
  }

  private uncertain(row: StoredTransaction, error: string, status: 'unknown' | 'pending' = 'unknown'): StoredTransaction {
    return this.update(row, { status, error, block_number: null, block_hash: null, confirmations: 0 });
  }

  private update(
    row: StoredTransaction,
    values:
      | Pick<StoredTransaction, 'status' | 'error'>
      | Pick<StoredTransaction, 'status' | 'block_number' | 'block_hash' | 'confirmations' | 'error'>,
  ): StoredTransaction {
    if ('confirmations' in values) {
      if (row.status === values.status
        && row.block_number === values.block_number
        && row.block_hash === values.block_hash
        && row.confirmations === values.confirmations
        && row.error === values.error) {
        return row;
      }
      const now = new Date().toISOString();
      this.stmtUpdateFull.run(
        values.status,
        values.block_number,
        values.block_hash,
        values.confirmations,
        values.error,
        now,
        row.hash,
      );
      return { ...row, ...values, updated_at: now };
    }
    if (row.status === values.status && row.error === values.error) {
      return row;
    }
    const now = new Date().toISOString();
    this.stmtUpdateStatus.run(values.status, values.error, now, row.hash);
    return { ...row, ...values, updated_at: now };
  }

  private record(key: string, row: StoredTransaction): TransactionRecord {
    return { key, hash: row.hash, from: row.sender, to: row.target, nonce: row.nonce,
      status: row.status, confirmations: row.confirmations, updatedAt: row.updated_at,
      ...(row.block_number !== null && { blockNumber: row.block_number }),
      ...(row.block_hash !== null && { blockHash: row.block_hash }),
      ...(row.error !== null && { error: row.error }) };
  }
}
