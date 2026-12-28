import type { DatabaseSync } from 'node:sqlite';
import { randomUUID } from 'node:crypto';
import { encodeFunctionData, isAddress, zeroAddress, zeroHash, type Address, type Hex, type PublicClient } from 'viem';
import {
  avaAbis,
  AvaReadError,
  buildReceiptMerkleBatch,
  offchainAnchorAbi,
  offchainReceiptHash,
  parseSignedOffchainReceipt,
  readContractsCanonicalSettled,
  verifyHistoricalDigestSignature,
  withCanonicalSnapshot,
  type AvaCall,
  type CanonicalBatchOptions,
  type CanonicalReadCall,
  type CanonicalSnapshot,
  type OffchainReceipt,
  type OffchainReceiptDomain,
  type QueryEvent,
  type SignedOffchainReceipt,
} from '@ava-protocol/sdk';
import {
  BYTES32_HEX,
  HEX_BYTES_RE,
  MAX_SAFE_BIGINT,
  isAddressHex,
  isBytes32Hex,
  isObjectRecord,
  isPositiveUint256BigInt,
  parseUint256Decimal,
  parseUint256Input,
} from './chain-policy.ts';
import { QueryCursorError, QueryFilterError } from './query.ts';
import { directReadCall, resolveSettledRead } from './settled-read.ts';
import { decodeCursorPayload, encodeCursorPayload, inImmediateTxn, openWalDatabase, prepareCachedStatement } from './sqlite.ts';

export class OffchainReceiptValidationError extends Error {}
export class OffchainReceiptConflictError extends Error {}

export interface StoredOffchainReceipt {
  readonly digest: Hex;
  readonly substrate: 'signed-receipt' | 'batched-receipt' | 'anchored-receipt' | 'materialized' | 'revoked';
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly packageId: string;
  readonly kind: number;
  readonly signer: Address;
  readonly authorityId: Hex;
  readonly roleKey: Hex;
  readonly actionKey: Hex;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly batchId?: string;
  readonly chainBatchId?: string;
  readonly merkleRoot?: Hex;
  readonly merkleProof?: readonly Hex[];
  readonly signed: SignedOffchainReceipt;
  readonly createdAt: string;
}

export interface StoredOffchainBatch {
  readonly batchId: string;
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly packageId: string;
  readonly merkleRoot: Hex;
  readonly leafCount: number;
  readonly windowStart: string;
  readonly windowEnd: string;
  readonly status: 'prepared' | 'anchored';
  readonly chainBatchId?: string;
  readonly createdAt: string;
}

export interface PreparedOffchainBatch {
  readonly batchId: string;
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly packageId: string;
  readonly merkleRoot: Hex;
  readonly leafCount: number;
  readonly windowStart: string;
  readonly windowEnd: string;
  readonly digests: readonly Hex[];
  /** Unsigned calldata for AVAOffchainAnchorExtension.anchorBatch. */
  readonly call: AvaCall;
}

export interface OffchainStoreOptions {
  readonly client: PublicClient;
  readonly databasePath: string;
  readonly chainId: number;
  readonly authorityMatrixAddress: Address;
  readonly anchorAddress: Address;
  /** Supply the Core registries to check active subjects and package scope during receipt admission. */
  readonly identityRegistryAddress?: Address;
  readonly rulePackageRegistryAddress?: Address;
  /** Optional Multicall3 / deployless batching options for submit() on-chain verification reads. */
  readonly batchOptions?: CanonicalBatchOptions;
}

export interface AnchorBatchMatch {
  readonly merkleRoot: Hex;
  readonly chainBatchId: bigint;
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly packageId: bigint;
  readonly leafCount: number;
}

type Row = Record<string, string | number | null>;

function statusToSubstrate(status: string): StoredOffchainReceipt['substrate'] {
  if (status === 'batched') return 'batched-receipt';
  if (status === 'anchored') return 'anchored-receipt';
  if (status === 'materialized') return 'materialized';
  if (status === 'revoked') return 'revoked';
  return 'signed-receipt';
}

function parseSafeNonNegativeInt(value: unknown): number | undefined {
  const parsed = parseUint256Input(value);
  return parsed !== undefined && parsed <= MAX_SAFE_BIGINT ? Number(parsed) : undefined;
}

function normalizePageLimit(limit?: number): number {
  const value = limit === undefined ? 50 : limit;
  if (!Number.isSafeInteger(value) || value < 1 || value > 100) {
    throw new QueryFilterError('limit must be an integer between 1 and 100');
  }
  return value;
}

function offchainCursorFingerprint(
  table: 'receipts' | 'batches',
  filter: { appId?: Hex; workflowKey?: Hex; status?: string },
): string {
  return JSON.stringify([
    table,
    filter.appId?.toLowerCase() ?? null,
    filter.workflowKey?.toLowerCase() ?? null,
    filter.status ?? null,
  ]);
}

function encodeOffchainCursor(fingerprint: string, createdAt: string, key: string): string {
  return encodeCursorPayload({ v: 1, f: fingerprint, c: createdAt, k: key });
}

function decodeOffchainCursor(raw: string, expectedFingerprint: string): { c: string; k: string } {
  try {
    const parsed = decodeCursorPayload(raw, 2000) as {
      v?: unknown; f?: unknown; c?: unknown; k?: unknown;
    };
    if (!isObjectRecord(parsed) || parsed.v !== 1 || parsed.f !== expectedFingerprint
      || typeof parsed.c !== 'string' || !parsed.c || typeof parsed.k !== 'string' || !parsed.k) {
      throw new Error();
    }
    return { c: parsed.c, k: parsed.k };
  } catch {
    throw new QueryCursorError('Invalid pagination cursor');
  }
}

function parseReceiptBigInt(value: unknown, field: string): bigint {
  const parsed = typeof value === 'number' ? undefined : parseUint256Input(value);
  if (parsed !== undefined) return parsed;
  throw new Error(`Invalid serialized bigint field ${field}`);
}

const MAX_RECEIPT_URI_LENGTH = 2048;
const MAX_SIGNATURE_HEX_LENGTH = 65_538;

function assertOffchainReceiptBounds(signed: SignedOffchainReceipt): SignedOffchainReceipt {
  if (typeof signed.signature !== 'string' || signed.signature.length > MAX_SIGNATURE_HEX_LENGTH) {
    throw new Error('Offchain receipt signature exceeds maximum length');
  }
  if (typeof signed.receipt.uri !== 'string' || signed.receipt.uri.length > MAX_RECEIPT_URI_LENGTH) {
    throw new Error('Offchain receipt uri exceeds maximum length');
  }
  return signed;
}

function parseOffchainReceiptInput(
  rawEnvelope: string | SignedOffchainReceipt | Record<string, unknown>,
): SignedOffchainReceipt {
  if (typeof rawEnvelope === 'string') {
    return assertOffchainReceiptBounds(parseSignedOffchainReceipt(rawEnvelope));
  }
  if (!isObjectRecord(rawEnvelope)) {
    throw new Error('Invalid offchain receipt envelope');
  }
  const { domain: dom, receipt: rec, signature, digest } = rawEnvelope;
  if (!isObjectRecord(dom) || !isObjectRecord(rec)) {
    throw new Error('Missing domain or receipt in offchain receipt envelope');
  }
  if (typeof signature !== 'string' || signature.length > MAX_SIGNATURE_HEX_LENGTH || !HEX_BYTES_RE.test(signature)
    || typeof digest !== 'string' || !BYTES32_HEX.test(digest)) {
    throw new Error('Invalid signature or digest in offchain receipt envelope');
  }
  const d = dom;
  const r = rec;
  if (typeof r.uri !== 'string' || r.uri.length > MAX_RECEIPT_URI_LENGTH) {
    throw new Error('Offchain receipt uri exceeds maximum length');
  }
  const domain: OffchainReceiptDomain = {
    chainId: d.chainId as number,
    verifyingContract: d.verifyingContract as Address,
  };
  const receipt: OffchainReceipt = {
    version: r.version as 'ava.offchain-receipt.v1',
    kind: r.kind as OffchainReceipt['kind'],
    appId: r.appId as Hex,
    workflowKey: r.workflowKey as Hex,
    packageId: parseReceiptBigInt(r.packageId, 'packageId'),
    roleKey: r.roleKey as Hex,
    actionKey: r.actionKey as Hex,
    authorityId: r.authorityId as Hex,
    signer: r.signer as Address,
    subjectId: r.subjectId as Hex,
    commitment: r.commitment as Hex,
    scopeHash: r.scopeHash as Hex,
    parentReceiptHash: r.parentReceiptHash as Hex,
    issuedAt: parseReceiptBigInt(r.issuedAt, 'issuedAt'),
    expiresAt: parseReceiptBigInt(r.expiresAt, 'expiresAt'),
    nonce: r.nonce as Hex,
    uri: r.uri as string,
  };
  const expectedDigest = offchainReceiptHash(domain, receipt);
  if (digest.toLowerCase() !== expectedDigest.toLowerCase()) {
    throw new Error('Offchain receipt digest mismatch');
  }
  return { domain, receipt, signature: signature as Hex, digest: expectedDigest };
}

function serializeVerifiedEnvelope(signed: SignedOffchainReceipt): string {
  const r = signed.receipt;
  return JSON.stringify({
    domain: { chainId: signed.domain.chainId, verifyingContract: signed.domain.verifyingContract },
    receipt: {
      version: r.version,
      kind: r.kind,
      appId: r.appId,
      workflowKey: r.workflowKey,
      packageId: r.packageId.toString(),
      roleKey: r.roleKey,
      actionKey: r.actionKey,
      authorityId: r.authorityId,
      signer: r.signer,
      subjectId: r.subjectId,
      commitment: r.commitment,
      scopeHash: r.scopeHash,
      parentReceiptHash: r.parentReceiptHash,
      issuedAt: r.issuedAt.toString(),
      expiresAt: r.expiresAt.toString(),
      nonce: r.nonce,
      uri: r.uri,
    },
    signature: signed.signature,
    digest: signed.digest,
  });
}

function isNonZeroBytes32(value: unknown): value is Hex {
  return typeof value === 'string' && BYTES32_HEX.test(value) && value.toLowerCase() !== zeroHash;
}

/** Read the envelope structure from SQLite. The receipt digest was verified at admission. */
function deserializeStoredEnvelope(serialized: string): SignedOffchainReceipt {
  const raw = JSON.parse(serialized) as {
    domain: OffchainReceiptDomain;
    receipt: Omit<OffchainReceipt, 'packageId' | 'issuedAt' | 'expiresAt'> & {
      packageId: string;
      issuedAt: string;
      expiresAt: string;
    };
    signature: Hex;
    digest: Hex;
  };
  if (!isObjectRecord(raw) || !isObjectRecord(raw.domain) || !isObjectRecord(raw.receipt)
    || typeof raw.signature !== 'string' || typeof raw.digest !== 'string') {
    throw new Error('Corrupted stored offchain receipt envelope');
  }
  const packageId = parseUint256Decimal(raw.receipt.packageId);
  const issuedAt = parseUint256Decimal(raw.receipt.issuedAt);
  const expiresAt = parseUint256Decimal(raw.receipt.expiresAt);
  if (packageId === undefined || issuedAt === undefined || expiresAt === undefined) {
    throw new Error('Corrupted stored offchain receipt envelope');
  }
  return {
    domain: raw.domain,
    receipt: {
      ...raw.receipt,
      packageId,
      issuedAt,
      expiresAt,
    },
    signature: raw.signature,
    digest: raw.digest,
  };
}

type Stmt = ReturnType<DatabaseSync['prepare']>;

type CachedMerkleBatch = {
  readonly merkleRoot: Hex;
  readonly tree: ReturnType<typeof buildReceiptMerkleBatch>;
};

async function withVerifiedCanonicalSnapshot<T>(
  client: PublicClient,
  chainId: number,
  read: (snapshot: CanonicalSnapshot) => Promise<T>,
): Promise<T> {
  // Check chainId concurrently with the canonical snapshot read to avoid an added round-trip.
  const [chainIdRes, snapRes] = await Promise.allSettled([
    Promise.resolve().then(() => client.getChainId()),
    withCanonicalSnapshot(client, read),
  ]);
  if (chainIdRes.status === 'rejected' || chainIdRes.value !== chainId) {
    throw new AvaReadError();
  }
  if (snapRes.status === 'rejected') throw snapRes.reason;
  return snapRes.value;
}

/** Store signed off-chain receipts in SQLite and prepare batches for caller-submitted anchoring transactions. */
export class AvaOffchainStore {
  private static readonly MAX_MERKLE_BATCH_CACHE = 64;
  private static readonly MAX_STMT_CACHE = 32;
  private readonly client: PublicClient;
  private readonly db: DatabaseSync;
  private readonly chainId: number;
  private readonly authorityMatrixAddress: Address;
  private readonly identityRegistryAddress?: Address;
  private readonly rulePackageRegistryAddress?: Address;
  private readonly batchOptions?: CanonicalBatchOptions;
  private readonly anchorAddressLower: string;
  private readonly merkleBatchCache = new Map<string, CachedMerkleBatch>();
  private readonly stmtCache = new Map<string, Stmt>();
  private readonly stmtSelectReceipt: Stmt;
  private readonly stmtInsertReceipt: Stmt;
  private readonly stmtUpdateVerifiedSnapshot: Stmt;
  private readonly stmtSelectBatch: Stmt;
  private readonly stmtSelectBatchStatus: Stmt;
  private readonly stmtSelectBatchItems: Stmt;
  private readonly stmtSelectUnbatched: Stmt;
  private readonly stmtInsertBatch: Stmt;
  private readonly stmtInsertBatchItem: Stmt;
  private readonly stmtMarkReceiptBatched: Stmt;
  private readonly stmtReleaseReceipts: Stmt;
  private readonly stmtClearReleasedBatchRef: Stmt;
  private readonly stmtDeleteBatchItems: Stmt;
  private readonly stmtDeleteBatch: Stmt;
  private readonly stmtResetBatches: Stmt;
  private readonly stmtResetReceipts: Stmt;
  private readonly stmtFindBatchByRoot: Stmt;
  private readonly stmtAnchorBatch: Stmt;
  private readonly stmtAnchorReceipts: Stmt;
  private readonly stmtMaterializeReceipt: Stmt;
  private readonly stmtRevokeBySigner: Stmt;
  private readonly stmtRevokeByApp: Stmt;
  private readonly stmtMetaGet: Stmt;
  private readonly stmtMetaSet: Stmt;
  readonly anchorAddress: Address;

  constructor(options: OffchainStoreOptions) {
    if (!Number.isSafeInteger(options.chainId) || options.chainId < 1) {
      throw new OffchainReceiptValidationError('Invalid chainId for offchain store');
    }
    if (!isAddress(options.authorityMatrixAddress) || options.authorityMatrixAddress === zeroAddress
      || !isAddress(options.anchorAddress) || options.anchorAddress === zeroAddress) {
      throw new OffchainReceiptValidationError('Invalid authorityMatrixAddress or anchorAddress');
    }
    if (options.identityRegistryAddress !== undefined
      && (!isAddress(options.identityRegistryAddress) || options.identityRegistryAddress === zeroAddress)) {
      throw new OffchainReceiptValidationError('Invalid identityRegistryAddress');
    }
    if (options.rulePackageRegistryAddress !== undefined
      && (!isAddress(options.rulePackageRegistryAddress) || options.rulePackageRegistryAddress === zeroAddress)) {
      throw new OffchainReceiptValidationError('Invalid rulePackageRegistryAddress');
    }
    this.client = options.client;
    this.chainId = options.chainId;
    this.authorityMatrixAddress = options.authorityMatrixAddress;
    this.identityRegistryAddress = options.identityRegistryAddress;
    this.rulePackageRegistryAddress = options.rulePackageRegistryAddress;
    this.batchOptions = options.batchOptions;
    this.anchorAddress = options.anchorAddress;
    this.anchorAddressLower = options.anchorAddress.toLowerCase();
    this.db = openWalDatabase(options.databasePath, { synchronous: 'FULL' });
    try {
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS o_meta (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS o_receipts (
          digest TEXT PRIMARY KEY,
          app_id TEXT NOT NULL,
          workflow_key TEXT NOT NULL,
          package_id TEXT NOT NULL,
          kind INTEGER NOT NULL,
          signer TEXT NOT NULL,
          authority_id TEXT NOT NULL,
          role_key TEXT NOT NULL,
          action_key TEXT NOT NULL,
          issued_at TEXT NOT NULL,
          expires_at TEXT NOT NULL,
          envelope_json TEXT NOT NULL,
          status TEXT NOT NULL,
          batch_id TEXT,
          leaf_index INTEGER,
          created_at TEXT NOT NULL,
          verified_block_number TEXT,
          verified_block_hash TEXT
        );
        CREATE INDEX IF NOT EXISTS o_receipts_app_workflow_created
          ON o_receipts(app_id, workflow_key, created_at, digest);
        CREATE INDEX IF NOT EXISTS o_receipts_app_workflow_status_created
          ON o_receipts(app_id, workflow_key, status, created_at, digest);
        CREATE INDEX IF NOT EXISTS o_receipts_app_created
          ON o_receipts(app_id, created_at, digest);
        CREATE INDEX IF NOT EXISTS o_receipts_workflow_created
          ON o_receipts(workflow_key, created_at, digest);
        CREATE INDEX IF NOT EXISTS o_receipts_workflow_status_created
          ON o_receipts(workflow_key, status, created_at, digest);
        CREATE INDEX IF NOT EXISTS o_receipts_app_status_created
          ON o_receipts(app_id, status, created_at, digest);
        CREATE INDEX IF NOT EXISTS o_receipts_status_created
          ON o_receipts(status, created_at, digest);
        CREATE INDEX IF NOT EXISTS o_receipts_unbatched_order
          ON o_receipts(app_id, workflow_key, package_id, created_at, digest)
          WHERE status = 'signed';
        CREATE INDEX IF NOT EXISTS o_receipts_batch_id
          ON o_receipts(batch_id)
          WHERE batch_id IS NOT NULL;
        CREATE INDEX IF NOT EXISTS o_receipts_order
          ON o_receipts(created_at, digest);
        CREATE TABLE IF NOT EXISTS o_batches (
          batch_id TEXT PRIMARY KEY,
          app_id TEXT NOT NULL,
          workflow_key TEXT NOT NULL,
          package_id TEXT NOT NULL,
          merkle_root TEXT NOT NULL,
          leaf_count INTEGER NOT NULL,
          window_start TEXT NOT NULL,
          window_end TEXT NOT NULL,
          status TEXT NOT NULL,
          chain_batch_id TEXT,
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS o_batches_merkle_root
          ON o_batches(merkle_root, app_id, workflow_key, package_id);
        CREATE INDEX IF NOT EXISTS o_batches_scope_order
          ON o_batches(app_id, workflow_key, status, created_at, batch_id);
        CREATE INDEX IF NOT EXISTS o_batches_app_status_order
          ON o_batches(app_id, status, created_at, batch_id);
        CREATE INDEX IF NOT EXISTS o_batches_order
          ON o_batches(created_at, batch_id);
        CREATE INDEX IF NOT EXISTS o_batches_status_order
          ON o_batches(status, created_at, batch_id);
        CREATE INDEX IF NOT EXISTS o_batches_app_order
          ON o_batches(app_id, created_at, batch_id);
        CREATE INDEX IF NOT EXISTS o_batches_workflow_order
          ON o_batches(workflow_key, created_at, batch_id);
        CREATE INDEX IF NOT EXISTS o_batches_workflow_status_order
          ON o_batches(workflow_key, status, created_at, batch_id);
        CREATE INDEX IF NOT EXISTS o_batches_app_workflow_order
          ON o_batches(app_id, workflow_key, created_at, batch_id);
        CREATE TABLE IF NOT EXISTS o_batch_items (
          batch_id TEXT NOT NULL,
          leaf_index INTEGER NOT NULL,
          digest TEXT NOT NULL,
          PRIMARY KEY (batch_id, leaf_index)
        );
      `);
      if (this.db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'o_receipts_status_scope'").get()) {
        this.db.exec('DROP INDEX IF EXISTS o_receipts_status_scope');
      }
      const receiptCols = new Set(
        (this.db.prepare('PRAGMA table_info(o_receipts)').all() as { name?: string }[]).map(c => c.name),
      );
      if (!receiptCols.has('verified_block_number')) {
        this.db.exec('ALTER TABLE o_receipts ADD COLUMN verified_block_number TEXT');
      }
      if (!receiptCols.has('verified_block_hash')) {
        this.db.exec('ALTER TABLE o_receipts ADD COLUMN verified_block_hash TEXT');
      }
      this.stmtSelectReceipt = this.db.prepare(`
        SELECT r.*, b.merkle_root AS batch_merkle_root, b.chain_batch_id AS batch_chain_batch_id
        FROM o_receipts r
        LEFT JOIN o_batches b ON b.batch_id = r.batch_id
        WHERE r.digest = ?
      `);
      this.stmtInsertReceipt = this.db.prepare(`
        INSERT INTO o_receipts (
          digest, app_id, workflow_key, package_id, kind, signer, authority_id, role_key, action_key,
          issued_at, expires_at, envelope_json, status, batch_id, leaf_index, created_at,
          verified_block_number, verified_block_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'signed', NULL, NULL, ?, ?, ?)
      `);
      this.stmtSelectBatch = this.db.prepare('SELECT * FROM o_batches WHERE batch_id = ?');
      this.stmtSelectBatchStatus = this.db.prepare('SELECT status FROM o_batches WHERE batch_id = ?');
      this.stmtSelectBatchItems = this.db.prepare('SELECT digest FROM o_batch_items WHERE batch_id = ? ORDER BY leaf_index ASC');
      this.stmtSelectUnbatched = this.db.prepare(`
        SELECT digest, issued_at FROM o_receipts
        WHERE status = 'signed' AND app_id = ? AND workflow_key = ? AND package_id = ?
        ORDER BY created_at ASC, digest ASC LIMIT ?
      `);
      this.stmtInsertBatch = this.db.prepare(`
        INSERT INTO o_batches (
          batch_id, app_id, workflow_key, package_id, merkle_root, leaf_count,
          window_start, window_end, status, chain_batch_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'prepared', NULL, ?)
      `);
      this.stmtInsertBatchItem = this.db.prepare('INSERT INTO o_batch_items (batch_id, leaf_index, digest) VALUES (?, ?, ?)');
      this.stmtMarkReceiptBatched = this.db.prepare('UPDATE o_receipts SET status = ?, batch_id = ?, leaf_index = ? WHERE digest = ?');
      this.stmtReleaseReceipts = this.db.prepare(
        "UPDATE o_receipts SET status = 'signed', batch_id = NULL, leaf_index = NULL WHERE batch_id = ? AND status = 'batched'",
      );
      this.stmtClearReleasedBatchRef = this.db.prepare(
        "UPDATE o_receipts SET batch_id = NULL, leaf_index = NULL WHERE batch_id = ? AND status != 'batched'",
      );
      this.stmtDeleteBatchItems = this.db.prepare('DELETE FROM o_batch_items WHERE batch_id = ?');
      this.stmtDeleteBatch = this.db.prepare('DELETE FROM o_batches WHERE batch_id = ?');
      this.stmtResetBatches = this.db.prepare("UPDATE o_batches SET status = 'prepared', chain_batch_id = NULL WHERE status = 'anchored'");
      this.stmtResetReceipts = this.db.prepare(`
        UPDATE o_receipts
        SET status = CASE WHEN batch_id IS NOT NULL THEN 'batched' ELSE 'signed' END
        WHERE status IN ('anchored', 'materialized', 'revoked')
      `);
      this.stmtFindBatchByRoot = this.db.prepare(`
        SELECT batch_id FROM o_batches
        WHERE merkle_root = ? AND app_id = ? AND workflow_key = ? AND package_id = ? AND leaf_count = ?
      `);
      this.stmtAnchorBatch = this.db.prepare("UPDATE o_batches SET status = 'anchored', chain_batch_id = ? WHERE batch_id = ?");
      this.stmtAnchorReceipts = this.db.prepare("UPDATE o_receipts SET status = 'anchored' WHERE batch_id = ? AND status = 'batched'");
      this.stmtMaterializeReceipt = this.db.prepare("UPDATE o_receipts SET status = 'materialized' WHERE digest = ?");
      this.stmtRevokeBySigner = this.db.prepare("UPDATE o_receipts SET status = 'revoked' WHERE digest = ? AND signer = ? AND status != 'materialized'");
      this.stmtRevokeByApp = this.db.prepare("UPDATE o_receipts SET status = 'revoked' WHERE digest = ? AND app_id = ? AND status != 'materialized'");
      this.stmtMetaGet = this.db.prepare('SELECT value FROM o_meta WHERE key = ?');
      this.stmtMetaSet = this.db.prepare('INSERT INTO o_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
      this.stmtUpdateVerifiedSnapshot = this.db.prepare(
        'UPDATE o_receipts SET verified_block_number = ?, verified_block_hash = ? WHERE digest = ?',
      );
    } catch (error) {
      try { this.db.close(); } catch { /* ignore */ }
      throw error;
    }
  }

  getReconcileCheckpoint(): { block: bigint; hash: Hex } | undefined {
    const row = this.stmtMetaGet.get('reconcile_checkpoint') as { value?: string } | undefined;
    if (!row?.value) return undefined;
    try {
      const parsed = JSON.parse(row.value) as { block?: string; hash?: string };
      const block = parseUint256Decimal(parsed.block);
      if (block !== undefined && isNonZeroBytes32(parsed.hash)) {
        return { block, hash: parsed.hash };
      }
    } catch { /* ignore malformed checkpoint */ }
    return undefined;
  }

  setReconcileCheckpoint(checkpoint?: { block: bigint; hash: Hex }): void {
    this.stmtMetaSet.run(
      'reconcile_checkpoint',
      checkpoint ? JSON.stringify({ block: checkpoint.block.toString(), hash: checkpoint.hash }) : '',
    );
  }

  /** Update or clear a stored receipt's verification snapshot after canonical re-sync proves it orphaned. */
  setVerifiedSnapshot(digest: Hex, snapshot: { blockNumber: bigint; blockHash: Hex } | null): void {
    this.stmtUpdateVerifiedSnapshot.run(
      snapshot ? snapshot.blockNumber.toString() : null,
      snapshot ? snapshot.blockHash.toLowerCase() : null,
      digest.toLowerCase(),
    );
  }

  close(): void {
    this.merkleBatchCache.clear();
    this.stmtCache.clear();
    this.db.close();
  }

  /** Verify new receipts at a canonical snapshot. Subject and package checks use the configured Core registries. */
  async submit(
    rawEnvelope: string | SignedOffchainReceipt | Record<string, unknown>,
    options: {
      allowCounterfactualErc6492?: boolean;
      onVerified?: (snapshot: { blockNumber: bigint; blockHash: Hex }) => void;
    } = {},
  ): Promise<StoredOffchainReceipt> {
    let signed: SignedOffchainReceipt;
    try {
      signed = parseOffchainReceiptInput(rawEnvelope);
    } catch (error) {
      throw new OffchainReceiptValidationError(error instanceof Error ? error.message : 'Invalid offchain receipt');
    }

    if (signed.domain.chainId !== this.chainId
      || signed.domain.verifyingContract.toLowerCase() !== this.anchorAddressLower) {
      throw new OffchainReceiptValidationError('Offchain receipt domain does not match configured anchor extension');
    }

    const digestLower = signed.digest.toLowerCase();
    const existing = this.stmtSelectReceipt.get(digestLower) as Row | undefined;
    if (existing) {
      const matched = this.matchExistingReceipt(existing, signed);
      const snapshot = this.rowVerifiedSnapshot(existing);
      if (snapshot) options.onVerified?.(snapshot);
      return matched;
    }

    type SubmitVerificationResult =
      | { readonly ok: true; readonly snapshot: { blockNumber: bigint; blockHash: Hex } }
      | { readonly ok: false; readonly error: OffchainReceiptValidationError };
    const verification = await withVerifiedCanonicalSnapshot<SubmitVerificationResult>(this.client, this.chainId, async snapshot => {
      if (signed.receipt.expiresAt !== 0n && snapshot.timestamp > signed.receipt.expiresAt) {
        return { ok: false, error: new OffchainReceiptValidationError('Offchain receipt is expired') };
      }

      const calls: CanonicalReadCall[] = [
        {
          address: this.authorityMatrixAddress,
          abi: avaAbis.authority,
          functionName: 'isAuthorisedSubject',
          args: [
            signed.receipt.signer,
            signed.receipt.appId,
            signed.receipt.roleKey,
            signed.receipt.actionKey,
            signed.receipt.authorityId,
          ],
        },
        {
          address: this.anchorAddress,
          abi: offchainAnchorAbi,
          functionName: 'isReceiptRevoked',
          args: [signed.receipt.appId, signed.receipt.signer, signed.digest],
        },
        {
          address: this.anchorAddress,
          abi: offchainAnchorAbi,
          functionName: 'materializedIdByDigest',
          args: [signed.digest],
        },
      ];
      let subjectIdx = -1;
      let packageIdx = -1;
      if (this.identityRegistryAddress
        && signed.receipt.subjectId.toLowerCase() !== signed.receipt.authorityId.toLowerCase()) {
        subjectIdx = calls.length;
        calls.push({
          address: this.identityRegistryAddress,
          abi: avaAbis.identities,
          functionName: 'requireActiveSubjectReference',
          args: [signed.receipt.subjectId, signed.receipt.appId],
        });
      }
      if (this.rulePackageRegistryAddress) {
        packageIdx = calls.length;
        calls.push({
          address: this.rulePackageRegistryAddress,
          abi: avaAbis.packages,
          functionName: 'getVerifiedPackageContext',
          args: [signed.receipt.packageId],
        });
      }
      const readsPromise = readContractsCanonicalSettled(this.client, calls, snapshot.point, this.batchOptions);
      const [sigResult, readsResult] = await Promise.allSettled([
        verifyHistoricalDigestSignature(this.client, {
          account: signed.receipt.signer,
          digest: signed.digest,
          signature: signed.signature,
          checkpoint: snapshot,
          allowCounterfactualErc6492: options.allowCounterfactualErc6492,
        }),
        readsPromise,
      ]);
      if (sigResult.status === 'rejected') throw sigResult.reason;
      if (!sigResult.value) {
        return { ok: false, error: new OffchainReceiptValidationError('Offchain receipt signature is invalid') };
      }
      if (readsResult.status === 'rejected') throw readsResult.reason;
      const readResults = readsResult.value;
      const authorisedRes = readResults[0]!;
      const revokedRes = readResults[1]!;
      const materializedRes = readResults[2]!;
      const subjectRes = subjectIdx >= 0 ? readResults[subjectIdx] : undefined;
      const packageRes = packageIdx >= 0 ? readResults[packageIdx] : undefined;
      if (revokedRes.status === 'failure') throw revokedRes.error;
      if (materializedRes.status === 'failure') throw materializedRes.error;
      if (authorisedRes.status === 'failure') throw authorisedRes.error;
      if (revokedRes.result === true) {
        return { ok: false, error: new OffchainReceiptValidationError('Offchain receipt has been revoked on-chain') };
      }
      if (typeof materializedRes.result === 'bigint' && materializedRes.result > 0n) {
        return { ok: false, error: new OffchainReceiptValidationError('Offchain receipt is already materialized on-chain') };
      }
      if (authorisedRes.result !== true) {
        return { ok: false, error: new OffchainReceiptValidationError('Signer is not currently authorised for this action') };
      }
      if (subjectRes) {
        const resolved = await resolveSettledRead(
          subjectRes,
          directReadCall(this.client, calls[subjectIdx]!, snapshot.point),
        );
        if (!resolved.ok) {
          return { ok: false, error: new OffchainReceiptValidationError('Subject reference is not active for this application') };
        }
      }
      if (packageRes) {
        const resolved = await resolveSettledRead<{ appId?: Hex; workflowKey?: Hex } | undefined>(
          packageRes,
          directReadCall(this.client, calls[packageIdx]!, snapshot.point),
        );
        if (!resolved.ok) {
          return { ok: false, error: new OffchainReceiptValidationError('Rule package is not active or verified') };
        }
        const pkg = resolved.value;
        if (!pkg || !pkg.appId || !pkg.workflowKey
          || pkg.appId.toLowerCase() !== signed.receipt.appId.toLowerCase()
          || pkg.workflowKey.toLowerCase() !== signed.receipt.workflowKey.toLowerCase()) {
          return { ok: false, error: new OffchainReceiptValidationError('Rule package does not match receipt appId and workflowKey') };
        }
      }
      return { ok: true, snapshot: { blockNumber: snapshot.blockNumber, blockHash: snapshot.blockHash } };
    });
    if (!verification.ok) throw verification.error;
    const verifiedSnapshot = verification.snapshot;

    const createdAt = new Date().toISOString();
    const serialized = serializeVerifiedEnvelope(signed);
    const appIdLower = signed.receipt.appId.toLowerCase() as Hex;
    const workflowKeyLower = signed.receipt.workflowKey.toLowerCase() as Hex;
    const packageIdStr = signed.receipt.packageId.toString();
    const signerLower = signed.receipt.signer.toLowerCase() as Address;
    const authorityIdLower = signed.receipt.authorityId.toLowerCase() as Hex;
    const roleKeyLower = signed.receipt.roleKey.toLowerCase() as Hex;
    const actionKeyLower = signed.receipt.actionKey.toLowerCase() as Hex;
    const issuedAtStr = signed.receipt.issuedAt.toString();
    const expiresAtStr = signed.receipt.expiresAt.toString();

    // Check again inside the write transaction so a concurrent submission can reuse the stored receipt.
    let reportedSnapshot = verifiedSnapshot;
    const stored = inImmediateTxn(this.db, () => {
      const concurrent = this.stmtSelectReceipt.get(digestLower) as Row | undefined;
      if (concurrent) {
        const matched = this.matchExistingReceipt(concurrent, signed);
        reportedSnapshot = this.rowVerifiedSnapshot(concurrent) ?? verifiedSnapshot;
        return matched;
      }
      this.stmtInsertReceipt.run(
        digestLower,
        appIdLower,
        workflowKeyLower,
        packageIdStr,
        signed.receipt.kind,
        signerLower,
        authorityIdLower,
        roleKeyLower,
        actionKeyLower,
        issuedAtStr,
        expiresAtStr,
        serialized,
        createdAt,
        verifiedSnapshot.blockNumber.toString(),
        verifiedSnapshot.blockHash.toLowerCase(),
      );
      return {
        digest: digestLower as Hex,
        substrate: 'signed-receipt' as const,
        appId: appIdLower,
        workflowKey: workflowKeyLower,
        packageId: packageIdStr,
        kind: signed.receipt.kind,
        signer: signerLower,
        authorityId: authorityIdLower,
        roleKey: roleKeyLower,
        actionKey: actionKeyLower,
        issuedAt: issuedAtStr,
        expiresAt: expiresAtStr,
        signed,
        createdAt,
      };
    });
    options.onVerified?.(reportedSnapshot);
    return stored;
  }

  get(digest: Hex): StoredOffchainReceipt | undefined {
    const row = this.stmtSelectReceipt.get(digest.toLowerCase()) as Row | undefined;
    return row ? this.hydrateRow(row) : undefined;
  }

  getBatch(batchId: string): StoredOffchainBatch | undefined {
    const row = this.stmtSelectBatch.get(batchId) as Row | undefined;
    return row ? this.rowToBatch(row) : undefined;
  }

  list(filter: { appId?: Hex; workflowKey?: Hex; status?: string; limit?: number } = {}): StoredOffchainReceipt[] {
    return this.listPage(filter).items;
  }

  /** Cursor-paginated receipt query ordered deterministically by (created_at ASC, digest ASC). */
  listPage(filter: { appId?: Hex; workflowKey?: Hex; status?: string; after?: string; limit?: number } = {}): {
    items: StoredOffchainReceipt[];
    nextCursor?: string;
  } {
    return this.queryPage(
      'receipts',
      'o_receipts',
      'digest',
      filter,
      rows => {
        const pageBatchMemo = new Map<string, CachedMerkleBatch | undefined>();
        return rows.map(row => this.hydrateRow(row, undefined, pageBatchMemo));
      },
      item => ({ createdAt: item.createdAt, key: item.digest.toLowerCase() }),
    );
  }

  listBatches(filter: { appId?: Hex; workflowKey?: Hex; status?: 'prepared' | 'anchored'; limit?: number } = {}): StoredOffchainBatch[] {
    return this.listBatchesPage(filter).items;
  }

  /** Cursor-paginated batch query ordered deterministically by (created_at ASC, batch_id ASC). */
  listBatchesPage(filter: { appId?: Hex; workflowKey?: Hex; status?: 'prepared' | 'anchored'; after?: string; limit?: number } = {}): {
    items: StoredOffchainBatch[];
    nextCursor?: string;
  } {
    return this.queryPage(
      'batches',
      'o_batches',
      'batch_id',
      filter,
      rows => rows.map(row => this.rowToBatch(row)),
      item => ({ createdAt: item.createdAt, key: item.batchId }),
    );
  }

  private queryPage<T>(
    kind: 'receipts' | 'batches',
    table: 'o_receipts' | 'o_batches',
    keyColumn: 'digest' | 'batch_id',
    filter: { appId?: Hex; workflowKey?: Hex; status?: string; after?: string; limit?: number },
    mapRows: (rows: Row[]) => T[],
    cursorFor: (item: T) => { createdAt: string; key: string },
  ): { items: T[]; nextCursor?: string } {
    if (!isObjectRecord(filter)) {
      throw new QueryFilterError('invalid offchain filter');
    }
    const limit = normalizePageLimit(filter.limit);
    if (filter.appId !== undefined && !isBytes32Hex(filter.appId)) {
      throw new QueryFilterError('invalid appId');
    }
    if (filter.workflowKey !== undefined && !isBytes32Hex(filter.workflowKey)) {
      throw new QueryFilterError('invalid workflowKey');
    }
    if (filter.status !== undefined && (typeof filter.status !== 'string' || filter.status.length === 0)) {
      throw new QueryFilterError('invalid status');
    }
    let cachedFingerprint: string | undefined;
    const getFingerprint = () => (cachedFingerprint ??= offchainCursorFingerprint(kind, filter));
    const col = table === 'o_receipts' ? 'r.' : '';
    const where: string[] = [];
    const params: (string | number)[] = [];
    if (filter.appId !== undefined) { where.push(`${col}app_id = ?`); params.push(filter.appId.toLowerCase()); }
    if (filter.workflowKey !== undefined) { where.push(`${col}workflow_key = ?`); params.push(filter.workflowKey.toLowerCase()); }
    if (filter.status !== undefined) { where.push(`${col}status = ?`); params.push(filter.status); }
    if (filter.after !== undefined) {
      const cursor = decodeOffchainCursor(filter.after, getFingerprint());
      where.push(`(${col}created_at, ${col}${keyColumn}) > (?, ?)`);
      params.push(cursor.c, cursor.k);
    }
    const fromClause = table === 'o_receipts'
      ? 'r.*, b.merkle_root AS batch_merkle_root, b.chain_batch_id AS batch_chain_batch_id FROM o_receipts r LEFT JOIN o_batches b ON b.batch_id = r.batch_id'
      : `* FROM ${table}`;
    const sql = `SELECT ${fromClause}${where.length ? ` WHERE ${where.join(' AND ')}` : ''} ORDER BY ${col}created_at ASC, ${col}${keyColumn} ASC LIMIT ?`;
    params.push(limit + 1);
    const rows = this.prepareCached(sql).all(...params) as Row[];
    const hasMore = rows.length > limit;
    if (hasMore) rows.length = limit;
    const items = mapRows(rows);
    const last = items.at(-1);
    const next = hasMore && last ? cursorFor(last) : undefined;
    return {
      items,
      ...(next ? { nextCursor: encodeOffchainCursor(getFingerprint(), next.createdAt, next.key) } : {}),
    };
  }

  /** Aggregate unbatched off-chain receipts into a deterministic Merkle batch and return unsigned anchorBatch calldata. */
  prepareBatch(input: {
    appId: Hex;
    workflowKey: Hex;
    packageId: bigint;
    roleKey: Hex;
    authorityId: Hex;
    batchURI?: string;
    maxReceipts?: number;
  }): PreparedOffchainBatch {
    if (!isObjectRecord(input)) {
      throw new OffchainReceiptValidationError('Invalid prepareBatch input');
    }
    if (!isNonZeroBytes32(input.appId) || !isNonZeroBytes32(input.workflowKey)
      || !isNonZeroBytes32(input.roleKey) || !isNonZeroBytes32(input.authorityId)) {
      throw new OffchainReceiptValidationError('prepareBatch requires non-zero bytes32 appId, workflowKey, roleKey, and authorityId');
    }
    if (!isPositiveUint256BigInt(input.packageId)) {
      throw new OffchainReceiptValidationError('prepareBatch requires positive packageId');
    }
    const maxReceipts = input.maxReceipts === undefined ? 100 : input.maxReceipts;
    if (!Number.isSafeInteger(maxReceipts) || maxReceipts < 1 || maxReceipts > 1000) {
      throw new OffchainReceiptValidationError('maxReceipts must be an integer between 1 and 1000');
    }
    if (input.batchURI !== undefined && (typeof input.batchURI !== 'string' || input.batchURI.length === 0 || input.batchURI.length > 2048)) {
      throw new OffchainReceiptValidationError('Invalid batchURI');
    }
    const appIdLower = input.appId.toLowerCase();
    const workflowKeyLower = input.workflowKey.toLowerCase();
    const packageIdStr = input.packageId.toString();

    const { batchId, batchURI, digests, tree, windowStart, windowEnd } = inImmediateTxn(this.db, () => {
      const rows = this.stmtSelectUnbatched.all(
        appIdLower,
        workflowKeyLower,
        packageIdStr,
        maxReceipts,
      ) as Row[];
      if (rows.length === 0) {
        throw new OffchainReceiptValidationError('No unbatched off-chain receipts available for this scope');
      }

      const selectedDigests = rows.map(r => String(r.digest) as Hex);
      const merkleTree = buildReceiptMerkleBatch(selectedDigests);
      let start = BigInt(String(rows[0]!.issued_at));
      let end = start;
      for (let i = 1; i < rows.length; i += 1) {
        const issued = BigInt(String(rows[i]!.issued_at));
        if (issued < start) start = issued;
        if (issued > end) end = issued;
      }

      const id = randomUUID();
      const createdAt = new Date().toISOString();
      const uri = input.batchURI ?? `ava://offchain-batch/${id}`;

      this.stmtInsertBatch.run(
        id,
        appIdLower,
        workflowKeyLower,
        packageIdStr,
        merkleTree.root,
        selectedDigests.length,
        start.toString(),
        end.toString(),
        createdAt,
      );
      for (let i = 0; i < selectedDigests.length; i += 1) {
        this.stmtInsertBatchItem.run(id, i, selectedDigests[i]!);
        this.stmtMarkReceiptBatched.run('batched', id, i, selectedDigests[i]!);
      }
      return {
        batchId: id,
        batchURI: uri,
        digests: selectedDigests,
        tree: merkleTree,
        windowStart: start,
        windowEnd: end,
      };
    });
    this.putMerkleBatchCache(batchId, { merkleRoot: tree.root, tree });

    const data = encodeFunctionData({
      abi: offchainAnchorAbi,
      functionName: 'anchorBatch',
      args: [{
        appId: input.appId,
        workflowKey: input.workflowKey,
        packageId: input.packageId,
        roleKey: input.roleKey,
        authorityId: input.authorityId,
        batchRoot: tree.root,
        leafCount: digests.length,
        windowStart,
        windowEnd,
        batchURI,
      }],
    });

    return {
      batchId,
      appId: input.appId,
      workflowKey: input.workflowKey,
      packageId: packageIdStr,
      merkleRoot: tree.root,
      leafCount: digests.length,
      windowStart: windowStart.toString(),
      windowEnd: windowEnd.toString(),
      digests,
      call: { to: this.anchorAddress, data },
    };
  }

  /** Release an unanchored prepared batch so its receipts return to 'signed' and can be re-batched. */
  releasePreparedBatch(batchId: string): { batchId: string; releasedCount: number } {
    const releasedCount = inImmediateTxn(this.db, () => {
      const batch = this.stmtSelectBatchStatus.get(batchId) as Row | undefined;
      if (!batch) throw new OffchainReceiptValidationError('Prepared batch not found');
      if (String(batch.status) !== 'prepared') {
        throw new OffchainReceiptConflictError('Only unanchored prepared batches can be released');
      }
      const res = this.stmtReleaseReceipts.run(batchId);
      this.stmtClearReleasedBatchRef.run(batchId);
      this.stmtDeleteBatchItems.run(batchId);
      this.stmtDeleteBatch.run(batchId);
      return Number(res.changes);
    });
    this.merkleBatchCache.delete(batchId);
    return { batchId, releasedCount };
  }

  /** Record the on-chain batch ID when root, application, workflow, package, and leaf count match. */
  markBatchAnchored(match: AnchorBatchMatch): void {
    inImmediateTxn(this.db, () => { this.applyBatchAnchored(match); });
  }

  /** Update the local receipt projection after observing on-chain materialization. */
  markReceiptMaterialized(digest: Hex): void {
    this.stmtMaterializeReceipt.run(digest.toLowerCase());
  }

  /** Record app-scoped or signer-scoped revocation of an unmaterialized off-chain receipt. */
  markReceiptRevoked(digest: Hex, scope: { appId: Hex; actor: Address }): void {
    this.applyReceiptRevoked(digest, scope);
  }

  /** Apply canonical anchor events and any checkpoint together. A reorg can reset derived state before replay. */
  reconcileEvents(
    events: Iterable<QueryEvent>,
    options: { fullReset?: boolean; checkpoint?: { block: bigint; hash: Hex } | null } = {},
  ): void {
    const needsTxnWithoutEvents = options.fullReset === true || options.checkpoint !== undefined;
    if (!needsTxnWithoutEvents && Array.isArray(events) && events.length === 0) return;
    const applyEvent = (ev: QueryEvent): void => {
      if (!ev || !isObjectRecord(ev.args)) return;
      const args = ev.args;
      if (ev.event === 'OffchainBatchAnchored') {
        const chainBatchId = parseUint256Input(args.batchId);
        const packageId = parseUint256Input(args.packageId);
        const leafCount = parseSafeNonNegativeInt(args.leafCount);
        if (
          isBytes32Hex(args.batchRoot)
          && isBytes32Hex(args.appId)
          && isBytes32Hex(args.workflowKey)
          && chainBatchId !== undefined
          && packageId !== undefined
          && leafCount !== undefined
        ) {
          this.applyBatchAnchored({
            merkleRoot: args.batchRoot,
            chainBatchId,
            appId: args.appId,
            workflowKey: args.workflowKey,
            packageId,
            leafCount,
          });
        }
      } else if (ev.event === 'OffchainReceiptMaterialized' && isBytes32Hex(args.receiptDigest)) {
        this.stmtMaterializeReceipt.run(args.receiptDigest.toLowerCase());
      } else if (ev.event === 'OffchainReceiptRevoked'
        && isBytes32Hex(args.receiptDigest)
        && isBytes32Hex(args.appId)
        && isAddressHex(args.actor)) {
        this.applyReceiptRevoked(args.receiptDigest, {
          appId: args.appId,
          actor: args.actor,
        });
      }
    };
    const iter = events[Symbol.iterator]();
    let exhausted = false;
    let threw = false;
    try {
      if (needsTxnWithoutEvents) {
        inImmediateTxn(this.db, () => {
          if (options.fullReset === true) {
            this.stmtResetBatches.run();
            this.stmtResetReceipts.run();
          }
          while (true) {
            const next = iter.next();
            if (next.done) {
              exhausted = true;
              break;
            }
            applyEvent(next.value);
          }
          if (options.checkpoint !== undefined) {
            this.setReconcileCheckpoint(options.checkpoint ?? undefined);
          }
        });
      } else {
        const first = iter.next();
        if (first.done) {
          exhausted = true;
          return;
        }
        inImmediateTxn(this.db, () => {
          applyEvent(first.value);
          while (true) {
            const next = iter.next();
            if (next.done) {
              exhausted = true;
              break;
            }
            applyEvent(next.value);
          }
        });
      }
    } catch (error) {
      threw = true;
      throw error;
    } finally {
      if (!exhausted) {
        if (threw) {
          try { iter.return?.(); } catch { /* preserve original error per ES IteratorClose */ }
        } else {
          iter.return?.();
        }
      }
    }
  }

  private applyBatchAnchored(match: AnchorBatchMatch): void {
    const batch = this.stmtFindBatchByRoot.get(
      match.merkleRoot.toLowerCase(),
      match.appId.toLowerCase(),
      match.workflowKey.toLowerCase(),
      match.packageId.toString(),
      match.leafCount,
    ) as Row | undefined;
    if (!batch) return;
    const batchId = String(batch.batch_id);
    const chainBatchId = match.chainBatchId.toString();
    this.stmtAnchorBatch.run(chainBatchId, batchId);
    this.stmtAnchorReceipts.run(batchId);
  }

  private applyReceiptRevoked(digest: Hex, scope: { appId: Hex; actor: Address }): void {
    if (scope.appId.toLowerCase() === zeroHash) {
      this.stmtRevokeBySigner.run(digest.toLowerCase(), scope.actor.toLowerCase());
      return;
    }
    this.stmtRevokeByApp.run(digest.toLowerCase(), scope.appId.toLowerCase());
  }

  private putMerkleBatchCache(batchId: string, entry: CachedMerkleBatch): void {
    if (this.merkleBatchCache.has(batchId)) {
      this.merkleBatchCache.delete(batchId);
    } else if (this.merkleBatchCache.size >= AvaOffchainStore.MAX_MERKLE_BATCH_CACHE) {
      const oldest = this.merkleBatchCache.keys().next().value;
      if (oldest !== undefined) this.merkleBatchCache.delete(oldest);
    }
    this.merkleBatchCache.set(batchId, entry);
  }

  private getOrBuildBatchCache(batchId: string, merkleRoot: Hex): CachedMerkleBatch | undefined {
    const hit = this.merkleBatchCache.get(batchId);
    if (hit) {
      this.merkleBatchCache.delete(batchId);
      this.merkleBatchCache.set(batchId, hit);
      return hit;
    }
    const itemRows = this.stmtSelectBatchItems.all(batchId) as Row[];
    if (itemRows.length === 0) return undefined;
    const entry: CachedMerkleBatch = {
      merkleRoot,
      tree: buildReceiptMerkleBatch(itemRows.map(r => String(r.digest) as Hex)),
    };
    this.putMerkleBatchCache(batchId, entry);
    return entry;
  }

  private prepareCached(sql: string): Stmt {
    return prepareCachedStatement(this.db, this.stmtCache, sql, AvaOffchainStore.MAX_STMT_CACHE);
  }

  private rowVerifiedSnapshot(row: Row): { blockNumber: bigint; blockHash: Hex } | undefined {
    const blockNumber = parseUint256Decimal(row.verified_block_number);
    if (blockNumber !== undefined && isNonZeroBytes32(row.verified_block_hash)) {
      return { blockNumber, blockHash: row.verified_block_hash };
    }
    return undefined;
  }

  private matchExistingReceipt(row: Row, signed: SignedOffchainReceipt): StoredOffchainReceipt {
    const prev = deserializeStoredEnvelope(String(row.envelope_json));
    if (prev.signature.toLowerCase() === signed.signature.toLowerCase()) {
      return this.hydrateRow(row, prev);
    }
    throw new OffchainReceiptConflictError('Conflicting signature for existing offchain receipt digest');
  }

  private rowToBatch(row: Row): StoredOffchainBatch {
    return {
      batchId: String(row.batch_id),
      appId: String(row.app_id) as Hex,
      workflowKey: String(row.workflow_key) as Hex,
      packageId: String(row.package_id),
      merkleRoot: String(row.merkle_root) as Hex,
      leafCount: Number(row.leaf_count),
      windowStart: String(row.window_start),
      windowEnd: String(row.window_end),
      status: String(row.status) === 'anchored' ? 'anchored' : 'prepared',
      ...(row.chain_batch_id !== null ? { chainBatchId: String(row.chain_batch_id) } : {}),
      createdAt: String(row.created_at),
    };
  }

  private hydrateRow(
    row: Row,
    preParsedSigned?: SignedOffchainReceipt,
    pageBatchMemo?: Map<string, CachedMerkleBatch | undefined>,
  ): StoredOffchainReceipt {
    const signed = preParsedSigned ?? deserializeStoredEnvelope(String(row.envelope_json));
    const batchId = row.batch_id !== null ? String(row.batch_id) : undefined;
    let merkleRoot: Hex | undefined;
    let merkleProof: Hex[] | undefined;
    let chainBatchId: string | undefined;
    if (batchId !== undefined && row.leaf_index !== null && typeof row.batch_merkle_root === 'string') {
      let cached: CachedMerkleBatch | undefined;
      if (pageBatchMemo && pageBatchMemo.has(batchId)) {
        cached = pageBatchMemo.get(batchId);
      } else {
        cached = this.getOrBuildBatchCache(batchId, row.batch_merkle_root as Hex);
        pageBatchMemo?.set(batchId, cached);
      }
      if (cached) {
        merkleRoot = cached.merkleRoot;
        chainBatchId = row.batch_chain_batch_id !== null && row.batch_chain_batch_id !== undefined
          ? String(row.batch_chain_batch_id)
          : undefined;
        merkleProof = cached.tree.getProof(Number(row.leaf_index));
      }
    }
    return {
      digest: String(row.digest) as Hex,
      substrate: statusToSubstrate(String(row.status)),
      appId: String(row.app_id) as Hex,
      workflowKey: String(row.workflow_key) as Hex,
      packageId: String(row.package_id),
      kind: Number(row.kind),
      signer: String(row.signer) as Address,
      authorityId: String(row.authority_id) as Hex,
      roleKey: String(row.role_key) as Hex,
      actionKey: String(row.action_key) as Hex,
      issuedAt: String(row.issued_at),
      expiresAt: String(row.expires_at),
      ...(batchId !== undefined ? { batchId } : {}),
      ...(chainBatchId !== undefined ? { chainBatchId } : {}),
      ...(merkleRoot !== undefined ? { merkleRoot } : {}),
      ...(merkleProof !== undefined ? { merkleProof } : {}),
      signed,
      createdAt: String(row.created_at),
    };
  }
}
