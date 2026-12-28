import { spawn, type ChildProcessByStdio } from "node:child_process";
import { accessSync, constants as fsConstants, statSync } from "node:fs";
import type { Readable, Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import type { Hex } from "viem";
import type {
  SealedTransferBundle,
  TransferCipherSuite,
  TransferRecipientPublicKey,
} from "@ava-protocol/sdk";
import { isObjectRecord, isPlainObject } from "./chain-policy.ts";

export type {
  SealedTransferBundle,
  TransferCipherSuite,
  TransferRecipientPublicKey,
} from "@ava-protocol/sdk";

const MAX_WIRE_BYTES = 4 * 1024 * 1024;
const MAX_PLAINTEXT_BYTES = 2 * 1024 * 1024;
const MAX_RECORD_BYTES = 2_800_320;
const MAX_ENVELOPE_B64_LEN = Math.ceil(MAX_RECORD_BYTES / 3) * 4;
const DEFAULT_CALL_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_PENDING = 64;
const WORKER_IDLE_MS = 3_000;
const MIN_WORKER_IDLE_MS = 50;
const MAX_WORKER_IDLE_MS = 2_147_483_647;
const WORKER_EXIT_GRACE_MS = 250;
const HEX32 = /^0x[0-9a-f]{64}$/;
const ZERO_HEX32 = `0x${"0".repeat(64)}`;
const CUSTODY_MODES = new Set(["legacy", "profile", "prepared", "activation_incomplete", "portable"]);
const TRANSFER_SUITE: TransferCipherSuite = "x25519-mlkem768";
const X25519_KEY_BYTES = 32;
const MLKEM768_EK_BYTES = 1184;
const MLKEM768_CT_BYTES = 1088;
const WRAP_NONCE_BYTES = 12;
const WRAPPED_CONTENT_KEY_BYTES = 48;
const RECEIPT_KEYS = ["appId", "caseId", "ciphertextHash", "materialClass", "policyId", "resourceId", "uri"] as const;
const RECIPIENT_PUBLIC_KEY_KEYS = ["mlkem768PublicKeyBase64", "recipientKeyId", "suite", "version", "x25519PublicKeyBase64"] as const;
const SEALED_TRANSFER_BUNDLE_KEYS = [
  "envelopeBase64",
  "mlkem768CiphertextBase64",
  "receipt",
  "recipientKeyId",
  "suite",
  "version",
  "wrapNonceBase64",
  "wrappedContentKeyBase64",
  "x25519EphemeralPublicKeyBase64",
] as const;
const OPEN_TRANSFER_RESULT_KEYS = ["metadata", "payloadBase64", "receipt"] as const;
const BASE64_SEXTET = new Int8Array(128).fill(-1);
for (let i = 0; i < 26; i++) {
  BASE64_SEXTET[65 + i] = i;
  BASE64_SEXTET[97 + i] = 26 + i;
}
for (let i = 0; i < 10; i++) {
  BASE64_SEXTET[48 + i] = 52 + i;
}
BASE64_SEXTET[43] = 62;
BASE64_SEXTET[47] = 63;

export interface MaterialReceipt {
  resourceId: Hex;
  appId: Hex;
  caseId: Hex;
  policyId: 1;
  materialClass: Hex;
  ciphertextHash: Hex;
  uri: string;
}

export interface MaterialCustody {
  stage(caseId: Hex, materialClass: Hex, payload: Buffer, metadata: Record<string, unknown>): Promise<MaterialReceipt>;
  read(receipt: MaterialReceipt): Promise<{ payload: Buffer; metadata: Record<string, unknown> }>;
}

export type CustodyCredentials = { masterKeyFile: string; credentialProfileFile?: never }
  | { credentialProfileFile: string; masterKeyFile?: never };
export type LocalCustodyOptions = {
  appId: Hex;
  vaultPath: string;
  custodyBin?: string;
  rootDirectory?: string;
  /** Maximum number of queued worker requests while one request is in flight (default 64). */
  maxPending?: number;
  /** Idle shutdown delay in milliseconds for the worker process (default 3000, range 50..2147483647). */
  workerIdleMs?: number;
} & CustodyCredentials;
export type CustodyOperatorRequest = ({ operation: "prepare"; newMasterKeyFile: string;
  expectedReceipts: readonly MaterialReceipt[] } & CustodyCredentials)
  | { operation: "export-profile"; credentialProfileFile: string; masterKeyFile?: never }
  | { operation: "install-profile"; activeKeyFile: string; profile: CustodyPortableProfile }
  | { operation: "activate"; generationId: string } | { operation: "inspect" };
export interface CustodyPortableProfile { version: 1; generationId: string; keyIds: string[];
  manifestHash: string; nonce: string; sealedHistory: string }
export interface TransferHostOptions {
  custodyBin?: string;
  rootDirectory?: string;
}

export interface CustodyStatus { mode: "legacy" | "profile" | "prepared" | "activation_incomplete" | "portable";
  generationId?: string; keyCount?: number; recordCount?: number; expectedReceiptCount?: number;
  candidateGenerationIds?: string[]; profile?: CustodyPortableProfile; writeVaultVersion?: number }

interface ResolvedCustodyBinary {
  readonly binaryPath: string;
  readonly isBundled: boolean;
}

interface BinaryFingerprint {
  readonly binaryPath: string;
  readonly isBundled: boolean;
  readonly dev: bigint;
  readonly ino: bigint;
  readonly size: bigint;
  readonly mtimeNs: bigint;
  readonly ctimeNs: bigint;
}

function resolveCustodyBinaryInfo(explicitBin?: string): ResolvedCustodyBinary {
  if (explicitBin !== undefined) {
    if (typeof explicitBin !== "string") throw custodyError();
    const trimmed = explicitBin.trim();
    if (trimmed.length === 0) throw custodyError();
    const candidate = resolve(trimmed);
    if (!isExecutableFile(candidate)) throw custodyError();
    return { binaryPath: candidate, isBundled: false };
  }
  const envBin = process.env.AVA_CUSTODY_BIN;
  if (envBin !== undefined && envBin.trim().length > 0) {
    const candidate = resolve(envBin.trim());
    if (!isExecutableFile(candidate)) throw custodyError();
    return { binaryPath: candidate, isBundled: false };
  }
  const bundled = fileURLToPath(new URL("./bin/ava-custody", import.meta.url));
  if (isExecutableFile(bundled)) return { binaryPath: bundled, isBundled: true };
  if (import.meta.url.endsWith(".ts")) {
    const devFallback = fileURLToPath(new URL("../dist/bin/ava-custody", import.meta.url));
    if (isExecutableFile(devFallback)) return { binaryPath: devFallback, isBundled: true };
  }
  throw custodyError();
}

/** Resolve the explicit binary path, environment override, or bundled ava-custody binary. */
export function resolveCustodyBinary(explicitBin?: string): string {
  return resolveCustodyBinaryInfo(explicitBin).binaryPath;
}

/** Local stopped-operator custody command runner. */
export async function runCustodyOperator(options: {
  vaultPath: string;
  custodyBin?: string;
  rootDirectory?: string;
}, operation: CustodyOperatorRequest): Promise<CustodyStatus> {
  if (!isObjectRecord(options)
    || typeof options.vaultPath !== "string" || options.vaultPath.length === 0
    || (options.custodyBin !== undefined && typeof options.custodyBin !== "string")
    || (options.rootDirectory !== undefined && typeof options.rootDirectory !== "string")
    || !isObjectRecord(operation)
    || typeof operation.operation !== "string" || operation.operation.length === 0) {
    throw custodyError();
  }
  const result = await callCustody(["custody-operator"], { ...operation, vaultPath: options.vaultPath },
    options.custodyBin, resolve(options.rootDirectory ?? process.cwd()), 300_000);
  if (typeof result.mode !== "string" || !CUSTODY_MODES.has(result.mode)) throw custodyError();
  return result as unknown as CustodyStatus;
}

function isValidTransferHostOptions(options: unknown): options is TransferHostOptions & { recipientKeyFile: string } {
  return isObjectRecord(options) && typeof options.recipientKeyFile === "string" && options.recipientKeyFile.length > 0
    && (options.custodyBin === undefined || typeof options.custodyBin === "string")
    && (options.rootDirectory === undefined || typeof options.rootDirectory === "string");
}

/** Generates a host-confined hybrid post-quantum recipient keypair (X25519 + ML-KEM-768). */
export async function generateTransferRecipientKey(
  options: TransferHostOptions & { recipientKeyFile: string },
): Promise<TransferRecipientPublicKey> {
  if (!isValidTransferHostOptions(options)) throw custodyError();
  const rootDirectory = resolve(options.rootDirectory ?? process.cwd());
  const result = await callCustody(
    ["material-custody"],
    { operation: "generate-recipient-key", recipientKeyFile: options.recipientKeyFile },
    options.custodyBin,
    rootDirectory,
    DEFAULT_CALL_TIMEOUT_MS,
  );
  if (!isTransferRecipientPublicKey(result)) throw custodyError();
  return result;
}

/** Opens a sealed hybrid post-quantum transfer bundle using a host-confined recipient private key. */
export async function openSealedTransfer(
  options: TransferHostOptions & { recipientKeyFile: string; allowLegacyV1?: boolean },
  transfer: SealedTransferBundle,
): Promise<{ receipt: MaterialReceipt; payload: Buffer; metadata: Record<string, unknown> }> {
  if (!isValidTransferHostOptions(options)
      || (options.allowLegacyV1 !== undefined && typeof options.allowLegacyV1 !== "boolean")) {
    throw custodyError();
  }
  let transferSnapshot: SealedTransferBundle;
  try {
    transferSnapshot = snapshotSealedTransferBundle(transfer);
  } catch {
    throw custodyError();
  }
  const binaryInfo = resolveCustodyBinaryInfo(options.custodyBin);
  if (!isSealedTransferBundleValues(transferSnapshot, binaryInfo.isBundled)) {
    throw custodyError();
  }
  const expectedReceipt = transferSnapshot.receipt;
  const recipientKeyFile = options.recipientKeyFile;
  const allowLegacyV1 = options.allowLegacyV1 === true;
  const rootDirectory = resolve(options.rootDirectory ?? process.cwd());
  const result = await callCustodyWithBinary(
    ["material-custody"],
    binaryInfo.binaryPath,
    {
      operation: "open-transfer",
      recipientKeyFile,
      transfer: transferSnapshot,
      allowLegacyV1,
    },
    rootDirectory,
    DEFAULT_CALL_TIMEOUT_MS,
  );
  if (!hasExactKeys(result, OPEN_TRANSFER_RESULT_KEYS)
      || !isReceipt(result.receipt)
      || !receiptsEqual(result.receipt, expectedReceipt)
      || typeof result.payloadBase64 !== "string"
      || !isPlainObject(result.metadata)) {
    throw custodyError();
  }
  // The custody kernel checks the four-byte prefix, metadata, and payload against the plaintext limit.
  const payload = decodeBase64(result.payloadBase64, MAX_PLAINTEXT_BYTES, binaryInfo.isBundled);
  return { receipt: result.receipt, payload, metadata: result.metadata };
}

/** Raised when local encrypted material cannot be staged or read. */
export class MaterialCustodyUnavailableError extends Error {
  constructor() { super("Draft custody request failed (E_CUSTODY)"); this.name = "DraftCustodyUnavailableError"; }
}

/** Native Rust-backed adapter for local encrypted material storage. */
export class LocalMaterialCustody implements MaterialCustody {
  private readonly appId: Hex;
  private readonly vaultPath: string;
  private readonly credentials: CustodyCredentials;
  private readonly custodyBin?: string;
  private readonly rootDirectory: string;
  private readonly worker: CustodyWorker;
  private pendingWriteCheck?: Promise<number>;

  constructor(options: LocalCustodyOptions) {
    if (!isObjectRecord(options)
      || !isHex32(options.appId)
      || typeof options.vaultPath !== "string" || options.vaultPath.length === 0
      || (options.rootDirectory !== undefined && typeof options.rootDirectory !== "string")) {
      throw custodyError();
    }
    this.appId = options.appId;
    this.vaultPath = options.vaultPath;
    const legacy = typeof options.masterKeyFile === "string" && options.masterKeyFile.length > 0;
    const profile = typeof options.credentialProfileFile === "string" && options.credentialProfileFile.length > 0;
    if (legacy === profile || (legacy && options.credentialProfileFile !== undefined)
      || (profile && options.masterKeyFile !== undefined)) throw custodyError();
    if (options.custodyBin !== undefined && typeof options.custodyBin !== "string") throw custodyError();
    if (options.maxPending !== undefined && (!Number.isSafeInteger(options.maxPending) || options.maxPending < 1)) {
      throw custodyError();
    }
    if (options.workerIdleMs !== undefined && (
      !Number.isSafeInteger(options.workerIdleMs)
      || options.workerIdleMs < MIN_WORKER_IDLE_MS
      || options.workerIdleMs > MAX_WORKER_IDLE_MS
    )) {
      throw custodyError();
    }
    this.credentials = legacy ? { masterKeyFile: options.masterKeyFile! }
      : { credentialProfileFile: options.credentialProfileFile! };
    this.custodyBin = options.custodyBin;
    this.rootDirectory = resolve(options.rootDirectory ?? process.cwd());
    this.worker = new CustodyWorker(
      this.custodyBin,
      this.rootDirectory,
      options.maxPending ?? DEFAULT_MAX_PENDING,
      options.workerIdleMs ?? WORKER_IDLE_MS,
    );
  }

  async stage(caseId: Hex, materialClass: Hex, payload: Buffer,
              metadata: Record<string, unknown>): Promise<MaterialReceipt> {
    if (!isHex32(caseId) || !isHex32(materialClass) || !Buffer.isBuffer(payload)
        || payload.length > MAX_PLAINTEXT_BYTES || !isPlainObject(metadata)) throw custodyError();
    const putFrame = encodeWorkerFrame({
      operation: "put", vaultPath: this.vaultPath, ...this.credentials,
      appId: this.appId, caseId, materialClass,
      payloadBase64: payload.toString("base64"), metadata,
    });
    try {
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const verifiedGeneration = await this.ensureWriteVaultV2();
        try {
          const { result } = await this.worker.requestFrameWithGeneration(
            putFrame,
            { requiredGeneration: verifiedGeneration, retryableGenerationMismatch: attempt === 0 },
          );
          if (!isReceipt(result, this.appId) || result.caseId !== caseId || result.materialClass !== materialClass) throw custodyError();
          return result;
        } catch (error) {
          if (attempt === 0 && error instanceof WorkerGenerationMismatchError) {
            continue;
          }
          throw error instanceof WorkerGenerationMismatchError ? custodyError() : error;
        }
      }
      throw custodyError();
    } finally {
      zeroBuffer(putFrame);
    }
  }

  async read(receipt: MaterialReceipt): Promise<{ payload: Buffer; metadata: Record<string, unknown> }> {
    let receiptSnapshot: MaterialReceipt;
    try {
      receiptSnapshot = snapshotReceipt(receipt);
    } catch {
      throw custodyError();
    }
    if (!isReceiptValues(receiptSnapshot, this.appId)) throw custodyError();
    const { result, isBundled } = await this.worker.requestWithGeneration({
      operation: "read", vaultPath: this.vaultPath, ...this.credentials, receipt: receiptSnapshot,
    });
    if (typeof result.payloadBase64 !== "string" || !isPlainObject(result.metadata)) {
      throw custodyError();
    }
    // The custody kernel checks the four-byte prefix, metadata, and payload against the plaintext limit.
    const payload = decodeBase64(result.payloadBase64, MAX_PLAINTEXT_BYTES, isBundled);
    return { payload, metadata: result.metadata };
  }

  async sealTransfer(
    receipt: MaterialReceipt,
    recipientPublicKey: TransferRecipientPublicKey,
  ): Promise<SealedTransferBundle> {
    let expectedReceipt: MaterialReceipt;
    let recipientPublicKeySnapshot: TransferRecipientPublicKey;
    try {
      expectedReceipt = snapshotReceipt(receipt);
      recipientPublicKeySnapshot = snapshotRecipientPublicKey(recipientPublicKey);
    } catch {
      throw custodyError();
    }
    if (!isReceiptValues(expectedReceipt, this.appId) || !isTransferRecipientPublicKeyValues(recipientPublicKeySnapshot)) {
      throw custodyError();
    }
    const expectedRecipientKeyId = recipientPublicKeySnapshot.recipientKeyId;
    const { result, isBundled } = await this.worker.requestWithGeneration({
      operation: "seal-transfer",
      vaultPath: this.vaultPath,
      ...this.credentials,
      receipt: expectedReceipt,
      recipientPublicKey: recipientPublicKeySnapshot,
    });
    if (!isSealedTransferBundle(result, isBundled)
        || result.recipientKeyId !== expectedRecipientKeyId
        || !receiptsEqual(result.receipt, expectedReceipt)) {
      throw custodyError();
    }
    return result;
  }

  async verifyConfiguration(): Promise<CustodyStatus> {
    const { status } = await this.verifyConfigurationWithGeneration();
    return status;
  }

  private async verifyConfigurationWithGeneration(): Promise<{ status: CustodyStatus; generation: number }> {
    let result: Record<string, unknown>;
    let generation: number;
    try {
      ({ result, generation } = await this.worker.requestWithGeneration({
        operation: "check",
        vaultPath: this.vaultPath,
        ...this.credentials,
      }));
    } catch (error) {
      this.worker.clearWriteVaultV2();
      throw error;
    }
    if ((result.mode !== "legacy" && result.mode !== "profile") || result.writeVaultVersion !== 2) {
      this.worker.clearWriteVaultV2();
      throw custodyError();
    }
    this.worker.markWriteVaultV2(generation);
    return { status: result as unknown as CustodyStatus, generation };
  }

  private ensureWriteVaultV2(): Promise<number> {
    const generation = this.worker.ensureVerifiedWriteGeneration();
    if (generation > 0) {
      return Promise.resolve(generation);
    }
    if (this.pendingWriteCheck) return this.pendingWriteCheck;
    const check = (async (): Promise<number> => {
      try {
        const { generation: verifiedGeneration } = await this.verifyConfigurationWithGeneration();
        return verifiedGeneration;
      } finally {
        this.pendingWriteCheck = undefined;
      }
    })();
    this.pendingWriteCheck = check;
    return check;
  }

  close(): void {
    this.worker.close();
  }
}

interface Refable {
  ref?: () => void;
  unref?: () => void;
}

interface WorkerResponse {
  readonly result: Record<string, unknown>;
  readonly generation: number;
  readonly isBundled: boolean;
}

class WorkerGenerationMismatchError extends Error {}

interface PendingWorkerRequest {
  readonly input: Buffer;
  readonly timeoutMs: number;
  readonly requiredGeneration?: number;
  readonly retryableGenerationMismatch?: boolean;
  readonly resolve: (response: WorkerResponse) => void;
  readonly reject: (error: Error) => void;
}

function setHandleRef(handle: unknown, referenced: boolean): void {
  const target = handle as Refable | null | undefined;
  if (referenced) target?.ref?.();
  else target?.unref?.();
}

function scheduleGraceSigkill(proc: ChildProcessByStdio<Writable, Readable, null>): void {
  if (proc.pid === undefined || proc.exitCode !== null || proc.signalCode !== null) return;
  const killTimer = setTimeout(() => {
    if (proc.pid !== undefined && proc.exitCode === null && proc.signalCode === null) {
      try { proc.kill("SIGKILL"); } catch { /* ignore */ }
    }
  }, WORKER_EXIT_GRACE_MS);
  killTimer.unref();
  proc.once("exit", () => clearTimeout(killTimer));
}

function zeroBuffer(buf: Buffer | undefined): void {
  buf?.fill(0);
}

function clearChunks(chunks: Buffer[]): void {
  for (let i = 0; i < chunks.length; i++) chunks[i]?.fill(0);
  chunks.length = 0;
}

function encodeWorkerFrame(payload: Record<string, unknown>): Buffer {
  let input: Buffer;
  try {
    const serialized = JSON.stringify(payload);
    if (typeof serialized !== "string") throw custodyError();
    input = Buffer.from(`${serialized}\n`, "utf8");
  } catch {
    throw custodyError();
  }
  if (input.length > MAX_WIRE_BYTES + 1) {
    zeroBuffer(input);
    throw custodyError();
  }
  return input;
}

/** Lazily spawned, idle-expiring stdio worker scoped to one LocalMaterialCustody host root. */
class CustodyWorker {
  private readonly custodyBin?: string;
  private readonly rootDirectory: string;
  private readonly maxPending: number;
  private readonly workerIdleMs: number;
  private queue: (PendingWorkerRequest | undefined)[] = [];
  private queueHead = 0;
  private child?: ChildProcessByStdio<Writable, Readable, null>;
  private generation = 0;
  private active?: PendingWorkerRequest;
  private activeTimer?: ReturnType<typeof setTimeout>;
  private idleTimer?: ReturnType<typeof setTimeout>;
  private chunks: Buffer[] = [];
  private bufferedBytes = 0;
  private closed = false;
  private activeBinaryIsBundled = false;
  private activeBinaryFingerprint?: BinaryFingerprint;
  private verifiedWriteGeneration = 0;
  private verifiedWriteFingerprint?: BinaryFingerprint;

  constructor(
    custodyBin: string | undefined,
    rootDirectory: string,
    maxPending = DEFAULT_MAX_PENDING,
    workerIdleMs = WORKER_IDLE_MS,
  ) {
    this.custodyBin = custodyBin;
    this.rootDirectory = rootDirectory;
    this.maxPending = maxPending;
    this.workerIdleMs = workerIdleMs;
  }

  activeGeneration(): number {
    const proc = this.child;
    if (!proc || proc.exitCode !== null || proc.signalCode !== null || proc.killed
        || proc.stdin.destroyed || !proc.stdin.writable) {
      return 0;
    }
    return this.generation;
  }

  markWriteVaultV2(generation: number): void {
    if (this.activeGeneration() === generation && this.activeBinaryFingerprint !== undefined) {
      this.verifiedWriteGeneration = generation;
      this.verifiedWriteFingerprint = this.activeBinaryFingerprint;
    }
  }

  clearWriteVaultV2(): void {
    this.verifiedWriteGeneration = 0;
    this.verifiedWriteFingerprint = undefined;
  }

  /**
   * Reuse a live verified worker generation, or respawn directly across a clean idle
   * shutdown when the binary's path, type, inode, size, and timestamps are unchanged.
   * Any worker fault, kill, close, or failed check clears the cached fingerprint so
   * crash respawns always execute a fresh live `check`.
   */
  ensureVerifiedWriteGeneration(): number {
    const live = this.activeGeneration();
    if (live > 0 && this.verifiedWriteGeneration === live) return live;
    if (this.child || this.active || this.closed || this.queueHead < this.queue.length
        || this.verifiedWriteFingerprint === undefined) {
      return 0;
    }
    let binaryInfo: ResolvedCustodyBinary;
    try {
      binaryInfo = resolveCustodyBinaryInfo(this.custodyBin);
    } catch {
      this.clearWriteVaultV2();
      return 0;
    }
    const currentFingerprint = statBinaryFingerprint(binaryInfo);
    if (!currentFingerprint || !binaryFingerprintsEqual(this.verifiedWriteFingerprint, currentFingerprint)) {
      this.clearWriteVaultV2();
      return 0;
    }
    try {
      this.spawnWorker(binaryInfo, currentFingerprint);
      this.enterIdle();
      return this.verifiedWriteGeneration;
    } catch {
      this.clearWriteVaultV2();
      return 0;
    }
  }

  requestWithGeneration(
    payload: Record<string, unknown>,
    options: { timeoutMs?: number; requiredGeneration?: number } = {},
  ): Promise<WorkerResponse> {
    let input: Buffer;
    try {
      input = encodeWorkerFrame(payload);
    } catch (error) {
      return Promise.reject(error instanceof Error ? error : custodyError());
    }
    return this.requestFrameWithGeneration(input, options);
  }

  requestFrameWithGeneration(
    input: Buffer,
    options: { timeoutMs?: number; requiredGeneration?: number; retryableGenerationMismatch?: boolean } = {},
  ): Promise<WorkerResponse> {
    if (this.closed) {
      zeroBuffer(input);
      return Promise.reject(custodyError());
    }
    if (this.active !== undefined && this.queue.length - this.queueHead >= this.maxPending) {
      zeroBuffer(input);
      return Promise.reject(custodyError());
    }
    const timeoutMs = options.timeoutMs ?? DEFAULT_CALL_TIMEOUT_MS;
    const requiredGeneration = options.requiredGeneration;
    const retryableGenerationMismatch = options.retryableGenerationMismatch;
    return new Promise((resolveResult, rejectResult) => {
      this.queue.push({
        input,
        timeoutMs,
        requiredGeneration,
        retryableGenerationMismatch,
        resolve: resolveResult,
        reject: rejectResult,
      });
      if (!this.active) this.pump();
    });
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    const active = this.active;
    this.active = undefined;
    if (this.activeTimer !== undefined) {
      clearTimeout(this.activeTimer);
      this.activeTimer = undefined;
    }
    this.clearIdleTimer();
    this.clearWriteVaultV2();
    this.activeBinaryFingerprint = undefined;
    const pending: PendingWorkerRequest[] = [];
    if (active) pending.push(active);
    for (let i = this.queueHead; i < this.queue.length; i += 1) {
      const item = this.queue[i];
      if (item) pending.push(item);
      this.queue[i] = undefined;
    }
    this.queue.length = 0;
    this.queueHead = 0;
    const proc = this.child;
    if (proc) {
      this.killWorker(proc);
    } else {
      clearChunks(this.chunks);
      this.bufferedBytes = 0;
    }
    for (const item of pending) {
      zeroBuffer(item.input);
      item.reject(custodyError());
    }
  }

  private dequeue(): PendingWorkerRequest | undefined {
    if (this.queueHead >= this.queue.length) return undefined;
    const next = this.queue[this.queueHead];
    this.queue[this.queueHead] = undefined;
    this.queueHead += 1;
    if (this.queueHead === this.queue.length) {
      this.queue.length = 0;
      this.queueHead = 0;
    } else if (this.queueHead >= 64 && this.queueHead * 2 >= this.queue.length) {
      this.queue = this.queue.slice(this.queueHead);
      this.queueHead = 0;
    }
    return next;
  }

  private pump(): void {
    while (!this.active) {
      const next = this.dequeue();
      if (!next) {
        this.enterIdle();
        return;
      }
      this.clearIdleTimer();
      let proc = this.child;
      const procHealthy = proc !== undefined
        && proc.exitCode === null
        && proc.signalCode === null
        && !proc.killed
        && !proc.stdin.destroyed
        && proc.stdin.writable;
      if (next.requiredGeneration !== undefined) {
        if (!procHealthy || this.generation !== next.requiredGeneration) {
          if (proc && !procHealthy) this.killWorker(proc);
          if (next.retryableGenerationMismatch) {
            next.reject(new WorkerGenerationMismatchError());
          } else {
            zeroBuffer(next.input);
            next.reject(custodyError());
          }
          continue;
        }
      } else if (!procHealthy) {
        if (proc) this.killWorker(proc);
        try {
          proc = this.spawnWorker();
        } catch {
          zeroBuffer(next.input);
          next.reject(custodyError());
          continue;
        }
      }
      const liveProc = proc!;
      this.active = next;
      this.setWorkerRef(liveProc, true);
      clearChunks(this.chunks);
      this.bufferedBytes = 0;
      this.activeTimer = setTimeout(() => {
        if (this.active === next) this.failActiveAndKill(liveProc);
      }, next.timeoutMs);
      try {
        liveProc.stdin.write(next.input, (error) => {
          zeroBuffer(next.input);
          if (error && this.child === liveProc && this.active === next) {
            this.failActiveAndKill(liveProc);
          }
        });
      } catch {
        zeroBuffer(next.input);
        this.killWorker(liveProc);
        this.active = undefined;
        if (this.activeTimer !== undefined) {
          clearTimeout(this.activeTimer);
          this.activeTimer = undefined;
        }
        next.reject(custodyError());
        continue;
      }
    }
  }

  private spawnWorker(
    preResolved?: ResolvedCustodyBinary,
    preStat?: BinaryFingerprint,
  ): ChildProcessByStdio<Writable, Readable, null> {
    const binaryInfo = preResolved ?? resolveCustodyBinaryInfo(this.custodyBin);
    const fingerprint = preStat ?? statBinaryFingerprint(binaryInfo);
    const proc = spawn(binaryInfo.binaryPath, ["material-custody", "--worker"], {
      cwd: this.rootDirectory, stdio: ["pipe", "pipe", "ignore"], shell: false,
      env: { ...process.env, AVA_CUSTODY_ROOT: this.rootDirectory },
    });
    this.generation += 1;
    this.child = proc;
    this.activeBinaryIsBundled = binaryInfo.isBundled;
    this.activeBinaryFingerprint = fingerprint;
    if (this.verifiedWriteFingerprint !== undefined
        && fingerprint !== undefined
        && binaryFingerprintsEqual(this.verifiedWriteFingerprint, fingerprint)) {
      this.verifiedWriteGeneration = this.generation;
    } else {
      this.clearWriteVaultV2();
    }
    proc.stdout.on("data", (chunk: Buffer) => this.onStdoutData(proc, chunk));
    proc.stdin.on("error", () => this.onWorkerFault(proc));
    proc.stdout.on("error", () => this.onWorkerFault(proc));
    proc.on("error", () => this.onWorkerFault(proc));
    proc.on("close", () => this.onWorkerFault(proc));
    return proc;
  }

  private onStdoutData(proc: ChildProcessByStdio<Writable, Readable, null>, chunk: Buffer): void {
    if (this.child !== proc) {
      zeroBuffer(chunk);
      return;
    }
    if (chunk.length === 0) return;
    if (!this.active) {
      zeroBuffer(chunk);
      this.killWorker(proc);
      return;
    }
    const nl = chunk.indexOf(0x0a);
    if (nl === -1) {
      this.bufferedBytes += chunk.length;
      if (this.bufferedBytes > MAX_WIRE_BYTES) {
        zeroBuffer(chunk);
        this.failActiveAndKill(proc);
        return;
      }
      this.chunks.push(chunk);
      return;
    }
    if (nl !== chunk.length - 1 || this.bufferedBytes + nl > MAX_WIRE_BYTES) {
      zeroBuffer(chunk);
      this.failActiveAndKill(proc);
      return;
    }
    const lineBuffer = this.chunks.length === 0
      ? chunk.subarray(0, nl)
      : Buffer.concat([...this.chunks, chunk.subarray(0, nl)]);
    clearChunks(this.chunks);
    this.bufferedBytes = 0;
    let parsed: unknown;
    try {
      parsed = JSON.parse(lineBuffer.toString("utf8"));
    } catch {
      this.failActiveAndKill(proc);
      return;
    } finally {
      zeroBuffer(lineBuffer);
      zeroBuffer(chunk);
    }
    if (!isObjectRecord(parsed)) {
      this.failActiveAndKill(proc);
      return;
    }
    if (parsed.ok === true && isObjectRecord(parsed.result) && Object.keys(parsed).length === 2) {
      this.settleActive(
        { result: parsed.result, generation: this.generation, isBundled: this.activeBinaryIsBundled },
        undefined,
      );
      return;
    }
    if (parsed.ok === false && Object.keys(parsed).length === 1) {
      this.settleActive(undefined, custodyError());
      return;
    }
    this.failActiveAndKill(proc);
  }

  private settleActive(response: WorkerResponse | undefined, error: Error | undefined): void {
    const current = this.active;
    if (!current) return;
    this.active = undefined;
    if (this.activeTimer !== undefined) {
      clearTimeout(this.activeTimer);
      this.activeTimer = undefined;
    }
    clearChunks(this.chunks);
    this.bufferedBytes = 0;
    if (error) {
      zeroBuffer(current.input);
      current.reject(error);
    } else {
      current.resolve(response!);
    }
    this.pump();
  }

  private onWorkerFault(proc: ChildProcessByStdio<Writable, Readable, null>): void {
    if (this.child !== proc) return;
    if (this.active) this.failActiveAndKill(proc);
    else this.killWorker(proc);
  }

  private failActiveAndKill(proc: ChildProcessByStdio<Writable, Readable, null>): void {
    this.killWorker(proc);
    this.settleActive(undefined, custodyError());
  }

  private killWorker(proc: ChildProcessByStdio<Writable, Readable, null>): void {
    if (this.child === proc) {
      this.child = undefined;
      this.activeBinaryFingerprint = undefined;
      this.clearWriteVaultV2();
      this.clearIdleTimer();
      clearChunks(this.chunks);
      this.bufferedBytes = 0;
    }
    proc.stdin.destroy();
    proc.stdout.destroy();
    if (proc.pid !== undefined && proc.exitCode === null && proc.signalCode === null) {
      try {
        proc.kill("SIGKILL");
      } catch {
        // Ignore already-exited child.
      }
    }
  }

  private enterIdle(): void {
    const proc = this.child;
    if (!proc) return;
    this.setWorkerRef(proc, false);
    this.clearIdleTimer();
    this.idleTimer = setTimeout(() => this.shutdownIdle(proc), this.workerIdleMs);
    this.idleTimer.unref();
  }

  private shutdownIdle(proc: ChildProcessByStdio<Writable, Readable, null>): void {
    this.idleTimer = undefined;
    if (this.child !== proc || this.active || this.queueHead < this.queue.length) return;
    this.child = undefined;
    this.activeBinaryFingerprint = undefined;
    this.verifiedWriteGeneration = 0;
    clearChunks(this.chunks);
    this.bufferedBytes = 0;
    this.setWorkerRef(proc, false);
    try {
      proc.stdin.end();
    } catch {
      // The shutdown timer below still stops the worker if closing stdin fails.
    }
    scheduleGraceSigkill(proc);
  }

  private clearIdleTimer(): void {
    if (this.idleTimer !== undefined) {
      clearTimeout(this.idleTimer);
      this.idleTimer = undefined;
    }
  }

  private setWorkerRef(proc: ChildProcessByStdio<Writable, Readable, null>, referenced: boolean): void {
    setHandleRef(proc, referenced);
    setHandleRef(proc.stdin, referenced);
    setHandleRef(proc.stdout, referenced);
  }
}

function callCustody(args: readonly string[], request: Record<string, unknown>, custodyBin: string | undefined,
  rootDirectory: string, timeoutMs = DEFAULT_CALL_TIMEOUT_MS): Promise<Record<string, unknown>> {
    let binaryPath: string;
    try {
      binaryPath = resolveCustodyBinary(custodyBin);
    } catch {
      return Promise.reject(custodyError());
    }
    return callCustodyWithBinary(args, binaryPath, request, rootDirectory, timeoutMs);
}

function callCustodyWithBinary(args: readonly string[], binaryPath: string, request: Record<string, unknown>,
  rootDirectory: string, timeoutMs = DEFAULT_CALL_TIMEOUT_MS): Promise<Record<string, unknown>> {
    let input: Buffer;
    try {
      input = Buffer.from(JSON.stringify(request), "utf8");
    } catch {
      return Promise.reject(custodyError());
    }
    if (input.length > MAX_WIRE_BYTES) {
      zeroBuffer(input);
      return Promise.reject(custodyError());
    }

    return new Promise((resolveResult, rejectResult) => {
      let child: ChildProcessByStdio<Writable, Readable, null>;
      try {
        child = spawn(binaryPath, args, {
          cwd: rootDirectory, stdio: ["pipe", "pipe", "ignore"], shell: false,
          env: { ...process.env, AVA_CUSTODY_ROOT: rootDirectory },
        });
      } catch {
        zeroBuffer(input);
        rejectResult(custodyError());
        return;
      }
      const chunks: Buffer[] = [];
      let received = 0;
      let settled = false;
      const reject = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        clearChunks(chunks);
        zeroBuffer(input);
        child.stdin.destroy();
        child.stdout.destroy();
        if (child.pid !== undefined && child.exitCode === null && child.signalCode === null) {
          try {
            child.kill("SIGTERM");
          } catch {
            // Ignore already-exited child.
          }
          scheduleGraceSigkill(child);
        }
        rejectResult(custodyError());
      };
      const timer = setTimeout(reject, timeoutMs);
      child.stdout.on("error", reject);
      child.stdout.on("data", (chunk: Buffer) => {
        if (settled) {
          zeroBuffer(chunk);
          return;
        }
        received += chunk.length;
        if (received > MAX_WIRE_BYTES) {
          zeroBuffer(chunk);
          return reject();
        }
        chunks.push(chunk);
      });
      child.on("error", reject);
      child.on("close", (code) => {
        clearTimeout(timer);
        if (settled) {
          clearChunks(chunks);
          return;
        }
        if (code !== 0) return reject();
        let combined: Buffer | undefined;
        try {
          const text = chunks.length === 1
            ? chunks[0]!.toString("utf8")
            : (combined = Buffer.concat(chunks)).toString("utf8");
          const result = JSON.parse(text);
          if (!isObjectRecord(result)) return reject();
          settled = true;
          resolveResult(result);
        } catch {
          reject();
        } finally {
          zeroBuffer(input);
          zeroBuffer(combined);
          clearChunks(chunks);
        }
      });
      child.stdin.on("error", reject);
      try {
        child.stdin.end(input, () => zeroBuffer(input));
      } catch {
        reject();
      }
    });
}

function custodyError(): Error {
  return new MaterialCustodyUnavailableError();
}

function isExecutableFile(candidate: string): boolean {
  try {
    if (!statSync(candidate).isFile()) return false;
    accessSync(candidate, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function statBinaryFingerprint(binaryInfo: ResolvedCustodyBinary): BinaryFingerprint | undefined {
  try {
    const info = statSync(binaryInfo.binaryPath, { bigint: true });
    if (!info.isFile()) return undefined;
    return {
      binaryPath: binaryInfo.binaryPath,
      isBundled: binaryInfo.isBundled,
      dev: info.dev,
      ino: info.ino,
      size: info.size,
      mtimeNs: info.mtimeNs,
      ctimeNs: info.ctimeNs,
    };
  } catch {
    return undefined;
  }
}

function binaryFingerprintsEqual(a: BinaryFingerprint, b: BinaryFingerprint): boolean {
  return a.binaryPath === b.binaryPath
    && a.isBundled === b.isBundled
    && a.dev === b.dev
    && a.ino === b.ino
    && a.size === b.size
    && a.mtimeNs === b.mtimeNs
    && a.ctimeNs === b.ctimeNs;
}

function isHex32(value: unknown): value is Hex {
  return typeof value === "string" && HEX32.test(value) && value !== ZERO_HEX32;
}

function hasExactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  if (Object.keys(value).length !== keys.length) return false;
  for (let i = 0; i < keys.length; i++) {
    if (!Object.prototype.propertyIsEnumerable.call(value, keys[i]!)) return false;
  }
  return true;
}

function hasReceiptShape(value: unknown): value is MaterialReceipt {
  return isPlainObject(value) && hasExactKeys(value, RECEIPT_KEYS);
}

function hasRecipientPublicKeyShape(value: unknown): value is TransferRecipientPublicKey {
  return isPlainObject(value) && hasExactKeys(value, RECIPIENT_PUBLIC_KEY_KEYS);
}

function isReceiptValues(value: MaterialReceipt, expectedAppId?: Hex): boolean {
  return isHex32(value.resourceId)
    && (expectedAppId === undefined ? isHex32(value.appId) : value.appId === expectedAppId)
    && isHex32(value.caseId)
    && value.policyId === 1 && isHex32(value.materialClass) && isHex32(value.ciphertextHash)
    && value.uri === `ava-private:v1:${value.resourceId.slice(2)}`;
}

function isReceipt(value: unknown, expectedAppId?: Hex): value is MaterialReceipt {
  return hasReceiptShape(value) && isReceiptValues(value, expectedAppId);
}

function snapshotReceipt(value: unknown): MaterialReceipt {
  if (!hasReceiptShape(value)) throw custodyError();
  return {
    appId: value.appId,
    caseId: value.caseId,
    ciphertextHash: value.ciphertextHash,
    materialClass: value.materialClass,
    policyId: value.policyId,
    resourceId: value.resourceId,
    uri: value.uri,
  };
}

function snapshotRecipientPublicKey(value: unknown): TransferRecipientPublicKey {
  if (!hasRecipientPublicKeyShape(value)) throw custodyError();
  return {
    version: value.version,
    suite: value.suite,
    recipientKeyId: value.recipientKeyId,
    x25519PublicKeyBase64: value.x25519PublicKeyBase64,
    mlkem768PublicKeyBase64: value.mlkem768PublicKeyBase64,
  };
}

function snapshotSealedTransferBundle(value: unknown): SealedTransferBundle {
  if (!isPlainObject(value) || !hasExactKeys(value, SEALED_TRANSFER_BUNDLE_KEYS)) throw custodyError();
  const bundle = value as unknown as SealedTransferBundle;
  const receipt = snapshotReceipt(bundle.receipt);
  if (Object.getOwnPropertyDescriptor(bundle, "receipt")?.get !== undefined) {
    const secondReceipt = snapshotReceipt(bundle.receipt);
    if (!receiptsEqual(receipt, secondReceipt)) throw custodyError();
  }
  return {
    version: bundle.version,
    suite: bundle.suite,
    recipientKeyId: bundle.recipientKeyId,
    receipt,
    x25519EphemeralPublicKeyBase64: bundle.x25519EphemeralPublicKeyBase64,
    mlkem768CiphertextBase64: bundle.mlkem768CiphertextBase64,
    wrapNonceBase64: bundle.wrapNonceBase64,
    wrappedContentKeyBase64: bundle.wrappedContentKeyBase64,
    envelopeBase64: bundle.envelopeBase64,
  };
}

function receiptsEqual(a: MaterialReceipt, b: MaterialReceipt): boolean {
  return a.resourceId === b.resourceId
    && a.appId === b.appId
    && a.caseId === b.caseId
    && a.policyId === b.policyId
    && a.materialClass === b.materialClass
    && a.ciphertextHash === b.ciphertextHash
    && a.uri === b.uri;
}

function canonicalBase64DecodedLength(value: unknown, maxDecodedBytes?: number): number {
  if (typeof value !== "string") return -1;
  const len = value.length;
  if ((len & 3) !== 0) return -1;
  if (len === 0) return maxDecodedBytes !== undefined && maxDecodedBytes < 0 ? -1 : 0;
  let pad = 0;
  if (value.charCodeAt(len - 1) === 61) {
    pad = value.charCodeAt(len - 2) === 61 ? 2 : 1;
  }
  const decodedBytes = (len / 4) * 3 - pad;
  if (maxDecodedBytes !== undefined && decodedBytes > maxDecodedBytes) return -1;
  const dataEnd = len - pad;
  let lastSextet = 0;
  for (let i = 0; i < dataEnd; i++) {
    const code = value.charCodeAt(i);
    if (code >= 128) return -1;
    const sextet = BASE64_SEXTET[code]!;
    if (sextet < 0) return -1;
    lastSextet = sextet;
  }
  if (pad === 1 && (lastSextet & 0x03) !== 0) return -1;
  if (pad === 2 && (lastSextet & 0x0f) !== 0) return -1;
  return decodedBytes;
}

function hasCanonicalBase64Length(value: unknown, exactBytes: number): boolean {
  const expectedEncodedLength = Math.ceil(exactBytes / 3) * 4;
  if (typeof value !== "string" || value.length !== expectedEncodedLength) return false;
  return canonicalBase64DecodedLength(value, exactBytes) === exactBytes;
}

function isTransferRecipientPublicKeyValues(value: TransferRecipientPublicKey): boolean {
  return value.version === 1
    && value.suite === TRANSFER_SUITE
    && isHex32(value.recipientKeyId)
    && hasCanonicalBase64Length(value.x25519PublicKeyBase64, X25519_KEY_BYTES)
    && hasCanonicalBase64Length(value.mlkem768PublicKeyBase64, MLKEM768_EK_BYTES);
}

function isTransferRecipientPublicKey(value: unknown): value is TransferRecipientPublicKey {
  return hasRecipientPublicKeyShape(value) && isTransferRecipientPublicKeyValues(value);
}

function isValidEnvelopeBase64(value: unknown, isBundled: boolean): boolean {
  if (typeof value !== "string") return false;
  if (!isBundled) return canonicalBase64DecodedLength(value, MAX_RECORD_BYTES) > 0;
  const len = value.length;
  return len >= 4 && (len & 3) === 0 && len <= MAX_ENVELOPE_B64_LEN;
}

function isSealedTransferBundleValues(value: SealedTransferBundle, isBundled = false): boolean {
  if (value.version !== 1
      || value.suite !== TRANSFER_SUITE
      || !isHex32(value.recipientKeyId)
      || !isReceiptValues(value.receipt)
      || !hasCanonicalBase64Length(value.x25519EphemeralPublicKeyBase64, X25519_KEY_BYTES)
      || !hasCanonicalBase64Length(value.mlkem768CiphertextBase64, MLKEM768_CT_BYTES)
      || !hasCanonicalBase64Length(value.wrapNonceBase64, WRAP_NONCE_BYTES)
      || !hasCanonicalBase64Length(value.wrappedContentKeyBase64, WRAPPED_CONTENT_KEY_BYTES)) {
    return false;
  }
  return isValidEnvelopeBase64(value.envelopeBase64, isBundled);
}

function isSealedTransferBundle(value: unknown, isBundled = false): value is SealedTransferBundle {
  if (!isPlainObject(value) || !hasExactKeys(value, SEALED_TRANSFER_BUNDLE_KEYS)) return false;
  const bundle = value as unknown as SealedTransferBundle;
  return hasReceiptShape(bundle.receipt) && isSealedTransferBundleValues(bundle, isBundled);
}

function decodeCanonicalBase64(value: string, maxDecodedBytes?: number): Buffer {
  if (canonicalBase64DecodedLength(value, maxDecodedBytes) < 0) throw custodyError();
  return Buffer.from(value, "base64");
}

function decodeBase64(value: string, maxDecodedBytes: number, isBundled: boolean): Buffer {
  if (!isBundled) return decodeCanonicalBase64(value, maxDecodedBytes);
  const len = value.length;
  if ((len & 3) !== 0) throw custodyError();
  if (len === 0) return Buffer.alloc(0);
  const pad = value.charCodeAt(len - 1) === 61 ? (value.charCodeAt(len - 2) === 61 ? 2 : 1) : 0;
  const decodedBytes = (len / 4) * 3 - pad;
  if (decodedBytes > maxDecodedBytes) throw custodyError();
  const decoded = Buffer.from(value, "base64");
  if (decoded.length !== decodedBytes) throw custodyError();
  return decoded;
}
