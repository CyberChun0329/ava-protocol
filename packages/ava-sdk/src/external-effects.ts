import {
  encodeAbiParameters,
  keccak256,
  isHash,
  zeroHash,
  type Address,
  type Hex,
} from 'viem';
import { copyFields, hashStr, isNonZeroAddress, isRecord } from './validation.js';

const COMPENSABILITY_VALUES = ['Compensable', 'Irreversible', 'ExternallyAuditable'] as const;
const RISK_TIERS = ['Low', 'Medium', 'High', 'Critical'] as const;
export type ExternalEffectCompensability = (typeof COMPENSABILITY_VALUES)[number];
export type ExternalEffectRiskTier = (typeof RISK_TIERS)[number];

/** Exact match to `AVAExecutionLifecycle.ReportKind` enum values. */
export const SplitReportKind = {
  None: 0,
  FailedNoEffect: 1,
  PartialEffect: 2,
  OutcomeUnknown: 3,
  ContradictoryEffect: 4,
} as const;

export type SplitReportKind = (typeof SplitReportKind)[keyof typeof SplitReportKind];
export type NonZeroSplitReportKind = Exclude<SplitReportKind, typeof SplitReportKind.None>;

export interface ExternalEffectDescriptor {
  readonly chainId: number;
  readonly requestsAddress: Address;
  readonly appId: Hex;
  readonly requestId: bigint;
  readonly responseClass: Hex;
  readonly parametersHash: Hex;
  readonly compensability: ExternalEffectCompensability;
  readonly riskTier: ExternalEffectRiskTier;
  readonly externalTarget?: string;
  readonly requiresCrossKernelConfirmation?: boolean;
}

export interface EffectIdempotencyKeyInput {
  readonly chainId: number;
  readonly requestsAddress: Address;
  readonly appId: Hex;
  readonly requestId: bigint;
  readonly attemptId: bigint;
  readonly responseClass: Hex;
  readonly parametersHash: Hex;
}

export type ExternalEffectOutcome =
  | { readonly kind: 'Completed'; readonly effectHash: Hex; readonly externalReceiptId?: string }
  | { readonly kind: 'FailedNoEffect'; readonly reportHash: Hex; readonly provenNoEffect: true; readonly reason?: string }
  | { readonly kind: 'PartialEffect'; readonly reportHash: Hex; readonly reason?: string }
  | { readonly kind: 'OutcomeUnknown'; readonly reportHash: Hex; readonly reason?: string }
  | { readonly kind: 'ContradictoryEffect'; readonly reportHash: Hex; readonly reason?: string };

export type ExternalExecutionRawResult =
  | { readonly status: 'completed'; readonly effectHash: Hex; readonly externalReceiptId?: string }
  | { readonly status: 'failed_no_effect'; readonly provenNoEffect: boolean; readonly reportHash?: Hex; readonly reason?: string }
  | { readonly status: 'partial_effect'; readonly reportHash?: Hex; readonly reason?: string }
  | { readonly status: 'outcome_unknown'; readonly reportHash?: Hex; readonly reason?: string }
  | { readonly status: 'contradictory_effect'; readonly reportHash?: Hex; readonly reason?: string };

export type ExternalStateProbe =
  | { readonly state: 'confirmed_completed'; readonly effectHash: Hex; readonly externalReceiptId?: string }
  | { readonly state: 'confirmed_no_effect'; readonly provenNoEffect: boolean; readonly reportHash?: Hex; readonly reason?: string }
  | { readonly state: 'confirmed_partial_effect'; readonly reportHash?: Hex; readonly reason?: string }
  | { readonly state: 'contradictory'; readonly reportHash?: Hex; readonly reason?: string }
  | { readonly state: 'unknown'; readonly reportHash?: Hex; readonly reason?: string };

export interface ClassifyOutcomeContext {
  readonly idempotencyKey?: Hex;
  readonly probe?: ExternalStateProbe;
}

export interface SupportCheckResult {
  readonly usable: boolean;
  readonly reason?: string;
}

export interface RecoveryAuthorization {
  readonly recoveryId: bigint;
  readonly expectedReportId: bigint;
  readonly authoriser: Address;
}

export interface AttemptFence {
  readonly attemptId: bigint;
  readonly recoveryId?: bigint;
}

export interface ExternalExecutionContext {
  readonly descriptor: ExternalEffectDescriptor;
  readonly attemptId: bigint;
  readonly idempotencyKey: Hex;
  readonly recoveryId?: bigint;
}

export interface CompletionRecordInput {
  readonly requestId: bigint;
  readonly attemptId: bigint;
  readonly effectHash: Hex;
  readonly idempotencyKey: Hex;
}

export interface AttemptReportInput {
  readonly requestId: bigint;
  readonly attemptId: bigint;
  readonly kind: NonZeroSplitReportKind;
  readonly reportHash: Hex;
  readonly idempotencyKey: Hex;
}

export interface FencedExecutionDriver {
  checkSupport(descriptor: ExternalEffectDescriptor): Promise<SupportCheckResult>;
  beginAttempt(params: { readonly descriptor: ExternalEffectDescriptor; readonly recovery?: RecoveryAuthorization }): Promise<AttemptFence>;
  /**
   * Read the active on-chain attempt. Include the matching `recoveryId` only for a recovery attempt.
   * Omit the field for an ordinary attempt. A zero ID is invalid.
   * Return `null` when the chain confirms there is no active attempt.
   * Return `undefined` or omit this method if the status is unknown.
   */
  readActiveAttempt?(params: { readonly descriptor: ExternalEffectDescriptor; readonly recovery?: RecoveryAuthorization }): Promise<AttemptFence | null | undefined>;
  executeExternal(context: ExternalExecutionContext): Promise<ExternalExecutionRawResult>;
  recordCompletion(input: CompletionRecordInput): Promise<{ readonly txHash?: Hex } | void>;
  reportAttempt(input: AttemptReportInput): Promise<{ readonly reportId?: bigint; readonly txHash?: Hex } | void>;
  probeExternalState?(context: ExternalExecutionContext, error: unknown): Promise<ExternalStateProbe | undefined>;
}

export type PendingFinalizationRecord =
  | {
      readonly finalizationType: 'completion';
      readonly requestId: bigint;
      readonly attemptId: bigint;
      readonly idempotencyKey: Hex;
      readonly effectHash: Hex;
      readonly externalReceiptId?: string;
    }
  | {
      readonly finalizationType: 'report';
      readonly requestId: bigint;
      readonly attemptId: bigint;
      readonly idempotencyKey: Hex;
      readonly reportKind: NonZeroSplitReportKind;
      readonly reportHash: Hex;
      readonly reason?: string;
    };

export type FencedRequestStatus =
  | 'idle'
  | 'in_flight'
  | 'completed'
  | 'failed_no_effect'
  | 'frozen'
  | 'pending_finalization';

export type MaybePromise<T> = T | Promise<T>;

export interface InFlightAttemptRecord {
  /** Before an attempt ID exists, concatenate responseClass and parametersHash as two lowercase 0x-prefixed bytes32 strings. */
  readonly terms?: string;
  readonly attemptId: bigint | null;
  readonly idempotencyKey: Hex | null;
  readonly committed: boolean;
  readonly previousStatus: Exclude<FencedRequestStatus, 'in_flight'>;
  readonly recoveryId?: bigint;
  readonly recovery?: RecoveryAuthorization;
}

export interface FencedRequestRecord {
  readonly status: FencedRequestStatus;
  readonly frozen: boolean;
  readonly completed: boolean;
  readonly latestAttemptId: bigint | null;
  readonly latestReportId: bigint | null;
  readonly latestReportKind: SplitReportKind | null;
  readonly effectHash: Hex | null;
  readonly pendingFinalization: PendingFinalizationRecord | null;
  readonly inFlight?: InFlightAttemptRecord | null;
}

export interface FencedExecutionStore {
  getRequest(requestKey: string): MaybePromise<FencedRequestRecord | undefined>;
  setRequest(requestKey: string, record: FencedRequestRecord): MaybePromise<void>;
  hasIdempotencyKey(idempotencyKey: Hex): MaybePromise<boolean>;
  markIdempotencyKeyUsed(idempotencyKey: Hex): MaybePromise<void>;
  hasConsumedRecovery(requestKey: string, recoveryId: bigint): MaybePromise<boolean>;
  markRecoveryConsumed(requestKey: string, recoveryId: bigint): MaybePromise<void>;
}

export interface ReconcileInFlightResult {
  /** `'in_flight'` means the local attempt ID was not saved and its on-chain status is unknown. */
  readonly action: 'noop' | 'restored' | 'finalized' | 'pending_finalization' | 'frozen' | 'in_flight';
  readonly state: FencedRequestRecord;
  readonly result?: FencedExecutionResult;
}

export interface FencedExecutionOptions {
  readonly adapter?: FencedExecutionAdapter;
  readonly store?: FencedExecutionStore;
  readonly recovery?: RecoveryAuthorization;
  readonly allocator?: Address;
  readonly executor?: Address;
  readonly crossKernelConfirmed?: boolean;
  readonly checkDuplicateIdempotencyKey?: (idempotencyKey: Hex) => Promise<boolean> | boolean;
}

export interface FencedExecutionResult {
  readonly status: 'completed' | 'failed_no_effect' | 'frozen' | 'pending_finalization';
  readonly outcome: ExternalEffectOutcome;
  readonly requestId: bigint;
  readonly attemptId: bigint;
  readonly idempotencyKey: Hex;
  readonly frozen: boolean;
  readonly retryAdmissible: boolean;
  readonly requiresIndependentCorrection: boolean;
  readonly reportId?: bigint;
  readonly txHash?: Hex;
  readonly pendingFinalization: PendingFinalizationRecord | null;
  readonly finalizationError?: string;
}

export type FencedExecutionErrorCode =
  | 'invalid_descriptor'
  | 'cross_kernel_confirmation_required'
  | 'pending_finalization_required'
  | 'no_pending_finalization'
  | 'request_frozen'
  | 'request_already_completed'
  | 'attempt_already_in_flight'
  | 'recovery_authorisation_required'
  | 'unexpected_recovery_authorisation'
  | 'invalid_recovery_authorisation'
  | 'recovery_already_consumed'
  | 'recovery_mismatch'
  | 'support_unavailable'
  | 'invalid_attempt_id'
  | 'duplicate_idempotency_key'
  | 'async_store_unsupported';

type FencedErrorMeta = {
  readonly frozen?: boolean;
  readonly retryAdmissible?: boolean;
  readonly requiresIndependentCorrection?: boolean;
  readonly pendingFinalization?: PendingFinalizationRecord | null;
  readonly idempotencyKey?: Hex;
};

const fenceMeta = (
  frozen: boolean,
  retryAdmissible: boolean,
  requiresIndependentCorrection = frozen,
  pendingFinalization: PendingFinalizationRecord | null = null,
) => ({ frozen, retryAdmissible, requiresIndependentCorrection, pendingFinalization });

/** Set `provenNoEffect` only when the transport or downstream system establishes that no effect occurred. */
export class ExternalEffectError extends Error {
  declare readonly provenNoEffect: boolean;
  declare readonly reportHash?: Hex;

  constructor(message: string, opts: { provenNoEffect?: boolean; reportHash?: Hex } = {}) {
    super(message);
    this.name = 'ExternalEffectError';
    this.provenNoEffect = opts.provenNoEffect === true;
    this.reportHash = opts.reportHash;
  }

  static noEffect(message: string, reportHash?: Hex): ExternalEffectError {
    return new this(message, { provenNoEffect: true, reportHash });
  }
}

export class FencedExecutionError extends Error {
  declare readonly code: FencedExecutionErrorCode;
  declare readonly frozen: boolean;
  declare readonly retryAdmissible: boolean;
  declare readonly requiresIndependentCorrection: boolean;
  declare readonly pendingFinalization: PendingFinalizationRecord | null;
  declare readonly idempotencyKey?: Hex;

  constructor(code: FencedExecutionErrorCode, message: string = code, meta: FencedErrorMeta = {}) {
    super(message);
    Object.assign(
      this,
      { name: 'FencedExecutionError', code, idempotencyKey: meta.idempotencyKey },
      fenceMeta(!!meta.frozen, !!meta.retryAdmissible, meta.requiresIndependentCorrection, meta.pendingFinalization),
    );
  }
}

export const EFFECT_IDEMPOTENCY_DOMAIN: Hex = /*#__PURE__*/ hashStr('ava.external-effect.idempotency.v1');
const REPORT_DOMAIN: Hex = /*#__PURE__*/ hashStr('ava.external-effect.report.v1');

const KIND_NAMES = /*#__PURE__*/ Object.keys(SplitReportKind);
// Index 0 is completion. The other entries follow AVAExecutionLifecycle.ReportKind.
type OutcomeTags<T> = readonly [completed: T, failedNoEffect: T, partial: T, unknown: T, contradictory: T];
const RESULTS: OutcomeTags<ExternalExecutionRawResult['status']> =
  ['completed', 'failed_no_effect', 'partial_effect', 'outcome_unknown', 'contradictory_effect'];
const PROBES: OutcomeTags<ExternalStateProbe['state']> =
  ['confirmed_completed', 'confirmed_no_effect', 'confirmed_partial_effect', 'unknown', 'contradictory'];
const freeze = Object.freeze;
const BYTES32 = { type: 'bytes32' } as const;
const UINT256 = { type: 'uint256' } as const;
const KEY_FIELDS = [BYTES32, UINT256, { type: 'address' }, BYTES32, UINT256, UINT256, BYTES32, BYTES32] as const;
const REPORT_FIELDS = [BYTES32, { type: 'uint8' }, BYTES32, BYTES32] as const;

const isStr = (v: unknown): v is string => typeof v === 'string';
const low = (value?: string | null) => value?.toLowerCase() ?? '';
const isNonzeroHash = (v: unknown): v is Hex => isStr(v) && isHash(v) && v !== zeroHash;
const isPositiveUint64 = (v: unknown): v is bigint => typeof v === 'bigint' && v > 0n && v < (1n << 64n);
const toReason = (v: unknown): string | undefined =>
  (isStr(v) ? v : v instanceof Error ? `${v.name}: ${v.message}` : '').trim().slice(0, 256) || undefined;
const failFence: (code: FencedExecutionErrorCode, meta?: FencedErrorMeta, reason?: string) => never = (code, meta, reason) => {
  throw new FencedExecutionError(code, reason, meta);
};
const omitUndefined = <T extends Record<string, unknown>>(obj: T): T => {
  for (const k in obj) if (obj[k] === undefined) delete obj[k];
  return obj;
};
const attemptKeys = <Id extends bigint | null, Key extends Hex | null>(attemptId: Id, idempotencyKey: Key) =>
  ({ attemptId, idempotencyKey });

export const isFreezingSplitReportKind = (kind: SplitReportKind): boolean => kind > 1 && kind < 5;

const fenceParams = (descriptor: ExternalEffectDescriptor, recovery?: RecoveryAuthorization) =>
  omitUndefined({ descriptor, recovery });

const REQUEST_FIELDS = ['chainId', 'requestsAddress', 'appId', 'requestId', 'responseClass', 'parametersHash'] as const;
const DESCRIPTOR_FIELDS = [
  ...REQUEST_FIELDS, 'compensability', 'riskTier', 'externalTarget', 'requiresCrossKernelConfirmation',
] as const;

const keyParts = (input: Omit<EffectIdempotencyKeyInput, 'attemptId'>) => {
  if (!isRecord(input)) return;
  const v = REQUEST_FIELDS.map(k => input[k]) as [number, Address, Hex, bigint, Hex, Hex];
  if (Number.isSafeInteger(v[0]) && v[0] > 0 && isNonZeroAddress(v[1]) && isPositiveUint64(v[3])
    && [v[2], v[4], v[5]].every(isNonzeroHash)) return v;
};

const requestKey = (descriptor: ExternalEffectDescriptor): string => {
  const parts = keyParts(descriptor);
  if (
    !parts
    || !COMPENSABILITY_VALUES.includes(descriptor.compensability)
    || !RISK_TIERS.includes(descriptor.riskTier)
  ) {
    failFence('invalid_descriptor');
  }
  // Attempts share a lock across changes to response or parameters.
  return low(parts.slice(0, 4).join(':'));
};

/** Reject an invalid external effect descriptor. */
export const validateExternalEffectDescriptor = (descriptor: ExternalEffectDescriptor): void => { requestKey(descriptor); };

/**
 * Derive a deterministic domain-separated idempotency key binding
 * `(chainId, requestsAddress, appId, requestId, attemptId, responseClass, parametersHash)`.
 */
export const deriveEffectIdempotencyKey = (input: EffectIdempotencyKeyInput): Hex =>
  keyForAttempt(input, input?.attemptId);

const keyForAttempt = (input: Omit<EffectIdempotencyKeyInput, 'attemptId'>, attemptId: bigint): Hex => {
  const parts = keyParts(input);
  if (!parts || !isPositiveUint64(attemptId)) throw new Error('Invalid input');
  return keccak256(encodeAbiParameters(KEY_FIELDS, [
    EFFECT_IDEMPOTENCY_DOMAIN, BigInt(parts[0]), parts[1], parts[2], parts[3], attemptId, parts[4], parts[5],
  ]));
};

/** Derive a deterministic non-zero report hash compatible with `AVAExecutionLifecycle.report`. */
export const deriveEffectReportHash = (
  kind: NonZeroSplitReportKind,
  idempotencyKey?: Hex,
  reason?: string,
): Hex => keccak256(encodeAbiParameters(REPORT_FIELDS, [
  REPORT_DOMAIN, kind, isNonzeroHash(idempotencyKey) ? idempotencyKey : zeroHash, reason ? hashStr(reason) : zeroHash,
]));

const makeReport = (
  kind: NonZeroSplitReportKind,
  providedHash: unknown,
  key?: Hex,
  reason?: string,
): Exclude<ExternalEffectOutcome, { readonly kind: 'Completed' }> => {
  return omitUndefined({
    kind: KIND_NAMES[kind],
    reportHash: isNonzeroHash(providedHash) ? providedHash : deriveEffectReportHash(kind, key, reason),
    provenNoEffect: kind === 1 || undefined,
    reason,
  }) as Exclude<ExternalEffectOutcome, { readonly kind: 'Completed' }>;
};

const makeCompleted = (effectHash: Hex, receiptId?: unknown): Extract<ExternalEffectOutcome, { readonly kind: 'Completed' }> =>
  omitUndefined({ kind: 'Completed', effectHash, externalReceiptId: (isStr(receiptId) && receiptId) || undefined });

/**
 * Classify an execution result or a probe of the external system.
 * Return `OutcomeUnknown` when the available evidence does not establish the outcome.
 */
export const classifyExternalEffectOutcome = (
  input: unknown,
  context: ClassifyOutcomeContext = {},
): ExternalEffectOutcome => {
  const ctx = isRecord(context) ? context as ClassifyOutcomeContext : undefined;
  const key = ctx?.idempotencyKey;
  const isObj = isRecord(input);
  const raw = isObj && isStr(input.status);
  const wrapper = !raw && isObj && Object.hasOwn(input, 'error') ? input : undefined;
  const value = wrapper ? wrapper.error : input;
  const payload = raw
    ? input
    : wrapper && Object.hasOwn(wrapper, 'probe') && wrapper.probe !== undefined
      ? wrapper.probe
      : ctx?.probe;
  const reason = raw ? undefined : toReason(value);
  if (!raw && payload !== undefined && !isRecord(payload)) {
    return makeReport(3, 0, key, reason ?? 'invalid_probe');
  }
  if (isRecord(payload)) {
    const tags: readonly unknown[] = raw ? RESULTS : PROBES;
    const code = tags.indexOf(raw ? input.status : payload.state);
    if (code === 0) {
      const hash = payload.effectHash;
      return isNonzeroHash(hash)
        ? makeCompleted(hash, payload.externalReceiptId)
        : makeReport(3, 0, key, 'missing_effect_hash');
    }
    if (code > 0) {
      // Only FailedNoEffect (1) permits recovery. Without proof, record OutcomeUnknown (3).
      const unproven = code === 1 && payload.provenNoEffect !== true;
      return makeReport(unproven ? 3 : code as NonZeroSplitReportKind, payload.reportHash, key,
        toReason(payload.reason) ?? reason ?? (unproven ? 'unproven_no_effect' : undefined));
    }
    if (!raw) return makeReport(3, 0, key, reason ?? 'invalid_probe');
  }
  if (value instanceof ExternalEffectError && value.provenNoEffect === true) {
    return makeReport(1, value.reportHash, key, reason ?? 'no_effect');
  }
  return makeReport(3, 0, key, reason ?? 'unknown');
};

// The two fixed-width hashes bind the terms before the driver returns an attempt ID.
const requestTerms = (descriptor: ExternalEffectDescriptor) =>
  low(descriptor.responseClass + descriptor.parametersHash);

const IDLE: FencedRequestRecord = /*#__PURE__*/ freeze({
  status: 'idle', frozen: false, completed: false, latestAttemptId: null, latestReportId: null, latestReportKind: null,
  effectHash: null, pendingFinalization: null, inFlight: null,
});

const STORE_LOCKS = /*#__PURE__*/ new WeakMap<FencedExecutionStore, Set<string>>();

const syncOnly = <T>(v: MaybePromise<T>): T => {
  if (typeof (v as PromiseLike<unknown> | undefined)?.then === 'function') {
    (v as PromiseLike<unknown>).then(undefined, () => {});
    failFence('async_store_unsupported');
  }
  return v as T;
};

type SaveFn = (
  status: FencedRequestStatus,
  changes?: Partial<FencedRequestRecord>,
  previous?: FencedRequestRecord,
) => Promise<FencedRequestRecord>;

const withLock = async <T>(
  store: FencedExecutionStore,
  input: ExternalEffectDescriptor,
  run: (
    current: FencedRequestRecord, save: SaveFn, key: string, store: FencedExecutionStore, descriptor: ExternalEffectDescriptor,
  ) => Promise<T>,
): Promise<T> => {
  const descriptor = freeze(copyFields(input, DESCRIPTOR_FIELDS));
  const key = requestKey(descriptor);
  let locked = STORE_LOCKS.get(store);
  if (!locked) STORE_LOCKS.set(store, (locked = new Set()));
  if (locked.has(key)) failFence('attempt_already_in_flight');
  locked.add(key);
  try {
    const current = (await store.getRequest(key)) ?? IDLE;
    const save: SaveFn = async (status, changes, previous = current) => {
      const next = { ...previous, status, pendingFinalization: null, inFlight: null, ...changes };
      await store.setRequest(key, next);
      return next;
    };
    const pending = current.pendingFinalization;
    const flight = current.inFlight;
    const saved = pending || (flight?.committed && flight);
    // The store key identifies the request. The attempt key also binds its response and parameters.
    if ((flight?.terms && flight.terms !== requestTerms(descriptor))
      || (pending && pending.requestId !== descriptor.requestId)
      || (saved && (!saved.attemptId || low(saved.idempotencyKey) !== keyForAttempt(descriptor, saved.attemptId)))) {
      failFence('invalid_descriptor');
    }
    return await run(current, save, key, store, descriptor);
  } finally { locked.delete(key); }
};

const makeContext = (
  descriptor: ExternalEffectDescriptor,
  attemptId: bigint,
  key: Hex,
  recoveryId?: bigint,
) => freeze(omitUndefined({ descriptor, ...attemptKeys(attemptId, key), recoveryId }));

const checkFence = (
  fence: AttemptFence | undefined, previousAttempt: bigint | null, recoveryId?: bigint, adopting?: boolean,
): bigint => {
  const attemptId = fence?.attemptId;
  const actualRecovery = fence?.recoveryId;
  if (!isPositiveUint64(attemptId) || (previousAttempt && attemptId <= previousAttempt)) failFence('invalid_attempt_id');
  if ((adopting || actualRecovery !== undefined) && actualRecovery !== recoveryId) failFence('recovery_mismatch');
  return attemptId;
};
// A new attempt already checked both keys under the lock. A restarted worker may have saved only one.
const markUsed = async (store: FencedExecutionStore, requestKey: string, key: Hex, recoveryId?: bigint, resuming?: boolean) => {
  if (!resuming || !(await store.hasIdempotencyKey(key))) await store.markIdempotencyKeyUsed(key);
  if (recoveryId && (!resuming || !(await store.hasConsumedRecovery(requestKey, recoveryId)))) await store.markRecoveryConsumed(requestKey, recoveryId);
};

const probeOutcome = async (
  driver: Pick<FencedExecutionDriver, 'probeExternalState'>,
  context: ExternalExecutionContext,
  error: unknown,
): Promise<ExternalEffectOutcome> => {
  let probe: ExternalStateProbe | undefined;
  try { probe = await driver.probeExternalState?.(context, error); } catch {}
  return classifyExternalEffectOutcome({ error, probe }, context);
};

const toPending = (
  context: ExternalExecutionContext,
  outcome: ExternalEffectOutcome,
): PendingFinalizationRecord => {
  const { kind, provenNoEffect: _, ...rest } = outcome as ExternalEffectOutcome & { provenNoEffect?: boolean };
  const isCompletion = kind === 'Completed';
  return omitUndefined({
    requestId: context.descriptor.requestId,
    ...attemptKeys(context.attemptId, context.idempotencyKey),
    ...rest,
    finalizationType: isCompletion ? 'completion' : 'report',
    reportKind: isCompletion ? undefined : SplitReportKind[kind],
  }) as PendingFinalizationRecord;
};

export class InMemoryFencedExecutionStore implements FencedExecutionStore {
  readonly #records = new Map<string, unknown>();
  getRequest(key: string) { return this.#records.get(key) as FencedRequestRecord | undefined; }
  setRequest(key: string, record: FencedRequestRecord) { this.#records.set(key, record); }
  hasIdempotencyKey(key: Hex) { return this.#records.has(low(key)); }
  markIdempotencyKeyUsed(key: Hex) { this.#records.set(low(key), 1); }
  hasConsumedRecovery(key: string, id: bigint) { return this.#records.has(`${key}:${id}`); }
  markRecoveryConsumed(key: string, id: bigint) { this.#records.set(`${key}:${id}`, 1); }
}

const finalize = async (
  save: SaveFn,
  previous: FencedRequestRecord,
  pending: PendingFinalizationRecord,
  driver: Pick<FencedExecutionDriver, 'recordCompletion' | 'reportAttempt'>,
): Promise<readonly [FencedExecutionResult, FencedRequestRecord]> => {
  const isCompletion = pending.finalizationType === 'completion';
  const effectHash = (pending as unknown as Record<string, Hex>).effectHash!;
  const reportHash = (pending as unknown as Record<string, Hex>).reportHash!;
  const reportKind = isCompletion ? undefined : (pending as { readonly reportKind: NonZeroSplitReportKind }).reportKind;
  const ids = copyFields(pending, ['requestId', 'attemptId', 'idempotencyKey']);
  const outcome = isCompletion
    ? makeCompleted(effectHash, (pending as unknown as Record<string, string | undefined>).externalReceiptId)
    : makeReport(reportKind!, reportHash, ids.idempotencyKey, (pending as { readonly reason?: string }).reason);
  const freezing = isFreezingSplitReportKind(reportKind ?? 0);
  const latest = { latestAttemptId: ids.attemptId, latestReportKind: reportKind ?? previous.latestReportKind };
  // Persist the outcome before the driver reports it on-chain.
  const saved = previous.status === 'pending_finalization' && !previous.inFlight
    ? previous
    : await save('pending_finalization', {
        ...latest, frozen: freezing || previous.frozen, pendingFinalization: pending,
      });
  const result = (
    status: FencedExecutionResult['status'],
    extra?: Record<string, unknown>,
  ): FencedExecutionResult => omitUndefined({ ...ids, status, outcome, ...fenceMeta(freezing, status === 'failed_no_effect'), ...extra }) as FencedExecutionResult;

  try {
    const receipt = isCompletion
      ? await driver.recordCompletion({ ...ids, effectHash })
      : await driver.reportAttempt({ ...ids, kind: reportKind!, reportHash });
    const reportId = isCompletion ? undefined : (receipt as { readonly reportId?: bigint } | undefined)?.reportId;
    const status = isCompletion ? 'completed' : freezing ? 'frozen' : 'failed_no_effect';
    return [
      result(status, { reportId, txHash: receipt?.txHash }),
      await save(status, {
        ...latest, frozen: freezing,
        ...(isCompletion
          ? { completed: true, effectHash }
          : { latestReportId: reportId ?? null }),
      }, isCompletion ? saved : IDLE),
    ];
  } catch (err) {
    return [result('pending_finalization', { pendingFinalization: pending, finalizationError: toReason(err) ?? 'finalization_failed' }), saved];
  }
};

/**
 * Check current support and obtain an on-chain attempt ID before performing an external effect.
 * Record completion or report the outcome against that attempt.
 */
export class FencedExecutionAdapter {
  declare readonly store: FencedExecutionStore;

  constructor(store: FencedExecutionStore = new InMemoryFencedExecutionStore()) {
    this.store = store;
  }

  /** Synchronously read request state (throws `async_store_unsupported` if store is async). */
  getState(descriptor: ExternalEffectDescriptor): FencedRequestRecord {
    return syncOnly(this.store.getRequest(requestKey(descriptor))) ?? IDLE;
  }

  /** Read request state from either a synchronous or asynchronous store. */
  async getStateAsync(descriptor: ExternalEffectDescriptor): Promise<FencedRequestRecord> {
    return (await this.store.getRequest(requestKey(descriptor))) ?? IDLE;
  }

  /** Synchronously check idempotency key usage (throws `async_store_unsupported` if store is async). */
  isIdempotencyKeyUsed(idempotencyKey: Hex): boolean {
    return syncOnly(this.store.hasIdempotencyKey(idempotencyKey));
  }

  /** Check idempotency key usage against either a synchronous or asynchronous store. */
  async isIdempotencyKeyUsedAsync(idempotencyKey: Hex): Promise<boolean> {
    return this.store.hasIdempotencyKey(idempotencyKey);
  }

  /**
   * Execute one attempt. If the worker catches an error before saving the attempt ID, it restores
   * the previous local record. A lost `beginAttempt` response can therefore leave an active attempt
   * on-chain with no record for `reconcileInFlight()`. Retry `execute()` with a driver that implements
   * `readActiveAttempt` and provide the same recovery authorization if one was used.
   */
  execute(
    input: ExternalEffectDescriptor,
    driver: FencedExecutionDriver,
    { recovery: rawRec, crossKernelConfirmed: ckc, allocator: al, executor: ex, checkDuplicateIdempotencyKey: checkDup }: Omit<FencedExecutionOptions, 'adapter' | 'store'> = {},
  ): Promise<FencedExecutionResult> {
    const authorization = rawRec && freeze(copyFields(rawRec, ['recoveryId', 'expectedReportId', 'authoriser']));
    return withLock(this.store, input, async (current, save, keyForRequest, store, descriptor) => {
      if (descriptor.requiresCrossKernelConfirmation && ckc !== true) {
        failFence('cross_kernel_confirmation_required');
      }

      const { frozen, status, pendingFinalization: pending, latestAttemptId: previousAttempt } = current;
      if (pending) failFence('pending_finalization_required', { frozen, pendingFinalization: pending, idempotencyKey: pending.idempotencyKey });
      if (frozen) failFence('request_frozen', { frozen: true });
      if (current.completed) failFence('request_already_completed');
      if (status === 'in_flight') failFence('attempt_already_in_flight');

      const recoveryId = authorization?.recoveryId;
      const latestReport = current.latestReportId;
      if (status === 'failed_no_effect') {
        if (!authorization) failFence('recovery_authorisation_required', { retryAdmissible: true });
        const { authoriser, expectedReportId } = authorization;
        const authLo = low(authoriser);
        if (
          !isPositiveUint64(recoveryId) || !isPositiveUint64(expectedReportId) || !isNonZeroAddress(authoriser)
          || low(al) === authLo
          || low(ex) === authLo
          || (latestReport !== null && expectedReportId !== latestReport)
        ) failFence('invalid_recovery_authorisation');
        if (await store.hasConsumedRecovery(keyForRequest, recoveryId)) failFence('recovery_already_consumed');
      } else if (authorization !== undefined) {
        failFence('unexpected_recovery_authorisation');
      }

      const saveFlight = (attemptId: bigint | null = null, key: Hex | null = null) =>
        save('in_flight', {
          latestAttemptId: attemptId ?? previousAttempt,
          inFlight: omitUndefined({
            ...attemptKeys(attemptId, key), committed: !!attemptId, previousStatus: status,
            recoveryId, recovery: authorization,
            terms: attemptId ? undefined : requestTerms(descriptor),
          }),
        });
      await saveFlight();

      let context: ExternalExecutionContext;
      let committed: FencedRequestRecord | undefined;
      try {
        try {
          const support = await driver.checkSupport(descriptor);
          if (support?.usable !== true) throw support?.reason;
        } catch (e) {
          failFence('support_unavailable', undefined, toReason(e));
        }

        const params = fenceParams(descriptor, authorization);
        const active = await driver.readActiveAttempt?.(params);
        const attemptId = checkFence(active ?? (await driver.beginAttempt(params)), previousAttempt, recoveryId, active != null);

        const key = keyForAttempt(descriptor, attemptId);
        if ((await store.hasIdempotencyKey(key)) || (await checkDup?.(key))) {
          failFence('duplicate_idempotency_key', { idempotencyKey: key });
        }

        committed = await saveFlight(attemptId, key);
        await markUsed(store, keyForRequest, key, recoveryId);
        context = makeContext(descriptor, attemptId, key, recoveryId);
      } catch (err) {
        if (!committed) await store.setRequest(keyForRequest, current);
        throw err;
      }

      let outcome: ExternalEffectOutcome;
      try {
        outcome = classifyExternalEffectOutcome(await driver.executeExternal(context), context);
      } catch (error) {
        outcome = await probeOutcome(driver, context, error);
      }
      return (await finalize(save, committed, toPending(context, outcome), driver))[0];
    });
  }

  /**
   * Retry recording a saved outcome on-chain without repeating the external effect.
   * Also accepts legacy `in_flight` records that contain a pending finalization.
   */
  resumePendingFinalization(
    descriptor: ExternalEffectDescriptor,
    driver: Pick<FencedExecutionDriver, 'recordCompletion' | 'reportAttempt'>,
  ): Promise<FencedExecutionResult> {
    return withLock(this.store, descriptor, async (current, save) => {
      const pending = current.pendingFinalization;
      if (!pending) failFence(current.status === 'in_flight' ? 'attempt_already_in_flight' : 'no_pending_finalization');
      return (await finalize(save, current, pending, driver))[0];
    });
  }

  /**
   * Recover a saved attempt or pending finalization after a worker stops. Before calling, confirm
   * that the prior worker can no longer act. On-chain completion and reporting must check
   * the active attempt ID.
   * For an attempt saved without its ID, `readActiveAttempt` determines whether to restore the previous
   * state or continue reconciliation. If the chain status is unknown, the record stays `in_flight`.
   */
  reconcileInFlight(
    input: ExternalEffectDescriptor,
    driver: Pick<FencedExecutionDriver, 'recordCompletion' | 'reportAttempt' | 'probeExternalState' | 'readActiveAttempt'>,
  ): Promise<ReconcileInFlightResult> {
    return withLock(this.store, input, async (current, save, keyForRequest, store, descriptor) => {
      const done = (
        action: ReconcileInFlightResult['action'],
        state: FencedRequestRecord = current,
        result?: FencedExecutionResult,
      ): ReconcileInFlightResult => omitUndefined({ action, state, result });
      const finish = (pending: PendingFinalizationRecord) =>
        finalize(save, current, pending, driver).then(([result, state]) =>
          done(result.status === 'pending_finalization' ? 'pending_finalization' : 'finalized', state, result));
      const pending = current.pendingFinalization;
      if (pending) return finish(pending);
      if (current.status !== 'in_flight') return done('noop');
      const flight = current.inFlight;
      const prior = (current.latestReportId ?? current.latestReportKind) != null;
      const latestAttempt = current.latestAttemptId;
      let attemptId = flight ? flight.attemptId : (prior ? null : latestAttempt);
      const recoveryId = flight?.recoveryId;
      if (flight && !flight.committed) {
        const active = await driver.readActiveAttempt?.(
          fenceParams(descriptor, flight.recovery ?? (recoveryId ? ({ recoveryId } as RecoveryAuthorization) : undefined)),
        );
        if (!active) return active === null ? done('restored', await save(flight.previousStatus)) : done('in_flight');
        attemptId = checkFence(active, latestAttempt, recoveryId, true);
      }
      // withLock checked the committed key against this descriptor.
      const key: Hex = attemptId
        ? (flight?.committed ? flight.idempotencyKey! : keyForAttempt(descriptor, attemptId))
        : zeroHash;
      if (attemptId) await markUsed(store, keyForRequest, key, recoveryId, true);
      const context = makeContext(descriptor, attemptId ?? 0n, key, recoveryId);
      const outcome = await probeOutcome(driver, context, 'reconcile_in_flight');
      if (!attemptId) {
        const k = KIND_NAMES.indexOf(outcome.kind);
        if (k === 1) return done('restored', await save(prior ? 'failed_no_effect' : 'idle'));
        return done('frozen', await save('frozen', { frozen: true, latestReportKind: (k > 1 ? k : 3) as SplitReportKind }));
      }
      return finish(toPending(context, outcome));
    });
  }
}

/** Run a single fenced external effect through `FencedExecutionAdapter`. */
export const runFencedExternalEffect = (
  descriptor: ExternalEffectDescriptor,
  driver: FencedExecutionDriver,
  options: FencedExecutionOptions = {},
): Promise<FencedExecutionResult> =>
  (options.adapter ?? new FencedExecutionAdapter(options.store)).execute(descriptor, driver, options);
