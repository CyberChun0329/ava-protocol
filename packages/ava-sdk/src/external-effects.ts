import {
  encodeAbiParameters,
  keccak256,
  isHash,
  zeroHash,
  type Address,
  type Hex,
} from 'viem';
import { copyFields, hashStr, isNonZeroAddress, isRecord } from './validation.js';

type Split<S extends string, Acc extends readonly string[] = []> =
  S extends `${infer H} ${infer T}` ? Split<T, readonly [...Acc, H]> : readonly [...Acc, S];
function split<const S extends string>(s: S): Split<S>;
function split(s: string): readonly string[] { return s.split(' '); }

const COMPENSABILITY_VALUES = /*#__PURE__*/ split('Compensable Irreversible ExternallyAuditable');
const RISK_TIERS = /*#__PURE__*/ split('Low Medium High Critical');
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

// Shared wire and store property names.
const absent = undefined;
const NIL = null;
const [
  FROZEN, COMPLETED, LATEST_ATTEMPT, LATEST_REPORT, LATEST_KIND, EFFECT_HASH, PENDING_RECORD,
  IN_FLIGHT_RECORD, COMPENSABILITY, EXPECTED_REPORT, HAS_IDEMPOTENCY_KEY, IDEMPOTENCY_KEY,
  ATTEMPT_ID, REPORT_HASH, REQUEST_ID, RETRY, CORRECTION, RECOVERY_ID, RECOVERY,
  REQUIRE_CONFIRMATION, PROVEN_ABSENT, EXTERNAL_RECEIPT, NO_EFFECT, UNKNOWN, IN_FLIGHT, FINAL,
  COMPLETION, ATTEMPT_BUSY, INVALID_DESCRIPTOR, RECOVERY_AUTH, RESPONSE_CLASS, PARAMETERS_HASH,
  STATUS, PREVIOUS_STATUS, COMMITTED, DESCRIPTOR, READ_ACTIVE, HAS_RECOVERY,
  GET_REQ, COMPLETED_KIND, RESTORED, EFF_DOMAIN, STORE,
] = /*#__PURE__*/ split(
  `${'frozen completed latestAttemptId latestReportId latestReportKind effectHash pendingFinalization'} ${
    'inFlight compensability expectedReportId hasIdempotencyKey idempotencyKey'} ${
    'attemptId reportHash requestId retryAdmissible requiresIndependentCorrection recoveryId recovery'} ${
    'requiresCrossKernelConfirmation provenNoEffect externalReceiptId no_effect unknown in_flight finalization'} ${
    'completion attempt_already_in_flight invalid_descriptor recovery_authorisation responseClass parametersHash'} ${
    'status previousStatus committed descriptor readActiveAttempt hasConsumedRecovery'} ${
    'getRequest Completed restored ava.external-effect. store'}`,
);
const FAILED_NO_EFFECT = `failed_${NO_EFFECT}` as const;
const FINAL_TYPE = `${FINAL}Type` as const;
const PENDING = `pending_${FINAL}` as const;

const fenceMeta = (
  frozen: boolean,
  retryAdmissible: boolean,
  requiresIndependentCorrection = frozen,
  pending: PendingFinalizationRecord | null = NIL,
) => ({ [FROZEN]: frozen, [RETRY]: retryAdmissible, [CORRECTION]: requiresIndependentCorrection, [PENDING_RECORD]: pending });

/** Set `provenNoEffect` only when the transport or downstream system establishes that no effect occurred. */
export class ExternalEffectError extends Error {
  declare readonly provenNoEffect: boolean;
  declare readonly reportHash?: Hex;

  constructor(message: string, opts: { provenNoEffect?: boolean; reportHash?: Hex } = {}) {
    super(message);
    this.name = 'ExternalEffectError';
    this[PROVEN_ABSENT] = opts[PROVEN_ABSENT] === true;
    this[REPORT_HASH] = opts[REPORT_HASH];
  }

  static noEffect(message: string, reportHash?: Hex): ExternalEffectError {
    return new this(message, { [PROVEN_ABSENT]: true, [REPORT_HASH]: reportHash });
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
      { name: 'FencedExecutionError', code, [IDEMPOTENCY_KEY]: meta[IDEMPOTENCY_KEY] },
      fenceMeta(!!meta[FROZEN], !!meta[RETRY], meta[CORRECTION], meta[PENDING_RECORD]),
    );
  }
}

export const EFFECT_IDEMPOTENCY_DOMAIN: Hex = /*#__PURE__*/ hashStr(`${EFF_DOMAIN}idempotency.v1`);
const REPORT_DOMAIN: Hex = /*#__PURE__*/ hashStr(`${EFF_DOMAIN}report.v1`);

const KIND_NAMES = /*#__PURE__*/ Object.keys(SplitReportKind);
// Index 0 is completion. The other entries follow AVAExecutionLifecycle.ReportKind.
type OutcomeTags<T> = readonly [completed: T, failedNoEffect: T, partial: T, unknown: T, contradictory: T];
const RESULTS: OutcomeTags<ExternalExecutionRawResult['status']> =
  [COMPLETED, FAILED_NO_EFFECT, 'partial_effect', `outcome_${UNKNOWN}`, 'contradictory_effect'];
const PROBES: OutcomeTags<ExternalStateProbe['state']> =
  [`confirmed_${COMPLETED}`, `confirmed_${NO_EFFECT}`, 'confirmed_partial_effect', UNKNOWN, 'contradictory'];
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
  (isStr(v) ? v : v instanceof Error ? `${v.name}: ${v.message}` : '').trim().slice(0, 256) || absent;
const failFence: (code: FencedExecutionErrorCode, meta?: FencedErrorMeta, reason?: string) => never = (code, meta, reason) => {
  throw new FencedExecutionError(code, reason, meta);
};
const omitUndefined = <T extends Record<string, unknown>>(obj: T): T => {
  for (const k in obj) if (obj[k] === absent) delete obj[k];
  return obj;
};
const attemptKeys = <Id extends bigint | null, Key extends Hex | null>(attemptId: Id, key: Key) =>
  ({ [ATTEMPT_ID]: attemptId, [IDEMPOTENCY_KEY]: key });

export const isFreezingSplitReportKind = (kind: SplitReportKind): boolean => kind > 1 && kind < 5;

const fenceParams = (descriptor: ExternalEffectDescriptor, recovery?: RecoveryAuthorization) =>
  omitUndefined({ [DESCRIPTOR]: descriptor, [RECOVERY]: recovery });

const REQUEST_FIELDS = ['chainId', 'requestsAddress', 'appId', REQUEST_ID, RESPONSE_CLASS, PARAMETERS_HASH] as const;
const DESCRIPTOR_FIELDS = [
  ...REQUEST_FIELDS, COMPENSABILITY, 'riskTier', 'externalTarget', REQUIRE_CONFIRMATION,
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
    || !COMPENSABILITY_VALUES.includes(descriptor[COMPENSABILITY])
    || !RISK_TIERS.includes(descriptor.riskTier)
  ) {
    failFence(INVALID_DESCRIPTOR);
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
  keyForAttempt(input, input?.[ATTEMPT_ID]);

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
    [REPORT_HASH]: isNonzeroHash(providedHash) ? providedHash : deriveEffectReportHash(kind, key, reason),
    [PROVEN_ABSENT]: kind === 1 || absent,
    reason,
  }) as Exclude<ExternalEffectOutcome, { readonly kind: 'Completed' }>;
};

const makeCompleted = (effectHash: Hex, receiptId?: unknown): Extract<ExternalEffectOutcome, { readonly kind: 'Completed' }> =>
  omitUndefined({ kind: COMPLETED_KIND, [EFFECT_HASH]: effectHash, [EXTERNAL_RECEIPT]: (isStr(receiptId) && receiptId) || absent });

/**
 * Classify an execution result or a probe of the external system.
 * Return `OutcomeUnknown` when the available evidence does not establish the outcome.
 */
export const classifyExternalEffectOutcome = (
  input: unknown,
  context: ClassifyOutcomeContext = {},
): ExternalEffectOutcome => {
  const ctx = isRecord(context) ? context as ClassifyOutcomeContext : absent;
  const key = ctx?.[IDEMPOTENCY_KEY];
  const isObj = isRecord(input);
  const raw = isObj && isStr(input[STATUS]);
  const wrapper = !raw && isObj && Object.hasOwn(input, 'error') ? input : absent;
  const value = wrapper ? wrapper.error : input;
  const payload = raw ? input : wrapper?.probe ?? ctx?.probe;
  const reason = raw ? absent : toReason(value);
  if (isRecord(payload)) {
    const tags: readonly unknown[] = raw ? RESULTS : PROBES;
    const code = tags.indexOf(raw ? input[STATUS] : payload.state);
    if (code === 0) {
      const hash = payload[EFFECT_HASH];
      return isNonzeroHash(hash)
        ? makeCompleted(hash, payload[EXTERNAL_RECEIPT])
        : makeReport(3, 0, key, 'missing_effect_hash');
    }
    if (code > 0) {
      // Only FailedNoEffect (1) permits recovery. Without proof, record OutcomeUnknown (3).
      const unproven = code === 1 && payload[PROVEN_ABSENT] !== true;
      return makeReport(unproven ? 3 : code as NonZeroSplitReportKind, payload[REPORT_HASH], key,
        toReason(payload.reason) ?? reason ?? (unproven ? `unproven_${NO_EFFECT}` : absent));
    }
  }
  if (value instanceof ExternalEffectError && value[PROVEN_ABSENT] === true) {
    return makeReport(1, value[REPORT_HASH], key, reason ?? NO_EFFECT);
  }
  return makeReport(3, 0, key, reason ?? UNKNOWN);
};

// The two fixed-width hashes bind the terms before the driver returns an attempt ID.
const requestTerms = (descriptor: ExternalEffectDescriptor) =>
  low(descriptor[RESPONSE_CLASS] + descriptor[PARAMETERS_HASH]);

const IDLE: FencedRequestRecord = /*#__PURE__*/ freeze({
  [STATUS]: 'idle', [FROZEN]: false, [COMPLETED]: false, [LATEST_ATTEMPT]: NIL, [LATEST_REPORT]: NIL, [LATEST_KIND]: NIL,
  [EFFECT_HASH]: NIL, [PENDING_RECORD]: NIL, [IN_FLIGHT_RECORD]: NIL,
});

const STORE_LOCKS = /*#__PURE__*/ new WeakMap<FencedExecutionStore, Set<string>>();

const syncOnly = <T>(v: MaybePromise<T>): T => {
  if (typeof (v as PromiseLike<unknown> | undefined)?.then === 'function') {
    (v as PromiseLike<unknown>).then(absent, () => {});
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
  if (locked.has(key)) failFence(ATTEMPT_BUSY);
  locked.add(key);
  try {
    const current = (await store[GET_REQ](key)) ?? IDLE;
    const save: SaveFn = async (status, changes, previous = current) => {
      const next = { ...previous, [STATUS]: status, [PENDING_RECORD]: NIL, [IN_FLIGHT_RECORD]: NIL, ...changes };
      await store.setRequest(key, next);
      return next;
    };
    const pending = current[PENDING_RECORD];
    const flight = current[IN_FLIGHT_RECORD];
    const saved = pending || (flight?.[COMMITTED] && flight);
    // The store key identifies the request. The attempt key also binds its response and parameters.
    if ((flight?.terms && flight.terms !== requestTerms(descriptor))
      || (pending && pending[REQUEST_ID] !== descriptor[REQUEST_ID])
      || (saved && (!saved[ATTEMPT_ID] || low(saved[IDEMPOTENCY_KEY]) !== keyForAttempt(descriptor, saved[ATTEMPT_ID])))) {
      failFence(INVALID_DESCRIPTOR);
    }
    return await run(current, save, key, store, descriptor);
  } finally { locked.delete(key); }
};

const makeContext = (
  descriptor: ExternalEffectDescriptor,
  attemptId: bigint,
  key: Hex,
  recoveryId?: bigint,
) => freeze(omitUndefined({ [DESCRIPTOR]: descriptor, ...attemptKeys(attemptId, key), [RECOVERY_ID]: recoveryId }));

const checkFence = (
  fence: AttemptFence | undefined, previousAttempt: bigint | null, recoveryId?: bigint, adopting?: boolean,
): bigint => {
  const attemptId = fence?.[ATTEMPT_ID];
  const actualRecovery = fence?.[RECOVERY_ID];
  if (!isPositiveUint64(attemptId) || (previousAttempt && attemptId <= previousAttempt)) failFence('invalid_attempt_id');
  if ((adopting || actualRecovery !== absent) && actualRecovery !== recoveryId) failFence('recovery_mismatch');
  return attemptId;
};
// A new attempt already checked both keys under the lock. A restarted worker may have saved only one.
const markUsed = async (store: FencedExecutionStore, requestKey: string, key: Hex, recoveryId?: bigint, resuming?: boolean) => {
  if (!resuming || !(await store[HAS_IDEMPOTENCY_KEY](key))) await store.markIdempotencyKeyUsed(key);
  if (recoveryId && (!resuming || !(await store[HAS_RECOVERY](requestKey, recoveryId)))) await store.markRecoveryConsumed(requestKey, recoveryId);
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
  const { kind, [PROVEN_ABSENT]: _, ...rest } = outcome as ExternalEffectOutcome & { provenNoEffect?: boolean };
  const isCompletion = kind === COMPLETED_KIND;
  return omitUndefined({
    [REQUEST_ID]: context[DESCRIPTOR][REQUEST_ID],
    ...attemptKeys(context[ATTEMPT_ID], context[IDEMPOTENCY_KEY]),
    ...rest,
    [FINAL_TYPE]: isCompletion ? COMPLETION : 'report',
    reportKind: isCompletion ? absent : SplitReportKind[kind],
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
  const isCompletion = pending[FINAL_TYPE] === COMPLETION;
  const effectHash = (pending as unknown as Record<string, Hex>)[EFFECT_HASH]!;
  const reportHash = (pending as unknown as Record<string, Hex>)[REPORT_HASH]!;
  const reportKind = isCompletion ? absent : (pending as { readonly reportKind: NonZeroSplitReportKind }).reportKind;
  const ids = copyFields(pending, [REQUEST_ID, ATTEMPT_ID, IDEMPOTENCY_KEY]);
  const outcome = isCompletion
    ? makeCompleted(effectHash, (pending as unknown as Record<string, string | undefined>)[EXTERNAL_RECEIPT])
    : makeReport(reportKind!, reportHash, ids[IDEMPOTENCY_KEY], (pending as { readonly reason?: string }).reason);
  const freezing = isFreezingSplitReportKind(reportKind ?? 0);
  const latest = { [LATEST_ATTEMPT]: ids[ATTEMPT_ID], [LATEST_KIND]: reportKind ?? previous[LATEST_KIND] };
  // Persist the outcome before the driver reports it on-chain.
  const saved = previous[STATUS] === PENDING && !previous[IN_FLIGHT_RECORD]
    ? previous
    : await save(PENDING, {
        ...latest, [FROZEN]: freezing || previous[FROZEN], [PENDING_RECORD]: pending,
      });
  const result = (
    status: FencedExecutionResult['status'],
    extra?: Record<string, unknown>,
  ): FencedExecutionResult => omitUndefined({ ...ids, [STATUS]: status, outcome, ...fenceMeta(freezing, status === FAILED_NO_EFFECT), ...extra }) as FencedExecutionResult;

  try {
    const receipt = isCompletion
      ? await driver.recordCompletion({ ...ids, [EFFECT_HASH]: effectHash })
      : await driver.reportAttempt({ ...ids, kind: reportKind!, [REPORT_HASH]: reportHash });
    const reportId = isCompletion ? absent : (receipt as { readonly reportId?: bigint } | undefined)?.reportId;
    const status = isCompletion ? COMPLETED : freezing ? FROZEN : FAILED_NO_EFFECT;
    return [
      result(status, { reportId, txHash: receipt?.txHash }),
      await save(status, {
        ...latest, [FROZEN]: freezing,
        ...(isCompletion
          ? { [COMPLETED]: true, [EFFECT_HASH]: effectHash }
          : { [LATEST_REPORT]: reportId ?? NIL }),
      }, isCompletion ? saved : IDLE),
    ];
  } catch (err) {
    return [result(PENDING, { [PENDING_RECORD]: pending, [`${FINAL}Error`]: toReason(err) ?? `${FINAL}_failed` }), saved];
  }
};

/**
 * Check current support and obtain an on-chain attempt ID before performing an external effect.
 * Record completion or report the outcome against that attempt.
 */
export class FencedExecutionAdapter {
  declare readonly store: FencedExecutionStore;

  constructor(store: FencedExecutionStore = new InMemoryFencedExecutionStore()) {
    this[STORE] = store;
  }

  /** Synchronously read request state (throws `async_store_unsupported` if store is async). */
  getState(descriptor: ExternalEffectDescriptor): FencedRequestRecord {
    return syncOnly(this[STORE][GET_REQ](requestKey(descriptor))) ?? IDLE;
  }

  /** Read request state from either a synchronous or asynchronous store. */
  async getStateAsync(descriptor: ExternalEffectDescriptor): Promise<FencedRequestRecord> {
    return (await this[STORE][GET_REQ](requestKey(descriptor))) ?? IDLE;
  }

  /** Synchronously check idempotency key usage (throws `async_store_unsupported` if store is async). */
  isIdempotencyKeyUsed(idempotencyKey: Hex): boolean {
    return syncOnly(this[STORE][HAS_IDEMPOTENCY_KEY](idempotencyKey));
  }

  /** Check idempotency key usage against either a synchronous or asynchronous store. */
  async isIdempotencyKeyUsedAsync(idempotencyKey: Hex): Promise<boolean> {
    return this[STORE][HAS_IDEMPOTENCY_KEY](idempotencyKey);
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
    { [RECOVERY]: rawRec, crossKernelConfirmed: ckc, allocator: al, executor: ex, checkDuplicateIdempotencyKey: checkDup }: Omit<FencedExecutionOptions, 'adapter' | 'store'> = {},
  ): Promise<FencedExecutionResult> {
    const authorization = rawRec && freeze(copyFields(rawRec, [RECOVERY_ID, EXPECTED_REPORT, 'authoriser']));
    return withLock(this[STORE], input, async (current, save, keyForRequest, store, descriptor) => {
      if (descriptor[REQUIRE_CONFIRMATION] && ckc !== true) {
        failFence('cross_kernel_confirmation_required');
      }

      const { [FROZEN]: frozen, [STATUS]: status, [PENDING_RECORD]: pending, [LATEST_ATTEMPT]: previousAttempt } = current;
      if (pending) failFence(`${PENDING}_required`, { [FROZEN]: frozen, [PENDING_RECORD]: pending, [IDEMPOTENCY_KEY]: pending[IDEMPOTENCY_KEY] });
      if (frozen) failFence(`request_${FROZEN}`, { [FROZEN]: true });
      if (current[COMPLETED]) failFence(`request_already_${COMPLETED}`);
      if (status === IN_FLIGHT) failFence(ATTEMPT_BUSY);

      const recoveryId = authorization?.[RECOVERY_ID];
      const latestReport = current[LATEST_REPORT];
      if (status === FAILED_NO_EFFECT) {
        if (!authorization) failFence(`${RECOVERY_AUTH}_required`, { [RETRY]: true });
        const { authoriser, [EXPECTED_REPORT]: expectedReportId } = authorization;
        const authLo = low(authoriser);
        if (
          !isPositiveUint64(recoveryId) || !isPositiveUint64(expectedReportId) || !isNonZeroAddress(authoriser)
          || low(al) === authLo
          || low(ex) === authLo
          || (latestReport !== NIL && expectedReportId !== latestReport)
        ) failFence(`invalid_${RECOVERY_AUTH}`);
        if (await store[HAS_RECOVERY](keyForRequest, recoveryId)) failFence('recovery_already_consumed');
      } else if (authorization !== absent) {
        failFence(`unexpected_${RECOVERY_AUTH}`);
      }

      const saveFlight = (attemptId: bigint | null = NIL, key: Hex | null = NIL) =>
        save(IN_FLIGHT, {
          [LATEST_ATTEMPT]: attemptId ?? previousAttempt,
          [IN_FLIGHT_RECORD]: omitUndefined({
            ...attemptKeys(attemptId, key), [COMMITTED]: !!attemptId, [PREVIOUS_STATUS]: status,
            [RECOVERY_ID]: recoveryId, [RECOVERY]: authorization,
            terms: attemptId ? absent : requestTerms(descriptor),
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
          failFence('support_unavailable', absent, toReason(e));
        }

        const params = fenceParams(descriptor, authorization);
        const active = await driver[READ_ACTIVE]?.(params);
        const attemptId = checkFence(active ?? (await driver.beginAttempt(params)), previousAttempt, recoveryId, active != NIL);

        const key = keyForAttempt(descriptor, attemptId);
        if ((await store[HAS_IDEMPOTENCY_KEY](key)) || (await checkDup?.(key))) {
          failFence('duplicate_idempotency_key', { [IDEMPOTENCY_KEY]: key });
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
    return withLock(this[STORE], descriptor, async (current, save) => {
      const pending = current[PENDING_RECORD];
      if (!pending) failFence(current[STATUS] === IN_FLIGHT ? ATTEMPT_BUSY : `no_${PENDING}`);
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
    return withLock(this[STORE], input, async (current, save, keyForRequest, store, descriptor) => {
      const done = (
        action: ReconcileInFlightResult['action'],
        state: FencedRequestRecord = current,
        result?: FencedExecutionResult,
      ): ReconcileInFlightResult => omitUndefined({ action, state, result });
      const finish = (pending: PendingFinalizationRecord) =>
        finalize(save, current, pending, driver).then(([result, state]) =>
          done(result[STATUS] === PENDING ? PENDING : 'finalized', state, result));
      const pending = current[PENDING_RECORD];
      if (pending) return finish(pending);
      if (current[STATUS] !== IN_FLIGHT) return done('noop');
      const flight = current[IN_FLIGHT_RECORD];
      const prior = (current[LATEST_REPORT] ?? current[LATEST_KIND]) != NIL;
      const latestAttempt = current[LATEST_ATTEMPT];
      let attemptId = flight ? flight[ATTEMPT_ID] : (prior ? NIL : latestAttempt);
      const recoveryId = flight?.[RECOVERY_ID];
      if (flight && !flight[COMMITTED]) {
        const active = await driver[READ_ACTIVE]?.(
          fenceParams(descriptor, flight[RECOVERY] ?? (recoveryId ? ({ [RECOVERY_ID]: recoveryId } as RecoveryAuthorization) : absent)),
        );
        if (!active) return active === NIL ? done(RESTORED, await save(flight[PREVIOUS_STATUS])) : done(IN_FLIGHT);
        attemptId = checkFence(active, latestAttempt, recoveryId, true);
      }
      // withLock checked the committed key against this descriptor.
      const key: Hex = attemptId
        ? (flight?.[COMMITTED] ? flight[IDEMPOTENCY_KEY]! : keyForAttempt(descriptor, attemptId))
        : zeroHash;
      if (attemptId) await markUsed(store, keyForRequest, key, recoveryId, true);
      const context = makeContext(descriptor, attemptId ?? 0n, key, recoveryId);
      const outcome = await probeOutcome(driver, context, `reconcile_${IN_FLIGHT}`);
      if (!attemptId) {
        const k = KIND_NAMES.indexOf(outcome.kind);
        if (k === 1) return done(RESTORED, await save(prior ? FAILED_NO_EFFECT : 'idle'));
        return done(FROZEN, await save(FROZEN, { [FROZEN]: true, [LATEST_KIND]: (k > 1 ? k : 3) as SplitReportKind }));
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
  (options.adapter ?? new FencedExecutionAdapter(options[STORE])).execute(descriptor, driver, options);
