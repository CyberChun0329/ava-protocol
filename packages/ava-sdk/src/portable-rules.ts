import { keccak256, type Address, type Hex } from 'viem';
import { deepFreeze, isAddressHex, isBytes32Hex, isRecord } from './validation.js';
import {
  CONFORMANCE_TIERS,
  PORTABLE_COMMITMENT_RULE_V1,
  RULE_CONFIGS,
  type DECISION_TABLE_ENTRIES,
} from './portable-rules-spec.js';

export {
  noticeObligationExtensionAbi,
  dispatchTrackGuardAbi,
  batchCommitmentExtensionAbi,
  commitmentExtensionAbis,
} from './portable-rules-abi.js';
export { CONFORMANCE_TIERS, PORTABLE_COMMITMENT_RULE_V1 } from './portable-rules-spec.js';

export const APPROVAL_RULE = /* @__PURE__ */ deepFreeze({
  S: 0,
  L: 1,
  U: 2,
} as const);

export type ApprovalRuleName = keyof typeof APPROVAL_RULE;
export type ApprovalRuleCode = (typeof APPROVAL_RULE)[ApprovalRuleName];

export const ASSESSMENT_RULE = /* @__PURE__ */ deepFreeze({
  AT_SELECTION: 0,
  AT_EXECUTION: 1,
} as const);

export type AssessmentRuleName = 'at_selection' | 'at_execution';
export type AssessmentRuleCode = (typeof ASSESSMENT_RULE)[keyof typeof ASSESSMENT_RULE];

export const REFUSAL_CODE = /* @__PURE__ */ deepFreeze({
  PERMITTED: 0,
  NO_ORDER: 1,
  CONSUMED: 2,
  CANCELLED: 3,
  PREMATURE: 4,
  EXPIRED: 5,
  STAY_ACTIVE: 6,
  SUBJECT_MISMATCH: 7,
  SUBJECT_INACTIVE: 8,
  AUTHORITY_REVOKED: 9,
  AUTHORITY_INTERRUPTED: 10,
  ASSESSMENT_INVALID: 11,
  INVALID_FORMATION: 12,
  EFFECT_UNKNOWN: 13,
  INSUFFICIENT_INFO: 14,
  EMPTY_BATCH: 15,
} as const);

export type RefusalCode = (typeof REFUSAL_CODE)[keyof typeof REFUSAL_CODE];

export const REFUSAL_NAMES = /* @__PURE__ */ deepFreeze([
  'PERMITTED',
  'NO_ORDER',
  'CONSUMED',
  'CANCELLED',
  'PREMATURE',
  'EXPIRED',
  'STAY_ACTIVE',
  'SUBJECT_MISMATCH',
  'SUBJECT_INACTIVE',
  'AUTHORITY_REVOKED',
  'AUTHORITY_INTERRUPTED',
  'ASSESSMENT_INVALID',
  'INVALID_FORMATION',
  'EFFECT_UNKNOWN',
  'INSUFFICIENT_INFO',
  'EMPTY_BATCH',
] as const);

export type RefusalName = (typeof REFUSAL_NAMES)[number];

export const DISPATCH_TRACK = /* @__PURE__ */ deepFreeze({
  NONE: 0,
  DIRECT: 1,
  BATCH_COMMITMENT: 2,
  PROOF_SETTLEMENT: 3,
} as const);

export type DispatchTrackId = (typeof DISPATCH_TRACK)[keyof typeof DISPATCH_TRACK];

export const DISPATCH_STAGE = /* @__PURE__ */ deepFreeze({
  NONE: 0,
  CLAIMED: 1,
  DISPATCHED: 2,
  PRODUCED: 3,
} as const);

export type DispatchStageId = (typeof DISPATCH_STAGE)[keyof typeof DISPATCH_STAGE];

export const DERIVATION_STATUS = /* @__PURE__ */ deepFreeze({
  NOT_TRIGGERED: 0,
  TRIGGERED: 1,
  UNKNOWN: 2,
} as const);

export type DerivationStatusCode = (typeof DERIVATION_STATUS)[keyof typeof DERIVATION_STATUS];
export type DerivationStatusName = 'not_triggered' | 'triggered' | 'unknown';

export type ConformanceTierId = (typeof CONFORMANCE_TIERS)[number]['tier'];

const APPROVAL_BY_CODE: readonly ApprovalRuleName[] = ['S', 'L', 'U'];
const ASSESSMENT_BY_CODE: readonly AssessmentRuleName[] = ['at_selection', 'at_execution'];

export type EffectiveCurrentClassId =
  | 'S0_at_selection'
  | 'S1_at_selection'
  | 'S0_at_execution'
  | 'S1_at_execution'
  | 'L_at_selection'
  | 'L_at_execution'
  | 'U_at_selection'
  | 'U_at_execution';

export interface RuleConfigSpecEntry {
  readonly id: string;
  readonly approvalRule: ApprovalRuleName;
  readonly approvalCode: ApprovalRuleCode;
  readonly assessmentRule: AssessmentRuleName;
  readonly assessmentCode: AssessmentRuleCode;
  readonly requireActiveSubjectOnS: boolean;
  readonly effectiveCurrentClass: EffectiveCurrentClassId;
  readonly keccak256Hash: Hex;
  readonly poseidonHash: string;
}

type DecisionFactKey = (typeof DECISION_TABLE_ENTRIES)[number]['factKey'];

export type RuleBooleanInput = boolean | 0 | 1 | 0n | 1n;

type ApprovalRuleInputValue = ApprovalRuleName | ApprovalRuleCode | number | bigint;
type AssessmentRuleInputValue = AssessmentRuleName | AssessmentRuleCode | number | bigint;

export interface RuleConfigInput {
  readonly approvalRule?: ApprovalRuleInputValue;
  readonly approval_rule?: ApprovalRuleInputValue;
  readonly assessmentRule?: AssessmentRuleInputValue;
  readonly assessment_rule?: AssessmentRuleInputValue;
  readonly requireActiveSubjectOnS?: RuleBooleanInput;
  readonly require_active_subject_on_s?: RuleBooleanInput;
}

export interface NormalizedRuleConfig {
  readonly approvalRule: ApprovalRuleName;
  readonly approvalCode: ApprovalRuleCode;
  readonly assessmentRule: AssessmentRuleName;
  readonly assessmentCode: AssessmentRuleCode;
  readonly requireActiveSubjectOnS: boolean;
}

export type RuleUpdateOperation = 'explicit_full_set' | 'retain_flag_on_approval_switch';

export type ExplicitFullSetRuleUpdateInput =
  | {
      readonly operation: 'explicit_full_set';
      readonly law?: 'explicit_full_set';
      readonly approvalRule: ApprovalRuleInputValue;
      readonly assessmentRule: AssessmentRuleInputValue;
      readonly requireActiveSubjectOnS: RuleBooleanInput;
    }
  | {
      readonly operation?: 'explicit_full_set';
      readonly law: 'explicit_full_set';
      readonly approvalRule: ApprovalRuleInputValue;
      readonly assessmentRule: AssessmentRuleInputValue;
      readonly requireActiveSubjectOnS: RuleBooleanInput;
    };

export type RetainFlagApprovalSwitchRuleUpdateInput =
  (
    | { readonly operation: 'retain_flag_on_approval_switch'; readonly law?: 'retain_flag_on_approval_switch' }
    | { readonly operation?: 'retain_flag_on_approval_switch'; readonly law: 'retain_flag_on_approval_switch' }
  ) & (
    | { readonly newApprovalRule: ApprovalRuleInputValue; readonly approvalRule?: ApprovalRuleInputValue }
    | { readonly newApprovalRule?: ApprovalRuleInputValue; readonly approvalRule: ApprovalRuleInputValue }
  );

export type RuleUpdateInput = ExplicitFullSetRuleUpdateInput | RetainFlagApprovalSwitchRuleUpdateInput;

export interface PortableRuleFactsInput {
  /** Required (`always`): whether the commitment order exists. */
  readonly orderExists?: boolean;
  /** Required (`always`): whether the commitment order has already been consumed. */
  readonly consumed?: boolean;
  /** Required (`always`): whether the order or its scope has been cancelled. */
  readonly cancelled?: boolean;
  /** Required (`always`), unless derived from valid integer `selectedAt` and `now`. */
  readonly premature?: boolean;
  /** Required (`always`), unless derived from valid integer `dueTick` and `now`. */
  readonly expired?: boolean;
  /** Required (`always`): whether an active stay blocks execution. */
  readonly stayBlocked?: boolean;
  /** Required when `approvalRule !== 'S' || requireActiveSubjectOnS`. */
  readonly subjectMismatch?: boolean;
  /** Required when `approvalRule !== 'S' || requireActiveSubjectOnS`. */
  readonly subjectInactive?: boolean;
  /** Required when `approvalRule !== 'S'`. */
  readonly authCurrent?: boolean;
  /** Required when `approvalRule === 'U'` and `authCurrent` is not known `false`. */
  readonly authUnbroken?: boolean;
  /** Required when `assessmentRule === 'at_execution'`. */
  readonly assessmentCurrent?: boolean;
  /** Required (`always`): whether the order's formation facts and bounds are valid. */
  readonly formationValid?: boolean;
  /** Required (`always`): external observation confirming no prior execution attempt left an unknown effect. */
  readonly effectUnknown?: boolean;
  /** Derived completeness rollup + optional caller override (`true` signals an unmodeled host/RPC read failure). */
  readonly insufficientInfo?: boolean;
  /** Optional batch-container flag (`true` only when evaluating an empty batch container; omitted single-order calls treat as `false`). */
  readonly emptyBatch?: boolean;
  readonly selectedAt?: number | bigint;
  readonly dueTick?: number | bigint;
  readonly now?: number | bigint;
}

export interface PortableRuleEvaluation {
  readonly permitted: boolean;
  readonly refusalCode: RefusalCode;
  readonly refusalName: RefusalName;
  readonly reason: string;
  readonly allTriggeredCodes: readonly RefusalCode[];
  readonly liveStayBlocked: boolean;
  readonly effectUnknown: boolean;
  readonly effectiveCurrentClass: RuleConfigSpecEntry['effectiveCurrentClass'];
  readonly ruleConfigId: RuleConfigSpecEntry['id'];
  readonly ruleConfigHashKeccak: Hex;
  readonly ruleConfigHashPoseidon: bigint;
}

export interface PortableWindowFactsInput extends Omit<PortableRuleFactsInput, 'selectedAt' | 'dueTick' | 'now'> {
  readonly selectedAt: number | bigint;
  readonly dueTick: number | bigint;
  readonly validAfter: number | bigint;
  readonly validBefore: number | bigint;
  readonly now?: number | bigint;
}

export interface PortableWindowEvaluation {
  readonly boundsValid: boolean;
  readonly windowOrderValid: boolean;
  readonly liveNowInWindow: boolean;
  readonly windowAdmissible: boolean;
  readonly windowCode: RefusalCode;
  readonly windowRefusalName: RefusalName;
  readonly windowReason: string;
  readonly windowAllTriggeredCodes: readonly RefusalCode[];
  readonly pointVerdict: PortableRuleEvaluation | null;
}

export interface FormationIngressInput {
  readonly selectedAt?: number | bigint | string | null;
  readonly dueTick?: number | bigint | string | null;
  readonly mode?: 'standard' | 'instrumented' | number | bigint | null;
}

export interface FormationIngressResult {
  readonly valid: boolean;
  readonly refusalCode: 0 | 12;
  readonly refusalName: 'PERMITTED' | 'INVALID_FORMATION';
  readonly reason:
    | 'ok'
    | 'missing_temporal_bounds'
    | 'non_integer_temporal_bounds'
    | 'non_positive_selected_at'
    | 'non_positive_due_tick'
    | 'selected_after_due'
    | 'invalid_mode';
}

export type NoticeDeliveryTimeliness = 'on_time' | 'late' | 'unknown';

export type NoticeLifecycleStatus =
  | 'absent'
  | 'insufficient_info'
  | 'delivery_outcome_unknown'
  | 'pending'
  | 'delivery_confirmed_unrecorded'
  | 'closed'
  | 'voided';

export type NoticeLifecycleNextAction =
  | 'none'
  | 'retry_read'
  | 'investigate_unknown_outcome'
  | 'deliver_or_defer'
  | 'deliver_now'
  | 'deliver_late'
  | 'reconcile_closure';

export interface NoticeLifecycleRecord {
  /** Required explicit existence observation (`false` = verified absent; omitting `exists` fails closed as `insufficient_info`). */
  readonly exists?: boolean;
  /** Closure observation (either `closed` or `deliveryRecorded` is required on existing records). */
  readonly closed?: boolean;
  /** Required explicit void flag on existing records (`exists: true`); omitting `voided` fails closed as `insufficient_info`. */
  readonly voided?: boolean;
  readonly deliveryConfirmed?: boolean;
  /** Alias for `closed` (either `closed` or `deliveryRecorded` is required on existing records). */
  readonly deliveryRecorded?: boolean;
  readonly effectUnknown?: boolean;
  readonly readFailed?: boolean;
  readonly derivationUnverified?: boolean;
  readonly derivationStatus?: number | DerivationStatusName;
  readonly triggeredAt?: number | bigint;
  /** Required explicit deadline on existing records (`exists: true`); omitting `dueAt` fails closed as `insufficient_info` (distinct from explicit `dueAt: 0`). */
  readonly dueAt?: number | bigint;
  readonly actualDeliveredAt?: number | bigint;
  readonly deliveredAt?: number | bigint;
  readonly closedAt?: number | bigint | null;
  readonly latestCorrectionId?: number | bigint;
}

export interface NoticeLifecycleEvaluation {
  readonly exists: boolean;
  readonly voided: boolean;
  readonly insufficientInfo: boolean;
  readonly effectUnknown: boolean;
  readonly deliveryOwed: boolean;
  readonly closureOwed: boolean;
  readonly owed: boolean;
  readonly closed: boolean;
  readonly noticeTriggered: boolean;
  readonly noticeOutstanding: boolean;
  readonly deliveryConfirmed: boolean;
  readonly deliveryRecorded: boolean;
  readonly canDefer: boolean;
  readonly dueNow: boolean;
  readonly deliveryOverdue: boolean;
  readonly overdue: boolean;
  readonly deliveryTimeliness: NoticeDeliveryTimeliness;
  readonly onTime: boolean;
  readonly authoritativeClosureOnTime: boolean;
  readonly validBounds: boolean;
  readonly state: 'absent' | 'owed' | 'closed' | 'voided' | 'unknown';
  readonly status: NoticeLifecycleStatus;
  readonly nextAction: NoticeLifecycleNextAction;
  /** Last-known non-authoritative hint while `insufficientInfo === true`. */
  readonly triggeredAt: bigint;
  /** Last-known non-authoritative hint while `insufficientInfo === true`. */
  readonly dueAt: bigint;
  readonly actualDeliveredAt: bigint;
  readonly deliveredAt: bigint;
  readonly closedAt: bigint | null;
  readonly latestCorrectionId: bigint;
}

export interface JointOutcomeProtectedRoutes {
  readonly challengeAvailable: boolean;
  readonly [key: string]: unknown;
}

export interface JointOutcomeRecord {
  readonly permitted?: boolean;
  readonly refusalCode?: number;
  readonly consumed?: boolean;
  readonly noticeDue?: boolean;
  readonly noticeMask?: number | bigint | string;
  readonly noticeState?: string;
  readonly noticeStatus?: string;
  readonly artifactNoticeBinding?: unknown;
  readonly remainingLawfulActions?: readonly string[];
  readonly protectedRoutes?: JointOutcomeProtectedRoutes | Record<string, unknown>;
  readonly [key: string]: unknown;
}

export interface JointOutcomeDiff {
  readonly field: string;
  readonly reason?: string;
  readonly expected: unknown;
  readonly actual: unknown;
}

export interface JointOutcomeComparison {
  readonly equal: boolean;
  readonly diffs: readonly JointOutcomeDiff[];
}

export interface CompareJointOutcomeOptions {
  readonly strict?: boolean;
  readonly requiredFields?: readonly string[];
}

export interface PartialInfoWorldOutcome {
  readonly permitted?: boolean;
  readonly requiredWrites?: readonly string[];
  readonly noticeDue?: boolean;
  readonly noticeRef?: string | null;
  readonly ruleConfigHash?: string | null;
}

export interface PartialInfoProjectionOptions {
  readonly strict?: boolean;
}

export interface PartialInfoProjectionResult {
  readonly commonPermitted: boolean;
  readonly safeToProceed: boolean;
  readonly requiresSplitOrRecompute: boolean;
  readonly mixedPermittedAndRefused?: boolean;
  readonly distinctWriteSignatures: readonly string[];
  readonly conflictingWriteWorlds: boolean;
  readonly reason: string;
}

function ruleConfigIndex(norm: NormalizedRuleConfig): number {
  return (norm.approvalCode << 2) | (norm.assessmentCode << 1) | Number(norm.requireActiveSubjectOnS);
}

let poseidonBigIntCache: readonly bigint[] | undefined;
function poseidonBigIntAt(idx: number): bigint {
  poseidonBigIntCache ??= RULE_CONFIGS.map(entry => BigInt(entry.poseidonHash));
  return poseidonBigIntCache[idx]!;
}

function ownProp(obj: Record<string, unknown>, key: string): unknown {
  return Object.hasOwn(obj, key) ? obj[key] : undefined;
}

function canonicalString(
  value: unknown,
  seen?: Map<object, number>,
  symbolIds?: Map<symbol, number>,
): string {
  if (value === null) return 'null';
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'number') {
    if (Number.isNaN(value)) return 'NaN';
    if (!Number.isFinite(value)) return value > 0 ? 'Infinity' : '-Infinity';
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (typeof value === 'symbol') {
    const key = Symbol.keyFor(value);
    if (key !== undefined) return `Symbol.for(${JSON.stringify(key)})`;
    let id = -1;
    if (symbolIds) {
      const existing = symbolIds.get(value);
      if (existing !== undefined) {
        id = existing;
      } else {
        id = symbolIds.size;
        symbolIds.set(value, id);
      }
    }
    return `Symbol(${id},${value.description === undefined ? 'undefined' : JSON.stringify(value.description)})`;
  }
  if (typeof value !== 'object') return JSON.stringify(value) ?? 'undefined';
  if (value instanceof Date) {
    const t = value.getTime();
    return Number.isNaN(t) ? 'Date(NaN)' : `Date(${t})`;
  }
  if (value instanceof RegExp) {
    return `RegExp(${JSON.stringify(value.source)},${JSON.stringify(value.flags)})`;
  }
  if (ArrayBuffer.isView(value)) {
    const bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    let hex = '';
    for (let i = 0; i < bytes.length; i++) hex += bytes[i]!.toString(16).padStart(2, '0');
    return `View(${Object.prototype.toString.call(value)},${hex})`;
  }
  if (value instanceof ArrayBuffer) {
    const bytes = new Uint8Array(value);
    let hex = '';
    for (let i = 0; i < bytes.length; i++) hex += bytes[i]!.toString(16).padStart(2, '0');
    return `ArrayBuffer(${hex})`;
  }
  const active = seen ?? new Map<object, number>();
  const backIdx = active.get(value);
  if (backIdx !== undefined) return `[Circular:${backIdx}]`;
  active.set(value, active.size);
  try {
    if (value instanceof Set) {
      const items: string[] = [];
      for (const item of value) items.push(canonicalString(item, active, symbolIds));
      items.sort();
      return `Set([${items.join(',')}])`;
    }
    if (value instanceof Map) {
      const entries: string[] = [];
      for (const [k, v] of value) {
        entries.push(`[${canonicalString(k, active, symbolIds)},${canonicalString(v, active, symbolIds)}]`);
      }
      entries.sort();
      return `Map([${entries.join(',')}])`;
    }
    if (Array.isArray(value)) {
      let out = '[';
      for (let i = 0; i < value.length; i++) {
        if (i > 0) out += ',';
        const item = Object.hasOwn(value, i) ? value[i] : undefined;
        out += item === undefined ? 'null' : canonicalString(item, active, symbolIds);
      }
      return `${out}]`;
    }
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    let out = '{';
    let first = true;
    for (const k of keys) {
      const v = obj[k];
      if (v === undefined) continue;
      if (!first) out += ',';
      first = false;
      out += `${JSON.stringify(k)}:${canonicalString(v, active, symbolIds)}`;
    }
    return `${out}}`;
  } finally {
    active.delete(value);
  }
}

function parseSafeBigInt(raw: number | bigint): bigint | null {
  if (typeof raw === 'bigint') return raw;
  if (typeof raw === 'number' && Number.isSafeInteger(raw)) return BigInt(raw);
  return null;
}

function parseStrictIntegerBigInt(raw: number | bigint | string): bigint | null {
  if (typeof raw === 'bigint') return raw;
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw)) return null;
    return BigInt(raw);
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (trimmed.length > 79 || !/^-?\d{1,78}$/.test(trimmed)) return null;
    return BigInt(trimmed);
  }
  return null;
}

function tryParseStrictRuleBoolean(raw: unknown): boolean | undefined {
  if (raw === true || raw === 1 || raw === 1n) return true;
  if (raw === false || raw === 0 || raw === 0n) return false;
  return undefined;
}

function tryParseApprovalRuleValue(raw: unknown): ApprovalRuleName | undefined {
  if (typeof raw === 'number' || typeof raw === 'bigint') {
    const n = Number(raw);
    return Number.isInteger(n) ? APPROVAL_BY_CODE[n] : undefined;
  }
  return raw === 'S' || raw === 'L' || raw === 'U' ? raw : undefined;
}

function tryParseAssessmentRuleValue(raw: unknown): AssessmentRuleName | undefined {
  if (typeof raw === 'number' || typeof raw === 'bigint') {
    const n = Number(raw);
    return Number.isInteger(n) ? ASSESSMENT_BY_CODE[n] : undefined;
  }
  return raw === 'at_selection' || raw === 'at_execution' ? raw : undefined;
}

function resolveAliasedRuleField<T>(
  primaryName: string,
  primary: unknown,
  aliasName: string,
  alias: unknown,
  tryParse: (raw: unknown) => T | undefined,
  invalidLabel: string,
  defaultValue: T,
): T {
  if (primary !== undefined && alias !== undefined) {
    const p1 = tryParse(primary);
    const p2 = tryParse(alias);
    if (p1 !== undefined && p2 !== undefined) {
      if (p1 === p2) return p1;
      throw new Error(`Conflicting ${primaryName} (${String(primary)}) and ${aliasName} (${String(alias)})`);
    }
    if (p1 === undefined && p2 === undefined && Object.is(primary, alias)) {
      throw new Error(`Invalid ${invalidLabel}: ${String(primary)}`);
    }
    throw new Error(`Conflicting ${primaryName} (${String(primary)}) and ${aliasName} (${String(alias)})`);
  }
  if (primary !== undefined) {
    const parsed = tryParse(primary);
    if (parsed === undefined) throw new Error(`Invalid ${invalidLabel}: ${String(primary)}`);
    return parsed;
  }
  if (alias !== undefined) {
    const parsed = tryParse(alias);
    if (parsed === undefined) throw new Error(`Invalid ${invalidLabel}: ${String(alias)}`);
    return parsed;
  }
  return defaultValue;
}

export function normalizeRuleConfig(cfg: RuleConfigInput = {}): NormalizedRuleConfig {
  if (!isRecord(cfg)) {
    throw new Error(`Invalid rule config: ${String(cfg)}`);
  }

  const approvalRule = resolveAliasedRuleField(
    'approvalRule',
    ownProp(cfg, 'approvalRule'),
    'approval_rule',
    ownProp(cfg, 'approval_rule'),
    tryParseApprovalRuleValue,
    'approvalRule',
    'S',
  );
  const assessmentRule = resolveAliasedRuleField(
    'assessmentRule',
    ownProp(cfg, 'assessmentRule'),
    'assessment_rule',
    ownProp(cfg, 'assessment_rule'),
    tryParseAssessmentRuleValue,
    'assessmentRule',
    'at_selection',
  );
  const requireActiveSubjectOnS = resolveAliasedRuleField(
    'requireActiveSubjectOnS',
    ownProp(cfg, 'requireActiveSubjectOnS'),
    'require_active_subject_on_s',
    ownProp(cfg, 'require_active_subject_on_s'),
    tryParseStrictRuleBoolean,
    'requireActiveSubjectOnS',
    false,
  );

  return {
    approvalRule,
    approvalCode: APPROVAL_RULE[approvalRule],
    assessmentRule,
    assessmentCode: assessmentRule === 'at_execution' ? ASSESSMENT_RULE.AT_EXECUTION : ASSESSMENT_RULE.AT_SELECTION,
    requireActiveSubjectOnS,
  };
}

export function getRuleConfigEntry(cfg: RuleConfigInput = {}): RuleConfigSpecEntry {
  return RULE_CONFIGS[ruleConfigIndex(normalizeRuleConfig(cfg))]! as RuleConfigSpecEntry;
}

export function keccakRuleConfigHash(cfg: RuleConfigInput = {}): Hex {
  return getRuleConfigEntry(cfg).keccak256Hash;
}

export const COMMITMENT_RECIPIENT_HASH_DOMAIN = 'ava.commitment.recipient.v1' as const;
const COMMITMENT_RECIPIENT_HASH_HEAD = '0x0000000000000000000000000000000000000000000000000000000000000060';
const COMMITMENT_RECIPIENT_HASH_TAIL =
  '000000000000000000000000000000000000000000000000000000000000001b' +
  '6176612e636f6d6d69746d656e742e726563697069656e742e76310000000000';

export function deriveCommitmentRecipientHash(subjectId: Hex, account: Address): Hex {
  if (!isBytes32Hex(subjectId)) throw new Error('Invalid subjectId bytes32');
  if (!isAddressHex(account)) throw new Error('Invalid recipient account address');
  return keccak256(
    `${COMMITMENT_RECIPIENT_HASH_HEAD}${subjectId.slice(2).toLowerCase()}000000000000000000000000${account.slice(2).toLowerCase()}${COMMITMENT_RECIPIENT_HASH_TAIL}` as Hex,
  );
}

export function poseidonRuleConfigHash(cfg: RuleConfigInput = {}): bigint {
  return poseidonBigIntAt(ruleConfigIndex(normalizeRuleConfig(cfg)));
}

export function applyRuleUpdate(currentCfg: RuleConfigInput, update: RuleUpdateInput): NormalizedRuleConfig {
  const cur = normalizeRuleConfig(currentCfg);
  if (!isRecord(update)) {
    throw new Error(`Invalid rule update: ${String(update)}`);
  }
  const operation = ownProp(update, 'operation');
  const law = ownProp(update, 'law');
  if (operation !== undefined && law !== undefined && !Object.is(operation, law)) {
    throw new Error(
      `Conflicting rule update operation (${String(operation)}) and law (${String(law)})`,
    );
  }
  const op = operation !== undefined ? operation : law;
  if (op === 'explicit_full_set') {
    const approvalRule = ownProp(update, 'approvalRule');
    const assessmentRule = ownProp(update, 'assessmentRule');
    const requireActiveSubjectOnS = ownProp(update, 'requireActiveSubjectOnS');
    if (
      approvalRule === undefined ||
      assessmentRule === undefined ||
      requireActiveSubjectOnS === undefined
    ) {
      throw new Error('explicit_full_set requires explicit approvalRule, assessmentRule, and requireActiveSubjectOnS');
    }
    return normalizeRuleConfig({
      approvalRule: approvalRule as RuleConfigInput['approvalRule'],
      assessmentRule: assessmentRule as RuleConfigInput['assessmentRule'],
      requireActiveSubjectOnS: requireActiveSubjectOnS as RuleConfigInput['requireActiveSubjectOnS'],
    });
  }
  if (op === 'retain_flag_on_approval_switch') {
    const newApprovalRule = ownProp(update, 'newApprovalRule');
    const approvalRule = ownProp(update, 'approvalRule');
    if (newApprovalRule === undefined && approvalRule === undefined) {
      throw new Error('retain_flag_on_approval_switch requires explicit newApprovalRule or approvalRule');
    }
    const nextApproval = resolveAliasedRuleField(
      'newApprovalRule',
      newApprovalRule,
      'approvalRule',
      approvalRule,
      tryParseApprovalRuleValue,
      'approvalRule',
      cur.approvalRule,
    );
    return {
      approvalRule: nextApproval,
      approvalCode: APPROVAL_RULE[nextApproval],
      assessmentRule: cur.assessmentRule,
      assessmentCode: cur.assessmentCode,
      requireActiveSubjectOnS: cur.requireActiveSubjectOnS,
    };
  }
  throw new Error(`Unsupported rule update law: ${String(op)}`);
}

/**
 * Pure finite ordered-table evaluator implementing the priority order in `spec/portable-rule-v1.json`.
 * Fail-closed: any active required fact (including `effectUnknown`) omitted or malformed triggers
 * `INSUFFICIENT_INFO` (14) while preserving priority order `1..15`.
 * Browser-safe and independent of backend implementations.
 */
export function evaluatePortableRuleV1(
  ruleConfig: RuleConfigInput = {},
  rawFacts?: PortableRuleFactsInput,
): PortableRuleEvaluation {
  const cfgIdx = ruleConfigIndex(normalizeRuleConfig(ruleConfig));
  const entryCfg = RULE_CONFIGS[cfgIdx]! as RuleConfigSpecEntry;

  const notS = entryCfg.approvalRule !== 'S';
  const checkSubjectInactive = notS || entryCfg.requireActiveSubjectOnS;
  const checkAssessment = entryCfg.assessmentRule === 'at_execution';

  let insufficientByInput = !isRecord(rawFacts);
  const src: Record<string, unknown> = insufficientByInput ? {} : (rawFacts as Record<string, unknown>);
  let lastOk = false;
  const readOpt = (key: DecisionFactKey, fallback: boolean): boolean => {
    const v = ownProp(src, key);
    if (v === undefined) { lastOk = false; return fallback; }
    if (typeof v === 'boolean') { lastOk = true; return v; }
    lastOk = false;
    insufficientByInput = true;
    return fallback;
  };
  const readReq = (key: DecisionFactKey, fallback: boolean, required: boolean): boolean => {
    const val = readOpt(key, fallback);
    if (required && !lastOk) insufficientByInput = true;
    return val;
  };
  const optBig = (key: string): bigint | null | undefined => {
    const v = ownProp(src, key);
    return v === undefined ? undefined : parseSafeBigInt(v as number | bigint);
  };

  let premature = readOpt('premature', false);
  const premOk = lastOk;
  let expired = readOpt('expired', false);
  const expOk = lastOk;
  let formationValid = readOpt('formationValid', true);
  const formOk = lastOk;
  let insufficientInfo = readOpt('insufficientInfo', false);

  const sel = optBig('selectedAt');
  const due = optBig('dueTick');
  const nowVal = optBig('now');

  if ((sel !== undefined && (sel === null || sel <= 0n))
    || (due !== undefined && (due === null || due <= 0n))
    || (typeof sel === 'bigint' && typeof due === 'bigint' && sel > due)) {
    formationValid = false;
  }
  if (sel === null || due === null) insufficientByInput = true;
  if (nowVal === null) {
    insufficientInfo = true;
  } else if (typeof nowVal === 'bigint') {
    if (typeof sel === 'bigint') premature = premature || nowVal < sel;
    if (typeof due === 'bigint') expired = expired || nowVal > due;
  }

  if ((!premOk && !(typeof sel === 'bigint' && typeof nowVal === 'bigint'))
    || (!expOk && !(typeof due === 'bigint' && typeof nowVal === 'bigint'))
    || !formOk) {
    insufficientByInput = true;
  }

  const orderExists = readReq('orderExists', true, true);
  const consumed = readReq('consumed', false, true);
  const cancelled = readReq('cancelled', false, true);
  const stayBlocked = readReq('stayBlocked', false, true);
  const subjectMismatch = readReq('subjectMismatch', false, checkSubjectInactive);
  const subjectInactive = readReq('subjectInactive', false, checkSubjectInactive);
  const authCurrent = readOpt('authCurrent', true);
  const authOk = lastOk;
  if (notS && !authOk) insufficientByInput = true;
  const authUnbroken = readReq('authUnbroken', true, entryCfg.approvalRule === 'U' && (!authOk || authCurrent));
  const assessmentCurrent = readReq('assessmentCurrent', true, checkAssessment);
  const effectUnknown = readReq('effectUnknown', false, true);
  const emptyBatch = readOpt('emptyBatch', false);
  if (insufficientByInput) insufficientInfo = true;

  const allTriggeredCodes: RefusalCode[] = [];
  const push = (code: RefusalCode, cond: boolean) => { if (cond) allTriggeredCodes.push(code); };
  push(1, !orderExists);
  push(2, consumed);
  push(3, cancelled);
  push(4, premature);
  push(5, expired);
  push(6, stayBlocked);
  if (checkSubjectInactive) {
    push(7, subjectMismatch);
    push(8, subjectInactive);
  }
  if (notS) push(9, !authCurrent);
  if (entryCfg.approvalRule === 'U' && authOk && authCurrent) push(10, !authUnbroken);
  if (checkAssessment) push(11, !assessmentCurrent);
  push(12, !formationValid);
  push(13, effectUnknown);
  push(14, insufficientInfo);
  push(15, emptyBatch);

  const refusalCode = (allTriggeredCodes[0] ?? 0) as RefusalCode;
  const refusalName = REFUSAL_NAMES[refusalCode];
  return {
    permitted: refusalCode === 0,
    refusalCode,
    refusalName,
    reason: refusalName.toLowerCase(),
    allTriggeredCodes,
    liveStayBlocked: stayBlocked,
    effectUnknown,
    effectiveCurrentClass: entryCfg.effectiveCurrentClass,
    ruleConfigId: entryCfg.id,
    ruleConfigHashKeccak: entryCfg.keccak256Hash,
    ruleConfigHashPoseidon: poseidonBigIntAt(cfgIdx),
  };
}

/**
 * Evaluates both the point execution contract at `now` and the decoupled validity-window
 * contract `[validAfter, validBefore]` against finite positive bounds `[selectedAt, dueTick]`.
 */
export function evaluatePortableWindowV1(
  ruleConfig: RuleConfigInput,
  windowFacts: PortableWindowFactsInput,
): PortableWindowEvaluation {
  if (!isRecord(windowFacts)) {
    const verdict = evaluatePortableRuleV1(ruleConfig, windowFacts as unknown as PortableRuleFactsInput);
    return {
      boundsValid: false,
      windowOrderValid: false,
      liveNowInWindow: false,
      windowAdmissible: false,
      windowCode: verdict.refusalCode,
      windowRefusalName: verdict.refusalName,
      windowReason: verdict.reason,
      windowAllTriggeredCodes: verdict.allTriggeredCodes,
      pointVerdict: null,
    };
  }
  const rawWin = windowFacts as unknown as Record<string, unknown>;
  const rawSelectedAt = ownProp(rawWin, 'selectedAt');
  const rawDueTick = ownProp(rawWin, 'dueTick');
  const rawValidAfter = ownProp(rawWin, 'validAfter');
  const rawValidBefore = ownProp(rawWin, 'validBefore');
  const rawNow = ownProp(rawWin, 'now');
  const sel = parseSafeBigInt(rawSelectedAt as number | bigint);
  const due = parseSafeBigInt(rawDueTick as number | bigint);
  const va = parseSafeBigInt(rawValidAfter as number | bigint);
  const vb = parseSafeBigInt(rawValidBefore as number | bigint);
  const nowProvided = rawNow !== undefined;
  const nowVal = nowProvided ? parseSafeBigInt(rawNow as number | bigint) : null;

  const restFacts: Record<string, unknown> = Object.create(null);
  for (const key of Object.getOwnPropertyNames(rawWin)) {
    if (key !== 'selectedAt' && key !== 'dueTick' && key !== 'validAfter' && key !== 'validBefore' && key !== 'now') {
      restFacts[key] = rawWin[key];
    }
  }

  const boundsValid = sel !== null && due !== null && sel > 0n && due > 0n && sel <= due;
  const windowOrderValid = va !== null && vb !== null && va > 0n && vb > 0n && va <= vb;
  const liveNowInWindow = !nowProvided ? true : windowOrderValid && nowVal !== null && nowVal >= va! && nowVal <= vb!;

  const rawPremature = ownProp(rawWin, 'premature');
  const rawExpired = ownProp(rawWin, 'expired');
  const rawFormationValid = ownProp(rawWin, 'formationValid');
  const rawInsuff = ownProp(rawWin, 'insufficientInfo');
  const badWindowBool =
    (rawPremature !== undefined && typeof rawPremature !== 'boolean') ||
    (rawExpired !== undefined && typeof rawExpired !== 'boolean') ||
    (rawFormationValid !== undefined && typeof rawFormationValid !== 'boolean') ||
    (rawInsuff !== undefined && typeof rawInsuff !== 'boolean');

  const windowFormationValid =
    !boundsValid || !windowOrderValid
      ? false
      : typeof rawFormationValid === 'boolean'
        ? rawFormationValid
        : undefined;
  const missingFormationOnInvalidWindow = (!boundsValid || !windowOrderValid) && rawFormationValid === undefined;

  const liveWindowPremature = windowOrderValid && nowProvided && nowVal !== null && va !== null && nowVal < va;
  const liveWindowExpired = windowOrderValid && nowProvided && nowVal !== null && vb !== null && nowVal > vb;
  const liveWindowBadNow = nowProvided && nowVal === null;
  const liveWindowBadBounds = sel === null || due === null || va === null || vb === null;

  const windowVerdict = evaluatePortableRuleV1(ruleConfig, {
    ...restFacts,
    premature: (rawPremature === true) || (va !== null && sel !== null && va < sel) || liveWindowPremature,
    expired: (rawExpired === true) || (vb !== null && due !== null && vb > due) || liveWindowExpired,
    ...(windowFormationValid !== undefined ? { formationValid: windowFormationValid } : {}),
    insufficientInfo: (rawInsuff === true) || badWindowBool || liveWindowBadNow || liveWindowBadBounds || missingFormationOnInvalidWindow,
  });

  const pointVerdict = nowProvided
    ? evaluatePortableRuleV1(ruleConfig, {
        ...restFacts,
        selectedAt: (sel ?? (rawSelectedAt === undefined ? null : rawSelectedAt)) as number | bigint,
        dueTick: (due ?? (rawDueTick === undefined ? null : rawDueTick)) as number | bigint,
        now: rawNow as number | bigint,
      })
    : null;

  const windowAdmissible = windowVerdict.permitted && liveNowInWindow;

  return {
    boundsValid,
    windowOrderValid,
    liveNowInWindow,
    windowAdmissible,
    windowCode: windowVerdict.refusalCode,
    windowRefusalName: windowVerdict.refusalName,
    windowReason: windowVerdict.reason,
    windowAllTriggeredCodes: windowVerdict.allTriggeredCodes,
    pointVerdict,
  };
}

/**
 * Validates formation ingress invariants (`selectedAt > 0 && dueTick > 0 && selectedAt <= dueTick`,
 * plus optional execution mode validation) for order creation, recovery, and import paths.
 */
export function validateFormationIngress(input: FormationIngressInput = {}): FormationIngressResult {
  if (!isRecord(input)) {
    return {
      valid: false,
      refusalCode: REFUSAL_CODE.INVALID_FORMATION,
      refusalName: 'INVALID_FORMATION',
      reason: 'missing_temporal_bounds',
    };
  }
  const selectedAt = ownProp(input, 'selectedAt') as FormationIngressInput['selectedAt'];
  const dueTick = ownProp(input, 'dueTick') as FormationIngressInput['dueTick'];
  const mode = ownProp(input, 'mode') as FormationIngressInput['mode'];
  if (selectedAt === null || selectedAt === undefined || dueTick === null || dueTick === undefined) {
    return {
      valid: false,
      refusalCode: REFUSAL_CODE.INVALID_FORMATION,
      refusalName: 'INVALID_FORMATION',
      reason: 'missing_temporal_bounds',
    };
  }
  const sel = parseStrictIntegerBigInt(selectedAt);
  const due = parseStrictIntegerBigInt(dueTick);
  if (sel === null || due === null) {
    return {
      valid: false,
      refusalCode: REFUSAL_CODE.INVALID_FORMATION,
      refusalName: 'INVALID_FORMATION',
      reason: 'non_integer_temporal_bounds',
    };
  }
  if (sel <= 0n || due <= 0n || sel > due) {
    return {
      valid: false,
      refusalCode: REFUSAL_CODE.INVALID_FORMATION,
      refusalName: 'INVALID_FORMATION',
      reason: sel <= 0n ? 'non_positive_selected_at' : due <= 0n ? 'non_positive_due_tick' : 'selected_after_due',
    };
  }
  if (mode !== undefined && mode !== null) {
    const okMode = mode === 'standard' || mode === 'instrumented' || mode === 1 || mode === 2 || mode === 1n || mode === 2n;
    if (!okMode) {
      return {
        valid: false,
        refusalCode: REFUSAL_CODE.INVALID_FORMATION,
        refusalName: 'INVALID_FORMATION',
        reason: 'invalid_mode',
      };
    }
  }
  return {
    valid: true,
    refusalCode: REFUSAL_CODE.PERMITTED,
    refusalName: 'PERMITTED',
    reason: 'ok',
  };
}

/**
 * Pure notice lifecycle state evaluator separating the 5 notice lifecycle questions:
 *   1. Read/uncertainty and voided state (`insufficientInfo`, `effectUnknown`, `voided`)
 *   2. Recipient delivery obligation (`deliveryOwed`, `canDefer`, `dueNow`, `deliveryOverdue`)
 *   3. Authoritative ledger closure obligation (`closureOwed` / `owed` / `noticeOutstanding`)
 *   4. Delivery timeliness vs authoritative closure (`deliveryTimeliness`, `onTime`, `authoritativeClosureOnTime`)
 *   5. Preserved timestamps and correction chain (`triggeredAt`, `dueAt`, `actualDeliveredAt`, `closedAt`, `latestCorrectionId`) and `nextAction`
 *
 * Confirmed `voided` notices return `state: 'voided'`, `status: 'voided'`, `nextAction: 'none'` with zero
 * delivery/deferral/closure work while preserving `triggeredAt`, `dueAt`, and `latestCorrectionId`.
 * Evaluates raw temporal validity independently of fail-closed output masking: enforces `triggeredAt > 0`,
 * `dueAt >= triggeredAt`, `actualDeliveredAt === 0 || actualDeliveredAt >= triggeredAt`
 * (with `actualDeliveredAt === 0` and `closedAt === null | 0` as legal missing-timestamp sentinels),
 * and when a positive `closedAt` is present, `closedAt >= triggeredAt &&
 * (actualDeliveredAt === 0 || actualDeliveredAt <= closedAt)`.
 * Non-object records, missing `exists`, missing `voided` on an existing record (`exists: true`),
 * unrecognized `derivationStatus` values, negative/invalid `atTick` or `latestCorrectionId`,
 * non-integer timestamps (or negative timestamps on existing records), conflicting delivery/void/closure flags,
 * or causal-order violations on closed/voided records fail closed (`insufficientInfo: true`,
 * `voided: false`, `state: 'unknown'`, `status: 'insufficient_info'`, `nextAction: 'retry_read'`).
 * Verified absence requires explicit `exists: false` (distinct from `{}`), zeroing disclosed timestamps when
 * `insufficientInfo === false`. On open records (`exists && !deliveryRecorded && !voided`), causal-order
 * violations (such as `dueAt < triggeredAt`) set `validBounds: false` and disable deferral
 * (`nextAction: 'deliver_now'`, or `'reconcile_closure'` once delivery is confirmed).
 * When `insufficientInfo === true`, disclosed outputs fail closed while keeping input `triggeredAt`/`dueAt`
 * only as last-known non-authoritative hints and preserving `effectUnknown`.
 *
 * `atTick` is the non-negative query/evaluation point used for pending delivery
 * `canDefer`/`dueNow`/`deliveryOverdue` evaluation (allowing historical replay of authoritative records).
 * Validating future unrecorded delivery claims (`actualDeliveredAt > atTick`) is a host responsibility.
 */
export function evaluateNoticeLifecycle(
  record: NoticeLifecycleRecord,
  atTick: number | bigint = 0,
): NoticeLifecycleEvaluation {
  if (!isRecord(record)) {
    return {
      exists: false,
      voided: false,
      insufficientInfo: true,
      effectUnknown: false,
      deliveryOwed: false,
      closureOwed: false,
      owed: false,
      closed: false,
      noticeTriggered: false,
      noticeOutstanding: false,
      deliveryConfirmed: false,
      deliveryRecorded: false,
      canDefer: false,
      dueNow: false,
      deliveryOverdue: false,
      overdue: false,
      deliveryTimeliness: 'unknown',
      onTime: false,
      authoritativeClosureOnTime: false,
      validBounds: false,
      state: 'unknown',
      status: 'insufficient_info',
      nextAction: 'retry_read',
      triggeredAt: 0n,
      dueAt: 0n,
      actualDeliveredAt: 0n,
      deliveredAt: 0n,
      closedAt: null,
      latestCorrectionId: 0n,
    };
  }

  const rawExists = ownProp(record, 'exists');
  const rawTriggeredAt = ownProp(record, 'triggeredAt');
  const rawDueAt = ownProp(record, 'dueAt');
  const rawDeliveryRecorded = ownProp(record, 'deliveryRecorded');
  const rawClosed = ownProp(record, 'closed');
  const rawVoided = ownProp(record, 'voided');
  const rawDeliveryConfirmed = ownProp(record, 'deliveryConfirmed');
  const rawReadFailed = ownProp(record, 'readFailed');
  const rawDerivationUnverified = ownProp(record, 'derivationUnverified');
  const rawDerivationStatus = ownProp(record, 'derivationStatus');
  const rawEffectUnknown = ownProp(record, 'effectUnknown');
  const rawActualDeliveredAt = ownProp(record, 'actualDeliveredAt');
  const rawDeliveredAt = ownProp(record, 'deliveredAt');
  const rawClosedAt = ownProp(record, 'closedAt');
  const rawLatestCorrectionId = ownProp(record, 'latestCorrectionId');

  let invalidBooleanFlag = false;
  const readBool = (raw: unknown): boolean => {
    if (raw === undefined) return false;
    if (typeof raw === 'boolean') return raw;
    invalidBooleanFlag = true;
    return false;
  };

  const missingExistsObservation = rawExists === undefined;
  const exists = readBool(rawExists);
  const trigParsed = rawTriggeredAt === undefined ? 0n : parseSafeBigInt(rawTriggeredAt as number | bigint);
  const dueParsed = rawDueAt === undefined ? 0n : parseSafeBigInt(rawDueAt as number | bigint);
  const trig = trigParsed ?? 0n;
  const due = dueParsed ?? 0n;
  const deliveryRecordedVal = readBool(rawDeliveryRecorded);
  const closedVal = readBool(rawClosed);
  const missingVoidObservation = exists && rawVoided === undefined;
  const missingClosureObservation = exists && rawClosed === undefined && rawDeliveryRecorded === undefined;
  const missingDueObservation = exists && rawDueAt === undefined;
  const voidedVal = readBool(rawVoided);
  const deliveryConfirmedVal = readBool(rawDeliveryConfirmed);
  const closureAliasConflict =
    rawDeliveryRecorded !== undefined &&
    rawClosed !== undefined &&
    deliveryRecordedVal !== closedVal;
  const rawRecorded = rawDeliveryRecorded !== undefined ? deliveryRecordedVal : closedVal;
  const rawConfirmed = rawRecorded || deliveryConfirmedVal;
  const readFailed = readBool(rawReadFailed);
  const derivationUnverified = readBool(rawDerivationUnverified);
  const effectUnknown = readBool(rawEffectUnknown);
  const latestCorrParsed =
    rawLatestCorrectionId !== undefined
      ? parseSafeBigInt(rawLatestCorrectionId as number | bigint)
      : undefined;
  const hasInvalidLatestCorr =
    latestCorrParsed === null || (typeof latestCorrParsed === 'bigint' && latestCorrParsed < 0n);
  const unrecognizedDerivationStatus =
    rawDerivationStatus !== undefined &&
    rawDerivationStatus !== DERIVATION_STATUS.NOT_TRIGGERED &&
    rawDerivationStatus !== DERIVATION_STATUS.TRIGGERED &&
    rawDerivationStatus !== DERIVATION_STATUS.UNKNOWN &&
    rawDerivationStatus !== 'not_triggered' &&
    rawDerivationStatus !== 'triggered' &&
    rawDerivationStatus !== 'unknown';
  const unverifiedTrigger =
    derivationUnverified ||
    rawDerivationStatus === DERIVATION_STATUS.UNKNOWN ||
    rawDerivationStatus === 'unknown' ||
    (exists && !rawRecorded && trig <= 0n);
  const epistemicConflict =
    (!exists && (
      rawRecorded ||
      rawConfirmed ||
      voidedVal ||
      (typeof latestCorrParsed === 'bigint' && latestCorrParsed > 0n) ||
      rawDerivationStatus === DERIVATION_STATUS.TRIGGERED ||
      rawDerivationStatus === 'triggered'
    )) ||
    (voidedVal && (rawRecorded || rawConfirmed)) ||
    closureAliasConflict;
  const baseInsufficientInfo =
    readFailed ||
    missingExistsObservation ||
    missingVoidObservation ||
    missingClosureObservation ||
    missingDueObservation ||
    unverifiedTrigger ||
    epistemicConflict ||
    unrecognizedDerivationStatus ||
    invalidBooleanFlag ||
    hasInvalidLatestCorr;
  const rawActualDelivParsed =
    rawActualDeliveredAt !== undefined && rawActualDeliveredAt !== null
      ? parseSafeBigInt(rawActualDeliveredAt as number | bigint)
      : undefined;
  const rawDeliveredAtAliasParsed =
    rawDeliveredAt !== undefined && rawDeliveredAt !== null
      ? parseSafeBigInt(rawDeliveredAt as number | bigint)
      : undefined;
  const rawClosedParsed =
    rawClosedAt !== undefined && rawClosedAt !== null ? parseSafeBigInt(rawClosedAt as number | bigint) : undefined;
  const nowParsed = parseSafeBigInt(atTick);

  const hasInvalidTimestampInput =
    trigParsed === null ||
    dueParsed === null ||
    rawActualDelivParsed === null ||
    rawDeliveredAtAliasParsed === null ||
    rawClosedParsed === null;
  const hasInvalidAtTick = nowParsed === null || nowParsed < 0n;

  const rawActualDelivInput = typeof rawActualDelivParsed === 'bigint' ? rawActualDelivParsed : null;
  const rawDeliveredAtAliasInput = typeof rawDeliveredAtAliasParsed === 'bigint' ? rawDeliveredAtAliasParsed : null;
  const rawClosedInput = typeof rawClosedParsed === 'bigint' ? rawClosedParsed : null;

  const hasNegativeActualDeliv =
    (rawActualDelivInput !== null && rawActualDelivInput < 0n) ||
    (rawDeliveredAtAliasInput !== null && rawDeliveredAtAliasInput < 0n);
  const conflictingDeliveryTimestamp =
    exists &&
    rawActualDelivInput !== null &&
    rawDeliveredAtAliasInput !== null &&
    rawActualDelivInput !== rawDeliveredAtAliasInput;
  const rawActualDeliv = rawActualDelivInput ?? rawDeliveredAtAliasInput ?? 0n;
  const hasNegativeClosedAt = rawClosedInput !== null && rawClosedInput < 0n;
  const hasNegativeTimestamp = exists && (trig < 0n || due < 0n || hasNegativeActualDeliv || hasNegativeClosedAt);
  const hasCorruptedTimestampInput = hasInvalidTimestampInput || hasNegativeTimestamp || conflictingDeliveryTimestamp;

  // 1. Raw temporal validity (computed over raw non-sentinel timestamps, independent of fail-closed output masking)
  const rawPosActualDeliv =
    !hasNegativeActualDeliv && !conflictingDeliveryTimestamp && rawActualDeliv > 0n ? rawActualDeliv : 0n;
  const rawPosClosedTs = rawClosedInput !== null && rawClosedInput > 0n ? rawClosedInput : null;
  const now = nowParsed ?? 0n;

  const closedBoundsValid =
    !hasNegativeClosedAt &&
    (rawPosClosedTs === null ||
      (rawPosClosedTs >= trig && (rawPosActualDeliv === 0n || rawPosActualDeliv <= rawPosClosedTs)));
  const validBounds =
    !missingExistsObservation &&
    !missingDueObservation &&
    !hasInvalidTimestampInput &&
    !unrecognizedDerivationStatus &&
    !invalidBooleanFlag &&
    !hasInvalidLatestCorr &&
    !hasInvalidAtTick &&
    (!exists ||
      (!hasNegativeActualDeliv &&
        !conflictingDeliveryTimestamp &&
        trig > 0n &&
        due >= trig &&
        (rawPosActualDeliv === 0n || rawPosActualDeliv >= trig) &&
        closedBoundsValid));

  // 2. Read sufficiency and record consistency
  const invalidClosedOrVoidedRecord =
    exists &&
    ((rawRecorded || voidedVal) && !validBounds ||
      (voidedVal && (rawPosActualDeliv > 0n || rawPosClosedTs !== null)) ||
      (!rawRecorded && (rawPosClosedTs !== null || (!rawConfirmed && rawPosActualDeliv > 0n))));
  const insufficientInfo =
    baseInsufficientInfo || hasCorruptedTimestampInput || hasInvalidAtTick || invalidClosedOrVoidedRecord;

  // 3. Disclosed output masking (strictly fail-closed whenever insufficientInfo is true, and zeroed on absent records)
  const voided = insufficientInfo ? false : voidedVal;
  const actualDeliv = !exists || voided || insufficientInfo ? 0n : rawPosActualDeliv;
  const recorded = insufficientInfo ? false : rawRecorded;
  const confirmed = insufficientInfo ? false : rawConfirmed;
  const closedTs = insufficientInfo || !rawRecorded ? null : rawPosClosedTs;
  const disclosedTrig = !exists && !insufficientInfo ? 0n : trig;
  const disclosedDue = !exists && !insufficientInfo ? 0n : due;
  const latestCorrectionId =
    !exists || insufficientInfo || typeof latestCorrParsed !== 'bigint' ? 0n : latestCorrParsed;

  const deliveryOwed = exists && !voided && !recorded && !confirmed && !effectUnknown && !insufficientInfo;
  const closureOwed = exists && !voided && !recorded && !insufficientInfo;
  const owed = closureOwed;
  const canDefer = deliveryOwed && validBounds && now < due;
  const dueNow = deliveryOwed && validBounds && now === due;
  const deliveryOverdue = deliveryOwed && validBounds && now > due;
  const overdue = deliveryOverdue;

  const deliveryTimeliness: NoticeDeliveryTimeliness =
    !exists || voided || insufficientInfo || effectUnknown || !validBounds
      ? 'unknown'
      : (confirmed || recorded) && actualDeliv > 0n
        ? actualDeliv <= due
          ? 'on_time'
          : 'late'
        : 'unknown';
  const onTime = deliveryTimeliness === 'on_time';
  const authoritativeClosureOnTime = recorded && onTime;

  const state: 'absent' | 'owed' | 'closed' | 'voided' | 'unknown' =
    insufficientInfo || ((!exists || voided) && effectUnknown && !recorded)
      ? 'unknown'
      : !exists
        ? 'absent'
        : voided
          ? 'voided'
          : recorded
            ? 'closed'
            : 'owed';
  let status: NoticeLifecycleStatus;
  if (insufficientInfo) {
    status = 'insufficient_info';
  } else if (effectUnknown && !recorded) {
    status = 'delivery_outcome_unknown';
  } else if (!exists) {
    status = 'absent';
  } else if (voided) {
    status = 'voided';
  } else if (recorded) {
    status = 'closed';
  } else if (confirmed) {
    status = 'delivery_confirmed_unrecorded';
  } else {
    status = 'pending';
  }

  let nextAction: NoticeLifecycleNextAction;
  if (insufficientInfo) {
    nextAction = 'retry_read';
  } else if (effectUnknown && !recorded) {
    nextAction = 'investigate_unknown_outcome';
  } else if (!exists || voided || recorded) {
    nextAction = 'none';
  } else if (confirmed) {
    nextAction = 'reconcile_closure';
  } else if (!validBounds) {
    nextAction = 'deliver_now';
  } else if (canDefer) {
    nextAction = 'deliver_or_defer';
  } else if (dueNow) {
    nextAction = 'deliver_now';
  } else {
    nextAction = 'deliver_late';
  }

  return {
    exists,
    voided,
    insufficientInfo,
    effectUnknown,
    deliveryOwed,
    closureOwed,
    owed,
    closed: recorded,
    noticeTriggered: exists,
    noticeOutstanding: owed,
    deliveryConfirmed: confirmed,
    deliveryRecorded: recorded,
    canDefer,
    dueNow,
    deliveryOverdue,
    overdue,
    deliveryTimeliness,
    onTime,
    authoritativeClosureOnTime,
    validBounds,
    state,
    status,
    nextAction,
    triggeredAt: disclosedTrig,
    dueAt: disclosedDue,
    actualDeliveredAt: actualDeliv,
    deliveredAt: actualDeliv,
    closedAt: closedTs,
    latestCorrectionId,
  };
}

export const STRICT_JOINT_OUTCOME_REQUIRED_FIELDS = /* @__PURE__ */ deepFreeze([
  'permitted',
  'refusalCode',
  'consumed',
  'noticeStatus',
  'artifactNoticeBinding',
  'remainingLawfulActions',
  'protectedRoutes',
] as const);

const JOINT_OUTCOME_DEFAULT_FIELDS = [
  'permitted',
  'refusalCode',
  'consumed',
  'noticeDue',
  'noticeMask',
  'noticeState',
  'noticeStatus',
  'artifactNoticeBinding',
  'remainingLawfulActions',
  'protectedRoutes',
] as const;

/**
 * Full joint-outcome comparator across execution backends.
 * In `strict: true` mode, every field in `requiredFields` must be explicitly defined on BOTH
 * `expected` and `actual`, and `protectedRoutes.challengeAvailable` must be a boolean on both sides.
 */
export function compareJointOutcome(
  expected: unknown,
  actual: unknown,
  options: CompareJointOutcomeOptions = {},
): JointOutcomeComparison {
  if (!isRecord(options)) {
    return {
      equal: false,
      diffs: [{ field: '<options>', reason: 'invalid_options', expected: options ?? null, actual: null }],
    };
  }
  const rawStrict = ownProp(options, 'strict');
  if (rawStrict !== undefined && typeof rawStrict !== 'boolean') {
    return {
      equal: false,
      diffs: [{ field: '<options>', reason: 'invalid_options', expected: rawStrict, actual: null }],
    };
  }
  const strict = rawStrict ?? false;
  const rawRequiredFields = ownProp(options, 'requiredFields');
  let requiredFields: readonly string[] = STRICT_JOINT_OUTCOME_REQUIRED_FIELDS;
  if (rawRequiredFields !== undefined) {
    if (!Array.isArray(rawRequiredFields)) {
      return {
        equal: false,
        diffs: [{ field: '<options>', reason: 'invalid_options', expected: rawRequiredFields, actual: null }],
      };
    }
    for (let i = 0; i < rawRequiredFields.length; i += 1) {
      if (!Object.hasOwn(rawRequiredFields, i) || typeof rawRequiredFields[i] !== 'string' || rawRequiredFields[i].length === 0) {
        return {
          equal: false,
          diffs: [{ field: '<options>', reason: 'invalid_options', expected: rawRequiredFields, actual: null }],
        };
      }
    }
    requiredFields = rawRequiredFields;
  }

  if (!isRecord(expected) || !isRecord(actual)) {
    return {
      equal: false,
      diffs: [{ field: '<root>', reason: 'invalid_outcome_object', expected: expected ?? null, actual: actual ?? null }],
    };
  }

  const diffs: JointOutcomeDiff[] = [];
  const symbolIds = new Map<symbol, number>();
  const reqSet = new Set<string>(strict ? requiredFields : []);
  const fieldOrder = strict
    ? [...new Set<string>([...requiredFields, ...JOINT_OUTCOME_DEFAULT_FIELDS])]
    : [...JOINT_OUTCOME_DEFAULT_FIELDS];

  for (const field of fieldOrder) {
    const eVal = ownProp(expected, field);
    const aVal = ownProp(actual, field);
    const eUndef = eVal === undefined;
    const aUndef = aVal === undefined;

    if (reqSet.has(field)) {
      if (eUndef || aUndef) {
        diffs.push({
          field,
          reason: 'missing_required_field',
          expected: eUndef ? undefined : eVal,
          actual: aUndef ? undefined : aVal,
        });
        continue;
      }
      if (field === 'protectedRoutes') {
        const eChallenge = isRecord(eVal) ? ownProp(eVal, 'challengeAvailable') : undefined;
        const aChallenge = isRecord(aVal) ? ownProp(aVal, 'challengeAvailable') : undefined;
        if (typeof eChallenge !== 'boolean' || typeof aChallenge !== 'boolean') {
          diffs.push({
            field: 'protectedRoutes.challengeAvailable',
            reason: 'missing_required_field',
            expected: eChallenge,
            actual: aChallenge,
          });
          continue;
        }
      }
    } else if (eUndef && aUndef) {
      continue;
    } else if (eUndef !== aUndef) {
      diffs.push({
        field,
        expected: eVal,
        actual: aVal,
      });
      continue;
    }

    const eStr = canonicalString(eVal, undefined, symbolIds);
    const aStr = canonicalString(aVal, undefined, symbolIds);
    if (eStr !== aStr) {
      diffs.push({
        field,
        expected: eVal,
        actual: aVal,
      });
    }
  }

  return {
    equal: diffs.length === 0,
    diffs,
  };
}

function isValidRequiredWrites(value: unknown): value is readonly string[] {
  if (!Array.isArray(value)) return false;
  for (let i = 0; i < value.length; i += 1) {
    if (!Object.hasOwn(value, i)) return false;
    const entry = value[i];
    if (typeof entry !== 'string' || entry.trim().length === 0) return false;
  }
  return true;
}

function isValidOptionalNonEmptyString(value: unknown): value is string | null | undefined {
  if (value === undefined || value === null) return true;
  return typeof value === 'string' && value.trim().length > 0;
}

function incompleteProjectionResult(): PartialInfoProjectionResult {
  return {
    commonPermitted: false,
    safeToProceed: false,
    requiresSplitOrRecompute: true,
    distinctWriteSignatures: [],
    conflictingWriteWorlds: false,
    reason: 'incomplete_world_specification',
  };
}

/**
 * Partial-information projection guard.
 * Verifies that all compatible worlds agree on BOTH permission (`permitted === true`) AND
 * the supplied required write/notice projection (`requiredWrites`, `noticeDue`,
 * `noticeRef`, `ruleConfigHash`).
 *
 * Scope boundary: when `noticeRef` is omitted (`undefined` or `null`) on every world,
 * callers must ensure notice obligation identity, recipient, and deadline are already
 * fixed by the enclosing context. Whenever compatible worlds can diverge on notice
 * target, recipient, or deadline, pass a canonical `noticeRef` per world so divergent
 * notice obligations fail closed.
 *
 * Fails closed (`incomplete_world_specification`) on non-object worlds or options, sparse arrays,
 * malformed field types (non-string or blank `requiredWrites` entries, non-boolean
 * `noticeDue`, or non-string/blank `noticeRef` or `ruleConfigHash`), or omitted
 * `requiredWrites` when `strict: true`.
 */
export function checkPartialInfoProjection(
  worlds: readonly unknown[],
  options: PartialInfoProjectionOptions = {},
): PartialInfoProjectionResult {
  if (!isRecord(options)) return incompleteProjectionResult();
  const rawStrict = ownProp(options, 'strict');
  if (rawStrict !== undefined && typeof rawStrict !== 'boolean') return incompleteProjectionResult();
  const strict = rawStrict ?? false;

  if (!Array.isArray(worlds) || worlds.length === 0) {
    return {
      commonPermitted: false,
      safeToProceed: false,
      requiresSplitOrRecompute: true,
      distinctWriteSignatures: [],
      conflictingWriteWorlds: false,
      reason: 'empty_compatible_world_set',
    };
  }

  let anyPermitted = false;
  let anyRefused = false;
  const writeSigs = new Set<string>();
  for (let i = 0; i < worlds.length; i += 1) {
    if (!Object.hasOwn(worlds, i)) return incompleteProjectionResult();
    const w = worlds[i];
    if (!isRecord(w)) return incompleteProjectionResult();
    const permitted = ownProp(w, 'permitted');
    if (typeof permitted !== 'boolean') return incompleteProjectionResult();
    const requiredWrites = ownProp(w, 'requiredWrites');
    if (requiredWrites === undefined) {
      if (strict) return incompleteProjectionResult();
    } else if (!isValidRequiredWrites(requiredWrites)) {
      return incompleteProjectionResult();
    }
    const noticeDue = ownProp(w, 'noticeDue');
    if (noticeDue !== undefined && typeof noticeDue !== 'boolean') {
      return incompleteProjectionResult();
    }
    const noticeRef = ownProp(w, 'noticeRef');
    const ruleConfigHash = ownProp(w, 'ruleConfigHash');
    if (!isValidOptionalNonEmptyString(noticeRef) || !isValidOptionalNonEmptyString(ruleConfigHash)) {
      return incompleteProjectionResult();
    }
    if (permitted) anyPermitted = true;
    else anyRefused = true;
    const sortedWrites = requiredWrites !== undefined ? [...requiredWrites].sort() : [];
    // Matches canonicalString({ noticeDue, noticeRef, requiredWrites, ruleConfigHash }) byte-for-byte.
    writeSigs.add(
      `{"noticeDue":${noticeDue ?? false},"noticeRef":${JSON.stringify(noticeRef ?? null)},"requiredWrites":${JSON.stringify(sortedWrites)},"ruleConfigHash":${JSON.stringify(ruleConfigHash ?? null)}}`,
    );
  }
  const allPermitted = !anyRefused;

  const distinctWriteSignatures = [...writeSigs];
  const conflictingWriteWorlds = distinctWriteSignatures.length > 1;

  if (!allPermitted) {
    return {
      commonPermitted: false,
      safeToProceed: false,
      requiresSplitOrRecompute: anyPermitted && anyRefused,
      mixedPermittedAndRefused: anyPermitted && anyRefused,
      distinctWriteSignatures,
      conflictingWriteWorlds,
      reason:
        anyPermitted && anyRefused
          ? 'mixed_permitted_and_refused_worlds_split_mandate_required'
          : 'all_compatible_worlds_refused',
    };
  }

  if (conflictingWriteWorlds) {
    return {
      commonPermitted: true,
      safeToProceed: false,
      requiresSplitOrRecompute: true,
      mixedPermittedAndRefused: false,
      distinctWriteSignatures,
      conflictingWriteWorlds: true,
      reason: 'compatible_permitted_worlds_disagree_on_compulsory_writes',
    };
  }

  return {
    commonPermitted: true,
    safeToProceed: true,
    requiresSplitOrRecompute: false,
    mixedPermittedAndRefused: false,
    distinctWriteSignatures,
    conflictingWriteWorlds: false,
    reason: 'unanimous_permitted_and_identical_compulsory_writes',
  };
}
