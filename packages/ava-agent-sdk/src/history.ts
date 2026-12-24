import { isAddress, keccak256, type Hex } from 'viem';
import {
  BYTES32_HEX,
  NON_NEGATIVE_INT_RE,
  VALID_ABSTENTION_REASONS,
  VALID_PROVIDER_ABSTENTION_REASONS,
  assertValidMemberTraces,
  assertValidOptionalMeta,
  assertValidTierTraces,
  assertValidUsage,
  computeTopMargin,
  defineOwn,
  hasOnlyKeys,
  invalidAdvice,
  isNonEmptyString,
  isNonZeroBytes32,
  isPlainObject,
  isSafeIntInRange,
  isValidConfidence,
  keySet,
  normalizeCommittedDecisionInput,
  validateChoiceProbabilities,
  validateProbabilityMap,
  validateSystemInstructions,
} from './decisions-common.js';
import type {
  AbstentionReason,
  AdviceHandoff,
  AdviceReceipt,
  AdviceReceiptVersion,
  ChoiceQuestion,
  DecisionAdvice,
  DecisionInput,
  DecisionInputTextPart,
  DecisionSnapshot,
  DecisionUsage,
  ProviderAbstentionReason,
} from './types.js';

const ADVICE_TOP_KEYS = /*#__PURE__*/ keySet('status snapshot receipt reasonHash usage');
const CHOICE_KEYS = /*#__PURE__*/ keySet('value description');
const SNAPSHOT_KEYS = /*#__PURE__*/ keySet(
  'chainId registry requestId appId workflowKey packageId actor blockNumber blockHash supportRevision lastDecisionId options contextHash',
);
const ACTOR_KEYS = /*#__PURE__*/ keySet('account roleKey authorityId');
const OPTION_KEYS = /*#__PURE__*/ keySet('key kind actionKey parametersHash notBefore conditionsHash');
const RECEIPT_KEYS = /*#__PURE__*/ keySet(
  'version provider model configurationId snapshotHash contextHash blockHash blockNumber salt inputCommitment minimumConfidence minimumMargin status choice confidence probabilities responseId servedModel abstentionReason tiers members parentReceiptHash',
);
const UTF8 = /*#__PURE__*/ new TextEncoder();
const bigintReplacer = (_: string, item: unknown) => {
  if (typeof item === 'bigint') return item.toString();
  if (typeof item === 'number' && !Number.isFinite(item)) {
    invalidAdvice('Non-finite number is not allowed in advice JSON');
  }
  return item;
};

function isOmittedJsonValue(value: unknown): boolean {
  return value === undefined || typeof value === 'function' || typeof value === 'symbol';
}

function unwrapToJson(value: unknown, key: string): unknown {
  let current = value;
  if (current !== null && typeof current === 'object' && typeof (current as { toJSON?: unknown }).toJSON === 'function') {
    current = (current as { toJSON: (k: string) => unknown }).toJSON(key);
  }
  if (current instanceof Number || current instanceof String || current instanceof Boolean) {
    return current.valueOf();
  }
  return current;
}

function canonicalizeUnwrapped(value: unknown, seen: Set<object>): unknown {
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) invalidAdvice('Non-finite number is not allowed in canonical JSON');
    return value === 0 ? 0 : value;
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) invalidAdvice('Circular reference is not allowed in canonical JSON');
    seen.add(value);
    const len = value.length;
    const out = new Array<unknown>(len);
    for (let i = 0; i < len; i++) {
      const unwrapped = unwrapToJson(value[i], String(i));
      out[i] = isOmittedJsonValue(unwrapped) ? null : canonicalizeUnwrapped(unwrapped, seen);
    }
    seen.delete(value);
    return out;
  }
  if (value !== null && typeof value === 'object') {
    if (seen.has(value)) invalidAdvice('Circular reference is not allowed in canonical JSON');
    seen.add(value);
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const entry = unwrapToJson((value as Record<string, unknown>)[key], key);
      if (!isOmittedJsonValue(entry)) {
        const normalized = canonicalizeUnwrapped(entry, seen);
        if (key === '__proto__') defineOwn(out, key, normalized);
        else out[key] = normalized;
      }
    }
    seen.delete(value);
    return out;
  }
  return value;
}

function stringifyUnwrapped(value: unknown, seen: Set<object>): string {
  if (typeof value === 'bigint') return `"${value}"`;
  if (typeof value === 'number' && !Number.isFinite(value)) {
    invalidAdvice('Non-finite number is not allowed in canonical JSON');
  }
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (seen.has(value)) invalidAdvice('Circular reference is not allowed in canonical JSON');
  seen.add(value);
  if (Array.isArray(value)) {
    const len = value.length;
    if (len === 0) {
      seen.delete(value);
      return '[]';
    }
    let out = '[';
    for (let i = 0; i < len; i++) {
      if (i > 0) out += ',';
      const item = unwrapToJson(value[i], String(i));
      out += isOmittedJsonValue(item) ? 'null' : stringifyUnwrapped(item, seen);
    }
    seen.delete(value);
    return `${out}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj);
  const len = keys.length;
  if (len === 0) {
    seen.delete(value);
    return '{}';
  }
  if (len > 1) keys.sort();
  let out = '{';
  let first = true;
  for (let i = 0; i < len; i++) {
    const key = keys[i]!;
    const entry = unwrapToJson(obj[key], key);
    if (!isOmittedJsonValue(entry)) {
      if (!first) out += ',';
      first = false;
      out += `${JSON.stringify(key)}:${stringifyUnwrapped(entry, seen)}`;
    }
  }
  seen.delete(value);
  return `${out}}`;
}

/**
 * Sort keys recursively and represent bigints as decimal strings.
 * Use `canonicalJsonStringify` for exact v2 commitments because JavaScript objects enumerate integer-index keys numerically.
 */
export function canonicalJsonValue(value: unknown): unknown {
  const unwrapped = unwrapToJson(value, '');
  return isOmittedJsonValue(unwrapped) ? null : canonicalizeUnwrapped(unwrapped, new Set());
}

/** Single-pass canonical JSON serializer (sorted object keys, bigints as decimal strings). */
export function canonicalJsonStringify(value: unknown): string {
  const unwrapped = unwrapToJson(value, '');
  return isOmittedJsonValue(unwrapped) ? 'null' : stringifyUnwrapped(unwrapped, new Set());
}

export function jsonDigest(value: unknown): Hex {
  return keccak256(UTF8.encode(JSON.stringify(value, bigintReplacer)));
}

export function canonicalJsonDigest(value: unknown): Hex {
  return keccak256(UTF8.encode(canonicalJsonStringify(value)));
}

export function digestForVersion(value: unknown, version: AdviceReceiptVersion): Hex {
  if (version === 'ava.agent-advice.v2') return canonicalJsonDigest(value);
  if (version === 'ava.agent-advice.v1') return jsonDigest(value);
  invalidAdvice('Unsupported advice receipt version');
}

/** Canonical snapshot digest binding public snapshot fields and option labels. */
export function adviceSnapshotHash(
  snapshot: DecisionSnapshot,
  version: AdviceReceiptVersion = 'ava.agent-advice.v1',
): Hex {
  return digestForVersion(snapshot, version);
}

/** Same commitment used by a recommended advice's on-chain reasonHash. */
export function adviceReceiptHash(receipt: AdviceReceipt): Hex {
  return digestForVersion(receipt, receipt.version);
}

const isBytes32 = (value: unknown): value is Hex => typeof value === 'string' && BYTES32_HEX.test(value);

function validateAdviceEnvelope(
  advice: DecisionAdvice,
  requireSnapshotHash: boolean,
): { snapshot: DecisionSnapshot; receipt: AdviceReceipt; receiptHash: Hex } | null {
  try {
    const validated = validateAndNormalizeAdvice(advice, {
      coerceStrings: false,
      allowUnavailable: false,
      requireSnapshotHash,
    });
    if (validated.status === 'unavailable') return null;
    const receiptHash = validated.status === 'recommended'
      ? validated.reasonHash
      : adviceReceiptHash(validated.receipt);
    return { snapshot: validated.snapshot, receipt: validated.receipt, receiptHash };
  } catch {
    return null;
  }
}

/** Verify offline that a DecisionAdvice envelope is intact and its receipt's inputCommitment binds the supplied salt and question payload. */
export function verifyAdviceInputCommitment(
  advice: DecisionAdvice,
  question: ChoiceQuestion | {
    input: DecisionInput;
    instructions: string;
    choices: { value: Hex; description: string }[];
    systemInstructions?: string | DecisionInputTextPart;
  },
): boolean {
  try {
    const validated = validateAdviceEnvelope(advice, false);
    if (!validated || !isPlainObject(question)) return false;
    if (typeof question.instructions !== 'string' || !Array.isArray(question.choices)) return false;
    const normalizedChoices: { value: string; description: string }[] = [];
    for (const choice of question.choices) {
      if (!isPlainObject(choice) || !hasOnlyKeys(choice, CHOICE_KEYS)
        || typeof choice.value !== 'string' || typeof choice.description !== 'string') {
        return false;
      }
      normalizedChoices.push({ value: choice.value, description: choice.description });
    }
    const normalizedInput = normalizeCommittedDecisionInput(question.input, false);
    const rawSys = (question as { systemInstructions?: unknown }).systemInstructions;
    const normalizedSys = validateSystemInstructions(rawSys);
    const aligned = {
      input: normalizedInput,
      instructions: question.instructions,
      choices: normalizedChoices,
      ...(normalizedSys !== undefined ? { systemInstructions: normalizedSys } : {}),
    };
    return validated.receipt.inputCommitment === digestForVersion([validated.receipt.salt, aligned], validated.receipt.version);
  } catch {
    return false;
  }
}

const MAX_UINT256 = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffn;

function validateBigIntField(value: unknown, coerceStrings: boolean): bigint {
  if (typeof value === 'bigint') {
    if (value < 0n || value > MAX_UINT256) invalidAdvice('Invalid bigint field in advice');
    return value;
  }
  if (coerceStrings && typeof value === 'string' && value.length <= 78 && NON_NEGATIVE_INT_RE.test(value)) {
    const parsed = BigInt(value);
    if (parsed <= MAX_UINT256) return parsed;
  }
  invalidAdvice('Invalid bigint field in advice');
}

function requireExactKeys(raw: unknown, allowed: ReadonlySet<string>, message: string): Record<string, unknown> {
  if (!isPlainObject(raw)) invalidAdvice(message);
  let count = 0;
  for (const k in raw) {
    if (!Object.hasOwn(raw, k)) continue;
    if (!allowed.has(k)) invalidAdvice(message);
    count++;
  }
  if (count !== allowed.size) invalidAdvice(message);
  return raw;
}

function validateSnapshot(rawSnap: unknown, coerceStrings: boolean): DecisionSnapshot {
  const snapObj = requireExactKeys(rawSnap, SNAPSHOT_KEYS, 'Missing or invalid advice snapshot');
  if (!Array.isArray(snapObj.options)) invalidAdvice('Missing or invalid advice snapshot');
  const rawActor = requireExactKeys(snapObj.actor, ACTOR_KEYS, 'Invalid advice actor');
  if (typeof rawActor.account !== 'string' || !isAddress(rawActor.account)
    || !isBytes32(rawActor.roleKey) || !isBytes32(rawActor.authorityId)) {
    invalidAdvice('Invalid advice actor');
  }
  if (!isSafeIntInRange(snapObj.chainId, 1)
    || typeof snapObj.registry !== 'string' || !isAddress(snapObj.registry)
    || !isBytes32(snapObj.appId) || !isBytes32(snapObj.workflowKey)
    || !isBytes32(snapObj.blockHash) || !isBytes32(snapObj.contextHash)) {
    invalidAdvice('Invalid advice snapshot fields');
  }

  // Coerce validated bigint strings in place only on the unaliased JSON.parse tree so v1 own-key insertion order is preserved.
  for (let i = 0; i < snapObj.options.length; i++) {
    if (!Object.hasOwn(snapObj.options, i)) invalidAdvice('Invalid decision option');
    const opt = requireExactKeys(snapObj.options[i], OPTION_KEYS, 'Invalid decision option');
    if (!isBytes32(opt.key)
      || !isSafeIntInRange(opt.kind, 0)
      || !isBytes32(opt.actionKey) || !isBytes32(opt.parametersHash) || !isBytes32(opt.conditionsHash)) {
      invalidAdvice('Invalid decision option');
    }
    const notBefore = validateBigIntField(opt.notBefore, coerceStrings);
    if (coerceStrings) opt.notBefore = notBefore;
  }
  const requestId = validateBigIntField(snapObj.requestId, coerceStrings);
  const packageId = validateBigIntField(snapObj.packageId, coerceStrings);
  const blockNumber = validateBigIntField(snapObj.blockNumber, coerceStrings);
  const supportRevision = validateBigIntField(snapObj.supportRevision, coerceStrings);
  const lastDecisionId = validateBigIntField(snapObj.lastDecisionId, coerceStrings);
  if (coerceStrings) {
    snapObj.requestId = requestId;
    snapObj.packageId = packageId;
    snapObj.blockNumber = blockNumber;
    snapObj.supportRevision = supportRevision;
    snapObj.lastDecisionId = lastDecisionId;
  }
  return snapObj as unknown as DecisionSnapshot;
}

function validateAdviceReceipt(
  rawRec: unknown,
  snapshot: DecisionSnapshot,
  expectedStatus: 'recommended' | 'abstained',
  coerceStrings: boolean,
  requireSnapshotHash: boolean,
): AdviceReceipt {
  if (!isPlainObject(rawRec) || !hasOnlyKeys(rawRec, RECEIPT_KEYS)
    || (rawRec.version !== 'ava.agent-advice.v1' && rawRec.version !== 'ava.agent-advice.v2')
    || rawRec.status !== expectedStatus) {
    invalidAdvice('Missing or invalid advice receipt');
  }
  if (!isNonEmptyString(rawRec.provider) || !isNonEmptyString(rawRec.model) || !isNonEmptyString(rawRec.configurationId)
    || !isBytes32(rawRec.contextHash) || !isBytes32(rawRec.blockHash)
    || !isBytes32(rawRec.salt) || !isBytes32(rawRec.inputCommitment)) {
    invalidAdvice('Invalid advice receipt fields');
  }
  const blockNumber = validateBigIntField(rawRec.blockNumber, coerceStrings);
  if (requireSnapshotHash && rawRec.snapshotHash === undefined) {
    invalidAdvice('Missing advice snapshotHash');
  }
  if (rawRec.snapshotHash !== undefined && !isBytes32(rawRec.snapshotHash)) {
    invalidAdvice('Invalid advice snapshotHash');
  }
  assertValidOptionalMeta(rawRec, 'invalid_advice', 'Invalid advice receipt metadata');
  if ((rawRec.minimumConfidence !== undefined && !isValidConfidence(rawRec.minimumConfidence))
    || (rawRec.minimumMargin !== undefined && !isValidConfidence(rawRec.minimumMargin))
    || (rawRec.confidence !== undefined && !isValidConfidence(rawRec.confidence))
    || (rawRec.parentReceiptHash !== undefined && !isNonZeroBytes32(rawRec.parentReceiptHash))) {
    invalidAdvice('Invalid advice receipt metadata');
  }
  const allowedKeys = new Set(snapshot.options.map(opt => opt.key));
  const hasChoice = rawRec.choice !== undefined;
  if (hasChoice) {
    if (!isBytes32(rawRec.choice)) {
      invalidAdvice('Invalid advice choice');
    }
    if (!allowedKeys.has(rawRec.choice)) {
      invalidAdvice(expectedStatus === 'recommended'
        ? 'Recommended advice choice is not present in snapshot options'
        : 'Advice choice is not present in snapshot options');
    }
  }
  let probabilities: Readonly<Record<string, number>> | undefined;
  if (rawRec.probabilities !== undefined) {
    if (typeof rawRec.choice === 'string') {
      probabilities = validateChoiceProbabilities(
        rawRec.probabilities,
        rawRec.choice,
        'invalid_advice',
        'Invalid advice probabilities',
        {
          allowedKeys,
          totalOptions: snapshot.options.length,
          clone: false,
          contradictoryMessage: 'Contradictory choice and probabilities in advice receipt',
        },
      );
    } else {
      probabilities = validateProbabilityMap(rawRec.probabilities, 'invalid_advice', 'Invalid advice probabilities', allowedKeys, false);
    }
  }
  const minConfidence = rawRec.minimumConfidence as number | undefined;
  const minMargin = rawRec.minimumMargin as number | undefined;
  const confidence = rawRec.confidence as number | undefined;
  const margin = hasChoice ? computeTopMargin(probabilities, snapshot.options.length) : undefined;
  const expectedThresholdReason: AbstentionReason | undefined = !hasChoice ? undefined
    : minConfidence !== undefined && confidence === undefined ? 'missing_confidence'
      : minConfidence !== undefined && confidence! < minConfidence ? 'low_confidence'
        : minMargin !== undefined && margin === undefined ? 'missing_probabilities'
          : minMargin !== undefined && margin! < minMargin ? 'low_margin' : undefined;
  if (expectedStatus === 'recommended') {
    if (typeof rawRec.choice !== 'string' || rawRec.abstentionReason !== undefined) {
      invalidAdvice('Recommended advice requires choice and no abstentionReason');
    }
    if (expectedThresholdReason !== undefined) {
      invalidAdvice('Recommended advice receipt violates declared policy thresholds');
    }
  } else {
    if (typeof rawRec.abstentionReason !== 'string'
      || !VALID_ABSTENTION_REASONS.has(rawRec.abstentionReason as AbstentionReason)
      || rawRec.abstentionReason === 'uncertain_predicate') {
      invalidAdvice('Abstained advice requires valid abstentionReason');
    }
    if (!hasChoice) {
      if (!VALID_PROVIDER_ABSTENTION_REASONS.has(rawRec.abstentionReason as ProviderAbstentionReason)) {
        invalidAdvice('Abstained advice without choice requires a provider abstentionReason');
      }
      if (rawRec.confidence !== undefined || rawRec.probabilities !== undefined) {
        invalidAdvice('Abstained advice without choice cannot carry confidence or probabilities');
      }
    } else if (expectedThresholdReason === undefined || rawRec.abstentionReason !== expectedThresholdReason) {
      invalidAdvice('Abstained advice choice does not match declared policy thresholds');
    }
  }

  if (rawRec.tiers !== undefined) assertValidTierTraces(rawRec.tiers, 'invalid_advice', 0, false);
  if (rawRec.members !== undefined) assertValidMemberTraces(rawRec.members, 'invalid_advice', 0, false);

  if (snapshot.contextHash !== rawRec.contextHash
    || snapshot.blockHash !== rawRec.blockHash
    || snapshot.blockNumber !== blockNumber) {
    invalidAdvice('Advice receipt does not match snapshot');
  }
  // Coerce validated blockNumber in place only on the unaliased JSON.parse object so v1 own-key insertion order is preserved.
  if (coerceStrings) rawRec.blockNumber = blockNumber;
  const receipt = rawRec as unknown as AdviceReceipt;

  if (receipt.snapshotHash !== undefined && receipt.snapshotHash !== adviceSnapshotHash(snapshot, receipt.version)) {
    invalidAdvice('Advice snapshotHash mismatch');
  }
  return receipt;
}

export function validateAndNormalizeAdvice(
  raw: unknown,
  options: { coerceStrings: boolean; allowUnavailable: boolean; requireSnapshotHash: boolean },
): DecisionAdvice {
  if (!isPlainObject(raw) || !hasOnlyKeys(raw, ADVICE_TOP_KEYS)) {
    invalidAdvice('Invalid advice object');
  }
  const snapshot = validateSnapshot(raw.snapshot, options.coerceStrings);
  if (raw.status === 'unavailable') {
    if (!options.allowUnavailable) invalidAdvice('Unavailable advice is not valid for this operation');
    if (raw.receipt !== undefined || raw.reasonHash !== undefined || raw.usage !== undefined) {
      invalidAdvice('Unavailable advice cannot carry receipt, reasonHash, or usage');
    }
    return { status: 'unavailable', snapshot };
  }
  if (raw.status !== 'abstained' && raw.status !== 'recommended') {
    invalidAdvice('Invalid advice status');
  }
  const usage: DecisionUsage | undefined = raw.usage !== undefined ? assertValidUsage(raw.usage, 'invalid_advice') : undefined;
  if (raw.status === 'abstained') {
    if (raw.reasonHash !== undefined) invalidAdvice('Abstained advice cannot carry reasonHash');
    const receipt = validateAdviceReceipt(raw.receipt, snapshot, 'abstained', options.coerceStrings, options.requireSnapshotHash);
    return { status: 'abstained', snapshot, receipt, ...(usage !== undefined ? { usage } : {}) };
  }
  if (!isBytes32(raw.reasonHash)) {
    invalidAdvice('Recommended advice requires a bytes32 reasonHash');
  }
  const receipt = validateAdviceReceipt(raw.receipt, snapshot, 'recommended', options.coerceStrings, options.requireSnapshotHash);
  if (adviceReceiptHash(receipt) !== raw.reasonHash) invalidAdvice('Advice reasonHash mismatch');
  return { status: 'recommended', snapshot, receipt, reasonHash: raw.reasonHash, ...(usage !== undefined ? { usage } : {}) };
}

/** Serialize DecisionAdvice (including bigint fields) into a portable JSON string. */
export function serializeAdvice(advice: DecisionAdvice): string {
  const version = advice.status !== 'unavailable' ? advice.receipt.version : 'ava.agent-advice.v1';
  return version === 'ava.agent-advice.v2'
    ? canonicalJsonStringify(advice)
    : JSON.stringify(advice, bigintReplacer);
}

/** Restore advice, including bigint fields, and validate its structure and recorded digests. */
export function parseAdvice(serialized: string): DecisionAdvice {
  let raw: unknown;
  try { raw = JSON.parse(serialized); } catch {
    invalidAdvice('Malformed serialized advice JSON');
  }
  return validateAndNormalizeAdvice(raw, {
    coerceStrings: true,
    allowUnavailable: true,
    requireSnapshotHash: false,
  });
}

/** Validate off-chain provenance between a prior advice and its follow-up. */
export function linkAdvice(previous: DecisionAdvice, next: DecisionAdvice): AdviceHandoff {
  const invalid = (): never => invalidAdvice('Invalid advice handoff');
  const first = validateAdviceEnvelope(previous, true) ?? invalid();
  const second = validateAdviceEnvelope(next, true) ?? invalid();
  const a = first.snapshot, b = second.snapshot;
  if (a.chainId !== b.chainId || a.registry.toLowerCase() !== b.registry.toLowerCase()
    || a.requestId !== b.requestId || a.appId !== b.appId || a.workflowKey !== b.workflowKey
    || second.receipt.parentReceiptHash !== first.receiptHash) {
    return invalid();
  }
  return { version: 'ava.agent-handoff.v1', previousReceiptHash: first.receiptHash, nextReceiptHash: second.receiptHash };
}
