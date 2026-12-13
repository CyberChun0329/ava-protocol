import { isAddress, keccak256, type Hex } from 'viem';
import {
  BYTES32_HEX,
  NON_NEGATIVE_INT_RE,
  VALID_ABSTENTION_REASONS,
  assertValidMemberTraces,
  assertValidOptionalMeta,
  assertValidTierTraces,
  assertValidUsage,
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
const bigintReplacer = (_: string, item: unknown) => (typeof item === 'bigint' ? item.toString() : item);

/**
 * Sort keys recursively and represent bigints as decimal strings.
 * Use `canonicalJsonStringify` for exact v2 commitments because JavaScript objects enumerate integer-index keys numerically.
 */
export function canonicalJsonValue(value: unknown): unknown {
  if (typeof value === 'bigint') return value.toString();
  if (Array.isArray(value)) return value.map(item => (item === undefined ? null : canonicalJsonValue(item)));
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const entry = (value as Record<string, unknown>)[key];
      if (entry !== undefined) {
        const normalized = canonicalJsonValue(entry);
        if (key === '__proto__') defineOwn(out, key, normalized);
        else out[key] = normalized;
      }
    }
    return out;
  }
  return value;
}

/** Single-pass canonical JSON serializer (sorted object keys, bigints as decimal strings). */
export function canonicalJsonStringify(value: unknown): string {
  if (typeof value === 'bigint') return `"${value}"`;
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) {
    const len = value.length;
    if (len === 0) return '[]';
    let out = '[';
    for (let i = 0; i < len; i++) {
      if (i > 0) out += ',';
      const item = value[i];
      out += item === undefined || typeof item === 'function' || typeof item === 'symbol'
        ? 'null'
        : canonicalJsonStringify(item);
    }
    return `${out}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj);
  const len = keys.length;
  if (len === 0) return '{}';
  if (len > 1) keys.sort();
  let out = '{';
  let first = true;
  for (let i = 0; i < len; i++) {
    const key = keys[i]!;
    const entry = obj[key];
    if (entry !== undefined && typeof entry !== 'function' && typeof entry !== 'symbol') {
      if (!first) out += ',';
      first = false;
      out += `${JSON.stringify(key)}:${canonicalJsonStringify(entry)}`;
    }
  }
  return `${out}}`;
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
  if (!isPlainObject(advice)
    || (advice.status !== 'recommended' && advice.status !== 'abstained')
    || !isPlainObject(advice.receipt) || !isPlainObject(advice.snapshot)) {
    return null;
  }
  const { snapshot, receipt } = advice;
  if ((receipt.version !== 'ava.agent-advice.v1' && receipt.version !== 'ava.agent-advice.v2')
    || receipt.status !== advice.status
    || !isNonEmptyString(receipt.provider) || !isNonEmptyString(receipt.model) || !isNonEmptyString(receipt.configurationId)
    || !isBytes32(receipt.salt) || !isBytes32(receipt.inputCommitment)
    || !isBytes32(receipt.contextHash) || !isBytes32(receipt.blockHash)
    || typeof receipt.blockNumber !== 'bigint' || receipt.blockNumber < 0n
    || !isSafeIntInRange(snapshot.chainId, 1)
    || typeof snapshot.registry !== 'string' || !isAddress(snapshot.registry)
    || typeof snapshot.requestId !== 'bigint' || snapshot.requestId < 0n
    || !isBytes32(snapshot.appId) || !isBytes32(snapshot.workflowKey)
    || snapshot.contextHash !== receipt.contextHash
    || snapshot.blockHash !== receipt.blockHash
    || snapshot.blockNumber !== receipt.blockNumber) {
    return null;
  }
  if (requireSnapshotHash || receipt.snapshotHash !== undefined) {
    if (!isBytes32(receipt.snapshotHash) || receipt.snapshotHash !== adviceSnapshotHash(snapshot, receipt.version)) {
      return null;
    }
  }
  const receiptHash = adviceReceiptHash(receipt);
  if (advice.status === 'recommended' && (!isBytes32(advice.reasonHash) || advice.reasonHash !== receiptHash)) {
    return null;
  }
  return { snapshot, receipt, receiptHash };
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

function parseBigIntField(value: unknown): bigint {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'string' && NON_NEGATIVE_INT_RE.test(value)) return BigInt(value);
  invalidAdvice('Invalid serialized bigint field in advice');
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

function parseValidatedSnapshot(rawSnap: unknown): DecisionSnapshot {
  const snapObj = requireExactKeys(rawSnap, SNAPSHOT_KEYS, 'Missing or invalid serialized advice snapshot');
  if (!Array.isArray(snapObj.options)) invalidAdvice('Missing or invalid serialized advice snapshot');
  const rawActor = requireExactKeys(snapObj.actor, ACTOR_KEYS, 'Invalid serialized advice actor');
  if (typeof rawActor.account !== 'string' || !isAddress(rawActor.account)
    || !isBytes32(rawActor.roleKey) || !isBytes32(rawActor.authorityId)) {
    invalidAdvice('Invalid serialized advice actor');
  }
  if (!isSafeIntInRange(snapObj.chainId, 1)
    || typeof snapObj.registry !== 'string' || !isAddress(snapObj.registry)
    || !isBytes32(snapObj.appId) || !isBytes32(snapObj.workflowKey)
    || !isBytes32(snapObj.blockHash) || !isBytes32(snapObj.contextHash)) {
    invalidAdvice('Invalid serialized advice snapshot fields');
  }

  // Coerce validated bigint strings in place on the unaliased JSON.parse tree so v1 own-key insertion order is preserved.
  for (let i = 0; i < snapObj.options.length; i++) {
    const opt = requireExactKeys(snapObj.options[i], OPTION_KEYS, 'Invalid serialized decision option');
    if (!isBytes32(opt.key)
      || typeof opt.kind !== 'number' || !Number.isInteger(opt.kind) || opt.kind < 0
      || !isBytes32(opt.actionKey) || !isBytes32(opt.parametersHash) || !isBytes32(opt.conditionsHash)) {
      invalidAdvice('Invalid serialized decision option');
    }
    opt.notBefore = parseBigIntField(opt.notBefore);
  }
  snapObj.requestId = parseBigIntField(snapObj.requestId);
  snapObj.packageId = parseBigIntField(snapObj.packageId);
  snapObj.blockNumber = parseBigIntField(snapObj.blockNumber);
  snapObj.supportRevision = parseBigIntField(snapObj.supportRevision);
  snapObj.lastDecisionId = parseBigIntField(snapObj.lastDecisionId);
  return snapObj as unknown as DecisionSnapshot;
}

function parseValidatedAdviceReceipt(rawRec: unknown, snapshot: DecisionSnapshot, expectedStatus: 'recommended' | 'abstained'): AdviceReceipt {
  if (!isPlainObject(rawRec) || !hasOnlyKeys(rawRec, RECEIPT_KEYS)
    || (rawRec.version !== 'ava.agent-advice.v1' && rawRec.version !== 'ava.agent-advice.v2')
    || rawRec.status !== expectedStatus) {
    invalidAdvice('Missing or invalid serialized advice receipt');
  }
  if (!isNonEmptyString(rawRec.provider) || !isNonEmptyString(rawRec.model) || !isNonEmptyString(rawRec.configurationId)
    || !isBytes32(rawRec.contextHash) || !isBytes32(rawRec.blockHash)
    || !isBytes32(rawRec.salt) || !isBytes32(rawRec.inputCommitment)) {
    invalidAdvice('Invalid serialized advice receipt fields');
  }
  const blockNumber = parseBigIntField(rawRec.blockNumber);
  if (rawRec.snapshotHash !== undefined && !isBytes32(rawRec.snapshotHash)) {
    invalidAdvice('Invalid serialized advice snapshotHash');
  }
  assertValidOptionalMeta(rawRec, 'invalid_advice', 'Invalid serialized advice receipt metadata');
  if ((rawRec.minimumConfidence !== undefined && !isValidConfidence(rawRec.minimumConfidence))
    || (rawRec.minimumMargin !== undefined && !isValidConfidence(rawRec.minimumMargin))
    || (rawRec.confidence !== undefined && !isValidConfidence(rawRec.confidence))
    || (rawRec.parentReceiptHash !== undefined && !isNonZeroBytes32(rawRec.parentReceiptHash))) {
    invalidAdvice('Invalid serialized advice receipt metadata');
  }
  if (rawRec.choice !== undefined && !isBytes32(rawRec.choice)) {
    invalidAdvice('Invalid serialized advice choice');
  }
  if (rawRec.probabilities !== undefined) {
    validateProbabilityMap(rawRec.probabilities, 'invalid_advice', 'Invalid serialized advice probabilities', undefined, false);
  }
  if (expectedStatus === 'recommended') {
    if (typeof rawRec.choice !== 'string' || rawRec.abstentionReason !== undefined) {
      invalidAdvice('Recommended advice requires choice and no abstentionReason');
    }
    if (!snapshot.options.some(opt => opt.key === rawRec.choice)) {
      invalidAdvice('Recommended advice choice is not present in snapshot options');
    }
  } else if (typeof rawRec.abstentionReason !== 'string'
    || !VALID_ABSTENTION_REASONS.has(rawRec.abstentionReason as AbstentionReason)) {
    invalidAdvice('Abstained advice requires valid abstentionReason');
  }

  if (rawRec.tiers !== undefined) assertValidTierTraces(rawRec.tiers, 'invalid_advice', 0, false);
  if (rawRec.members !== undefined) assertValidMemberTraces(rawRec.members, 'invalid_advice', 0, false);

  // Coerce validated blockNumber in place on the unaliased JSON.parse object so v1 own-key insertion order is preserved.
  rawRec.blockNumber = blockNumber;
  const receipt = rawRec as unknown as AdviceReceipt;

  if (snapshot.contextHash !== receipt.contextHash
    || snapshot.blockHash !== receipt.blockHash
    || snapshot.blockNumber !== receipt.blockNumber) {
    invalidAdvice('Serialized advice receipt does not match snapshot');
  }
  if (receipt.snapshotHash !== undefined && receipt.snapshotHash !== adviceSnapshotHash(snapshot, receipt.version)) {
    invalidAdvice('Serialized advice snapshotHash mismatch');
  }
  return receipt;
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
  if (!isPlainObject(raw) || !hasOnlyKeys(raw, ADVICE_TOP_KEYS)) {
    invalidAdvice('Invalid serialized advice object');
  }
  const snapshot = parseValidatedSnapshot(raw.snapshot);
  if (raw.status === 'unavailable') {
    if (raw.receipt !== undefined || raw.reasonHash !== undefined || raw.usage !== undefined) {
      invalidAdvice('Unavailable advice cannot carry receipt, reasonHash, or usage');
    }
    return { status: 'unavailable', snapshot };
  }
  const usage = raw.usage !== undefined ? assertValidUsage(raw.usage, 'invalid_advice') : undefined;
  if (raw.status === 'abstained') {
    if (raw.reasonHash !== undefined) invalidAdvice('Abstained advice cannot carry reasonHash');
    const receipt = parseValidatedAdviceReceipt(raw.receipt, snapshot, 'abstained');
    return { status: 'abstained', snapshot, receipt, ...(usage !== undefined ? { usage } : {}) };
  }
  if (raw.status === 'recommended' && isBytes32(raw.reasonHash)) {
    const receipt = parseValidatedAdviceReceipt(raw.receipt, snapshot, 'recommended');
    if (adviceReceiptHash(receipt) !== raw.reasonHash) invalidAdvice('Serialized advice reasonHash mismatch');
    return { status: 'recommended', snapshot, receipt, reasonHash: raw.reasonHash, ...(usage !== undefined ? { usage } : {}) };
  }
  invalidAdvice('Invalid serialized advice status');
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
