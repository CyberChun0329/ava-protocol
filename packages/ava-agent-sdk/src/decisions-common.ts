import { zeroHash, type Hex } from 'viem';
import { AvaAgentError, providerFailure, type AgentErrorCode } from './errors.js';
import type {
  AbstentionReason,
  AgentTelemetryEvent,
  ChoiceAnswer,
  ChoiceProvider,
  DecisionAnswer,
  DecisionBatchRequest,
  DecisionBatchResult,
  DecisionHttpTransportOptions,
  DecisionInput,
  DecisionInputJsonPart,
  DecisionInputPart,
  DecisionInputTextPart,
  DecisionMemberTrace,
  DecisionProvider,
  DecisionProviderCapabilities,
  DecisionQuestion,
  DecisionSkippedReason,
  DecisionTierTrace,
  DecisionUsage,
  MultiChoiceQuestion,
  PredicateThresholds,
  ProviderAbstentionReason,
  ScoreAnswer,
  ScoreLevelProbability,
  ScoreQuestion,
  TierRecoverableErrorCode,
} from './types.js';

export const keySet = (s: string): ReadonlySet<string> => /*#__PURE__*/ new Set(s.split(' '));
export const MAX_UINT256 = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffn;
export const BYTES32_HEX = /^0x[\da-fA-F]{64}$/;
export const UNSAFE_HEADER_CHARS = /[\x00-\x08\x0a-\x1f\x7f]|[^\x00-\xff]/;
export const NON_NEGATIVE_INT_RE = /^(?:0|[1-9]\d*)$/;
const DIGITS_RE = /^\d+$/;
const RETRY_AFTER_SECONDS_RE = /^(?:\d+(?:\.\d+)?|\.\d+)$/;
const ALPHA_RE = /[A-Za-z]/;

export const USAGE_KEYS = /*#__PURE__*/ keySet('inputTokens outputTokens cachedTokens cacheWriteTokens totalTokens');
export const VALID_PROVIDER_ABSTENTION_REASONS = /*#__PURE__*/ keySet(
  'insufficient_options provider_refusal provider_abstained',
) as ReadonlySet<ProviderAbstentionReason>;
export const VALID_ABSTENTION_REASONS = /*#__PURE__*/ keySet(
  'insufficient_options provider_refusal provider_abstained low_confidence missing_confidence low_margin missing_probabilities uncertain_predicate',
) as ReadonlySet<AbstentionReason>;

const TIER_TRACE_KEYS = /*#__PURE__*/ keySet(
  'provider model servedModel responseId questions escalatedQuestions skippedReason errorCode tiers members',
);
const MEMBER_TRACE_KEYS = /*#__PURE__*/ keySet(
  'provider model servedModel responseId questions status skippedReason errorCode tiers members',
);
const VALID_MEMBER_STATUSES = /*#__PURE__*/ keySet('voted skipped failed');
const VALID_TIER_ERROR_CODES = /*#__PURE__*/ keySet('timeout transport_error invalid_response');
const VALID_SKIPPED_REASONS = /*#__PURE__*/ keySet('unsupported_modality batch_limit_exceeded') as ReadonlySet<DecisionSkippedReason>;
const SYSTEM_INSTRUCTION_PART_KEYS = /*#__PURE__*/ keySet('type text promptCacheBreakpoint');
const SCORE_PROBABILITY_KEYS = /*#__PURE__*/ keySet('label value probability');
const MAX_TRACE_DEPTH = 4;

export function configError(message: string): never {
  throw new AvaAgentError('invalid_configuration', message);
}
export function invalidResponse(message: string): never {
  throw new AvaAgentError('invalid_response', message);
}
export function invalidAdvice(message: string): never {
  throw new AvaAgentError('invalid_advice', message);
}
export const normZero = (n: number): number => (n === 0 ? 0 : n);
export const isNonEmptyString = (value: unknown): value is string => typeof value === 'string' && value.trim().length > 0;
export const isFiniteNumber = (value: unknown): value is number => typeof value === 'number' && Number.isFinite(value);
export const isSafeIntInRange = (value: unknown, min: number, max?: number): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= min && (max === undefined || value <= max);
export const positiveCap = (cap: unknown): number | undefined =>
  typeof cap === 'number' && Number.isInteger(cap) && cap > 0 ? cap : undefined;

interface ValidatedDecisionBatch {
  readonly parts: readonly DecisionInputPart[];
  readonly questions: readonly DecisionQuestion[];
  readonly systemInstructions?: DecisionInputTextPart;
  readonly fullQuestionNames?: ReadonlySet<string>;
}

export type ProviderSkipHook = (
  parts: readonly DecisionInputPart[],
  systemInstructions: DecisionInputTextPart | undefined,
  questionCount: number | undefined,
) => DecisionSkippedReason | undefined;

interface TrustedProviderEntry {
  readonly evaluate: DecisionProvider['evaluate'];
  readonly skipHook?: ProviderSkipHook;
  readonly maxBatchLimit?: number;
}

type BatchMetadataEntry =
  | ({ readonly kind: 'request'; readonly shared: boolean } & ValidatedDecisionBatch)
  | { readonly kind: 'result'; readonly traceHeight: number };

const TRUSTED_PROVIDERS = /*#__PURE__*/ new WeakMap<DecisionProvider, TrustedProviderEntry>();
const BATCH_METADATA = /*#__PURE__*/ new WeakMap<DecisionBatchRequest | DecisionBatchResult, BatchMetadataEntry>();

function getValidatedBatchEntry(request: DecisionBatchRequest): ({ readonly kind: 'request'; readonly shared: boolean } & ValidatedDecisionBatch) | undefined {
  if (!request || typeof request !== 'object') return undefined;
  const entry = BATCH_METADATA.get(request);
  return entry?.kind === 'request' ? entry : undefined;
}

export function isSharedValidatedBatch(request: DecisionBatchRequest): boolean {
  return getValidatedBatchEntry(request)?.shared === true;
}

export function getValidatedBatchFullQuestionNames(request: DecisionBatchRequest): ReadonlySet<string> | undefined {
  return getValidatedBatchEntry(request)?.fullQuestionNames;
}

export function markTrustedInternalProvider<T extends DecisionProvider>(
  provider: T,
  skipHook?: ProviderSkipHook,
  maxBatchLimit?: number,
): T {
  TRUSTED_PROVIDERS.set(provider, {
    evaluate: provider.evaluate,
    ...(skipHook ? { skipHook } : {}),
    ...(maxBatchLimit !== undefined ? { maxBatchLimit } : {}),
  });
  return provider;
}

export function effectiveBatchLimitForProvider(provider: DecisionProvider): number | undefined {
  const registered = TRUSTED_PROVIDERS.get(provider);
  return registered && registered.evaluate === provider.evaluate ? registered.maxBatchLimit : undefined;
}

function isTrustedInternalProvider(provider: DecisionProvider): boolean {
  return TRUSTED_PROVIDERS.get(provider)?.evaluate === provider.evaluate;
}

export function markTrustedBatchResult(result: DecisionBatchResult, traceHeight = 0): DecisionBatchResult {
  BATCH_METADATA.set(result, { kind: 'result', traceHeight });
  return result;
}

function getTrustedBatchResultHeight(provider: DecisionProvider, result: unknown): number | undefined {
  if (!isTrustedInternalProvider(provider) || !result || typeof result !== 'object') return undefined;
  const entry = BATCH_METADATA.get(result as DecisionBatchResult);
  return entry?.kind === 'result' ? entry.traceHeight : undefined;
}

export function defineOwn(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}
const DATA_IMAGE_URL_PREFIX = /^data:image\/[a-zA-Z0-9.+-]+;base64,/;
const BASE64_PAYLOAD = /^[A-Za-z0-9+/]+={0,2}$/;
const GS_URI = /^gs:\/\/[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]\/[^\s\0]+$/i;
const SAFE_MIME = /^[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+-]{0,63}\/[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+-]{0,63}$/;
const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const FORBIDDEN_CUSTOM_HEADERS = /*#__PURE__*/ keySet('content-type content-length host');
const FORBIDDEN_KEYS = /*#__PURE__*/ keySet('__proto__ constructor prototype');
const MAX_TIMEOUT_MS = 2_147_483_647;
const MAX_RETRY_DELAY_MS = 30_000;
export const nowMs = (): number =>
  typeof performance !== 'undefined' && typeof performance.now === 'function' ? performance.now() : Date.now();
export function remainingBudgetMs(deadline: number, timeoutMs: number): number {
  return Math.min(timeoutMs, MAX_TIMEOUT_MS, Math.ceil(deadline - nowMs()));
}
export const PROBABILITY_SUM_TOLERANCE = 1e-4;
const LOOPBACK_HOSTS = /*#__PURE__*/ keySet('localhost 127.0.0.1 [::1]');
const TRUSTED_TRANSPORT_ERRORS = /*#__PURE__*/ new WeakSet<AvaAgentError>();

function transportError(code: AgentErrorCode, message: string): AvaAgentError {
  const err = new AvaAgentError(code, message);
  TRUSTED_TRANSPORT_ERRORS.add(err);
  return err;
}

/** Regex-free parser for image URLs already validated by validateAndCloneInputPart. */
export function parseValidatedDataImageUrl(url: string): { mimeType: string; data: string } | null {
  if (!url.startsWith('data:')) return null;
  const marker = url.indexOf(';base64,');
  if (marker < 6) return null;
  return { mimeType: url.slice(5, marker), data: url.slice(marker + 8) };
}

export function assertValidOptionalMeta(
  raw: Record<string, unknown>,
  errorCode: AgentErrorCode,
  message: string,
): { responseId?: string; servedModel?: string } {
  if ((raw.responseId !== undefined && (typeof raw.responseId !== 'string' || raw.responseId.length === 0))
    || (raw.servedModel !== undefined && (typeof raw.servedModel !== 'string' || raw.servedModel.length === 0))) {
    throw new AvaAgentError(errorCode, message);
  }
  return {
    ...(raw.responseId !== undefined ? { responseId: raw.responseId } : {}),
    ...(raw.servedModel !== undefined ? { servedModel: raw.servedModel } : {}),
  };
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function hasOnlyKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>): boolean {
  for (const key in obj) {
    if (Object.hasOwn(obj, key) && !allowed.has(key)) return false;
  }
  return true;
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!isObject(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

// Check the provider's completion signal before accepting even a parseable answer.
export function chatInterruption(reason: unknown, refusal: unknown) {
  if (reason === 'content_filter' || (typeof refusal === 'string' && refusal.length > 0)) return 'refusal';
  if (reason === 'length') return 'truncated';
}

export function isCompleteOllamaChat(value: unknown): value is Record<string, unknown> & { message: { content: string } } {
  return isPlainObject(value) && value.done === true && value.done_reason !== 'length'
    && isPlainObject(value.message) && typeof value.message.content === 'string';
}

export function isAnthropicTruncation(reason: unknown) {
  return reason === 'max_tokens' || reason === 'model_context_window_exceeded';
}

export function isValidConfidence(value: unknown): value is number {
  return isFiniteNumber(value) && value >= 0 && value <= 1;
}

export function isNonZeroBytes32(value: unknown): value is Hex {
  return typeof value === 'string' && BYTES32_HEX.test(value) && value.toLowerCase() !== zeroHash;
}

export function emitSafeTelemetry(
  observer: ((event: AgentTelemetryEvent) => void) | undefined,
  event: AgentTelemetryEvent,
): void {
  if (!observer) return;
  try { observer(event); } catch { /* ignore observer errors */ }
}

export function validateTimeoutMs(timeoutMs: unknown): number | undefined {
  if (timeoutMs === undefined) return undefined;
  if (!isSafeIntInRange(timeoutMs, 1, MAX_TIMEOUT_MS)) configError('Invalid timeoutMs option');
  return timeoutMs;
}

export function isSafeRecordKey(key: unknown): key is string {
  return isNonEmptyString(key) && !FORBIDDEN_KEYS.has(key);
}

function everyDenseElement<T>(arr: readonly unknown[], predicate: (item: unknown) => item is T): arr is readonly T[] {
  for (let i = 0; i < arr.length; i++) {
    if (!Object.hasOwn(arr, i) || !predicate(arr[i])) return false;
  }
  return true;
}

function isValidHttpsUrl(url: string): boolean {
  if (!url.startsWith('https://') || /[\s\x00-\x1f\x7f\\]/.test(url)) return false;
  const afterScheme = url.slice(8);
  const authorityEnd = afterScheme.search(/[/?#]/);
  const authority = authorityEnd >= 0 ? afterScheme.slice(0, authorityEnd) : afterScheme;
  if (!authority || authority.includes('@')) return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' && parsed.hostname.length > 0 && !parsed.username && !parsed.password;
  } catch {
    return false;
  }
}

function isValidGsUri(uri: string): boolean {
  return GS_URI.test(uri);
}

function isValidBase64Payload(data: string): boolean {
  return data.length >= 4 && (data.length & 3) === 0 && BASE64_PAYLOAD.test(data);
}

function isValidDataImageUrl(url: string): boolean {
  const match = DATA_IMAGE_URL_PREFIX.exec(url);
  return match !== null && isValidBase64Payload(url.slice(match[0].length));
}

function isValidImageUrl(url: string): boolean {
  return isValidDataImageUrl(url) || isValidHttpsUrl(url);
}

function isRemoteImageUrl(url: string): boolean {
  return url.startsWith('https://');
}

export function cloneJsonValue(value: unknown, seen: Set<object>, clone = true): unknown {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) configError('JSON input contains non-finite number');
    return value;
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) configError('JSON input contains circular reference');
    seen.add(value);
    const out: unknown[] | undefined = clone ? new Array(value.length) : undefined;
    for (let i = 0; i < value.length; i++) {
      const item = value[i];
      const normalized = item === undefined ? null : cloneJsonValue(item, seen, clone);
      if (out) out[i] = normalized;
    }
    seen.delete(value);
    return out ?? value;
  }
  if (isPlainObject(value)) {
    if (seen.has(value)) configError('JSON input contains circular reference');
    seen.add(value);
    const out: Record<string, unknown> | undefined = clone ? {} : undefined;
    for (const k in value) {
      if (!Object.hasOwn(value, k)) continue;
      const v = value[k];
      if (v === undefined) continue;
      const normalized = cloneJsonValue(v, seen, clone);
      if (out) {
        if (k === '__proto__') defineOwn(out, k, normalized);
        else out[k] = normalized;
      }
    }
    seen.delete(value);
    return out ?? value;
  }
  configError('JSON input must contain only JSON-serializable plain values');
}

function validateBreakpoint(part: Record<string, unknown>): 'explicit' | undefined {
  if (part.promptCacheBreakpoint === undefined) return undefined;
  if (part.promptCacheBreakpoint !== 'explicit') configError('Invalid promptCacheBreakpoint option');
  return 'explicit';
}

function normalizeDecisionInput(input: DecisionInput): readonly DecisionInputPart[] {
  if (typeof input === 'string') return [{ type: 'text', text: input }];
  if (Array.isArray(input)) return input as readonly DecisionInputPart[];
  if (isPlainObject(input) && input.type === 'json') return [input as DecisionInputPart];
  configError('Decision input must be a string, json part, or non-empty part array');
}

function validateAndCloneInputPart(part: unknown, clone = true): DecisionInputPart {
  if (!isPlainObject(part) || typeof part.type !== 'string') configError('Invalid decision input part');
  if (part.type === 'text') {
    if (typeof part.text !== 'string') configError('Invalid text input part');
    const bp = validateBreakpoint(part);
    return { type: 'text', text: part.text, ...(bp !== undefined ? { promptCacheBreakpoint: bp } : {}) };
  }
  if (part.type === 'json') {
    const data = part.data;
    if (!isPlainObject(data) && !(Array.isArray(data) && everyDenseElement(data, isPlainObject))) configError('Invalid json input part');
    if (part.promptCacheBreakpoint !== undefined) configError('promptCacheBreakpoint is supported on text and image parts only');
    const validated = cloneJsonValue(data, new Set<object>(), clone) as Readonly<Record<string, unknown>> | readonly Readonly<Record<string, unknown>>[];
    return { type: 'json', data: validated };
  }
  if (part.type === 'image') {
    if (typeof part.url !== 'string' || !isValidImageUrl(part.url)) {
      configError('Image input requires an HTTPS URL or base64 data:image URL');
    }
    if (part.mimeType !== undefined && (typeof part.mimeType !== 'string' || !SAFE_MIME.test(part.mimeType) || !part.mimeType.startsWith('image/'))) {
      configError('Invalid image mimeType option');
    }
    if (part.detail !== undefined && part.detail !== 'low' && part.detail !== 'high' && part.detail !== 'auto' && part.detail !== 'original') {
      configError('Invalid image detail option');
    }
    const bp = validateBreakpoint(part);
    return {
      type: 'image',
      url: part.url,
      ...(part.mimeType !== undefined ? { mimeType: part.mimeType } : {}),
      ...(part.detail !== undefined ? { detail: part.detail } : {}),
      ...(bp !== undefined ? { promptCacheBreakpoint: bp } : {}),
    };
  }
  if (part.type === 'media') {
    if (part.promptCacheBreakpoint !== undefined) configError('promptCacheBreakpoint is supported on text and image parts only');
    if (typeof part.mimeType !== 'string' || !SAFE_MIME.test(part.mimeType)
      || typeof part.data !== 'string'
      || !(isValidHttpsUrl(part.data) || isValidGsUri(part.data) || isValidBase64Payload(part.data))) {
      configError('Invalid multimodal media input part');
    }
    return { type: 'media', mimeType: part.mimeType, data: part.data };
  }
  configError('Unsupported decision input part type');
}

export function round12(value: number): number {
  if (!Number.isFinite(value) || Math.abs(value) >= 8192) return value === 0 ? 0 : value;
  return Math.round(value * 1e12) / 1e12 || 0;
}

/** Mean of finite votes, optionally using nonnegative shares that sum to one. */
export function meanBy<T>(
  items: readonly T[],
  value: (item: T) => number,
  share?: (item: T) => number,
): number {
  if (items.length === 0) return 0;
  let min = Infinity;
  let max = -Infinity;
  for (const item of items) {
    if (share && share(item) === 0) continue;
    const v = value(item);
    min = Math.min(min, v);
    max = Math.max(max, v);
  }
  if (min > max) return 0;
  if (min === max) return min === 0 ? 0 : min;

  // Keep close scores relative to their nearest bound. For signed scales use
  // zero, so shifting by a large negative minimum cannot erase a small vote.
  const origin = Math.min(max, Math.max(0, min));
  const divisor = share ? 1 : items.length;
  // Rounded shares can sum to just over one. Leave one bit of headroom near overflow.
  const scale = Math.max(Math.abs(min), Math.abs(max)) >= Number.MAX_VALUE / (2 * divisor)
    ? 2 ** Math.ceil(Math.log2(2 * divisor)) : 1;
  let sum = 0;
  let correction = 0;
  for (const item of items) {
    const weight = share ? share(item) : 1;
    if (weight === 0) continue;
    const term = ((value(item) - origin) / scale) * weight;
    const next = sum + term;
    // Neumaier summation retains the smaller addend through cancellation.
    correction += Math.abs(sum) >= Math.abs(term) ? (sum - next) + term : (term - next) + sum;
    sum = next;
  }
  const raw = origin + ((sum + correction) / divisor) * scale;
  const candidate = (max - min) >= 1e-6 ? round12(raw) : raw;
  const bounded = Math.min(max, Math.max(min, candidate));
  return bounded === 0 ? 0 : bounded;
}

export type DecisionModalitySupport = Pick<
  DecisionProviderCapabilities,
  'json' | 'image' | 'remoteImageUrls' | 'media' | 'mediaMimeTypes' | 'gsMediaUris' | 'systemInstructions'
>;

export interface DecisionValidationOptions {
  readonly maxQuestions?: number;
  readonly provider?: string;
  readonly support?: DecisionModalitySupport;
}

export function validateSystemInstructions(raw: unknown): DecisionInputTextPart | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw === 'string') {
    if (!raw.trim()) configError('systemInstructions must be a non-empty string');
    return { type: 'text', text: raw };
  }
  if (isPlainObject(raw) && raw.type === 'text' && isNonEmptyString(raw.text)) {
    if (!hasOnlyKeys(raw, SYSTEM_INSTRUCTION_PART_KEYS)) configError('Invalid systemInstructions text part fields');
    const bp = validateBreakpoint(raw);
    return { type: 'text', text: raw.text, ...(bp !== undefined ? { promptCacheBreakpoint: bp } : {}) };
  }
  configError('systemInstructions must be a non-empty string or text part');
}

export function findCapabilityViolation(
  provider: string,
  parts: readonly DecisionInputPart[],
  support: DecisionModalitySupport,
  systemInstructions?: DecisionInputTextPart,
): string | undefined {
  if (systemInstructions !== undefined && support.systemInstructions === false) {
    return `${provider} provider does not support systemInstructions`;
  }
  let allowedMediaMimes: Set<string> | undefined;
  for (const part of parts) {
    if (part.type === 'json' && support.json === false) {
      return `${provider} provider does not support structured JSON inputs`;
    }
    if (part.type === 'image') {
      if (support.image === false) {
        return `${provider} provider does not support image inputs`;
      }
      if (support.remoteImageUrls === false && isRemoteImageUrl(part.url)) {
        return `${provider} provider requires base64 data:image URLs`;
      }
    }
    if (part.type === 'media') {
      if (support.media === false) {
        return `${provider} provider does not support multimodal media inputs`;
      }
      if (support.mediaMimeTypes) {
        allowedMediaMimes ??= new Set(support.mediaMimeTypes.map(m => m.toLowerCase()));
        if (!allowedMediaMimes.has(part.mimeType.toLowerCase())) {
          return `${provider} provider does not support media MIME type`;
        }
      }
      if (support.gsMediaUris === false && isValidGsUri(part.data)) {
        return `${provider} provider does not support gs:// media URIs`;
      }
    }
  }
  return undefined;
}

export function skipReasonForProvider(
  provider: { readonly id: string; readonly capabilities?: DecisionProviderCapabilities; readonly evaluate?: DecisionProvider['evaluate'] },
  parts: readonly DecisionInputPart[],
  systemInstructions?: DecisionInputTextPart,
  questionCount?: number,
): DecisionSkippedReason | undefined {
  const registered = TRUSTED_PROVIDERS.get(provider as DecisionProvider);
  if (registered && registered.skipHook && registered.evaluate === provider.evaluate) {
    return registered.skipHook(parts, systemInstructions, questionCount);
  }
  const caps = provider.capabilities;
  if (!caps) return undefined;
  if (findCapabilityViolation(provider.id, parts, caps, systemInstructions) !== undefined) {
    return 'unsupported_modality';
  }
  const cap = positiveCap(caps.maxQuestionsPerBatch);
  if (questionCount !== undefined && cap !== undefined && questionCount > cap) {
    return 'batch_limit_exceeded';
  }
  return undefined;
}

function checkPartsAgainstSupport(
  provider: string,
  parts: readonly DecisionInputPart[],
  support: DecisionModalitySupport,
  systemInstructions?: DecisionInputTextPart,
): void {
  const violation = findCapabilityViolation(provider, parts, support, systemInstructions);
  if (violation !== undefined) configError(violation);
}

export function scoreLevelValue(question: ScoreQuestion, index: number): number {
  const level = question.levels[index];
  return level?.value !== undefined ? level.value : index;
}

export function validateDecisionQuestions(
  rawQuestions: unknown,
  maxQuestions = 1000,
): readonly DecisionQuestion[] {
  if (!Array.isArray(rawQuestions) || rawQuestions.length === 0 || rawQuestions.length > maxQuestions) {
    configError(Number.isFinite(maxQuestions)
      ? `Decision batch requires 1..${maxQuestions} questions`
      : 'Decision batch requires at least 1 question');
  }
  const names = new Set<string>();
  const questions: DecisionQuestion[] = [];
  for (const q of rawQuestions) {
    if (!isPlainObject(q) || !isSafeRecordKey(q.name) || !isNonEmptyString(q.instructions)) {
      configError('Each decision question requires a safe non-empty name and instructions');
    }
    if (names.has(q.name)) configError('Duplicate decision question name');
    names.add(q.name);

    if (q.type === 'predicate') {
      if ((q.trueDescription !== undefined && !isNonEmptyString(q.trueDescription))
        || (q.falseDescription !== undefined && !isNonEmptyString(q.falseDescription))) {
        configError('Invalid predicate criteria description');
      }
      questions.push({
        type: 'predicate',
        name: q.name,
        instructions: q.instructions,
        ...(q.trueDescription !== undefined ? { trueDescription: q.trueDescription } : {}),
        ...(q.falseDescription !== undefined ? { falseDescription: q.falseDescription } : {}),
      });
      continue;
    }
    if (q.type === 'choice') {
      if (!Array.isArray(q.choices) || q.choices.length < 2 || q.choices.length > 255) {
        configError('Choice question requires 2..255 unique choices');
      }
      const values = new Set<string>();
      const choices: { value: string; description: string }[] = [];
      for (const opt of q.choices) {
        if (!isPlainObject(opt) || !isSafeRecordKey(opt.value) || !isNonEmptyString(opt.description)) {
          configError('Invalid choice option');
        }
        if (values.has(opt.value)) configError('Duplicate choice option value');
        values.add(opt.value);
        choices.push({ value: opt.value, description: opt.description });
      }
      questions.push({ type: 'choice', name: q.name, instructions: q.instructions, choices });
      continue;
    }
    if (q.type === 'score') {
      if (!Array.isArray(q.levels) || q.levels.length < 2 || q.levels.length > 255) {
        configError('Score question requires 2..255 ordered levels');
      }
      const labels = new Set<string>();
      const levels: { label: string; description?: string; value?: number }[] = [];
      let prevValue = -Infinity;
      for (let i = 0; i < q.levels.length; i++) {
        const level = q.levels[i]!;
        if (!isPlainObject(level) || !isSafeRecordKey(level.label)) configError('Invalid score level label');
        if (level.description !== undefined && !isNonEmptyString(level.description)) {
          configError('Invalid score level description');
        }
        if (level.value !== undefined && !isFiniteNumber(level.value)) {
          configError('Invalid score level numeric value');
        }
        if (labels.has(level.label)) configError('Duplicate score level label');
        labels.add(level.label);
        const resolvedValue = level.value !== undefined ? level.value : i;
        if (resolvedValue <= prevValue) configError('Score level values must be strictly increasing');
        prevValue = resolvedValue;
        levels.push({
          label: level.label,
          ...(level.description !== undefined ? { description: level.description } : {}),
          ...(level.value !== undefined ? { value: level.value } : {}),
        });
      }
      questions.push({ type: 'score', name: q.name, instructions: q.instructions, levels });
      continue;
    }
    configError('Unsupported decision question type');
  }
  return questions;
}

function validateAndCloneParts(input: DecisionInput, clone = true): readonly DecisionInputPart[] {
  const rawParts = normalizeDecisionInput(input);
  if (rawParts.length === 0) configError('Decision input cannot be empty');
  const parts: DecisionInputPart[] = new Array(rawParts.length);
  for (let i = 0; i < rawParts.length; i++) {
    if (!Object.hasOwn(rawParts, i)) configError('Invalid decision input part');
    parts[i] = validateAndCloneInputPart(rawParts[i], clone);
  }
  return parts;
}

function validateDecisionBatchRequestWithClone(
  request: DecisionBatchRequest,
  limitOrOptions: number | DecisionValidationOptions,
  clone: boolean,
): {
  parts: readonly DecisionInputPart[];
  questions: readonly DecisionQuestion[];
  systemInstructions?: DecisionInputTextPart;
} {
  const maxQuestions = typeof limitOrOptions === 'number' ? limitOrOptions : (limitOrOptions.maxQuestions ?? 1000);
  const support = typeof limitOrOptions === 'number' ? undefined : limitOrOptions.support;
  const provider = typeof limitOrOptions === 'number' ? 'Decision' : (limitOrOptions.provider ?? 'Decision');

  const cached = getValidatedBatchEntry(request);
  if (cached !== undefined) {
    if (cached.questions.length > maxQuestions) configError(`Decision batch requires 1..${maxQuestions} questions`);
    if (support) checkPartsAgainstSupport(provider, cached.parts, support, cached.systemInstructions);
    return cached;
  }

  if (!isPlainObject(request)) configError('Decision request must be an object');
  const parts = validateAndCloneParts(request.input, clone);
  const systemInstructions = validateSystemInstructions(request.systemInstructions);
  if (support) checkPartsAgainstSupport(provider, parts, support, systemInstructions);

  const questions = validateDecisionQuestions(request.questions, maxQuestions);
  return { parts, questions, ...(systemInstructions !== undefined ? { systemInstructions } : {}) };
}

export function validateDecisionBatchRequest(
  request: DecisionBatchRequest,
  limitOrOptions: number | DecisionValidationOptions = 1000,
): {
  parts: readonly DecisionInputPart[];
  questions: readonly DecisionQuestion[];
  systemInstructions?: DecisionInputTextPart;
} {
  return validateDecisionBatchRequestWithClone(request, limitOrOptions, true);
}

/** Package-internal read-only validation without deep-cloning nested JSON payloads. */
export function validateDecisionBatchRequestUncloned(
  request: DecisionBatchRequest,
  limitOrOptions: number | DecisionValidationOptions = 1000,
): {
  parts: readonly DecisionInputPart[];
  questions: readonly DecisionQuestion[];
  systemInstructions?: DecisionInputTextPart;
} {
  return validateDecisionBatchRequestWithClone(request, limitOrOptions, false);
}

function cloneValidatedInputPart(part: DecisionInputPart): DecisionInputPart {
  if (part.type === 'json') {
    return {
      type: 'json',
      data: cloneJsonValue(part.data, new Set<object>()) as Readonly<Record<string, unknown>> | readonly Readonly<Record<string, unknown>>[],
    };
  }
  return { ...part };
}

/** Clone questions and instructions for the provider. Reuse input parts when they are already isolated. */
function cloneDecisionBatchForProvider(
  parts: readonly DecisionInputPart[],
  questions: readonly DecisionQuestion[],
  systemInstructions?: DecisionInputTextPart,
  partsAlreadyIsolated = false,
): DecisionBatchRequest {
  const clonedParts = partsAlreadyIsolated ? parts : parts.map(part => cloneValidatedInputPart(part));
  const clonedQuestions = questions.map((q): DecisionQuestion => {
    if (q.type === 'predicate') {
      return {
        type: 'predicate',
        name: q.name,
        instructions: q.instructions,
        ...(q.trueDescription !== undefined ? { trueDescription: q.trueDescription } : {}),
        ...(q.falseDescription !== undefined ? { falseDescription: q.falseDescription } : {}),
      };
    }
    if (q.type === 'choice') {
      return {
        type: 'choice',
        name: q.name,
        instructions: q.instructions,
        choices: q.choices.map(c => ({ value: c.value, description: c.description })),
      };
    }
    return {
      type: 'score',
      name: q.name,
      instructions: q.instructions,
      levels: q.levels.map(l => ({
        label: l.label,
        ...(l.description !== undefined ? { description: l.description } : {}),
        ...(l.value !== undefined ? { value: l.value } : {}),
      })),
    };
  });
  return {
    input: clonedParts,
    questions: clonedQuestions,
    ...(systemInstructions !== undefined ? { systemInstructions: { ...systemInstructions } } : {}),
  };
}

/**
 * Mark validated batches for trusted providers so they can reuse the inputs.
 * Isolate each request passed to a custom provider.
 */
export function prepareBatchForProvider(
  provider: DecisionProvider,
  parts: readonly DecisionInputPart[],
  questions: readonly DecisionQuestion[],
  systemInstructions?: DecisionInputTextPart,
  sharedInput = false,
  partsAlreadyIsolated = false,
  fullQuestionNames?: ReadonlySet<string>,
): DecisionBatchRequest {
  if (isTrustedInternalProvider(provider)) {
    const req: DecisionBatchRequest = {
      input: parts,
      questions,
      ...(systemInstructions !== undefined ? { systemInstructions } : {}),
    };
    BATCH_METADATA.set(req, {
      kind: 'request',
      shared: sharedInput,
      parts,
      questions,
      ...(systemInstructions !== undefined ? { systemInstructions } : {}),
      ...(fullQuestionNames !== undefined ? { fullQuestionNames } : {}),
    });
    return req;
  }
  return cloneDecisionBatchForProvider(parts, questions, systemInstructions, !sharedInput && partsAlreadyIsolated);
}

/**
 * Normalize input for the advice commitment, preserving its shape as a string, JSON part or array of parts.
 */
export function normalizeCommittedDecisionInput(material: DecisionInput, clone = true): DecisionInput {
  if (typeof material === 'string') return material;
  const parts = validateAndCloneParts(material, clone);
  return Array.isArray(material) ? parts : (parts[0]! as DecisionInputJsonPart);
}

export function assertSupportedModalities(
  provider: string,
  input: DecisionInput,
  support: DecisionModalitySupport & { image: boolean; media: boolean },
  systemInstructions?: DecisionInputTextPart,
): readonly DecisionInputPart[] {
  const parts = validateAndCloneParts(input);
  checkPartsAgainstSupport(provider, parts, support, systemInstructions);
  return parts;
}

function validateProbabilityMap(
  raw: unknown,
  errorCode: AgentErrorCode,
  message: string,
  allowedKeys?: ReadonlySet<string>,
  clone = true,
): Readonly<Record<string, number>> {
  if (!isPlainObject(raw)) throw new AvaAgentError(errorCode, message);
  const out: Record<string, number> | undefined = clone ? {} : undefined;
  let count = 0;
  let sum = 0;
  for (const key in raw) {
    if (!Object.hasOwn(raw, key)) continue;
    const value = raw[key];
    if (!isSafeRecordKey(key) || (allowedKeys !== undefined && !allowedKeys.has(key)) || !isValidConfidence(value)) {
      throw new AvaAgentError(errorCode, message);
    }
    const normalized = normZero(value);
    sum += normalized;
    if (out) out[key] = normalized;
    count++;
  }
  if (count === 0 || sum > 1 + PROBABILITY_SUM_TOLERANCE) throw new AvaAgentError(errorCode, message);
  return out ?? (raw as Readonly<Record<string, number>>);
}

export function isContradictoryChoice(
  choice: string,
  probabilities: Readonly<Record<string, number>>,
  totalOptions?: number,
): boolean {
  if (!Object.hasOwn(probabilities, choice)) return true;
  const chosenProb = probabilities[choice]!;
  let maxProb = -1;
  let sum = 0;
  let reportedCount = 0;
  for (const key in probabilities) {
    if (!Object.hasOwn(probabilities, key)) continue;
    const p = probabilities[key]!;
    if (p > maxProb) maxProb = p;
    sum += p;
    reportedCount++;
  }
  if (sum <= 0 || chosenProb < maxProb - 1e-9) return true;
  if (totalOptions !== undefined && reportedCount < totalOptions) {
    const omitted = totalOptions - reportedCount;
    const unassigned = Math.max(0, 1 - sum);
    if (chosenProb < unassigned / omitted - 1e-9) return true;
  }
  return false;
}

export function validateChoiceProbabilities(
  raw: unknown,
  choice: string,
  errorCode: AgentErrorCode,
  message: string,
  options: {
    readonly allowedKeys?: ReadonlySet<string>;
    readonly totalOptions?: number;
    readonly format?: 'map' | 'array' | 'map-or-array';
    readonly clone?: boolean;
    readonly contradictoryMessage?: string;
  } = {},
): Readonly<Record<string, number>> {
  const { allowedKeys, format = 'map', clone = true, contradictoryMessage = message } = options;
  const totalOptions = options.totalOptions ?? allowedKeys?.size;
  let probabilities: Readonly<Record<string, number>>;
  if (Array.isArray(raw)) {
    if (format === 'map' || raw.length === 0) throw new AvaAgentError(errorCode, message);
    const map: Record<string, number> = {};
    let sum = 0;
    for (let i = 0; i < raw.length; i++) {
      if (!Object.hasOwn(raw, i)) throw new AvaAgentError(errorCode, message);
      const entry: unknown = raw[i];
      if (!isPlainObject(entry) || !isSafeRecordKey(entry.value)
        || (allowedKeys !== undefined && !allowedKeys.has(entry.value))
        || Object.hasOwn(map, entry.value) || !isValidConfidence(entry.probability)) {
        throw new AvaAgentError(errorCode, message);
      }
      const prob = normZero(entry.probability);
      sum += prob;
      map[entry.value] = prob;
    }
    if (sum > 1 + PROBABILITY_SUM_TOLERANCE) throw new AvaAgentError(errorCode, message);
    probabilities = map;
  } else {
    if (format === 'array') throw new AvaAgentError(errorCode, message);
    probabilities = validateProbabilityMap(raw, errorCode, message, allowedKeys, clone);
  }
  if (isContradictoryChoice(choice, probabilities, totalOptions)) {
    throw new AvaAgentError(errorCode, contradictoryMessage);
  }
  return probabilities;
}

export function validateChoiceAndProbabilities(
  choice: unknown,
  rawProbabilities: unknown,
  allowedKeys: ReadonlySet<string>,
  options: {
    readonly format?: 'map' | 'array' | 'map-or-array';
    readonly invalidChoiceMessage: string;
    readonly invalidProbabilitiesMessage: string;
    readonly contradictoryMessage?: string;
  },
): { readonly choice: string; readonly probabilities?: Readonly<Record<string, number>> } {
  if (typeof choice !== 'string' || !allowedKeys.has(choice)) {
    invalidResponse(options.invalidChoiceMessage);
  }
  const probabilities = rawProbabilities !== undefined
    ? validateChoiceProbabilities(
        rawProbabilities,
        choice,
        'invalid_response',
        options.invalidProbabilitiesMessage,
        {
          allowedKeys,
          format: options.format ?? 'map',
          contradictoryMessage: options.contradictoryMessage ?? options.invalidProbabilitiesMessage,
        },
      )
    : undefined;
  return { choice, ...(probabilities !== undefined ? { probabilities } : {}) };
}

export function isContradictoryScore(
  score: number,
  levelIndex: number,
  label: string,
  probabilities: readonly ScoreLevelProbability[] | undefined,
  question?: ScoreQuestion,
): boolean {
  if (question) {
    const maxIdx = question.levels.length - 1;
    const tol = scoreTolerance(question);
    const vCur = scoreLevelValue(question, levelIndex);
    const lowMid = levelIndex > 0 ? scoreLevelValue(question, levelIndex - 1) * 0.5 + vCur * 0.5 : -Infinity;
    const highMid = levelIndex < maxIdx ? vCur * 0.5 + scoreLevelValue(question, levelIndex + 1) * 0.5 : Infinity;
    const inVoronoi = score >= lowMid - tol && score <= highMid + tol;
    if (probabilities === undefined) return !inVoronoi;

    const labelToIndex = new Map<string, number>();
    for (let i = 0; i < question.levels.length; i++) labelToIndex.set(question.levels[i]!.label, i);
    let chosenProb: number | undefined;
    let maxProb = -1;
    let weightSum = 0;
    let sumIdxProb = 0;
    for (const entry of probabilities) {
      const idx = labelToIndex.get(entry.label);
      if (idx === undefined) return true;
      if (entry.label === label) chosenProb = entry.probability;
      if (entry.probability > maxProb) maxProb = entry.probability;
      weightSum += entry.probability;
      sumIdxProb += idx * entry.probability;
    }
    if (chosenProb === undefined || weightSum <= 0) return true;
    const isMode = chosenProb >= maxProb - 1e-9;
    if (probabilities.length === question.levels.length || Math.abs(weightSum - 1) <= 1e-6) {
      const weightedIdx = sumIdxProb / weightSum;
      const matchesExpectedIdx = Math.abs(weightedIdx - levelIndex) <= 0.5 + 1e-6;
      if (!matchesExpectedIdx && !isMode) return true;
      if (!inVoronoi) {
        const weightedScore = meanBy(probabilities, e => e.value, e => e.probability / weightSum);
        const scoreTol = Math.max(tol, Math.abs(weightedScore) * 1e-9);
        if (!matchesExpectedIdx || Math.abs(score - weightedScore) > scoreTol) return true;
      }
      return false;
    }
    if (!inVoronoi) return true;
    const unassigned = Math.max(0, 1 - weightSum);
    const denom = weightSum + unassigned;
    const minWeightedIdx = sumIdxProb / denom;
    const maxWeightedIdx = (sumIdxProb + maxIdx * unassigned) / denom;
    const matchesPossibleExpectedIdx = levelIndex >= minWeightedIdx - 0.5 - 1e-6 && levelIndex <= maxWeightedIdx + 0.5 + 1e-6;
    return !matchesPossibleExpectedIdx && !isMode;
  }

  if (probabilities === undefined) return false;
  const sorted = [...probabilities].sort((a, b) => a.value - b.value);
  for (let i = 1; i < sorted.length; i++) {
    if (sorted[i]!.value <= sorted[i - 1]!.value) return true;
  }
  const maxPossibleLevelIndex = 254;
  const labelPos = sorted.findIndex(e => e.label === label);
  if (labelPos < 0 || levelIndex < labelPos || levelIndex + (sorted.length - 1 - labelPos) > maxPossibleLevelIndex) {
    return true;
  }
  const minVal = sorted[0]!.value;
  const maxVal = sorted[sorted.length - 1]!.value;
  const tol = 1e-6;
  if (levelIndex === 0 && score < minVal - tol) return true;
  if (levelIndex === maxPossibleLevelIndex && score > maxVal + tol) return true;

  const vCur = sorted[labelPos]!.value;
  const lowMid = labelPos > 0 ? sorted[labelPos - 1]!.value * 0.5 + vCur * 0.5 : -Infinity;
  const highMid = labelPos < sorted.length - 1 ? vCur * 0.5 + sorted[labelPos + 1]!.value * 0.5 : Infinity;
  const inVoronoi = score >= lowMid - tol && score <= highMid + tol;

  let maxProb = -1;
  let weightSum = 0;
  let minSumIdxProb = 0;
  let maxSumIdxProb = 0;
  for (let i = 0; i < sorted.length; i++) {
    const p = sorted[i]!.probability;
    if (p > maxProb) maxProb = p;
    weightSum += p;
    const minIdx = i < labelPos ? i : levelIndex + (i - labelPos);
    const maxIdx = i <= labelPos
      ? levelIndex - (labelPos - i)
      : maxPossibleLevelIndex - (sorted.length - 1 - i);
    minSumIdxProb += minIdx * p;
    maxSumIdxProb += maxIdx * p;
  }
  if (weightSum <= 0) return true;
  const unassigned = Math.max(0, 1 - weightSum);
  const isMode = sorted[labelPos]!.probability >= maxProb - 1e-9;
  const denom = weightSum + unassigned;
  const minWeightedIdx = minSumIdxProb / denom;
  const maxWeightedIdx = (maxSumIdxProb + maxPossibleLevelIndex * unassigned) / denom;
  const matchesPossibleExpectedIdx = levelIndex >= minWeightedIdx - 0.5 - 1e-6
    && levelIndex <= maxWeightedIdx + 0.5 + 1e-6;
  if (!matchesPossibleExpectedIdx && !isMode) return true;
  if (!inVoronoi) {
    if (sorted.length < 2) return true;
    const minFullWeightedIdx = minSumIdxProb / weightSum;
    const maxFullWeightedIdx = maxSumIdxProb / weightSum;
    const matchesFullExpectedIdx = levelIndex >= minFullWeightedIdx - 0.5 - 1e-6
      && levelIndex <= maxFullWeightedIdx + 0.5 + 1e-6;
    const weightedScore = meanBy(sorted, e => e.value, e => e.probability / weightSum);
    const scoreTol = Math.max(tol, Math.abs(weightedScore) * 1e-9);
    if (!matchesFullExpectedIdx || Math.abs(score - weightedScore) > scoreTol) return true;
  }
  return false;
}

export function validateScoreProbabilities(
  raw: unknown,
  errorCode: AgentErrorCode,
  message: string,
  options: { readonly question?: ScoreQuestion; readonly strictKeys?: boolean; readonly clone?: boolean } = {},
): ScoreLevelProbability[] {
  if (!Array.isArray(raw) || raw.length === 0) throw new AvaAgentError(errorCode, message);
  const { question, strictKeys = false, clone = true } = options;
  let levelByLabel: Map<string, number> | undefined;
  let valueTol = 1e-6;
  if (question) {
    valueTol = scoreTolerance(question);
    levelByLabel = new Map<string, number>();
    for (let i = 0; i < question.levels.length; i++) {
      levelByLabel.set(question.levels[i]!.label, scoreLevelValue(question, i));
    }
  }
  const seenLabels = new Set<string>();
  const out: ScoreLevelProbability[] | undefined = clone ? [] : undefined;
  let sum = 0;
  for (let i = 0; i < raw.length; i++) {
    if (!Object.hasOwn(raw, i)) throw new AvaAgentError(errorCode, message);
    const entry = raw[i];
    if (!isPlainObject(entry)
      || (strictKeys && !hasOnlyKeys(entry, SCORE_PROBABILITY_KEYS))
      || !isSafeRecordKey(entry.label)
      || seenLabels.has(entry.label)
      || !isFiniteNumber(entry.value)
      || !isValidConfidence(entry.probability)) {
      throw new AvaAgentError(errorCode, message);
    }
    if (levelByLabel !== undefined) {
      const expectedValue = levelByLabel.get(entry.label);
      if (expectedValue === undefined || Math.abs(entry.value - expectedValue) > valueTol) {
        throw new AvaAgentError(errorCode, message);
      }
    }
    seenLabels.add(entry.label);
    const probability = normZero(entry.probability);
    sum += probability;
    if (out) out.push({ label: entry.label, value: normZero(entry.value), probability });
  }
  if (sum > 1 + PROBABILITY_SUM_TOLERANCE) throw new AvaAgentError(errorCode, message);
  return out ?? (raw as ScoreLevelProbability[]);
}

export function computeTopMargin(
  probabilities: Readonly<Record<string, number>> | readonly number[] | undefined,
  totalCount?: number,
): number | undefined {
  if (!probabilities) return undefined;
  if (Array.isArray(probabilities)) return computeTopMarginBy(probabilities, v => v, totalCount);
  const record = probabilities as Readonly<Record<string, number>>;
  return computeTopMarginBy(Object.keys(record), k => record[k], totalCount);
}

export function computeTopMarginBy<T>(
  items: readonly T[] | undefined,
  getProbability: (item: T) => unknown,
  totalCount?: number,
): number | undefined {
  if (!items || items.length < 2) return undefined;
  if (totalCount !== undefined && !isSafeIntInRange(totalCount, items.length)) return undefined;
  let first = -1;
  let second = -1;
  let sum = 0;
  for (let i = 0; i < items.length; i++) {
    const v = getProbability(items[i]!);
    if (!isValidConfidence(v)) return undefined;
    sum += v;
    if (v >= first) {
      second = first;
      first = v;
    } else if (v > second) {
      second = v;
    }
  }
  if (sum > 1 + PROBABILITY_SUM_TOLERANCE) return undefined;
  const effectiveSecond = totalCount !== undefined && items.length < totalCount
    ? Math.max(second, Math.max(0, 1 - sum))
    : second;
  return round12(Math.max(0, first - effectiveSecond));
}

function scoreRange(question: ScoreQuestion): { min: number; max: number } {
  const min = scoreLevelValue(question, 0);
  const max = scoreLevelValue(question, question.levels.length - 1);
  return { min, max };
}

function scoreTolerance(question: ScoreQuestion): number {
  const { min, max } = scoreRange(question);
  const span = max - min;
  return Number.isFinite(span) ? Math.min(1e-6, span * 1e-6) : 1e-6;
}

/**
 * Map a provider's 0-based continuous score (in [0, levels.length - 1]) and optional per-level probabilities
 * onto the caller's declared ordered ScoreLevel values (e.g. [1..5] or [10, 50, 100]).
 */
export function mapZeroBasedScoreAnswer(
  provider: string,
  question: ScoreQuestion,
  rawZeroBasedScore: number,
  confidence: number | undefined,
  indexedProbs: readonly { index: number; probability: number }[] | undefined,
  meta: { responseId?: string; servedModel?: string },
): ScoreAnswer {
  const maxIdx = question.levels.length - 1;
  if (!isFiniteNumber(rawZeroBasedScore) || rawZeroBasedScore < -1e-6 || rawZeroBasedScore > maxIdx + 1e-6) {
    invalidResponse(`${provider} provider returned out-of-range score`);
  }
  if (confidence !== undefined && !isValidConfidence(confidence)) {
    invalidResponse(`${provider} provider returned invalid score confidence`);
  }

  let probabilities: ScoreLevelProbability[] | undefined;
  let mappedScore: number;

  const isDefaultScale = question.levels.every((_, i) => scoreLevelValue(question, i) === i);
  const clamped = Math.min(maxIdx, Math.max(0, rawZeroBasedScore));
  const levelIndex = Math.min(maxIdx, Math.max(0, Math.round(clamped)));

  if (indexedProbs !== undefined) {
    if (indexedProbs.length === 0) invalidResponse(`${provider} provider returned empty score probabilities`);
    const seen = new Set<number>();
    probabilities = [];
    let weightSum = 0;
    let sumIdxProb = 0;
    for (const entry of indexedProbs) {
      if (entry === undefined || !Number.isInteger(entry.index) || entry.index < 0 || entry.index > maxIdx
        || seen.has(entry.index) || !isValidConfidence(entry.probability)) {
        invalidResponse(`${provider} provider returned invalid score probability entry`);
      }
      seen.add(entry.index);
      const value = scoreLevelValue(question, entry.index);
      weightSum += entry.probability;
      sumIdxProb += entry.index * entry.probability;
      probabilities.push({ label: question.levels[entry.index]!.label, value, probability: entry.probability });
    }
    if (weightSum > 1 + PROBABILITY_SUM_TOLERANCE) {
      invalidResponse(`${provider} provider returned invalid score probabilities`);
    }
    if (isDefaultScale) {
      mappedScore = round12(clamped);
    } else if (
      weightSum > 0
      && (seen.size === question.levels.length || Math.abs(weightSum - 1) <= 1e-6)
      && Math.abs(sumIdxProb / weightSum - levelIndex) <= 0.5 + 1e-6
    ) {
      mappedScore = meanBy(probabilities, entry => entry.value, entry => entry.probability / weightSum);
    } else {
      mappedScore = interpolateZeroBasedScore(question, clamped);
    }
  } else {
    mappedScore = isDefaultScale ? round12(clamped) : interpolateZeroBasedScore(question, clamped);
  }

  const label = question.levels[levelIndex]!.label;
  if (probabilities !== undefined && isContradictoryScore(mappedScore, levelIndex, label, probabilities, question)) {
    invalidResponse(`${provider} provider returned contradictory score and probabilities`);
  }

  return {
    kind: 'score',
    name: question.name,
    score: mappedScore,
    levelIndex,
    label,
    ...(confidence !== undefined ? { confidence } : {}),
    ...(probabilities !== undefined ? { probabilities } : {}),
    ...meta,
  };
}

function interpolateZeroBasedScore(question: ScoreQuestion, clamped: number): number {
  const maxIdx = question.levels.length - 1;
  const lo = Math.floor(clamped);
  const hi = Math.min(maxIdx, Math.ceil(clamped));
  const vLo = scoreLevelValue(question, lo);
  const vHi = scoreLevelValue(question, hi);
  const t = clamped - lo;
  if (t <= 0 || vLo === vHi) return vLo === 0 ? 0 : vLo;
  if (t >= 1) return vHi === 0 ? 0 : vHi;
  const loBound = Math.min(vLo, vHi);
  const hiBound = Math.max(vLo, vHi);
  const span = vHi - vLo;
  const raw = Number.isFinite(span) ? vLo + span * t : vLo * (1 - t) + vHi * t;
  const candidate = (hiBound - loBound) >= 1e-6 ? round12(raw) : raw;
  const bounded = Math.min(hiBound, Math.max(loBound, candidate));
  return bounded === 0 ? 0 : bounded;
}

export function extractResponseMeta(
  provider: string,
  response: Record<string, unknown>,
  strict = false,
): { responseId?: string; servedModel?: string } {
  const metaErr: () => never = () => invalidResponse(`${provider} provider returned invalid response metadata`);
  const pickId = (val: unknown): string | undefined => {
    if (val === undefined) return undefined;
    if (!strict && val === null) return undefined;
    if (typeof val !== 'string') metaErr();
    if (val.length === 0) return strict ? metaErr() : undefined;
    return val;
  };
  const responseId = strict ? pickId(response.id) : (pickId(response.id) ?? pickId(response.responseId));
  const rawModel = strict ? response.model : (response.model !== undefined ? response.model : response.modelVersion);
  if (rawModel !== undefined && (typeof rawModel !== 'string' || rawModel.length === 0)) metaErr();
  return {
    ...(responseId !== undefined ? { responseId } : {}),
    ...(rawModel !== undefined ? { servedModel: rawModel } : {}),
  };
}

function pickNonNeg(raw: Record<string, unknown>, ...keys: string[]): number | undefined {
  for (const k of keys) {
    const v = raw[k];
    if (typeof v === 'number') return Number.isSafeInteger(v) && v >= 0 ? normZero(v) : undefined;
  }
  return undefined;
}

export function extractDecisionUsage(raw: unknown): DecisionUsage | undefined {
  if (!isPlainObject(raw)) return undefined;
  const usage: Record<string, number> = {};
  let count = 0;
  const set = (key: string, value: number | undefined) => {
    if (value !== undefined) { usage[key] = value; count++; }
  };
  set('inputTokens', pickNonNeg(raw, 'input_tokens', 'total_input_tokens', 'totalInputTokens', 'promptTokenCount', 'prompt_tokens', 'prompt_eval_count'));
  set('outputTokens', pickNonNeg(raw, 'output_tokens', 'total_output_tokens', 'totalOutputTokens', 'candidatesTokenCount', 'completion_tokens', 'eval_count'));
  set('totalTokens', pickNonNeg(raw, 'total_tokens', 'totalTokenCount'));

  const inputDetails = isPlainObject(raw.input_tokens_details) ? raw.input_tokens_details : undefined;
  const promptDetails = isPlainObject(raw.prompt_tokens_details) ? raw.prompt_tokens_details : undefined;
  const cached = inputDetails && typeof inputDetails.cached_tokens === 'number'
    ? pickNonNeg(inputDetails, 'cached_tokens')
    : promptDetails && typeof promptDetails.cached_tokens === 'number'
      ? pickNonNeg(promptDetails, 'cached_tokens')
      : pickNonNeg(raw, 'total_cached_tokens', 'totalCachedTokens', 'cachedContentTokenCount', 'cache_read_input_tokens');
  set('cachedTokens', cached);

  const cacheWrite = inputDetails && typeof inputDetails.cache_write_tokens === 'number'
    ? pickNonNeg(inputDetails, 'cache_write_tokens')
    : pickNonNeg(raw, 'cache_creation_input_tokens');
  set('cacheWriteTokens', cacheWrite);
  return count > 0 ? usage as DecisionUsage : undefined;
}

function cleanUsageObject(
  raw: unknown,
  strictKeys: boolean,
  errorCode: AgentErrorCode,
  invalidObjMsg: string,
  invalidFieldMsg: (key: string) => string,
): DecisionUsage | undefined {
  if (!isPlainObject(raw)) throw new AvaAgentError(errorCode, invalidObjMsg);
  const clean: Record<string, number> = {};
  let count = 0;
  for (const k of (strictKeys ? Object.keys(raw) : USAGE_KEYS)) {
    if (!strictKeys && (!Object.hasOwn(raw, k) || raw[k] === undefined)) continue;
    const v = raw[k];
    if ((strictKeys && !USAGE_KEYS.has(k)) || !isSafeIntInRange(v, 0)) {
      throw new AvaAgentError(errorCode, invalidFieldMsg(k));
    }
    clean[k] = normZero(v);
    count++;
  }
  return count > 0 ? clean as DecisionUsage : undefined;
}

export function assertValidUsage(
  rawUsage: unknown,
  errorCode: AgentErrorCode = 'invalid_advice',
): DecisionUsage {
  const clean = cleanUsageObject(
    rawUsage,
    true,
    errorCode,
    'Invalid usage object in serialized payload',
    () => 'Invalid usage field in serialized payload',
  );
  if (!clean) throw new AvaAgentError(errorCode, 'Empty usage object in serialized payload');
  return clean;
}

/**
 * Validate known usage fields and discard extras. Return undefined when no usage fields remain.
 * Reject malformed known fields with invalid_response.
 */
function normalizeDecisionUsage(provider: string, raw: unknown): DecisionUsage | undefined {
  if (raw === undefined) return undefined;
  return cleanUsageObject(
    raw,
    false,
    'invalid_response',
    `${provider} provider returned invalid usage object`,
    key => `${provider} provider returned invalid usage field "${key}"`,
  );
}

/** Race the promise against cancellation and remove the abort listener after either settles. */
export async function raceWithAbort<T>(
  signal: AbortSignal | undefined,
  run: () => Promise<T>,
  onAbortError: (sig: AbortSignal) => unknown,
): Promise<T> {
  if (!signal) return run();
  if (signal.aborted) throw onAbortError(signal);
  const pending = run();
  pending.catch(() => {});
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(onAbortError(signal));
    if (signal.aborted) { onAbort(); return; }
    signal.addEventListener('abort', onAbort, { once: true });
    pending.then(
      value => { signal.removeEventListener('abort', onAbort); resolve(value); },
      error => { signal.removeEventListener('abort', onAbort); reject(error); },
    );
  });
}

/** Extract telemetry metadata, validate provider/input objects, and emit safe error telemetry on failure. */
export async function runWithAgentTelemetry<T>(
  provider: unknown,
  input: unknown,
  defaultObserver: ((event: AgentTelemetryEvent) => void) | undefined,
  invalidMessage: string,
  run: (ctx: {
    providerId: string;
    model: string;
    configurationId: string;
    safeInput: Record<string, unknown>;
    observer: ((event: AgentTelemetryEvent) => void) | undefined;
    startedAt: number;
  }) => Promise<T>,
): Promise<T> {
  const startedAt = Date.now();
  const safeProvider = isObject(provider) ? provider : undefined;
  const safeInput = isPlainObject(input) ? input : undefined;
  const providerId = typeof safeProvider?.id === 'string' ? safeProvider.id : '';
  const model = typeof safeProvider?.model === 'string' ? safeProvider.model : '';
  const configurationId = typeof safeInput?.configurationId === 'string' ? safeInput.configurationId : '';
  const observer = (typeof safeInput?.onEvent === 'function' ? safeInput.onEvent as (event: AgentTelemetryEvent) => void : undefined) ?? defaultObserver;

  try {
    if (!safeProvider || !safeInput) {
      throw new AvaAgentError('invalid_configuration', invalidMessage);
    }
    return await run({ providerId, model, configurationId, safeInput, observer, startedAt });
  } catch (error) {
    emitSafeTelemetry(observer, {
      outcome: 'error',
      provider: providerId,
      model,
      configurationId,
      durationMs: Math.max(0, Date.now() - startedAt),
      errorCode: error instanceof AvaAgentError ? error.code : 'transport_error',
    });
    throw error;
  }
}

/** Enforce cancellation and a timeout for an asynchronous operation. */
export async function runWithTimeout<T>(
  signal: AbortSignal | undefined,
  timeoutMs: number | undefined,
  run: (effectiveSignal?: AbortSignal) => Promise<T>,
  message = 'Agent provider request failed',
): Promise<T> {
  if (signal?.aborted) throw providerFailure(undefined, signal, message);
  if (timeoutMs === undefined) {
    return signal
      ? raceWithAbort(signal, () => Promise.resolve().then(() => {
        if (signal.aborted) throw providerFailure(undefined, signal, message);
        return run(signal);
      }), sig => providerFailure(undefined, sig, message))
      : run(signal);
  }

  const controller = new AbortController();
  let timedOut = false;
  const onOuterAbort = () => controller.abort(signal?.reason);
  if (signal) signal.addEventListener('abort', onOuterAbort, { once: true });
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort(new DOMException('Operation timed out', 'TimeoutError'));
  }, timeoutMs);

  const abortError = (): unknown => {
    if (signal?.aborted) return providerFailure(undefined, signal, message);
    if (timedOut) return new AvaAgentError('timeout', `${message} (timed out)`);
    return undefined;
  };
  const resolveAbortError = (sig: AbortSignal) => abortError() ?? providerFailure(undefined, sig, message);

  try {
    const result = await raceWithAbort(
      controller.signal,
      () => Promise.resolve().then(() => {
        if (signal?.aborted || controller.signal.aborted) throw resolveAbortError(controller.signal);
        return run(controller.signal);
      }),
      resolveAbortError,
    );
    const err = abortError();
    if (err) throw err;
    return result;
  } catch (error) {
    const err = abortError();
    if (err) throw err;
    throw error;
  } finally {
    clearTimeout(timer);
    if (signal) signal.removeEventListener('abort', onOuterAbort);
  }
}

/**
 * Map errors from the provider or transport callback to SDK errors with a fixed message.
 * Run SDK validation outside this wrapper to retain its diagnostics.
 */
export async function invokeUntrusted<T>(
  provider: string,
  signal: AbortSignal | undefined,
  timeoutMs: number | undefined,
  call: (effectiveSignal?: AbortSignal) => PromiseLike<T> | Promise<T>,
  preserveTrustedTransportError = false,
): Promise<T> {
  const safeMsg = `${provider} provider failed`;
  return runWithTimeout(signal, timeoutMs, async (effectiveSignal) => {
    try {
      if (effectiveSignal?.aborted) throw new Error('aborted');
      const result = await call(effectiveSignal);
      if (effectiveSignal?.aborted) throw new Error('aborted');
      return result;
    } catch (error) {
      if (preserveTrustedTransportError && !effectiveSignal?.aborted
        && error instanceof AvaAgentError && TRUSTED_TRANSPORT_ERRORS.has(error)) {
        throw error;
      }
      throw providerFailure(error, effectiveSignal, safeMsg);
    }
  }, safeMsg);
}

export async function sanitisedEvaluate<T>(
  provider: string,
  signal: AbortSignal | undefined,
  run: () => Promise<T>,
): Promise<T> {
  return invokeUntrusted(provider, signal, undefined, run);
}

function validateHttpBaseUrl(
  provider: string,
  baseUrl: string,
  allowInsecureHttp = false,
): string {
  if (!isNonEmptyString(baseUrl)) configError(`${provider} provider requires a valid baseUrl`);
  const trimmed = baseUrl.trim();
  if (/[\x00-\x1f\x7f]/.test(baseUrl) || /[\s\x00-\x1f\x7f]/.test(trimmed)) {
    configError(`${provider} baseUrl must not contain whitespace or control characters`);
  }
  let parsed: URL;
  try { parsed = new URL(trimmed); } catch { configError(`${provider} provider received invalid baseUrl`); }
  const schemeEnd = trimmed.indexOf('://');
  const afterScheme = schemeEnd >= 0 ? trimmed.slice(schemeEnd + 3) : '';
  const firstSlash = afterScheme.indexOf('/');
  const authority = firstSlash >= 0 ? afterScheme.slice(0, firstSlash) : afterScheme;
  if (parsed.username || parsed.password || authority.includes('@') || trimmed.includes('?') || trimmed.includes('#')) {
    configError(`${provider} baseUrl must not include credentials, query, or fragment`);
  }
  const isHttps = parsed.protocol === 'https:';
  const isHttp = parsed.protocol === 'http:';
  const isLoopback = LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  if (!isHttps && !(isHttp && (isLoopback || allowInsecureHttp))) {
    configError(`${provider} baseUrl requires https:// (or loopback http://; pass allowInsecureHttp: true for private LAN/Docker http://)`);
  }
  return `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '');
}

function validateCustomHeaders(
  provider: string,
  custom: unknown,
  protectedLowerNames: ReadonlySet<string>,
): Record<string, string> {
  if (custom === undefined) return {};
  if (!isPlainObject(custom)) configError(`${provider} headers must be a plain object`);
  const seenLower = new Set<string>();
  const out: Record<string, string> = {};
  for (const [rawKey, rawValue] of Object.entries(custom)) {
    const lower = rawKey.toLowerCase();
    if (!isSafeRecordKey(rawKey) || !isSafeRecordKey(lower) || !HEADER_NAME.test(rawKey)) {
      configError(`${provider} received invalid HTTP header name`);
    }
    if (typeof rawValue !== 'string' || UNSAFE_HEADER_CHARS.test(rawValue)) {
      configError(`${provider} received invalid HTTP header value`);
    }
    if (FORBIDDEN_CUSTOM_HEADERS.has(lower) || protectedLowerNames.has(lower) || seenLower.has(lower)) {
      configError(`${provider} custom headers cannot override protected or duplicate headers`);
    }
    seenLower.add(lower);
    out[lower] = rawValue;
  }
  return out;
}

function assertValidTraceList(
  kind: 'tiers' | 'members',
  rawList: unknown,
  errorCode: AgentErrorCode,
  depth: number,
  clone = true,
): { readonly items: readonly Record<string, unknown>[]; readonly height: number } {
  const isTier = kind === 'tiers';
  const allowedKeys = isTier ? TIER_TRACE_KEYS : MEMBER_TRACE_KEYS;
  const label = isTier ? 'tier' : 'member';
  if (depth >= MAX_TRACE_DEPTH || !Array.isArray(rawList) || rawList.length === 0) {
    throw new AvaAgentError(errorCode, `Invalid ${kind} list in receipt`);
  }
  const cloned: Record<string, unknown>[] | undefined = clone ? [] : undefined;
  let maxChildHeight = 0;
  for (const item of rawList) {
    if (!isPlainObject(item) || !hasOnlyKeys(item, allowedKeys)
      || typeof item.provider !== 'string' || !item.provider.trim()
      || typeof item.model !== 'string' || !item.model.trim()
      || !Array.isArray(item.questions) || item.questions.length === 0 || !everyDenseElement(item.questions, isSafeRecordKey)) {
      throw new AvaAgentError(errorCode, `Invalid ${label} trace entry in receipt`);
    }
    assertValidOptionalMeta(item, errorCode, `Invalid ${label} trace entry in receipt`);
    const hasNoExecutionPayload = item.servedModel === undefined && item.responseId === undefined
      && item.tiers === undefined && item.members === undefined;
    if (isTier) {
      if ((item.skippedReason !== undefined
          && (typeof item.skippedReason !== 'string' || !VALID_SKIPPED_REASONS.has(item.skippedReason as DecisionSkippedReason)))
        || (item.errorCode !== undefined && (typeof item.errorCode !== 'string' || !VALID_TIER_ERROR_CODES.has(item.errorCode)))
        || (item.skippedReason !== undefined && item.errorCode !== undefined)
        || ((item.skippedReason !== undefined || item.errorCode !== undefined) && !hasNoExecutionPayload)
        || (item.escalatedQuestions !== undefined
          && (!Array.isArray(item.escalatedQuestions) || !everyDenseElement(item.escalatedQuestions, isSafeRecordKey)))
        || (item.errorCode !== undefined && (!Array.isArray(item.escalatedQuestions) || item.escalatedQuestions.length === 0))) {
        throw new AvaAgentError(errorCode, 'Invalid tier trace entry in receipt');
      }
    } else {
      if (typeof item.status !== 'string' || !VALID_MEMBER_STATUSES.has(item.status)) {
        throw new AvaAgentError(errorCode, 'Invalid member trace entry in receipt');
      }
      if (item.status === 'skipped') {
        if (typeof item.skippedReason !== 'string' || !VALID_SKIPPED_REASONS.has(item.skippedReason as DecisionSkippedReason)
          || item.errorCode !== undefined || !hasNoExecutionPayload) {
          throw new AvaAgentError(errorCode, 'Invalid skipped member trace entry in receipt');
        }
      } else if (item.status === 'failed') {
        if (typeof item.errorCode !== 'string' || !VALID_TIER_ERROR_CODES.has(item.errorCode)
          || item.skippedReason !== undefined || !hasNoExecutionPayload) {
          throw new AvaAgentError(errorCode, 'Invalid failed member trace entry in receipt');
        }
      } else if (item.skippedReason !== undefined || item.errorCode !== undefined) {
        throw new AvaAgentError(errorCode, 'Invalid voted member trace entry in receipt');
      }
    }
    const nestedTiers = item.tiers !== undefined ? assertValidTraceList('tiers', item.tiers, errorCode, depth + 1, clone) : undefined;
    const nestedMembers = item.members !== undefined ? assertValidTraceList('members', item.members, errorCode, depth + 1, clone) : undefined;
    if (nestedTiers && nestedTiers.height > maxChildHeight) maxChildHeight = nestedTiers.height;
    if (nestedMembers && nestedMembers.height > maxChildHeight) maxChildHeight = nestedMembers.height;
    if (cloned) {
      const entry: Record<string, unknown> = {};
      for (const k of Object.keys(item)) {
        if (item[k] === undefined) continue;
        if (k === 'questions') defineOwn(entry, k, [...item.questions]);
        else if (k === 'escalatedQuestions') defineOwn(entry, k, [...(item.escalatedQuestions as string[])]);
        else if (k === 'tiers') defineOwn(entry, k, nestedTiers!.items);
        else if (k === 'members') defineOwn(entry, k, nestedMembers!.items);
        else defineOwn(entry, k, item[k]);
      }
      cloned.push(entry);
    }
  }
  return { items: cloned ?? (rawList as readonly Record<string, unknown>[]), height: 1 + maxChildHeight };
}

/** Validate (and optionally clone) nested tier traces while preserving own-key insertion order (for v1 digest stability). */
export function assertValidTierTraces(
  rawTiers: unknown,
  errorCode: AgentErrorCode = 'invalid_advice',
  depth = 0,
  clone = true,
): readonly DecisionTierTrace[] {
  return assertValidTraceList('tiers', rawTiers, errorCode, depth, clone).items as unknown as readonly DecisionTierTrace[];
}

/** Validate (and optionally clone) nested committee member traces while preserving own-key insertion order (for v1 digest stability). */
export function assertValidMemberTraces(
  rawMembers: unknown,
  errorCode: AgentErrorCode = 'invalid_advice',
  depth = 0,
  clone = true,
): readonly DecisionMemberTrace[] {
  return assertValidTraceList('members', rawMembers, errorCode, depth, clone).items as unknown as readonly DecisionMemberTrace[];
}

/** Count degraded tiers (recovered errors) and failed committee members recursively across nested traces. */
export function countTraceDegradation(
  tiers?: readonly DecisionTierTrace[],
  members?: readonly DecisionMemberTrace[],
): { degradedTiers: number; failedMembers: number } {
  let degradedTiers = 0;
  let failedMembers = 0;
  const walk = (list: readonly (DecisionTierTrace | DecisionMemberTrace)[] | undefined, isMember: boolean) => {
    if (!list) return;
    for (const item of list) {
      if (isMember) {
        if ((item as DecisionMemberTrace).status === 'failed') failedMembers++;
      } else if ((item as DecisionTierTrace).errorCode !== undefined) {
        degradedTiers++;
      }
      walk(item.tiers, false);
      walk(item.members, true);
    }
  };
  walk(tiers, false);
  walk(members, true);
  return { degradedTiers, failedMembers };
}

function parseRetryAfterMs(headerValue: string | null | undefined): number | undefined {
  if (!headerValue) return undefined;
  const trimmed = headerValue.trim();
  if (RETRY_AFTER_SECONDS_RE.test(trimmed)) {
    const secs = Number(trimmed);
    if (!Number.isFinite(secs)) return Infinity;
    if (secs >= 0) {
      const ms = Math.ceil(secs * 1000);
      return Number.isFinite(ms) ? ms : Infinity;
    }
  }
  // Require letters for an HTTP-date. V8 also parses numeric strings such as '-1' as dates.
  if (ALPHA_RE.test(trimmed)) {
    const parsedDate = Date.parse(trimmed);
    if (Number.isFinite(parsedDate)) {
      return Math.max(0, parsedDate - Date.now());
    }
  }
  return undefined;
}

function isAbortLikeError(error: unknown): boolean {
  if (error instanceof AvaAgentError) return error.code === 'cancelled' || error.code === 'invalid_configuration';
  if (error instanceof Error) return error.name === 'AbortError' || error.name === 'APIUserAbortError';
  return false;
}

function abortableSleep(delayMs: number, signal?: AbortSignal): Promise<void> {
  if (delayMs <= 0) return Promise.resolve();
  if (signal?.aborted) return Promise.reject(new DOMException('Aborted', 'AbortError'));
  return new Promise<void>((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason ?? new DOMException('Aborted', 'AbortError'));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, delayMs);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

const MAX_PROVIDER_RESPONSE_BYTES = 8 * 1024 * 1024;
const UTF8 = /*#__PURE__*/ new TextEncoder();

function cancelDiscardedBody(body: Pick<ReadableStream, 'cancel'> | null): void {
  // Cancellation can stay pending when another branch of a cloned stream is open.
  try { if (body) void Promise.resolve(body.cancel()).catch(() => {}); } catch { /* ignore locked or already-closed streams */ }
}

function cancelResponseBody(response: unknown): void {
  try {
    cancelDiscardedBody(response && typeof response === 'object' ? (response as Response).body : null);
  } catch { /* ignore throwing body getters */ }
}

async function readBoundedText(response: Response, provider: string, signal?: AbortSignal): Promise<string> {
  const safeMsg = `${provider} provider failed`;
  const oversized = (): never => { throw transportError('invalid_response', `${provider} provider response exceeded maximum size`); };
  if (signal?.aborted) {
    cancelResponseBody(response);
    throw providerFailure(undefined, signal, safeMsg);
  }
  const cl = response.headers?.get?.('content-length')?.trim();
  if (cl && DIGITS_RE.test(cl) && Number(cl) > MAX_PROVIDER_RESPONSE_BYTES) {
    cancelResponseBody(response);
    oversized();
  }
  const body = response.body;
  if (body != null && typeof body.getReader === 'function') {
    const reader = body.getReader();
    const decoder = new TextDecoder();
    let out = '';
    let totalBytes = 0;
    let onAbort: (() => void) | undefined;
    let rejectPending: ((err: unknown) => void) | undefined;
    try {
      if (signal) {
        onAbort = () => {
          cancelDiscardedBody(reader);
          const rej = rejectPending;
          rejectPending = undefined;
          rej?.(providerFailure(undefined, signal, safeMsg));
        };
        if (signal.aborted) {
          cancelDiscardedBody(reader);
          throw providerFailure(undefined, signal, safeMsg);
        }
        signal.addEventListener('abort', onAbort, { once: true });
      }
      for (;;) {
        if (signal?.aborted) {
          cancelDiscardedBody(reader);
          throw providerFailure(undefined, signal, safeMsg);
        }
        const readPromise = reader.read();
        const { done, value } = signal
          ? await new Promise<ReadableStreamReadResult<Uint8Array>>((resolve, reject) => {
              if (signal.aborted) {
                readPromise.catch(() => {});
                cancelDiscardedBody(reader);
                reject(providerFailure(undefined, signal, safeMsg));
                return;
              }
              rejectPending = reject;
              readPromise.then(
                res => { rejectPending = undefined; resolve(res); },
                err => { rejectPending = undefined; reject(err); },
              );
            })
          : await readPromise;
        if (signal?.aborted) {
          cancelDiscardedBody(reader);
          throw providerFailure(undefined, signal, safeMsg);
        }
        if (done) return out + decoder.decode();
        if (value !== undefined) {
          const rawChunk: unknown = value;
          const chunk = rawChunk instanceof Uint8Array
            ? rawChunk
            : ArrayBuffer.isView(rawChunk)
              ? new Uint8Array(rawChunk.buffer, rawChunk.byteOffset, rawChunk.byteLength)
              : rawChunk instanceof ArrayBuffer
                ? new Uint8Array(rawChunk)
                : null;
          if (chunk === null) {
            cancelDiscardedBody(reader);
            throw transportError('invalid_response', `${provider} provider returned invalid response stream`);
          }
          totalBytes += chunk.byteLength;
          if (totalBytes > MAX_PROVIDER_RESPONSE_BYTES) {
            cancelDiscardedBody(reader);
            oversized();
          }
          out += decoder.decode(chunk, { stream: true });
        }
      }
    } finally {
      rejectPending = undefined;
      if (signal && onAbort) signal.removeEventListener('abort', onAbort);
      try { reader.releaseLock(); } catch { /* ignore */ }
    }
  }
  const text = await raceWithAbort(
    signal,
    () => Promise.resolve().then(() => response.text()),
    sig => {
      cancelResponseBody(response);
      return providerFailure(undefined, sig, safeMsg);
    },
  );
  if (signal?.aborted) {
    cancelResponseBody(response);
    throw providerFailure(undefined, signal, safeMsg);
  }
  if (typeof text !== 'string') {
    throw transportError('invalid_response', `${provider} provider returned non-text response body`);
  }
  if (text.length > MAX_PROVIDER_RESPONSE_BYTES
    || (text.length * 3 > MAX_PROVIDER_RESPONSE_BYTES && UTF8.encode(text).byteLength > MAX_PROVIDER_RESPONSE_BYTES)) {
    oversized();
  }
  return text;
}

/** Send JSON POST requests with fetch, redirect checks, bounded retries and an 8 MiB response limit. */
export function createJsonPostTransport(options: {
  provider: string;
  baseUrl: string;
  path: string;
  headers?: Readonly<Record<string, string>>;
  customHeaders?: DecisionHttpTransportOptions['headers'];
  fetch?: DecisionHttpTransportOptions['fetch'];
  allowInsecureHttp?: boolean;
  maxRetries?: number;
  retryBaseDelayMs?: number;
  timeoutMs?: number;
}): (body: unknown, signal?: AbortSignal) => Promise<unknown> {
  const { provider } = options;
  const safeMsg = `${provider} provider failed`;
  const normalizedBase = validateHttpBaseUrl(provider, options.baseUrl, options.allowInsecureHttp === true);
  if (typeof options.path !== 'string') configError(`${provider} provider requires a valid path`);
  const trimmedPath = options.path.trim();
  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(trimmedPath);
  } catch {
    configError(`${provider} path contains invalid percent-encoding`);
  }
  if (
    trimmedPath.length === 0
    || /[\\?#\s\x00-\x1f\x7f]/.test(trimmedPath)
    || /(?:^|\/)\.\.(?:\/|$)/.test(trimmedPath)
    || /[\\?#\s\x00-\x1f\x7f]/.test(decodedPath)
    || /(?:^|\/)\.\.(?:\/|$)/.test(decodedPath)
    || trimmedPath.startsWith('//')
  ) {
    configError(`${provider} path must be a single relative path without traversal, query, fragment, whitespace, or control characters`);
  }
  const endpoint = `${normalizedBase}${trimmedPath.startsWith('/') ? trimmedPath : `/${trimmedPath}`}`;
  let parsedBase: URL;
  let parsedEndpoint: URL;
  try {
    parsedBase = new URL(normalizedBase);
    parsedEndpoint = new URL(endpoint);
  } catch {
    configError(`${provider} provider requires a valid endpoint URL`);
  }
  const basePrefix = parsedBase.pathname === '/' ? '/' : `${parsedBase.pathname.replace(/\/+$/, '')}/`;
  if (
    parsedEndpoint.origin !== parsedBase.origin
    || !parsedEndpoint.pathname.startsWith(basePrefix)
    || parsedEndpoint.search.length > 0
    || parsedEndpoint.hash.length > 0
  ) {
    configError(`${provider} path must stay within the configured baseUrl origin and path prefix`);
  }
  let decodedSuffix: string;
  try {
    decodedSuffix = decodeURIComponent(parsedEndpoint.pathname.slice(basePrefix.length));
  } catch {
    configError(`${provider} path contains invalid percent-encoding`);
  }
  if (
    /[\\?#\s\x00-\x1f\x7f]/.test(decodedSuffix)
    || /(?:^|\/)\.\.(?:\/|$)/.test(decodedSuffix)
  ) {
    configError(`${provider} path must stay within the configured baseUrl origin and path prefix`);
  }
  const fetchFn = options.fetch ?? globalThis.fetch;
  if (typeof fetchFn !== 'function') configError(`${provider} provider requires a fetch implementation`);
  const maxRetries = options.maxRetries ?? 0;
  if (!isSafeIntInRange(maxRetries, 0, 5)) configError(`${provider} maxRetries must be an integer between 0 and 5`);
  const retryBaseDelayMs = options.retryBaseDelayMs ?? 100;
  if (!isSafeIntInRange(retryBaseDelayMs, 1, MAX_RETRY_DELAY_MS)) {
    configError(`${provider} retryBaseDelayMs must be an integer between 1 and 30000`);
  }
  const timeoutMs = validateTimeoutMs(options.timeoutMs);

  const protectedHeaders = new Set<string>(Object.keys(options.headers ?? {}).map(k => k.toLowerCase()));
  const validatedCustom = validateCustomHeaders(provider, options.customHeaders, protectedHeaders);
  const baseHeaders: Record<string, string> = {
    'content-type': 'application/json',
    ...validatedCustom,
    ...(options.headers ?? {}),
  };

  return async (body: unknown, signal?: AbortSignal): Promise<unknown> => {
    if (signal?.aborted) throw providerFailure(undefined, signal, safeMsg);
    const serialized = JSON.stringify(body);
    return runWithTimeout(signal, timeoutMs, async (effectiveSignal) => {
      const deadlineMs = timeoutMs !== undefined ? nowMs() + timeoutMs : undefined;
      const waitRetry = async (attempt: number, overrideDelay?: number): Promise<void> => {
        const delay = overrideDelay ?? Math.min(MAX_RETRY_DELAY_MS, retryBaseDelayMs * (2 ** attempt));
        if (deadlineMs !== undefined && nowMs() + delay >= deadlineMs) {
          throw transportError('timeout', `${provider} provider timed out`);
        }
        await abortableSleep(delay, effectiveSignal);
      };

      const throwIfNonRetryable = (error: unknown): void => {
        if (effectiveSignal?.aborted || isAbortLikeError(error)) {
          throw providerFailure(error, effectiveSignal, safeMsg);
        }
      };

      for (let attempt = 0; ; attempt++) {
        if (effectiveSignal?.aborted) throw providerFailure(undefined, effectiveSignal, safeMsg);
        let response: Response;
        try {
          const fetchPromise = Promise.resolve().then(() => fetchFn(endpoint, {
            method: 'POST',
            headers: { ...baseHeaders },
            body: serialized,
            redirect: 'error',
            ...(effectiveSignal !== undefined ? { signal: effectiveSignal } : {}),
          }));
          if (effectiveSignal) {
            fetchPromise.then(
              res => { if (effectiveSignal.aborted) cancelResponseBody(res); },
              () => {},
            );
          }
          response = await fetchPromise;
        } catch (error) {
          throwIfNonRetryable(error);
          if (attempt < maxRetries) { await waitRetry(attempt); continue; }
          throw providerFailure(error, effectiveSignal, safeMsg);
        }

        if (effectiveSignal?.aborted) {
          cancelResponseBody(response);
          throw providerFailure(undefined, effectiveSignal, safeMsg);
        }
        if (!response || typeof response !== 'object') {
          throw transportError('invalid_response', `${provider} provider returned invalid response`);
        }
        if (response.redirected === true || response.type === 'opaqueredirect') {
          cancelResponseBody(response);
          throw transportError('transport_error', `${provider} provider HTTP redirect rejected`);
        }
        if (!response.ok) {
          const isTimeoutStatus = response.status === 408 || response.status === 504;
          const retryableStatus = response.status === 429 || response.status === 502
            || response.status === 503 || response.status === 529 || isTimeoutStatus;
          const shouldRetry = retryableStatus && attempt < maxRetries && !effectiveSignal?.aborted;
          let retryAfter: number | undefined;
          if (shouldRetry && response.headers?.get) {
            try { retryAfter = parseRetryAfterMs(response.headers.get('retry-after')); } catch { retryAfter = undefined; }
          }
          cancelResponseBody(response);
          if (shouldRetry) {
            if (retryAfter !== undefined && deadlineMs !== undefined && nowMs() + retryAfter >= deadlineMs) {
              throw transportError('timeout', `${provider} provider timed out`);
            }
            if (retryAfter === undefined || retryAfter <= MAX_RETRY_DELAY_MS) {
              await waitRetry(attempt, retryAfter);
              continue;
            }
          }
          if (isTimeoutStatus) throw transportError('timeout', `${provider} provider timed out`);
          throw transportError('transport_error', `${provider} provider HTTP request failed`);
        }
        let rawText: string;
        try {
          rawText = await readBoundedText(response, provider, effectiveSignal);
        } catch (error) {
          cancelResponseBody(response);
          if (error instanceof AvaAgentError && TRUSTED_TRANSPORT_ERRORS.has(error)) throw error;
          throwIfNonRetryable(error);
          if (attempt < maxRetries) { await waitRetry(attempt); continue; }
          throw transportError('transport_error', `${provider} provider body read failed`);
        }
        if (effectiveSignal?.aborted) throw providerFailure(undefined, effectiveSignal, safeMsg);
        try {
          return JSON.parse(rawText);
        } catch {
          throw transportError('invalid_response', `${provider} provider returned malformed JSON`);
        }
      }
    }, safeMsg);
  };
}

export function isContradictoryPredicate(outcome: boolean, probability: number | undefined): boolean {
  return probability !== undefined && ((outcome && probability < 0.5) || (!outcome && probability > 0.5));
}

/** Validate and return a freshly normalized DecisionAnswer (stripping any unvalidated extra properties). */
export function validateDecisionAnswer(
  provider: string,
  question: DecisionQuestion,
  answer: DecisionAnswer,
): DecisionAnswer {
  if (!isPlainObject(answer) || answer.name !== question.name) {
    invalidResponse(`${provider} provider returned mismatched answer`);
  }
  const meta = assertValidOptionalMeta(
    answer as unknown as Record<string, unknown>,
    'invalid_response',
    `${provider} provider returned invalid answer metadata`,
  );
  if (answer.kind === 'abstain') {
    if (!VALID_PROVIDER_ABSTENTION_REASONS.has(answer.reason)) {
      invalidResponse(`${provider} provider returned invalid abstention reason`);
    }
    return { kind: 'abstain', name: question.name, reason: answer.reason, ...meta };
  }
  if (question.type === 'predicate') {
    if (answer.kind !== 'predicate' || typeof answer.outcome !== 'boolean'
      || (answer.probability !== undefined && !isValidConfidence(answer.probability))
      || (answer.confidence !== undefined && !isValidConfidence(answer.confidence))) {
      invalidResponse(`${provider} provider returned invalid predicate answer`);
    }
    if (isContradictoryPredicate(answer.outcome, answer.probability)) {
      invalidResponse(`${provider} provider returned contradictory predicate outcome and probability`);
    }
    return {
      kind: 'predicate',
      name: question.name,
      outcome: answer.outcome,
      ...(answer.probability !== undefined ? { probability: normZero(answer.probability) } : {}),
      ...(answer.confidence !== undefined ? { confidence: normZero(answer.confidence) } : {}),
      ...meta,
    };
  }
  if (question.type === 'choice') {
    const choices = (question as MultiChoiceQuestion).choices;
    if (answer.kind !== 'choice'
      || (answer.confidence !== undefined && !isValidConfidence(answer.confidence))) {
      invalidResponse(`${provider} provider returned invalid choice answer`);
    }
    const allowed = new Set(choices.map(c => c.value));
    const { choice, probabilities } = validateChoiceAndProbabilities(answer.choice, answer.probabilities, allowed, {
      invalidChoiceMessage: `${provider} provider returned invalid choice answer`,
      invalidProbabilitiesMessage: `${provider} provider returned invalid probability map`,
      contradictoryMessage: `${provider} provider returned contradictory choice and probabilities`,
    });
    return {
      kind: 'choice',
      name: question.name,
      choice,
      ...(answer.confidence !== undefined ? { confidence: normZero(answer.confidence) } : {}),
      ...(probabilities !== undefined ? { probabilities } : {}),
      ...meta,
    };
  }
  if (question.type === 'score') {
    const sq = question as ScoreQuestion;
    const { min, max } = scoreRange(sq);
    const tol = scoreTolerance(sq);
    if (answer.kind !== 'score' || !isFiniteNumber(answer.score)
      || answer.score < min - tol || answer.score > max + tol
      || !Number.isInteger(answer.levelIndex) || answer.levelIndex < 0 || answer.levelIndex >= sq.levels.length
      || answer.label !== sq.levels[answer.levelIndex]!.label
      || (answer.confidence !== undefined && !isValidConfidence(answer.confidence))) {
      invalidResponse(`${provider} provider returned invalid score answer`);
    }
    const probabilities = answer.probabilities !== undefined
      ? validateScoreProbabilities(
          answer.probabilities,
          'invalid_response',
          `${provider} provider returned invalid score probabilities`,
          { question: sq },
        )
      : undefined;
    const clampedScore = Math.min(max, Math.max(min, answer.score));
    const normalizedScore = normZero(clampedScore);
    if (isContradictoryScore(normalizedScore, answer.levelIndex, answer.label, probabilities, sq)) {
      invalidResponse(`${provider} provider returned contradictory score answer`);
    }
    return {
      kind: 'score',
      name: question.name,
      score: normalizedScore,
      levelIndex: answer.levelIndex,
      label: answer.label,
      ...(answer.confidence !== undefined ? { confidence: normZero(answer.confidence) } : {}),
      ...(probabilities !== undefined ? { probabilities } : {}),
      ...meta,
    };
  }
  invalidResponse(`${provider} provider returned unsupported answer kind`);
}

interface ValidatedDecisionBatchOutput {
  readonly answers: Record<string, DecisionAnswer>;
  readonly provider?: string;
  readonly model?: string;
  readonly servedModel?: string;
  readonly responseId?: string;
  readonly usage?: DecisionUsage;
  readonly tiers?: readonly DecisionTierTrace[];
  readonly members?: readonly DecisionMemberTrace[];
  readonly traceHeight: number;
}

/**
 * Validate answers, usage and traces for a decision batch.
 * Previously validated results from trusted providers still have to meet the caller's trace depth limit.
 */
export function validateDecisionBatchResult(
  provider: DecisionProvider,
  questions: readonly DecisionQuestion[],
  rawResult: unknown,
  options: { readonly embedDepth?: 0 | 1 } = {},
): ValidatedDecisionBatchOutput {
  const embedDepth = options.embedDepth ?? 0;
  const providerId = provider.id;
  const trustedHeight = getTrustedBatchResultHeight(provider, rawResult);
  let answers: Record<string, DecisionAnswer>;
  let meta: { responseId?: string; servedModel?: string };
  let usage: DecisionUsage | undefined;
  let tiers: readonly DecisionTierTrace[] | undefined;
  let members: readonly DecisionMemberTrace[] | undefined;
  let traceHeight: number;
  let rawRecord: Record<string, unknown>;

  if (trustedHeight !== undefined) {
    if (trustedHeight > MAX_TRACE_DEPTH - embedDepth) {
      invalidResponse(`${providerId} exceeded maximum trace depth`);
    }
    const trusted = rawResult as DecisionBatchResult;
    rawRecord = trusted as unknown as Record<string, unknown>;
    answers = trusted.answers as Record<string, DecisionAnswer>;
    meta = {
      ...(trusted.servedModel !== undefined ? { servedModel: trusted.servedModel } : {}),
      ...(trusted.responseId !== undefined ? { responseId: trusted.responseId } : {}),
    };
    usage = trusted.usage;
    tiers = trusted.tiers;
    members = trusted.members;
    traceHeight = trustedHeight;
  } else {
    if (!isPlainObject(rawResult) || !isPlainObject(rawResult.answers)) {
      invalidResponse(`${providerId} returned invalid decision batch`);
    }
    rawRecord = rawResult;
    meta = assertValidOptionalMeta(rawResult, 'invalid_response', `${providerId} returned invalid batch metadata`);
    usage = normalizeDecisionUsage(providerId, rawResult.usage);
    const validatedTiers = rawResult.tiers !== undefined
      ? assertValidTraceList('tiers', rawResult.tiers, 'invalid_response', embedDepth)
      : undefined;
    const validatedMembers = rawResult.members !== undefined
      ? assertValidTraceList('members', rawResult.members, 'invalid_response', embedDepth)
      : undefined;
    tiers = validatedTiers?.items as unknown as readonly DecisionTierTrace[] | undefined;
    members = validatedMembers?.items as unknown as readonly DecisionMemberTrace[] | undefined;
    answers = {};
    for (const q of questions) {
      if (!Object.hasOwn(rawResult.answers, q.name)) {
        invalidResponse(`${providerId} omitted answer for "${q.name}"`);
      }
      answers[q.name] = validateDecisionAnswer(providerId, q, rawResult.answers[q.name] as DecisionAnswer);
    }
    traceHeight = Math.max(validatedTiers?.height ?? 0, validatedMembers?.height ?? 0);
  }
  const resolvedProvider = isNonEmptyString(rawRecord.provider) ? rawRecord.provider : undefined;
  const model = isNonEmptyString(rawRecord.model) ? rawRecord.model : undefined;
  return {
    answers,
    ...(resolvedProvider !== undefined ? { provider: resolvedProvider } : {}),
    ...(model !== undefined ? { model } : {}),
    ...meta,
    ...(usage !== undefined ? { usage } : {}),
    ...(tiers !== undefined ? { tiers } : {}),
    ...(members !== undefined ? { members } : {}),
    traceHeight,
  };
}

export function isDecisionProvider(provider: ChoiceProvider | DecisionProvider): provider is DecisionProvider {
  return typeof (provider as DecisionProvider).evaluate === 'function'
    && typeof (provider as ChoiceProvider).choose !== 'function';
}

/**
 * Evaluate one choice question with a DecisionProvider. Isolate the provider request from the input and choice list used for validation.
 */
export async function evaluateSingleChoiceBatch(
  provider: DecisionProvider,
  params: {
    input: DecisionInput;
    instructions: string;
    choices: readonly { value: string; description: string }[];
    systemInstructions?: DecisionInputTextPart;
    prevalidatedParts?: boolean;
    partsAlreadyIsolated?: boolean;
  },
  signal?: AbortSignal,
): Promise<{
  answer: ChoiceAnswer;
  model?: string;
  usage?: DecisionUsage;
  tiers?: readonly DecisionTierTrace[];
  members?: readonly DecisionMemberTrace[];
}> {
  if (params.choices.length < 2) {
    return { answer: { kind: 'abstain', reason: 'insufficient_options' } };
  }
  const parts = params.prevalidatedParts ? normalizeDecisionInput(params.input) : validateAndCloneParts(params.input);
  const partsAlreadyIsolated = params.partsAlreadyIsolated ?? !params.prevalidatedParts;
  const q: MultiChoiceQuestion = {
    type: 'choice',
    name: 'ava_option',
    instructions: params.instructions,
    choices: params.choices.map(({ value, description }) => ({ value, description })),
  };
  const rawBatch: DecisionBatchResult = await provider.evaluate(
    prepareBatchForProvider(provider, parts, [q], params.systemInstructions, false, partsAlreadyIsolated),
    signal,
  );
  if (signal?.aborted) throw providerFailure(undefined, signal, `${provider.id} provider aborted`);
  const checked = validateDecisionBatchResult(provider, [q], rawBatch);
  const validated = checked.answers.ava_option!;
  const responseId = validated.responseId ?? checked.responseId;
  const servedModel = validated.servedModel ?? checked.servedModel;
  const meta = {
    ...(responseId ? { responseId } : {}),
    ...(servedModel ? { servedModel } : {}),
  };
  let answer: ChoiceAnswer;
  if (validated.kind === 'abstain') {
    answer = { kind: 'abstain', reason: validated.reason, ...meta };
  } else if (validated.kind === 'choice') {
    answer = {
      kind: 'choice',
      choice: validated.choice,
      ...(validated.confidence !== undefined ? { confidence: validated.confidence } : {}),
      ...(validated.probabilities !== undefined ? { probabilities: validated.probabilities } : {}),
      ...meta,
    };
  } else {
    invalidResponse(`${provider.id} provider returned non-choice answer`);
  }
  return {
    answer,
    ...(checked.model !== undefined ? { model: checked.model } : {}),
    ...(checked.usage !== undefined ? { usage: checked.usage } : {}),
    ...(checked.tiers !== undefined ? { tiers: checked.tiers } : {}),
    ...(checked.members !== undefined ? { members: checked.members } : {}),
  };
}

/** Adapt any DecisionProvider to the ChoiceProvider interface used by AvaDecisionAgent. */
export function asChoiceProvider(provider: DecisionProvider): ChoiceProvider {
  return {
    id: provider.id,
    model: provider.model,
    async choose(question, signal): Promise<ChoiceAnswer> {
      return sanitisedEvaluate(provider.id, signal, async () => {
        const res = await evaluateSingleChoiceBatch(
          provider,
          { input: question.input, instructions: question.instructions, choices: question.choices },
          signal,
        );
        return res.answer;
      });
    },
  };
}

export interface PolicyAbstentionInput {
  readonly kind: 'predicate' | 'choice' | 'score';
  readonly confidence?: number;
  readonly margin?: number;
  readonly probability?: number;
  readonly minimumConfidence?: number;
  readonly minimumMargin?: number;
  readonly predicateThresholds?: PredicateThresholds;
}

export interface PolicyAbstentionResult {
  readonly abstentionReason?: AbstentionReason;
  readonly predicateOutcome?: boolean;
}

/** Evaluate policy abstention thresholds (predicate band, minimumConfidence, minimumMargin). */
export function evaluatePolicyAbstention(input: PolicyAbstentionInput): PolicyAbstentionResult {
  let abstentionReason: AbstentionReason | undefined;
  let predicateOutcome: boolean | undefined;
  if (input.kind === 'predicate' && input.predicateThresholds) {
    const band = input.predicateThresholds;
    if (input.probability === undefined) abstentionReason = 'missing_probabilities';
    else if (input.probability >= band.acceptAtLeast) predicateOutcome = true;
    else if (input.probability <= band.rejectAtMost) predicateOutcome = false;
    else abstentionReason = 'uncertain_predicate';
  }
  if (abstentionReason === undefined && input.minimumConfidence !== undefined) {
    if (input.confidence === undefined) abstentionReason = 'missing_confidence';
    else if (input.confidence < input.minimumConfidence) abstentionReason = 'low_confidence';
  }
  if (input.kind !== 'predicate' && abstentionReason === undefined && input.minimumMargin !== undefined) {
    if (input.margin === undefined) abstentionReason = 'missing_probabilities';
    else if (input.margin < input.minimumMargin) abstentionReason = 'low_margin';
  }
  return { abstentionReason, predicateOutcome };
}

export function buildPredicateDefaultConfidence(probability: number): number {
  return round12(Math.max(probability, 1 - probability));
}
