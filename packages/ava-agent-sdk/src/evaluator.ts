import { toHex, type Hex } from 'viem';
import {
  OffchainReceiptKind,
  prepareOffchainReceipt,
  type OffchainReceipt,
} from '@ava-protocol/sdk';
import { AvaAgentError, providerFailure, type AgentErrorCode } from './errors.js';
import { canonicalJsonDigest, canonicalJsonStringify } from './history.js';
import {
  BYTES32_HEX,
  PROBABILITY_SUM_TOLERANCE,
  USAGE_KEYS,
  VALID_ABSTENTION_REASONS,
  VALID_PROVIDER_ABSTENTION_REASONS,
  assertValidMemberTraces,
  assertValidOptionalMeta,
  assertValidTierTraces,
  assertValidUsage,
  computeTopMargin,
  computeTopMarginBy,
  configError,
  countTraceDegradation,
  defineOwn,
  effectiveBatchLimitForProvider,
  emitSafeTelemetry,
  evaluatePolicyAbstention,
  getValidatedBatchFullQuestionNames,
  hasOnlyKeys,
  invalidAdvice,
  isContradictoryChoice,
  isContradictoryPredicate,
  isContradictoryScore,
  isFiniteNumber,
  isNonEmptyString,
  isNonZeroBytes32,
  isObject,
  isPlainObject,
  isSafeIntInRange,
  isSafeRecordKey,
  isValidConfidence,
  keySet,
  markTrustedBatchResult,
  markTrustedInternalProvider,
  positiveCap,
  prepareBatchForProvider,
  meanBy,
  runWithAgentTelemetry,
  runWithTimeout,
  scoreLevelValue,
  skipReasonForProvider,
  validateChoiceProbabilities,
  validateDecisionAnswer,
  validateDecisionBatchRequest,
  validateDecisionBatchRequestUncloned,
  validateDecisionBatchResult,
  validateDecisionQuestions,
  validateScoreProbabilities,
  validateSystemInstructions,
  validateTimeoutMs,
} from './decisions-common.js';
import type {
  AbstentionReason,
  AgentOptions,
  AgentTelemetryEvent,
  DecisionAnswer,
  DecisionAssessmentHandoff,
  DecisionAssessmentReceipt,
  DecisionAssessmentResult,
  DecisionBatchRequest,
  DecisionBatchResult,
  DecisionEvaluationInput,
  DecisionInputTextPart,
  DecisionMemberTrace,
  DecisionOffchainReceiptOptions,
  DecisionProvider,
  DecisionProviderCapabilities,
  DecisionQuestion,
  DecisionSkippedReason,
  DecisionTierTrace,
  DecisionUsage,
  EvaluationPolicy,
  EvaluationPolicyOverride,
  MultiChoiceAnswer,
  PredicateAnswer,
  PredicateThresholds,
  ProviderAbstentionReason,
  QuestionAssessment,
  ScoreAnswer,
  ScoreLevelProbability,
  TierRecoverableErrorCode,
} from './types.js';

const VALID_ASSESSMENT_STATUSES = /*#__PURE__*/ keySet('assessed partial abstained');
const RECEIPT_KEYS = /*#__PURE__*/ keySet(
  'version provider model servedModel responseId configurationId salt inputCommitment questionsHash status assessments policy tiers members parentReceiptHash',
);
const POLICY_KEYS = /*#__PURE__*/ keySet('minimumConfidence minimumMargin predicateThresholds questionPolicies');
const OVERRIDE_KEYS = /*#__PURE__*/ keySet('minimumConfidence minimumMargin predicateThresholds');
const PREDICATE_THRESHOLD_KEYS = /*#__PURE__*/ keySet('acceptAtLeast rejectAtMost');
const ASSESSMENT_ITEM_KEYS = /*#__PURE__*/ keySet('name status answer margin abstentionReason');
const RESULT_KEYS = /*#__PURE__*/ keySet('status receipt receiptHash usage');
const ANSWER_BASE = 'kind name responseId servedModel ';
const ABSTAIN_ANSWER_KEYS = /*#__PURE__*/ keySet(`${ANSWER_BASE}reason`);
const PREDICATE_ANSWER_KEYS = /*#__PURE__*/ keySet(`${ANSWER_BASE}outcome probability confidence`);
const CHOICE_ANSWER_KEYS = /*#__PURE__*/ keySet(`${ANSWER_BASE}choice confidence probabilities`);
const SCORE_ANSWER_KEYS = /*#__PURE__*/ keySet(`${ANSWER_BASE}score levelIndex label confidence probabilities`);

function computeQuestionsHash(
  questions: readonly DecisionQuestion[],
  systemInstructions?: DecisionInputTextPart,
): Hex {
  return systemInstructions !== undefined
    ? canonicalJsonDigest({ systemInstructions, questions })
    : canonicalJsonDigest(questions);
}

function failPolicy(errorCode: AgentErrorCode, message: string): never {
  throw new AvaAgentError(errorCode, message);
}

function validatePredicateThresholds(
  raw: unknown,
  errorCode: AgentErrorCode,
): PredicateThresholds {
  if (!isPlainObject(raw)
    || !hasOnlyKeys(raw, PREDICATE_THRESHOLD_KEYS)
    || !isValidConfidence(raw.acceptAtLeast)
    || !isValidConfidence(raw.rejectAtMost)
    || raw.rejectAtMost > 0.5
    || raw.acceptAtLeast < 0.5
    || raw.rejectAtMost >= raw.acceptAtLeast) {
    failPolicy(errorCode, 'Invalid predicateThresholds (require 0 <= rejectAtMost <= 0.5 <= acceptAtLeast <= 1 and rejectAtMost < acceptAtLeast)');
  }
  return { acceptAtLeast: raw.acceptAtLeast, rejectAtMost: raw.rejectAtMost };
}

function validatePolicyOverride(raw: unknown, errorCode: AgentErrorCode): EvaluationPolicyOverride {
  if (!isPlainObject(raw) || !hasOnlyKeys(raw, OVERRIDE_KEYS)) {
    failPolicy(errorCode, 'Invalid question policy override');
  }
  const clean: Record<string, unknown> = {};
  if (raw.minimumConfidence !== undefined) {
    if (raw.minimumConfidence !== null && !isValidConfidence(raw.minimumConfidence)) {
      failPolicy(errorCode, 'Invalid question minimumConfidence override');
    }
    clean.minimumConfidence = raw.minimumConfidence;
  }
  if (raw.minimumMargin !== undefined) {
    if (raw.minimumMargin !== null && !isValidConfidence(raw.minimumMargin)) {
      failPolicy(errorCode, 'Invalid question minimumMargin override');
    }
    clean.minimumMargin = raw.minimumMargin;
  }
  if (raw.predicateThresholds !== undefined) {
    clean.predicateThresholds = raw.predicateThresholds === null
      ? null
      : validatePredicateThresholds(raw.predicateThresholds, errorCode);
  }
  return clean as EvaluationPolicyOverride;
}

function validatePolicy(
  policy: unknown,
  allowedQuestions?: ReadonlySet<string>,
  errorCode: AgentErrorCode = 'invalid_configuration',
  rejectEmpty = false,
): EvaluationPolicy | undefined {
  if (!isPlainObject(policy) || !hasOnlyKeys(policy, POLICY_KEYS)) {
    failPolicy(errorCode, 'Invalid evaluation policy');
  }
  const { minimumConfidence, minimumMargin, predicateThresholds, questionPolicies } = policy;
  if (minimumConfidence === undefined && minimumMargin === undefined
    && predicateThresholds === undefined && questionPolicies === undefined) {
    if (rejectEmpty) failPolicy(errorCode, 'Empty policy object in assessment receipt');
    return undefined;
  }
  if (minimumConfidence !== undefined && !isValidConfidence(minimumConfidence)) {
    failPolicy(errorCode, 'Invalid minimumConfidence threshold');
  }
  if (minimumMargin !== undefined && !isValidConfidence(minimumMargin)) {
    failPolicy(errorCode, 'Invalid minimumMargin threshold');
  }
  const clean: Record<string, unknown> = {};
  if (minimumConfidence !== undefined) clean.minimumConfidence = minimumConfidence;
  if (minimumMargin !== undefined) clean.minimumMargin = minimumMargin;
  if (predicateThresholds !== undefined) {
    clean.predicateThresholds = validatePredicateThresholds(predicateThresholds, errorCode);
  }
  if (questionPolicies !== undefined) {
    if (!isPlainObject(questionPolicies)) {
      failPolicy(errorCode, 'questionPolicies must be a plain object keyed by question name');
    }
    const entries = Object.entries(questionPolicies);
    if (rejectEmpty && entries.length === 0) {
      failPolicy(errorCode, 'Empty questionPolicies entry in assessment receipt');
    }
    const cleanMap: Record<string, EvaluationPolicyOverride> = {};
    for (const [qName, override] of entries) {
      if (!isSafeRecordKey(qName) || (allowedQuestions !== undefined && !allowedQuestions.has(qName))) {
        failPolicy(errorCode, `Unknown or unsafe question name in questionPolicies: ${String(qName).slice(0, 64)}`);
      }
      const validated = validatePolicyOverride(override, errorCode);
      if (Object.keys(validated).length > 0) cleanMap[qName] = validated;
      else if (rejectEmpty) failPolicy(errorCode, 'Empty questionPolicies entry in assessment receipt');
    }
    if (Object.keys(cleanMap).length > 0) clean.questionPolicies = cleanMap;
  }
  if (Object.keys(clean).length === 0) {
    if (rejectEmpty) failPolicy(errorCode, 'Empty policy object in assessment receipt');
    return undefined;
  }
  return clean as EvaluationPolicy;
}

interface EffectiveQuestionPolicy {
  readonly minimumConfidence?: number;
  readonly minimumMargin?: number;
  readonly predicateThresholds?: PredicateThresholds;
}

const EMPTY_QUESTION_POLICY: EffectiveQuestionPolicy = /*#__PURE__*/ Object.freeze({});

function effectivePolicyForQuestion(policy: EvaluationPolicy | undefined, questionName: string): EffectiveQuestionPolicy {
  if (!policy) return EMPTY_QUESTION_POLICY;
  const override = policy.questionPolicies && Object.hasOwn(policy.questionPolicies, questionName)
    ? policy.questionPolicies[questionName]
    : undefined;
  if (!override) return policy;
  const pick = <T>(ov: T | null | undefined, base: T | undefined): T | undefined =>
    ov === null ? undefined : ov ?? base;
  return {
    minimumConfidence: pick(override.minimumConfidence, policy.minimumConfidence),
    minimumMargin: pick(override.minimumMargin, policy.minimumMargin),
    predicateThresholds: pick(override.predicateThresholds, policy.predicateThresholds),
  };
}

function answerMargin(answer: DecisionAnswer, totalCount?: number): number | undefined {
  if (answer.kind === 'choice') return computeTopMargin(answer.probabilities, totalCount);
  if (answer.kind === 'score') return computeTopMarginBy(answer.probabilities, entry => entry.probability, totalCount);
  return undefined;
}

function questionTotalCount(question: DecisionQuestion | undefined): number | undefined {
  if (!question) return undefined;
  if (question.type === 'choice') return question.choices.length;
  if (question.type === 'score') return question.levels.length;
  return undefined;
}

function assessQuestion(
  question: DecisionQuestion,
  answer: DecisionAnswer,
  policy: EffectiveQuestionPolicy,
): QuestionAssessment {
  if (answer.kind === 'abstain') {
    return { name: question.name, status: 'abstained', answer, abstentionReason: answer.reason };
  }
  let resolvedAnswer: DecisionAnswer = answer;
  let reason: AbstentionReason | undefined;
  let margin: number | undefined;
  if (answer.kind !== 'predicate') {
    margin = answerMargin(answer, questionTotalCount(question));
  }
  const policyCheck = evaluatePolicyAbstention({
    kind: answer.kind,
    confidence: resolvedAnswer.confidence,
    margin,
    probability: answer.kind === 'predicate' ? answer.probability : undefined,
    minimumConfidence: policy.minimumConfidence,
    minimumMargin: policy.minimumMargin,
    predicateThresholds: policy.predicateThresholds,
  });
  if (answer.kind === 'predicate' && policyCheck.predicateOutcome !== undefined) {
    resolvedAnswer = { ...answer, outcome: policyCheck.predicateOutcome };
  }
  reason = policyCheck.abstentionReason;
  return {
    name: question.name,
    status: reason === undefined ? 'decided' : 'abstained',
    answer: resolvedAnswer,
    ...(margin !== undefined ? { margin } : {}),
    ...(reason !== undefined ? { abstentionReason: reason } : {}),
  } as QuestionAssessment;
}

function assertValidReceiptAnswer(key: string, raw: unknown): void {
  if (!isPlainObject(raw) || raw.name !== key || typeof raw.kind !== 'string') {
    invalidAdvice('Invalid answer structure in assessment receipt');
  }
  assertValidOptionalMeta(raw, 'invalid_advice', 'Invalid answer metadata in assessment receipt');
  if (raw.kind === 'abstain') {
    if (!hasOnlyKeys(raw, ABSTAIN_ANSWER_KEYS)
      || typeof raw.reason !== 'string' || !VALID_PROVIDER_ABSTENTION_REASONS.has(raw.reason as ProviderAbstentionReason)) {
      invalidAdvice('Invalid abstain answer in assessment receipt');
    }
    return;
  }
  if (raw.kind === 'predicate') {
    if (!hasOnlyKeys(raw, PREDICATE_ANSWER_KEYS)
      || typeof raw.outcome !== 'boolean'
      || (raw.probability !== undefined && !isValidConfidence(raw.probability))
      || (raw.confidence !== undefined && !isValidConfidence(raw.confidence))) {
      invalidAdvice('Invalid predicate answer in assessment receipt');
    }
    if (isContradictoryPredicate(raw.outcome, raw.probability as number | undefined)) {
      invalidAdvice('Contradictory predicate answer in assessment receipt');
    }
    return;
  }
  if (raw.kind === 'choice') {
    if (!hasOnlyKeys(raw, CHOICE_ANSWER_KEYS)
      || !isSafeRecordKey(raw.choice)
      || (raw.confidence !== undefined && !isValidConfidence(raw.confidence))) {
      invalidAdvice('Invalid choice answer in assessment receipt');
    }
    if (raw.probabilities !== undefined) {
      validateChoiceProbabilities(
        raw.probabilities,
        raw.choice,
        'invalid_advice',
        'Invalid choice probabilities in assessment receipt',
        { clone: false, contradictoryMessage: 'Contradictory choice answer in assessment receipt' },
      );
    }
    return;
  }
  if (raw.kind === 'score') {
    if (!hasOnlyKeys(raw, SCORE_ANSWER_KEYS)
      || !isFiniteNumber(raw.score)
      || !isSafeIntInRange(raw.levelIndex, 0, 254)
      || !isSafeRecordKey(raw.label)
      || (raw.confidence !== undefined && !isValidConfidence(raw.confidence))) {
      invalidAdvice('Invalid score answer in assessment receipt');
    }
    let probabilities: readonly ScoreLevelProbability[] | undefined;
    if (raw.probabilities !== undefined) {
      probabilities = validateScoreProbabilities(raw.probabilities, 'invalid_advice', 'Invalid score probabilities in assessment receipt', {
        strictKeys: true,
        clone: false,
      });
    }
    if (isContradictoryScore(raw.score, raw.levelIndex, raw.label, probabilities)) {
      invalidAdvice('Contradictory score answer in assessment receipt');
    }
    return;
  }
  invalidAdvice('Unsupported answer kind in assessment receipt');
}

function assertValidDecisionProvider(provider: unknown, roleLabel: string): asserts provider is DecisionProvider {
  if (!isObject(provider) || !isNonEmptyString(provider.id)
    || !isNonEmptyString(provider.model) || typeof provider.evaluate !== 'function') {
    configError(`Every ${roleLabel} must be a valid DecisionProvider`);
  }
}

function validateProviderBatch(
  provider: DecisionProvider,
  questions: readonly DecisionQuestion[],
  res: unknown,
) {
  return validateDecisionBatchResult(provider, questions, res, { embedDepth: 1 });
}

function assertValidAssessmentReceiptStructure(
  raw: unknown,
  questionsByName?: ReadonlyMap<string, DecisionQuestion>,
): DecisionAssessmentReceipt {
  if (!isPlainObject(raw) || raw.version !== 'ava.decision-assessment.v1') {
    invalidAdvice('Unsupported decision assessment receipt version');
  }
  if (!hasOnlyKeys(raw, RECEIPT_KEYS)) invalidAdvice('Unexpected fields in decision assessment receipt');
  if (!isNonEmptyString(raw.provider) || !isNonEmptyString(raw.model) || !isNonEmptyString(raw.configurationId)
    || typeof raw.salt !== 'string' || !BYTES32_HEX.test(raw.salt)
    || typeof raw.inputCommitment !== 'string' || !BYTES32_HEX.test(raw.inputCommitment)
    || typeof raw.questionsHash !== 'string' || !BYTES32_HEX.test(raw.questionsHash)
    || typeof raw.status !== 'string' || !VALID_ASSESSMENT_STATUSES.has(raw.status)
    || !isPlainObject(raw.assessments)) {
    invalidAdvice('Invalid decision assessment receipt fields');
  }
  assertValidOptionalMeta(raw, 'invalid_advice', 'Invalid decision assessment receipt metadata');
  if (raw.parentReceiptHash !== undefined && !isNonZeroBytes32(raw.parentReceiptHash)) {
    invalidAdvice('Invalid decision assessment receipt metadata');
  }
  const entries = Object.entries(raw.assessments);
  if (entries.length === 0) invalidAdvice('Decision assessment receipt contains no assessments');
  const assessmentKeys = new Set<string>();
  for (const [key] of entries) {
    if (!isSafeRecordKey(key)) invalidAdvice('Invalid question assessment entry');
    assessmentKeys.add(key);
  }
  const policy = raw.policy !== undefined
    ? validatePolicy(raw.policy, assessmentKeys, 'invalid_advice', true)
    : undefined;
  let decided = 0;
  for (const [key, item] of entries) {
    if (!isPlainObject(item)
      || !hasOnlyKeys(item, ASSESSMENT_ITEM_KEYS)
      || item.name !== key
      || (item.status !== 'decided' && item.status !== 'abstained')
      || (item.margin !== undefined && !isValidConfidence(item.margin))) {
      invalidAdvice('Invalid question assessment entry');
    }
    assertValidReceiptAnswer(key, item.answer);
    const ans = item.answer as DecisionAnswer;
    const exactTotal = questionTotalCount(questionsByName?.get(key));
    if (ans.kind === 'abstain') {
      if (item.margin !== undefined) {
        invalidAdvice('Abstain assessment entry cannot carry margin');
      }
      if (item.status !== 'abstained' || item.abstentionReason !== ans.reason) {
        invalidAdvice('Abstain answer requires abstained status with matching abstentionReason');
      }
      continue;
    }
    if (ans.kind === 'predicate') {
      if (item.margin !== undefined) {
        invalidAdvice('Predicate assessment entry cannot carry margin');
      }
    } else if (exactTotal !== undefined) {
      if (item.margin !== answerMargin(ans, exactTotal)) {
        invalidAdvice('Assessment margin does not match answer probabilities');
      }
    } else {
      const fullMargin = answerMargin(ans);
      if (fullMargin === undefined) {
        if (item.margin !== undefined) invalidAdvice('Assessment margin does not match answer probabilities');
      } else {
        const reportedCount = ans.probabilities === undefined
          ? 0
          : (ans.kind === 'choice' ? Object.keys(ans.probabilities).length : ans.probabilities.length);
        const partialMargin = reportedCount < 255 ? answerMargin(ans, reportedCount + 1) : fullMargin;
        if (item.margin !== fullMargin && item.margin !== partialMargin) {
          invalidAdvice('Assessment margin does not match answer probabilities');
        }
      }
    }
    const effectivePolicy = effectivePolicyForQuestion(policy, key);
    const { abstentionReason: expectedReason, predicateOutcome } = evaluatePolicyAbstention({
      kind: ans.kind,
      confidence: ans.confidence,
      margin: item.margin as number | undefined,
      probability: ans.kind === 'predicate' ? ans.probability : undefined,
      minimumConfidence: effectivePolicy.minimumConfidence,
      minimumMargin: effectivePolicy.minimumMargin,
      predicateThresholds: effectivePolicy.predicateThresholds,
    });
    if (ans.kind === 'predicate' && predicateOutcome !== undefined && ans.outcome !== predicateOutcome) {
      invalidAdvice('Predicate outcome contradicts predicateThresholds in assessment receipt');
    }
    if (expectedReason !== undefined) {
      if (item.status !== 'abstained'
        || typeof item.abstentionReason !== 'string'
        || !VALID_ABSTENTION_REASONS.has(item.abstentionReason as AbstentionReason)
        || item.abstentionReason !== expectedReason) {
        invalidAdvice('Assessment outcome does not match declared policy');
      }
    } else {
      if (item.status !== 'decided' || item.abstentionReason !== undefined) {
        invalidAdvice('Assessment outcome does not match declared policy');
      }
      decided++;
    }
  }
  if (raw.tiers !== undefined) assertValidTierTraces(raw.tiers, 'invalid_advice', 0, false);
  if (raw.members !== undefined) assertValidMemberTraces(raw.members, 'invalid_advice', 0, false);
  const expectedStatus = decided === entries.length ? 'assessed' : decided === 0 ? 'abstained' : 'partial';
  if (raw.status !== expectedStatus) invalidAdvice('Assessment receipt status does not match per-question outcomes');
  return raw as unknown as DecisionAssessmentReceipt;
}

/** Canonical assessment receipt hash used as the commitment in an off-chain receipt. */
export function assessmentReceiptHash(receipt: DecisionAssessmentReceipt): Hex {
  const validated = assertValidAssessmentReceiptStructure(receipt);
  return canonicalJsonDigest(validated);
}

function assertAssessmentAnswersMatchQuestions(
  receipt: DecisionAssessmentReceipt,
  questions: readonly DecisionQuestion[],
): void {
  const assessmentKeySet = new Set(Object.keys(receipt.assessments));
  if (assessmentKeySet.size !== questions.length || !questions.every(q => assessmentKeySet.has(q.name))) {
    invalidAdvice('Assessment entries do not match supplied question batch');
  }
  for (const q of questions) {
    const answer = receipt.assessments[q.name]!.answer;
    if (answer.kind === 'abstain') continue;
    try {
      validateDecisionAnswer(receipt.provider, q, answer);
    } catch {
      invalidAdvice('Assessment answer does not match supplied question definition');
    }
  }
}

/** Check the receipt commitments against the supplied input, questions and optional system instructions. */
export function verifyAssessmentInputCommitment(
  receiptOrResult: DecisionAssessmentReceipt | DecisionAssessmentResult,
  request: DecisionBatchRequest,
): boolean {
  try {
    const { parts, questions, systemInstructions } = validateDecisionBatchRequestUncloned(request, {
      maxQuestions: Infinity,
    });
    const questionsByName = new Map(questions.map(q => [q.name, q]));
    const validated = isPlainObject(receiptOrResult) && Object.hasOwn(receiptOrResult, 'receipt')
      ? assertVerifiedAssessmentResult(receiptOrResult, questionsByName).receipt
      : assertValidAssessmentReceiptStructure(receiptOrResult, questionsByName);
    if (validated.inputCommitment !== canonicalJsonDigest([validated.salt, parts])
      || validated.questionsHash !== computeQuestionsHash(questions, systemInstructions)) {
      return false;
    }
    assertAssessmentAnswersMatchQuestions(validated, questions);
    return true;
  } catch {
    return false;
  }
}

function assertVerifiedAssessmentResult(
  assessment: unknown,
  questionsByName?: ReadonlyMap<string, DecisionQuestion>,
): {
  receipt: DecisionAssessmentReceipt;
  receiptHash: Hex;
} {
  if (!isPlainObject(assessment) || !hasOnlyKeys(assessment, RESULT_KEYS) || !isPlainObject(assessment.receipt)) {
    invalidAdvice('Invalid decision assessment result');
  }
  if (assessment.usage !== undefined) assertValidUsage(assessment.usage, 'invalid_advice');
  const receipt = assertValidAssessmentReceiptStructure(assessment.receipt, questionsByName);
  const computedHash = canonicalJsonDigest(receipt);
  if (assessment.receiptHash !== computedHash || assessment.status !== receipt.status) {
    invalidAdvice('Decision assessment receipt hash mismatch');
  }
  return { receipt, receiptHash: computedHash };
}

/**
 * Return the abstained questions in their original order.
 * Verify the assessment receipt hash and the supplied questions and instructions first.
 */
export function unresolvedQuestions(
  assessment: DecisionAssessmentResult,
  questions: readonly DecisionQuestion[],
  systemInstructions?: string | DecisionInputTextPart,
): DecisionQuestion[] {
  const validQuestions = validateDecisionQuestions(questions, Infinity);
  const validSystemInstructions = validateSystemInstructions(systemInstructions);
  const questionsByName = new Map(validQuestions.map(q => [q.name, q]));
  const { receipt } = assertVerifiedAssessmentResult(assessment, questionsByName);
  if (receipt.questionsHash !== computeQuestionsHash(validQuestions, validSystemInstructions)) {
    invalidAdvice('Supplied questions or systemInstructions do not match assessment questionsHash');
  }
  assertAssessmentAnswersMatchQuestions(receipt, validQuestions);
  return validQuestions.filter(q => receipt.assessments[q.name]?.status === 'abstained');
}

/**
 * Verify the follow-up's parent hash and check that each follow-up question abstained in the previous assessment.
 */
export function linkAssessment(
  previous: DecisionAssessmentResult,
  next: DecisionAssessmentResult,
): DecisionAssessmentHandoff {
  const prev = assertVerifiedAssessmentResult(previous);
  const nxt = assertVerifiedAssessmentResult(next);
  if (nxt.receipt.parentReceiptHash !== prev.receiptHash) {
    invalidAdvice('Follow-up assessment parentReceiptHash does not match previous receiptHash');
  }
  if (prev.receipt.status === 'assessed') {
    invalidAdvice('Cannot link follow-up assessment after an already fully assessed receipt');
  }
  for (const qName of Object.keys(nxt.receipt.assessments)) {
    const prior = Object.hasOwn(prev.receipt.assessments, qName) ? prev.receipt.assessments[qName] : undefined;
    if (!prior || prior.status !== 'abstained') {
      invalidAdvice('Follow-up assessment may only re-evaluate abstained questions from previous receipt');
    }
    const nextItem = nxt.receipt.assessments[qName]!;
    if (prior.answer.kind !== 'abstain' && nextItem.answer.kind !== 'abstain' && prior.answer.kind !== nextItem.answer.kind) {
      invalidAdvice('Follow-up assessment answer kind does not match previous abstained question');
    }
  }
  return {
    version: 'ava.decision-handoff.v1',
    previousReceiptHash: prev.receiptHash,
    nextReceiptHash: nxt.receiptHash,
  };
}

export function serializeAssessment(result: DecisionAssessmentResult): string {
  return canonicalJsonStringify(result);
}

export function parseAssessment(serialized: string): DecisionAssessmentResult {
  let raw: unknown;
  try { raw = JSON.parse(serialized); } catch { invalidAdvice('Malformed serialized assessment JSON'); }
  assertVerifiedAssessmentResult(raw);
  return raw as unknown as DecisionAssessmentResult;
}

/**
 * Evaluate predicate, choice and score batches and return a hashed assessment receipt.
 */
export class AvaDecisionEvaluator {
  private readonly onEvent?: (event: AgentTelemetryEvent) => void;

  constructor(options: AgentOptions = {}) {
    this.onEvent = options?.onEvent;
  }

  async evaluate<const TQuestions extends readonly DecisionQuestion[] = readonly DecisionQuestion[]>(
    provider: DecisionProvider,
    input: DecisionEvaluationInput<TQuestions>,
  ): Promise<DecisionAssessmentResult<TQuestions>> {
    return runWithAgentTelemetry(
      provider,
      input,
      this.onEvent,
      'Invalid decision evaluator configuration',
      async ({ providerId, model, configurationId, safeInput, observer, startedAt }) => {
      const {
        questions,
        systemInstructions: rawSystemInstructions,
        minimumConfidence,
        minimumMargin,
        predicateThresholds,
        questionPolicies,
        signal,
        timeoutMs,
        parentReceiptHash,
      } = safeInput as unknown as DecisionEvaluationInput;

      if (signal?.aborted) throw providerFailure(undefined, signal, 'Evaluation aborted');
      if (!configurationId.trim() || !providerId.trim() || !model.trim() || typeof provider.evaluate !== 'function') {
        configError('Invalid decision evaluator configuration');
      }
      const validatedTimeout = validateTimeoutMs(timeoutMs);
      if (parentReceiptHash !== undefined && !isNonZeroBytes32(parentReceiptHash)) configError('Invalid parentReceiptHash');

      const caps = provider.capabilities;
      const maxQuestions = effectiveBatchLimitForProvider(provider)
        ?? positiveCap(caps?.maxQuestionsPerBatch)
        ?? 1000;
      const { parts, questions: validQuestions, systemInstructions } = validateDecisionBatchRequest(
        {
          input: (safeInput as unknown as DecisionEvaluationInput).input,
          questions,
          ...(rawSystemInstructions !== undefined ? { systemInstructions: rawSystemInstructions } : {}),
        },
        {
          maxQuestions,
          provider: providerId,
          ...(caps ? { support: caps } : {}),
        },
      );
      const skipReason = skipReasonForProvider(provider, parts, systemInstructions, validQuestions.length);
      if (skipReason !== undefined) {
        configError(skipReason === 'batch_limit_exceeded'
          ? `${providerId} provider cannot evaluate this decision batch size`
          : `${providerId} provider does not support the supplied input modalities or systemInstructions`);
      }
      const questionNames = questionPolicies !== undefined ? new Set(validQuestions.map(q => q.name)) : undefined;
      const policy = validatePolicy({ minimumConfidence, minimumMargin, predicateThresholds, questionPolicies }, questionNames);

      const salt = toHex(globalThis.crypto.getRandomValues(new Uint8Array(32)));
      const inputCommitment = canonicalJsonDigest([salt, parts]);
      const questionsHash = computeQuestionsHash(validQuestions, systemInstructions);

      let batch: DecisionBatchResult;
      try {
        batch = await runWithTimeout(
          signal,
          validatedTimeout,
          async (effectiveSignal) => provider.evaluate(
            prepareBatchForProvider(provider, parts, validQuestions, systemInstructions, false, true),
            effectiveSignal,
          ),
          'Decision evaluation failed',
        );
      } catch (error) {
        if (signal?.aborted) throw providerFailure(undefined, signal, 'Evaluation aborted');
        throw providerFailure(error, signal, 'Decision evaluation failed');
      }
      if (signal?.aborted) throw providerFailure(undefined, signal, 'Evaluation aborted');
      const checked = validateDecisionBatchResult(provider, validQuestions, batch);
      const validatedTiers = checked.tiers;
      const validatedMembers = checked.members;
      const normalizedUsage = checked.usage;

      const assessments: Record<string, QuestionAssessment> = {};
      let decidedCount = 0;
      let firstAbstentionReason: AbstentionReason | undefined;
      for (const q of validQuestions) {
        const validated = checked.answers[q.name]!;
        const assessed = assessQuestion(q, validated, effectivePolicyForQuestion(policy, q.name));
        assessments[q.name] = assessed;
        if (assessed.status === 'decided') decidedCount++;
        else if (firstAbstentionReason === undefined) firstAbstentionReason = assessed.abstentionReason;
      }

      const status: DecisionAssessmentReceipt['status'] = decidedCount === validQuestions.length
        ? 'assessed'
        : decidedCount === 0 ? 'abstained' : 'partial';

      const receipt: DecisionAssessmentReceipt = {
        version: 'ava.decision-assessment.v1',
        provider: checked.provider ?? providerId,
        model: checked.model ?? model,
        ...(checked.servedModel !== undefined ? { servedModel: checked.servedModel } : {}),
        ...(checked.responseId !== undefined ? { responseId: checked.responseId } : {}),
        configurationId,
        salt,
        inputCommitment,
        questionsHash,
        status,
        assessments,
        ...(policy !== undefined ? { policy } : {}),
        ...(validatedTiers !== undefined ? { tiers: validatedTiers } : {}),
        ...(validatedMembers !== undefined ? { members: validatedMembers } : {}),
        ...(parentReceiptHash !== undefined ? { parentReceiptHash } : {}),
      };
      const receiptHash = canonicalJsonDigest(receipt);
      const { degradedTiers, failedMembers } = countTraceDegradation(validatedTiers, validatedMembers);
      emitSafeTelemetry(observer, {
        outcome: status === 'assessed' ? 'recommended' : 'abstained',
        provider: receipt.provider,
        model: receipt.model,
        ...(receipt.servedModel !== undefined ? { servedModel: receipt.servedModel } : {}),
        configurationId,
        durationMs: Math.max(0, Date.now() - startedAt),
        ...(firstAbstentionReason !== undefined ? { abstentionReason: firstAbstentionReason } : {}),
        ...(normalizedUsage !== undefined ? { usage: { ...normalizedUsage } } : {}),
        assessmentStatus: status,
        questionCount: validQuestions.length,
        abstainedCount: validQuestions.length - decidedCount,
        ...(degradedTiers > 0 ? { degradedTiers } : {}),
        ...(failedMembers > 0 ? { failedMembers } : {}),
      });
      return {
        status,
        receipt,
        receiptHash,
        ...(normalizedUsage !== undefined ? { usage: normalizedUsage } : {}),
      } as DecisionAssessmentResult<TQuestions>;
    });
  }
}

/* -------------------------------------------------------------------------- */
/* Tiered evaluation                                                          */
/* -------------------------------------------------------------------------- */

export interface TieredDecisionProviderOptions extends EvaluationPolicy {
  /** List of at least two providers, in evaluation order. */
  readonly tiers: readonly DecisionProvider[];
  readonly id?: string;
  /** Allow a later capable tier to handle a batch after transport_error, timeout or invalid_response. Cancellation ends evaluation. */
  readonly escalateOnError?: boolean;
  /**
   * Timeout in milliseconds per tier. Set each provider's timeout to give tiers different budgets.
   */
  readonly timeoutMs?: number;
}

function mergeUsage(a: DecisionUsage | undefined, b: DecisionUsage | undefined): DecisionUsage | undefined {
  if (!a) return b;
  if (!b) return a;
  const merged: Record<string, number> = {};
  let count = 0;
  for (const k of USAGE_KEYS) {
    const x = (a as Record<string, number | undefined>)[k];
    const y = (b as Record<string, number | undefined>)[k];
    if (x !== undefined || y !== undefined) {
      merged[k] = Math.min(Number.MAX_SAFE_INTEGER, (x ?? 0) + (y ?? 0));
      count++;
    }
  }
  return count > 0 ? merged as DecisionUsage : undefined;
}

function nthBatchLimit(
  providers: readonly DecisionProvider[],
  minSupporters: number,
  getCap: (provider: DecisionProvider) => number | undefined,
): { nth: number; caps: number[] } {
  if (!isSafeIntInRange(minSupporters, 1, providers.length)) {
    configError('Invalid minSupporters');
  }
  const caps = providers
    .map(p => getCap(p) ?? Infinity)
    .sort((a, b) => b - a);
  return { nth: caps[minSupporters - 1]!, caps };
}

const providerBatchLimit = (provider: DecisionProvider): number | undefined =>
  effectiveBatchLimitForProvider(provider) ?? positiveCap(provider.capabilities?.maxQuestionsPerBatch);

function computeEffectiveBatchLimit(
  providers: readonly DecisionProvider[],
  declaredLimit: number | undefined,
  minSupporters: number,
): number {
  const { nth, caps } = nthBatchLimit(providers, minSupporters, providerBatchLimit);
  if (declaredLimit !== undefined) {
    return Number.isFinite(nth) ? Math.min(declaredLimit, nth) : declaredLimit;
  }
  if (Number.isFinite(nth)) return nth;
  let limit = 1000;
  for (const cap of caps) {
    if (Number.isFinite(cap) && cap > limit) limit = cap;
  }
  return limit;
}

function aggregateProviderCapabilities(
  providers: readonly DecisionProvider[],
  minSupporters: number,
): { capabilities: DecisionProviderCapabilities; effectiveBatchLimit: number } {
  const count = (pred: (p: DecisionProvider) => boolean): number => {
    let n = 0;
    for (const p of providers) if (pred(p)) n++;
    return n;
  };
  const { nth: declaredNth } = nthBatchLimit(
    providers,
    minSupporters,
    p => positiveCap(p.capabilities?.maxQuestionsPerBatch),
  );
  const declaredLimit = Number.isFinite(declaredNth) ? declaredNth : undefined;
  const effectiveBatchLimit = computeEffectiveBatchLimit(providers, declaredLimit, minSupporters);
  const maxQuestionsPerBatch = Number.isFinite(declaredNth) ? effectiveBatchLimit : undefined;

  const mediaCapable = providers.filter(p => p.capabilities?.media !== false);
  let media = false;
  let mediaMimeTypes: readonly string[] | undefined;
  if (mediaCapable.length >= minSupporters) {
    const unrestrictedCount = mediaCapable.filter(p => p.capabilities?.mediaMimeTypes === undefined).length;
    if (unrestrictedCount >= minSupporters) {
      media = true;
    } else {
      const restrictedSets = mediaCapable
        .filter(p => p.capabilities?.mediaMimeTypes !== undefined)
        .map(p => new Set(p.capabilities!.mediaMimeTypes!.map(mime => mime.toLowerCase())));
      const allMimes = new Set<string>();
      for (const set of restrictedSets) {
        for (const mime of set) allMimes.add(mime);
      }
      const supported: string[] = [];
      for (const mime of allMimes) {
        let supporters = unrestrictedCount;
        for (const set of restrictedSets) if (set.has(mime)) supporters++;
        if (supporters >= minSupporters) supported.push(mime);
      }
      if (supported.length > 0) {
        media = true;
        mediaMimeTypes = supported;
      }
    }
  }

  return {
    capabilities: {
      json: count(p => p.capabilities?.json !== false) >= minSupporters,
      image: count(p => p.capabilities?.image !== false) >= minSupporters,
      remoteImageUrls: count(p => p.capabilities?.image !== false && p.capabilities?.remoteImageUrls !== false) >= minSupporters,
      media,
      ...(mediaMimeTypes !== undefined ? { mediaMimeTypes } : {}),
      gsMediaUris: count(p => p.capabilities?.media !== false && p.capabilities?.gsMediaUris !== false) >= minSupporters,
      systemInstructions: count(p => p.capabilities?.systemInstructions !== false) >= minSupporters,
      calibratedProbabilities: count(p => p.capabilities?.calibratedProbabilities === true) >= minSupporters,
      ...(maxQuestionsPerBatch !== undefined ? { maxQuestionsPerBatch } : {}),
    },
    effectiveBatchLimit,
  };
}

/**
 * Try providers in order, skipping tiers that cannot handle the pending batch. Send unresolved questions to later capable tiers.
 * Use the same policy when calling AvaDecisionEvaluator.evaluate so routing and assessment apply the same thresholds.
 */
export function tieredDecisionProvider(options: TieredDecisionProviderOptions): DecisionProvider {
  if (!isPlainObject(options) || !Array.isArray(options.tiers) || options.tiers.length < 2) {
    configError('tieredDecisionProvider requires at least two provider tiers');
  }
  const tiers: readonly DecisionProvider[] = [...options.tiers];
  for (const tier of tiers) assertValidDecisionProvider(tier, 'tier');
  const policy = validatePolicy({
    minimumConfidence: options.minimumConfidence,
    minimumMargin: options.minimumMargin,
    predicateThresholds: options.predicateThresholds,
    questionPolicies: options.questionPolicies,
  });
  const tierTimeoutMs = validateTimeoutMs(options.timeoutMs);
  const id = options.id ?? `tiered(${tiers.map(t => t.id).join('->')})`;
  if (!isNonEmptyString(id)) configError('tieredDecisionProvider requires a non-empty id');
  const primary = tiers[0]!;
  const escalateOnError = options.escalateOnError === true;
  const { capabilities, effectiveBatchLimit } = aggregateProviderCapabilities(tiers, 1);

  const tieredSkipHook = (
    parts: readonly import('./types.js').DecisionInputPart[],
    systemInstructions: DecisionInputTextPart | undefined,
    questionCount: number | undefined,
  ): DecisionSkippedReason | undefined => {
    let sawBatchLimit = false;
    for (const tier of tiers) {
      const reason = skipReasonForProvider(tier, parts, systemInstructions, questionCount);
      if (reason === undefined) {
        return questionCount !== undefined && questionCount > effectiveBatchLimit
          ? 'batch_limit_exceeded'
          : undefined;
      }
      if (reason === 'batch_limit_exceeded') sawBatchLimit = true;
    }
    return sawBatchLimit ? 'batch_limit_exceeded' : 'unsupported_modality';
  };

  return markTrustedInternalProvider({
    id,
    model: primary.model,
    capabilities,
    async evaluate(request: DecisionBatchRequest, signal?: AbortSignal): Promise<DecisionBatchResult> {
      if (signal?.aborted) throw providerFailure(undefined, signal, 'Tiered evaluation aborted');
      const { parts, questions, systemInstructions } = validateDecisionBatchRequest(request, effectiveBatchLimit);
      let fullQuestionNames = getValidatedBatchFullQuestionNames(request);
      const ensureFullQuestionNames = (): ReadonlySet<string> =>
        (fullQuestionNames ??= new Set(questions.map(q => q.name)));
      const tierSkipReason = (i: number, count: number): DecisionSkippedReason | undefined =>
        skipReasonForProvider(tiers[i]!, parts, systemInstructions, count);
      if (!tiers.some((_, i) => tierSkipReason(i, questions.length) === undefined)) {
        configError('No configured tier supports the supplied input modalities, systemInstructions, or batch question limit');
      }
      if (policy?.questionPolicies) {
        const knownQuestionNames = ensureFullQuestionNames();
        for (const qName of Object.keys(policy.questionPolicies)) {
          if (!knownQuestionNames.has(qName)) configError(`Unknown question name in tiered questionPolicies: ${qName}`);
        }
      }

      const answers: Record<string, DecisionAnswer> = {};
      const answerTierIndex = new Map<string, number>();
      const tierMeta = new Map<number, { model: string; servedModel?: string; responseId?: string }>();
      const traces: DecisionTierTrace[] = [];
      let pending: DecisionQuestion[] = [...questions];
      let usage: DecisionUsage | undefined;
      let maxChildTraceHeight = 0;

      for (let idx = 0; idx < tiers.length && pending.length > 0; idx++) {
        if (signal?.aborted) throw providerFailure(undefined, signal, 'Tiered evaluation aborted');
        const tier = tiers[idx]!;
        const attemptedNames = pending.map(q => q.name);

        const skipReason = tierSkipReason(idx, pending.length);
        if (skipReason !== undefined) {
          traces.push({
            provider: tier.id,
            model: tier.model,
            questions: attemptedNames,
            ...(idx + 1 < tiers.length ? { escalatedQuestions: attemptedNames } : {}),
            skippedReason: skipReason,
          });
          continue;
        }

        let canRecoverOnError = false;
        let canEscalateSubset = false;
        for (let j = idx + 1; j < tiers.length; j++) {
          if (tierSkipReason(j, 1) === undefined) {
            canEscalateSubset = true;
          }
          if (tierSkipReason(j, pending.length) === undefined) {
            canRecoverOnError = true;
            break;
          }
        }

        let validated: ReturnType<typeof validateProviderBatch>;
        try {
          const res = await runWithTimeout(
            signal,
            tierTimeoutMs,
            async (effectiveSignal) => tier.evaluate(
              prepareBatchForProvider(
                tier,
                parts,
                pending,
                systemInstructions,
                true,
                false,
                fullQuestionNames ?? (pending.length < questions.length ? ensureFullQuestionNames() : undefined),
              ),
              effectiveSignal,
            ),
            `${tier.id} tier failed`,
          );
          if (signal?.aborted) throw providerFailure(undefined, signal, 'Tiered evaluation aborted');
          validated = validateProviderBatch(tier, pending, res);
        } catch (error) {
          if (signal?.aborted) throw providerFailure(undefined, signal, 'Tiered evaluation aborted');
          const agentErr = providerFailure(error, signal, `${tier.id} tier failed`);
          const recoverable = escalateOnError && canRecoverOnError
            && (agentErr.code === 'transport_error' || agentErr.code === 'timeout' || agentErr.code === 'invalid_response');
          if (!recoverable) throw agentErr;
          traces.push({
            provider: tier.id,
            model: tier.model,
            questions: attemptedNames,
            escalatedQuestions: attemptedNames,
            errorCode: agentErr.code as TierRecoverableErrorCode,
          });
          continue;
        }

        usage = mergeUsage(usage, validated.usage);
        if (validated.traceHeight > maxChildTraceHeight) maxChildTraceHeight = validated.traceHeight;
        const resolvedModel = validated.model ?? tier.model;
        tierMeta.set(idx, {
          model: resolvedModel,
          servedModel: validated.servedModel,
          responseId: validated.responseId,
        });

        const nextPending: DecisionQuestion[] = [];
        for (const q of pending) {
          const validatedAns = validated.answers[q.name]!;
          const assessed = assessQuestion(q, validatedAns, effectivePolicyForQuestion(policy, q.name));
          answers[q.name] = assessed.answer;
          answerTierIndex.set(q.name, idx);
          if (canEscalateSubset && assessed.status === 'abstained') {
            nextPending.push(q);
          }
        }
        traces.push({
          provider: tier.id,
          model: resolvedModel,
          ...(validated.servedModel !== undefined ? { servedModel: validated.servedModel } : {}),
          ...(validated.responseId !== undefined ? { responseId: validated.responseId } : {}),
          questions: attemptedNames,
          ...(nextPending.length > 0 ? { escalatedQuestions: nextPending.map(q => q.name) } : {}),
          ...(validated.tiers !== undefined ? { tiers: validated.tiers } : {}),
          ...(validated.members !== undefined ? { members: validated.members } : {}),
        });
        pending = nextPending;
      }

      const contributingIndices = [...new Set(answerTierIndex.values())].sort((a, b) => a - b);
      const singleTier = contributingIndices.length === 1 ? tierMeta.get(contributingIndices[0]!) : undefined;
      const finalModel = singleTier
        ? singleTier.model
        : contributingIndices.length > 1
          ? contributingIndices.map(i => tierMeta.get(i)!.model).join('->')
          : primary.model;

      return markTrustedBatchResult({
        provider: id,
        model: finalModel,
        ...(singleTier?.servedModel !== undefined ? { servedModel: singleTier.servedModel } : {}),
        ...(singleTier?.responseId !== undefined ? { responseId: singleTier.responseId } : {}),
        answers,
        ...(usage !== undefined ? { usage } : {}),
        tiers: traces,
      }, maxChildTraceHeight + 1);
    },
  }, tieredSkipHook, effectiveBatchLimit);
}

/* -------------------------------------------------------------------------- */
/* Committee voting                                                           */
/* -------------------------------------------------------------------------- */

export interface CommitteeDecisionProviderOptions {
  /** List of at least two providers queried in parallel. */
  readonly members: readonly DecisionProvider[];
  /**
   * Minimum agreeing members per question. Defaults to a strict majority of the configured members.
   * The quorum can increase up to the number of configured members.
   */
  readonly quorum?: number;
  readonly id?: string;
  /** Optional uniform per-member timeout in milliseconds (1..2_147_483_647). */
  readonly timeoutMs?: number;
}

function committeeAbstain(name: string, votes: readonly DecisionAnswer[]): DecisionAnswer {
  return {
    kind: 'abstain',
    name,
    reason: votes.length > 0 && votes.every(v => v.kind === 'abstain' && v.reason === 'provider_refusal')
      ? 'provider_refusal'
      : 'provider_abstained',
  };
}

function findQuorumBucket<K, T>(
  items: readonly T[],
  keyOf: (item: T) => K,
  quorum: number,
): T[] | undefined {
  const buckets = new Map<K, T[]>();
  for (const item of items) {
    const key = keyOf(item);
    const list = buckets.get(key);
    if (list) list.push(item);
    else buckets.set(key, [item]);
  }
  for (const list of buckets.values()) {
    if (list.length >= quorum) return list;
  }
  return undefined;
}

function optionalMeanConf(agreeing: readonly { readonly confidence?: number }[]): { confidence: number } | undefined {
  return agreeing.every(v => v.confidence !== undefined)
    ? { confidence: meanBy(agreeing, v => v.confidence!) }
    : undefined;
}

function aggregateCommitteeAnswer(
  question: DecisionQuestion,
  votes: readonly DecisionAnswer[],
  quorum: number,
): DecisionAnswer {
  if (question.type === 'predicate') {
    const trues: PredicateAnswer[] = [];
    const falses: PredicateAnswer[] = [];
    for (const v of votes) {
      if (v.kind === 'predicate') (v.outcome ? trues : falses).push(v);
    }
    const agreeing = trues.length >= quorum ? trues : falses.length >= quorum ? falses : undefined;
    if (!agreeing) return committeeAbstain(question.name, votes);
    const allProb = agreeing.every(v => v.probability !== undefined);
    return {
      kind: 'predicate',
      name: question.name,
      outcome: agreeing === trues,
      ...(allProb ? { probability: meanBy(agreeing, v => v.probability!) } : {}),
      ...optionalMeanConf(agreeing),
    };
  }

  if (question.type === 'choice') {
    const choiceVotes = votes.filter((v): v is MultiChoiceAnswer => v.kind === 'choice');
    const agreeing = findQuorumBucket(choiceVotes, v => v.choice, quorum);
    if (!agreeing) return committeeAbstain(question.name, votes);
    const winningChoice = agreeing[0]!.choice;
    let probabilities: Record<string, number> | undefined;
    if (agreeing.every(v => v.probabilities !== undefined)) {
      const refKeys = Object.keys(agreeing[0]!.probabilities!);
      const sameKeySet = agreeing.every((v) => {
        const keys = Object.keys(v.probabilities!);
        return keys.length === refKeys.length && refKeys.every(k => Object.hasOwn(v.probabilities!, k));
      });
      if (sameKeySet) {
        probabilities = {};
        let probSum = 0;
        for (const k of refKeys) {
          const p = meanBy(agreeing, v => v.probabilities![k]!);
          probSum += p;
          defineOwn(probabilities, k, p);
        }
        if (probSum > 1 + PROBABILITY_SUM_TOLERANCE || isContradictoryChoice(winningChoice, probabilities, question.choices.length)) {
          probabilities = undefined;
        }
      }
    }
    return {
      kind: 'choice',
      name: question.name,
      choice: winningChoice,
      ...optionalMeanConf(agreeing),
      ...(probabilities !== undefined ? { probabilities } : {}),
    };
  }

  const scoreVotes = votes.filter((v): v is ScoreAnswer => v.kind === 'score');
  const agreeing = findQuorumBucket(scoreVotes, v => v.levelIndex, quorum);
  if (!agreeing) return committeeAbstain(question.name, votes);
  const levelIndex = agreeing[0]!.levelIndex;
  let probabilities: ScoreLevelProbability[] | undefined;
  if (agreeing.every(v => v.probabilities !== undefined)) {
    const refEntries = agreeing[0]!.probabilities!;
    const len = refEntries.length;
    let sameOrder = true;
    for (let m = 1; m < agreeing.length; m++) {
      const probs = agreeing[m]!.probabilities!;
      if (probs.length !== len) { sameOrder = false; break; }
      for (let i = 0; i < len; i++) {
        if (probs[i]!.label !== refEntries[i]!.label) { sameOrder = false; break; }
      }
      if (!sameOrder) break;
    }
    const normalize = len === question.levels.length;
    const memberVectors = agreeing.map((v) => {
      const probs = v.probabilities!;
      if (!normalize) return { probs, denom: 1 };
      let sum = 0;
      for (const e of probs) sum += e.probability;
      return { probs, denom: sum };
    });
    if (memberVectors.every(m => m.denom > 0 && Number.isFinite(m.denom))) {
      if (sameOrder) {
        probabilities = refEntries.map((e, i) => ({
          label: e.label,
          value: e.value,
          probability: meanBy(memberVectors, m => m.probs[i]!.probability / m.denom),
        }));
      } else {
        const maps = memberVectors.map(m => new Map(m.probs.map(e => [e.label, e.probability / m.denom])));
        if (maps.every(m => m.size === len && refEntries.every(e => m.has(e.label)))) {
          probabilities = refEntries.map(e => ({ label: e.label, value: e.value, probability: meanBy(maps, m => m.get(e.label)!) }));
        }
      }
    }
  }
  const meanScore = meanBy(agreeing, v => v.score);
  const label = question.levels[levelIndex]!.label;
  if (probabilities !== undefined) {
    let probSum = 0;
    for (const e of probabilities) probSum += e.probability;
    if (probSum > 1 + PROBABILITY_SUM_TOLERANCE
      || isContradictoryScore(meanScore, levelIndex, label, probabilities, question)
      || isContradictoryScore(meanScore, levelIndex, label, probabilities)) {
      probabilities = undefined;
    }
  }
  let score = meanScore;
  if (probabilities === undefined && isContradictoryScore(score, levelIndex, label, undefined, question)) {
    const maxIdx = question.levels.length - 1;
    const vCur = scoreLevelValue(question, levelIndex);
    const lowBound = levelIndex > 0 ? scoreLevelValue(question, levelIndex - 1) * 0.5 + vCur * 0.5 : vCur;
    const highBound = levelIndex < maxIdx ? vCur * 0.5 + scoreLevelValue(question, levelIndex + 1) * 0.5 : vCur;
    const clamped = Math.min(highBound, Math.max(lowBound, score));
    const normalized = clamped === 0 ? 0 : clamped;
    score = Number.isFinite(normalized) && !isContradictoryScore(normalized, levelIndex, label, undefined, question)
      ? normalized
      : (vCur === 0 ? 0 : vCur);
  }
  return {
    kind: 'score',
    name: question.name,
    score,
    levelIndex,
    label,
    ...optionalMeanConf(agreeing),
    ...(probabilities !== undefined ? { probabilities } : {}),
  };
}

/**
 * Query committee members in parallel. Abstain on a question when no answer reaches quorum.
 * Include confidence or probability averages when all agreeing members provide compatible values.
 */
export function committeeDecisionProvider(options: CommitteeDecisionProviderOptions): DecisionProvider {
  if (!isPlainObject(options) || !Array.isArray(options.members) || options.members.length < 2) {
    configError('committeeDecisionProvider requires at least two provider members');
  }
  const members: readonly DecisionProvider[] = [...options.members];
  for (const member of members) assertValidDecisionProvider(member, 'committee member');
  const minQuorum = Math.floor(members.length / 2) + 1;
  const quorum = options.quorum ?? minQuorum;
  if (!isSafeIntInRange(quorum, minQuorum, members.length)) {
    configError(`committeeDecisionProvider quorum must be an integer between strict majority (${minQuorum}) and ${members.length}`);
  }
  const memberTimeoutMs = validateTimeoutMs(options.timeoutMs);
  const id = options.id ?? `committee(${quorum}/${members.length}:${members.map(m => m.id).join('+')})`;
  if (!isNonEmptyString(id)) configError('committeeDecisionProvider requires a non-empty id');

  const { capabilities, effectiveBatchLimit } = aggregateProviderCapabilities(members, quorum);

  const committeeSkipHook = (
    parts: readonly import('./types.js').DecisionInputPart[],
    systemInstructions: DecisionInputTextPart | undefined,
    questionCount: number | undefined,
  ): DecisionSkippedReason | undefined => {
    let capable = 0;
    let modalityOk = 0;
    for (const member of members) {
      const reason = skipReasonForProvider(member, parts, systemInstructions, questionCount);
      if (reason === undefined) {
        capable++;
        modalityOk++;
      } else if (reason === 'batch_limit_exceeded') {
        modalityOk++;
      }
    }
    if (capable >= quorum) {
      return questionCount !== undefined && questionCount > effectiveBatchLimit
        ? 'batch_limit_exceeded'
        : undefined;
    }
    return modalityOk >= quorum ? 'batch_limit_exceeded' : 'unsupported_modality';
  };

  return markTrustedInternalProvider({
    id,
    model: members.map(m => m.model).join('+'),
    capabilities,
    async evaluate(request: DecisionBatchRequest, signal?: AbortSignal): Promise<DecisionBatchResult> {
      if (signal?.aborted) throw providerFailure(undefined, signal, 'Committee evaluation aborted');
      const { parts, questions, systemInstructions } = validateDecisionBatchRequest(request, effectiveBatchLimit);
      const inheritedFullQuestionNames = getValidatedBatchFullQuestionNames(request);
      const questionNames = questions.map(q => q.name);

      const skipReasons = members.map(m => skipReasonForProvider(m, parts, systemInstructions, questions.length));
      let possibleVoters = skipReasons.filter(r => r === undefined).length;
      if (possibleVoters < quorum) {
        configError(`Fewer than quorum (${quorum}) committee members support the supplied request`);
      }

      type MemberOutcome =
        | { status: 'skipped'; trace: DecisionMemberTrace }
        | { status: 'voted'; trace: DecisionMemberTrace; answers: Record<string, DecisionAnswer>; usage?: DecisionUsage; model: string; traceHeight: number }
        | { status: 'failed'; trace: DecisionMemberTrace; errorCode: TierRecoverableErrorCode }
        | { status: 'config_error' }
        | { status: 'cancelled' }
        | { status: 'aborted' };

      const memberController = new AbortController();
      const onOuterAbort = () => memberController.abort(signal?.reason);
      if (signal) {
        if (signal.aborted) memberController.abort(signal.reason);
        else signal.addEventListener('abort', onOuterAbort, { once: true });
      }
      const abortSiblings = () => {
        if (!memberController.signal.aborted) {
          memberController.abort(new DOMException('Committee evaluation ended early', 'AbortError'));
        }
      };

      let outcomes: MemberOutcome[];
      try {
        outcomes = await Promise.all(members.map(async (member, idx): Promise<MemberOutcome> => {
          const skipReason = skipReasons[idx];
          if (skipReason !== undefined) {
            return {
              status: 'skipped',
              trace: {
                provider: member.id,
                model: member.model,
                questions: [...questionNames],
                status: 'skipped',
                skippedReason: skipReason,
              },
            };
          }
          try {
            const res = await runWithTimeout(
              memberController.signal,
              memberTimeoutMs,
              async (effectiveSignal) => member.evaluate(
                prepareBatchForProvider(member, parts, questions, systemInstructions, true, false, inheritedFullQuestionNames),
                effectiveSignal,
              ),
              `${member.id} committee member failed`,
            );
            if (signal?.aborted) return { status: 'cancelled' };
            if (memberController.signal.aborted) return { status: 'aborted' };
            const validated = validateProviderBatch(member, questions, res);
            const resolvedModel = validated.model ?? member.model;
            return {
              status: 'voted',
              model: resolvedModel,
              answers: validated.answers,
              traceHeight: validated.traceHeight,
              ...(validated.usage !== undefined ? { usage: validated.usage } : {}),
              trace: {
                provider: member.id,
                model: resolvedModel,
                ...(validated.servedModel !== undefined ? { servedModel: validated.servedModel } : {}),
                ...(validated.responseId !== undefined ? { responseId: validated.responseId } : {}),
                questions: [...questionNames],
                status: 'voted',
                ...(validated.tiers !== undefined ? { tiers: validated.tiers } : {}),
                ...(validated.members !== undefined ? { members: validated.members } : {}),
              },
            };
          } catch (error) {
            if (signal?.aborted) return { status: 'cancelled' };
            if (error instanceof AvaAgentError && error.code === 'invalid_configuration') {
              abortSiblings();
              return { status: 'config_error' };
            }
            if (memberController.signal.aborted) return { status: 'aborted' };
            const agentErr = providerFailure(error, signal, `${member.id} committee member failed`);
            if (agentErr.code === 'cancelled') {
              abortSiblings();
              return { status: 'cancelled' };
            }
            possibleVoters -= 1;
            if (possibleVoters < quorum) abortSiblings();
            const code: TierRecoverableErrorCode =
              agentErr.code === 'timeout' || agentErr.code === 'invalid_response'
                ? agentErr.code
                : 'transport_error';
            return {
              status: 'failed',
              errorCode: code,
              trace: {
                provider: member.id,
                model: member.model,
                questions: [...questionNames],
                status: 'failed',
                errorCode: code,
              },
            };
          }
        }));
      } finally {
        if (signal) signal.removeEventListener('abort', onOuterAbort);
      }

      if (signal?.aborted) {
        throw providerFailure(undefined, signal, 'Committee evaluation aborted');
      }
      if (outcomes.some(o => o.status === 'cancelled')) {
        throw new AvaAgentError('cancelled', 'Committee evaluation aborted');
      }
      if (outcomes.some(o => o.status === 'config_error')) {
        configError('Committee member rejected request configuration');
      }

      const voted = outcomes.filter((o): o is Extract<MemberOutcome, { status: 'voted' }> => o.status === 'voted');
      if (voted.length < quorum) {
        const firstFailure = outcomes.find((o): o is Extract<MemberOutcome, { status: 'failed' }> => o.status === 'failed');
        throw new AvaAgentError(
          firstFailure?.errorCode ?? 'transport_error',
          `Committee quorum (${quorum}/${members.length}) unreachable`,
        );
      }

      let usage: DecisionUsage | undefined;
      let maxChildTraceHeight = 0;
      for (const v of voted) {
        usage = mergeUsage(usage, v.usage);
        if (v.traceHeight > maxChildTraceHeight) maxChildTraceHeight = v.traceHeight;
      }

      const answers: Record<string, DecisionAnswer> = {};
      for (const q of questions) {
        const votes = voted.map(v => v.answers[q.name]!);
        answers[q.name] = aggregateCommitteeAnswer(q, votes, quorum);
      }

      const traces = (outcomes as Extract<MemberOutcome, { trace: DecisionMemberTrace }>[]).map(o => o.trace);

      return markTrustedBatchResult({
        provider: id,
        model: voted.map(v => v.model).join('+'),
        answers,
        ...(usage !== undefined ? { usage } : {}),
        members: traces,
      }, maxChildTraceHeight + 1);
    },
  }, committeeSkipHook, effectiveBatchLimit);
}

/* -------------------------------------------------------------------------- */
/* Off-chain assessment receipts                                              */
/* -------------------------------------------------------------------------- */

/**
 * Prepare an OffchainReceipt for EIP-712 signing. The commitment is the assessment's receiptHash.
 * Set options.parentReceiptHash explicitly to link to a prior off-chain receipt digest.
 */
export function prepareDecisionOffchainReceipt(
  assessment: DecisionAssessmentResult,
  options: DecisionOffchainReceiptOptions,
): OffchainReceipt {
  if (!isPlainObject(options as unknown)) configError('Invalid offchain receipt options');
  const { receipt, receiptHash: computedHash } = assertVerifiedAssessmentResult(assessment);
  const allowedStatus = assessment.status === 'assessed'
    || (options.allowPartial === true && assessment.status === 'partial');
  if (!allowedStatus) invalidAdvice('Cannot create OffchainReceipt from an abstained or incomplete assessment');
  try {
    return prepareOffchainReceipt({
      kind: options.kind ?? OffchainReceiptKind.Attestation,
      appId: options.appId,
      workflowKey: options.workflowKey,
      packageId: options.packageId,
      roleKey: options.roleKey,
      actionKey: options.actionKey,
      authorityId: options.authorityId,
      signer: options.signer,
      subjectId: options.subjectId,
      commitment: computedHash,
      scopeHash: options.scopeHash ?? receipt.questionsHash,
      parentReceiptHash: options.parentReceiptHash,
      issuedAt: options.issuedAt,
      expiresAt: options.expiresAt,
      nonce: options.nonce,
      uri: options.uri,
    });
  } catch (error) {
    if (error instanceof AvaAgentError) throw error;
    configError(error instanceof Error && error.message ? error.message : 'Invalid offchain receipt options');
  }
}
