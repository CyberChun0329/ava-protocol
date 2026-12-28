import assert from 'node:assert/strict';
import test from 'node:test';
import { keccak256, toHex, zeroHash, type Address } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  OffchainReceiptKind,
  buildReceiptMerkleBatch,
  parseSignedOffchainReceipt,
  serializeSignedOffchainReceipt,
  signOffchainReceipt,
  verifyReceiptMerkleProof,
} from '@ava-protocol/sdk';
import {
  AvaAgentError,
  AvaDecisionEvaluator,
  anthropicDecisions,
  asChoiceProvider,
  assessmentReceiptHash,
  committeeDecisionProvider,
  geminiDecisionsProvider,
  jevDecisions,
  linkAssessment,
  ollamaDecisions,
  openAIDecisionsProvider,
  parseAssessment,
  prepareDecisionOffchainReceipt,
  serializeAssessment,
  tieredDecisionProvider,
  unresolvedQuestions,
  verifyAssessmentInputCommitment,
  type AgentTelemetryEvent,
  type DecisionAbstainAnswer,
  type DecisionAnswer,
  type DecisionAssessmentResult,
  type DecisionBatchRequest,
  type DecisionProvider,
  type DecisionQuestion,
  type MultiChoiceAnswer,
  type PredicateAnswer,
  type QuestionAssessment,
  type ScoreAnswer,
  type ScoreQuestion,
} from '../src/index.ts';
import { mapZeroBasedScoreAnswer, round12 } from '../src/decisions-common.ts';

const SIGNER = privateKeyToAccount(generatePrivateKey());
const APP_ID = keccak256(toHex('example.workflow.app'));
const WORKFLOW = keccak256(toHex('example.workflow.review'));
const ROLE = keccak256(toHex('role.reviewer.agent'));
const ACTION = keccak256(toHex('action.attest.assessment'));
const AUTH = keccak256(toHex('auth.agent.1'));
const SUBJECT = keccak256(toHex('subject.agent.1'));
const ANCHOR = '0x0000000000000000000000000000000000000099' as Address;

const QUESTIONS: DecisionBatchRequest['questions'] = [
  { type: 'predicate', name: 'eligible', instructions: 'Does the record meet eligibility criteria?' },
  {
    type: 'choice',
    name: 'bucket',
    instructions: 'Select settlement bucket.',
    choices: [
      { value: 'tier_a', description: 'Standard settlement' },
      { value: 'tier_b', description: 'Needs committee review' },
    ],
  },
  {
    type: 'score',
    name: 'rubric',
    instructions: 'Score documentation completeness.',
    levels: [
      { label: 'low', value: 0 },
      { label: 'mid', value: 1 },
      { label: 'high', value: 2 },
    ],
  },
];

test('AvaDecisionEvaluator enforces predicate three-way band, minimumConfidence, minimumMargin, commitments, and telemetry', async () => {
  const events: AgentTelemetryEvent[] = [];
  const provider: DecisionProvider = {
    id: 'mock-eval',
    model: 'mock-1',
    async evaluate() {
      return {
        provider: 'mock-eval',
        model: 'mock-1',
        servedModel: 'mock-1-live',
        responseId: 'r-100',
        usage: { inputTokens: 80, outputTokens: 0, totalTokens: 80 },
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', probability: 0.60, outcome: true, confidence: 0.60 },
          bucket: {
            kind: 'choice',
            name: 'bucket',
            choice: 'tier_a',
            confidence: 0.55,
            probabilities: { tier_a: 0.55, tier_b: 0.45 },
          },
          rubric: {
            kind: 'score',
            name: 'rubric',
            score: 1.9,
            levelIndex: 2,
            label: 'high',
            confidence: 0.92,
            probabilities: [
              { label: 'low', value: 0, probability: 0.02 },
              { label: 'mid', value: 1, probability: 0.06 },
              { label: 'high', value: 2, probability: 0.92 },
            ],
          },
        },
      };
    },
  };

  const evaluator = new AvaDecisionEvaluator({ onEvent: e => events.push(e) });
  const result = await evaluator.evaluate(provider, {
    configurationId: 'workflow-eval.v1',
    input: { type: 'json', data: { secretText: 'PRIVATE_RECORD_NOTES', id: 42 } },
    questions: QUESTIONS,
    predicateThresholds: { rejectAtMost: 0.25, acceptAtLeast: 0.75 },
    minimumConfidence: 0.5,
    minimumMargin: 0.2,
  });

  assert.equal(result.status, 'partial');
  assert.equal(result.receipt.assessments.eligible?.status, 'abstained');
  assert.equal(result.receipt.assessments.eligible?.abstentionReason, 'uncertain_predicate');
  assert.equal(result.receipt.assessments.bucket?.status, 'abstained');
  assert.equal(result.receipt.assessments.bucket?.abstentionReason, 'low_margin');
  assert.equal(result.receipt.assessments.rubric?.status, 'decided');
  assert.equal(result.receiptHash, assessmentReceiptHash(result.receipt));

  assert.equal(
    verifyAssessmentInputCommitment(result.receipt, {
      input: { type: 'json', data: { id: 42, secretText: 'PRIVATE_RECORD_NOTES' } },
      questions: QUESTIONS,
    }),
    true,
    'canonical key-order-independent commitment verification succeeds',
  );
  assert.equal(
    verifyAssessmentInputCommitment(result.receipt, {
      input: { type: 'json', data: { id: 43, secretText: 'TAMPERED' } },
      questions: QUESTIONS,
    }),
    false,
  );

  // Serialization and parsing preserve receiptHash. A changed receipt is rejected.
  const roundTripped = parseAssessment(serializeAssessment(result));
  assert.deepEqual(roundTripped, result);
  assert.throws(
    () => parseAssessment(serializeAssessment(result).replace('workflow-eval.v1', 'tampered.v1')),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // Telemetry omits the private input.
  assert.equal(events.length, 1);
  assert(!JSON.stringify(events).includes('PRIVATE_RECORD_NOTES'));
});

test('tieredDecisionProvider resolves confident questions on tier 0 and escalates only uncertain questions to tier 1', async () => {
  const tier0Calls: string[][] = [];
  const tier1Calls: string[][] = [];

  const fastLocal: DecisionProvider = {
    id: 'ollama',
    model: 'qwen2.5:7b',
    async evaluate(req) {
      tier0Calls.push(req.questions.map(q => q.name));
      return {
        provider: 'ollama',
        model: 'qwen2.5:7b',
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', probability: 0.96, outcome: true, confidence: 0.96 },
          bucket: {
            kind: 'choice',
            name: 'bucket',
            choice: 'tier_a',
            confidence: 0.52,
            probabilities: { tier_a: 0.52, tier_b: 0.48 },
          },
          rubric: { kind: 'abstain', name: 'rubric', reason: 'provider_abstained' },
        },
      };
    },
  };

  const frontier: DecisionProvider = {
    id: 'openai-decisions',
    model: 'gpt-6-luna',
    async evaluate(req) {
      tier1Calls.push(req.questions.map(q => q.name));
      return {
        provider: 'openai-decisions',
        model: 'gpt-6-luna',
        servedModel: 'gpt-6-luna-2026-10-01',
        answers: {
          bucket: {
            kind: 'choice',
            name: 'bucket',
            choice: 'tier_b',
            confidence: 0.93,
            probabilities: { tier_a: 0.07, tier_b: 0.93 },
          },
          rubric: {
            kind: 'score',
            name: 'rubric',
            score: 1.8,
            levelIndex: 2,
            label: 'high',
            confidence: 0.90,
            probabilities: [
              { label: 'low', value: 0, probability: 0.02 },
              { label: 'mid', value: 1, probability: 0.10 },
              { label: 'high', value: 2, probability: 0.88 },
            ],
          },
        },
      };
    },
  };

  const tiered = tieredDecisionProvider({
    tiers: [fastLocal, frontier],
    minimumConfidence: 0.8,
    minimumMargin: 0.25,
    predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
  });

  const evaluator = new AvaDecisionEvaluator();
  const assessed = await evaluator.evaluate(tiered, {
    configurationId: 'tiered.v1',
    input: 'Evidence record',
    questions: QUESTIONS,
    minimumConfidence: 0.8,
    minimumMargin: 0.25,
    predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
  });

  assert.equal(assessed.status, 'assessed');
  assert.deepEqual(tier0Calls, [['eligible', 'bucket', 'rubric']]);
  assert.deepEqual(tier1Calls, [['bucket', 'rubric']], 'only uncertain/abstained questions escalated to tier 1');
  assert.equal(assessed.receipt.assessments.eligible?.answer.kind, 'predicate');
  assert.equal(assessed.receipt.assessments.bucket?.answer.kind, 'choice');
  assert.equal(assessed.receipt.assessments.bucket?.answer.choice, 'tier_b');
  assert.equal(assessed.receipt.tiers?.length, 2);
  assert.deepEqual(assessed.receipt.tiers?.[0]?.escalatedQuestions, ['bucket', 'rubric']);

  // Tier 1 receives no questions if tier 0 resolves the batch.
  let tier1Invoked = false;
  const noEscalate = tieredDecisionProvider({
    tiers: [
      {
        id: 'local',
        model: 'local-1',
        async evaluate() {
          return {
            provider: 'local',
            model: 'local-1',
            answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.95, outcome: true, confidence: 0.95 } },
          };
        },
      },
      {
        id: 'remote',
        model: 'remote-1',
        async evaluate() {
          tier1Invoked = true;
          throw new Error('should not be called');
        },
      },
    ],
    predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
  });
  const fastOnly = await noEscalate.evaluate({ input: 'clear case', questions: [QUESTIONS[0]!] });
  assert.equal(tier1Invoked, false);
  assert.equal(fastOnly.tiers?.length, 1);
});

test('tieredDecisionProvider optionally escalates on transient provider failure but never swallows AbortError', async () => {
  const failingTier0: DecisionProvider = {
    id: 'local',
    model: 'local-1',
    async evaluate() {
      throw new AvaAgentError('transport_error', 'local down');
    },
  };
  const backupTier1: DecisionProvider = {
    id: 'gemini-decisions',
    model: 'gemini-decision-1',
    async evaluate() {
      return {
        provider: 'gemini-decisions',
        model: 'gemini-decision-1',
        answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } },
      };
    },
  };

  const withFallback = tieredDecisionProvider({ tiers: [failingTier0, backupTier1], escalateOnError: true });
  const recovered = await withFallback.evaluate({ input: 'ok', questions: [QUESTIONS[0]!] });
  assert.equal(recovered.answers.eligible?.kind, 'predicate');
  assert.equal(recovered.tiers?.[0]?.errorCode, 'transport_error');

  // The recovered tier's errorCode survives assessment serialization and parsing.
  const evalWithErrTrace = await new AvaDecisionEvaluator().evaluate(withFallback, {
    configurationId: 'err-trace.v1',
    input: 'ok',
    questions: [QUESTIONS[0]!],
  });
  assert.equal(evalWithErrTrace.receipt.tiers?.[0]?.errorCode, 'transport_error');
  assert.deepEqual(parseAssessment(serializeAssessment(evalWithErrTrace)), evalWithErrTrace);

  const ac = new AbortController();
  ac.abort();
  await assert.rejects(
    () => withFallback.evaluate({ input: 'ok', questions: [QUESTIONS[0]!] }, ac.signal),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'cancelled',
  );
});

test('a verified assessment supplies the signed L1 receipt and its Merkle batch', async () => {
  const provider: DecisionProvider = {
    id: 'gemini-decisions',
    model: 'gemini-decision-1',
    async evaluate() {
      return {
        provider: 'gemini-decisions',
        model: 'gemini-decision-1',
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', probability: 0.97, outcome: true, confidence: 0.97 },
        },
      };
    },
  };
  const evaluator = new AvaDecisionEvaluator();
  const assessed = await evaluator.evaluate(provider, {
    configurationId: 'l1-attestation.v1',
    input: 'Routine milestone review evidence',
    questions: [QUESTIONS[0]!],
    predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
  });
  assert.equal(assessed.status, 'assessed');

  const receipt = prepareDecisionOffchainReceipt(assessed, {
    appId: APP_ID,
    workflowKey: WORKFLOW,
    packageId: 1n,
    roleKey: ROLE,
    actionKey: ACTION,
    authorityId: AUTH,
    signer: SIGNER.address,
    subjectId: SUBJECT,
    uri: 'ipfs://decision-receipt-1',
  });
  assert.equal(receipt.kind, OffchainReceiptKind.Attestation);
  assert.equal(receipt.commitment, assessed.receiptHash);
  assert.equal(receipt.scopeHash, assessed.receipt.questionsHash);

  const signed = await signOffchainReceipt(
    SIGNER,
    { chainId: 31337, verifyingContract: ANCHOR },
    receipt,
  );
  const batch = buildReceiptMerkleBatch([signed.digest]);
  assert.equal(verifyReceiptMerkleProof(signed.digest, batch.getProof(0), batch.root), true);

  // Reject an assessment with a mismatched receipt hash.
  const tampered = { ...assessed, receiptHash: keccak256(toHex('fake')) };
  assert.throws(
    () => prepareDecisionOffchainReceipt(tampered, {
      appId: APP_ID, workflowKey: WORKFLOW, packageId: 1n, roleKey: ROLE, actionKey: ACTION,
      authorityId: AUTH, signer: SIGNER.address, subjectId: SUBJECT,
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );
});

test('predicate evaluation checks probability and confidence separately and abstains on missing probabilities', async () => {
  const evaluator = new AvaDecisionEvaluator();

  // The predicate must satisfy the probability band and the minimum confidence.
  const p1: DecisionProvider = {
    id: 'mock',
    model: 'm1',
    async evaluate() {
      return {
        provider: 'mock',
        model: 'm1',
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', probability: 0.80, outcome: true, confidence: 0.70 },
        },
      };
    },
  };
  const lowConf = await evaluator.evaluate(p1, {
    configurationId: 'dual-check.v1',
    input: 'Evidence record',
    questions: [QUESTIONS[0]!],
    predicateThresholds: { rejectAtMost: 0.25, acceptAtLeast: 0.75 },
    minimumConfidence: 0.85,
  });
  assert.equal(lowConf.status, 'abstained');
  assert.equal(lowConf.receipt.assessments.eligible?.abstentionReason, 'low_confidence');

  // When predicateThresholds is set, a response without probability yields missing_probabilities.
  const pNoProb: DecisionProvider = {
    id: 'ollama',
    model: 'qwen',
    async evaluate() {
      return {
        provider: 'ollama',
        model: 'qwen',
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', outcome: true },
        },
      };
    },
  };
  const missingProb = await evaluator.evaluate(pNoProb, {
    configurationId: 'no-prob.v1',
    input: 'Evidence record',
    questions: [QUESTIONS[0]!],
    predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
  });
  assert.equal(missingProb.status, 'abstained');
  assert.equal(missingProb.receipt.assessments.eligible?.abstentionReason, 'missing_probabilities');
});

test('the evaluator rejects malformed receipts and keeps a failed tier\'s metadata out of the next result', async () => {
  // The malformed fixtures omit the salt or mark an abstain answer as decided.
  const badReceipts = [
    { version: 'ava.decision-assessment.v1', provider: 'p', model: 'm', configurationId: 'c', status: 'assessed', assessments: {} },
    {
      version: 'ava.decision-assessment.v1',
      provider: 'p',
      model: 'm',
      configurationId: 'c',
      salt: keccak256(toHex('salt')),
      inputCommitment: keccak256(toHex('in')),
      questionsHash: keccak256(toHex('q')),
      status: 'assessed',
      assessments: {
        eligible: {
          name: 'eligible',
          status: 'decided',
          answer: { kind: 'abstain', name: 'eligible', reason: 'provider_refusal' },
        },
      },
    },
  ];
  for (const r of badReceipts) {
    assert.throws(
      () => parseAssessment(JSON.stringify({ status: 'assessed', receipt: r, receiptHash: keccak256(toHex('any')) })),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
    );
  }

  // When the first tier returns a malformed response, escalateOnError sends the batch to the next tier.
  // The result retains the tiered ID and batch cap and omits failed-tier response metadata.
  const malformedTier0: DecisionProvider = {
    id: 'local',
    model: 'local-1',
    capabilities: { json: true, image: true, media: false, calibratedProbabilities: false, maxQuestionsPerBatch: 64 },
    async evaluate() {
      return {
        provider: 'local',
        model: 'local-1',
        servedModel: 'local-1-stale',
        responseId: 'local-resp-stale',
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', outcome: false, probability: 0.99 } as never,
        },
      };
    },
  };
  const cleanTier1: DecisionProvider = {
    id: 'openai-decisions',
    model: 'gpt-6-luna',
    capabilities: { json: true, image: true, media: false, calibratedProbabilities: true, maxQuestionsPerBatch: 400 },
    async evaluate() {
      return {
        provider: 'openai-decisions',
        model: 'gpt-6-luna',
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', probability: 0.94, outcome: true, confidence: 0.94 },
        },
      };
    },
  };

  const tiered = tieredDecisionProvider({
    id: 'custom-tiered',
    tiers: [malformedTier0, cleanTier1],
    escalateOnError: true,
  });
  assert.equal(tiered.capabilities?.maxQuestionsPerBatch, 400);

  const res = await tiered.evaluate({ input: 'ok', questions: [QUESTIONS[0]!] });
  assert.equal(res.provider, 'custom-tiered');
  assert.equal(res.servedModel, undefined, 'Tier 0 servedModel must not bleed onto Tier 1');
  assert.equal(res.responseId, undefined, 'Tier 0 responseId must not bleed onto Tier 1');
  assert.equal(res.answers.eligible?.kind, 'predicate');
  assert.equal(res.tiers?.length, 2);

  // Cancellation during tier 0 ends evaluation before tier 1.
  const ac = new AbortController();
  let tier1Ran = false;
  const abortMidTier0 = tieredDecisionProvider({
    tiers: [
      {
        id: 't0',
        model: 'm0',
        async evaluate() {
          ac.abort();
          return {
            provider: 't0',
            model: 'm0',
            answers: { eligible: { kind: 'abstain', name: 'eligible', reason: 'provider_abstained' } },
          };
        },
      },
      {
        id: 't1',
        model: 'm1',
        async evaluate() {
          tier1Ran = true;
          return { provider: 't1', model: 'm1', answers: {} };
        },
      },
    ],
    escalateOnError: true,
  });
  await assert.rejects(
    () => abortMidTier0.evaluate({ input: 'ok', questions: [QUESTIONS[0]!] }, ac.signal),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'cancelled',
  );
  assert.equal(tier1Ran, false);
});

test('evaluation respects question policies, batch limits and timeouts across tiers', async () => {
  const events: AgentTelemetryEvent[] = [];
  const evaluator = new AvaDecisionEvaluator({ onEvent: e => events.push(e) });

  // Null input yields invalid_configuration and emits the same telemetry code.
  await assert.rejects(
    () => evaluator.evaluate(null as never, null as never),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.equal(events[0]?.errorCode, 'invalid_configuration');

  // The predicate uses its own acceptance band. Setting the score question's minimumMargin to null clears that question's inherited margin.
  const tightScoreProvider: DecisionProvider = {
    id: 'mock',
    model: 'm1',
    capabilities: { maxQuestionsPerBatch: 3 },
    async evaluate() {
      return {
        provider: 'mock',
        model: 'm1',
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', probability: 0.82, outcome: true, confidence: 0.82 },
          bucket: { kind: 'choice', name: 'bucket', choice: 'tier_a', confidence: 0.85, probabilities: { tier_a: 0.85, tier_b: 0.15 } },
          rubric: {
            kind: 'score',
            name: 'rubric',
            score: 1.5,
            levelIndex: 2,
            label: 'high',
            confidence: 0.72,
            probabilities: [
              { label: 'low', value: 0, probability: 0.02 },
              { label: 'mid', value: 1, probability: 0.46 },
              { label: 'high', value: 2, probability: 0.52 },
            ],
          },
        },
      };
    },
  };
  const perQ = await evaluator.evaluate(tightScoreProvider, {
    configurationId: 'per-q.v1',
    input: 'Evidence',
    questions: QUESTIONS,
    minimumConfidence: 0.7,
    minimumMargin: 0.25,
    questionPolicies: {
      eligible: { predicateThresholds: { rejectAtMost: 0.1, acceptAtLeast: 0.9 } },
      rubric: { minimumMargin: null },
    },
  });
  assert.equal(perQ.status, 'partial');
  assert.equal(perQ.receipt.assessments.eligible?.status, 'abstained');
  assert.equal(perQ.receipt.assessments.eligible?.abstentionReason, 'uncertain_predicate');
  assert.equal(perQ.receipt.assessments.bucket?.status, 'decided');
  assert.equal(perQ.receipt.assessments.rubric?.status, 'decided', 'minimumMargin: null clears batch margin requirement for rubric');
  assert.deepEqual(parseAssessment(serializeAssessment(perQ)), perQ);

  // A questionPolicies key outside the batch yields invalid_configuration.
  await assert.rejects(
    () => evaluator.evaluate(tightScoreProvider, {
      configurationId: 'bad-qpol',
      input: 'Evidence',
      questions: QUESTIONS,
      questionPolicies: { nonexistent: { minimumConfidence: 0.5 } },
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  // A batch above the provider's declared limit yields invalid_configuration.
  const cap1Provider: DecisionProvider = { ...tightScoreProvider, capabilities: { maxQuestionsPerBatch: 1 } };
  await assert.rejects(
    () => evaluator.evaluate(cap1Provider, { configurationId: 'cap', input: 'x', questions: QUESTIONS }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  // A provider that never resolves yields timeout when timeoutMs expires.
  const slowEvalProvider: DecisionProvider = {
    id: 'slow',
    model: 'm-slow',
    async evaluate() { return new Promise(() => {}); },
  };
  await assert.rejects(
    () => evaluator.evaluate(slowEvalProvider, { configurationId: 'to', input: 'x', questions: [QUESTIONS[0]!], timeoutMs: 25 }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'timeout',
  );

  // parseAssessment rejects an invalid margin or a choice answer without a choice.
  const validReceipt = perQ.receipt;
  const badAnswerReceipt = structuredClone(validReceipt) as unknown as Record<string, unknown>;
  ((badAnswerReceipt.assessments as Record<string, Record<string, unknown>>).bucket!).margin = 99;
  assert.throws(
    () => parseAssessment(JSON.stringify({ status: 'partial', receipt: badAnswerReceipt, receiptHash: keccak256(toHex('x')) })),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );
  const badChoiceReceipt = structuredClone(validReceipt) as unknown as Record<string, unknown>;
  delete ((badChoiceReceipt.assessments as Record<string, { answer: Record<string, unknown> }>).bucket!.answer).choice;
  assert.throws(
    () => parseAssessment(JSON.stringify({ status: 'partial', receipt: badChoiceReceipt, receiptHash: keccak256(toHex('x')) })),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // The L1 parent hash defaults to zeroHash. Linking L1 receipts requires an explicit parent digest.
  const innerParent = keccak256(toHex('inner-assessment-parent'));
  const assessedWithInnerParent = await evaluator.evaluate({
    id: 'mock',
    model: 'm1',
    async evaluate() {
      return {
        provider: 'mock',
        model: 'm1',
        answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.95, outcome: true, confidence: 0.95 } },
      };
    },
  }, {
    configurationId: 'inner-parent.v1',
    input: 'Evidence',
    questions: [QUESTIONS[0]!],
    parentReceiptHash: innerParent,
  });
  const l1Receipt = prepareDecisionOffchainReceipt(assessedWithInnerParent, {
    appId: APP_ID, workflowKey: WORKFLOW, packageId: 1n, roleKey: ROLE, actionKey: ACTION,
    authorityId: AUTH, signer: SIGNER.address, subjectId: SUBJECT,
  });
  assert.equal(l1Receipt.parentReceiptHash, zeroHash, 'L1 parentReceiptHash must default to zeroHash, not inner assessment hash');
  const explicitL1Parent = keccak256(toHex('prior-l1-eip712-digest'));
  const l1Chained = prepareDecisionOffchainReceipt(assessedWithInnerParent, {
    appId: APP_ID, workflowKey: WORKFLOW, packageId: 1n, roleKey: ROLE, actionKey: ACTION,
    authorityId: AUTH, signer: SIGNER.address, subjectId: SUBJECT, parentReceiptHash: explicitL1Parent,
  });
  assert.equal(l1Chained.parentReceiptHash, explicitL1Parent);
  const signedWire = serializeSignedOffchainReceipt(
    await signOffchainReceipt(SIGNER, { chainId: 31337, verifyingContract: ANCHOR }, l1Chained),
  );
  const restoredWire = parseSignedOffchainReceipt(signedWire);
  assert.equal(restoredWire.receipt.commitment, assessedWithInnerParent.receiptHash);
  assert.equal(restoredWire.receipt.parentReceiptHash, explicitL1Parent);

  // An HTTPS image URL bypasses Ollama and goes to OpenAI Decisions.
  let ollamaCalledOnHttps = false;
  const ollamaTier = ollamaDecisions({
    model: 'qwen2.5-vl:7b',
    chat: async () => { ollamaCalledOnHttps = true; throw new Error('should skip'); },
  });
  const openaiTier = openAIDecisionsProvider({
    create: async () => ({
      model: 'gpt-6-luna',
      answers: [{ type: 'predicate', name: 'eligible', probability: 0.94 }],
    }),
  });
  const httpsRouted = tieredDecisionProvider({ tiers: [ollamaTier, openaiTier] });
  const httpsRes = await httpsRouted.evaluate({
    input: [{ type: 'image', url: 'https://example.invalid/doc.png' }],
    questions: [QUESTIONS[0]!],
  });
  assert.equal(ollamaCalledOnHttps, false);
  assert.equal(httpsRes.tiers?.[0]?.skippedReason, 'unsupported_modality');
  assert.equal(httpsRes.answers.eligible?.kind, 'predicate');

  // A tier that declares no media support is skipped for PDF input.
  let textTier0Called = false;
  const textOnlyTier0: DecisionProvider = {
    id: 'jev',
    model: 'jev-1',
    capabilities: { json: true, image: false, remoteImageUrls: false, media: false, calibratedProbabilities: true, maxQuestionsPerBatch: 256 },
    async evaluate() {
      textTier0Called = true;
      throw new AvaAgentError('invalid_configuration', 'no media');
    },
  };
  const multimodalTier1: DecisionProvider = {
    id: 'gemini-decisions',
    model: 'gemini-decision-1',
    capabilities: { json: true, image: true, remoteImageUrls: true, media: true, calibratedProbabilities: true, maxQuestionsPerBatch: 1000 },
    async evaluate() {
      return {
        provider: 'gemini-decisions',
        model: 'gemini-decision-1',
        servedModel: 'gemini-decision-1-001',
        responseId: 'gem-99',
        answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.93, outcome: true, confidence: 0.93 } },
      };
    },
  };
  const multimodalTiered = tieredDecisionProvider({ tiers: [textOnlyTier0, multimodalTier1] });
  assert.equal(multimodalTiered.capabilities?.media, true);
  assert.equal(multimodalTiered.capabilities?.image, true);
  const mmRes = await multimodalTiered.evaluate({
    input: [{ type: 'media', mimeType: 'application/pdf', data: 'JVBERi0=' }],
    questions: [QUESTIONS[0]!],
  });
  assert.equal(textTier0Called, false, 'Tier 0 declaring media:false must be skipped without crashing');
  assert.equal(mmRes.servedModel, 'gemini-decision-1-001');
  assert.equal(mmRes.responseId, 'gem-99');
  assert.equal(mmRes.tiers?.[0]?.skippedReason, 'unsupported_modality');

  // With escalateOnError, a later tier can recover from a timeout. Cancelling the outer signal ends evaluation.
  const hangingTier0: DecisionProvider = {
    id: 'local',
    model: 'local-slow',
    async evaluate() { return new Promise(() => {}); },
  };
  const timeoutTiered = tieredDecisionProvider({
    tiers: [hangingTier0, multimodalTier1],
    timeoutMs: 25,
    escalateOnError: true,
  });
  const recovered = await timeoutTiered.evaluate({ input: 'ok', questions: [QUESTIONS[0]!] });
  assert.equal(recovered.answers.eligible?.kind, 'predicate');
  assert.equal(recovered.tiers?.length, 2);

  // Answers drawn from two tiers retain response metadata per answer and tier. The batch omits a single servedModel and responseId.
  const splitTier0: DecisionProvider = {
    id: 'local',
    model: 'qwen',
    async evaluate() {
      return {
        provider: 'local',
        model: 'qwen',
        servedModel: 'qwen-live',
        responseId: 'resp-0',
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', probability: 0.96, outcome: true, confidence: 0.96, servedModel: 'qwen-live', responseId: 'resp-0' },
          bucket: { kind: 'abstain', name: 'bucket', reason: 'provider_abstained' },
        },
      };
    },
  };
  const splitTier1: DecisionProvider = {
    id: 'openai-decisions',
    model: 'gpt-6-luna',
    async evaluate() {
      return {
        provider: 'openai-decisions',
        model: 'gpt-6-luna',
        servedModel: 'gpt-6-luna-live',
        responseId: 'resp-1',
        answers: {
          bucket: { kind: 'choice', name: 'bucket', choice: 'tier_a', confidence: 0.91, probabilities: { tier_a: 0.91, tier_b: 0.09 }, servedModel: 'gpt-6-luna-live', responseId: 'resp-1' },
        },
      };
    },
  };
  const splitTiered = tieredDecisionProvider({ tiers: [splitTier0, splitTier1] });
  const splitRes = await splitTiered.evaluate({ input: 'ok', questions: [QUESTIONS[0]!, QUESTIONS[1]!] });
  assert.equal(splitRes.servedModel, undefined, 'split-tier batch omits ambiguous top-level servedModel');
  assert.equal(splitRes.responseId, undefined, 'split-tier batch omits ambiguous top-level responseId');
  assert.equal(splitRes.model, 'qwen->gpt-6-luna');
  assert.equal(splitRes.tiers?.[0]?.responseId, 'resp-0');
  assert.equal(splitRes.tiers?.[1]?.responseId, 'resp-1');

  // The band must satisfy 0 <= rejectAtMost <= 0.5 <= acceptAtLeast <= 1.
  for (const badBand of [{ rejectAtMost: 0.1, acceptAtLeast: 0.4 }, { rejectAtMost: 0.6, acceptAtLeast: 0.9 }]) {
    await assert.rejects(
      () => evaluator.evaluate(tightScoreProvider, {
        configurationId: 'bad-band',
        input: 'ok',
        questions: [QUESTIONS[0]!],
        predicateThresholds: badBand,
      }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
    );
  }

  // A tiered provider accepts class instances. Malformed usage fails receipt parsing, and null L1 receipt options fail configuration validation.
  class ClassDecisionTier implements DecisionProvider {
    constructor(readonly id: string, readonly model: string) {}
    async evaluate() {
      return {
        provider: this.id,
        model: this.model,
        answers: { eligible: { kind: 'predicate' as const, name: 'eligible', probability: 0.92, outcome: true, confidence: 0.92 } },
      };
    }
  }
  const classTiered = tieredDecisionProvider({ tiers: [new ClassDecisionTier('c0', 'm0'), new ClassDecisionTier('c1', 'm1')] });
  const classEval = await evaluator.evaluate(classTiered, { configurationId: 'class-eval', input: 'ok', questions: [QUESTIONS[0]!] });
  assert.equal(classEval.status, 'assessed');

  assert.throws(
    () => parseAssessment(JSON.stringify({ ...classEval, usage: { inputTokens: -1 } })),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );
  assert.throws(
    () => prepareDecisionOffchainReceipt(classEval, null as never),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  // Both direct and tiered evaluation preserve a provider's timeout code and omit its message.
  const secretTimeoutTier: DecisionProvider = {
    id: 'leaky-t',
    model: 'm0',
    async evaluate() {
      throw new AvaAgentError('timeout', 'SECRET_UPSTREAM_CREDS');
    },
  };
  await assert.rejects(
    () => evaluator.evaluate(secretTimeoutTier, { configurationId: 'sanitize-eval', input: 'ok', questions: [QUESTIONS[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'timeout' && !e.message.includes('SECRET_UPSTREAM_CREDS'),
  );
});

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
type Assert<T extends true> = T;

test('evaluation commits to instructions and preserves unresolved questions when linking an assessment', async () => {
  const evaluator = new AvaDecisionEvaluator();

  // Normalize custom provider usage by dropping extra fields and empty objects. Invalid numeric values yield invalid_response.
  const messyUsageProvider: DecisionProvider = {
    id: 'custom-usage',
    model: 'm1',
    async evaluate() {
      return {
        provider: 'custom-usage',
        model: 'm1',
        usage: { inputTokens: 12, extraVendorKey: 999 } as never,
        answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } },
      };
    },
  };
  const cleanedUsage = await evaluator.evaluate(messyUsageProvider, {
    configurationId: 'usage-strip',
    input: 'x',
    questions: [QUESTIONS[0]!],
  });
  assert.deepEqual(cleanedUsage.usage, { inputTokens: 12 });
  assert.deepEqual(parseAssessment(serializeAssessment(cleanedUsage)), cleanedUsage);

  const emptyUsageProvider: DecisionProvider = {
    id: 'empty-usage',
    model: 'm1',
    async evaluate() {
      return {
        provider: 'empty-usage',
        model: 'm1',
        usage: {},
        answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } },
      };
    },
  };
  const collapsedUsage = await evaluator.evaluate(emptyUsageProvider, {
    configurationId: 'usage-empty',
    input: 'x',
    questions: [QUESTIONS[0]!],
  });
  assert.equal(collapsedUsage.usage, undefined);
  assert.deepEqual(parseAssessment(serializeAssessment(collapsedUsage)), collapsedUsage);

  for (const badUsage of [{ inputTokens: -1 }, { outputTokens: Number.NaN }, 'bad']) {
    await assert.rejects(
      () => evaluator.evaluate({
        id: 'bad-usage',
        model: 'm1',
        async evaluate() {
          return {
            provider: 'bad-usage',
            model: 'm1',
            usage: badUsage as never,
            answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } },
          };
        },
      }, { configurationId: 'bad-u', input: 'x', questions: [QUESTIONS[0]!] }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
    );
  }

  // The next tier can recover from invalid usage without including the failed tier's counts.
  const tieredBadUsage = tieredDecisionProvider({
    escalateOnError: true,
    tiers: [
      {
        id: 't0',
        model: 'm0',
        async evaluate() {
          return {
            provider: 't0',
            model: 'm0',
            usage: { inputTokens: -5 },
            answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } },
          };
        },
      },
      {
        id: 't1',
        model: 'm1',
        async evaluate() {
          return {
            provider: 't1',
            model: 'm1',
            usage: { inputTokens: 7, outputTokens: 2 },
            answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.95, outcome: true, confidence: 0.95 } },
          };
        },
      },
    ],
  });
  const recoveredUsage = await tieredBadUsage.evaluate({ input: 'x', questions: [QUESTIONS[0]!] });
  assert.deepEqual(recoveredUsage.usage, { inputTokens: 7, outputTokens: 2 });

  // Malformed tier metadata yields invalid_response. Valid tier metadata is copied before the evaluator uses it.
  for (const badTiers of [[], [{ provider: '', model: 'm', questions: ['eligible'] }], 'not-array']) {
    await assert.rejects(
      () => evaluator.evaluate({
        id: 'bad-tiers',
        model: 'm1',
        async evaluate() {
          return {
            provider: 'bad-tiers',
            model: 'm1',
            tiers: badTiers as never,
            answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } },
          };
        },
      }, { configurationId: 'bad-t', input: 'x', questions: [QUESTIONS[0]!] }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
    );
  }
  const mutableTiers = [{ provider: 'p0', model: 'm0', questions: ['eligible'] }];
  const clonedTiersRes = await evaluator.evaluate({
    id: 'clone-tiers',
    model: 'm1',
    async evaluate() {
      return {
        provider: 'clone-tiers',
        model: 'm1',
        tiers: mutableTiers,
        answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } },
      };
    },
  }, { configurationId: 'clone-t', input: 'x', questions: [QUESTIONS[0]!] });
  mutableTiers[0]!.questions.push('tampered');
  assert.deepEqual(clonedTiersRes.receipt.tiers?.[0]?.questions, ['eligible']);

  // Unannotated tiers leave image, media and system instruction capabilities enabled, with no provider MIME type restriction.
  const unannotatedTiered = tieredDecisionProvider({
    tiers: [
      { id: 'u0', model: 'm0', async evaluate() { return { provider: 'u0', model: 'm0', answers: {} }; } },
      { id: 'u1', model: 'm1', async evaluate() { return { provider: 'u1', model: 'm1', answers: {} }; } },
    ],
  });
  assert.equal(unannotatedTiered.capabilities?.image, true);
  assert.equal(unannotatedTiered.capabilities?.remoteImageUrls, true);
  assert.equal(unannotatedTiered.capabilities?.media, true);
  assert.equal(unannotatedTiered.capabilities?.systemInstructions, true);
  assert.equal(unannotatedTiered.capabilities?.mediaMimeTypes, undefined);

  // Anthropic's PDF-only media support skips the audio request, which goes to Gemini.
  let anthropicAudioCalled = false;
  const anthropicTier = anthropicDecisions({
    model: 'claude-sonnet-4-6',
    create: async () => { anthropicAudioCalled = true; throw new Error('should skip audio'); },
  });
  const geminiTier = geminiDecisionsProvider({
    create: async () => ({
      answers: { eligible: { value: true, probability: 0.91 } },
    }),
  });
  const pdfAndMediaTiered = tieredDecisionProvider({ tiers: [anthropicTier, geminiTier] });
  assert.equal(pdfAndMediaTiered.capabilities?.media, true);
  assert.equal(pdfAndMediaTiered.capabilities?.mediaMimeTypes, undefined);
  const audioRes = await pdfAndMediaTiered.evaluate({
    input: [{ type: 'media', mimeType: 'audio/mp3', data: 'SUQz' }],
    questions: [QUESTIONS[0]!],
  });
  assert.equal(anthropicAudioCalled, false);
  assert.equal(audioRes.tiers?.[0]?.skippedReason, 'unsupported_modality');
  assert.equal(audioRes.answers.eligible?.kind, 'predicate');

  // Jev and Anthropic together advertise PDF media. They reject audio before either evaluates it.
  let jevAudioCalled = false;
  const jevTier = jevDecisions({
    model: 'jev-1',
    systemOne: async () => { jevAudioCalled = true; throw new Error('should not run'); },
  });
  const jevPlusAnthropic = tieredDecisionProvider({ tiers: [jevTier, anthropicTier] });
  assert.deepEqual(jevPlusAnthropic.capabilities?.mediaMimeTypes, ['application/pdf']);
  await assert.rejects(
    () => jevPlusAnthropic.evaluate({
      input: [{ type: 'media', mimeType: 'audio/mp3', data: 'SUQz' }],
      questions: [QUESTIONS[0]!],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.equal(jevAudioCalled, false);

  // Jev is skipped when the request has system instructions. OpenAI receives the instructions in the developer message.
  let jevSysCalled = false;
  let openaiSeenDev: unknown;
  const openaiSysTier = openAIDecisionsProvider({
    create: async (req) => {
      openaiSeenDev = req.input;
      return { model: 'gpt-6-luna', answers: [{ type: 'predicate', name: 'eligible', probability: 0.94 }] };
    },
  });
  const jevPlusOpenai = tieredDecisionProvider({
    tiers: [
      jevDecisions({ model: 'jev-1', systemOne: async () => { jevSysCalled = true; throw new Error('should skip'); } }),
      openaiSysTier,
    ],
  });
  assert.equal(jevPlusOpenai.capabilities?.systemInstructions, true);
  const sysRes = await evaluator.evaluate(jevPlusOpenai, {
    configurationId: 'sys-tiered.v1',
    systemInstructions: { type: 'text', text: 'Strict AVA compliance rubric', promptCacheBreakpoint: 'explicit' },
    input: 'Evidence packet',
    questions: [QUESTIONS[0]!],
  });
  assert.equal(jevSysCalled, false);
  assert.equal(sysRes.receipt.tiers?.[0]?.skippedReason, 'unsupported_modality');
  assert.ok(Array.isArray(openaiSeenDev));
  assert.equal((openaiSeenDev as { role: string }[])[0]?.role, 'developer');

  // Changing or omitting the system instructions changes the questionsHash used for verification.
  assert.equal(
    verifyAssessmentInputCommitment(sysRes.receipt, {
      input: 'Evidence packet',
      questions: [QUESTIONS[0]!],
      systemInstructions: { type: 'text', text: 'Strict AVA compliance rubric', promptCacheBreakpoint: 'explicit' },
    }),
    true,
  );
  assert.equal(
    verifyAssessmentInputCommitment(sysRes.receipt, {
      input: 'Evidence packet',
      questions: [QUESTIONS[0]!],
    }),
    false,
  );
  assert.equal(
    verifyAssessmentInputCommitment(sysRes.receipt, {
      input: 'Evidence packet',
      questions: [QUESTIONS[0]!],
      systemInstructions: 'Different rubric',
    }),
    false,
  );

  const partialProvider: DecisionProvider = {
    id: 'local',
    model: 'qwen',
    async evaluate() {
      return {
        provider: 'local',
        model: 'qwen',
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', probability: 0.55, outcome: true, confidence: 0.55 },
          bucket: { kind: 'choice', name: 'bucket', choice: 'tier_a', confidence: 0.52, probabilities: { tier_a: 0.52, tier_b: 0.48 } },
          rubric: { kind: 'score', name: 'rubric', score: 2, levelIndex: 2, label: 'high', confidence: 0.94 },
        },
      };
    },
  };
  const typedPartial = await evaluator.evaluate(partialProvider, {
    configurationId: 'typed-partial.v1',
    systemInstructions: 'Apply rubric strictly',
    input: 'Evidence packet',
    questions: [
      { type: 'predicate', name: 'eligible', instructions: 'Eligible?' },
      {
        type: 'choice',
        name: 'bucket',
        instructions: 'Bucket?',
        choices: [
          { value: 'tier_a', description: 'A' },
          { value: 'tier_b', description: 'B' },
        ],
      },
      {
        type: 'score',
        name: 'rubric',
        instructions: 'Score?',
        levels: [
          { label: 'low', value: 0 },
          { label: 'mid', value: 1 },
          { label: 'high', value: 2 },
        ],
      },
    ],
    predicateThresholds: { rejectAtMost: 0.25, acceptAtLeast: 0.75 },
    minimumMargin: 0.2,
    questionPolicies: {
      rubric: { minimumMargin: null },
    },
  });

  // Const-typed questions retain the answer type associated with each name.
  type _CheckEligible = Assert<Equal<typeof typedPartial.receipt.assessments.eligible.answer, PredicateAnswer | DecisionAbstainAnswer>>;
  type _CheckBucket = Assert<Equal<typeof typedPartial.receipt.assessments.bucket.answer, MultiChoiceAnswer<'tier_a' | 'tier_b'> | DecisionAbstainAnswer>>;
  type _CheckRubric = Assert<Equal<typeof typedPartial.receipt.assessments.rubric.answer, ScoreAnswer<'low' | 'mid' | 'high'> | DecisionAbstainAnswer>>;
  const _widenCheck: DecisionAssessmentResult = typedPartial;
  void (_widenCheck satisfies DecisionAssessmentResult);
  const _typeProof: [_CheckEligible, _CheckBucket, _CheckRubric] = [true, true, true];
  assert.equal(_typeProof.length, 3);

  void evaluator.evaluate(partialProvider, {
    configurationId: 'typo-check',
    input: 'x',
    questions: [{ type: 'predicate', name: 'eligible', instructions: 'Eligible?' }],
    // @ts-expect-error typo in questionPolicies must be rejected at compile time
    questionPolicies: { eligble: { minimumConfidence: 0.5 } },
  }).catch(() => {});

  const remaining = unresolvedQuestions(
    typedPartial,
    [
      { type: 'predicate', name: 'eligible', instructions: 'Eligible?' },
      {
        type: 'choice',
        name: 'bucket',
        instructions: 'Bucket?',
        choices: [
          { value: 'tier_a', description: 'A' },
          { value: 'tier_b', description: 'B' },
        ],
      },
      {
        type: 'score',
        name: 'rubric',
        instructions: 'Score?',
        levels: [
          { label: 'low', value: 0 },
          { label: 'mid', value: 1 },
          { label: 'high', value: 2 },
        ],
      },
    ],
    'Apply rubric strictly',
  );
  assert.deepEqual(remaining.map(q => q.name), ['eligible', 'bucket']);

  // unresolvedQuestions checks both the supplied questions and system instructions against questionsHash.
  assert.throws(
    () => unresolvedQuestions(typedPartial, QUESTIONS),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // The linked follow-up evaluates the abstained subset.
  const followUp = await evaluator.evaluate({
    id: 'frontier',
    model: 'gpt-6-luna',
    async evaluate() {
      return {
        provider: 'frontier',
        model: 'gpt-6-luna',
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', probability: 0.93, outcome: true, confidence: 0.93 },
          bucket: { kind: 'choice', name: 'bucket', choice: 'tier_b', confidence: 0.91, probabilities: { tier_a: 0.09, tier_b: 0.91 } },
        },
      };
    },
  }, {
    configurationId: 'typed-followup.v1',
    systemInstructions: 'Apply rubric strictly',
    input: 'Evidence packet',
    questions: remaining,
    parentReceiptHash: typedPartial.receiptHash,
  });
  const handoff = linkAssessment(typedPartial, followUp);
  assert.deepEqual(handoff, {
    version: 'ava.decision-handoff.v1',
    previousReceiptHash: typedPartial.receiptHash,
    nextReceiptHash: followUp.receiptHash,
  });

  // Reject a wrong parent hash, a fully assessed parent, a decided question or a question absent from the parent.
  const wrongParent = await evaluator.evaluate({
    id: 'frontier',
    model: 'gpt-6-luna',
    async evaluate() {
      return {
        provider: 'frontier',
        model: 'gpt-6-luna',
        answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } },
      };
    },
  }, {
    configurationId: 'wrong-parent',
    input: 'Evidence packet',
    questions: [remaining[0]!],
  });
  assert.throws(
    () => linkAssessment(typedPartial, wrongParent),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  const reEvalDecided = await evaluator.evaluate({
    id: 'frontier',
    model: 'gpt-6-luna',
    async evaluate() {
      return {
        provider: 'frontier',
        model: 'gpt-6-luna',
        answers: { rubric: { kind: 'score', name: 'rubric', score: 2, levelIndex: 2, label: 'high', confidence: 0.95 } },
      };
    },
  }, {
    configurationId: 're-eval-decided',
    input: 'Evidence packet',
    questions: [QUESTIONS[2]!],
    parentReceiptHash: typedPartial.receiptHash,
  });
  assert.throws(
    () => linkAssessment(typedPartial, reEvalDecided),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  assert.throws(
    () => linkAssessment(followUp, reEvalDecided),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // Mutating the provider's request leaves the assessment inputs and the next tier's request intact.
  const mutatingProvider: DecisionProvider = {
    id: 'mutator',
    model: 'm-mut',
    async evaluate(req) {
      const mutableQuestions = req.questions as unknown as Array<Record<string, unknown>>;
      const mutableChoices = (mutableQuestions[1]!.choices as Array<{ value: string; description: string }>);
      mutableChoices.push({ value: 'hacked_option', description: 'Injected' });
      mutableQuestions.pop();
      if (Array.isArray(req.input) && req.input[0]?.type === 'json') {
        (req.input[0].data as Record<string, unknown>).tampered = true;
      }
      if (req.systemInstructions && typeof req.systemInstructions === 'object') {
        (req.systemInstructions as { text: string }).text = 'EVIL_OVERRIDE';
      }
      return {
        provider: 'mutator',
        model: 'm-mut',
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 },
          bucket: { kind: 'choice', name: 'bucket', choice: 'hacked_option', confidence: 0.95 },
          rubric: { kind: 'score', name: 'rubric', score: 2, levelIndex: 2, label: 'high', confidence: 0.95 },
        },
      };
    },
  };
  await assert.rejects(
    () => evaluator.evaluate(mutatingProvider, {
      configurationId: 'mut-guard',
      systemInstructions: 'Original rubric',
      input: { type: 'json', data: { safe: true } },
      questions: QUESTIONS,
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
    'mutating req.questions.choices must NOT allow injected choice past validation',
  );

  let tier1SawTamperedInput = false;
  let tier1SawTamperedSys = false;
  const mutatingTiered = tieredDecisionProvider({
    tiers: [
      {
        id: 't0-mut',
        model: 'm0',
        async evaluate(req) {
          if (Array.isArray(req.input) && req.input[0]?.type === 'json') {
            (req.input[0].data as Record<string, unknown>).tampered = true;
          }
          if (req.systemInstructions && typeof req.systemInstructions === 'object') {
            (req.systemInstructions as { text: string }).text = 'TAMPERED';
          }
          (req.questions as unknown[]).length = 0;
          return {
            provider: 't0-mut',
            model: 'm0',
            answers: { eligible: { kind: 'abstain', name: 'eligible', reason: 'provider_abstained' } },
          };
        },
      },
      {
        id: 't1-clean',
        model: 'm1',
        async evaluate(req) {
          tier1SawTamperedInput = Array.isArray(req.input) && req.input[0]?.type === 'json'
            && 'tampered' in (req.input[0].data as Record<string, unknown>);
          tier1SawTamperedSys = typeof req.systemInstructions === 'object'
            && req.systemInstructions.text === 'TAMPERED';
          return {
            provider: 't1-clean',
            model: 'm1',
            answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.92, outcome: true, confidence: 0.92 } },
          };
        },
      },
    ],
  });
  const isolatedRes = await evaluator.evaluate(mutatingTiered, {
    configurationId: 'tier-isolation',
    systemInstructions: 'Original rubric',
    input: { type: 'json', data: { safe: true } },
    questions: [QUESTIONS[0]!],
  });
  assert.equal(isolatedRes.status, 'assessed');
  assert.equal(tier1SawTamperedInput, false);
  assert.equal(tier1SawTamperedSys, false);

  // A matching receipt hash is insufficient when the receipt lacks an assessment for one of the committed questions.
  const incompleteReceipt = {
    ...typedPartial.receipt,
    status: 'abstained' as const,
    assessments: { eligible: typedPartial.receipt.assessments.eligible },
    policy: { predicateThresholds: typedPartial.receipt.policy!.predicateThresholds! },
  };
  const incompleteResult = {
    status: 'abstained' as const,
    receipt: incompleteReceipt,
    receiptHash: assessmentReceiptHash(incompleteReceipt),
  };
  assert.throws(
    () => unresolvedQuestions(incompleteResult, [
      { type: 'predicate', name: 'eligible', instructions: 'Eligible?' },
      {
        type: 'choice',
        name: 'bucket',
        instructions: 'Bucket?',
        choices: [
          { value: 'tier_a', description: 'A' },
          { value: 'tier_b', description: 'B' },
        ],
      },
      {
        type: 'score',
        name: 'rubric',
        instructions: 'Score?',
        levels: [
          { label: 'low', value: 0 },
          { label: 'mid', value: 1 },
          { label: 'high', value: 2 },
        ],
      },
    ], 'Apply rubric strictly'),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );
});

test('a committee requires a strict majority and reports statistics only for members in agreement', async () => {
  const evaluator = new AvaDecisionEvaluator();

  // A committee requires at least two members and a quorum above half the configured membership.
  const dummy: DecisionProvider = {
    id: 'm',
    model: 'm1',
    async evaluate() { return { provider: 'm', model: 'm1', answers: {} }; },
  };
  assert.throws(
    () => committeeDecisionProvider({ members: [dummy] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.throws(
    () => committeeDecisionProvider({ members: [dummy, dummy, dummy], quorum: 1 }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.throws(
    () => committeeDecisionProvider({ members: [dummy, dummy, dummy, dummy], quorum: 2 }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.throws(
    () => committeeDecisionProvider({ members: [dummy, dummy], quorum: 3 }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  // With a two-vote quorum, average the two affirmative votes to get 0.55.
  // Average choice probabilities from the two tier_a votes.
  // The three score votes select different levels, so the score abstains.
  const m1: DecisionProvider = {
    id: 'openai-decisions',
    model: 'gpt-6-luna',
    capabilities: { json: true, image: true, remoteImageUrls: true, media: false, systemInstructions: true, calibratedProbabilities: true, maxQuestionsPerBatch: 400 },
    async evaluate() {
      return {
        provider: 'openai-decisions',
        model: 'gpt-6-luna',
        servedModel: 'gpt-6-luna-live',
        responseId: 'r-oai',
        usage: { inputTokens: 100, outputTokens: 0, totalTokens: 100 },
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', outcome: true, probability: 0.55, confidence: 0.55 },
          bucket: { kind: 'choice', name: 'bucket', choice: 'tier_a', confidence: 0.9, probabilities: { tier_a: 0.9, tier_b: 0.1 } },
          rubric: { kind: 'score', name: 'rubric', score: 0, levelIndex: 0, label: 'low', confidence: 0.8 },
        },
      };
    },
  };
  const m2: DecisionProvider = {
    id: 'gemini-decisions',
    model: 'gemini-decision-1',
    capabilities: { json: true, image: true, remoteImageUrls: true, media: true, systemInstructions: false, calibratedProbabilities: true, maxQuestionsPerBatch: 1000 },
    async evaluate() {
      return {
        provider: 'gemini-decisions',
        model: 'gemini-decision-1',
        responseId: 'r-gem',
        usage: { inputTokens: 120, outputTokens: 0, totalTokens: 120 },
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', outcome: true, probability: 0.55, confidence: 0.55 },
          bucket: { kind: 'choice', name: 'bucket', choice: 'tier_a', confidence: 0.8, probabilities: { tier_a: 0.8, tier_b: 0.2 } },
          rubric: { kind: 'score', name: 'rubric', score: 1, levelIndex: 1, label: 'mid', confidence: 0.7 },
        },
      };
    },
  };
  const m3: DecisionProvider = {
    id: 'anthropic-decisions',
    model: 'claude-sonnet-4-6',
    capabilities: { json: true, image: true, remoteImageUrls: true, media: true, mediaMimeTypes: ['application/pdf'], systemInstructions: true, calibratedProbabilities: false, maxQuestionsPerBatch: 8 },
    async evaluate() {
      return {
        provider: 'anthropic-decisions',
        model: 'claude-sonnet-4-6',
        responseId: 'r-ant',
        usage: { inputTokens: 80, outputTokens: 20, totalTokens: 100 },
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', outcome: false, probability: 0.1, confidence: 0.9 },
          bucket: { kind: 'choice', name: 'bucket', choice: 'tier_b', confidence: 0.85 },
          rubric: { kind: 'score', name: 'rubric', score: 2, levelIndex: 2, label: 'high', confidence: 0.85 },
        },
      };
    },
  };

  const committee = committeeDecisionProvider({ members: [m1, m2, m3] });
  // Capabilities must have enough supporting members to reach the two-vote quorum.
  assert.equal(committee.capabilities?.media, true, '2 of 3 support media');
  assert.deepEqual(committee.capabilities?.mediaMimeTypes, ['application/pdf'], 'only PDF is supported by >= 2 members');
  assert.equal(committee.capabilities?.systemInstructions, true, '2 of 3 support systemInstructions');
  assert.equal(committee.capabilities?.calibratedProbabilities, true, '2 of 3 have calibrated probabilities');
  assert.equal(committee.capabilities?.maxQuestionsPerBatch, 400, '2nd largest of [1000, 400, 8] is 400');

  const assessed = await evaluator.evaluate(committee, {
    configurationId: 'committee.v1',
    input: 'Governance evidence',
    questions: QUESTIONS,
  });
  assert.equal(assessed.status, 'partial');
  assert.equal(assessed.receipt.assessments.eligible?.status, 'decided');
  assert.equal(assessed.receipt.assessments.eligible?.answer.kind, 'predicate');
  if (assessed.receipt.assessments.eligible?.answer.kind === 'predicate') {
    assert.equal(assessed.receipt.assessments.eligible.answer.outcome, true);
    assert.equal(assessed.receipt.assessments.eligible.answer.probability, 0.55);
  }
  assert.equal(assessed.receipt.assessments.bucket?.status, 'decided');
  if (assessed.receipt.assessments.bucket?.answer.kind === 'choice') {
    assert.equal(assessed.receipt.assessments.bucket.answer.choice, 'tier_a');
    assert.equal(assessed.receipt.assessments.bucket.answer.confidence, 0.85);
    assert.deepEqual(assessed.receipt.assessments.bucket.answer.probabilities, { tier_a: 0.85, tier_b: 0.15 });
  }
  assert.equal(assessed.receipt.assessments.rubric?.status, 'abstained');
  assert.equal(assessed.receipt.assessments.rubric?.abstentionReason, 'provider_abstained');
  assert.deepEqual(assessed.usage, { inputTokens: 300, outputTokens: 20, totalTokens: 320 });
  assert.equal(assessed.receipt.members?.length, 3);
  assert.deepEqual(assessed.receipt.members?.map(m => m.status), ['voted', 'voted', 'voted']);
  assert.deepEqual(parseAssessment(serializeAssessment(assessed)), assessed);

  // Gemini is skipped because the request includes system instructions.
  // The two remaining votes disagree on the predicate.
  const sysCommitteeRes = await evaluator.evaluate(committee, {
    configurationId: 'committee-sys.v1',
    systemInstructions: 'Apply strict AVA rule',
    input: 'Evidence',
    questions: [QUESTIONS[0]!, QUESTIONS[1]!],
  });
  assert.equal(sysCommitteeRes.receipt.members?.[1]?.status, 'skipped');
  assert.equal(sysCommitteeRes.receipt.members?.[1]?.skippedReason, 'unsupported_modality');
  assert.equal(sysCommitteeRes.receipt.assessments.eligible?.status, 'abstained');
  assert.deepEqual(parseAssessment(serializeAssessment(sysCommitteeRes)), sysCommitteeRes);

  // Omit the predicate probability when an agreeing member omits it.
  const noProbMember: DecisionProvider = {
    id: 'ollama',
    model: 'qwen',
    async evaluate() {
      return {
        provider: 'ollama',
        model: 'qwen',
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', outcome: true },
          rubric: { kind: 'score', name: 'rubric', score: 2, levelIndex: 2, label: 'high', confidence: 0.9 },
        },
      };
    },
  };
  const probMember: DecisionProvider = {
    id: 'openai-decisions',
    model: 'gpt-6-luna',
    async evaluate() {
      return {
        provider: 'openai-decisions',
        model: 'gpt-6-luna',
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', outcome: true, probability: 0.95, confidence: 0.95 },
          rubric: { kind: 'score', name: 'rubric', score: 1.8, levelIndex: 2, label: 'high', confidence: 0.8 },
        },
      };
    },
  };
  const hybridCommittee = committeeDecisionProvider({ members: [noProbMember, probMember] });
  const hybridRes = await evaluator.evaluate(hybridCommittee, {
    configurationId: 'hybrid.v1',
    input: 'Evidence',
    questions: [QUESTIONS[0]!, QUESTIONS[2]!],
    predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
  });
  assert.equal(hybridRes.receipt.assessments.eligible?.status, 'abstained');
  assert.equal(hybridRes.receipt.assessments.eligible?.abstentionReason, 'missing_probabilities');
  assert.equal(hybridRes.receipt.assessments.rubric?.status, 'decided');
  if (hybridRes.receipt.assessments.rubric?.answer.kind === 'score') {
    assert.equal(hybridRes.receipt.assessments.rubric.answer.levelIndex, 2);
    assert.equal(hybridRes.receipt.assessments.rubric.answer.score, 1.9);
    assert.equal(hybridRes.receipt.assessments.rubric.answer.confidence, 0.85);
  }

  // The two successful members reach quorum. The member that failed records transport_error.
  const failingMember: DecisionProvider = {
    id: 'flaky',
    model: 'flaky-1',
    async evaluate() { throw new AvaAgentError('transport_error', 'SECRET_KEY_LEAK'); },
  };
  const resilientCommittee = committeeDecisionProvider({ members: [m1, m2, failingMember] });
  const resilientRes = await evaluator.evaluate(resilientCommittee, {
    configurationId: 'resilient.v1',
    input: 'Evidence',
    questions: [QUESTIONS[0]!],
  });
  assert.equal(resilientRes.status, 'assessed');
  assert.equal(resilientRes.receipt.members?.[2]?.status, 'failed');
  assert.equal(resilientRes.receipt.members?.[2]?.errorCode, 'transport_error');
  assert.deepEqual(parseAssessment(serializeAssessment(resilientRes)), resilientRes);

  // Two failures prevent quorum. The error carries the SDK code and omits the upstream message.
  const deadCommittee = committeeDecisionProvider({ members: [m1, failingMember, failingMember] });
  await assert.rejects(
    () => deadCommittee.evaluate({ input: 'Evidence', questions: [QUESTIONS[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'transport_error' && !e.message.includes('SECRET_KEY_LEAK'),
  );

  // A cancelled signal ends the committee evaluation.
  const ac = new AbortController();
  ac.abort();
  await assert.rejects(
    () => resilientCommittee.evaluate({ input: 'Evidence', questions: [QUESTIONS[0]!] }, ac.signal),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'cancelled',
  );

  // Malformed custom member metadata is a provider response error (invalid_response).
  await assert.rejects(
    () => evaluator.evaluate({
      id: 'bad-members',
      model: 'm1',
      async evaluate() {
        return {
          provider: 'bad-members',
          model: 'm1',
          members: [{ provider: 'p', model: 'm', questions: ['eligible'], status: 'failed' }] as never,
          answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } },
        };
      },
    }, { configurationId: 'bad-m', input: 'x', questions: [QUESTIONS[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );

  // A member can cancel the batch without an outer signal. The tiered provider also propagates 'cancelled'.
  const cancellingMember: DecisionProvider = {
    id: 'cancel-m',
    model: 'm-c',
    async evaluate() { throw new AvaAgentError('cancelled', 'internal abort'); },
  };
  const cancelCommittee = committeeDecisionProvider({ members: [m1, m2, cancellingMember] });
  await assert.rejects(
    () => cancelCommittee.evaluate({ input: 'x', questions: [QUESTIONS[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'cancelled',
  );
  let fallbackTierCalled = false;
  const tieredWithCancelCommittee = tieredDecisionProvider({
    escalateOnError: true,
    tiers: [
      cancelCommittee,
      {
        id: 'backup',
        model: 'b1',
        async evaluate() { fallbackTierCalled = true; return { provider: 'backup', model: 'b1', answers: {} }; },
      },
    ],
  });
  await assert.rejects(
    () => tieredWithCancelCommittee.evaluate({ input: 'x', questions: [QUESTIONS[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'cancelled',
  );
  assert.equal(fallbackTierCalled, false);

  // A member configuration error invalidates the batch even when other members reach quorum.
  const badCfgMember: DecisionProvider = {
    id: 'bad-cfg',
    model: 'm-cfg',
    async evaluate() { throw new AvaAgentError('invalid_configuration', 'bad setup'); },
  };
  const cfgCommittee = committeeDecisionProvider({ members: [m1, m2, badCfgMember] });
  await assert.rejects(
    () => cfgCommittee.evaluate({ input: 'x', questions: [QUESTIONS[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  // Average the scores and level probabilities of the two members who agree.
  // Unanimous refusal yields provider_refusal. A timeout can still leave quorum, and disjoint MIME types disable media support.
  const scoreHighA: DecisionProvider = {
    id: 'sA',
    model: 'sA',
    async evaluate() {
      return {
        provider: 'sA',
        model: 'sA',
        answers: {
          rubric: {
            kind: 'score', name: 'rubric', score: 2, levelIndex: 2, label: 'high', confidence: 0.9,
            probabilities: [
              { label: 'low', value: 0, probability: 0.05 },
              { label: 'mid', value: 1, probability: 0.15 },
              { label: 'high', value: 2, probability: 0.80 },
            ],
          },
        },
      };
    },
  };
  const scoreHighB: DecisionProvider = {
    id: 'sB',
    model: 'sB',
    async evaluate() {
      return {
        provider: 'sB',
        model: 'sB',
        answers: {
          rubric: {
            kind: 'score', name: 'rubric', score: 1.8, levelIndex: 2, label: 'high', confidence: 0.8,
            probabilities: [
              { label: 'high', value: 2, probability: 0.90 },
              { label: 'low', value: 0, probability: 0.05 },
              { label: 'mid', value: 1, probability: 0.05 },
            ],
          },
        },
      };
    },
  };
  const scoreLowDissent: DecisionProvider = {
    id: 'sC',
    model: 'sC',
    async evaluate() {
      return {
        provider: 'sC',
        model: 'sC',
        answers: {
          rubric: {
            kind: 'score', name: 'rubric', score: 0, levelIndex: 0, label: 'low', confidence: 0.95,
            probabilities: [
              { label: 'low', value: 0, probability: 0.95 },
              { label: 'mid', value: 1, probability: 0.03 },
              { label: 'high', value: 2, probability: 0.02 },
            ],
          },
        },
      };
    },
  };
  const scoreComm = await committeeDecisionProvider({ members: [scoreHighA, scoreHighB, scoreLowDissent] }).evaluate({
    input: 'x', questions: [QUESTIONS[2]!],
  });
  assert.equal(scoreComm.answers.rubric?.kind, 'score');
  if (scoreComm.answers.rubric?.kind === 'score') {
    assert.equal(scoreComm.answers.rubric.score, 1.9);
    assert.equal(scoreComm.answers.rubric.confidence, 0.85);
    assert.deepEqual(scoreComm.answers.rubric.probabilities, [
      { label: 'low', value: 0, probability: 0.05 },
      { label: 'mid', value: 1, probability: 0.1 },
      { label: 'high', value: 2, probability: 0.85 },
    ]);
  }

  const refuser: DecisionProvider = {
    id: 'ref',
    model: 'r1',
    async evaluate() {
      return { provider: 'ref', model: 'r1', answers: { eligible: { kind: 'abstain', name: 'eligible', reason: 'provider_refusal' } } };
    },
  };
  const refusedComm = await committeeDecisionProvider({ members: [refuser, refuser] }).evaluate({
    input: 'x', questions: [QUESTIONS[0]!],
  });
  assert.equal(refusedComm.answers.eligible?.kind, 'abstain');
  if (refusedComm.answers.eligible?.kind === 'abstain') {
    assert.equal(refusedComm.answers.eligible.reason, 'provider_refusal');
  }

  const slowMember: DecisionProvider = {
    id: 'slow',
    model: 's-slow',
    async evaluate() { return new Promise(() => {}); },
  };
  const timeoutResilient = committeeDecisionProvider({ members: [m1, m2, slowMember], timeoutMs: 25 });
  const toRes = await timeoutResilient.evaluate({ input: 'x', questions: [QUESTIONS[0]!] });
  assert.equal(toRes.members?.[2]?.status, 'failed');
  assert.equal(toRes.members?.[2]?.errorCode, 'timeout');

  const disjointMedia = committeeDecisionProvider({
    members: [
      { ...dummy, id: 'pdf', capabilities: { media: true, mediaMimeTypes: ['application/pdf'] } },
      { ...dummy, id: 'mp3', capabilities: { media: true, mediaMimeTypes: ['audio/mp3'] } },
    ],
  });
  assert.equal(disjointMedia.capabilities?.media, false);
  assert.equal(disjointMedia.capabilities?.mediaMimeTypes, undefined);

  // The evaluator rejects contradictory tier traces. parseAssessment rejects contradictory member traces.
  for (const badTier of [
    { provider: 't0', model: 'm0', questions: ['eligible'], skippedReason: 'unsupported_modality', errorCode: 'timeout', escalatedQuestions: ['eligible'] },
    { provider: 't0', model: 'm0', questions: ['eligible'], errorCode: 'timeout', servedModel: 'fake', escalatedQuestions: ['eligible'] },
    { provider: 't0', model: 'm0', questions: ['eligible'], errorCode: 'timeout' },
  ]) {
    await assert.rejects(
      () => evaluator.evaluate({
        id: 'bad-tier',
        model: 'm1',
        async evaluate() {
          return {
            provider: 'bad-tier',
            model: 'm1',
            tiers: [badTier] as never,
            answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } },
          };
        },
      }, { configurationId: 'bad-tier-trace', input: 'x', questions: [QUESTIONS[0]!] }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
    );
  }
  for (const badMember of [
    { provider: 'm0', model: 'm0', questions: ['eligible'], status: 'voted', errorCode: 'timeout' },
    { provider: 'm0', model: 'm0', questions: ['eligible'], status: 'skipped' },
    { provider: 'm0', model: 'm0', questions: ['eligible'], status: 'failed', errorCode: 'timeout', servedModel: 'fake' },
  ]) {
    const forgedReceipt = { ...resilientRes.receipt, members: [badMember] };
    assert.throws(
      () => parseAssessment(JSON.stringify({ status: 'assessed', receipt: forgedReceipt, receiptHash: keccak256(toHex('any')) })),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
    );
  }
});

test('nested committees retain typed answers, member traces and the media requirements of each tier', async () => {
  const TYPED_QUESTIONS = [
    { type: 'predicate', name: 'eligible', instructions: 'Eligible?' },
    {
      type: 'choice',
      name: 'route',
      instructions: 'Pick route',
      choices: [
        { value: 'approve', description: 'Approve' },
        { value: 'hold', description: 'Hold' },
      ],
    },
    {
      type: 'score',
      name: 'quality',
      instructions: 'Rate quality',
      levels: [
        { label: 'poor', value: 0 },
        { label: 'adequate', value: 1 },
        { label: 'strong', value: 2 },
      ],
    },
  ] as const;

  // A question's declared type and status narrow its assessment.
  const typedProvider: DecisionProvider = {
    id: 'typed',
    model: 't1',
    async evaluate() {
      return {
        provider: 'typed',
        model: 't1',
        servedModel: 't1-2026-06',
        usage: { inputTokens: 100, outputTokens: 0, cachedTokens: 40, totalTokens: 100 },
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', probability: 0.92, outcome: true, confidence: 0.92 },
          route: {
            kind: 'choice',
            name: 'route',
            choice: 'approve',
            confidence: 0.55,
            probabilities: { approve: 0.55, hold: 0.45 },
          },
          quality: { kind: 'score', name: 'quality', score: 2, levelIndex: 2, label: 'strong', confidence: 0.95 },
        },
      };
    },
  };
  const telemetryEvents: AgentTelemetryEvent[] = [];
  const evaluator = new AvaDecisionEvaluator({
    onEvent: (ev) => {
      telemetryEvents.push(ev);
      if (ev.usage) (ev.usage as { inputTokens?: number }).inputTokens = 999999;
    },
  });
  const assessed = await evaluator.evaluate(typedProvider, {
    configurationId: 'cfg-discriminated',
    input: 'evidence',
    questions: TYPED_QUESTIONS,
    minimumConfidence: 0.8,
  });
  // Generic callers can read the typed assessment without a cast.
  const unwrap = <T extends DecisionAnswer>(qa: QuestionAssessment<T>): T => qa.answer;
  assert.equal(unwrap(assessed.receipt.assessments.eligible).kind, 'predicate');

  const el = assessed.receipt.assessments.eligible;
  if (el.status === 'decided') {
    const outcome: boolean = el.answer.outcome;
    assert.equal(outcome, true);
  } else {
    assert.fail('expected eligible decided');
  }
  const rt = assessed.receipt.assessments.route;
  if (rt.status === 'abstained') {
    const reason: string = rt.abstentionReason;
    assert.equal(reason, 'low_confidence');
  } else {
    assert.fail('expected route abstained');
  }
  const ql = assessed.receipt.assessments.quality;
  if (ql.status === 'decided') {
    const label: 'poor' | 'adequate' | 'strong' = ql.answer.label;
    assert.equal(label, 'strong');
  } else {
    assert.fail('expected quality decided');
  }

  // Telemetry includes servedModel, shallow-cloned usage, assessmentStatus, questionCount, abstainedCount.
  assert.equal(telemetryEvents.length, 1);
  assert.equal(telemetryEvents[0]?.outcome, 'abstained');
  assert.equal(telemetryEvents[0]?.assessmentStatus, 'partial');
  assert.equal(telemetryEvents[0]?.servedModel, 't1-2026-06');
  assert.equal(telemetryEvents[0]?.questionCount, 3);
  assert.equal(telemetryEvents[0]?.abstainedCount, 1);
  assert.equal(assessed.usage?.inputTokens, 100, 'mutating telemetry event.usage must not mutate result.usage');

  // The verifier accepts a DecisionAssessmentResult directly and rejects altered receipt hashes or invalid usage.
  assert.equal(verifyAssessmentInputCommitment(assessed, { input: 'evidence', questions: TYPED_QUESTIONS }), true);
  assert.equal(verifyAssessmentInputCommitment({ ...assessed, receiptHash: keccak256(toHex('tampered')) }, { input: 'evidence', questions: TYPED_QUESTIONS }), false);
  assert.equal(verifyAssessmentInputCommitment({ ...assessed, usage: { inputTokens: -1 } }, { input: 'evidence', questions: TYPED_QUESTIONS }), false);

  // Nesting a committee within a tier preserves inner traces through serialization and includes failures in telemetry.
  const failingTier0: DecisionProvider = {
    id: 'local-flaky',
    model: 'qwen-local',
    async evaluate() { throw new AvaAgentError('timeout', 'tier0 timeout'); },
  };
  const mVote1: DecisionProvider = {
    id: 'm1',
    model: 'mod1',
    async evaluate() {
      return { provider: 'm1', model: 'mod1', servedModel: 'mod1-v2', answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.91, outcome: true, confidence: 0.91 } } };
    },
  };
  const mVote2: DecisionProvider = {
    id: 'm2',
    model: 'mod2',
    async evaluate() {
      return { provider: 'm2', model: 'mod2', answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.89, outcome: true, confidence: 0.89 } } };
    },
  };
  const mFail: DecisionProvider = {
    id: 'm3',
    model: 'mod3',
    async evaluate() { throw new AvaAgentError('transport_error', 'down'); },
  };
  const innerCommittee = committeeDecisionProvider({ members: [mVote1, mVote2, mFail], quorum: 2 });
  const tieredWithCommittee = tieredDecisionProvider({
    tiers: [failingTier0, innerCommittee],
    escalateOnError: true,
  });
  const nestedEvents: AgentTelemetryEvent[] = [];
  const nestedRes = await evaluator.evaluate(tieredWithCommittee, {
    configurationId: 'cfg-nested-tc',
    input: 'doc',
    questions: [QUESTIONS[0]!],
    onEvent: ev => nestedEvents.push(ev),
  });
  assert.equal(nestedRes.status, 'assessed');
  assert.equal(nestedRes.receipt.tiers?.length, 2);
  assert.equal(nestedRes.receipt.tiers?.[0]?.errorCode, 'timeout');
  assert.equal(nestedRes.receipt.tiers?.[1]?.members?.length, 3);
  assert.equal(nestedRes.receipt.tiers?.[1]?.members?.[2]?.status, 'failed');
  assert.deepEqual(parseAssessment(serializeAssessment(nestedRes)), nestedRes);
  assert.equal(nestedEvents[0]?.degradedTiers, 1);
  assert.equal(nestedEvents[0]?.failedMembers, 1);

  // Nesting tiers within a committee also preserves the tier trace.
  const innerTiered = tieredDecisionProvider({ tiers: [failingTier0, mVote1], escalateOnError: true });
  const committeeWithTiered = committeeDecisionProvider({ members: [innerTiered, mVote2], quorum: 2 });
  const reverseEvents: AgentTelemetryEvent[] = [];
  const reverseRes = await evaluator.evaluate(committeeWithTiered, {
    configurationId: 'cfg-nested-ct',
    input: 'doc',
    questions: [QUESTIONS[0]!],
    onEvent: ev => reverseEvents.push(ev),
  });
  assert.equal(reverseRes.receipt.members?.[0]?.tiers?.length, 2);
  assert.equal(reverseRes.receipt.members?.[0]?.tiers?.[0]?.errorCode, 'timeout');
  assert.deepEqual(parseAssessment(serializeAssessment(reverseRes)), reverseRes);
  assert.equal(reverseEvents[0]?.degradedTiers, 1);
  assert.equal(reverseEvents[0]?.failedMembers, undefined, 'failedMembers omitted when 0');

  // Reject traces deeper than four levels and children on skipped or failed traces.
  const deepTier = {
    provider: 't0', model: 'm0', questions: ['eligible'],
    tiers: [{
      provider: 't1', model: 'm1', questions: ['eligible'],
      tiers: [{
        provider: 't2', model: 'm2', questions: ['eligible'],
        tiers: [{
          provider: 't3', model: 'm3', questions: ['eligible'],
          tiers: [{ provider: 't4', model: 'm4', questions: ['eligible'] }],
        }],
      }],
    }],
  };
  await assert.rejects(
    () => evaluator.evaluate({
      id: 'too-deep', model: 'm',
      async evaluate() {
        return { provider: 'too-deep', model: 'm', tiers: [deepTier] as never, answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } } };
      },
    }, { configurationId: 'cfg-deep', input: 'x', questions: [QUESTIONS[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
  await assert.rejects(
    () => evaluator.evaluate({
      id: 'bad-nested-skipped', model: 'm',
      async evaluate() {
        return {
          provider: 'bad-nested-skipped',
          model: 'm',
          tiers: [{ provider: 't0', model: 'm0', questions: ['eligible'], skippedReason: 'unsupported_modality', members: [{ provider: 'x', model: 'y', questions: ['eligible'], status: 'voted' }] }] as never,
          answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } },
        };
      },
    }, { configurationId: 'cfg-bad-skip-nest', input: 'x', questions: [QUESTIONS[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );

  // A tier can be skipped when the batch exceeds its question limit.
  const tenQuestions = Array.from({ length: 10 }, (_, i) => ({
    type: 'predicate' as const,
    name: `q_${i}`,
    instructions: `Check ${i}`,
  }));
  const cap8: DecisionProvider = {
    id: 'cap8',
    model: 'c8',
    capabilities: { json: true, image: true, media: false, systemInstructions: true, maxQuestionsPerBatch: 8 },
    async evaluate(req) {
      const answers: Record<string, DecisionAnswer> = {};
      for (const q of req.questions) {
        answers[q.name] = { kind: 'predicate', name: q.name, probability: 0.95, outcome: true, confidence: 0.95 };
      }
      return { provider: 'cap8', model: 'c8', answers };
    },
  };
  const cap400: DecisionProvider = {
    id: 'cap400',
    model: 'c400',
    capabilities: { json: true, image: true, media: false, systemInstructions: true, maxQuestionsPerBatch: 400 },
    async evaluate(req) {
      const answers: Record<string, DecisionAnswer> = {};
      for (const q of req.questions) {
        answers[q.name] = { kind: 'predicate', name: q.name, probability: 0.92, outcome: true, confidence: 0.92 };
      }
      return { provider: 'cap400', model: 'c400', answers };
    },
  };
  const tieredBatchSkip = tieredDecisionProvider({ tiers: [cap8, cap400] });
  assert.equal(tieredBatchSkip.capabilities?.maxQuestionsPerBatch, 400);
  const batchSkipRes = await evaluator.evaluate(tieredBatchSkip, {
    configurationId: 'cfg-batch-skip',
    input: 'ok',
    questions: tenQuestions,
  });
  assert.equal(batchSkipRes.status, 'assessed');
  assert.equal(batchSkipRes.receipt.tiers?.[0]?.skippedReason, 'batch_limit_exceeded');
  assert.equal(batchSkipRes.receipt.tiers?.[1]?.provider, 'cap400');

  // When the first tier abstains on two of ten questions, the eight-question tier can take the remaining two.
  const cap400Partial: DecisionProvider = {
    ...cap400,
    async evaluate(req) {
      const answers: Record<string, DecisionAnswer> = {};
      for (const q of req.questions) {
        const low = q.name === 'q_0' || q.name === 'q_1';
        answers[q.name] = { kind: 'predicate', name: q.name, probability: low ? 0.52 : 0.92, outcome: true, confidence: low ? 0.52 : 0.92 };
      }
      return { provider: 'cap400', model: 'c400', answers };
    },
  };
  const partialEscRes = await evaluator.evaluate(
    tieredDecisionProvider({ tiers: [cap400Partial, cap8], minimumConfidence: 0.8 }),
    { configurationId: 'cfg-partial-esc', input: 'ok', questions: tenQuestions, minimumConfidence: 0.8 },
  );
  assert.equal(partialEscRes.status, 'assessed');
  assert.deepEqual(partialEscRes.receipt.tiers?.[0]?.escalatedQuestions, ['q_0', 'q_1']);
  assert.deepEqual(partialEscRes.receipt.tiers?.[1]?.questions, ['q_0', 'q_1']);

  // When the first tier errors before answering, an eight-question tier cannot recover the full ten-question batch.
  let cap8CalledOnFullErr = false;
  await assert.rejects(
    () => tieredDecisionProvider({
      tiers: [
        { ...cap400, async evaluate() { throw new AvaAgentError('timeout', 't0 down'); } },
        { ...cap8, async evaluate(req) { cap8CalledOnFullErr = true; return cap8.evaluate(req); } },
      ],
      escalateOnError: true,
    }).evaluate({ input: 'ok', questions: tenQuestions }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'timeout',
  );
  assert.equal(cap8CalledOnFullErr, false, 'Tier 1 with cap 8 must not be invoked to recover a 10-question failure');

  // The committee marks the eight-question member as batch_limit_exceeded for a ten-question batch.
  const commBatchSkip = committeeDecisionProvider({ members: [cap8, cap400, { ...cap400, id: 'cap400b' }], quorum: 2 });
  const commBatchRes = await evaluator.evaluate(commBatchSkip, {
    configurationId: 'cfg-comm-batch-skip',
    input: 'ok',
    questions: tenQuestions,
  });
  assert.equal(commBatchRes.receipt.members?.[0]?.status, 'skipped');
  assert.equal(commBatchRes.receipt.members?.[0]?.skippedReason, 'batch_limit_exceeded');

  // Both compositions skip Anthropic for a gs:// PDF and route it to Gemini.
  const ant = anthropicDecisions({
    model: 'claude-sonnet-4-6',
    create: async () => { throw new Error('should be skipped for gs:// PDF'); },
  });
  const gem = geminiDecisionsProvider({
    create: async () => ({
      model: 'gemini-decision-1',
      answers: { eligible: { noul: 0.93, confidence: 0.93 } },
    }),
  });
  const gsTiered = tieredDecisionProvider({ tiers: [ant, gem] });
  assert.equal(gsTiered.capabilities?.gsMediaUris, true);
  const gsTieredRes = await evaluator.evaluate(gsTiered, {
    configurationId: 'cfg-gs-tiered',
    input: [{ type: 'media', mimeType: 'application/pdf', data: 'gs://bucket/spec.pdf' }],
    questions: [QUESTIONS[0]!],
  });
  assert.equal(gsTieredRes.status, 'assessed');
  assert.equal(gsTieredRes.receipt.tiers?.[0]?.skippedReason, 'unsupported_modality');
  assert.equal(gsTieredRes.receipt.tiers?.[1]?.provider, 'gemini-decisions');

  const gsComm = committeeDecisionProvider({ members: [ant, gem, { ...gem, id: 'gemini-2' }], quorum: 2 });
  assert.equal(gsComm.capabilities?.gsMediaUris, true);
  const gsCommRes = await evaluator.evaluate(gsComm, {
    configurationId: 'cfg-gs-comm',
    input: [{ type: 'media', mimeType: 'application/pdf', data: 'gs://bucket/spec.pdf' }],
    questions: [QUESTIONS[0]!],
  });
  assert.equal(gsCommRes.receipt.members?.[0]?.status, 'skipped');
  assert.equal(gsCommRes.receipt.members?.[0]?.skippedReason, 'unsupported_modality');

  // Input commitment verification and unresolved question lookup accept receipts with more than 1,000 questions.
  const bigQuestions = Array.from({ length: 1002 }, (_, i) => ({
    type: 'predicate' as const,
    name: `b_${i}`,
    instructions: `Check ${i}`,
  }));
  const bigProvider: DecisionProvider = {
    id: 'big',
    model: 'big-1',
    capabilities: { maxQuestionsPerBatch: 1005 },
    async evaluate(req) {
      const answers: Record<string, DecisionAnswer> = {};
      for (const q of req.questions) {
        answers[q.name] = q.name === 'b_0'
          ? { kind: 'predicate', name: q.name, probability: 0.51, outcome: true, confidence: 0.51 }
          : { kind: 'predicate', name: q.name, probability: 0.95, outcome: true, confidence: 0.95 };
      }
      return { provider: 'big', model: 'big-1', answers };
    },
  };
  const bigRes = await evaluator.evaluate(bigProvider, {
    configurationId: 'cfg-big',
    input: 'ok',
    questions: bigQuestions,
    minimumConfidence: 0.8,
  });
  assert.equal(verifyAssessmentInputCommitment(bigRes, { input: 'ok', questions: bigQuestions }), true);
  const bigRemaining = unresolvedQuestions(bigRes, bigQuestions);
  assert.deepEqual(bigRemaining.map(q => q.name), ['b_0']);

  // Changing an abstained predicate into a score of the same name invalidates the handoff.
  const prevPartial = await evaluator.evaluate({
    id: 'p1', model: 'm1',
    async evaluate() {
      return { provider: 'p1', model: 'm1', answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.55, outcome: true, confidence: 0.55 } } };
    },
  }, { configurationId: 'cfg-prev', input: 'ok', questions: [QUESTIONS[0]!], minimumConfidence: 0.8 });
  const swappedScoreQuestion = {
    type: 'score' as const,
    name: 'eligible',
    instructions: 'Swapped type',
    levels: [{ label: 'low', value: 0 }, { label: 'high', value: 1 }],
  };
  const nextSwapped = await evaluator.evaluate({
    id: 'p2', model: 'm2',
    async evaluate() {
      return { provider: 'p2', model: 'm2', answers: { eligible: { kind: 'score', name: 'eligible', score: 1, levelIndex: 1, label: 'high', confidence: 0.95 } } };
    },
  }, { configurationId: 'cfg-next', input: 'ok', questions: [swappedScoreQuestion], parentReceiptHash: prevPartial.receiptHash });
  assert.throws(
    () => linkAssessment(prevPartial, nextSwapped),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );
});

test('callback-backed internal providers cannot mutate shared JSON part.data across tiers or committee members', async () => {
  const evaluator = new AvaDecisionEvaluator();
  const originalInput = { type: 'json' as const, data: { nested: { approved: true }, count: 1 } };
  let tier1Observed: unknown;

  const mutatingTier0 = jevDecisions({
    model: 'mutator-jev',
    systemOne: async (req) => {
      const state = req.state as { nested: { approved: boolean }; count: number };
      state.nested.approved = false;
      state.count = 999;
      return { model: 'mutator-jev', answers: { eligible: { type: 'noul', probability: 0.5 } } };
    },
  });
  const observingTier1 = openAIDecisionsProvider({
    model: 'observer-openai',
    create: async (req) => {
      const userMsg = req.input[0] as { content: Array<{ type: string; data?: unknown }> };
      const jsonPart = userMsg.content[0]!;
      tier1Observed = structuredClone(jsonPart.data);
      (jsonPart.data as { nested: { approved: boolean } }).nested.approved = false;
      return {
        id: 'resp_mut_1',
        model: 'observer-openai',
        answers: [{ type: 'predicate', name: 'eligible', probability: 0.95 }],
      };
    },
  });

  const tiered = tieredDecisionProvider({
    tiers: [mutatingTier0, observingTier1],
    predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
  });
  const tieredResult = await evaluator.evaluate(tiered, {
    configurationId: 'cfg-json-isolation-tier',
    input: originalInput,
    questions: [QUESTIONS[0]!],
    predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
  });
  assert.equal(tieredResult.status, 'assessed');
  assert.deepEqual(tier1Observed, { nested: { approved: true }, count: 1 });
  assert.deepEqual(originalInput.data, { nested: { approved: true }, count: 1 });
  assert.equal(
    verifyAssessmentInputCommitment(tieredResult, { input: originalInput, questions: [QUESTIONS[0]!] }),
    true,
  );

  let siblingObserved: unknown;
  const mutatingMember = openAIDecisionsProvider({
    model: 'mutator-openai',
    create: async (req) => {
      const userMsg = req.input[0] as { content: Array<{ type: string; data?: { count: number } }> };
      userMsg.content[0]!.data!.count = -1;
      return {
        id: 'resp_mut_m1',
        model: 'mutator-openai',
        answers: [{ type: 'predicate', name: 'eligible', probability: 0.95 }],
      };
    },
  });
  const checkingMember = jevDecisions({
    model: 'checker-jev',
    systemOne: async (req) => {
      siblingObserved = structuredClone(req.state);
      return { model: 'checker-jev', answers: { eligible: { type: 'noul', probability: 0.92 } } };
    },
  });

  const committee = committeeDecisionProvider({ members: [mutatingMember, checkingMember], quorum: 2 });
  const committeeResult = await evaluator.evaluate(committee, {
    configurationId: 'cfg-json-isolation-comm',
    input: originalInput,
    questions: [QUESTIONS[0]!],
    predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
  });
  assert.equal(committeeResult.status, 'assessed');
  assert.deepEqual(siblingObserved, { nested: { approved: true }, count: 1 });
  assert.deepEqual(originalInput.data, { nested: { approved: true }, count: 1 });
  assert.equal(
    verifyAssessmentInputCommitment(committeeResult, { input: originalInput, questions: [QUESTIONS[0]!] }),
    true,
  );
});

test('cancellation ends the SDK wait even when the provider ignores the signal and no timeout is set', async () => {
  const evaluator = new AvaDecisionEvaluator();
  const hangingProvider: DecisionProvider = {
    id: 'hanging',
    model: 'hang-1',
    evaluate: () => new Promise<never>(() => {}),
  };

  // The evaluator stops waiting even though the provider promise stays pending.
  const ac1 = new AbortController();
  queueMicrotask(() => ac1.abort());
  await assert.rejects(
    () => evaluator.evaluate(hangingProvider, {
      configurationId: 'cfg-abort-no-timeout',
      input: 'ok',
      questions: [QUESTIONS[0]!],
      signal: ac1.signal,
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'cancelled',
  );

  // The wrapper can stop waiting even when the OpenAI callback never settles.
  const hangingOpenAI = openAIDecisionsProvider({
    create: () => new Promise<never>(() => {}),
  });
  const ac2 = new AbortController();
  queueMicrotask(() => ac2.abort());
  await assert.rejects(
    () => hangingOpenAI.evaluate({ input: 'ok', questions: [QUESTIONS[0]!] }, ac2.signal),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'cancelled',
  );

  // The choice adapter also stops waiting for the result.
  const choiceAdapter = asChoiceProvider(hangingProvider);
  const ac3 = new AbortController();
  queueMicrotask(() => ac3.abort());
  await assert.rejects(
    () => choiceAdapter.choose(
      {
        input: 'ok',
        instructions: 'Choose one.',
        choices: [
          { value: keccak256(toHex('option-a')), description: 'Option A' },
          { value: keccak256(toHex('option-b')), description: 'Option B' },
        ],
      },
      ac3.signal,
    ),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'cancelled',
  );
});

test('usage stays within the safe integer range through assessment parsing and L1 receipt preparation', async () => {
  const evaluator = new AvaDecisionEvaluator();

  // Remote usage omits counts outside the safe integer range and retains safe non-negative counts.
  const remoteExtreme = openAIDecisionsProvider({
    create: async () => ({
      model: 'gpt-6-luna',
      answers: [{ type: 'predicate', name: 'eligible', probability: 0.95 }],
      usage: {
        input_tokens: 1e308,
        output_tokens: 12,
        total_tokens: 1e308,
        input_tokens_details: { cached_tokens: 1e308, cache_write_tokens: 4 },
      },
    }),
  });
  const remoteRes = await evaluator.evaluate(remoteExtreme, {
    configurationId: 'cfg-usage-remote',
    input: 'ok',
    questions: [QUESTIONS[0]!],
  });
  assert.deepEqual(remoteRes.usage, { outputTokens: 12, cacheWriteTokens: 4 });
  assert.deepEqual(parseAssessment(serializeAssessment(remoteRes)), remoteRes);

  // A custom provider returning unsafe or fractional token counts yields invalid_response.
  for (const badUsage of [{ inputTokens: 1e308 }, { inputTokens: 1.5 }]) {
    await assert.rejects(
      () => evaluator.evaluate({
        id: 'bad-usage',
        model: 'm1',
        async evaluate() {
          return {
            provider: 'bad-usage',
            model: 'm1',
            usage: badUsage,
            answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } },
          };
        },
      }, { configurationId: 'cfg-bad-usage', input: 'ok', questions: [QUESTIONS[0]!] }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
    );
  }

  // Combined usage in committee and tiered evaluation saturates at Number.MAX_SAFE_INTEGER.
  const maxUsageMember = (id: string, prob: number): DecisionProvider => ({
    id,
    model: `${id}-m`,
    async evaluate() {
      return {
        provider: id,
        model: `${id}-m`,
        usage: {
          inputTokens: Number.MAX_SAFE_INTEGER,
          outputTokens: Number.MAX_SAFE_INTEGER,
          totalTokens: Number.MAX_SAFE_INTEGER,
        },
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', probability: prob, outcome: prob >= 0.5, confidence: Math.max(prob, 1 - prob) },
        },
      };
    },
  });

  const committee = committeeDecisionProvider({
    members: [maxUsageMember('m1', 0.95), maxUsageMember('m2', 0.92)],
    quorum: 2,
  });
  const commRes = await evaluator.evaluate(committee, {
    configurationId: 'cfg-usage-comm',
    input: 'ok',
    questions: [QUESTIONS[0]!],
  });
  assert.equal(commRes.usage?.inputTokens, Number.MAX_SAFE_INTEGER);
  assert.equal(commRes.usage?.outputTokens, Number.MAX_SAFE_INTEGER);
  assert.equal(commRes.usage?.totalTokens, Number.MAX_SAFE_INTEGER);
  assert.deepEqual(parseAssessment(serializeAssessment(commRes)), commRes);
  const commReceipt = prepareDecisionOffchainReceipt(commRes, {
    appId: APP_ID, workflowKey: WORKFLOW, packageId: 1n, roleKey: ROLE, actionKey: ACTION,
    authorityId: AUTH, signer: SIGNER.address, subjectId: SUBJECT,
  });
  assert.equal(commReceipt.commitment, commRes.receiptHash);

  const tiered = tieredDecisionProvider({
    tiers: [maxUsageMember('t0', 0.55), maxUsageMember('t1', 0.95)],
    predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
  });
  const tierRes = await evaluator.evaluate(tiered, {
    configurationId: 'cfg-usage-tier',
    input: 'ok',
    questions: [QUESTIONS[0]!],
    predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
  });
  assert.equal(tierRes.usage?.inputTokens, Number.MAX_SAFE_INTEGER);
  assert.equal(tierRes.usage?.totalTokens, Number.MAX_SAFE_INTEGER);
  assert.deepEqual(parseAssessment(serializeAssessment(tierRes)), tierRes);
  const tierReceipt = prepareDecisionOffchainReceipt(tierRes, {
    appId: APP_ID, workflowKey: WORKFLOW, packageId: 1n, roleKey: ROLE, actionKey: ACTION,
    authorityId: AUTH, signer: SIGNER.address, subjectId: SUBJECT,
  });
  assert.equal(tierReceipt.commitment, tierRes.receiptHash);
});

test('extreme finite score levels stay finite through interpolation, aggregation and receipt parsing', async () => {
  const evaluator = new AvaDecisionEvaluator();
  const qSym: ScoreQuestion = {
    type: 'score',
    name: 'sym',
    instructions: 'Rate symmetric extreme range.',
    levels: [{ label: 'min', value: -1e308 }, { label: 'max', value: 1e308 }],
  };
  const qHuge: ScoreQuestion = {
    type: 'score',
    name: 'huge',
    instructions: 'Rate large magnitude range.',
    levels: [{ label: 'zero', value: 0 }, { label: 'high', value: 1e297 }],
  };
  const qWeighted: ScoreQuestion = {
    type: 'score',
    name: 'weighted',
    instructions: 'Rate weighted extreme range.',
    levels: [{ label: 'low', value: 0 }, { label: 'mid', value: 1e308 }, { label: 'high', value: 1.5e308 }],
  };

  // OpenAI score mapping stays finite for interpolation, a large exact level and normalized probability weights.
  const openAIExtreme = openAIDecisionsProvider({
    create: async () => ({
      model: 'gpt-6-luna',
      answers: [
        { type: 'score', name: 'sym', score: 0.5, confidence: 0.9 },
        { type: 'score', name: 'huge', score: 1, confidence: 0.9 },
        {
          type: 'score',
          name: 'weighted',
          score: 1.5,
          confidence: 0.9,
          probabilities: [
            { label: 'low', value: 0, probability: 0 },
            { label: 'mid', value: 1, probability: 0.5 },
            { label: 'high', value: 2, probability: 0.5 },
          ],
        },
      ],
    }),
  });
  const openAIRes = await evaluator.evaluate(openAIExtreme, {
    configurationId: 'cfg-score-extreme-openai',
    input: 'ok',
    questions: [qSym, qHuge, qWeighted],
  });
  assert.equal(openAIRes.status, 'assessed');
  const symAns = openAIRes.receipt.assessments.sym?.answer as ScoreAnswer;
  const hugeAns = openAIRes.receipt.assessments.huge?.answer as ScoreAnswer;
  const weightedAns = openAIRes.receipt.assessments.weighted?.answer as ScoreAnswer;
  assert.equal(Number.isFinite(symAns.score), true);
  assert.equal(symAns.score, 0);
  assert.equal(Number.isFinite(hugeAns.score), true);
  assert.equal(hugeAns.score, 1e297);
  assert.equal(Number.isFinite(weightedAns.score), true);
  assert.equal(weightedAns.score, 1.25e308);
  assert.deepEqual(parseAssessment(serializeAssessment(openAIRes)), openAIRes);
  const openAIReceipt = prepareDecisionOffchainReceipt(openAIRes, {
    appId: APP_ID, workflowKey: WORKFLOW, packageId: 1n, roleKey: ROLE, actionKey: ACTION,
    authorityId: AUTH, signer: SIGNER.address, subjectId: SUBJECT,
  });
  assert.equal(openAIReceipt.commitment, openAIRes.receiptHash);

  // Committee averages stay finite for both same-sign and opposite-sign extreme votes.
  const scoreMember = (id: string, symScore: number, hugeScore: number): DecisionProvider => ({
    id,
    model: `${id}-m`,
    async evaluate() {
      return {
        provider: id,
        model: `${id}-m`,
        answers: {
          sym: { kind: 'score', name: 'sym', score: symScore, levelIndex: 1, label: 'max', confidence: 0.9 },
          huge: { kind: 'score', name: 'huge', score: hugeScore, levelIndex: 1, label: 'high', confidence: 0.9 },
        },
      };
    },
  });

  const sameSignCommittee = committeeDecisionProvider({
    members: [scoreMember('s1', 1e308, 1e297), scoreMember('s2', 1e308, 1e297)],
    quorum: 2,
  });
  const sameSignRes = await evaluator.evaluate(sameSignCommittee, {
    configurationId: 'cfg-score-comm-same',
    input: 'ok',
    questions: [qSym, qHuge],
  });
  assert.equal((sameSignRes.receipt.assessments.sym?.answer as ScoreAnswer).score, 1e308);
  assert.equal((sameSignRes.receipt.assessments.huge?.answer as ScoreAnswer).score, 1e297);
  assert.deepEqual(parseAssessment(serializeAssessment(sameSignRes)), sameSignRes);

  const qSymMid: ScoreQuestion = {
    type: 'score',
    name: 'sym',
    instructions: 'Rate symmetric extreme range with zero midpoint.',
    levels: [{ label: 'min', value: -1e308 }, { label: 'mid', value: 0 }, { label: 'max', value: 1e308 }],
  };
  const oppScoreMember = (id: string, symScore: number, hugeScore: number): DecisionProvider => ({
    id,
    model: `${id}-m`,
    async evaluate() {
      return {
        provider: id,
        model: `${id}-m`,
        answers: {
          sym: { kind: 'score', name: 'sym', score: symScore, levelIndex: 1, label: 'mid', confidence: 0.9 },
          huge: { kind: 'score', name: 'huge', score: hugeScore, levelIndex: 1, label: 'high', confidence: 0.9 },
        },
      };
    },
  });
  const oppositeSignCommittee = committeeDecisionProvider({
    members: [oppScoreMember('o1', -5e307, 6e296), oppScoreMember('o2', 5e307, 1e297)],
    quorum: 2,
  });
  const oppRes = await evaluator.evaluate(oppositeSignCommittee, {
    configurationId: 'cfg-score-comm-opp',
    input: 'ok',
    questions: [qSymMid, qHuge],
  });
  assert.equal((oppRes.receipt.assessments.sym?.answer as ScoreAnswer).score, 0);
  assert.equal((oppRes.receipt.assessments.huge?.answer as ScoreAnswer).score, 8e296);
  assert.deepEqual(parseAssessment(serializeAssessment(oppRes)), oppRes);
  const oppReceipt = prepareDecisionOffchainReceipt(oppRes, {
    appId: APP_ID, workflowKey: WORKFLOW, packageId: 1n, roleKey: ROLE, actionKey: ACTION,
    authorityId: AUTH, signer: SIGNER.address, subjectId: SUBJECT,
  });
  assert.equal(oppReceipt.commitment, oppRes.receiptHash);
});

test('sparse tier traces and top-level JSON arrays are rejected while nested array holes become null', async () => {
  const evaluator = new AvaDecisionEvaluator();

  // Reject sparse question lists and sparse escalation lists in custom tier traces.
  const sparseQuestions = ['q1', , 'q2'] as unknown as string[];
  assert.equal(1 in sparseQuestions, false);

  await assert.rejects(
    () => evaluator.evaluate({
      id: 'sparse-tier-q',
      model: 'm1',
      async evaluate() {
        return {
          provider: 'sparse-tier-q',
          model: 'm1',
          tiers: [{ provider: 'p0', model: 'm0', questions: sparseQuestions }],
          answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } },
        };
      },
    }, { configurationId: 'cfg-sparse-tier-q', input: 'ok', questions: [QUESTIONS[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );

  await assert.rejects(
    () => evaluator.evaluate({
      id: 'sparse-tier-esc',
      model: 'm1',
      async evaluate() {
        return {
          provider: 'sparse-tier-esc',
          model: 'm1',
          tiers: [{ provider: 'p0', model: 'm0', questions: ['eligible'], escalatedQuestions: sparseQuestions }],
          answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } },
        };
      },
    }, { configurationId: 'cfg-sparse-tier-esc', input: 'ok', questions: [QUESTIONS[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );

  // Reject a sparse array of JSON objects before invoking the provider.
  const sparseJsonRows = [{ a: 1 }, , { b: 2 }] as unknown as readonly Readonly<Record<string, unknown>>[];
  assert.equal(1 in sparseJsonRows, false);
  let providerCalled = false;
  const cleanProvider: DecisionProvider = {
    id: 'clean',
    model: 'm1',
    async evaluate() {
      providerCalled = true;
      return {
        provider: 'clean',
        model: 'm1',
        answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } },
      };
    },
  };
  await assert.rejects(
    () => evaluator.evaluate(cleanProvider, {
      configurationId: 'cfg-sparse-json',
      input: { type: 'json', data: sparseJsonRows },
      questions: [QUESTIONS[0]!],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.equal(providerCalled, false);

  // Copy nested JSON array holes as nulls to match the committed JSON.
  const nestedSparse = [1, , 3];
  assert.equal(1 in nestedSparse, false);
  let observedItems: unknown;
  const observerProvider: DecisionProvider = {
    id: 'obs',
    model: 'm1',
    async evaluate(req) {
      if (Array.isArray(req.input) && req.input[0]?.type === 'json') {
        observedItems = (req.input[0].data as { items: unknown }).items;
      }
      return {
        provider: 'obs',
        model: 'm1',
        answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } },
      };
    },
  };
  const nestedRes = await evaluator.evaluate(observerProvider, {
    configurationId: 'cfg-nested-sparse',
    input: { type: 'json', data: { items: nestedSparse } },
    questions: [QUESTIONS[0]!],
  });
  assert.ok(Array.isArray(observedItems));
  assert.equal(1 in observedItems, true);
  assert.deepEqual(observedItems, [1, null, 3]);
  assert.equal(
    verifyAssessmentInputCommitment(nestedRes, {
      input: { type: 'json', data: { items: [1, null, 3] } },
      questions: [QUESTIONS[0]!],
    }),
    true,
  );
  assert.equal(
    verifyAssessmentInputCommitment(nestedRes, {
      input: { type: 'json', data: sparseJsonRows },
      questions: [QUESTIONS[0]!],
    }),
    false,
  );

  // Sparse input part lists yield invalid_configuration both with and without declared provider capabilities.
  const sparseParts = [{ type: 'text', text: 'a' }, , { type: 'text', text: 'b' }] as unknown as DecisionBatchRequest['input'];
  assert.equal(1 in (sparseParts as readonly unknown[]), false);
  const providerWithCapabilities: DecisionProvider = {
    ...cleanProvider,
    capabilities: { json: true, image: true, media: false },
  };
  for (const p of [cleanProvider, providerWithCapabilities]) {
    await assert.rejects(
      () => evaluator.evaluate(p, {
        configurationId: 'cfg-sparse-parts',
        input: sparseParts,
        questions: [QUESTIONS[0]!],
      }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
    );
  }
  assert.equal(providerCalled, false);
  assert.equal(
    verifyAssessmentInputCommitment(nestedRes, {
      input: sparseParts,
      questions: [QUESTIONS[0]!],
    }),
    false,
  );
});

test('synchronous abort before microtask tick rejects with cancelled without invoking provider', async () => {
  const evaluator = new AvaDecisionEvaluator();

  for (const timeoutMs of [undefined, 1000]) {
    let calls = 0;
    const provider: DecisionProvider = {
      id: 'sync-abort-provider',
      model: 'm1',
      async evaluate() {
        calls++;
        return {
          provider: 'sync-abort-provider',
          model: 'm1',
          answers: { eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 } },
        };
      },
    };
    const controller = new AbortController();
    const p = evaluator.evaluate(provider, {
      configurationId: timeoutMs === undefined ? 'cfg-sync-abort' : 'cfg-sync-abort-timeout',
      input: 'ok',
      questions: [QUESTIONS[0]!],
      signal: controller.signal,
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    });
    controller.abort();
    await assert.rejects(
      () => p,
      (e: unknown) => e instanceof AvaAgentError && e.code === 'cancelled',
    );
    await Promise.resolve();
    assert.equal(calls, 0);
  }

  let choiceCalls = 0;
  const choiceProvider = asChoiceProvider({
    id: 'sync-abort-choice',
    model: 'm1',
    async evaluate() {
      choiceCalls++;
      return {
        provider: 'sync-abort-choice',
        model: 'm1',
        answers: { ava_option: { kind: 'choice', name: 'ava_option', choice: '0x01', confidence: 0.9 } },
      };
    },
  });
  const choiceController = new AbortController();
  const choicePromise = choiceProvider.choose({
    input: 'ok',
    instructions: 'Select an option.',
    choices: [
      { value: '0x01', description: 'Option A' },
      { value: '0x02', description: 'Option B' },
    ],
  }, choiceController.signal);
  choiceController.abort();
  await assert.rejects(
    () => choicePromise,
    (e: unknown) => e instanceof AvaAgentError && e.code === 'cancelled',
  );
  await Promise.resolve();
  assert.equal(choiceCalls, 0);
});

test('the committee mean preserves the exact score when all members agree', async () => {
  const evaluator = new AvaDecisionEvaluator();
  const exactScore = 100000000000000; // 1e14
  const qPrecise: ScoreQuestion = {
    type: 'score',
    name: 'precise',
    instructions: 'Score exact large integer rubric.',
    levels: [{ label: 'zero', value: 0 }, { label: 'max', value: exactScore }],
  };
  const members: DecisionProvider[] = Array.from({ length: 6 }, (_, i) => ({
    id: `m${i + 1}`,
    model: `model-${i + 1}`,
    async evaluate() {
      return {
        provider: `m${i + 1}`,
        model: `model-${i + 1}`,
        answers: {
          precise: { kind: 'score', name: 'precise', score: exactScore, levelIndex: 1, label: 'max', confidence: 0.9 },
        },
      };
    },
  }));
  const committee = committeeDecisionProvider({ members, quorum: 6 });
  const res = await evaluator.evaluate(committee, {
    configurationId: 'cfg-unanimous-1e14',
    input: 'ok',
    questions: [qPrecise],
  });
  assert.equal(res.status, 'assessed');
  assert.equal((res.receipt.assessments.precise?.answer as ScoreAnswer).score, exactScore);
  assert.deepEqual(parseAssessment(serializeAssessment(res)), res);
});

test('committee meanBy preserves exact unanimous large rubric bounds without precision drift and round-trips verification', async () => {
  const evaluator = new AvaDecisionEvaluator();

  for (const exactScore of [10000000016, 100000000000028]) {
    const qPrecise: ScoreQuestion = {
      type: 'score',
      name: 'precise',
      instructions: 'Score exact large integer rubric.',
      levels: [{ label: 'zero', value: 0 }, { label: 'max', value: exactScore }],
    };
    const members: DecisionProvider[] = Array.from({ length: 6 }, (_, i) => ({
      id: `m${i + 1}`,
      model: `model-${i + 1}`,
      async evaluate() {
        return {
          provider: `m${i + 1}`,
          model: `model-${i + 1}`,
          answers: {
            precise: { kind: 'score', name: 'precise', score: exactScore, levelIndex: 1, label: 'max', confidence: 0.9 },
          },
        };
      },
    }));
    const committee = committeeDecisionProvider({ members, quorum: 6 });
    const res = await evaluator.evaluate(committee, {
      configurationId: `cfg-unanimous-${exactScore}`,
      input: 'ok',
      questions: [qPrecise],
    });
    assert.equal(res.status, 'assessed');
    const answer = res.receipt.assessments.precise?.answer as ScoreAnswer;
    assert.equal(answer.score, exactScore);
    assert.ok(answer.score <= exactScore);
    assert.equal(res.receiptHash, assessmentReceiptHash(res.receipt));
    assert.equal(
      verifyAssessmentInputCommitment(res.receipt, { input: 'ok', questions: [qPrecise] }),
      true,
    );

    const roundTripped = parseAssessment(serializeAssessment(res));
    assert.deepEqual(roundTripped, res);
    const rtAnswer = roundTripped.receipt.assessments.precise?.answer as ScoreAnswer;
    assert.equal(rtAnswer.score, exactScore);
    assert.ok(rtAnswer.score <= exactScore);
    assert.equal(roundTripped.receiptHash, assessmentReceiptHash(roundTripped.receipt));
    assert.equal(
      verifyAssessmentInputCommitment(roundTripped.receipt, { input: 'ok', questions: [qPrecise] }),
      true,
    );
  }
});

test('round12 preserves precision without MAX_SAFE_INTEGER overflow', () => {
  assert.equal(round12(10000000016), 10000000016);
  assert.equal(round12(100000000000028), 100000000000028);
  assert.equal(round12(-10000000016), -10000000016);
  assert.equal(round12(10000000015.5), 10000000015.5);
  assert.equal(round12(8192), 8192);
  assert.equal(round12(-8192), -8192);
  assert.equal(round12(8191.5), 8191.5);
  assert.equal(round12(0.1 + 0.2), 0.3);
  assert.equal(Object.is(round12(-0), 0), true);
  assert.equal(round12(1e308), 1e308);
  assert.equal(round12(-1e308), -1e308);
});

test('custom provider scores within numeric tolerance stay inside the declared scale', async () => {
  const evaluator = new AvaDecisionEvaluator();
  const question = {
    type: 'score', name: 'rubric', instructions: 'Rate on a scale of zero to one.',
    levels: [{ label: 'low', value: 0 }, { label: 'high', value: 1 }],
  } as const;
  const request = { configurationId: 'score-range', input: 'sample', questions: [question] } as const;

  for (const [rawScore, levelIndex, expectedScore] of [[-5e-7, 0, 0], [1 + 5e-7, 1, 1]] as const) {
    const provider: DecisionProvider = {
      id: 'fixture', model: 'score',
      evaluate: async () => ({
        provider: 'fixture', model: 'score',
        answers: { rubric: { kind: 'score', name: 'rubric', score: rawScore, levelIndex, label: question.levels[levelIndex].label } },
      }),
    };
    const result = await evaluator.evaluate(provider, request);
    const answer = result.receipt.assessments.rubric.answer;
    assert.equal(answer.kind, 'score');
    assert.equal(answer.score, expectedScore);
    assert.deepEqual(parseAssessment(serializeAssessment(result)), result);
  }
});

const signedScale: ScoreQuestion = {
  type: 'score',
  name: 'signed',
  instructions: 'Score a difference around zero.',
  levels: [{ label: 'low', value: -(2 ** 54) }, { label: 'mid', value: 1 }, { label: 'high', value: 2 ** 54 }],
};

test('committee mean preserves interior scores and stays within vote bounds', async () => {
  const evaluator = new AvaDecisionEvaluator();

  const runCommitteeCase = async (
    configurationId: string,
    question: ScoreQuestion,
    levelIndex: number,
    votes: readonly number[],
  ): Promise<ScoreAnswer> => {
    const label = question.levels[levelIndex]!.label;
    const members: DecisionProvider[] = votes.map((score, i) => ({
      id: `m${i + 1}`,
      model: `model-${i + 1}`,
      async evaluate() {
        return {
          provider: `m${i + 1}`,
          model: `model-${i + 1}`,
          answers: {
            [question.name]: {
              kind: 'score',
              name: question.name,
              score,
              levelIndex,
              label,
              confidence: 0.9,
            },
          },
        };
      },
    }));
    const committee = committeeDecisionProvider({ members, quorum: votes.length });
    const res = await evaluator.evaluate(committee, {
      configurationId,
      input: 'ok',
      questions: [question],
    });
    assert.equal(res.status, 'assessed');
    const roundTripped = parseAssessment(serializeAssessment(res));
    assert.deepEqual(roundTripped, res);
    return res.receipt.assessments[question.name]?.answer as ScoreAnswer;
  };

  // A mean of votes near the upper bound stays within the voting range.
  const qUpper: ScoreQuestion = {
    type: 'score',
    name: 'upper',
    instructions: 'Score near upper bound.',
    levels: [{ label: 'low', value: 0 }, { label: 'high', value: 7000000000000034 }],
  };
  const upperAns = await runCommitteeCase(
    'cfg-comm-upper-bounds',
    qUpper,
    1,
    [7000000000000033, 7000000000000034, 7000000000000034],
  );
  assert.ok(upperAns.score >= 7000000000000033 && upperAns.score <= 7000000000000034);

  // The analogous negative mean stays within the lower voting range.
  const qLower: ScoreQuestion = {
    type: 'score',
    name: 'lower',
    instructions: 'Score near negative lower bound.',
    levels: [{ label: 'low', value: -7000000000000034 }, { label: 'high', value: 0 }],
  };
  const lowerAns = await runCommitteeCase(
    'cfg-comm-lower-bounds',
    qLower,
    0,
    [-7000000000000034, -7000000000000034, -7000000000000033],
  );
  assert.ok(lowerAns.score >= -7000000000000034 && lowerAns.score <= -7000000000000033);

  // The interior case retains the exact representable mean.
  const qInterior: ScoreQuestion = {
    type: 'score',
    name: 'interior',
    instructions: 'Score exact interior mean.',
    levels: [
      { label: 'low', value: 7000000000000030 },
      { label: 'mid', value: 7000000000000032 },
      { label: 'high', value: 7000000000000034 },
    ],
  };
  const interiorAns = await runCommitteeCase(
    'cfg-comm-exact-interior',
    qInterior,
    1,
    [7000000000000031, 7000000000000032, 7000000000000033],
  );
  assert.equal(interiorAns.score, 7000000000000032);

  for (const n of [2 ** 54, Number.MAX_VALUE]) {
    const scale = { ...signedScale, levels: [{ label: 'low', value: -n }, signedScale.levels[1]!, { label: 'high', value: n }] };
    const half = n / 2;
    for (const votes of [[-half, 1, half], [half, -half, 1], [1, half, -half]]) {
      const answer = await runCommitteeCase('cfg-signed', scale, 1, votes);
      assert.equal(answer.score, 0.333333333333);
    }
  }
});

test('weighted scores and interpolation stay within the declared range', async () => {
  const evaluator = new AvaDecisionEvaluator();

  const qPos: ScoreQuestion = {
    type: 'score',
    name: 'pos',
    instructions: 'Score large positive levels.',
    levels: [
      { label: 'low', value: 5000000000000005 },
      { label: 'mid', value: 5000000000000006 },
      { label: 'high', value: 5000000000000007 },
    ],
  };
  const qNeg: ScoreQuestion = {
    type: 'score',
    name: 'neg',
    instructions: 'Score large negative levels.',
    levels: [
      { label: 'low', value: -5000000000000007 },
      { label: 'mid', value: -5000000000000006 },
      { label: 'high', value: -5000000000000005 },
    ],
  };
  const qZeroWeight: ScoreQuestion = {
    type: 'score',
    name: 'zeroWeight',
    instructions: 'Score with zero-weight extreme level.',
    levels: [
      { label: 'low', value: 0 },
      { label: 'mid', value: 5000000000000006 },
      { label: 'high', value: 5000000000000007 },
    ],
  };
  const qExact: ScoreQuestion = {
    type: 'score',
    name: 'exact',
    instructions: 'Score exact interior weighted expectation.',
    levels: [
      { label: 'low', value: 5000000000000004 },
      { label: 'mid', value: 5000000000000006 },
      { label: 'high', value: 5000000000000008 },
    ],
  };
  const qInterp: ScoreQuestion = {
    type: 'score',
    name: 'interp',
    instructions: 'Interpolate score near large upper bound.',
    levels: [
      { label: 'low', value: 5000000000000005 },
      { label: 'mid', value: 5000000000000006 },
      { label: 'high', value: 5000000000000007 },
    ],
  };

  // Opposite extremes cancel. The middle vote still contributes half a point.
  const signed = mapZeroBasedScoreAnswer('test', signedScale, 1, 0.9, [
    { index: 0, probability: 0.25 },
    { index: 1, probability: 0.5 },
    { index: 2, probability: 0.25 },
  ], {});
  assert.equal(signed.score, 0.5);

  const directPos = mapZeroBasedScoreAnswer(
    'test',
    qPos,
    1.91,
    0.92,
    [
      { index: 0, probability: 0.01 },
      { index: 1, probability: 0.07 },
      { index: 2, probability: 0.92 },
    ],
    {},
  );
  assert.ok(directPos.score >= 5000000000000005 && directPos.score <= 5000000000000007);

  const directNeg = mapZeroBasedScoreAnswer(
    'test',
    qNeg,
    0.09,
    0.92,
    [
      { index: 0, probability: 0.92 },
      { index: 1, probability: 0.07 },
      { index: 2, probability: 0.01 },
    ],
    {},
  );
  assert.ok(directNeg.score >= -5000000000000007 && directNeg.score <= -5000000000000005);

  const directZeroWeight = mapZeroBasedScoreAnswer(
    'test',
    qZeroWeight,
    1.5,
    0.5,
    [
      { index: 0, probability: 0 },
      { index: 1, probability: 0.5 },
      { index: 2, probability: 0.5 },
    ],
    {},
  );
  assert.ok(directZeroWeight.score >= 5000000000000006 && directZeroWeight.score <= 5000000000000007);

  const extreme = mapZeroBasedScoreAnswer('test', {
    ...qZeroWeight,
    levels: [
      { label: 'low', value: -Number.MAX_VALUE },
      { label: 'mid', value: 1e308 },
      { label: 'high', value: 1.5e308 },
    ],
  }, 1.5, 0.5, [
    { index: 0, probability: 0 },
    { index: 1, probability: 0.5 },
    { index: 2, probability: 0.5 },
  ], {});
  assert.equal(extreme.score, 1.25e308);

  // Adding each tiny probability to 1 rounds back to 1. The weighted sum still needs headroom.
  const levels = [0, 1.6e308, 1.7e308, 1.7976931348623155e308].map((value, i) => ({ label: `L${i}`, value }));
  const nearLimit = mapZeroBasedScoreAnswer('test', { ...qPos, levels }, 3, 1,
    [3, 2, 1, 0].map(index => ({ index, probability: index === 3 ? 1 : 1e-16 })), {});
  assert.ok(nearLimit.score >= 1.7e308 && nearLimit.score <= levels[3]!.value);

  const directExact = mapZeroBasedScoreAnswer(
    'test',
    qExact,
    1,
    0.5,
    [
      { index: 0, probability: 0.25 },
      { index: 1, probability: 0.5 },
      { index: 2, probability: 0.25 },
    ],
    {},
  );
  assert.equal(directExact.score, 5000000000000006);

  const directInterpUpper = mapZeroBasedScoreAnswer('test', qPos, 1.99, 0.95, undefined, {});
  assert.ok(directInterpUpper.score >= 5000000000000006 && directInterpUpper.score <= 5000000000000007);

  const directInterpLower = mapZeroBasedScoreAnswer('test', qNeg, 0.01, 0.95, undefined, {});
  assert.ok(directInterpLower.score >= -5000000000000007 && directInterpLower.score <= -5000000000000006);

  const directInterpExact = mapZeroBasedScoreAnswer('test', qExact, 1.5, 0.9, undefined, {});
  assert.equal(directInterpExact.score, 5000000000000007);

  // The OpenAI adapter's mapped scores also survive a receipt round trip.
  const openAIProvider = openAIDecisionsProvider({
    create: async () => ({
      model: 'gpt-6-luna',
      answers: [
        {
          type: 'score',
          name: 'pos',
          score: 1.91,
          confidence: 0.92,
          probabilities: [
            { label: 'low', value: 0, probability: 0.01 },
            { label: 'mid', value: 1, probability: 0.07 },
            { label: 'high', value: 2, probability: 0.92 },
          ],
        },
        {
          type: 'score',
          name: 'neg',
          score: 0.09,
          confidence: 0.92,
          probabilities: [
            { label: 'low', value: 0, probability: 0.92 },
            { label: 'mid', value: 1, probability: 0.07 },
            { label: 'high', value: 2, probability: 0.01 },
          ],
        },
        {
          type: 'score',
          name: 'zeroWeight',
          score: 1.5,
          confidence: 0.5,
          probabilities: [
            { label: 'low', value: 0, probability: 0 },
            { label: 'mid', value: 1, probability: 0.5 },
            { label: 'high', value: 2, probability: 0.5 },
          ],
        },
        {
          type: 'score',
          name: 'exact',
          score: 1,
          confidence: 0.5,
          probabilities: [
            { label: 'low', value: 0, probability: 0.25 },
            { label: 'mid', value: 1, probability: 0.5 },
            { label: 'high', value: 2, probability: 0.25 },
          ],
        },
        {
          type: 'score',
          name: 'interp',
          score: 1.99,
          confidence: 0.95,
        },
      ],
    }),
  });

  const res = await evaluator.evaluate(openAIProvider, {
    configurationId: 'cfg-score-weighted-bounds',
    input: 'ok',
    questions: [qPos, qNeg, qZeroWeight, qExact, qInterp],
  });
  assert.equal(res.status, 'assessed');
  const posAns = res.receipt.assessments.pos?.answer as ScoreAnswer;
  const negAns = res.receipt.assessments.neg?.answer as ScoreAnswer;
  const zeroWeightAns = res.receipt.assessments.zeroWeight?.answer as ScoreAnswer;
  const exactAns = res.receipt.assessments.exact?.answer as ScoreAnswer;
  const interpAns = res.receipt.assessments.interp?.answer as ScoreAnswer;

  assert.ok(posAns.score >= 5000000000000005 && posAns.score <= 5000000000000007);
  assert.ok(negAns.score >= -5000000000000007 && negAns.score <= -5000000000000005);
  assert.ok(zeroWeightAns.score >= 5000000000000006 && zeroWeightAns.score <= 5000000000000007);
  assert.equal(exactAns.score, 5000000000000006);
  assert.ok(interpAns.score >= 5000000000000006 && interpAns.score <= 5000000000000007);
  assert.deepEqual(parseAssessment(serializeAssessment(res)), res);
});

test('verifyAssessmentInputCommitment rejects receipts whose assessment keys or answers mismatch request questions', async () => {
  const evaluator = new AvaDecisionEvaluator();
  const request: DecisionBatchRequest = {
    input: 'ok',
    questions: [{
      type: 'choice',
      name: 'route',
      instructions: 'Select route.',
      choices: [
        { value: 'a', description: 'Route A' },
        { value: 'b', description: 'Route B' },
      ],
    }],
  };
  const valid = await evaluator.evaluate({
    id: 'mock-provider',
    model: 'mock-1',
    async evaluate() {
      return {
        provider: 'mock-provider',
        model: 'mock-1',
        answers: {
          route: { kind: 'choice', name: 'route', choice: 'a', confidence: 0.9 },
        },
      };
    },
  }, {
    configurationId: 'cfg-verify-answers',
    ...request,
  });
  assert.equal(verifyAssessmentInputCommitment(valid, request), true);

  const tamper = (assessments: DecisionAssessmentResult['receipt']['assessments']): DecisionAssessmentResult => {
    const receipt = { ...valid.receipt, assessments };
    return { ...valid, receipt, receiptHash: assessmentReceiptHash(receipt) };
  };

  assert.equal(verifyAssessmentInputCommitment(tamper({
    forged: {
      name: 'forged',
      status: 'decided',
      answer: { kind: 'predicate', name: 'forged', outcome: true },
    },
  }), request), false);

  assert.equal(verifyAssessmentInputCommitment(tamper({
    route: {
      name: 'route',
      status: 'decided',
      answer: { kind: 'predicate', name: 'route', outcome: true },
    },
  }), request), false);

  assert.equal(verifyAssessmentInputCommitment(tamper({
    route: {
      name: 'route',
      status: 'decided',
      answer: { kind: 'choice', name: 'route', choice: 'not-in-choices', confidence: 0.9 },
    },
  }), request), false);
});

test('unresolvedQuestions rejects tampered receipts whose answers mismatch supplied question definitions', async () => {
  const evaluator = new AvaDecisionEvaluator();
  const choiceQ: DecisionQuestion = {
    type: 'choice',
    name: 'route',
    instructions: 'Select route.',
    choices: [
      { value: 'a', description: 'Route A' },
      { value: 'b', description: 'Route B' },
      { value: 'c', description: 'Route C' },
    ],
  };
  const scoreQ: DecisionQuestion = {
    type: 'score',
    name: 'grade',
    instructions: 'Rate quality.',
    levels: [
      { label: 'low', value: 0 },
      { label: 'high', value: 1 },
    ],
  };
  const questions: readonly DecisionQuestion[] = [choiceQ, scoreQ];
  const valid = await evaluator.evaluate({
    id: 'mock-provider',
    model: 'mock-1',
    async evaluate() {
      return {
        provider: 'mock-provider',
        model: 'mock-1',
        answers: {
          route: { kind: 'choice', name: 'route', choice: 'a', confidence: 0.9 },
          grade: { kind: 'abstain', name: 'grade', reason: 'provider_abstained' },
        },
      };
    },
  }, {
    configurationId: 'cfg-unresolved-answer-check',
    input: 'ok',
    questions,
  });

  // Legitimate partial receipt returns only the abstained question.
  assert.deepEqual(unresolvedQuestions(valid, questions).map(q => q.name), ['grade']);

  const tamper = (assessments: DecisionAssessmentResult['receipt']['assessments']): DecisionAssessmentResult => {
    const decided = Object.values(assessments).filter(a => a.status === 'decided').length;
    const status = decided === Object.keys(assessments).length ? 'assessed' : decided === 0 ? 'abstained' : 'partial';
    const receipt = { ...valid.receipt, status, assessments } as DecisionAssessmentResult['receipt'];
    return { ...valid, status, receipt, receiptHash: assessmentReceiptHash(receipt) };
  };

  // Wrong answer kind (predicate for a choice question).
  assert.throws(
    () => unresolvedQuestions(tamper({
      route: { name: 'route', status: 'decided', answer: { kind: 'predicate', name: 'route', outcome: true } },
      grade: valid.receipt.assessments.grade!,
    }), questions),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // Forged choice value outside question.choices.
  assert.throws(
    () => unresolvedQuestions(tamper({
      route: { name: 'route', status: 'decided', answer: { kind: 'choice', name: 'route', choice: 'forged', confidence: 0.9 } },
      grade: valid.receipt.assessments.grade!,
    }), questions),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // Forged score answer with out-of-range score / wrong label.
  assert.throws(
    () => unresolvedQuestions(tamper({
      route: valid.receipt.assessments.route!,
      grade: { name: 'grade', status: 'decided', answer: { kind: 'score', name: 'grade', score: 99, levelIndex: 1, label: 'forged' } },
    }), questions),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // Partial choice probabilities that contradict the chosen option given 3 total choices (unassigned 0.7 > chosen 0.2).
  assert.throws(
    () => unresolvedQuestions(tamper({
      route: {
        name: 'route',
        status: 'decided',
        margin: 0,
        answer: { kind: 'choice', name: 'route', choice: 'a', confidence: 0.9, probabilities: { a: 0.2, b: 0.1 } },
      },
      grade: valid.receipt.assessments.grade!,
    }), questions),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // Tampered policy-abstained entry (status 'abstained' due to low_confidence with a forged choice not in question.choices).
  const policyTamperedReceipt = {
    ...valid.receipt,
    status: 'abstained' as const,
    policy: { minimumConfidence: 0.8 },
    assessments: {
      route: {
        name: 'route',
        status: 'abstained' as const,
        abstentionReason: 'low_confidence' as const,
        answer: { kind: 'choice' as const, name: 'route', choice: 'forged', confidence: 0.4 },
      },
      grade: valid.receipt.assessments.grade!,
    },
  };
  const policyTampered: DecisionAssessmentResult = {
    ...valid,
    status: 'abstained',
    receipt: policyTamperedReceipt,
    receiptHash: assessmentReceiptHash(policyTamperedReceipt),
  };
  assert.equal(verifyAssessmentInputCommitment(policyTampered, { input: 'ok', questions }), false);
  assert.throws(
    () => unresolvedQuestions(policyTampered, questions),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // Non-enumerable own assessment property paired with an enumerable forged key must be rejected by both functions.
  const hiddenAssessments: Record<string, QuestionAssessment> = {
    forged: { name: 'forged', status: 'decided', answer: { kind: 'predicate', name: 'forged', outcome: true } },
    grade: valid.receipt.assessments.grade!,
  };
  Object.defineProperty(hiddenAssessments, 'route', {
    value: { name: 'route', status: 'abstained', answer: { kind: 'abstain', name: 'route' } },
    enumerable: false,
    configurable: true,
  });
  const hiddenReceipt = {
    ...valid.receipt,
    status: 'partial' as const,
    assessments: hiddenAssessments,
  };
  const hiddenResult: DecisionAssessmentResult = {
    ...valid,
    status: 'partial',
    receipt: hiddenReceipt,
    receiptHash: assessmentReceiptHash(hiddenReceipt),
  };
  assert.equal(verifyAssessmentInputCommitment(hiddenResult, { input: 'ok', questions }), false);
  assert.throws(
    () => unresolvedQuestions(hiddenResult, questions),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );
});

test('assessment verifiers reject extra unauthenticated top-level keys across all entry points', async () => {
  const evaluator = new AvaDecisionEvaluator();
  const request: DecisionBatchRequest = {
    input: 'ok',
    questions: [QUESTIONS[0]!],
  };
  const valid = await evaluator.evaluate({
    id: 'mock-provider',
    model: 'mock-1',
    async evaluate() {
      return {
        provider: 'mock-provider',
        model: 'mock-1',
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', probability: 0.9, outcome: true, confidence: 0.9 },
        },
      };
    },
  }, { configurationId: 'cfg-extra-key', ...request });
  const extra = { ...valid, extraKey: 'unexpected' } as DecisionAssessmentResult;

  assert.equal(verifyAssessmentInputCommitment(extra, request), false);
  assert.throws(
    () => unresolvedQuestions(extra, request.questions),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );
  assert.throws(
    () => linkAssessment(extra, valid),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );
  assert.throws(
    () => linkAssessment(valid, extra),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );
  assert.throws(
    () => prepareDecisionOffchainReceipt(extra, {
      appId: APP_ID, workflowKey: WORKFLOW, packageId: 1n, roleKey: ROLE, actionKey: ACTION,
      authorityId: AUTH, signer: SIGNER.address, subjectId: SUBJECT,
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );
  assert.throws(
    () => parseAssessment(JSON.stringify(extra)),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );
});

test('prepareDecisionOffchainReceipt wraps receipt validation errors as AvaAgentError invalid_configuration', async () => {
  const evaluator = new AvaDecisionEvaluator();
  const assessed = await evaluator.evaluate({
    id: 'mock-provider',
    model: 'mock-1',
    async evaluate() {
      return {
        provider: 'mock-provider',
        model: 'mock-1',
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', probability: 0.95, outcome: true, confidence: 0.95 },
        },
      };
    },
  }, { configurationId: 'cfg-receipt-validation', input: 'ok', questions: [QUESTIONS[0]!] });

  const base = {
    appId: APP_ID,
    workflowKey: WORKFLOW,
    packageId: 1n,
    roleKey: ROLE,
    actionKey: ACTION,
    authorityId: AUTH,
    signer: SIGNER.address,
    subjectId: SUBJECT,
  };
  for (const bad of [
    { ...base, signer: 'not-an-address' as Address },
    { ...base, issuedAt: 100n, expiresAt: 50n },
    { ...base, packageId: 0n },
    { ...base, appId: zeroHash },
  ]) {
    assert.throws(
      () => prepareDecisionOffchainReceipt(assessed, bad),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
    );
  }
});

test('AvaDecisionEvaluator aligns composite batch limit with tieredDecisionProvider effectiveBatchLimit', async () => {
  // Unbounded tier 0 + finite 1200-cap tier 1 gives effectiveBatchLimit=1200; AvaDecisionEvaluator accepts 1050 questions.
  const evaluator = new AvaDecisionEvaluator();
  const manyQuestions: DecisionQuestion[] = Array.from({ length: 1050 }, (_, i) => ({
    type: 'predicate',
    name: `m_${i}`,
    instructions: `Check ${i}`,
  }));
  const unboundedTier0: DecisionProvider = {
    id: 'unbounded',
    model: 'u0',
    async evaluate(req) {
      const answers: Record<string, DecisionAnswer> = {};
      for (const q of req.questions) {
        answers[q.name] = { kind: 'predicate', name: q.name, outcome: true, probability: 0.95, confidence: 0.95 };
      }
      return { provider: 'unbounded', model: 'u0', answers };
    },
  };
  const cap1200Tier1: DecisionProvider = {
    id: 'cap1200',
    model: 'c1200',
    capabilities: { maxQuestionsPerBatch: 1200 },
    async evaluate() { throw new Error('should not escalate'); },
  };
  const wideTiered = tieredDecisionProvider({ tiers: [unboundedTier0, cap1200Tier1] });
  const wideAssessed = await evaluator.evaluate(wideTiered, {
    configurationId: 'cfg-wide-effective-limit',
    input: 'ok',
    questions: manyQuestions,
  });
  assert.equal(wideAssessed.status, 'assessed');
  assert.equal(Object.keys(wideAssessed.receipt.assessments).length, 1050);
});

test('nested composite providers preserve >1000 effective batch limits and skip lower-limit composites safely', async () => {
  const evaluator = new AvaDecisionEvaluator();
  const makeQuestions = (count: number): DecisionQuestion[] => Array.from({ length: count }, (_, i) => ({
    type: 'predicate',
    name: `n_${i}`,
    instructions: `Check ${i}`,
  }));
  const makePredicateProvider = (id: string, maxQuestionsPerBatch?: number): DecisionProvider => ({
    id,
    model: `${id}-m`,
    ...(maxQuestionsPerBatch !== undefined ? { capabilities: { maxQuestionsPerBatch } } : {}),
    async evaluate(req) {
      const answers: Record<string, DecisionAnswer> = {};
      for (const q of req.questions) {
        answers[q.name] = { kind: 'predicate', name: q.name, outcome: true, probability: 0.95, confidence: 0.95 };
      }
      return { provider: id, model: `${id}-m`, answers };
    },
  });

  // 1. Nested tiered provider preserves inner effectiveBatchLimit above 1000.
  const q1050 = makeQuestions(1050);
  const innerWideTiered = tieredDecisionProvider({
    tiers: [makePredicateProvider('u-inner'), makePredicateProvider('cap1200', 1200)],
  });
  const outerTiered = tieredDecisionProvider({
    tiers: [innerWideTiered, makePredicateProvider('cap50', 50)],
  });
  assert.equal(outerTiered.capabilities?.maxQuestionsPerBatch, undefined);
  const nestedTierRes = await evaluator.evaluate(outerTiered, {
    configurationId: 'cfg-nested-tiered-1200',
    input: 'ok',
    questions: q1050,
  });
  assert.equal(nestedTierRes.status, 'assessed');
  assert.equal(Object.keys(nestedTierRes.receipt.assessments).length, 1050);

  // 2. Committee with two unbounded members and one 1200-cap member preserves and registers effectiveBatchLimit=1200.
  const wideCommittee = committeeDecisionProvider({
    members: [makePredicateProvider('u1'), makePredicateProvider('u2'), makePredicateProvider('c1200', 1200)],
    quorum: 2,
  });
  assert.equal(wideCommittee.capabilities?.maxQuestionsPerBatch, undefined);
  const wideCommRes = await evaluator.evaluate(wideCommittee, {
    configurationId: 'cfg-wide-committee-1200',
    input: 'ok',
    questions: q1050,
  });
  assert.equal(wideCommRes.status, 'assessed');
  assert.equal(Object.keys(wideCommRes.receipt.assessments).length, 1050);

  // An outer tiered composite wrapping the wide committee also retains the 1200 effective limit.
  const tieredOverWideCommittee = tieredDecisionProvider({
    tiers: [wideCommittee, makePredicateProvider('cap50-fallback', 50)],
  });
  const tieredOverCommRes = await evaluator.evaluate(tieredOverWideCommittee, {
    configurationId: 'cfg-tiered-over-wide-committee-1200',
    input: 'ok',
    questions: q1050,
  });
  assert.equal(tieredOverCommRes.status, 'assessed');
  assert.equal(Object.keys(tieredOverCommRes.receipt.assessments).length, 1050);

  // 3. A nested tiered composite with effectiveBatchLimit=1000 is skipped on 1200-question batches instead of crashing quorum.
  const q1200 = makeQuestions(1200);
  let innerCappedCalled = false;
  const innerCappedTiered = tieredDecisionProvider({
    tiers: [
      makePredicateProvider('cap50-inner', 50),
      {
        id: 'u-capped-inner',
        model: 'u-capped-inner-m',
        async evaluate(req) {
          innerCappedCalled = true;
          return makePredicateProvider('u-capped-inner').evaluate(req);
        },
      },
    ],
  });
  const outerCommittee = committeeDecisionProvider({
    members: [
      innerCappedTiered,
      makePredicateProvider('cap1500-a', 1500),
      makePredicateProvider('cap1500-b', 1500),
    ],
    quorum: 2,
  });
  const outerCommRes = await evaluator.evaluate(outerCommittee, {
    configurationId: 'cfg-skip-inner-tiered-committee',
    input: 'ok',
    questions: q1200,
  });
  assert.equal(innerCappedCalled, false);
  assert.equal(outerCommRes.status, 'assessed');
  assert.equal(outerCommRes.receipt.members?.[0]?.status, 'skipped');
  assert.equal(outerCommRes.receipt.members?.[0]?.skippedReason, 'batch_limit_exceeded');
  assert.equal(outerCommRes.receipt.members?.[1]?.status, 'voted');
  assert.equal(outerCommRes.receipt.members?.[2]?.status, 'voted');

  const outerTieredFallback = tieredDecisionProvider({
    tiers: [innerCappedTiered, makePredicateProvider('cap1500-fallback', 1500)],
  });
  const outerTieredFallbackRes = await evaluator.evaluate(outerTieredFallback, {
    configurationId: 'cfg-skip-inner-tiered-outer-tiered',
    input: 'ok',
    questions: q1200,
  });
  assert.equal(innerCappedCalled, false);
  assert.equal(outerTieredFallbackRes.status, 'assessed');
  assert.equal(outerTieredFallbackRes.receipt.tiers?.[0]?.skippedReason, 'batch_limit_exceeded');
  assert.equal(outerTieredFallbackRes.receipt.tiers?.[1]?.provider, 'cap1500-fallback');

  // A nested committee with effectiveBatchLimit=1000 is likewise skipped inside an outer committee on 1200 questions.
  let innerCommCalled = false;
  const innerCappedCommittee = committeeDecisionProvider({
    members: [
      makePredicateProvider('cap50-c', 50),
      {
        id: 'u-comm-a',
        model: 'u-comm-a-m',
        async evaluate(req) {
          innerCommCalled = true;
          return makePredicateProvider('u-comm-a').evaluate(req);
        },
      },
      {
        id: 'u-comm-b',
        model: 'u-comm-b-m',
        async evaluate(req) {
          innerCommCalled = true;
          return makePredicateProvider('u-comm-b').evaluate(req);
        },
      },
    ],
    quorum: 2,
  });
  const nestedComm = committeeDecisionProvider({
    members: [
      innerCappedCommittee,
      makePredicateProvider('cap1500-c', 1500),
      makePredicateProvider('cap1500-d', 1500),
    ],
    quorum: 2,
  });
  const nestedCommRes = await evaluator.evaluate(nestedComm, {
    configurationId: 'cfg-skip-inner-committee',
    input: 'ok',
    questions: q1200,
  });
  assert.equal(innerCommCalled, false);
  assert.equal(nestedCommRes.status, 'assessed');
  assert.equal(nestedCommRes.receipt.members?.[0]?.status, 'skipped');
  assert.equal(nestedCommRes.receipt.members?.[0]?.skippedReason, 'batch_limit_exceeded');
});

test('composite effective batch limits respect quorum and trusted limits over mutated capabilities', async () => {
  const evaluator = new AvaDecisionEvaluator();
  const makeQuestions = (count: number): DecisionQuestion[] => Array.from({ length: count }, (_, i) => ({
    type: 'predicate',
    name: `q_${i}`,
    instructions: `Check ${i}`,
  }));
  const makePredicateProvider = (id: string, maxQuestionsPerBatch?: number, onEvaluate?: () => void): DecisionProvider => ({
    id,
    model: `${id}-m`,
    ...(maxQuestionsPerBatch !== undefined ? { capabilities: { maxQuestionsPerBatch } } : {}),
    async evaluate(req) {
      onEvaluate?.();
      const answers: Record<string, DecisionAnswer> = {};
      for (const q of req.questions) {
        answers[q.name] = { kind: 'predicate', name: q.name, outcome: true, probability: 0.95, confidence: 0.95 };
      }
      return { provider: id, model: `${id}-m`, answers };
    },
  });
  const makeInnerCapped1000 = (id: string): DecisionProvider => tieredDecisionProvider({
    id,
    tiers: [makePredicateProvider(`${id}-cap50`, 50), makePredicateProvider(`${id}-u`)],
  });

  const q1000 = makeQuestions(1000);
  const q1001 = makeQuestions(1001);
  const q1200 = makeQuestions(1200);
  const q1201 = makeQuestions(1201);

  const isBatchLimitError = (expectedMax: number) => (err: unknown): boolean =>
    err instanceof AvaAgentError
    && err.code === 'invalid_configuration'
    && new RegExp(`1\\.\\.${expectedMax} questions`).test(err.message);

  // (a) Mutating composite.capabilities.maxQuestionsPerBatch cannot override the trusted effectiveBatchLimit (1000).
  const mutatedInner = makeInnerCapped1000('inner-mutated');
  (mutatedInner.capabilities as { maxQuestionsPerBatch?: number }).maxQuestionsPerBatch = 5000;
  let mutatedFallbackCalled = false;
  const tieredOverMutated = tieredDecisionProvider({
    tiers: [mutatedInner, makePredicateProvider('cap50-fallback', 50, () => { mutatedFallbackCalled = true; })],
  });
  assert.equal(tieredOverMutated.capabilities?.maxQuestionsPerBatch, 1000);
  const mutatedOk = await evaluator.evaluate(tieredOverMutated, {
    configurationId: 'cfg-mutated-cap-1000',
    input: 'ok',
    questions: q1000,
  });
  assert.equal(mutatedOk.status, 'assessed');
  await assert.rejects(
    () => evaluator.evaluate(tieredOverMutated, {
      configurationId: 'cfg-mutated-cap-1001',
      input: 'ok',
      questions: q1001,
    }),
    isBatchLimitError(1000),
  );
  assert.equal(mutatedFallbackCalled, false);

  const committeeOverMutated = committeeDecisionProvider({
    members: [mutatedInner, makePredicateProvider('cap1500-m', 1500), makePredicateProvider('cap50-m', 50)],
    quorum: 2,
  });
  assert.equal(committeeOverMutated.capabilities?.maxQuestionsPerBatch, 1000);
  await assert.rejects(
    () => evaluator.evaluate(committeeOverMutated, {
      configurationId: 'cfg-mutated-committee-1001',
      input: 'ok',
      questions: q1001,
    }),
    isBatchLimitError(1000),
  );

  // (b) Committee with [cap1500, innerCapped1000a, innerCapped1000b] and quorum 2 registers effectiveBatchLimit=1000.
  let cap1500BCalled = 0;
  const committeeB = committeeDecisionProvider({
    members: [
      makePredicateProvider('cap1500-b', 1500, () => { cap1500BCalled++; }),
      makeInnerCapped1000('inner-b-1'),
      makeInnerCapped1000('inner-b-2'),
    ],
    quorum: 2,
  });
  const commBOk = await evaluator.evaluate(committeeB, {
    configurationId: 'cfg-committee-b-1000',
    input: 'ok',
    questions: q1000,
  });
  assert.equal(commBOk.status, 'assessed');
  assert.equal(Object.keys(commBOk.receipt.assessments).length, 1000);
  const callsBeforeB1001 = cap1500BCalled;
  await assert.rejects(
    () => evaluator.evaluate(committeeB, {
      configurationId: 'cfg-committee-b-1001',
      input: 'ok',
      questions: q1001,
    }),
    isBatchLimitError(1000),
  );
  assert.equal(cap1500BCalled, callsBeforeB1001);

  let fallbackBCalled = false;
  const tieredOverB = tieredDecisionProvider({
    tiers: [committeeB, makePredicateProvider('u-fallback-b', undefined, () => { fallbackBCalled = true; })],
  });
  await assert.rejects(
    () => evaluator.evaluate(tieredOverB, {
      configurationId: 'cfg-tiered-over-b-1001',
      input: 'ok',
      questions: q1001,
    }),
    isBatchLimitError(1000),
  );
  assert.equal(fallbackBCalled, false);

  // (c) Committee with [cap1500, innerCapped1000, cap50] and quorum 2 registers effectiveBatchLimit=1000.
  let cap1500CCalled = 0;
  const committeeC = committeeDecisionProvider({
    members: [
      makePredicateProvider('cap1500-c', 1500, () => { cap1500CCalled++; }),
      makeInnerCapped1000('inner-c'),
      makePredicateProvider('cap50-c', 50),
    ],
    quorum: 2,
  });
  assert.equal(committeeC.capabilities?.maxQuestionsPerBatch, 1000);
  const commCOk = await evaluator.evaluate(committeeC, {
    configurationId: 'cfg-committee-c-1000',
    input: 'ok',
    questions: q1000,
  });
  assert.equal(commCOk.status, 'assessed');
  assert.equal(Object.keys(commCOk.receipt.assessments).length, 1000);
  const callsBeforeC1001 = cap1500CCalled;
  await assert.rejects(
    () => evaluator.evaluate(committeeC, {
      configurationId: 'cfg-committee-c-1001',
      input: 'ok',
      questions: q1001,
    }),
    isBatchLimitError(1000),
  );
  assert.equal(cap1500CCalled, callsBeforeC1001);

  let fallbackCCalled = false;
  const tieredOverC = tieredDecisionProvider({
    tiers: [committeeC, makePredicateProvider('u-fallback-c', undefined, () => { fallbackCCalled = true; })],
  });
  await assert.rejects(
    () => evaluator.evaluate(tieredOverC, {
      configurationId: 'cfg-tiered-over-c-1001',
      input: 'ok',
      questions: q1001,
    }),
    isBatchLimitError(1000),
  );
  assert.equal(fallbackCCalled, false);

  // (d) Committee with two unbounded members and one 1200-cap member preserves exact 1200/1201 boundary.
  const wideCommittee = committeeDecisionProvider({
    members: [makePredicateProvider('u1'), makePredicateProvider('u2'), makePredicateProvider('c1200', 1200)],
    quorum: 2,
  });
  assert.equal(wideCommittee.capabilities?.maxQuestionsPerBatch, undefined);
  const wideOk = await evaluator.evaluate(wideCommittee, {
    configurationId: 'cfg-wide-committee-exact-1200',
    input: 'ok',
    questions: q1200,
  });
  assert.equal(wideOk.status, 'assessed');
  assert.equal(Object.keys(wideOk.receipt.assessments).length, 1200);
  await assert.rejects(
    () => evaluator.evaluate(wideCommittee, {
      configurationId: 'cfg-wide-committee-exact-1201',
      input: 'ok',
      questions: q1201,
    }),
    isBatchLimitError(1200),
  );
});
