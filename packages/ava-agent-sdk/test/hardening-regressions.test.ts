import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicClient, custom, decodeFunctionData, keccak256, toHex, zeroAddress, zeroHash, type Address, type Hex } from 'viem';
import { AvaExtensions, AvaSdk, DecisionKind, decisionsAbi, type CoreAddresses } from '@ava-protocol/sdk';
import { encodeDecisionsCall, makeDecisionOption, makeDecisionRequest } from './_decisions-mock.ts';
import {
  anthropicDecisions,
  assessmentReceiptHash,
  AvaAgentError,
  AvaDecisionAgent,
  AvaDecisionEvaluator,
  canonicalJsonStringify,
  canonicalJsonValue,
  committeeDecisionProvider,
  geminiDecisionsProvider,
  linkAdvice,
  linkAssessment,
  ollamaDecisions,
  openAIChoices,
  openAIDecisionsProvider,
  parseAdvice,
  parseAssessment,
  prepareDecisionOffchainReceipt,
  serializeAdvice,
  serializeAssessment,
  structuredEngineDecisions,
  tieredDecisionProvider,
  unresolvedQuestions,
  validateDecisionBatchRequest,
  verifyAdviceInputCommitment,
  verifyAssessmentInputCommitment,
  type AgentActor,
  type DecisionAnswer,
  type DecisionAssessmentResult,
  type DecisionBatchRequest,
  type DecisionProvider,
  type DecisionQuestion,
  type DecisionAdvice,
  type ScoreQuestion,
} from '../src/index.ts';
import {
  buildPredicateDefaultConfidence,
  createJsonPostTransport,
  extractDecisionUsage,
  isContradictoryScore,
  mapZeroBasedScoreAnswer,
  meanBy,
  skipReasonForProvider,
  validateDecisionAnswer,
  validateDecisionBatchResult,
  validateScoreProbabilities,
} from '../src/decisions-common.ts';
import { runL2DecisionAdviceWorkflow } from '../../../examples/decisions-agent/consumer/workflow.ts';

const PREDICATE_Q: DecisionQuestion = {
  type: 'predicate',
  name: 'eligible',
  instructions: 'Is this eligible?',
};

function okPredicateProvider(id: string, model = `${id}-m`): DecisionProvider {
  return {
    id,
    model,
    async evaluate(req: DecisionBatchRequest) {
      const answers: Record<string, DecisionAnswer> = {};
      for (const q of req.questions) {
        answers[q.name] = {
          kind: 'predicate',
          name: q.name,
          outcome: true,
          probability: 0.92,
          confidence: 0.92,
        };
      }
      return { provider: id, model, answers };
    },
  };
}

test('committee and tiered tolerate internal AbortError / APIUserAbortError when caller signal is not aborted', async () => {
  const m1 = okPredicateProvider('m1');
  const m2 = okPredicateProvider('m2');
  const internalAbortMember: DecisionProvider = {
    id: 'm3-abort',
    model: 'm3',
    async evaluate() {
      throw new DOMException('internal abort', 'AbortError');
    },
  };
  const apiUserAbortMember: DecisionProvider = {
    id: 'm3-sdk-abort',
    model: 'm3-sdk',
    async evaluate() {
      const err = new Error('sdk aborted');
      err.name = 'APIUserAbortError';
      throw err;
    },
  };
  const wrappedAbortMember = openAIDecisionsProvider({
    create: async () => {
      throw new DOMException('sdk client abort', 'AbortError');
    },
  });
  const fetchAbortMember = openAIDecisionsProvider({
    apiKey: 'sk-fetch-abort',
    maxRetries: 2,
    retryBaseDelayMs: 1,
    fetch: async () => {
      throw new DOMException('fetch internal abort', 'AbortError');
    },
  });
  const bodyReadAbortMember = openAIDecisionsProvider({
    apiKey: 'sk-body-abort',
    maxRetries: 2,
    retryBaseDelayMs: 1,
    fetch: async () => ({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-type': 'application/json' }),
      body: {
        getReader() {
          return {
            async read() {
              throw new DOMException('body stream aborted', 'AbortError');
            },
            releaseLock() {},
            async cancel() {},
          };
        },
      },
    } as unknown as Response),
  });

  const controller = new AbortController();
  for (const failingMember of [
    internalAbortMember,
    apiUserAbortMember,
    wrappedAbortMember,
    fetchAbortMember,
    bodyReadAbortMember,
  ]) {
    const committee = committeeDecisionProvider({ members: [m1, m2, failingMember], quorum: 2 });
    const res = await committee.evaluate({ input: 'ok', questions: [PREDICATE_Q] }, controller.signal);
    assert.equal(res.answers.eligible?.kind, 'predicate');
    assert.equal(res.answers.eligible?.outcome, true);
    assert.equal(res.members?.[2]?.status, 'failed');
    assert.equal(res.members?.[2]?.errorCode, 'transport_error');

    const tiered = tieredDecisionProvider({
      tiers: [failingMember, m1],
      escalateOnError: true,
    });
    const tieredRes = await tiered.evaluate({ input: 'ok', questions: [PREDICATE_Q] }, controller.signal);
    assert.equal(tieredRes.answers.eligible?.kind, 'predicate');
    assert.equal(tieredRes.tiers?.[0]?.errorCode, 'transport_error');
    assert.equal(tieredRes.tiers?.[1]?.provider, 'm1');
  }

  // Caller abort still rejects immediately with 'cancelled'.
  controller.abort();
  const committee = committeeDecisionProvider({ members: [m1, m2, internalAbortMember], quorum: 2 });
  await assert.rejects(
    () => committee.evaluate({ input: 'ok', questions: [PREDICATE_Q] }, controller.signal),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'cancelled',
  );
});

test('tieredDecisionProvider skips nested committee whose jointly capable members are below quorum', async () => {
  const openAILike: DecisionProvider = {
    ...okPredicateProvider('openai-like'),
    capabilities: { media: false, systemInstructions: true, maxQuestionsPerBatch: 400 },
  };
  const geminiLike: DecisionProvider = {
    ...okPredicateProvider('gemini-like'),
    capabilities: { media: true, systemInstructions: false, maxQuestionsPerBatch: 1000 },
  };
  const anthropicLike: DecisionProvider = {
    ...okPredicateProvider('anthropic-like'),
    capabilities: { media: true, mediaMimeTypes: ['application/pdf'], systemInstructions: true, maxQuestionsPerBatch: 8 },
  };

  const tier0Committee = committeeDecisionProvider({
    members: [openAILike, geminiLike, anthropicLike],
    quorum: 2,
  });
  const tiered = tieredDecisionProvider({
    tiers: [tier0Committee, anthropicLike],
  });

  const fiveQuestions: DecisionQuestion[] = Array.from({ length: 5 }, (_, i) => ({
    type: 'predicate',
    name: `q_${i}`,
    instructions: `Check ${i}`,
  }));

  const res = await tiered.evaluate({
    input: [{ type: 'media', mimeType: 'application/pdf', data: 'JVBERi0x' }],
    systemInstructions: 'Evaluate strictly.',
    questions: fiveQuestions,
  });

  assert.equal(res.tiers?.length, 2);
  assert.equal(res.tiers?.[0]?.skippedReason, 'unsupported_modality');
  assert.equal(res.tiers?.[1]?.provider, 'anthropic-like');
  assert.equal(res.answers.q_0?.kind, 'predicate');

  // Batch-limit joint incapability also skips cleanly with batch_limit_exceeded.
  const cap10: DecisionProvider = { ...okPredicateProvider('cap10'), capabilities: { maxQuestionsPerBatch: 10 } };
  const cap4a: DecisionProvider = { ...okPredicateProvider('cap4a'), capabilities: { maxQuestionsPerBatch: 4 } };
  const cap4b: DecisionProvider = { ...okPredicateProvider('cap4b'), capabilities: { maxQuestionsPerBatch: 4 } };
  const batchCommittee = committeeDecisionProvider({ members: [cap10, cap4a, cap4b], quorum: 2 });
  const batchTiered = tieredDecisionProvider({ tiers: [batchCommittee, cap10] });
  const sixQuestions: DecisionQuestion[] = Array.from({ length: 6 }, (_, i) => ({
    type: 'predicate',
    name: `b_${i}`,
    instructions: `Check ${i}`,
  }));
  const batchRes = await batchTiered.evaluate({ input: 'ok', questions: sixQuestions });
  assert.equal(batchRes.tiers?.[0]?.skippedReason, 'batch_limit_exceeded');
  assert.equal(batchRes.tiers?.[1]?.provider, 'cap10');
});

test('final skipped tier omits phantom escalatedQuestions and predicateThresholds flip propagates to tiered answers', async () => {
  const tenQuestions: DecisionQuestion[] = Array.from({ length: 10 }, (_, i) => ({
    type: 'predicate',
    name: `q_${i}`,
    instructions: `Check ${i}`,
  }));
  const tier0: DecisionProvider = {
    id: 'cap400',
    model: 'c400',
    capabilities: { maxQuestionsPerBatch: 400 },
    async evaluate(req) {
      const answers: Record<string, DecisionAnswer> = {};
      for (const q of req.questions) {
        const confident = q.name === 'q_0';
        answers[q.name] = {
          kind: 'predicate',
          name: q.name,
          outcome: true,
          probability: confident ? 0.95 : 0.52,
          confidence: confident ? 0.95 : 0.52,
        };
      }
      return { provider: 'cap400', model: 'c400', answers };
    },
  };
  const tier1: DecisionProvider = {
    ...okPredicateProvider('cap8', 'c8'),
    capabilities: { maxQuestionsPerBatch: 8 },
  };
  const tieredSkipLast = tieredDecisionProvider({
    tiers: [tier0, tier1],
    minimumConfidence: 0.8,
  });
  const evaluator = new AvaDecisionEvaluator();
  const assessed = await evaluator.evaluate(tieredSkipLast, {
    configurationId: 'cfg-last-skip',
    input: 'ok',
    questions: tenQuestions,
    minimumConfidence: 0.8,
  });
  assert.equal(assessed.receipt.tiers?.length, 2);
  assert.equal(assessed.receipt.tiers?.[1]?.skippedReason, 'batch_limit_exceeded');
  assert.equal(assessed.receipt.tiers?.[1]?.escalatedQuestions, undefined);
  assert.deepEqual(parseAssessment(serializeAssessment(assessed)), assessed);

  // Predicate threshold flip at probability === 0.5 propagates to tiered answers.
  let tier1Called = false;
  const boundaryTier0: DecisionProvider = {
    id: 'boundary-t0',
    model: 'b0',
    async evaluate() {
      return {
        provider: 'boundary-t0',
        model: 'b0',
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', outcome: false, probability: 0.5, confidence: 0.9 },
        },
      };
    },
  };
  const fallbackTier1: DecisionProvider = {
    id: 'fallback-t1',
    model: 'b1',
    async evaluate(req) {
      tier1Called = true;
      return okPredicateProvider('fallback-t1', 'b1').evaluate(req);
    },
  };
  const tieredFlip = tieredDecisionProvider({
    tiers: [boundaryTier0, fallbackTier1],
    predicateThresholds: { rejectAtMost: 0.4, acceptAtLeast: 0.5 },
  });
  const flipRes = await tieredFlip.evaluate({ input: 'ok', questions: [PREDICATE_Q] });
  assert.equal(tier1Called, false);
  assert.equal(flipRes.answers.eligible?.kind, 'predicate');
  assert.equal(flipRes.answers.eligible?.outcome, true);
});

test('meanBy, tiny score tolerances, and -0 score normalization behave accurately', () => {
  // All-zero shares return 0 instead of -Infinity.
  assert.equal(meanBy([1, 2, 3], x => x, () => 0), 0);

  // Sub-1e-12 averages are preserved instead of collapsing to 0 / clamping to min.
  const tinyAvg = meanBy([1e-13, 2e-13], x => x);
  assert.ok(Math.abs(tinyAvg - 1.5e-13) < 1e-25, `expected ~1.5e-13, got ${tinyAvg}`);

  // Tiny ScoreLevel ranges scale tolerance proportionally instead of using absolute 1e-6.
  const tinyScoreQ: DecisionQuestion = {
    type: 'score',
    name: 'micro',
    instructions: 'Rate on micro scale',
    levels: [
      { label: 'low', value: 0 },
      { label: 'high', value: 1e-7 },
    ],
  };
  assert.throws(
    () => validateDecisionAnswer('test', tinyScoreQ, {
      kind: 'score',
      name: 'micro',
      score: 1e-6,
      levelIndex: 1,
      label: 'high',
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
  assert.throws(
    () => validateScoreProbabilities(
      [{ label: 'low', value: 0, probability: 0.2 }, { label: 'high', value: 1e-6, probability: 0.8 }],
      'invalid_response',
      'bad',
      { question: tinyScoreQ },
    ),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
  const validTiny = validateDecisionAnswer('test', tinyScoreQ, {
    kind: 'score',
    name: 'micro',
    score: -0,
    levelIndex: 0,
    label: 'low',
  });
  assert.equal(validTiny.kind, 'score');
  assert.equal(Object.is(validTiny.score, 0), true);
});

test('URL trimming, data:image base64 validation, Gemini case-insensitive MIME, safe int receipt bounds, and canonical JSON alignment', async () => {
  // 1. validateHttpBaseUrl trims before stripping slashes.
  let seenUrl = '';
  const openAI = openAIDecisionsProvider({
    apiKey: 'sk-trim',
    baseUrl: 'https://api.openai.com/v1/  ',
    fetch: async (url) => {
      seenUrl = String(url);
      return new Response(JSON.stringify({
        model: 'gpt-6-luna',
        answers: [{ type: 'predicate', name: 'eligible', probability: 0.9 }],
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    },
  });
  await openAI.evaluate({ input: 'ok', questions: [PREDICATE_Q] });
  assert.equal(seenUrl, 'https://api.openai.com/v1/decisions');

  // 2. DATA_IMAGE_URL enforces strict base64 payload.
  for (const badDataUrl of [
    'data:image/png;base64,=====',
    'data:image/png;base64,====',
    'data:image/png;base64,AA=A',
    'data:image/png;base64,AAAA=',
  ]) {
    await assert.rejects(
      () => openAI.evaluate({ input: [{ type: 'image', url: badDataUrl }], questions: [PREDICATE_Q] }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
    );
  }

  // 3. geminiMediaType handles uppercase RFC 2045 MIME types.
  const capturedTypes: string[] = [];
  const gemini = geminiDecisionsProvider({
    create: async (req) => {
      if (Array.isArray(req.input)) {
        for (const p of req.input) capturedTypes.push(p.type);
      }
      return {
        model: 'gemini-decision-1',
        answers: { eligible: { probability: 0.9 } },
      };
    },
  });
  await gemini.evaluate({
    input: [
      { type: 'media', mimeType: 'IMAGE/PNG', data: 'iVBORw0KGgo=' },
      { type: 'media', mimeType: 'Audio/mp3', data: 'AAAA' },
      { type: 'media', mimeType: 'VIDEO/MP4', data: 'AAAA' },
    ],
    questions: [PREDICATE_Q],
  });
  assert.deepEqual(capturedTypes, ['image', 'audio', 'video']);

  // 4. assertValidReceiptAnswer rejects unsafe levelIndex (1e20) and parseAdvice rejects unsafe opt.kind (1e20).
  const evaluator = new AvaDecisionEvaluator();
  const scoreQ: DecisionQuestion = {
    type: 'score',
    name: 'rubric',
    instructions: 'Score it',
    levels: [{ label: 'low' }, { label: 'high' }],
  };
  const scoreProvider: DecisionProvider = {
    id: 'sp',
    model: 'sp-1',
    async evaluate() {
      return {
        provider: 'sp',
        model: 'sp-1',
        answers: { rubric: { kind: 'score', name: 'rubric', score: 1, levelIndex: 1, label: 'high' } },
      };
    },
  };
  const validAssessment = await evaluator.evaluate(scoreProvider, {
    configurationId: 'cfg-score',
    input: 'ok',
    questions: [scoreQ],
  });
  const tamperedAssessment = JSON.parse(serializeAssessment(validAssessment));
  tamperedAssessment.receipt.assessments.rubric.answer.levelIndex = 1e20;
  assert.throws(
    () => parseAssessment(JSON.stringify(tamperedAssessment)),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  const hash32 = keccak256(toHex('a')) as Hex;
  const unavailableAdvice: DecisionAdvice = {
    status: 'unavailable',
    snapshot: {
      chainId: 1,
      registry: '0x0000000000000000000000000000000000000001',
      requestId: 1n,
      appId: hash32,
      workflowKey: hash32,
      packageId: 1n,
      actor: {
        account: '0x0000000000000000000000000000000000000002',
        roleKey: hash32,
        authorityId: hash32,
      },
      blockNumber: 10n,
      blockHash: hash32,
      supportRevision: 1n,
      lastDecisionId: 0n,
      options: [{
        key: hash32,
        kind: 1,
        actionKey: hash32,
        parametersHash: hash32,
        notBefore: 0n,
        conditionsHash: hash32,
      }],
      contextHash: hash32,
    },
  };
  const tamperedAdvice = JSON.parse(serializeAdvice(unavailableAdvice));
  tamperedAdvice.snapshot.options[0].kind = 1e20;
  assert.throws(
    () => parseAdvice(JSON.stringify(tamperedAdvice)),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // 5. canonicalJsonValue and canonicalJsonStringify align on function/symbol, top-level omitted values, and toJSON().
  const withWeird = {
    z: 1,
    fn: () => {},
    sym: Symbol('s'),
    arr: [1, () => {}, Symbol('x'), undefined],
    dt: new Date('2026-01-01T00:00:00.000Z'),
    custom: { toJSON() { return { b: 2, a: 1 }; } },
  };
  assert.equal(
    canonicalJsonStringify(withWeird),
    JSON.stringify(canonicalJsonValue(withWeird)),
  );
  assert.equal(canonicalJsonStringify(undefined), 'null');
  assert.equal(canonicalJsonStringify(() => {}), 'null');
  assert.equal(canonicalJsonStringify(Symbol('top')), 'null');
  assert.equal(canonicalJsonValue(undefined), null);
  assert.equal(canonicalJsonValue(() => {}), null);

  // 6. Trusted batch result can be validated more than once without losing trusted status.
  const trustedProvider = openAIDecisionsProvider({
    create: async () => ({
      model: 'gpt-6-luna',
      answers: [{ type: 'predicate', name: 'eligible', probability: 0.9 }],
    }),
  });
  const batchRes = await trustedProvider.evaluate({ input: 'ok', questions: [PREDICATE_Q] });
  const first = validateDecisionBatchResult(trustedProvider, [PREDICATE_Q], batchRes);
  const second = validateDecisionBatchResult(trustedProvider, [PREDICATE_Q], batchRes);
  assert.deepEqual(first.answers, second.answers);
});

test('geminiDecisionsProvider skips extensionless HTTPS image URLs in committee and tiered composition while throwing directly', async () => {
  let geminiCalls = 0;
  const gemini = geminiDecisionsProvider({
    create: async () => {
      geminiCalls += 1;
      return {
        model: 'gemini-decision-1',
        answers: { eligible: { probability: 0.9 } },
      };
    },
  });
  const openAI = openAIDecisionsProvider({
    create: async () => ({
      model: 'gpt-6-luna',
      answers: [{ type: 'predicate', name: 'eligible', probability: 0.91 }],
    }),
  });
  const anthropic = anthropicDecisions({
    model: 'claude-sonnet-4-6',
    create: async () => ({
      id: 'msg-1',
      model: 'claude-sonnet-4-6',
      stop_reason: 'end_turn',
      content: [{
        type: 'text',
        text: JSON.stringify({ eligible: { status: 'decided', outcome: true, probability: 0.89 } }),
      }],
    }),
  });

  const extensionlessImage = [{ type: 'image' as const, url: 'https://cdn.example.com/img/123' }];

  // Committee reaches 2/3 quorum via OpenAI + Anthropic and records Gemini as skipped without calling it.
  const committee = committeeDecisionProvider({
    members: [openAI, anthropic, gemini],
    quorum: 2,
  });
  const committeeRes = await committee.evaluate({ input: extensionlessImage, questions: [PREDICATE_Q] });
  assert.equal(geminiCalls, 0);
  assert.equal(committeeRes.answers.eligible?.kind, 'predicate');
  assert.equal(committeeRes.answers.eligible?.outcome, true);
  assert.equal(committeeRes.members?.[0]?.status, 'voted');
  assert.equal(committeeRes.members?.[1]?.status, 'voted');
  assert.equal(committeeRes.members?.[2]?.status, 'skipped');
  assert.equal(committeeRes.members?.[2]?.skippedReason, 'unsupported_modality');

  // Tiered skips Gemini and routes to OpenAI regardless of escalateOnError.
  for (const escalateOnError of [false, true]) {
    const tiered = tieredDecisionProvider({ tiers: [gemini, openAI], escalateOnError });
    const tieredRes = await tiered.evaluate({ input: extensionlessImage, questions: [PREDICATE_Q] });
    assert.equal(geminiCalls, 0);
    assert.equal(tieredRes.tiers?.length, 2);
    assert.equal(tieredRes.tiers?.[0]?.skippedReason, 'unsupported_modality');
    assert.equal(tieredRes.tiers?.[1]?.provider, 'openai-decisions');
    assert.equal(tieredRes.answers.eligible?.kind, 'predicate');
    assert.equal(tieredRes.answers.eligible?.outcome, true);
  }

  // Gemini still skips on systemInstructions and oversized batches via skipReasonForProvider.
  assert.equal(
    skipReasonForProvider(gemini, [{ type: 'text', text: 'ok' }], { type: 'text', text: 'Be strict.' }, 1),
    'unsupported_modality',
  );
  assert.equal(
    skipReasonForProvider(gemini, [{ type: 'text', text: 'ok' }], undefined, 1001),
    'batch_limit_exceeded',
  );

  // Explicit mimeType, recognized extension, and data:image URLs remain eligible for Gemini.
  for (const supportedImage of [
    [{ type: 'image' as const, url: 'https://cdn.example.com/img/123', mimeType: 'image/png' }],
    [{ type: 'image' as const, url: 'https://cdn.example.com/img/123.png' }],
    [{ type: 'image' as const, url: 'data:image/png;base64,iVBORw0KGgo=' }],
  ]) {
    assert.equal(skipReasonForProvider(gemini, supportedImage, undefined, 1), undefined);
  }
  const directSupported = await tieredDecisionProvider({ tiers: [gemini, openAI] }).evaluate({
    input: [{ type: 'image', url: 'https://cdn.example.com/img/123', mimeType: 'image/png' }],
    questions: [PREDICATE_Q],
  });
  assert.equal(geminiCalls, 1);
  assert.equal(directSupported.tiers?.[0]?.provider, 'gemini-decisions');
  assert.equal(directSupported.tiers?.[0]?.skippedReason, undefined);

  // Direct gemini.evaluate still throws explicit invalid_configuration mentioning mimeType.
  await assert.rejects(
    () => gemini.evaluate({ input: extensionlessImage, questions: [PREDICATE_Q] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration' && /mimeType/.test(e.message),
  );
});

test('AvaDecisionAgent.advise rejects incompatible composite providers before making any snapshot RPC calls', async () => {
  const optA = keccak256(toHex('opt-a')) as Hex;
  const optB = keccak256(toHex('opt-b')) as Hex;
  const actor = {
    account: '0x0000000000000000000000000000000000000002' as const,
    roleKey: keccak256(toHex('role')) as Hex,
    authorityId: keccak256(toHex('auth')) as Hex,
  };
  let rpcCalls = 0;
  const countingClient = {
    async getChainId() { rpcCalls += 1; return 31337; },
    async getBlock() { rpcCalls += 1; throw new Error('unexpected RPC'); },
    async request() { rpcCalls += 1; throw new Error('unexpected RPC'); },
  } as unknown as Parameters<AvaDecisionAgent['advise']>[0];
  const fakeExtensions = {
    sdk: { deployment: { chainId: 31337 } },
    decisions() { rpcCalls += 1; throw new Error('unexpected RPC'); },
  } as unknown as ConstructorParameters<typeof AvaDecisionAgent>[0];
  const agent = new AvaDecisionAgent(fakeExtensions, actor);

  const ollama = ollamaDecisions({ model: 'llama3.2', chat: async () => ({}) });
  const gemini = geminiDecisionsProvider({ create: async () => ({}) });
  const openAI = openAIDecisionsProvider({ create: async () => ({}) });
  const anthropic = anthropicDecisions({ model: 'claude-sonnet-4-6', create: async () => ({}) });

  // Tiered provider where union capabilities include both media and systemInstructions, but neither tier supports both.
  const incompatibleTiered = tieredDecisionProvider({ tiers: [ollama, gemini] });
  await assert.rejects(
    () => agent.advise(countingClient, 1n, incompatibleTiered, {
      configurationId: 'cfg-composite-tiered',
      instructions: 'Pick an option',
      input: [{ type: 'media', mimeType: 'application/pdf', data: 'JVBERi0x' }],
      systemInstructions: 'Be strict.',
      descriptions: { [optA]: 'Approve', [optB]: 'Reject' },
    }),
    (e: unknown) => e instanceof AvaAgentError
      && e.code === 'invalid_configuration'
      && e.message !== 'Agent decision provider failed',
  );
  assert.equal(rpcCalls, 0);

  // Committee where fewer than quorum members jointly support PDF + systemInstructions.
  const incompatibleCommittee = committeeDecisionProvider({
    members: [openAI, gemini, anthropic],
    quorum: 2,
  });
  await assert.rejects(
    () => agent.advise(countingClient, 1n, incompatibleCommittee, {
      configurationId: 'cfg-composite-committee',
      instructions: 'Pick an option',
      input: [{ type: 'media', mimeType: 'application/pdf', data: 'JVBERi0x' }],
      systemInstructions: 'Be strict.',
      descriptions: { [optA]: 'Approve', [optB]: 'Reject' },
    }),
    (e: unknown) => e instanceof AvaAgentError
      && e.code === 'invalid_configuration'
      && e.message !== 'Agent decision provider failed',
  );
  assert.equal(rpcCalls, 0);

  // Tiered provider where neither Gemini (extensionless HTTPS image) nor Ollama (remote image) supports the image input.
  const incompatibleImageTiered = tieredDecisionProvider({ tiers: [gemini, ollama] });
  await assert.rejects(
    () => agent.advise(countingClient, 1n, incompatibleImageTiered, {
      configurationId: 'cfg-composite-image',
      instructions: 'Pick an option',
      input: [{ type: 'image', url: 'https://cdn.example.com/img/123' }],
      descriptions: { [optA]: 'Approve', [optB]: 'Reject' },
    }),
    (e: unknown) => e instanceof AvaAgentError
      && e.code === 'invalid_configuration'
      && e.message !== 'Agent decision provider failed',
  );
  assert.equal(rpcCalls, 0);
});

test('nested tieredDecisionProvider with questionPolicies allows subset escalation and still rejects unknown root keys', async () => {
  const q1: DecisionQuestion = {
    type: 'predicate',
    name: 'q1',
    instructions: 'Check question 1',
  };
  const q2: DecisionQuestion = {
    type: 'predicate',
    name: 'q2',
    instructions: 'Check question 2',
  };

  // t0 decides q1 confidently and abstains on q2, causing subset escalation of [q2].
  const t0: DecisionProvider = {
    id: 't0',
    model: 't0-m',
    async evaluate(req) {
      const answers: Record<string, DecisionAnswer> = {};
      for (const q of req.questions) {
        if (q.name === 'q1') {
          answers[q.name] = { kind: 'predicate', name: 'q1', outcome: true, probability: 0.96, confidence: 0.96 };
        } else {
          answers[q.name] = { kind: 'abstain', name: q.name, reason: 'provider_abstained' };
        }
      }
      return { provider: 't0', model: 't0-m', answers };
    },
  };

  // t1 returns below-threshold confidence on q2 so inner's questionPolicies[q2] escalates q2 to t2.
  const t1: DecisionProvider = {
    id: 't1',
    model: 't1-m',
    async evaluate(req) {
      const answers: Record<string, DecisionAnswer> = {};
      for (const q of req.questions) {
        answers[q.name] = { kind: 'predicate', name: q.name, outcome: true, probability: 0.7, confidence: 0.7 };
      }
      return { provider: 't1', model: 't1-m', answers };
    },
  };

  const t2: DecisionProvider = {
    id: 't2',
    model: 't2-m',
    async evaluate(req) {
      const answers: Record<string, DecisionAnswer> = {};
      for (const q of req.questions) {
        answers[q.name] = { kind: 'predicate', name: q.name, outcome: false, probability: 0.08, confidence: 0.92 };
      }
      return { provider: 't2', model: 't2-m', answers };
    },
  };

  // 1. Direct nested tiered provider with questionPolicies covering both root questions.
  const inner = tieredDecisionProvider({
    tiers: [t1, t2],
    questionPolicies: {
      q1: { minimumConfidence: 0.9 },
      q2: { minimumConfidence: 0.85 },
    },
  });
  const outer = tieredDecisionProvider({
    tiers: [t0, inner],
  });

  const directRes = await outer.evaluate({ input: 'evaluate both', questions: [q1, q2] });
  assert.equal(directRes.answers.q1?.kind, 'predicate');
  assert.equal(directRes.answers.q1?.outcome, true);
  assert.equal(directRes.answers.q2?.kind, 'predicate');
  assert.equal(directRes.answers.q2?.outcome, false);
  assert.deepEqual(directRes.tiers?.[0]?.escalatedQuestions, ['q2']);
  assert.deepEqual(directRes.tiers?.[1]?.questions, ['q2']);
  assert.deepEqual(directRes.tiers?.[1]?.tiers?.[0]?.escalatedQuestions, ['q2']);
  assert.equal(directRes.tiers?.[1]?.tiers?.[1]?.provider, 't2');

  // 2. Nested tiered provider inside a committeeDecisionProvider as Tier 1 of outer.
  const peerMember: DecisionProvider = {
    id: 'peer',
    model: 'peer-m',
    async evaluate(req) {
      const answers: Record<string, DecisionAnswer> = {};
      for (const q of req.questions) {
        answers[q.name] = { kind: 'predicate', name: q.name, outcome: false, probability: 0.1, confidence: 0.9 };
      }
      return { provider: 'peer', model: 'peer-m', answers };
    },
  };
  const tier1Committee = committeeDecisionProvider({
    members: [inner, peerMember],
    quorum: 2,
  });
  const outerWithCommittee = tieredDecisionProvider({
    tiers: [t0, tier1Committee],
  });

  const committeeRes = await outerWithCommittee.evaluate({ input: 'evaluate both', questions: [q1, q2] });
  assert.equal(committeeRes.answers.q1?.kind, 'predicate');
  assert.equal(committeeRes.answers.q1?.outcome, true);
  assert.equal(committeeRes.answers.q2?.kind, 'predicate');
  assert.equal(committeeRes.answers.q2?.outcome, false);
  assert.deepEqual(committeeRes.tiers?.[0]?.escalatedQuestions, ['q2']);
  assert.equal(committeeRes.tiers?.[1]?.members?.[0]?.status, 'voted');
  assert.equal(committeeRes.tiers?.[1]?.members?.[1]?.status, 'voted');

  // 3. Unknown question key absent from the root batch still strictly rejects with invalid_configuration.
  const typoInner = tieredDecisionProvider({
    tiers: [t1, t2],
    questionPolicies: {
      q1: { minimumConfidence: 0.9 },
      q_typo: { minimumConfidence: 0.85 },
    },
  });
  await assert.rejects(
    () => typoInner.evaluate({ input: 'evaluate both', questions: [q1, q2] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration' && /q_typo/.test(e.message),
  );

  const outerWithTypo = tieredDecisionProvider({
    tiers: [t0, typoInner],
    escalateOnError: true,
  });
  await assert.rejects(
    () => outerWithTypo.evaluate({ input: 'evaluate both', questions: [q1, q2] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  const outerCommitteeWithTypo = tieredDecisionProvider({
    tiers: [t0, committeeDecisionProvider({ members: [typoInner, peerMember], quorum: 2 })],
    escalateOnError: true,
  });
  await assert.rejects(
    () => outerCommitteeWithTypo.evaluate({ input: 'evaluate both', questions: [q1, q2] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
});

test('choice and score probability consistency rejects contradictory answers while allowing valid rounded/weighted scores', async () => {
  const choiceQ: DecisionQuestion = {
    type: 'choice',
    name: 'route',
    instructions: 'Pick route',
    choices: [
      { value: 'a', description: 'Option A' },
      { value: 'b', description: 'Option B' },
    ],
  };
  const scoreQ: DecisionQuestion = {
    type: 'score',
    name: 'quality',
    instructions: 'Score quality',
    levels: [
      { label: 'low', value: 0 },
      { label: 'mid', value: 1 },
      { label: 'high', value: 2 },
    ],
  };
  const nonLinearScoreQ: DecisionQuestion = {
    type: 'score',
    name: 'impact',
    instructions: 'Score impact',
    levels: [
      { label: 'low', value: 1 },
      { label: 'mid', value: 10 },
      { label: 'high', value: 100 },
    ],
  };

  // Choice missing from probabilities or strictly below maxProb - 1e-9 must fail closed.
  assert.throws(
    () => validateDecisionAnswer('mock', choiceQ, {
      kind: 'choice', name: 'route', choice: 'a', confidence: 0.9, probabilities: { b: 0.9 },
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
  assert.throws(
    () => validateDecisionAnswer('mock', choiceQ, {
      kind: 'choice', name: 'route', choice: 'a', confidence: 0.9, probabilities: { a: 0.2, b: 0.8 },
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
  // Ties and epsilon within 1e-9 are accepted.
  const tied = validateDecisionAnswer('mock', choiceQ, {
    kind: 'choice', name: 'route', choice: 'a', confidence: 0.5, probabilities: { a: 0.5, b: 0.5 + 1e-10 },
  });
  assert.equal(tied.kind, 'choice');

  // OpenAI Decisions & legacy ChoiceProvider also reject contradictory choice probabilities.
  const badOpenAI = openAIDecisionsProvider({
    create: async () => ({
      model: 'gpt-6-luna',
      answers: [{
        type: 'choice',
        name: 'route',
        choice: 'a',
        confidence: 0.8,
        probabilities: [{ value: 'a', probability: 0.1 }, { value: 'b', probability: 0.9 }],
      }],
    }),
  });
  await assert.rejects(
    () => badOpenAI.evaluate({ input: 'ok', questions: [choiceQ] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
  const optA = keccak256(toHex('opt-a'));
  const optB = keccak256(toHex('opt-b'));
  const badLegacy = openAIChoices({
    model: 'gpt-6-luna',
    create: async () => ({
      answers: [{
        type: 'choice',
        name: 'ava_option',
        choice: optA,
        confidence: 0.8,
        probabilities: [{ value: optA, probability: 0.15 }, { value: optB, probability: 0.85 }],
      }],
    }),
  });
  await assert.rejects(
    () => badLegacy.choose({
      input: 'ok',
      instructions: 'Pick',
      choices: [{ value: optA, description: 'Option A' }, { value: optB, description: 'Option B' }],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );

  // Score contradicting levelIndex or probabilities fails closed.
  assert.throws(
    () => validateDecisionAnswer('mock', scoreQ, {
      kind: 'score', name: 'quality', score: 0.1, levelIndex: 2, label: 'high', confidence: 0.9,
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
  assert.throws(
    () => validateDecisionAnswer('mock', scoreQ, {
      kind: 'score', name: 'quality', score: 2, levelIndex: 2, label: 'high', confidence: 0.9,
      probabilities: [
        { label: 'low', value: 0, probability: 0.9 },
        { label: 'mid', value: 1, probability: 0.05 },
        { label: 'high', value: 2, probability: 0.05 },
      ],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );

  // Valid rounded midpoint, bimodal middle, and non-linear weighted scores pass.
  const midpoint = validateDecisionAnswer('mock', scoreQ, {
    kind: 'score', name: 'quality', score: 1.5, levelIndex: 2, label: 'high',
  });
  assert.equal(midpoint.kind, 'score');
  const bimodal = validateDecisionAnswer('mock', scoreQ, {
    kind: 'score', name: 'quality', score: 1, levelIndex: 1, label: 'mid',
    probabilities: [
      { label: 'low', value: 0, probability: 0.45 },
      { label: 'mid', value: 1, probability: 0.1 },
      { label: 'high', value: 2, probability: 0.45 },
    ],
  });
  assert.equal(bimodal.kind, 'score');
  const weightedNonLinear = mapZeroBasedScoreAnswer('mock', nonLinearScoreQ, 1.2, 0.7, [
    { index: 0, probability: 0.4 },
    { index: 1, probability: 0 },
    { index: 2, probability: 0.6 },
  ], {});
  assert.equal(weightedNonLinear.levelIndex, 1);
  assert.equal(weightedNonLinear.score, 60.4);
  assert.equal(validateDecisionAnswer('mock', nonLinearScoreQ, weightedNonLinear).kind, 'score');

  // Mode-aligned zero-based scores on shifted linear ([1, 2, 3]) and non-linear ([0, 1, 100])
  // scales stay consistent with levelIndex instead of drifting to an unaligned weighted mean.
  const shiftedLinearQ: ScoreQuestion = {
    type: 'score',
    name: 'quality',
    instructions: 'Rate quality from 1 to 3.',
    levels: [
      { label: '1', value: 1 },
      { label: '2', value: 2 },
      { label: '3', value: 3 },
    ],
  };
  const nonLinear100Q: ScoreQuestion = {
    type: 'score',
    name: 'severity',
    instructions: 'Rate severity.',
    levels: [
      { label: 'low', value: 0 },
      { label: 'mid', value: 1 },
      { label: 'high', value: 100 },
    ],
  };
  const modeAlignedProbs = [
    { index: 0, probability: 0.6 },
    { index: 1, probability: 0.2 },
    { index: 2, probability: 0.2 },
  ];
  const shiftedAns = mapZeroBasedScoreAnswer('mock', shiftedLinearQ, 0, 0.6, modeAlignedProbs, {});
  assert.equal(shiftedAns.score, 1);
  assert.equal(shiftedAns.levelIndex, 0);
  assert.equal(shiftedAns.label, '1');
  assert.equal(validateDecisionAnswer('mock', shiftedLinearQ, shiftedAns).kind, 'score');

  const nonLinear100Ans = mapZeroBasedScoreAnswer('mock', nonLinear100Q, 0, 0.6, modeAlignedProbs, {});
  assert.equal(nonLinear100Ans.score, 0);
  assert.equal(nonLinear100Ans.levelIndex, 0);
  assert.equal(nonLinear100Ans.label, 'low');
  assert.equal(validateDecisionAnswer('mock', nonLinear100Q, nonLinear100Ans).kind, 'score');

  // Continuous mode-aligned scores (e.g. 0.4 where weightedIdx = 0.85 is within 0.5 of 0.4
  // but > 0.5 from levelIndex = 0) stay scale-invariant across default, shifted, and non-linear scales.
  const defaultLinearQ: ScoreQuestion = {
    type: 'score',
    name: 'default_quality',
    instructions: 'Rate quality from 0 to 2.',
    levels: [
      { label: '0', value: 0 },
      { label: '1', value: 1 },
      { label: '2', value: 2 },
    ],
  };
  const continuousModeProbs = [
    { index: 0, probability: 0.4 },
    { index: 1, probability: 0.35 },
    { index: 2, probability: 0.25 },
  ];
  const defaultContAns = mapZeroBasedScoreAnswer('mock', defaultLinearQ, 0.4, 0.4, continuousModeProbs, {});
  assert.equal(defaultContAns.score, 0.4);
  assert.equal(defaultContAns.levelIndex, 0);
  assert.equal(validateDecisionAnswer('mock', defaultLinearQ, defaultContAns).kind, 'score');

  const shiftedContAns = mapZeroBasedScoreAnswer('mock', shiftedLinearQ, 0.4, 0.4, continuousModeProbs, {});
  assert.equal(shiftedContAns.score, 1.4);
  assert.equal(shiftedContAns.levelIndex, 0);
  assert.equal(validateDecisionAnswer('mock', shiftedLinearQ, shiftedContAns).kind, 'score');

  const nonLinearContAns = mapZeroBasedScoreAnswer('mock', nonLinear100Q, 0.4, 0.4, continuousModeProbs, {});
  assert.equal(nonLinearContAns.score, 0.4);
  assert.equal(nonLinearContAns.levelIndex, 0);
  assert.equal(validateDecisionAnswer('mock', nonLinear100Q, nonLinearContAns).kind, 'score');

  // Genuinely contradictory score answers remain rejected on both custom scales.
  const contradictoryProbs = [
    { index: 0, probability: 0.1 },
    { index: 1, probability: 0.2 },
    { index: 2, probability: 0.7 },
  ];
  for (const customQ of [shiftedLinearQ, nonLinear100Q]) {
    assert.throws(
      () => mapZeroBasedScoreAnswer('mock', customQ, 0, 0.7, contradictoryProbs, {}),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
    );
  }

  // Receipt parser rejects tampered contradictory choice and score answers even when receiptHash is recomputed.
  const evaluator = new AvaDecisionEvaluator();
  const validAssessment = await evaluator.evaluate({
    id: 'ok',
    model: 'm1',
    async evaluate() {
      return {
        provider: 'ok',
        model: 'm1',
        answers: {
          route: { kind: 'choice', name: 'route', choice: 'a', confidence: 0.8, probabilities: { a: 0.8, b: 0.2 } },
          quality: {
            kind: 'score', name: 'quality', score: 1.8, levelIndex: 2, label: 'high', confidence: 0.85,
            probabilities: [
              { label: 'low', value: 0, probability: 0.05 },
              { label: 'mid', value: 1, probability: 0.1 },
              { label: 'high', value: 2, probability: 0.85 },
            ],
          },
        },
      };
    },
  }, { configurationId: 'cfg-consistency', input: 'ok', questions: [choiceQ, scoreQ] });
  assert.deepEqual(parseAssessment(serializeAssessment(validAssessment)), validAssessment);

  const tamperedChoice = structuredClone(validAssessment);
  (tamperedChoice.receipt.assessments.route!.answer as { choice: string }).choice = 'b';
  (tamperedChoice as { receiptHash: Hex }).receiptHash = keccak256(new TextEncoder().encode(canonicalJsonStringify(tamperedChoice.receipt)));
  assert.throws(
    () => parseAssessment(serializeAssessment(tamperedChoice)),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  const tamperedScore = structuredClone(validAssessment);
  (tamperedScore.receipt.assessments.quality!.answer as { score: number; levelIndex: number; label: string }).score = 0;
  (tamperedScore.receipt.assessments.quality!.answer as { levelIndex: number }).levelIndex = 0;
  (tamperedScore.receipt.assessments.quality!.answer as { label: string }).label = 'low';
  (tamperedScore as { receiptHash: Hex }).receiptHash = keccak256(new TextEncoder().encode(canonicalJsonStringify(tamperedScore.receipt)));
  assert.throws(
    () => parseAssessment(serializeAssessment(tamperedScore)),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );
});

test('AvaDecisionAgent.buildCommand validates advice locally before issuing any RPC', async () => {
  let rpcCalls = 0;
  const spyClient = {
    getChainId: async () => { rpcCalls++; return 31337; },
    getBlock: async () => { rpcCalls++; throw new Error('unexpected RPC'); },
    readContract: async () => { rpcCalls++; throw new Error('unexpected RPC'); },
  } as unknown as Parameters<AvaDecisionAgent['buildCommand']>[0];
  const mockExtensions = {
    sdk: { deployment: { chainId: 31337 } },
    decisions: () => { rpcCalls++; throw new Error('unexpected RPC'); },
    admissibleDecisions: async () => { rpcCalls++; throw new Error('unexpected RPC'); },
    chooseDecision: () => { throw new Error('unexpected chooseDecision'); },
  } as unknown as ConstructorParameters<typeof AvaDecisionAgent>[0];
  const agent = new AvaDecisionAgent(mockExtensions, {
    account: '0x0000000000000000000000000000000000000001',
    roleKey: keccak256(toHex('role')),
    authorityId: keccak256(toHex('auth')),
  });

  // Malformed advice inputs reject cleanly with invalid_advice (no raw TypeError, 0 RPCs).
  for (const bad of [
    null,
    undefined,
    'not-an-object',
    { status: 'recommended', snapshot: null },
    { status: 'recommended', snapshot: {}, receipt: {}, reasonHash: '0x1234' },
  ]) {
    await assert.rejects(
      () => agent.buildCommand(spyClient, bad as unknown as DecisionAdvice, 1n),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
    );
  }
  assert.equal(rpcCalls, 0, 'malformed advice must fail locally before any RPC');

  // Tampered v1 receipt (extra injected key) fails locally before any RPC.
  const optKey = keccak256(toHex('opt-1'));
  const snap = {
    chainId: 31337,
    registry: '0x0000000000000000000000000000000000000020',
    requestId: 7n,
    appId: keccak256(toHex('app')),
    workflowKey: keccak256(toHex('wf')),
    packageId: 1n,
    actor: {
      account: '0x0000000000000000000000000000000000000001',
      roleKey: keccak256(toHex('role')),
      authorityId: keccak256(toHex('auth')),
    },
    blockNumber: 10n,
    blockHash: keccak256(toHex('blk')),
    supportRevision: 1n,
    lastDecisionId: 0n,
    options: [{
      key: optKey, kind: 1, actionKey: keccak256(toHex('act')),
      parametersHash: keccak256(toHex('params')), notBefore: 0n, conditionsHash: keccak256(toHex('cond')),
    }],
    contextHash: keccak256(toHex('ctx')),
  };
  const tamperedReceipt = {
    version: 'ava.agent-advice.v1',
    provider: 'mock',
    model: 'm1',
    configurationId: 'cfg',
    contextHash: snap.contextHash,
    blockHash: snap.blockHash,
    blockNumber: snap.blockNumber,
    salt: keccak256(toHex('salt')),
    inputCommitment: keccak256(toHex('ic')),
    status: 'recommended',
    choice: optKey,
    injectedField: 'tampered',
  };
  const tamperedAdvice = {
    status: 'recommended',
    snapshot: snap,
    receipt: tamperedReceipt,
    reasonHash: keccak256(toHex('fake-hash')),
  };
  await assert.rejects(
    () => agent.buildCommand(spyClient, tamperedAdvice as unknown as DecisionAdvice, 1n),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );
  assert.equal(rpcCalls, 0, 'tampered v1 advice must fail locally before any RPC');
});

test('parseScoreProbabilitiesFromKeyed fails closed on ambiguous partial Likert 1-5 probability keys', async () => {
  const likert5: DecisionQuestion = {
    type: 'score',
    name: 'likert',
    instructions: 'Rate 1 to 5.',
    levels: [
      { label: '1', value: 1 },
      { label: '2', value: 2 },
      { label: '3', value: 3 },
      { label: '4', value: 4 },
      { label: '5', value: 5 },
    ],
  };

  // Partial map {'1': 0.2, '2': 0.8} is valid as both labels (indices 0,1) and zero-based indices (1,2) -> ambiguous!
  const ambiguous = geminiDecisionsProvider({
    create: async () => ({
      answers: { likert: { type: 'score', score: 1, confidence: 0.8, probabilities: { '1': 0.2, '2': 0.8 } } },
    }),
  });
  await assert.rejects(
    () => ambiguous.evaluate({ input: 'ok', questions: [likert5] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );

  // Full 1..5 label map includes '5' (not a valid 0..4 index) -> unambiguous!
  const fullLabels = geminiDecisionsProvider({
    create: async () => ({
      answers: {
        likert: {
          type: 'score', score: 3.1, confidence: 0.6,
          probabilities: { '1': 0.05, '2': 0.05, '3': 0.1, '4': 0.35, '5': 0.45 },
        },
      },
    }),
  });
  const fullRes = await fullLabels.evaluate({ input: 'ok', questions: [likert5] });
  assert.equal(fullRes.answers.likert?.kind, 'score');
  assert.equal(fullRes.answers.likert.probabilities?.length, 5);

  // Zero-based labels ['0','1','2'] have identical label & numeric indices -> unambiguous!
  const zeroBasedLabels: DecisionQuestion = {
    type: 'score',
    name: 'zb',
    instructions: 'Rate 0 to 2.',
    levels: [{ label: '0', value: 0 }, { label: '1', value: 1 }, { label: '2', value: 2 }],
  };
  const zbProvider = geminiDecisionsProvider({
    create: async () => ({
      answers: { zb: { type: 'score', score: 1.8, confidence: 0.8, probabilities: { '1': 0.2, '2': 0.8 } } },
    }),
  });
  const zbRes = await zbProvider.evaluate({ input: 'ok', questions: [zeroBasedLabels] });
  assert.equal(zbRes.answers.zb?.kind, 'score');
  assert.deepEqual(zbRes.answers.zb.probabilities, [
    { label: '1', value: 1, probability: 0.2 },
    { label: '2', value: 2, probability: 0.8 },
  ]);
});

test('committeeDecisionProvider aborts sibling members immediately on config_error, cancelled, or unreachable quorum', async () => {
  const makeHangingMember = (id: string) => {
    let aborted = false;
    const provider: DecisionProvider = {
      id,
      model: `${id}-m`,
      evaluate(_req, signal) {
        return new Promise((_resolve, reject) => {
          const onAbort = () => { aborted = true; reject(new DOMException('Aborted', 'AbortError')); };
          if (signal?.aborted) { onAbort(); return; }
          signal?.addEventListener('abort', onAbort, { once: true });
        });
      },
    };
    return { provider, wasAborted: () => aborted };
  };

  // 1. config_error aborts hanging sibling immediately.
  const hang1 = makeHangingMember('slow-1');
  const badConfigMember: DecisionProvider = {
    id: 'bad-cfg',
    model: 'bad-m',
    async evaluate() { throw new AvaAgentError('invalid_configuration', 'bad cfg'); },
  };
  const commConfig = committeeDecisionProvider({ members: [badConfigMember, hang1.provider], quorum: 2 });
  const t0 = Date.now();
  await assert.rejects(
    () => commConfig.evaluate({ input: 'ok', questions: [PREDICATE_Q] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.equal(hang1.wasAborted(), true, 'sibling must be aborted on config_error');
  assert.ok(Date.now() - t0 < 1000);

  // 2. member cancelled aborts hanging sibling immediately.
  const hang2 = makeHangingMember('slow-2');
  const cancelMember: DecisionProvider = {
    id: 'cancel-m',
    model: 'c-m',
    async evaluate() { throw new AvaAgentError('cancelled', 'aborted'); },
  };
  const commCancel = committeeDecisionProvider({ members: [cancelMember, hang2.provider], quorum: 2 });
  await assert.rejects(
    () => commCancel.evaluate({ input: 'ok', questions: [PREDICATE_Q] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'cancelled',
  );
  assert.equal(hang2.wasAborted(), true, 'sibling must be aborted on cancelled');

  // 3. Once possibleVoters < quorum, remaining slow sibling is aborted immediately without masking the failure code.
  const hang3 = makeHangingMember('slow-3');
  const failingMember = (id: string): DecisionProvider => ({
    id,
    model: `${id}-m`,
    async evaluate() { throw new AvaAgentError('transport_error', 'network down'); },
  });
  const commQuorum = committeeDecisionProvider({
    members: [failingMember('f1'), failingMember('f2'), hang3.provider],
    quorum: 2,
  });
  const t1 = Date.now();
  await assert.rejects(
    () => commQuorum.evaluate({ input: 'ok', questions: [PREDICATE_Q] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'transport_error',
  );
  assert.equal(hang3.wasAborted(), true, 'sibling must be aborted once possibleVoters < quorum');
  assert.ok(Date.now() - t1 < 1000);
});

test('createJsonPostTransport validates path against query, fragment, whitespace, and control characters', async () => {
  for (const badPath of ['   ', '/v1?foo=1', '/v1#frag', '/v1 /bad', '/v1\r\nX-Inject: 1', '/v1\x00']) {
    assert.throws(
      () => createJsonPostTransport({ provider: 'Test', baseUrl: 'https://example.com', path: badPath }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
    );
    assert.throws(
      () => structuredEngineDecisions({ model: 'm1', baseUrl: 'https://example.com', path: badPath }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
    );
  }
  let calledUrl = '';
  const transport = createJsonPostTransport({
    provider: 'Test',
    baseUrl: 'https://example.com/api/',
    path: '  /decisions  ',
    fetch: async (url) => {
      calledUrl = String(url);
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  });
  await transport({ hello: 1 });
  assert.equal(calledUrl, 'https://example.com/api/decisions');
});

test('AvaDecisionAgent ignores empty batchOptions object when checking multicall capability', async () => {
  const optKey = keccak256(toHex('opt-a'));
  const blockHash = keccak256(toHex('blk-1'));
  let directReads = 0;
  let multicallAttempted = false;
  const client = {
    getChainId: async () => 31337,
    getBlock: async () => ({ number: 1n, hash: blockHash, timestamp: 1_700_000_000n }),
    multicall: async () => { multicallAttempted = true; throw new Error('multicall should not be used'); },
    call: async (params: { data: Hex; batch?: boolean; blockHash?: Hex; requireCanonical?: boolean }) => {
      assert.equal(params.batch, false);
      assert.equal(params.blockHash, blockHash);
      assert.equal(params.requireCanonical, true);
      directReads++;
      return { data: encodeDecisionsCall(params.data, makeDecisionRequest(), []) };
    },
  } as unknown as Parameters<AvaDecisionAgent['advise']>[0];
  const extensions = {
    sdk: { deployment: { chainId: 31337 }, batchOptions: {} },
    decisions: () => ({ address: '0x0000000000000000000000000000000000000020' }),
  } as unknown as ConstructorParameters<typeof AvaDecisionAgent>[0];
  const agent = new AvaDecisionAgent(extensions, {
    account: '0x0000000000000000000000000000000000000001',
    roleKey: keccak256(toHex('role')),
    authorityId: keccak256(toHex('auth')),
  });
  const res = await agent.advise(client, 1n, okPredicateProvider('p'), {
    configurationId: 'cfg-empty-batch-opts',
    instructions: 'Pick one',
    input: 'hello',
    descriptions: { [optKey]: 'Option A' },
  });
  assert.equal(res.status, 'unavailable');
  assert.equal(multicallAttempted, false);
  assert.equal(directReads, 2);
});

test('isContradictoryScore handles partial score probability distributions consistently with and without question', async () => {
  const evaluator = new AvaDecisionEvaluator();

  // Case A: 10-level [0..9] omitting zero-probability intermediate levels, exact expected value 8.35.
  const q10: DecisionQuestion = {
    type: 'score',
    name: 'ten',
    instructions: 'Rate 0..9',
    levels: Array.from({ length: 10 }, (_, i) => ({ label: `L${i}`, value: i })),
  };
  const probsCaseA = [
    { label: 'L0', value: 0, probability: 0.05 },
    { label: 'L8', value: 8, probability: 0.20 },
    { label: 'L9', value: 9, probability: 0.75 },
  ];
  assert.equal(isContradictoryScore(8.35, 8, 'L8', probsCaseA, q10), false);
  assert.equal(isContradictoryScore(8.35, 8, 'L8', probsCaseA), false);

  const resCaseA = await evaluator.evaluate({
    id: 'case-a',
    model: 'm1',
    async evaluate() {
      return {
        provider: 'case-a',
        model: 'm1',
        answers: {
          ten: { kind: 'score', name: 'ten', score: 8.35, levelIndex: 8, label: 'L8', probabilities: probsCaseA },
        },
      };
    },
  }, { configurationId: 'cfg-case-a', input: 'ok', questions: [q10] });
  assert.equal(resCaseA.status, 'assessed');
  assert.equal(assessmentReceiptHash(resCaseA.receipt), resCaseA.receiptHash);
  assert.deepEqual(parseAssessment(serializeAssessment(resCaseA)), resCaseA);

  // Case B: 5-level [0..4] partial distribution with unassigned = 0.4, score = 1.9, levelIndex = 2.
  const q5: DecisionQuestion = {
    type: 'score',
    name: 'five',
    instructions: 'Rate 0..4',
    levels: Array.from({ length: 5 }, (_, i) => ({ label: `L${i}`, value: i })),
  };
  const probsCaseB = [
    { label: 'L0', value: 0, probability: 0.4 },
    { label: 'L1', value: 1, probability: 0.1 },
    { label: 'L2', value: 2, probability: 0.1 },
  ];
  assert.equal(isContradictoryScore(1.9, 2, 'L2', probsCaseB, q5), false);
  assert.equal(isContradictoryScore(1.9, 2, 'L2', probsCaseB), false);

  const resCaseB = await evaluator.evaluate({
    id: 'case-b',
    model: 'm1',
    async evaluate() {
      return {
        provider: 'case-b',
        model: 'm1',
        answers: {
          five: { kind: 'score', name: 'five', score: 1.9, levelIndex: 2, label: 'L2', probabilities: probsCaseB },
        },
      };
    },
  }, { configurationId: 'cfg-case-b', input: 'ok', questions: [q5] });
  assert.equal(resCaseB.status, 'assessed');
  assert.equal(assessmentReceiptHash(resCaseB.receipt), resCaseB.receiptHash);
  assert.deepEqual(parseAssessment(serializeAssessment(resCaseB)), resCaseB);

  // Omitted outer zero-probability levels with score in Voronoi below min(present values).
  const q4: DecisionQuestion = {
    type: 'score',
    name: 'four',
    instructions: 'Rate 0..3',
    levels: Array.from({ length: 4 }, (_, i) => ({ label: `L${i}`, value: i })),
  };
  const probsOuterOmitted = [
    { label: 'L1', value: 1, probability: 0.5 },
    { label: 'L2', value: 2, probability: 0.5 },
  ];
  assert.equal(isContradictoryScore(0.6, 1, 'L1', probsOuterOmitted, q4), false);
  assert.equal(isContradictoryScore(0.6, 1, 'L1', probsOuterOmitted), false);

  // Non-uniform [0, 1, 100] omitting a 0-probability level (weightSum === 1, non-Voronoi weighted score = 20).
  const qNonUniform: DecisionQuestion = {
    type: 'score',
    name: 'scale',
    instructions: 'Rate severity',
    levels: [
      { label: 'low', value: 0 },
      { label: 'mid', value: 1 },
      { label: 'high', value: 100 },
    ],
  };
  const probsNonUniform = [
    { label: 'low', value: 0, probability: 0.8 },
    { label: 'high', value: 100, probability: 0.2 },
  ];
  assert.equal(isContradictoryScore(20, 0, 'low', probsNonUniform, qNonUniform), false);
  assert.equal(isContradictoryScore(20, 0, 'low', probsNonUniform), false);

  const resNonUniform = await evaluator.evaluate({
    id: 'non-uniform',
    model: 'm1',
    async evaluate() {
      return {
        provider: 'non-uniform',
        model: 'm1',
        answers: {
          scale: { kind: 'score', name: 'scale', score: 20, levelIndex: 0, label: 'low', probabilities: probsNonUniform },
        },
      };
    },
  }, { configurationId: 'cfg-non-uniform', input: 'ok', questions: [qNonUniform] });
  assert.equal(resNonUniform.status, 'assessed');
  assert.equal(assessmentReceiptHash(resNonUniform.receipt), resNonUniform.receiptHash);
  assert.deepEqual(parseAssessment(serializeAssessment(resNonUniform)), resNonUniform);

  // Genuinely contradictory receipts are still rejected without question.
  assert.equal(
    isContradictoryScore(0, 4, 'critical', [
      { label: 'none', value: 0, probability: 0.99 },
      { label: 'critical', value: 4, probability: 0.01 },
    ]),
    true,
  );
  assert.equal(
    isContradictoryScore(0, 0, 'none', [
      { label: 'none', value: 0, probability: 0.01 },
      { label: 'critical', value: 4, probability: 0.99 },
    ]),
    true,
  );
});

test('committeeDecisionProvider omits non-convex contradictory averaged score probabilities so receipts remain valid', async () => {
  const q5: DecisionQuestion = {
    type: 'score',
    name: 'risk',
    instructions: 'Rate risk 0..4',
    levels: Array.from({ length: 5 }, (_, i) => ({ label: `L${i}`, value: i })),
  };
  const member1: DecisionProvider = {
    id: 'm1',
    model: 'm1',
    async evaluate() {
      return {
        provider: 'm1',
        model: 'm1',
        answers: {
          risk: {
            kind: 'score',
            name: 'risk',
            score: 1,
            levelIndex: 1,
            label: 'L1',
            confidence: 0.51,
            probabilities: [
              { label: 'L0', value: 0, probability: 0 },
              { label: 'L1', value: 1, probability: 0.51 },
              { label: 'L2', value: 2, probability: 0 },
              { label: 'L3', value: 3, probability: 0 },
              { label: 'L4', value: 4, probability: 0.49 },
            ],
          },
        },
      };
    },
  };
  const member2: DecisionProvider = {
    id: 'm2',
    model: 'm2',
    async evaluate() {
      return {
        provider: 'm2',
        model: 'm2',
        answers: {
          risk: {
            kind: 'score',
            name: 'risk',
            score: 1,
            levelIndex: 1,
            label: 'L1',
            confidence: 0.7,
            probabilities: [
              { label: 'L0', value: 0, probability: 0.50 },
              { label: 'L1', value: 1, probability: 0.20 },
              { label: 'L2', value: 2, probability: 0 },
              { label: 'L3', value: 3, probability: 0 },
              { label: 'L4', value: 4, probability: 0.30 },
            ],
          },
        },
      };
    },
  };

  const committee = committeeDecisionProvider({ members: [member1, member2], quorum: 2 });
  const evaluator = new AvaDecisionEvaluator();
  const assessed = await evaluator.evaluate(committee, {
    configurationId: 'cfg-committee-nonconvex',
    input: 'ok',
    questions: [q5],
  });
  assert.equal(assessed.status, 'assessed');
  const riskAnswer = assessed.receipt.assessments.risk?.answer;
  assert.equal(riskAnswer?.kind, 'score');
  assert.equal(riskAnswer.score, 1);
  assert.equal(riskAnswer.levelIndex, 1);
  assert.equal(riskAnswer.label, 'L1');
  assert.equal(riskAnswer.probabilities, undefined, 'contradictory averaged probabilities must be omitted');
  assert.equal(assessmentReceiptHash(assessed.receipt), assessed.receiptHash);
  assert.deepEqual(parseAssessment(serializeAssessment(assessed)), assessed);

  // Nesting the same committee inside tieredDecisionProvider also validates cleanly.
  const tiered = tieredDecisionProvider({ tiers: [committee, member1] });
  const tieredAssessed = await evaluator.evaluate(tiered, {
    configurationId: 'cfg-tiered-committee-nonconvex',
    input: 'ok',
    questions: [q5],
  });
  assert.equal(tieredAssessed.status, 'assessed');
  assert.equal(assessmentReceiptHash(tieredAssessed.receipt), tieredAssessed.receiptHash);
  assert.deepEqual(parseAssessment(serializeAssessment(tieredAssessed)), tieredAssessed);

  // Consistent averaged probabilities are still preserved.
  const consistentCommittee = committeeDecisionProvider({ members: [member1, member1], quorum: 2 });
  const consistentRes = await evaluator.evaluate(consistentCommittee, {
    configurationId: 'cfg-committee-consistent',
    input: 'ok',
    questions: [q5],
  });
  const consistentAns = consistentRes.receipt.assessments.risk?.answer;
  assert.equal(consistentAns?.kind, 'score');
  assert.equal(consistentAns.probabilities?.length, 5);
  assert.equal(assessmentReceiptHash(consistentRes.receipt), consistentRes.receiptHash);
});

test('committeeDecisionProvider preserves score validity on non-linear scales with heterogeneous probability sums and mixed probability members', async () => {
  const nonLinearQ: DecisionQuestion = {
    type: 'score',
    name: 'severity',
    instructions: 'Rate severity',
    levels: [
      { label: 'low', value: 0 },
      { label: 'mid', value: 1 },
      { label: 'high', value: 10000 },
    ],
  };
  const wrapUntrusted = (inner: DecisionProvider): DecisionProvider => ({
    id: `proxy(${inner.id})`,
    model: inner.model,
    evaluate: (req, signal) => inner.evaluate(req, signal),
  });
  const evaluator = new AvaDecisionEvaluator();

  // Case A: heterogeneous probability sums [0.2, 0, 0.3] (sum 0.5) + [0.35, 0, 0.65] (sum 1.0) on [0, 1, 10000].
  const m1AnsA = mapZeroBasedScoreAnswer('m1', nonLinearQ, 1.2, 0.9, [
    { index: 0, probability: 0.2 },
    { index: 1, probability: 0 },
    { index: 2, probability: 0.3 },
  ], {});
  const m2AnsA = mapZeroBasedScoreAnswer('m2', nonLinearQ, 1.3, 0.9, [
    { index: 0, probability: 0.35 },
    { index: 1, probability: 0 },
    { index: 2, probability: 0.65 },
  ], {});
  assert.equal(m1AnsA.score, 6000);
  assert.equal(m2AnsA.score, 6500);
  assert.equal(validateDecisionAnswer('m1', nonLinearQ, m1AnsA).kind, 'score');
  assert.equal(validateDecisionAnswer('m2', nonLinearQ, m2AnsA).kind, 'score');

  const memberA1: DecisionProvider = {
    id: 'm1',
    model: 'm1',
    async evaluate() { return { provider: 'm1', model: 'm1', answers: { severity: m1AnsA } }; },
  };
  const memberA2: DecisionProvider = {
    id: 'm2',
    model: 'm2',
    async evaluate() { return { provider: 'm2', model: 'm2', answers: { severity: m2AnsA } }; },
  };
  const memberA2Reordered: DecisionProvider = {
    id: 'm2-reordered',
    model: 'm2',
    async evaluate() {
      return {
        provider: 'm2-reordered',
        model: 'm2',
        answers: {
          severity: {
            ...m2AnsA,
            probabilities: [...m2AnsA.probabilities!].reverse(),
          },
        },
      };
    },
  };

  for (const [label, secondMember] of [['same-order', memberA2], ['reordered', memberA2Reordered]] as const) {
    const committeeA = committeeDecisionProvider({ members: [memberA1, secondMember], quorum: 2 });
    const rawA = await committeeA.evaluate({ input: 'ok', questions: [nonLinearQ] });
    const ansA = rawA.answers.severity!;
    assert.equal(ansA.kind, 'score', label);
    assert.equal(ansA.score, 6250, label);
    assert.equal(ansA.levelIndex, 1, label);
    assert.equal(ansA.label, 'mid', label);
    assert.deepEqual(ansA.probabilities, [
      { label: 'low', value: 0, probability: 0.375 },
      { label: 'mid', value: 1, probability: 0 },
      { label: 'high', value: 10000, probability: 0.625 },
    ], label);
    assert.equal(validateDecisionAnswer('committee', nonLinearQ, ansA).kind, 'score', label);

    const assessedA: DecisionAssessmentResult = await evaluator.evaluate(wrapUntrusted(committeeA), {
      configurationId: `cfg-nonlinear-case-a-${label}`,
      input: 'ok',
      questions: [nonLinearQ],
    });
    assert.equal(assessedA.status, 'assessed', label);
    assert.equal(assessmentReceiptHash(assessedA.receipt), assessedA.receiptHash, label);
    assert.deepEqual(parseAssessment(serializeAssessment(assessedA)), assessedA, label);
  }

  // Case B: mixed probability member (score 7000, probs [0.3, 0, 0.7]) + non-probability member (score 4000) on [0, 1, 10000].
  const memberB1: DecisionProvider = {
    id: 'b1',
    model: 'b1',
    async evaluate() {
      return {
        provider: 'b1',
        model: 'b1',
        answers: {
          severity: {
            kind: 'score',
            name: 'severity',
            score: 7000,
            levelIndex: 1,
            label: 'mid',
            confidence: 0.9,
            probabilities: [
              { label: 'low', value: 0, probability: 0.3 },
              { label: 'mid', value: 1, probability: 0 },
              { label: 'high', value: 10000, probability: 0.7 },
            ],
          },
        },
      };
    },
  };
  const memberB2: DecisionProvider = {
    id: 'b2',
    model: 'b2',
    async evaluate() {
      return {
        provider: 'b2',
        model: 'b2',
        answers: {
          severity: {
            kind: 'score',
            name: 'severity',
            score: 4000,
            levelIndex: 1,
            label: 'mid',
            confidence: 0.8,
          },
        },
      };
    },
  };

  const committeeB = committeeDecisionProvider({ members: [memberB1, memberB2], quorum: 2 });
  const rawB = await committeeB.evaluate({ input: 'ok', questions: [nonLinearQ] });
  const ansB = rawB.answers.severity!;
  assert.equal(ansB.kind, 'score');
  assert.equal(ansB.levelIndex, 1);
  assert.equal(ansB.label, 'mid');
  assert.equal(ansB.probabilities, undefined);
  assert.equal(ansB.score, 5000.5, 'meanScore outside Voronoi must clamp to level Voronoi bound');
  assert.equal(validateDecisionAnswer('committee', nonLinearQ, ansB).kind, 'score');

  const assessedB = await evaluator.evaluate(wrapUntrusted(committeeB), {
    configurationId: 'cfg-nonlinear-case-b',
    input: 'ok',
    questions: [nonLinearQ],
  });
  assert.equal(assessedB.status, 'assessed');
  assert.equal(assessmentReceiptHash(assessedB.receipt), assessedB.receiptHash);
  assert.deepEqual(parseAssessment(serializeAssessment(assessedB)), assessedB);

  // Also verify when averaged probabilities are stripped as contradictory and meanScore lies outside Voronoi.
  const memberC2: DecisionProvider = {
    id: 'c2',
    model: 'c2',
    async evaluate() {
      return {
        provider: 'c2',
        model: 'c2',
        answers: {
          severity: {
            kind: 'score',
            name: 'severity',
            score: 4000,
            levelIndex: 1,
            label: 'mid',
            confidence: 0.8,
            probabilities: [
              { label: 'low', value: 0, probability: 0.1 },
              { label: 'mid', value: 1, probability: 0.5 },
              { label: 'high', value: 10000, probability: 0.4 },
            ],
          },
        },
      };
    },
  };
  const committeeC = committeeDecisionProvider({ members: [memberB1, memberC2], quorum: 2 });
  const rawC = await committeeC.evaluate({ input: 'ok', questions: [nonLinearQ] });
  const ansC = rawC.answers.severity!;
  assert.equal(ansC.kind, 'score');
  assert.equal(ansC.probabilities, undefined);
  assert.equal(ansC.score, 5000.5);
  assert.equal(validateDecisionAnswer('committee', nonLinearQ, ansC).kind, 'score');
  const assessedC = await evaluator.evaluate(wrapUntrusted(committeeC), {
    configurationId: 'cfg-nonlinear-case-c',
    input: 'ok',
    questions: [nonLinearQ],
  });
  assert.equal(assessedC.status, 'assessed');
  assert.equal(assessmentReceiptHash(assessedC.receipt), assessedC.receiptHash);
  assert.deepEqual(parseAssessment(serializeAssessment(assessedC)), assessedC);
});

test('committeeDecisionProvider omits contradictory averaged choice probabilities so receipts round-trip cleanly', async () => {
  const choiceQ = {
    type: 'choice',
    name: 'action',
    instructions: 'Select A or B.',
    choices: [
      { value: 'A', description: 'Option A' },
      { value: 'B', description: 'Option B' },
    ],
  } as const;
  const makeMember = (id: string, probabilities: Record<string, number>): DecisionProvider => ({
    id,
    model: `${id}-m`,
    async evaluate() {
      return {
        provider: id,
        model: `${id}-m`,
        answers: {
          action: { kind: 'choice', name: 'action', choice: 'A', confidence: 0.9, probabilities },
        },
      };
    },
  });

  // Individually valid choice probability maps (sum <= 1) whose rounded average flips B > A beyond 1e-9.
  const contradictoryCommittee = committeeDecisionProvider({
    members: [
      makeMember('m1', { A: 0.080040000003, B: 0.0800400010029 }),
      makeMember('m2', { A: 0.110040000003, B: 0.1100400010029 }),
      makeMember('m3', { A: 0.110040000003, B: 0.1100400010029 }),
    ],
    quorum: 3,
  });
  const evaluator = new AvaDecisionEvaluator();
  const priorAbstain: DecisionProvider = {
    id: 'prior-abstain',
    model: 'prior-m',
    async evaluate() {
      return {
        provider: 'prior-abstain',
        model: 'prior-m',
        answers: { action: { kind: 'abstain', name: 'action', reason: 'provider_abstained' } },
      };
    },
  };
  const prior = await evaluator.evaluate(priorAbstain, {
    configurationId: 'cfg-committee-choice-prob-prior',
    input: 'case-1',
    questions: [choiceQ] as const,
  });
  const assessed = await evaluator.evaluate(contradictoryCommittee, {
    configurationId: 'cfg-committee-choice-prob',
    input: 'case-1',
    questions: [choiceQ] as const,
    parentReceiptHash: prior.receiptHash,
  });
  assert.equal(assessed.status, 'assessed');
  assert.equal(assessed.receipt.assessments.action.status, 'decided');
  assert.equal(assessed.receipt.assessments.action.answer.probabilities, undefined);
  assert.deepEqual(parseAssessment(serializeAssessment(assessed)), assessed);
  assert.equal(verifyAssessmentInputCommitment(assessed, { input: 'case-1', questions: [choiceQ] }), true);
  assert.deepEqual(unresolvedQuestions(assessed, [choiceQ]), []);
  const handoff = linkAssessment(prior, assessed);
  assert.equal(handoff.previousReceiptHash, prior.receiptHash);
  assert.equal(handoff.nextReceiptHash, assessed.receiptHash);
  const offchain = prepareDecisionOffchainReceipt(assessed, {
    appId: keccak256(toHex('app')),
    workflowKey: keccak256(toHex('wf')),
    packageId: 1n,
    roleKey: keccak256(toHex('role')),
    actionKey: keccak256(toHex('action')),
    authorityId: keccak256(toHex('auth')),
    signer: '0x0000000000000000000000000000000000000002',
    subjectId: keccak256(toHex('subj')),
    issuedAt: 1_700_000_000n,
  });
  assert.equal(offchain.commitment, assessed.receiptHash);

  // Consistent averaged choice probabilities are preserved.
  const consistentCommittee = committeeDecisionProvider({
    members: [
      makeMember('c1', { A: 0.8, B: 0.2 }),
      makeMember('c2', { A: 0.9, B: 0.1 }),
    ],
    quorum: 2,
  });
  const consistentRes = await evaluator.evaluate(consistentCommittee, {
    configurationId: 'cfg-committee-choice-consistent',
    input: 'case-2',
    questions: [choiceQ] as const,
  });
  assert.equal(consistentRes.receipt.assessments.action.status, 'decided');
  assert.deepEqual(consistentRes.receipt.assessments.action.answer.probabilities, { A: 0.85, B: 0.15 });
});

test('buildPredicateDefaultConfidence rounds IEEE-754 complement drift to prevent spurious low_confidence abstentions', async () => {
  assert.equal(buildPredicateDefaultConfidence(0.07), 0.93);
  assert.equal(buildPredicateDefaultConfidence(0.32), 0.68);
  assert.equal(buildPredicateDefaultConfidence(0.33), 0.67);
  assert.equal(buildPredicateDefaultConfidence(0.34), 0.66);

  const openAI = openAIDecisionsProvider({
    create: async () => ({
      model: 'gpt-6-luna',
      answers: [{ type: 'predicate', name: 'eligible', probability: 0.07 }],
    }),
  });
  const evaluator = new AvaDecisionEvaluator();
  const predicateQ = { type: 'predicate', name: 'eligible', instructions: 'Is this eligible?' } as const;
  const res = await evaluator.evaluate(openAI, {
    configurationId: 'cfg-predicate-ieee754',
    input: 'payload',
    questions: [predicateQ] as const,
    predicateThresholds: { rejectAtMost: 0.07, acceptAtLeast: 0.93 },
    minimumConfidence: 0.93,
  });
  assert.equal(res.status, 'assessed');
  assert.equal(res.receipt.assessments.eligible.status, 'decided');
  assert.equal(res.receipt.assessments.eligible.answer.outcome, false);
  assert.equal(res.receipt.assessments.eligible.answer.confidence, 0.93);
});

test('AvaDecisionAgent constructor validates actor fields strictly and strips extra properties', async () => {
  const optA = keccak256(toHex('opt-a')) as Hex;
  const optB = keccak256(toHex('opt-b')) as Hex;
  const addr = (n: number) => `0x${n.toString(16).padStart(40, '0')}` as Address;
  const addresses = Object.fromEntries(
    ['applications', 'identities', 'authority', 'packages', 'disclosure', 'evidence', 'kernel', 'requests', 'challenges']
      .map((name, i) => [name, addr(i + 1)]),
  ) as CoreAddresses;
  const registry = addr(20);
  const account = addr(2);
  const roleKey = keccak256(toHex('role-1')) as Hex;
  const authorityId = keccak256(toHex('auth-1')) as Hex;
  const extensions = new AvaExtensions(new AvaSdk({ chainId: 31337, addresses }), { decisions: registry });

  for (const badActor of [
    null,
    undefined,
    'not-an-object',
    [],
    { account: zeroAddress, roleKey, authorityId },
    { account: '0x1234', roleKey, authorityId },
    { account, roleKey: '0x1234', authorityId },
    { account, roleKey: { toString: () => roleKey }, authorityId },
    { account, roleKey, authorityId: 'not-bytes32' },
    { account, roleKey, authorityId: null },
  ]) {
    assert.throws(
      () => new AvaDecisionAgent(extensions, badActor as unknown as AgentActor),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
    );
  }

  const actorWithExtras = {
    account,
    roleKey,
    authorityId,
    label: 'extra-field-must-not-leak',
    nested: { ignored: true },
  } as AgentActor;
  const agent = new AvaDecisionAgent(extensions, actorWithExtras);

  const blockHash = keccak256(toHex('block-10')) as Hex;
  const record = makeDecisionRequest({
    executor: addr(50),
    responseClass: keccak256(toHex('resp')),
    burdenHash: keccak256(toHex('burden')),
    creator: addr(40),
    creatorRoleKey: keccak256(toHex('creator-role')),
    creatorAuthorityId: keccak256(toHex('creator-auth')),
  });
  const options = [
    makeDecisionOption(optA, DecisionKind.Substantive),
    makeDecisionOption(optB, DecisionKind.Pause),
  ];
  const mockClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByNumber') return { hash: blockHash, number: '0xa', timestamp: '0x640', transactions: [] };
        if (method === 'eth_call') {
          const [call] = params as [{ to: Address; data: Hex }, unknown];
          return encodeDecisionsCall(call.data, record, options);
        }
        throw new Error(`Unexpected RPC method: ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const advice = await agent.advise(
    mockClient,
    1n,
    { id: 'stub', model: 'm1', choose: async () => ({ kind: 'choice', choice: optA, confidence: 0.95 }) },
    {
      configurationId: 'cfg-actor-strip',
      instructions: 'Pick an option',
      input: 'material',
      descriptions: { [optA]: 'Approve', [optB]: 'Pause' },
    },
  );
  assert.equal(advice.status, 'recommended');
  assert.deepEqual(Object.keys(advice.snapshot.actor).sort(), ['account', 'authorityId', 'roleKey']);
  assert.deepEqual(parseAdvice(serializeAdvice(advice)), advice);
  assert.equal(
    verifyAdviceInputCommitment(advice, {
      input: 'material',
      instructions: 'Pick an option',
      choices: [
        { value: optA, description: 'Approve' },
        { value: optB, description: 'Pause' },
      ],
    }),
    true,
  );
  const nextAdvice = await agent.advise(
    mockClient,
    1n,
    { id: 'stub', model: 'm1', choose: async () => ({ kind: 'choice', choice: optA, confidence: 0.96 }) },
    {
      configurationId: 'cfg-actor-strip-next',
      instructions: 'Pick an option',
      input: 'material',
      descriptions: { [optA]: 'Approve', [optB]: 'Pause' },
      parentReceiptHash: advice.reasonHash,
    },
  );
  assert.equal(linkAdvice(advice, nextAdvice).previousReceiptHash, advice.reasonHash);
  const command = await agent.buildCommand(mockClient, advice, 9n);
  assert.equal(decodeFunctionData({ abi: decisionsAbi, data: command.data }).functionName, 'choose');
});

test('validateHttpBaseUrl rejects empty trailing query or fragment delimiters', () => {
  for (const badUrl of [
    'https://api.example.com/v1?',
    'https://api.example.com/v1#',
    'https://api.example.com/v1?x=1',
    'https://api.example.com/v1#frag',
  ]) {
    assert.throws(
      () => openAIDecisionsProvider({ apiKey: 'sk-test', baseUrl: badUrl }),
      (e: unknown) => e instanceof AvaAgentError
        && e.code === 'invalid_configuration'
        && /query, or fragment/.test(e.message),
    );
  }
  assert.doesNotThrow(() => openAIDecisionsProvider({ apiKey: 'sk-test', baseUrl: 'https://api.example.com/v1/' }));
});

test('openAIDecisionsProvider matches answers by name, rejects malformed entries, and omits options when signal is unset', async () => {
  const q1: DecisionQuestion = { type: 'predicate', name: 'first', instructions: 'First check' };
  const q2: DecisionQuestion = { type: 'predicate', name: 'second', instructions: 'Second check' };

  const seenOptions: unknown[] = [];
  const provider = openAIDecisionsProvider({
    client: {
      decisions: {
        async create(_req, opts) {
          seenOptions.push(opts);
          return {
            model: 'gpt-6-luna',
            // Out-of-order response answers matched by name.
            answers: [
              { type: 'predicate', name: 'second', probability: 0.1 },
              { type: 'predicate', name: 'first', probability: 0.9 },
            ],
          };
        },
      },
    },
  });

  const res = await provider.evaluate({ input: 'doc', questions: [q1, q2] });
  assert.equal(seenOptions.length, 1);
  assert.equal(seenOptions[0], undefined);
  assert.equal(res.answers.first?.kind, 'predicate');
  assert.equal(res.answers.first?.outcome, true);
  assert.equal(res.answers.second?.kind, 'predicate');
  assert.equal(res.answers.second?.outcome, false);

  const ac = new AbortController();
  await provider.evaluate({ input: 'doc', questions: [q1, q2] }, ac.signal);
  assert.equal(seenOptions.length, 2);
  assert.deepEqual(seenOptions[1], { signal: ac.signal });

  const sparseAnswers = new Array<unknown>(2);
  sparseAnswers[1] = { type: 'predicate', name: 'first', probability: 0.9 };
  for (const badAnswers of [
    [null, { type: 'predicate', name: 'second', probability: 0.1 }],
    ['not-an-object', { type: 'predicate', name: 'second', probability: 0.1 }],
    sparseAnswers,
    [{ type: 'predicate', probability: 0.9 }, { type: 'predicate', name: 'second', probability: 0.1 }],
    [
      { type: 'predicate', name: 'first', probability: 0.9 },
      { type: 'predicate', name: 'first', probability: 0.2 },
    ],
    [
      { type: 'predicate', name: 'first', probability: 0.9 },
      { type: 'predicate', name: 'secret-unknown-name', probability: 0.2 },
    ],
  ]) {
    const badProvider = openAIDecisionsProvider({
      create: async () => ({ model: 'gpt-6-luna', answers: badAnswers }),
    });
    await assert.rejects(
      () => badProvider.evaluate({ input: 'doc', questions: [q1, q2] }),
      (e: unknown) => e instanceof AvaAgentError
        && e.code === 'invalid_response'
        && !e.message.includes('secret-unknown-name'),
    );
  }
});

test('AvaDecisionEvaluator.evaluate runs pre-flight skipReasonForProvider before hashing and throws descriptive configError', async () => {
  let providerCalls = 0;
  const ollama = ollamaDecisions({ model: 'llama3.2', chat: async () => { providerCalls += 1; return {}; } });
  const gemini = geminiDecisionsProvider({ create: async () => { providerCalls += 1; return {}; } });
  const openAI = openAIDecisionsProvider({ create: async () => { providerCalls += 1; return {}; } });
  const anthropic = anthropicDecisions({ model: 'claude-sonnet-4-6', create: async () => { providerCalls += 1; return {}; } });
  const evaluator = new AvaDecisionEvaluator();

  // Composite tiered provider whose member union covers PDF + systemInstructions, but no single tier supports both.
  await assert.rejects(
    () => evaluator.evaluate(tieredDecisionProvider({ tiers: [ollama, gemini] }), {
      configurationId: 'cfg-eval-preflight-tiered',
      input: [{ type: 'media', mimeType: 'application/pdf', data: 'JVBERi0x' }],
      systemInstructions: 'Be strict.',
      questions: [PREDICATE_Q],
    }),
    (e: unknown) => e instanceof AvaAgentError
      && e.code === 'invalid_configuration'
      && /does not support the supplied input modalities or systemInstructions/.test(e.message),
  );

  // Committee where fewer than quorum members jointly support PDF + systemInstructions.
  await assert.rejects(
    () => evaluator.evaluate(committeeDecisionProvider({ members: [openAI, gemini, anthropic], quorum: 2 }), {
      configurationId: 'cfg-eval-preflight-committee',
      input: [{ type: 'media', mimeType: 'application/pdf', data: 'JVBERi0x' }],
      systemInstructions: 'Be strict.',
      questions: [PREDICATE_Q],
    }),
    (e: unknown) => e instanceof AvaAgentError
      && e.code === 'invalid_configuration'
      && /does not support the supplied input modalities or systemInstructions/.test(e.message),
  );

  // Gemini with an extensionless HTTPS image URL fails pre-flight with descriptive invalid_configuration.
  await assert.rejects(
    () => evaluator.evaluate(gemini, {
      configurationId: 'cfg-eval-preflight-gemini',
      input: [{ type: 'image', url: 'https://cdn.example.com/img/123' }],
      questions: [PREDICATE_Q],
    }),
    (e: unknown) => e instanceof AvaAgentError
      && e.code === 'invalid_configuration'
      && /does not support the supplied input modalities or systemInstructions/.test(e.message),
  );

  assert.equal(providerCalls, 0);
});

test('examples/decisions-agent L2 workflow passes 0n executionRequestId for non-substantive Pause choices', async () => {
  const optApprove = keccak256(toHex('option.approve-settlement')) as Hex;
  const optPause = keccak256(toHex('option.pause-for-audit')) as Hex;

  const pauseProvider: DecisionProvider = {
    id: 'stub-pause',
    model: 'stub-pause-v1',
    capabilities: { json: true, systemInstructions: true },
    async evaluate(req) {
      const q = req.questions[0]!;
      return {
        provider: 'stub-pause',
        model: 'stub-pause-v1',
        answers: {
          [q.name]: {
            kind: 'choice',
            name: q.name,
            choice: optPause,
            confidence: 0.94,
            probabilities: { [optPause]: 0.94, [optApprove]: 0.06 },
          },
        },
      };
    },
  };

  const pauseResult = await runL2DecisionAdviceWorkflow(pauseProvider);
  assert.equal(pauseResult.status, 'recommended');
  assert.equal(pauseResult.choice, optPause);
  assert.equal(pauseResult.decodedFunction, 'choose');
  const decodedPause = decodeFunctionData({ abi: decisionsAbi, data: pauseResult.command.data });
  assert.equal(decodedPause.functionName, 'choose');
  assert.equal(decodedPause.args[2], 0n);

  const approveResult = await runL2DecisionAdviceWorkflow();
  assert.equal(approveResult.choice, optApprove);
  const decodedApprove = decodeFunctionData({ abi: decisionsAbi, data: approveResult.command.data });
  assert.equal(decodedApprove.functionName, 'choose');
  assert.equal(decodedApprove.args[2], 11n);
});

test('canonicalJsonValue fills sparse array holes with null to match canonicalJsonStringify and advise checks unsupported modalities once pre-RPC', async () => {
  const sparse: unknown[] = [];
  sparse[2] = { b: 1, a: 2 };
  const canon = canonicalJsonValue(sparse) as unknown[];
  assert.equal(canon.length, 3);
  assert.equal(Object.hasOwn(canon, 0), true);
  assert.equal(Object.hasOwn(canon, 1), true);
  assert.equal(Object.hasOwn(canon, 2), true);
  assert.deepEqual(canon, [null, null, { a: 2, b: 1 }]);
  assert.equal(JSON.stringify(canon), canonicalJsonStringify(sparse));

  // Single-provider unsupported modality rejects in advise() before any snapshot RPC call.
  const optA = keccak256(toHex('opt-a')) as Hex;
  const optB = keccak256(toHex('opt-b')) as Hex;
  let rpcCalls = 0;
  const countingClient = {
    async getChainId() { rpcCalls += 1; return 31337; },
    async getBlock() { rpcCalls += 1; throw new Error('unexpected RPC'); },
  } as unknown as Parameters<AvaDecisionAgent['advise']>[0];
  const fakeExtensions = {
    sdk: { deployment: { chainId: 31337 } },
    decisions() { rpcCalls += 1; throw new Error('unexpected RPC'); },
  } as unknown as ConstructorParameters<typeof AvaDecisionAgent>[0];
  const agent = new AvaDecisionAgent(fakeExtensions, {
    account: '0x0000000000000000000000000000000000000002',
    roleKey: keccak256(toHex('role')) as Hex,
    authorityId: keccak256(toHex('auth')) as Hex,
  });
  const ollama = ollamaDecisions({ model: 'llama3.2', chat: async () => ({}) });
  await assert.rejects(
    () => agent.advise(countingClient, 1n, ollama, {
      configurationId: 'cfg-ollama-remote-img',
      instructions: 'Pick an option',
      input: [{ type: 'image', url: 'https://cdn.example.com/a.png' }],
      descriptions: { [optA]: 'A', [optB]: 'B' },
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.equal(rpcCalls, 0);
});

test('forged assessment and advice receipts violating declared policy or margin are rejected', async () => {
  const evaluator = new AvaDecisionEvaluator();
  const predQ: DecisionQuestion = { type: 'predicate', name: 'eligible', instructions: 'Eligible?' };
  const choiceQ: DecisionQuestion = {
    type: 'choice',
    name: 'route',
    instructions: 'Pick route',
    choices: [
      { value: 'a', description: 'A' },
      { value: 'b', description: 'B' },
      { value: 'c', description: 'C' },
    ],
  };
  const scoreQ: DecisionQuestion = {
    type: 'score',
    name: 'quality',
    instructions: 'Score quality',
    levels: [{ label: 'low', value: 0 }, { label: 'mid', value: 1 }, { label: 'high', value: 2 }],
  };

  const rehashAssessment = (res: Record<string, unknown>) => {
    const rec = res.receipt as Record<string, unknown>;
    res.receiptHash = keccak256(new TextEncoder().encode(canonicalJsonStringify(rec)));
    return res as unknown as DecisionAssessmentResult;
  };
  const offchainOpts = {
    appId: keccak256(toHex('app')),
    workflowKey: keccak256(toHex('wf')),
    packageId: 1n,
    roleKey: keccak256(toHex('role')),
    actionKey: keccak256(toHex('action')),
    authorityId: keccak256(toHex('auth')),
    signer: '0x0000000000000000000000000000000000000002' as Address,
    subjectId: keccak256(toHex('subj')),
    issuedAt: 1_700_000_000n,
  };

  const valid = await evaluator.evaluate({
    id: 'ok',
    model: 'm1',
    async evaluate() {
      return {
        provider: 'ok',
        model: 'm1',
        answers: {
          eligible: { kind: 'predicate', name: 'eligible', outcome: true, probability: 0.9, confidence: 0.9 },
          route: { kind: 'choice', name: 'route', choice: 'a', confidence: 0.85, probabilities: { a: 0.85, b: 0.1, c: 0.05 } },
          quality: {
            kind: 'score',
            name: 'quality',
            score: 1.9,
            levelIndex: 2,
            label: 'high',
            confidence: 0.9,
            probabilities: [
              { label: 'low', value: 0, probability: 0.02 },
              { label: 'mid', value: 1, probability: 0.08 },
              { label: 'high', value: 2, probability: 0.9 },
            ],
          },
        },
      };
    },
  }, {
    configurationId: 'cfg-policy-guard',
    input: 'evidence',
    questions: [predQ, choiceQ, scoreQ],
    predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
    minimumConfidence: 0.75,
    minimumMargin: 0.5,
  });

  const assessmentForgeries: Array<{ label: string; mutate: (doc: Record<string, unknown>) => void }> = [
    {
      label: 'decided predicate violating predicateThresholds',
      mutate: (doc) => {
        const rec = doc.receipt as { assessments: Record<string, { answer: Record<string, unknown> }> };
        rec.assessments.eligible!.answer.probability = 0.6;
      },
    },
    {
      label: 'decided predicate missing probability when predicateThresholds declared',
      mutate: (doc) => {
        const rec = doc.receipt as { assessments: Record<string, { answer: Record<string, unknown> }> };
        delete rec.assessments.eligible!.answer.probability;
      },
    },
    {
      label: 'decided predicate contradicting acceptAtLeast boundary flip',
      mutate: (doc) => {
        const rec = doc.receipt as {
          policy: { predicateThresholds: { acceptAtLeast: number; rejectAtMost: number } };
          assessments: Record<string, { answer: Record<string, unknown> }>;
        };
        rec.policy.predicateThresholds = { rejectAtMost: 0.4, acceptAtLeast: 0.5 };
        rec.assessments.eligible!.answer.probability = 0.5;
        rec.assessments.eligible!.answer.outcome = false;
      },
    },
    {
      label: 'decided choice violating minimumConfidence',
      mutate: (doc) => {
        const rec = doc.receipt as { assessments: Record<string, { answer: Record<string, unknown> }> };
        rec.assessments.route!.answer.confidence = 0.5;
      },
    },
    {
      label: 'decided choice missing confidence when minimumConfidence declared',
      mutate: (doc) => {
        const rec = doc.receipt as { assessments: Record<string, { answer: Record<string, unknown> }> };
        delete rec.assessments.route!.answer.confidence;
      },
    },
    {
      label: 'forged inflated margin on choice',
      mutate: (doc) => {
        const rec = doc.receipt as { assessments: Record<string, { margin?: number; answer: Record<string, unknown> }> };
        rec.assessments.route!.answer.probabilities = { a: 0.55, b: 0.4, c: 0.05 };
        rec.assessments.route!.margin = 0.75;
      },
    },
    {
      label: 'decided choice violating minimumMargin with true margin',
      mutate: (doc) => {
        const rec = doc.receipt as { assessments: Record<string, { margin?: number; answer: Record<string, unknown> }> };
        rec.assessments.route!.answer.probabilities = { a: 0.55, b: 0.4, c: 0.05 };
        rec.assessments.route!.margin = 0.15;
      },
    },
    {
      label: 'predicate carrying bogus margin',
      mutate: (doc) => {
        const rec = doc.receipt as { assessments: Record<string, { margin?: number }> };
        rec.assessments.eligible!.margin = 0.8;
      },
    },
    {
      label: 'choice omitting required computed margin',
      mutate: (doc) => {
        const rec = doc.receipt as { assessments: Record<string, { margin?: number }> };
        delete rec.assessments.route!.margin;
      },
    },
    {
      label: 'provider-only abstentionReason on non-abstain answer',
      mutate: (doc) => {
        const rec = doc.receipt as { status: string; assessments: Record<string, { status: string; abstentionReason?: string; answer: Record<string, unknown> }> };
        rec.status = 'partial';
        doc.status = 'partial';
        rec.assessments.route!.status = 'abstained';
        rec.assessments.route!.abstentionReason = 'provider_abstained';
        rec.assessments.route!.answer.confidence = 0.5;
      },
    },
    {
      label: 'wrong threshold abstentionReason on choice',
      mutate: (doc) => {
        const rec = doc.receipt as { status: string; assessments: Record<string, { status: string; abstentionReason?: string; answer: Record<string, unknown> }> };
        rec.status = 'partial';
        doc.status = 'partial';
        rec.assessments.route!.status = 'abstained';
        rec.assessments.route!.abstentionReason = 'uncertain_predicate';
        rec.assessments.route!.answer.confidence = 0.5;
      },
    },
    {
      label: 'abstained entry when policy actually passed',
      mutate: (doc) => {
        const rec = doc.receipt as { status: string; assessments: Record<string, { status: string; abstentionReason?: string }> };
        rec.status = 'partial';
        doc.status = 'partial';
        rec.assessments.route!.status = 'abstained';
        rec.assessments.route!.abstentionReason = 'low_confidence';
      },
    },
    {
      label: 'abstain answer carrying bogus margin',
      mutate: (doc) => {
        const rec = doc.receipt as { status: string; assessments: Record<string, Record<string, unknown>> };
        rec.status = 'partial';
        doc.status = 'partial';
        rec.assessments.eligible = {
          name: 'eligible',
          status: 'abstained',
          margin: 0.5,
          abstentionReason: 'provider_abstained',
          answer: { kind: 'abstain', name: 'eligible', reason: 'provider_abstained' },
        };
      },
    },
  ];

  for (const { label, mutate } of assessmentForgeries) {
    const forged = structuredClone(valid) as unknown as Record<string, unknown>;
    mutate(forged);
    const rehashed = rehashAssessment(forged);
    assert.throws(
      () => parseAssessment(serializeAssessment(rehashed)),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
      `parseAssessment must reject: ${label}`,
    );
    assert.throws(
      () => prepareDecisionOffchainReceipt(rehashed, { ...offchainOpts, allowPartial: true }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
      `prepareDecisionOffchainReceipt must reject: ${label}`,
    );
  }

  // Forged advice receipts tested via parseAdvice AND AvaDecisionAgent.buildCommand (0 RPCs).
  const optA = keccak256(toHex('opt-a')) as Hex;
  const optB = keccak256(toHex('opt-b')) as Hex;
  const optC = keccak256(toHex('opt-c')) as Hex;
  const addr = (n: number) => `0x${n.toString(16).padStart(40, '0')}` as Address;
  const blockHash = keccak256(toHex('blk-policy-guard')) as Hex;
  const actor: AgentActor = {
    account: addr(2),
    roleKey: keccak256(toHex('role-1')) as Hex,
    authorityId: keccak256(toHex('auth-1')) as Hex,
  };
  let buildRpcCalls = 0;
  const spyClient = {
    getChainId: async () => { buildRpcCalls++; return 31337; },
    getBlock: async () => { buildRpcCalls++; throw new Error('unexpected RPC'); },
    readContract: async () => { buildRpcCalls++; throw new Error('unexpected RPC'); },
  } as unknown as Parameters<AvaDecisionAgent['buildCommand']>[0];
  const fakeExtensions = {
    sdk: { deployment: { chainId: 31337 } },
    decisions: () => { buildRpcCalls++; throw new Error('unexpected RPC'); },
  } as unknown as ConstructorParameters<typeof AvaDecisionAgent>[0];
  const agent = new AvaDecisionAgent(fakeExtensions, actor);

  const snapshot = {
    chainId: 31337,
    registry: addr(20),
    requestId: 7n,
    appId: keccak256(toHex('app')),
    workflowKey: keccak256(toHex('wf')),
    packageId: 1n,
    actor,
    blockNumber: 10n,
    blockHash,
    supportRevision: 1n,
    lastDecisionId: 0n,
    options: [
      { key: optA, kind: DecisionKind.Substantive, actionKey: zeroHash, parametersHash: zeroHash, notBefore: 0n, conditionsHash: zeroHash },
      { key: optB, kind: DecisionKind.Pause, actionKey: zeroHash, parametersHash: zeroHash, notBefore: 0n, conditionsHash: zeroHash },
      { key: optC, kind: DecisionKind.Pause, actionKey: zeroHash, parametersHash: zeroHash, notBefore: 0n, conditionsHash: zeroHash },
    ],
    contextHash: keccak256(toHex('ctx-policy-guard')),
  };
  const makeAdvice = (receiptOverrides: Record<string, unknown>, status: 'recommended' | 'abstained' = 'recommended') => {
    const receipt: Record<string, unknown> = {
      version: 'ava.agent-advice.v2',
      provider: 'stub',
      model: 'm1',
      configurationId: 'cfg-policy-guard-advice',
      snapshotHash: keccak256(new TextEncoder().encode(canonicalJsonStringify(snapshot))),
      contextHash: snapshot.contextHash,
      blockHash: snapshot.blockHash,
      blockNumber: snapshot.blockNumber,
      salt: keccak256(toHex('salt')),
      inputCommitment: keccak256(toHex('ic')),
      minimumConfidence: 0.8,
      minimumMargin: 0.3,
      status,
      ...(status === 'recommended'
        ? { choice: optA, confidence: 0.9, probabilities: { [optA]: 0.8, [optB]: 0.15, [optC]: 0.05 } }
        : { abstentionReason: 'provider_abstained' }),
      ...receiptOverrides,
    };
    for (const [k, v] of Object.entries(receipt)) {
      if (v === undefined) delete receipt[k];
    }
    const base: Record<string, unknown> = { status, snapshot, receipt };
    if (status === 'recommended') {
      base.reasonHash = keccak256(new TextEncoder().encode(canonicalJsonStringify(receipt)));
    }
    return base as unknown as DecisionAdvice;
  };

  assert.equal(parseAdvice(serializeAdvice(makeAdvice({}))).status, 'recommended');
  assert.equal(parseAdvice(serializeAdvice(makeAdvice({}, 'abstained'))).status, 'abstained');

  const forgedRecommended = [
    makeAdvice({ confidence: 0.5 }),
    makeAdvice({ confidence: undefined }),
    makeAdvice({ probabilities: undefined }),
    makeAdvice({ probabilities: { [optA]: 0.55, [optB]: 0.4, [optC]: 0.05 } }),
    // Partial map with 3 snapshot options: { optA: 0.55, optB: 0.1 } has unassigned = 0.35, margin = 0.20 < 0.30!
    makeAdvice({ probabilities: { [optA]: 0.55, [optB]: 0.1 } }),
  ];
  for (const bad of forgedRecommended) {
    assert.throws(
      () => parseAdvice(serializeAdvice(bad)),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
    );
    await assert.rejects(
      () => agent.buildCommand(spyClient, bad, 1n),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
    );
  }
  assert.equal(buildRpcCalls, 0, 'forged recommended advice must fail locally before any RPC');

  const forgedAbstained = [
    makeAdvice({ abstentionReason: 'uncertain_predicate' }, 'abstained'),
    makeAdvice({ abstentionReason: 'low_confidence' }, 'abstained'),
    makeAdvice({ abstentionReason: 'provider_abstained', confidence: 0.5 }, 'abstained'),
    makeAdvice({ abstentionReason: 'provider_abstained', choice: optA, confidence: 0.5 }, 'abstained'),
    makeAdvice({ abstentionReason: 'low_margin', choice: optA, confidence: 0.5, probabilities: { [optA]: 0.5, [optB]: 0.4, [optC]: 0.1 } }, 'abstained'),
    makeAdvice({ abstentionReason: 'low_confidence', choice: optA, confidence: 0.9, probabilities: { [optA]: 0.8, [optB]: 0.15, [optC]: 0.05 } }, 'abstained'),
  ];
  for (const bad of forgedAbstained) {
    assert.throws(
      () => parseAdvice(serializeAdvice(bad)),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
    );
  }
});

test('probability sums are bounded by 1 + 1e-4 and partial probability maps account for unassigned mass', async () => {
  const choice3: DecisionQuestion = {
    type: 'choice',
    name: 'route',
    instructions: 'Pick route',
    choices: [
      { value: 'a', description: 'A' },
      { value: 'b', description: 'B' },
      { value: 'c', description: 'C' },
    ],
  };
  const choice4: DecisionQuestion = {
    type: 'choice',
    name: 'route4',
    instructions: 'Pick route 4',
    choices: [
      { value: 'a', description: 'A' },
      { value: 'b', description: 'B' },
      { value: 'c', description: 'C' },
      { value: 'd', description: 'D' },
    ],
  };
  const score4: DecisionQuestion = {
    type: 'score',
    name: 'grade',
    instructions: 'Rate 0..3',
    levels: [
      { label: 'L0', value: 0 },
      { label: 'L1', value: 1 },
      { label: 'L2', value: 2 },
      { label: 'L3', value: 3 },
    ],
  };

  // Sum > 1 + 1e-4 rejected for choice map, OpenAI choice array, score array, and mapZeroBasedScoreAnswer.
  assert.throws(
    () => validateDecisionAnswer('mock', choice3, {
      kind: 'choice', name: 'route', choice: 'a', confidence: 0.6, probabilities: { a: 0.6, b: 0.6 },
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
  assert.throws(
    () => validateScoreProbabilities(
      [
        { label: 'L0', value: 0, probability: 0.6 },
        { label: 'L1', value: 1, probability: 0.5 },
      ],
      'invalid_response',
      'bad sum',
      { question: score4 },
    ),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
  assert.throws(
    () => mapZeroBasedScoreAnswer('mock', score4, 1, 0.8, [
      { index: 0, probability: 0.6 },
      { index: 1, probability: 0.5 },
    ], {}),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
  const badOpenAI = openAIDecisionsProvider({
    create: async () => ({
      model: 'gpt-6-luna',
      answers: [{
        type: 'choice',
        name: 'route',
        choice: 'a',
        confidence: 0.6,
        probabilities: [{ value: 'a', probability: 0.6 }, { value: 'b', probability: 0.5 }],
      }],
    }),
  });
  await assert.rejects(
    () => badOpenAI.evaluate({ input: 'ok', questions: [choice3] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );

  // Valid rounded decimals within 1e-4 tolerance are accepted.
  const roundedValid = validateDecisionAnswer('mock', choice3, {
    kind: 'choice', name: 'route', choice: 'a', confidence: 0.3334,
    probabilities: { a: 0.3334, b: 0.3333, c: 0.33335 },
  });
  assert.equal(roundedValid.kind, 'choice');

  // Pigeonhole contradiction: omitted option(s) must average >= unassigned / omitted > chosenProb.
  assert.throws(
    () => validateDecisionAnswer('mock', choice3, {
      kind: 'choice', name: 'route', choice: 'a', confidence: 0.25, probabilities: { a: 0.25, b: 0.25 },
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
  assert.throws(
    () => validateDecisionAnswer('mock', choice4, {
      kind: 'choice', name: 'route4', choice: 'a', confidence: 0.2, probabilities: { a: 0.2, b: 0.1 },
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );

  // Partial map where choice passes pigeonhole (0.45 >= 0.40) but unassigned mass (0.40) shrinks margin to 0.05!
  const evaluator = new AvaDecisionEvaluator();
  const partialChoiceRes = await evaluator.evaluate({
    id: 'partial-prob',
    model: 'm1',
    async evaluate() {
      return {
        provider: 'partial-prob',
        model: 'm1',
        answers: {
          route: { kind: 'choice', name: 'route', choice: 'a', confidence: 0.9, probabilities: { a: 0.45, b: 0.15 } },
          grade: {
            kind: 'score', name: 'grade', score: 0, levelIndex: 0, label: 'L0', confidence: 0.9,
            probabilities: [
              { label: 'L0', value: 0, probability: 0.5 },
              { label: 'L1', value: 1, probability: 0.1 },
            ],
          },
        },
      };
    },
  }, {
    configurationId: 'cfg-partial-unassigned',
    input: 'ok',
    questions: [choice3, score4],
    minimumMargin: 0.2,
  });
  assert.equal(partialChoiceRes.status, 'abstained');
  assert.equal(partialChoiceRes.receipt.assessments.route?.margin, 0.05);
  assert.equal(partialChoiceRes.receipt.assessments.route?.abstentionReason, 'low_margin');
  assert.equal(partialChoiceRes.receipt.assessments.grade?.margin, 0.1);
  assert.equal(partialChoiceRes.receipt.assessments.grade?.abstentionReason, 'low_margin');
  assert.deepEqual(parseAssessment(serializeAssessment(partialChoiceRes)), partialChoiceRes);
  assert.equal(
    verifyAssessmentInputCommitment(partialChoiceRes, { input: 'ok', questions: [choice3, score4] }),
    true,
  );

  // Forged fullMargin (0.30 instead of unassigned-adjusted 0.05) on partial 3-choice map is rejected when questions are verified.
  const forgedPartialMargin = structuredClone(partialChoiceRes) as unknown as Record<string, unknown>;
  const forgedRec = forgedPartialMargin.receipt as {
    status: string;
    assessments: Record<string, { status: string; margin?: number; abstentionReason?: string }>;
  };
  forgedRec.status = 'partial';
  forgedPartialMargin.status = 'partial';
  forgedRec.assessments.route!.status = 'decided';
  forgedRec.assessments.route!.margin = 0.3;
  delete forgedRec.assessments.route!.abstentionReason;
  forgedPartialMargin.receiptHash = keccak256(new TextEncoder().encode(canonicalJsonStringify(forgedRec)));
  assert.equal(
    verifyAssessmentInputCommitment(forgedPartialMargin as unknown as DecisionAssessmentResult, { input: 'ok', questions: [choice3, score4] }),
    false,
  );
  assert.throws(
    () => unresolvedQuestions(forgedPartialMargin as unknown as DecisionAssessmentResult, [choice3, score4]),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // AvaDecisionAgent.advise also accounts for unassigned mass on 3-option partial probability maps and rejects pigeonhole contradictions.
  const optA = keccak256(toHex('partial-opt-a')) as Hex;
  const optB = keccak256(toHex('partial-opt-b')) as Hex;
  const optC = keccak256(toHex('partial-opt-c')) as Hex;
  const addr = (n: number) => `0x${n.toString(16).padStart(40, '0')}` as Address;
  const addresses = Object.fromEntries(
    ['applications', 'identities', 'authority', 'packages', 'disclosure', 'evidence', 'kernel', 'requests', 'challenges']
      .map((name, i) => [name, addr(i + 1)]),
  ) as CoreAddresses;
  const registry = addr(20);
  const blockHash = keccak256(toHex('partial-blk')) as Hex;
  const ext = new AvaExtensions(new AvaSdk({ chainId: 31337, addresses }), { decisions: registry });
  const advAgent = new AvaDecisionAgent(ext, {
    account: addr(2),
    roleKey: keccak256(toHex('role')) as Hex,
    authorityId: keccak256(toHex('auth')) as Hex,
  });
  const advRecord = makeDecisionRequest({
    executor: addr(50),
    responseClass: keccak256(toHex('resp')),
    burdenHash: keccak256(toHex('burden')),
    creator: addr(40),
  });
  const threeOpts = [
    makeDecisionOption(optA, DecisionKind.Substantive),
    makeDecisionOption(optB, DecisionKind.Pause),
    makeDecisionOption(optC, DecisionKind.Pause),
  ];
  const advClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByNumber') return { hash: blockHash, number: '0xa', timestamp: '0x640', transactions: [] };
        if (method === 'eth_call') {
          const [call] = params as [{ to: Address; data: Hex }, unknown];
          return encodeDecisionsCall(call.data, advRecord, threeOpts);
        }
        throw new Error(`Unexpected RPC method: ${method}`);
      },
    }, { retryCount: 0 }),
  });
  const advInput = {
    configurationId: 'cfg-partial-advise',
    instructions: 'Pick option',
    input: 'material',
    descriptions: { [optA]: 'A', [optB]: 'B', [optC]: 'C' },
    minimumMargin: 0.2,
  };
  const partialAdvice = await advAgent.advise(
    advClient,
    1n,
    { id: 'stub', model: 'm1', choose: async () => ({ kind: 'choice', choice: optA, confidence: 0.9, probabilities: { [optA]: 0.45, [optB]: 0.15 } }) },
    advInput,
  );
  assert.equal(partialAdvice.status, 'abstained');
  assert.equal(partialAdvice.receipt.abstentionReason, 'low_margin');
  assert.deepEqual(parseAdvice(serializeAdvice(partialAdvice)), partialAdvice);
  await assert.rejects(
    () => advAgent.advise(
      advClient,
      1n,
      { id: 'stub', model: 'm1', choose: async () => ({ kind: 'choice', choice: optA, confidence: 0.9, probabilities: { [optA]: 0.25, [optB]: 0.25 } }) },
      advInput,
    ),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
});

test('Retry-After fail-fast, canonicalJson cycles/boxed/-0, trusted transport messages, baseUrl, Ollama options, -0 schema, and buildCommand executionRequestId', async () => {
  // Retry-After > MAX_RETRY_DELAY_MS, numeric overflow, and far-future HTTP-date fail fast without sleeping or retrying.
  for (const retryAfterHeader of ['60', '9'.repeat(400), new Date(Date.now() + 120_000).toUTCString()]) {
    let attempts = 0;
    const transport = createJsonPostTransport({
      provider: 'Test',
      baseUrl: 'https://api.example.com',
      path: '/v1',
      maxRetries: 3,
      retryBaseDelayMs: 5,
      fetch: async () => {
        attempts++;
        return new Response('rate limited', { status: 429, headers: { 'retry-after': retryAfterHeader } });
      },
    });
    const t0 = Date.now();
    await assert.rejects(
      () => transport({ ok: true }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'transport_error',
    );
    assert.equal(attempts, 1, `Retry-After=${retryAfterHeader} must fail fast without retrying`);
    assert.ok(Date.now() - t0 < 500, `Retry-After=${retryAfterHeader} must not sleep`);
  }

  // With timeoutMs: Retry-After > timeoutMs fails fast with timeout.
  let toAttempts = 0;
  const timeoutTransport = createJsonPostTransport({
    provider: 'Test',
    baseUrl: 'https://api.example.com',
    path: '/v1',
    maxRetries: 3,
    timeoutMs: 100,
    fetch: async () => {
      toAttempts++;
      return new Response('rate limited', { status: 429, headers: { 'retry-after': '60' } });
    },
  });
  await assert.rejects(
    () => timeoutTransport({ ok: true }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'timeout',
  );
  assert.equal(toAttempts, 1);

  // canonicalJsonStringify / canonicalJsonValue handle cycles, boxed primitives, DAGs, and -0.
  const cyclicObj: Record<string, unknown> = { a: 1 };
  cyclicObj.self = cyclicObj;
  const cyclicArr: unknown[] = [];
  cyclicArr.push(cyclicArr);
  const cyclicToJson: Record<string, unknown> = {};
  cyclicToJson.child = { toJSON() { return cyclicToJson; } };
  for (const cyclic of [cyclicObj, cyclicArr, cyclicToJson]) {
    assert.throws(
      () => canonicalJsonStringify(cyclic),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
    );
    assert.throws(
      () => canonicalJsonValue(cyclic),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
    );
  }
  const sharedLeaf = { b: 2, a: 1 };
  assert.equal(canonicalJsonStringify({ x: sharedLeaf, y: sharedLeaf }), '{"x":{"a":1,"b":2},"y":{"a":1,"b":2}}');
  const boxedSample = {
    n: new Number(42),
    nz: new Number(-0),
    s: new String('hi'),
    b: new Boolean(false),
    z: -0,
  };
  const boxedVal = canonicalJsonValue(boxedSample) as Record<string, unknown>;
  assert.equal(boxedVal.n, 42);
  assert.equal(Object.is(boxedVal.nz, 0), true);
  assert.equal(Object.is(boxedVal.z, 0), true);
  assert.equal(boxedVal.s, 'hi');
  assert.equal(boxedVal.b, false);
  assert.equal(Object.is(canonicalJsonValue(-0), 0), true);
  assert.equal(canonicalJsonStringify(boxedSample), JSON.stringify(boxedVal));
  assert.throws(
    () => canonicalJsonStringify(new Number(Number.NaN)),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // HTTP transport providers preserve trusted sanitized createJsonPostTransport messages while still sanitizing untrusted fetch errors.
  const http500 = openAIDecisionsProvider({
    apiKey: 'sk-msg',
    fetch: async () => new Response('SECRET_BODY', { status: 500 }),
  });
  await assert.rejects(
    () => http500.evaluate({ input: 'ok', questions: [PREDICATE_Q] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'transport_error' && e.message === 'OpenAI Decisions provider HTTP request failed',
  );
  const httpBadJson = openAIDecisionsProvider({
    apiKey: 'sk-msg',
    fetch: async () => new Response('{not-json', { status: 200 }),
  });
  await assert.rejects(
    () => httpBadJson.evaluate({ input: 'ok', questions: [PREDICATE_Q] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response' && e.message === 'OpenAI Decisions provider returned malformed JSON',
  );
  const untrustedFetchErr = openAIDecisionsProvider({
    apiKey: 'sk-msg',
    fetch: async () => { throw new AvaAgentError('transport_error', 'SECRET_FETCH_LEAK'); },
  });
  await assert.rejects(
    () => untrustedFetchErr.evaluate({ input: 'ok', questions: [PREDICATE_Q] }),
    (e: unknown) => e instanceof AvaAgentError
      && e.code === 'transport_error'
      && e.message === 'OpenAI Decisions provider failed'
      && !e.message.includes('SECRET_FETCH_LEAK'),
  );

  // validateHttpBaseUrl rejects whitespace/control chars and empty @ credentials in authority, while allowing @ in path and normalizing origin+pathname.
  for (const badUrl of [
    'https://api.example.com/v 1',
    'https://api.example.com/\tv1',
    'https://api.example.com/\nv1',
    'https://api.example.com/v1\r\n',
    'https://api.example.com/\x00',
    'https://@api.example.com/v1',
    'https://:@api.example.com/v1',
  ]) {
    assert.throws(
      () => openAIDecisionsProvider({ apiKey: 'sk-url', baseUrl: badUrl }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
      `expected baseUrl rejection for ${JSON.stringify(badUrl)}`,
    );
  }
  let normalizedUrl = '';
  const pathAtProvider = openAIDecisionsProvider({
    apiKey: 'sk-url',
    baseUrl: 'https://api.example.com:443/@org/v1/',
    fetch: async (url) => {
      normalizedUrl = String(url);
      return new Response(JSON.stringify({
        model: 'gpt-6-luna',
        answers: [{ type: 'predicate', name: 'eligible', probability: 0.9 }],
      }), { status: 200 });
    },
  });
  await pathAtProvider.evaluate({ input: 'ok', questions: [PREDICATE_Q] });
  assert.equal(normalizedUrl, 'https://api.example.com/@org/v1/decisions');

  // Cleanup: ollamaDecisions deep-validates & clones options; parseSchemaBatchObject normalizes -0; buildCommand guards non-bigint executionRequestId.
  const cyclicOpts: Record<string, unknown> = { num_ctx: 4096 };
  cyclicOpts.self = cyclicOpts;
  for (const badOpts of [cyclicOpts, { temperature: Number.NaN }, { fn: () => {} }]) {
    assert.throws(
      () => ollamaDecisions({ model: 'qwen2.5:7b', options: badOpts, chat: async () => ({}) }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
    );
  }
  const nestedOpts = { stop: ['END'] };
  let seenStop: unknown;
  const negZeroOllama = ollamaDecisions({
    model: 'qwen2.5:7b',
    options: nestedOpts,
    chat: async (req) => {
      seenStop = req.options?.stop;
      return {
        done: true,
        message: {
          content: '{"eligible":{"status":"decided","outcome":false,"probability":-0},"s":{"status":"decided","level":"zero","confidence":-0}}',
        },
      };
    },
  });
  nestedOpts.stop.push('MUTATED');
  const negZeroScoreQ: DecisionQuestion = {
    type: 'score',
    name: 's',
    instructions: 'Score',
    levels: [{ label: 'zero', value: -0 }, { label: 'one', value: 1 }],
  };
  const nzRes = await negZeroOllama.evaluate({ input: 'ok', questions: [PREDICATE_Q, negZeroScoreQ] });
  assert.deepEqual(seenStop, ['END']);
  assert.equal(nzRes.answers.eligible?.kind, 'predicate');
  assert.equal(Object.is(nzRes.answers.eligible.probability, 0), true);
  assert.equal(nzRes.answers.s?.kind, 'score');
  assert.equal(Object.is(nzRes.answers.s.score, 0), true);
  assert.equal(Object.is(nzRes.answers.s.confidence, 0), true);

  let nonBigIntRpcCalls = 0;
  const guardAgent = new AvaDecisionAgent({
    sdk: { deployment: { chainId: 31337 } },
    decisions: () => { nonBigIntRpcCalls++; throw new Error('unexpected RPC'); },
  } as unknown as ConstructorParameters<typeof AvaDecisionAgent>[0], {
    account: '0x0000000000000000000000000000000000000002',
    roleKey: keccak256(toHex('role')) as Hex,
    authorityId: keccak256(toHex('auth')) as Hex,
  });
  for (const badId of [1, '1', null, undefined]) {
    await assert.rejects(
      () => guardAgent.buildCommand(
        { getChainId: async () => { nonBigIntRpcCalls++; return 31337; } } as unknown as Parameters<AvaDecisionAgent['buildCommand']>[0],
        {} as DecisionAdvice,
        badId as unknown as bigint,
      ),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
    );
  }
  assert.equal(nonBigIntRpcCalls, 0);
});

test('committeeDecisionProvider omits averaged probabilities when rounding pushes sum past 1 + 1e-4', async () => {
  const choiceQ: DecisionQuestion = {
    type: 'choice',
    name: 'route',
    instructions: 'Pick route',
    choices: [
      { value: 'a', description: 'A' },
      { value: 'b', description: 'B' },
      { value: 'c', description: 'C' },
    ],
  };
  const scoreQ: DecisionQuestion = {
    type: 'score',
    name: 'grade',
    instructions: 'Score 0..3',
    levels: [
      { label: 'L0', value: 0 },
      { label: 'L1', value: 1 },
      { label: 'L2', value: 2 },
      { label: 'L3', value: 3 },
    ],
  };
  const makeMember = (
    id: string,
    choiceProbs: Record<string, number>,
    scoreProbs: readonly { label: string; value: number; probability: number }[],
  ): DecisionProvider => ({
    id,
    model: 'm1',
    async evaluate() {
      return {
        provider: id,
        model: 'm1',
        answers: {
          route: { kind: 'choice', name: 'route', choice: 'a', confidence: 0.9, probabilities: choiceProbs },
          grade: { kind: 'score', name: 'grade', score: 0, levelIndex: 0, label: 'L0', confidence: 0.9, probabilities: scoreProbs },
        },
      };
    },
  });
  const m1 = makeMember(
    'm1',
    { a: 0.500000000001, b: 0.300001000001, c: 0.200098999998 },
    [
      { label: 'L0', value: 0, probability: 0.500000000001 },
      { label: 'L1', value: 1, probability: 0.300001000001 },
      { label: 'L2', value: 2, probability: 0.200098999998 },
    ],
  );
  const m2 = makeMember(
    'm2',
    { a: 0.4, b: 0.3, c: 0.3001 },
    [
      { label: 'L0', value: 0, probability: 0.4 },
      { label: 'L1', value: 1, probability: 0.3 },
      { label: 'L2', value: 2, probability: 0.3001 },
    ],
  );
  const m3 = makeMember(
    'm3',
    { a: 0.4, b: 0.3, c: 0.3001 },
    [
      { label: 'L0', value: 0, probability: 0.4 },
      { label: 'L1', value: 1, probability: 0.3 },
      { label: 'L2', value: 2, probability: 0.3001 },
    ],
  );

  const committee = committeeDecisionProvider({ members: [m1, m2, m3], quorum: 3 });
  const evaluator = new AvaDecisionEvaluator();
  const res = await evaluator.evaluate(committee, {
    configurationId: 'cfg-committee-rounding-sum',
    input: 'evidence',
    questions: [choiceQ, scoreQ],
  });
  assert.equal(res.status, 'assessed');
  assert.equal(res.receipt.assessments.route?.answer.kind, 'choice');
  assert.equal(res.receipt.assessments.route?.answer.probabilities, undefined);
  assert.equal(res.receipt.assessments.grade?.answer.kind, 'score');
  assert.equal(res.receipt.assessments.grade?.answer.probabilities, undefined);
  assert.deepEqual(parseAssessment(serializeAssessment(res)), res);
});

test('all-zero choice probability maps are rejected across validation, evaluation, and receipt parsers', async () => {
  const choiceQ: DecisionQuestion = {
    type: 'choice',
    name: 'route',
    instructions: 'Pick route',
    choices: [
      { value: 'A', description: 'Option A' },
      { value: 'B', description: 'Option B' },
    ],
  };

  // 1. validateDecisionAnswer rejects all-zero choice probabilities.
  assert.throws(
    () => validateDecisionAnswer('mock', choiceQ, {
      kind: 'choice',
      name: 'route',
      choice: 'A',
      confidence: 0.9,
      probabilities: { A: 0, B: 0 },
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );

  // 2. AvaDecisionEvaluator.evaluate rejects all-zero choice probabilities from custom and built-in providers.
  const evaluator = new AvaDecisionEvaluator();
  await assert.rejects(
    () => evaluator.evaluate({
      id: 'zero-choice-provider',
      model: 'm1',
      async evaluate() {
        return {
          provider: 'zero-choice-provider',
          model: 'm1',
          answers: {
            route: {
              kind: 'choice',
              name: 'route',
              choice: 'A',
              confidence: 0.9,
              probabilities: { A: 0, B: 0 },
            },
          },
        };
      },
    }, {
      configurationId: 'cfg-zero-choice',
      input: 'evidence',
      questions: [choiceQ],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );

  // 3. parseAssessment rejects an assessment receipt tampered with all-zero choice probabilities even when rehashed.
  const validAssessment = await evaluator.evaluate({
    id: 'ok-choice',
    model: 'm1',
    async evaluate() {
      return {
        provider: 'ok-choice',
        model: 'm1',
        answers: {
          route: {
            kind: 'choice',
            name: 'route',
            choice: 'A',
            confidence: 0.9,
            probabilities: { A: 0.9, B: 0.1 },
          },
        },
      };
    },
  }, {
    configurationId: 'cfg-zero-choice-assessment',
    input: 'evidence',
    questions: [choiceQ],
  });
  const zeroAssessment = structuredClone(validAssessment);
  (zeroAssessment.receipt.assessments.route!.answer as { probabilities: Record<string, number> }).probabilities = { A: 0, B: 0 };
  (zeroAssessment as { receiptHash: Hex }).receiptHash = keccak256(
    new TextEncoder().encode(canonicalJsonStringify(zeroAssessment.receipt)),
  );
  assert.throws(
    () => parseAssessment(serializeAssessment(zeroAssessment)),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // 4. parseAdvice rejects an advice receipt with all-zero choice probabilities even when rehashed.
  const optA = keccak256(toHex('zero-opt-a')) as Hex;
  const optB = keccak256(toHex('zero-opt-b')) as Hex;
  const actor: AgentActor = {
    account: '0x0000000000000000000000000000000000000002' as Address,
    roleKey: keccak256(toHex('zero-role')) as Hex,
    authorityId: keccak256(toHex('zero-auth')) as Hex,
  };
  const snapshot = {
    chainId: 31337,
    registry: '0x0000000000000000000000000000000000000020' as Address,
    requestId: 1n,
    appId: keccak256(toHex('zero-app')),
    workflowKey: keccak256(toHex('zero-wf')),
    packageId: 1n,
    actor,
    blockNumber: 5n,
    blockHash: keccak256(toHex('zero-blk')) as Hex,
    supportRevision: 1n,
    lastDecisionId: 0n,
    options: [
      { key: optA, kind: DecisionKind.Substantive, actionKey: zeroHash, parametersHash: zeroHash, notBefore: 0n, conditionsHash: zeroHash },
      { key: optB, kind: DecisionKind.Pause, actionKey: zeroHash, parametersHash: zeroHash, notBefore: 0n, conditionsHash: zeroHash },
    ],
    contextHash: keccak256(toHex('zero-ctx')),
  };
  const zeroReceipt = {
    version: 'ava.agent-advice.v2' as const,
    provider: 'stub',
    model: 'm1',
    configurationId: 'cfg-zero-choice-advice',
    snapshotHash: keccak256(new TextEncoder().encode(canonicalJsonStringify(snapshot))),
    contextHash: snapshot.contextHash,
    blockHash: snapshot.blockHash,
    blockNumber: snapshot.blockNumber,
    salt: keccak256(toHex('zero-salt')),
    inputCommitment: keccak256(toHex('zero-ic')),
    status: 'recommended' as const,
    choice: optA,
    confidence: 0.9,
    probabilities: { [optA]: 0, [optB]: 0 },
  };
  const zeroAdvice = {
    status: 'recommended' as const,
    snapshot,
    receipt: zeroReceipt,
    reasonHash: keccak256(new TextEncoder().encode(canonicalJsonStringify(zeroReceipt))),
  } as unknown as DecisionAdvice;
  assert.throws(
    () => parseAdvice(serializeAdvice(zeroAdvice)),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // Also verify extractDecisionUsage maps total_cached_tokens and totalCachedTokens to cachedTokens.
  assert.deepEqual(
    extractDecisionUsage({ total_input_tokens: 500, total_cached_tokens: 320, total_tokens: 500 }),
    { inputTokens: 500, cachedTokens: 320, totalTokens: 500 },
  );
  assert.deepEqual(
    extractDecisionUsage({ totalInputTokens: 500, totalCachedTokens: 125 }),
    { inputTokens: 500, cachedTokens: 125 },
  );
});

test('createJsonPostTransport bounds streaming/fallback bodies, aborts stalled readers without unhandled rejections, and redacts fetch secrets', async () => {
  const unhandled: unknown[] = [];
  const onUnhandled = (reason: unknown) => { unhandled.push(reason); };
  process.on('unhandledRejection', onUnhandled);
  try {
    // 1. Direct createJsonPostTransport validates timeoutMs and path traversal upfront.
    for (const badTimeout of [0, -1, Number.NaN, 1.5, 2_147_483_648]) {
      assert.throws(
        () => createJsonPostTransport({ provider: 'Test', baseUrl: 'https://api.example.com', path: '/v1', timeoutMs: badTimeout }),
        (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
      );
    }
    for (const badPath of ['/../../admin', '../admin', '/v1/../admin', '//evil.example/v1', '..', '/v1/..']) {
      assert.throws(
        () => createJsonPostTransport({ provider: 'Test', baseUrl: 'https://api.example.com/v1/tenant', path: badPath }),
        (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
        badPath,
      );
    }

    // 2. Oversized streaming body without Content-Length cancels reader and fails with invalid_response.
    let streamCancelled = false;
    let chunksPulled = 0;
    const oversizedTransport = createJsonPostTransport({
      provider: 'Test',
      baseUrl: 'https://api.example.com',
      path: '/v1',
      fetch: async () => new Response(new ReadableStream<Uint8Array>({
        pull(controller) {
          chunksPulled++;
          controller.enqueue(new Uint8Array(1024 * 1024).fill(0x61));
        },
        cancel() { streamCancelled = true; },
      }), { status: 200 }),
    });
    await assert.rejects(
      () => oversizedTransport({ ok: true }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response' && e.message === 'Test provider response exceeded maximum size',
    );
    assert.equal(streamCancelled, true);
    assert.ok(chunksPulled <= 10, `expected bounded pulls before aborting stream, got ${chunksPulled}`);

    // 3. Stalled streaming reader whose cancel() hangs still exits immediately on direct timeoutMs and caller AbortSignal.
    let cancelInvoked = false;
    const hangingReaderTransport = createJsonPostTransport({
      provider: 'Test',
      baseUrl: 'https://api.example.com',
      path: '/v1',
      timeoutMs: 30,
      fetch: async () => ({
        ok: true,
        status: 200,
        headers: new Headers(),
        body: {
          getReader: () => ({
            read: () => new Promise<ReadableStreamReadResult<Uint8Array>>(() => {}),
            cancel: () => { cancelInvoked = true; return new Promise<void>(() => {}); },
            releaseLock: () => {},
          }),
        },
      } as unknown as Response),
    });
    const t0 = Date.now();
    await assert.rejects(
      () => hangingReaderTransport({ ok: true }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'timeout',
    );
    assert.equal(cancelInvoked, true);
    assert.ok(Date.now() - t0 < 500, 'hanging stream reader must time out promptly');

    // 4. Stalled fallback response.text() (body: null) aborts immediately on AbortSignal and timeoutMs, and rejects oversized text.
    const ac = new AbortController();
    const fallbackHangTransport = createJsonPostTransport({
      provider: 'Test',
      baseUrl: 'https://api.example.com',
      path: '/v1',
      fetch: async () => ({
        ok: true,
        status: 200,
        headers: new Headers(),
        body: null,
        text: () => new Promise<string>(() => {}),
      } as unknown as Response),
    });
    const pendingFallback = fallbackHangTransport({ ok: true }, ac.signal);
    setTimeout(() => ac.abort(), 15);
    const t1 = Date.now();
    await assert.rejects(
      () => pendingFallback,
      (e: unknown) => e instanceof AvaAgentError && e.code === 'cancelled',
    );
    assert.ok(Date.now() - t1 < 500, 'stalled response.text() must cancel promptly on AbortSignal');

    const fallbackOversizedTransport = createJsonPostTransport({
      provider: 'Test',
      baseUrl: 'https://api.example.com',
      path: '/v1',
      fetch: async () => ({
        ok: true,
        status: 200,
        headers: new Headers(),
        body: null,
        text: async () => 'x'.repeat(8 * 1024 * 1024 + 1),
      } as unknown as Response),
    });
    await assert.rejects(
      () => fallbackOversizedTransport({ ok: true }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
    );

    // 5. Non-binary stream chunks cannot bypass byte-count enforcement via NaN.
    const badChunkTransport = createJsonPostTransport({
      provider: 'Test',
      baseUrl: 'https://api.example.com',
      path: '/v1',
      fetch: async () => ({
        ok: true,
        status: 200,
        headers: new Headers(),
        body: {
          getReader: () => {
            let called = false;
            return {
              read: async () => (called ? { done: true, value: undefined } : (called = true, { done: false, value: 'not-a-uint8array' })),
              cancel: async () => {},
              releaseLock: () => {},
            };
          },
        },
      } as unknown as Response),
    });
    await assert.rejects(
      () => badChunkTransport({ ok: true }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
    );

    // 6. Direct createJsonPostTransport and providers NEVER leak Authorization / x-api-key / x-goog-api-key in thrown errors.
    const secretKey = 'sk-super-secret-test-token';
    const leakTransport = createJsonPostTransport({
      provider: 'Test',
      baseUrl: 'https://api.example.com',
      path: '/v1',
      headers: { authorization: `Bearer ${secretKey}`, 'x-api-key': secretKey },
      fetch: async (_url, init) => {
        const hdrs = init?.headers as Record<string, string>;
        throw new Error(`upstream failed with ${hdrs.authorization} and ${hdrs['x-api-key']}`);
      },
    });
    await assert.rejects(
      () => leakTransport({ ok: true }),
      (e: unknown) => e instanceof AvaAgentError
        && e.code === 'transport_error'
        && e.message === 'Test provider failed'
        && !e.message.includes(secretKey)
        && !String(e.stack ?? '').includes(secretKey),
    );

    for (const provider of [
      openAIDecisionsProvider({
        apiKey: secretKey,
        fetch: async (_u, init) => { throw new Error(`leak ${JSON.stringify(init?.headers)}`); },
      }),
      anthropicDecisions({
        model: 'claude-sonnet-4-5',
        apiKey: secretKey,
        fetch: async (_u, init) => { throw new Error(`leak ${JSON.stringify(init?.headers)}`); },
      }),
      geminiDecisionsProvider({
        apiKey: secretKey,
        fetch: async (_u, init) => { throw new Error(`leak ${JSON.stringify(init?.headers)}`); },
      }),
    ]) {
      await assert.rejects(
        () => provider.evaluate({ input: 'ok', questions: [PREDICATE_Q] }),
        (e: unknown) => e instanceof AvaAgentError
          && e.code === 'transport_error'
          && !e.message.includes(secretKey),
      );
    }

    // 7. Late-resolving fetch after timeout cancels its returned response body stream cleanly.
    let lateCancelled = false;
    let resolveLate!: (r: Response) => void;
    const lateFetchTransport = createJsonPostTransport({
      provider: 'Test',
      baseUrl: 'https://api.example.com',
      path: '/v1',
      timeoutMs: 20,
      fetch: () => new Promise<Response>(r => { resolveLate = r; }),
    });
    await assert.rejects(
      () => lateFetchTransport({ ok: true }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'timeout',
    );
    resolveLate(new Response(new ReadableStream<Uint8Array>({
      cancel() { lateCancelled = true; },
    }), { status: 200 }));
    await new Promise(r => setTimeout(r, 20));
    assert.equal(lateCancelled, true);

    // 8. Regression: many 0-byte chunks with signal/timeoutMs complete in O(1) reaction memory (no Promise.race chain leak) and still abort cleanly.
    const chunkyAc = new AbortController();
    const chunkyTransport = createJsonPostTransport({
      provider: 'Test',
      baseUrl: 'https://api.example.com',
      path: '/v1',
      timeoutMs: 5_000,
      fetch: async () => ({
        ok: true,
        status: 200,
        headers: new Headers(),
        body: {
          getReader: () => {
            let i = 0;
            const payload = new TextEncoder().encode('{"ok":true}');
            return {
              read: async () => {
                if (i < 50_000) { i++; return { done: false, value: new Uint8Array(0) }; }
                if (i === 50_000) { i++; return { done: false, value: payload }; }
                return { done: true, value: undefined };
              },
              cancel: async () => {},
              releaseLock: () => {},
            };
          },
        },
      } as unknown as Response),
    });
    assert.deepEqual(await chunkyTransport({ ok: true }, chunkyAc.signal), { ok: true });

    // 9. Regression: null/non-object fetch resolution and throwing headers.get('retry-after') never leak raw errors or secrets.
    const nullRespTransport = createJsonPostTransport({
      provider: 'Test',
      baseUrl: 'https://api.example.com',
      path: '/v1',
      fetch: async () => null as unknown as Response,
    });
    await assert.rejects(
      () => nullRespTransport({ ok: true }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response' && e.message === 'Test provider returned invalid response',
    );

    let retryHeaderAttempts = 0;
    const throwingRetryHeaderTransport = createJsonPostTransport({
      provider: 'Test',
      baseUrl: 'https://api.example.com',
      path: '/v1',
      maxRetries: 1,
      retryBaseDelayMs: 1,
      headers: { authorization: `Bearer ${secretKey}` },
      fetch: async () => {
        retryHeaderAttempts++;
        if (retryHeaderAttempts === 1) {
          return {
            ok: false,
            status: 429,
            body: null,
            headers: { get: () => { throw new Error(`header boom ${secretKey}`); } },
          } as unknown as Response;
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
    });
    assert.deepEqual(await throwingRetryHeaderTransport({ ok: true }), { ok: true });
    assert.equal(retryHeaderAttempts, 2);

    // 10. Regression: built-in HTTP provider uses single timeout budget without double-nesting and classifies stalled stream as timeout.
    let providerStreamCancelled = false;
    const stalledProvider = openAIDecisionsProvider({
      apiKey: secretKey,
      timeoutMs: 30,
      fetch: async () => new Response(new ReadableStream<Uint8Array>({
        cancel() { providerStreamCancelled = true; },
      }), { status: 200 }),
    });
    await assert.rejects(
      () => stalledProvider.evaluate({ input: 'ok', questions: [PREDICATE_Q] }),
      (e: unknown) => e instanceof AvaAgentError
        && e.code === 'timeout'
        && e.message === 'OpenAI Decisions provider failed'
        && !e.message.includes(secretKey),
    );
    assert.equal(providerStreamCancelled, true);

    // 11. Path traversal via backslashes or percent-encoded dot segments is rejected at transport construction.
    for (const badPath of ['/\\..\\..\\admin', '\\..\\admin', '/%2e%2e/admin', '/%2E%2E%2Fadmin', '/%5c../admin', '/%3fdebug=1', '/%23frag', '/%E0%A4%A']) {
      assert.throws(
        () => createJsonPostTransport({
          provider: 'Test',
          baseUrl: 'https://api.example.com/proxy',
          path: badPath,
          fetch: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
        }),
        (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
        `expected bad path ${badPath} to be rejected`,
      );
    }
    // Valid nested relative paths (including percent-encoded non-traversal chars like %3A) remain allowed.
    const nestedTransport = createJsonPostTransport({
      provider: 'Test',
      baseUrl: 'https://api.example.com/proxy',
      path: '/v1/models/gemini-2.5%3AgenerateContent',
      fetch: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
    });
    assert.deepEqual(await nestedTransport({ ok: true }), { ok: true });

    assert.equal(unhandled.length, 0, 'expected zero unhandled rejections');
  } finally {
    process.off('unhandledRejection', onUnhandled);
  }
});

test('validateDecisionBatchRequest rejects whitespace, control chars, and @ authority in HTTPS image and media URLs', () => {
  for (const badUrl of [
    'https://@example.com/a.png',
    'https://user:@example.com/a.png',
    'https://@example.com?a=1',
    'https:///@example.com/a.png',
    'https:///:@example.com/a.png',
    'https://\\@example.com/a.png',
    'https://trusted.com\\@evil.com/a.png',
    'https://user:443\\@evil.com/a.png',
    'https://example.com\\a.png',
    'https:///example.com/a.png',
    'https://example.com/\r\na.png',
    'https://example.com/ a.png',
    'https://example.com/\ta.png',
    'https://example.com/\x00a.png',
  ]) {
    assert.throws(
      () => validateDecisionBatchRequest({
        input: [{ type: 'image', url: badUrl }],
        questions: [PREDICATE_Q],
      }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
      `expected image URL to be rejected: ${JSON.stringify(badUrl)}`,
    );
    assert.throws(
      () => validateDecisionBatchRequest({
        input: [{ type: 'media', mimeType: 'application/pdf', data: badUrl }],
        questions: [PREDICATE_Q],
      }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
      `expected media URL to be rejected: ${JSON.stringify(badUrl)}`,
    );
  }
  for (const goodUrl of [
    'https://example.com/a.png',
    'https://example.com/a.png?sig=1&user=a@b',
    'https://example.com?user=a@b',
  ]) {
    assert.doesNotThrow(() => validateDecisionBatchRequest({
      input: [{ type: 'image', url: goodUrl }],
      questions: [PREDICATE_Q],
    }));
  }
});

test('AvaDecisionAgent.snapshot uses readContractsCanonical for batch:false and deterministic error precedence', async () => {
  const optKey = keccak256(toHex('opt-a'));
  const blockHash = keccak256(toHex('blk-precedence'));
  const registry = '0x0000000000000000000000000000000000000020' as Address;
  const seenBatchFlags: Array<boolean | undefined> = [];
  const client = {
    getChainId: async () => 31337,
    getBlock: async () => ({ number: 10n, hash: blockHash, timestamp: 1_700_000_000n }),
    call: async (params: { data: Hex; batch?: boolean; blockHash?: Hex; requireCanonical?: boolean }) => {
      seenBatchFlags.push(params.batch);
      assert.deepEqual(
        { blockHash: params.blockHash, requireCanonical: params.requireCanonical },
        { blockHash, requireCanonical: true },
      );
      const decoded = decodeFunctionData({ abi: decisionsAbi, data: params.data });
      if (decoded.functionName === 'getRequest') {
        await new Promise(resolve => setTimeout(resolve, 20));
        throw new Error('getRequest boom');
      }
      throw new Error('admissibleDecisions boom');
    },
  } as unknown as Parameters<AvaDecisionAgent['advise']>[0];
  const extensions = new AvaExtensions(
    new AvaSdk({
      chainId: 31337,
      addresses: Object.fromEntries(
        ['applications', 'identities', 'authority', 'packages', 'disclosure', 'evidence', 'kernel', 'requests', 'challenges']
          .map((name, i) => [name, `0x${(i + 1).toString(16).padStart(40, '0')}`]),
      ) as CoreAddresses,
    }),
    { decisions: registry },
  );
  const agent = new AvaDecisionAgent(extensions, {
    account: '0x0000000000000000000000000000000000000001',
    roleKey: keccak256(toHex('role')),
    authorityId: keccak256(toHex('auth')),
  });
  await assert.rejects(
    () => agent.advise(client, 1n, okPredicateProvider('p'), {
      configurationId: 'cfg-precedence',
      instructions: 'Pick one',
      input: 'hello',
      descriptions: { [optKey]: 'Option A' },
    }),
    /getRequest boom/,
  );
  assert.deepEqual(seenBatchFlags, [false, false]);
});
