import assert from 'node:assert/strict';
import test from 'node:test';
import OpenAI from 'openai';
import {
  AvaAgentError,
  AvaDecisionEvaluator,
  anthropicDecisions,
  geminiChoices,
  geminiDecisionsProvider,
  jevDecisions,
  localDecisionEngine,
  ollamaDecisions,
  openAICompatibleDecisions,
  openAIDecisionsProvider,
  parseAssessment,
  structuredEngineDecisions,
  type DecisionBatchRequest,
} from '../src/index.ts';

const SAMPLE_BATCH: DecisionBatchRequest = {
  input: {
    type: 'json',
    data: { claim: 'Milestone delivery completed', durationMinutes: 60, evidenceRef: 'ipfs://record-1' },
  },
  questions: [
    {
      type: 'predicate',
      name: 'is_complete',
      instructions: 'Did the submitted record show a completed session?',
      trueDescription: 'Completed as scheduled',
      falseDescription: 'Incomplete or cancelled',
    },
    {
      type: 'choice',
      name: 'route',
      instructions: 'Select the handling route.',
      choices: [
        { value: 'auto_settle', description: 'Settle automatically under the declared schedule' },
        { value: 'human_review', description: 'Route to committee review' },
        { value: 'reject', description: 'Reject non-compliant submission' },
      ],
    },
    {
      type: 'score',
      name: 'clarity',
      instructions: 'Rate material documentation clarity on the 0..2 rubric.',
      levels: [
        { label: 'poor', description: 'Missing required items', value: 0 },
        { label: 'adequate', description: 'Meets baseline rubric', value: 1 },
        { label: 'strong', description: 'Complete and well-structured', value: 2 },
      ],
    },
  ],
};

test('structured decisions honour refusal and truncation even when the JSON parses', async () => {
  const request = { input: 'completed session', questions: [SAMPLE_BATCH.questions[0]!] };
  const content = JSON.stringify({ is_complete: { status: 'decided', outcome: true, probability: 0.9 } });
  let finishReason = 'length';
  const provider = openAICompatibleDecisions({
    model: 'fixture',
    create: async () => ({ choices: [{ finish_reason: finishReason, message: { content } }] }),
  });

  await assert.rejects(() => provider.evaluate(request), { code: 'invalid_response' });
  finishReason = 'content_filter';
  const blocked = (await provider.evaluate(request)).answers.is_complete;
  assert.equal(blocked?.kind, 'abstain');
  assert.equal(blocked.reason, 'provider_refusal');
  finishReason = 'stop';
  assert.equal((await provider.evaluate(request)).answers.is_complete?.kind, 'predicate');

  const ollama = ollamaDecisions({
    model: 'fixture', chat: async () => ({ done: true, done_reason: 'length', message: { content } }),
  });
  await assert.rejects(() => ollama.evaluate(request), { code: 'invalid_response' });
});

test('score adapters reject sparse probability arrays as invalid responses', async () => {
  const request = { input: 'sample documentation', questions: [SAMPLE_BATCH.questions[2]!] };
  const openAI = openAIDecisionsProvider({
    create: async () => ({
      answers: [{
        type: 'score',
        name: 'clarity',
        score: 1,
        confidence: 0.8,
        probabilities: [{ label: 'poor', value: 0, probability: 0.2 }, , { label: 'strong', value: 2, probability: 0.8 }],
      }],
    }),
  });
  const gemini = geminiDecisionsProvider({
    create: async () => ({ answers: { clarity: { score: 1, probabilities: [0.2, , 0.8] } } }),
  });

  await assert.rejects(() => openAI.evaluate(request), { code: 'invalid_response' });
  await assert.rejects(() => gemini.evaluate(request), { code: 'invalid_response' });
});

test('the OpenAI client returns typed decisions, probabilities, refusals and usage', async () => {
  let capturedBody: Record<string, unknown> | undefined;
  const openai = new OpenAI({
    apiKey: 'sk-synthetic-test-key',
    fetch: async (_url, init) => {
      capturedBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response(JSON.stringify({
        model: 'gpt-6-luna-2026-10-01',
        usage: {
          input_tokens: 120,
          output_tokens: 0,
          total_tokens: 120,
          input_tokens_details: { cached_tokens: 40, cache_write_tokens: 0 },
          output_tokens_details: { reasoning_tokens: 0 },
        },
        answers: [
          { type: 'predicate', name: 'is_complete', probability: 0.94 },
          {
            type: 'choice',
            name: 'route',
            choice: 'auto_settle',
            confidence: 0.91,
            probabilities: [
              { value: 'auto_settle', probability: 0.91 },
              { value: 'human_review', probability: 0.07 },
              { value: 'reject', probability: 0.02 },
            ],
          },
          {
            type: 'score',
            name: 'clarity',
            score: 1.82,
            confidence: 0.86,
            probabilities: [
              { label: 'poor', value: 0, probability: 0.02 },
              { label: 'adequate', value: 1, probability: 0.14 },
              { label: 'strong', value: 2, probability: 0.84 },
            ],
          },
        ],
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    },
  });

  const provider = openAIDecisionsProvider({ client: openai, promptCacheKey: 'example-policy-v1' });
  assert.equal(provider.id, 'openai-decisions');
  assert.equal(provider.model, 'gpt-6-luna');

  const result = await provider.evaluate(SAMPLE_BATCH);
  assert.equal(capturedBody?.model, 'gpt-6-luna');
  assert.equal(capturedBody?.prompt_cache_key, 'example-policy-v1');
  assert.ok(Array.isArray(capturedBody?.input), 'structured json input maps to message content with input_json');
  assert.equal(result.servedModel, 'gpt-6-luna-2026-10-01');
  assert.deepEqual(result.usage, { inputTokens: 120, outputTokens: 0, cachedTokens: 40, cacheWriteTokens: 0, totalTokens: 120 });

  const pred = result.answers.is_complete!;
  assert.equal(pred.kind, 'predicate');
  assert.equal(pred.probability, 0.94);
  assert.equal(pred.outcome, true);

  const choice = result.answers.route!;
  assert.equal(choice.kind, 'choice');
  assert.equal(choice.choice, 'auto_settle');
  assert.deepEqual(choice.probabilities, { auto_settle: 0.91, human_review: 0.07, reject: 0.02 });

  const score = result.answers.clarity!;
  assert.equal(score.kind, 'score');
  assert.equal(score.score, 1.82);
  assert.equal(score.levelIndex, 2);
  assert.equal(score.label, 'strong');
  assert.equal(score.probabilities?.length, 3);

  // Per-question refusal keeps sibling answers intact.
  const partialProvider = openAIDecisionsProvider({
    create: async () => ({
      model: 'gpt-6-luna',
      answers: [
        { type: 'refusal', name: 'is_complete' },
        { type: 'choice', name: 'route', choice: 'human_review', confidence: 0.8, probabilities: [{ value: 'human_review', probability: 0.8 }, { value: 'auto_settle', probability: 0.2 }] },
        { type: 'score', name: 'clarity', score: 1, confidence: 0.75, probabilities: [{ label: 'adequate', value: 1, probability: 0.75 }] },
      ],
    }),
  });
  const partial = await partialProvider.evaluate(SAMPLE_BATCH);
  assert.equal(partial.answers.is_complete?.kind, 'abstain');
  assert.equal(partial.answers.is_complete?.reason, 'provider_refusal');
  assert.equal(partial.answers.route?.kind, 'choice');

  // OpenAI Decisions rejects non-image media.
  await assert.rejects(
    () => provider.evaluate({
      input: [{ type: 'media', mimeType: 'application/pdf', data: 'JVBERi0=' }],
      questions: [SAMPLE_BATCH.questions[0]!],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
});

test('geminiDecisionsProvider supports noul, choice, score, multimodal PDF/media, batch, and geminiChoices bridge', async () => {
  let capturedRequest: Record<string, unknown> | undefined;
  let capturedOptions: { signal?: AbortSignal } | undefined;
  const mockGeminiClient = {
    decisions: {
      async create(request: unknown, options?: { signal?: AbortSignal }) {
        capturedRequest = request as Record<string, unknown>;
        capturedOptions = options;
        return {
          id: 'gem_dec_01',
          model: 'gemini-decision-1',
          usageMetadata: { total_input_tokens: 310, totalTokenCount: 310 },
          answers: {
            is_complete: { type: 'noul', noul: 0.88, confidence: 0.88 },
            route: {
              type: 'choice',
              choice: 'auto_settle',
              confidence: 0.93,
              probabilities: { auto_settle: 0.93, human_review: 0.05, reject: 0.02 },
            },
            clarity: {
              type: 'score',
              score: 1.6,
              confidence: 0.81,
              probabilities: [0.05, 0.30, 0.65],
            },
          },
        };
      },
    },
  };

  const provider = geminiDecisionsProvider({ client: mockGeminiClient });
  assert.equal(provider.id, 'gemini-decisions');
  assert.equal(provider.model, 'gemini-decision-1');
  assert.equal(provider.capabilities?.media, true);

  const ac = new AbortController();
  const multimodalBatch: DecisionBatchRequest = {
    input: [
      { type: 'text', text: 'Attached evidence PDF and slide image.' },
      { type: 'image', url: 'data:image/png;base64,iVBORw0KGgo=' },
      { type: 'image', url: 'https://example.invalid/asset/42', mimeType: 'image/webp' },
      { type: 'media', mimeType: 'application/pdf', data: 'JVBERi0xLjQK' },
    ],
    questions: SAMPLE_BATCH.questions,
  };

  const res = await provider.evaluate(multimodalBatch, ac.signal);
  assert.equal(capturedRequest?.model, 'gemini-decision-1');
  assert.equal(Object.hasOwn(capturedRequest ?? {}, 'config'), false);
  assert.equal(capturedOptions?.signal, ac.signal);
  assert.deepEqual(capturedRequest?.input, [
    { type: 'text', text: 'Attached evidence PDF and slide image.' },
    { type: 'image', mime_type: 'image/png', data: 'iVBORw0KGgo=' },
    { type: 'image', mime_type: 'image/webp', uri: 'https://example.invalid/asset/42' },
    { type: 'document', mime_type: 'application/pdf', data: 'JVBERi0xLjQK' },
  ]);
  const qMap = capturedRequest?.questions as Record<string, Record<string, unknown>>;
  assert.equal(qMap.is_complete?.type, 'noul');
  assert.equal(qMap.route?.type, 'choice');
  assert.equal(qMap.clarity?.type, 'score');
  assert.ok(Array.isArray(qMap.clarity?.criteria), 'Gemini/Jev score criteria are string[]');

  assert.equal(res.responseId, 'gem_dec_01');
  assert.deepEqual(res.usage, { inputTokens: 310, totalTokens: 310 });
  assert.equal(res.answers.is_complete?.kind, 'predicate');
  assert.equal(res.answers.is_complete?.probability, 0.88);
  assert.equal(res.answers.route?.kind, 'choice');
  assert.deepEqual(res.answers.route?.probabilities, { auto_settle: 0.93, human_review: 0.05, reject: 0.02 });
  assert.equal(res.answers.clarity?.kind, 'score');
  assert.equal(res.answers.clarity?.label, 'strong');
  assert.equal(res.answers.clarity?.probabilities?.length, 3);

  // Gemini requires an explicit MIME type when the HTTPS image URL has no extension.
  await assert.rejects(
    () => provider.evaluate({
      input: [{ type: 'image', url: 'https://example.invalid/opaque-image-id' }],
      questions: [SAMPLE_BATCH.questions[0]!],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  const choiceBridge = geminiChoices({
    create: async () => ({
      model: 'gemini-decision-1',
      answers: { ava_option: { type: 'choice', choice: '0x01', confidence: 0.9, probabilities: { '0x01': 0.9, '0x02': 0.1 } } },
    }),
  });
  const chosen = await choiceBridge.choose({
    input: 'Review context',
    instructions: 'Pick',
    choices: [{ value: '0x01', description: 'Approve' }, { value: '0x02', description: 'Reject' }],
  });
  assert.equal(chosen.kind, 'choice');
  assert.equal(chosen.choice, '0x01');
  assert.deepEqual(chosen.probabilities, { '0x01': 0.9, '0x02': 0.1 });
});

test('jevDecisions and structuredEngineDecisions send native JSON state and evaluate noul, choice, and score batches', async () => {
  let captured: Record<string, unknown> | undefined;
  const provider = jevDecisions({
    model: 'jev-1.14.0',
    systemOne: async (request) => {
      captured = request as unknown as Record<string, unknown>;
      return {
        id: 'jev_42',
        model: 'jev-1.14.0',
        answers: {
          is_complete: { type: 'noul', noul: 0.12, confidence: 0.88 },
          route: { type: 'choice', choice: 'reject', confidence: 0.89, probabilities: { auto_settle: 0.04, human_review: 0.07, reject: 0.89 } },
          clarity: { type: 'score', score: 0.2, confidence: 0.85, probabilities: { poor: 0.85, adequate: 0.10, strong: 0.05 } },
        },
      };
    },
  });

  const res = await provider.evaluate(SAMPLE_BATCH);
  assert.equal(provider.id, 'jev');
  assert.deepEqual(captured?.state, (SAMPLE_BATCH.input as { data: unknown }).data, 'JSON state passed natively without stringifying into prose');
  assert.equal(res.answers.is_complete?.kind, 'predicate');
  assert.equal(res.answers.is_complete?.outcome, false);
  assert.equal(res.answers.route?.kind, 'choice');
  assert.equal(res.answers.route?.choice, 'reject');
  assert.equal(res.answers.clarity?.kind, 'score');
  assert.equal(res.answers.clarity?.label, 'poor');

  const generic = structuredEngineDecisions({
    model: 'engine-v2',
    evaluate: async () => ({
      answers: { is_complete: { type: 'noul', noul: 0.91 } },
    }),
  });
  const gRes = await generic.evaluate({ input: 'text', questions: [SAMPLE_BATCH.questions[0]!] });
  assert.equal(gRes.answers.is_complete?.kind, 'predicate');
  assert.equal(gRes.answers.is_complete?.probability, 0.91);
});

test('Ollama, OpenAI-compatible servers and local engines handle mixed question batches', async () => {
  // Ollama sends a base64 image and a batch schema with the default temperature of 0.
  let ollamaReq: Record<string, unknown> | undefined;
  const ollama = ollamaDecisions({
    model: 'qwen2.5-vl:7b',
    chat: async (req) => {
      ollamaReq = req as unknown as Record<string, unknown>;
      return {
        done: true,
        model: 'qwen2.5-vl:7b',
        message: {
          content: JSON.stringify({
            is_complete: { status: 'decided', outcome: true, probability: 0.92 },
            route: { status: 'decided', choice: 'auto_settle', confidence: 0.88 },
            clarity: { status: 'decided', level: 'strong', confidence: 0.84 },
          }),
        },
      };
    },
  });
  const ollamaRes = await ollama.evaluate({
    input: [
      { type: 'text', text: 'Deliverable verification photo attached' },
      { type: 'image', url: 'data:image/jpeg;base64,/9j/4AAQ' },
    ],
    questions: SAMPLE_BATCH.questions,
  });
  assert.equal((ollamaReq?.options as Record<string, unknown>)?.temperature, 0);
  const msgs = ollamaReq?.messages as Array<{ images?: string[] }>;
  assert.deepEqual(msgs[1]?.images, ['/9j/4AAQ']);
  assert.equal(ollamaRes.answers.is_complete?.kind, 'predicate');
  assert.equal(ollamaRes.answers.route?.kind, 'choice');
  assert.equal(ollamaRes.answers.clarity?.kind, 'score');
  assert.equal(ollamaRes.answers.clarity?.score, 2);

  // Ollama requires a base64 data:image URL and rejects a remote HTTPS image URL.
  await assert.rejects(
    () => ollama.evaluate({
      input: [{ type: 'image', url: 'https://example.invalid/pic.png' }],
      questions: [SAMPLE_BATCH.questions[0]!],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  // The OpenAI-compatible adapter sends the batch as a Chat Completions request.
  let compatReq: Record<string, unknown> | undefined;
  const vllm = openAICompatibleDecisions({
    id: 'vllm-local',
    model: 'Qwen/Qwen3-8B-Instruct',
    create: async (req) => {
      compatReq = req as unknown as Record<string, unknown>;
      return {
        id: 'chatcmpl-local-1',
        model: 'Qwen/Qwen3-8B-Instruct',
        choices: [{
          message: {
            content: JSON.stringify({
              is_complete: { status: 'abstain', outcome: null, probability: null },
              route: { status: 'decided', choice: 'human_review', confidence: 0.77 },
              clarity: { status: 'decided', level: 'adequate', confidence: 0.80 },
            }),
          },
        }],
      };
    },
  });
  const vllmRes = await vllm.evaluate({
    input: [
      { type: 'text', text: 'Slide snapshot' },
      { type: 'image', url: 'https://example.invalid/slide.png', detail: 'low' },
    ],
    questions: SAMPLE_BATCH.questions,
  });
  assert.equal(compatReq?.temperature, 0);
  assert.equal(vllmRes.provider, 'vllm-local');
  assert.equal(vllmRes.answers.is_complete?.kind, 'abstain');
  assert.equal(vllmRes.answers.route?.kind, 'choice');
  assert.equal(vllmRes.answers.route?.choice, 'human_review');
  assert.equal(vllmRes.answers.clarity?.kind, 'score');
  assert.equal(vllmRes.answers.clarity?.score, 1);

  // The local engine's response model must match the configured servedModel.
  const localHead = localDecisionEngine({
    id: 'local-system-one',
    model: 'local-classifier-v1',
    servedModel: 'local-classifier-v1@sha256:abc',
    evaluate: async () => ({
      model: 'local-classifier-v1@sha256:abc',
      answers: {
        is_complete: { type: 'noul', noul: 0.96, confidence: 0.96 },
      },
    }),
  });
  const localRes = await localHead.evaluate({ input: 'Verified attendance', questions: [SAMPLE_BATCH.questions[0]!] });
  assert.equal(localRes.answers.is_complete?.kind, 'predicate');
  assert.equal(localRes.servedModel, 'local-classifier-v1@sha256:abc');

  const wrongModelLocal = localDecisionEngine({
    id: 'local-system-one',
    model: 'local-classifier-v1',
    servedModel: 'local-classifier-v1@sha256:abc',
    evaluate: async () => ({
      model: 'different-model',
      answers: { is_complete: { type: 'noul', noul: 0.96 } },
    }),
  });
  await assert.rejects(
    () => wrongModelLocal.evaluate({ input: 'Verified attendance', questions: [SAMPLE_BATCH.questions[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
});

test('all Decisions providers sanitize upstream errors without leaking private inputs or credentials', async () => {
  const secretErr = new Error('HTTP 500 Authorization: Bearer sk-TOP-SECRET input=PRIVATE_RECORD_DATA');
  const providers = [
    openAIDecisionsProvider({ create: async () => { throw secretErr; } }),
    anthropicDecisions({ model: 'claude-sonnet-4-6', create: async () => { throw secretErr; } }),
    geminiDecisionsProvider({ create: async () => { throw secretErr; } }),
    jevDecisions({ model: 'jev-1.14.0', systemOne: async () => { throw secretErr; } }),
    ollamaDecisions({ model: 'qwen2.5:7b', chat: async () => { throw secretErr; } }),
    openAICompatibleDecisions({ model: 'local', create: async () => { throw secretErr; } }),
    localDecisionEngine({ id: 'local', model: 'm', servedModel: 'm', evaluate: async () => { throw secretErr; } }),
  ];

  for (const p of providers) {
    await assert.rejects(
      () => p.evaluate({ input: 'PRIVATE_RECORD_DATA', questions: [SAMPLE_BATCH.questions[0]!] }),
      (e: unknown) => {
        assert(e instanceof AvaAgentError);
        assert.equal(e.code, 'transport_error');
        assert(!e.message.includes('TOP-SECRET'));
        assert(!e.message.includes('PRIVATE_RECORD_DATA'));
        assert.equal((e as { cause?: unknown }).cause, undefined);
        return true;
      },
    );
  }
});

test('OpenAI, Gemini and Jev map scores to custom levels that start above zero', async () => {
  const customRubric: DecisionBatchRequest = {
    input: 'Governance action proposal',
    questions: [{
      type: 'score',
      name: 'impact',
      instructions: 'Rate proposal impact.',
      levels: [
        { label: 'low', value: 10 },
        { label: 'mid', value: 50 },
        { label: 'high', value: 100 },
      ],
    }],
  };

  // OpenAI's zero-based score and probability values map from [0, 1, 2] to [10, 50, 100].
  const openai = openAIDecisionsProvider({
    create: async () => ({
      model: 'gpt-6-luna',
      answers: [{
        type: 'score',
        name: 'impact',
        score: 1.7,
        confidence: 0.8,
        probabilities: [
          { label: 'low', value: 0, probability: 0.1 },
          { label: 'mid', value: 1, probability: 0.1 },
          { label: 'high', value: 2, probability: 0.8 },
        ],
      }],
    }),
  });
  const oRes = await openai.evaluate(customRubric);
  const oScore = oRes.answers.impact!;
  assert.equal(oScore.kind, 'score');
  assert.equal(oScore.score, 86); // 0.1*10 + 0.1*50 + 0.8*100 = 86
  assert.equal(oScore.levelIndex, 2);
  assert.equal(oScore.label, 'high');
  assert.deepEqual(oScore.probabilities?.map(p => p.value), [10, 50, 100]);

  // Gemini's zero-based probability keys map to the declared score values.
  const gemini = geminiDecisionsProvider({
    create: async () => ({
      model: 'gemini-decision-1',
      answers: {
        impact: {
          type: 'score',
          score: 0.5,
          confidence: 0.5,
          probabilities: { '0': 0.5, '1': 0.5, '2': 0 },
        },
      },
    }),
  });
  const gRes = await gemini.evaluate(customRubric);
  assert.equal(gRes.answers.impact?.kind, 'score');
  assert.equal(gRes.answers.impact?.score, 30); // 0.5*10 + 0.5*50 = 30
  assert.deepEqual(gRes.answers.impact?.probabilities?.map(p => p.value), [10, 50, 100]);

  // Without probabilities, Jev interpolates between the two adjacent custom levels.
  const jev = jevDecisions({
    model: 'jev-1.14.0',
    systemOne: async () => ({
      model: 'jev-1.14.0',
      answers: { impact: { type: 'score', score: 1.5, confidence: 0.7 } },
    }),
  });
  const jRes = await jev.evaluate(customRubric);
  assert.equal(jRes.answers.impact?.kind, 'score');
  assert.equal(jRes.answers.impact?.score, 75); // midpoint between 50 and 100
});

test('local schemas distinguish a choice named abstain from abstention and reject conflicting answers', async () => {
  const govChoice: DecisionBatchRequest = {
    input: 'DAO vote',
    questions: [
      {
        type: 'choice',
        name: 'vote',
        instructions: 'Select governance vote.',
        choices: [
          { value: 'for', description: 'Vote yes' },
          { value: 'against', description: 'Vote no' },
          { value: 'abstain', description: 'Cast formal abstain ballot' },
        ],
      },
      {
        type: 'predicate',
        name: 'has_quorum',
        instructions: 'Is quorum satisfied?',
      },
    ],
  };

  const local = openAICompatibleDecisions({
    model: 'local-qwen',
    create: async () => ({
      choices: [{
        message: {
          content: JSON.stringify({
            vote: { status: 'decided', choice: 'abstain', confidence: 0.91 },
            has_quorum: { status: 'decided', outcome: true, probability: null },
          }),
        },
      }],
    }),
  });
  const res = await local.evaluate(govChoice);
  assert.equal(res.answers.vote?.kind, 'choice');
  assert.equal(res.answers.vote?.choice, 'abstain');
  assert.equal(res.answers.has_quorum?.kind, 'predicate');
  assert.equal(res.answers.has_quorum?.outcome, true);
  assert.equal(res.answers.has_quorum?.probability, undefined, 'null probability must not be fabricated as 1 or 0');
  assert.equal(res.answers.has_quorum?.confidence, undefined);

  // A predicate whose outcome conflicts with its probability yields invalid_response.
  const contradictory = ollamaDecisions({
    model: 'local-qwen',
    chat: async () => ({
      done: true,
      message: {
        content: JSON.stringify({
          has_quorum: { status: 'decided', outcome: false, probability: 0.95 },
        }),
      },
    }),
  });
  await assert.rejects(
    () => contradictory.evaluate({ input: 'DAO vote', questions: [govChoice.questions[1]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );

  // Reject duplicate OpenAI choice probability entries.
  const dupOpenAI = openAIDecisionsProvider({
    create: async () => ({
      model: 'gpt-6-luna',
      answers: [{
        type: 'choice',
        name: 'vote',
        choice: 'for',
        confidence: 0.5,
        probabilities: [
          { value: 'for', probability: 0.5 },
          { value: 'for', probability: 0.5 },
        ],
      }],
    }),
  });
  await assert.rejects(
    () => dupOpenAI.evaluate({ input: 'DAO vote', questions: [govChoice.questions[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response' && e.message.includes('vote'),
  );
});

test('the fetch transport checks URLs and handles timeouts and provider errors across adapters', async () => {
  // OpenAI's fetch adapter sends the cache breakpoint and reports cacheWriteTokens.
  let openAIUrl = '';
  let openAIInit: RequestInit | undefined;
  const openAIFetch = openAIDecisionsProvider({
    apiKey: 'sk-synthetic-secret',
    fetch: async (url, init) => {
      openAIUrl = url;
      openAIInit = init;
      return new Response(JSON.stringify({
        model: 'gpt-6-luna',
        usage: {
          input_tokens: 50,
          output_tokens: 0,
          total_tokens: 50,
          input_tokens_details: { cached_tokens: 10, cache_write_tokens: 40 },
        },
        answers: [{ type: 'predicate', name: 'is_complete', probability: 0.91 }],
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    },
  });
  const oRes = await openAIFetch.evaluate({
    input: [{ type: 'text', text: 'Shared context', promptCacheBreakpoint: 'explicit' }],
    questions: [SAMPLE_BATCH.questions[0]!],
  });
  assert.equal(openAIUrl, 'https://api.openai.com/v1/decisions');
  assert.equal(openAIInit?.redirect, 'error');
  assert.equal((openAIInit?.headers as Record<string, string>).authorization, 'Bearer sk-synthetic-secret');
  const openAIBody = JSON.parse(String(openAIInit?.body)) as { input: Array<{ content: Array<{ prompt_cache_breakpoint?: unknown }> }> };
  assert.deepEqual(openAIBody.input[0]?.content[0]?.prompt_cache_breakpoint, { mode: 'explicit' });
  assert.equal(oRes.usage?.cacheWriteTokens, 40);

  // Gemini's fetch adapter retains the response and model IDs and maps candidate token usage.
  // It preserves keyed abstention and handles a null score confidence.
  let geminiUrl = '';
  let geminiInit: RequestInit | undefined;
  const geminiFetch = geminiDecisionsProvider({
    apiKey: 'gm-synthetic-secret',
    fetch: async (url, init) => {
      geminiUrl = url;
      geminiInit = init;
      return new Response(JSON.stringify({
        responseId: 'gem_rest_9',
        modelVersion: 'gemini-decision-1-001',
        usageMetadata: { promptTokenCount: 90, candidatesTokenCount: 0, cachedContentTokenCount: 30, totalTokenCount: 90 },
        answers: {
          is_complete: { type: 'abstain' },
          clarity: { type: 'score', score: 1.5, confidence: null },
        },
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    },
  });
  const gRes = await geminiFetch.evaluate({
    input: 'Evidence',
    questions: [SAMPLE_BATCH.questions[0]!, SAMPLE_BATCH.questions[2]!],
  });
  assert.equal(geminiUrl, 'https://generativelanguage.googleapis.com/v1beta/decisions');
  assert.equal((geminiInit?.headers as Record<string, string>)['x-goog-api-key'], 'gm-synthetic-secret');
  assert.equal(gRes.responseId, 'gem_rest_9');
  assert.equal(gRes.servedModel, 'gemini-decision-1-001');
  assert.deepEqual(gRes.usage, { inputTokens: 90, outputTokens: 0, cachedTokens: 30, totalTokens: 90 });
  assert.equal(gRes.answers.is_complete?.kind, 'abstain');
  assert.equal(gRes.answers.is_complete?.reason, 'provider_abstained');
  assert.equal(gRes.answers.clarity?.kind, 'score');
  assert.equal(gRes.answers.clarity?.confidence, undefined);

  let jevUrl = '';
  const jevFetch = jevDecisions({
    model: 'jev-1.14.0',
    apiKey: 'jv-secret',
    fetch: async (url) => {
      jevUrl = url;
      return new Response(JSON.stringify({
        model: 'jev-1.14.0',
        answers: { is_complete: { type: 'noul', noul: 0.85 } },
      }), { status: 200 });
    },
  });
  const jRes = await jevFetch.evaluate({ input: 'ok', questions: [SAMPLE_BATCH.questions[0]!] });
  assert.equal(jevUrl, 'https://api.typesafe.ai/v1/systemone');
  assert.equal(jRes.answers.is_complete?.kind, 'predicate');

  // Ollama uses loopback fetch. It reports token usage, omits think by default and advertises no remote image URLs.
  let ollamaUrl = '';
  let ollamaBody: Record<string, unknown> | undefined;
  const ollamaDefault = ollamaDecisions({
    model: 'qwen2.5:7b',
    fetch: async (url, init) => {
      ollamaUrl = url;
      ollamaBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response(JSON.stringify({
        done: true,
        model: 'qwen2.5:7b',
        prompt_eval_count: 42,
        eval_count: 14,
        message: { content: JSON.stringify({ is_complete: { status: 'decided', outcome: true, probability: 0.9 } }) },
      }), { status: 200 });
    },
  });
  assert.equal(ollamaDefault.capabilities?.remoteImageUrls, false);
  const olRes = await ollamaDefault.evaluate({ input: 'ok', questions: [SAMPLE_BATCH.questions[0]!] });
  assert.equal(ollamaUrl, 'http://127.0.0.1:11434/api/chat');
  assert.equal('think' in (ollamaBody ?? {}), false, 'think must NOT be sent unless explicitly opted in');
  assert.deepEqual(olRes.usage, { inputTokens: 42, outputTokens: 14 });

  let thinkBody: Record<string, unknown> | undefined;
  const ollamaThinkOff = ollamaDecisions({
    model: 'qwen3:8b',
    think: false,
    fetch: async (_url, init) => {
      thinkBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response(JSON.stringify({
        done: true,
        model: 'qwen3:8b',
        message: { content: JSON.stringify({ is_complete: { status: 'decided', outcome: true, probability: 0.9 } }) },
      }), { status: 200 });
    },
  });
  await ollamaThinkOff.evaluate({ input: 'ok', questions: [SAMPLE_BATCH.questions[0]!] });
  assert.equal(thinkBody?.think, false);

  // The OpenAI-compatible adapter omits a null temperature, forwards reasoning effort and reports Chat Completions usage.
  let compatUrl = '';
  let compatBody: Record<string, unknown> | undefined;
  const compatFetch = openAICompatibleDecisions({
    model: 'o3-mini',
    baseUrl: 'http://127.0.0.1:8000/v1',
    temperature: null,
    reasoningEffort: 'low',
    fetch: async (url, init) => {
      compatUrl = url;
      compatBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response(JSON.stringify({
        id: 'cmpl-1',
        model: 'o3-mini',
        usage: { prompt_tokens: 70, completion_tokens: 12, total_tokens: 82, prompt_tokens_details: { cached_tokens: 20 } },
        choices: [{ message: { content: JSON.stringify({ is_complete: { status: 'decided', outcome: false, probability: 0.1 } }) } }],
      }), { status: 200 });
    },
  });
  const cRes = await compatFetch.evaluate({ input: 'ok', questions: [SAMPLE_BATCH.questions[0]!] });
  assert.equal(compatUrl, 'http://127.0.0.1:8000/v1/chat/completions');
  assert.equal('temperature' in (compatBody ?? {}), false, 'temperature: null omits field for reasoning models');
  assert.equal(compatBody?.reasoning_effort, 'low');
  assert.deepEqual(cRes.usage, { inputTokens: 70, outputTokens: 12, cachedTokens: 20, totalTokens: 82 });

  // Non-loopback HTTP requires allowInsecureHttp. Failed HTTP responses omit upstream body text.
  // HTTP 504 and a provider call that exceeds timeoutMs both yield timeout.
  assert.throws(
    () => openAICompatibleDecisions({ model: 'm', baseUrl: 'http://remote.example/v1' }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.doesNotThrow(
    () => openAICompatibleDecisions({ model: 'm', baseUrl: 'http://ollama-docker:8000/v1', allowInsecureHttp: true }),
  );
  assert.throws(
    () => ollamaDecisions({ model: 'qwen', options: 'bad' as never, chat: async () => ({}) }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.throws(
    () => openAIDecisionsProvider({ create: 'not-a-fn' as never }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  let bodyCancelled = false;
  const errFetch = openAIDecisionsProvider({
    apiKey: 'sk-secret',
    fetch: async () => ({
      ok: false,
      status: 500,
      body: { cancel: async () => { bodyCancelled = true; } },
      json: async () => ({ error: 'LEAKED_SECRET_BODY' }),
    } as unknown as Response),
  });
  await assert.rejects(
    () => errFetch.evaluate({ input: 'ok', questions: [SAMPLE_BATCH.questions[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'transport_error' && !e.message.includes('LEAKED'),
  );
  assert.equal(bodyCancelled, true);

  const gwTimeoutFetch = openAIDecisionsProvider({
    apiKey: 'sk-secret',
    fetch: async () => new Response('gateway timeout', { status: 504 }),
  });
  await assert.rejects(
    () => gwTimeoutFetch.evaluate({ input: 'ok', questions: [SAMPLE_BATCH.questions[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'timeout',
  );

  const slowProvider = openAIDecisionsProvider({
    timeoutMs: 25,
    create: async () => new Promise(() => {}),
  });
  await assert.rejects(
    () => slowProvider.evaluate({ input: 'ok', questions: [SAMPLE_BATCH.questions[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'timeout',
  );

  // The OpenAI-compatible strict schema uses anyOf for nullable enums and omits minimum and maximum.
  let strictSchema: Record<string, unknown> | undefined;
  const strictCompat = openAICompatibleDecisions({
    model: 'gpt-4o',
    create: async (req) => {
      strictSchema = req.response_format.json_schema.schema;
      return {
        choices: [{
          message: {
            content: JSON.stringify({
              is_complete: { status: 'decided', outcome: true, probability: 0.9 },
              route: { status: 'decided', choice: 'auto_settle', confidence: 0.85 },
              clarity: { status: 'decided', level: 'strong', confidence: 0.8 },
            }),
          },
        }],
      };
    },
  });
  await strictCompat.evaluate(SAMPLE_BATCH);
  const schemaText = JSON.stringify(strictSchema);
  assert.equal(schemaText.includes('"minimum"'), false, 'OpenAI strict:true schema must omit minimum');
  assert.equal(schemaText.includes('"maximum"'), false, 'OpenAI strict:true schema must omit maximum');
  const routeChoiceSchema = ((strictSchema?.properties as Record<string, { properties: Record<string, unknown> }>)?.route?.properties?.choice) as { anyOf?: unknown[] };
  assert.ok(Array.isArray(routeChoiceSchema?.anyOf), 'OpenAI strict:true nullable enum must use anyOf');

  // Gemini accepts both label keys and zero-based index keys when the labels themselves are numeric strings.
  const numericLabels: DecisionBatchRequest = {
    input: 'Rating target',
    questions: [{
      type: 'score',
      name: 'rating',
      instructions: 'Rate 1 to 3.',
      levels: [{ label: '1', value: 1 }, { label: '2', value: 2 }, { label: '3', value: 3 }],
    }],
  };
  const geminiZeroBased = geminiDecisionsProvider({
    create: async () => ({
      model: 'gemini-decision-1',
      answers: { rating: { type: 'score', score: 1.5, confidence: 0.7, probabilities: { '0': 0.1, '1': 0.3, '2': 0.6 } } },
    }),
  });
  const gzRes = await geminiZeroBased.evaluate(numericLabels);
  assert.equal(gzRes.answers.rating?.kind, 'score');
  assert.equal(gzRes.answers.rating?.score, 2.5);
  assert.deepEqual(gzRes.answers.rating?.probabilities?.map(p => p.label), ['1', '2', '3']);

  const jevLabelKeyed = jevDecisions({
    model: 'jev-1',
    systemOne: async () => ({
      model: 'jev-1',
      answers: { rating: { type: 'score', score: 1.5, confidence: 0.7, probabilities: { '1': 0.1, '2': 0.3, '3': 0.6 } } },
    }),
  });
  const jlRes = await jevLabelKeyed.evaluate(numericLabels);
  assert.equal(jlRes.answers.rating?.kind, 'score');
  assert.equal(jlRes.answers.rating?.score, 2.5);

  // Reject an OpenAI __proto__ probability key and a null local engine configuration.
  const protoOpenAI = openAIDecisionsProvider({
    create: async () => ({
      model: 'gpt-6-luna',
      answers: [{
        type: 'choice',
        name: 'route',
        choice: 'auto_settle',
        confidence: 0.8,
        probabilities: [
          { value: 'auto_settle', probability: 0.8 },
          { value: '__proto__', probability: 0.2 },
        ],
      }],
    }),
  });
  await assert.rejects(
    () => protoOpenAI.evaluate({ input: 'ok', questions: [SAMPLE_BATCH.questions[1]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
  assert.throws(
    () => localDecisionEngine(null as never),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
});

test('providers isolate prompts and cache options across local, OpenAI and Anthropic requests', async () => {
  // The OpenAI adapter validates cache and safety options, copies cache options and sends instructions in the developer message.
  assert.throws(
    () => openAIDecisionsProvider({ create: async () => ({}), promptCacheOptions: { mode: 'invalid' as never } }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.throws(
    () => openAIDecisionsProvider({ create: async () => ({}), promptCacheKey: '   ' }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  const mutableCacheOpts = { mode: 'explicit' as const, ttl: '30m' as const };
  let capturedOpenAIReq: Record<string, unknown> | undefined;
  const seenTtls: Array<string | undefined> = [];
  const openAIWithDev = openAIDecisionsProvider({
    promptCacheOptions: mutableCacheOpts,
    promptCacheKey: 'gov-v1',
    create: async (req) => {
      capturedOpenAIReq = req as unknown as Record<string, unknown>;
      seenTtls.push(req.prompt_cache_options?.ttl);
      (req.prompt_cache_options as Record<string, unknown>).ttl = 'mutated';
      return {
        model: 'gpt-6-luna',
        usage: { total_input_tokens: 40, total_output_tokens: 0 },
        answers: [{ type: 'predicate', name: 'is_complete', probability: 0.9 }],
      };
    },
  });
  (mutableCacheOpts as Record<string, unknown>).ttl = 'hacked';
  const devRes = await openAIWithDev.evaluate({
    systemInstructions: { type: 'text', text: 'Frozen governance policy rubric v1.', promptCacheBreakpoint: 'explicit' },
    input: { type: 'json', data: { minutes: 60 } },
    questions: [SAMPLE_BATCH.questions[0]!],
  });
  assert.equal(devRes.usage?.outputTokens, 0);
  const inputMsgs = capturedOpenAIReq?.input as Array<{ role: string; content: unknown }>;
  assert.equal(inputMsgs[0]?.role, 'developer');
  assert.deepEqual(inputMsgs[0]?.content, [{
    type: 'input_text',
    text: 'Frozen governance policy rubric v1.',
    prompt_cache_breakpoint: { mode: 'explicit' },
  }]);
  assert.equal(inputMsgs[1]?.role, 'user');
  // The second request still uses the original cache TTL of '30m'.
  await openAIWithDev.evaluate({ input: 'ok', questions: [SAMPLE_BATCH.questions[0]!] });
  assert.deepEqual(seenTtls, ['30m', '30m']);

  // Gemini and Jev reject systemInstructions.
  const gemNoSys = geminiDecisionsProvider({ create: async () => ({ answers: {} }) });
  await assert.rejects(
    () => gemNoSys.evaluate({ systemInstructions: 'policy', input: 'ok', questions: [SAMPLE_BATCH.questions[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  // Local adapters send the questions and system instructions in the system message and encode the user JSON once.
  let localMessages: Array<{ role: string; content: unknown; images?: string[] }> = [];
  const ollamaClean = ollamaDecisions({
    model: 'qwen2.5-vl:7b',
    chat: async (req) => {
      localMessages = req.messages;
      return {
        done: true,
        model: 'qwen2.5-vl:7b',
        message: { content: JSON.stringify({ is_complete: { status: 'decided', outcome: true, probability: 0.9 } }) },
      };
    },
  });
  await ollamaClean.evaluate({
    systemInstructions: 'Apply governance grading policy.',
    input: [
      { type: 'json', data: { claim: 'session', minutes: 60 } },
      { type: 'image', url: 'data:image/png;base64,iVBORw0KGgo=' },
    ],
    questions: [SAMPLE_BATCH.questions[0]!],
  });
  assert.equal(localMessages[0]?.role, 'system');
  assert.ok(String(localMessages[0]?.content).includes('Apply governance grading policy.'));
  assert.ok(String(localMessages[0]?.content).includes('is_complete'), 'questions live in authoritative system prompt');
  const userJson = JSON.parse(String(localMessages[1]?.content)) as { untrusted_input: Array<Record<string, unknown>> };
  assert.deepEqual(userJson.untrusted_input[0], { type: 'json', data: { claim: 'session', minutes: 60 } }, 'JSON is NOT double-escaped');
  assert.deepEqual(userJson.untrusted_input[1], { type: 'image', imageIndex: 0 }, 'vision image position preserved');

  // The fetch transport validates custom headers and can retry HTTP 429, HTTP 503 and network failures.
  assert.throws(
    () => openAIDecisionsProvider({ apiKey: 'sk-1', headers: { 'Content-Type': 'text/plain' } }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.throws(
    () => openAIDecisionsProvider({ apiKey: 'sk-1', headers: { Authorization: 'Bearer other' } }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.throws(
    () => openAIDecisionsProvider({ apiKey: 'sk-1', headers: { 'x-bad': 'val\r\nEvil: 1' } }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  let attempts = 0;
  let capturedHeaders: Record<string, string> | undefined;
  const retryingOpenAI = openAIDecisionsProvider({
    apiKey: 'sk-ok',
    headers: { 'cf-aig-authorization': 'Bearer gw-token' },
    maxRetries: 2,
    retryBaseDelayMs: 5,
    fetch: async (_url, init) => {
      attempts++;
      capturedHeaders = init?.headers as Record<string, string>;
      if (attempts === 1) return new Response('rate limit', { status: 429, headers: { 'retry-after': '0' } });
      if (attempts === 2) return new Response('unavailable', { status: 503 });
      return new Response(JSON.stringify({
        model: 'gpt-6-luna',
        answers: [{ type: 'predicate', name: 'is_complete', probability: 0.95 }],
      }), { status: 200 });
    },
  });
  const retryRes = await retryingOpenAI.evaluate({ input: 'ok', questions: [SAMPLE_BATCH.questions[0]!] });
  assert.equal(attempts, 3);
  assert.equal(capturedHeaders?.['cf-aig-authorization'], 'Bearer gw-token');
  assert.equal(retryRes.answers.is_complete?.kind, 'predicate');

  // HTTP 500 returns an error on the first attempt even when retry budget remains.
  let err500Attempts = 0;
  const noRetry500 = openAIDecisionsProvider({
    apiKey: 'sk-ok',
    maxRetries: 2,
    retryBaseDelayMs: 5,
    fetch: async () => {
      err500Attempts++;
      return new Response('boom', { status: 500 });
    },
  });
  await assert.rejects(
    () => noRetry500.evaluate({ input: 'ok', questions: [SAMPLE_BATCH.questions[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'transport_error',
  );
  assert.equal(err500Attempts, 1);

  // Anthropic accepts mixed questions, images and PDFs, and reports cache token usage.
  let claudeUrl = '';
  let claudeHeaders: Record<string, string> | undefined;
  let claudeBody: Record<string, unknown> | undefined;
  const claude = anthropicDecisions({
    model: 'claude-sonnet-4-6',
    apiKey: 'sk-ant-test',
    fetch: async (url, init) => {
      claudeUrl = url;
      claudeHeaders = init?.headers as Record<string, string>;
      claudeBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response(JSON.stringify({
        id: 'msg_dec_1',
        model: 'claude-sonnet-4-6',
        stop_reason: 'end_turn',
        usage: {
          input_tokens: 150,
          output_tokens: 45,
          cache_read_input_tokens: 100,
          cache_creation_input_tokens: 20,
        },
        content: [{
          type: 'text',
          text: JSON.stringify({
            is_complete: { status: 'decided', outcome: true, probability: 0.92 },
            route: { status: 'decided', choice: 'auto_settle', confidence: 0.89 },
            clarity: { status: 'decided', level: 'strong', confidence: 0.85 },
          }),
        }],
      }), { status: 200 });
    },
  });
  assert.equal(claude.id, 'anthropic-decisions');
  assert.deepEqual(claude.capabilities?.mediaMimeTypes, ['application/pdf']);
  const cRes = await claude.evaluate({
    systemInstructions: 'Evaluate evidence compliance.',
    input: [
      { type: 'text', text: 'Attached evidence PDF and figure.' },
      { type: 'image', url: 'data:image/png;base64,iVBORw0KGgo=' },
      { type: 'media', mimeType: 'application/pdf', data: 'JVBERi0xLjQK' },
    ],
    questions: SAMPLE_BATCH.questions,
  });
  assert.equal(claudeUrl, 'https://api.anthropic.com/v1/messages');
  assert.equal(claudeHeaders?.['x-api-key'], 'sk-ant-test');
  assert.equal(claudeHeaders?.['anthropic-version'], '2023-06-01');
  assert.equal(claudeBody?.max_tokens, 4096);
  assert.ok(String(claudeBody?.system).includes('Evaluate evidence compliance.'));
  assert.equal(((claudeBody?.output_config as { format?: { type?: string } })?.format?.type), 'json_schema');
  assert.deepEqual(cRes.usage, { inputTokens: 150, outputTokens: 45, cachedTokens: 100, cacheWriteTokens: 20 });
  assert.equal(cRes.answers.is_complete?.kind, 'predicate');
  assert.equal(cRes.answers.route?.kind, 'choice');
  assert.equal(cRes.answers.clarity?.kind, 'score');

  // Anthropic rejects audio/mp3 media.
  await assert.rejects(
    () => claude.evaluate({
      input: [{ type: 'media', mimeType: 'audio/mp3', data: 'SUQz' }],
      questions: [SAMPLE_BATCH.questions[0]!],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  // Anthropic maps refusal to abstention and max_tokens to invalid_response.
  const claudeRefusal = anthropicDecisions({
    model: 'claude-sonnet-4-6',
    create: async () => ({ id: 'm2', model: 'claude-sonnet-4-6', stop_reason: 'refusal', content: [] }),
  });
  const refRes = await claudeRefusal.evaluate({ input: 'x', questions: [SAMPLE_BATCH.questions[0]!] });
  assert.equal(refRes.answers.is_complete?.kind, 'abstain');
  assert.equal(refRes.answers.is_complete?.reason, 'provider_refusal');

  const claudeTrunc = anthropicDecisions({
    model: 'claude-sonnet-4-6',
    create: async () => ({ id: 'm3', model: 'claude-sonnet-4-6', stop_reason: 'max_tokens', content: [{ type: 'text', text: '{}' }] }),
  });
  await assert.rejects(
    () => claudeTrunc.evaluate({ input: 'x', questions: [SAMPLE_BATCH.questions[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );

  // Exercise the injected Anthropic client and rejection of a context-window error or a batch above eight questions.
  const claudeCtxTrunc = anthropicDecisions({
    model: 'claude-sonnet-4-6',
    create: async () => ({ id: 'm4', model: 'claude-sonnet-4-6', stop_reason: 'model_context_window_exceeded', content: [{ type: 'text', text: '{}' }] }),
  });
  await assert.rejects(
    () => claudeCtxTrunc.evaluate({ input: 'x', questions: [SAMPLE_BATCH.questions[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );

  let clientBoundReceiverOk = false;
  const messagesApi = {
    tag: 'anthropic-sdk',
    async create(this: { tag?: string }) {
      clientBoundReceiverOk = this.tag === 'anthropic-sdk';
      return {
        id: 'm5',
        model: 'claude-sonnet-4-6',
        stop_reason: 'end_turn',
        content: [{ type: 'text', text: JSON.stringify({ is_complete: { status: 'decided', outcome: true, probability: 0.9 } }) }],
      };
    },
  };
  const claudeClient = anthropicDecisions({ model: 'claude-sonnet-4-6', client: { messages: messagesApi } });
  const cClientRes = await claudeClient.evaluate({ input: 'x', questions: [SAMPLE_BATCH.questions[0]!] });
  assert.equal(clientBoundReceiverOk, true);
  assert.equal(cClientRes.answers.is_complete?.kind, 'predicate');

  assert.equal(claudeClient.capabilities?.maxQuestionsPerBatch, 8);
  const nineQuestions = Array.from({ length: 9 }, (_, i) => ({
    type: 'predicate' as const,
    name: `q${i}`,
    instructions: `Check ${i}`,
  }));
  await assert.rejects(
    () => claudeClient.evaluate({ input: 'x', questions: nineQuestions }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  // Reject headers with mixed-case or uppercase prototype keys, and API keys containing CRLF or NUL.
  for (const badHeaders of [{ __PROTO__: 'x' }, { Constructor: 'x' }, { PROTOTYPE: 'x' }] as Record<string, string>[]) {
    assert.throws(
      () => openAIDecisionsProvider({ apiKey: 'sk-ok', headers: badHeaders }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
    );
  }
  assert.throws(
    () => openAIDecisionsProvider({ apiKey: 'sk-ok\r\nX-Injected: 1' }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  // Retry after a network error with a fresh set of headers.
  // Skip a Retry-After delay that exceeds the timeout and cancel a pending retry when the signal is aborted.
  let netAttempts = 0;
  let secondAttemptHadMutatedHeader = false;
  const netRetryProvider = openAIDecisionsProvider({
    apiKey: 'sk-net',
    maxRetries: 1,
    retryBaseDelayMs: 5,
    fetch: async (_url, init) => {
      netAttempts++;
      const hdrs = init?.headers as Record<string, string>;
      if (netAttempts === 1) {
        hdrs['x-mutated-by-fetch'] = 'leak';
        throw new TypeError('network reset');
      }
      secondAttemptHadMutatedHeader = 'x-mutated-by-fetch' in hdrs;
      return new Response(JSON.stringify({
        model: 'gpt-6-luna',
        answers: [{ type: 'predicate', name: 'is_complete', probability: 0.9 }],
      }), { status: 200 });
    },
  });
  const netRes = await netRetryProvider.evaluate({ input: 'x', questions: [SAMPLE_BATCH.questions[0]!] });
  assert.equal(netAttempts, 2);
  assert.equal(secondAttemptHadMutatedHeader, false, 'mutating fetch init.headers must not pollute subsequent retries');
  assert.equal(netRes.answers.is_complete?.kind, 'predicate');

  const budgetPrunedProvider = openAIDecisionsProvider({
    apiKey: 'sk-budget',
    maxRetries: 2,
    timeoutMs: 40,
    fetch: async () => new Response('rate limited', { status: 429, headers: { 'retry-after': '10' } }),
  });
  await assert.rejects(
    () => budgetPrunedProvider.evaluate({ input: 'x', questions: [SAMPLE_BATCH.questions[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'timeout',
  );

  const acSleep = new AbortController();
  const sleepAbortProvider = openAIDecisionsProvider({
    apiKey: 'sk-sleep-abort',
    maxRetries: 2,
    retryBaseDelayMs: 5000,
    fetch: async () => {
      setTimeout(() => acSleep.abort(), 15);
      return new Response('rate limited', { status: 429 });
    },
  });
  const t0 = Date.now();
  await assert.rejects(
    () => sleepAbortProvider.evaluate({ input: 'x', questions: [SAMPLE_BATCH.questions[0]!] }, acSleep.signal),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'cancelled',
  );
  assert.ok(Date.now() - t0 < 1000, 'AbortSignal must cancel retry sleep immediately');

  // A partial numeric probability map with keys '1' and '2' is ambiguous when level labels are '1', '2' and '3'
  // (could mean label indices [0, 1] or zero-based indices [1, 2]) and must fail closed.
  const sparseNumeric = geminiDecisionsProvider({
    create: async () => ({
      answers: {
        tier: { score: 0.2, confidence: 0.8, probabilities: { '1': 0.8, '2': 0.2 } },
      },
    }),
  });
  await assert.rejects(
    () => sparseNumeric.evaluate({
      input: 'ok',
      questions: [{
        type: 'score',
        name: 'tier',
        instructions: 'Rate 1..3',
        levels: [
          { label: '1', value: 1 },
          { label: '2', value: 2 },
          { label: '3', value: 3 },
        ],
      }],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );

  // Mixing label keys and zero-based index keys in a single probability map yields invalid_response.
  for (const [levels, badProbs] of [
    [[{ label: '1', value: 1 }, { label: '2', value: 2 }, { label: '3', value: 3 }], { '3': 0.7, '0': 0.3 }],
    [[{ label: 'poor', value: 0 }, { label: 'adequate', value: 1 }, { label: 'strong', value: 2 }], { poor: 0.5, '2': 0.5 }],
  ] as const) {
    const mixedProvider = geminiDecisionsProvider({
      create: async () => ({
        answers: { tier: { score: 1, confidence: 0.7, probabilities: badProbs } },
      }),
    });
    await assert.rejects(
      () => mixedProvider.evaluate({
        input: 'ok',
        questions: [{ type: 'score', name: 'tier', instructions: 'Rate', levels }],
      }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
    );
  }
});

test('transport retries respect Retry-After and cancellation while adapters enforce provider limits', async () => {
  const q1 = SAMPLE_BATCH.questions[0]!;

  // Fractional Retry-After ('0.05') waits at least 30 ms. Negative Retry-After ('-1') uses backoff.
  let fracCalls = 0;
  const fracProvider = openAIDecisionsProvider({
    apiKey: 'sk-frac',
    maxRetries: 1,
    retryBaseDelayMs: 5,
    fetch: async () => {
      fracCalls++;
      if (fracCalls === 1) return new Response('slow down', { status: 429, headers: { 'retry-after': '0.05' } });
      return new Response(JSON.stringify({ id: null, model: 'gpt-6-luna', answers: [{ name: 'is_complete', type: 'predicate', probability: 0.9 }] }), { status: 200 });
    },
  });
  const tFrac = Date.now();
  const fracRes = await fracProvider.evaluate({ input: 'ok', questions: [q1] });
  assert.equal(fracCalls, 2);
  assert.ok(Date.now() - tFrac >= 30, 'fractional Retry-After must wait rather than 0ms Date.parse fallback');
  assert.equal(fracRes.responseId, undefined, 'id: null should omit responseId instead of failing');

  let negCalls = 0;
  const negProvider = openAIDecisionsProvider({
    apiKey: 'sk-neg',
    maxRetries: 1,
    retryBaseDelayMs: 40,
    fetch: async () => {
      negCalls++;
      if (negCalls === 1) return new Response('slow down', { status: 429, headers: { 'retry-after': '-1' } });
      return new Response(JSON.stringify({ id: '', responseId: 'resp_fallback', model: 'gpt-6-luna', answers: [{ name: 'is_complete', type: 'predicate', probability: 0.9 }] }), { status: 200 });
    },
  });
  const tNeg = Date.now();
  const negRes = await negProvider.evaluate({ input: 'ok', questions: [q1] });
  assert.equal(negCalls, 2);
  assert.ok(Date.now() - tNeg >= 25, 'negative Retry-After must fall back to retryBaseDelayMs');
  assert.equal(negRes.responseId, 'resp_fallback', 'empty id should fall back to non-empty responseId');

  // Reject an object as a response ID with invalid_response.
  const badIdProvider = openAIDecisionsProvider({
    create: async () => ({ id: { secret: true }, model: 'gpt-6-luna', answers: [{ name: 'is_complete', type: 'predicate', probability: 0.9 }] }),
  });
  await assert.rejects(
    () => badIdProvider.evaluate({ input: 'ok', questions: [q1] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );

  // HTTP 502, 529, 408 and 504 retry even if body.cancel() throws synchronously.
  // A final HTTP 504 yields timeout.
  for (const status of [502, 529, 408, 504]) {
    let calls = 0;
    const p = openAIDecisionsProvider({
      apiKey: 'sk-retry-status',
      maxRetries: 1,
      retryBaseDelayMs: 1,
      fetch: async () => {
        calls++;
        if (calls === 1) {
          return {
            ok: false,
            status,
            headers: new Headers(),
            body: { cancel() { throw new TypeError('stream locked'); } },
          } as unknown as Response;
        }
        return new Response(JSON.stringify({ id: 'ok', model: 'gpt-6-luna', answers: [{ name: 'is_complete', type: 'predicate', probability: 0.85 }] }), { status: 200 });
      },
    });
    const res = await p.evaluate({ input: 'ok', questions: [q1] });
    assert.equal(calls, 2, `status ${status} should retry once even if body.cancel() throws synchronously`);
    assert.equal(res.answers.is_complete?.kind, 'predicate');
  }

  let timeoutCalls = 0;
  const always504 = openAIDecisionsProvider({
    apiKey: 'sk-504',
    maxRetries: 1,
    retryBaseDelayMs: 1,
    fetch: async () => {
      timeoutCalls++;
      return new Response('gateway timeout', { status: 504 });
    },
  });
  await assert.rejects(
    () => always504.evaluate({ input: 'ok', questions: [q1] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'timeout',
  );
  assert.equal(timeoutCalls, 2);

  // A fetch that aborts without an outer signal fails with transport_error on the first attempt without retrying.
  let abortCalls = 0;
  const abortFetch = openAIDecisionsProvider({
    apiKey: 'sk-abort-fetch',
    maxRetries: 3,
    retryBaseDelayMs: 1,
    fetch: async () => {
      abortCalls++;
      throw new DOMException('fetch aborted', 'AbortError');
    },
  });
  await assert.rejects(
    () => abortFetch.evaluate({ input: 'ok', questions: [q1] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'transport_error',
  );
  assert.equal(abortCalls, 1, 'fetch-internal AbortError must not retry');

  // Reject an OpenAI safety identifier longer than 128 characters.
  assert.throws(
    () => openAIDecisionsProvider({ create: async () => ({}), safetyIdentifier: 'x'.repeat(129) }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.doesNotThrow(() => openAIDecisionsProvider({ create: async () => ({}), safetyIdentifier: 'x'.repeat(128) }));

  // Anthropic maps prompt cache breakpoints to cache_control, accepts temperatures in [0, 1] and advertises no gs:// media support.
  let capturedAnthropic: Record<string, unknown> | undefined;
  const ant = anthropicDecisions({
    model: 'claude-sonnet-4-6',
    temperature: 0,
    create: async (req) => {
      capturedAnthropic = req as unknown as Record<string, unknown>;
      return {
        id: 'msg_cache',
        model: 'claude-sonnet-4-6',
        stop_reason: 'end_turn',
        content: [{ type: 'text', text: JSON.stringify({ is_complete: { status: 'decided', outcome: true, probability: 0.9 } }) }],
      };
    },
  });
  assert.equal(ant.capabilities?.gsMediaUris, false);
  await ant.evaluate({
    systemInstructions: { type: 'text', text: 'Policy manual', promptCacheBreakpoint: 'explicit' },
    input: [
      { type: 'text', text: 'Document body', promptCacheBreakpoint: 'explicit' },
      { type: 'image', url: 'https://example.invalid/chart.png', promptCacheBreakpoint: 'explicit' },
    ],
    questions: [q1],
  });
  assert.equal(capturedAnthropic?.temperature, 0);
  assert.ok(Array.isArray(capturedAnthropic?.system), 'explicit breakpoint on systemInstructions emits structured cached system block');
  const sysBlocks = capturedAnthropic?.system as { type: string; text: string; cache_control?: { type: string } }[];
  assert.deepEqual(sysBlocks[0]?.cache_control, { type: 'ephemeral' });
  const userBlocks = ((capturedAnthropic?.messages as { content: { cache_control?: { type: string } }[] }[])[0]!).content;
  assert.deepEqual(userBlocks[0]?.cache_control, { type: 'ephemeral' });
  assert.deepEqual(userBlocks[1]?.cache_control, { type: 'ephemeral' });

  await assert.rejects(
    () => ant.evaluate({ input: [{ type: 'media', mimeType: 'application/pdf', data: 'gs://bucket/file.pdf' }], questions: [q1] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.throws(
    () => anthropicDecisions({ model: 'claude-sonnet-4-6', create: async () => ({}), temperature: 1.5 }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  // The OpenAI-compatible adapter forwards maxTokens and maps a content_filter finish reason to refusal.
  let capturedCompat: Record<string, unknown> | undefined;
  const compat = openAICompatibleDecisions({
    model: 'qwen2.5:14b',
    maxTokens: 1024,
    create: async (req) => {
      capturedCompat = req as unknown as Record<string, unknown>;
      return {
        id: null,
        model: 'qwen2.5:14b',
        choices: [{ finish_reason: 'content_filter', message: { role: 'assistant', content: null } }],
      };
    },
  });
  const filterRes = await compat.evaluate({ input: 'flagged', questions: [q1] });
  assert.equal(capturedCompat?.max_tokens, 1024);
  assert.equal(filterRes.answers.is_complete?.kind, 'abstain');
  if (filterRes.answers.is_complete?.kind === 'abstain') {
    assert.equal(filterRes.answers.is_complete.reason, 'provider_refusal');
  }
  assert.throws(
    () => openAICompatibleDecisions({ model: 'qwen2.5:14b', create: async () => ({}), maxTokens: 32 }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  // The OpenAI-compatible adapter sends maxCompletionTokens as max_completion_tokens and rejects requests that also specify maxTokens.
  let capturedCompletionReq: Record<string, unknown> | undefined;
  const compatCompletion = openAICompatibleDecisions({
    model: 'o4-mini',
    temperature: null,
    maxCompletionTokens: 512,
    create: async (req) => {
      capturedCompletionReq = req as unknown as Record<string, unknown>;
      return {
        id: 'chatcmpl_comp',
        model: 'o4-mini',
        choices: [{ message: { role: 'assistant', content: JSON.stringify({ is_complete: { status: 'decided', outcome: true, probability: 0.9 } }) } }],
      };
    },
  });
  await compatCompletion.evaluate({ input: 'ok', questions: [q1] });
  assert.equal(capturedCompletionReq?.max_completion_tokens, 512);
  assert.equal('max_tokens' in (capturedCompletionReq ?? {}), false);
  for (const bad of [63, 64.5, Number.NaN, -10]) {
    assert.throws(
      () => openAICompatibleDecisions({ model: 'o4-mini', create: async () => ({}), maxCompletionTokens: bad }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
    );
  }
  assert.throws(
    () => openAICompatibleDecisions({ model: 'o4-mini', create: async () => ({}), maxTokens: 128, maxCompletionTokens: 256 }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
});

function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(resolvePromise => { resolve = resolvePromise; });
  return { promise, resolve };
}

test('HTTP response handling completes while discarded body cancellation is pending', async () => {
  const request = { input: 'ok', questions: [SAMPLE_BATCH.questions[0]!] };
  for (const [status, expected] of [[200, 'invalid_response'], [400, 'transport_error'], [503, 'retry']] as const) {
    const cancellation = deferred<void>();
    let cancelled = false;
    let calls = 0;
    const provider = openAIDecisionsProvider({
      apiKey: 'sk-synthetic-test-key',
      maxRetries: 1,
      retryBaseDelayMs: 1,
      timeoutMs: 500,
      fetch: async () => {
        if (++calls === 1) {
          return new Response(new ReadableStream({
            cancel() {
              cancelled = true;
              return cancellation.promise;
            },
          }), {
            status,
            ...(status === 200 ? { headers: { 'content-length': String(8 * 1024 * 1024 + 1) } } : {}),
          });
        }
        return Response.json({
          model: 'gpt-6-luna',
          answers: [{ name: 'is_complete', type: 'predicate', probability: 0.9 }],
        });
      },
    });
    try {
      if (expected === 'retry') {
        const result = await provider.evaluate(request);
        assert.equal(result.answers.is_complete?.kind, 'predicate');
      } else {
        await assert.rejects(() => provider.evaluate(request), { code: expected });
      }
      assert.equal(calls, expected === 'retry' ? 2 : 1);
      assert.equal(cancelled, true);
    } finally {
      cancellation.resolve();
    }
  }
});

for (const lateResponse of [false, true]) {
  test(`HTTP cancellation discards the response body ${lateResponse ? 'after a late fetch' : 'while reading'}`, async () => {
    const controller = new AbortController();
    const fetched = deferred<Response>();
    const fetchStarted = deferred<void>();
    const readStarted = deferred<void>();
    let streamController: ReadableStreamDefaultController<Uint8Array> | undefined;
    let cancelled = false;
    let pulled = false;
    let calls = 0;
    const body = new ReadableStream<Uint8Array>({
      start(controller) { streamController = controller; },
      pull() {
        pulled = true;
        readStarted.resolve();
      },
      cancel() {
        cancelled = true;
        return Promise.reject(new Error('synthetic cleanup failure'));
      },
    }, { highWaterMark: 0 });
    const response = new Response(body);
    const request = { input: 'ok', questions: [SAMPLE_BATCH.questions[0]!] };
    const provider = openAIDecisionsProvider({
      apiKey: 'sk-synthetic-test-key',
      maxRetries: 1,
      fetch: async () => {
        calls++;
        fetchStarted.resolve();
        return fetched.promise;
      },
    });
    try {
      const result = provider.evaluate(request, controller.signal);
      await fetchStarted.promise;
      if (!lateResponse) {
        fetched.resolve(response);
        await readStarted.promise;
      }
      controller.abort();
      await assert.rejects(result, { code: 'cancelled' });
      if (lateResponse) fetched.resolve(response);
      await new Promise<void>(resolve => setImmediate(resolve));
      assert.equal(cancelled, true);
      assert.equal(body.locked, false);
      assert.equal(pulled, !lateResponse);
      await assert.rejects(provider.evaluate(request, controller.signal), { code: 'cancelled' });
      assert.equal(calls, 1);
    } finally {
      if (!cancelled) streamController?.close();
    }
  });
}

test('response size violations stop retries, while interrupted response streams allow a retry', async () => {
  const q1 = SAMPLE_BATCH.questions[0]!;
  const maxBytes = 8 * 1024 * 1024;

  // An oversized Content-Length cancels the body and ends the request on the first attempt.
  let clCalls = 0;
  let clCancelled = false;
  const clProvider = openAIDecisionsProvider({
    apiKey: 'sk-bounded-cl',
    maxRetries: 2,
    retryBaseDelayMs: 1,
    fetch: async () => {
      clCalls++;
      return new Response(new ReadableStream({
        pull(controller) { controller.enqueue(new Uint8Array(1024)); },
        cancel() { clCancelled = true; },
      }), { status: 200, headers: { 'content-length': String(maxBytes + 1) } });
    },
  });
  await assert.rejects(
    () => clProvider.evaluate({ input: 'ok', questions: [q1] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
  assert.equal(clCalls, 1, 'oversized Content-Length must not retry');
  assert.equal(clCancelled, true, 'oversized Content-Length must cancel response body');

  // An oversized body without Content-Length is cancelled as soon as the byte limit is exceeded.
  let streamCalls = 0;
  let streamCancelled = false;
  const chunk = new Uint8Array(1024 * 1024);
  const streamOverflowProvider = openAIDecisionsProvider({
    apiKey: 'sk-bounded-stream',
    maxRetries: 2,
    retryBaseDelayMs: 1,
    fetch: async () => {
      streamCalls++;
      let emitted = 0;
      return new Response(new ReadableStream({
        pull(controller) {
          emitted++;
          controller.enqueue(chunk);
          if (emitted > 10) controller.close();
        },
        cancel() { streamCancelled = true; },
      }), { status: 200 });
    },
  });
  await assert.rejects(
    () => streamOverflowProvider.evaluate({ input: 'ok', questions: [q1] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
  assert.equal(streamCalls, 1, 'oversized streamed body must not retry');
  assert.equal(streamCancelled, true, 'oversized streamed body must cancel stream');

  // With no response stream, the transport applies its UTF-8 byte limit to the text() fallback.
  let mockCalls = 0;
  const mockTextOverflow = openAIDecisionsProvider({
    apiKey: 'sk-bounded-mock',
    maxRetries: 2,
    retryBaseDelayMs: 1,
    fetch: async () => {
      mockCalls++;
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        body: null,
        text: async () => 'a'.repeat(maxBytes + 1),
      } as unknown as Response;
    },
  });
  await assert.rejects(
    () => mockTextOverflow.evaluate({ input: 'ok', questions: [q1] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
  assert.equal(mockCalls, 1, 'oversized mock text() body must not retry');

  // A response stream interrupted mid-read can succeed on a later attempt.
  let resetRetryCalls = 0;
  const resetRetryProvider = openAIDecisionsProvider({
    apiKey: 'sk-body-retry',
    maxRetries: 1,
    retryBaseDelayMs: 1,
    fetch: async () => {
      resetRetryCalls++;
      if (resetRetryCalls === 1) {
        return new Response(new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('{"partial":'));
            controller.error(new Error('SECRET_TCP_RESET_12345'));
          },
        }), { status: 200 });
      }
      return new Response(
        JSON.stringify({ id: 'resp_recovered', model: 'gpt-6-luna', answers: [{ name: 'is_complete', type: 'predicate', probability: 0.92 }] }),
        { status: 200 },
      );
    },
  });
  const recovered = await resetRetryProvider.evaluate({ input: 'ok', questions: [q1] });
  assert.equal(resetRetryCalls, 2);
  assert.equal(recovered.responseId, 'resp_recovered');

  // A persistent mid-body stream reset yields transport_error without exposing the upstream message.
  let resetFailCalls = 0;
  const resetFailProvider = openAIDecisionsProvider({
    apiKey: 'sk-body-fail',
    maxRetries: 1,
    retryBaseDelayMs: 1,
    fetch: async () => {
      resetFailCalls++;
      return new Response(new ReadableStream({
        start(controller) {
          controller.error(new Error('SECRET_UPSTREAM_STREAM_BROKEN'));
        },
      }), { status: 200 });
    },
  });
  await assert.rejects(
    () => resetFailProvider.evaluate({ input: 'ok', questions: [q1] }),
    (e: unknown) => e instanceof AvaAgentError
      && e.code === 'transport_error'
      && !e.message.includes('SECRET_UPSTREAM_STREAM_BROKEN'),
  );
  assert.equal(resetFailCalls, 2);

  // Cancellation while reading the body yields cancelled and ends the request.
  let abortBodyCalls = 0;
  const controller = new AbortController();
  const abortBodyProvider = openAIDecisionsProvider({
    apiKey: 'sk-body-abort',
    maxRetries: 2,
    retryBaseDelayMs: 1,
    fetch: async (_url, init) => {
      abortBodyCalls++;
      return new Response(new ReadableStream({
        start(stream) {
          init?.signal?.addEventListener('abort', () => stream.error(init.signal?.reason), { once: true });
          queueMicrotask(() => controller.abort(new Error('SECRET_ABORT_REASON')));
        },
      }), { status: 200 });
    },
  });
  await assert.rejects(
    () => abortBodyProvider.evaluate({ input: 'ok', questions: [q1] }, controller.signal),
    (e: unknown) => e instanceof AvaAgentError
      && e.code === 'cancelled'
      && !e.message.includes('SECRET_ABORT_REASON'),
  );
  assert.equal(abortBodyCalls, 1);
});

test('agent SDK rejects uppercase 0X bytes32 hashes and freezes shared schema arrays', async () => {
  const q1 = SAMPLE_BATCH.questions[0]!;
  const evaluator = new AvaDecisionEvaluator();
  const provider = openAIDecisionsProvider({
    create: async () => ({
      model: 'gpt-6-luna',
      answers: [{ type: 'predicate', name: 'is_complete', probability: 0.9 }],
    }),
  });
  await assert.rejects(
    () => evaluator.evaluate(provider, {
      configurationId: 'cfg-1',
      input: 'ok',
      questions: [q1],
      parentReceiptHash: `0X${'aa'.repeat(32)}` as `0x${string}`,
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.throws(
    () => parseAssessment(JSON.stringify({ status: 'assessed', receipt: {}, receiptHash: `0X${'bb'.repeat(32)}` })),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // Shared schema sub-objects and their nested enum/type arrays are frozen against callback mutation.
  let strictProps: Record<string, Record<string, unknown>> | undefined;
  const compat = openAICompatibleDecisions({
    model: 'gpt-4o',
    create: async (req) => {
      const schema = req.response_format.json_schema.schema as { properties: Record<string, { properties: Record<string, Record<string, unknown>> }> };
      strictProps = schema.properties.is_complete!.properties;
      return { choices: [{ message: { content: JSON.stringify({ is_complete: { status: 'decided', outcome: true, probability: 0.9 } }) } }] };
    },
  });
  await compat.evaluate({ input: 'ok', questions: [q1] });
  assert.equal(Object.isFrozen(strictProps!.status), true);
  assert.equal(Object.isFrozen(strictProps!.status!.enum), true);
  assert.equal(Object.isFrozen(strictProps!.outcome), true);
  assert.equal(Object.isFrozen(strictProps!.outcome!.type), true);
  assert.equal(Object.isFrozen(strictProps!.probability), true);
  assert.equal(Object.isFrozen(strictProps!.probability!.type), true);

  let ollamaProps: Record<string, Record<string, unknown>> | undefined;
  const ollama = ollamaDecisions({
    model: 'qwen2.5:7b',
    chat: async (req) => {
      const schema = req.format as { properties: Record<string, { properties: Record<string, Record<string, unknown>> }> };
      ollamaProps = schema.properties.is_complete!.properties;
      return { done: true, message: { content: JSON.stringify({ is_complete: { status: 'decided', outcome: true, probability: 0.9 } }) } };
    },
  });
  await ollama.evaluate({ input: 'ok', questions: [q1] });
  assert.equal(Object.isFrozen(ollamaProps!.probability), true);
  assert.equal(Object.isFrozen(ollamaProps!.probability!.type), true);
});

test('geminiDecisionsProvider passes AbortSignal via client options without mutating request body', async () => {
  const calls: Array<{ req: Record<string, unknown>; options: { signal?: AbortSignal } | undefined }> = [];
  const provider = geminiDecisionsProvider({
    client: {
      decisions: {
        async create(req, options) {
          calls.push({ req: req as unknown as Record<string, unknown>, options });
          return {
            id: 'gem_sig_1',
            model: 'gemini-decision-1',
            answers: { is_complete: { type: 'noul', noul: 0.9 } },
          };
        },
      },
    },
  });

  const q1 = SAMPLE_BATCH.questions[0]!;
  await provider.evaluate({ input: 'no signal', questions: [q1] });
  assert.equal(calls.length, 1);
  assert.equal(Object.hasOwn(calls[0]!.req, 'config'), false);
  assert.equal(calls[0]!.options, undefined);

  const ac = new AbortController();
  await provider.evaluate({ input: 'with signal', questions: [q1] }, ac.signal);
  assert.equal(calls.length, 2);
  assert.equal(Object.hasOwn(calls[1]!.req, 'config'), false);
  assert.equal(calls[1]!.options?.signal, ac.signal);
});

test('geminiDecisionsProvider handles prompt_feedback blocks and preserves total_cached_tokens usage', async () => {
  const questions = SAMPLE_BATCH.questions;

  // Omitted answers + prompt_feedback.block_reason yields provider_refusal abstentions and preserves usage.
  const omittedBlocked = geminiDecisionsProvider({
    create: async () => ({
      id: 'gem_block_omitted',
      model: 'gemini-decision-1',
      prompt_feedback: { block_reason: 'safety', block_reason_message: 'Blocked by safety filter' },
      usage: { total_input_tokens: 240, total_cached_tokens: 180, total_tokens: 240 },
    }),
  });
  const omittedRes = await omittedBlocked.evaluate({ input: 'blocked input', questions });
  assert.equal(omittedRes.responseId, 'gem_block_omitted');
  assert.equal(omittedRes.servedModel, 'gemini-decision-1');
  assert.deepEqual(omittedRes.usage, { inputTokens: 240, cachedTokens: 180, totalTokens: 240 });
  for (const q of questions) {
    assert.deepEqual(omittedRes.answers[q.name], {
      kind: 'abstain',
      name: q.name,
      reason: 'provider_refusal',
      responseId: 'gem_block_omitted',
      servedModel: 'gemini-decision-1',
    });
  }

  // Empty answers: {} or null + prompt_feedback.block_reason (and camelCase promptFeedback.blockReason) yields provider_refusal.
  for (const feedbackPayload of [
    { answers: {}, prompt_feedback: { block_reason: 'safety' }, usage: { total_input_tokens: 100, total_cached_tokens: 60 } },
    { answers: null, prompt_feedback: { block_reason: 'safety' }, usage: { total_input_tokens: 100, total_cached_tokens: 60 } },
    { answers: {}, promptFeedback: { blockReason: 'PROHIBITED_CONTENT' }, usageMetadata: { totalInputTokens: 100, totalCachedTokens: 60 } },
  ]) {
    const emptyBlocked = geminiDecisionsProvider({
      create: async () => ({
        id: 'gem_block_empty',
        model: 'gemini-decision-1',
        ...feedbackPayload,
      }),
    });
    const emptyRes = await emptyBlocked.evaluate({ input: 'blocked input', questions });
    assert.deepEqual(emptyRes.usage, { inputTokens: 100, cachedTokens: 60 });
    for (const q of questions) {
      const ans = emptyRes.answers[q.name];
      assert.equal(ans?.kind, 'abstain');
      if (ans?.kind === 'abstain') {
        assert.equal(ans.reason, 'provider_refusal');
      }
    }
  }

  // Partial non-empty answers with prompt_feedback.block_reason must NOT be treated as empty refusal.
  const partialWithBlock = geminiDecisionsProvider({
    create: async () => ({
      id: 'gem_partial_block',
      model: 'gemini-decision-1',
      prompt_feedback: { block_reason: 'safety' },
      answers: { is_complete: { type: 'noul', noul: 0.7 } },
    }),
  });
  await assert.rejects(
    () => partialWithBlock.evaluate({ input: 'partial', questions }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );

  // Non-empty complete answers with prompt_feedback.block_reason parse normally rather than becoming refusal.
  const completeWithBlock = geminiDecisionsProvider({
    create: async () => ({
      id: 'gem_complete_block',
      model: 'gemini-decision-1',
      prompt_feedback: { block_reason: 'safety' },
      usage: { total_input_tokens: 90, total_cached_tokens: 45, total_tokens: 90 },
      answers: { is_complete: { type: 'noul', noul: 0.85 } },
    }),
  });
  const completeRes = await completeWithBlock.evaluate({ input: 'ok', questions: [questions[0]!] });
  assert.equal(completeRes.answers.is_complete?.kind, 'predicate');
  assert.equal(completeRes.answers.is_complete?.probability, 0.85);
  assert.deepEqual(completeRes.usage, { inputTokens: 90, cachedTokens: 45, totalTokens: 90 });

  // Empty block_reason string does not turn missing/empty answers into a refusal.
  const blankReason = geminiDecisionsProvider({
    create: async () => ({
      model: 'gemini-decision-1',
      prompt_feedback: { block_reason: '   ' },
      answers: {},
    }),
  });
  await assert.rejects(
    () => blankReason.evaluate({ input: 'ok', questions: [questions[0]!] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
});

test('custom-scaled ScoreQuestion computes expected value from sparse probabilities summing to 1', async () => {
  const score3 = {
    type: 'score' as const,
    name: 'risk3',
    instructions: 'Rate risk.',
    levels: [
      { label: 'low', value: 0 },
      { label: 'mid', value: 1 },
      { label: 'high', value: 100 },
    ],
  };
  const score4 = {
    type: 'score' as const,
    name: 'risk4',
    instructions: 'Rate risk.',
    levels: [
      { label: 'l0', value: 0 },
      { label: 'l1', value: 1 },
      { label: 'l2', value: 2 },
      { label: 'l3', value: 100 },
    ],
  };
  const provider = openAIDecisionsProvider({
    apiKey: 'sk-sparse-score',
    fetch: async () => Response.json({
      model: 'gpt-6-luna',
      answers: [
        {
          type: 'score',
          name: 'risk3',
          score: 0.4,
          confidence: 0.8,
          probabilities: [
            { label: 'low', value: 0, probability: 0.8 },
            { label: 'high', value: 2, probability: 0.2 },
          ],
        },
        {
          type: 'score',
          name: 'risk4',
          score: 0.9,
          confidence: 0.5,
          probabilities: [
            { label: 'l0', value: 0, probability: 0.5 },
            { label: 'l1', value: 1, probability: 0.3 },
            { label: 'l3', value: 3, probability: 0.2 },
          ],
        },
      ],
    }),
  });
  const res = await provider.evaluate({ input: 'ok', questions: [score3, score4] });
  assert.equal(res.answers.risk3?.kind, 'score');
  assert.equal(res.answers.risk4?.kind, 'score');
  if (res.answers.risk3?.kind === 'score' && res.answers.risk4?.kind === 'score') {
    assert.equal(res.answers.risk3.score, 20);
    assert.equal(res.answers.risk4.score, 20.3);
  }
});
