import assert from 'node:assert/strict';
import test from 'node:test';
import { createPublicClient, custom, keccak256, toHex, type Address, type Hex } from 'viem';
import { DecisionKind, type AvaExtensions } from '@ava-protocol/sdk';
import {
  AvaAgentError,
  AvaDecisionAgent,
  adviceReceiptHash,
  asChoiceProvider,
  assertSupportedModalities,
  canonicalJsonValue,
  computeTopMargin,
  parseAdvice,
  serializeAdvice,
  validateDecisionBatchRequest,
  verifyAdviceInputCommitment,
  type ChoiceProvider,
  type DecisionAdvice,
  type DecisionBatchRequest,
  type DecisionProvider,
} from '../src/index.ts';

const OPT_A = keccak256(toHex('opt.approve'));
const OPT_B = keccak256(toHex('opt.reject'));
const APP_ID = keccak256(toHex('app.decisions.test'));
const WORKFLOW = keccak256(toHex('workflow.decisions.test'));
const ROLE = keccak256(toHex('role.reviewer'));
const AUTH = keccak256(toHex('auth.reviewer'));
const ACTOR = { account: '0x00000000000000000000000000000000000000a1' as Address, roleKey: ROLE, authorityId: AUTH };
const REGISTRY = '0x00000000000000000000000000000000000000d1' as Address;
const BLOCK_HASH = keccak256(toHex('block.1'));

test('batch validation rejects duplicate question names, invalid cardinality and unsupported media', () => {
  assert.throws(
    () => validateDecisionBatchRequest({ input: 'hello', questions: [] }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.throws(
    () => validateDecisionBatchRequest({
      input: 'hello',
      questions: [
        { type: 'predicate', name: 'dup', instructions: 'Is valid?' },
        { type: 'predicate', name: 'dup', instructions: 'Is also valid?' },
      ],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.throws(
    () => validateDecisionBatchRequest({
      input: 'hello',
      questions: [{ type: 'choice', name: 'one', instructions: 'Pick', choices: [{ value: 'only', description: 'Only one' }] }],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.throws(
    () => validateDecisionBatchRequest({
      input: 'hello',
      questions: [{
        type: 'score',
        name: 'bad_score',
        instructions: 'Rate',
        levels: [{ label: 'low' }],
      }],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.throws(
    () => validateDecisionBatchRequest({
      input: [{ type: 'media', mimeType: '', data: 'abc' }],
      questions: [{ type: 'predicate', name: 'ok', instructions: 'Check' }],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.throws(
    () => validateDecisionBatchRequest({
      input: [{ type: 'image', url: 'javascript:alert(1)' }],
      questions: [{ type: 'predicate', name: 'ok', instructions: 'Check' }],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  // Reject an empty base64 payload, an HTTPS URL without a host and a URL that contains credentials.
  for (const badUrl of ['data:image/png;base64,', 'https://', 'https://user:pass@example.invalid/a.png']) {
    assert.throws(
      () => validateDecisionBatchRequest({
        input: [{ type: 'image', url: badUrl }],
        questions: [{ type: 'predicate', name: 'ok', instructions: 'Check' }],
      }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
    );
  }
  // The image part accepts OpenAI detail 'original' and an explicit MIME type.
  assert.doesNotThrow(() => validateDecisionBatchRequest({
    input: [{ type: 'image', url: 'https://example.invalid/doc', mimeType: 'image/png', detail: 'original' }],
    questions: [{ type: 'predicate', name: 'ok', instructions: 'Check' }],
  }));
  // Prototype-polluting keys are rejected for question names, choice values, and score labels.
  for (const badKey of ['__proto__', 'constructor', 'prototype']) {
    assert.throws(
      () => validateDecisionBatchRequest({
        input: 'hello',
        questions: [{ type: 'predicate', name: badKey, instructions: 'Check' }],
      }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
    );
    assert.throws(
      () => validateDecisionBatchRequest({
        input: 'hello',
        questions: [{
          type: 'choice',
          name: 'ok',
          instructions: 'Pick',
          choices: [{ value: badKey, description: 'Bad' }, { value: 'good', description: 'Good' }],
        }],
      }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
    );
    assert.throws(
      () => validateDecisionBatchRequest({
        input: 'hello',
        questions: [{
          type: 'score',
          name: 'ok',
          instructions: 'Rate',
          levels: [{ label: badKey, value: 0 }, { label: 'high', value: 1 }],
        }],
      }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
    );
  }
  // Score level numeric values must be strictly increasing.
  assert.throws(
    () => validateDecisionBatchRequest({
      input: 'hello',
      questions: [{
        type: 'score',
        name: 'non_mono',
        instructions: 'Rate',
        levels: [{ label: 'low', value: 5 }, { label: 'high', value: 5 }],
      }],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  // Reject non-JSON values, non-plain objects and cycles in JSON input with invalid_configuration.
  const circular: Record<string, unknown> = { ok: true };
  circular.self = circular;
  for (const badJson of [
    { when: new Date() },
    { amount: 10n },
    { ratio: Number.NaN },
    circular,
    new Date() as unknown as Record<string, unknown>,
  ]) {
    assert.throws(
      () => validateDecisionBatchRequest({
        input: { type: 'json', data: badJson },
        questions: [{ type: 'predicate', name: 'ok', instructions: 'Check' }],
      }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
    );
  }

  // Text and image parts accept explicit prompt cache breakpoints. JSON parts reject them.
  assert.doesNotThrow(() => validateDecisionBatchRequest({
    input: [
      { type: 'text', text: 'Shared rubric prefix', promptCacheBreakpoint: 'explicit' },
      { type: 'image', url: 'https://example.invalid/ref.png', promptCacheBreakpoint: 'explicit' },
      { type: 'json', data: { id: 1 } },
    ],
    questions: [{ type: 'predicate', name: 'ok', instructions: 'Check' }],
  }));
  assert.throws(
    () => validateDecisionBatchRequest({
      input: [{ type: 'json', data: { id: 1 }, promptCacheBreakpoint: 'explicit' } as never],
      questions: [{ type: 'predicate', name: 'ok', instructions: 'Check' }],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.throws(
    () => validateDecisionBatchRequest({
      input: [{ type: 'text', text: 'x', promptCacheBreakpoint: 'bad' as never }],
      questions: [{ type: 'predicate', name: 'ok', instructions: 'Check' }],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );

  // Validation copies questions so later changes to the caller's objects leave the batch intact.
  const mutableQuestions: DecisionBatchRequest['questions'] = [
    { type: 'predicate', name: 'snap', instructions: 'Original' },
  ];
  const validated = validateDecisionBatchRequest({ input: 'hi', questions: mutableQuestions });
  (mutableQuestions as unknown[]).push({ type: 'predicate', name: 'injected', instructions: 'Late' });
  assert.equal(validated.questions.length, 1);

  // canonicalJsonValue retains an own '__proto__' property and preserves the prototype.
  const parsedWithProto = JSON.parse('{"__proto__":{"polluted":true},"a":1}') as Record<string, unknown>;
  const canon = canonicalJsonValue(parsedWithProto) as Record<string, unknown>;
  assert.equal(Object.getPrototypeOf(canon), Object.prototype);
  assert.equal(Object.hasOwn(canon, '__proto__'), true);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
});

test('providers reject media types they do not support', () => {
  assert.doesNotThrow(() => assertSupportedModalities('TextOnly', 'plain text', { image: false, media: false }));
  assert.doesNotThrow(() => assertSupportedModalities('JsonOk', { type: 'json', data: { a: 1 } }, { image: false, media: false }));
  assert.throws(
    () => assertSupportedModalities('TextOnly', [{ type: 'image', url: 'https://example.invalid/a.png' }], { image: false, media: false }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.throws(
    () => assertSupportedModalities('ImageOnly', [{ type: 'media', mimeType: 'application/pdf', data: 'JVBERi0=' }], { image: true, media: false }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.doesNotThrow(
    () => assertSupportedModalities('Gemini', [{ type: 'media', mimeType: 'application/pdf', data: 'JVBERi0=' }], { image: true, media: true }),
  );
});

test('computeTopMargin computes exact top1 - top2 probability gap and rejects malformed maps', () => {
  assert.equal(computeTopMargin({ a: 0.82, b: 0.18 }), 0.64);
  assert.equal(computeTopMargin({ a: 0.71, b: 0.29 }), 0.42);
  assert.equal(computeTopMargin({ a: 0.51, b: 0.49, c: 0.0 }), 0.02);
  assert.equal(computeTopMargin({ only: 1 }), undefined);
});

test('asChoiceProvider bridges DecisionProvider into ChoiceProvider preserving probabilities and abstentions', async () => {
  let received: DecisionBatchRequest | undefined;
  const decisionProvider: DecisionProvider = {
    id: 'mock-decision',
    model: 'mock-v1',
    async evaluate(req) {
      received = req;
      const q = req.questions[0]!;
      return {
        provider: 'mock-decision',
        model: 'mock-v1',
        servedModel: 'mock-v1-2026',
        responseId: 'resp_1',
        answers: {
          [q.name]: {
            kind: 'choice',
            name: q.name,
            choice: OPT_A,
            confidence: 0.85,
            probabilities: { [OPT_A]: 0.85, [OPT_B]: 0.15 },
            responseId: 'resp_1',
            servedModel: 'mock-v1-2026',
          },
        },
      };
    },
  };

  const bridged = asChoiceProvider(decisionProvider);
  assert.equal(bridged.id, 'mock-decision');
  assert.equal(bridged.model, 'mock-v1');

  const few = await bridged.choose({ input: 'hi', instructions: 'pick', choices: [{ value: OPT_A, description: 'Approve' }] });
  assert.deepEqual(few, { kind: 'abstain', reason: 'insufficient_options' });
  assert.equal(received, undefined);

  const ans = await bridged.choose({
    input: 'Evidence packet',
    instructions: 'Select decision',
    choices: [
      { value: OPT_A, description: 'Approve' },
      { value: OPT_B, description: 'Reject' },
    ],
  });
  assert.equal(ans.kind, 'choice');
  assert.equal(ans.choice, OPT_A);
  assert.equal(ans.confidence, 0.85);
  assert.deepEqual(ans.probabilities, { [OPT_A]: 0.85, [OPT_B]: 0.15 });
  assert.equal(ans.servedModel, 'mock-v1-2026');
  const req = received as DecisionBatchRequest | undefined;
  assert.equal(req?.questions.length, 1);
  assert.equal(req?.questions[0]?.type, 'choice');
});

test('AvaDecisionAgent accepts a DecisionProvider directly and enforces minimumMargin abstention', async () => {
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByNumber') {
          return { hash: BLOCK_HASH, number: '0xa', timestamp: '0x640', transactions: [] };
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }),
  });
  const extensions = {
    sdk: { deployment: { chainId: 31337 } },
    decisions: () => ({
      address: REGISTRY,
      read: {
        getRequest: async () => ({
          input: { appId: APP_ID, workflowKey: WORKFLOW, packageId: 1n },
          supportRevision: 1n,
          lastDecisionId: 0n,
        }),
      },
    }),
    admissibleDecisions: async () => [
      { key: OPT_A, kind: DecisionKind.Substantive, actionKey: OPT_A, parametersHash: OPT_A, notBefore: 0n, conditionsHash: OPT_A },
      { key: OPT_B, kind: DecisionKind.Substantive, actionKey: OPT_B, parametersHash: OPT_B, notBefore: 0n, conditionsHash: OPT_B },
    ],
    chooseDecision: () => ({ to: REGISTRY, data: '0x1234' as Hex }),
  } as unknown as AvaExtensions;

  const coinFlipProvider: DecisionProvider = {
    id: 'calibrated-engine',
    model: 'engine-1',
    async evaluate(req) {
      const q = req.questions[0]!;
      return {
        provider: 'calibrated-engine',
        model: 'engine-1',
        answers: {
          [q.name]: {
            kind: 'choice',
            name: q.name,
            choice: OPT_A,
            confidence: 0.54,
            probabilities: { [OPT_A]: 0.54, [OPT_B]: 0.46 },
          },
        },
      };
    },
  };

  const agent = new AvaDecisionAgent(extensions, ACTOR);
  const abstained = await agent.advise(client, 1n, coinFlipProvider, {
    configurationId: 'cfg-margin',
    instructions: 'Choose one',
    input: 'Ambiguous evidence',
    descriptions: { [OPT_A]: 'Approve', [OPT_B]: 'Reject' },
    minimumConfidence: 0.5,
    minimumMargin: 0.2,
  });
  assert.equal(abstained.status, 'abstained');
  assert.equal(abstained.receipt.abstentionReason, 'low_margin');
  assert.deepEqual(abstained.receipt.probabilities, { [OPT_A]: 0.54, [OPT_B]: 0.46 });

  const recommended = await agent.advise(client, 1n, coinFlipProvider, {
    configurationId: 'cfg-margin',
    instructions: 'Choose one',
    input: 'Ambiguous evidence',
    descriptions: { [OPT_A]: 'Approve', [OPT_B]: 'Reject' },
    minimumConfidence: 0.5,
    minimumMargin: 0.05,
  });
  assert.equal(recommended.status, 'recommended');
  assert.equal(recommended.receipt.choice, OPT_A);
});

test('AvaDecisionAgent handles JSON and images, respects timeouts and reports invalid input', async () => {
  let rpcCalls = 0;
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method }) => {
        rpcCalls++;
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByNumber') {
          return { hash: BLOCK_HASH, number: '0xa', timestamp: '0x640', transactions: [] };
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }),
  });
  const extensions = {
    sdk: { deployment: { chainId: 31337 } },
    decisions: () => ({
      address: REGISTRY,
      read: {
        getRequest: async () => ({
          input: { appId: APP_ID, workflowKey: WORKFLOW, packageId: 1n },
          supportRevision: 1n,
          lastDecisionId: 0n,
        }),
      },
    }),
    admissibleDecisions: async () => [
      { key: OPT_A, kind: DecisionKind.Substantive, actionKey: OPT_A, parametersHash: OPT_A, notBefore: 0n, conditionsHash: OPT_A },
      { key: OPT_B, kind: DecisionKind.Substantive, actionKey: OPT_B, parametersHash: OPT_B, notBefore: 0n, conditionsHash: OPT_B },
    ],
    chooseDecision: () => ({ to: REGISTRY, data: '0x1234' as Hex }),
  } as unknown as AvaExtensions;

  const events: Array<{ outcome: string; errorCode?: string }> = [];
  const agent = new AvaDecisionAgent(extensions, ACTOR, { onEvent: e => events.push(e) });

  // Invalid input or a provider without choose emits invalid_configuration telemetry before any RPC.
  await assert.rejects(
    () => agent.advise(client, 1n, null as never, null as never),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  await assert.rejects(
    () => agent.advise(client, 1n, { id: 'broken', model: 'm1' } as never, {
      configurationId: 'cfg', instructions: 'pick', input: 'hi', descriptions: { [OPT_A]: 'A', [OPT_B]: 'B' },
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.equal(rpcCalls, 0, 'invalid provider/input must fail before any RPC call');
  assert.equal(events.length, 2);
  assert.equal(events[0]?.errorCode, 'invalid_configuration');

  // A legacy ChoiceProvider rejects non-string input before any RPC, including when called without type checking.
  await assert.rejects(
    () => agent.advise(client, 1n, { id: 'legacy', model: 'm1', choose: async () => ({ kind: 'choice', choice: OPT_A }) }, {
      configurationId: 'cfg',
      instructions: 'pick',
      input: { type: 'json', data: { id: 1 } },
      descriptions: { [OPT_A]: 'A', [OPT_B]: 'B' },
    } as never),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.equal(rpcCalls, 0);

  // Advice for structured JSON input retains a verifiable input commitment.
  let seenInput: unknown;
  const jsonProvider: DecisionProvider = {
    id: 'openai-decisions',
    model: 'gpt-6-luna',
    capabilities: { json: true, image: true, media: false, calibratedProbabilities: true },
    async evaluate(req) {
      seenInput = req.input;
      const q = req.questions[0]!;
      return {
        provider: 'openai-decisions',
        model: 'gpt-6-luna',
        answers: {
          [q.name]: { kind: 'choice', name: q.name, choice: OPT_A, confidence: 0.92, probabilities: { [OPT_A]: 0.92, [OPT_B]: 0.08 } },
        },
      };
    },
  };
  const jsonInput = { type: 'json' as const, data: { claim: 'approved', amount: 100 } };
  const advice = await agent.advise(client, 1n, jsonProvider, {
    configurationId: 'cfg-json',
    instructions: 'Choose one',
    input: jsonInput,
    descriptions: { [OPT_A]: 'Approve', [OPT_B]: 'Reject' },
    adviceVersion: 'ava.agent-advice.v2',
  });
  assert.equal(advice.status, 'recommended');
  assert.deepEqual(seenInput, [jsonInput]);
  assert.equal(
    verifyAdviceInputCommitment(advice, {
      input: { type: 'json', data: { amount: 100, claim: 'approved' } },
      instructions: 'Choose one',
      choices: [{ value: OPT_A, description: 'Approve' }, { value: OPT_B, description: 'Reject' }],
    }),
    true,
  );

  // A provider that never resolves yields timeout when the budget expires.
  const hangingProvider: DecisionProvider = {
    id: 'slow',
    model: 'slow-1',
    async evaluate() { return new Promise(() => {}); },
  };
  await assert.rejects(
    () => agent.advise(client, 1n, hangingProvider, {
      configurationId: 'cfg-timeout',
      instructions: 'Choose one',
      input: 'evidence',
      descriptions: { [OPT_A]: 'Approve', [OPT_B]: 'Reject' },
      timeoutMs: 25,
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'timeout',
  );

  // Class-based providers are accepted. Provider error messages are omitted from the SDK error.
  class ClassProvider implements DecisionProvider {
    readonly id = 'class-prov';
    readonly model = 'class-1';
    async evaluate(req: DecisionBatchRequest) {
      const q = req.questions[0]!;
      return {
        provider: this.id,
        model: this.model,
        answers: {
          [q.name]: { kind: 'choice' as const, name: q.name, choice: OPT_A, confidence: 0.9 },
        },
      };
    }
  }
  const classAdvice = await agent.advise(client, 1n, new ClassProvider(), {
    configurationId: 'cfg-class',
    instructions: 'Choose one',
    input: 'evidence',
    descriptions: { [OPT_A]: 'Approve', [OPT_B]: 'Reject' },
  });
  assert.equal(classAdvice.status, 'recommended');

  const leakyTimeoutProvider: DecisionProvider = {
    id: 'leaky',
    model: 'm1',
    async evaluate() {
      throw new AvaAgentError('timeout', 'Authorization: Bearer SECRET_LEAK_TOKEN');
    },
  };
  await assert.rejects(
    () => agent.advise(client, 1n, leakyTimeoutProvider, {
      configurationId: 'cfg-leak',
      instructions: 'Choose one',
      input: 'evidence',
      descriptions: { [OPT_A]: 'Approve', [OPT_B]: 'Reject' },
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'timeout' && !e.message.includes('SECRET_LEAK_TOKEN'),
  );
});

test('parseAdvice rejects a bad reason hash, an altered snapshot and extra fields while accepting v1 receipts', async () => {
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByNumber') {
          return { hash: BLOCK_HASH, number: '0xa', timestamp: '0x640', transactions: [] };
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }),
  });
  const extensions = {
    sdk: { deployment: { chainId: 31337 } },
    decisions: () => ({
      address: REGISTRY,
      read: {
        getRequest: async () => ({
          input: { appId: APP_ID, workflowKey: WORKFLOW, packageId: 1n },
          supportRevision: 1n,
          lastDecisionId: 0n,
        }),
      },
    }),
    admissibleDecisions: async () => [
      { key: OPT_A, kind: DecisionKind.Substantive, actionKey: OPT_A, parametersHash: OPT_A, notBefore: 0n, conditionsHash: OPT_A },
      { key: OPT_B, kind: DecisionKind.Substantive, actionKey: OPT_B, parametersHash: OPT_B, notBefore: 0n, conditionsHash: OPT_B },
    ],
    chooseDecision: () => ({ to: REGISTRY, data: '0x1234' as Hex }),
  } as unknown as AvaExtensions;

  const agent = new AvaDecisionAgent(extensions, ACTOR);
  const advice = await agent.advise(client, 1n, {
    id: 'p1',
    model: 'm1',
    choose: async () => ({ kind: 'choice', choice: OPT_A, confidence: 0.9 }),
  }, {
    configurationId: 'cfg-v1',
    instructions: 'Pick one',
    input: 'ok',
    descriptions: { [OPT_A]: 'A', [OPT_B]: 'B' },
    adviceVersion: 'ava.agent-advice.v1',
  });
  assert.equal(advice.status, 'recommended');
  assert.deepEqual(parseAdvice(serializeAdvice(advice)), advice);

  // A matching reasonHash lets a legacy v1 receipt parse without snapshotHash.
  const legacyV1 = structuredClone(advice);
  delete legacyV1.receipt.snapshotHash;
  legacyV1.reasonHash = adviceReceiptHash(legacyV1.receipt);
  assert.deepEqual(parseAdvice(serializeAdvice(legacyV1)), legacyV1);

  // A mismatched reasonHash yields invalid_advice.
  const badHash = serializeAdvice({ ...advice, reasonHash: keccak256(toHex('fake')) } as DecisionAdvice);
  assert.throws(() => parseAdvice(badHash), (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice');

  // Changing snapshot fields invalidates the committed snapshot and context hashes.
  const badSnapObj = JSON.parse(serializeAdvice(advice)) as { snapshot: { blockNumber: string } };
  badSnapObj.snapshot.blockNumber = '999';
  assert.throws(
    () => parseAdvice(JSON.stringify(badSnapObj)),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // An unknown receipt field yields invalid_advice.
  const extraFieldObj = JSON.parse(serializeAdvice(advice)) as { receipt: Record<string, unknown> };
  extraFieldObj.receipt.injected = 'bad';
  assert.throws(
    () => parseAdvice(JSON.stringify(extraFieldObj)),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // Required bigint fields are checked on the snapshot and its options.
  // The check applies to unavailable advice and to legacy v1 receipts without snapshotHash.
  for (const field of ['requestId', 'packageId', 'blockNumber', 'supportRevision', 'lastDecisionId'] as const) {
    const missingUnavail = JSON.parse(serializeAdvice({ status: 'unavailable', snapshot: advice.snapshot })) as {
      snapshot: Record<string, unknown>;
    };
    delete missingUnavail.snapshot[field];
    assert.throws(
      () => parseAdvice(JSON.stringify(missingUnavail)),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
    );
  }
  const missingNotBefore = JSON.parse(serializeAdvice(legacyV1)) as {
    snapshot: { options: Record<string, unknown>[] };
  };
  delete missingNotBefore.snapshot.options[0]!.notBefore;
  assert.throws(
    () => parseAdvice(JSON.stringify(missingNotBefore)),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // Reject empty input arrays and unsupported media forms.
  // Media parts reject prompt cache breakpoints, HTTP, file and data URLs, URLs with credentials and invalid base64.
  assert.throws(
    () => assertSupportedModalities('Any', [], { image: true, media: true }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  // An adapter rejects a choice that the provider added to its request after validation.
  const rogueChoiceProvider = asChoiceProvider({
    id: 'rogue',
    model: 'm1',
    async evaluate(req) {
      const q = req.questions[0] as unknown as { choices: Array<{ value: string; description: string }> };
      q.choices.push({ value: OPT_B, description: 'Injected rogue option' });
      return {
        provider: 'rogue',
        model: 'm1',
        answers: {
          ava_option: { kind: 'choice', name: 'ava_option', choice: OPT_B, confidence: 0.99 },
        },
      };
    },
  });
  await assert.rejects(
    () => rogueChoiceProvider.choose({
      input: 'ok',
      instructions: 'pick',
      choices: [
        { value: OPT_A, description: 'A' },
        { value: keccak256(toHex('opt.c')), description: 'C' },
      ],
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_response',
  );
  for (const badMedia of [
    { type: 'media', mimeType: 'application/pdf', data: 'JVBERi0=', promptCacheBreakpoint: 'explicit' },
    { type: 'media', mimeType: 'application/pdf', data: 'http://169.254.169.254/doc.pdf' },
    { type: 'media', mimeType: 'application/pdf', data: 'file:///etc/passwd' },
    { type: 'media', mimeType: 'application/pdf', data: 'https://user:secret@example.invalid/doc.pdf' },
    { type: 'media', mimeType: 'application/pdf', data: 'https://' },
    { type: 'media', mimeType: 'application/pdf', data: 'data:application/pdf;base64,JVBERi0=' },
    { type: 'media', mimeType: 'application/pdf', data: 'not-valid-base64!!!' },
  ]) {
    assert.throws(
      () => validateDecisionBatchRequest({ input: [badMedia as never], questions: [{ type: 'predicate', name: 'ok', instructions: 'Ok?' }] }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
    );
  }
});

test('AvaDecisionAgent validates system instructions before RPC and preserves usage in parsed advice', async () => {
  let rpcCalls = 0;
  const blockHash = keccak256(toHex('block-s2'));
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method }) => {
        rpcCalls++;
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByNumber') return { hash: blockHash, number: '0x2', timestamp: '0x20', transactions: [] };
        throw new Error(`unexpected ${method}`);
      },
    }, { retryCount: 0 }),
  });
  const extensions = {
    sdk: { deployment: { chainId: 31337 } },
    decisions: () => ({
      address: REGISTRY,
      read: {
        getRequest: async () => ({
          id: 1n,
          input: {
            appId: keccak256(toHex('app')),
            workflowKey: keccak256(toHex('wf')),
            packageId: 1n,
            requestHash: keccak256(toHex('req')),
            executor: ACTOR.account,
            responseClass: keccak256(toHex('rc')),
            burdenHash: keccak256(toHex('bh')),
            validUntil: 999999n,
          },
          creator: ACTOR.account,
          creatorRoleKey: ACTOR.roleKey,
          creatorAuthorityId: ACTOR.authorityId,
          createdAt: 1n,
          supportRevision: 1n,
          lastDecisionId: 0n,
        }),
      },
    }),
    admissibleDecisions: async () => [
      { key: OPT_A, kind: DecisionKind.Substantive, actionKey: OPT_A, parametersHash: OPT_A, notBefore: 0n, conditionsHash: OPT_A },
      { key: OPT_B, kind: DecisionKind.Substantive, actionKey: OPT_B, parametersHash: OPT_B, notBefore: 0n, conditionsHash: OPT_B },
    ],
    chooseDecision: () => ({ to: REGISTRY, data: '0x1234' as Hex }),
  } as unknown as AvaExtensions;

  const agent = new AvaDecisionAgent(extensions, ACTOR);

  // ChoiceProvider and DecisionProvider with systemInstructions disabled reject instructions before any RPC.
  await assert.rejects(
    () => agent.advise(client, 1n, { id: 'legacy', model: 'm1', choose: async () => ({ kind: 'choice', choice: OPT_A }) }, {
      configurationId: 'cfg', instructions: 'pick', input: 'hi', systemInstructions: 'Rule', descriptions: { [OPT_A]: 'A', [OPT_B]: 'B' },
    } as never),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  await assert.rejects(
    () => agent.advise(client, 1n, {
      id: 'no-sys', model: 'm1', capabilities: { systemInstructions: false },
      async evaluate() { throw new Error('should not run'); },
    }, {
      configurationId: 'cfg', instructions: 'pick', input: 'hi', systemInstructions: 'Rule', descriptions: { [OPT_A]: 'A', [OPT_B]: 'B' },
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.equal(rpcCalls, 0);

  // DecisionProvider receives the instructions. The advice binds those instructions in v1 and v2 and preserves usage through serialization.
  let seenSys: unknown;
  const sysProvider: DecisionProvider = {
    id: 'openai-decisions',
    model: 'gpt-6-luna',
    capabilities: { json: true, systemInstructions: true },
    async evaluate(req) {
      seenSys = req.systemInstructions;
      return {
        provider: 'openai-decisions',
        model: 'gpt-6-luna',
        usage: { inputTokens: 64, outputTokens: 0, cachedTokens: 32, totalTokens: 64 },
        answers: {
          ava_option: { kind: 'choice', name: 'ava_option', choice: OPT_A, confidence: 0.94, probabilities: { [OPT_A]: 0.94, [OPT_B]: 0.06 } },
        },
      };
    },
  };
  const v1WithSys = await agent.advise(client, 1n, sysProvider, {
    configurationId: 'cfg-v1-sys',
    instructions: 'Pick option',
    systemInstructions: 'Strict AVA rule',
    input: { type: 'json', data: { id: 7 } },
    descriptions: { [OPT_A]: 'Approve', [OPT_B]: 'Pause' },
  });
  assert.equal(v1WithSys.status, 'recommended');
  assert.deepEqual(seenSys, { type: 'text', text: 'Strict AVA rule' });
  assert.deepEqual(v1WithSys.usage, { inputTokens: 64, outputTokens: 0, cachedTokens: 32, totalTokens: 64 });
  assert.deepEqual(parseAdvice(serializeAdvice(v1WithSys)), v1WithSys);

  // v1 accepts equivalent string and text-part instructions regardless of key order. Omitted or changed instructions fail verification.
  assert.equal(
    verifyAdviceInputCommitment(v1WithSys, {
      systemInstructions: 'Strict AVA rule',
      input: { type: 'json', data: { id: 7 } },
      instructions: 'Pick option',
      choices: [{ value: OPT_A, description: 'Approve' }, { value: OPT_B, description: 'Pause' }],
    }),
    true,
  );
  assert.equal(
    verifyAdviceInputCommitment(v1WithSys, {
      input: { type: 'json', data: { id: 7 } },
      instructions: 'Pick option',
      choices: [{ value: OPT_A, description: 'Approve' }, { value: OPT_B, description: 'Pause' }],
    }),
    false,
  );

  // parseAdvice rejects usage on unavailable and rejects malformed usage on recommended.
  assert.throws(
    () => parseAdvice(JSON.stringify({ status: 'unavailable', snapshot: JSON.parse(serializeAdvice(v1WithSys)).snapshot, usage: { inputTokens: 1 } })),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );
  assert.throws(
    () => parseAdvice(JSON.stringify({ ...JSON.parse(serializeAdvice(v1WithSys)), usage: { inputTokens: -1 } })),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // String input can be used with a ChoiceProvider or a DecisionProvider when system instructions are omitted.
  const unionProvider: ChoiceProvider | DecisionProvider = sysProvider;
  const unionAdvice = await agent.advise(client, 1n, unionProvider, {
    configurationId: 'cfg-union',
    instructions: 'Pick',
    input: 'plain string',
    descriptions: { [OPT_A]: 'Approve', [OPT_B]: 'Pause' },
  });
  assert.equal(unionAdvice.status, 'recommended');

  // The default v1 verifier accepts equivalent decision input with reordered part and outer keys.
  const nonCanonicalJson = { data: { b: 2, a: 1 }, type: 'json' as const };
  const v1NonCanonJson = await agent.advise(client, 1n, sysProvider, {
    configurationId: 'cfg-v1-json-order',
    instructions: 'Pick option',
    systemInstructions: 'Strict AVA rule',
    input: nonCanonicalJson,
    descriptions: { [OPT_A]: 'Approve', [OPT_B]: 'Pause' },
  });
  assert.equal(
    verifyAdviceInputCommitment(v1NonCanonJson, {
      instructions: 'Pick option',
      choices: [{ value: OPT_A, description: 'Approve' }, { value: OPT_B, description: 'Pause' }],
      input: { data: { b: 2, a: 1 }, type: 'json' },
      systemInstructions: 'Strict AVA rule',
    }),
    true,
  );
  const v1NonCanonImg = await agent.advise(client, 1n, sysProvider, {
    configurationId: 'cfg-v1-img-order',
    instructions: 'Pick option',
    input: [{ detail: 'high', url: 'https://example.invalid/a.png', type: 'image' }],
    descriptions: { [OPT_A]: 'Approve', [OPT_B]: 'Pause' },
  });
  assert.equal(
    verifyAdviceInputCommitment(v1NonCanonImg, {
      instructions: 'Pick option',
      input: [{ detail: 'high', url: 'https://example.invalid/a.png', type: 'image' }],
      choices: [{ value: OPT_A, description: 'Approve' }, { value: OPT_B, description: 'Pause' }],
    }),
    true,
  );

  // Abstained advice retains usage through serialization and parsing.
  const abstainedWithUsage = await agent.advise(client, 1n, sysProvider, {
    configurationId: 'cfg-abstain-usage',
    instructions: 'Pick option',
    input: 'plain',
    descriptions: { [OPT_A]: 'Approve', [OPT_B]: 'Pause' },
    minimumConfidence: 0.99,
  });
  assert.equal(abstainedWithUsage.status, 'abstained');
  assert.deepEqual(abstainedWithUsage.usage, { inputTokens: 64, outputTokens: 0, cachedTokens: 32, totalTokens: 64 });
  assert.deepEqual(parseAdvice(serializeAdvice(abstainedWithUsage)), abstainedWithUsage);

  // The choice adapter ignores an undeclared systemInstructions field on ChoiceQuestion.
  let bridgedSeenSys: unknown = 'unset';
  const bridged = asChoiceProvider({
    id: 'bridge',
    model: 'm1',
    async evaluate(req) {
      bridgedSeenSys = req.systemInstructions;
      return {
        provider: 'bridge',
        model: 'm1',
        answers: { ava_option: { kind: 'choice', name: 'ava_option', choice: OPT_A, confidence: 0.9 } },
      };
    },
  });
  await bridged.choose({
    input: 'ok',
    instructions: 'pick',
    choices: [{ value: OPT_A, description: 'A' }, { value: OPT_B, description: 'B' }],
    systemInstructions: 'should-be-ignored',
  } as never);
  assert.equal(bridgedSeenSys, undefined);
});

test('L2 advice keeps tier and member traces, checks media access and respects command deadlines', async () => {
  const { anthropicDecisions, committeeDecisionProvider, tieredDecisionProvider } = await import('../src/index.ts');
  const blockHash = keccak256(toHex('block-l2-prov'));
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByNumber') return { hash: blockHash, number: '0x3', timestamp: '0x30', transactions: [] };
        throw new Error(`unexpected ${method}`);
      },
    }, { retryCount: 0 }),
  });
  const extensions = {
    sdk: { deployment: { chainId: 31337 } },
    decisions: () => ({
      address: REGISTRY,
      read: {
        getRequest: async () => ({
          id: 1n,
          input: {
            appId: keccak256(toHex('app')),
            workflowKey: keccak256(toHex('wf')),
            packageId: 1n,
            requestHash: keccak256(toHex('req')),
            executor: ACTOR.account,
            responseClass: keccak256(toHex('rc')),
            burdenHash: keccak256(toHex('bh')),
            validUntil: 999999n,
          },
          creator: ACTOR.account,
          creatorRoleKey: ACTOR.roleKey,
          creatorAuthorityId: ACTOR.authorityId,
          createdAt: 1n,
          supportRevision: 1n,
          lastDecisionId: 0n,
        }),
      },
    }),
    admissibleDecisions: async () => [
      { key: OPT_A, kind: DecisionKind.Substantive, actionKey: OPT_A, parametersHash: OPT_A, notBefore: 0n, conditionsHash: OPT_A },
      { key: OPT_B, kind: DecisionKind.Substantive, actionKey: OPT_B, parametersHash: OPT_B, notBefore: 0n, conditionsHash: OPT_B },
    ],
    chooseDecision: () => ({ to: REGISTRY, data: '0x1234' as Hex }),
  } as unknown as AvaExtensions;

  const events: import('../src/index.ts').AgentTelemetryEvent[] = [];
  const agent = new AvaDecisionAgent(extensions, ACTOR, {
    onEvent: (ev) => {
      events.push(ev);
      if (ev.usage) (ev.usage as { inputTokens?: number }).inputTokens = 999999;
    },
  });

  // A tiered provider backed by a committee records nested member traces in the L2 receipt and its reasonHash in v1 and v2.
  const flakyTier0: DecisionProvider = {
    id: 'local-t0',
    model: 'qwen-local',
    async evaluate() { throw new AvaAgentError('timeout', 'local timeout'); },
  };
  const voteProvider = (id: string, model: string, servedModel?: string): DecisionProvider => ({
    id,
    model,
    async evaluate() {
      return {
        provider: id,
        model,
        ...(servedModel ? { servedModel } : {}),
        usage: { inputTokens: 30, outputTokens: 0, totalTokens: 30 },
        answers: {
          ava_option: {
            kind: 'choice',
            name: 'ava_option',
            choice: OPT_A,
            confidence: 0.92,
            probabilities: { [OPT_A]: 0.92, [OPT_B]: 0.08 },
          },
        },
      };
    },
  });
  const deadMember: DecisionProvider = {
    id: 'dead-m',
    model: 'dead-1',
    async evaluate() { throw new AvaAgentError('transport_error', 'down'); },
  };
  const committee = committeeDecisionProvider({
    members: [voteProvider('m1', 'mod1', 'mod1-2026'), voteProvider('m2', 'mod2'), deadMember],
    quorum: 2,
  });
  const nested = tieredDecisionProvider({ tiers: [flakyTier0, committee], escalateOnError: true });

  const l2Nested = await agent.advise(client, 1n, nested, {
    configurationId: 'cfg-l2-nested',
    instructions: 'Pick option',
    input: 'evidence',
    descriptions: { [OPT_A]: 'Approve', [OPT_B]: 'Pause' },
  });
  assert.equal(l2Nested.status, 'recommended');
  assert.equal(l2Nested.receipt.tiers?.length, 2);
  assert.equal(l2Nested.receipt.tiers?.[0]?.errorCode, 'timeout');
  assert.equal(l2Nested.receipt.tiers?.[1]?.members?.length, 3);
  assert.equal(l2Nested.receipt.tiers?.[1]?.members?.[2]?.status, 'failed');
  assert.equal(l2Nested.usage?.inputTokens, 60, 'mutating telemetry event.usage must not mutate advice.usage');
  assert.equal(events[0]?.degradedTiers, 1);
  assert.equal(events[0]?.failedMembers, 1);
  assert.deepEqual(parseAdvice(serializeAdvice(l2Nested)), l2Nested);

  // Parsing v1 advice retains the original key order in nested traces so reasonHash still matches.
  const v1ParsedObj = JSON.parse(serializeAdvice(l2Nested));
  const origTier0 = v1ParsedObj.receipt.tiers[0];
  v1ParsedObj.receipt.tiers[0] = {
    escalatedQuestions: origTier0.escalatedQuestions,
    errorCode: origTier0.errorCode,
    questions: origTier0.questions,
    model: origTier0.model,
    provider: origTier0.provider,
  };
  const reorderedReceiptForHash = {
    ...v1ParsedObj.receipt,
    blockNumber: BigInt(v1ParsedObj.receipt.blockNumber),
  };
  v1ParsedObj.reasonHash = adviceReceiptHash(reorderedReceiptForHash);
  const v1ReorderedRestored = parseAdvice(JSON.stringify(v1ParsedObj));
  assert.equal(v1ReorderedRestored.status, 'recommended');
  assert.equal(v1ReorderedRestored.reasonHash, v1ParsedObj.reasonHash);

  // A direct committee binds member traces in v1 and v2. A reordered trace survives a v1 round trip with its key order intact.
  const l2Comm = await agent.advise(client, 1n, committee, {
    configurationId: 'cfg-l2-comm',
    instructions: 'Pick option',
    input: 'evidence',
    descriptions: { [OPT_A]: 'Approve', [OPT_B]: 'Pause' },
    adviceVersion: 'ava.agent-advice.v2',
  });
  assert.equal(l2Comm.status, 'recommended');
  assert.equal(l2Comm.receipt.members?.length, 3);
  assert.deepEqual(parseAdvice(serializeAdvice(l2Comm)), l2Comm);

  // parseAdvice rejects a forged member trace.
  const serializedComm = JSON.parse(serializeAdvice(l2Comm));
  serializedComm.receipt.members = [{ provider: 'm1', model: 'mod1', questions: ['ava_option'], status: 'failed' }];
  assert.throws(
    () => parseAdvice(JSON.stringify(serializedComm)),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // A single provider emits servedModel and omits counts for zero degraded tiers or failed members.
  const singleEvents: import('../src/index.ts').AgentTelemetryEvent[] = [];
  const singleAdvice = await agent.advise(client, 1n, voteProvider('openai-decisions', 'gpt-6-luna', 'gpt-6-luna-2026'), {
    configurationId: 'cfg-l2-single',
    instructions: 'Pick option',
    input: 'evidence',
    descriptions: { [OPT_A]: 'Approve', [OPT_B]: 'Pause' },
    onEvent: ev => singleEvents.push(ev),
  });
  assert.equal(singleAdvice.status, 'recommended');
  assert.equal(singleEvents[0]?.servedModel, 'gpt-6-luna-2026');
  assert.equal(singleEvents[0]?.degradedTiers, undefined);
  assert.equal(singleEvents[0]?.failedMembers, undefined);

  // The v1 input verifier accepts reordered choice fields and rejects extra keys.
  assert.equal(
    verifyAdviceInputCommitment(singleAdvice, {
      input: 'evidence',
      instructions: 'Pick option',
      choices: [
        { description: 'Approve', value: OPT_A },
        { description: 'Pause', value: OPT_B },
      ],
    }),
    true,
  );
  assert.equal(
    verifyAdviceInputCommitment(singleAdvice, {
      input: 'evidence',
      instructions: 'Pick option',
      choices: [
        { value: OPT_A, description: 'Approve', extra: 1 } as never,
        { value: OPT_B, description: 'Pause' },
      ],
    }),
    false,
  );

  // Anthropic rejects a PDF at a gs:// URI before any RPC because gsMediaUris is false.
  let rpcHit = false;
  const countingClient = {
    async getChainId() { rpcHit = true; return 31337; },
  } as unknown as Parameters<AvaDecisionAgent['advise']>[0];
  const ant = anthropicDecisions({ model: 'claude-sonnet-4-6', create: async () => ({}) });
  await assert.rejects(
    () => agent.advise(countingClient, 1n, ant, {
      configurationId: 'cfg-gs-pre-rpc',
      instructions: 'Pick',
      input: [{ type: 'media', mimeType: 'application/pdf', data: 'gs://bucket/doc.pdf' }],
      descriptions: { [OPT_A]: 'Approve', [OPT_B]: 'Pause' },
    }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.equal(rpcHit, false, 'gsMediaUris rejection must happen before RPC snapshot');

  // buildCommand supports cancellation, enforces the deadline and rejects a zero timeout.
  const aborted = new AbortController();
  aborted.abort();
  await assert.rejects(
    () => agent.buildCommand(client, singleAdvice, 1n, { signal: aborted.signal }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'cancelled',
  );
  const hangingClient = {
    getChainId: () => new Promise<number>(() => {}),
  } as unknown as Parameters<AvaDecisionAgent['buildCommand']>[0];
  await assert.rejects(
    () => agent.buildCommand(hangingClient, singleAdvice, 1n, { timeoutMs: 20 }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'timeout',
  );
  await assert.rejects(
    () => agent.buildCommand(client, singleAdvice, 1n, { timeoutMs: 0 }),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
});
