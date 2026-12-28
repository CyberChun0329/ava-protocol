import assert from 'node:assert/strict';
import test from 'node:test';
import type { Hex } from 'viem';
import { encodeDecisionsCall, makeDecisionRequest } from './_decisions-mock.ts';
import {
  AvaDecisionAgent,
  adviceReceiptHash,
  adviceSnapshotHash,
  anthropicChoices,
  linkAdvice,
  localChoiceEngine,
  ollamaChoices,
  openAIChatChoices,
  openAIResponsesChoices,
  parseAdvice,
  serializeAdvice,
  structuredEngineChoices,
  verifyAdviceInputCommitment,
  type AdviceReceipt,
  type AgentTelemetryEvent,
  type ChoiceQuestion,
  type DecisionAdvice,
  type DecisionSnapshot,
} from '../src/index.js';

const OPT_A = `0x${'01'.repeat(32)}` as Hex;
const OPT_B = `0x${'02'.repeat(32)}` as Hex;
const QUESTION: ChoiceQuestion = {
  input: 'Synthetic authorised material',
  instructions: 'Select one option.',
  choices: [
    { value: OPT_A, description: 'Approve' },
    { value: OPT_B, description: 'Decline' },
  ],
};

test('single-choice adapters respect provider stop reasons before accepting a choice', async () => {
  const answer = { choice: OPT_A, confidence: 1 };
  const content = JSON.stringify(answer);
  const model = 'fixture';
  const chat = (finish_reason: string) => openAIChatChoices({
    model, create: async () => ({ choices: [{ finish_reason, message: { content } }] }),
  });
  const providers = [
    chat('length'),
    openAIResponsesChoices({ model, create: async () => ({ status: 'incomplete', output_text: content }) }),
    anthropicChoices({ model, create: async () => ({
      stop_reason: 'max_tokens', content: [{ type: 'tool_use', name: 'ava_choice', input: answer }],
    }) }),
    ollamaChoices({ model, chat: async () => ({ done: true, done_reason: 'length', message: { content } }) }),
  ];
  for (const provider of providers) {
    await assert.rejects(() => provider.choose(QUESTION), { code: 'invalid_response' }, provider.id);
  }
  assert.deepEqual(await chat('content_filter').choose(QUESTION), { kind: 'abstain', reason: 'provider_refusal' });
  assert.equal((await chat('stop').choose(QUESTION)).kind, 'choice');
});

function sampleSnapshot(): DecisionSnapshot {
  return {
    chainId: 31337,
    registry: '0x0000000000000000000000000000000000000010',
    requestId: 9n,
    appId: `0x${'aa'.repeat(32)}`,
    workflowKey: `0x${'bb'.repeat(32)}`,
    packageId: 2n,
    actor: {
      account: '0x0000000000000000000000000000000000000020',
      roleKey: `0x${'cc'.repeat(32)}`,
      authorityId: `0x${'dd'.repeat(32)}`,
    },
    blockNumber: 42n,
    blockHash: `0x${'ee'.repeat(32)}`,
    supportRevision: 1n,
    lastDecisionId: 0n,
    options: [{
      key: OPT_A,
      kind: 1,
      actionKey: `0x${'11'.repeat(32)}`,
      parametersHash: `0x${'22'.repeat(32)}`,
      notBefore: 0n,
      conditionsHash: `0x${'33'.repeat(32)}`,
    }, {
      key: OPT_B,
      kind: 1,
      actionKey: `0x${'12'.repeat(32)}`,
      parametersHash: `0x${'23'.repeat(32)}`,
      notBefore: 0n,
      conditionsHash: `0x${'34'.repeat(32)}`,
    }],
    contextHash: `0x${'44'.repeat(32)}`,
  };
}

test('v2 canonical sorted-key hashing is invariant to property insertion order and round-trips via serializeAdvice/parseAdvice', () => {
  const snapA = sampleSnapshot();
  // Reverse key order at both the top level and in nested fields while retaining the same snapshot values.
  const snapB = {
    contextHash: snapA.contextHash,
    options: snapA.options.map(opt => ({
      conditionsHash: opt.conditionsHash,
      notBefore: opt.notBefore,
      parametersHash: opt.parametersHash,
      actionKey: opt.actionKey,
      kind: opt.kind,
      key: opt.key,
    })),
    lastDecisionId: snapA.lastDecisionId,
    supportRevision: snapA.supportRevision,
    blockHash: snapA.blockHash,
    blockNumber: snapA.blockNumber,
    actor: { authorityId: snapA.actor.authorityId, roleKey: snapA.actor.roleKey, account: snapA.actor.account },
    packageId: snapA.packageId,
    workflowKey: snapA.workflowKey,
    appId: snapA.appId,
    requestId: snapA.requestId,
    registry: snapA.registry,
    chainId: snapA.chainId,
  } as DecisionSnapshot;

  // v1 digests retain insertion order for compatibility. v2 sorts object keys.
  assert.notEqual(adviceSnapshotHash(snapA, 'ava.agent-advice.v1'), adviceSnapshotHash(snapB, 'ava.agent-advice.v1'));
  assert.equal(adviceSnapshotHash(snapA, 'ava.agent-advice.v2'), adviceSnapshotHash(snapB, 'ava.agent-advice.v2'));

  const salt = `0x${'77'.repeat(32)}` as Hex;
  const baseReceipt: AdviceReceipt = {
    version: 'ava.agent-advice.v2',
    provider: 'openai-chat',
    model: 'gpt-4.1',
    configurationId: 'cfg-1',
    snapshotHash: adviceSnapshotHash(snapA, 'ava.agent-advice.v2'),
    contextHash: snapA.contextHash,
    blockHash: snapA.blockHash,
    blockNumber: snapA.blockNumber,
    salt,
    inputCommitment: adviceSnapshotHash([salt, QUESTION] as unknown as DecisionSnapshot, 'ava.agent-advice.v2'),
    status: 'recommended',
    choice: OPT_A,
    confidence: 0.92,
  };
  const reasonHash = adviceReceiptHash(baseReceipt);
  const advice: DecisionAdvice = { status: 'recommended', snapshot: snapA, receipt: baseReceipt, reasonHash };

  const restored = parseAdvice(serializeAdvice(advice));
  assert.deepEqual(restored, advice);
  assert.equal(verifyAdviceInputCommitment(restored, QUESTION), true);
  assert.equal(verifyAdviceInputCommitment(restored, { ...QUESTION, input: 'tampered' }), false);

  // Reordered snapshot keys still permit a v2 advice handoff.
  const nextReceipt: AdviceReceipt = {
    ...baseReceipt,
    status: 'abstained',
    abstentionReason: 'provider_abstained',
    parentReceiptHash: reasonHash,
  };
  delete nextReceipt.choice;
  delete nextReceipt.confidence;
  const nextAdvice: DecisionAdvice = { status: 'abstained', snapshot: snapB, receipt: nextReceipt };
  const handoff = linkAdvice(advice, nextAdvice);
  assert.equal(handoff.previousReceiptHash, reasonHash);
});

test('OpenAI and Anthropic adapters validate choices and Ollama abstains with a single option', async () => {
  const singleChoice: ChoiceQuestion = { ...QUESTION, choices: [QUESTION.choices[0]] };
  let called = false;

  const chat = openAIChatChoices({
    model: 'gpt-4.1',
    create: async (req) => {
      called = true;
      // OpenAI strict:true requires every key in properties to be listed in required and forbids minimum/maximum keywords.
      const schema = req.response_format.json_schema.schema;
      assert.deepEqual(Object.keys(schema.properties).sort(), [...schema.required].sort());
      assert.equal('minimum' in schema.properties.confidence, false);
      assert.equal('maximum' in schema.properties.confidence, false);
      return { id: 'chatcmpl_1', model: 'gpt-4.1-2026', choices: [{ message: { content: JSON.stringify({ choice: OPT_A, confidence: null }) } }] };
    },
  });
  assert.deepEqual(await chat.choose(singleChoice), { kind: 'abstain', reason: 'insufficient_options' });
  assert.equal(called, false);
  assert.deepEqual(await chat.choose(QUESTION), {
    kind: 'choice', choice: OPT_A, responseId: 'chatcmpl_1', servedModel: 'gpt-4.1-2026',
  });

  // The parser validates confidence bounds even though the strict schema omits them.
  for (const badConfidence of [1.5, -0.1]) {
    const chatBadConf = openAIChatChoices({
      model: 'gpt-4.1',
      create: async () => ({ id: 'chatcmpl_bad', model: 'gpt-4.1', choices: [{ message: { content: JSON.stringify({ choice: OPT_A, confidence: badConfidence }) } }] }),
    });
    await assert.rejects(() => chatBadConf.choose(QUESTION), { code: 'invalid_response' });
  }

  const chatRefusal = openAIChatChoices({
    model: 'gpt-4.1',
    create: async () => ({ id: 'chatcmpl_2', model: 'gpt-4.1', choices: [{ message: { refusal: 'policy refusal' } }] }),
  });
  assert.deepEqual(await chatRefusal.choose(QUESTION), {
    kind: 'abstain', reason: 'provider_refusal', responseId: 'chatcmpl_2', servedModel: 'gpt-4.1',
  });

  const responses = openAIResponsesChoices({
    model: 'gpt-4.1',
    create: async (req) => {
      const schema = req.text.format.schema;
      assert.equal('minimum' in schema.properties.confidence, false);
      assert.equal('maximum' in schema.properties.confidence, false);
      return { id: 'resp_1', model: 'gpt-4.1', output_text: JSON.stringify({ choice: OPT_B, confidence: 0.75 }) };
    },
  });
  assert.deepEqual(await responses.choose(QUESTION), {
    kind: 'choice', choice: OPT_B, confidence: 0.75, responseId: 'resp_1', servedModel: 'gpt-4.1',
  });

  const responsesBadConf = openAIResponsesChoices({
    model: 'gpt-4.1',
    create: async () => ({ id: 'resp_bad', model: 'gpt-4.1', output_text: JSON.stringify({ choice: OPT_B, confidence: 1.25 }) }),
  });
  await assert.rejects(() => responsesBadConf.choose(QUESTION), { code: 'invalid_response' });

  const claude = anthropicChoices({
    model: 'claude-sonnet-4-6',
    create: async (req) => {
      assert.equal(req.tools[0]?.input_schema.properties.confidence.minimum, 0);
      assert.equal(req.tools[0]?.input_schema.properties.confidence.maximum, 1);
      return {
        id: 'msg_1',
        model: 'claude-sonnet-4-6',
        stop_reason: 'tool_use',
        content: [{ type: 'tool_use', name: 'ava_choice', input: { choice: OPT_A, confidence: 0.88 } }],
      };
    },
  });
  assert.deepEqual(await claude.choose(QUESTION), {
    kind: 'choice', choice: OPT_A, confidence: 0.88, responseId: 'msg_1', servedModel: 'claude-sonnet-4-6',
  });

  const claudeSecretErr = anthropicChoices({
    model: 'claude-sonnet-4-6',
    create: async () => { throw new Error('SECRET_API_KEY_LEAK'); },
  });
  await assert.rejects(
    () => claudeSecretErr.choose(QUESTION),
    (err: unknown) => err instanceof Error && !err.message.includes('SECRET_API_KEY_LEAK'),
  );

  // More than one ava_choice tool call makes the result ambiguous.
  const claudeDup = anthropicChoices({
    model: 'claude-sonnet-4-6',
    create: async () => ({
      id: 'msg_dup',
      model: 'claude-sonnet-4-6',
      stop_reason: 'tool_use',
      content: [
        { type: 'tool_use', name: 'ava_choice', input: { choice: OPT_A, confidence: 0.8 } },
        { type: 'tool_use', name: 'ava_choice', input: { choice: OPT_B, confidence: 0.8 } },
      ],
    }),
  });
  await assert.rejects(() => claudeDup.choose(QUESTION), { code: 'invalid_response' });

  // parseAdvice reports malformed options or receipts as invalid_advice.
  assert.throws(() => parseAdvice(JSON.stringify({ status: 'unavailable', snapshot: { options: [null] } })), { code: 'invalid_advice' });

  // Ollama abstains without calling the model when fewer than two choices are available.
  let ollamaCalled = false;
  const ollama = ollamaChoices({
    model: 'qwen2.5',
    chat: async () => {
      ollamaCalled = true;
      return { done: true, model: 'qwen2.5', message: { content: JSON.stringify({ choice: OPT_A }) } };
    },
  });
  assert.deepEqual(await ollama.choose(singleChoice), { kind: 'abstain', reason: 'insufficient_options' });
  assert.equal(ollamaCalled, false);
  assert.deepEqual(await ollama.choose(QUESTION), { kind: 'choice', choice: OPT_A, servedModel: 'qwen2.5' });

  // The public aliases structuredEngineChoices and localChoiceEngine return the same results.
  const structured = structuredEngineChoices({
    model: 'rule-v1',
    evaluate: async () => ({ model: 'rule-v1', answers: { ava_option: { type: 'choice', choice: OPT_B, confidence: 0.9 } } }),
  });
  assert.equal(structured.id, 'structured-engine');
  assert.deepEqual(await structured.choose(QUESTION), { kind: 'choice', choice: OPT_B, confidence: 0.9, servedModel: 'rule-v1' });

  const localEng = localChoiceEngine({
    id: 'local-engine',
    model: 'local-v1',
    servedModel: 'local-v1',
    evaluate: async () => ({ model: 'local-v1', answers: { ava_option: { type: 'choice', choice: OPT_A, confidence: 0.8 } } }),
  });
  assert.deepEqual(await localEng.choose(QUESTION), { kind: 'choice', choice: OPT_A, confidence: 0.8, servedModel: 'local-v1' });
});

test('agent events exclude raw input and provider errors', async () => {
  const events: AgentTelemetryEvent[] = [];
  const secretInput = 'TOP_SECRET_MATERIAL_999';
  const extensions = {
    sdk: { deployment: { chainId: 31337 } },
    decisions: () => ({
      address: '0x0000000000000000000000000000000000000010',
    }),
  };
  const mockClient = {
    getChainId: async () => 31337,
    getBlockNumber: async () => 10n,
    getBlock: async () => ({ number: 10n, hash: `0x${'ee'.repeat(32)}`, timestamp: 1_700_000_000n }),
    call: async ({ data }: { data: Hex }) => ({
      data: encodeDecisionsCall(
        data,
        makeDecisionRequest({
          appId: `0x${'aa'.repeat(32)}`,
          workflowKey: `0x${'bb'.repeat(32)}`,
          requestHash: `0x${'11'.repeat(32)}`,
          responseClass: `0x${'22'.repeat(32)}`,
          burdenHash: `0x${'33'.repeat(32)}`,
          creatorRoleKey: `0x${'cc'.repeat(32)}`,
          creatorAuthorityId: `0x${'dd'.repeat(32)}`,
        }),
        [
          { key: OPT_A, kind: 1, actionKey: `0x${'11'.repeat(32)}`, parametersHash: `0x${'22'.repeat(32)}`, notBefore: 0n, conditionsHash: `0x${'33'.repeat(32)}` },
          { key: OPT_B, kind: 1, actionKey: `0x${'11'.repeat(32)}`, parametersHash: `0x${'22'.repeat(32)}`, notBefore: 0n, conditionsHash: `0x${'33'.repeat(32)}` },
        ],
      ),
    }),
  };
  const agent = new AvaDecisionAgent(
    extensions as never,
    { account: '0x0000000000000000000000000000000000000020', roleKey: `0x${'cc'.repeat(32)}`, authorityId: `0x${'dd'.repeat(32)}` },
    { onEvent: ev => events.push(ev) },
  );

  await agent.advise(
    mockClient as never,
    1n,
    { id: 'test-prov', model: 'm1', choose: async () => ({ kind: 'choice', choice: OPT_A, confidence: 0.9 }) },
    { configurationId: 'cfg-ok', instructions: 'pick', input: secretInput, descriptions: { [OPT_A]: 'A', [OPT_B]: 'B' } },
  );
  // Error telemetry omits the input and the upstream error message.
  await assert.rejects(() => agent.advise(
    mockClient as never,
    1n,
    { id: 'test-prov', model: 'm1', choose: async () => { throw new Error(`leaked ${secretInput}`); } },
    { configurationId: 'cfg-err', instructions: 'pick', input: secretInput, descriptions: { [OPT_A]: 'A', [OPT_B]: 'B' } },
  ));

  assert.equal(events.length, 2);
  assert.equal(events[0]!.outcome, 'recommended');
  assert.equal(events[0]!.configurationId, 'cfg-ok');
  assert.ok(events[0]!.durationMs >= 0);
  assert.equal(events[1]!.outcome, 'error');
  assert.equal(events[1]!.errorCode, 'transport_error');
  assert.ok(!JSON.stringify(events).includes(secretInput));

  // Cancelling a pending snapshot RPC emits one cancelled telemetry event.
  const abortEvents: AgentTelemetryEvent[] = [];
  let releasePendingRpc!: () => void;
  const hangingClient = {
    getChainId: () => new Promise<number>(resolve => { releasePendingRpc = () => resolve(31337); }),
    getBlockNumber: async () => 10n,
    getBlock: async () => ({ number: 10n, hash: `0x${'ee'.repeat(32)}`, timestamp: 1_700_000_000n }),
  };
  const controller = new AbortController();
  const pendingAdvise = agent.advise(
    hangingClient as never,
    1n,
    { id: 'test-prov', model: 'm1', choose: async () => ({ kind: 'choice', choice: OPT_A }) },
    {
      configurationId: 'cfg-abort',
      instructions: 'pick',
      input: secretInput,
      descriptions: { [OPT_A]: 'A', [OPT_B]: 'B' },
      signal: controller.signal,
      onEvent: ev => abortEvents.push(ev),
    },
  );
  await Promise.resolve();
  controller.abort();
  await assert.rejects(() => pendingAdvise, { code: 'cancelled' });
  releasePendingRpc();
  assert.equal(abortEvents.length, 1);
  assert.equal(abortEvents[0]!.outcome, 'error');
  assert.equal(abortEvents[0]!.errorCode, 'cancelled');
  assert.ok(!JSON.stringify(abortEvents).includes(secretInput));
});

test('parseAdvice and verifyAdviceInputCommitment reject out-of-uint256 and oversized decimal bigint fields', () => {
  const snap = sampleSnapshot();
  const base = {
    status: 'unavailable' as const,
    snapshot: snap,
  };
  const wire = JSON.parse(serializeAdvice(base)) as { status: 'unavailable'; snapshot: Record<string, unknown> };
  const overMaxUint256 = (1n << 256n).toString();
  const hugeDecimal = '9'.repeat(2000);

  for (const bad of [overMaxUint256, hugeDecimal]) {
    assert.throws(
      () => parseAdvice(JSON.stringify({ ...wire, snapshot: { ...wire.snapshot, requestId: bad } })),
      { code: 'invalid_advice' },
    );
    assert.throws(
      () => parseAdvice(JSON.stringify({ ...wire, snapshot: { ...wire.snapshot, blockNumber: bad } })),
      { code: 'invalid_advice' },
    );
  }
  assert.equal(
    verifyAdviceInputCommitment(
      {
        status: 'abstained',
        snapshot: { ...snap, requestId: 1n << 256n },
        receipt: {
          version: 'ava.agent-advice.v2',
          provider: 'test',
          model: 'm1',
          configurationId: 'cfg',
          contextHash: snap.contextHash,
          blockHash: snap.blockHash,
          blockNumber: snap.blockNumber,
          salt: `0x${'11'.repeat(32)}`,
          inputCommitment: `0x${'22'.repeat(32)}`,
          status: 'abstained',
          abstentionReason: 'provider_abstained',
        },
      },
      QUESTION,
    ),
    false,
  );
});
