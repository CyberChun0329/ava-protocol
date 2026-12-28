import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createPublicClient, custom, decodeFunctionData, encodeFunctionResult,
  keccak256, toHex, zeroHash, type Address, type Hex } from 'viem';
import { AvaSdk, AvaExtensions, DecisionKind, decisionsAbi, type CoreAddresses } from '@ava-protocol/sdk';
import { AvaAgentError, AvaDecisionAgent, adviceReceiptHash, adviceSnapshotHash, canonicalJsonStringify, linkAdvice, openAIChoices, jevChoices, parseAdvice, serializeAdvice, verifyAdviceInputCommitment, type ChoiceProvider, type AgentInput, type DecisionAdvice } from '../src/index.ts';

const key = (text: string) => keccak256(toHex(text));
const address = (n: number) => `0x${n.toString(16).padStart(40, '0')}` as Address;
const addresses = Object.fromEntries(['applications', 'identities', 'authority', 'packages',
  'disclosure', 'evidence', 'kernel', 'requests', 'challenges'].map((name, i) => [name, address(i + 1)])) as CoreAddresses;
const extensions = new AvaExtensions(new AvaSdk({ chainId: 31337, addresses }), { decisions: address(20) });
const actor = { account: address(30), roleKey: key('allocator'), authorityId: key('agent-subject') };
const positive = key('pay'), pause = key('pause');
const blockHash = key('block-42');
const options = [{ key: positive, kind: DecisionKind.Substantive, actionKey: key('allocation'),
  parametersHash: key('exact-payment'), notBefore: 0n, conditionsHash: zeroHash },
{ key: pause, kind: DecisionKind.Pause, actionKey: key('pause-action'),
  parametersHash: key('pause-terms'), notBefore: 0n, conditionsHash: zeroHash }];
const input: AgentInput = { configurationId: 'test-actions.v1', instructions: 'Choose by the declared action terms.',
  input: 'SYNTHETIC authorised material', descriptions: { [positive]: 'Execute the accepted allocation.', [pause]: 'Pause.' },
  minimumConfidence: 0.8 };

function rpc(expectedActor = actor, requestId = 7n) {
  const record = { id: requestId, input: { appId: key('app'), workflowKey: key('workflow'), packageId: 9n,
    requestHash: key('request'), executor: address(50), responseClass: key('pay'), burdenHash: key('burden'), validUntil: 99999n },
    creator: address(40), creatorRoleKey: key('creator-role'), creatorAuthorityId: key('creator-subject'),
    createdAt: 1n, supportRevision: 1n, lastDecisionId: 0n, allocationDecisionId: 0n, paused: false, closed: false };
  const state = { record, options: [...options], canonicalHash: blockHash, chainId: '0x7a69', failReads: false, hold: undefined as Promise<void> | undefined, entered: () => {} };
  const client = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    if (method === 'eth_chainId') return state.chainId;
    if (method === 'eth_getBlockByNumber') {
      const [tag] = params as string[];
      return { hash: tag === 'latest' ? blockHash : state.canonicalHash, number: '0x2a', timestamp: '0x640', transactions: [] };
    }
    assert.equal(method, 'eth_call');
    const [call, at] = params as [{ to: Address; data: Hex }, unknown];
    assert.equal(call.to.toLowerCase(), address(20));
    assert.deepEqual(at, { blockHash, requireCanonical: true });
    if (state.hold) { state.entered(); await state.hold; }
    if (state.failReads) throw new Error('policy unavailable');
    const decoded = decodeFunctionData({ abi: decisionsAbi, data: call.data });
    if (decoded.functionName === 'getRequest') return encodeFunctionResult({ abi: decisionsAbi,
      functionName: 'getRequest', result: state.record });
    assert.equal(decoded.functionName, 'getAdmissibleDecisions');
    assert.deepEqual([decoded.args[0], decoded.args[1].toLowerCase(), ...decoded.args.slice(2)],
      [requestId, expectedActor.account.toLowerCase(), expectedActor.roleKey, expectedActor.authorityId]);
    return encodeFunctionResult({ abi: decisionsAbi, functionName: 'getAdmissibleDecisions', result: state.options });
  } }, { retryCount: 0 }) });
  return { client, state };
}

test('authorised complete choice becomes an explicit unsigned command and a private-input commitment', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const provider: ChoiceProvider = { id: 'synthetic', model: 'fixture.v1', choose: async question => {
    assert.deepEqual(question.choices, [
      { value: positive, description: 'Execute the accepted allocation.' }, { value: pause, description: 'Pause.' }]);
    assert.equal(question.input, input.input);
    return { kind: 'choice', choice: positive, confidence: 0.95, responseId: 'fixture-1' };
  } };
  const advice = await agent.advise(client, 7n, provider, input);
  assert.equal(advice.status, 'recommended');
  if (advice.status !== 'recommended') throw new Error('Missing recommendation');
  assert.equal(advice.receipt.choice, positive);
  assert.equal(advice.receipt.configurationId, 'test-actions.v1');
  assert.equal(JSON.stringify(advice.receipt, (_, v) => typeof v === 'bigint' ? String(v) : v).includes(input.input), false);
  const command = await agent.buildCommand(client, advice, 11n);
  assert.equal(command.to, address(20));
  assert.deepEqual(decodeFunctionData({ abi: decisionsAbi, data: command.data }),
    { functionName: 'choose', args: [7n, positive, 11n, 0n, actor.roleKey, actor.authorityId, advice.reasonHash] });
  assert.deepEqual(Object.keys(command).sort(), ['data', 'to']);
});

test('a command rejects a modified public snapshot, then accepts intact advice and explicit legacy receipts', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const advice = await agent.advise(client, 7n,
    { id: 'synthetic', model: 'fixture.v1', choose: async () => ({ kind: 'choice', choice: positive, confidence: 0.95 }) }, input);
  if (advice.status !== 'recommended') throw new Error('Missing recommendation');
  for (const change of [
    { actor: { ...actor, account: address(99) } }, { blockHash: key('modified-block') },
    { blockNumber: 99n }, { registry: address(99) },
  ]) {
    const modified = structuredClone(advice);
    Object.assign(modified.snapshot, change);
    await assert.rejects(agent.buildCommand(client, modified, 11n), /modified/);
  }
  assert.equal((await agent.buildCommand(client, advice, 11n)).to, address(20));
  const legacy = structuredClone(advice);
  delete legacy.receipt.snapshotHash;
  legacy.reasonHash = adviceReceiptHash(legacy.receipt);
  assert.equal((await agent.buildCommand(client, legacy, 11n)).to, address(20));
});

test('refusal and insufficient confidence remain advice without an executable command', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  for (const answer of [{ kind: 'abstain' as const },
    { kind: 'choice' as const, choice: positive, confidence: 0.79 },
    { kind: 'choice' as const, choice: positive }]) {
    const advice = await agent.advise(client, 7n,
      { id: 'synthetic', model: 'fixture.v1', choose: async () => answer }, input);
    assert.equal(advice.status, 'abstained');
    if (advice.status !== 'abstained') throw new Error('Missing abstention');
    assert.equal(advice.receipt.abstentionReason, answer.kind === 'abstain' ? 'provider_abstained'
      : answer.confidence === undefined ? 'missing_confidence' : 'low_confidence');
    await assert.rejects(agent.buildCommand(client, advice, 11n), /no actionable choice/);
  }
});

test('abstention retains provider identity metadata and technical errors retain only safe codes', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const advice = await agent.advise(client, 7n, { id: 'custom', model: 'fixture', choose: async () => ({
    kind: 'abstain', reason: 'provider_refusal', responseId: 'refusal-1', servedModel: 'fixture-served',
  }) }, input);
  assert.equal(advice.status, 'abstained');
  if (advice.status !== 'abstained') throw new Error('Missing abstention');
  assert.equal(advice.receipt.abstentionReason, 'provider_refusal');
  assert.equal(advice.receipt.responseId, 'refusal-1');
  assert.equal(advice.receipt.servedModel, 'fixture-served');
  await assert.rejects(agent.advise(client, 7n, { id: 'custom', model: 'fixture', choose: async () => {
    throw new DOMException('SYNTHETIC_PRIVATE', 'TimeoutError');
  } }, input), error => {
    assert.equal((error as { code?: string }).code, 'timeout');
    assert(!String(error).includes('SYNTHETIC_PRIVATE'));
    return true;
  });
});

test('application handoff commits the original abstention without transferring actor authority', async () => {
  const { adviceReceiptHash, linkAdvice } = await import('../src/index.ts');
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const previous = await agent.advise(client, 7n, { id: 'model', model: 'fixture', choose: async () => ({ kind: 'abstain' }) }, input);
  if (previous.status !== 'abstained') throw new Error('Missing original abstention');
  const previousHash = adviceReceiptHash(previous.receipt);
  const human = { account: address(31), roleKey: key('human-allocator'), authorityId: key('human-subject') };
  const nextRpc = rpc(human);
  const humanAgent = new AvaDecisionAgent(extensions, human);
  const next = await humanAgent.advise(nextRpc.client, 7n, { id: 'application-review', model: 'explicit.v1',
    choose: async () => ({ kind: 'choice', choice: positive }) }, { ...input, minimumConfidence: undefined,
    configurationId: 'independent-application-review.v1', parentReceiptHash: previousHash });
  if (next.status !== 'recommended') throw new Error('Missing application advice');
  assert.deepEqual(linkAdvice(previous, next), { version: 'ava.agent-handoff.v1',
    previousReceiptHash: previousHash, nextReceiptHash: next.reasonHash });
  assert.equal(previous.status, 'abstained');
  await assert.rejects(agent.buildCommand(client, previous, 11n), /no actionable choice/);
  const call = await humanAgent.buildCommand(nextRpc.client, next, 11n);
  assert.deepEqual(decodeFunctionData({ abi: decisionsAbi, data: call.data }).args,
    [7n, positive, 11n, 0n, human.roleKey, human.authorityId, next.reasonHash]);
  for (const change of ['parent', 'request', 'previous'] as const) {
    const altered = structuredClone(next), old = structuredClone(previous);
    if (change === 'parent') altered.receipt.parentReceiptHash = key('unrelated');
    if (change === 'request') altered.snapshot.requestId = 8n;
    if (change === 'previous') old.receipt.configurationId = 'altered';
    assert.throws(() => linkAdvice(old, altered), { code: 'invalid_advice' });
  }
  const anotherRequest = rpc(human, 8n);
  const crossCase = await humanAgent.advise(anotherRequest.client, 8n, { id: 'application-review', model: 'explicit.v1',
    choose: async () => ({ kind: 'choice', choice: positive }) }, { ...input, minimumConfidence: undefined,
    parentReceiptHash: previousHash });
  const relabelled = structuredClone(previous);
  relabelled.snapshot.requestId = 8n;
  assert.throws(() => linkAdvice(relabelled, crossCase), { code: 'invalid_advice' });
  const relabelledActor = structuredClone(previous);
  relabelledActor.snapshot.actor = human;
  assert.throws(() => linkAdvice(relabelledActor, next), { code: 'invalid_advice' });
  nextRpc.state.options = [];
  await assert.rejects(humanAgent.buildCommand(nextRpc.client, next, 11n), /Stale/);
  nextRpc.state.options = [...options];
  assert.equal((await humanAgent.buildCommand(nextRpc.client, next, 11n)).to, address(20));
});

test('no admissible choices never invokes a provider or invents a procedural fallback', async () => {
  const { client, state } = rpc();
  state.options = [];
  const agent = new AvaDecisionAgent(extensions, actor);
  const advice = await agent.advise(client, 7n, { id: 'synthetic', model: 'fixture.v1',
    choose: async () => { assert.fail('Provider must not see a request without admissible options'); } }, input);
  assert.equal(advice.status, 'unavailable');
  await assert.rejects(agent.buildCommand(client, advice, 0n), /no actionable choice/);
});

test('invalid or private-bearing provider failures cannot return advice or leak the input', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const spoofedArray = Object.assign([], { kind: 'choice', choice: positive, confidence: 1 });
  class SpoofedAnswer { kind = 'abstain' as const; }
  for (const answer of [
    { kind: 'choice', choice: key('outside-catalogue'), confidence: 1 },
    { kind: 'choice', choice: positive, confidence: NaN },
    { kind: 'choice', choice: positive, confidence: 2 },
    { kind: 'choice', choice: positive, confidence: -0.1 },
    { kind: 'unexpected', choice: positive, confidence: 1 },
    spoofedArray,
    new SpoofedAnswer(),
  ]) {
    await assert.rejects(agent.advise(client, 7n, { id: 'synthetic', model: 'fixture.v1',
      choose: async () => answer as never }, input), /Invalid provider/);
  }
  await assert.rejects(agent.advise(client, 7n, { id: 'synthetic', model: 'fixture.v1',
    choose: async () => { throw new Error(`SECRET-key ${input.input}`); } }, input), error => {
    assert.equal(String(error).includes('SECRET-key'), false);
    assert.equal(String(error).includes(input.input), false);
    assert.equal((error as Error).cause, undefined);
    return true;
  });
});

test('invalid app configuration and cancellation cannot expose material to a provider', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const provider: ChoiceProvider = { id: 'synthetic', model: 'fixture.v1',
    choose: async () => { assert.fail('Invalid input or aborted task must not invoke provider'); } };
  for (const bad of [{ ...input, minimumConfidence: NaN }, { ...input, minimumConfidence: -1 },
    { ...input, minimumConfidence: 1.01 }, { ...input, configurationId: '' },
    { ...input, parentReceiptHash: zeroHash }, { ...input, parentReceiptHash: '0x01' as Hex },
    { ...input, descriptions: { [positive]: 'Pay.' } }]) {
    await assert.rejects(agent.advise(client, 7n, provider, bad), /Invalid agent/);
  }
  const controller = new AbortController();
  controller.abort('SECRET cancellation');
  await assert.rejects(agent.advise(client, 7n, provider, { ...input, signal: controller.signal }), /Agent operation aborted/);
  const late = new AbortController();
  await assert.rejects(agent.advise(client, 7n, { ...provider, choose: async () => {
    late.abort(); return { kind: 'choice', choice: positive, confidence: 1 };
  } }, { ...input, signal: late.signal }), /Agent operation aborted/);
});

test('advise rejects invalid requestId before making RPC or provider calls', async () => {
  let rpcCalls = 0;
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async () => {
        rpcCalls++;
        assert.fail('Invalid requestId must not trigger RPC');
      },
    }, { retryCount: 0 }),
  });
  const events: Array<{ errorCode?: string }> = [];
  const agent = new AvaDecisionAgent(extensions, actor, { onEvent: e => events.push(e) });
  const provider: ChoiceProvider = {
    id: 'synthetic',
    model: 'fixture.v1',
    choose: async () => { assert.fail('Invalid requestId must not invoke provider'); },
  };
  for (const badRequestId of [-1n, 1n << 256n, '7' as unknown as bigint]) {
    await assert.rejects(
      agent.advise(client, badRequestId, provider, input),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration' && e.message === 'Invalid requestId',
    );
  }
  assert.equal(rpcCalls, 0);
  assert.deepEqual(events.map(e => e.errorCode), ['invalid_configuration', 'invalid_configuration', 'invalid_configuration']);
});

test('revocation, changed support, a later decision and a changed option reject old advice', async () => {
  for (const change of ['revoked', 'support', 'decision', 'terms'] as const) {
    const { client, state } = rpc();
    const agent = new AvaDecisionAgent(extensions, actor);
    const advice = await agent.advise(client, 7n, { id: 'synthetic', model: 'fixture.v1',
      choose: async () => ({ kind: 'choice', choice: positive, confidence: 1 }) }, input);
    if (change === 'revoked') state.options = [];
    if (change === 'support') state.record.supportRevision++;
    if (change === 'decision') state.record.lastDecisionId++;
    if (change === 'terms') state.options = [{ ...options[0], parametersHash: key('other-payment') }, options[1]];
    await assert.rejects(agent.buildCommand(client, advice, 11n), /Stale/);
    state.options = [...options]; state.record.supportRevision = 1n; state.record.lastDecisionId = 0n;
    assert.equal((await agent.buildCommand(client, advice, 11n)).to, address(20));
  }
});

test('noncanonical snapshots and technical validation failures do not become empty or adverse decisions', async () => {
  const { client, state } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const provider: ChoiceProvider = { id: 'synthetic', model: 'fixture.v1',
    choose: async () => { assert.fail('Unavailable trusted reads cannot invoke provider'); } };
  state.canonicalHash = key('reorg');
  await assert.rejects(agent.advise(client, 7n, provider, input), { code: 'read_unavailable' });
  state.canonicalHash = blockHash; state.failReads = true;
  await assert.rejects(agent.advise(client, 7n, provider, input), /policy unavailable/);
  state.failReads = false; state.chainId = '0x1';
  await assert.rejects(agent.advise(client, 7n, provider, input), /chain mismatch/);
});

test('altered receipts and procedural execution bindings cannot produce commands', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const advice = await agent.advise(client, 7n, { id: 'synthetic', model: 'fixture.v1',
    choose: async () => ({ kind: 'choice', choice: pause, confidence: 1 }) }, input);
  assert.equal(advice.status, 'recommended');
  if (advice.status !== 'recommended') throw new Error('Missing recommendation');
  await assert.rejects(agent.buildCommand(client, advice, 11n), /decision kind/);
  await assert.rejects(
    agent.buildCommand(client, advice, -1n),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  await assert.rejects(
    agent.buildCommand(client, advice, 1n << 256n),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_configuration',
  );
  assert.equal(decodeFunctionData({ abi: decisionsAbi, data: (await agent.buildCommand(client, advice, 0n)).data }).args?.[1], pause);
  const modified = structuredClone(advice);
  modified.receipt.configurationId = 'altered-config';
  await assert.rejects(agent.buildCommand(client, modified, 0n), /modified/);
});

test('in-flight app configuration is captured before provider execution', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const mutable = { ...input };
  const provider: ChoiceProvider = { id: 'synthetic', model: 'fixture.v1', choose: async () => {
    mutable.minimumConfidence = 0;
    mutable.configurationId = 'different-config';
    return { kind: 'choice', choice: positive, confidence: 0.5 };
  } };
  const advice = await agent.advise(client, 7n, provider, mutable);
  assert.equal(advice.status, 'abstained');
  assert.equal(advice.receipt.configurationId, 'test-actions.v1');
  assert.equal(advice.receipt.minimumConfidence, 0.8);
});

test('custom provider metadata cannot copy an unvalidated response body into the receipt', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  for (const extra of [{ responseId: { body: input.input } }, { servedModel: ['private model body'] }]) {
    await assert.rejects(agent.advise(client, 7n, { id: 'synthetic', model: 'fixture.v1',
      choose: async () => ({ kind: 'choice', choice: positive, confidence: 1, ...extra }) as never }, input), /Invalid provider metadata/);
  }
});


test('cancellation during an empty snapshot rejects without contacting the provider and permits later advice', async () => {
  const { client, state } = rpc();
  state.options = [];
  let release!: () => void, entered!: () => void;
  state.hold = new Promise<void>(resolve => { release = resolve; });
  const started = new Promise<void>(resolve => { entered = resolve; });
  state.entered = entered;
  const controller = new AbortController();
  let calls = 0;
  const provider: ChoiceProvider = { id: 'synthetic', model: 'fixture.v1', choose: async () => {
    calls++; return { kind: 'choice', choice: positive, confidence: 1 };
  } };
  const agent = new AvaDecisionAgent(extensions, actor);
  const pending = agent.advise(client, 7n, provider, { ...input, signal: controller.signal });
  await started;
  controller.abort();
  release();
  await assert.rejects(pending, /Agent operation aborted/);
  assert.equal(calls, 0);
  state.hold = undefined;
  state.options = [...options];
  assert.equal((await agent.advise(client, 7n, provider, input)).status, 'recommended');
  assert.equal(calls, 1);
});

test('advise enforces timeoutMs during hanging snapshot RPC and shares deadline with provider', async () => {
  const { client, state } = rpc();
  let release!: () => void;
  state.hold = new Promise<void>(resolve => { release = resolve; });
  let providerCalls = 0;
  const provider: ChoiceProvider = { id: 'synthetic', model: 'fixture.v1', choose: async () => {
    providerCalls++;
    return { kind: 'choice', choice: positive, confidence: 1 };
  } };
  const agent = new AvaDecisionAgent(extensions, actor);
  try {
    await assert.rejects(
      agent.advise(client, 7n, provider, { ...input, timeoutMs: 20 }),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'timeout',
    );
    assert.equal(providerCalls, 0);
  } finally {
    release();
  }

  // Remaining timeout budget after snapshot applies to the subsequent provider call.
  const sharedRpc = rpc();
  let slowTimer: ReturnType<typeof setTimeout> | undefined;
  sharedRpc.state.hold = new Promise<void>(resolve => { slowTimer = setTimeout(resolve, 20); });
  try {
    await assert.rejects(
      agent.advise(
        sharedRpc.client,
        7n,
        { id: 'synthetic', model: 'fixture.v1', choose: () => new Promise<never>(() => {}) },
        { ...input, timeoutMs: 40 },
      ),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'timeout',
    );
  } finally {
    if (slowTimer) clearTimeout(slowTimer);
  }
});

test('linkAdvice rejects forged non-enum status, empty registry, and mismatched blockHash or blockNumber', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const previous = await agent.advise(client, 7n, { id: 'model', model: 'fixture', choose: async () => ({ kind: 'abstain' }) }, input);
  if (previous.status !== 'abstained') throw new Error('Missing original abstention');
  const previousHash = adviceReceiptHash(previous.receipt);
  const next = await agent.advise(client, 7n, { id: 'review', model: 'explicit.v1',
    choose: async () => ({ kind: 'choice', choice: positive }) }, { ...input, minimumConfidence: undefined,
    parentReceiptHash: previousHash });
  if (next.status !== 'recommended') throw new Error('Missing follow-up advice');

  // Reject an unknown status even when the advice and receipt agree.
  const forgedStatus = structuredClone(next) as unknown as { status: string; receipt: { status: string } };
  forgedStatus.status = 'custom';
  forgedStatus.receipt.status = 'custom';
  assert.throws(
    () => linkAdvice(previous, forgedStatus as never),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // The receipt block hash must match the snapshot even when both digests are valid.
  const badBlockHash = structuredClone(next);
  badBlockHash.receipt.blockHash = key('forged-block');
  badBlockHash.reasonHash = adviceReceiptHash(badBlockHash.receipt);
  assert.throws(
    () => linkAdvice(previous, badBlockHash),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // The receipt block number must match the snapshot even when both digests are valid.
  const badBlockNumber = structuredClone(next);
  badBlockNumber.receipt.blockNumber = 999n;
  badBlockNumber.reasonHash = adviceReceiptHash(badBlockNumber.receipt);
  assert.throws(
    () => linkAdvice(previous, badBlockNumber),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );

  // Reject an empty registry address even when the digests match.
  const badRegPrev = structuredClone(previous);
  const badRegNext = structuredClone(next);
  badRegPrev.snapshot.registry = '' as Address;
  badRegPrev.receipt.snapshotHash = adviceSnapshotHash(badRegPrev.snapshot, badRegPrev.receipt.version);
  badRegNext.snapshot.registry = '' as Address;
  badRegNext.receipt.snapshotHash = adviceSnapshotHash(badRegNext.snapshot, badRegNext.receipt.version);
  badRegNext.receipt.parentReceiptHash = adviceReceiptHash(badRegPrev.receipt);
  badRegNext.reasonHash = adviceReceiptHash(badRegNext.receipt);
  assert.throws(
    () => linkAdvice(badRegPrev, badRegNext),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
  );
});

test('verifyAdviceInputCommitment verifies DecisionAdvice envelope integrity across recommended and abstained advice', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const question = {
    input: input.input,
    instructions: input.instructions,
    choices: [
      { value: positive, description: 'Execute the accepted allocation.' },
      { value: pause, description: 'Pause.' },
    ],
  };

  const recommended = await agent.advise(
    client,
    7n,
    { id: 'synthetic', model: 'fixture.v1', choose: async () => ({ kind: 'choice', choice: positive, confidence: 0.95 }) },
    input,
  );
  if (recommended.status !== 'recommended') throw new Error('Missing recommendation');

  const abstained = await agent.advise(
    client,
    7n,
    { id: 'synthetic', model: 'fixture.v1', choose: async () => ({ kind: 'abstain' }) },
    input,
  );
  if (abstained.status !== 'abstained') throw new Error('Missing abstention');

  // The verifier accepts recommended and abstained advice, including legacy v1 without snapshotHash.
  assert.equal(verifyAdviceInputCommitment(recommended, question), true);
  assert.equal(verifyAdviceInputCommitment(abstained, question), true);
  const legacyRecommended = structuredClone(recommended);
  delete legacyRecommended.receipt.snapshotHash;
  legacyRecommended.reasonHash = adviceReceiptHash(legacyRecommended.receipt);
  assert.equal(verifyAdviceInputCommitment(legacyRecommended, question), true);

  // Changing inputCommitment invalidates verification against the original reasonHash.
  const otherQuestion = { ...question, input: 'FORGED_INPUT' };
  const otherAdvice = await agent.advise(
    client,
    7n,
    { id: 'synthetic', model: 'fixture.v1', choose: async () => ({ kind: 'choice', choice: positive, confidence: 0.95 }) },
    { ...input, input: otherQuestion.input },
  );
  if (otherAdvice.status !== 'recommended') throw new Error('Missing other recommendation');
  const forgedCommitment = structuredClone(recommended);
  forgedCommitment.receipt.salt = otherAdvice.receipt.salt;
  forgedCommitment.receipt.inputCommitment = otherAdvice.receipt.inputCommitment;
  assert.equal(verifyAdviceInputCommitment(forgedCommitment, otherQuestion), false);

  // Verification rejects an advice status that differs from the receipt status.
  const mismatchedStatus = structuredClone(abstained) as unknown as { status: string; receipt: { status: string } };
  mismatchedStatus.receipt.status = 'recommended';
  assert.equal(verifyAdviceInputCommitment(mismatchedStatus as never, question), false);

  // Verification rejects an unknown status even when it matches the receipt.
  const forgedStatus = structuredClone(abstained) as unknown as { status: string; receipt: { status: string } };
  forgedStatus.status = 'custom';
  forgedStatus.receipt.status = 'custom';
  assert.equal(verifyAdviceInputCommitment(forgedStatus as never, question), false);

  // A changed snapshot block hash fails verification even when the snapshot digest is recomputed.
  const badBlockHash = structuredClone(abstained);
  badBlockHash.snapshot.blockHash = key('forged-block');
  badBlockHash.receipt.snapshotHash = adviceSnapshotHash(badBlockHash.snapshot, badBlockHash.receipt.version);
  assert.equal(verifyAdviceInputCommitment(badBlockHash, question), false);

  // A changed snapshot block number fails verification even when the snapshot digest is recomputed.
  const badBlockNumber = structuredClone(abstained);
  badBlockNumber.snapshot.blockNumber = 999n;
  badBlockNumber.receipt.snapshotHash = adviceSnapshotHash(badBlockNumber.snapshot, badBlockNumber.receipt.version);
  assert.equal(verifyAdviceInputCommitment(badBlockNumber, question), false);

  // A changed snapshot context hash fails verification even when the snapshot digest is recomputed.
  const badContextHash = structuredClone(abstained);
  badContextHash.snapshot.contextHash = key('forged-context');
  badContextHash.receipt.snapshotHash = adviceSnapshotHash(badContextHash.snapshot, badContextHash.receipt.version);
  assert.equal(verifyAdviceInputCommitment(badContextHash, question), false);

  // A changed snapshot fails verification against the original snapshotHash.
  const badSnapshotHash = structuredClone(abstained);
  badSnapshotHash.snapshot.requestId = 8n;
  assert.equal(verifyAdviceInputCommitment(badSnapshotHash, question), false);

  // An empty registry address is rejected even when snapshotHash and reasonHash are recomputed.
  const badRegistry = structuredClone(recommended);
  badRegistry.snapshot.registry = '' as Address;
  badRegistry.receipt.snapshotHash = adviceSnapshotHash(badRegistry.snapshot, badRegistry.receipt.version);
  badRegistry.reasonHash = adviceReceiptHash(badRegistry.receipt);
  assert.equal(verifyAdviceInputCommitment(badRegistry, question), false);
});

test('canonicalJsonStringify preserves lexicographical UTF-16 order for integer-index keys', () => {
  assert.equal(canonicalJsonStringify({ '10': 1, '2': 2 }), '{"10":1,"2":2}');
});

test('linkAdvice and verifyAdviceInputCommitment reject stripped or malformed advice envelopes', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const question = {
    input: input.input,
    instructions: input.instructions,
    choices: [
      { value: positive, description: 'Execute the accepted allocation.' },
      { value: pause, description: 'Pause.' },
    ],
  };
  const previous = await agent.advise(client, 7n, { id: 'model', model: 'fixture', choose: async () => ({ kind: 'abstain' }) }, input);
  if (previous.status !== 'abstained') throw new Error('Missing original abstention');
  const next = await agent.advise(
    client,
    7n,
    { id: 'review', model: 'explicit.v1', choose: async () => ({ kind: 'choice', choice: positive }) },
    { ...input, minimumConfidence: undefined, parentReceiptHash: adviceReceiptHash(previous.receipt) },
  );
  if (next.status !== 'recommended') throw new Error('Missing follow-up advice');

  assert.equal(verifyAdviceInputCommitment(previous, question), true);
  assert.equal(verifyAdviceInputCommitment(next, question), true);
  assert.equal(linkAdvice(previous, next).nextReceiptHash, next.reasonHash);

  const mutations: Array<(snap: Record<string, unknown>, rec: Record<string, unknown>) => void> = [
    (snap) => { delete snap.chainId; },
    (snap) => { snap.chainId = 0; },
    (snap) => { delete snap.appId; },
    (snap) => { delete snap.workflowKey; },
    (snap) => { delete snap.requestId; },
    (snap) => { snap.requestId = -1n; },
    (snap) => { snap.registry = 'not-an-address'; },
    (snap, rec) => { snap.blockNumber = -1n; rec.blockNumber = -1n; },
    (_snap, rec) => { rec.provider = ''; },
    (_snap, rec) => { rec.model = '   '; },
    (_snap, rec) => { rec.configurationId = ''; },
  ];

  for (const mutate of mutations) {
    const prev: Extract<DecisionAdvice, { status: 'abstained' }> = structuredClone(previous);
    const nxt: Extract<DecisionAdvice, { status: 'recommended' }> = structuredClone(next);
    mutate(prev.snapshot as unknown as Record<string, unknown>, prev.receipt as unknown as Record<string, unknown>);
    mutate(nxt.snapshot as unknown as Record<string, unknown>, nxt.receipt as unknown as Record<string, unknown>);
    prev.receipt.snapshotHash = adviceSnapshotHash(prev.snapshot, prev.receipt.version);
    nxt.receipt.snapshotHash = adviceSnapshotHash(nxt.snapshot, nxt.receipt.version);
    nxt.receipt.parentReceiptHash = adviceReceiptHash(prev.receipt);
    nxt.reasonHash = adviceReceiptHash(nxt.receipt);

    assert.throws(
      () => linkAdvice(prev, nxt),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
    );
    assert.equal(verifyAdviceInputCommitment(prev, question), false);
    assert.equal(verifyAdviceInputCommitment(nxt, question), false);
  }
});

test('parseAdvice and envelope checks enforce choice membership, status invariants, and probability keys', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const question = {
    input: input.input,
    instructions: input.instructions,
    choices: [
      { value: positive, description: 'Execute the accepted allocation.' },
      { value: pause, description: 'Pause.' },
    ],
  };

  const recommended = await agent.advise(
    client,
    7n,
    {
      id: 'synthetic',
      model: 'fixture.v1',
      choose: async () => ({ kind: 'choice', choice: positive, confidence: 0.9, probabilities: { [positive]: 0.9, [pause]: 0.1 } }),
    },
    input,
  );
  if (recommended.status !== 'recommended') throw new Error('Missing recommendation');
  assert.equal(parseAdvice(serializeAdvice(recommended)).status, 'recommended');

  const lowConfAbstain = await agent.advise(
    client,
    7n,
    { id: 'synthetic', model: 'fixture.v1', choose: async () => ({ kind: 'choice', choice: positive, confidence: 0.5 }) },
    input,
  );
  if (lowConfAbstain.status !== 'abstained') throw new Error('Missing low_confidence abstention');
  assert.equal(parseAdvice(serializeAdvice(lowConfAbstain)).status, 'abstained');

  const providerAbstain = await agent.advise(
    client,
    7n,
    { id: 'synthetic', model: 'fixture.v1', choose: async () => ({ kind: 'abstain' }) },
    input,
  );
  if (providerAbstain.status !== 'abstained') throw new Error('Missing provider abstention');
  assert.equal(parseAdvice(serializeAdvice(providerAbstain)).status, 'abstained');

  // Forged out-of-snapshot choice on an abstained receipt fails parseAdvice and envelope validation.
  const forgedAbstainChoice = structuredClone(lowConfAbstain);
  forgedAbstainChoice.receipt.choice = key('outside-option');
  assert.throws(() => parseAdvice(serializeAdvice(forgedAbstainChoice)), { code: 'invalid_advice' });
  assert.equal(verifyAdviceInputCommitment(forgedAbstainChoice, question), false);

  // Bogus probability keys fail parseAdvice and envelope validation for both statuses.
  const bogusRecProbs = structuredClone(recommended);
  bogusRecProbs.receipt.probabilities = { [positive]: 0.9, [key('bogus')]: 0.1 };
  bogusRecProbs.reasonHash = adviceReceiptHash(bogusRecProbs.receipt);
  assert.throws(() => parseAdvice(serializeAdvice(bogusRecProbs)), { code: 'invalid_advice' });
  assert.equal(verifyAdviceInputCommitment(bogusRecProbs, question), false);

  const bogusAbstainProbs = structuredClone(lowConfAbstain);
  bogusAbstainProbs.receipt.probabilities = { [key('bogus')]: 0.5 };
  assert.throws(() => parseAdvice(serializeAdvice(bogusAbstainProbs)), { code: 'invalid_advice' });
  assert.equal(verifyAdviceInputCommitment(bogusAbstainProbs, question), false);

  // Status vs choice/abstentionReason invariants are enforced by linkAdvice and verifyAdviceInputCommitment.
  const recWithReason = structuredClone(recommended);
  recWithReason.receipt.abstentionReason = 'low_confidence';
  recWithReason.reasonHash = adviceReceiptHash(recWithReason.receipt);
  assert.equal(verifyAdviceInputCommitment(recWithReason, question), false);

  const recWithoutChoice = structuredClone(recommended);
  delete recWithoutChoice.receipt.choice;
  recWithoutChoice.reasonHash = adviceReceiptHash(recWithoutChoice.receipt);
  assert.equal(verifyAdviceInputCommitment(recWithoutChoice, question), false);

  const abstainWithoutReason = structuredClone(providerAbstain);
  delete abstainWithoutReason.receipt.abstentionReason;
  assert.equal(verifyAdviceInputCommitment(abstainWithoutReason, question), false);

  const validFollowup = await agent.advise(
    client,
    7n,
    { id: 'review', model: 'explicit.v1', choose: async () => ({ kind: 'choice', choice: positive }) },
    { ...input, minimumConfidence: undefined, parentReceiptHash: adviceReceiptHash(forgedAbstainChoice.receipt) },
  );
  assert.throws(() => linkAdvice(forgedAbstainChoice, validFollowup), { code: 'invalid_advice' });
  assert.throws(() => linkAdvice(abstainWithoutReason, validFollowup), { code: 'invalid_advice' });
});

test('legacy choice providers preserve probabilities so minimumMargin works in advise', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);

  const openAI = openAIChoices({
    model: 'fixture-openai',
    create: async () => ({
      answers: [{
        type: 'choice',
        name: 'ava_option',
        choice: positive,
        confidence: 0.9,
        probabilities: [
          { value: positive, probability: 0.85 },
          { value: pause, probability: 0.15 },
        ],
      }],
    }),
  });
  const recommended = await agent.advise(client, 7n, openAI, { ...input, minimumMargin: 0.5 });
  assert.equal(recommended.status, 'recommended');
  if (recommended.status === 'recommended') {
    assert.deepEqual(recommended.receipt.probabilities, { [positive]: 0.85, [pause]: 0.15 });
  }

  const jev = jevChoices({
    model: 'fixture-jev',
    systemOne: async () => ({
      answers: {
        ava_option: {
          type: 'choice',
          choice: positive,
          confidence: 0.9,
          probabilities: { [positive]: 0.55, [pause]: 0.45 },
        },
      },
    }),
  });
  const abstained = await agent.advise(client, 7n, jev, { ...input, minimumMargin: 0.2 });
  assert.equal(abstained.status, 'abstained');
  if (abstained.status === 'abstained') {
    assert.equal(abstained.receipt.abstentionReason, 'low_margin');
    assert.deepEqual(abstained.receipt.probabilities, { [positive]: 0.55, [pause]: 0.45 });
  }
});

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === 'object') {
    Object.freeze(value);
    for (const key of Object.keys(value as Record<string, unknown>)) {
      deepFreeze((value as Record<string, unknown>)[key]);
    }
  }
  return value;
}

test('adviceReceiptHash and canonicalJsonStringify reject non-finite numbers across v1 and v2', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);

  for (const adviceVersion of ['ava.agent-advice.v1', 'ava.agent-advice.v2'] as const) {
    const recommended = await agent.advise(
      client,
      7n,
      { id: 'synthetic', model: 'fixture.v1', choose: async () => ({ kind: 'choice', choice: positive, confidence: 0.95 }) },
      { ...input, adviceVersion },
    );
    if (recommended.status !== 'recommended') throw new Error('Missing recommendation');

    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      const badConfidence = structuredClone(recommended.receipt);
      badConfidence.confidence = bad;
      assert.throws(
        () => adviceReceiptHash(badConfidence),
        (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
      );
      assert.throws(
        () => canonicalJsonStringify({ confidence: bad }),
        (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
      );
    }

    const badMinConf = structuredClone(recommended.receipt);
    badMinConf.minimumConfidence = Number.NaN;
    assert.throws(
      () => adviceReceiptHash(badMinConf),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
    );

    const badMinMargin = structuredClone(recommended.receipt);
    badMinMargin.minimumMargin = Number.POSITIVE_INFINITY;
    assert.throws(
      () => adviceReceiptHash(badMinMargin),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
    );
  }
});

test('verifyAdviceInputCommitment and linkAdvice enforce full parseAdvice invariants without mutating frozen advice', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const question = {
    input: input.input,
    instructions: input.instructions,
    choices: [
      { value: positive, description: 'Execute the accepted allocation.' },
      { value: pause, description: 'Pause.' },
    ],
  };

  const makePair = async (adviceVersion: 'ava.agent-advice.v1' | 'ava.agent-advice.v2') => {
    const previous = await agent.advise(
      client,
      7n,
      { id: 'model', model: 'fixture', choose: async () => ({ kind: 'abstain' }) },
      { ...input, adviceVersion },
    );
    if (previous.status !== 'abstained') throw new Error('Missing original abstention');
    const next = await agent.advise(
      client,
      7n,
      {
        id: 'review',
        model: 'explicit.v1',
        choose: async () => ({ kind: 'choice', choice: positive, confidence: 0.9, probabilities: { [positive]: 0.9, [pause]: 0.1 } }),
      },
      { ...input, adviceVersion, minimumConfidence: 0.8, minimumMargin: 0.1, parentReceiptHash: adviceReceiptHash(previous.receipt) },
    );
    if (next.status !== 'recommended') throw new Error('Missing follow-up advice');
    return { previous, next };
  };

  const maybeHash = (receipt: Extract<DecisionAdvice, { status: 'recommended' }>['receipt']): Hex | undefined => {
    try {
      return adviceReceiptHash(receipt);
    } catch {
      return undefined;
    }
  };

  for (const adviceVersion of ['ava.agent-advice.v1', 'ava.agent-advice.v2'] as const) {
    const { previous, next } = await makePair(adviceVersion);
    const frozenPrev = deepFreeze(structuredClone(previous));
    const frozenNext = deepFreeze(structuredClone(next));
    assert.equal(verifyAdviceInputCommitment(frozenPrev, question), true);
    assert.equal(verifyAdviceInputCommitment(frozenNext, question), true);
    assert.equal(linkAdvice(frozenPrev, frozenNext).nextReceiptHash, frozenNext.reasonHash);

    const receiptMutations: Array<{ label: string; mutate: (rec: Record<string, unknown>) => void }> = [
      { label: 'confidence NaN', mutate: rec => { rec.confidence = Number.NaN; } },
      { label: 'confidence Infinity', mutate: rec => { rec.confidence = Number.POSITIVE_INFINITY; } },
      { label: 'confidence -Infinity', mutate: rec => { rec.confidence = Number.NEGATIVE_INFINITY; } },
      { label: 'confidence 1.5', mutate: rec => { rec.confidence = 1.5; } },
      { label: 'confidence -0.5', mutate: rec => { rec.confidence = -0.5; } },
      { label: 'minimumConfidence NaN', mutate: rec => { rec.minimumConfidence = Number.NaN; } },
      { label: 'minimumMargin Infinity', mutate: rec => { rec.minimumMargin = Number.POSITIVE_INFINITY; } },
      { label: 'responseId 123', mutate: rec => { rec.responseId = 123; } },
      { label: 'servedModel empty', mutate: rec => { rec.servedModel = ''; } },
      { label: 'tiers bogus', mutate: rec => { rec.tiers = [{ bogus: true }]; } },
      { label: 'members bogus', mutate: rec => { rec.members = [{ bogus: true }]; } },
      { label: 'receipt evilExtra', mutate: rec => { rec.evilExtra = 'injected'; } },
      { label: 'receipt blockNumber string', mutate: rec => { rec.blockNumber = '42'; } },
    ];

    for (const { label, mutate } of receiptMutations) {
      const badNext = structuredClone(next);
      mutate(badNext.receipt as unknown as Record<string, unknown>);
      const recomputed = maybeHash(badNext.receipt);
      if (recomputed !== undefined) badNext.reasonHash = recomputed;
      assert.equal(verifyAdviceInputCommitment(badNext, question), false, `${adviceVersion} ${label} (next verify)`);
      assert.throws(
        () => linkAdvice(previous, badNext),
        (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
        `${adviceVersion} ${label} (next link)`,
      );

      const badPrev = structuredClone(previous);
      mutate(badPrev.receipt as unknown as Record<string, unknown>);
      const prevFollowup = structuredClone(next);
      const prevRecomputed = maybeHash(badPrev.receipt);
      if (prevRecomputed !== undefined) prevFollowup.receipt.parentReceiptHash = prevRecomputed;
      prevFollowup.reasonHash = adviceReceiptHash(prevFollowup.receipt);
      assert.equal(verifyAdviceInputCommitment(badPrev, question), false, `${adviceVersion} ${label} (prev verify)`);
      assert.throws(
        () => linkAdvice(badPrev, prevFollowup),
        (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
        `${adviceVersion} ${label} (prev link)`,
      );
    }

    // parentReceiptHash: zeroHash
    const zeroParentNext = structuredClone(next);
    zeroParentNext.receipt.parentReceiptHash = zeroHash;
    zeroParentNext.reasonHash = adviceReceiptHash(zeroParentNext.receipt);
    assert.equal(verifyAdviceInputCommitment(zeroParentNext, question), false);
    assert.throws(() => linkAdvice(previous, zeroParentNext), { code: 'invalid_advice' });

    // status: 'abstained' with forged reasonHash
    const forgedAbstainReasonHash = structuredClone(previous) as Record<string, unknown>;
    forgedAbstainReasonHash.reasonHash = `0x${'270f'.padStart(64, '0')}` as Hex;
    assert.equal(verifyAdviceInputCommitment(forgedAbstainReasonHash as never, question), false);
    assert.throws(() => linkAdvice(forgedAbstainReasonHash as never, next), { code: 'invalid_advice' });

    // extra keys on advice envelope, snapshot, actor, option, and usage; plus invalid usage and snapshot fields.
    const envelopeMutations: Array<{ label: string; mutate: (adv: Record<string, unknown>, snap: Record<string, unknown>) => void }> = [
      { label: 'advice evilExtra', mutate: adv => { adv.evilExtra = 'injected'; } },
      { label: 'advice usage evilExtra', mutate: adv => { adv.usage = { inputTokens: 1, evilExtra: 2 }; } },
      { label: 'advice usage negative', mutate: adv => { adv.usage = { inputTokens: -1 }; } },
      { label: 'snapshot evilExtra', mutate: (_adv, snap) => { snap.evilExtra = 'injected'; } },
      { label: 'snapshot actor evilExtra', mutate: (_adv, snap) => { (snap.actor as Record<string, unknown>).evilExtra = 'injected'; } },
      { label: 'snapshot actor invalid account', mutate: (_adv, snap) => { (snap.actor as Record<string, unknown>).account = 'not-an-address'; } },
      { label: 'snapshot option evilExtra', mutate: (_adv, snap) => { ((snap.options as Record<string, unknown>[])[0]!).evilExtra = 'injected'; } },
      { label: 'snapshot option negative notBefore', mutate: (_adv, snap) => { ((snap.options as Record<string, unknown>[])[0]!).notBefore = -1n; } },
      { label: 'snapshot option negative kind', mutate: (_adv, snap) => { ((snap.options as Record<string, unknown>[])[0]!).kind = -1; } },
      { label: 'snapshot negative packageId', mutate: (_adv, snap) => { snap.packageId = -1n; } },
      { label: 'snapshot negative supportRevision', mutate: (_adv, snap) => { snap.supportRevision = -1n; } },
      { label: 'snapshot negative lastDecisionId', mutate: (_adv, snap) => { snap.lastDecisionId = -1n; } },
    ];

    for (const { label, mutate } of envelopeMutations) {
      const badNext = structuredClone(next);
      mutate(badNext as unknown as Record<string, unknown>, badNext.snapshot as unknown as Record<string, unknown>);
      try {
        badNext.receipt.snapshotHash = adviceSnapshotHash(badNext.snapshot, badNext.receipt.version);
        badNext.reasonHash = adviceReceiptHash(badNext.receipt);
      } catch {
        // leave hashes untouched if snapshot cannot be hashed
      }
      assert.equal(verifyAdviceInputCommitment(badNext, question), false, `${adviceVersion} ${label} (verify)`);
      assert.throws(
        () => linkAdvice(previous, badNext),
        (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice',
        `${adviceVersion} ${label} (link)`,
      );
    }

    // Stringified bigint fields in memory must be rejected (coercion only applies in parseAdvice).
    const stringSnapNext = structuredClone(next) as unknown as {
      snapshot: Record<string, unknown>;
      receipt: Record<string, unknown>;
      reasonHash: Hex;
    };
    stringSnapNext.snapshot.blockNumber = '42';
    stringSnapNext.receipt.blockNumber = '42';
    stringSnapNext.receipt.snapshotHash = adviceSnapshotHash(stringSnapNext.snapshot as never, adviceVersion);
    stringSnapNext.reasonHash = adviceReceiptHash(stringSnapNext.receipt as never);
    assert.equal(verifyAdviceInputCommitment(stringSnapNext as never, question), false);
    assert.throws(() => linkAdvice(previous, stringSnapNext as never), { code: 'invalid_advice' });
  }
});

test('in-flight mutation of advice during buildCommand snapshot RPC cannot tamper with choice or reasonHash', async () => {
  const { client, state } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const advice = await agent.advise(
    client,
    7n,
    { id: 'synthetic', model: 'fixture.v1', choose: async () => ({ kind: 'choice', choice: positive, confidence: 0.95 }) },
    input,
  );
  assert.equal(advice.status, 'recommended');
  if (advice.status !== 'recommended') throw new Error('Missing recommendation');
  const originalReasonHash = advice.reasonHash;

  for (const field of ['choice', 'reasonHash', 'contextHash'] as const) {
    const mutable = structuredClone(advice);
    let release!: () => void;
    let entered!: () => void;
    state.hold = new Promise<void>(resolve => { release = resolve; });
    const started = new Promise<void>(resolve => { entered = resolve; });
    state.entered = entered;
    try {
      const pending = agent.buildCommand(client, mutable, 11n);
      await started;
      if (field === 'choice') {
        mutable.receipt.choice = pause;
        mutable.reasonHash = adviceReceiptHash(mutable.receipt);
      } else if (field === 'reasonHash') {
        mutable.reasonHash = key('tampered-reason');
      } else {
        mutable.snapshot.contextHash = key('tampered-context');
      }
      release();
      const command = await pending;
      assert.equal(command.to, address(20), field);
      assert.deepEqual(
        decodeFunctionData({ abi: decisionsAbi, data: command.data }),
        { functionName: 'choose', args: [7n, positive, 11n, 0n, actor.roleKey, actor.authorityId, originalReasonHash] },
        field,
      );
    } finally {
      release();
      state.hold = undefined;
      state.entered = () => {};
    }
  }
});

test('verifyAdviceInputCommitment rejects mismatched choice keys or order even when inputCommitment matches', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const advice = await agent.advise(
    client,
    7n,
    { id: 'synthetic', model: 'fixture.v1', choose: async () => ({ kind: 'choice', choice: positive, confidence: 0.95 }) },
    input,
  );
  assert.equal(advice.status, 'recommended');
  if (advice.status !== 'recommended') throw new Error('Missing recommendation');

  const { keccak256: k256 } = await import('viem');
  const utf8 = new TextEncoder();
  const digest = (val: unknown) => k256(utf8.encode(JSON.stringify(val, (_, item) => typeof item === 'bigint' ? item.toString() : item)));
  for (const badChoices of [
    [{ value: pause, description: 'Pause.' }, { value: positive, description: 'Execute the accepted allocation.' }],
    [{ value: positive, description: 'Execute the accepted allocation.' }],
    [{ value: key('foreign'), description: 'Foreign.' }, { value: pause, description: 'Pause.' }],
  ]) {
    const forgedQuestion = { input: input.input, instructions: input.instructions, choices: badChoices };
    const forged: typeof advice = structuredClone(advice);
    forged.receipt.inputCommitment = digest([forged.receipt.salt, forgedQuestion]);
    forged.reasonHash = adviceReceiptHash(forged.receipt);
    assert.equal(verifyAdviceInputCommitment(forged, forgedQuestion), false);
  }
});

test('buildCommand fails fast at 0 RPCs when snapshot chainId, registry, or actor mismatches agent', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const advice = await agent.advise(
    client,
    7n,
    { id: 'synthetic', model: 'fixture.v1', choose: async () => ({ kind: 'choice', choice: positive, confidence: 0.95 }) },
    input,
  );
  assert.equal(advice.status, 'recommended');
  if (advice.status !== 'recommended') throw new Error('Missing recommendation');

  let rpcCalls = 0;
  const countingClient = {
    getChainId: async () => { rpcCalls++; return 31337; },
    getBlock: async () => { rpcCalls++; throw new Error('unexpected getBlock'); },
    request: async () => { rpcCalls++; throw new Error('unexpected request'); },
  } as unknown as Parameters<AvaDecisionAgent['buildCommand']>[0];

  for (const [label, change] of [
    ['chainId', { chainId: 1 }],
    ['registry', { registry: address(99) }],
    ['actor.account', { actor: { ...actor, account: address(99) } }],
    ['actor.roleKey', { actor: { ...actor, roleKey: key('other-role') } }],
    ['actor.authorityId', { actor: { ...actor, authorityId: key('other-auth') } }],
  ] as const) {
    const forged = structuredClone(advice);
    Object.assign(forged.snapshot, change);
    forged.receipt.snapshotHash = adviceSnapshotHash(forged.snapshot, forged.receipt.version);
    forged.reasonHash = adviceReceiptHash(forged.receipt);
    await assert.rejects(
      () => agent.buildCommand(countingClient, forged, 11n),
      (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice' && e.message === 'Stale or modified agent advice',
      label,
    );
    assert.equal(rpcCalls, 0, `${label} mismatch must fail before any RPC`);
  }
});

test('parseAdvice rejects duplicate option keys in snapshot', async () => {
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  const advice = await agent.advise(
    client,
    7n,
    { id: 'synthetic', model: 'fixture.v1', choose: async () => ({ kind: 'choice', choice: positive, confidence: 0.95 }) },
    input,
  );
  const dup = structuredClone(advice);
  if (dup.status !== 'recommended') throw new Error('Missing recommendation');
  dup.snapshot.options = [...dup.snapshot.options, { ...dup.snapshot.options[0]! }];
  dup.receipt.snapshotHash = adviceSnapshotHash(dup.snapshot, dup.receipt.version);
  dup.reasonHash = adviceReceiptHash(dup.receipt);
  assert.throws(
    () => parseAdvice(serializeAdvice(dup)),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice' && e.message === 'Duplicate decision option key',
  );
  const dupCase = structuredClone(advice);
  if (dupCase.status !== 'recommended') throw new Error('Missing recommendation');
  dupCase.snapshot.options = [
    ...dupCase.snapshot.options,
    {
      ...dupCase.snapshot.options[0]!,
      key: `0x${dupCase.snapshot.options[0]!.key.slice(2).toUpperCase()}` as Hex,
    },
  ];
  dupCase.receipt.snapshotHash = adviceSnapshotHash(dupCase.snapshot, dupCase.receipt.version);
  dupCase.reasonHash = adviceReceiptHash(dupCase.receipt);
  assert.throws(
    () => parseAdvice(serializeAdvice(dupCase)),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'invalid_advice' && e.message === 'Duplicate decision option key',
  );
});

test('advise uses monotonic clock when Date.now jumps backwards', async t => {
  let monoNow = 100;
  let wallNow = 1_700_000_000_000;
  t.mock.method(performance, 'now', () => monoNow);
  t.mock.method(Date, 'now', () => wallNow);
  const { client } = rpc();
  const agent = new AvaDecisionAgent(extensions, actor);
  let providerCalls = 0;
  const origSnapshot = (agent as unknown as { snapshot: (...args: unknown[]) => Promise<unknown> }).snapshot;
  (agent as unknown as { snapshot: (...args: unknown[]) => Promise<unknown> }).snapshot = async (...args: unknown[]) => {
    const snap = await origSnapshot.apply(agent, args);
    monoNow += 80;
    wallNow -= 60_000;
    return snap;
  };
  await assert.rejects(
    () => agent.advise(
      client,
      7n,
      {
        id: 'synthetic',
        model: 'fixture.v1',
        choose: async () => { providerCalls += 1; return { kind: 'choice', choice: positive, confidence: 1 }; },
      },
      { ...input, timeoutMs: 50 },
    ),
    (e: unknown) => e instanceof AvaAgentError && e.code === 'timeout',
  );
  assert.equal(providerCalls, 0);
});
