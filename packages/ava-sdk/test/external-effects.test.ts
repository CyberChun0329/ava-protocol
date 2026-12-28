import assert from 'node:assert/strict';
import { test } from 'node:test';
import { encodeAbiParameters, keccak256, stringToHex, zeroAddress, zeroHash, type Address, type Hex } from 'viem';
import {
  EFFECT_IDEMPOTENCY_DOMAIN,
  ExternalEffectError,
  FencedExecutionAdapter,
  FencedExecutionError,
  InMemoryFencedExecutionStore,
  SplitReportKind,
  classifyExternalEffectOutcome,
  deriveEffectIdempotencyKey,
  deriveEffectReportHash,
  isFreezingSplitReportKind,
  runFencedExternalEffect,
  validateExternalEffectDescriptor,
  type AttemptReportInput,
  type CompletionRecordInput,
  type ExternalEffectDescriptor,
  type FencedExecutionDriver,
  type FencedExecutionStore,
  type FencedRequestRecord,
} from '../src/index.ts';

const REQUESTS_ADDR = '0x1111111111111111111111111111111111111111' as Address;
const ALLOCATOR_ADDR = '0x2222222222222222222222222222222222222222' as Address;
const EXECUTOR_ADDR = '0x3333333333333333333333333333333333333333' as Address;
const REVIEWER_ADDR = '0x4444444444444444444444444444444444444444' as Address;
const APP_ID = keccak256(stringToHex('ava.test.external-effects.app'));
const RESPONSE_CLASS = keccak256(stringToHex('ava.test.payout.v1'));
const PARAMETERS_HASH = keccak256(stringToHex('{"recipient":"0xabc","amount":"100"}'));
const EFFECT_HASH_1 = keccak256(stringToHex('external-receipt-001'));
const EFFECT_HASH_2 = keccak256(stringToHex('external-receipt-002'));
const TX_HASH_1 = keccak256(stringToHex('tx-001'));

function baseDescriptor(overrides: Partial<ExternalEffectDescriptor> = {}): ExternalEffectDescriptor {
  return {
    chainId: 31337,
    requestsAddress: REQUESTS_ADDR,
    appId: APP_ID,
    requestId: 42n,
    responseClass: RESPONSE_CLASS,
    parametersHash: PARAMETERS_HASH,
    compensability: 'Compensable',
    riskTier: 'High',
    externalTarget: 'https://mediated.example.internal/payouts',
    ...overrides,
  };
}

test('SplitReportKind matches AVAExecutionLifecycle.ReportKind and freeze classification', () => {
  assert.equal(SplitReportKind.None, 0);
  assert.equal(SplitReportKind.FailedNoEffect, 1);
  assert.equal(SplitReportKind.PartialEffect, 2);
  assert.equal(SplitReportKind.OutcomeUnknown, 3);
  assert.equal(SplitReportKind.ContradictoryEffect, 4);

  assert.equal(isFreezingSplitReportKind(SplitReportKind.None), false);
  assert.equal(isFreezingSplitReportKind(SplitReportKind.FailedNoEffect), false);
  assert.equal(isFreezingSplitReportKind(SplitReportKind.PartialEffect), true);
  assert.equal(isFreezingSplitReportKind(SplitReportKind.OutcomeUnknown), true);
  assert.equal(isFreezingSplitReportKind(SplitReportKind.ContradictoryEffect), true);
});

test('effect keys are deterministic within a domain and reject invalid inputs', () => {
  const input = {
    chainId: 31337,
    requestsAddress: '0xaAaAaAaaAaAaAaaAaAAAAAAAAaaaAaAaAaaAaaAa' as Address,
    appId: APP_ID,
    requestId: 7n,
    attemptId: 1n,
    responseClass: RESPONSE_CLASS,
    parametersHash: PARAMETERS_HASH,
  };
  const key1 = deriveEffectIdempotencyKey(input);
  const keyLower = deriveEffectIdempotencyKey({
    ...input,
    requestsAddress: input.requestsAddress.toLowerCase() as Address,
    appId: APP_ID.toUpperCase().replace('0X', '0x') as Hex,
  });
  const manual = keccak256(
    encodeAbiParameters(
      [
        { type: 'bytes32' },
        { type: 'uint256' },
        { type: 'address' },
        { type: 'bytes32' },
        { type: 'uint256' },
        { type: 'uint256' },
        { type: 'bytes32' },
        { type: 'bytes32' },
      ],
      [
        EFFECT_IDEMPOTENCY_DOMAIN,
        BigInt(input.chainId),
        input.requestsAddress,
        input.appId,
        input.requestId,
        input.attemptId,
        input.responseClass,
        input.parametersHash,
      ],
    ),
  );
  assert.equal(key1, manual);
  assert.equal(key1, keyLower);

  // Changing any bound field changes the idempotency key.
  assert.notEqual(key1, deriveEffectIdempotencyKey({ ...input, chainId: 1 }));
  assert.notEqual(key1, deriveEffectIdempotencyKey({ ...input, requestsAddress: REQUESTS_ADDR }));
  assert.notEqual(key1, deriveEffectIdempotencyKey({ ...input, appId: keccak256(stringToHex('other-app')) }));
  assert.notEqual(key1, deriveEffectIdempotencyKey({ ...input, requestId: 8n }));
  assert.notEqual(key1, deriveEffectIdempotencyKey({ ...input, attemptId: 2n }));
  assert.notEqual(key1, deriveEffectIdempotencyKey({ ...input, responseClass: keccak256(stringToHex('other-class')) }));
  assert.notEqual(key1, deriveEffectIdempotencyKey({ ...input, parametersHash: keccak256(stringToHex('other-params')) }));

  // Reject invalid fields, forbidden zero values and out-of-range IDs.
  assert.throws(() => deriveEffectIdempotencyKey({ ...input, chainId: 0 }));
  assert.throws(() => deriveEffectIdempotencyKey({ ...input, chainId: -5 }));
  assert.throws(() => deriveEffectIdempotencyKey({ ...input, chainId: 1.5 }));
  assert.throws(() => deriveEffectIdempotencyKey({ ...input, requestsAddress: zeroAddress }));
  assert.throws(() => deriveEffectIdempotencyKey({ ...input, appId: zeroHash }));
  assert.throws(() => deriveEffectIdempotencyKey({ ...input, requestId: 0n }));
  assert.throws(() => deriveEffectIdempotencyKey({ ...input, requestId: (1n << 64n) }));
  assert.throws(() => deriveEffectIdempotencyKey({ ...input, attemptId: 0n }));
  assert.throws(() => deriveEffectIdempotencyKey({ ...input, attemptId: (1n << 64n) }));
  assert.throws(() => deriveEffectIdempotencyKey({ ...input, responseClass: zeroHash }));
  assert.throws(() => deriveEffectIdempotencyKey({ ...input, parametersHash: zeroHash }));

  for (const fields of [
    { compensability: 'Unknown' }, { compensability: ['Compensable'] }, { riskTier: ['High'] },
  ]) {
    assert.throws(
      () => validateExternalEffectDescriptor({ ...baseDescriptor(), ...fields } as ExternalEffectDescriptor),
      (error: unknown) => error instanceof FencedExecutionError && error.code === 'invalid_descriptor',
    );
  }
});

test('crashes, timeouts and failures without proof leave the external outcome unknown', () => {
  const idempotencyKey = deriveEffectIdempotencyKey({
    chainId: 31337,
    requestsAddress: REQUESTS_ADDR,
    appId: APP_ID,
    requestId: 1n,
    attemptId: 1n,
    responseClass: RESPONSE_CLASS,
    parametersHash: PARAMETERS_HASH,
  });

  // Valid Completed
  const completed = classifyExternalEffectOutcome(
    { status: 'completed', effectHash: EFFECT_HASH_1, externalReceiptId: 'ext-1' },
    { idempotencyKey },
  );
  assert.deepEqual(completed, {
    kind: 'Completed',
    effectHash: EFFECT_HASH_1,
    externalReceiptId: 'ext-1',
  });

  // A completion with no effect hash is classified as OutcomeUnknown.
  const zeroCompleted = classifyExternalEffectOutcome(
    { status: 'completed', effectHash: zeroHash },
    { idempotencyKey },
  );
  assert.equal(zeroCompleted.kind, 'OutcomeUnknown');
  assert.notEqual(zeroCompleted.reportHash, zeroHash);

  // Explicit proven FailedNoEffect -> FailedNoEffect
  const noEffect = classifyExternalEffectOutcome(
    { status: 'failed_no_effect', provenNoEffect: true, reason: 'pre-commit validation rejected' },
    { idempotencyKey },
  );
  assert.equal(noEffect.kind, 'FailedNoEffect');
  assert.equal(noEffect.provenNoEffect, true);
  assert.notEqual(noEffect.reportHash, zeroHash);

  // A claim of no effect without proof is classified as OutcomeUnknown.
  const unprovenNoEffect = classifyExternalEffectOutcome(
    { status: 'failed_no_effect', provenNoEffect: false, reason: 'guessed failure' },
    { idempotencyKey },
  );
  assert.equal(unprovenNoEffect.kind, 'OutcomeUnknown');

  // Exceptions, timeouts and unrecognized responses leave the outcome unknown.
  for (const fault of [
    new Error('ECONNRESET while waiting for bank gateway'),
    new DOMException('Request timed out', 'TimeoutError'),
    { error: new Error('process crash') },
    { error: 'network reset' },
    null,
    undefined,
    { status: 'unexpected_status' },
  ]) {
    const out = classifyExternalEffectOutcome(fault, { idempotencyKey });
    assert.equal(out.kind, 'OutcomeUnknown');
    assert.notEqual(out.reportHash, zeroHash);
  }

  // Explicit ExternalEffectError.noEffect -> FailedNoEffect
  const explicitErr = classifyExternalEffectOutcome(
    { error: ExternalEffectError.noEffect('rejected before dispatch') },
    { idempotencyKey },
  );
  assert.equal(explicitErr.kind, 'FailedNoEffect');

  // A JavaScript driver can alter an error after construction.
  const changedError = Object.assign(ExternalEffectError.noEffect('unknown'), { provenNoEffect: 'false' });
  assert.equal(classifyExternalEffectOutcome({ error: changedError }, { idempotencyKey }).kind, 'OutcomeUnknown');

  // Probe overrides ambiguous transport error when explicit proof exists
  const probedNoEffect = classifyExternalEffectOutcome(
    {
      error: new Error('socket closed'),
      probe: { state: 'confirmed_no_effect', provenNoEffect: true, reason: 'ledger confirmed absent' },
    },
    { idempotencyKey },
  );
  assert.equal(probedNoEffect.kind, 'FailedNoEffect');

  // A probe must supply provenNoEffect to establish that nothing happened.
  const probedUnproven = classifyExternalEffectOutcome(
    {
      error: new Error('socket closed'),
      probe: { state: 'confirmed_no_effect', provenNoEffect: false },
    },
    { idempotencyKey },
  );
  assert.equal(probedUnproven.kind, 'OutcomeUnknown');

  // Partial & contradictory probes
  assert.equal(
    classifyExternalEffectOutcome(
      { error: new Error('half-written'), probe: { state: 'confirmed_partial_effect' } },
      { idempotencyKey },
    ).kind,
    'PartialEffect',
  );
  assert.equal(
    classifyExternalEffectOutcome(
      { error: new Error('split brain'), probe: { state: 'contradictory' } },
      { idempotencyKey },
    ).kind,
    'ContradictoryEffect',
  );
  assert.equal(
    classifyExternalEffectOutcome(
      { error: new Error('response lost'), probe: { state: 'confirmed_completed', effectHash: EFFECT_HASH_2 } },
      { idempotencyKey },
    ).kind,
    'Completed',
  );
});

test('a completed attempt retains its original target and blocks duplicate execution', async () => {
  const events: string[] = [];
  let recordedCompletion: CompletionRecordInput | undefined;
  let externalCalls = 0;

  const driver: FencedExecutionDriver = {
    async checkSupport(input) {
      events.push('checkSupport');
      assert.equal(input.externalTarget, descriptor.externalTarget);
      return { usable: true };
    },
    async beginAttempt() {
      events.push('beginAttempt');
      return { attemptId: 1n };
    },
    async executeExternal(ctx) {
      events.push('executeExternal');
      assert.equal(ctx.descriptor.externalTarget, descriptor.externalTarget);
      externalCalls += 1;
      assert.equal(ctx.attemptId, 1n);
      assert.equal(
        ctx.idempotencyKey,
        deriveEffectIdempotencyKey({ ...ctx.descriptor, attemptId: 1n }),
      );
      return { status: 'completed', effectHash: EFFECT_HASH_1, externalReceiptId: 'wire-99' };
    },
    async recordCompletion(input) {
      events.push('recordCompletion');
      recordedCompletion = input;
      return { txHash: TX_HASH_1 };
    },
    async reportAttempt() {
      throw new Error('reportAttempt should not be called on Completed');
    },
  };

  const adapter = new FencedExecutionAdapter();
  const descriptor = baseDescriptor();
  let target = descriptor.externalTarget;
  const { externalTarget: _, ...rest } = descriptor;
  const submitted = Object.assign(Object.create({ get externalTarget() { return target; } }), rest);
  const pending = runFencedExternalEffect(submitted, driver, { adapter });
  target = 'different target';
  submitted.requestId++;
  submitted.parametersHash = TX_HASH_1;
  const res = await pending;
  assert.equal(recordedCompletion?.requestId, descriptor.requestId);
  assert.equal(res.idempotencyKey, deriveEffectIdempotencyKey({ ...descriptor, attemptId: 1n }));
  assert.equal(adapter.getState(submitted).status, 'idle');

  assert.deepEqual(events, ['checkSupport', 'beginAttempt', 'executeExternal', 'recordCompletion']);
  assert.equal(res.status, 'completed');
  assert.equal(res.outcome.kind, 'Completed');
  assert.equal(res.attemptId, 1n);
  assert.equal(res.frozen, false);
  assert.equal(res.retryAdmissible, false);
  assert.equal(res.requiresIndependentCorrection, false);
  assert.equal(res.txHash, TX_HASH_1);
  assert.equal(res.pendingFinalization, null);
  assert.equal(recordedCompletion?.effectHash, EFFECT_HASH_1);
  assert.equal(recordedCompletion?.idempotencyKey, res.idempotencyKey);
  assert.equal(adapter.isIdempotencyKeyUsed(res.idempotencyKey), true);

  // A completed request cannot start a second external call.
  await assert.rejects(
    () => adapter.execute(descriptor, driver),
    (err: unknown) => err instanceof FencedExecutionError && err.code === 'request_already_completed',
  );
  assert.equal(externalCalls, 1);
});

test('FailedNoEffect -> refuses silent retry -> succeeds on attempt #2 after explicit recovery authorisation', async () => {
  const reads = { keys: 0, recoveries: 0 };
  class Store extends InMemoryFencedExecutionStore {
    hasIdempotencyKey(key: Hex) { reads.keys++; return super.hasIdempotencyKey(key); }
    hasConsumedRecovery(key: string, id: bigint) { reads.recoveries++; return super.hasConsumedRecovery(key, id); }
  }
  const adapter = new FencedExecutionAdapter(new Store());
  const descriptor = baseDescriptor({ requestId: 100n });
  let nextAttemptId = 1n;
  let externalCalls = 0;
  const reported: AttemptReportInput[] = [];
  const seenKeys: Hex[] = [];

  const driver: FencedExecutionDriver = {
    async checkSupport() {
      return { usable: true };
    },
    async beginAttempt({ recovery }) {
      const attemptId = nextAttemptId++;
      return { attemptId, ...(recovery ? { recoveryId: recovery.recoveryId } : {}) };
    },
    async executeExternal(ctx) {
      externalCalls += 1;
      seenKeys.push(ctx.idempotencyKey);
      if (ctx.attemptId === 1n) {
        return {
          status: 'failed_no_effect',
          provenNoEffect: true,
          reason: 'downstream preflight nonce rejected before mutation',
        };
      }
      return { status: 'completed', effectHash: EFFECT_HASH_2 };
    },
    async recordCompletion() {
      return { txHash: TX_HASH_1 };
    },
    async reportAttempt(input) {
      reported.push(input);
      return { reportId: 11n, txHash: TX_HASH_1 };
    },
  };

  // Attempt #1: FailedNoEffect
  const res1 = await adapter.execute(descriptor, driver);
  assert.equal(res1.status, 'failed_no_effect');
  assert.equal(res1.outcome.kind, 'FailedNoEffect');
  assert.equal(res1.attemptId, 1n);
  assert.equal(res1.reportId, 11n);
  assert.equal(res1.frozen, false);
  assert.equal(res1.retryAdmissible, true);
  assert.equal(res1.requiresIndependentCorrection, false);
  assert.equal(reported.length, 1);
  assert.equal(reported[0]!.kind, SplitReportKind.FailedNoEffect);

  // A retry requires recovery authorization.
  await assert.rejects(
    () => adapter.execute(descriptor, driver),
    (err: unknown) =>
      err instanceof FencedExecutionError
      && err.code === 'recovery_authorisation_required'
      && err.retryAdmissible === true,
  );
  assert.equal(externalCalls, 1);

  // Reject the wrong report ID or authorization from the allocator or executor.
  await assert.rejects(
    () =>
      adapter.execute(descriptor, driver, {
        recovery: { recoveryId: 5n, expectedReportId: 999n, authoriser: REVIEWER_ADDR },
      }),
    (err: unknown) => err instanceof FencedExecutionError && err.code === 'invalid_recovery_authorisation',
  );
  await assert.rejects(
    () =>
      adapter.execute(descriptor, driver, {
        allocator: ALLOCATOR_ADDR,
        executor: EXECUTOR_ADDR,
        recovery: { recoveryId: 5n, expectedReportId: 11n, authoriser: ALLOCATOR_ADDR },
      }),
    (err: unknown) => err instanceof FencedExecutionError && err.code === 'invalid_recovery_authorisation',
  );
  await assert.rejects(
    () =>
      adapter.execute(descriptor, driver, {
        allocator: ALLOCATOR_ADDR,
        executor: EXECUTOR_ADDR,
        recovery: { recoveryId: 5n, expectedReportId: 11n, authoriser: EXECUTOR_ADDR },
      }),
    (err: unknown) => err instanceof FencedExecutionError && err.code === 'invalid_recovery_authorisation',
  );
  assert.equal(externalCalls, 1);

  // An authorized retry uses a new attempt ID and idempotency key.
  const res2 = await adapter.execute(descriptor, driver, {
    allocator: ALLOCATOR_ADDR,
    executor: EXECUTOR_ADDR,
    recovery: Object.create({ recoveryId: 5n, expectedReportId: 11n, get authoriser() { return REVIEWER_ADDR; } }),
  });
  assert.equal(res2.status, 'completed');
  assert.equal(res2.attemptId, 2n);
  assert.notEqual(res2.idempotencyKey, res1.idempotencyKey);
  assert.equal(externalCalls, 2);
  assert.equal(seenKeys.length, 2);
  assert.notEqual(seenKeys[0], seenKeys[1]);
  assert.deepEqual(reads, { keys: 2, recoveries: 1 });
});

test('consumed recoveryId cannot be reused across multiple FailedNoEffect retries', async () => {
  const adapter = new FencedExecutionAdapter();
  const descriptor = baseDescriptor({ requestId: 101n });
  let nextAttempt = 1n;
  let nextReport = 20n;

  const driver: FencedExecutionDriver = {
    async checkSupport() {
      return { usable: true };
    },
    async beginAttempt({ recovery }) {
      return { attemptId: nextAttempt++, ...(recovery ? { recoveryId: recovery.recoveryId } : {}) };
    },
    async executeExternal() {
      return { status: 'failed_no_effect', provenNoEffect: true, reason: 'pre-dispatch check failed' };
    },
    async recordCompletion() {},
    async reportAttempt() {
      return { reportId: nextReport++ };
    },
  };

  const first = await adapter.execute(descriptor, driver);
  assert.equal(first.reportId, 20n);

  const second = await adapter.execute(descriptor, driver, {
    recovery: { recoveryId: 7n, expectedReportId: 20n, authoriser: REVIEWER_ADDR },
  });
  assert.equal(second.reportId, 21n);

  // Reject reuse of recovery ID 7.
  await assert.rejects(
    () =>
      adapter.execute(descriptor, driver, {
        recovery: { recoveryId: 7n, expectedReportId: 21n, authoriser: REVIEWER_ADDR },
      }),
    (err: unknown) => err instanceof FencedExecutionError && err.code === 'recovery_already_consumed',
  );
});

test('PartialEffect, OutcomeUnknown (including unhandled crash/timeout), and ContradictoryEffect permanently freeze retries', async () => {
  const cases: readonly {
    readonly label: string;
    readonly requestId: bigint;
    readonly expectedKind: SplitReportKind;
    readonly run: () => Promise<never | { readonly status: 'partial_effect' | 'outcome_unknown' | 'contradictory_effect'; readonly reason: string }>;
  }[] = [
    {
      label: 'PartialEffect',
      requestId: 201n,
      expectedKind: SplitReportKind.PartialEffect,
      run: async () => ({ status: 'partial_effect', reason: '2 of 3 legs settled' }),
    },
    {
      label: 'A string cannot prove that the external effect was absent',
      requestId: 205n,
      expectedKind: SplitReportKind.OutcomeUnknown,
      run: async () => {
        throw new ExternalEffectError('unknown', { provenNoEffect: 'false' as unknown as boolean });
      },
    },
    {
      label: 'OutcomeUnknown via simulated crash',
      requestId: 202n,
      expectedKind: SplitReportKind.OutcomeUnknown,
      run: async () => {
        throw new Error('ECONNRESET mid-settlement');
      },
    },
    {
      label: 'OutcomeUnknown via simulated timeout',
      requestId: 203n,
      expectedKind: SplitReportKind.OutcomeUnknown,
      run: async () => {
        throw new DOMException('Gateway timed out', 'TimeoutError');
      },
    },
    {
      label: 'ContradictoryEffect',
      requestId: 204n,
      expectedKind: SplitReportKind.ContradictoryEffect,
      run: async () => ({ status: 'contradictory_effect', reason: 'conflicting receipts observed' }),
    },
  ];

  for (const tc of cases) {
    const adapter = new FencedExecutionAdapter();
    const descriptor = baseDescriptor({ requestId: tc.requestId, compensability: 'Irreversible' });
    let externalCalls = 0;
    const reports: AttemptReportInput[] = [];

    const driver: FencedExecutionDriver = {
      async checkSupport() {
        return { usable: true };
      },
      async beginAttempt() {
        return { attemptId: 1n };
      },
      async executeExternal() {
        externalCalls += 1;
        return tc.run();
      },
      async recordCompletion() {
        throw new Error('recordCompletion must not be called for freezing outcomes');
      },
      async reportAttempt(input) {
        reports.push(input);
        return { reportId: 50n };
      },
      async probeExternalState() {
        throw new Error('probe also failed');
      },
    };

    const res = await adapter.execute(descriptor, driver);
    assert.equal(res.status, 'frozen', `${tc.label} must freeze`);
    assert.equal(res.frozen, true, `${tc.label} must set frozen=true`);
    assert.equal(res.retryAdmissible, false, `${tc.label} must set retryAdmissible=false`);
    assert.equal(res.requiresIndependentCorrection, true, `${tc.label} must require independent correction`);
    assert.equal(reports.length, 1);
    assert.equal(reports[0]!.kind, tc.expectedKind);
    assert.notEqual(reports[0]!.reportHash, zeroHash);

    // Reject retries of the frozen request, including those with a forged authorization.
    await assert.rejects(
      () => adapter.execute(descriptor, driver),
      (err: unknown) =>
        err instanceof FencedExecutionError
        && err.code === 'request_frozen'
        && err.frozen === true
        && err.retryAdmissible === false
        && err.requiresIndependentCorrection === true,
    );
    await assert.rejects(
      () =>
        adapter.execute(descriptor, driver, {
          recovery: { recoveryId: 99n, expectedReportId: 50n, authoriser: REVIEWER_ADDR },
        }),
      (err: unknown) => err instanceof FencedExecutionError && err.code === 'request_frozen',
    );
    assert.equal(externalCalls, 1, `${tc.label} must never re-invoke executeExternal after freeze`);
  }
});

test('a failed on-chain report leaves finalisation pending and blocks a second external effect', async () => {
  const adapter = new FencedExecutionAdapter();
  const descriptor = baseDescriptor({ requestId: 301n });
  let beginCalls = 0;
  let externalCalls = 0;
  let reportCalls = 0;
  let rpcHealthy = false;

  const driver: FencedExecutionDriver = {
    async checkSupport() {
      return { usable: true };
    },
    async beginAttempt() {
      beginCalls += 1;
      return { attemptId: BigInt(beginCalls) };
    },
    async executeExternal() {
      externalCalls += 1;
      throw new Error('downstream timeout');
    },
    async recordCompletion() {
      throw new Error('should not call recordCompletion');
    },
    async reportAttempt(input) {
      reportCalls += 1;
      if (!rpcHealthy) throw new Error('RPC 503 unavailable');
      assert.equal(input.kind, SplitReportKind.OutcomeUnknown);
      return { reportId: 77n, txHash: TX_HASH_1 };
    },
  };

  // Attempt #1 crashes externally AND on-chain reportAttempt fails due to RPC outage.
  const pendingRes = await adapter.execute(descriptor, driver);
  assert.equal(pendingRes.status, 'pending_finalization');
  assert.equal(pendingRes.frozen, true);
  assert.equal(pendingRes.retryAdmissible, false);
  assert.equal(pendingRes.requiresIndependentCorrection, true);
  assert.ok(pendingRes.pendingFinalization !== null);
  assert.equal(pendingRes.pendingFinalization.finalizationType, 'report');
  assert.equal(pendingRes.pendingFinalization.reportKind, SplitReportKind.OutcomeUnknown);
  assert.match(pendingRes.finalizationError ?? '', /RPC 503/);

  // While reporting is pending, execute refuses to begin a new attempt or call the external system.
  await assert.rejects(
    () => adapter.execute(descriptor, driver),
    (err: unknown) =>
      err instanceof FencedExecutionError
      && err.code === 'pending_finalization_required'
      && err.pendingFinalization?.idempotencyKey === pendingRes.idempotencyKey,
  );
  assert.equal(beginCalls, 1);
  assert.equal(externalCalls, 1);

  // A restored report can be newer than the store's summary. Rebuild the summary from the saved report.
  await adapter.store.setRequest(reqKeyFor(descriptor), {
    ...adapter.getState(descriptor), latestAttemptId: null, latestReportKind: null,
  });
  rpcHealthy = true;
  const resumed = await adapter.resumePendingFinalization(descriptor, driver);
  assert.equal(resumed.status, 'frozen');
  assert.equal(resumed.frozen, true);
  assert.equal(resumed.retryAdmissible, false);
  assert.equal(resumed.requiresIndependentCorrection, true);
  assert.equal(resumed.reportId, 77n);
  const saved = adapter.getState(descriptor);
  assert.equal(saved.latestAttemptId, pendingRes.attemptId);
  assert.equal(saved.latestReportKind, SplitReportKind.OutcomeUnknown);
  assert.equal(resumed.pendingFinalization, null);
  assert.equal(beginCalls, 1);
  assert.equal(externalCalls, 1);
  assert.equal(reportCalls, 2);

  // The request stays frozen once reporting succeeds.
  await assert.rejects(
    () => adapter.execute(descriptor, driver),
    (err: unknown) => err instanceof FencedExecutionError && err.code === 'request_frozen',
  );
});

test('post-execution completion RPC failure preserves pendingFinalization and resumes completion without re-executing', async () => {
  const adapter = new FencedExecutionAdapter();
  const descriptor = baseDescriptor({ requestId: 302n, compensability: 'ExternallyAuditable' });
  let externalCalls = 0;
  let completionCalls = 0;
  let rpcHealthy = false;

  const driver: FencedExecutionDriver = {
    async checkSupport() {
      return { usable: true };
    },
    async beginAttempt() {
      return { attemptId: 1n };
    },
    async executeExternal() {
      externalCalls += 1;
      return { status: 'completed', effectHash: EFFECT_HASH_1 };
    },
    async recordCompletion(input) {
      completionCalls += 1;
      if (!rpcHealthy) throw new Error('nonce too low');
      assert.equal(input.effectHash, EFFECT_HASH_1);
      return { txHash: TX_HASH_1 };
    },
    async reportAttempt() {
      throw new Error('reportAttempt not expected');
    },
  };

  const pendingRes = await adapter.execute(descriptor, driver);
  assert.equal(pendingRes.status, 'pending_finalization');
  assert.equal(pendingRes.pendingFinalization?.finalizationType, 'completion');
  assert.equal(externalCalls, 1);

  // Blocked from re-executing while finalization is pending.
  await assert.rejects(
    () => adapter.execute(descriptor, driver),
    (err: unknown) => err instanceof FencedExecutionError && err.code === 'pending_finalization_required',
  );
  assert.equal(externalCalls, 1);

  // The saved completion identifies its attempt even when the restored summary lags.
  await adapter.store.setRequest(reqKeyFor(descriptor), { ...adapter.getState(descriptor), latestAttemptId: null });
  rpcHealthy = true;
  const resumed = await adapter.resumePendingFinalization(descriptor, driver);
  assert.equal(resumed.status, 'completed');
  assert.equal(resumed.pendingFinalization, null);
  assert.equal(resumed.txHash, TX_HASH_1);
  assert.equal(adapter.getState(descriptor).latestAttemptId, pendingRes.attemptId);
  assert.equal(externalCalls, 1);
  assert.equal(completionCalls, 2);
});

test('stale support, missing cross-kernel confirmation and duplicate keys block the external call', async () => {
  let beginCalls = 0;
  let externalCalls = 0;

  const driver: FencedExecutionDriver = {
    async checkSupport() {
      return { usable: false, reason: 'upstream state downgraded' };
    },
    async beginAttempt() {
      beginCalls += 1;
      return { attemptId: 1n };
    },
    async executeExternal() {
      externalCalls += 1;
      return { status: 'completed', effectHash: EFFECT_HASH_1 };
    },
    async recordCompletion() {},
    async reportAttempt() {},
  };

  // Stale support stops the flow before it starts an attempt.
  await assert.rejects(
    () => runFencedExternalEffect(baseDescriptor({ requestId: 401n }), driver),
    (err: unknown) => err instanceof FencedExecutionError && err.code === 'support_unavailable',
  );
  assert.equal(beginCalls, 0);
  assert.equal(externalCalls, 0);

  await assert.rejects(
    runFencedExternalEffect(baseDescriptor(), { ...driver, async checkSupport() { return { usable: 'false' as never }; } }),
    { code: 'support_unavailable' },
  );

  // Missing cross-kernel confirmation stops the flow before checking support.
  const foreign = baseDescriptor({ requestId: 402n, riskTier: 'Critical', requiresCrossKernelConfirmation: true });
  const options = { crossKernelConfirmed: false };
  const unconfirmed = new FencedExecutionAdapter().execute(foreign, driver, options);
  options.crossKernelConfirmed = true;
  await assert.rejects(unconfirmed, { code: 'cross_kernel_confirmation_required' });
  const inherited = Object.assign(Object.create({ requiresCrossKernelConfirmation: true }), baseDescriptor());
  await assert.rejects(new FencedExecutionAdapter().execute(inherited, driver), { code: 'cross_kernel_confirmation_required' });
  assert.equal(beginCalls, 0);
  assert.equal(externalCalls, 0);

  // Reject duplicate idempotency keys reported by either the store or the callback.
  const descriptor = baseDescriptor({ requestId: 403n });
  const expectedKey = deriveEffectIdempotencyKey({ ...descriptor, attemptId: 1n });
  const preSeededStore = new InMemoryFencedExecutionStore();
  preSeededStore.markIdempotencyKeyUsed(expectedKey);

  const usableDriver: FencedExecutionDriver = {
    ...driver,
    async checkSupport() {
      return { usable: true };
    },
  };

  await assert.rejects(
    () => runFencedExternalEffect(descriptor, usableDriver, { store: preSeededStore }),
    (err: unknown) =>
      err instanceof FencedExecutionError
      && err.code === 'duplicate_idempotency_key'
      && err.idempotencyKey === expectedKey,
  );
  assert.equal(externalCalls, 0);

  await assert.rejects(
    () =>
      runFencedExternalEffect(descriptor, usableDriver, {
        checkDuplicateIdempotencyKey: async key => key === expectedKey,
      }),
    (err: unknown) =>
      err instanceof FencedExecutionError
      && err.code === 'duplicate_idempotency_key'
      && err.idempotencyKey === expectedKey,
  );
  assert.equal(externalCalls, 0);

  // The two calls produce the same nonzero report hash.
  const h1 = deriveEffectReportHash(SplitReportKind.OutcomeUnknown, expectedKey, 'timeout');
  const h2 = deriveEffectReportHash(SplitReportKind.OutcomeUnknown, expectedKey, 'timeout');
  assert.equal(h1, h2);
  assert.notEqual(h1, zeroHash);
});

test('inherited status and probe keys produce OutcomeUnknown and freeze the request', async () => {
  const key = deriveEffectIdempotencyKey({ ...baseDescriptor({ requestId: 501n }), attemptId: 1n });

  for (const payload of [
    { status: 'confirmed_completed', effectHash: EFFECT_HASH_1 },
    { status: 'confirmed_no_effect', provenNoEffect: true },
    { error: new Error('fault'), probe: { state: 'completed', effectHash: EFFECT_HASH_1 } },
    { error: new Error('fault'), probe: { state: 'failed_no_effect', provenNoEffect: true } },
    { status: 'toString' },
    { status: 'constructor', reportHash: EFFECT_HASH_1 },
    { status: 'valueOf' },
    { status: '__proto__' },
    { error: new Error('fault'), probe: { state: 'toString' } },
    { error: new Error('fault'), probe: { state: 'constructor', reportHash: EFFECT_HASH_1 } },
  ]) {
    const out = classifyExternalEffectOutcome(payload, { idempotencyKey: key });
    assert.equal(out.kind, 'OutcomeUnknown');
    assert.notEqual(out.reportHash, zeroHash);
  }

  // An inherited status cannot establish an outcome, so execution reports OutcomeUnknown and freezes the request.
  const adapter = new FencedExecutionAdapter();
  const reports: AttemptReportInput[] = [];
  const res = await adapter.execute(baseDescriptor({ requestId: 502n }), {
    async checkSupport() { return { usable: true }; },
    async beginAttempt() { return { attemptId: 1n }; },
    async executeExternal() {
      return { status: 'constructor', reportHash: EFFECT_HASH_1 } as never;
    },
    async recordCompletion() { throw new Error('unexpected completion'); },
    async reportAttempt(input) {
      reports.push(input);
      return { reportId: 88n };
    },
  });

  assert.equal(res.status, 'frozen');
  assert.equal(res.outcome.kind, 'OutcomeUnknown');
  assert.equal(res.frozen, true);
  assert.equal(res.retryAdmissible, false);
  assert.equal(res.requiresIndependentCorrection, true);
  assert.equal(reports.length, 1);
  assert.equal(reports[0]!.kind, SplitReportKind.OutcomeUnknown);
});

test('concurrent calls cannot execute twice and a failed preflight permits another attempt', async () => {
  const adapter = new FencedExecutionAdapter();
  const descriptor = baseDescriptor({ requestId: 601n });
  let supportCalls = 0;
  let beginCalls = 0;
  let execCalls = 0;
  let nextAttempt = 1n;

  const delay = () => new Promise<void>(resolve => setImmediate(resolve));

  const driver: FencedExecutionDriver = {
    async checkSupport() {
      supportCalls += 1;
      await delay();
      return { usable: true };
    },
    async beginAttempt() {
      beginCalls += 1;
      await delay();
      return { attemptId: nextAttempt++ };
    },
    async executeExternal() {
      execCalls += 1;
      await delay();
      return { status: 'completed', effectHash: EFFECT_HASH_1 };
    },
    async recordCompletion() {
      await delay();
      return { txHash: TX_HASH_1 };
    },
    async reportAttempt() {
      throw new Error('unexpected report');
    },
  };

  const [first, second] = await Promise.allSettled([
    adapter.execute(descriptor, driver, { checkDuplicateIdempotencyKey: async () => { await delay(); return false; } }),
    adapter.execute(descriptor, driver, { checkDuplicateIdempotencyKey: async () => { await delay(); return false; } }),
  ]);

  assert.equal(first.status, 'fulfilled');
  assert.equal(first.value.status, 'completed');
  assert.equal(second.status, 'rejected');
  assert.ok(second.reason instanceof FencedExecutionError && second.reason.code === 'attempt_already_in_flight');
  assert.equal(supportCalls, 1);
  assert.equal(beginCalls, 1);
  assert.equal(execCalls, 1);

  // A failed check releases the lock for the next valid attempt.
  const desc2 = baseDescriptor({ requestId: 602n });
  let usable = false;
  const driver2: FencedExecutionDriver = {
    ...driver,
    async checkSupport() {
      await delay();
      return { usable };
    },
    async beginAttempt() {
      return { attemptId: 1n };
    },
  };
  await assert.rejects(
    () => adapter.execute(desc2, driver2),
    (err: unknown) => err instanceof FencedExecutionError && err.code === 'support_unavailable',
  );
  assert.equal(adapter.getState(desc2).status, 'idle');

  usable = true;
  const recovered = await adapter.execute(desc2, driver2);
  assert.equal(recovered.status, 'completed');
});

test('concurrent resumePendingFinalization() calls cannot race or clobber completed state', async () => {
  const adapter = new FencedExecutionAdapter();
  const descriptor = baseDescriptor({ requestId: 603n });
  let completionCalls = 0;
  let shouldFailInitial = true;

  const driver: FencedExecutionDriver = {
    async checkSupport() { return { usable: true }; },
    async beginAttempt() { return { attemptId: 1n }; },
    async executeExternal() { return { status: 'completed', effectHash: EFFECT_HASH_1 }; },
    async recordCompletion() {
      completionCalls += 1;
      if (shouldFailInitial) throw new Error('RPC timeout');
      await new Promise<void>(resolve => setTimeout(resolve, 1));
      if (completionCalls > 2) throw new Error('nonce too low');
      return { txHash: TX_HASH_1 };
    },
    async reportAttempt() { throw new Error('unexpected report'); },
  };

  const pending = await adapter.execute(descriptor, driver);
  assert.equal(pending.status, 'pending_finalization');
  assert.equal(completionCalls, 1);

  shouldFailInitial = false;
  const [r1, r2] = await Promise.allSettled([
    adapter.resumePendingFinalization(descriptor, driver),
    adapter.resumePendingFinalization(descriptor, driver),
  ]);

  assert.equal(r1.status, 'fulfilled');
  assert.equal(r1.value.status, 'completed');
  assert.equal(r2.status, 'rejected');
  assert.ok(r2.reason instanceof FencedExecutionError && r2.reason.code === 'attempt_already_in_flight');
  assert.equal(completionCalls, 2);

  // Reconciliation preserves the completed record.
  const finalState = adapter.getState(descriptor);
  assert.equal(finalState.status, 'completed');
  assert.equal(finalState.completed, true);
  assert.equal(finalState.pendingFinalization, null);
});

interface DurableSnapshot {
  readonly requests: ReadonlyMap<string, FencedRequestRecord>;
  readonly keys: ReadonlySet<string>;
  readonly recoveries: ReadonlySet<string>;
}

/** Test store that saves and reloads records to simulate a worker restart. */
class TestDurableStore implements FencedExecutionStore {
  private readonly requests: Map<string, FencedRequestRecord>;
  private readonly keys: Set<string>;
  private readonly recoveries: Set<string>;
  private readonly asyncMode: boolean;

  constructor(asyncMode: boolean, initial?: DurableSnapshot) {
    this.asyncMode = asyncMode;
    this.requests = new Map(initial ? [...initial.requests.entries()].map(([k, v]) => [k, structuredClone(v)]) : []);
    this.keys = new Set(initial?.keys ?? []);
    this.recoveries = new Set(initial?.recoveries ?? []);
  }

  snapshot(): DurableSnapshot {
    return {
      requests: new Map([...this.requests.entries()].map(([k, v]) => [k, structuredClone(v)])),
      keys: new Set(this.keys),
      recoveries: new Set(this.recoveries),
    };
  }

  private wrap<T>(fn: () => T): T | Promise<T> {
    if (!this.asyncMode) return fn();
    return new Promise<T>((resolve, reject) => {
      setImmediate(() => {
        try { resolve(fn()); } catch (e) { reject(e); }
      });
    });
  }

  getRequest(k: string) {
    return this.wrap(() => {
      const r = this.requests.get(k);
      return r ? structuredClone(r) : undefined;
    });
  }

  setRequest(k: string, r: FencedRequestRecord) {
    return this.wrap(() => {
      this.requests.set(k, structuredClone(r));
    });
  }

  hasIdempotencyKey(k: Hex) {
    return this.wrap(() => this.keys.has(k.toLowerCase()));
  }

  markIdempotencyKeyUsed(k: Hex) {
    return this.wrap(() => {
      this.keys.add(k.toLowerCase());
    });
  }

  hasConsumedRecovery(k: string, id: bigint) {
    return this.wrap(() => this.recoveries.has(`${k}:${id}`));
  }

  markRecoveryConsumed(k: string, id: bigint) {
    return this.wrap(() => {
      this.recoveries.add(`${k}:${id}`);
    });
  }
}

function reqKeyFor(d: ExternalEffectDescriptor): string {
  return `${d.chainId}:${d.requestsAddress.toLowerCase()}:${d.appId.toLowerCase()}:${d.requestId}`;
}

test('sync getState/isIdempotencyKeyUsed reject async stores synchronously while async variants succeed on both', async () => {
  const descriptor = baseDescriptor({ requestId: 701n });
  const key = deriveEffectIdempotencyKey({ ...descriptor, attemptId: 1n });

  // Sync store: both sync and async readers work identically.
  const syncStore = new TestDurableStore(false);
  const syncAdapter = new FencedExecutionAdapter(syncStore);
  assert.equal(syncAdapter.getState(descriptor).status, 'idle');
  assert.equal(syncAdapter.isIdempotencyKeyUsed(key), false);
  assert.equal((await syncAdapter.getStateAsync(descriptor)).status, 'idle');
  assert.equal(await syncAdapter.isIdempotencyKeyUsedAsync(key), false);

  // Async store: sync readers throw synchronously with async_store_unsupported; async readers succeed.
  const asyncStore = new TestDurableStore(true);
  const asyncAdapter = new FencedExecutionAdapter(asyncStore);
  assert.throws(
    () => asyncAdapter.getState(descriptor),
    (err: unknown) => err instanceof FencedExecutionError && err.code === 'async_store_unsupported',
  );
  assert.throws(
    () => asyncAdapter.isIdempotencyKeyUsed(key),
    (err: unknown) => err instanceof FencedExecutionError && err.code === 'async_store_unsupported',
  );
  assert.equal((await asyncAdapter.getStateAsync(descriptor)).status, 'idle');
  assert.equal(await asyncAdapter.isIdempotencyKeyUsedAsync(key), false);

  // The synchronous getter rejects an async store and handles its rejected promise.
  const rejectingAsyncStore: FencedExecutionStore = {
    getRequest: () => Promise.reject(new Error('db down')),
    setRequest: async () => {},
    hasIdempotencyKey: () => Promise.reject(new Error('db down')),
    markIdempotencyKeyUsed: async () => {},
    hasConsumedRecovery: async () => false,
    markRecoveryConsumed: async () => {},
  };
  const rejectingAdapter = new FencedExecutionAdapter(rejectingAsyncStore);
  assert.throws(
    () => rejectingAdapter.getState(descriptor),
    (err: unknown) => err instanceof FencedExecutionError && err.code === 'async_store_unsupported',
  );
  assert.throws(
    () => rejectingAdapter.isIdempotencyKeyUsed(key),
    (err: unknown) => err instanceof FencedExecutionError && err.code === 'async_store_unsupported',
  );
  await new Promise<void>(resolve => setImmediate(resolve));
});

test('adapters sharing an asynchronous store in one process serialise execution, reconciliation and finalisation', async () => {
  const sharedAsyncStore = new TestDurableStore(true);
  const adapter1 = new FencedExecutionAdapter(sharedAsyncStore);
  const adapter2 = new FencedExecutionAdapter(sharedAsyncStore);
  const descriptor = baseDescriptor({ requestId: 702n });

  let supportCalls = 0;
  let beginCalls = 0;
  let execCalls = 0;
  let completionCalls = 0;

  const driver: FencedExecutionDriver = {
    async checkSupport() {
      supportCalls += 1;
      await new Promise(r => setTimeout(r, 1));
      return { usable: true };
    },
    async beginAttempt() {
      beginCalls += 1;
      return { attemptId: 1n };
    },
    async executeExternal() {
      execCalls += 1;
      await new Promise(r => setTimeout(r, 1));
      return { status: 'completed', effectHash: EFFECT_HASH_1 };
    },
    async recordCompletion() {
      completionCalls += 1;
      return { txHash: TX_HASH_1 };
    },
    async reportAttempt() {
      throw new Error('unexpected report');
    },
  };

  // Run execution and reconciliation concurrently across two adapters sharing the store.
  const [r1, r2, r3] = await Promise.allSettled([
    adapter1.execute(descriptor, driver),
    adapter2.execute(descriptor, driver),
    adapter2.reconcileInFlight(descriptor, driver),
  ]);

  assert.equal(r1.status, 'fulfilled');
  assert.equal(r1.value.status, 'completed');
  assert.equal(r2.status, 'rejected');
  assert.ok(r2.reason instanceof FencedExecutionError && r2.reason.code === 'attempt_already_in_flight');
  assert.equal(r3.status, 'rejected');
  assert.ok(r3.reason instanceof FencedExecutionError && r3.reason.code === 'attempt_already_in_flight');
  assert.equal(supportCalls, 1);
  assert.equal(beginCalls, 1);
  assert.equal(execCalls, 1);
  assert.equal(completionCalls, 1);
  assert.equal((await adapter2.getStateAsync(descriptor)).status, 'completed');
  assert.equal(await adapter2.isIdempotencyKeyUsedAsync(r1.value.idempotencyKey), true);

  // Also test concurrent resumePendingFinalization across two adapters sharing an async store.
  const desc2 = baseDescriptor({ requestId: 703n });
  let failOnce = true;
  let comp2 = 0;
  const driver2: FencedExecutionDriver = {
    async checkSupport() { return { usable: true }; },
    async beginAttempt() { return { attemptId: 1n }; },
    async executeExternal() { return { status: 'completed', effectHash: EFFECT_HASH_2 }; },
    async recordCompletion() {
      comp2 += 1;
      if (failOnce) {
        failOnce = false;
        throw new Error('RPC timeout');
      }
      await new Promise(r => setTimeout(r, 1));
      return { txHash: TX_HASH_1 };
    },
    async reportAttempt() { throw new Error('unexpected'); },
  };
  const pending = await adapter1.execute(desc2, driver2);
  assert.equal(pending.status, 'pending_finalization');

  const [res1, res2] = await Promise.allSettled([
    adapter1.resumePendingFinalization(desc2, driver2),
    adapter2.resumePendingFinalization(desc2, driver2),
  ]);
  assert.equal(res1.status, 'fulfilled');
  assert.equal(res1.value.status, 'completed');
  assert.equal(res2.status, 'rejected');
  assert.ok(res2.reason instanceof FencedExecutionError && res2.reason.code === 'attempt_already_in_flight');
  assert.equal(comp2, 2);
});

for (const asyncMode of [false, true] as const) {
  const label = asyncMode ? 'async store' : 'sync store';

  test(`SIGKILL fault injection (${label}): all 4 crash points recover safely without double-execution or deadlock`, async () => {
    // Worker stops before beginning an attempt from idle.
    {
      const desc = baseDescriptor({ requestId: 801n });
      const store = new TestDurableStore(asyncMode);
      const adapter = new FencedExecutionAdapter(store);
      let crashedSnap: DurableSnapshot | undefined;

      await assert.rejects(
        () => adapter.execute(desc, {
          async checkSupport() {
            // Capture the store during checkSupport before the error handler restores it.
            crashedSnap = store.snapshot();
            throw new Error('SIMULATED_SIGKILL');
          },
          async beginAttempt() { throw new Error('unreachable'); },
          async executeExternal() { throw new Error('unreachable'); },
          async recordCompletion() {},
          async reportAttempt() {},
        }),
      );

      // Load the saved record in a fresh store and adapter.
      const restartedStore = new TestDurableStore(asyncMode, crashedSnap);
      const restarted = new FencedExecutionAdapter(restartedStore);
      const before = await restarted.getStateAsync(desc);
      assert.equal(before.status, 'in_flight');
      assert.equal(before.inFlight?.committed, false);
      assert.equal(before.inFlight?.previousStatus, 'idle');

      // Keep the in-flight record while the on-chain attempt status is unknown.
      for (const readActiveAttempt of [undefined, async () => undefined] as const) {
        const kept = await restarted.reconcileInFlight(desc, {
          ...(readActiveAttempt ? { readActiveAttempt } : {}),
          async recordCompletion() { throw new Error('must not finalize pre-commit'); },
          async reportAttempt() { throw new Error('must not report pre-commit'); },
        });
        assert.equal(kept.action, 'in_flight');
        assert.equal(kept.state.status, 'in_flight');
        assert.equal(kept.state.inFlight?.committed, false);
        assert.equal(kept.state.inFlight?.previousStatus, 'idle');
        assert.equal(kept.state.inFlight?.recoveryId, undefined);
      }

      // A confirmed absence of an on-chain attempt restores idle.
      const rec = await restarted.reconcileInFlight(desc, {
        async readActiveAttempt() { return null; },
        async recordCompletion() { throw new Error('must not finalize pre-commit'); },
        async reportAttempt() { throw new Error('must not report pre-commit'); },
      });
      assert.equal(rec.action, 'restored');
      assert.equal(rec.state.status, 'idle');
      assert.equal(rec.state.inFlight, null);

      // Reconcile is idempotent on non-in_flight records.
      const noop = await restarted.reconcileInFlight(desc, {
        async recordCompletion() {},
        async reportAttempt() {},
      });
      assert.equal(noop.action, 'noop');
      assert.equal(noop.state.status, 'idle');
    }

    // Worker stops before beginning a retry from failed_no_effect.
    {
      const desc = baseDescriptor({ requestId: 802n });
      const store = new TestDurableStore(asyncMode);
      const adapter = new FencedExecutionAdapter(store);

      // Attempt #1 -> FailedNoEffect (reportId 11n)
      const first = await adapter.execute(desc, {
        async checkSupport() { return { usable: true }; },
        async beginAttempt() { return { attemptId: 1n }; },
        async executeExternal() { return { status: 'failed_no_effect', provenNoEffect: true }; },
        async recordCompletion() {},
        async reportAttempt() { return { reportId: 11n }; },
      });
      assert.equal(first.status, 'failed_no_effect');

      // Attempt #2 with recovery crashes mid-checkSupport before beginAttempt commits.
      let crashedSnap: DurableSnapshot | undefined;
      await assert.rejects(
        () => adapter.execute(
          desc,
          {
            async checkSupport() {
              crashedSnap = store.snapshot();
              throw new Error('SIMULATED_SIGKILL');
            },
            async beginAttempt() { throw new Error('unreachable'); },
            async executeExternal() { throw new Error('unreachable'); },
            async recordCompletion() {},
            async reportAttempt() {},
          },
          { recovery: { recoveryId: 5n, expectedReportId: 11n, authoriser: REVIEWER_ADDR } },
        ),
      );

      const restarted = new FencedExecutionAdapter(new TestDurableStore(asyncMode, crashedSnap));

      // Unknown on-chain status preserves the in-flight record and its recovery ID.
      for (const readActiveAttempt of [undefined, async () => undefined] as const) {
        const kept = await restarted.reconcileInFlight(desc, {
          ...(readActiveAttempt ? { readActiveAttempt } : {}),
          async recordCompletion() { throw new Error('must not finalize pre-commit'); },
          async reportAttempt() { throw new Error('must not report pre-commit'); },
        });
        assert.equal(kept.action, 'in_flight');
        assert.equal(kept.state.status, 'in_flight');
        assert.equal(kept.state.inFlight?.committed, false);
        assert.equal(kept.state.inFlight?.previousStatus, 'failed_no_effect');
        assert.equal(kept.state.inFlight?.recoveryId, 5n);
      }

      // A confirmed absence of an on-chain attempt restores failed_no_effect.
      const rec = await restarted.reconcileInFlight(desc, {
        async readActiveAttempt() { return null; },
        async recordCompletion() {},
        async reportAttempt() {},
      });
      assert.equal(rec.action, 'restored');
      assert.equal(rec.state.status, 'failed_no_effect');
      assert.equal(rec.state.latestAttemptId, 1n);
      assert.equal(rec.state.latestReportId, 11n);
      assert.equal(rec.state.inFlight, null);

      // The restored request still requires recovery authorization.
      await assert.rejects(
        () => restarted.execute(desc, {
          async checkSupport() { return { usable: true }; },
          async beginAttempt() { return { attemptId: 2n }; },
          async executeExternal() { return { status: 'completed', effectHash: EFFECT_HASH_1 }; },
          async recordCompletion() {},
          async reportAttempt() {},
        }),
        (err: unknown) => err instanceof FencedExecutionError && err.code === 'recovery_authorisation_required',
      );
    }

    // Worker stops during the external call after saving the attempt ID.
    {
      const desc = baseDescriptor({ requestId: 803n });
      const store = new TestDurableStore(asyncMode);
      const adapter = new FencedExecutionAdapter(store);
      let crashedSnap: DurableSnapshot | undefined;

      await adapter.execute(desc, {
        async checkSupport() { return { usable: true }; },
        async beginAttempt() { return { attemptId: 1n }; },
        async executeExternal() {
          crashedSnap = store.snapshot();
          return { status: 'outcome_unknown' };
        },
        async recordCompletion() {},
        async reportAttempt() { return { reportId: 1n }; },
      });

      const snapState = await new FencedExecutionAdapter(new TestDurableStore(asyncMode, crashedSnap)).getStateAsync(desc);
      assert.equal(snapState.status, 'in_flight');
      assert.equal(snapState.inFlight?.committed, true);
      assert.equal(snapState.inFlight?.attemptId, 1n);

      // Without a probe, the unknown outcome freezes the request.
      {
        const restarted = new FencedExecutionAdapter(new TestDurableStore(asyncMode, crashedSnap));
        const reports: AttemptReportInput[] = [];
        const rec = await restarted.reconcileInFlight(desc, {
          async recordCompletion() { throw new Error('unexpected completion'); },
          async reportAttempt(input) {
            reports.push(input);
            return { reportId: 31n };
          },
        });
        assert.equal(rec.action, 'finalized');
        assert.equal(rec.result?.status, 'frozen');
        assert.equal(rec.state.status, 'frozen');
        assert.equal(rec.state.frozen, true);
        assert.equal(rec.state.inFlight, null);
        assert.equal(reports.length, 1);
        assert.equal(reports[0]!.kind, SplitReportKind.OutcomeUnknown);
      }

      // A failed probe or unproven no-effect result freezes the request.
      for (const probeFn of [
        async () => { throw new Error('probe timeout'); },
        async () => ({ state: 'confirmed_no_effect' as const, provenNoEffect: false }),
      ]) {
        const restarted = new FencedExecutionAdapter(new TestDurableStore(asyncMode, crashedSnap));
        const rec = await restarted.reconcileInFlight(desc, {
          async recordCompletion() {},
          async reportAttempt(input) {
            assert.equal(input.kind, SplitReportKind.OutcomeUnknown);
            return { reportId: 32n };
          },
          probeExternalState: probeFn,
        });
        assert.equal(rec.action, 'finalized');
        assert.equal(rec.result?.status, 'frozen');
        assert.equal(rec.state.status, 'frozen');
      }

      // Proof that no effect occurred is recorded as FailedNoEffect.
      {
        const restarted = new FencedExecutionAdapter(new TestDurableStore(asyncMode, crashedSnap));
        const reports: AttemptReportInput[] = [];
        const rec = await restarted.reconcileInFlight(desc, {
          async recordCompletion() {},
          async reportAttempt(input) {
            reports.push(input);
            return { reportId: 33n };
          },
          async probeExternalState() {
            return { state: 'confirmed_no_effect', provenNoEffect: true, reason: 'ledger absent' };
          },
        });
        assert.equal(rec.action, 'finalized');
        assert.equal(rec.result?.status, 'failed_no_effect');
        assert.equal(rec.result?.retryAdmissible, true);
        assert.equal(rec.state.status, 'failed_no_effect');
        assert.equal(reports.length, 1);
        assert.equal(reports[0]!.kind, SplitReportKind.FailedNoEffect);
      }

      // A probe confirms completion and supplies the effect hash for the on-chain record.
      {
        const restarted = new FencedExecutionAdapter(new TestDurableStore(asyncMode, crashedSnap));
        let recorded: CompletionRecordInput | undefined;
        const rec = await restarted.reconcileInFlight(desc, {
          async recordCompletion(input) {
            recorded = input;
            return { txHash: TX_HASH_1 };
          },
          async reportAttempt() { throw new Error('unexpected report'); },
          async probeExternalState() {
            return { state: 'confirmed_completed', effectHash: EFFECT_HASH_2, externalReceiptId: 'wire-77' };
          },
        });
        assert.equal(rec.action, 'finalized');
        assert.equal(rec.result?.status, 'completed');
        assert.equal(rec.state.status, 'completed');
        assert.equal(recorded?.effectHash, EFFECT_HASH_2);
      }
    }

    // Worker stops during completion reporting. The pending record retains the effect hash and receipt ID.
    {
      const desc = baseDescriptor({ requestId: 804n });
      const store = new TestDurableStore(asyncMode);
      const adapter = new FencedExecutionAdapter(store);
      let crashedSnap: DurableSnapshot | undefined;
      let externalCalls = 0;

      await adapter.execute(desc, {
        async checkSupport() { return { usable: true }; },
        async beginAttempt() { return { attemptId: 1n }; },
        async executeExternal() {
          externalCalls += 1;
          return { status: 'completed', effectHash: EFFECT_HASH_1, externalReceiptId: 'receipt-wal-1' };
        },
        async recordCompletion() {
          // Inspect the saved pending finalization before the RPC response arrives.
          crashedSnap = store.snapshot();
          throw new Error('SIMULATED_SIGKILL');
        },
        async reportAttempt() { throw new Error('unexpected'); },
      });

      const restarted = new FencedExecutionAdapter(new TestDurableStore(asyncMode, crashedSnap));
      const snapState = await restarted.getStateAsync(desc);
      assert.equal(snapState.status, 'pending_finalization');
      assert.equal(snapState.inFlight, null);
      assert.equal(snapState.pendingFinalization?.finalizationType, 'completion');
      assert.equal(snapState.pendingFinalization?.effectHash, EFFECT_HASH_1);
      assert.equal(snapState.pendingFinalization?.externalReceiptId, 'receipt-wal-1');

      let resumedCompletion: CompletionRecordInput | undefined;
      const resumed = await restarted.resumePendingFinalization(desc, {
        async recordCompletion(input) {
          resumedCompletion = input;
          return { txHash: TX_HASH_1 };
        },
        async reportAttempt() { throw new Error('unexpected'); },
      });
      assert.equal(resumed.status, 'completed');
      assert.equal(resumed.outcome.kind, 'Completed');
      assert.equal(resumed.outcome.externalReceiptId, 'receipt-wal-1');
      assert.equal(resumedCompletion?.effectHash, EFFECT_HASH_1);
      assert.equal(externalCalls, 1);
    }

    // Worker stops while retrying a pending finalization.
    {
      const desc = baseDescriptor({ requestId: 805n });
      const store = new TestDurableStore(asyncMode);
      const adapter = new FencedExecutionAdapter(store);

      const pending = await adapter.execute(desc, {
        async checkSupport() { return { usable: true }; },
        async beginAttempt() { return { attemptId: 1n }; },
        async executeExternal() { return { status: 'completed', effectHash: EFFECT_HASH_2 }; },
        async recordCompletion() { throw new Error('initial RPC outage'); },
        async reportAttempt() {},
      });
      assert.equal(pending.status, 'pending_finalization');

      let midResumeSnap: DurableSnapshot | undefined;
      await adapter.resumePendingFinalization(desc, {
        async recordCompletion() {
          // Save the record while the retry is waiting for the RPC response.
          midResumeSnap = store.snapshot();
          throw new Error('SIMULATED_SIGKILL_MID_RESUME');
        },
        async reportAttempt() {},
      });

      // The saved record stays pending_finalization across the restart.
      const restarted = new FencedExecutionAdapter(new TestDurableStore(asyncMode, midResumeSnap));
      const stateAfterCrash = await restarted.getStateAsync(desc);
      assert.equal(stateAfterCrash.status, 'pending_finalization');
      assert.ok(stateAfterCrash.pendingFinalization !== null);

      // The restarted worker can finish reporting.
      const completed = await restarted.resumePendingFinalization(desc, {
        async recordCompletion(input) {
          assert.equal(input.effectHash, EFFECT_HASH_2);
          return { txHash: TX_HASH_1 };
        },
        async reportAttempt() {},
      });
      assert.equal(completed.status, 'completed');
      assert.equal((await restarted.getStateAsync(desc)).status, 'completed');
    }
  });
}

test('recovery handles older in-flight records with pending reports or missing attempt details', async () => {
  // Both recovery methods can submit pending finalization from a legacy in_flight record.
  for (const via of ['resume', 'reconcile'] as const) {
    const desc = baseDescriptor({ requestId: via === 'resume' ? 901n : 902n });
    const key = deriveEffectIdempotencyKey({ ...desc, attemptId: 1n });
    const store = new TestDurableStore(true);
    await store.setRequest(reqKeyFor(desc), {
      status: 'in_flight',
      frozen: false,
      completed: false,
      latestAttemptId: 1n,
      latestReportId: null,
      latestReportKind: null,
      effectHash: null,
      pendingFinalization: {
        finalizationType: 'completion',
        requestId: desc.requestId,
        attemptId: 1n,
        idempotencyKey: key,
        effectHash: EFFECT_HASH_1,
        externalReceiptId: 'legacy-wedged-1',
      },
    });

    const adapter = new FencedExecutionAdapter(store);
    const driver = {
      async recordCompletion(input: CompletionRecordInput) {
        assert.equal(input.effectHash, EFFECT_HASH_1);
        return { txHash: TX_HASH_1 };
      },
      async reportAttempt() { throw new Error('unexpected'); },
    };

    const changed = { ...desc, parametersHash: TX_HASH_1 };
    await assert.rejects(
      via === 'resume' ? adapter.resumePendingFinalization(changed, driver) : adapter.reconcileInFlight(changed, driver),
      { code: 'invalid_descriptor' },
    );
    assert.equal((await adapter.getStateAsync(desc)).pendingFinalization?.idempotencyKey, key);

    if (via === 'resume') {
      const res = await adapter.resumePendingFinalization(desc, driver);
      assert.equal(res.status, 'completed');
      assert.equal(res.outcome.kind, 'Completed');
      assert.equal(res.outcome.externalReceiptId, 'legacy-wedged-1');
    } else {
      const rec = await adapter.reconcileInFlight(desc, driver);
      assert.equal(rec.action, 'finalized');
      assert.equal(rec.result?.status, 'completed');
      assert.equal(rec.state.status, 'completed');
    }
    const finalRec = await adapter.getStateAsync(desc);
    assert.equal(finalRec.status, 'completed');
    assert.equal(finalRec.pendingFinalization, null);
    assert.equal(finalRec.inFlight, null);
  }

  // A legacy record with no attempt ID needs proof that no effect occurred before restoring idle.
  {
    const desc = baseDescriptor({ requestId: 903n });
    const seedLegacy = async () => {
      const s = new TestDurableStore(false);
      s.setRequest(reqKeyFor(desc), {
        status: 'in_flight',
        frozen: false,
        completed: false,
        latestAttemptId: null,
        latestReportId: null,
        latestReportKind: null,
        effectHash: null,
        pendingFinalization: null,
      });
      return new FencedExecutionAdapter(s);
    };

    // With no probe, freeze the request.
    const a1 = await seedLegacy();
    const r1 = await a1.reconcileInFlight(desc, {
      async recordCompletion() {},
      async reportAttempt() {},
    });
    assert.equal(r1.action, 'frozen');
    assert.equal(r1.state.status, 'frozen');
    assert.equal(r1.state.frozen, true);

    // Proof of no effect restores idle.
    const a2 = await seedLegacy();
    const r2 = await a2.reconcileInFlight(desc, {
      async recordCompletion() {},
      async reportAttempt() {},
      async probeExternalState() {
        return { state: 'confirmed_no_effect', provenNoEffect: true };
      },
    });
    assert.equal(r2.action, 'restored');
    assert.equal(r2.state.status, 'idle');
  }

  // Reconstruct the key from the attempt ID on a legacy record and finalize it.
  {
    const desc = baseDescriptor({ requestId: 904n });
    const s = new TestDurableStore(false);
    s.setRequest(reqKeyFor(desc), {
      status: 'in_flight',
      frozen: false,
      completed: false,
      latestAttemptId: 1n,
      latestReportId: null,
      latestReportKind: null,
      effectHash: null,
      pendingFinalization: null,
    });
    const adapter = new FencedExecutionAdapter(s);
    const reports: AttemptReportInput[] = [];
    const rec = await adapter.reconcileInFlight(desc, {
      async recordCompletion() {},
      async reportAttempt(input) {
        reports.push(input);
        return { reportId: 99n };
      },
    });
    assert.equal(rec.action, 'finalized');
    assert.equal(rec.result?.status, 'frozen');
    assert.equal(reports.length, 1);
    assert.equal(reports[0]!.kind, SplitReportKind.OutcomeUnknown);
    assert.equal(reports[0]!.idempotencyKey, deriveEffectIdempotencyKey({ ...desc, attemptId: 1n }));
  }
});

test('proven FailedNoEffect without reason preserves undefined reason and exact deterministic reportHash', () => {
  const key = deriveEffectIdempotencyKey({ ...baseDescriptor({ requestId: 905n }), attemptId: 1n });
  const expectedHash = deriveEffectReportHash(SplitReportKind.FailedNoEffect, key);

  const fromStatus = classifyExternalEffectOutcome(
    { status: 'failed_no_effect', provenNoEffect: true },
    { idempotencyKey: key },
  );
  assert.equal(fromStatus.kind, 'FailedNoEffect');
  assert.equal(fromStatus.provenNoEffect, true);
  assert.equal(fromStatus.reason, undefined);
  assert.equal('reason' in fromStatus, false);
  assert.equal(fromStatus.reportHash, expectedHash);

  const fromProbe = classifyExternalEffectOutcome(
    { error: undefined, probe: { state: 'confirmed_no_effect', provenNoEffect: true } },
    { idempotencyKey: key },
  );
  assert.equal(fromProbe.kind, 'FailedNoEffect');
  assert.equal(fromProbe.provenNoEffect, true);
  assert.equal(fromProbe.reason, undefined);
  assert.equal(fromProbe.reportHash, expectedHash);

  // A no-effect claim without proof or a reason gets unproven_no_effect.
  const unproven = classifyExternalEffectOutcome(
    { status: 'failed_no_effect', provenNoEffect: false },
    { idempotencyKey: key },
  );
  assert.equal(unproven.kind, 'OutcomeUnknown');
  assert.equal(unproven.reason, 'unproven_no_effect');
});

test('reconciliation keeps finalisation pending during an RPC outage and resumes after recovery', async () => {
  const desc = baseDescriptor({ requestId: 906n });
  const store = new TestDurableStore(true);
  const adapter = new FencedExecutionAdapter(store);
  let crashedSnap: DurableSnapshot | undefined;

  await adapter.execute(desc, {
    async checkSupport() { return { usable: true }; },
    async beginAttempt() { return { attemptId: 1n }; },
    async executeExternal() {
      crashedSnap = store.snapshot();
      return { status: 'outcome_unknown' };
    },
    async recordCompletion() {},
    async reportAttempt() { return { reportId: 1n }; },
  });

  // Simulate a failed on-chain completion write after the external system confirms completion.
  const restarted = new FencedExecutionAdapter(new TestDurableStore(true, crashedSnap));
  let rpcHealthy = false;
  let completionCalls = 0;
  const driver = {
    async recordCompletion(input: CompletionRecordInput) {
      completionCalls += 1;
      if (!rpcHealthy) throw new Error('RPC 503 during reconcile');
      assert.equal(input.effectHash, EFFECT_HASH_1);
      return { txHash: TX_HASH_1 };
    },
    async reportAttempt() { throw new Error('unexpected report'); },
    async probeExternalState() {
      return { state: 'confirmed_completed' as const, effectHash: EFFECT_HASH_1, externalReceiptId: 'rec-retry-1' };
    },
  };

  const firstAttempt = await restarted.reconcileInFlight(desc, driver);
  assert.equal(firstAttempt.action, 'pending_finalization');
  assert.equal(firstAttempt.result?.status, 'pending_finalization');
  assert.equal(firstAttempt.state.status, 'pending_finalization');
  assert.equal(firstAttempt.state.inFlight, null);
  assert.equal(firstAttempt.state.pendingFinalization?.finalizationType, 'completion');
  assert.match(firstAttempt.result?.finalizationError ?? '', /RPC 503/);

  // A failed reporting retry leaves the outcome pending.
  const secondAttempt = await restarted.reconcileInFlight(desc, driver);
  assert.equal(secondAttempt.action, 'pending_finalization');
  assert.equal(secondAttempt.result?.status, 'pending_finalization');
  assert.equal(secondAttempt.state.status, 'pending_finalization');

  // Once RPC recovers, retrying the pending finalization completes the request.
  rpcHealthy = true;
  const resumed = await restarted.resumePendingFinalization(desc, driver);
  assert.equal(resumed.status, 'completed');
  assert.equal(resumed.txHash, TX_HASH_1);
  assert.equal(resumed.outcome.kind, 'Completed');
  assert.equal(resumed.outcome.externalReceiptId, 'rec-retry-1');
  assert.equal(completionCalls, 3);
  assert.equal((await restarted.getStateAsync(desc)).status, 'completed');
});

test('a failed attempt save preserves the original state, idempotency key and recovery ID', async () => {
  const desc = baseDescriptor({ requestId: 907n });
  const backing = new TestDurableStore(true);
  let failCommittedSave = false;
  let markKeyCalls = 0;
  let markRecoveryCalls = 0;

  const store: FencedExecutionStore = {
    getRequest: k => backing.getRequest(k),
    setRequest: async (k, r) => {
      if (failCommittedSave && r.status === 'in_flight' && r.inFlight?.committed === true) {
        throw new Error('store write failed during saveFlight commit');
      }
      return backing.setRequest(k, r);
    },
    hasIdempotencyKey: k => backing.hasIdempotencyKey(k),
    markIdempotencyKeyUsed: k => {
      markKeyCalls += 1;
      return backing.markIdempotencyKeyUsed(k);
    },
    hasConsumedRecovery: (k, id) => backing.hasConsumedRecovery(k, id),
    markRecoveryConsumed: (k, id) => {
      markRecoveryCalls += 1;
      return backing.markRecoveryConsumed(k, id);
    },
  };

  const adapter = new FencedExecutionAdapter(store);

  // Attempt #1 -> FailedNoEffect (reportId 11n) so attempt #2 carries both idempotencyKey and recoveryId.
  const first = await adapter.execute(desc, {
    async checkSupport() { return { usable: true }; },
    async beginAttempt() { return { attemptId: 1n }; },
    async executeExternal() { return { status: 'failed_no_effect', provenNoEffect: true }; },
    async recordCompletion() {},
    async reportAttempt() { return { reportId: 11n }; },
  });
  assert.equal(first.status, 'failed_no_effect');
  assert.equal(markKeyCalls, 1);
  assert.equal(markRecoveryCalls, 0);

  // Failure while saving the attempt restores failed_no_effect and leaves its key and recovery ID unused in local storage.
  failCommittedSave = true;
  let externalCalls = 0;
  const recovery = { recoveryId: 5n, expectedReportId: 11n, authoriser: REVIEWER_ADDR };
  const attempt2Key = deriveEffectIdempotencyKey({ ...desc, attemptId: 2n });

  await assert.rejects(
    () => adapter.execute(desc, {
      async checkSupport() { return { usable: true }; },
      async beginAttempt() { return { attemptId: 2n, recoveryId: 5n }; },
      async executeExternal() {
        externalCalls += 1;
        return { status: 'completed', effectHash: EFFECT_HASH_1 };
      },
      async recordCompletion() { return { txHash: TX_HASH_1 }; },
      async reportAttempt() {},
    }, { recovery }),
    /store write failed during saveFlight commit/,
  );

  assert.equal(externalCalls, 0, 'executeExternal must not run when saveFlight fails');
  assert.equal(markKeyCalls, 1, 'markIdempotencyKeyUsed must not run before saveFlight resolves');
  assert.equal(markRecoveryCalls, 0, 'markRecoveryConsumed must not run before saveFlight resolves');
  assert.equal(await adapter.isIdempotencyKeyUsedAsync(attempt2Key), false);
  assert.equal(await backing.hasConsumedRecovery(reqKeyFor(desc), 5n), false);

  const restored = await adapter.getStateAsync(desc);
  assert.equal(restored.status, 'failed_no_effect');
  assert.equal(restored.latestAttemptId, 1n);
  assert.equal(restored.latestReportId, 11n);
  assert.equal(restored.inFlight, null);

  // The recovered store allows the same attempt ID and recovery ID to be recorded.
  failCommittedSave = false;
  const recovered = await adapter.execute(desc, {
    async checkSupport() { return { usable: true }; },
    async beginAttempt() { return { attemptId: 2n, recoveryId: 5n }; },
    async executeExternal() {
      externalCalls += 1;
      return { status: 'completed', effectHash: EFFECT_HASH_1 };
    },
    async recordCompletion() { return { txHash: TX_HASH_1 }; },
    async reportAttempt() {},
  }, { recovery });
  assert.equal(recovered.status, 'completed');
  assert.equal(recovered.attemptId, 2n);
  assert.equal(externalCalls, 1);
  assert.equal(await adapter.isIdempotencyKeyUsedAsync(attempt2Key), true);
  assert.equal(await backing.hasConsumedRecovery(reqKeyFor(desc), 5n), true);
});

test('reconcileInFlight can finish marking a saved key and recovery authorisation after either write fails', async () => {
  for (const [idx, faultMode] of (['markKey', 'markRecovery'] as const).entries()) {
    const desc = baseDescriptor({ requestId: 908n + BigInt(idx) });
    const reqKey = reqKeyFor(desc);
    const backing = new TestDurableStore(true);
    let injectFault = false;

    const store: FencedExecutionStore = {
      getRequest: k => backing.getRequest(k),
      setRequest: (k, r) => backing.setRequest(k, r),
      hasIdempotencyKey: k => backing.hasIdempotencyKey(k),
      markIdempotencyKeyUsed: async k => {
        if (injectFault && faultMode === 'markKey') throw new Error('markIdempotencyKeyUsed transient failure');
        return backing.markIdempotencyKeyUsed(k);
      },
      hasConsumedRecovery: (k, id) => backing.hasConsumedRecovery(k, id),
      markRecoveryConsumed: async (k, id) => {
        if (injectFault && faultMode === 'markRecovery') throw new Error('markRecoveryConsumed transient failure');
        return backing.markRecoveryConsumed(k, id);
      },
    };

    const adapter = new FencedExecutionAdapter(store);

    // Attempt #1 -> FailedNoEffect (reportId 21n).
    const first = await adapter.execute(desc, {
      async checkSupport() { return { usable: true }; },
      async beginAttempt() { return { attemptId: 1n }; },
      async executeExternal() { return { status: 'failed_no_effect', provenNoEffect: true }; },
      async recordCompletion() {},
      async reportAttempt() { return { reportId: 21n }; },
    });
    assert.equal(first.status, 'failed_no_effect');

    // Attempt #2 succeeds at saveFlight(2n, key2), then throws on markIdempotencyKeyUsed / markRecoveryConsumed.
    injectFault = true;
    let externalCalls = 0;
    const recovery = { recoveryId: 9n, expectedReportId: 21n, authoriser: REVIEWER_ADDR };
    const attempt2Key = deriveEffectIdempotencyKey({ ...desc, attemptId: 2n });

    await assert.rejects(
      () => adapter.execute(desc, {
        async checkSupport() { return { usable: true }; },
        async beginAttempt() { return { attemptId: 2n, recoveryId: 9n }; },
        async executeExternal() {
          externalCalls += 1;
          return { status: 'completed', effectHash: EFFECT_HASH_2 };
        },
        async recordCompletion() { return { txHash: TX_HASH_1 }; },
        async reportAttempt() {},
      }, { recovery }),
      faultMode === 'markKey' ? /markIdempotencyKeyUsed transient failure/ : /markRecoveryConsumed transient failure/,
    );
    assert.equal(externalCalls, 0);

    // Keep the saved attempt ID, key and recovery ID while the attempt is in flight.
    const stuck = await adapter.getStateAsync(desc);
    assert.equal(stuck.status, 'in_flight');
    assert.equal(stuck.inFlight?.committed, true);
    assert.equal(stuck.inFlight?.attemptId, 2n);
    assert.equal(stuck.inFlight?.idempotencyKey, attempt2Key);
    assert.equal(stuck.inFlight?.recoveryId, 9n);
    assert.equal(await backing.hasIdempotencyKey(attempt2Key), faultMode === 'markRecovery');
    assert.equal(await backing.hasConsumedRecovery(reqKey, 9n), false);

    // After the store recovers, mark both the key and recovery ID used before probing the outcome.
    injectFault = false;
    let probes = 0;
    await assert.rejects(adapter.reconcileInFlight({ ...desc, responseClass: TX_HASH_1 }, {
      async probeExternalState() { probes++; return { state: 'unknown' }; },
      async recordCompletion() {}, async reportAttempt() {},
    }), { code: 'invalid_descriptor' });
    assert.equal(probes, 0);
    assert.deepEqual(await adapter.getStateAsync(desc), stuck);

    let keyMarkedBeforeProbe = false;
    let recoveryMarkedBeforeProbe = false;
    const rec = await adapter.reconcileInFlight(desc, {
      async recordCompletion() { throw new Error('unexpected completion'); },
      async reportAttempt(input) {
        assert.equal(input.attemptId, 2n);
        assert.equal(input.idempotencyKey, attempt2Key);
        assert.equal(input.kind, SplitReportKind.FailedNoEffect);
        return { reportId: 22n };
      },
      async probeExternalState(ctx) {
        assert.equal(ctx.attemptId, 2n);
        assert.equal(ctx.idempotencyKey, attempt2Key);
        assert.equal(ctx.recoveryId, 9n);
        keyMarkedBeforeProbe = await backing.hasIdempotencyKey(attempt2Key);
        recoveryMarkedBeforeProbe = await backing.hasConsumedRecovery(reqKey, 9n);
        return { state: 'confirmed_no_effect', provenNoEffect: true, reason: 'never dispatched' };
      },
    });

    assert.equal(keyMarkedBeforeProbe, true, `${faultMode}: key must be marked used before probe`);
    assert.equal(recoveryMarkedBeforeProbe, true, `${faultMode}: recoveryId must be marked consumed before probe`);
    assert.equal(rec.action, 'finalized');
    assert.equal(rec.result?.status, 'failed_no_effect');
    assert.equal(rec.result?.attemptId, 2n);
    assert.equal(rec.state.status, 'failed_no_effect');
    assert.equal(rec.state.latestAttemptId, 2n);
    assert.equal(rec.state.latestReportId, 22n);

    // Reject the next retry because recovery ID 9 is now recorded as consumed.
    await assert.rejects(
      () => adapter.execute(desc, {
        async checkSupport() { return { usable: true }; },
        async beginAttempt() { return { attemptId: 3n, recoveryId: 9n }; },
        async executeExternal() { return { status: 'completed', effectHash: EFFECT_HASH_2 }; },
        async recordCompletion() {},
        async reportAttempt() {},
      }, { recovery: { recoveryId: 9n, expectedReportId: 22n, authoriser: REVIEWER_ADDR } }),
      (err: unknown) => err instanceof FencedExecutionError && err.code === 'recovery_already_consumed',
    );
  }
});

test('a single-use recovery authorisation produces one effect across crashes before and after saving the attempt', async () => {
  function createStrictUniqueStore(initial?: DurableSnapshot) {
    const backing = new TestDurableStore(true, initial);
    const faults = { failCommittedSave: false, failMarkRecovery: false };
    const store: FencedExecutionStore = {
      getRequest: k => backing.getRequest(k),
      setRequest: async (k, r) => {
        if (faults.failCommittedSave && r.status === 'in_flight' && r.inFlight?.committed === true) {
          throw new Error('store write failed during saveFlight commit');
        }
        return backing.setRequest(k, r);
      },
      hasIdempotencyKey: k => backing.hasIdempotencyKey(k),
      markIdempotencyKeyUsed: async k => {
        if (await backing.hasIdempotencyKey(k)) {
          throw new Error('UNIQUE constraint failed: idempotency_key');
        }
        return backing.markIdempotencyKeyUsed(k);
      },
      hasConsumedRecovery: (k, id) => backing.hasConsumedRecovery(k, id),
      markRecoveryConsumed: async (k, id) => {
        if (faults.failMarkRecovery) throw new Error('markRecoveryConsumed transient failure');
        if (await backing.hasConsumedRecovery(k, id)) {
          throw new Error('UNIQUE constraint failed: recovery_id');
        }
        return backing.markRecoveryConsumed(k, id);
      },
    };
    return { store, backing, faults };
  }

  function createOneShotDriver(opts: {
    onAttempt2External?: () => Promise<{ status: 'completed'; effectHash: Hex }>;
    probeState?: () => Promise<{ state: 'confirmed_completed'; effectHash: Hex } | { state: 'confirmed_no_effect'; provenNoEffect: true }>;
    onBegin?: (attemptId: bigint) => void;
  } = {}) {
    let liveAttemptId: bigint | null = null;
    let liveRecoveryId: bigint | undefined;
    let nextAttemptId = 1n;
    let nextReportId = 30n;
    let beginCalls = 0;
    let completedExternalCalls = 0;
    const usedRecoveries = new Set<bigint>();

    const driver: FencedExecutionDriver = {
      async checkSupport() { return { usable: true }; },
      async readActiveAttempt() {
        return liveAttemptId === null
          ? null
          : { attemptId: liveAttemptId, ...(liveRecoveryId !== undefined ? { recoveryId: liveRecoveryId } : {}) };
      },
      async beginAttempt({ recovery }) {
        beginCalls += 1;
        if (liveAttemptId !== null) throw new Error('AttemptAlreadyLive');
        if (recovery) {
          if (usedRecoveries.has(recovery.recoveryId)) throw new Error('RecoveryAlreadyUsed');
          usedRecoveries.add(recovery.recoveryId);
        }
        liveAttemptId = nextAttemptId++;
        liveRecoveryId = recovery?.recoveryId;
        opts.onBegin?.(liveAttemptId);
        return { attemptId: liveAttemptId, ...(liveRecoveryId !== undefined ? { recoveryId: liveRecoveryId } : {}) };
      },
      async executeExternal(ctx) {
        if (ctx.attemptId === 1n) {
          return { status: 'failed_no_effect', provenNoEffect: true, reason: 'preflight rejected' };
        }
        completedExternalCalls += 1;
        if (opts.onAttempt2External) return opts.onAttempt2External();
        return { status: 'completed', effectHash: EFFECT_HASH_1 };
      },
      async recordCompletion(input) {
        assert.equal(input.attemptId, liveAttemptId);
        liveAttemptId = null;
        liveRecoveryId = undefined;
        return { txHash: TX_HASH_1 };
      },
      async reportAttempt(input) {
        assert.equal(input.attemptId, liveAttemptId);
        liveAttemptId = null;
        liveRecoveryId = undefined;
        return { reportId: nextReportId++ };
      },
      async probeExternalState() {
        if (opts.probeState) return opts.probeState();
        return { state: 'confirmed_no_effect', provenNoEffect: true };
      },
    };
    return {
      driver,
      stats: () => ({ beginCalls, completedExternalCalls, liveAttemptId }),
    };
  }

  // If the worker cannot save the attempt ID after beginning on-chain, a retry can adopt the active attempt.
  {
    const desc = baseDescriptor({ requestId: 910n });
    const { store, backing, faults } = createStrictUniqueStore();
    const adapter = new FencedExecutionAdapter(store);
    const { driver, stats } = createOneShotDriver();

    const first = await adapter.execute(desc, driver);
    assert.equal(first.status, 'failed_no_effect');
    assert.equal(first.reportId, 30n);

    const recovery = { recoveryId: 5n, expectedReportId: 30n, authoriser: REVIEWER_ADDR };
    faults.failCommittedSave = true;
    await assert.rejects(
      () => adapter.execute(desc, driver, { recovery }),
      /store write failed during saveFlight commit/,
    );
    assert.equal(stats().beginCalls, 2);
    assert.equal(stats().liveAttemptId, 2n);
    assert.equal(stats().completedExternalCalls, 0);

    // Retry with the active on-chain attempt ID and no second beginAttempt call.
    faults.failCommittedSave = false;
    const second = await adapter.execute(desc, driver, { recovery });
    assert.equal(second.status, 'completed');
    assert.equal(second.attemptId, 2n);
    assert.equal(stats().beginCalls, 2, 'must not call beginAttempt a second time for adopted live attempt');
    assert.equal(stats().completedExternalCalls, 1, 'must execute external effect strictly once');
    assert.equal(stats().liveAttemptId, null);
    assert.equal(await backing.hasIdempotencyKey(second.idempotencyKey), true);
    assert.equal(await backing.hasConsumedRecovery(reqKeyFor(desc), 5n), true);
  }

  // After a crash before saving the attempt ID, reconciliation can recover the active on-chain attempt.
  {
    const desc = baseDescriptor({ requestId: 911n });
    const { store, backing, faults } = createStrictUniqueStore();
    const adapter = new FencedExecutionAdapter(store);
    let preCommitSnap: DurableSnapshot | undefined;
    let probeDispatched = 0;
    const { driver, stats } = createOneShotDriver({
      onBegin: aid => {
        if (aid === 2n) preCommitSnap = backing.snapshot();
      },
      probeState: async () => {
        probeDispatched += 1;
        return { state: 'confirmed_completed', effectHash: EFFECT_HASH_2 };
      },
    });

    const first = await adapter.execute(desc, driver);
    assert.equal(first.status, 'failed_no_effect');

    const recovery = { recoveryId: 6n, expectedReportId: 30n, authoriser: REVIEWER_ADDR };
    faults.failCommittedSave = true;
    await assert.rejects(() => adapter.execute(desc, driver, { recovery }));
    assert.ok(preCommitSnap);

    // Restart with the saved record from before attempt 2 was written locally.
    const restarted = createStrictUniqueStore(preCommitSnap);
    const restartedAdapter = new FencedExecutionAdapter(restarted.store);
    const before = await restartedAdapter.getStateAsync(desc);
    assert.equal(before.status, 'in_flight');
    assert.equal(before.inFlight?.committed, false);

    // Reject an active attempt tied to a different recovery ID.
    await assert.rejects(
      () => restartedAdapter.reconcileInFlight(desc, {
        ...driver,
        async readActiveAttempt() { return { attemptId: 2n, recoveryId: 999n }; },
      }),
      (err: unknown) => err instanceof FencedExecutionError && err.code === 'recovery_mismatch',
    );

    const rec = await restartedAdapter.reconcileInFlight(desc, driver);
    assert.equal(rec.action, 'finalized');
    assert.equal(rec.result?.status, 'completed');
    assert.equal(rec.result?.attemptId, 2n);
    assert.equal(rec.state.status, 'completed');
    assert.equal(probeDispatched, 1);
    assert.equal(stats().completedExternalCalls, 0);
    assert.equal(stats().liveAttemptId, null);
    assert.equal(await restarted.backing.hasIdempotencyKey(rec.result!.idempotencyKey), true);
    assert.equal(await restarted.backing.hasConsumedRecovery(reqKeyFor(desc), 6n), true);
  }

  // Reconcile after the key is saved but saving the recovery ID fails. The next authorized attempt can still complete.
  {
    const desc = baseDescriptor({ requestId: 912n });
    const { store, backing, faults } = createStrictUniqueStore();
    const adapter = new FencedExecutionAdapter(store);
    const { driver, stats } = createOneShotDriver({
      probeState: async () => ({ state: 'confirmed_no_effect', provenNoEffect: true }),
    });

    const first = await adapter.execute(desc, driver);
    assert.equal(first.status, 'failed_no_effect');

    const recovery2 = { recoveryId: 7n, expectedReportId: 30n, authoriser: REVIEWER_ADDR };
    faults.failMarkRecovery = true;
    await assert.rejects(
      () => adapter.execute(desc, driver, { recovery: recovery2 }),
      /markRecoveryConsumed transient failure/,
    );
    const attempt2Key = deriveEffectIdempotencyKey({ ...desc, attemptId: 2n });
    assert.equal(await backing.hasIdempotencyKey(attempt2Key), true);
    assert.equal(await backing.hasConsumedRecovery(reqKeyFor(desc), 7n), false);

    // Reuse the existing idempotency key in a store that rejects duplicate inserts.
    faults.failMarkRecovery = false;
    const rec = await adapter.reconcileInFlight(desc, driver);
    assert.equal(rec.action, 'finalized');
    assert.equal(rec.result?.status, 'failed_no_effect');
    assert.equal(rec.result?.attemptId, 2n);
    assert.equal(rec.result?.reportId, 31n);
    assert.equal(await backing.hasConsumedRecovery(reqKeyFor(desc), 7n), true);
    assert.equal(stats().completedExternalCalls, 0);

    // Recovery ID 8 completes with one external call.
    const finalRes = await adapter.execute(desc, driver, {
      recovery: { recoveryId: 8n, expectedReportId: 31n, authoriser: REVIEWER_ADDR },
    });
    assert.equal(finalRes.status, 'completed');
    assert.equal(finalRes.attemptId, 3n);
    assert.equal(stats().completedExternalCalls, 1, 'strictly 1 external effect execution end-to-end');
    assert.equal(stats().liveAttemptId, null);
  }
});

test('execution and reconciliation reject stale, invalid or unexpected recovery IDs', async () => {
  // For an idle request, an invalid attempt ID or unexpected recovery ID stops execution before beginning an attempt.
  {
    const desc = baseDescriptor({ requestId: 913n });
    const adapter = new FencedExecutionAdapter();
    let beginCalls = 0;
    const baseDriver: FencedExecutionDriver = {
      async checkSupport() { return { usable: true }; },
      async beginAttempt() {
        beginCalls += 1;
        return { attemptId: 1n };
      },
      async executeExternal() { throw new Error('unreachable'); },
      async recordCompletion() {},
      async reportAttempt() {},
    };

    await assert.rejects(
      () => adapter.execute(desc, { ...baseDriver, async readActiveAttempt() { return { attemptId: 0n }; } }),
      (err: unknown) => err instanceof FencedExecutionError && err.code === 'invalid_attempt_id',
    );
    await assert.rejects(
      () => adapter.execute(desc, { ...baseDriver, async readActiveAttempt() { return { attemptId: 1n, recoveryId: 99n }; } }),
      (err: unknown) => err instanceof FencedExecutionError && err.code === 'recovery_mismatch',
    );
    assert.equal(beginCalls, 0, 'beginAttempt must not run when readActiveAttempt returns invalid or mismatched fence');
    assert.equal(adapter.getState(desc).status, 'idle');
  }

  // A retry rejects invalid or stale attempt IDs and mismatched recovery IDs before beginning an attempt.
  {
    const desc = baseDescriptor({ requestId: 914n });
    const adapter = new FencedExecutionAdapter();
    let beginCalls = 0;
    const first = await adapter.execute(desc, {
      async checkSupport() { return { usable: true }; },
      async beginAttempt() { return { attemptId: 1n }; },
      async executeExternal() { return { status: 'failed_no_effect', provenNoEffect: true }; },
      async recordCompletion() {},
      async reportAttempt() { return { reportId: 40n }; },
    });
    assert.equal(first.status, 'failed_no_effect');

    const recovery = { recoveryId: 5n, expectedReportId: 40n, authoriser: REVIEWER_ADDR };
    const recoveryDriver: FencedExecutionDriver = {
      async checkSupport() { return { usable: true }; },
      async beginAttempt() {
        beginCalls += 1;
        return { attemptId: 2n, recoveryId: 5n };
      },
      async executeExternal() { throw new Error('unreachable'); },
      async recordCompletion() {},
      async reportAttempt() {},
    };

    for (const [badActive, expectedCode] of [
      [{ attemptId: 0n }, 'invalid_attempt_id'],
      [{ attemptId: 1n, recoveryId: 5n }, 'invalid_attempt_id'],
      [{ attemptId: 2n }, 'recovery_mismatch'],
      [{ attemptId: 2n, recoveryId: 999n }, 'recovery_mismatch'],
    ] as const) {
      await assert.rejects(
        () => adapter.execute(desc, { ...recoveryDriver, async readActiveAttempt() { return badActive; } }, { recovery }),
        (err: unknown) => err instanceof FencedExecutionError && err.code === expectedCode,
      );
    }
    assert.equal(beginCalls, 0, 'beginAttempt must not run on invalid, stale, or mismatched readActiveAttempt');
    assert.equal(adapter.getState(desc).status, 'failed_no_effect');
  }

  // An invalid or stale attempt ID or mismatched recovery ID leaves a retry in flight.
  {
    const desc = baseDescriptor({ requestId: 915n });
    const store = new TestDurableStore(true);
    await store.setRequest(reqKeyFor(desc), {
      status: 'in_flight',
      frozen: false,
      completed: false,
      latestAttemptId: 1n,
      latestReportId: 41n,
      latestReportKind: SplitReportKind.FailedNoEffect,
      effectHash: null,
      pendingFinalization: null,
      inFlight: {
        attemptId: null,
        idempotencyKey: null,
        committed: false,
        previousStatus: 'failed_no_effect',
        recoveryId: 6n,
      },
    });
    const adapter = new FencedExecutionAdapter(store);

    for (const [badActive, expectedCode] of [
      [{ attemptId: 0n }, 'invalid_attempt_id'],
      [{ attemptId: 1n, recoveryId: 6n }, 'invalid_attempt_id'],
      [{ attemptId: 2n }, 'recovery_mismatch'],
      [{ attemptId: 2n, recoveryId: 999n }, 'recovery_mismatch'],
    ] as const) {
      await assert.rejects(
        () => adapter.reconcileInFlight(desc, {
          async readActiveAttempt() { return badActive; },
          async recordCompletion() { throw new Error('unreachable'); },
          async reportAttempt() { throw new Error('unreachable'); },
        }),
        (err: unknown) => err instanceof FencedExecutionError && err.code === expectedCode,
      );
      const stillInFlight = await adapter.getStateAsync(desc);
      assert.equal(stillInFlight.status, 'in_flight', `${expectedCode} must not restore previousStatus`);
      assert.equal(stillInFlight.inFlight?.committed, false);
    }
  }

  // Reconciliation rejects an unexpected recovery ID without consuming it.
  {
    const desc = baseDescriptor({ requestId: 916n });
    const store = new TestDurableStore(true);
    await store.setRequest(reqKeyFor(desc), {
      status: 'in_flight',
      frozen: false,
      completed: false,
      latestAttemptId: null,
      latestReportId: null,
      latestReportKind: null,
      effectHash: null,
      pendingFinalization: null,
      inFlight: {
        attemptId: null,
        idempotencyKey: null,
        committed: false,
        previousStatus: 'idle',
      },
    });
    const adapter = new FencedExecutionAdapter(store);

    await assert.rejects(
      () => adapter.reconcileInFlight(desc, {
        async readActiveAttempt() { return { attemptId: 1n, recoveryId: 999n }; },
        async recordCompletion() { throw new Error('unreachable'); },
        async reportAttempt() { throw new Error('unreachable'); },
      }),
      (err: unknown) => err instanceof FencedExecutionError && err.code === 'recovery_mismatch',
    );
    assert.equal(await store.hasConsumedRecovery(reqKeyFor(desc), 999n), false);
    assert.equal((await adapter.getStateAsync(desc)).status, 'in_flight');
  }
});

test('recovery keeps the ID until the driver can identify and finalise the active attempt after a crash', async () => {
  const desc = baseDescriptor({ requestId: 917n });
  const store = new TestDurableStore(true);
  const adapter = new FencedExecutionAdapter(store);

  // Attempt #1 fails with proven no-effect (reportId 50n).
  const first = await adapter.execute(desc, {
    async checkSupport() { return { usable: true }; },
    async beginAttempt() { return { attemptId: 1n }; },
    async executeExternal() { return { status: 'failed_no_effect', provenNoEffect: true }; },
    async recordCompletion() {},
    async reportAttempt() { return { reportId: 50n }; },
  });
  assert.equal(first.status, 'failed_no_effect');

  // Attempt #2 consumes one-shot recoveryId 12n on-chain during beginAttempt, then crashes before saveFlight(2n, key2).
  const recovery = { recoveryId: 12n, expectedReportId: 50n, authoriser: REVIEWER_ADDR };
  const consumedOnChain = new Set<bigint>();
  let liveAttempt: { attemptId: bigint; recoveryId: bigint } | null = null;
  let preCommitSnap: DurableSnapshot | undefined;

  await assert.rejects(
    () => adapter.execute(desc, {
      async checkSupport() { return { usable: true }; },
      async beginAttempt({ recovery: r }) {
        assert.ok(r && !consumedOnChain.has(r.recoveryId), 'one-shot recovery must only be consumed once');
        consumedOnChain.add(r.recoveryId);
        liveAttempt = { attemptId: 2n, recoveryId: r.recoveryId };
        preCommitSnap = store.snapshot();
        throw new Error('SIMULATED_SIGKILL_POST_BEGIN');
      },
      async executeExternal() { throw new Error('unreachable'); },
      async recordCompletion() {},
      async reportAttempt() {},
    }, { recovery }),
    /SIMULATED_SIGKILL_POST_BEGIN/,
  );
  assert.ok(preCommitSnap);
  assert.deepEqual(liveAttempt, { attemptId: 2n, recoveryId: 12n });

  const restartedStore = new TestDurableStore(true, preCommitSnap);
  const restarted = new FencedExecutionAdapter(restartedStore);

  // Keep the attempt and its recovery ID when the driver has no on-chain lookup.
  const rMissing = await restarted.reconcileInFlight(desc, {
    async recordCompletion() { throw new Error('must not finalize while on-chain status unknown'); },
    async reportAttempt() { throw new Error('must not report while on-chain status unknown'); },
    async probeExternalState() { throw new Error('must not probe while on-chain status unknown'); },
  });
  assert.equal(rMissing.action, 'in_flight');
  assert.equal(rMissing.state.status, 'in_flight');
  assert.equal(rMissing.state.inFlight?.committed, false);
  assert.equal(rMissing.state.inFlight?.previousStatus, 'failed_no_effect');
  assert.equal(rMissing.state.inFlight?.recoveryId, 12n);

  // An unknown result from the lookup also leaves the attempt in flight.
  const rUndefined = await restarted.reconcileInFlight(desc, {
    async readActiveAttempt() { return undefined; },
    async recordCompletion() { throw new Error('must not finalize while on-chain status unknown'); },
    async reportAttempt() { throw new Error('must not report while on-chain status unknown'); },
    async probeExternalState() { throw new Error('must not probe while on-chain status unknown'); },
  });
  assert.equal(rUndefined.action, 'in_flight');
  assert.equal(rUndefined.state.status, 'in_flight');
  assert.equal(rUndefined.state.inFlight?.committed, false);
  assert.equal(rUndefined.state.inFlight?.previousStatus, 'failed_no_effect');
  assert.equal(rUndefined.state.inFlight?.recoveryId, 12n);

  const persistedBeforeAdopt = await restarted.getStateAsync(desc);
  assert.equal(persistedBeforeAdopt.status, 'in_flight');
  assert.equal(persistedBeforeAdopt.inFlight?.recoveryId, 12n);
  assert.equal(await restartedStore.hasConsumedRecovery(reqKeyFor(desc), 12n), false);

  // An active attempt belongs to the original request terms even when its ID was lost in the crash.
  for (const changed of [{ responseClass: TX_HASH_1 }, { parametersHash: TX_HASH_1 }]) {
    let probed = false;
    await assert.rejects(restarted.reconcileInFlight({ ...desc, ...changed }, {
      async readActiveAttempt() { return liveAttempt; },
      async probeExternalState() {
        probed = true;
        return { state: 'confirmed_no_effect', provenNoEffect: true };
      },
      async recordCompletion() {},
      async reportAttempt() { return { reportId: 51n }; },
    }), { code: 'invalid_descriptor' });
    assert.equal(probed, false);
    assert.deepEqual(await restarted.getStateAsync(desc), persistedBeforeAdopt);
    assert.equal(await restartedStore.hasConsumedRecovery(reqKeyFor(desc), 12n), false);
  }

  // When the chain reports attempt 2 for recovery 12, reconciliation adopts and finalizes the attempt.
  const expectedKey2 = deriveEffectIdempotencyKey({ ...desc, attemptId: 2n });
  let completedInput: CompletionRecordInput | undefined;
  const rAdopted = await restarted.reconcileInFlight(desc, {
    async readActiveAttempt() { return liveAttempt; },
    async probeExternalState(ctx) {
      assert.equal(ctx.attemptId, 2n);
      assert.equal(ctx.idempotencyKey, expectedKey2);
      assert.equal(ctx.recoveryId, 12n);
      return { state: 'confirmed_completed', effectHash: EFFECT_HASH_2 };
    },
    async recordCompletion(input) {
      completedInput = input;
      liveAttempt = null;
      return { txHash: TX_HASH_1 };
    },
    async reportAttempt() { throw new Error('unexpected report'); },
  });

  assert.equal(rAdopted.action, 'finalized');
  assert.equal(rAdopted.result?.status, 'completed');
  assert.equal(rAdopted.result?.attemptId, 2n);
  assert.equal(rAdopted.result?.idempotencyKey, expectedKey2);
  assert.equal(rAdopted.state.status, 'completed');
  assert.equal(rAdopted.state.latestAttemptId, 2n);
  assert.equal(rAdopted.state.inFlight, null);
  assert.equal(completedInput?.attemptId, 2n);
  assert.equal(completedInput?.effectHash, EFFECT_HASH_2);
  assert.equal(await restartedStore.hasIdempotencyKey(expectedKey2), true);
  assert.equal(await restartedStore.hasConsumedRecovery(reqKeyFor(desc), 12n), true);
});

test('reconcileInFlight passes recovery to readActiveAttempt, guards legacy reported records, and preserves probe report kinds', async () => {
  // 1. Pass { descriptor, recovery } to driver.readActiveAttempt when flight.recoveryId !== undefined.
  const desc1 = baseDescriptor({ requestId: 9101n });
  const store1 = new InMemoryFencedExecutionStore();
  const adapter1 = new FencedExecutionAdapter(store1);
  // Seed attempt 1 as FailedNoEffect (reportId 70n), then crash during uncommitted recovery attempt 2 (recoveryId 15n).
  const firstKey = deriveEffectIdempotencyKey({ ...desc1, attemptId: 1n });
  const reqKey1 = `${desc1.chainId}:${desc1.requestsAddress.toLowerCase()}:${desc1.appId.toLowerCase()}:${desc1.requestId}`;
  store1.setRequest(reqKey1, {
    status: 'failed_no_effect',
    frozen: false,
    completed: false,
    latestAttemptId: 1n,
    latestReportId: 70n,
    latestReportKind: SplitReportKind.FailedNoEffect,
    effectHash: null,
    pendingFinalization: null,
    inFlight: null,
  });
  store1.markIdempotencyKeyUsed(firstKey);
  const recovery = { recoveryId: 15n, expectedReportId: 70n, authoriser: REVIEWER_ADDR };
  let capturedSnapshot: FencedRequestRecord | undefined;
  await assert.rejects(
    adapter1.execute(
      desc1,
      {
        async checkSupport() { return { usable: true }; },
        async beginAttempt() {
          capturedSnapshot = adapter1.getState(desc1);
          throw new Error('crash after on-chain beginAttempt');
        },
        async executeExternal() { throw new Error('unreachable'); },
        async recordCompletion() {},
        async reportAttempt() {},
      },
      { recovery, allocator: ALLOCATOR_ADDR, executor: EXECUTOR_ADDR },
    ),
  );
  assert.ok(capturedSnapshot);
  store1.setRequest(reqKey1, capturedSnapshot);

  let receivedRecoveryId: bigint | undefined;
  const r1 = await adapter1.reconcileInFlight(desc1, {
    async readActiveAttempt(params) {
      receivedRecoveryId = params.recovery?.recoveryId;
      return params.recovery ? { attemptId: 2n, recoveryId: params.recovery.recoveryId } : { attemptId: 2n };
    },
    async probeExternalState() { return { state: 'confirmed_completed', effectHash: EFFECT_HASH_2 }; },
    async recordCompletion() { return { txHash: TX_HASH_1 }; },
    async reportAttempt() { throw new Error('unexpected'); },
  });
  assert.equal(receivedRecoveryId, 15n);
  assert.equal(r1.action, 'finalized');
  assert.equal(r1.result?.attemptId, 2n);

  // 2. Legacy in_flight record with inFlight: null AND already-reported latestAttemptId must NOT re-finalize attempt 1,
  //    and must preserve probeOutcome's actual SplitReportKind (PartialEffect = 2 / ContradictoryEffect = 4).
  for (const [probeState, expectedKind] of [
    ['confirmed_partial_effect', SplitReportKind.PartialEffect],
    ['contradictory', SplitReportKind.ContradictoryEffect],
  ] as const) {
    const desc2 = baseDescriptor({ requestId: expectedKind === 2 ? 9102n : 9103n });
    const store2 = new InMemoryFencedExecutionStore();
    const reqKey2 = `${desc2.chainId}:${desc2.requestsAddress.toLowerCase()}:${desc2.appId.toLowerCase()}:${desc2.requestId}`;
    store2.setRequest(reqKey2, {
      status: 'in_flight',
      frozen: false,
      completed: false,
      latestAttemptId: 1n,
      latestReportId: 77n,
      latestReportKind: SplitReportKind.FailedNoEffect,
      effectHash: null,
      pendingFinalization: null,
      inFlight: null,
    });
    const adapter2 = new FencedExecutionAdapter(store2);
    let reportCalled = 0;
    const rec = await adapter2.reconcileInFlight(desc2, {
      async recordCompletion() { throw new Error('must not finalize already-reported attempt'); },
      async reportAttempt() { reportCalled += 1; },
      async probeExternalState() { return { state: probeState }; },
    });
    assert.equal(reportCalled, 0, 'already-reported latestAttemptId must not be re-finalized');
    assert.equal(rec.action, 'frozen');
    assert.equal(rec.state.frozen, true);
    assert.equal(rec.state.latestReportKind, expectedKind);
  }

  // 3. classifyExternalEffectOutcome guards null/non-record context and ignores prototype-inherited error.
  const nullCtx = classifyExternalEffectOutcome(
    { status: 'completed', effectHash: EFFECT_HASH_1 },
    null as never,
  );
  assert.equal(nullCtx.kind, 'Completed');
  const inheritedErr = Object.assign(Object.create({ error: ExternalEffectError.noEffect('inherited') }), {
    status: 'completed',
    effectHash: EFFECT_HASH_1,
  });
  const ownStatus = classifyExternalEffectOutcome(inheritedErr, 'bad-context' as never);
  assert.equal(ownStatus.kind, 'Completed');

  // 4. Raw structured outcomes with an own `error` property must stay classified by `status`,
  //    never downgraded by the `{ error, probe }` wrapper branch.
  const noEffectErr = ExternalEffectError.noEffect('wrapper must not override explicit status');
  assert.equal(
    classifyExternalEffectOutcome({ status: 'partial_effect', error: noEffectErr } as never).kind,
    'PartialEffect',
  );
  assert.equal(
    classifyExternalEffectOutcome({ status: 'contradictory_effect', error: noEffectErr } as never).kind,
    'ContradictoryEffect',
  );
  assert.equal(
    classifyExternalEffectOutcome({ status: 'unknown', error: noEffectErr } as never).kind,
    'OutcomeUnknown',
  );
  assert.equal(
    classifyExternalEffectOutcome({ status: 'completed', effectHash: EFFECT_HASH_1, error: undefined } as never).kind,
    'Completed',
  );
  // Wrapper without a string `status` still classifies via `error` / `probe`.
  assert.equal(
    classifyExternalEffectOutcome({ error: noEffectErr }).kind,
    'FailedNoEffect',
  );

  // Invalid or unrecognized probe must yield OutcomeUnknown rather than falling through to FailedNoEffect.
  for (const badInput of [
    { error: noEffectErr, probe: 'bad' },
    { error: noEffectErr, probe: 42 },
    { error: noEffectErr, probe: [] },
    { error: noEffectErr, probe: { state: 'bogus' } },
  ]) {
    const out = classifyExternalEffectOutcome(badInput);
    assert.equal(out.kind, 'OutcomeUnknown');
  }
  const invalidCtxProbe = classifyExternalEffectOutcome(
    { error: new Error('socket closed') },
    { probe: 'bad' as never },
  );
  assert.equal(invalidCtxProbe.kind, 'OutcomeUnknown');
  const noReasonInvalidProbe = classifyExternalEffectOutcome(
    { error: undefined, probe: { state: 'bogus' } },
  );
  assert.equal(noReasonInvalidProbe.kind, 'OutcomeUnknown');
  assert.equal(noReasonInvalidProbe.reason, 'invalid_probe');
});

test('explicit null probe fails closed to OutcomeUnknown instead of falling back to FailedNoEffect or context probe', async () => {
  const noEffectErr = ExternalEffectError.noEffect('driver claimed no effect');
  const validNoEffectProbe = { state: 'confirmed_no_effect' as const, provenNoEffect: true };

  // Explicit probe: null alone must not fall through to ExternalEffectError.provenNoEffect.
  const nullAlone = classifyExternalEffectOutcome({ error: noEffectErr, probe: null });
  assert.equal(nullAlone.kind, 'OutcomeUnknown');

  // Explicit probe: null must not fall back to a valid context.probe.
  const nullOverCtx = classifyExternalEffectOutcome(
    { error: noEffectErr, probe: null },
    { probe: validNoEffectProbe },
  );
  assert.equal(nullOverCtx.kind, 'OutcomeUnknown');

  // probeExternalState() returning null must fail closed to OutcomeUnknown during execute().
  const adapter = new FencedExecutionAdapter();
  const reportedKinds: number[] = [];
  const driver: FencedExecutionDriver = {
    async checkSupport() { return { usable: true }; },
    async beginAttempt() { return { attemptId: 1n }; },
    async executeExternal() { throw noEffectErr; },
    async probeExternalState() { return null as never; },
    async recordCompletion() { return { txHash: TX_HASH_1 }; },
    async reportAttempt(input) {
      reportedKinds.push(input.kind);
      return { reportId: 1n, txHash: TX_HASH_1 };
    },
  };
  const result = await adapter.execute(baseDescriptor(), driver, {
    allocator: ALLOCATOR_ADDR,
    executor: EXECUTOR_ADDR,
  });
  assert.equal(result.status, 'frozen');
  assert.deepEqual(reportedKinds, [SplitReportKind.OutcomeUnknown]);
  if (result.status === 'frozen') {
    assert.equal(result.outcome.kind, 'OutcomeUnknown');
  }
});
