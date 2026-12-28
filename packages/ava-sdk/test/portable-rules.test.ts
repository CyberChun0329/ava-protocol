import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import {
  BaseError,
  concatHex,
  decodeErrorResult,
  encodeAbiParameters,
  keccak256,
  numberToHex,
  stringToHex,
  toHex,
  zeroHash,
  type Abi,
  type Address,
  type Hex,
} from 'viem';
import { createEphemeralAccount, loadForgeArtifactSync as loadForgeArtifact, startAnvil } from './_anvil-helper.ts';
import { avaAbis } from '@ava-protocol/sdk';
import {
  APPROVAL_RULE,
  ASSESSMENT_RULE,
  CONFORMANCE_TIERS,
  COMMITMENT_RECIPIENT_HASH_DOMAIN,
  DERIVATION_STATUS,
  DISPATCH_STAGE,
  DISPATCH_TRACK,
  PORTABLE_COMMITMENT_RULE_V1,
  REFUSAL_CODE,
  REFUSAL_NAMES,
  STRICT_JOINT_OUTCOME_REQUIRED_FIELDS,
  applyRuleUpdate,
  batchCommitmentExtensionAbi,
  checkPartialInfoProjection,
  commitmentExtensionAbis,
  compareJointOutcome,
  deriveCommitmentRecipientHash,
  dispatchTrackGuardAbi,
  evaluateNoticeLifecycle,
  evaluatePortableRuleV1,
  evaluatePortableWindowV1,
  getRuleConfigEntry,
  keccakRuleConfigHash,
  normalizeRuleConfig,
  noticeObligationExtensionAbi,
  poseidonRuleConfigHash,
  validateFormationIngress,
  type PortableRuleFactsInput,
  type RuleConfigInput,
} from '@ava-protocol/sdk/portable-rules';

const VALID_CORE_FACTS: PortableRuleFactsInput = Object.freeze({
  orderExists: true,
  consumed: false,
  cancelled: false,
  premature: false,
  expired: false,
  stayBlocked: false,
  subjectMismatch: false,
  subjectInactive: false,
  authCurrent: true,
  authUnbroken: true,
  assessmentCurrent: true,
  formationValid: true,
  effectUnknown: false,
  insufficientInfo: false,
  emptyBatch: false,
});

const VALID_TIMING_BASE_FACTS: PortableRuleFactsInput = Object.freeze({
  orderExists: true,
  consumed: false,
  cancelled: false,
  stayBlocked: false,
  subjectMismatch: false,
  subjectInactive: false,
  authCurrent: true,
  authUnbroken: true,
  assessmentCurrent: true,
  formationValid: true,
  effectUnknown: false,
  insufficientInfo: false,
  emptyBatch: false,
});

const sdkRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = resolve(sdkRoot, '../..');

const SPEC_ORDER_CORE_SHA256 = 'f25187277bfafe853df255bf8579fe3f538caf3a40827402db2381a12a2dd828';
const ALT_ORDER_CORE_SHA256 = '5df39d496eee68deb7c496fdbbf5976725cc1188853781e3987a8adce72e2304';

const ROOT_ADMIN = createEphemeralAccount();
const RESOLVER = createEphemeralAccount();
const AUTHORISER = createEphemeralAccount();
const ACTOR = createEphemeralAccount();
const PRODUCER = createEphemeralAccount();
const INACTIVE_ACTOR = createEphemeralAccount();

const h = (label: string): Hex => keccak256(stringToHex(label));

function stripAbiInternalTypes(node: unknown, isParam = false): unknown {
  if (Array.isArray(node)) return node.map(item => stripAbiInternalTypes(item, isParam));
  if (!node || typeof node !== 'object') return node;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (isParam && k === 'internalType') continue;
    const recurse = isParam ? k === 'components' : k === 'inputs' || k === 'outputs';
    out[k] = recurse && Array.isArray(v) ? stripAbiInternalTypes(v, true) : v;
  }
  return out;
}

function extractRevertData(err: unknown): Hex | null {
  const seen = new Set<unknown>();
  const stack: unknown[] = [err];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (!cur || typeof cur !== 'object' || seen.has(cur)) continue;
    seen.add(cur);
    const obj = cur as Record<string, unknown>;
    for (const field of ['data', 'raw', 'revertData']) {
      const v = obj[field];
      if (typeof v === 'string' && v.startsWith('0x') && v.length >= 10) {
        return v as Hex;
      }
      if (v && typeof v === 'object') stack.push(v);
    }
    if (obj.cause) stack.push(obj.cause);
    if (cur instanceof BaseError && typeof cur.walk === 'function') {
      const inner = cur.walk(e => {
        const rec = e as { data?: unknown };
        return typeof rec?.data === 'string' && rec.data.startsWith('0x') && rec.data.length >= 10;
      }) as { data?: Hex } | null;
      if (inner?.data) return inner.data;
    }
  }
  return null;
}

interface BatchSlotInput {
  obligationId: Hex;
  termsHash: Hex;
  effectHash: Hex;
  caseScope: Hex;
  enclosingScope: Hex;
  actor: Address;
  roleKey: Hex;
  actionKey: Hex;
  expectedSubjectId: Hex;
  originStateId: bigint;
  originTransitionId: bigint;
  revocationEpochAtSelection: bigint;
  selectedAt: bigint;
  dueTick: bigint;
  mode: number;
  formFlags: number;
}

function encodeBatchPayload(slots: readonly BatchSlotInput[]): Hex {
  const chunks: Hex[] = [
    toHex('AVAB'),
    numberToHex(1, { size: 1 }),
    numberToHex(1, { size: 1 }),
    numberToHex(slots.length, { size: 2 }),
  ];
  for (const s of slots) {
    const rec = concatHex([
      s.obligationId,
      s.termsHash,
      s.effectHash,
      s.caseScope,
      s.enclosingScope,
      s.actor,
      s.roleKey,
      s.actionKey,
      s.expectedSubjectId,
      numberToHex(s.originStateId, { size: 8 }),
      numberToHex(s.originTransitionId, { size: 8 }),
      numberToHex(s.revocationEpochAtSelection, { size: 8 }),
      numberToHex(s.selectedAt, { size: 5 }),
      numberToHex(s.dueTick, { size: 5 }),
      numberToHex(s.mode, { size: 1 }),
      numberToHex(s.formFlags, { size: 1 }),
    ]);
    assert.equal((rec.length - 2) / 2, 312, 'AVAB record must be 312 bytes');
    chunks.push(rec);
  }
  return concatHex(chunks);
}

test('exhaustive 49,152 core and 196,608 full decision-table parity against decoupled independent oracle + 12 RuleConfig hashes', async () => {
  assert.equal(PORTABLE_COMMITMENT_RULE_V1.schema, 'ava.portable-commitment-rule.v1');
  assert.equal(
    PORTABLE_COMMITMENT_RULE_V1.dualTrackOwnership.onChainEnforcement,
    'AVADispatchTrackGuard.consumeForTrack + handoffEpoch EIP-712 binding',
  );
  assert.deepEqual(PORTABLE_COMMITMENT_RULE_V1.commitmentExtensions, [
    'AVANoticeObligationExtension',
    'AVADispatchTrackGuard',
    'AVABatchCommitmentExtension',
  ]);
  assert.deepEqual(
    CONFORMANCE_TIERS.map(t => t.tier),
    ['C1', 'C2', 'C3', 'C4', 'C5'],
  );
  assert.equal(APPROVAL_RULE.S, 0);
  assert.equal(APPROVAL_RULE.L, 1);
  assert.equal(APPROVAL_RULE.U, 2);
  assert.equal(ASSESSMENT_RULE.AT_SELECTION, 0);
  assert.equal(ASSESSMENT_RULE.AT_EXECUTION, 1);
  assert.equal(REFUSAL_CODE.INVALID_FORMATION, 12);
  assert.equal(REFUSAL_NAMES[12], 'INVALID_FORMATION');
  assert.equal(DISPATCH_TRACK.DIRECT, 1);
  assert.equal(DISPATCH_TRACK.BATCH_COMMITMENT, 2);
  assert.equal(DISPATCH_TRACK.PROOF_SETTLEMENT, 3);
  assert.equal(DISPATCH_STAGE.DISPATCHED, 2);
  assert.equal(DERIVATION_STATUS.NOT_TRIGGERED, 0);
  assert.equal(DERIVATION_STATUS.TRIGGERED, 1);
  assert.equal(DERIVATION_STATUS.UNKNOWN, 2);

  // Verify exact runtime export surface (27 exports) and deep-freeze immutability of shared tables & constants.
  const portableRulesNamespace = await import('@ava-protocol/sdk/portable-rules');
  assert.equal(Object.keys(portableRulesNamespace).length, 27);
  for (const frozenObj of [
    PORTABLE_COMMITMENT_RULE_V1,
    PORTABLE_COMMITMENT_RULE_V1.ruleSpace,
    PORTABLE_COMMITMENT_RULE_V1.ruleSpace.configs,
    PORTABLE_COMMITMENT_RULE_V1.decisionTable.entries,
    PORTABLE_COMMITMENT_RULE_V1.decisionTable.entries[0],
    getRuleConfigEntry({ approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: false }),
    APPROVAL_RULE,
    ASSESSMENT_RULE,
    REFUSAL_CODE,
    REFUSAL_NAMES,
    CONFORMANCE_TIERS,
    CONFORMANCE_TIERS[0],
    DISPATCH_TRACK,
    DISPATCH_STAGE,
    DERIVATION_STATUS,
    STRICT_JOINT_OUTCOME_REQUIRED_FIELDS,
    noticeObligationExtensionAbi,
    noticeObligationExtensionAbi[0],
    dispatchTrackGuardAbi,
    dispatchTrackGuardAbi[0],
    batchCommitmentExtensionAbi,
    batchCommitmentExtensionAbi[0],
    commitmentExtensionAbis,
  ]) {
    assert.equal(Object.isFrozen(frozenObj), true, 'Shared portable-rules table/constant/ABI must be deep-frozen');
  }
  assert.throws(() => {
    (PORTABLE_COMMITMENT_RULE_V1.decisionTable.entries[0] as unknown as { code: number }).code = 99;
  }, TypeError);
  assert.throws(() => {
    (getRuleConfigEntry({ approvalRule: 'S' }) as unknown as { requireActiveSubjectOnS: boolean }).requireActiveSubjectOnS = true;
  }, TypeError);
  assert.throws(() => {
    (noticeObligationExtensionAbi as unknown as unknown[]).pop();
  }, TypeError);
  assert.throws(() => {
    (commitmentExtensionAbis as unknown as { noticeObligation: unknown }).noticeObligation = [];
  }, TypeError);
  assert.equal(
    evaluatePortableRuleV1({ approvalRule: 'S', assessmentRule: 'at_selection' }, { orderExists: false }).refusalCode,
    REFUSAL_CODE.NO_ORDER,
  );
  // Fail-closed: empty or omitted facts MUST refuse with INSUFFICIENT_INFO (14), never PERMITTED!
  for (const cfg of PORTABLE_COMMITMENT_RULE_V1.ruleSpace.configs) {
    const emptyRes = evaluatePortableRuleV1(cfg, {});
    assert.equal(emptyRes.permitted, false, `empty facts must fail closed under ${cfg.id}`);
    assert.equal(emptyRes.refusalCode, REFUSAL_CODE.INSUFFICIENT_INFO);
    assert.equal(emptyRes.refusalName, 'INSUFFICIENT_INFO');
    const undefRes = evaluatePortableRuleV1(cfg, undefined);
    assert.equal(undefRes.permitted, false, `undefined facts must fail closed under ${cfg.id}`);
    assert.equal(undefRes.refusalCode, REFUSAL_CODE.INSUFFICIENT_INFO);
  }

  type IndependentOracleModule = {
    evaluateIndependentOracle: (
      cfg: RuleConfigInput,
      facts: PortableRuleFactsInput,
    ) => { permitted: boolean; refusalCode: number; refusalName: string; allTriggeredCodes: number[] };
  };

  const fixturesDir = resolve(sdkRoot, 'test/fixtures/portable-rules');
  const oracleMod = (await import(
    pathToFileURL(resolve(fixturesDir, 'independent-oracle.mjs')).href
  )) as IndependentOracleModule;

  const specJson = JSON.parse(
    readFileSync(resolve(sdkRoot, 'spec/portable-rule-v1.json'), 'utf8'),
  ) as {
    schema: string;
    commitmentExtensions: string[];
    dualTrackOwnership: { onChainEnforcement: string };
    ruleSpace: {
      updateLaws: Array<{
        id: string;
        operation: string;
        semantics: string;
        preservesRequireActiveSubjectOnS: boolean;
      }>;
      configs: Array<{
        id: string;
        approvalRule: 'S' | 'L' | 'U';
        approvalCode: number;
        assessmentRule: 'at_selection' | 'at_execution';
        assessmentCode: number;
        requireActiveSubjectOnS: boolean;
        keccak256Hash: Hex;
        poseidonHash: string;
      }>;
    };
    noticeLifecycle: {
      states: string[];
      derivationStatuses: string[];
      lifecycleStatuses: string[];
      nextActions: string[];
      derivedPredicates: Record<string, string>;
    };
  };

  // Verify the published package export `@ava-protocol/sdk/portable-rules/spec.json` resolves to the canonical spec.
  const importedSpec = (await import('@ava-protocol/sdk/portable-rules/spec.json', { with: { type: 'json' } })) as {
    default: typeof specJson;
  };
  assert.deepEqual(importedSpec.default, specJson);

  assert.equal(specJson.schema, PORTABLE_COMMITMENT_RULE_V1.schema);
  assert.deepEqual(specJson.commitmentExtensions, [...PORTABLE_COMMITMENT_RULE_V1.commitmentExtensions]);
  assert.equal(
    specJson.dualTrackOwnership.onChainEnforcement,
    PORTABLE_COMMITMENT_RULE_V1.dualTrackOwnership.onChainEnforcement,
  );
  assert.deepEqual(specJson.ruleSpace.updateLaws, [...PORTABLE_COMMITMENT_RULE_V1.ruleSpace.updateLaws]);
  assert.equal(specJson.ruleSpace.configs.length, 12);
  assert.equal(PORTABLE_COMMITMENT_RULE_V1.ruleSpace.configs.length, 12);
  assert.deepEqual(specJson.noticeLifecycle.states, [...PORTABLE_COMMITMENT_RULE_V1.noticeLifecycle.states]);
  assert.deepEqual(
    specJson.noticeLifecycle.derivationStatuses,
    [...PORTABLE_COMMITMENT_RULE_V1.noticeLifecycle.derivationStatuses],
  );
  assert.deepEqual(specJson.noticeLifecycle.lifecycleStatuses, [...PORTABLE_COMMITMENT_RULE_V1.noticeLifecycle.lifecycleStatuses]);
  assert.deepEqual(specJson.noticeLifecycle.nextActions, [...PORTABLE_COMMITMENT_RULE_V1.noticeLifecycle.nextActions]);
  assert.deepEqual(specJson.noticeLifecycle.derivedPredicates, PORTABLE_COMMITMENT_RULE_V1.noticeLifecycle.derivedPredicates);

  // Verify all 12 Keccak256 & Poseidon RuleConfig hashes match canonical spec/portable-rule-v1.json.
  for (const cfg of specJson.ruleSpace.configs) {
    assert.equal(keccakRuleConfigHash(cfg).toLowerCase(), cfg.keccak256Hash.toLowerCase(), `Keccak mismatch for ${cfg.id}`);
    assert.equal(poseidonRuleConfigHash(cfg), BigInt(cfg.poseidonHash), `Poseidon mismatch for ${cfg.id}`);
    assert.equal(
      keccakRuleConfigHash({
        approvalRule: cfg.approvalCode,
        assessmentRule: cfg.assessmentCode,
        requireActiveSubjectOnS: cfg.requireActiveSubjectOnS,
      }).toLowerCase(),
      cfg.keccak256Hash.toLowerCase(),
    );
  }

  // Verify rule update laws including 12-config continuation separation and rejection of legacy explicit_reset_3arg.
  const fullSetStrict = applyRuleUpdate(
    { approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: false },
    { operation: 'explicit_full_set', approvalRule: 'U', assessmentRule: 'at_execution', requireActiveSubjectOnS: true },
  );
  assert.deepEqual(fullSetStrict, {
    approvalRule: 'U',
    approvalCode: APPROVAL_RULE.U,
    assessmentRule: 'at_execution',
    assessmentCode: ASSESSMENT_RULE.AT_EXECUTION,
    requireActiveSubjectOnS: true,
  });

  const switchedStrict = applyRuleUpdate(
    { approvalRule: 'L', assessmentRule: 'at_selection', requireActiveSubjectOnS: true },
    { operation: 'retain_flag_on_approval_switch', newApprovalRule: 'S' },
  );
  assert.equal(switchedStrict.approvalRule, 'S');
  assert.equal(switchedStrict.requireActiveSubjectOnS, true);
  assert.equal(evaluatePortableRuleV1(switchedStrict, { ...VALID_CORE_FACTS, subjectInactive: true }).refusalCode, REFUSAL_CODE.SUBJECT_INACTIVE);

  const switchedDefault = applyRuleUpdate(
    { approvalRule: 'L', assessmentRule: 'at_selection', requireActiveSubjectOnS: false },
    { operation: 'retain_flag_on_approval_switch', newApprovalRule: 'S' },
  );
  assert.equal(switchedDefault.approvalRule, 'S');
  assert.equal(switchedDefault.requireActiveSubjectOnS, false);
  assert.equal(evaluatePortableRuleV1(switchedDefault, { ...VALID_CORE_FACTS, subjectInactive: true }).refusalCode, REFUSAL_CODE.PERMITTED);

  assert.throws(
    () =>
      applyRuleUpdate(
        { approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: true },
        { operation: 'explicit_reset_3arg' as never, approvalRule: 'L', assessmentRule: 'at_execution' },
      ),
    /Unsupported rule update law: explicit_reset_3arg/,
  );
  assert.throws(
    () =>
      applyRuleUpdate(
        { approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: false },
        { operation: 'unknown_op' as never, approvalRule: 'L' },
      ),
    /Unsupported rule update law: unknown_op/,
  );
  assert.throws(
    () =>
      applyRuleUpdate(
        { approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: false },
        // @ts-expect-error explicit_full_set requires assessmentRule and requireActiveSubjectOnS
        { operation: 'explicit_full_set', approvalRule: 'L' },
      ),
    /explicit_full_set requires explicit approvalRule, assessmentRule, and requireActiveSubjectOnS/,
  );
  assert.throws(
    () =>
      applyRuleUpdate(
        { approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: false },
        // @ts-expect-error explicit_full_set requires approvalRule and requireActiveSubjectOnS
        { operation: 'explicit_full_set', assessmentRule: 'at_execution' },
      ),
    /explicit_full_set requires explicit approvalRule, assessmentRule, and requireActiveSubjectOnS/,
  );
  assert.throws(
    () =>
      applyRuleUpdate(
        { approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: true },
        // @ts-expect-error explicit_full_set requires explicit requireActiveSubjectOnS (never silently defaults to false)
        { operation: 'explicit_full_set', approvalRule: 'L', assessmentRule: 'at_execution' },
      ),
    /explicit_full_set requires explicit approvalRule, assessmentRule, and requireActiveSubjectOnS/,
  );
  assert.throws(
    () =>
      applyRuleUpdate(
        { approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: false },
        // @ts-expect-error explicit_full_set requires explicit approvalRule
        { operation: 'explicit_full_set', assessmentRule: 'at_execution', requireActiveSubjectOnS: true },
      ),
    /explicit_full_set requires explicit approvalRule, assessmentRule, and requireActiveSubjectOnS/,
  );
  assert.throws(
    () =>
      applyRuleUpdate(
        { approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: false },
        // @ts-expect-error explicit_full_set requires explicit assessmentRule
        { operation: 'explicit_full_set', approvalRule: 'U', requireActiveSubjectOnS: true },
      ),
    /explicit_full_set requires explicit approvalRule, assessmentRule, and requireActiveSubjectOnS/,
  );
  assert.throws(
    () =>
      applyRuleUpdate(
        { approvalRule: 'L', assessmentRule: 'at_selection', requireActiveSubjectOnS: true },
        // @ts-expect-error retain_flag_on_approval_switch requires newApprovalRule or approvalRule
        { operation: 'retain_flag_on_approval_switch' },
      ),
    /retain_flag_on_approval_switch requires explicit newApprovalRule or approvalRule/,
  );
  assert.throws(
    () =>
      applyRuleUpdate(
        { approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: false },
        { operation: 'explicit_full_set', law: 'retain_flag_on_approval_switch', approvalRule: 'L', assessmentRule: 'at_execution', requireActiveSubjectOnS: false } as never,
      ),
    /Conflicting rule update operation/,
  );

  // All 3 approval rules (S/L/U) full updates, explicit true/false toggle, and valid strict boolean domain.
  for (const [approvalRule, approvalCode] of [
    ['S', APPROVAL_RULE.S],
    ['L', APPROVAL_RULE.L],
    ['U', APPROVAL_RULE.U],
  ] as const) {
    const setTrue = applyRuleUpdate(
      { approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: false },
      { operation: 'explicit_full_set', approvalRule, assessmentRule: 'at_execution', requireActiveSubjectOnS: true },
    );
    assert.deepEqual(setTrue, {
      approvalRule,
      approvalCode,
      assessmentRule: 'at_execution',
      assessmentCode: ASSESSMENT_RULE.AT_EXECUTION,
      requireActiveSubjectOnS: true,
    });
    const toggledFalse = applyRuleUpdate(setTrue, {
      operation: 'explicit_full_set',
      approvalRule,
      assessmentRule: 'at_selection',
      requireActiveSubjectOnS: false,
    });
    assert.deepEqual(toggledFalse, {
      approvalRule,
      approvalCode,
      assessmentRule: 'at_selection',
      assessmentCode: ASSESSMENT_RULE.AT_SELECTION,
      requireActiveSubjectOnS: false,
    });
  }

  for (const [rawFlag, expectedBool] of [
    [true, true],
    [false, false],
    [1, true],
    [0, false],
    [1n, true],
    [0n, false],
  ] as const) {
    assert.equal(normalizeRuleConfig({ approvalRule: 'S', requireActiveSubjectOnS: rawFlag }).requireActiveSubjectOnS, expectedBool);
    assert.equal(
      applyRuleUpdate(
        { approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: !expectedBool },
        { operation: 'explicit_full_set', approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: rawFlag },
      ).requireActiveSubjectOnS,
      expectedBool,
    );
  }
  assert.equal(normalizeRuleConfig({ approvalRule: 'S' }).requireActiveSubjectOnS, false);

  // Hidden requireActiveSubjectOnS: true preserved across S -> L -> U -> S and multi-step sequential updates.
  const step0 = normalizeRuleConfig({ approvalRule: 'S', assessmentRule: 'at_execution', requireActiveSubjectOnS: true });
  const step1 = applyRuleUpdate(step0, { operation: 'retain_flag_on_approval_switch', newApprovalRule: 'L' });
  const step2 = applyRuleUpdate(step1, { operation: 'retain_flag_on_approval_switch', newApprovalRule: 'U' });
  const step3 = applyRuleUpdate(step2, { operation: 'retain_flag_on_approval_switch', newApprovalRule: 'S' });
  assert.deepEqual(step1, {
    approvalRule: 'L',
    approvalCode: APPROVAL_RULE.L,
    assessmentRule: 'at_execution',
    assessmentCode: ASSESSMENT_RULE.AT_EXECUTION,
    requireActiveSubjectOnS: true,
  });
  assert.deepEqual(step2, {
    approvalRule: 'U',
    approvalCode: APPROVAL_RULE.U,
    assessmentRule: 'at_execution',
    assessmentCode: ASSESSMENT_RULE.AT_EXECUTION,
    requireActiveSubjectOnS: true,
  });
  assert.deepEqual(step3, step0);
  assert.equal(evaluatePortableRuleV1(step3, { ...VALID_CORE_FACTS, subjectInactive: true }).refusalCode, REFUSAL_CODE.SUBJECT_INACTIVE);

  const step4 = applyRuleUpdate(step3, {
    law: 'explicit_full_set',
    approvalRule: 'U',
    assessmentRule: 'at_selection',
    requireActiveSubjectOnS: false,
  });
  const step5 = applyRuleUpdate(step4, { law: 'retain_flag_on_approval_switch', approvalRule: 'S' });
  assert.deepEqual(step5, {
    approvalRule: 'S',
    approvalCode: APPROVAL_RULE.S,
    assessmentRule: 'at_selection',
    assessmentCode: ASSESSMENT_RULE.AT_SELECTION,
    requireActiveSubjectOnS: false,
  });
  assert.equal(evaluatePortableRuleV1(step5, { ...VALID_CORE_FACTS, subjectInactive: true }).refusalCode, REFUSAL_CODE.PERMITTED);

  // Strict boolean domain: invalid requireActiveSubjectOnS values throw in BOTH normalizeRuleConfig and applyRuleUpdate.
  for (const invalidFlag of [2, -1, 'yes', {}, null] as const) {
    assert.throws(
      () => normalizeRuleConfig({ approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: invalidFlag as never }),
      /Invalid requireActiveSubjectOnS:/,
    );
    assert.throws(
      () =>
        applyRuleUpdate(
          { approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: true },
          {
            operation: 'explicit_full_set',
            approvalRule: 'S',
            assessmentRule: 'at_selection',
            requireActiveSubjectOnS: invalidFlag as never,
          },
        ),
      /Invalid requireActiveSubjectOnS:/,
    );
  }

  // Strict non-null & non-object validation in normalizeRuleConfig and applyRuleUpdate.
  for (const badObj of [null, 'S', 42, []] as const) {
    assert.throws(() => normalizeRuleConfig(badObj as never), /Invalid rule config:/);
    assert.throws(
      () => applyRuleUpdate({ approvalRule: 'U', assessmentRule: 'at_execution', requireActiveSubjectOnS: false }, badObj as never),
      /Invalid rule update:/,
    );
  }

  // normalizeRuleConfig: undefined keeps documented defaults; explicit null throws; valid 0/0n/false work; conflicting aliases throw.
  assert.deepEqual(normalizeRuleConfig(undefined), {
    approvalRule: 'S',
    approvalCode: APPROVAL_RULE.S,
    assessmentRule: 'at_selection',
    assessmentCode: ASSESSMENT_RULE.AT_SELECTION,
    requireActiveSubjectOnS: false,
  });
  assert.deepEqual(
    normalizeRuleConfig({ approvalRule: 0, assessmentRule: 0, requireActiveSubjectOnS: false }),
    {
      approvalRule: 'S',
      approvalCode: APPROVAL_RULE.S,
      assessmentRule: 'at_selection',
      assessmentCode: ASSESSMENT_RULE.AT_SELECTION,
      requireActiveSubjectOnS: false,
    },
  );
  assert.deepEqual(
    normalizeRuleConfig({ approvalRule: 0n, assessmentRule: 0n, requireActiveSubjectOnS: 0n }),
    {
      approvalRule: 'S',
      approvalCode: APPROVAL_RULE.S,
      assessmentRule: 'at_selection',
      assessmentCode: ASSESSMENT_RULE.AT_SELECTION,
      requireActiveSubjectOnS: false,
    },
  );
  assert.throws(() => normalizeRuleConfig({ approvalRule: null as never }), /Invalid approvalRule: null/);
  assert.throws(() => normalizeRuleConfig({ approval_rule: null as never }), /Invalid approvalRule: null/);
  assert.throws(() => normalizeRuleConfig({ assessmentRule: null as never }), /Invalid assessmentRule: null/);
  assert.throws(() => normalizeRuleConfig({ assessment_rule: null as never }), /Invalid assessmentRule: null/);
  assert.throws(() => normalizeRuleConfig({ require_active_subject_on_s: null as never }), /Invalid requireActiveSubjectOnS: null/);
  assert.throws(
    () => normalizeRuleConfig({ approvalRule: null as never, approval_rule: 'U' }),
    /Conflicting approvalRule/,
  );
  assert.throws(
    () => normalizeRuleConfig({ approvalRule: 'L', approval_rule: 'U' }),
    /Conflicting approvalRule/,
  );
  assert.throws(
    () => normalizeRuleConfig({ assessmentRule: null as never, assessment_rule: 'at_execution' }),
    /Conflicting assessmentRule/,
  );
  assert.throws(
    () => normalizeRuleConfig({ requireActiveSubjectOnS: null as never, require_active_subject_on_s: true }),
    /Conflicting requireActiveSubjectOnS/,
  );
  // Equivalent number/bigint/string alias pairs resolve cleanly without false conflicts.
  assert.deepEqual(
    normalizeRuleConfig({
      approvalRule: 0,
      approval_rule: 0n,
      assessmentRule: 1,
      assessment_rule: 1n,
      requireActiveSubjectOnS: false,
      require_active_subject_on_s: 0n,
    }),
    {
      approvalRule: 'S',
      approvalCode: APPROVAL_RULE.S,
      assessmentRule: 'at_execution',
      assessmentCode: ASSESSMENT_RULE.AT_EXECUTION,
      requireActiveSubjectOnS: false,
    },
  );
  assert.deepEqual(
    applyRuleUpdate(
      { approvalRule: 'L', assessmentRule: 'at_execution', requireActiveSubjectOnS: true },
      { operation: 'retain_flag_on_approval_switch', newApprovalRule: 0, approvalRule: 0n },
    ),
    {
      approvalRule: 'S',
      approvalCode: APPROVAL_RULE.S,
      assessmentRule: 'at_execution',
      assessmentCode: ASSESSMENT_RULE.AT_EXECUTION,
      requireActiveSubjectOnS: true,
    },
  );

  // explicit_full_set: null approvalRule / assessmentRule / both / requireActiveSubjectOnS and invalid enums throw; valid 0/0n/false succeed.
  const baseStrictCfg = { approvalRule: 'U', assessmentRule: 'at_execution', requireActiveSubjectOnS: false } as const;
  assert.throws(
    () =>
      applyRuleUpdate(baseStrictCfg, {
        operation: 'explicit_full_set',
        approvalRule: null as never,
        assessmentRule: 'at_execution',
        requireActiveSubjectOnS: false,
      }),
    /Invalid approvalRule: null/,
  );
  assert.throws(
    () =>
      applyRuleUpdate(baseStrictCfg, {
        operation: 'explicit_full_set',
        approvalRule: 'U',
        assessmentRule: null as never,
        requireActiveSubjectOnS: false,
      }),
    /Invalid assessmentRule: null/,
  );
  assert.throws(
    () =>
      applyRuleUpdate(baseStrictCfg, {
        operation: 'explicit_full_set',
        approvalRule: null as never,
        assessmentRule: null as never,
        requireActiveSubjectOnS: false,
      }),
    /Invalid approvalRule: null/,
  );
  assert.throws(
    () =>
      applyRuleUpdate(baseStrictCfg, {
        operation: 'explicit_full_set',
        approvalRule: 'INVALID' as never,
        assessmentRule: 'at_execution',
        requireActiveSubjectOnS: false,
      }),
    /Invalid approvalRule: INVALID/,
  );
  assert.throws(
    () =>
      applyRuleUpdate(baseStrictCfg, {
        operation: 'explicit_full_set',
        approvalRule: 'U',
        assessmentRule: 'invalid_mode' as never,
        requireActiveSubjectOnS: false,
      }),
    /Invalid assessmentRule: invalid_mode/,
  );
  assert.deepEqual(
    applyRuleUpdate(baseStrictCfg, {
      operation: 'explicit_full_set',
      approvalRule: 0,
      assessmentRule: 0n,
      requireActiveSubjectOnS: false,
    }),
    {
      approvalRule: 'S',
      approvalCode: APPROVAL_RULE.S,
      assessmentRule: 'at_selection',
      assessmentCode: ASSESSMENT_RULE.AT_SELECTION,
      requireActiveSubjectOnS: false,
    },
  );
  assert.deepEqual(
    applyRuleUpdate(baseStrictCfg, {
      operation: 'explicit_full_set',
      approvalRule: 0n,
      assessmentRule: 0,
      requireActiveSubjectOnS: 0n,
    }),
    {
      approvalRule: 'S',
      approvalCode: APPROVAL_RULE.S,
      assessmentRule: 'at_selection',
      assessmentCode: ASSESSMENT_RULE.AT_SELECTION,
      requireActiveSubjectOnS: false,
    },
  );

  // retain_flag_on_approval_switch: null, missing, conflicting newApprovalRule vs approvalRule throw; valid 0/0n/'S'/'L'/'U' succeed.
  assert.throws(
    () =>
      applyRuleUpdate(baseStrictCfg, {
        operation: 'retain_flag_on_approval_switch',
        newApprovalRule: null as never,
      }),
    /Invalid approvalRule: null/,
  );
  assert.throws(
    () =>
      applyRuleUpdate(baseStrictCfg, {
        operation: 'retain_flag_on_approval_switch',
        approvalRule: null as never,
      }),
    /Invalid approvalRule: null/,
  );
  assert.throws(
    () =>
      applyRuleUpdate(baseStrictCfg, {
        operation: 'retain_flag_on_approval_switch',
        newApprovalRule: null as never,
        approvalRule: 'U',
      }),
    /Conflicting newApprovalRule/,
  );
  assert.throws(
    () =>
      applyRuleUpdate(baseStrictCfg, {
        operation: 'retain_flag_on_approval_switch',
        newApprovalRule: 'L',
        approvalRule: 'U',
      }),
    /Conflicting newApprovalRule/,
  );
  for (const [nextApp, expectedName, expectedCode] of [
    [0, 'S', APPROVAL_RULE.S],
    [0n, 'S', APPROVAL_RULE.S],
    ['S', 'S', APPROVAL_RULE.S],
    ['L', 'L', APPROVAL_RULE.L],
    ['U', 'U', APPROVAL_RULE.U],
  ] as const) {
    assert.deepEqual(
      applyRuleUpdate(
        { approvalRule: 'L', assessmentRule: 'at_execution', requireActiveSubjectOnS: true },
        { operation: 'retain_flag_on_approval_switch', newApprovalRule: nextApp },
      ),
      {
        approvalRule: expectedName,
        approvalCode: expectedCode,
        assessmentRule: 'at_execution',
        assessmentCode: ASSESSMENT_RULE.AT_EXECUTION,
        requireActiveSubjectOnS: true,
      },
    );
  }

  // Exhaustive 196,608 full 14-bit parity against truly independent oracle + 49,152 core SHA-256 (spec order).
  const specCoreBytes = Buffer.alloc(12 * 4096);
  let specCoreIdx = 0;
  let totalFull = 0;
  let diffs = 0;

  for (const cfg of PORTABLE_COMMITMENT_RULE_V1.ruleSpace.configs) {
    for (let mask = 0; mask < (1 << 14); mask += 1) {
      const facts: PortableRuleFactsInput = {
        orderExists: ((mask >> 0) & 1) === 1,
        consumed: ((mask >> 1) & 1) === 1,
        cancelled: ((mask >> 2) & 1) === 1,
        premature: ((mask >> 3) & 1) === 1,
        expired: ((mask >> 4) & 1) === 1,
        stayBlocked: ((mask >> 5) & 1) === 1,
        subjectMismatch: ((mask >> 6) & 1) === 1,
        subjectInactive: ((mask >> 7) & 1) === 1,
        authCurrent: ((mask >> 8) & 1) === 1,
        authUnbroken: ((mask >> 9) & 1) === 1,
        assessmentCurrent: ((mask >> 10) & 1) === 1,
        formationValid: ((mask >> 11) & 1) === 1,
        effectUnknown: ((mask >> 12) & 1) === 1,
        insufficientInfo: ((mask >> 13) & 1) === 1,
        emptyBatch: false,
      };
      const sdkRes = evaluatePortableRuleV1(cfg, facts);
      const oracleRes = oracleMod.evaluateIndependentOracle(cfg, facts);

      if (
        sdkRes.permitted !== oracleRes.permitted ||
        sdkRes.refusalCode !== oracleRes.refusalCode ||
        sdkRes.refusalName !== oracleRes.refusalName ||
        sdkRes.allTriggeredCodes.length !== oracleRes.allTriggeredCodes.length ||
        sdkRes.allTriggeredCodes.some((c, idx) => c !== oracleRes.allTriggeredCodes[idx])
      ) {
        diffs += 1;
      }

      if ((mask >> 12) === 0) {
        specCoreBytes[specCoreIdx] = sdkRes.refusalCode;
        specCoreIdx += 1;
      }
      totalFull += 1;
    }
  }

  assert.equal(totalFull, 196_608);
  assert.equal(specCoreIdx, 49_152);
  assert.equal(diffs, 0, 'Expected 0 diffs across all 196,608 assignments vs decoupled independent oracle');
  assert.equal(createHash('sha256').update(specCoreBytes).digest('hex'), SPEC_ORDER_CORE_SHA256);

  // Alternate order: approvalRule (0..2) -> requireActiveSubjectOnS (false, true) -> assessmentRule (0..1).
  const altCoreBytes = Buffer.alloc(12 * 4096);
  let altIdx = 0;
  for (let app = 0; app <= 2; app += 1) {
    for (const reqS of [false, true]) {
      for (let ass = 0; ass <= 1; ass += 1) {
        const cfg: RuleConfigInput = { approvalRule: app, assessmentRule: ass, requireActiveSubjectOnS: reqS };
        for (let mask = 0; mask < 4096; mask += 1) {
          altCoreBytes[altIdx] = evaluatePortableRuleV1(cfg, {
            orderExists: ((mask >> 0) & 1) === 1,
            consumed: ((mask >> 1) & 1) === 1,
            cancelled: ((mask >> 2) & 1) === 1,
            premature: ((mask >> 3) & 1) === 1,
            expired: ((mask >> 4) & 1) === 1,
            stayBlocked: ((mask >> 5) & 1) === 1,
            subjectMismatch: ((mask >> 6) & 1) === 1,
            subjectInactive: ((mask >> 7) & 1) === 1,
            authCurrent: ((mask >> 8) & 1) === 1,
            authUnbroken: ((mask >> 9) & 1) === 1,
            assessmentCurrent: ((mask >> 10) & 1) === 1,
            formationValid: ((mask >> 11) & 1) === 1,
            effectUnknown: false,
            insufficientInfo: false,
            emptyBatch: false,
          }).refusalCode;
          altIdx += 1;
        }
      }
    }
  }
  assert.equal(altIdx, 49_152);
  assert.equal(createHash('sha256').update(altCoreBytes).digest('hex'), ALT_ORDER_CORE_SHA256);
});

test('commitment extension ABI parity with .build/out artifacts and browser bundle check', async t => {
  const abiChecks = [
    ['AVANoticeObligationExtension', noticeObligationExtensionAbi, commitmentExtensionAbis.noticeObligation],
    ['AVADispatchTrackGuard', dispatchTrackGuardAbi, commitmentExtensionAbis.dispatchTrackGuard],
    ['AVABatchCommitmentExtension', batchCommitmentExtensionAbi, commitmentExtensionAbis.batchCommitment],
  ] as const;

  for (const [contract, exportedAbi, mappedAbi] of abiChecks) {
    assert.strictEqual(exportedAbi, mappedAbi, `${contract} ABI reference mismatch`);
    const artifact = loadForgeArtifact(`${contract}.sol`, contract);
    const expected = stripAbiInternalTypes(artifact.abi);
    assert.deepEqual(exportedAbi, expected, `${contract} ABI drifted from .build/out/${contract}.sol/${contract}.json`);
  }

  const portableEntry = resolve(sdkRoot, 'src/portable-rules.ts');
  const fullBundle = await build({
    stdin: {
      contents: `import * as pr from ${JSON.stringify(portableEntry)}; console.log(pr);`,
      resolveDir: sdkRoot,
      sourcefile: 'portable-rules-browser.ts',
      loader: 'ts',
    },
    bundle: true,
    write: false,
    platform: 'browser',
    format: 'esm',
    target: 'es2022',
    treeShaking: true,
    minify: true,
    external: ['viem', 'viem/*'],
  });
  assert.equal(fullBundle.errors.length, 0, 'portable-rules browser bundle must have zero errors');
  assert.equal(fullBundle.outputFiles.length, 1);
  const fullText = fullBundle.outputFiles[0]!.text;
  assert.doesNotMatch(fullText, /\bnode:/, 'portable-rules browser bundle must not import any node:* built-in');
  assert.ok(fullText.length > 5_000 && fullText.length < 75_000, `Unexpected portable-rules bundle size: ${fullText.length} B`);

  const evalOnlyBundle = await build({
    stdin: {
      contents: `import { evaluatePortableRuleV1, evaluatePortableWindowV1, evaluateNoticeLifecycle, validateFormationIngress, compareJointOutcome, checkPartialInfoProjection } from ${JSON.stringify(portableEntry)}; console.log(evaluatePortableRuleV1, evaluatePortableWindowV1, evaluateNoticeLifecycle, validateFormationIngress, compareJointOutcome, checkPartialInfoProjection);`,
      resolveDir: sdkRoot,
      sourcefile: 'portable-rules-eval-browser.ts',
      loader: 'ts',
    },
    bundle: true,
    write: false,
    platform: 'browser',
    format: 'esm',
    target: 'es2022',
    treeShaking: true,
    minify: true,
    external: ['viem', 'viem/*'],
  });
  assert.equal(evalOnlyBundle.errors.length, 0);
  const evalText = evalOnlyBundle.outputFiles[0]!.text;
  assert.doesNotMatch(evalText, /\bnode:/);
  assert.doesNotMatch(evalText, /settleBatch/, 'Evaluator-only import should tree-shake batch extension ABI');
  assert.ok(evalText.length < 26_000, `Evaluator-only bundle bloated: ${evalText.length} B`);
  t.diagnostic(`portable-rules browser bundle: full=${fullText.length} B, evaluators-only=${evalText.length} B`);
});

test('strict C1-C5 comparators, formation ingress, window evaluator, and 4-fact notice lifecycle', () => {
  // Formation ingress: reject selectedAt=0, dueTick=0, inverted, and non-integer bounds.
  const zeroSel = validateFormationIngress({ selectedAt: 0, dueTick: 10 });
  assert.equal(zeroSel.valid, false);
  assert.equal(zeroSel.refusalCode, REFUSAL_CODE.INVALID_FORMATION);
  assert.equal(zeroSel.reason, 'non_positive_selected_at');

  const zeroDue = validateFormationIngress({ selectedAt: 5, dueTick: 0 });
  assert.equal(zeroDue.valid, false);
  assert.equal(zeroDue.refusalCode, REFUSAL_CODE.INVALID_FORMATION);
  assert.equal(zeroDue.reason, 'non_positive_due_tick');

  const inverted = validateFormationIngress({ selectedAt: 11, dueTick: 10 });
  assert.equal(inverted.valid, false);
  assert.equal(inverted.reason, 'selected_after_due');

  const nonInt = validateFormationIngress({ selectedAt: 1.5, dueTick: 10 });
  assert.equal(nonInt.valid, false);
  assert.equal(nonInt.reason, 'non_integer_temporal_bounds');

  const okIngress = validateFormationIngress({ selectedAt: 5, dueTick: 10, mode: 'standard' });
  assert.equal(okIngress.valid, true);
  assert.equal(okIngress.refusalCode, REFUSAL_CODE.PERMITTED);

  // Window evaluator: straddling vs shrunk window (explicit facts required; omitted facts fail closed).
  const straddling = evaluatePortableWindowV1(
    { approvalRule: 'S', assessmentRule: 'at_selection' },
    { ...VALID_TIMING_BASE_FACTS, selectedAt: 5, dueTick: 10, validAfter: 4, validBefore: 11, now: 6 },
  );
  assert.equal(straddling.pointVerdict?.permitted, true);
  assert.equal(straddling.windowAdmissible, false);
  assert.equal(straddling.windowCode, REFUSAL_CODE.PREMATURE);

  const shrunk = evaluatePortableWindowV1(
    { approvalRule: 'S', assessmentRule: 'at_selection' },
    { ...VALID_TIMING_BASE_FACTS, selectedAt: 5, dueTick: 10, validAfter: 5, validBefore: 10, now: 6 },
  );
  assert.equal(shrunk.pointVerdict?.permitted, true);
  assert.equal(shrunk.windowAdmissible, true);
  assert.equal(shrunk.windowCode, REFUSAL_CODE.PERMITTED);

  const omittedFactsWindow = evaluatePortableWindowV1(
    { approvalRule: 'S', assessmentRule: 'at_selection' },
    { selectedAt: 5, dueTick: 10, validAfter: 5, validBefore: 10, now: 6 },
  );
  assert.equal(omittedFactsWindow.windowAdmissible, false);
  assert.equal(omittedFactsWindow.windowCode, REFUSAL_CODE.INSUFFICIENT_INFO);
  assert.equal(omittedFactsWindow.pointVerdict?.refusalCode, REFUSAL_CODE.INSUFFICIENT_INFO);

  // Strict compareJointOutcome: rejects dual-omitted required fields AND missing protectedRoutes.challengeAvailable.
  assert.ok(STRICT_JOINT_OUTCOME_REQUIRED_FIELDS.includes('protectedRoutes'));
  const completeOutcome = {
    permitted: true,
    refusalCode: 0,
    consumed: true,
    noticeStatus: 'closed',
    artifactNoticeBinding: { noticeDue: true, obligationId: h('ob:strict:1') },
    remainingLawfulActions: ['deliver_notice'],
    protectedRoutes: { challengeAvailable: true, remedyAvailable: true },
  };
  assert.equal(compareJointOutcome(completeOutcome, { ...completeOutcome }, { strict: true }).equal, true);

  const dualOmitted = {
    permitted: true,
    refusalCode: 0,
    consumed: true,
    // noticeStatus, artifactNoticeBinding, remainingLawfulActions, protectedRoutes omitted on BOTH sides!
  };
  const dualOmittedRes = compareJointOutcome(dualOmitted, { ...dualOmitted }, { strict: true });
  assert.equal(dualOmittedRes.equal, false);
  assert.ok(
    dualOmittedRes.diffs.some(d => d.field === 'protectedRoutes' && d.reason === 'missing_required_field'),
    'Strict mode must reject dual-omitted required fields',
  );

  const missingChallengeFlag = {
    ...completeOutcome,
    protectedRoutes: { remedyAvailable: true },
  };
  const missingChallengeRes = compareJointOutcome(missingChallengeFlag, { ...missingChallengeFlag }, { strict: true });
  assert.equal(missingChallengeRes.equal, false);
  assert.ok(
    missingChallengeRes.diffs.some(
      d => d.field === 'protectedRoutes.challengeAvailable' && d.reason === 'missing_required_field',
    ),
    'Strict mode must reject missing protectedRoutes.challengeAvailable even when omitted on both sides',
  );

  // Strict checkPartialInfoProjection: rejects incomplete worlds & conflicting compulsory writes.
  const incompleteWorld = checkPartialInfoProjection([{ permitted: true }], { strict: true });
  assert.equal(incompleteWorld.safeToProceed, false);
  assert.equal(incompleteWorld.reason, 'incomplete_world_specification');

  const conflictingWrites = checkPartialInfoProjection(
    [
      { permitted: true, noticeDue: false, requiredWrites: ['consume'] },
      { permitted: true, noticeDue: true, requiredWrites: ['consume', 'record_notice'] },
    ],
    { strict: true },
  );
  assert.equal(conflictingWrites.commonPermitted, true);
  assert.equal(conflictingWrites.safeToProceed, false);
  assert.equal(conflictingWrites.conflictingWriteWorlds, true);
  assert.equal(conflictingWrites.reason, 'compatible_permitted_worlds_disagree_on_compulsory_writes');

  const unanimous = checkPartialInfoProjection(
    [
      { permitted: true, noticeDue: true, requiredWrites: ['record_notice', 'consume'] },
      { permitted: true, noticeDue: true, requiredWrites: ['consume', 'record_notice'] },
    ],
    { strict: true },
  );
  assert.equal(unanimous.commonPermitted, true);
  assert.equal(unanimous.safeToProceed, true);
  assert.equal(unanimous.conflictingWriteWorlds, false);

  // Unified notice lifecycle evaluator: 17 canonical notice lifecycle vectors + counterexamples + omitted closedAt.
  const noticeFixture = JSON.parse(
    readFileSync(resolve(sdkRoot, 'test/fixtures/portable-rules/notice-lifecycle-vectors.json'), 'utf8'),
  ) as {
    schema: string;
    vectors: Array<{
      id: string;
      scenario: string;
      steps: Array<{
        stepId: string;
        record: Record<string, unknown>;
        atTick: number;
        expected: Record<string, unknown>;
      }>;
    }>;
  };
  assert.equal(noticeFixture.schema, 'ava.notice-lifecycle-vectors.v1');
  assert.equal(noticeFixture.vectors.length, 24);

  for (const vec of noticeFixture.vectors) {
    for (const step of vec.steps) {
      const actual = evaluateNoticeLifecycle(step.record, step.atTick);
      assert.equal(actual.voided, step.expected.voided ?? false, `Notice voided mismatch on ${vec.id}/${step.stepId}`);
      const normalized: Record<string, unknown> = {
        exists: actual.exists,
        ...(step.expected.voided !== undefined ? { voided: actual.voided } : {}),
        insufficientInfo: actual.insufficientInfo,
        effectUnknown: actual.effectUnknown,
        deliveryOwed: actual.deliveryOwed,
        closureOwed: actual.closureOwed,
        owed: actual.owed,
        closed: actual.closed,
        noticeTriggered: actual.noticeTriggered,
        noticeOutstanding: actual.noticeOutstanding,
        deliveryConfirmed: actual.deliveryConfirmed,
        deliveryRecorded: actual.deliveryRecorded,
        canDefer: actual.canDefer,
        dueNow: actual.dueNow,
        deliveryOverdue: actual.deliveryOverdue,
        overdue: actual.overdue,
        deliveryTimeliness: actual.deliveryTimeliness,
        onTime: actual.onTime,
        authoritativeClosureOnTime: actual.authoritativeClosureOnTime,
        validBounds: actual.validBounds,
        state: actual.state,
        status: actual.status,
        nextAction: actual.nextAction,
        triggeredAt: Number(actual.triggeredAt),
        dueAt: Number(actual.dueAt),
        actualDeliveredAt: Number(actual.actualDeliveredAt),
        closedAt: actual.closedAt === null ? null : Number(actual.closedAt),
        ...(step.expected.latestCorrectionId !== undefined ? { latestCorrectionId: Number(actual.latestCorrectionId) } : {}),
      };
      assert.deepEqual(normalized, step.expected, `Notice vector mismatch on ${vec.id}/${step.stepId}`);
    }
  }

  // Direct verification of the confirmed on-time delivery unclosed counterexample (delivered at 5<=6, unclosed, queried at 9).
  const counterexample = evaluateNoticeLifecycle(
    {
      exists: true,
      voided: false,
      triggeredAt: 4,
      dueAt: 6,
      actualDeliveredAt: 5,
      deliveryConfirmed: true,
      deliveryRecorded: false,
      closedAt: null,
    },
    9,
  );
  assert.equal(counterexample.deliveryOwed, false);
  assert.equal(counterexample.closureOwed, true);
  assert.equal(counterexample.owed, true);
  assert.equal(counterexample.canDefer, false);
  assert.equal(counterexample.dueNow, false);
  assert.equal(counterexample.deliveryOverdue, false);
  assert.equal(counterexample.overdue, false);
  assert.equal(counterexample.deliveryTimeliness, 'on_time');
  assert.equal(counterexample.onTime, true);
  assert.equal(counterexample.authoritativeClosureOnTime, false);
  assert.equal(counterexample.status, 'delivery_confirmed_unrecorded');
  assert.equal(counterexample.nextAction, 'reconcile_closure');
  assert.equal(counterexample.closedAt, null);

  // Omitted closedAt on a closed notice must stay null (never silently default to actualDeliveredAt),
  // and closedAt on an unrecorded notice is never fabricated even if passed.
  const omittedClosedAt = evaluateNoticeLifecycle(
    { exists: true, voided: false, closed: true, triggeredAt: 1, dueAt: 3, actualDeliveredAt: 3 },
    4,
  );
  assert.equal(omittedClosedAt.closed, true);
  assert.equal(omittedClosedAt.onTime, true);
  assert.equal(omittedClosedAt.authoritativeClosureOnTime, true);
  assert.equal(omittedClosedAt.actualDeliveredAt, 3n);
  assert.equal(omittedClosedAt.closedAt, null);

  const contradictoryUnrecordedClosedAt = evaluateNoticeLifecycle(
    { exists: true, voided: false, deliveryConfirmed: true, deliveryRecorded: false, triggeredAt: 1, dueAt: 3, actualDeliveredAt: 2, closedAt: 9 },
    4,
  );
  assert.equal(contradictoryUnrecordedClosedAt.insufficientInfo, true);
  assert.equal(contradictoryUnrecordedClosedAt.state, 'unknown');
  assert.equal(contradictoryUnrecordedClosedAt.status, 'insufficient_info');
  assert.equal(contradictoryUnrecordedClosedAt.nextAction, 'retry_read');
  assert.equal(contradictoryUnrecordedClosedAt.owed, false);
  assert.equal(contradictoryUnrecordedClosedAt.deliveryOwed, false);
  assert.equal(contradictoryUnrecordedClosedAt.closedAt, null);

  // Separately confirmed unrecorded delivery without a positive closedAt preserves reconcile_closure.
  const confirmedUnrecordedZeroClosedAt = evaluateNoticeLifecycle(
    { exists: true, voided: false, deliveryConfirmed: true, deliveryRecorded: false, triggeredAt: 1, dueAt: 3, actualDeliveredAt: 2, closedAt: 0 },
    4,
  );
  assert.equal(confirmedUnrecordedZeroClosedAt.insufficientInfo, false);
  assert.equal(confirmedUnrecordedZeroClosedAt.state, 'owed');
  assert.equal(confirmedUnrecordedZeroClosedAt.status, 'delivery_confirmed_unrecorded');
  assert.equal(confirmedUnrecordedZeroClosedAt.nextAction, 'reconcile_closure');
  assert.equal(confirmedUnrecordedZeroClosedAt.closedAt, null);
  assert.equal(confirmedUnrecordedZeroClosedAt.onTime, true);
  assert.equal(confirmedUnrecordedZeroClosedAt.authoritativeClosureOnTime, false);

  // Edge-case invariants (unconfigured/inverted bounds, pre-trigger delivery, closedAt <= 0, recorded => confirmed, readFailed cached timestamps).
  const unconfiguredDue = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 0, deliveryConfirmed: false, deliveryRecorded: false },
    5,
  );
  assert.equal(unconfiguredDue.validBounds, false);
  assert.equal(unconfiguredDue.canDefer, false);
  assert.equal(unconfiguredDue.dueNow, false);
  assert.equal(unconfiguredDue.deliveryOverdue, false);
  assert.equal(unconfiguredDue.overdue, false);
  assert.equal(unconfiguredDue.deliveryTimeliness, 'unknown');
  assert.equal(unconfiguredDue.onTime, false);
  assert.equal(unconfiguredDue.nextAction, 'deliver_now');

  const invertedBounds = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 6, dueAt: 4, deliveryConfirmed: false, deliveryRecorded: false },
    3,
  );
  assert.equal(invertedBounds.validBounds, false);
  assert.equal(invertedBounds.canDefer, false);
  assert.equal(invertedBounds.deliveryOverdue, false);
  assert.equal(invertedBounds.nextAction, 'deliver_now');

  const preTriggerDelivery = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 2, deliveryConfirmed: true, deliveryRecorded: false },
    5,
  );
  assert.equal(preTriggerDelivery.validBounds, false);
  assert.equal(preTriggerDelivery.deliveryTimeliness, 'unknown');
  assert.equal(preTriggerDelivery.onTime, false);
  assert.equal(preTriggerDelivery.authoritativeClosureOnTime, false);
  assert.equal(preTriggerDelivery.nextAction, 'reconcile_closure');

  const zeroClosedAt = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 1, dueAt: 3, actualDeliveredAt: 3, deliveryConfirmed: false, deliveryRecorded: true, closedAt: 0 },
    4,
  );
  assert.equal(zeroClosedAt.deliveryConfirmed, true);
  assert.equal(zeroClosedAt.deliveryRecorded, true);
  assert.equal(zeroClosedAt.closedAt, null);
  assert.equal(zeroClosedAt.onTime, true);
  assert.equal(zeroClosedAt.authoritativeClosureOnTime, true);

  const readFailedWithCachedTs = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, deliveryConfirmed: true, deliveryRecorded: true, closedAt: 6, readFailed: true },
    9,
  );
  assert.equal(readFailedWithCachedTs.validBounds, true);
  assert.equal(readFailedWithCachedTs.insufficientInfo, true);
  assert.equal(readFailedWithCachedTs.effectUnknown, false);
  assert.equal(readFailedWithCachedTs.state, 'unknown');
  assert.equal(readFailedWithCachedTs.status, 'insufficient_info');
  assert.equal(readFailedWithCachedTs.nextAction, 'retry_read');
  assert.equal(readFailedWithCachedTs.triggeredAt, 4n);
  assert.equal(readFailedWithCachedTs.dueAt, 6n);
  assert.equal(readFailedWithCachedTs.actualDeliveredAt, 0n);
  assert.equal(readFailedWithCachedTs.deliveredAt, 0n);
  assert.equal(readFailedWithCachedTs.closedAt, null);
  assert.equal(readFailedWithCachedTs.deliveryConfirmed, false);
  assert.equal(readFailedWithCachedTs.deliveryRecorded, false);
  assert.equal(readFailedWithCachedTs.closed, false);
  assert.equal(readFailedWithCachedTs.closureOwed, false);
  assert.equal(readFailedWithCachedTs.owed, false);
  assert.equal(readFailedWithCachedTs.noticeOutstanding, false);
  assert.equal(readFailedWithCachedTs.deliveryOwed, false);
  assert.equal(readFailedWithCachedTs.deliveryTimeliness, 'unknown');
  assert.equal(readFailedWithCachedTs.onTime, false);
  assert.equal(readFailedWithCachedTs.authoritativeClosureOnTime, false);

  // §3.2 Missing trigger timestamp ({ exists: true, voided: false, closed: false, triggeredAt: 0, dueAt: 0 }) MUST fail closed, never deliver_now!
  const missingTrigger = evaluateNoticeLifecycle({ exists: true, voided: false, closed: false, triggeredAt: 0, dueAt: 0 }, 5);
  assert.equal(missingTrigger.insufficientInfo, true);
  assert.equal(missingTrigger.deliveryOwed, false);
  assert.equal(missingTrigger.closureOwed, false);
  assert.equal(missingTrigger.owed, false);
  assert.equal(missingTrigger.noticeOutstanding, false);
  assert.equal(missingTrigger.state, 'unknown');
  assert.equal(missingTrigger.status, 'insufficient_info');
  assert.equal(missingTrigger.nextAction, 'retry_read');

  // Unknown derivation (numeric code, string status, or boolean flag) MUST fail closed.
  for (const unverifiedRec of [
    { exists: false, derivationStatus: DERIVATION_STATUS.UNKNOWN },
    { exists: false, derivationStatus: 'unknown' as const },
    { exists: true, voided: false, closed: false, triggeredAt: 4, dueAt: 6, derivationUnverified: true },
  ]) {
    const res = evaluateNoticeLifecycle(unverifiedRec, 5);
    assert.equal(res.insufficientInfo, true);
    assert.equal(res.deliveryOwed, false);
    assert.equal(res.closureOwed, false);
    assert.equal(res.owed, false);
    assert.equal(res.noticeOutstanding, false);
    assert.equal(res.state, 'unknown');
    assert.equal(res.status, 'insufficient_info');
    assert.equal(res.nextAction, 'retry_read');
  }

  // Confirmed non-unverified derivation statuses must NOT falsely raise insufficientInfo.
  const notTriggeredDerived = evaluateNoticeLifecycle({ exists: false, derivationStatus: DERIVATION_STATUS.NOT_TRIGGERED }, 5);
  assert.equal(notTriggeredDerived.insufficientInfo, false);
  assert.equal(notTriggeredDerived.state, 'absent');
  assert.equal(notTriggeredDerived.status, 'absent');
  assert.equal(notTriggeredDerived.nextAction, 'none');

  const triggeredDerived = evaluateNoticeLifecycle(
    { exists: true, voided: false, closed: false, triggeredAt: 4, dueAt: 6, derivationStatus: DERIVATION_STATUS.TRIGGERED },
    5,
  );
  assert.equal(triggeredDerived.insufficientInfo, false);
  assert.equal(triggeredDerived.state, 'owed');
  assert.equal(triggeredDerived.deliveryOwed, true);
  assert.equal(triggeredDerived.nextAction, 'deliver_or_defer');

  // §5.1 Concurrent readFailed + effectUnknown MUST preserve BOTH flags while remaining fail-closed.
  const concurrentFailure = evaluateNoticeLifecycle(
    { exists: true, voided: false, closed: false, triggeredAt: 4, dueAt: 6, readFailed: true, effectUnknown: true },
    7,
  );
  assert.equal(concurrentFailure.insufficientInfo, true);
  assert.equal(concurrentFailure.effectUnknown, true);
  assert.equal(concurrentFailure.deliveryOwed, false);
  assert.equal(concurrentFailure.closureOwed, false);
  assert.equal(concurrentFailure.owed, false);
  assert.equal(concurrentFailure.noticeOutstanding, false);
  assert.equal(concurrentFailure.state, 'unknown');
  assert.equal(concurrentFailure.status, 'insufficient_info');
  assert.equal(concurrentFailure.nextAction, 'retry_read');
  assert.equal(concurrentFailure.triggeredAt, 4n);
  assert.equal(concurrentFailure.dueAt, 6n);
  assert.equal(concurrentFailure.actualDeliveredAt, 0n);
  assert.equal(concurrentFailure.closedAt, null);

  // Epistemic consistency: !exists + effectUnknown MUST yield state='unknown' (never 'absent').
  const absentEffectUnknown = evaluateNoticeLifecycle({ exists: false, effectUnknown: true }, 7);
  assert.equal(absentEffectUnknown.exists, false);
  assert.equal(absentEffectUnknown.insufficientInfo, false);
  assert.equal(absentEffectUnknown.effectUnknown, true);
  assert.equal(absentEffectUnknown.deliveryOwed, false);
  assert.equal(absentEffectUnknown.closureOwed, false);
  assert.equal(absentEffectUnknown.owed, false);
  assert.equal(absentEffectUnknown.state, 'unknown');
  assert.equal(absentEffectUnknown.status, 'delivery_outcome_unknown');
  assert.equal(absentEffectUnknown.nextAction, 'investigate_unknown_outcome');

  // Epistemic conflict: !exists + deliveryRecorded/deliveryConfirmed/triggered derivation MUST fail closed (insufficientInfo=true, state='unknown', retry_read).
  for (const conflictRec of [
    { exists: false, deliveryRecorded: true, actualDeliveredAt: 5, closedAt: 6 },
    { exists: false, deliveryConfirmed: true, actualDeliveredAt: 5 },
    { exists: false, derivationStatus: DERIVATION_STATUS.TRIGGERED, triggeredAt: 5, dueAt: 20 },
    { exists: false, derivationStatus: 'triggered' as const, triggeredAt: 5, dueAt: 20 },
  ]) {
    const res = evaluateNoticeLifecycle(conflictRec, 7);
    assert.equal(res.exists, false);
    assert.equal(res.insufficientInfo, true);
    assert.equal(res.closed, false);
    assert.equal(res.deliveryRecorded, false);
    assert.equal(res.deliveryConfirmed, false);
    assert.equal(res.deliveryOwed, false);
    assert.equal(res.closureOwed, false);
    assert.equal(res.owed, false);
    assert.equal(res.noticeOutstanding, false);
    assert.equal(res.actualDeliveredAt, 0n);
    assert.equal(res.deliveredAt, 0n);
    assert.equal(res.closedAt, null);
    assert.equal(res.state, 'unknown');
    assert.equal(res.status, 'insufficient_info');
    assert.equal(res.nextAction, 'retry_read');
  }

  // Impossible/corrupted closed records (triggeredAt <= actualDeliveredAt <= closedAt violated) MUST fail closed.
  const closedBeforeDelivered = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 6, deliveryRecorded: true, closedAt: 4 },
    9,
  );
  assert.equal(closedBeforeDelivered.validBounds, false);
  assert.equal(closedBeforeDelivered.insufficientInfo, true);
  assert.equal(closedBeforeDelivered.state, 'unknown');
  assert.equal(closedBeforeDelivered.status, 'insufficient_info');
  assert.equal(closedBeforeDelivered.nextAction, 'retry_read');
  assert.equal(closedBeforeDelivered.deliveryOwed, false);
  assert.equal(closedBeforeDelivered.closureOwed, false);
  assert.equal(closedBeforeDelivered.owed, false);
  assert.equal(closedBeforeDelivered.noticeOutstanding, false);
  assert.equal(closedBeforeDelivered.closed, false);
  assert.equal(closedBeforeDelivered.deliveryRecorded, false);
  assert.equal(closedBeforeDelivered.deliveryConfirmed, false);
  assert.equal(closedBeforeDelivered.deliveryTimeliness, 'unknown');
  assert.equal(closedBeforeDelivered.onTime, false);
  assert.equal(closedBeforeDelivered.authoritativeClosureOnTime, false);
  assert.equal(closedBeforeDelivered.triggeredAt, 4n);
  assert.equal(closedBeforeDelivered.dueAt, 6n);
  assert.equal(closedBeforeDelivered.actualDeliveredAt, 0n);
  assert.equal(closedBeforeDelivered.closedAt, null);

  for (const corruptedClosed of [
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 0, deliveryRecorded: true, closedAt: 3 },
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 2, deliveryRecorded: true, closedAt: 5 },
    { exists: true, voided: false, triggeredAt: 6, dueAt: 4, actualDeliveredAt: 6, deliveryRecorded: true, closedAt: 7 },
    { exists: true, voided: false, triggeredAt: 0, dueAt: 6, actualDeliveredAt: 5, deliveryRecorded: true, closedAt: 6 },
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 6, deliveryRecorded: true, closedAt: 4, effectUnknown: true },
  ]) {
    const res = evaluateNoticeLifecycle(corruptedClosed, 9);
    assert.equal(res.validBounds, false);
    assert.equal(res.insufficientInfo, true);
    assert.equal(res.effectUnknown, Boolean(corruptedClosed.effectUnknown ?? false));
    assert.equal(res.state, 'unknown');
    assert.equal(res.status, 'insufficient_info');
    assert.equal(res.nextAction, 'retry_read');
    assert.equal(res.deliveryOwed, false);
    assert.equal(res.closureOwed, false);
    assert.equal(res.owed, false);
    assert.equal(res.noticeOutstanding, false);
    assert.equal(res.closed, false);
    assert.equal(res.deliveryTimeliness, 'unknown');
    assert.equal(res.onTime, false);
    assert.equal(res.authoritativeClosureOnTime, false);
  }

  // Valid closed & unclosed temporal orderings remain untouched.
  const validOnTimeLateClosure = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, deliveryRecorded: true, closedAt: 9 },
    9,
  );
  assert.equal(validOnTimeLateClosure.validBounds, true);
  assert.equal(validOnTimeLateClosure.insufficientInfo, false);
  assert.equal(validOnTimeLateClosure.state, 'closed');
  assert.equal(validOnTimeLateClosure.status, 'closed');
  assert.equal(validOnTimeLateClosure.nextAction, 'none');
  assert.equal(validOnTimeLateClosure.deliveryTimeliness, 'on_time');
  assert.equal(validOnTimeLateClosure.onTime, true);
  assert.equal(validOnTimeLateClosure.authoritativeClosureOnTime, true);
  assert.equal(validOnTimeLateClosure.actualDeliveredAt, 5n);
  assert.equal(validOnTimeLateClosure.closedAt, 9n);

  const validLateDeliveryLaterClosure = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 8, deliveryRecorded: true, closedAt: 9 },
    9,
  );
  assert.equal(validLateDeliveryLaterClosure.validBounds, true);
  assert.equal(validLateDeliveryLaterClosure.state, 'closed');
  assert.equal(validLateDeliveryLaterClosure.nextAction, 'none');
  assert.equal(validLateDeliveryLaterClosure.deliveryTimeliness, 'late');
  assert.equal(validLateDeliveryLaterClosure.onTime, false);
  assert.equal(validLateDeliveryLaterClosure.authoritativeClosureOnTime, false);

  const validExactDueClosure = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 6, deliveryRecorded: true, closedAt: 6 },
    9,
  );
  assert.equal(validExactDueClosure.validBounds, true);
  assert.equal(validExactDueClosure.state, 'closed');
  assert.equal(validExactDueClosure.deliveryTimeliness, 'on_time');
  assert.equal(validExactDueClosure.onTime, true);
  assert.equal(validExactDueClosure.authoritativeClosureOnTime, true);

  const validClosedWithoutDeliveryTs = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 0, deliveryRecorded: true, closedAt: 6 },
    9,
  );
  assert.equal(validClosedWithoutDeliveryTs.validBounds, true);
  assert.equal(validClosedWithoutDeliveryTs.insufficientInfo, false);
  assert.equal(validClosedWithoutDeliveryTs.state, 'closed');
  assert.equal(validClosedWithoutDeliveryTs.status, 'closed');
  assert.equal(validClosedWithoutDeliveryTs.nextAction, 'none');
  assert.equal(validClosedWithoutDeliveryTs.deliveryTimeliness, 'unknown');
  assert.equal(validClosedWithoutDeliveryTs.onTime, false);
  assert.equal(validClosedWithoutDeliveryTs.authoritativeClosureOnTime, false);
  assert.equal(validClosedWithoutDeliveryTs.closedAt, 6n);

  // Negative timestamps (triggeredAt, dueAt, actualDeliveredAt, deliveredAt, closedAt) and conflicting delivery aliases MUST fail closed, preserving effectUnknown.
  for (const negRec of [
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, deliveryRecorded: true, closedAt: -1 },
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: -1, deliveryRecorded: true, closedAt: 6 },
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: -1, deliveryRecorded: true, closedAt: -1 },
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: -1, deliveryConfirmed: false, deliveryRecorded: false, closedAt: null },
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, deliveryConfirmed: true, deliveryRecorded: false, closedAt: -1 },
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, deliveryRecorded: true, closedAt: -1, effectUnknown: true },
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: -1, deliveryConfirmed: false, deliveryRecorded: false, effectUnknown: true },
    // Negative triggeredAt and dueAt (pending and confirmed-unrecorded) fail closed.
    { exists: true, voided: false, triggeredAt: -1, dueAt: 6, actualDeliveredAt: 5, deliveryConfirmed: true, deliveryRecorded: false },
    { exists: true, voided: false, triggeredAt: 4, dueAt: -1, deliveryConfirmed: false, deliveryRecorded: false },
    { exists: true, voided: false, triggeredAt: 4, dueAt: -1, actualDeliveredAt: 5, deliveryConfirmed: true, deliveryRecorded: false },
    { exists: true, voided: false, triggeredAt: -1, dueAt: 6, actualDeliveredAt: 5, deliveryConfirmed: true, deliveryRecorded: false, effectUnknown: true },
    // Standalone negative deliveredAt alias, paired negative deliveredAt, and conflicting actualDeliveredAt vs deliveredAt fail closed.
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, deliveredAt: -1, deliveryRecorded: true, closedAt: 6 },
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 0, deliveredAt: -1, deliveryRecorded: true, closedAt: 6 },
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, deliveredAt: -1, deliveryRecorded: true, closedAt: 6 },
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, deliveredAt: 8, deliveryRecorded: true, closedAt: 9 },
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, deliveredAt: 8, deliveryConfirmed: true, deliveryRecorded: false, effectUnknown: true },
  ]) {
    const res = evaluateNoticeLifecycle(negRec, 9);
    assert.equal(res.validBounds, false);
    assert.equal(res.insufficientInfo, true);
    assert.equal(res.effectUnknown, Boolean(negRec.effectUnknown ?? false));
    assert.equal(res.state, 'unknown');
    assert.equal(res.status, 'insufficient_info');
    assert.equal(res.nextAction, 'retry_read');
    assert.equal(res.deliveryOwed, false);
    assert.equal(res.closureOwed, false);
    assert.equal(res.owed, false);
    assert.equal(res.noticeOutstanding, false);
    assert.equal(res.closed, false);
    assert.equal(res.deliveryRecorded, false);
    assert.equal(res.deliveryConfirmed, false);
    assert.equal(res.deliveryTimeliness, 'unknown');
    assert.equal(res.onTime, false);
    assert.equal(res.authoritativeClosureOnTime, false);
    assert.equal(res.actualDeliveredAt, 0n);
    assert.equal(res.deliveredAt, 0n);
    assert.equal(res.closedAt, null);
  }

  // Agreeing actualDeliveredAt and deliveredAt aliases (including number vs bigint) evaluate cleanly.
  const agreeingAliases = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, deliveredAt: 5n, deliveryRecorded: true, closedAt: 6 },
    9,
  );
  assert.equal(agreeingAliases.validBounds, true);
  assert.equal(agreeingAliases.insufficientInfo, false);
  assert.equal(agreeingAliases.state, 'closed');
  assert.equal(agreeingAliases.onTime, true);
  assert.equal(agreeingAliases.authoritativeClosureOnTime, true);
  assert.equal(agreeingAliases.actualDeliveredAt, 5n);
  assert.equal(agreeingAliases.deliveredAt, 5n);

  // Legal missing-timestamp sentinels (closedAt: null, closedAt: 0, actualDeliveredAt: 0) preserve exact semantics.
  const sentinelNullClosedAt = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, deliveryRecorded: true, closedAt: null },
    9,
  );
  assert.equal(sentinelNullClosedAt.validBounds, true);
  assert.equal(sentinelNullClosedAt.insufficientInfo, false);
  assert.equal(sentinelNullClosedAt.state, 'closed');
  assert.equal(sentinelNullClosedAt.status, 'closed');
  assert.equal(sentinelNullClosedAt.nextAction, 'none');
  assert.equal(sentinelNullClosedAt.deliveryTimeliness, 'on_time');
  assert.equal(sentinelNullClosedAt.onTime, true);
  assert.equal(sentinelNullClosedAt.authoritativeClosureOnTime, true);
  assert.equal(sentinelNullClosedAt.actualDeliveredAt, 5n);
  assert.equal(sentinelNullClosedAt.closedAt, null);

  const sentinelZeroClosedAt = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, deliveryRecorded: true, closedAt: 0 },
    9,
  );
  assert.equal(sentinelZeroClosedAt.validBounds, true);
  assert.equal(sentinelZeroClosedAt.insufficientInfo, false);
  assert.equal(sentinelZeroClosedAt.state, 'closed');
  assert.equal(sentinelZeroClosedAt.status, 'closed');
  assert.equal(sentinelZeroClosedAt.nextAction, 'none');
  assert.equal(sentinelZeroClosedAt.deliveryTimeliness, 'on_time');
  assert.equal(sentinelZeroClosedAt.onTime, true);
  assert.equal(sentinelZeroClosedAt.authoritativeClosureOnTime, true);
  assert.equal(sentinelZeroClosedAt.actualDeliveredAt, 5n);
  assert.equal(sentinelZeroClosedAt.closedAt, null);

  const sentinelZeroActualDeliv = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 0, deliveryRecorded: true, closedAt: null },
    9,
  );
  assert.equal(sentinelZeroActualDeliv.validBounds, true);
  assert.equal(sentinelZeroActualDeliv.insufficientInfo, false);
  assert.equal(sentinelZeroActualDeliv.state, 'closed');
  assert.equal(sentinelZeroActualDeliv.status, 'closed');
  assert.equal(sentinelZeroActualDeliv.nextAction, 'none');
  assert.equal(sentinelZeroActualDeliv.deliveryTimeliness, 'unknown');
  assert.equal(sentinelZeroActualDeliv.onTime, false);
  assert.equal(sentinelZeroActualDeliv.authoritativeClosureOnTime, false);
  assert.equal(sentinelZeroActualDeliv.actualDeliveredAt, 0n);
  assert.equal(sentinelZeroActualDeliv.closedAt, null);

  // Conflicting closed vs deliveryRecorded aliases MUST fail closed while keeping validBounds accurate and preserving effectUnknown.
  for (const conflictAliasRec of [
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, closedAt: 6, closed: true, deliveryRecorded: false },
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, closedAt: 6, closed: true, deliveryRecorded: false, effectUnknown: true },
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, closedAt: 6, closed: false, deliveryRecorded: true },
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, closedAt: 6, closed: false, deliveryRecorded: true, effectUnknown: true },
    { exists: false, closed: true, deliveryRecorded: false },
  ]) {
    const res = evaluateNoticeLifecycle(conflictAliasRec, 9);
    assert.equal(res.validBounds, true);
    assert.equal(res.insufficientInfo, true);
    assert.equal(res.effectUnknown, Boolean(conflictAliasRec.effectUnknown ?? false));
    assert.equal(res.state, 'unknown');
    assert.equal(res.status, 'insufficient_info');
    assert.equal(res.nextAction, 'retry_read');
    assert.equal(res.deliveryOwed, false);
    assert.equal(res.closureOwed, false);
    assert.equal(res.owed, false);
    assert.equal(res.noticeOutstanding, false);
    assert.equal(res.closed, false);
    assert.equal(res.deliveryRecorded, false);
    assert.equal(res.deliveryConfirmed, false);
    assert.equal(res.deliveryTimeliness, 'unknown');
    assert.equal(res.onTime, false);
    assert.equal(res.authoritativeClosureOnTime, false);
    assert.equal(res.actualDeliveredAt, 0n);
    assert.equal(res.deliveredAt, 0n);
    assert.equal(res.closedAt, null);
  }

  // Agreeing closed and deliveryRecorded aliases (both true / both false) and single-field compatibility remain intact.
  const bothClosureAliasesTrue = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, closedAt: 6, closed: true, deliveryRecorded: true },
    9,
  );
  assert.equal(bothClosureAliasesTrue.validBounds, true);
  assert.equal(bothClosureAliasesTrue.insufficientInfo, false);
  assert.equal(bothClosureAliasesTrue.state, 'closed');
  assert.equal(bothClosureAliasesTrue.status, 'closed');
  assert.equal(bothClosureAliasesTrue.nextAction, 'none');
  assert.equal(bothClosureAliasesTrue.closed, true);
  assert.equal(bothClosureAliasesTrue.deliveryRecorded, true);
  assert.equal(bothClosureAliasesTrue.deliveryConfirmed, true);
  assert.equal(bothClosureAliasesTrue.deliveryOwed, false);
  assert.equal(bothClosureAliasesTrue.onTime, true);
  assert.equal(bothClosureAliasesTrue.authoritativeClosureOnTime, true);
  assert.equal(bothClosureAliasesTrue.actualDeliveredAt, 5n);
  assert.equal(bothClosureAliasesTrue.closedAt, 6n);

  const bothClosureAliasesFalse = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 0, closedAt: null, closed: false, deliveryRecorded: false },
    9,
  );
  assert.equal(bothClosureAliasesFalse.validBounds, true);
  assert.equal(bothClosureAliasesFalse.insufficientInfo, false);
  assert.equal(bothClosureAliasesFalse.state, 'owed');
  assert.equal(bothClosureAliasesFalse.status, 'pending');
  assert.equal(bothClosureAliasesFalse.nextAction, 'deliver_late');
  assert.equal(bothClosureAliasesFalse.closed, false);
  assert.equal(bothClosureAliasesFalse.deliveryRecorded, false);
  assert.equal(bothClosureAliasesFalse.deliveryOwed, true);

  const closedOnlyTrue = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, closedAt: 6, closed: true },
    9,
  );
  assert.equal(closedOnlyTrue.validBounds, true);
  assert.equal(closedOnlyTrue.insufficientInfo, false);
  assert.equal(closedOnlyTrue.state, 'closed');
  assert.equal(closedOnlyTrue.closed, true);
  assert.equal(closedOnlyTrue.deliveryRecorded, true);
  assert.equal(closedOnlyTrue.deliveryConfirmed, true);

  const closedOnlyFalse = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, closed: false },
    5,
  );
  assert.equal(closedOnlyFalse.validBounds, true);
  assert.equal(closedOnlyFalse.insufficientInfo, false);
  assert.equal(closedOnlyFalse.state, 'owed');
  assert.equal(closedOnlyFalse.deliveryOwed, true);
  assert.equal(closedOnlyFalse.nextAction, 'deliver_or_defer');

  const deliveryRecordedOnlyTrue = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, closedAt: 6, deliveryRecorded: true },
    9,
  );
  assert.equal(deliveryRecordedOnlyTrue.validBounds, true);
  assert.equal(deliveryRecordedOnlyTrue.insufficientInfo, false);
  assert.equal(deliveryRecordedOnlyTrue.state, 'closed');
  assert.equal(deliveryRecordedOnlyTrue.closed, true);
  assert.equal(deliveryRecordedOnlyTrue.deliveryRecorded, true);
  assert.equal(deliveryRecordedOnlyTrue.deliveryConfirmed, true);

  const deliveryRecordedOnlyFalse = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, deliveryRecorded: false },
    5,
  );
  assert.equal(deliveryRecordedOnlyFalse.validBounds, true);
  assert.equal(deliveryRecordedOnlyFalse.insufficientInfo, false);
  assert.equal(deliveryRecordedOnlyFalse.state, 'owed');
  assert.equal(deliveryRecordedOnlyFalse.deliveryOwed, true);
  assert.equal(deliveryRecordedOnlyFalse.nextAction, 'deliver_or_defer');

  // Closure implies delivery confirmed when deliveryRecorded=true and deliveryConfirmed=false without closure-alias conflict.
  const recordedImpliesConfirmed = evaluateNoticeLifecycle(
    { exists: true, voided: false, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, closedAt: 6, deliveryRecorded: true, deliveryConfirmed: false },
    9,
  );
  assert.equal(recordedImpliesConfirmed.validBounds, true);
  assert.equal(recordedImpliesConfirmed.insufficientInfo, false);
  assert.equal(recordedImpliesConfirmed.state, 'closed');
  assert.equal(recordedImpliesConfirmed.closed, true);
  assert.equal(recordedImpliesConfirmed.deliveryRecorded, true);
  assert.equal(recordedImpliesConfirmed.deliveryConfirmed, true);
  assert.equal(recordedImpliesConfirmed.nextAction, 'none');

  // Raw temporal validity vs epistemic masking combinations: validBounds is evaluated on raw non-sentinel
  // timestamps independently of readFailed or closure-alias conflicts, while disclosed fields remain masked
  // and effectUnknown is preserved across all combinations.
  const assertEpistemicMasking = (
    res: ReturnType<typeof evaluateNoticeLifecycle>,
    expectedValidBounds: boolean,
    expectedEffectUnknown: boolean,
  ) => {
    assert.equal(res.validBounds, expectedValidBounds);
    assert.equal(res.insufficientInfo, true);
    assert.equal(res.effectUnknown, expectedEffectUnknown);
    assert.equal(res.state, 'unknown');
    assert.equal(res.status, 'insufficient_info');
    assert.equal(res.nextAction, 'retry_read');
    assert.equal(res.deliveryOwed, false);
    assert.equal(res.closureOwed, false);
    assert.equal(res.owed, false);
    assert.equal(res.noticeOutstanding, false);
    assert.equal(res.closed, false);
    assert.equal(res.deliveryRecorded, false);
    assert.equal(res.deliveryConfirmed, false);
    assert.equal(res.deliveryTimeliness, 'unknown');
    assert.equal(res.onTime, false);
    assert.equal(res.authoritativeClosureOnTime, false);
    assert.equal(res.actualDeliveredAt, 0n);
    assert.equal(res.deliveredAt, 0n);
    assert.equal(res.closedAt, null);
  };

  for (const effectUnknown of [false, true]) {
    // 1. Valid timestamps + closure alias conflict (including missing-timestamp sentinels 0 / null) -> validBounds: true
    for (const rec of [
      { exists: true, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, closedAt: 6, closed: false, deliveryRecorded: true, effectUnknown },
      { exists: true, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, closedAt: 6, closed: true, deliveryRecorded: false, effectUnknown },
      { exists: true, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 0, closedAt: null, closed: false, deliveryRecorded: true, effectUnknown },
      { exists: true, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 0, closedAt: 0, closed: true, deliveryRecorded: false, effectUnknown },
    ]) {
      assertEpistemicMasking(evaluateNoticeLifecycle(rec, 9), true, effectUnknown);
    }

    // 2. Invalid timestamps + closure alias conflict -> validBounds: false (never masked by closure conflict)
    for (const rec of [
      { exists: true, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 3, closedAt: 6, closed: false, deliveryRecorded: true, effectUnknown },
      { exists: true, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 7, closedAt: 6, closed: false, deliveryRecorded: true, effectUnknown },
      { exists: true, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 3, closedAt: 6, closed: true, deliveryRecorded: false, effectUnknown },
      { exists: true, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 7, closedAt: 6, closed: true, deliveryRecorded: false, effectUnknown },
      { exists: true, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 0, closedAt: 3, closed: false, deliveryRecorded: true, effectUnknown },
    ]) {
      assertEpistemicMasking(evaluateNoticeLifecycle(rec, 9), false, effectUnknown);
    }

    // 3. Invalid timestamps + readFailed -> validBounds: false (never masked by readFailed)
    for (const rec of [
      { exists: true, triggeredAt: 4, dueAt: 6, closedAt: 3, deliveryRecorded: true, readFailed: true, effectUnknown },
      { exists: true, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 2, deliveryRecorded: false, readFailed: true, effectUnknown },
      { exists: true, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 7, closedAt: 6, deliveryRecorded: true, readFailed: true, effectUnknown },
      { exists: true, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 3, closedAt: 6, deliveryRecorded: true, readFailed: true, effectUnknown },
    ]) {
      assertEpistemicMasking(evaluateNoticeLifecycle(rec, 9), false, effectUnknown);
    }

    // 4. Valid timestamps + readFailed (including missing-timestamp sentinels 0 / null) -> validBounds: true
    for (const rec of [
      { exists: true, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 5, closedAt: 6, deliveryRecorded: true, readFailed: true, effectUnknown },
      { exists: true, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 0, closedAt: null, deliveryRecorded: false, readFailed: true, effectUnknown },
      { exists: true, triggeredAt: 4, dueAt: 6, actualDeliveredAt: 0, closedAt: 0, deliveryRecorded: true, readFailed: true, effectUnknown },
    ]) {
      assertEpistemicMasking(evaluateNoticeLifecycle(rec, 9), true, effectUnknown);
    }
  }
});

test('live Anvil E2E against commitment extensions: 12-config hashes, switchApprovalRule, temporal bounds, dual-track exclusion, and 1-slot 4-timestamp notice lifecycle', async () => {
  const anvil = await startAnvil({
    chainId: 31337,
    name: 'anvil-commitment-sdk',
    timestamp: 2,
    rootAccount: ROOT_ADMIN,
    fundAccounts: [RESOLVER, AUTHORISER, ACTOR, PRODUCER, INACTIVE_ACTOR],
  });
  const { publicClient, walletClient: adminWallet, createWallet, rpcCall, deploy } = anvil;

  try {
    // Keep block timestamp pinned at 2 during setup so we can test exact timestamps (t=4, t=6).
    await rpcCall('anvil_setBlockTimestampInterval', [0]);

    const resolverWallet = createWallet(RESOLVER);
    const authoriserWallet = createWallet(AUTHORISER);
    const producerWallet = createWallet(PRODUCER);

    const writeTx = async (
      wallet: typeof adminWallet,
      address: Address,
      abi: Abi,
      functionName: string,
      args: readonly unknown[] = [],
    ) => {
      const hash = await wallet.writeContract({ address, abi, functionName, args: args as never });
      const receipt = await publicClient.waitForTransactionReceipt({ hash });
      assert.equal(receipt.status, 'success', `${functionName} reverted`);
      return receipt;
    };

    // 1. Deploy unmodified Core + default modules + 3 extracted portable-rules extensions.
    const linked: Record<string, Address> = {
      'src/core/AVACorrectionDeployment.sol:AVACorrectionDeployment': await deploy(
        loadForgeArtifact('AVACorrectionDeployment.sol', 'AVACorrectionDeployment'),
      ),
      'src/core/AVAGovernedObjectValidation.sol:AVAGovernedObjectValidation': await deploy(
        loadForgeArtifact('AVAGovernedObjectValidation.sol', 'AVAGovernedObjectValidation'),
      ),
    };

    const applications = await deploy(loadForgeArtifact('AVAApplicationRegistry.sol', 'AVAApplicationRegistry'), [
      ROOT_ADMIN.address,
    ]);
    const identities = await deploy(loadForgeArtifact('AVAIdentityRegistry.sol', 'AVAIdentityRegistry'), [applications]);
    const authority = await deploy(loadForgeArtifact('AVAAuthorityMatrix.sol', 'AVAAuthorityMatrix'), [
      applications,
      identities,
    ]);
    const packages = await deploy(
      loadForgeArtifact('AVACoreRulePackageRegistry.sol', 'AVACoreRulePackageRegistry'),
      [applications, authority],
    );
    const disclosure = await deploy(
      loadForgeArtifact('AVADisclosurePolicyRegistry.sol', 'AVADisclosurePolicyRegistry'),
      [applications, authority],
    );
    const evidence = await deploy(loadForgeArtifact('AVAEvidenceRegistry.sol', 'AVAEvidenceRegistry'), [
      authority,
      identities,
      packages,
      disclosure,
    ]);
    const router = await deploy(loadForgeArtifact('AVAWorkflowPolicyRouter.sol', 'AVAWorkflowPolicyRouter'), [
      packages,
      evidence,
      disclosure,
    ]);
    const kernel = await deploy(
      loadForgeArtifact('AVAGovernanceKernel.sol', 'AVAGovernanceKernel'),
      [authority, identities, packages, evidence, disclosure, router],
      linked,
    );
    const challengePolicyValidation = await deploy(
      loadForgeArtifact('AVAChallengePolicyValidation.sol', 'AVAChallengePolicyValidation'),
    );
    const challenges = await deploy(
      loadForgeArtifact('AVAChallengeExtension.sol', 'AVAChallengeExtension'),
      [kernel, authority, identities, packages, evidence],
      { 'src/extensions/challenge/AVAChallengePolicyValidation.sol:AVAChallengePolicyValidation': challengePolicyValidation },
    );

    const APP_ID = h('ava.sdk.commitment.app.v1');
    const WORKFLOW_KEY = h('ava.sdk.commitment.workflow.v1');
    const OBJECT_TYPE = h('ava.sdk.commitment.object.v1');
    const ROLE_PACKAGE = h('ava.sdk.commitment.role.package.v1');
    const ROLE_SOURCE = h('ava.sdk.commitment.role.source.v1');
    const ROLE_VERIFIER = h('ava.sdk.commitment.role.verifier.v1');
    const ROLE_BRIDGE = h('ava.sdk.commitment.role.bridge.v1');
    const ROLE_RESOLVER = h('ava.sdk.commitment.role.resolver.v1');
    const ROLE_AUTHORISER = h('ava.sdk.commitment.role.authoriser.v1');
    const ROLE_ACTOR = h('ava.sdk.commitment.role.actor.v1');

    const ACTION_STAY = h('ava.sdk.commitment.action.stay.v1');
    const ACTION_AUTHORISE = h('ava.sdk.commitment.action.authorise.v1');
    const ACTION_FULFILL = h('ava.sdk.commitment.action.fulfill.v1');

    const SUBJ_PACKAGE = h('ava.sdk.commitment.subj.package.v1');
    const SUBJ_SOURCE = h('ava.sdk.commitment.subj.source.v1');
    const SUBJ_VERIFIER = h('ava.sdk.commitment.subj.verifier.v1');
    const SUBJ_RESOLVER = h('ava.sdk.commitment.subj.resolver.v1');
    const SUBJ_AUTHORISER = h('ava.sdk.commitment.subj.authoriser.v1');
    const SUBJ_ACTOR = h('ava.sdk.commitment.subj.actor.v1');
    const SUBJ_INACTIVE_ACTOR = h('ava.sdk.commitment.subj.inactive-actor.v1');

    await writeTx(adminWallet, applications, avaAbis.applications, 'registerApplication', [
      APP_ID,
      h('commitment.app.name'),
      h('commitment.app.auth'),
      ROOT_ADMIN.address,
      'test:commitment-sdk',
    ]);

    for (const [account, roleKey, subjectId, uri] of [
      [ROOT_ADMIN.address, ROLE_PACKAGE, SUBJ_PACKAGE, 'test:pkg'],
      [ROOT_ADMIN.address, ROLE_SOURCE, SUBJ_SOURCE, 'test:src'],
      [ROOT_ADMIN.address, ROLE_VERIFIER, SUBJ_VERIFIER, 'test:ver'],
      [RESOLVER.address, ROLE_RESOLVER, SUBJ_RESOLVER, 'test:res'],
      [AUTHORISER.address, ROLE_AUTHORISER, SUBJ_AUTHORISER, 'test:auth'],
      [ACTOR.address, ROLE_ACTOR, SUBJ_ACTOR, 'test:actor'],
      [INACTIVE_ACTOR.address, ROLE_ACTOR, SUBJ_INACTIVE_ACTOR, 'test:inactive-actor'],
    ] as const) {
      await writeTx(adminWallet, identities, avaAbis.identities, 'assignSubject', [
        account,
        APP_ID,
        roleKey,
        subjectId,
        uri,
      ]);
    }

    for (const [roleKey, actionKey] of [
      [ROLE_PACKAGE, h('ava.core.register-rule-package.v1')],
      [ROLE_SOURCE, h('ava.core.register-disclosure-policy.v1')],
      [ROLE_SOURCE, h('ava.core.register-evidence.v1')],
      [ROLE_AUTHORISER, h('ava.core.register-evidence.v1')],
      [ROLE_SOURCE, h('ava.core.register-governed-object.v1')],
      [ROLE_AUTHORISER, h('ava.core.register-governed-object.v1')],
      [ROLE_VERIFIER, h('ava.core.form-recognised-state.v1')],
      [ROLE_VERIFIER, h('ava.core.transition-recognised-state.v1')],
      [ROLE_VERIFIER, h('ava.core.vest-recognised-state.v1')],
      [ROLE_AUTHORISER, h('ava.extension.challenge.file.v1')],
      [ROLE_RESOLVER, h('ava.extension.challenge.screen.v1')],
      [ROLE_RESOLVER, h('ava.extension.challenge.resolve.v1')],
      [ROLE_RESOLVER, h('ava.extension.challenge.apply-restoration.v1')],
      [ROLE_RESOLVER, ACTION_STAY],
      [ROLE_AUTHORISER, ACTION_AUTHORISE],
      [ROLE_ACTOR, ACTION_FULFILL],
    ] as const) {
      await writeTx(adminWallet, authority, avaAbis.authority, 'setPermission', [APP_ID, roleKey, actionKey, true]);
    }

    const appModule = await deploy(loadForgeArtifact('PermissiveApplicationModule.sol', 'PermissiveApplicationModule'), [
      APP_ID,
    ]);
    const defaultCorePolicy = await deploy(
      loadForgeArtifact('DefaultAVACoreRuleModules.sol', 'DefaultAVACorePolicyBundle'),
    );
    const defaultExtPolicy = await deploy(
      loadForgeArtifact('DefaultAVAExtensionPolicyModule.sol', 'DefaultAVAExtensionPolicyModule'),
    );

    const bindings = [
      [h('ava.capability.application.v1'), appModule],
      [h('ava.capability.attribution.v1'), defaultCorePolicy],
      [h('ava.capability.verification.v1'), defaultCorePolicy],
      [h('ava.capability.transition-rule.v1'), defaultCorePolicy],
      [h('ava.capability.evidence-policy.v1'), defaultCorePolicy],
      [h('ava.capability.disclosure-policy.v1'), defaultCorePolicy],
      [h('ava.capability.challenge-policy.v1'), defaultCorePolicy],
      [h('ava.capability.authority-policy.v1'), defaultCorePolicy],
      [h('ava.capability.standing.v1'), defaultCorePolicy],
      [h('ava.capability.allocation.v1'), defaultCorePolicy],
      [h('ava.capability.consequence.v1'), defaultCorePolicy],
      [h('ava.capability.evidence-lifecycle.v1'), defaultCorePolicy],
      [h('ava.capability.standing-computation.v1'), defaultExtPolicy],
      [h('ava.capability.standing-credential.v1'), defaultExtPolicy],
      [h('ava.capability.reward.v1'), defaultExtPolicy],
      [h('ava.capability.administrative-priority.v1'), defaultExtPolicy],
      [h('ava.capability.penalty.v1'), defaultExtPolicy],
      [h('ava.capability.restoration.v1'), defaultExtPolicy],
      [h('ava.capability.value-execution.v1'), defaultExtPolicy],
    ].map(([capabilityKey, module]) => ({ capabilityKey, module }));

    await writeTx(adminWallet, packages, avaAbis.packages, 'registerRulePackage', [
      {
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        roleKey: ROLE_PACKAGE,
        authorityId: SUBJ_PACKAGE,
        version: 1n,
        compatibilityKey: h('commitment.compat.v1'),
        uri: 'test:pkg:1',
      },
      bindings,
    ]);
    const packageId = await publicClient.readContract({
      address: packages,
      abi: avaAbis.packages,
      functionName: 'getActivePackageId',
      args: [APP_ID, WORKFLOW_KEY],
    });
    assert.equal(packageId, 1n);
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'bindSourceBoundTransitionRequester', [packageId, challenges]);
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'bindTransitionGuard', [packageId, challenges]);

    await writeTx(adminWallet, disclosure, avaAbis.disclosure, 'registerPolicy', [
      APP_ID,
      ROLE_SOURCE,
      SUBJ_SOURCE,
      h('commitment.disclosure.v1'),
      'CommitmentPolicy',
      'test:disc:1',
    ]);
    const policyId = 1n;

    // Form and vest one origin assessment state on Core Kernel.
    await writeTx(adminWallet, evidence, avaAbis.evidence, 'registerEvidence', [
      {
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId,
        roleKey: ROLE_SOURCE,
        subjectId: SUBJ_SOURCE,
        commitment: h('commitment.origin.evidence.1'),
        evidenceTypeHash: h('commitment.evidence.type.1'),
        disclosurePolicyId: policyId,
        authorityId: SUBJ_SOURCE,
        uri: 'test:ev:1',
      },
    ]);
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'registerGovernedObject', [
      {
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId,
        roleKey: ROLE_SOURCE,
        objectTypeKey: OBJECT_TYPE,
        objectCommitment: h('commitment.origin.obj.1'),
        parentObjectId: 0n,
        subjectId: SUBJ_SOURCE,
        evidenceReceiptId: 1n,
        disclosurePolicyId: policyId,
        metadataHash: h('commitment.origin.meta.1'),
        authorityId: SUBJ_SOURCE,
        uri: 'test:obj:1',
      },
    ]);
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'formChallengeableState', [
      {
        governedObjectId: 1n,
        roleKey: ROLE_VERIFIER,
        authorityId: SUBJ_VERIFIER,
        stage: 2, // Verification
        status: 3, // Provisional
        reasonHash: h('commitment.origin.form'),
        reasonURI: '',
      },
      h('commitment.origin.challengeable'),
      '',
    ]);
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'vestRecognisedState', [
      {
        recognisedStateId: 1n,
        roleKey: ROLE_VERIFIER,
        authorityId: SUBJ_VERIFIER,
        toStatus: 5, // Vested
        reasonHash: h('commitment.origin.vest'),
        reasonURI: '',
      },
    ]);
    const stateRef = await publicClient.readContract({
      address: kernel,
      abi: avaAbis.kernel,
      functionName: 'getRecognisedStateReference',
      args: [1n],
    });
    const originStateId = 1n;
    const originTransitionId = stateRef.lastTransitionId;
    assert.ok(originTransitionId > 0n);

    // Deploy the 3 portable-rules extensions using .build/out artifacts and interact using SDK portable-rules ABIs.
    const noticeExt = await deploy(
      loadForgeArtifact('AVANoticeObligationExtension.sol', 'AVANoticeObligationExtension'),
      [kernel, authority, APP_ID, ROLE_RESOLVER, ACTION_STAY],
    );
    const trackGuard = await deploy(loadForgeArtifact('AVADispatchTrackGuard.sol', 'AVADispatchTrackGuard'), [
      authority,
      APP_ID,
      ROLE_RESOLVER,
      ACTION_STAY,
    ]);
    const batchExt = await deploy(loadForgeArtifact('AVABatchCommitmentExtension.sol', 'AVABatchCommitmentExtension'), [
      kernel,
      trackGuard,
      noticeExt,
      APP_ID,
      WORKFLOW_KEY,
      ROLE_BRIDGE,
      ROLE_RESOLVER,
      ACTION_STAY,
      ACTION_AUTHORISE,
    ]);

    await writeTx(adminWallet, batchExt, batchCommitmentExtensionAbi, 'bindCoreConfig', [packageId, policyId]);
    await writeTx(adminWallet, trackGuard, dispatchTrackGuardAbi, 'setTrackContract', [
      batchExt,
      DISPATCH_TRACK.BATCH_COMMITMENT,
    ]);
    await writeTx(adminWallet, trackGuard, dispatchTrackGuardAbi, 'setProducer', [PRODUCER.address, true]);
    await writeTx(adminWallet, noticeExt, noticeObligationExtensionAbi, 'setProducer', [PRODUCER.address, true]);
    await writeTx(adminWallet, noticeExt, noticeObligationExtensionAbi, 'setProducer', [batchExt, true]);

    // Verify on-chain constant parity with SDK portable-rules constants.
    assert.equal(
      await publicClient.readContract({
        address: noticeExt,
        abi: noticeObligationExtensionAbi,
        functionName: 'DERIVATION_NOT_TRIGGERED',
      }),
      DERIVATION_STATUS.NOT_TRIGGERED,
    );
    assert.equal(
      await publicClient.readContract({
        address: noticeExt,
        abi: noticeObligationExtensionAbi,
        functionName: 'DERIVATION_TRIGGERED',
      }),
      DERIVATION_STATUS.TRIGGERED,
    );
    assert.equal(
      await publicClient.readContract({
        address: noticeExt,
        abi: noticeObligationExtensionAbi,
        functionName: 'DERIVATION_UNKNOWN',
      }),
      DERIVATION_STATUS.UNKNOWN,
    );
    assert.equal(
      await publicClient.readContract({
        address: batchExt,
        abi: batchCommitmentExtensionAbi,
        functionName: 'TRACK_BATCH_COMMITMENT',
      }),
      DISPATCH_TRACK.BATCH_COMMITMENT,
    );
    assert.equal(
      await publicClient.readContract({
        address: batchExt,
        abi: batchCommitmentExtensionAbi,
        functionName: 'STAGE_DISPATCHED',
      }),
      DISPATCH_STAGE.DISPATCHED,
    );
    assert.equal(
      await publicClient.readContract({
        address: batchExt,
        abi: batchCommitmentExtensionAbi,
        functionName: 'STAGE_PRODUCED',
      }),
      DISPATCH_STAGE.PRODUCED,
    );

    // -------------------------------------------------------------------------
    // A. Real on-chain 1-slot 4-timestamp AVANoticeObligationExtension + append-only correction
    //    Paired histories: (due=3, actual=3, closed=4 -> onTime=true) vs (due=3, actual=4, closed=4 -> onTime=false)
    // -------------------------------------------------------------------------
    const obNoticeOnTime = h('sdk.e2e.notice.ontime');
    const obNoticeLate = h('sdk.e2e.notice.late');
    const recipientHash = h('sdk.e2e.notice.recipient');
    const proofOnTime = h('sdk.e2e.notice.proof.ontime');
    const proofLate = h('sdk.e2e.notice.proof.late');

    await writeTx(resolverWallet, noticeExt, noticeObligationExtensionAbi, 'recordNoticeObligation', [
      obNoticeOnTime,
      1,
      3,
      recipientHash,
    ]);
    await writeTx(resolverWallet, noticeExt, noticeObligationExtensionAbi, 'recordNoticeObligation', [
      obNoticeLate,
      1,
      3,
      recipientHash,
    ]);

    // Advance block.timestamp to 4 and close both paired notices with different actualDeliveredAt (3 vs 4).
    await rpcCall('evm_setNextBlockTimestamp', [4]);
    await writeTx(producerWallet, noticeExt, noticeObligationExtensionAbi, 'deliverNoticeWithProof', [
      obNoticeOnTime,
      3,
      proofOnTime,
    ]);
    await writeTx(producerWallet, noticeExt, noticeObligationExtensionAbi, 'deliverNoticeWithProof', [
      obNoticeLate,
      4,
      proofLate,
    ]);

    const onChainOnTime = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'getNoticeState',
      args: [obNoticeOnTime, 4],
    });
    const onChainLate = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'getNoticeState',
      args: [obNoticeLate, 4],
    });

    // 11-tuple: [exists, owed, closed, voided, canDefer, onTime, triggeredAt, dueAt, actualDeliveredAt, closedAt, latestCorrectionId]
    assert.deepEqual(
      [
        onChainOnTime[0],
        onChainOnTime[1],
        onChainOnTime[2],
        onChainOnTime[3],
        onChainOnTime[5],
        onChainOnTime[6],
        onChainOnTime[7],
        onChainOnTime[8],
        onChainOnTime[9],
        onChainOnTime[10],
      ],
      [true, false, true, false, true, 1, 3, 3, 4, 0n],
    );
    assert.deepEqual(
      [
        onChainLate[0],
        onChainLate[1],
        onChainLate[2],
        onChainLate[3],
        onChainLate[5],
        onChainLate[6],
        onChainLate[7],
        onChainLate[8],
        onChainLate[9],
        onChainLate[10],
      ],
      [true, false, true, false, false, 1, 3, 4, 4, 0n],
    );

    const sdkOnTime = evaluateNoticeLifecycle(
      {
        exists: onChainOnTime[0],
        closed: onChainOnTime[2],
        voided: onChainOnTime[3],
        triggeredAt: onChainOnTime[6],
        dueAt: onChainOnTime[7],
        actualDeliveredAt: onChainOnTime[8],
        closedAt: onChainOnTime[9],
        latestCorrectionId: onChainOnTime[10],
      },
      4,
    );
    const sdkLate = evaluateNoticeLifecycle(
      {
        exists: onChainLate[0],
        closed: onChainLate[2],
        voided: onChainLate[3],
        triggeredAt: onChainLate[6],
        dueAt: onChainLate[7],
        actualDeliveredAt: onChainLate[8],
        closedAt: onChainLate[9],
        latestCorrectionId: onChainLate[10],
      },
      4,
    );
    assert.equal(sdkOnTime.onTime, true);
    assert.equal(sdkOnTime.actualDeliveredAt, 3n);
    assert.equal(sdkOnTime.closedAt, 4n);
    assert.equal(sdkLate.onTime, false);
    assert.equal(sdkLate.actualDeliveredAt, 4n);
    assert.equal(sdkLate.closedAt, 4n);

    // Compare against strict compareJointOutcome.
    const jointCmp = compareJointOutcome(
      {
        permitted: true,
        refusalCode: 0,
        consumed: false,
        noticeStatus: sdkOnTime.status,
        artifactNoticeBinding: {
          actualDeliveredAt: sdkOnTime.actualDeliveredAt,
          closedAt: sdkOnTime.closedAt,
          dueAt: sdkOnTime.dueAt,
          onTime: sdkOnTime.onTime,
        },
        remainingLawfulActions: [],
        protectedRoutes: { challengeAvailable: true },
      },
      {
        permitted: true,
        refusalCode: 0,
        consumed: false,
        noticeStatus: onChainOnTime[2] ? 'closed' : 'pending',
        artifactNoticeBinding: {
          actualDeliveredAt: BigInt(onChainOnTime[8]),
          closedAt: BigInt(onChainOnTime[9]),
          dueAt: BigInt(onChainOnTime[7]),
          onTime: onChainOnTime[5],
        },
        remainingLawfulActions: [],
        protectedRoutes: { challengeAvailable: true },
      },
      { strict: true },
    );
    assert.equal(jointCmp.equal, true, `Unexpected joint outcome diff: ${JSON.stringify(jointCmp.diffs)}`);

    // Append-only notice correction preserves immutable initial notice record while updating effective state.
    await writeTx(resolverWallet, noticeExt, noticeObligationExtensionAbi, 'recordNoticeCorrection', [
      obNoticeOnTime,
      2, // AmendDelivery
      1,
      3,
      recipientHash,
      4,
      true,
      h('sdk.e2e.notice.proof.amended'),
      h('sdk.e2e.notice.corr.late-reclassification'),
    ]);
    const origOnTimeRecord = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'notices',
      args: [obNoticeOnTime],
    });
    assert.equal(origOnTimeRecord[2], 3, 'immutable original actualDeliveredAt must remain 3');
    const correctedOnTime = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'getNoticeState',
      args: [obNoticeOnTime, 4],
    });
    assert.equal(correctedOnTime[5], false, 'amended delivery at t=4 > dueAt=3 must flip onTime to false');
    assert.equal(correctedOnTime[8], 4);
    assert.equal(correctedOnTime[10], 1n);
    const effNotice = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'effectiveNotice',
      args: [obNoticeOnTime],
    });
    assert.equal(effNotice.exists, true);
    assert.equal(effNotice.closed, true);
    assert.equal(effNotice.voided, false);
    assert.equal(effNotice.actualDeliveredAt, 4);
    assert.equal(effNotice.deliveryRef.toLowerCase(), h('sdk.e2e.notice.proof.amended').toLowerCase());
    assert.equal(effNotice.latestCorrectionId, 1n);

    // Evaluate real on-chain effectiveNotice after AmendDelivery correction -> closed, late, nextAction='none'.
    const sdkCorrectedOnTime = evaluateNoticeLifecycle(effNotice, 4);
    assert.equal(sdkCorrectedOnTime.state, 'closed');
    assert.equal(sdkCorrectedOnTime.status, 'closed');
    assert.equal(sdkCorrectedOnTime.onTime, false);
    assert.equal(sdkCorrectedOnTime.voided, false);
    assert.equal(sdkCorrectedOnTime.latestCorrectionId, 1n);
    assert.equal(sdkCorrectedOnTime.nextAction, 'none');

    // Voided notice vs distinct live notice: real on-chain getNoticeState & effectiveNotice passed to evaluateNoticeLifecycle
    // before (t=6) and after (t=9) deadline -> voided notice MUST NOT be dispatched, while live notice remains closeable.
    const obNoticeVoid = h('sdk.e2e.notice.voided');
    const obNoticeLive = h('sdk.e2e.notice.live-sibling');
    await writeTx(resolverWallet, noticeExt, noticeObligationExtensionAbi, 'recordNoticeObligation', [
      obNoticeVoid,
      4,
      8,
      recipientHash,
    ]);
    await writeTx(resolverWallet, noticeExt, noticeObligationExtensionAbi, 'recordNoticeObligation', [
      obNoticeLive,
      4,
      8,
      recipientHash,
    ]);
    await writeTx(resolverWallet, noticeExt, noticeObligationExtensionAbi, 'recordNoticeCorrection', [
      obNoticeVoid,
      3, // VoidNotice
      0,
      0,
      zeroHash,
      0,
      false,
      zeroHash,
      h('sdk.e2e.notice.void.reason'),
    ]);
    const onChainVoidStateAt6 = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'getNoticeState',
      args: [obNoticeVoid, 6],
    });
    const onChainVoidStateAt9 = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'getNoticeState',
      args: [obNoticeVoid, 9],
    });
    const onChainVoidEff = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'effectiveNotice',
      args: [obNoticeVoid],
    });
    assert.equal(onChainVoidStateAt6[0], true);  // exists
    assert.equal(onChainVoidStateAt6[1], false); // owed
    assert.equal(onChainVoidStateAt6[2], false); // closed
    assert.equal(onChainVoidStateAt6[3], true);  // voided
    assert.equal(onChainVoidStateAt6[10], 2n);   // latestCorrectionId
    assert.equal(onChainVoidStateAt9[0], true);
    assert.equal(onChainVoidStateAt9[1], false);
    assert.equal(onChainVoidStateAt9[2], false);
    assert.equal(onChainVoidStateAt9[3], true);
    assert.equal(onChainVoidStateAt9[10], 2n);

    for (const [queryTick, tuple] of [
      [6, onChainVoidStateAt6],
      [9, onChainVoidStateAt9],
    ] as const) {
      const fromTuple = evaluateNoticeLifecycle(
        {
          exists: tuple[0],
          closed: tuple[2],
          voided: tuple[3],
          triggeredAt: tuple[6],
          dueAt: tuple[7],
          actualDeliveredAt: tuple[8],
          closedAt: tuple[9],
          latestCorrectionId: tuple[10],
        },
        queryTick,
      );
      const fromStruct = evaluateNoticeLifecycle(onChainVoidEff, queryTick);
      for (const evaluated of [fromTuple, fromStruct]) {
        assert.equal(evaluated.exists, true);
        assert.equal(evaluated.voided, true);
        assert.equal(evaluated.closed, false);
        assert.equal(evaluated.owed, false);
        assert.equal(evaluated.deliveryOwed, false);
        assert.equal(evaluated.closureOwed, false);
        assert.equal(evaluated.canDefer, false);
        assert.equal(evaluated.dueNow, false);
        assert.equal(evaluated.deliveryOverdue, false);
        assert.equal(evaluated.overdue, false);
        assert.equal(evaluated.noticeTriggered, true);
        assert.equal(evaluated.noticeOutstanding, false);
        assert.equal(evaluated.state, 'voided');
        assert.equal(evaluated.status, 'voided');
        assert.equal(evaluated.nextAction, 'none');
        assert.equal(evaluated.triggeredAt, 4n);
        assert.equal(evaluated.dueAt, 8n);
        assert.equal(evaluated.latestCorrectionId, 2n);
      }

      // Dropping voided from either the mapped getNoticeState tuple or effectiveNotice struct MUST fail closed (never recommend delivery).
      const partialFromTuple = evaluateNoticeLifecycle(
        {
          exists: tuple[0],
          closed: tuple[2],
          triggeredAt: tuple[6],
          dueAt: tuple[7],
          actualDeliveredAt: tuple[8],
          closedAt: tuple[9],
          latestCorrectionId: tuple[10],
        },
        queryTick,
      );
      const { voided: _omittedVoid, ...partialStruct } = onChainVoidEff;
      const partialFromStruct = evaluateNoticeLifecycle(partialStruct, queryTick);
      for (const partialEval of [partialFromTuple, partialFromStruct]) {
        assert.equal(partialEval.insufficientInfo, true);
        assert.equal(partialEval.voided, false);
        assert.equal(partialEval.owed, false);
        assert.equal(partialEval.deliveryOwed, false);
        assert.equal(partialEval.closureOwed, false);
        assert.equal(partialEval.state, 'unknown');
        assert.equal(partialEval.status, 'insufficient_info');
        assert.equal(partialEval.nextAction, 'retry_read');
      }
    }

    // AmendDetails followed by VoidNotice preserves amended effective triggeredAt/dueAt while original immutable notices record stays untouched.
    const obAmendThenVoid = h('sdk.e2e.notice.amend-then-void');
    await writeTx(resolverWallet, noticeExt, noticeObligationExtensionAbi, 'recordNoticeObligation', [
      obAmendThenVoid,
      4,
      8,
      recipientHash,
    ]);
    await writeTx(resolverWallet, noticeExt, noticeObligationExtensionAbi, 'recordNoticeCorrection', [
      obAmendThenVoid,
      1, // AmendDetails
      5,
      10,
      recipientHash,
      0,
      false,
      zeroHash,
      h('sdk.e2e.notice.amend.reason'),
    ]);
    await writeTx(resolverWallet, noticeExt, noticeObligationExtensionAbi, 'recordNoticeCorrection', [
      obAmendThenVoid,
      3, // VoidNotice
      0,
      0,
      zeroHash,
      0,
      false,
      zeroHash,
      h('sdk.e2e.notice.amend-void.reason'),
    ]);
    const origAmendThenVoid = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'notices',
      args: [obAmendThenVoid],
    });
    assert.equal(origAmendThenVoid[0], 4, 'original notices.triggeredAt must remain immutable');
    assert.equal(origAmendThenVoid[1], 8, 'original notices.dueAt must remain immutable');
    const effAmendThenVoid = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'effectiveNotice',
      args: [obAmendThenVoid],
    });
    const evalAmendThenVoid = evaluateNoticeLifecycle(effAmendThenVoid, 9);
    assert.equal(evalAmendThenVoid.state, 'voided');
    assert.equal(evalAmendThenVoid.status, 'voided');
    assert.equal(evalAmendThenVoid.nextAction, 'none');
    assert.equal(evalAmendThenVoid.triggeredAt, 5n);
    assert.equal(evalAmendThenVoid.dueAt, 10n);
    assert.equal(evalAmendThenVoid.latestCorrectionId, 4n);

    // Sibling live notice remains owed before delivery and can still be closed cleanly.
    const onChainLiveEffBefore = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'effectiveNotice',
      args: [obNoticeLive],
    });
    const sdkLiveBeforeAt6 = evaluateNoticeLifecycle(onChainLiveEffBefore, 6);
    assert.equal(sdkLiveBeforeAt6.state, 'owed');
    assert.equal(sdkLiveBeforeAt6.voided, false);
    assert.equal(sdkLiveBeforeAt6.nextAction, 'deliver_or_defer');
    assert.equal(evaluateNoticeLifecycle(onChainLiveEffBefore, 9).nextAction, 'deliver_late');

    // Dropping dueAt from the real on-chain open record (direct and mapped tuple) MUST fail closed instead of deliver_now.
    const onChainLiveTupleBefore = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'getNoticeState',
      args: [obNoticeLive, 9],
    });
    const mappedOpenBefore = {
      exists: onChainLiveTupleBefore[0],
      closed: onChainLiveTupleBefore[2],
      voided: onChainLiveTupleBefore[3],
      triggeredAt: onChainLiveTupleBefore[6],
      dueAt: onChainLiveTupleBefore[7],
      actualDeliveredAt: onChainLiveTupleBefore[8],
      closedAt: onChainLiveTupleBefore[9],
      latestCorrectionId: onChainLiveTupleBefore[10],
    };
    assert.equal(evaluateNoticeLifecycle(mappedOpenBefore, 9).nextAction, 'deliver_late');
    for (const openMissingDue of [
      (({ dueAt: _dropped, ...rest }) => rest)(onChainLiveEffBefore),
      (({ dueAt: _dropped, ...rest }) => rest)(mappedOpenBefore),
    ]) {
      const res = evaluateNoticeLifecycle(openMissingDue, 9);
      assert.equal(res.insufficientInfo, true);
      assert.equal(res.state, 'unknown');
      assert.equal(res.status, 'insufficient_info');
      assert.equal(res.nextAction, 'retry_read');
      assert.equal(res.owed, false);
      assert.equal(res.deliveryOwed, false);
      assert.equal(res.validBounds, false);
    }

    await writeTx(producerWallet, noticeExt, noticeObligationExtensionAbi, 'deliverNoticeWithProof', [
      obNoticeLive,
      4,
      h('sdk.e2e.notice.proof.live-sibling'),
    ]);
    const onChainLiveEffAfter = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'effectiveNotice',
      args: [obNoticeLive],
    });
    const onChainLiveTupleAfter = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'getNoticeState',
      args: [obNoticeLive, 9],
    });
    const mappedClosedAfter = {
      exists: onChainLiveTupleAfter[0],
      closed: onChainLiveTupleAfter[2],
      voided: onChainLiveTupleAfter[3],
      triggeredAt: onChainLiveTupleAfter[6],
      dueAt: onChainLiveTupleAfter[7],
      actualDeliveredAt: onChainLiveTupleAfter[8],
      closedAt: onChainLiveTupleAfter[9],
      latestCorrectionId: onChainLiveTupleAfter[10],
    };
    const sdkLiveClosed = evaluateNoticeLifecycle(onChainLiveEffAfter, 9);
    assert.equal(sdkLiveClosed.state, 'closed');
    assert.equal(sdkLiveClosed.status, 'closed');
    assert.equal(sdkLiveClosed.onTime, true);
    assert.equal(sdkLiveClosed.voided, false);
    assert.equal(sdkLiveClosed.nextAction, 'none');
    assert.equal(evaluateNoticeLifecycle(mappedClosedAfter, 9).nextAction, 'none');

    // Dropping closed or setting closed=false while retaining positive closedAt on real closed Anvil records MUST fail closed.
    for (const partialOrContradictory of [
      (({ closed: _dropped, ...rest }) => rest)(onChainLiveEffAfter),
      (({ closed: _dropped, ...rest }) => rest)(mappedClosedAfter),
      { ...onChainLiveEffAfter, closed: false },
      { ...mappedClosedAfter, closed: false },
      { ...(({ closed: _dropped, ...rest }) => rest)(onChainLiveEffAfter), deliveryConfirmed: true },
    ]) {
      const res = evaluateNoticeLifecycle(partialOrContradictory, 9);
      assert.equal(res.insufficientInfo, true);
      assert.equal(res.state, 'unknown');
      assert.equal(res.status, 'insufficient_info');
      assert.equal(res.nextAction, 'retry_read');
      assert.equal(res.owed, false);
      assert.equal(res.deliveryOwed, false);
      assert.equal(res.closureOwed, false);
    }

    // Advance block.timestamp to 6 for temporal-bounds, 12-config, switchApprovalRule, and dual-track checks.
    await rpcCall('evm_setNextBlockTimestamp', [6]);
    await rpcCall('evm_mine', []);

    const makeSlot = (overrides: Partial<BatchSlotInput> & { obligationId: Hex }): BatchSlotInput => ({
      obligationId: overrides.obligationId,
      termsHash: overrides.termsHash ?? h('sdk.e2e.terms.v1'),
      effectHash: overrides.effectHash ?? h(`sdk.e2e.effect:${overrides.obligationId}`),
      caseScope: overrides.caseScope ?? h('sdk.e2e.case.1'),
      enclosingScope: overrides.enclosingScope ?? h('sdk.e2e.enclosing.1'),
      actor: overrides.actor ?? ACTOR.address,
      roleKey: overrides.roleKey ?? ROLE_ACTOR,
      actionKey: overrides.actionKey ?? ACTION_FULFILL,
      expectedSubjectId: overrides.expectedSubjectId ?? SUBJ_ACTOR,
      originStateId: overrides.originStateId ?? originStateId,
      originTransitionId: overrides.originTransitionId ?? originTransitionId,
      revocationEpochAtSelection: overrides.revocationEpochAtSelection ?? 0n,
      selectedAt: overrides.selectedAt ?? 5n,
      dueTick: overrides.dueTick ?? 1000n,
      mode: overrides.mode ?? 1,
      formFlags: overrides.formFlags ?? 0x0f,
    });

    const signBatch = async (batchId: bigint, slots: readonly BatchSlotInput[], epochs: readonly bigint[]) => {
      const daPayload = encodeBatchPayload(slots);
      const [batchFormationRoot, itemCount, daHash] = await publicClient.readContract({
        address: batchExt,
        abi: batchCommitmentExtensionAbi,
        functionName: 'computeFormationRoot',
        args: [batchId, daPayload],
      });
      const auth = {
        authoriser: AUTHORISER.address,
        authoriserRoleKey: ROLE_AUTHORISER,
        authoriserAuthorityId: SUBJ_AUTHORISER,
        authDeadline: 5000n,
      };
      const handoffEpochsHash = keccak256(encodeAbiParameters([{ type: 'uint64[]' }], [epochs]));
      const signature = await authoriserWallet.signTypedData({
        domain: {
          name: 'AVA Batch Commitment Extension',
          version: '1',
          chainId: 31337,
          verifyingContract: batchExt,
        },
        types: {
          BatchFormationAuthorisation: [
            { name: 'appId', type: 'bytes32' },
            { name: 'workflowKey', type: 'bytes32' },
            { name: 'packageId', type: 'uint256' },
            { name: 'batchId', type: 'uint256' },
            { name: 'batchFormationRoot', type: 'bytes32' },
            { name: 'itemCount', type: 'uint16' },
            { name: 'daHash', type: 'bytes32' },
            { name: 'handoffEpochsHash', type: 'bytes32' },
            { name: 'authDeadline', type: 'uint64' },
            { name: 'authoriserRoleKey', type: 'bytes32' },
            { name: 'authoriserAuthorityId', type: 'bytes32' },
          ],
        },
        primaryType: 'BatchFormationAuthorisation',
        message: {
          appId: APP_ID,
          workflowKey: WORKFLOW_KEY,
          packageId,
          batchId,
          batchFormationRoot,
          itemCount,
          daHash,
          handoffEpochsHash,
          authDeadline: auth.authDeadline,
          authoriserRoleKey: auth.authoriserRoleKey,
          authoriserAuthorityId: auth.authoriserAuthorityId,
        },
      });
      return { daPayload, auth, signature };
    };

    // -------------------------------------------------------------------------
    // B. Strict on-chain selectedAt = 0, dueTick = 10 reverts RuleViolation(0, 12)
    // -------------------------------------------------------------------------
    const zeroSelBatch = await signBatch(
      100n,
      [makeSlot({ obligationId: h('sdk.e2e.zero-sel'), selectedAt: 0n, dueTick: 10n })],
      [0n],
    );
    await assert.rejects(
      async () => {
        await publicClient.simulateContract({
          account: ROOT_ADMIN,
          address: batchExt,
          abi: batchCommitmentExtensionAbi,
          functionName: 'settleBatch',
          args: [100n, zeroSelBatch.daPayload, [0n], zeroSelBatch.auth, zeroSelBatch.signature],
        });
      },
      (err: unknown) => {
        const raw = extractRevertData(err);
        assert.ok(raw, `Expected revert data for selectedAt=0, got: ${String(err)}`);
        const decoded = decodeErrorResult({ abi: batchCommitmentExtensionAbi, data: raw });
        assert.equal(decoded.errorName, 'RuleViolation');
        assert.deepEqual(decoded.args, [0, REFUSAL_CODE.INVALID_FORMATION]);
        return true;
      },
    );

    // -------------------------------------------------------------------------
    // C. All 12 RuleConfig Keccak hashes on-chain + switchApprovalRule 12-setting continuation
    // -------------------------------------------------------------------------
    for (let i = 0; i < PORTABLE_COMMITMENT_RULE_V1.ruleSpace.configs.length; i += 1) {
      const cfg = PORTABLE_COMMITMENT_RULE_V1.ruleSpace.configs[i]!;
      await writeTx(adminWallet, batchExt, batchCommitmentExtensionAbi, 'setActiveRule', [
        cfg.approvalCode,
        cfg.assessmentCode,
        cfg.requireActiveSubjectOnS,
      ]);
      const batchId = BigInt(200 + i);
      const signed = await signBatch(batchId, [makeSlot({ obligationId: h(`sdk.e2e.cfg:${i}`) })], [0n]);
      await writeTx(adminWallet, batchExt, batchCommitmentExtensionAbi, 'settleBatch', [
        batchId,
        signed.daPayload,
        [0n],
        signed.auth,
        signed.signature,
      ]);
      const batchCfg = await publicClient.readContract({
        address: batchExt,
        abi: batchCommitmentExtensionAbi,
        functionName: 'batchRuleConfig',
        args: [batchId],
      });
      assert.equal(batchCfg[0], cfg.approvalCode);
      assert.equal(batchCfg[1], cfg.assessmentCode);
      assert.equal(batchCfg[2], cfg.requireActiveSubjectOnS);
      assert.equal(batchCfg[4].toLowerCase(), keccakRuleConfigHash(cfg).toLowerCase());
      assert.equal(batchCfg[4].toLowerCase(), cfg.keccak256Hash.toLowerCase());
    }

    // Deactivate INACTIVE_ACTOR's pinned subject so subjectInactive=true, subjectMismatch=false.
    await writeTx(adminWallet, identities, avaAbis.identities, 'deactivateSubject', [SUBJ_INACTIVE_ACTOR]);

    // L(flag=true) -> switchApprovalRule(S) -> rejects inactive subject with RuleViolation(0, 8) (SUBJECT_INACTIVE).
    await writeTx(adminWallet, batchExt, batchCommitmentExtensionAbi, 'setActiveRule', [
      APPROVAL_RULE.L,
      ASSESSMENT_RULE.AT_SELECTION,
      true,
    ]);
    await writeTx(adminWallet, batchExt, batchCommitmentExtensionAbi, 'switchApprovalRule', [APPROVAL_RULE.S]);
    const strictSubjBatch = await signBatch(
      300n,
      [
        makeSlot({
          obligationId: h('sdk.e2e.switch.strict'),
          actor: INACTIVE_ACTOR.address,
          expectedSubjectId: SUBJ_INACTIVE_ACTOR,
        }),
      ],
      [0n],
    );
    await assert.rejects(
      async () => {
        await publicClient.simulateContract({
          account: ROOT_ADMIN,
          address: batchExt,
          abi: batchCommitmentExtensionAbi,
          functionName: 'settleBatch',
          args: [300n, strictSubjBatch.daPayload, [0n], strictSubjBatch.auth, strictSubjBatch.signature],
        });
      },
      (err: unknown) => {
        const raw = extractRevertData(err);
        assert.ok(raw, `Expected revert data for switchApprovalRule strict, got: ${String(err)}`);
        const decoded = decodeErrorResult({ abi: batchCommitmentExtensionAbi, data: raw });
        assert.equal(decoded.errorName, 'RuleViolation');
        assert.deepEqual(decoded.args, [0, REFUSAL_CODE.SUBJECT_INACTIVE]);
        return true;
      },
    );

    // L(flag=false) -> switchApprovalRule(S) -> permits inactive subject.
    await writeTx(adminWallet, batchExt, batchCommitmentExtensionAbi, 'setActiveRule', [
      APPROVAL_RULE.L,
      ASSESSMENT_RULE.AT_SELECTION,
      false,
    ]);
    await writeTx(adminWallet, batchExt, batchCommitmentExtensionAbi, 'switchApprovalRule', [APPROVAL_RULE.S]);
    const defaultSubjBatch = await signBatch(
      301n,
      [
        makeSlot({
          obligationId: h('sdk.e2e.switch.default'),
          actor: INACTIVE_ACTOR.address,
          expectedSubjectId: SUBJ_INACTIVE_ACTOR,
        }),
      ],
      [0n],
    );
    await writeTx(adminWallet, batchExt, batchCommitmentExtensionAbi, 'settleBatch', [
      301n,
      defaultSubjBatch.daPayload,
      [0n],
      defaultSubjBatch.auth,
      defaultSubjBatch.signature,
    ]);

    // -------------------------------------------------------------------------
    // D. Real on-chain dual-track exclusion + append-only produced correction:
    //    claim BATCH_COMMITMENT (handoffEpoch=0) -> EIP-712 sign batch ->
    //    releaseDispatchTrackForHandoff (handoffEpoch=1) -> claim PROOF_SETTLEMENT (handoffEpoch=1) ->
    //    submit stale signed batch -> reverts DispatchTrackConflict;
    //    release PROOF_SETTLEMENT (handoffEpoch=2) -> stale signed batch -> reverts StaleHandoffEpoch!
    // -------------------------------------------------------------------------
    const dualOb = h('sdk.e2e.dual-track.ob');
    await writeTx(producerWallet, trackGuard, dispatchTrackGuardAbi, 'claimDispatchTrack', [
      dualOb,
      DISPATCH_TRACK.BATCH_COMMITMENT,
    ]);
    const staleBatch = await signBatch(400n, [makeSlot({ obligationId: dualOb })], [0n]);

    // Release batch-commitment claim for handoff -> handoffEpoch becomes 1.
    await writeTx(resolverWallet, trackGuard, dispatchTrackGuardAbi, 'releaseDispatchTrackForHandoff', [
      dualOb,
      h('sdk.e2e.handoff.batch-to-proof'),
    ]);
    // Claim proof-settlement track at handoffEpoch=1.
    await writeTx(producerWallet, trackGuard, dispatchTrackGuardAbi, 'claimDispatchTrack', [
      dualOb,
      DISPATCH_TRACK.PROOF_SETTLEMENT,
    ]);

    const guardStateAtProof = await publicClient.readContract({
      address: trackGuard,
      abi: dispatchTrackGuardAbi,
      functionName: 'dispatchStates',
      args: [dualOb],
    });
    assert.equal(guardStateAtProof[0], DISPATCH_TRACK.PROOF_SETTLEMENT);
    assert.equal(guardStateAtProof[1], DISPATCH_STAGE.CLAIMED);
    assert.equal(guardStateAtProof[3], 1n);

    // Submitting stale signed batch while proof-settlement holds claim -> reverts DispatchTrackConflict.
    await assert.rejects(
      async () => {
        await publicClient.simulateContract({
          account: ROOT_ADMIN,
          address: batchExt,
          abi: batchCommitmentExtensionAbi,
          functionName: 'settleBatch',
          args: [400n, staleBatch.daPayload, [0n], staleBatch.auth, staleBatch.signature],
        });
      },
      (err: unknown) => {
        const raw = extractRevertData(err);
        assert.ok(raw, `Expected DispatchTrackConflict revert data, got: ${String(err)}`);
        const decoded = decodeErrorResult({ abi: dispatchTrackGuardAbi, data: raw });
        assert.equal(decoded.errorName, 'DispatchTrackConflict');
        assert.deepEqual(decoded.args, [dualOb, DISPATCH_TRACK.PROOF_SETTLEMENT, DISPATCH_TRACK.BATCH_COMMITMENT]);
        return true;
      },
    );

    // Even if proof-settlement releases (handoffEpoch=2, stage=NONE), the stale batch signed for epoch 0 reverts StaleHandoffEpoch.
    await writeTx(resolverWallet, trackGuard, dispatchTrackGuardAbi, 'releaseDispatchTrackForHandoff', [
      dualOb,
      h('sdk.e2e.handoff.proof-released'),
    ]);
    await assert.rejects(
      async () => {
        await publicClient.simulateContract({
          account: ROOT_ADMIN,
          address: batchExt,
          abi: batchCommitmentExtensionAbi,
          functionName: 'settleBatch',
          args: [400n, staleBatch.daPayload, [0n], staleBatch.auth, staleBatch.signature],
        });
      },
      (err: unknown) => {
        const raw = extractRevertData(err);
        assert.ok(raw, `Expected StaleHandoffEpoch revert data, got: ${String(err)}`);
        const decoded = decodeErrorResult({ abi: dispatchTrackGuardAbi, data: raw });
        assert.equal(decoded.errorName, 'StaleHandoffEpoch');
        assert.deepEqual(decoded.args, [dualOb, 2n, 0n]);
        return true;
      },
    );
    assert.equal(zeroHash.length, 66);

    // Append-only produced correction preserves immutable original obligationEffectHash while amending effective record.
    const corrProdOb = h('sdk.e2e.produced-corr.ob');
    const origEffHash = h('sdk.e2e.produced-corr.effect.orig');
    const amendedEffHash = h('sdk.e2e.produced-corr.effect.amended');
    await writeTx(producerWallet, trackGuard, dispatchTrackGuardAbi, 'markObligationProduced', [
      corrProdOb,
      origEffHash,
      6,
    ]);
    await writeTx(resolverWallet, trackGuard, dispatchTrackGuardAbi, 'recordProducedCorrection', [
      corrProdOb,
      1, // AmendEffect
      amendedEffHash,
      6,
      h('sdk.e2e.produced-corr.reason'),
    ]);
    assert.equal(
      (
        await publicClient.readContract({
          address: trackGuard,
          abi: dispatchTrackGuardAbi,
          functionName: 'obligationEffectHash',
          args: [corrProdOb],
        })
      ).toLowerCase(),
      origEffHash.toLowerCase(),
    );
    const effProd = await publicClient.readContract({
      address: trackGuard,
      abi: dispatchTrackGuardAbi,
      functionName: 'effectiveProducedRecord',
      args: [corrProdOb],
    });
    assert.equal(effProd[0], true);
    assert.equal(effProd[1], false);
    assert.equal(effProd[2].toLowerCase(), amendedEffHash.toLowerCase());
    assert.equal(effProd[3], 6);
    assert.equal(effProd[4], 1n);

    // -------------------------------------------------------------------------
    // E. Policy-window revision recovery & non-zero recipientHash auto-materialization
    // -------------------------------------------------------------------------
    assert.equal(COMMITMENT_RECIPIENT_HASH_DOMAIN, 'ava.commitment.recipient.v1');
    const sdkRecipientHash = deriveCommitmentRecipientHash(SUBJ_ACTOR, ACTOR.address);
    const onChainRecipientHash = await publicClient.readContract({
      address: batchExt,
      abi: batchCommitmentExtensionAbi,
      functionName: 'deriveRecipientHash',
      args: [SUBJ_ACTOR, ACTOR.address],
    });
    assert.notEqual(sdkRecipientHash, zeroHash);
    assert.equal(sdkRecipientHash.toLowerCase(), onChainRecipientHash.toLowerCase());

    // Set initial notice window = 100s at timestamp 6.
    await writeTx(adminWallet, noticeExt, noticeObligationExtensionAbi, 'setNoticeWindow', [100]);

    // Register & vest a second origin state (Vested), then narrow it at timestamp 8 via Core AVAChallengeExtension (Vested -> Downgraded).
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'registerGovernedObject', [
      {
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId,
        roleKey: ROLE_SOURCE,
        objectTypeKey: OBJECT_TYPE,
        objectCommitment: h('commitment.origin.obj.2'),
        parentObjectId: 0n,
        subjectId: SUBJ_SOURCE,
        evidenceReceiptId: 1n,
        disclosurePolicyId: policyId,
        metadataHash: h('commitment.origin.meta.2'),
        authorityId: SUBJ_SOURCE,
        uri: 'test:obj:2',
      },
    ]);
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'formChallengeableState', [
      {
        governedObjectId: 2n,
        roleKey: ROLE_VERIFIER,
        authorityId: SUBJ_VERIFIER,
        stage: 2, // Verification
        status: 3, // Provisional -> immediately promoted to Challengeable (4)
        reasonHash: h('commitment.origin2.form'),
        reasonURI: '',
      },
      h('commitment.origin2.challengeable'),
      '',
    ]);
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'vestRecognisedState', [
      {
        recognisedStateId: 2n,
        roleKey: ROLE_VERIFIER,
        authorityId: SUBJ_VERIFIER,
        toStatus: 5, // Vested
        reasonHash: h('commitment.origin2.vest'),
        reasonURI: '',
      },
    ]);
    const origin2RefBefore = await publicClient.readContract({
      address: kernel,
      abi: avaAbis.kernel,
      functionName: 'getRecognisedStateReference',
      args: [2n],
    });
    const originStateId2 = 2n;
    const originTransitionId2 = origin2RefBefore.lastTransitionId;

    // Prepare challenge evidence, object & filing state (distinct challenger account AUTHORISER != target subject ROOT_ADMIN),
    // file + screen challenge, then resolve to Downgraded at timestamp 8 while window=100s.
    await writeTx(authoriserWallet, evidence, avaAbis.evidence, 'registerEvidence', [
      {
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId,
        roleKey: ROLE_AUTHORISER,
        subjectId: SUBJ_AUTHORISER,
        commitment: h('commitment.challenge.evidence.2'),
        evidenceTypeHash: h('commitment.evidence.type.1'),
        disclosurePolicyId: policyId,
        authorityId: SUBJ_AUTHORISER,
        uri: 'test:ev:2',
      },
    ]);
    await writeTx(authoriserWallet, kernel, avaAbis.kernel, 'registerGovernedObject', [
      {
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId,
        roleKey: ROLE_AUTHORISER,
        objectTypeKey: OBJECT_TYPE,
        objectCommitment: h('commitment.challenge.obj.3'),
        parentObjectId: 2n,
        subjectId: SUBJ_AUTHORISER,
        evidenceReceiptId: 2n,
        disclosurePolicyId: policyId,
        metadataHash: h('commitment.challenge.meta.3'),
        authorityId: SUBJ_AUTHORISER,
        uri: 'test:obj:3',
      },
    ]);
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'formRecognisedState', [
      {
        governedObjectId: 3n,
        roleKey: ROLE_VERIFIER,
        authorityId: SUBJ_VERIFIER,
        stage: 2, // Verification
        status: 2, // Registered (fileChallenge transitions it to Challengeable)
        reasonHash: h('commitment.challenge.form'),
        reasonURI: '',
      },
    ]);
    await writeTx(authoriserWallet, challenges, avaAbis.challenges, 'fileChallenge', [
      {
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId,
        challengeRecognisedStateId: 3n,
        challengedRecognisedStateId: originStateId2,
        roleKey: ROLE_AUTHORISER,
        reasonHash: h('commitment.challenge.file'),
        reasonURI: '',
      },
    ]);
    await writeTx(resolverWallet, challenges, avaAbis.challenges, 'screenChallenge', [
      1n,
      ROLE_RESOLVER,
      SUBJ_RESOLVER,
    ]);

    // Resolve challenge at timestamp 8 (Vested -> Downgraded) while policy window is 100s -> original dueAt must be 8 + 100 = 108.
    await rpcCall('evm_setNextBlockTimestamp', [8]);
    await writeTx(resolverWallet, challenges, avaAbis.challenges, 'resolveChallenge', [
      {
        challengeId: 1n,
        roleKey: ROLE_RESOLVER,
        authorityId: SUBJ_RESOLVER,
        outcome: 1, // Upheld
        correctionStatus: 7, // Downgraded
        reasonHash: h('commitment.origin2.narrow'),
        reasonURI: '',
        finding: {
          existingFindingId: 0n,
          supersedesFindingId: 0n,
          claimHash: h('commitment.finding.claim'),
          useScopeHash: h('commitment.finding.scope'),
          burdenHash: h('commitment.finding.burden'),
        },
      },
    ]);
    const origin2RefAfter = await publicClient.readContract({
      address: kernel,
      abi: avaAbis.kernel,
      functionName: 'getRecognisedStateReference',
      args: [originStateId2],
    });
    const triggerTransitionId2 = origin2RefAfter.lastTransitionId;
    assert.ok(triggerTransitionId2 > originTransitionId2);

    // Negative check: non-Vested Challengeable -> Frozen state MUST NOT trigger a notice.
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'registerGovernedObject', [
      {
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId,
        roleKey: ROLE_SOURCE,
        objectTypeKey: OBJECT_TYPE,
        objectCommitment: h('commitment.nonvested.obj.4'),
        parentObjectId: 0n,
        subjectId: SUBJ_SOURCE,
        evidenceReceiptId: 1n,
        disclosurePolicyId: policyId,
        metadataHash: h('commitment.nonvested.meta.4'),
        authorityId: SUBJ_SOURCE,
        uri: 'test:obj:4',
      },
    ]);
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'formChallengeableState', [
      {
        governedObjectId: 4n,
        roleKey: ROLE_VERIFIER,
        authorityId: SUBJ_VERIFIER,
        stage: 2,
        status: 3,
        reasonHash: h('commitment.nonvested.form'),
        reasonURI: '',
      },
      h('commitment.nonvested.challengeable'),
      '',
    ]);
    const nonVestedRef = await publicClient.readContract({
      address: kernel,
      abi: avaAbis.kernel,
      functionName: 'getRecognisedStateReference',
      args: [4n],
    });
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'transitionRecognisedState', [
      {
        recognisedStateId: 4n,
        roleKey: ROLE_VERIFIER,
        authorityId: SUBJ_VERIFIER,
        toStatus: 6, // Frozen
        reasonHash: h('commitment.nonvested.freeze'),
        reasonURI: '',
      },
    ]);
    const derivedNonVested = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'deriveNoticeFromKernel',
      args: [h('sdk.e2e.nonvested.no-notice'), 4n, nonVestedRef.lastTransitionId, 20],
    });
    // 12-tuple: [derivationStatus, triggered, recorded, windowConfigured, owed, closed, canDefer, onTime, triggeredAt, dueAt, actualDeliveredAt, closedAt]
    assert.equal(derivedNonVested[0], DERIVATION_STATUS.NOT_TRIGGERED, 'Challengeable -> Frozen must return DERIVATION_NOT_TRIGGERED');
    assert.equal(derivedNonVested[1], false, 'Challengeable -> Frozen must NOT trigger a notice');
    const sdkNonVested = evaluateNoticeLifecycle(
      { exists: derivedNonVested[1], derivationStatus: derivedNonVested[0], triggeredAt: derivedNonVested[8], dueAt: derivedNonVested[9] },
      20,
    );
    assert.equal(sdkNonVested.state, 'absent');
    assert.equal(sdkNonVested.insufficientInfo, false);

    // Same-timestamp causal interleaving: update policy window to 250s STILL at timestamp 8 (after triggerTransitionId2),
    // then advance 1 Kernel transition at timestamp 8 so the 250s revision governs that transition before raising to 500s at t=12.
    await writeTx(adminWallet, noticeExt, noticeObligationExtensionAbi, 'setNoticeWindow', [250]);
    const sameTsWinForTrigger = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'noticeWindowForTransition',
      args: [triggerTransitionId2],
    });
    assert.deepEqual(sameTsWinForTrigger, [100, true]);
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'transitionRecognisedState', [
      {
        recognisedStateId: 4n,
        roleKey: ROLE_VERIFIER,
        authorityId: SUBJ_VERIFIER,
        toStatus: 4, // Frozen -> Challengeable at t=8 under the 250s revision
        reasonHash: h('commitment.same-ts.advance'),
        reasonURI: '',
      },
    ]);

    // Later at timestamp 12, raise policy window to 500s -> causal transition lookup for triggerTransitionId2 STILL resolves 100s (dueAt=108).
    await rpcCall('evm_setNextBlockTimestamp', [12]);
    await writeTx(adminWallet, noticeExt, noticeObligationExtensionAbi, 'setNoticeWindow', [500]);
    const revCount = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'noticeWindowRevisionCount',
    });
    assert.equal(revCount, 3n);
    const rev1 = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'noticeWindowRevisions',
      args: [1n],
    });
    assert.equal(rev1[1], 8);   // effectiveAt == 8 (same timestamp as triggerTransitionId2!)
    assert.equal(rev1[2], 250); // window == 250
    const winForRev1Tx = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'noticeWindowForTransition',
      args: [rev1[0]],
    });
    assert.deepEqual(winForRev1Tx, [250, true]);
    const winAt8 = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'noticeWindowAt',
      args: [8],
    });
    const winAt12 = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'noticeWindowAt',
      args: [12],
    });
    assert.deepEqual(winAt8, [250, true]); // Informational timestamp view sees latest revision at t=8
    assert.deepEqual(winAt12, [500, true]);

    const obAutoNotice = h('sdk.e2e.policy-window.auto-notice');
    const derivedBeforeSettle = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'deriveNoticeFromKernel',
      args: [obAutoNotice, originStateId2, originTransitionId2, 20],
    });
    assert.equal(derivedBeforeSettle[0], DERIVATION_STATUS.TRIGGERED); // derivationStatus
    assert.equal(derivedBeforeSettle[1], true);  // triggered
    assert.equal(derivedBeforeSettle[2], false); // recorded
    assert.equal(derivedBeforeSettle[3], true);  // windowConfigured
    assert.equal(derivedBeforeSettle[4], true);  // owed
    assert.equal(derivedBeforeSettle[5], false); // closed
    assert.equal(derivedBeforeSettle[6], true);  // canDefer at t=20 < 108
    assert.equal(derivedBeforeSettle[7], false); // onTime
    assert.equal(derivedBeforeSettle[8], 8);     // triggeredAt
    assert.equal(derivedBeforeSettle[9], 108);   // dueAt = 8 + 100 (causal historical window despite same-ts 250s update!)
    assert.equal(derivedBeforeSettle[10], 0);    // actualDeliveredAt
    assert.equal(derivedBeforeSettle[11], 0);    // closedAt

    const sdkDerivedTriggered = evaluateNoticeLifecycle(
      {
        exists: derivedBeforeSettle[1],
        voided: false,
        derivationStatus: derivedBeforeSettle[0],
        deliveryRecorded: derivedBeforeSettle[2],
        triggeredAt: derivedBeforeSettle[8],
        dueAt: derivedBeforeSettle[9],
      },
      20,
    );
    assert.equal(sdkDerivedTriggered.state, 'owed');
    assert.equal(sdkDerivedTriggered.deliveryOwed, true);
    assert.equal(sdkDerivedTriggered.canDefer, true);
    assert.equal(sdkDerivedTriggered.dueAt, 108n);

    // Settle under (S, at_selection, false): auto-materializes durable notice with non-zero recipientHash & recovered dueAt=108.
    await writeTx(adminWallet, batchExt, batchCommitmentExtensionAbi, 'setActiveRule', [
      APPROVAL_RULE.S,
      ASSESSMENT_RULE.AT_SELECTION,
      false,
    ]);
    const autoNoticeBatch = await signBatch(
      500n,
      [
        makeSlot({
          obligationId: obAutoNotice,
          originStateId: originStateId2,
          originTransitionId: originTransitionId2,
          selectedAt: 5n,
          dueTick: 1000n,
        }),
      ],
      [0n],
    );
    await writeTx(adminWallet, batchExt, batchCommitmentExtensionAbi, 'settleBatch', [
      500n,
      autoNoticeBatch.daPayload,
      [0n],
      autoNoticeBatch.auth,
      autoNoticeBatch.signature,
    ]);

    const matState = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'getNoticeState',
      args: [obAutoNotice, 20],
    });
    assert.equal(matState[0], true);  // exists
    assert.equal(matState[1], true);  // owed
    assert.equal(matState[2], false); // closed
    assert.equal(matState[3], false); // voided
    assert.equal(matState[4], true);  // canDefer
    assert.equal(matState[6], 8);     // triggeredAt
    assert.equal(matState[7], 108);   // dueAt recovered from revision at t=8!

    const prov = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'noticeProvenance',
      args: [obAutoNotice],
    });
    assert.equal(prov[0], originStateId2);
    assert.equal(prov[1], originTransitionId2);
    assert.equal(prov[2], triggerTransitionId2);
    assert.equal(prov[3].toLowerCase(), sdkRecipientHash.toLowerCase());

    // -------------------------------------------------------------------------
    // F. Formal-exclusion batch-commitment re-dispatch path + LeafAttemptExcluded guard
    // -------------------------------------------------------------------------
    const exclOb = h('sdk.e2e.formal-exclusion.ob');
    const exclSlot = makeSlot({ obligationId: exclOb, selectedAt: 5n, dueTick: 1000n });
    const exclBatch0 = await signBatch(501n, [exclSlot], [0n]);
    await writeTx(adminWallet, batchExt, batchCommitmentExtensionAbi, 'settleBatch', [
      501n,
      exclBatch0.daPayload,
      [0n],
      exclBatch0.auth,
      exclBatch0.signature,
    ]);
    assert.equal(
      await publicClient.readContract({
        address: batchExt,
        abi: batchCommitmentExtensionAbi,
        functionName: 'attemptConsumed',
        args: [exclOb, 0n],
      }),
      true,
    );
    assert.equal(
      await publicClient.readContract({
        address: batchExt,
        abi: batchCommitmentExtensionAbi,
        functionName: 'isObligationConsumed',
        args: [exclOb],
      }),
      true,
    );

    // Record formal exclusion on DispatchTrackGuard -> stage returns to NONE, handoffEpoch bumps 0 -> 1.
    await writeTx(resolverWallet, trackGuard, dispatchTrackGuardAbi, 'recordFormalExclusion', [
      exclOb,
      h('sdk.e2e.formal-exclusion.reason'),
    ]);
    const guardAfterExcl = await publicClient.readContract({
      address: trackGuard,
      abi: dispatchTrackGuardAbi,
      functionName: 'dispatchStates',
      args: [exclOb],
    });
    assert.equal(guardAfterExcl[0], DISPATCH_TRACK.NONE);
    assert.equal(guardAfterExcl[1], DISPATCH_STAGE.NONE);
    assert.equal(guardAfterExcl[3], 1n);
    assert.equal(
      await publicClient.readContract({
        address: batchExt,
        abi: batchCommitmentExtensionAbi,
        functionName: 'isObligationConsumed',
        args: [exclOb],
      }),
      false,
    );
    assert.equal(
      await publicClient.readContract({
        address: batchExt,
        abi: batchCommitmentExtensionAbi,
        functionName: 'consumed',
        args: [exclOb],
      }),
      false,
    );

    // Excluded epoch-0 leaf MUST revert LeafAttemptExcluded(exclOb, 0, 1) on materializeLeaf.
    const exclMetaHash = await publicClient.readContract({
      address: batchExt,
      abi: batchCommitmentExtensionAbi,
      functionName: 'computeFormationMetaHash',
      args: [
        exclSlot.termsHash,
        exclSlot.caseScope,
        exclSlot.enclosingScope,
        exclSlot.actor,
        exclSlot.roleKey,
        exclSlot.actionKey,
        exclSlot.expectedSubjectId,
        batchExt,
        Number(exclSlot.selectedAt),
      ],
    });
    const exclLeaf0 = {
      obligationId: exclSlot.obligationId,
      effectHash: exclSlot.effectHash,
      mode: exclSlot.mode,
      noticeDue: false,
      dueTick: Number(exclSlot.dueTick),
      originStateId: exclSlot.originStateId,
      originTransitionId: exclSlot.originTransitionId,
      handoffEpoch: 0n,
      formationMetaHash: exclMetaHash,
    };
    await assert.rejects(
      async () => {
        await publicClient.simulateContract({
          account: ROOT_ADMIN,
          address: batchExt,
          abi: batchCommitmentExtensionAbi,
          functionName: 'materializeLeaf',
          args: [501n, 0n, exclLeaf0, []],
        });
      },
      (err: unknown) => {
        const raw = extractRevertData(err);
        assert.ok(raw, `Expected LeafAttemptExcluded revert data, got: ${String(err)}`);
        const decoded = decodeErrorResult({ abi: batchCommitmentExtensionAbi, data: raw });
        assert.equal(decoded.errorName, 'LeafAttemptExcluded');
        assert.deepEqual(decoded.args, [exclOb, 0n, 1n]);
        return true;
      },
    );

    // Re-dispatch same obligation on batch-commitment track at handoffEpoch = 1 -> SUCCEEDS cleanly.
    const exclBatch1 = await signBatch(502n, [exclSlot], [1n]);
    await writeTx(adminWallet, batchExt, batchCommitmentExtensionAbi, 'settleBatch', [
      502n,
      exclBatch1.daPayload,
      [1n],
      exclBatch1.auth,
      exclBatch1.signature,
    ]);
    assert.equal(
      await publicClient.readContract({
        address: batchExt,
        abi: batchCommitmentExtensionAbi,
        functionName: 'attemptConsumed',
        args: [exclOb, 1n],
      }),
      true,
    );
    assert.equal(
      await publicClient.readContract({
        address: batchExt,
        abi: batchCommitmentExtensionAbi,
        functionName: 'isObligationConsumed',
        args: [exclOb],
      }),
      true,
    );

    // -------------------------------------------------------------------------
    // G. Per-state chain cross-app immunity (>65 global filler transitions),
    //    three-state DERIVATION_UNKNOWN, and EIP-7702 track-contract rejection
    // -------------------------------------------------------------------------
    // Advance >65 global Kernel transitions beyond originTransitionId (state 1) by toggling filler state 4 (Frozen <-> Challengeable).
    let nextTxId = await publicClient.readContract({
      address: kernel,
      abi: avaAbis.kernel,
      functionName: 'nextTransitionId',
    });
    const fillerRefBeforeToggle = await publicClient.readContract({
      address: kernel,
      abi: avaAbis.kernel,
      functionName: 'getRecognisedStateReference',
      args: [4n],
    });
    let nextFillerStatus = fillerRefBeforeToggle.status === 6 ? 4 : 6; // Toggle Challengeable (4) <-> Frozen (6)
    let toggleStep = 0;
    while (nextTxId <= originTransitionId + 65n) {
      await writeTx(adminWallet, kernel, avaAbis.kernel, 'transitionRecognisedState', [
        {
          recognisedStateId: 4n,
          roleKey: ROLE_VERIFIER,
          authorityId: SUBJ_VERIFIER,
          toStatus: nextFillerStatus,
          reasonHash: h(`commitment.chain.toggle.${toggleStep}`),
          reasonURI: '',
        },
      ]);
      nextFillerStatus = nextFillerStatus === 4 ? 6 : 4;
      toggleStep += 1;
      nextTxId += 1n;
    }

    // Narrow originStateId (state 1, Vested -> Downgraded) well past 65 global transitions:
    // per-state transition chain MUST still resolve DERIVATION_TRIGGERED (immune to unrelated global traffic).
    await writeTx(authoriserWallet, kernel, avaAbis.kernel, 'registerGovernedObject', [
      {
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId,
        roleKey: ROLE_AUTHORISER,
        objectTypeKey: OBJECT_TYPE,
        objectCommitment: h('commitment.chain.challenge.obj.5'),
        parentObjectId: 1n,
        subjectId: SUBJ_AUTHORISER,
        evidenceReceiptId: 2n,
        disclosurePolicyId: policyId,
        metadataHash: h('commitment.chain.challenge.meta.5'),
        authorityId: SUBJ_AUTHORISER,
        uri: 'test:obj:5',
      },
    ]);
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'formRecognisedState', [
      {
        governedObjectId: 5n,
        roleKey: ROLE_VERIFIER,
        authorityId: SUBJ_VERIFIER,
        stage: 2,
        status: 2,
        reasonHash: h('commitment.chain.challenge.form'),
        reasonURI: '',
      },
    ]);
    await writeTx(authoriserWallet, challenges, avaAbis.challenges, 'fileChallenge', [
      {
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId,
        challengeRecognisedStateId: 5n,
        challengedRecognisedStateId: originStateId,
        roleKey: ROLE_AUTHORISER,
        reasonHash: h('commitment.chain.challenge.file'),
        reasonURI: '',
      },
    ]);
    await writeTx(resolverWallet, challenges, avaAbis.challenges, 'screenChallenge', [
      2n,
      ROLE_RESOLVER,
      SUBJ_RESOLVER,
    ]);
    await writeTx(resolverWallet, challenges, avaAbis.challenges, 'resolveChallenge', [
      {
        challengeId: 2n,
        roleKey: ROLE_RESOLVER,
        authorityId: SUBJ_RESOLVER,
        outcome: 1, // Upheld
        correctionStatus: 7, // Downgraded
        reasonHash: h('commitment.chain.origin1.narrow'),
        reasonURI: '',
        finding: {
          existingFindingId: 0n,
          supersedesFindingId: 0n,
          claimHash: h('commitment.chain.finding.claim'),
          useScopeHash: h('commitment.chain.finding.scope'),
          burdenHash: h('commitment.chain.finding.burden'),
        },
      },
    ]);

    const obCrossAppChain = h('sdk.e2e.per-state-chain.ob');
    const derivedAcrossGlobalTraffic = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'deriveNoticeFromKernel',
      args: [obCrossAppChain, originStateId, originTransitionId, 20],
    });
    assert.equal(derivedAcrossGlobalTraffic[0], DERIVATION_STATUS.TRIGGERED);
    assert.equal(derivedAcrossGlobalTraffic[1], true);
    assert.equal(derivedAcrossGlobalTraffic[8], 12);  // triggeredAt == 12
    assert.equal(derivedAcrossGlobalTraffic[9], 512); // dueAt == 12 + 500

    // Three-state UNKNOWN: Vested state transitioning to non-narrowing Restored returns DERIVATION_UNKNOWN
    // and blocks materialization with NoticeDerivationUnknown.
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'registerGovernedObject', [
      {
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId,
        roleKey: ROLE_SOURCE,
        objectTypeKey: OBJECT_TYPE,
        objectCommitment: h('commitment.unknown.obj.6'),
        parentObjectId: 0n,
        subjectId: SUBJ_SOURCE,
        evidenceReceiptId: 1n,
        disclosurePolicyId: policyId,
        metadataHash: h('commitment.unknown.meta.6'),
        authorityId: SUBJ_SOURCE,
        uri: 'test:obj:6',
      },
    ]);
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'formChallengeableState', [
      {
        governedObjectId: 6n,
        roleKey: ROLE_VERIFIER,
        authorityId: SUBJ_VERIFIER,
        stage: 2,
        status: 3,
        reasonHash: h('commitment.unknown.form'),
        reasonURI: '',
      },
      h('commitment.unknown.challengeable'),
      '',
    ]);
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'vestRecognisedState', [
      {
        recognisedStateId: 6n,
        roleKey: ROLE_VERIFIER,
        authorityId: SUBJ_VERIFIER,
        toStatus: 5, // Vested
        reasonHash: h('commitment.unknown.vest'),
        reasonURI: '',
      },
    ]);
    const unknownOriginRef = await publicClient.readContract({
      address: kernel,
      abi: avaAbis.kernel,
      functionName: 'getRecognisedStateReference',
      args: [6n],
    });
    const unknownOriginTxId = unknownOriginRef.lastTransitionId;
    // Transition state 6 from Vested -> Restored via real AVAChallengeExtension restoration lifecycle
    // (non-narrowing transition away from Vested@originTransitionId).
    await writeTx(authoriserWallet, kernel, avaAbis.kernel, 'registerGovernedObject', [
      {
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId,
        roleKey: ROLE_AUTHORISER,
        objectTypeKey: OBJECT_TYPE,
        objectCommitment: h('commitment.unknown.challenge.obj.7'),
        parentObjectId: 6n,
        subjectId: SUBJ_AUTHORISER,
        evidenceReceiptId: 2n,
        disclosurePolicyId: policyId,
        metadataHash: h('commitment.unknown.challenge.meta.7'),
        authorityId: SUBJ_AUTHORISER,
        uri: 'test:obj:7',
      },
    ]);
    await writeTx(adminWallet, kernel, avaAbis.kernel, 'formRecognisedState', [
      {
        governedObjectId: 7n,
        roleKey: ROLE_VERIFIER,
        authorityId: SUBJ_VERIFIER,
        stage: 2,
        status: 2,
        reasonHash: h('commitment.unknown.challenge.form'),
        reasonURI: '',
      },
    ]);
    await writeTx(authoriserWallet, challenges, avaAbis.challenges, 'fileChallenge', [
      {
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId,
        challengeRecognisedStateId: 7n,
        challengedRecognisedStateId: 6n,
        roleKey: ROLE_AUTHORISER,
        reasonHash: h('commitment.unknown.challenge.file'),
        reasonURI: '',
      },
    ]);
    await writeTx(resolverWallet, challenges, avaAbis.challenges, 'screenChallenge', [
      3n,
      ROLE_RESOLVER,
      SUBJ_RESOLVER,
    ]);
    await writeTx(resolverWallet, challenges, avaAbis.challenges, 'resolveChallenge', [
      {
        challengeId: 3n,
        roleKey: ROLE_RESOLVER,
        authorityId: SUBJ_RESOLVER,
        outcome: 2, // RejectedGoodFaith (restorable without narrowing)
        correctionStatus: 5, // Vested
        reasonHash: h('commitment.unknown.challenge.reject'),
        reasonURI: '',
        finding: {
          existingFindingId: 0n,
          supersedesFindingId: 0n,
          claimHash: h('commitment.unknown.finding.claim'),
          useScopeHash: h('commitment.unknown.finding.scope'),
          burdenHash: h('commitment.unknown.finding.burden'),
        },
      },
    ]);
    await writeTx(resolverWallet, challenges, avaAbis.challenges, 'recordRestorationAvailability', [
      3n,
      ROLE_RESOLVER,
      SUBJ_RESOLVER,
      h('commitment.unknown.restore.avail'),
      '',
    ]);
    await writeTx(resolverWallet, challenges, avaAbis.challenges, 'applyRestoration', [
      3n,
      ROLE_RESOLVER,
      SUBJ_RESOLVER,
      h('commitment.unknown.restore.apply'),
      '',
    ]);

    const obUnknownDerivation = h('sdk.e2e.unknown-derivation.ob');
    const derivedUnknown = await publicClient.readContract({
      address: noticeExt,
      abi: noticeObligationExtensionAbi,
      functionName: 'deriveNoticeFromKernel',
      args: [obUnknownDerivation, 6n, unknownOriginTxId, 20],
    });
    assert.deepEqual(derivedUnknown, [
      DERIVATION_STATUS.UNKNOWN,
      false,
      false,
      false,
      false,
      false,
      false,
      false,
      0,
      0,
      0,
      0,
    ]);
    const sdkUnknownDerivation = evaluateNoticeLifecycle(
      {
        exists: derivedUnknown[1],
        derivationStatus: derivedUnknown[0],
        triggeredAt: derivedUnknown[8],
        dueAt: derivedUnknown[9],
      },
      20,
    );
    assert.equal(sdkUnknownDerivation.insufficientInfo, true);
    assert.equal(sdkUnknownDerivation.state, 'unknown');
    assert.equal(sdkUnknownDerivation.status, 'insufficient_info');
    assert.equal(sdkUnknownDerivation.nextAction, 'retry_read');
    assert.equal(sdkUnknownDerivation.deliveryOwed, false);
    assert.equal(sdkUnknownDerivation.closureOwed, false);

    await assert.rejects(
      async () => {
        await publicClient.simulateContract({
          account: PRODUCER,
          address: noticeExt,
          abi: noticeObligationExtensionAbi,
          functionName: 'materializeNoticeFromKernel',
          args: [obUnknownDerivation, 6n, unknownOriginTxId, sdkRecipientHash],
        });
      },
      (err: unknown) => {
        const raw = extractRevertData(err);
        assert.ok(raw, `Expected NoticeDerivationUnknown revert data, got: ${String(err)}`);
        const decoded = decodeErrorResult({ abi: noticeObligationExtensionAbi, data: raw });
        assert.equal(decoded.errorName, 'NoticeDerivationUnknown');
        assert.deepEqual(decoded.args, [obUnknownDerivation]);
        return true;
      },
    );

    // EIP-7702 delegated EOA (exact 23-byte 0xef0100 || 20B target) MUST be rejected as an active track contract
    // while still allowed for TRACK_NONE unbinding and producer registration.
    const eip7702Addr = '0x0000000000000000000000000000000000007702' as Address;
    await rpcCall('anvil_setCode', [eip7702Addr, concatHex(['0xef0100', kernel])]);
    await assert.rejects(
      async () => {
        await publicClient.simulateContract({
          account: ROOT_ADMIN,
          address: trackGuard,
          abi: dispatchTrackGuardAbi,
          functionName: 'setTrackContract',
          args: [eip7702Addr, DISPATCH_TRACK.PROOF_SETTLEMENT],
        });
      },
      (err: unknown) => {
        const raw = extractRevertData(err);
        assert.ok(raw, `Expected InvalidCoreBinding revert data for EIP-7702 address, got: ${String(err)}`);
        const decoded = decodeErrorResult({ abi: dispatchTrackGuardAbi, data: raw });
        assert.equal(decoded.errorName, 'InvalidCoreBinding');
        return true;
      },
    );
    await writeTx(adminWallet, trackGuard, dispatchTrackGuardAbi, 'setTrackContract', [
      eip7702Addr,
      DISPATCH_TRACK.NONE,
    ]);
    await writeTx(adminWallet, trackGuard, dispatchTrackGuardAbi, 'setProducer', [eip7702Addr, true]);
    await writeTx(adminWallet, noticeExt, noticeObligationExtensionAbi, 'setProducer', [eip7702Addr, true]);
  } catch (err) {
    const stderr = anvil.getStderr();
    if (stderr) {
      throw new Error(`${err instanceof Error ? err.message : String(err)}\nAnvil stderr: ${stderr}`);
    }
    throw err;
  } finally {
    await anvil.stop();
  }
});

test('portable-rules regressions: absent notice timestamps, strict mode, safe numeric bounds, half-bound temporal checks, compareJointOutcome', async () => {
  const {
    PORTABLE_COMMITMENT_RULE_V1: srcPortableRuleSpec,
    REFUSAL_CODE: srcRefusalCode,
    compareJointOutcome: srcCompareJointOutcome,
    evaluateNoticeLifecycle: srcEvaluateNoticeLifecycle,
    evaluatePortableRuleV1: srcEvaluatePortableRuleV1,
    evaluatePortableWindowV1: srcEvaluatePortableWindowV1,
    validateFormationIngress: srcValidateFormationIngress,
  } = await import('../src/portable-rules.ts');
  // 1. evaluateNoticeLifecycle: !exists && !insufficientInfo zeroes raw/negative/conflicting timestamps;
  //    !exists && insufficientInfo preserves last-known triggeredAt/dueAt hints while zeroing actualDeliveredAt.
  const absentRaw = srcEvaluateNoticeLifecycle(
    { exists: false, triggeredAt: 100, dueAt: 200, actualDeliveredAt: 150 },
    50,
  );
  assert.equal(absentRaw.state, 'absent');
  assert.equal(absentRaw.status, 'absent');
  assert.equal(absentRaw.validBounds, true);
  assert.equal(absentRaw.insufficientInfo, false);
  assert.equal(absentRaw.triggeredAt, 0n);
  assert.equal(absentRaw.dueAt, 0n);
  assert.equal(absentRaw.actualDeliveredAt, 0n);
  assert.equal(absentRaw.deliveredAt, 0n);
  assert.equal(absentRaw.closedAt, null);

  const absentNeg = srcEvaluateNoticeLifecycle({ exists: false, triggeredAt: -5, dueAt: -10 });
  assert.equal(absentNeg.triggeredAt, 0n);
  assert.equal(absentNeg.dueAt, 0n);
  assert.equal(absentNeg.actualDeliveredAt, 0n);
  assert.equal(absentNeg.deliveredAt, 0n);

  const absentConflicting = srcEvaluateNoticeLifecycle({ exists: false, actualDeliveredAt: 150, deliveredAt: 180 });
  assert.equal(absentConflicting.triggeredAt, 0n);
  assert.equal(absentConflicting.dueAt, 0n);
  assert.equal(absentConflicting.actualDeliveredAt, 0n);
  assert.equal(absentConflicting.deliveredAt, 0n);

  const absentReadFailedHints = srcEvaluateNoticeLifecycle(
    { exists: false, readFailed: true, triggeredAt: 100, dueAt: 200, actualDeliveredAt: 150 },
    50,
  );
  assert.equal(absentReadFailedHints.insufficientInfo, true);
  assert.equal(absentReadFailedHints.triggeredAt, 100n);
  assert.equal(absentReadFailedHints.dueAt, 200n);
  assert.equal(absentReadFailedHints.actualDeliveredAt, 0n);
  assert.equal(absentReadFailedHints.deliveredAt, 0n);

  // 2. validateFormationIngress: exact mode check without Number() coercion or Symbol TypeError.
  for (const okMode of ['standard', 'instrumented', 1, 2, 1n, 2n] as const) {
    const res = srcValidateFormationIngress({ selectedAt: 1, dueTick: 10, mode: okMode as never });
    assert.equal(res.valid, true, `Expected mode ${String(okMode)} to be accepted`);
  }
  for (const badMode of [true, ' 2 ', '0x1', [1], Symbol('x'), '1', 1.5, 3, 0] as const) {
    const res = srcValidateFormationIngress({ selectedAt: 1, dueTick: 10, mode: badMode as never });
    assert.equal(res.valid, false, `Expected mode ${String(badMode)} to be rejected`);
    assert.equal(res.refusalCode, srcRefusalCode.INVALID_FORMATION);
    assert.equal(res.reason, 'invalid_mode');
  }

  // 3. Safe numeric timestamp validation (no RangeError on NaN/Infinity/float/unsafe int) and half-bound temporal checks.
  for (const badNum of [NaN, Infinity, -Infinity, 1.5, Number.MAX_SAFE_INTEGER + 2] as const) {
    const r1 = srcEvaluatePortableRuleV1({}, { ...VALID_CORE_FACTS, selectedAt: badNum, dueTick: 10 });
    assert.equal(r1.permitted, false);
    assert.equal(r1.refusalCode, srcRefusalCode.INVALID_FORMATION);

    const r2 = srcEvaluatePortableRuleV1({}, { ...VALID_CORE_FACTS, selectedAt: 1, dueTick: badNum });
    assert.equal(r2.permitted, false);
    assert.equal(r2.refusalCode, srcRefusalCode.INVALID_FORMATION);

    const rNow = srcEvaluatePortableRuleV1({}, { ...VALID_TIMING_BASE_FACTS, selectedAt: 1, dueTick: 10, now: badNum });
    assert.equal(rNow.permitted, false);
    assert.equal(rNow.refusalCode, srcRefusalCode.INSUFFICIENT_INFO);

    const w1 = srcEvaluatePortableWindowV1({}, { ...VALID_TIMING_BASE_FACTS, selectedAt: badNum, dueTick: 10, validAfter: 1, validBefore: 10 });
    assert.equal(w1.boundsValid, false);
    assert.equal(w1.windowAdmissible, false);
    assert.equal(w1.windowCode, srcRefusalCode.INVALID_FORMATION);

    const w2 = srcEvaluatePortableWindowV1({}, { ...VALID_TIMING_BASE_FACTS, selectedAt: 1, dueTick: 10, validAfter: 1, validBefore: 10, now: badNum });
    assert.equal(w2.liveNowInWindow, false);
    assert.equal(w2.windowAdmissible, false);
    assert.equal(w2.pointVerdict?.permitted, false);

    const n1 = srcEvaluateNoticeLifecycle({ exists: true, voided: false, closed: false, triggeredAt: badNum, dueAt: 10 }, 5);
    assert.equal(n1.validBounds, false);
    assert.equal(n1.insufficientInfo, true);
    assert.equal(n1.state, 'unknown');

    const n2 = srcEvaluateNoticeLifecycle({ exists: true, voided: false, closed: false, triggeredAt: 4, dueAt: 10 }, badNum);
    assert.equal(n2.insufficientInfo, true);
    assert.equal(n2.state, 'unknown');
  }

  // Half-bound temporal enforcement when selectedAt + now (or dueTick + now) are supplied without the other bound.
  const halfZeroSel = srcEvaluatePortableRuleV1({}, { ...VALID_CORE_FACTS, selectedAt: 0, now: 5 });
  assert.equal(halfZeroSel.permitted, false);
  assert.equal(halfZeroSel.refusalCode, srcRefusalCode.INVALID_FORMATION);

  const halfPremature = srcEvaluatePortableRuleV1({}, { ...VALID_CORE_FACTS, selectedAt: 100, now: 50 });
  assert.equal(halfPremature.permitted, false);
  assert.equal(halfPremature.refusalCode, srcRefusalCode.PREMATURE);

  const halfExpired = srcEvaluatePortableRuleV1({}, { ...VALID_CORE_FACTS, dueTick: 50, now: 100 });
  assert.equal(halfExpired.permitted, false);
  assert.equal(halfExpired.refusalCode, srcRefusalCode.EXPIRED);

  const halfZeroDue = srcEvaluatePortableRuleV1({}, { ...VALID_CORE_FACTS, dueTick: 0, now: 5 });
  assert.equal(halfZeroDue.permitted, false);
  assert.equal(halfZeroDue.refusalCode, srcRefusalCode.EXPIRED);
  assert.deepEqual(halfZeroDue.allTriggeredCodes, [srcRefusalCode.EXPIRED, srcRefusalCode.INVALID_FORMATION]);

  // Half-bound with omitted opposite temporal bound fails closed with INSUFFICIENT_INFO when active bound passes.
  const halfMissingDue = srcEvaluatePortableRuleV1({}, { ...VALID_TIMING_BASE_FACTS, selectedAt: 10, now: 15 });
  assert.equal(halfMissingDue.permitted, false);
  assert.equal(halfMissingDue.refusalCode, srcRefusalCode.INSUFFICIENT_INFO);
  const halfMissingSel = srcEvaluatePortableRuleV1({}, { ...VALID_TIMING_BASE_FACTS, dueTick: 20, now: 15 });
  assert.equal(halfMissingSel.permitted, false);
  assert.equal(halfMissingSel.refusalCode, srcRefusalCode.INSUFFICIENT_INFO);

  // Verify every canonical timeBoundaryVector in spec/portable-rule-v1.json (point & window verdicts) and derivedPredicates parity.
  const specJson = JSON.parse(readFileSync(resolve(sdkRoot, 'spec/portable-rule-v1.json'), 'utf8')) as {
    noticeLifecycle: { derivedPredicates: Record<string, string> };
    referenceVectors: {
      timeBoundaryVectors: Array<{
        id: string;
        selectedAt: number;
        dueTick: number;
        validAfter: number;
        validBefore: number;
        now: number;
        expectedPointPermitted: boolean;
        expectedPointCode: number;
        expectedPointAllTriggeredCodes?: number[];
        expectedWindowAdmissible: boolean;
        expectedWindowCode: number;
      }>;
    };
  };
  assert.deepEqual(
    specJson.noticeLifecycle.derivedPredicates,
    srcPortableRuleSpec.noticeLifecycle.derivedPredicates,
  );
  assert.ok(specJson.referenceVectors.timeBoundaryVectors.length > 0);
  for (const vec of specJson.referenceVectors.timeBoundaryVectors) {
    const point = srcEvaluatePortableRuleV1({}, {
      ...VALID_TIMING_BASE_FACTS,
      selectedAt: vec.selectedAt,
      dueTick: vec.dueTick,
      now: vec.now,
    });
    assert.equal(point.permitted, vec.expectedPointPermitted, `${vec.id}: point.permitted`);
    assert.equal(point.refusalCode, vec.expectedPointCode, `${vec.id}: point.refusalCode`);
    if (vec.expectedPointAllTriggeredCodes !== undefined) {
      assert.deepEqual(point.allTriggeredCodes, vec.expectedPointAllTriggeredCodes, `${vec.id}: point.allTriggeredCodes`);
    }
    const win = srcEvaluatePortableWindowV1({}, {
      ...VALID_TIMING_BASE_FACTS,
      selectedAt: vec.selectedAt,
      dueTick: vec.dueTick,
      validAfter: vec.validAfter,
      validBefore: vec.validBefore,
      now: vec.now,
    });
    assert.equal(win.windowAdmissible, vec.expectedWindowAdmissible, `${vec.id}: win.windowAdmissible`);
    assert.equal(win.windowCode, vec.expectedWindowCode, `${vec.id}: win.windowCode`);
    assert.equal(win.pointVerdict?.permitted, vec.expectedPointPermitted, `${vec.id}: win.pointVerdict.permitted`);
    assert.equal(win.pointVerdict?.refusalCode, vec.expectedPointCode, `${vec.id}: win.pointVerdict.refusalCode`);
    if (vec.expectedPointAllTriggeredCodes !== undefined) {
      assert.deepEqual(
        win.pointVerdict?.allTriggeredCodes,
        vec.expectedPointAllTriggeredCodes,
        `${vec.id}: win.pointVerdict.allTriggeredCodes`,
      );
    }
  }

  // 4. compareJointOutcome: undefined vs null distinction & bigint/number/string consistency.
  const undefVsNull = srcCompareJointOutcome({ noticeDue: undefined }, { noticeDue: null });
  assert.equal(undefVsNull.equal, false);
  assert.equal(undefVsNull.diffs.length, 1);
  assert.equal(undefVsNull.diffs[0]?.field, 'noticeDue');

  const bigintVsString = srcCompareJointOutcome({ noticeMask: 1n }, { noticeMask: '1' });
  assert.equal(bigintVsString.equal, false);
  assert.equal(bigintVsString.diffs.length, 1);

  const bigintVsNumber = srcCompareJointOutcome({ refusalCode: 1n }, { refusalCode: 1 });
  assert.equal(bigintVsNumber.equal, true);
});

test('checkPartialInfoProjection fails closed on malformed fields and honors noticeRef binding', () => {
  const validCommon = {
    permitted: true,
    noticeDue: true,
    requiredWrites: ['consume', 'record_notice'],
  };

  // Malformed requiredWrites entries (non-string, empty, whitespace, sparse hole, non-array) must fail closed in both modes.
  const sparseWrites: unknown[] = ['consume'];
  sparseWrites.length = 2;
  const malformedWorlds: Array<{ label: string; worlds: readonly unknown[] }> = [
    { label: 'requiredWrites: [null]', worlds: [{ permitted: true, requiredWrites: [null] }] },
    { label: 'requiredWrites: [1]', worlds: [{ permitted: true, requiredWrites: [1] }] },
    { label: 'requiredWrites: [{}]', worlds: [{ permitted: true, requiredWrites: [{}] }] },
    { label: 'requiredWrites: [""]', worlds: [{ permitted: true, requiredWrites: [''] }] },
    { label: 'requiredWrites: ["   "]', worlds: [{ permitted: true, requiredWrites: ['   '] }] },
    { label: 'requiredWrites sparse hole', worlds: [{ permitted: true, requiredWrites: sparseWrites }] },
    { label: 'requiredWrites: null', worlds: [{ permitted: true, requiredWrites: null }] },
    { label: 'requiredWrites: string', worlds: [{ permitted: true, requiredWrites: 'consume' }] },
    { label: 'noticeDue: "false" coerced truthy', worlds: [{ ...validCommon, noticeDue: 'false' }, validCommon] },
    { label: 'noticeDue: 1', worlds: [{ ...validCommon, noticeDue: 1 }] },
    { label: 'noticeDue: null', worlds: [{ ...validCommon, noticeDue: null }] },
    { label: 'non-string noticeRef (number)', worlds: [{ ...validCommon, noticeRef: 42 }] },
    { label: 'non-string noticeRef (object)', worlds: [{ ...validCommon, noticeRef: { id: 'X' } }] },
    { label: 'empty string noticeRef', worlds: [{ ...validCommon, noticeRef: '' }] },
    { label: 'non-string ruleConfigHash (number)', worlds: [{ ...validCommon, ruleConfigHash: 123 }] },
    { label: 'non-string ruleConfigHash (object)', worlds: [{ ...validCommon, ruleConfigHash: { h: '0x1' } }] },
    { label: 'empty string ruleConfigHash', worlds: [{ ...validCommon, ruleConfigHash: '' }] },
  ];

  // Sparse top-level worlds array must also fail closed.
  const sparseTop: unknown[] = [validCommon];
  sparseTop.length = 2;
  malformedWorlds.push({ label: 'sparse top-level worlds array', worlds: sparseTop });

  for (const { label, worlds } of malformedWorlds) {
    for (const strict of [false, true]) {
      const res = checkPartialInfoProjection(worlds, { strict });
      assert.equal(res.commonPermitted, false, `${label} (strict=${strict}): commonPermitted`);
      assert.equal(res.safeToProceed, false, `${label} (strict=${strict}): safeToProceed`);
      assert.equal(res.requiresSplitOrRecompute, true, `${label} (strict=${strict}): requiresSplitOrRecompute`);
      assert.equal(res.reason, 'incomplete_world_specification', `${label} (strict=${strict}): reason`);
    }
  }

  // Compatible permitted worlds disagreeing on noticeRef must fail closed.
  const distinctNoticeTargets = checkPartialInfoProjection(
    [
      { ...validCommon, noticeRef: 'notice:recipient-X' },
      { ...validCommon, noticeRef: 'notice:recipient-Y' },
    ],
    { strict: true },
  );
  assert.equal(distinctNoticeTargets.commonPermitted, true);
  assert.equal(distinctNoticeTargets.safeToProceed, false);
  assert.equal(distinctNoticeTargets.conflictingWriteWorlds, true);
  assert.equal(distinctNoticeTargets.reason, 'compatible_permitted_worlds_disagree_on_compulsory_writes');

  const noticeRefPresentVsOmitted = checkPartialInfoProjection(
    [
      { ...validCommon, noticeRef: 'notice:recipient-X' },
      validCommon,
    ],
    { strict: true },
  );
  assert.equal(noticeRefPresentVsOmitted.commonPermitted, true);
  assert.equal(noticeRefPresentVsOmitted.safeToProceed, false);
  assert.equal(noticeRefPresentVsOmitted.conflictingWriteWorlds, true);

  // Valid worlds with identical canonical noticeRef/ruleConfigHash and reordered requiredWrites proceed.
  const validReordered = checkPartialInfoProjection(
    [
      {
        permitted: true,
        noticeDue: true,
        noticeRef: 'notice:recipient-X',
        ruleConfigHash: '0x1234',
        requiredWrites: ['record_notice', 'consume'],
      },
      {
        permitted: true,
        noticeDue: true,
        noticeRef: 'notice:recipient-X',
        ruleConfigHash: '0x1234',
        requiredWrites: ['consume', 'record_notice'],
      },
    ],
    { strict: true },
  );
  assert.equal(validReordered.commonPermitted, true);
  assert.equal(validReordered.safeToProceed, true);
  assert.equal(validReordered.conflictingWriteWorlds, false);
  assert.equal(validReordered.reason, 'unanimous_permitted_and_identical_compulsory_writes');

  // Existing compatibility: omitted noticeDue matches explicit false; non-strict omitted requiredWrites defaults to [].
  const omittedNoticeDueMatchesFalse = checkPartialInfoProjection(
    [
      { permitted: true, requiredWrites: ['consume'] },
      { permitted: true, noticeDue: false, noticeRef: null, ruleConfigHash: null, requiredWrites: ['consume'] },
    ],
    { strict: true },
  );
  assert.equal(omittedNoticeDueMatchesFalse.safeToProceed, true);

  const nonStrictOmittedWrites = checkPartialInfoProjection(
    [{ permitted: true }, { permitted: true, requiredWrites: [] }],
    { strict: false },
  );
  assert.equal(nonStrictOmittedWrites.safeToProceed, true);
});

test('portable-rules hardening: strict fact booleans, non-record guards, notice lifecycle, canonicalString, window refusal, and recipient hash parity', () => {
  // 1. evaluatePortableRuleV1: fail closed on non-record rawFacts and non-boolean defined fact fields.
  for (const badFacts of [null, 'facts', 42, [], true] as const) {
    const res = evaluatePortableRuleV1({}, badFacts as never);
    assert.equal(res.permitted, false);
    assert.equal(res.refusalCode, REFUSAL_CODE.INSUFFICIENT_INFO);
    assert.deepEqual(res.allTriggeredCodes, [REFUSAL_CODE.INSUFFICIENT_INFO]);
  }
  for (const badFieldFacts of [
    { orderExists: 'false' },
    { formationValid: 'false' },
    { consumed: 1 },
    { cancelled: 'true' },
    { stayBlocked: 0 },
    { authCurrent: null },
    { assessmentCurrent: 'true' },
    { insufficientInfo: 'false' },
  ]) {
    const res = evaluatePortableRuleV1({}, badFieldFacts as never);
    assert.equal(res.permitted, false, `must fail closed for ${JSON.stringify(badFieldFacts)}`);
    assert.equal(res.refusalCode, REFUSAL_CODE.INSUFFICIENT_INFO);
    assert.ok(res.allTriggeredCodes.includes(REFUSAL_CODE.INSUFFICIENT_INFO));
  }
  // Prototype-inherited facts must be ignored (Object.hasOwn), AND omitted own required facts fail closed with INSUFFICIENT_INFO.
  const inheritedFacts = Object.create({ orderExists: false, consumed: true });
  const inheritedRes = evaluatePortableRuleV1({}, inheritedFacts);
  assert.equal(inheritedRes.permitted, false);
  assert.equal(inheritedRes.refusalCode, REFUSAL_CODE.INSUFFICIENT_INFO);
  assert.deepEqual(inheritedRes.allTriggeredCodes, [REFUSAL_CODE.INSUFFICIENT_INFO]);

  // Fail-closed completeness matrix: omitting ANY active required fact refuses INSUFFICIENT_INFO;
  // omitting inactive facts for the selected config still permits when all active facts are valid.
  assert.equal(evaluatePortableRuleV1({}, {}).refusalCode, REFUSAL_CODE.INSUFFICIENT_INFO);
  assert.equal(evaluatePortableRuleV1({}, undefined as never).refusalCode, REFUSAL_CODE.INSUFFICIENT_INFO);
  const alwaysRequiredKeys = [
    'orderExists',
    'consumed',
    'cancelled',
    'premature',
    'expired',
    'stayBlocked',
    'formationValid',
    'effectUnknown',
  ] as const;
  for (const key of alwaysRequiredKeys) {
    const partial: Record<string, unknown> = { ...VALID_CORE_FACTS };
    delete partial[key];
    const res = evaluatePortableRuleV1({}, partial as PortableRuleFactsInput);
    assert.equal(res.permitted, false, `omitting ${key} must fail closed`);
    assert.equal(res.refusalCode, REFUSAL_CODE.INSUFFICIENT_INFO, `omitting ${key} must yield INSUFFICIENT_INFO`);
  }
  // Exhaustive active-guard omission, completion, malformed, and optional-flag check across ALL 12 rule configs.
  const readmeCompleteOrder: PortableRuleFactsInput = {
    orderExists: true,
    formationValid: true,
    consumed: false,
    cancelled: false,
    selectedAt: 10,
    now: 12,
    dueTick: 14,
    stayBlocked: false,
    subjectMismatch: false,
    subjectInactive: false,
    authCurrent: true,
    authUnbroken: true,
    assessmentCurrent: true,
    effectUnknown: false,
    insufficientInfo: false,
    emptyBatch: false,
  };
  for (const cfg of PORTABLE_COMMITMENT_RULE_V1.ruleSpace.configs) {
    // 1. Complete order is permitted.
    assert.equal(evaluatePortableRuleV1(cfg, readmeCompleteOrder).permitted, true, `${cfg.id}: complete permitted`);

    // 2. Every always-required guard omission and malformed effectUnknown fail closed with INSUFFICIENT_INFO (14); restoring permits.
    for (const reqKey of ['orderExists', 'consumed', 'cancelled', 'stayBlocked', 'formationValid', 'effectUnknown'] as const) {
      const partial = { ...readmeCompleteOrder };
      delete (partial as Record<string, unknown>)[reqKey];
      const v = evaluatePortableRuleV1(cfg, partial);
      assert.equal(v.permitted, false, `${cfg.id}: omit ${reqKey} must refuse`);
      assert.equal(v.refusalCode, REFUSAL_CODE.INSUFFICIENT_INFO, `${cfg.id}: omit ${reqKey} -> 14`);
      assert.deepEqual(v.allTriggeredCodes, [REFUSAL_CODE.INSUFFICIENT_INFO]);
    }
    const noEff = { ...readmeCompleteOrder };
    delete (noEff as Record<string, unknown>).effectUnknown;
    assert.equal(
      evaluatePortableRuleV1(cfg, { ...noEff, effectUnknown: false }).permitted,
      true,
      `${cfg.id}: restoring effectUnknown=false permits`,
    );
    assert.equal(
      evaluatePortableRuleV1(cfg, { ...noEff, effectUnknown: true }).refusalCode,
      REFUSAL_CODE.EFFECT_UNKNOWN,
      `${cfg.id}: explicit effectUnknown=true -> 13`,
    );
    assert.equal(
      evaluatePortableRuleV1(cfg, { ...readmeCompleteOrder, effectUnknown: 'false' as never }).refusalCode,
      REFUSAL_CODE.INSUFFICIENT_INFO,
      `${cfg.id}: malformed effectUnknown -> 14`,
    );

    // 3. Derived/optional fields: omitting insufficientInfo or emptyBatch permits when all active external facts are valid;
    //    malformed values still fail closed with INSUFFICIENT_INFO (14); explicit true triggers 14 / 15.
    for (const optKey of ['insufficientInfo', 'emptyBatch'] as const) {
      const omitted = { ...readmeCompleteOrder };
      delete (omitted as Record<string, unknown>)[optKey];
      assert.equal(evaluatePortableRuleV1(cfg, omitted).permitted, true, `${cfg.id}: omitting ${optKey} permits`);
      assert.equal(
        evaluatePortableRuleV1(cfg, { ...readmeCompleteOrder, [optKey]: 'false' as never }).refusalCode,
        REFUSAL_CODE.INSUFFICIENT_INFO,
        `${cfg.id}: malformed ${optKey} fails closed`,
      );
    }
    assert.equal(
      evaluatePortableRuleV1(cfg, { ...readmeCompleteOrder, insufficientInfo: true }).refusalCode,
      REFUSAL_CODE.INSUFFICIENT_INFO,
    );
    assert.equal(
      evaluatePortableRuleV1(cfg, { ...readmeCompleteOrder, emptyBatch: true }).refusalCode,
      REFUSAL_CODE.EMPTY_BATCH,
    );

    // 4. Every active guard omission fails closed (14) and every inactive guard omission still permits (0).
    const needSubject = cfg.approvalRule !== 'S' || cfg.requireActiveSubjectOnS;
    const needAuth = cfg.approvalRule !== 'S';
    const needUnbroken = cfg.approvalRule === 'U';
    const needAssessment = cfg.assessmentRule === 'at_execution';
    const conditionalGuards: ReadonlyArray<readonly [keyof PortableRuleFactsInput, boolean]> = [
      ['subjectMismatch', needSubject],
      ['subjectInactive', needSubject],
      ['authCurrent', needAuth],
      ['authUnbroken', needUnbroken],
      ['assessmentCurrent', needAssessment],
    ];
    for (const [field, isActive] of conditionalGuards) {
      const partial = { ...readmeCompleteOrder };
      delete (partial as Record<string, unknown>)[field];
      const v = evaluatePortableRuleV1(cfg, partial);
      if (isActive) {
        assert.equal(v.permitted, false, `${cfg.id}: omitting active ${field} must refuse`);
        assert.equal(v.refusalCode, REFUSAL_CODE.INSUFFICIENT_INFO, `${cfg.id}: omitting active ${field} -> 14`);
      } else {
        assert.equal(v.permitted, true, `${cfg.id}: omitting inactive ${field} must permit`);
      }
      // Malformed value on ANY field (even inactive) still fails closed.
      assert.equal(
        evaluatePortableRuleV1(cfg, { ...readmeCompleteOrder, [field]: 'false' as never }).refusalCode,
        REFUSAL_CODE.INSUFFICIENT_INFO,
        `${cfg.id}: malformed ${field} fails closed`,
      );
    }

    // 5. Priority order preserved: orderExists=false with omitted required facts keeps NO_ORDER (1) primary + 14 in allTriggeredCodes.
    const missingOrderPartial = evaluatePortableRuleV1(cfg, { orderExists: false });
    assert.equal(missingOrderPartial.permitted, false);
    assert.equal(missingOrderPartial.refusalCode, REFUSAL_CODE.NO_ORDER);
    assert.deepEqual(missingOrderPartial.allTriggeredCodes, [REFUSAL_CODE.NO_ORDER, REFUSAL_CODE.INSUFFICIENT_INFO]);
  }
  // Under S0_at_selection, authCurrent/authUnbroken/assessmentCurrent/subjectMismatch/subjectInactive are inactive,
  // while effectUnknown remains required.
  const s0Minimal: PortableRuleFactsInput = {
    orderExists: true,
    consumed: false,
    cancelled: false,
    premature: false,
    expired: false,
    stayBlocked: false,
    formationValid: true,
    effectUnknown: false,
  };
  assert.equal(
    evaluatePortableRuleV1({ approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: false }, s0Minimal)
      .permitted,
    true,
  );
  // Window evaluator preserves priorityOrder when live now is outside [validAfter, validBefore] alongside lower-priority refusals.
  const winPrematureAndStay = evaluatePortableWindowV1(
    {},
    { ...VALID_TIMING_BASE_FACTS, stayBlocked: true, selectedAt: 1, dueTick: 10, validAfter: 4, validBefore: 8, now: 2 },
  );
  assert.equal(winPrematureAndStay.windowAdmissible, false);
  assert.equal(winPrematureAndStay.windowCode, REFUSAL_CODE.PREMATURE);
  assert.deepEqual(winPrematureAndStay.windowAllTriggeredCodes, [REFUSAL_CODE.PREMATURE, REFUSAL_CODE.STAY_ACTIVE]);
  const winBadNowAndEmptyBatch = evaluatePortableWindowV1(
    {},
    { ...VALID_TIMING_BASE_FACTS, emptyBatch: true, selectedAt: 1, dueTick: 10, validAfter: 4, validBefore: 8, now: NaN },
  );
  assert.equal(winBadNowAndEmptyBatch.windowAdmissible, false);
  assert.equal(winBadNowAndEmptyBatch.windowCode, REFUSAL_CODE.INSUFFICIENT_INFO);
  assert.deepEqual(winBadNowAndEmptyBatch.windowAllTriggeredCodes, [REFUSAL_CODE.INSUFFICIENT_INFO, REFUSAL_CODE.EMPTY_BATCH]);
  const winInvertedAndBadNow = evaluatePortableWindowV1(
    {},
    { ...VALID_TIMING_BASE_FACTS, selectedAt: 1, dueTick: 10, validAfter: 8, validBefore: 4, now: NaN },
  );
  assert.equal(winInvertedAndBadNow.windowAdmissible, false);
  assert.equal(winInvertedAndBadNow.windowCode, REFUSAL_CODE.INVALID_FORMATION);
  assert.deepEqual(winInvertedAndBadNow.windowAllTriggeredCodes, [REFUSAL_CODE.INVALID_FORMATION, REFUSAL_CODE.INSUFFICIENT_INFO]);
  // Under S1_at_selection, omitting subjectMismatch or subjectInactive fails closed.
  assert.equal(
    evaluatePortableRuleV1({ approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: true }, s0Minimal)
      .refusalCode,
    REFUSAL_CODE.INSUFFICIENT_INFO,
  );
  // Under L_at_selection, subjectMismatch + subjectInactive + authCurrent are required; authUnbroken & assessmentCurrent are not.
  assert.equal(
    evaluatePortableRuleV1(
      { approvalRule: 'L', assessmentRule: 'at_selection', requireActiveSubjectOnS: false },
      { ...s0Minimal, subjectMismatch: false, subjectInactive: false },
    ).refusalCode,
    REFUSAL_CODE.INSUFFICIENT_INFO,
  );
  assert.equal(
    evaluatePortableRuleV1(
      { approvalRule: 'L', assessmentRule: 'at_selection', requireActiveSubjectOnS: false },
      { ...s0Minimal, subjectMismatch: false, subjectInactive: false, authCurrent: true },
    ).permitted,
    true,
  );
  // Under U_at_execution, authUnbroken AND assessmentCurrent are also required.
  assert.equal(
    evaluatePortableRuleV1(
      { approvalRule: 'U', assessmentRule: 'at_execution', requireActiveSubjectOnS: false },
      { ...s0Minimal, subjectMismatch: false, subjectInactive: false, authCurrent: true, assessmentCurrent: true },
    ).refusalCode,
    REFUSAL_CODE.INSUFFICIENT_INFO,
  );
  assert.equal(
    evaluatePortableRuleV1(
      { approvalRule: 'U', assessmentRule: 'at_execution', requireActiveSubjectOnS: false },
      { ...s0Minimal, subjectMismatch: false, subjectInactive: false, authCurrent: true, authUnbroken: true },
    ).refusalCode,
    REFUSAL_CODE.INSUFFICIENT_INFO,
  );
  assert.equal(
    evaluatePortableRuleV1(
      { approvalRule: 'U', assessmentRule: 'at_execution', requireActiveSubjectOnS: false },
      { ...s0Minimal, subjectMismatch: false, subjectInactive: false, authCurrent: true, authUnbroken: true, assessmentCurrent: true },
    ).permitted,
    true,
  );
  // Under rule U, omitting or malforming authCurrent with authUnbroken: false MUST fail closed with INSUFFICIENT_INFO (14),
  // never fabricating authCurrent = true to report AUTHORITY_INTERRUPTED (10).
  for (const omittedOrBadAuthCurrent of [
    { ...s0Minimal, subjectMismatch: false, subjectInactive: false, authUnbroken: false },
    { ...s0Minimal, subjectMismatch: false, subjectInactive: false, authCurrent: 'false' as never, authUnbroken: false },
  ]) {
    const uMissingAuth = evaluatePortableRuleV1(
      { approvalRule: 'U', assessmentRule: 'at_selection', requireActiveSubjectOnS: false },
      omittedOrBadAuthCurrent,
    );
    assert.equal(uMissingAuth.permitted, false);
    assert.equal(uMissingAuth.refusalCode, REFUSAL_CODE.INSUFFICIENT_INFO);
    assert.deepEqual(uMissingAuth.allTriggeredCodes, [REFUSAL_CODE.INSUFFICIENT_INFO]);
  }
  // In evaluatePortableWindowV1, malformed non-boolean formationValid with valid bounds MUST return INSUFFICIENT_INFO (14)
  // consistently with pointVerdict (never misclassifying as INVALID_FORMATION (12)).
  for (const badForm of ['true', 'false', 1, null] as const) {
    const winBadForm = evaluatePortableWindowV1(
      {},
      {
        ...VALID_TIMING_BASE_FACTS,
        formationValid: badForm as never,
        selectedAt: 5,
        dueTick: 10,
        validAfter: 5,
        validBefore: 10,
        now: 6,
      },
    );
    assert.equal(winBadForm.windowAdmissible, false);
    assert.equal(winBadForm.windowCode, REFUSAL_CODE.INSUFFICIENT_INFO);
    assert.deepEqual(winBadForm.windowAllTriggeredCodes, [REFUSAL_CODE.INSUFFICIENT_INFO]);
    assert.equal(winBadForm.pointVerdict?.refusalCode, REFUSAL_CODE.INSUFFICIENT_INFO);
    assert.deepEqual(winBadForm.pointVerdict?.allTriggeredCodes, [REFUSAL_CODE.INSUFFICIENT_INFO]);
  }

  // 2. evaluateNoticeLifecycle: fail closed on non-record, unrecognized derivationStatus, and negative atTick.
  for (const badRecord of [null, 'rec', 7, [], false] as const) {
    const res = evaluateNoticeLifecycle(badRecord as never, 5);
    assert.equal(res.insufficientInfo, true);
    assert.equal(res.validBounds, false);
    assert.equal(res.state, 'unknown');
    assert.equal(res.status, 'insufficient_info');
    assert.equal(res.nextAction, 'retry_read');
  }
  for (const badDerivation of [3, -1, 'bogus', null, true, {}]) {
    const res = evaluateNoticeLifecycle({ exists: true, voided: false, closed: false, triggeredAt: 4, dueAt: 6, derivationStatus: badDerivation as never }, 5);
    assert.equal(res.insufficientInfo, true, `unrecognized derivationStatus ${String(badDerivation)}`);
    assert.equal(res.validBounds, false);
    assert.equal(res.state, 'unknown');
    assert.equal(res.status, 'insufficient_info');
    assert.equal(res.nextAction, 'retry_read');
  }
  for (const negTick of [-1, -100, -1n] as const) {
    const res = evaluateNoticeLifecycle({ exists: true, voided: false, closed: false, triggeredAt: 4, dueAt: 6 }, negTick);
    assert.equal(res.insufficientInfo, true, `negative atTick ${String(negTick)}`);
    assert.equal(res.validBounds, false);
    assert.equal(res.state, 'unknown');
    assert.equal(res.status, 'insufficient_info');
    assert.equal(res.nextAction, 'retry_read');
  }
  // Unreadable, conflicting, or corrupted voided notices MUST stay unresolved (never confirmed voided, never dispatched).
  for (const badVoidRec of [
    { exists: true, voided: true, closed: false, triggeredAt: 4, dueAt: 8, readFailed: true },
    { exists: true, voided: true, closed: false, triggeredAt: 4, dueAt: 8, derivationStatus: DERIVATION_STATUS.UNKNOWN },
    { exists: false, voided: true, triggeredAt: 0, dueAt: 0 },
    { exists: true, voided: true, closed: true, triggeredAt: 4, dueAt: 8, actualDeliveredAt: 5, closedAt: 6 },
    { exists: true, voided: true, closed: false, deliveryConfirmed: true, triggeredAt: 4, dueAt: 8, actualDeliveredAt: 5 },
    { exists: true, voided: true, closed: false, triggeredAt: 4, dueAt: 8, actualDeliveredAt: 5 },
    { exists: true, voided: true, closed: false, triggeredAt: 0, dueAt: 8 },
    { exists: true, voided: true, closed: false, triggeredAt: 8, dueAt: 4 },
    { exists: true, voided: 'true' as never, closed: false, triggeredAt: 4, dueAt: 8 },
    { exists: true, voided: true, closed: false, triggeredAt: 4, dueAt: 8, latestCorrectionId: -1 },
    { exists: true, voided: true, closed: false, triggeredAt: 4, dueAt: 8, latestCorrectionId: null as never },
    { exists: false, latestCorrectionId: 2 },
  ]) {
    const res = evaluateNoticeLifecycle(badVoidRec, 6);
    assert.equal(res.insufficientInfo, true, `bad void must fail closed: ${JSON.stringify(badVoidRec)}`);
    assert.equal(res.voided, false, `bad void must mask voided flag: ${JSON.stringify(badVoidRec)}`);
    assert.equal(res.owed, false);
    assert.equal(res.deliveryOwed, false);
    assert.equal(res.state, 'unknown');
    assert.equal(res.status, 'insufficient_info');
    assert.equal(res.nextAction, 'retry_read');
  }
  // Confirmed void paired with effectUnknown=true never dispatches and escalates unknown external effect.
  const voidWithUnknownEff = evaluateNoticeLifecycle(
    { exists: true, voided: true, closed: false, triggeredAt: 4, dueAt: 8, effectUnknown: true, latestCorrectionId: 2n },
    6,
  );
  assert.equal(voidWithUnknownEff.insufficientInfo, false);
  assert.equal(voidWithUnknownEff.effectUnknown, true);
  assert.equal(voidWithUnknownEff.owed, false);
  assert.equal(voidWithUnknownEff.deliveryOwed, false);
  assert.equal(voidWithUnknownEff.closureOwed, false);
  assert.equal(voidWithUnknownEff.state, 'unknown');
  assert.equal(voidWithUnknownEff.status, 'delivery_outcome_unknown');
  assert.equal(voidWithUnknownEff.nextAction, 'investigate_unknown_outcome');

  // Incomplete notice records (missing exists or missing voided on an existing record) MUST fail closed instead of authorizing delivery or absence.
  const incompleteEmpty = evaluateNoticeLifecycle({}, 6);
  assert.equal(incompleteEmpty.insufficientInfo, true);
  assert.equal(incompleteEmpty.validBounds, false);
  assert.equal(incompleteEmpty.owed, false);
  assert.equal(incompleteEmpty.deliveryOwed, false);
  assert.equal(incompleteEmpty.closureOwed, false);
  assert.equal(incompleteEmpty.state, 'unknown');
  assert.equal(incompleteEmpty.status, 'insufficient_info');
  assert.equal(incompleteEmpty.nextAction, 'retry_read');

  // Verified absence ({ exists: false }) stays strictly distinct from an incomplete read ({}).
  const verifiedAbsent = evaluateNoticeLifecycle({ exists: false }, 6);
  assert.equal(verifiedAbsent.insufficientInfo, false);
  assert.equal(verifiedAbsent.validBounds, true);
  assert.equal(verifiedAbsent.exists, false);
  assert.equal(verifiedAbsent.state, 'absent');
  assert.equal(verifiedAbsent.status, 'absent');
  assert.equal(verifiedAbsent.nextAction, 'none');

  for (const incompleteRec of [
    // Corrected record missing voided (simulates dropped voided when mapping getNoticeState / effectiveNotice).
    { exists: true, closed: false, triggeredAt: 4, dueAt: 8, actualDeliveredAt: 0, closedAt: 0, latestCorrectionId: 2n },
    // Uncorrected / raw notices() record missing voided (cannot prove no VoidNotice correction exists).
    { exists: true, closed: false, triggeredAt: 4, dueAt: 8, actualDeliveredAt: 0, closedAt: 0 },
    { exists: true, closed: false, triggeredAt: 4, dueAt: 8, latestCorrectionId: 0n },
    // Prior delivery (confirmed or closed) missing voided must also fail closed.
    { exists: true, deliveryConfirmed: true, deliveryRecorded: false, triggeredAt: 4, dueAt: 8, actualDeliveredAt: 5 },
    { exists: true, closed: true, triggeredAt: 4, dueAt: 8, actualDeliveredAt: 5, closedAt: 6 },
    // Missing exists with other fields populated.
    { closed: false, voided: false, triggeredAt: 4, dueAt: 8 },
    // Missing closure status (neither closed nor deliveryRecorded) on a closed or open existing notice.
    { exists: true, voided: false, triggeredAt: 4, dueAt: 8, actualDeliveredAt: 4, closedAt: 4 },
    { exists: true, voided: false, deliveryConfirmed: true, triggeredAt: 4, dueAt: 8, actualDeliveredAt: 4, closedAt: 4 },
    { exists: true, voided: false, triggeredAt: 4, dueAt: 8, actualDeliveredAt: 0, closedAt: 0 },
    // Contradictory open status (closed=false or deliveryRecorded=false) retaining positive closedAt or unconfirmed positive actualDeliveredAt.
    { exists: true, voided: false, closed: false, triggeredAt: 4, dueAt: 8, actualDeliveredAt: 4, closedAt: 4 },
    { exists: true, voided: false, deliveryRecorded: false, triggeredAt: 4, dueAt: 8, actualDeliveredAt: 4, closedAt: 4 },
    { exists: true, voided: false, closed: false, triggeredAt: 4, dueAt: 8, actualDeliveredAt: 4, closedAt: 0 },
    // Missing dueAt on an open or closed existing notice (distinct from explicit dueAt: 0).
    { exists: true, voided: false, closed: false, triggeredAt: 4, actualDeliveredAt: 0, closedAt: 0 },
    { exists: true, voided: false, deliveryRecorded: false, triggeredAt: 4, actualDeliveredAt: 0, closedAt: 0 },
  ]) {
    for (const tick of [6, 9]) {
      const res = evaluateNoticeLifecycle(incompleteRec, tick);
      assert.equal(
        res.insufficientInfo,
        true,
        `incomplete record must fail closed at t=${tick}: ${JSON.stringify(incompleteRec, (_k, v) => (typeof v === 'bigint' ? `${v}n` : v))}`,
      );
      assert.equal(res.voided, false);
      assert.equal(res.owed, false);
      assert.equal(res.deliveryOwed, false);
      assert.equal(res.closureOwed, false);
      assert.equal(res.closed, false);
      assert.equal(res.state, 'unknown');
      assert.equal(res.status, 'insufficient_info');
      assert.equal(res.nextAction, 'retry_read');
    }
  }

  // Restoring explicit voided: false recovers normal live/closed/prior-delivery evaluation.
  const restoredLive = { exists: true, voided: false, closed: false, triggeredAt: 4, dueAt: 8, actualDeliveredAt: 0, closedAt: 0, latestCorrectionId: 2n };
  assert.equal(evaluateNoticeLifecycle(restoredLive, 6).nextAction, 'deliver_or_defer');
  assert.equal(evaluateNoticeLifecycle(restoredLive, 9).nextAction, 'deliver_late');
  const restoredPriorDelivery = evaluateNoticeLifecycle(
    { exists: true, voided: false, deliveryConfirmed: true, deliveryRecorded: false, triggeredAt: 4, dueAt: 8, actualDeliveredAt: 5, latestCorrectionId: 1n },
    9,
  );
  assert.equal(restoredPriorDelivery.insufficientInfo, false);
  assert.equal(restoredPriorDelivery.state, 'owed');
  assert.equal(restoredPriorDelivery.nextAction, 'reconcile_closure');
  assert.equal(restoredPriorDelivery.onTime, true);
  const restoredClosed = evaluateNoticeLifecycle(
    { exists: true, voided: false, closed: true, triggeredAt: 4, dueAt: 8, actualDeliveredAt: 5, closedAt: 6, latestCorrectionId: 1n },
    9,
  );
  assert.equal(restoredClosed.insufficientInfo, false);
  assert.equal(restoredClosed.state, 'closed');
  assert.equal(restoredClosed.nextAction, 'none');
  assert.equal(restoredClosed.onTime, true);

  // 3. compareJointOutcome & canonicalString: own-property reads, null/invalid options, Date/Set/Map/RegExp, and cycles.
  const baseOutcome = {
    permitted: true,
    refusalCode: 0,
    consumed: true,
    noticeStatus: 'closed',
    artifactNoticeBinding: { noticeDue: false },
    remainingLawfulActions: [],
    protectedRoutes: { challengeAvailable: true },
  };
  for (const badOpts of [null, 'strict', 1, [], { strict: 'yes' }, { requiredFields: 'permitted' }, { requiredFields: [123] }]) {
    const res = compareJointOutcome(baseOutcome, { ...baseOutcome }, badOpts as never);
    assert.equal(res.equal, false);
    assert.equal(res.diffs[0]?.reason, 'invalid_options');
  }
  // Prototype-inherited protectedRoutes.challengeAvailable rejected in strict mode.
  const protoProtected = { ...baseOutcome, protectedRoutes: Object.create({ challengeAvailable: true }) };
  const protoRes = compareJointOutcome(protoProtected, protoProtected, { strict: true });
  assert.equal(protoRes.equal, false);
  assert.equal(protoRes.diffs[0]?.field, 'protectedRoutes.challengeAvailable');
  // Type-tagged Date, Set, Map, RegExp never falsely compare equal.
  assert.equal(compareJointOutcome({ artifactNoticeBinding: new Date(1) }, { artifactNoticeBinding: new Date(999) }).equal, false);
  assert.equal(compareJointOutcome({ artifactNoticeBinding: new Date(1) }, { artifactNoticeBinding: new Date(1) }).equal, true);
  assert.equal(compareJointOutcome({ artifactNoticeBinding: new Set([1]) }, { artifactNoticeBinding: new Set([2]) }).equal, false);
  assert.equal(compareJointOutcome({ artifactNoticeBinding: new Set([1, 2]) }, { artifactNoticeBinding: new Set([2, 1]) }).equal, true);
  assert.equal(compareJointOutcome({ artifactNoticeBinding: new Map([['a', 1]]) }, { artifactNoticeBinding: new Map([['a', 2]]) }).equal, false);
  assert.equal(compareJointOutcome({ artifactNoticeBinding: /abc/i }, { artifactNoticeBinding: /abc/g }).equal, false);
  // Circular objects do not stack-overflow.
  const cycA: Record<string, unknown> = { tag: 'a' };
  cycA.self = cycA;
  const cycB: Record<string, unknown> = { tag: 'b' };
  cycB.self = cycB;
  assert.equal(compareJointOutcome({ artifactNoticeBinding: cycA }, { artifactNoticeBinding: cycA }).equal, true);
  assert.equal(compareJointOutcome({ artifactNoticeBinding: cycA }, { artifactNoticeBinding: cycB }).equal, false);

  // 4. checkPartialInfoProjection: null/non-record options and prototype-inherited world fields fail closed.
  for (const badOpts of [null, 'strict', 1, [], { strict: 'true' }]) {
    const res = checkPartialInfoProjection([{ permitted: true, requiredWrites: ['consume'] }], badOpts as never);
    assert.equal(res.safeToProceed, false);
    assert.equal(res.reason, 'incomplete_world_specification');
  }
  const protoWorld = Object.create({ permitted: true, requiredWrites: ['consume'] });
  const protoWorldRes = checkPartialInfoProjection([protoWorld], { strict: true });
  assert.equal(protoWorldRes.safeToProceed, false);
  assert.equal(protoWorldRes.reason, 'incomplete_world_specification');

  // 5. evaluatePortableWindowV1, validateFormationIngress, normalizeRuleConfig, applyRuleUpdate edge cases.
  const nullWin = evaluatePortableWindowV1({}, null as never);
  assert.equal(nullWin.windowAdmissible, false);
  assert.equal(nullWin.windowCode, REFUSAL_CODE.INSUFFICIENT_INFO);
  const nullIngress = validateFormationIngress(null as never);
  assert.equal(nullIngress.valid, false);
  assert.equal(nullIngress.reason, 'missing_temporal_bounds');

  // Window permitted structurally, but live now outside [validAfter, validBefore]: never returns windowCode 0!
  const beforeWin = evaluatePortableWindowV1({}, { ...VALID_TIMING_BASE_FACTS, selectedAt: 1, dueTick: 10, validAfter: 4, validBefore: 8, now: 2 });
  assert.equal(beforeWin.windowAdmissible, false);
  assert.equal(beforeWin.windowCode, REFUSAL_CODE.PREMATURE);
  assert.equal(beforeWin.windowRefusalName, 'PREMATURE');
  assert.deepEqual(beforeWin.windowAllTriggeredCodes, [REFUSAL_CODE.PREMATURE]);

  const afterWin = evaluatePortableWindowV1({}, { ...VALID_TIMING_BASE_FACTS, selectedAt: 1, dueTick: 10, validAfter: 4, validBefore: 8, now: 9 });
  assert.equal(afterWin.windowAdmissible, false);
  assert.equal(afterWin.windowCode, REFUSAL_CODE.EXPIRED);
  assert.equal(afterWin.windowRefusalName, 'EXPIRED');
  assert.deepEqual(afterWin.windowAllTriggeredCodes, [REFUSAL_CODE.EXPIRED]);

  const nanNowWin = evaluatePortableWindowV1({}, { ...VALID_TIMING_BASE_FACTS, selectedAt: 1, dueTick: 10, validAfter: 4, validBefore: 8, now: NaN });
  assert.equal(nanNowWin.windowAdmissible, false);
  assert.equal(nanNowWin.windowCode, REFUSAL_CODE.INSUFFICIENT_INFO);
  assert.equal(nanNowWin.windowRefusalName, 'INSUFFICIENT_INFO');

  // Object.is NaN handling in normalizeRuleConfig and applyRuleUpdate.
  assert.throws(() => normalizeRuleConfig({ approvalRule: NaN, approval_rule: NaN }), /Invalid approvalRule: NaN/);
  assert.throws(() => applyRuleUpdate({}, { operation: NaN, law: NaN } as never), /Unsupported rule update law: NaN/);

  // 6. deriveCommitmentRecipientHash exact bit-for-bit parity with viem encodeAbiParameters + input guards.
  for (const [sub, acct] of [
    [h('sub:1'), ACTOR.address],
    [zeroHash, ROOT_ADMIN.address.toLowerCase() as Address],
    [h('sub:2'), RESOLVER.address],
  ] as const) {
    const expected = keccak256(
      encodeAbiParameters(
        [{ type: 'string' }, { type: 'bytes32' }, { type: 'address' }],
        [COMMITMENT_RECIPIENT_HASH_DOMAIN, sub, acct],
      ),
    );
    assert.equal(deriveCommitmentRecipientHash(sub, acct), expected);
  }
  assert.throws(() => deriveCommitmentRecipientHash('0x1234' as Hex, ACTOR.address), /Invalid subjectId/);
  assert.throws(() => deriveCommitmentRecipientHash(zeroHash, '0x1234' as Address), /Invalid recipient account/);
});

test('portable-rules regressions: window prototype bypass, notice boolean coercion, and canonicalString collisions', () => {
  // 1. evaluatePortableWindowV1 must read temporal bounds and now exclusively via own properties.
  const protoWindow = Object.create({ selectedAt: 10, dueTick: 20, validAfter: 10, validBefore: 20 });
  const protoWinRes = evaluatePortableWindowV1({}, protoWindow);
  assert.equal(protoWinRes.boundsValid, false);
  assert.equal(protoWinRes.windowOrderValid, false);
  assert.equal(protoWinRes.windowAdmissible, false);
  assert.equal(protoWinRes.windowCode, REFUSAL_CODE.INVALID_FORMATION);
  assert.equal(protoWinRes.pointVerdict, null);

  const protoBoundsOwnNow = Object.assign(
    Object.create({ selectedAt: 10, dueTick: 20, validAfter: 10, validBefore: 20 }),
    { now: 15 },
  );
  const protoBoundsOwnNowRes = evaluatePortableWindowV1({}, protoBoundsOwnNow);
  assert.equal(protoBoundsOwnNowRes.boundsValid, false);
  assert.equal(protoBoundsOwnNowRes.windowOrderValid, false);
  assert.equal(protoBoundsOwnNowRes.liveNowInWindow, false);
  assert.equal(protoBoundsOwnNowRes.windowAdmissible, false);
  assert.equal(protoBoundsOwnNowRes.windowCode, REFUSAL_CODE.INVALID_FORMATION);
  assert.equal(protoBoundsOwnNowRes.pointVerdict?.permitted, false);
  assert.equal(protoBoundsOwnNowRes.pointVerdict?.refusalCode, REFUSAL_CODE.INVALID_FORMATION);

  const ownBoundsProtoNow = Object.assign(
    Object.create({ now: 999 }),
    { ...VALID_TIMING_BASE_FACTS, selectedAt: 10, dueTick: 20, validAfter: 10, validBefore: 20 },
  );
  const ownBoundsProtoNowRes = evaluatePortableWindowV1({}, ownBoundsProtoNow);
  assert.equal(ownBoundsProtoNowRes.boundsValid, true);
  assert.equal(ownBoundsProtoNowRes.windowOrderValid, true);
  assert.equal(ownBoundsProtoNowRes.windowAdmissible, true);
  assert.equal(ownBoundsProtoNowRes.pointVerdict, null);

  // 2. evaluateNoticeLifecycle must fail closed on non-boolean defined flags instead of coercing.
  const malformedNoticeFlags: Array<Record<string, unknown>> = [
    { exists: true, triggeredAt: 10, dueAt: 20, closed: 'false' },
    { exists: true, triggeredAt: 10, dueAt: 20, derivationUnverified: 'true' },
    { exists: 1, triggeredAt: 10, dueAt: 20 },
    { exists: 'true', triggeredAt: 10, dueAt: 20 },
    { exists: true, triggeredAt: 10, dueAt: 20, deliveryConfirmed: 1 },
    { exists: true, triggeredAt: 10, dueAt: 20, deliveryRecorded: 'true' },
    { exists: true, triggeredAt: 10, dueAt: 20, effectUnknown: 'false' },
    { exists: true, triggeredAt: 10, dueAt: 20, readFailed: 0 },
    { exists: true, triggeredAt: 10, dueAt: 20, closed: null },
  ];
  for (const badRec of malformedNoticeFlags) {
    const res = evaluateNoticeLifecycle(badRec as never, 15);
    assert.equal(res.insufficientInfo, true, `must fail closed for ${JSON.stringify(badRec)}`);
    assert.equal(res.validBounds, false, `validBounds must be false for ${JSON.stringify(badRec)}`);
    assert.equal(res.state, 'unknown', `state must be unknown for ${JSON.stringify(badRec)}`);
    assert.equal(res.status, 'insufficient_info', `status must be insufficient_info for ${JSON.stringify(badRec)}`);
    assert.equal(res.nextAction, 'retry_read', `nextAction must be retry_read for ${JSON.stringify(badRec)}`);
    assert.equal(res.closed, false);
    assert.equal(res.owed, false);
    assert.equal(res.deliveryOwed, false);
    assert.equal(res.closureOwed, false);
  }
  // Valid boolean effectUnknown: true is preserved alongside another malformed boolean flag.
  const badFlagWithEffectUnknown = evaluateNoticeLifecycle(
    { exists: true, triggeredAt: 10, dueAt: 20, closed: 'false' as never, effectUnknown: true },
    15,
  );
  assert.equal(badFlagWithEffectUnknown.insufficientInfo, true);
  assert.equal(badFlagWithEffectUnknown.effectUnknown, true);
  assert.equal(badFlagWithEffectUnknown.state, 'unknown');
  assert.equal(badFlagWithEffectUnknown.status, 'insufficient_info');
  assert.equal(badFlagWithEffectUnknown.nextAction, 'retry_read');

  // 3. canonicalString: distinguish typed arrays/DataView/ArrayBuffer, Symbols, and cyclic topologies.
  assert.equal(
    compareJointOutcome({ artifactNoticeBinding: new Uint8Array([1, 2]) }, { artifactNoticeBinding: { 0: 1, 1: 2 } }).equal,
    false,
  );
  assert.equal(
    compareJointOutcome({ artifactNoticeBinding: new Uint8Array([1, 2]) }, { artifactNoticeBinding: new Uint8Array([1, 2]) }).equal,
    true,
  );
  assert.equal(
    compareJointOutcome({ artifactNoticeBinding: new Uint8Array([1, 2]) }, { artifactNoticeBinding: new Int8Array([1, 2]) }).equal,
    false,
  );
  assert.equal(
    compareJointOutcome(
      { artifactNoticeBinding: new DataView(new Uint8Array([1, 2]).buffer) },
      { artifactNoticeBinding: { 0: 1, 1: 2 } },
    ).equal,
    false,
  );
  assert.equal(
    compareJointOutcome({ artifactNoticeBinding: new ArrayBuffer(2) }, { artifactNoticeBinding: {} }).equal,
    false,
  );

  const sharedSym = Symbol('same');
  assert.equal(compareJointOutcome({ artifactNoticeBinding: sharedSym }, { artifactNoticeBinding: sharedSym }).equal, true);
  assert.equal(compareJointOutcome({ artifactNoticeBinding: Symbol('a') }, { artifactNoticeBinding: Symbol('b') }).equal, false);
  assert.equal(compareJointOutcome({ artifactNoticeBinding: Symbol('a') }, { artifactNoticeBinding: Symbol('a') }).equal, false);
  assert.equal(
    compareJointOutcome({ artifactNoticeBinding: Symbol.for('ava.test.sym') }, { artifactNoticeBinding: Symbol.for('ava.test.sym') }).equal,
    true,
  );
  assert.equal(
    compareJointOutcome({ artifactNoticeBinding: Symbol.for('ava.test.sym') }, { artifactNoticeBinding: Symbol('ava.test.sym') }).equal,
    false,
  );
  assert.equal(compareJointOutcome({ artifactNoticeBinding: Symbol('a') }, { artifactNoticeBinding: undefined }).equal, false);

  // Non-isomorphic cyclic topologies must NOT collide.
  const cycRootA: { a: Record<string, unknown> } = { a: {} };
  cycRootA.a.b = cycRootA;
  const cycRootA2: { a: Record<string, unknown> } = { a: {} };
  cycRootA2.a.b = cycRootA2;
  const cycInnerB: { a: Record<string, unknown> } = { a: {} };
  cycInnerB.a.b = cycInnerB.a;
  assert.equal(compareJointOutcome({ artifactNoticeBinding: cycRootA }, { artifactNoticeBinding: cycInnerB }).equal, false);
  assert.equal(compareJointOutcome({ artifactNoticeBinding: cycRootA }, { artifactNoticeBinding: cycRootA2 }).equal, true);

  // 4. Open notice with deliveryConfirmed=true, deliveryRecorded=false, and missing trigger (triggeredAt <= 0) must fail closed.
  for (const unverifiedConfirmed of [
    { exists: true, deliveryConfirmed: true, deliveryRecorded: false, triggeredAt: 0, dueAt: 0 },
    { exists: true, deliveryConfirmed: true, deliveryRecorded: false, triggeredAt: 0, dueAt: 5, actualDeliveredAt: 2 },
  ]) {
    const res = evaluateNoticeLifecycle(unverifiedConfirmed, 3);
    assert.equal(res.insufficientInfo, true);
    assert.equal(res.validBounds, false);
    assert.equal(res.state, 'unknown');
    assert.equal(res.status, 'insufficient_info');
    assert.equal(res.nextAction, 'retry_read');
    assert.equal(res.deliveryConfirmed, false);
    assert.equal(res.deliveryRecorded, false);
    assert.equal(res.closureOwed, false);
    assert.equal(res.owed, false);
  }

  // 5. Public spec validBounds predicate parity + documented complete vs abbreviated voided-notice controls.
  const rawSpec = JSON.parse(readFileSync(resolve(sdkRoot, 'spec/portable-rule-v1.json'), 'utf8')) as {
    noticeLifecycle: { derivedPredicates: { validBounds: string } };
  };
  const specValidBounds = rawSpec.noticeLifecycle.derivedPredicates.validBounds;
  assert.equal(PORTABLE_COMMITMENT_RULE_V1.noticeLifecycle.derivedPredicates.validBounds, specValidBounds);
  for (const requiredTerm of ['!unrecognizedDerivationStatus', '!invalidBooleanFlag', '!hasInvalidAtTick']) {
    assert.ok(specValidBounds.includes(requiredTerm), `spec validBounds must include ${requiredTerm}`);
  }

  const validBaseline = evaluateNoticeLifecycle(
    { exists: true, voided: false, closed: false, triggeredAt: 4n, dueAt: 6n },
    9,
  );
  assert.equal(validBaseline.validBounds, true);
  assert.equal(validBaseline.state, 'owed');
  assert.equal(validBaseline.nextAction, 'deliver_late');

  for (const [label, rec, tick] of [
    ['badTick', { exists: true, voided: false, closed: false, triggeredAt: 4n, dueAt: 6n }, -1],
    ['badDeriv', { exists: true, voided: false, closed: false, triggeredAt: 4n, dueAt: 6n, derivationStatus: 'bogus' }, 9],
    ['badBool', { exists: true, voided: false, closed: 'false', triggeredAt: 4n, dueAt: 6n }, 9],
    ['voidAbbreviated', { exists: true, voided: true, closed: false }, 6],
  ] as const) {
    const res = evaluateNoticeLifecycle(rec as never, tick);
    assert.equal(res.validBounds, false, `${label}: expected validBounds=false`);
    assert.equal(res.state, 'unknown', `${label}: expected state=unknown`);
    assert.equal(res.status, 'insufficient_info', `${label}: expected status=insufficient_info`);
    assert.equal(res.nextAction, 'retry_read', `${label}: expected nextAction=retry_read`);
    assert.equal(res.owed, false, `${label}: expected owed=false`);
  }

  const voidComplete = evaluateNoticeLifecycle(
    { exists: true, voided: true, closed: false, triggeredAt: 4n, dueAt: 8n },
    6,
  );
  assert.equal(voidComplete.validBounds, true);
  assert.equal(voidComplete.state, 'voided');
  assert.equal(voidComplete.status, 'voided');
  assert.equal(voidComplete.owed, false);
  assert.equal(voidComplete.nextAction, 'none');

  const voidUncertain = evaluateNoticeLifecycle(
    { exists: true, voided: true, closed: false, triggeredAt: 4n, dueAt: 8n, effectUnknown: true },
    6,
  );
  assert.equal(voidUncertain.validBounds, true);
  assert.equal(voidUncertain.state, 'unknown');
  assert.equal(voidUncertain.status, 'delivery_outcome_unknown');
  assert.equal(voidUncertain.owed, false);
  assert.equal(voidUncertain.deliveryOwed, false);
  assert.equal(voidUncertain.nextAction, 'investigate_unknown_outcome');
});

test('validateFormationIngress bounds string integer length before BigInt parsing while preserving valid uint256 bounds', async () => {
  const { validateFormationIngress: srcValidateFormationIngress } = await import('../src/portable-rules.js');
  const maxUint256Str = ((1n << 256n) - 1n).toString();
  for (const fn of [validateFormationIngress, srcValidateFormationIngress]) {
    const validMax = fn({ selectedAt: '1', dueTick: maxUint256Str });
    assert.equal(validMax.valid, true);

    const negSel = fn({ selectedAt: '-5', dueTick: '10' });
    assert.equal(negSel.valid, false);
    assert.equal(negSel.reason, 'non_positive_selected_at');

    const giant = '1'.repeat(200_000);
    const giantZeroPadded = `${'0'.repeat(200_000)}1`;
    const giantNeg = `-${'1'.repeat(200_000)}`;
    const t0 = performance.now();
    for (const bad of ['1'.repeat(79), giant, giantZeroPadded, giantNeg]) {
      const rSel = fn({ selectedAt: bad, dueTick: '10' });
      assert.equal(rSel.valid, false);
      assert.equal(rSel.refusalCode, REFUSAL_CODE.INVALID_FORMATION);
      assert.equal(rSel.reason, 'non_integer_temporal_bounds');

      const rDue = fn({ selectedAt: '1', dueTick: bad });
      assert.equal(rDue.valid, false);
      assert.equal(rDue.refusalCode, REFUSAL_CODE.INVALID_FORMATION);
      assert.equal(rDue.reason, 'non_integer_temporal_bounds');
    }
    assert.ok(performance.now() - t0 < 250, 'oversized numeric strings must be rejected in O(1) without BigInt DoS');
  }
});

test('evaluatePortableWindowV1 preserves INSUFFICIENT_INFO (14) when window bounds are invalid and formationValid is omitted', () => {
  const { formationValid: _omitted, ...factsWithoutFormation } = VALID_TIMING_BASE_FACTS;
  const cfg = { approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: false } as const;
  const invalidWindow = evaluatePortableWindowV1(cfg, {
    ...factsWithoutFormation,
    selectedAt: 10n,
    dueTick: 5n,
    validAfter: 10n,
    validBefore: 5n,
  });
  assert.equal(invalidWindow.boundsValid, false);
  assert.equal(invalidWindow.windowOrderValid, false);
  assert.equal(invalidWindow.windowAdmissible, false);
  assert.deepEqual(
    invalidWindow.windowAllTriggeredCodes,
    [REFUSAL_CODE.INVALID_FORMATION, REFUSAL_CODE.INSUFFICIENT_INFO],
  );
  assert.deepEqual(
    invalidWindow.windowAllTriggeredCodes,
    evaluatePortableRuleV1(cfg, { ...factsWithoutFormation, selectedAt: 10n, dueTick: 5n }).allTriggeredCodes,
  );
});

test('evaluatePortableWindowV1 reports liveNowInWindow=false on invalid zero window bounds while preserving spec refusal parity', () => {
  const cfg = { approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: false } as const;

  const zeroValidAfter = evaluatePortableWindowV1(cfg, {
    ...VALID_TIMING_BASE_FACTS,
    selectedAt: 10n,
    dueTick: 20n,
    validAfter: 0n,
    validBefore: 20n,
    now: 15n,
  });
  assert.equal(zeroValidAfter.boundsValid, true);
  assert.equal(zeroValidAfter.windowOrderValid, false);
  assert.equal(zeroValidAfter.liveNowInWindow, false);
  assert.equal(zeroValidAfter.windowAdmissible, false);
  assert.equal(zeroValidAfter.windowCode, REFUSAL_CODE.PREMATURE);
  assert.deepEqual(
    zeroValidAfter.windowAllTriggeredCodes,
    [REFUSAL_CODE.PREMATURE, REFUSAL_CODE.INVALID_FORMATION],
  );

  const zeroDueTick = evaluatePortableWindowV1(cfg, {
    ...VALID_TIMING_BASE_FACTS,
    selectedAt: 10n,
    dueTick: 0n,
    validAfter: 10n,
    validBefore: 15n,
    now: 12n,
  });
  assert.equal(zeroDueTick.boundsValid, false);
  assert.equal(zeroDueTick.windowOrderValid, true);
  assert.equal(zeroDueTick.liveNowInWindow, true);
  assert.equal(zeroDueTick.windowAdmissible, false);
  assert.equal(zeroDueTick.windowCode, REFUSAL_CODE.EXPIRED);
  assert.deepEqual(
    zeroDueTick.windowAllTriggeredCodes,
    [REFUSAL_CODE.EXPIRED, REFUSAL_CODE.INVALID_FORMATION],
  );

  // Valid positive straddling windows still classify as PREMATURE (4) / EXPIRED (5).
  const straddlingEarly = evaluatePortableWindowV1(cfg, {
    ...VALID_TIMING_BASE_FACTS,
    selectedAt: 10n,
    dueTick: 20n,
    validAfter: 5n,
    validBefore: 15n,
    now: 12n,
  });
  assert.equal(straddlingEarly.windowCode, REFUSAL_CODE.PREMATURE);
  assert.equal(straddlingEarly.windowAdmissible, false);

  const straddlingLate = evaluatePortableWindowV1(cfg, {
    ...VALID_TIMING_BASE_FACTS,
    selectedAt: 10n,
    dueTick: 20n,
    validAfter: 12n,
    validBefore: 25n,
    now: 15n,
  });
  assert.equal(straddlingLate.windowCode, REFUSAL_CODE.EXPIRED);
  assert.equal(straddlingLate.windowAdmissible, false);
});

test('non-integer timing inputs emit INSUFFICIENT_INFO (14) consistently while valid non-positive integer bounds keep INVALID_FORMATION (12)', () => {
  const cfg = { approvalRule: 'S', assessmentRule: 'at_selection', requireActiveSubjectOnS: false } as const;
  for (const badVal of [Number.NaN, 1.5, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    const pointSel = evaluatePortableRuleV1(cfg, {
      ...VALID_TIMING_BASE_FACTS,
      selectedAt: badVal,
      dueTick: 20n,
      now: 15n,
    });
    assert.equal(pointSel.permitted, false);
    assert.equal(pointSel.refusalCode, REFUSAL_CODE.INVALID_FORMATION);
    assert.deepEqual(pointSel.allTriggeredCodes, [REFUSAL_CODE.INVALID_FORMATION, REFUSAL_CODE.INSUFFICIENT_INFO]);

    const pointDue = evaluatePortableRuleV1(cfg, {
      ...VALID_TIMING_BASE_FACTS,
      selectedAt: 10n,
      dueTick: badVal,
      now: 15n,
    });
    assert.equal(pointDue.permitted, false);
    assert.equal(pointDue.refusalCode, REFUSAL_CODE.INVALID_FORMATION);
    assert.deepEqual(pointDue.allTriggeredCodes, [REFUSAL_CODE.INVALID_FORMATION, REFUSAL_CODE.INSUFFICIENT_INFO]);

    for (const key of ['selectedAt', 'dueTick', 'validAfter', 'validBefore'] as const) {
      const win = evaluatePortableWindowV1(cfg, {
        ...VALID_TIMING_BASE_FACTS,
        selectedAt: 10n,
        dueTick: 20n,
        validAfter: 10n,
        validBefore: 20n,
        now: 15n,
        [key]: badVal,
      });
      assert.equal(win.windowAdmissible, false, `${key}=${String(badVal)}`);
      assert.equal(win.windowCode, REFUSAL_CODE.INVALID_FORMATION, `${key}=${String(badVal)}`);
      assert.ok(
        win.windowAllTriggeredCodes.includes(REFUSAL_CODE.INSUFFICIENT_INFO),
        `${key}=${String(badVal)} expected 14 in ${JSON.stringify(win.windowAllTriggeredCodes)}`,
      );
    }
  }

  // Valid non-positive integer bounds do not spuriously emit INSUFFICIENT_INFO (14).
  const zeroSelPoint = evaluatePortableRuleV1(cfg, {
    ...VALID_TIMING_BASE_FACTS,
    selectedAt: 0n,
    dueTick: 20n,
    now: 15n,
  });
  assert.deepEqual(zeroSelPoint.allTriggeredCodes, [REFUSAL_CODE.INVALID_FORMATION]);

  const zeroDuePoint = evaluatePortableRuleV1(cfg, {
    ...VALID_TIMING_BASE_FACTS,
    selectedAt: 10n,
    dueTick: 0n,
    now: 15n,
  });
  assert.deepEqual(zeroDuePoint.allTriggeredCodes, [REFUSAL_CODE.EXPIRED, REFUSAL_CODE.INVALID_FORMATION]);
});
