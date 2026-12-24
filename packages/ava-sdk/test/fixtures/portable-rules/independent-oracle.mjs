/**
 * Truly independent reference oracle for Portable Commitment Rule v1.
 *
 * ZERO imports from `@ava-protocol/sdk`, `portable-rules.ts`, or `examples/`.
 * Uses direct imperative priority-ordered checks (structurally distinct from
 * the algebraic prefix-product table walk in `portable-rules.ts`) to provide
 * a non-circular cross-check across all 196,608 decision-table assignments.
 */

export const ORACLE_REFUSAL_CODE = Object.freeze({
  PERMITTED: 0,
  NO_ORDER: 1,
  CONSUMED: 2,
  CANCELLED: 3,
  PREMATURE: 4,
  EXPIRED: 5,
  STAY_ACTIVE: 6,
  SUBJECT_MISMATCH: 7,
  SUBJECT_INACTIVE: 8,
  AUTHORITY_REVOKED: 9,
  AUTHORITY_INTERRUPTED: 10,
  ASSESSMENT_INVALID: 11,
  INVALID_FORMATION: 12,
  EFFECT_UNKNOWN: 13,
  INSUFFICIENT_INFO: 14,
  EMPTY_BATCH: 15,
});

const NAME_BY_CODE = Object.freeze(
  Object.fromEntries(Object.entries(ORACLE_REFUSAL_CODE).map(([name, code]) => [code, name])),
);

const APPROVAL_NAMES = Object.freeze({ 0: 'S', 1: 'L', 2: 'U' });
const ASSESSMENT_NAMES = Object.freeze({ 0: 'at_selection', 1: 'at_execution' });

function resolveApproval(raw) {
  if (typeof raw === 'number' || typeof raw === 'bigint') return APPROVAL_NAMES[Number(raw)];
  return raw === 'S' || raw === 'L' || raw === 'U' ? raw : undefined;
}

function resolveAssessment(raw) {
  if (typeof raw === 'number' || typeof raw === 'bigint') return ASSESSMENT_NAMES[Number(raw)];
  return raw === 'at_selection' || raw === 'at_execution' ? raw : undefined;
}

export function evaluateIndependentOracle(ruleConfig = {}, facts = {}) {
  const approvalRule = resolveApproval(ruleConfig.approvalRule ?? 'S');
  const assessmentRule = resolveAssessment(ruleConfig.assessmentRule ?? 'at_selection');
  const requireActiveSubjectOnS = Boolean(ruleConfig.requireActiveSubjectOnS ?? false);

  if (!approvalRule) throw new Error(`Invalid approvalRule: ${String(ruleConfig.approvalRule)}`);
  if (!assessmentRule) throw new Error(`Invalid assessmentRule: ${String(ruleConfig.assessmentRule)}`);

  const orderExists = facts.orderExists !== undefined ? Boolean(facts.orderExists) : true;
  const consumed = Boolean(facts.consumed ?? false);
  const cancelled = Boolean(facts.cancelled ?? false);
  const premature = Boolean(facts.premature ?? false);
  const expired = Boolean(facts.expired ?? false);
  const stayBlocked = Boolean(facts.stayBlocked ?? false);
  const subjectMismatch = Boolean(facts.subjectMismatch ?? false);
  const subjectInactive = Boolean(facts.subjectInactive ?? false);
  const authCurrent = facts.authCurrent !== undefined ? Boolean(facts.authCurrent) : true;
  const authUnbroken = facts.authUnbroken !== undefined ? Boolean(facts.authUnbroken) : true;
  const assessmentCurrent = facts.assessmentCurrent !== undefined ? Boolean(facts.assessmentCurrent) : true;
  const formationValid = facts.formationValid !== undefined ? Boolean(facts.formationValid) : true;
  const effectUnknown = Boolean(facts.effectUnknown ?? false);
  const insufficientInfo = Boolean(facts.insufficientInfo ?? false);
  const emptyBatch = Boolean(facts.emptyBatch ?? false);

  const triggered = [];
  if (!orderExists) triggered.push(ORACLE_REFUSAL_CODE.NO_ORDER);
  if (consumed) triggered.push(ORACLE_REFUSAL_CODE.CONSUMED);
  if (cancelled) triggered.push(ORACLE_REFUSAL_CODE.CANCELLED);
  if (premature) triggered.push(ORACLE_REFUSAL_CODE.PREMATURE);
  if (expired) triggered.push(ORACLE_REFUSAL_CODE.EXPIRED);
  if (stayBlocked) triggered.push(ORACLE_REFUSAL_CODE.STAY_ACTIVE);

  const enforceSubject = approvalRule !== 'S' || requireActiveSubjectOnS;
  if (enforceSubject && subjectMismatch) triggered.push(ORACLE_REFUSAL_CODE.SUBJECT_MISMATCH);
  if (enforceSubject && subjectInactive) triggered.push(ORACLE_REFUSAL_CODE.SUBJECT_INACTIVE);

  if (approvalRule !== 'S' && !authCurrent) triggered.push(ORACLE_REFUSAL_CODE.AUTHORITY_REVOKED);
  if (approvalRule === 'U' && authCurrent && !authUnbroken) {
    triggered.push(ORACLE_REFUSAL_CODE.AUTHORITY_INTERRUPTED);
  }

  if (assessmentRule === 'at_execution' && !assessmentCurrent) {
    triggered.push(ORACLE_REFUSAL_CODE.ASSESSMENT_INVALID);
  }
  if (!formationValid) triggered.push(ORACLE_REFUSAL_CODE.INVALID_FORMATION);
  if (effectUnknown) triggered.push(ORACLE_REFUSAL_CODE.EFFECT_UNKNOWN);
  if (insufficientInfo) triggered.push(ORACLE_REFUSAL_CODE.INSUFFICIENT_INFO);
  if (emptyBatch) triggered.push(ORACLE_REFUSAL_CODE.EMPTY_BATCH);

  const refusalCode = triggered.length > 0 ? triggered[0] : ORACLE_REFUSAL_CODE.PERMITTED;
  const refusalName = NAME_BY_CODE[refusalCode];
  return {
    permitted: refusalCode === ORACLE_REFUSAL_CODE.PERMITTED,
    refusalCode,
    refusalName,
    reason: refusalName.toLowerCase(),
    allTriggeredCodes: triggered,
  };
}
