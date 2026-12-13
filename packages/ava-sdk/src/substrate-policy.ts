import type { Hex } from 'viem';
import { isBytes32Hex } from './validation.js';

/**
 * Recording options for a workflow action.
 * - `offchain-db` (L0) stores mutable application data that others do not rely on as recognised state.
 * - `signed-receipt` (L1) records a signed off-chain receipt.
 * - `anchored-receipt` (L1+) queues a signed receipt for inclusion in an on-chain Merkle batch.
 * - `onchain` (L2) enforces the action on-chain, for example a recognised-state transition, allocation or correction.
 */
export type SubstrateTier = 'offchain-db' | 'signed-receipt' | 'anchored-receipt' | 'onchain';

export interface SubstrateActionRule {
  readonly actionKey: Hex;
  readonly defaultTier: SubstrateTier;
  /** Route changes to recognised states involving several parties on chain by default. */
  readonly escalateOnMultiParty?: boolean;
  /** Route binding decisions about Allocations, assets or permissions on chain by default. */
  readonly escalateOnAllocationGate?: boolean;
  /** Route formal challenges and corrections on chain by default. */
  readonly escalateOnDispute?: boolean;
  /** Target time in seconds for anchoring a receipt. The application schedules the batch. */
  readonly maxAnchorLagSeconds?: number;
}

export interface WorkflowSubstratePolicy {
  readonly version: 'ava.substrate-policy.v1';
  readonly appId: Hex;
  readonly workflowKey: Hex;
  /** Tier used when no rule is configured for the action and no escalation applies. */
  readonly fallbackTier: SubstrateTier;
  readonly rules: readonly SubstrateActionRule[];
}

export interface SubstrateResolutionInput {
  readonly actionKey: Hex;
  readonly multiPartyRecognisedStateChange?: boolean;
  readonly triggersAllocationGate?: boolean;
  readonly entersDisputeOrCorrection?: boolean;
}

export interface SubstrateResolution {
  readonly tier: SubstrateTier;
  readonly escalated: boolean;
  readonly reason: 'rule_default' | 'fallback_default' | 'multi_party' | 'allocation_gate' | 'dispute';
  readonly maxAnchorLagSeconds?: number;
}

const VALID_TIERS: ReadonlySet<string> = /*#__PURE__*/ new Set(['offchain-db', 'signed-receipt', 'anchored-receipt', 'onchain']);

const failPolicy = (detail: string): never => {
  throw new Error(`${detail} in substrate policy`);
};

export function indexWorkflowSubstratePolicy(policy: WorkflowSubstratePolicy): ReadonlyMap<string, SubstrateActionRule> {
  if (!policy || policy.version !== 'ava.substrate-policy.v1') throw new Error('Invalid substrate policy version');
  if (!isBytes32Hex(policy.appId) || !isBytes32Hex(policy.workflowKey)) failPolicy('Invalid appId or workflowKey');
  if (!VALID_TIERS.has(policy.fallbackTier)) failPolicy('Invalid fallbackTier');
  if (!Array.isArray(policy.rules)) failPolicy('Invalid rules array');
  const rulesByKey = new Map<string, SubstrateActionRule>();
  for (const rule of policy.rules) {
    if (!rule || !isBytes32Hex(rule.actionKey) || !VALID_TIERS.has(rule.defaultTier)) failPolicy('Invalid rule');
    const key = rule.actionKey.toLowerCase();
    if (rulesByKey.has(key)) throw new Error(`Duplicate actionKey in substrate policy: ${rule.actionKey}`);
    if (rule.maxAnchorLagSeconds !== undefined
      && (!Number.isSafeInteger(rule.maxAnchorLagSeconds) || rule.maxAnchorLagSeconds < 1)) {
      failPolicy('Invalid maxAnchorLagSeconds');
    }
    rulesByKey.set(key, rule);
  }
  return rulesByKey;
}

export function validateWorkflowSubstratePolicy(policy: WorkflowSubstratePolicy): void {
  indexWorkflowSubstratePolicy(policy);
}

/** Choose a recording tier using the validated index for this policy. */
export function resolveActionSubstrateIndexed(
  policy: WorkflowSubstratePolicy,
  rulesByKey: ReadonlyMap<string, SubstrateActionRule>,
  input: SubstrateResolutionInput,
): SubstrateResolution {
  if (!isBytes32Hex(input.actionKey)) throw new Error('Invalid actionKey');
  const rule = rulesByKey.get(input.actionKey.toLowerCase());

  // Require on-chain handling for flagged actions unless their rule opts out of that check.
  const escalationReason =
    input.entersDisputeOrCorrection === true && rule?.escalateOnDispute !== false ? 'dispute'
    : input.triggersAllocationGate === true && rule?.escalateOnAllocationGate !== false ? 'allocation_gate'
    : input.multiPartyRecognisedStateChange === true && rule?.escalateOnMultiParty !== false ? 'multi_party'
    : undefined;
  if (escalationReason) {
    return { tier: 'onchain', escalated: (rule?.defaultTier ?? policy.fallbackTier) !== 'onchain', reason: escalationReason };
  }
  if (rule) {
    return {
      tier: rule.defaultTier,
      escalated: false,
      reason: 'rule_default',
      ...(rule.maxAnchorLagSeconds !== undefined ? { maxAnchorLagSeconds: rule.maxAnchorLagSeconds } : {}),
    };
  }
  return { tier: policy.fallbackTier, escalated: false, reason: 'fallback_default' };
}

/** Return the recording tier selected by the policy. The caller carries out the action. */
export function resolveActionSubstrate(
  policy: WorkflowSubstratePolicy,
  input: SubstrateResolutionInput,
): SubstrateResolution {
  return resolveActionSubstrateIndexed(policy, indexWorkflowSubstratePolicy(policy), input);
}
