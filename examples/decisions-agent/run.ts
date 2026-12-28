/**
 * Run a decision assessment, sign an off-chain receipt or prepare an unsigned on-chain decision call.
 * Setup instructions are in README.md.
 *
 * Usage:
 *   node --import tsx examples/decisions-agent/run.ts              # Offline walkthrough using fixtures after setup
 *   node --import tsx examples/decisions-agent/run.ts --anvil      # Anchor and materialize an off-chain receipt on Anvil
 *   node --import tsx examples/decisions-agent/run.ts --delegated  # Try scoped delegation and workflow sync on Anvil
 *   OPENAI_API_KEY=sk-... node --import tsx examples/decisions-agent/run.ts --live-openai
 */
import { openAIDecisionsProvider, type DecisionProvider } from '@ava-protocol/agent-sdk';
import {
  runL1DecisionsWorkflow,
  runL2DecisionAdviceWorkflow,
  type L1WorkflowResult,
  type L2WorkflowResult,
} from './consumer/workflow.ts';

function summarizeL1(l1: L1WorkflowResult) {
  return {
    status: l1.assessed.status,
    receiptHash: l1.assessed.receiptHash,
    questionsHash: l1.assessed.receipt.questionsHash,
    commitmentVerified: l1.commitmentVerified,
    roundTripVerified: l1.roundTripVerified,
    tieredProviders: l1.assessed.receipt.tiers?.map(t => t.provider) ?? [],
    handoff: { ...l1.handoff, unresolvedNames: l1.unresolvedNames },
    offchainReceipt: {
      digest: l1.signedReceipt.digest,
      commitment: l1.unsignedReceipt.commitment,
      scopeHash: l1.unsignedReceipt.scopeHash,
      merkleRoot: l1.merkleRoot,
      merkleVerified: l1.merkleVerified,
    },
  };
}

function summarizeL2(l2: L2WorkflowResult) {
  return {
    status: l2.status,
    choice: l2.choice,
    reasonHash: l2.reasonHash,
    commitmentVerified: l2.commitmentVerified,
    roundTripVerified: l2.roundTripVerified,
    decodedFunction: l2.decodedFunction,
    commandKeys: Object.keys(l2.command).sort(),
  };
}

const args = new Set(process.argv.slice(2));
const allowedFlags = new Set(['--anvil', '--delegated', '--live-openai']);
for (const arg of args) {
  if (!allowedFlags.has(arg)) {
    console.error(`Unknown flag ${arg}. Use --anvil, --delegated or --live-openai, or omit the flag to run offline.`);
    process.exit(1);
  }
}

if (args.size > 1) {
  console.error('Use one mode at a time. Choose --anvil, --delegated or --live-openai.');
  process.exit(1);
}

if (args.has('--anvil')) {
  const { runLiveAnvilL1Demo } = await import('./anvil-l1-demo.ts');
  const [anvil, l2] = await Promise.all([
    runLiveAnvilL1Demo(),
    runL2DecisionAdviceWorkflow(),
  ]);
  console.log(JSON.stringify({ mode: 'anvil', anvil, l2: summarizeL2(l2) }, null, 2));
} else if (args.has('--delegated')) {
  const { runLiveAnvilDelegatedDemo } = await import('./anvil-delegated-demo.ts');
  const delegated = await runLiveAnvilDelegatedDemo();
  console.log(JSON.stringify({ mode: 'delegated', delegated }, null, 2));
} else {
  let mode: 'offline' | 'live-openai' = 'offline';
  let tier1: DecisionProvider | undefined;

  if (args.has('--live-openai')) {
    const apiKey = process.env.OPENAI_API_KEY?.trim();
    if (!apiKey) {
      console.error('Set OPENAI_API_KEY to use --live-openai, or omit the flag to run offline.');
      process.exit(1);
    }
    mode = 'live-openai';
    const model = process.env.AVA_OPENAI_DECISIONS_MODEL?.trim() || 'gpt-6-luna';
    const baseUrl = process.env.AVA_OPENAI_BASE_URL?.trim() || undefined;
    tier1 = openAIDecisionsProvider({
      apiKey,
      ...(baseUrl ? { baseUrl } : {}),
      model,
      timeoutMs: 30_000,
      maxRetries: 1,
    });
  }

  const [l1, l2] = await Promise.all([
    runL1DecisionsWorkflow(tier1 ? { tier1 } : {}),
    runL2DecisionAdviceWorkflow(tier1),
  ]);
  console.log(JSON.stringify({ mode, l1: summarizeL1(l1), l2: summarizeL2(l2) }, null, 2));
}
