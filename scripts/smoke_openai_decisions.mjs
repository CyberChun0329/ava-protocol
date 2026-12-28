/**
 * Sends a live OpenAI Decisions request with the built-in SDK `fetch` transport.
 * Set `OPENAI_API_KEY` in the environment before running this command manually.
 * The test suite and CI skip this script.
 * Prerequisite: run `npm run build:runtime` before running this script.
 *
 *   node --import tsx scripts/smoke_openai_decisions.mjs
 */
import assert from 'node:assert/strict';
import { keccak256, toHex } from 'viem';
import {
  AvaDecisionEvaluator,
  openAIDecisionsProvider,
  parseAssessment,
  prepareDecisionOffchainReceipt,
  serializeAssessment,
  verifyAssessmentInputCommitment,
} from '../packages/ava-agent-sdk/src/index.ts';

const apiKey = process.env.OPENAI_API_KEY?.trim();
if (!apiKey) {
  console.error('Set OPENAI_API_KEY in the environment to run the live Decisions check.');
  process.exit(1);
}

const model = process.env.AVA_OPENAI_DECISIONS_MODEL?.trim() || 'gpt-6-luna';
const baseUrl = process.env.AVA_OPENAI_BASE_URL?.trim() || undefined;
const provider = openAIDecisionsProvider({
  apiKey,
  ...(baseUrl ? { baseUrl } : {}),
  model,
  timeoutMs: 30_000,
  maxRetries: 1,
});
const evaluator = new AvaDecisionEvaluator();

const systemInstructions = {
  type: 'text',
  text: 'You are an AVA governance auditor. Evaluate every question strictly from the supplied structured record.',
  promptCacheBreakpoint: 'explicit',
};

const input = {
  type: 'json',
  data: {
    recordType: 'deliverable_review',
    scheduledUnits: 60,
    completedUnits: 60,
    completionConfirmed: true,
    notes: 'Deliverable submitted in full with supporting evidence and verification notes.',
  },
};

const questions = [
  {
    type: 'predicate',
    name: 'completed_on_time',
    instructions: 'Did the submitted record confirm the deliverable was completed in full?',
  },
  {
    type: 'choice',
    name: 'handling_route',
    instructions: 'Select the handling route for this deliverable record.',
    choices: [
      { value: 'auto_settle', description: 'Complete deliverable with verified confirmation; settle normally.' },
      { value: 'manual_audit', description: 'Missing information or discrepancy; hold for manual review.' },
    ],
  },
  {
    type: 'score',
    name: 'documentation_quality',
    instructions: 'Rate documentation completeness on the 0..2 rubric.',
    levels: [
      { label: 'incomplete', description: 'Missing required scope or confirmation', value: 0 },
      { label: 'adequate', description: 'Required fields present with brief notes', value: 1 },
      { label: 'thorough', description: 'Required fields present with clear supporting details', value: 2 },
    ],
  },
];

const result = await evaluator.evaluate(provider, {
  configurationId: 'smoke.openai.decisions.v1',
  systemInstructions,
  input,
  questions,
  predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
  minimumConfidence: 0.6,
  minimumMargin: 0.15,
  questionPolicies: {
    documentation_quality: { minimumMargin: null },
  },
  timeoutMs: 30_000,
});

assert.equal(
  verifyAssessmentInputCommitment(result.receipt, { input, questions, systemInstructions }),
  true,
);
assert.deepEqual(parseAssessment(serializeAssessment(result)), result);
assert.equal(
  result.status,
  'assessed',
  `Expected status "assessed" from OpenAI Decisions smoke check, got "${result.status}": ${JSON.stringify(result.receipt.assessments)}`,
);

const l1Preview = prepareDecisionOffchainReceipt(result, {
  appId: keccak256(toHex('ava.smoke.app')),
  workflowKey: keccak256(toHex('ava.smoke.workflow')),
  packageId: 1n,
  roleKey: keccak256(toHex('ava.smoke.role')),
  actionKey: keccak256(toHex('ava.smoke.action')),
  authorityId: keccak256(toHex('ava.smoke.authority')),
  signer: '0x0000000000000000000000000000000000000001',
  subjectId: keccak256(toHex('ava.smoke.subject')),
  uri: 'ipfs://smoke-decision-receipt',
});

console.log(JSON.stringify({
  status: result.status,
  provider: result.receipt.provider,
  model: result.receipt.model,
  servedModel: result.receipt.servedModel,
  receiptHash: result.receiptHash,
  questionsHash: result.receipt.questionsHash,
  usage: result.usage,
  assessments: result.receipt.assessments,
  offchainReceiptPreview: { commitment: l1Preview.commitment, scopeHash: l1Preview.scopeHash },
}, null, 2));
