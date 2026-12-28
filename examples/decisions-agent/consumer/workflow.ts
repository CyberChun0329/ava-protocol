import assert from 'node:assert/strict';
import {
  createPublicClient, custom, decodeFunctionData, encodeFunctionResult, keccak256, toHex, zeroHash,
  type Address, type Hex, type PublicClient,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  AvaExtensions, AvaSdk, DecisionKind, OffchainReceiptKind, buildReceiptMerkleBatch, decisionsAbi,
  parseSignedOffchainReceipt, serializeSignedOffchainReceipt, signOffchainReceipt, verifyReceiptMerkleProof,
  type CoreAddresses, type OffchainReceipt, type OffchainReceiptDomain, type SignedOffchainReceipt,
} from '@ava-protocol/sdk';
import {
  AvaDecisionAgent, AvaDecisionEvaluator, canonicalJsonStringify, linkAssessment, ollamaDecisions, openAIDecisionsProvider, parseAdvice,
  parseAssessment, prepareDecisionOffchainReceipt, serializeAdvice, serializeAssessment, tieredDecisionProvider,
  unresolvedQuestions, verifyAdviceInputCommitment, verifyAssessmentInputCommitment,
  type DecisionAssessmentHandoff, type DecisionAssessmentResult, type DecisionBatchResult, type DecisionProvider,
} from '@ava-protocol/agent-sdk';

const hash = (label: string) => keccak256(toHex(label));

// Ephemeral local demo signer — replace with a real wallet/signer outside local demos.
export const DEMO_SIGNER = privateKeyToAccount(generatePrivateKey());

export const DEMO_APP_ID = hash('ava.example.decisions-agent.app');
export const DEMO_WORKFLOW_KEY = hash('ava.example.decisions-agent.workflow');
export const DEMO_ROLE_SIGNER = hash('ava.example.decisions-agent.role.reviewer');
export const DEMO_ACTION_ATTEST = hash('ava.example.decisions-agent.action.attest');
export const DEMO_AUTHORITY_ID = hash('ava.example.decisions-agent.authority.reviewer-1');
export const DEMO_SUBJECT_ID = hash('ava.example.decisions-agent.subject.reviewer-1');
export const DEMO_ANCHOR_ADDRESS = '0x0000000000000000000000000000000000000099' as Address;

export const DEFAULT_SYSTEM_INSTRUCTIONS = {
  type: 'text',
  text: 'You are an AVA governance screening evaluator. Judge every question strictly from the supplied structured record.',
  promptCacheBreakpoint: 'explicit',
} as const;

export const DEFAULT_RECORD_INPUT = {
  type: 'json',
  data: {
    recordType: 'milestone_delivery',
    milestoneId: 'M-2026-04',
    deliverablesSubmitted: 3,
    deliverablesRequired: 3,
    peerVerificationPassed: true,
    notes: 'All three milestone artifacts verified against declared acceptance criteria.',
  },
} as const;

export const DEFAULT_QUESTIONS = [
  {
    type: 'predicate',
    name: 'eligible',
    instructions: 'Does the submitted record confirm every required deliverable passed verification?',
  },
  {
    type: 'choice',
    name: 'route',
    instructions: 'Select the declared governance handling route for this milestone.',
    choices: [
      { value: 'auto_settle', description: 'Complete verified milestone; proceed under standard settlement.' },
      { value: 'committee_review', description: 'Ambiguity or missing verification; escalate to committee.' },
    ],
  },
  {
    type: 'score',
    name: 'rubric',
    instructions: 'Score evidence completeness on the declared 1..3 rubric.',
    levels: [
      { label: 'incomplete', description: 'Missing required verification or artifacts', value: 1 },
      { label: 'adequate', description: 'Required artifacts present with minimal detail', value: 2 },
      { label: 'complete', description: 'Required artifacts verified with clear notes', value: 3 },
    ],
  },
] as const;

export interface DemoSignerLike {
  readonly address: Address;
  signTypedData: (args: Parameters<typeof DEMO_SIGNER.signTypedData>[0]) => Promise<Hex>;
}

/**
 * Create deterministic offline providers illustrating local Tier 0 -> frontier Tier 1 escalation:
 * - Tier 0 (`ollamaDecisions`) resolves `rubric` confidently, is uncertain on `eligible`, and abstains on `route`.
 * - Tier 1 (`openAIDecisionsProvider`) resolves escalated questions with calibrated probabilities.
 */
export function createDemoOfflineProviders(): { tier0: DecisionProvider; tier1: DecisionProvider } {
  const tier0 = ollamaDecisions({
    model: 'qwen3:8b',
    think: false,
    chat: async () => ({
      model: 'qwen3:8b', done: true, prompt_eval_count: 140, eval_count: 38,
      message: {
        role: 'assistant',
        content: JSON.stringify({
          eligible: { status: 'decided', outcome: true, probability: 0.56 },
          route: { status: 'abstain', choice: null, confidence: null },
          rubric: { status: 'decided', level: 'complete', confidence: 0.94 },
        }),
      },
    }),
  });

  const tier1 = openAIDecisionsProvider({
    model: 'gpt-6-luna',
    create: async (req) => ({
      id: 'resp_demo_tier1_1', model: 'gpt-6-luna',
      usage: { input_tokens: 185, output_tokens: 0, total_tokens: 185 },
      answers: req.questions.map((q) => {
        if (q.type === 'predicate') return { type: 'predicate', name: q.name, probability: 0.96 };
        if (q.type === 'choice') {
          const [first, second] = [q.choices[0]!.value, q.choices[1]!.value];
          return {
            type: 'choice', name: q.name, choice: first, confidence: 0.93,
            probabilities: [{ value: first, probability: 0.93 }, { value: second, probability: 0.07 }],
          };
        }
        return {
          type: 'score', name: q.name, score: 2, confidence: 0.91,
          probabilities: [
            { label: 'incomplete', value: 0, probability: 0.02 },
            { label: 'adequate', value: 1, probability: 0.07 },
            { label: 'complete', value: 2, probability: 0.91 },
          ],
        };
      }),
    }),
  });

  return { tier0, tier1 };
}

export interface L1WorkflowOptions {
  readonly tier1?: DecisionProvider;
  readonly signer?: DemoSignerLike;
  readonly domain?: OffchainReceiptDomain;
  readonly authorityId?: Hex;
  readonly subjectId?: Hex;
  readonly issuedAt?: bigint;
  readonly expiresAt?: bigint;
}

export interface L1WorkflowResult {
  readonly assessed: DecisionAssessmentResult<typeof DEFAULT_QUESTIONS>;
  readonly handoff: DecisionAssessmentHandoff;
  readonly unresolvedNames: readonly string[];
  readonly unsignedReceipt: OffchainReceipt;
  readonly signedReceipt: SignedOffchainReceipt;
  readonly merkleRoot: Hex;
  readonly merkleVerified: boolean;
  readonly commitmentVerified: boolean;
  readonly roundTripVerified: boolean;
}

/**
 * End-to-end off-chain Decisions assessment and receipt workflow:
 * 1. Evaluate a 3-question batch through a tiered provider (local Tier 0 -> frontier Tier 1).
 * 2. Demonstrate cross-step escalation provenance via `unresolvedQuestions` + `linkAssessment`.
 * 3. Bridge the verified assessment into a signed off-chain `OffchainReceipt` and Merkle batch.
 */
export async function runL1DecisionsWorkflow(options: L1WorkflowOptions = {}): Promise<L1WorkflowResult> {
  const defaults = createDemoOfflineProviders();
  const tier0 = defaults.tier0;
  const rawTier1 = options.tier1 ?? defaults.tier1;
  // Memoize identical (systemInstructions, input, questions) batches so the
  // follow-up handoff step reuses tier1's response instead of doubling live API calls.
  const tier1Cache = new Map<string, Promise<DecisionBatchResult>>();
  const tier1: DecisionProvider = {
    id: rawTier1.id,
    model: rawTier1.model,
    ...(rawTier1.capabilities ? { capabilities: rawTier1.capabilities } : {}),
    evaluate(request, signal) {
      const cacheKey = canonicalJsonStringify({
        systemInstructions: request.systemInstructions ?? null,
        input: request.input,
        questions: request.questions,
      });
      const cached = tier1Cache.get(cacheKey);
      if (cached) return cached;
      const pending = rawTier1.evaluate(request, signal);
      tier1Cache.set(cacheKey, pending);
      pending.catch(() => {
        if (tier1Cache.get(cacheKey) === pending) tier1Cache.delete(cacheKey);
      });
      return pending;
    },
  };
  const signer = options.signer ?? DEMO_SIGNER;
  const domain: OffchainReceiptDomain = options.domain ?? { chainId: 31337, verifyingContract: DEMO_ANCHOR_ADDRESS };

  const policy = {
    predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
    minimumConfidence: 0.8,
    minimumMargin: 0.2,
    // Score rubric uses self-reported confidence from Tier 0; clear batch margin requirement.
    questionPolicies: { rubric: { minimumMargin: null } },
  } as const;
  const sharedInput = { systemInstructions: DEFAULT_SYSTEM_INSTRUCTIONS, input: DEFAULT_RECORD_INPUT } as const;
  const tiered = tieredDecisionProvider({ tiers: [tier0, tier1], ...policy, escalateOnError: true });
  const evaluator = new AvaDecisionEvaluator();

  const [assessed, partial] = await Promise.all([
    evaluator.evaluate(tiered, { configurationId: 'example.decisions-agent.tiered.v1', ...sharedInput, questions: DEFAULT_QUESTIONS, ...policy }),
    evaluator.evaluate(tier0, { configurationId: 'example.decisions-agent.step1-local.v1', ...sharedInput, questions: DEFAULT_QUESTIONS, ...policy }),
  ]);

  // Compile-time `<const TQuestions>` + discriminated `status === 'decided'` narrowing directly on `assessments`:
  const { eligible, route, rubric } = assessed.receipt.assessments;
  assert.equal(eligible.status, 'decided');
  assert.equal(route.status, 'decided');
  assert.equal(rubric.status, 'decided');
  assert.equal(eligible.answer.outcome, true);
  assert.equal(route.answer.choice, 'auto_settle');
  assert.equal(rubric.answer.label, 'complete');

  const commitmentVerified = verifyAssessmentInputCommitment(assessed, { ...sharedInput, questions: DEFAULT_QUESTIONS });
  assert.equal(commitmentVerified, true);
  assert.deepEqual(parseAssessment(serializeAssessment(assessed)), assessed);

  // Asynchronous / cross-process escalation handoff (`unresolvedQuestions` + `linkAssessment`):
  const remaining = unresolvedQuestions(partial, DEFAULT_QUESTIONS, DEFAULT_SYSTEM_INSTRUCTIONS);
  const followUp = await evaluator.evaluate(tier1, {
    configurationId: 'example.decisions-agent.step2-frontier.v1',
    ...sharedInput, questions: remaining, parentReceiptHash: partial.receiptHash,
    predicateThresholds: policy.predicateThresholds, minimumConfidence: policy.minimumConfidence, minimumMargin: policy.minimumMargin,
  });
  const handoff = linkAssessment(partial, followUp);

  // Bridge the verified assessment into a signed off-chain OffchainReceipt (0 gas per decision):
  const unsignedReceipt = prepareDecisionOffchainReceipt(assessed, {
    kind: OffchainReceiptKind.Attestation, appId: DEMO_APP_ID, workflowKey: DEMO_WORKFLOW_KEY, packageId: 1n,
    roleKey: DEMO_ROLE_SIGNER, actionKey: DEMO_ACTION_ATTEST, authorityId: options.authorityId ?? DEMO_AUTHORITY_ID,
    signer: signer.address, subjectId: options.subjectId ?? DEMO_SUBJECT_ID,
    ...(options.issuedAt !== undefined ? { issuedAt: options.issuedAt } : {}),
    ...(options.expiresAt !== undefined ? { expiresAt: options.expiresAt } : {}),
    uri: 'ipfs://ava-example-decision-assessment-1',
  });

  const signedReceipt = await signOffchainReceipt(signer, domain, unsignedReceipt);
  assert.equal(parseSignedOffchainReceipt(serializeSignedOffchainReceipt(signedReceipt)).digest, signedReceipt.digest);

  const batch = buildReceiptMerkleBatch([signedReceipt.digest]);
  const merkleVerified = verifyReceiptMerkleProof(signedReceipt.digest, batch.getProof(0), batch.root);
  assert.equal(merkleVerified, true);

  return {
    assessed, handoff, unresolvedNames: remaining.map(q => q.name), unsignedReceipt, signedReceipt,
    merkleRoot: batch.root, merkleVerified, commitmentVerified, roundTripVerified: true,
  };
}

export interface L2WorkflowResult {
  readonly status: 'recommended';
  readonly choice: Hex;
  readonly reasonHash: Hex;
  readonly commitmentVerified: boolean;
  readonly roundTripVerified: boolean;
  readonly decodedFunction: string;
  readonly command: { readonly to: Address; readonly data: Hex };
}

/** Read-only mock `PublicClient` serving a pinned `AVADecisionRegistry` snapshot for offline on-chain decision advice. */
function createDecisionSnapshotClient(requestId: bigint, optApprove: Hex, optPause: Hex): {
  readonly addresses: CoreAddresses; readonly registry: Address; readonly client: PublicClient;
} {
  const addr = (n: number) => `0x${n.toString(16).padStart(40, '0')}` as Address;
  const addresses = Object.fromEntries(
    ['applications', 'identities', 'authority', 'packages', 'disclosure', 'evidence', 'kernel', 'requests', 'challenges']
      .map((name, i) => [name, addr(i + 1)]),
  ) as CoreAddresses;
  const registry = addr(20);
  const blockHash = hash('ava.example.block-42');
  const options = [
    { key: optApprove, kind: DecisionKind.Substantive, actionKey: hash('action.allocate'),
      parametersHash: hash('params.settle'), notBefore: 0n, conditionsHash: zeroHash },
    { key: optPause, kind: DecisionKind.Pause, actionKey: hash('action.pause'),
      parametersHash: hash('params.pause'), notBefore: 0n, conditionsHash: zeroHash },
  ];
  const record = {
    id: requestId,
    input: {
      appId: DEMO_APP_ID, workflowKey: DEMO_WORKFLOW_KEY, packageId: 1n, requestHash: hash('req.milestone-7'),
      executor: addr(50), responseClass: hash('response.settle'), burdenHash: hash('burden.standard'), validUntil: 999999n,
    },
    creator: addr(40), creatorRoleKey: hash('role.creator'), creatorAuthorityId: hash('auth.creator'),
    createdAt: 1n, supportRevision: 1n, lastDecisionId: 0n, allocationDecisionId: 0n, paused: false, closed: false,
  };

  const client: PublicClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByNumber') return { hash: blockHash, number: '0x2a', timestamp: '0x640', transactions: [] };
        if (method === 'eth_call') {
          const [call] = params as [{ to: Address; data: Hex }, unknown];
          const { functionName } = decodeFunctionData({ abi: decisionsAbi, data: call.data });
          if (functionName === 'getRequest') return encodeFunctionResult({ abi: decisionsAbi, functionName, result: record });
          if (functionName === 'getAdmissibleDecisions') return encodeFunctionResult({ abi: decisionsAbi, functionName, result: options });
        }
        throw new Error(`Unexpected RPC method: ${method}`);
      },
    }, { retryCount: 0 }),
  });

  return { addresses, registry, client };
}

/**
 * End-to-end on-chain Decision Advice workflow (`AvaDecisionAgent` + `DecisionProvider`):
 * Pins an on-chain `AVADecisionRegistry` snapshot, evaluates structured JSON input via a `DecisionProvider`,
 * verifies advice serialization & commitments offline, and returns unsigned `choose(...)` calldata.
 */
export async function runL2DecisionAdviceWorkflow(provider?: DecisionProvider): Promise<L2WorkflowResult> {
  const optApprove = hash('option.approve-settlement');
  const optPause = hash('option.pause-for-audit');
  const requestId = 7n, executionRequestId = 11n;
  const { addresses, registry, client: canonicalClient } = createDecisionSnapshotClient(requestId, optApprove, optPause);

  const extensions = new AvaExtensions(new AvaSdk({ chainId: 31337, addresses }), { decisions: registry });
  const agent = new AvaDecisionAgent(extensions, {
    account: DEMO_SIGNER.address,
    roleKey: hash('ava.example.role.allocator'),
    authorityId: hash('ava.example.authority.allocator-1'),
  });
  const decisionProvider = provider ?? createDemoOfflineProviders().tier1;
  const instructions = 'Choose the admissible AVA option supported by the verified milestone record.';
  const descriptions = {
    [optApprove]: 'Approve settlement for the verified milestone.',
    [optPause]: 'Pause allocation pending manual committee audit.',
  };

  const advice = await agent.advise(canonicalClient, requestId, decisionProvider, {
    configurationId: 'example.l2-advice.v1', systemInstructions: DEFAULT_SYSTEM_INSTRUCTIONS, instructions,
    input: DEFAULT_RECORD_INPUT, descriptions, minimumConfidence: 0.8, minimumMargin: 0.2,
    adviceVersion: 'ava.agent-advice.v2',
  });
  assert.equal(advice.status, 'recommended');

  const commitmentVerified = verifyAdviceInputCommitment(advice, {
    systemInstructions: DEFAULT_SYSTEM_INSTRUCTIONS, input: DEFAULT_RECORD_INPUT, instructions,
    choices: [
      { value: optApprove, description: descriptions[optApprove] },
      { value: optPause, description: descriptions[optPause] },
    ],
  });
  assert.equal(commitmentVerified, true);
  assert.deepEqual(parseAdvice(serializeAdvice(advice)), advice);

  const command = await agent.buildCommand(
    canonicalClient,
    advice,
    advice.receipt.choice === optApprove ? executionRequestId : 0n,
  );
  const decoded = decodeFunctionData({ abi: decisionsAbi, data: command.data });
  assert.equal(decoded.functionName, 'choose');

  return {
    status: 'recommended', choice: advice.receipt.choice!, reasonHash: advice.reasonHash,
    commitmentVerified, roundTripVerified: true, decodedFunction: decoded.functionName, command,
  };
}
