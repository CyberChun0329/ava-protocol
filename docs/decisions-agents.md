# AI decision agents

Use `@ava-protocol/agent-sdk` to ask a bounded question and record the answer or abstention. The application chooses what to disclose, supplies credentials and decides whether to sign or submit a transaction.

## Start offline

After the setup in the [example README](../examples/decisions-agent/README.md), run this from the repository root.

```sh
node --import tsx examples/decisions-agent/run.ts
```

The walkthrough uses fixture providers and a simulated registry read. It needs no API key and covers assessment, receipt signing and unsigned choice calldata. The example README also describes local Anvil modes and an opt-in live provider call.

## Find your path

1. Choose [where to record the result](#what-each-record-establishes) and a [provider](#choose-a-provider).
2. Set [questions and abstention policies](#questions-and-abstention), then [evaluate](#evaluate-questions-and-sign-a-receipt). Handle unresolved answers in the application or [hand them to another worker](#hand-unresolved-questions-to-another-worker).
3. For an on-chain choice, [request advice](#advise-on-a-live-request-avadecisionagent). Before any signature or submission, follow [the signing checks](#what-to-check-before-signing).

Assessment, advice and unsigned calldata do not sign or submit a transaction. The host controls credentials, disclosure and authorization.

## What each record establishes

| Tier | Use | Entry points |
| --- | --- | --- |
| **L0 — Application storage** | Assess input and record results for triage or review. A salted `inputCommitment` binds the input. The `questionsHash` binds the questions and any `systemInstructions`. | `AvaDecisionEvaluator`, `tieredDecisionProvider`, `committeeDecisionProvider`, `unresolvedQuestions`, `linkAssessment`, `serializeAssessment`, `parseAssessment` |
| **L1 — Signed off-chain receipts** | Sign an assessment receipt off-chain without chain gas. Anchoring uses one transaction per Merkle batch. Materializing an anchored receipt uses a separate transaction. | `prepareDecisionOffchainReceipt`, then `signOffchainReceipt`, `buildReceiptMerkleBatch` and `AvaServiceClient` from `@ava-protocol/sdk`, with optional on-chain anchoring and materialization via `AVAOffchainAnchorExtension` |
| **L2 — On-chain decision extension** | Read admissible options at a canonical block in the deployed `AVADecisionRegistry` extension. Recheck current options before building unsigned `choose` calldata for the caller to submit. | `AvaDecisionAgent.advise`, `AvaDecisionAgent.buildCommand`, `parseAdvice`, `linkAdvice` |

See [Where to record an action](offchain-substrate.md).

## Choose a provider

Start with a provider that supports your input and batch size. Use a local chat adapter for a local model, a hosted adapter for its supported API, or `localDecisionEngine` for a dedicated engine callback. Use tiers for escalation or a committee for quorum. Check where the probabilities come from before setting thresholds.

For OpenAI, Anthropic and Gemini, supply a `client` or `create` callback, or use the built-in HTTP transport. With an `apiKey`, the transport uses the provider’s default endpoint unless you override `baseUrl`. You can set custom `headers` and `timeoutMs`. Before calling a provider, the SDK checks that it supports the input types and any `systemInstructions`.

Use `maxRetries` (0 to 5) and `retryBaseDelayMs` to control retries. The transport retries network errors and HTTP 408, 429, 502, 503, 504 and 529. It honours `Retry-After` within the timeout budget. A response over 8 MiB is cancelled without retry.

| Provider | Adapter | Questions per batch | Probability source |
| --- | --- | --- | --- |
| OpenAI Decisions | `openAIDecisionsProvider` | 1–400 | Provider |
| Anthropic Messages | `anthropicDecisions` | 1–8 | Self-reported |
| Gemini Decisions | `geminiDecisionsProvider` | 1–1,000 | Provider |
| Jev and structured engines | `jevDecisions` / `structuredEngineDecisions` | 1–256 | Provider |
| Local chat | `ollamaDecisions`, `openAICompatibleDecisions` | 1–64 | Self-reported |
| Dedicated engine | `localDecisionEngine` | 1–256 | Provider |

### Inputs and transport

All six families accept text and JSON. Check the model's capabilities before passing an image or other media. The provider interface reports its probability capabilities. Evaluate calibration on your own cases before setting a threshold.

- **OpenAI Decisions** (`gpt-6-luna`) accepts images. `systemInstructions` use the `developer` role and support `promptCacheBreakpoint`. The HTTP adapter uses `POST /v1/decisions`.
- **Anthropic Messages** accepts images and PDF (`mediaMimeTypes: ['application/pdf']`, `gsMediaUris: false`). The adapter uses native `output_config.format` and sets ephemeral `cache_control` on explicit system, text and image breakpoints. Its eight-question limit follows the 16-union grammar cap. The HTTP adapter uses `POST /v1/messages`.
- **Gemini Decisions** (`gemini-decision-1`) accepts images, PDF, audio and video via `media`, including `gs://` URIs, and does not accept `systemInstructions`. The HTTP adapter uses `POST /v1beta/decisions`.
- **Jev and structured engines** accept native JSON `state`. Supply a `systemOne` or `evaluate` callback, or use HTTP. `jevDecisions` uses `POST /v1/systemone` with `apiKey` and an optional `baseUrl` override. `structuredEngineDecisions` requires a base URL and defaults to `/systemone`. These adapters and Gemini encode predicates as `noul`.
- **Local chat** supports Ollama, vLLM, llama.cpp and LM Studio through `chat` or `create` callbacks or a `baseUrl`. Ollama uses base64 images and `127.0.0.1:11434/api/chat`. OpenAI-compatible servers use `image_url` and `/chat/completions`. Both use the `system` role.
- **Dedicated engines** accept native JSON `state` through an `evaluate` callback. `localDecisionEngine` checks that the response identifies the configured `servedModel`. [Try a local fixture](../packages/ava-agent-sdk/README.md#offline-check).

### Provider-specific settings

- For Gemini, pass `geminiDecisionsProvider(options)` to `AvaDecisionAgent.advise` or `AvaDecisionEvaluator.evaluate`. Existing text-only callers can use `geminiChoices` for one question through `ChoiceProvider`.
- With `ollamaDecisions`, pass `think: false` to disable thinking on models that support it, such as `qwen3` and `deepseek-r1`. Omit `think` on models such as `qwen2.5` and `llama3` that may reject the field with HTTP 400.
- With `openAICompatibleDecisions`, the default is `temperature: 0`. For models such as `o3` and `o4-mini`, set `temperature: null` to omit the field. You can also supply `reasoningEffort`.
  - To override a short output limit, use either `maxTokens` or `maxCompletionTokens`. Both take integers of at least 64. Choose the field the server expects.
  - An empty answer with `finish_reason: 'content_filter'` maps to `provider_refusal`.
  - Use `allowInsecureHttp: true` only for a private LAN or Docker endpoint where you intend to use `http://`.

## Questions and abstention

A batch shares one input. Use `predicate` for yes or no, `choice` for 2–255 alternatives, or `score` for 2–255 ordered levels with optional numeric values.

- Set `predicateThresholds: { rejectAtMost, acceptAtLeast }` to decide a predicate from its probability. Values at or below `rejectAtMost` resolve to false. Values at or above `acceptAtLeast` resolve to true. Values between the two yield `uncertain_predicate`.
- Set `minimumConfidence` for any question type. Set `minimumMargin` for choice and score questions. The margin is the gap between the two highest reported option or level probabilities. Below-threshold values yield `low_confidence` or `low_margin`. Required confidence or probabilities that are missing yield `missing_confidence` or `missing_probabilities`.
- Use `questionPolicies` to override policy fields by question name. For example, `{ rubric: { minimumMargin: null } }` clears only the inherited margin for `rubric`. Omitted fields inherit batch values.
- Handle `provider_refusal` and `provider_abstained` explicitly. An abstention leaves the next step to the application. Do not treat it as a negative answer.

The SDK runs in browsers and Node without vendor SDKs or environment lookups. Keep provider credentials and signing keys in the host's trusted environment.

## Evaluate questions and sign a receipt

This example uses live providers and assumes the application supplies the identifiers, signer and service credentials. For a self-contained run, start with the [offline walkthrough](#start-offline).

The tiered provider tries tiers in order and sends unresolved questions to later tiers that can handle the input. Pass the same policy object to `tieredDecisionProvider` and `AvaDecisionEvaluator.evaluate` so routing and final assessment apply the same thresholds. Declaring questions `as const` narrows the result and checks `questionPolicies` keys at compile time.

The example starts with local Ollama and uses `OPENAI_API_KEY` for the second tier. The policy requires at least 0.85 confidence and applies these rules by question.

| Question | What the evaluator needs |
| --- | --- |
| `eligible` | A probability at or below 0.2 or at or above 0.8. A missing or intermediate value leaves the question unresolved. |
| `route` | A margin of at least 0.2 between the leading options. Ollama reports confidence without per-option probabilities, so this question can pass to the next tier. |
| `rubric` | A score with confidence of at least 0.85. Clearing the margin lets the local answer stand. |

```ts
import {
  AvaDecisionEvaluator,
  ollamaDecisions,
  openAIDecisionsProvider,
  prepareDecisionOffchainReceipt,
  tieredDecisionProvider,
  verifyAssessmentInputCommitment,
} from '@ava-protocol/agent-sdk';
import {
  AvaServiceClient,
  serializeSignedOffchainReceipt,
  signOffchainReceipt,
} from '@ava-protocol/sdk';

const policy = {
  predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
  minimumConfidence: 0.85,
  minimumMargin: 0.2,
  questionPolicies: { rubric: { minimumMargin: null } },
} as const;
const localProvider = ollamaDecisions({ model: 'qwen3:8b', think: false, timeoutMs: 3_000 });
const frontierProvider = openAIDecisionsProvider({
  apiKey: process.env.OPENAI_API_KEY, timeoutMs: 10_000, maxRetries: 2,
});
const provider = tieredDecisionProvider({
  tiers: [localProvider, frontierProvider],
  ...policy,
  escalateOnError: true,
});

const systemInstructions = {
  type: 'text',
  text: 'Evaluate strictly against the declared governance rubric.',
  promptCacheBreakpoint: 'explicit',
} as const;
const input = { type: 'json', data: { milestoneId: 'M-1', verified: true } } as const;
const questions = [
  { type: 'predicate', name: 'eligible', instructions: 'Did all deliverables pass verification?' },
  {
    type: 'choice',
    name: 'route',
    instructions: 'Select the handling route.',
    choices: [
      { value: 'auto_settle', description: 'Settle automatically' },
      { value: 'committee_review', description: 'Escalate to committee' },
    ],
  },
  {
    type: 'score',
    name: 'rubric',
    instructions: 'Rate completeness on 1..3.',
    levels: [
      { label: 'incomplete', value: 1 },
      { label: 'adequate', value: 2 },
      { label: 'complete', value: 3 },
    ],
  },
] as const;

const evaluator = new AvaDecisionEvaluator();
const assessed = await evaluator.evaluate(provider, {
  configurationId: 'workflow.screening.v1',
  systemInstructions,
  input,
  questions,
  ...policy,
});

if (
  assessed.status === 'assessed'
  && verifyAssessmentInputCommitment(assessed.receipt, { input, questions, systemInstructions })
) {
  // Prepare the L1 receipt for off-chain signing.
  const unsigned = prepareDecisionOffchainReceipt(assessed, {
    appId, workflowKey, packageId, roleKey, actionKey, authorityId,
    signer: signer.address, subjectId, uri: 'ipfs://decision-assessment-1',
  });
  const signed = await signOffchainReceipt(signer, { chainId, verifyingContract: offchainAnchor }, unsigned);
  const service = new AvaServiceClient('http://127.0.0.1:8787', bearerToken);
  await service.submitOffchainReceipt(serializeSignedOffchainReceipt(signed));
}
```

### Receipt links and tier failures

The L1 `commitment` is the assessment's `receiptHash`. The L1 `scopeHash` defaults to `receipt.questionsHash` and can be overridden. To link L1 receipts, set `parentReceiptHash` to the prior L1 EIP-712 receipt digest. The assessment's own parent hash links assessments.

A tier that cannot handle the pending input or batch size is skipped with `unsupported_modality` or `batch_limit_exceeded`. At least one tier must support the full initial batch. Set `escalateOnError: true` to allow a later capable tier to handle a batch after `timeout`, `transport_error`, or `invalid_response`. The tier trace records the recovered error.

### Committee decisions (`committeeDecisionProvider`)

Choose at least two providers. The default quorum is `Math.floor(N / 2) + 1` of the configured members. You can raise it up to `N`. Skips and failures never lower it.

- Capable members run in parallel. Too few capable providers is a configuration error. If too few return a vote after failures, the batch fails.
- If a batch has enough votes but no answer reaches quorum on a question, the committee abstains on that question.
- Only members agreeing on the outcome, choice or score level contribute to its averages. The SDK omits confidence or probabilities when the agreeing members lack the corresponding data. Scores stay within the range of contributing values, including on signed scales.
- Inspect `receipt.members` for `voted`, `skipped` and `failed` entries. Both `DecisionAssessmentReceipt` and `AdviceReceipt` preserve nested traces when you combine committees and tiers.

```ts
import {
  anthropicDecisions,
  committeeDecisionProvider,
  geminiDecisionsProvider,
  openAIDecisionsProvider,
} from '@ava-protocol/agent-sdk';

const committee = committeeDecisionProvider({
  members: [
    openAIDecisionsProvider({ apiKey: process.env.OPENAI_API_KEY, timeoutMs: 10_000 }),
    anthropicDecisions({ model: 'claude-sonnet-4-6', apiKey: process.env.ANTHROPIC_API_KEY, timeoutMs: 10_000 }),
    geminiDecisionsProvider({ apiKey: process.env.GEMINI_API_KEY, timeoutMs: 10_000 }),
  ],
  quorum: 2,
});
```

### Hand unresolved questions to another worker

For a separate worker or committee, start with the local provider and policy defined above. On the receiving side, restore the assessment and check the original input. Inherit the batch thresholds and keep overrides only for the questions the follow-up will assess.

```ts
import { linkAssessment, parseAssessment, serializeAssessment, unresolvedQuestions } from '@ava-protocol/agent-sdk';

const initial = await evaluator.evaluate(localProvider, {
  configurationId: 'workflow.screening.step1.v1',
  input, questions, systemInstructions,
  ...policy,
});
const serialized = serializeAssessment(initial);

// The receiving worker uses the original input, questions and instructions.
const restored = parseAssessment(serialized);
if (!verifyAssessmentInputCommitment(restored, { input, questions, systemInstructions })) {
  throw new Error('Follow-up inputs do not match the initial assessment');
}
const remaining = unresolvedQuestions(restored, questions, systemInstructions);
if (remaining.length > 0) {
  const { questionPolicies, ...batchPolicy } = restored.receipt.policy ?? {};
  const remainingNames = new Set(remaining.map(question => question.name));
  const remainingOverrides = Object.fromEntries(
    Object.entries(questionPolicies ?? {}).filter(([name]) => remainingNames.has(name)),
  );
  const followUp = await evaluator.evaluate(frontierProvider, {
    configurationId: 'workflow.screening.step2.v1',
    input, systemInstructions,
    questions: remaining,
    parentReceiptHash: restored.receiptHash,
    ...batchPolicy,
    questionPolicies: remainingOverrides,
  });
  const handoff = linkAssessment(restored, followUp); // Links assessment receipt hashes.
}
```

## Advise on a live request (`AvaDecisionAgent`)

Configure the optional [`AVADecisionRegistry`](../src/extensions/decisions/AVADecisionRegistry.sol) address as `decisions` in `AvaExtensions`. `AvaDecisionAgent.advise` assesses the actor's admissible options at a canonical block. The example uses a `DecisionProvider` for structured input and system instructions. A `ChoiceProvider` accepts a string and omits system instructions. Use `parseAdvice` to check the serialized advice and its digest.

`buildCommand` rechecks the decision context and current options before returning unsigned `choose` calldata. It accepts `{ signal, timeoutMs }`.

For a substantive choice, pass a positive `executionRequestId`. For other choices, pass `0n`. The application reviews, signs and broadcasts the call. A substantive `choose` approves the linked request in the same transaction. The executor still has to consume that approval.

```ts
import { AvaDecisionAgent, parseAdvice, serializeAdvice } from '@ava-protocol/agent-sdk';

const agent = new AvaDecisionAgent(extensions, actor);
const advice = await agent.advise(publicClient, requestId, decisionProvider, {
  configurationId: 'l2.allocation-advice.v1',
  systemInstructions: { type: 'text', text: 'Apply AVA allocation rules strictly.', promptCacheBreakpoint: 'explicit' },
  instructions: 'Choose the admissible option supported by the verified evidence.',
  input: { type: 'json', data: verifiedRecord },
  descriptions: optionDescriptions,
  minimumConfidence: 0.8,
  minimumMargin: 0.2,
  adviceVersion: 'ava.agent-advice.v2',
});

if (advice.status === 'recommended') {
  const verified = parseAdvice(serializeAdvice(advice));
  const unsignedCall = await agent.buildCommand(publicClient, verified, executionRequestId);
  // Caller signs and submits `unsignedCall` ({ to, data }) via wallet / AvaTransactionFlow.
}
```

## What to check before signing

- Use `verifyAssessmentInputCommitment(assessedOrReceipt, { input, questions, systemInstructions })` to check that the specified inputs match the assessment's commitments. This check covers the inputs. To assess the answer's merits, apply the application's own review rules.
- Restore persisted receipts through `parseAssessment` and `parseAdvice` to validate their structure and digests.
- Use `onEvent` for evaluation metadata. The [Agent SDK README](../packages/ava-agent-sdk/README.md) lists the fields and abstention reasons.
- For an application that authorizes a delegate to sign or execute, pass Agent SDK output to a host runtime using the [Scoped AI Agent Delegation](agent-delegation.md) extension via `@ava-protocol/sdk`.

## Runnable examples

- Run the offline walkthrough, local Anvil demos or opt-in OpenAI call in the [Decisions Agent Example](../examples/decisions-agent/README.md).
- After running `npm run build:runtime`, with `OPENAI_API_KEY` set, run the standalone check with `node --import tsx scripts/smoke_openai_decisions.mjs`.
- See the [Agent SDK README](../packages/ava-agent-sdk/README.md) for package exports.
