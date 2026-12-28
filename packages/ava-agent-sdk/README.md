# AVA Protocol Agent SDK

Evaluate declared predicates, choices and scores with `AvaDecisionEvaluator`. Use `AvaDecisionAgent` to check admissible options against a deployed decision registry and prepare unsigned calldata. The ESM package runs in browsers and on Node.js 24 or newer. Built-in HTTP adapters cap responses at 8 MiB and support direct HTTP calls without vendor SDKs.

[Run an offline check](#offline-check) · [Evaluate with a provider](#quickstart) · [Choose a provider or committee](#entry-points) · [Handle abstention](#when-a-question-stays-open)

## Install

```sh
npm install ./ava-protocol-sdk-0.3.0.tgz ./ava-protocol-agent-sdk-0.3.0.tgz
```

The host application supplies credentials, chooses what to disclose and controls signing and transaction submission.

## Offline check

Run this file as `node check.mjs` after installation. A fixture answers one question so you can test the adapter without a network request, a model or an API key.

```js
import assert from 'node:assert/strict';
import { localDecisionEngine } from '@ava-protocol/agent-sdk';

const provider = localDecisionEngine({
  id: 'inspection-fixture',
  model: 'inspection-v1',
  servedModel: 'inspection-v1',
  evaluate: async () => ({
    model: 'inspection-v1',
    // `noul` is the keyed-engine wire type and true probability (0..1) for a predicate.
    answers: { complete: { type: 'noul', noul: 0.96, confidence: 0.96 } },
  }),
});

const result = await provider.evaluate({
  input: 'The inspector recorded the completed repair.',
  questions: [{ type: 'predicate', name: 'complete', instructions: 'Is the repair complete?' }],
});
assert.equal(result.answers.complete.kind, 'predicate');
console.log(result.servedModel);
```

Expect `inspection-v1`. This checks the provider response format. An application still needs to apply its policy and check authority before it acts.

## Quickstart

Set `OPENAI_API_KEY` in the Node.js host to run this example.

```ts
import {
  AvaDecisionEvaluator,
  openAIDecisionsProvider,
} from '@ava-protocol/agent-sdk';

const provider = openAIDecisionsProvider({
  apiKey: process.env.OPENAI_API_KEY,
  timeoutMs: 10_000,
  maxRetries: 2,
});
const evaluator = new AvaDecisionEvaluator();

const assessed = await evaluator.evaluate(provider, {
  configurationId: 'workflow-screening.v1',
  systemInstructions: {
    type: 'text',
    text: 'A session qualifies if it is marked complete and lasted at least 50 minutes. Use committee review if either fact is unclear.',
    promptCacheBreakpoint: 'explicit',
  },
  input: { type: 'json', data: { claim: 'Completed session', minutes: 60 } },
  questions: [
    { type: 'predicate', name: 'eligible', instructions: 'Does the session qualify?' },
    {
      type: 'choice',
      name: 'route',
      instructions: 'Recommend standard settlement only for a qualifying session. Otherwise choose committee review.',
      choices: [
        { value: 'auto_settle', description: 'Settle under standard schedule' },
        { value: 'committee_review', description: 'Escalate to committee review' },
      ],
    },
  ] as const,
  predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
  minimumConfidence: 0.8,
  minimumMargin: 0.2,
});
```

Here, `eligible` resolves to true at a reported probability of 0.8 or above and false at 0.2 or below. Between those limits the evaluator abstains. Both questions must also meet the confidence threshold. For `route` the two highest probabilities must differ by at least 0.2. A recommendation leaves the decision and signing authority with the application’s authorised actors.

Use `questionPolicies` to override a field for one question. Set the field to `null` to clear its inherited value. For tiered evaluation, pass the same policy to the tiered provider and the evaluator.

## Entry points

| Area | Exports |
| --- | --- |
| **Off-chain evaluation and receipts** | `AvaDecisionEvaluator`, `verifyAssessmentInputCommitment`, `serializeAssessment`, `parseAssessment`, `unresolvedQuestions`, `linkAssessment`, `prepareDecisionOffchainReceipt` |
| **On-chain decision advice** | `AvaDecisionAgent`, `verifyAdviceInputCommitment`, `serializeAdvice`, `parseAdvice`, `linkAdvice` |
| **Provider adapters** | `openAIDecisionsProvider`, `anthropicDecisions`, `geminiDecisionsProvider`, `geminiChoices`, `jevDecisions`, `structuredEngineDecisions`, `ollamaDecisions`, `openAICompatibleDecisions` (supports `maxTokens` or `maxCompletionTokens` for reasoning models), `localDecisionEngine` |
| **Composition** | `tieredDecisionProvider` (escalation in provider order), `committeeDecisionProvider` (strict-majority quorum) |
| **Legacy single-choice** | `openAIDecisions`, `openAIChoices`, `openAIChatChoices`, `openAIResponsesChoices`, `anthropicChoices`, `ollamaChoices`, `structuredEngineChoices`, `jevChoices`, `localChoiceEngine` |

Use `parseAssessment` or `parseAdvice` to restore a saved record. To verify its input commitment, keep the original input and instructions with the question batch or choice labels and descriptions. The host applies its own rules for accepting the resulting assessment or recommendation.

## Telemetry, Abstention & Errors

- Pass `onEvent` to `AvaDecisionEvaluator` or `AvaDecisionAgent` to observe metadata such as provider, model, configured evaluation ID, duration, outcome and usage. Assessment events can include question and abstention counts and details of degraded tiers or failed committee members.
- Handle abstention reasons from the provider (`provider_refusal`, `provider_abstained`) or from the SDK's checks (`insufficient_options`, `low_confidence`, `missing_confidence`, `low_margin`, `missing_probabilities`, `uncertain_predicate`).
- Check `AvaAgentError.code` for `cancelled`, `timeout`, `transport_error`, `invalid_response`, `invalid_configuration` or `invalid_advice`.
- The OpenAI chat adapters treat `content_filter` as a refusal. The OpenAI chat, Ollama and Anthropic adapters reject explicitly truncated output with `invalid_response` even when the JSON parses. The legacy OpenAI Responses adapter accepts a status field only if it reads `completed`.
- The built-in HTTP adapters discard late responses after cancellation. Waiting for stream cleanup does not delay a retry or an error response.

## When a question stays open

Use `unresolvedQuestions` to select what still needs a decision. The host can wait, ask a person or route those questions to another provider. Keep the first result. Use `linkAssessment` to tie a follow-up assessment to it, or `linkAdvice` for advice on a live request.

If the host accepts a recommendation, check the actor's mandate and the currently admissible choices before signing. A linked follow-up adds history. It grants no authority.

## License

Apache-2.0 (see `LICENSE` and `NOTICE`).
