import type { ChoiceAnswer, ChoiceProvider, ChoiceQuestion } from './types.js';
import {
  chatInterruption,
  configError,
  extractResponseMeta,
  isAnthropicTruncation,
  hasOnlyKeys,
  invalidResponse,
  isNonEmptyString,
  isPlainObject,
  isSafeIntInRange,
  isValidConfidence,
  keySet,
  sanitisedEvaluate,
  validateChoiceAndProbabilities,
} from './decisions-common.js';

const STRUCTURED_CHOICE_KEYS = /*#__PURE__*/ keySet('choice confidence');

export interface OpenAIChoiceRequest {
  model: string;
  input: string;
  questions: {
    type: 'choice';
    name: 'ava_option';
    instructions: string;
    choices: ChoiceQuestion['choices'];
  }[];
}

export interface JevChoiceRequest {
  model: string;
  state: { input: string };
  questions: {
    ava_option: {
      type: 'choice';
      instructions: string;
      criteria: Record<string, string>;
    };
  };
}

export type StructuredEngineChoiceRequest = JevChoiceRequest;

export interface StructuredChoiceJsonSchema {
  type: 'object';
  properties: {
    choice: { type: 'string'; enum: string[] };
    confidence: { type: ['number', 'null']; minimum: 0; maximum: 1 };
  };
  required: ['choice', 'confidence'];
  additionalProperties: false;
}

interface OpenAIStrictChoiceJsonSchema {
  type: 'object';
  properties: {
    choice: { type: 'string'; enum: string[] };
    confidence: { type: ['number', 'null'] };
  };
  required: ['choice', 'confidence'];
  additionalProperties: false;
}

export interface OpenAIChatChoiceRequest {
  model: string;
  messages: { role: 'system' | 'user'; content: string }[];
  response_format: {
    type: 'json_schema';
    json_schema: {
      name: 'ava_choice';
      strict: true;
      schema: OpenAIStrictChoiceJsonSchema;
    };
  };
}

export interface OpenAIResponsesChoiceRequest {
  model: string;
  instructions: string;
  input: string;
  text: {
    format: {
      type: 'json_schema';
      name: 'ava_choice';
      strict: true;
      schema: OpenAIStrictChoiceJsonSchema;
    };
  };
}

export interface AnthropicChoiceRequest {
  model: string;
  max_tokens: number;
  system: string;
  messages: { role: 'user'; content: string }[];
  tools: {
    name: 'ava_choice';
    description: string;
    input_schema: StructuredChoiceJsonSchema;
  }[];
  tool_choice: { type: 'tool'; name: 'ava_choice' };
}

function invalid(provider: string, message = `${provider} provider returned an invalid response`): never {
  invalidResponse(message);
}

export function createChoiceProvider(
  id: string,
  displayName: string,
  model: string,
  run: (question: ChoiceQuestion, signal?: AbortSignal) => Promise<ChoiceAnswer>,
): ChoiceProvider {
  return {
    id,
    model,
    choose(question, signal) {
      return sanitisedEvaluate(displayName, signal, () =>
        question.choices.length < 2
          ? Promise.resolve({ kind: 'abstain', reason: 'insufficient_options' } as const)
          : run(question, signal));
    },
  };
}

function choiceAnswer(
  provider: string,
  response: Record<string, unknown>,
  answer: Record<string, unknown>,
  question: ChoiceQuestion,
): ChoiceAnswer {
  if (answer.type !== 'choice' || !isValidConfidence(answer.confidence)) invalid(provider);
  const allowed = new Set<string>(question.choices.map(({ value }) => value));
  const errMsg = `${provider} provider returned an invalid response`;
  const { choice, probabilities } = validateChoiceAndProbabilities(answer.choice, answer.probabilities, allowed, {
    format: 'map-or-array',
    invalidChoiceMessage: errMsg,
    invalidProbabilitiesMessage: errMsg,
  });
  return {
    kind: 'choice',
    choice,
    confidence: answer.confidence,
    ...(probabilities !== undefined ? { probabilities } : {}),
    ...extractResponseMeta(provider, response, true),
  };
}

function buildChoiceSchema(question: ChoiceQuestion, strict: true): OpenAIStrictChoiceJsonSchema;
function buildChoiceSchema(question: ChoiceQuestion, strict: false): StructuredChoiceJsonSchema;
function buildChoiceSchema(question: ChoiceQuestion, strict: boolean): StructuredChoiceJsonSchema | OpenAIStrictChoiceJsonSchema {
  return {
    type: 'object',
    properties: {
      choice: { type: 'string', enum: [...question.choices.map(({ value }) => value), 'abstain'] },
      confidence: strict ? { type: ['number', 'null'] } : { type: ['number', 'null'], minimum: 0, maximum: 1 },
    },
    required: ['choice', 'confidence'],
    additionalProperties: false,
  } as StructuredChoiceJsonSchema | OpenAIStrictChoiceJsonSchema;
}

export function parseStructuredChoiceObject(
  provider: string,
  parsed: unknown,
  question: ChoiceQuestion,
  metadata: { responseId?: string; servedModel?: string },
  errorMessage?: string,
): ChoiceAnswer {
  if (!isPlainObject(parsed) || !hasOnlyKeys(parsed, STRUCTURED_CHOICE_KEYS)
    || typeof parsed.choice !== 'string') {
    invalid(provider, errorMessage);
  }
  const confidence = parsed.confidence === null ? undefined : parsed.confidence;
  if (confidence !== undefined && !isValidConfidence(confidence)) invalid(provider, errorMessage);
  if (parsed.choice === 'abstain') return { kind: 'abstain', reason: 'provider_abstained', ...metadata };
  if (!question.choices.some(({ value }) => value === parsed.choice)) invalid(provider, errorMessage);
  return {
    kind: 'choice',
    choice: parsed.choice,
    ...(confidence !== undefined ? { confidence } : {}),
    ...metadata,
  };
}

function parseJsonChoice(
  provider: string,
  rawText: unknown,
  question: ChoiceQuestion,
  metadata: { responseId?: string; servedModel?: string },
  errorMessage?: string,
): ChoiceAnswer {
  if (typeof rawText !== 'string') invalid(provider, errorMessage);
  let parsed: unknown;
  try { parsed = JSON.parse(rawText); } catch { invalid(provider, errorMessage); }
  return parseStructuredChoiceObject(provider, parsed, question, metadata, errorMessage);
}

/** @deprecated Use `openAIDecisionsProvider` (supports batch predicate/choice/score, multimodal inputs, and developer `systemInstructions`). Retained for backward compatibility. */
export function openAIChoices({ model, create }: {
  model: string;
  create: (request: OpenAIChoiceRequest, signal?: AbortSignal) => Promise<unknown>;
}): ChoiceProvider {
  if (!isNonEmptyString(model) || typeof create !== 'function') {
    configError('OpenAI provider requires an explicit model and create callback');
  }
  return createChoiceProvider('openai', 'OpenAI', model, async (question, signal) => {
    const response = await create({
      model,
      input: question.input,
      questions: [{
        type: 'choice', name: 'ava_option', instructions: question.instructions,
        choices: question.choices.map(({ value, description }) => ({ value, description })),
      }],
    }, signal);
    if (!isPlainObject(response) || !Array.isArray(response.answers) || response.answers.length !== 1) invalid('OpenAI');
    const answer: unknown = response.answers[0];
    if (!isPlainObject(answer) || answer.name !== 'ava_option') invalid('OpenAI');
    if (answer.type === 'refusal') return { kind: 'abstain', reason: 'provider_refusal', ...extractResponseMeta('OpenAI', response, true) };
    return choiceAnswer('OpenAI', response, answer, question);
  });
}

/** @deprecated Use `openAIDecisionsProvider` for batched decisions. */
export function openAIDecisions({ client, model = 'gpt-6-luna' }: {
  client: { decisions: { create: (request: OpenAIChoiceRequest, options?: { signal?: AbortSignal }) => PromiseLike<unknown> } };
  model?: string;
}): ChoiceProvider {
  if (typeof client?.decisions?.create !== 'function') configError('OpenAI provider requires client.decisions.create');
  return openAIChoices({ model, create: async (request, signal) => client.decisions.create(request, signal ? { signal } : undefined) });
}

export function createStructuredEngineChoices(
  id: string,
  displayName: string,
  model: string,
  evaluate: (request: StructuredEngineChoiceRequest, signal?: AbortSignal) => Promise<unknown>,
): ChoiceProvider {
  return createChoiceProvider(id, displayName, model, async (question, signal) => {
    const response = await evaluate({
      model,
      state: { input: question.input },
      questions: {
        ava_option: {
          type: 'choice', instructions: question.instructions,
          criteria: Object.fromEntries(question.choices.map(({ value, description }) => [value, description])),
        },
      },
    }, signal);
    if (!isPlainObject(response) || !isPlainObject(response.answers)
      || Object.keys(response.answers).length !== 1 || !isPlainObject(response.answers.ava_option)) {
      invalid(displayName);
    }
    return choiceAnswer(displayName, response, response.answers.ava_option, question);
  });
}

/** @deprecated Use `structuredEngineDecisions` for batched decisions. */
export function structuredEngineChoices({ model, evaluate }: {
  model: string;
  evaluate: (request: StructuredEngineChoiceRequest, signal?: AbortSignal) => Promise<unknown>;
}): ChoiceProvider {
  if (!isNonEmptyString(model) || typeof evaluate !== 'function') {
    configError('Structured engine provider requires an explicit model and evaluate callback');
  }
  return createStructuredEngineChoices('structured-engine', 'Structured engine', model, evaluate);
}

/** @deprecated Use `jevDecisions` for batched decisions. */
export function jevChoices({ model, systemOne }: {
  model: string;
  systemOne: (request: JevChoiceRequest, signal?: AbortSignal) => Promise<unknown>;
}): ChoiceProvider {
  if (!isNonEmptyString(model) || typeof systemOne !== 'function') {
    configError('Jev provider requires an explicit model and systemOne callback');
  }
  return createStructuredEngineChoices('jev', 'Jev', model, systemOne);
}

/** @deprecated Use `openAICompatibleDecisions` for batched decisions. */
export function openAIChatChoices({ model, create, id = 'openai-chat' }: {
  model: string;
  create: (request: OpenAIChatChoiceRequest, signal?: AbortSignal) => Promise<unknown>;
  id?: string;
}): ChoiceProvider {
  if (!isNonEmptyString(model) || !isNonEmptyString(id) || typeof create !== 'function') {
    configError('OpenAI Chat provider requires an explicit model and create callback');
  }
  return createChoiceProvider(id, 'OpenAI Chat', model, async (question, signal) => {
    const response = await create({
      model,
      messages: [
        { role: 'system', content: `${question.instructions} Return JSON matching the strict ava_choice schema.` },
        { role: 'user', content: JSON.stringify({ input: question.input, choices: question.choices }) },
      ],
      response_format: {
        type: 'json_schema',
        json_schema: { name: 'ava_choice', strict: true, schema: buildChoiceSchema(question, true) },
      },
    }, signal);
    if (!isPlainObject(response) || !Array.isArray(response.choices) || response.choices.length < 1) invalid('OpenAI Chat');
    const first = response.choices[0];
    if (!isPlainObject(first) || !isPlainObject(first.message)) invalid('OpenAI Chat');
    const metadata = extractResponseMeta('OpenAI Chat', response, true);
    const interruption = chatInterruption(first.finish_reason, first.message.refusal);
    if (interruption === 'refusal') {
      return { kind: 'abstain', reason: 'provider_refusal', ...metadata };
    }
    if (interruption === 'truncated') invalid('OpenAI Chat');
    return parseJsonChoice('OpenAI Chat', first.message.content, question, metadata);
  });
}

/** @deprecated Use `openAIDecisionsProvider` or `openAICompatibleDecisions`. Retained for backward compatibility. */
export function openAIResponsesChoices({ model, create }: {
  model: string;
  create: (request: OpenAIResponsesChoiceRequest, signal?: AbortSignal) => Promise<unknown>;
}): ChoiceProvider {
  if (!isNonEmptyString(model) || typeof create !== 'function') {
    configError('OpenAI Responses provider requires an explicit model and create callback');
  }
  return createChoiceProvider('openai-responses', 'OpenAI Responses', model, async (question, signal) => {
    const response = await create({
      model,
      instructions: `${question.instructions} Return JSON matching the strict ava_choice schema.`,
      input: JSON.stringify({ input: question.input, choices: question.choices }),
      text: {
        format: { type: 'json_schema', name: 'ava_choice', strict: true, schema: buildChoiceSchema(question, true) },
      },
    }, signal);
    if (!isPlainObject(response) || (response.status !== undefined && response.status !== 'completed')) {
      invalid('OpenAI Responses');
    }
    const metadata = extractResponseMeta('OpenAI Responses', response, true);
    const hasTopLevelText = typeof response.output_text === 'string';
    const textParts: string[] = [];
    if (Array.isArray(response.output)) {
      for (const item of response.output) {
        if (!isPlainObject(item) || !Array.isArray(item.content)) continue;
        for (const part of item.content) {
          if (!isPlainObject(part)) continue;
          if (part.type === 'refusal') return { kind: 'abstain', reason: 'provider_refusal', ...metadata };
          if (!hasTopLevelText && part.type === 'output_text' && typeof part.text === 'string') textParts.push(part.text);
        }
      }
    }
    const rawText = hasTopLevelText
      ? (response.output_text as string)
      : (textParts.length > 0 ? textParts.join('') : undefined);
    return parseJsonChoice('OpenAI Responses', rawText, question, metadata);
  });
}

/** @deprecated Use `anthropicDecisions` (native `output_config.format` `DecisionProvider`). Retained for backward compatibility. */
export function anthropicChoices({ model, create, maxTokens = 256 }: {
  model: string;
  create: (request: AnthropicChoiceRequest, signal?: AbortSignal) => Promise<unknown>;
  maxTokens?: number;
}): ChoiceProvider {
  if (!isNonEmptyString(model) || !isSafeIntInRange(maxTokens, 16) || typeof create !== 'function') {
    configError('Anthropic provider requires an explicit model and valid maxTokens');
  }
  return createChoiceProvider('anthropic', 'Anthropic', model, async (question, signal) => {
    const response = await create({
      model,
      max_tokens: maxTokens,
      system: question.instructions,
      messages: [{ role: 'user', content: JSON.stringify({ input: question.input, choices: question.choices }) }],
      tools: [{
        name: 'ava_choice',
        description: 'Select exactly one supplied AVA decision option or abstain.',
        input_schema: buildChoiceSchema(question, false),
      }],
      tool_choice: { type: 'tool', name: 'ava_choice' },
    }, signal);
    if (!isPlainObject(response) || !Array.isArray(response.content)) invalid('Anthropic');
    const metadata = extractResponseMeta('Anthropic', response, true);
    if (response.stop_reason === 'refusal') return { kind: 'abstain', reason: 'provider_refusal', ...metadata };
    if (isAnthropicTruncation(response.stop_reason)) invalid('Anthropic');
    const toolUses = response.content.filter(item => isPlainObject(item) && item.type === 'tool_use' && item.name === 'ava_choice');
    if (toolUses.length !== 1 || !isPlainObject(toolUses[0])) invalid('Anthropic');
    return parseStructuredChoiceObject('Anthropic', toolUses[0].input, question, metadata);
  });
}
