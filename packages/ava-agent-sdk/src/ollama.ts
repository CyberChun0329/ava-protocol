import type { ChoiceProvider } from './types.js';
import { configError, invalidResponse, isCompleteOllamaChat, isNonEmptyString, isPlainObject } from './decisions-common.js';
import { createChoiceProvider, parseStructuredChoiceObject } from './providers.js';

export interface OllamaChatRequest {
  model: string;
  messages: { role: 'system' | 'user'; content: string }[];
  stream: false;
  format: {
    type: 'object';
    properties: {
      choice: { type: 'string'; enum: string[] };
      confidence: { type: 'number'; minimum: 0; maximum: 1 };
    };
    required: ['choice'];
    additionalProperties: false;
  };
}

/** @deprecated Use `ollamaDecisions` for batched decisions. */
export function ollamaChoices({ model, chat }: {
  model: string;
  chat: (request: OllamaChatRequest, signal?: AbortSignal) => Promise<unknown>;
}): ChoiceProvider {
  if (!isNonEmptyString(model) || typeof chat !== 'function') {
    configError('Ollama provider requires an explicit model and chat callback');
  }

  return createChoiceProvider('ollama', 'Ollama', model, async (question, signal) => {
    const response = await chat({
      model,
      messages: [
        { role: 'system', content: `${question.instructions} Reply with JSON matching the provided schema.` },
        { role: 'user', content: JSON.stringify({ input: question.input, choices: question.choices }) },
      ],
      stream: false,
      format: {
        type: 'object',
        properties: {
          choice: { type: 'string', enum: [...question.choices.map(({ value }) => value), 'abstain'] },
          confidence: { type: 'number', minimum: 0, maximum: 1 },
        },
        required: ['choice'],
        additionalProperties: false,
      },
    }, signal);
    const fail: () => never = () => invalidResponse('Ollama provider failed');
    if (!isCompleteOllamaChat(response)
      || (response.model !== undefined && (typeof response.model !== 'string' || response.model.length === 0))) {
      fail();
    }
    let parsed: unknown;
    try { parsed = JSON.parse(response.message.content); } catch { fail(); }
    // Single-choice Ollama schema requires numeric confidence when present (reject null).
    if (isPlainObject(parsed) && parsed.confidence === null) fail();
    return parseStructuredChoiceObject(
      'Ollama',
      parsed,
      question,
      response.model !== undefined ? { servedModel: response.model } : {},
      'Ollama provider failed',
    );
  });
}
