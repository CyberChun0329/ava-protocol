import { createStructuredEngineChoices, type StructuredEngineChoiceRequest } from './providers.js';
import type { ChoiceProvider } from './types.js';
import { configError, invalidResponse, isNonEmptyString } from './decisions-common.js';

/** Local structured-choice engines accept plain text state and return the caller's AVA option keys. */
export interface LocalChoiceEngineRequest {
  state: string;
  questions: StructuredEngineChoiceRequest['questions'];
}

/** @deprecated Use LocalChoiceEngineRequest. Retained for backward compatibility. */
export type LocalSystemOneRequest = LocalChoiceEngineRequest;

function createLocalChoiceEngine(
  id: string,
  displayName: string,
  model: string,
  servedModel: string,
  evaluate: (request: LocalChoiceEngineRequest, signal?: AbortSignal) => Promise<unknown>,
  callbackError: string,
): ChoiceProvider {
  if (!isNonEmptyString(id) || !isNonEmptyString(servedModel)) {
    configError('Local provider requires explicit engine identity');
  }
  if (!isNonEmptyString(model) || typeof evaluate !== 'function') configError(callbackError);
  return createStructuredEngineChoices(id, displayName, model, async (request, signal) => {
    const response = await evaluate({ state: request.state.input, questions: request.questions }, signal);
    if (typeof response !== 'object' || response === null || !('model' in response)
      || response.model !== servedModel) {
      invalidResponse('Unexpected local served model');
    }
    return response;
  });
}

/** @deprecated Use `localDecisionEngine` for batched decisions. */
export function localChoiceEngine({ id, model, servedModel, evaluate }: {
  id: string;
  model: string;
  servedModel: string;
  evaluate: (request: LocalChoiceEngineRequest, signal?: AbortSignal) => Promise<unknown>;
}): ChoiceProvider {
  return createLocalChoiceEngine(
    id, 'Local choice', model, servedModel, evaluate,
    'Local provider requires an explicit model and evaluate callback',
  );
}

/** @deprecated Use localChoiceEngine. Retained for backward compatibility. */
export function localSystemOneChoices({ id, model, servedModel, systemOne }: {
  id: string;
  model: string;
  servedModel: string;
  systemOne: (request: LocalSystemOneRequest, signal?: AbortSignal) => Promise<unknown>;
}): ChoiceProvider {
  return createLocalChoiceEngine(
    id, 'Local System One', model, servedModel, systemOne,
    'Local System One provider requires an explicit model and systemOne callback',
  );
}
