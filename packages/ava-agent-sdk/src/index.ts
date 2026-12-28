import { isAddress, toHex, zeroAddress, type Hex, type PublicClient } from 'viem';
import { DecisionKind, decisionsAbi, readContractsCanonical, withCanonicalSnapshot, type AvaCall, type AvaExtensions } from '@ava-protocol/sdk';
import type {
  AdviceReceipt,
  AgentActor,
  AgentInput,
  AgentOptions,
  ChoiceAnswer,
  ChoiceProvider,
  DecisionAdvice,
  DecisionInput,
  DecisionInputTextPart,
  DecisionMemberTrace,
  DecisionProvider,
  DecisionSnapshot,
  DecisionTierTrace,
  DecisionUsage,
  ProviderAbstentionReason,
} from './types.js';
import { AvaAgentError, providerFailure } from './errors.js';
import {
  adviceReceiptHash,
  adviceSnapshotHash,
  digestForVersion,
  jsonDigest,
  validateAndNormalizeAdvice,
} from './history.js';
import {
  BYTES32_HEX,
  MAX_UINT256,
  VALID_PROVIDER_ABSTENTION_REASONS,
  assertValidOptionalMeta,
  computeTopMargin,
  configError,
  countTraceDegradation,
  emitSafeTelemetry,
  evaluatePolicyAbstention,
  evaluateSingleChoiceBatch,
  invalidAdvice,
  invalidResponse,
  isDecisionProvider,
  isNonEmptyString,
  isNonZeroBytes32,
  isObject,
  isPlainObject,
  isValidConfidence,
  normalizeCommittedDecisionInput,
  nowMs,
  raceWithAbort,
  remainingBudgetMs,
  runWithAgentTelemetry,
  runWithTimeout,
  skipReasonForProvider,
  validateChoiceAndProbabilities,
  validateSystemInstructions,
  validateTimeoutMs,
} from './decisions-common.js';
export * from './types.js';
export {
  asChoiceProvider,
  assertSupportedModalities,
  computeTopMargin,
  validateDecisionBatchRequest,
  type DecisionValidationOptions,
} from './decisions-common.js';
export {
  openAIDecisionsProvider,
  geminiDecisionsProvider,
  geminiChoices,
  structuredEngineDecisions,
  jevDecisions,
  ollamaDecisions,
  openAICompatibleDecisions,
  anthropicDecisions,
  localDecisionEngine,
  type OpenAIPromptCacheBreakpoint,
  type OpenAIDecisionInputPart,
  type OpenAIDecisionInputMessage,
  type OpenAIDecisionQuestionParam,
  type OpenAIDecisionCreateRequest,
  type OpenAIDecisionsProviderOptions,
  type KeyedEngineQuestion,
  type GeminiDecisionMediaBlockType,
  type GeminiDecisionInputPart,
  type GeminiDecisionCreateRequest,
  type GeminiDecisionsProviderOptions,
  type StructuredEngineDecisionRequest,
  type StructuredEngineDecisionsOptions,
  type JevDecisionsOptions,
  type OllamaDecisionChatRequest,
  type OllamaDecisionsOptions,
  type ReasoningEffort,
  type OpenAICompatibleDecisionRequest,
  type OpenAICompatibleDecisionsOptions,
  type AnthropicCacheControl,
  type AnthropicSystemTextBlock,
  type AnthropicDecisionContentBlock,
  type AnthropicDecisionRequest,
  type AnthropicDecisionsOptions,
  type LocalDecisionEngineRequest,
} from './decisions-providers.js';
export {
  openAIChoices,
  openAIDecisions,
  openAIChatChoices,
  openAIResponsesChoices,
  anthropicChoices,
  structuredEngineChoices,
  jevChoices,
  type OpenAIChoiceRequest,
  type OpenAIChatChoiceRequest,
  type OpenAIResponsesChoiceRequest,
  type AnthropicChoiceRequest,
  type StructuredChoiceJsonSchema,
  type StructuredEngineChoiceRequest,
  type JevChoiceRequest,
} from './providers.js';
export {
  AvaDecisionEvaluator,
  assessmentReceiptHash,
  verifyAssessmentInputCommitment,
  unresolvedQuestions,
  linkAssessment,
  serializeAssessment,
  parseAssessment,
  tieredDecisionProvider,
  committeeDecisionProvider,
  prepareDecisionOffchainReceipt,
  type TieredDecisionProviderOptions,
  type CommitteeDecisionProviderOptions,
} from './evaluator.js';
export { AvaAgentError, type AgentErrorCode } from './errors.js';
export * from './ollama.js';
export * from './local-systemone.js';
export {
  adviceReceiptHash,
  adviceSnapshotHash,
  canonicalJsonStringify,
  canonicalJsonValue,
  linkAdvice,
  parseAdvice,
  serializeAdvice,
  verifyAdviceInputCommitment,
} from './history.js';

const active = (signal?: AbortSignal) => {
  if (signal?.aborted) throw providerFailure(undefined, signal, 'Agent operation aborted');
};

/** Read admissible options from the decision extension and prepare unsigned calls for recommended choices. */
export class AvaDecisionAgent {
  private readonly actor: AgentActor;
  private readonly onEvent?: (event: import('./types.js').AgentTelemetryEvent) => void;
  constructor(private readonly extensions: AvaExtensions, actor: AgentActor, options: AgentOptions = {}) {
    if (!isObject(actor)) configError('Invalid agent actor');
    const { account, roleKey, authorityId } = actor;
    if (typeof account !== 'string' || !isAddress(account) || account === zeroAddress) {
      configError('Invalid agent account');
    }
    if (typeof roleKey !== 'string' || !BYTES32_HEX.test(roleKey)
      || typeof authorityId !== 'string' || !BYTES32_HEX.test(authorityId)) {
      configError('Invalid agent actor');
    }
    this.actor = { account, roleKey, authorityId };
    this.onEvent = options?.onEvent;
  }

  private async snapshot(client: PublicClient, requestId: bigint, signal?: AbortSignal): Promise<DecisionSnapshot> {
    active(signal);
    const load = async (): Promise<DecisionSnapshot> => {
      const expectedChainId = this.extensions.sdk.deployment.chainId;
      const [chainIdRes, snapshotRes] = await Promise.allSettled([
        client.getChainId(),
        withCanonicalSnapshot(client, async ({ point, blockNumber, blockHash }) => {
          active(signal);
          const contract = this.extensions.decisions(client);
          const [record, options] = (await readContractsCanonical(client, [
            { address: contract.address, abi: decisionsAbi, functionName: 'getRequest', args: [requestId] },
            {
              address: contract.address,
              abi: decisionsAbi,
              functionName: 'getAdmissibleDecisions',
              args: [requestId, this.actor.account, this.actor.roleKey, this.actor.authorityId],
            },
          ], point, this.extensions.sdk.batchOptions)) as [
            Awaited<ReturnType<typeof contract.read.getRequest>>,
            Awaited<ReturnType<typeof contract.read.getAdmissibleDecisions>>,
          ];
          return { chainId: expectedChainId, registry: contract.address, requestId, appId: record.input.appId,
            workflowKey: record.input.workflowKey, packageId: record.input.packageId,
            actor: { ...this.actor }, blockNumber, blockHash,
            supportRevision: record.supportRevision, lastDecisionId: record.lastDecisionId,
            options, contextHash: jsonDigest([expectedChainId, contract.address.toLowerCase(), requestId,
              this.actor.account.toLowerCase(), this.actor.roleKey, this.actor.authorityId, record, options]) };
        }),
      ]);
      if (chainIdRes.status === 'rejected') throw chainIdRes.reason;
      if (chainIdRes.value !== expectedChainId) configError('Agent chain mismatch');
      if (snapshotRes.status === 'rejected') throw snapshotRes.reason;
      return snapshotRes.value;
    };
    return raceWithAbort(signal, load, sig => providerFailure(undefined, sig, 'Agent operation aborted'));
  }

  async advise<TProvider extends ChoiceProvider | DecisionProvider>(
    client: PublicClient,
    requestId: bigint,
    provider: TProvider,
    input: [TProvider] extends [ChoiceProvider]
      ? Omit<AgentInput<string>, 'systemInstructions'>
      : [TProvider] extends [DecisionProvider]
        ? AgentInput<DecisionInput>
        : Omit<AgentInput<string>, 'systemInstructions'>,
  ): Promise<DecisionAdvice> {
    return runWithAgentTelemetry(
      provider,
      input,
      this.onEvent,
      'Invalid agent configuration',
      async ({ providerId, model, configurationId, safeInput, observer, startedAt }) => {
      const {
        instructions,
        systemInstructions: rawSystemInstructions,
        input: material,
        minimumConfidence,
        minimumMargin,
        signal,
        timeoutMs,
        parentReceiptHash,
        adviceVersion = 'ava.agent-advice.v1',
      } = safeInput as unknown as AgentInput<DecisionInput>;
      active(signal);
      if (typeof requestId !== 'bigint' || requestId < 0n || requestId > MAX_UINT256) {
        configError('Invalid requestId');
      }
      if (!isNonEmptyString(configurationId) || !isNonEmptyString(instructions)
        || !isNonEmptyString(providerId) || !isNonEmptyString(model)
        || !isPlainObject(safeInput.descriptions)
        || (adviceVersion !== 'ava.agent-advice.v1' && adviceVersion !== 'ava.agent-advice.v2')
        || (minimumConfidence !== undefined && !isValidConfidence(minimumConfidence))
        || (minimumMargin !== undefined && !isValidConfidence(minimumMargin))
        || (parentReceiptHash !== undefined && !isNonZeroBytes32(parentReceiptHash))) {
        configError('Invalid agent configuration');
      }
      const validatedTimeout = validateTimeoutMs(timeoutMs);
      const validatedSystemInstructions: DecisionInputTextPart | undefined = validateSystemInstructions(rawSystemInstructions);
      const descriptions = { ...(safeInput.descriptions as Readonly<Record<string, string>>) };
      const decisionMode = isDecisionProvider(provider);
      if (!decisionMode && typeof (provider as ChoiceProvider).choose !== 'function') {
        configError('Invalid choice provider');
      }

      // Check provider support and copy the input before the first RPC can yield to the caller.
      let validatedDecisionParts: readonly import('./types.js').DecisionInputPart[] | undefined;
      let committedMaterial: DecisionInput;
      if (decisionMode) {
        committedMaterial = normalizeCommittedDecisionInput(material as DecisionInput);
        validatedDecisionParts = typeof committedMaterial === 'string'
          ? [{ type: 'text', text: committedMaterial }]
          : Array.isArray(committedMaterial)
            ? committedMaterial
            : [committedMaterial as import('./types.js').DecisionInputJsonPart];
        const skipReason = skipReasonForProvider(provider, validatedDecisionParts, validatedSystemInstructions, 1);
        if (skipReason !== undefined) {
          configError(skipReason === 'batch_limit_exceeded'
            ? `${providerId} provider cannot evaluate this decision batch size`
            : `${providerId} provider does not support the supplied input modalities or systemInstructions`);
        }
      } else {
        if (validatedSystemInstructions !== undefined) {
          configError('ChoiceProvider does not support systemInstructions; pass a DecisionProvider');
        }
        if (typeof material !== 'string') {
          configError('ChoiceProvider requires string input; pass a DecisionProvider for JSON or multimodal inputs');
        }
        committedMaterial = material;
      }

      const deadline = validatedTimeout !== undefined ? nowMs() + validatedTimeout : undefined;
      const remainingTimeout = (): number | undefined => {
        if (deadline === undefined || validatedTimeout === undefined) return undefined;
        const remaining = remainingBudgetMs(deadline, validatedTimeout);
        if (remaining <= 0) throw new AvaAgentError('timeout', 'Agent operation timed out');
        return remaining;
      };
      let snapshot: DecisionSnapshot;
      try {
        snapshot = await runWithTimeout(
          signal,
          validatedTimeout,
          effectiveSignal => this.snapshot(client, requestId, effectiveSignal),
          'Agent snapshot failed',
        );
      } catch (error) {
        active(signal);
        throw error;
      }
      active(signal);
      if (snapshot.options.length === 0) {
        emitSafeTelemetry(observer, {
          outcome: 'unavailable', provider: providerId, model, configurationId,
          durationMs: Math.max(0, Date.now() - startedAt),
        });
        return { status: 'unavailable', snapshot };
      }
      const question = {
        input: committedMaterial,
        instructions,
        choices: snapshot.options.map(option => ({ value: option.key, description: descriptions[option.key] })),
        ...(validatedSystemInstructions !== undefined ? { systemInstructions: validatedSystemInstructions } : {}),
      };
      if (!question.choices.every(choice => isNonEmptyString(choice.description))) {
        configError('Invalid agent option descriptions');
      }
      const salt = toHex(globalThis.crypto.getRandomValues(new Uint8Array(32)));
      const inputCommitment = digestForVersion([salt, question], adviceVersion);
      let answer: ChoiceAnswer;
      let resolvedModel = model;
      let usage: DecisionUsage | undefined;
      let tiers: readonly DecisionTierTrace[] | undefined;
      let members: readonly DecisionMemberTrace[] | undefined;
      active(signal);
      if (decisionMode) {
        if (question.choices.length < 2) {
          answer = { kind: 'abstain', reason: 'insufficient_options' };
        } else {
          const providerTimeout = remainingTimeout();
          try {
            const evaluated = await runWithTimeout(
              signal,
              providerTimeout,
              async (effectiveSignal) => evaluateSingleChoiceBatch(
                provider,
                {
                  input: validatedDecisionParts!,
                  instructions,
                  choices: question.choices,
                  prevalidatedParts: true,
                  partsAlreadyIsolated: true,
                  ...(validatedSystemInstructions !== undefined ? { systemInstructions: validatedSystemInstructions } : {}),
                },
                effectiveSignal,
              ),
              'Agent decision provider failed',
            );
            answer = evaluated.answer;
            if (evaluated.model !== undefined) resolvedModel = evaluated.model;
            usage = evaluated.usage;
            tiers = evaluated.tiers;
            members = evaluated.members;
          } catch (error) {
            active(signal);
            throw providerFailure(error, signal, 'Agent decision provider failed');
          }
        }
      } else {
        const providerTimeout = remainingTimeout();
        try {
          answer = await runWithTimeout(
            signal,
            providerTimeout,
            async (effectiveSignal) => (provider as ChoiceProvider).choose(
              { input: committedMaterial as string, instructions, choices: question.choices },
              effectiveSignal,
            ),
            'Agent choice provider failed',
          );
        } catch (error) {
          active(signal);
          throw providerFailure(error, signal, 'Agent choice provider failed');
        }
      }
      active(signal);
      let probabilities: Readonly<Record<string, number>> | undefined;
      if (decisionMode) {
        if (answer.kind === 'choice') probabilities = answer.probabilities;
      } else {
        if (!isPlainObject(answer) || (answer.kind !== 'choice' && answer.kind !== 'abstain')) invalidResponse('Invalid provider answer');
        const allowedKeys = new Set<string>(snapshot.options.map(option => option.key));
        if (answer.kind === 'choice') {
          if (answer.confidence !== undefined && !isValidConfidence(answer.confidence)) {
            invalidResponse('Invalid provider choice or confidence');
          }
          ({ probabilities } = validateChoiceAndProbabilities(answer.choice, answer.probabilities, allowedKeys, {
            invalidChoiceMessage: 'Invalid provider choice or confidence',
            invalidProbabilitiesMessage: `${providerId} provider returned invalid probability map`,
            contradictoryMessage: `${providerId} provider returned contradictory choice and probabilities`,
          }));
        }
        assertValidOptionalMeta(answer as unknown as Record<string, unknown>, 'invalid_response', 'Invalid provider metadata');
        if (answer.kind === 'abstain' && answer.reason !== undefined
            && !VALID_PROVIDER_ABSTENTION_REASONS.has(answer.reason as ProviderAbstentionReason)) {
          invalidResponse('Invalid provider abstention reason');
        }
      }
      const margin = answer.kind === 'choice' ? computeTopMargin(probabilities, snapshot.options.length) : undefined;
      const abstentionReason = answer.kind === 'abstain'
        ? answer.reason ?? 'provider_abstained'
        : evaluatePolicyAbstention({
            kind: 'choice',
            confidence: answer.confidence,
            margin,
            minimumConfidence,
            minimumMargin,
          }).abstentionReason;
      const status = abstentionReason === undefined ? 'recommended' : 'abstained';
      const receipt: AdviceReceipt = { version: adviceVersion, provider: providerId,
        model: resolvedModel, configurationId,
        snapshotHash: adviceSnapshotHash(snapshot, adviceVersion),
        contextHash: snapshot.contextHash, blockHash: snapshot.blockHash, blockNumber: snapshot.blockNumber,
        salt, inputCommitment,
        ...(minimumConfidence !== undefined ? { minimumConfidence } : {}),
        ...(minimumMargin !== undefined ? { minimumMargin } : {}),
        status,
        ...(answer.kind === 'choice' ? {
          choice: answer.choice as Hex,
          ...(answer.confidence !== undefined ? { confidence: answer.confidence } : {}),
          ...(probabilities !== undefined ? { probabilities } : {}),
        } : {}),
        ...(answer.responseId !== undefined ? { responseId: answer.responseId } : {}),
        ...(answer.servedModel !== undefined ? { servedModel: answer.servedModel } : {}),
        ...(abstentionReason !== undefined ? { abstentionReason } : {}),
        ...(tiers !== undefined ? { tiers } : {}),
        ...(members !== undefined ? { members } : {}),
        ...(parentReceiptHash !== undefined ? { parentReceiptHash } : {}) };
      const { degradedTiers, failedMembers } = countTraceDegradation(tiers, members);
      emitSafeTelemetry(observer, {
        outcome: status,
        provider: providerId,
        model: resolvedModel,
        ...(answer.servedModel !== undefined ? { servedModel: answer.servedModel } : {}),
        configurationId,
        durationMs: Math.max(0, Date.now() - startedAt),
        ...(abstentionReason !== undefined ? { abstentionReason } : {}),
        ...(usage !== undefined ? { usage: { ...usage } } : {}),
        ...(degradedTiers > 0 ? { degradedTiers } : {}),
        ...(failedMembers > 0 ? { failedMembers } : {}),
      });
      if (status === 'abstained') return { status, snapshot, receipt, ...(usage !== undefined ? { usage } : {}) };
      return { status: 'recommended', snapshot, receipt, reasonHash: adviceReceiptHash(receipt), ...(usage !== undefined ? { usage } : {}) };
    });
  }

  /** Recheck the advice against current decision context and return unsigned choose calldata. */
  async buildCommand(
    client: PublicClient,
    advice: DecisionAdvice,
    executionRequestId: bigint,
    options?: { readonly signal?: AbortSignal; readonly timeoutMs?: number },
  ): Promise<AvaCall> {
    if (options !== undefined && !isPlainObject(options)) configError('Invalid buildCommand options');
    if (typeof executionRequestId !== 'bigint' || executionRequestId < 0n || executionRequestId > MAX_UINT256) {
      configError('Invalid executionRequestId');
    }
    const signal = options?.signal;
    const validatedTimeout = validateTimeoutMs(options?.timeoutMs);
    active(signal);
    if (!isPlainObject(advice)) invalidAdvice('Invalid agent advice');
    if (advice.status === 'unavailable' || advice.status === 'abstained') {
      invalidAdvice('Agent advice has no actionable choice');
    }
    let validated: DecisionAdvice;
    try {
      validated = validateAndNormalizeAdvice(advice, {
        coerceStrings: false,
        allowUnavailable: false,
        requireSnapshotHash: false,
      });
    } catch (error) {
      if (error instanceof AvaAgentError && error.code === 'invalid_advice') {
        if (error.message === 'Advice receipt does not match snapshot'
          || error.message === 'Advice snapshotHash mismatch'
          || error.message === 'Advice reasonHash mismatch') {
          invalidAdvice('Stale or modified agent advice');
        }
      }
      throw error;
    }
    if (validated.status !== 'recommended') invalidAdvice('Agent advice has no actionable choice');
    const { chainId, registry, actor: snapActor, requestId, contextHash } = validated.snapshot;
    const expectedRegistry = this.extensions.addresses?.decisions;
    if (
      chainId !== this.extensions.sdk.deployment.chainId
      || (expectedRegistry !== undefined && registry.toLowerCase() !== expectedRegistry.toLowerCase())
      || snapActor.account.toLowerCase() !== this.actor.account.toLowerCase()
      || snapActor.roleKey !== this.actor.roleKey
      || snapActor.authorityId !== this.actor.authorityId
    ) {
      invalidAdvice('Stale or modified agent advice');
    }
    const { choice } = validated.receipt;
    const { reasonHash } = validated;
    const current = await runWithTimeout(
      signal,
      validatedTimeout,
      (effectiveSignal) => this.snapshot(client, requestId, effectiveSignal),
      'Agent command snapshot failed',
    );
    active(signal);
    if (current.contextHash !== contextHash) invalidAdvice('Stale or modified agent advice');
    const option = current.options.find(item => item.key === choice);
    if (!option) invalidAdvice('Agent choice is not currently admissible');
    if (option.kind === DecisionKind.Substantive ? executionRequestId <= 0n : executionRequestId !== 0n) {
      invalidAdvice('Execution request does not match decision kind');
    }
    return this.extensions.chooseDecision(current.requestId, option.key, executionRequestId,
      current.lastDecisionId, this.actor, reasonHash);
  }
}
