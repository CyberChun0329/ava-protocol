import type { Address, Hex } from 'viem';
import type { Authority, OffchainReceiptKindValue } from '@ava-protocol/sdk';

export interface AgentActor extends Authority { account: Address }
export interface ChoiceQuestion {
  input: string;
  instructions: string;
  choices: { value: Hex; description: string }[];
}
export type ProviderAbstentionReason = 'insufficient_options' | 'provider_refusal' | 'provider_abstained';
export type AbstentionReason =
  | ProviderAbstentionReason
  | 'low_confidence'
  | 'missing_confidence'
  | 'low_margin'
  | 'missing_probabilities'
  | 'uncertain_predicate';
export type ChoiceAnswer =
  | {
      kind: 'choice';
      choice: string;
      confidence?: number;
      probabilities?: Readonly<Record<string, number>>;
      responseId?: string;
      servedModel?: string;
    }
  | { kind: 'abstain'; reason?: ProviderAbstentionReason; responseId?: string; servedModel?: string };
/** Single-choice provider. The caller supplies credentials and configures the client. */
export interface ChoiceProvider {
  readonly id: string;
  readonly model: string;
  choose(question: ChoiceQuestion, signal?: AbortSignal): Promise<ChoiceAnswer>;
}
export type AdviceReceiptVersion = 'ava.agent-advice.v1' | 'ava.agent-advice.v2';
export interface AgentTelemetryEvent {
  readonly outcome: 'recommended' | 'abstained' | 'unavailable' | 'error';
  readonly provider: string;
  readonly model: string;
  readonly servedModel?: string;
  readonly configurationId: string;
  readonly durationMs: number;
  readonly errorCode?: 'cancelled' | 'timeout' | 'transport_error' | 'invalid_response' | 'invalid_configuration' | 'invalid_advice';
  readonly abstentionReason?: AbstentionReason;
  readonly usage?: DecisionUsage;
  readonly assessmentStatus?: 'assessed' | 'partial' | 'abstained';
  readonly questionCount?: number;
  readonly abstainedCount?: number;
  readonly degradedTiers?: number;
  readonly failedMembers?: number;
}
export interface AgentOptions {
  /** Receives metadata such as the configured provider ID, model, duration and SDK error code. */
  readonly onEvent?: (event: AgentTelemetryEvent) => void;
}
export interface AgentInput<TInput extends DecisionInput = string> {
  configurationId: string;
  instructions: string;
  /** System or developer instructions supplied separately from the input. Requires a supporting DecisionProvider. */
  systemInstructions?: string | DecisionInputTextPart;
  /** Input the application has authorised for disclosure. Accepted modalities depend on the provider. */
  input: TInput;
  descriptions: Readonly<Record<string, string>>;
  minimumConfidence?: number;
  /** Minimum gap between the two highest choice probabilities. A required gap with missing probabilities yields abstention. */
  minimumMargin?: number;
  signal?: AbortSignal;
  /** Optional per-call timeout in milliseconds (1..2_147_483_647). */
  timeoutMs?: number;
  /** Optional off-chain parent receipt hash for provenance chaining. */
  parentReceiptHash?: Hex;
  /** Defaults to 'ava.agent-advice.v1'. Version 'ava.agent-advice.v2' sorts keys in the commitment JSON. */
  adviceVersion?: AdviceReceiptVersion;
  /** Optional per-call sanitized telemetry hook (takes precedence over constructor options.onEvent). */
  onEvent?: (event: AgentTelemetryEvent) => void;
}
export interface DecisionOption {
  key: Hex;
  kind: number;
  actionKey: Hex;
  parametersHash: Hex;
  notBefore: bigint;
  conditionsHash: Hex;
}
export interface DecisionSnapshot {
  chainId: number;
  registry: Address;
  requestId: bigint;
  appId: Hex;
  workflowKey: Hex;
  packageId: bigint;
  actor: AgentActor;
  blockNumber: bigint;
  blockHash: Hex;
  supportRevision: bigint;
  lastDecisionId: bigint;
  options: readonly DecisionOption[];
  contextHash: Hex;
}
export interface AdviceReceipt {
  version: AdviceReceiptVersion;
  provider: string;
  model: string;
  configurationId: string;
  /** Digest of the public snapshot. Older v1 receipts may omit this field. */
  snapshotHash?: Hex;
  contextHash: Hex;
  blockHash: Hex;
  blockNumber: bigint;
  salt: Hex;
  inputCommitment: Hex;
  minimumConfidence?: number;
  minimumMargin?: number;
  status: 'recommended' | 'abstained';
  choice?: Hex;
  confidence?: number;
  probabilities?: Readonly<Record<string, number>>;
  responseId?: string;
  servedModel?: string;
  abstentionReason?: AbstentionReason;
  tiers?: readonly DecisionTierTrace[];
  members?: readonly DecisionMemberTrace[];
  parentReceiptHash?: Hex;
}
export interface AdviceHandoff {
  version: 'ava.agent-handoff.v1';
  previousReceiptHash: Hex;
  nextReceiptHash: Hex;
}
export type DecisionAdvice =
  | { status: 'unavailable'; snapshot: DecisionSnapshot }
  | { status: 'abstained'; snapshot: DecisionSnapshot; receipt: AdviceReceipt; usage?: DecisionUsage }
  | { status: 'recommended'; snapshot: DecisionSnapshot; receipt: AdviceReceipt; reasonHash: Hex; usage?: DecisionUsage };

/* -------------------------------------------------------------------------- */
/* Batched predicate, choice and score questions                               */
/* -------------------------------------------------------------------------- */

export interface DecisionInputTextPart {
  readonly type: 'text';
  readonly text: string;
  /** Optional explicit prompt cache breakpoint (forwarded to OpenAI Decisions as prompt_cache_breakpoint and Anthropic as cache_control: { type: 'ephemeral' }). */
  readonly promptCacheBreakpoint?: 'explicit';
}

export interface DecisionInputJsonPart {
  readonly type: 'json';
  readonly data: Readonly<Record<string, unknown>> | readonly Readonly<Record<string, unknown>>[];
}

export interface DecisionInputImagePart {
  readonly type: 'image';
  /** Base64 data URL (e.g. data:image/png;base64,...) or HTTPS URL. */
  readonly url: string;
  /** Optional explicit MIME type (required by Gemini Decisions when using an HTTPS URL without an image file extension). */
  readonly mimeType?: string;
  readonly detail?: 'low' | 'high' | 'auto' | 'original';
  /** Optional explicit prompt cache breakpoint (forwarded to OpenAI Decisions as prompt_cache_breakpoint and Anthropic as cache_control: { type: 'ephemeral' }). */
  readonly promptCacheBreakpoint?: 'explicit';
}

export interface DecisionInputMediaPart {
  readonly type: 'media';
  /** MIME type such as application/pdf, audio/mp3, video/mp4. */
  readonly mimeType: string;
  /** Base64 payload or remote URI understood by the injected multimodal client. */
  readonly data: string;
}

export type DecisionInputPart =
  | DecisionInputTextPart
  | DecisionInputJsonPart
  | DecisionInputImagePart
  | DecisionInputMediaPart;

export type DecisionInput = string | DecisionInputJsonPart | readonly DecisionInputPart[];

export interface PredicateQuestion {
  readonly type: 'predicate';
  readonly name: string;
  readonly instructions: string;
  readonly trueDescription?: string;
  readonly falseDescription?: string;
}

export interface MultiChoiceOption {
  readonly value: string;
  readonly description: string;
}

export interface MultiChoiceQuestion {
  readonly type: 'choice';
  readonly name: string;
  readonly instructions: string;
  readonly choices: readonly MultiChoiceOption[];
}

export interface ScoreLevel {
  readonly label: string;
  readonly description?: string;
  /** Optional explicit numeric value for this ordered level (defaults to its 0-based index). */
  readonly value?: number;
}

export interface ScoreQuestion {
  readonly type: 'score';
  readonly name: string;
  readonly instructions: string;
  /** Two to 255 ordered levels for one attribute. Explicit numeric values must increase strictly. */
  readonly levels: readonly ScoreLevel[];
}

export type DecisionQuestion = PredicateQuestion | MultiChoiceQuestion | ScoreQuestion;

export interface DecisionBatchRequest {
  readonly input: DecisionInput;
  readonly questions: readonly DecisionQuestion[];
  /** System or developer instructions supplied separately from the input. Provider support varies. */
  readonly systemInstructions?: string | DecisionInputTextPart;
}

export interface PredicateAnswer {
  readonly kind: 'predicate';
  readonly name: string;
  /** Reported probability of an affirmative outcome in [0, 1]. */
  readonly probability?: number;
  readonly outcome: boolean;
  readonly confidence?: number;
  readonly responseId?: string;
  readonly servedModel?: string;
}

export interface MultiChoiceAnswer<TChoice extends string = string> {
  readonly kind: 'choice';
  readonly name: string;
  readonly choice: TChoice;
  readonly confidence?: number;
  readonly probabilities?: Readonly<Record<string, number>>;
  readonly responseId?: string;
  readonly servedModel?: string;
}

export interface ScoreLevelProbability {
  readonly label: string;
  readonly value: number;
  readonly probability: number;
}

export interface ScoreAnswer<TLabel extends string = string> {
  readonly kind: 'score';
  readonly name: string;
  /** Probability-weighted expected score or discrete selected level value within the declared level range. */
  readonly score: number;
  readonly levelIndex: number;
  readonly label: TLabel;
  readonly confidence?: number;
  readonly probabilities?: readonly ScoreLevelProbability[];
  readonly responseId?: string;
  readonly servedModel?: string;
}

export interface DecisionAbstainAnswer {
  readonly kind: 'abstain';
  readonly name: string;
  readonly reason: ProviderAbstentionReason;
  readonly responseId?: string;
  readonly servedModel?: string;
}

export type DecisionAnswer = PredicateAnswer | MultiChoiceAnswer | ScoreAnswer | DecisionAbstainAnswer;

/** Infer the exact narrowed DecisionAnswer union for a single const-typed DecisionQuestion. */
export type AnswerForQuestion<Q extends DecisionQuestion> =
  Q extends PredicateQuestion ? PredicateAnswer | DecisionAbstainAnswer
    : Q extends MultiChoiceQuestion
      ? MultiChoiceAnswer<Q['choices'][number]['value']> | DecisionAbstainAnswer
      : Q extends ScoreQuestion
        ? ScoreAnswer<Q['levels'][number]['label']> | DecisionAbstainAnswer
        : DecisionAnswer;

export interface DecisionUsage {
  readonly inputTokens?: number;
  readonly outputTokens?: number;
  readonly cachedTokens?: number;
  readonly cacheWriteTokens?: number;
  readonly totalTokens?: number;
}

export type TierRecoverableErrorCode = 'timeout' | 'transport_error' | 'invalid_response';

export type DecisionSkippedReason = 'unsupported_modality' | 'batch_limit_exceeded';

export interface DecisionTierTrace {
  readonly provider: string;
  readonly model: string;
  readonly servedModel?: string;
  readonly responseId?: string;
  readonly questions: readonly string[];
  readonly escalatedQuestions?: readonly string[];
  readonly skippedReason?: DecisionSkippedReason;
  /** Set when escalateOnError recovered from a tier failure (distinguishes error escalation from healthy abstention). */
  readonly errorCode?: TierRecoverableErrorCode;
  /** Nested tier traces when this tier is itself a tieredDecisionProvider. */
  readonly tiers?: readonly DecisionTierTrace[];
  /** Nested committee member traces when this tier is a committeeDecisionProvider. */
  readonly members?: readonly DecisionMemberTrace[];
}

export interface DecisionMemberTrace {
  readonly provider: string;
  readonly model: string;
  readonly servedModel?: string;
  readonly responseId?: string;
  readonly questions: readonly string[];
  readonly status: 'voted' | 'skipped' | 'failed';
  readonly skippedReason?: DecisionSkippedReason;
  readonly errorCode?: TierRecoverableErrorCode;
  /** Nested tier traces when this committee member is a tieredDecisionProvider. */
  readonly tiers?: readonly DecisionTierTrace[];
  /** Nested committee member traces when this committee member is a nested committeeDecisionProvider. */
  readonly members?: readonly DecisionMemberTrace[];
}

export interface DecisionBatchResult {
  readonly provider: string;
  readonly model: string;
  readonly servedModel?: string;
  readonly responseId?: string;
  readonly answers: Readonly<Record<string, DecisionAnswer>>;
  readonly usage?: DecisionUsage;
  readonly tiers?: readonly DecisionTierTrace[];
  readonly members?: readonly DecisionMemberTrace[];
}

export interface DecisionProviderCapabilities {
  readonly json?: boolean;
  readonly image?: boolean;
  /** Whether the provider accepts remote https:// image URLs (false when base64 data:image URLs are required, e.g. Ollama). */
  readonly remoteImageUrls?: boolean;
  readonly media?: boolean;
  /** Optional provider allowlist in addition to the SDK media MIME type checks. */
  readonly mediaMimeTypes?: readonly string[];
  /** Whether the provider accepts gs:// URIs on media parts (false for providers like Anthropic that only accept https:// or base64). */
  readonly gsMediaUris?: boolean;
  /** Whether the provider supports native system/developer instructions separated from user input. */
  readonly systemInstructions?: boolean;
  readonly calibratedProbabilities?: boolean;
  readonly maxQuestionsPerBatch?: number;
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface DecisionHttpTransportOptions {
  /** Base URL for the provider REST API (OpenAI-compatible requires an explicit baseUrl when create is omitted). */
  readonly baseUrl?: string;
  /** API key supplied by the application. */
  readonly apiKey?: string;
  /** Additional HTTP headers for a gateway or proxy. The SDK protects transport and authentication headers from overrides. */
  readonly headers?: Readonly<Record<string, string>>;
  /** Fetch implementation. Defaults to globalThis.fetch. */
  readonly fetch?: FetchLike;
  /** Allow non-loopback HTTP URLs, for example a private inference server. Defaults to false. */
  readonly allowInsecureHttp?: boolean;
  /** Optional per-request timeout in milliseconds (1..2_147_483_647). */
  readonly timeoutMs?: number;
  /**
   * Built-in fetch retry count, from 0 to 5, defaulting to 0.
   * Retries cover HTTP 408, 429, 502, 503, 504 and 529, plus transient network and body-read errors.
   * HTTP retries honor Retry-After within the timeout.
   */
  readonly maxRetries?: number;
  /** Base exponential backoff delay in milliseconds when maxRetries > 0 (1..30_000, default 100). */
  readonly retryBaseDelayMs?: number;
}

/** Provider interface for batched predicates, choices and scores. */
export interface DecisionProvider {
  readonly id: string;
  readonly model: string;
  readonly capabilities?: DecisionProviderCapabilities;
  evaluate(request: DecisionBatchRequest, signal?: AbortSignal): Promise<DecisionBatchResult>;
}

export interface PredicateThresholds {
  /** Minimum affirmative probability required to accept (outcome = true). */
  readonly acceptAtLeast: number;
  /** Maximum affirmative probability allowed to reject (outcome = false). Values in (rejectAtMost, acceptAtLeast) abstain. */
  readonly rejectAtMost: number;
}

/** Per-question policy. An omitted field inherits its batch value. Set a field to null to clear that inherited value. */
export interface EvaluationPolicyOverride {
  readonly minimumConfidence?: number | null;
  readonly minimumMargin?: number | null;
  readonly predicateThresholds?: PredicateThresholds | null;
}

export interface EvaluationPolicy {
  /** Require this confidence for any answer type. */
  readonly minimumConfidence?: number;
  /** Require this gap between the two highest reported choice or score probabilities. */
  readonly minimumMargin?: number;
  /** Apply an affirmative-probability band to predicates. */
  readonly predicateThresholds?: PredicateThresholds;
  /** Optional per-question policy overrides keyed by question name. */
  readonly questionPolicies?: Readonly<Record<string, EvaluationPolicyOverride>>;
}

export interface DecisionEvaluationInput<
  TQuestions extends readonly DecisionQuestion[] = readonly DecisionQuestion[],
> extends Omit<EvaluationPolicy, 'questionPolicies'> {
  readonly configurationId: string;
  readonly input: DecisionInput;
  readonly questions: TQuestions;
  /** System or developer instructions supplied separately from the input and bound into questionsHash. */
  readonly systemInstructions?: string | DecisionInputTextPart;
  /** Optional per-question policy overrides keyed by question name. */
  readonly questionPolicies?: string extends TQuestions[number]['name']
    ? Readonly<Record<string, EvaluationPolicyOverride>>
    : Partial<Record<NoInfer<TQuestions[number]['name']>, EvaluationPolicyOverride>>;
  readonly signal?: AbortSignal;
  /** Optional per-evaluation timeout in milliseconds (1..2_147_483_647). */
  readonly timeoutMs?: number;
  readonly parentReceiptHash?: Hex;
  readonly onEvent?: (event: AgentTelemetryEvent) => void;
}

export interface DecidedQuestionAssessment<TAnswer extends DecisionAnswer = DecisionAnswer> {
  readonly name: string;
  readonly status: 'decided';
  readonly answer: TAnswer & Exclude<TAnswer, DecisionAbstainAnswer>;
  readonly margin?: number;
  readonly abstentionReason?: undefined;
}

export interface AbstainedQuestionAssessment<TAnswer extends DecisionAnswer = DecisionAnswer> {
  readonly name: string;
  readonly status: 'abstained';
  readonly answer: TAnswer;
  readonly margin?: number;
  readonly abstentionReason: AbstentionReason;
}

export type QuestionAssessment<TAnswer extends DecisionAnswer = DecisionAnswer> =
  | DecidedQuestionAssessment<TAnswer>
  | AbstainedQuestionAssessment<TAnswer>;

/** For const-typed questions, infer each assessment from the corresponding question name and type. */
export type AssessmentsForQuestions<TQuestions extends readonly DecisionQuestion[]> =
  string extends TQuestions[number]['name']
    ? Readonly<Record<string, QuestionAssessment>>
    : { readonly [Q in TQuestions[number] as Q['name']]: QuestionAssessment<AnswerForQuestion<Q>> };

export interface DecisionAssessmentReceipt<
  TQuestions extends readonly DecisionQuestion[] = readonly DecisionQuestion[],
> {
  readonly version: 'ava.decision-assessment.v1';
  readonly provider: string;
  readonly model: string;
  readonly servedModel?: string;
  readonly responseId?: string;
  readonly configurationId: string;
  readonly salt: Hex;
  readonly inputCommitment: Hex;
  readonly questionsHash: Hex;
  readonly status: 'assessed' | 'partial' | 'abstained';
  readonly assessments: AssessmentsForQuestions<TQuestions>;
  readonly policy?: EvaluationPolicy;
  readonly tiers?: readonly DecisionTierTrace[];
  readonly members?: readonly DecisionMemberTrace[];
  readonly parentReceiptHash?: Hex;
}

export interface DecisionAssessmentResult<
  TQuestions extends readonly DecisionQuestion[] = readonly DecisionQuestion[],
> {
  readonly status: 'assessed' | 'partial' | 'abstained';
  readonly receipt: DecisionAssessmentReceipt<TQuestions>;
  readonly receiptHash: Hex;
  readonly usage?: DecisionUsage;
}

export interface DecisionAssessmentHandoff {
  readonly version: 'ava.decision-handoff.v1';
  readonly previousReceiptHash: Hex;
  readonly nextReceiptHash: Hex;
}

export interface DecisionOffchainReceiptOptions {
  readonly kind?: OffchainReceiptKindValue;
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly packageId: bigint;
  readonly roleKey: Hex;
  readonly actionKey: Hex;
  readonly authorityId: Hex;
  readonly signer: Address;
  readonly subjectId: Hex;
  /** Defaults to the assessment's questionsHash. */
  readonly scopeHash?: Hex;
  /** EIP-712 digest of the preceding off-chain receipt. */
  readonly parentReceiptHash?: Hex;
  readonly issuedAt?: bigint;
  readonly expiresAt?: bigint;
  readonly nonce?: Hex;
  readonly uri?: string;
  /** Accept a 'partial' assessment as well as an 'assessed' one. Defaults to false. */
  readonly allowPartial?: boolean;
}
