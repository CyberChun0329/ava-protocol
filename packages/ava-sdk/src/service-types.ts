import type { Address, Hex } from 'viem';
import type { AvaSdk } from './index.js';
import type { AvaExtensions } from './extensions.js';

/** JSON serialization preserves record shape and writes bigint values as decimal strings. */
export type JsonWire<T> = T extends bigint ? `${bigint}`
  : T extends object ? { [K in keyof T]: JsonWire<T[K]> } : T;

export interface QueryEvent {
  source: string;
  address: Address;
  event: string;
  args: Record<string, unknown>;
  blockNumber: string;
  blockHash: Hex;
  parentHash: Hex;
  transactionHash: Hex;
  logIndex: number;
}
export interface QuerySyncMetrics {
  logFetchMode: 'per-block' | 'range';
  rangeWindows: number;
  rangeBisections: number;
  rangeFallbacks: number;
  bloomVerifiedBlocks: number;
  bloomSkippedBlocks: number;
  rpcRetries: number;
  effectiveRangeSpan?: number;
  lagBlocks?: string;
}
export interface QueryHealth {
  status: 'not_synced' | 'synced' | 'unavailable';
  chainId?: number;
  genesisHash?: Hex;
  anchorBlock?: string;
  indexedBlock?: string;
  indexedBlockHash?: Hex;
  headBlock?: string;
  confirmationTarget?: string;
  confirmations: number;
  startBlock?: string;
  lastSyncAt?: string;
  error?: string;
  syncMetrics?: QuerySyncMetrics;
}
export type TransactionRecord = {
  key: string;
  hash: Hex;
  from: Address;
  to: Address;
  nonce: string;
  status: 'unknown' | 'pending' | 'confirmed' | 'reverted';
  blockNumber?: string;
  blockHash?: Hex;
  confirmations: number;
  error?: string;
  updatedAt: string;
};

/** A page is observed at its own snapshot; an empty index need not have a block head. */
export interface ServicePage<T> {
  asOf: QueryHealth;
  items: T[];
  nextCursor?: string;
}
export interface ServicePageOptions { limit?: number; after?: string }
export interface EventPosition { blockNumber: string; logIndex: number }
/** Filters on indexed events. `at` requires that canonical block and bounds all rows to it. */
export interface ServiceEventQuery extends ServicePageOptions {
  source?: string;
  expectedSourceAddress?: Address;
  event?: string;
  appId?: Hex;
  fromBlock?: string;
  arg?: { name: string; value: string };
  before?: EventPosition;
  order?: 'asc' | 'desc';
  at?: { blockNumber: string; blockHash: Hex };
}

export type GovernedObjectWire = JsonWire<Awaited<ReturnType<AvaSdk['recognition']>>['object']>;
export type RecognitionWire = JsonWire<Awaited<ReturnType<AvaSdk['recognition']>>>;
export type RequestWire = JsonWire<Awaited<ReturnType<AvaSdk['request']>> & {
  support: Awaited<ReturnType<AvaSdk['support']>>;
}>;
export type CorrectionCaseWire = JsonWire<Awaited<ReturnType<AvaSdk['correctionCase']>>
  | Awaited<ReturnType<AvaExtensions['correctionCase']>>>;

export type OffchainReceiptSubstrate =
  | 'signed-receipt'
  | 'batched-receipt'
  | 'anchored-receipt'
  | 'materialized'
  | 'revoked';

export interface OffchainReceiptEnvelopeWire {
  readonly domain: { readonly chainId: number; readonly verifyingContract: Address };
  readonly receipt: {
    readonly version: 'ava.offchain-receipt.v1';
    readonly kind: number;
    readonly appId: Hex;
    readonly workflowKey: Hex;
    readonly packageId: string;
    readonly roleKey: Hex;
    readonly actionKey: Hex;
    readonly authorityId: Hex;
    readonly signer: Address;
    readonly subjectId: Hex;
    readonly commitment: Hex;
    readonly scopeHash: Hex;
    readonly parentReceiptHash: Hex;
    readonly issuedAt: string;
    readonly expiresAt: string;
    readonly nonce: Hex;
    readonly uri: string;
  };
  readonly signature: Hex;
  readonly digest: Hex;
}

export interface OffchainReceiptWire {
  readonly digest: Hex;
  readonly substrate: OffchainReceiptSubstrate;
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly packageId: string;
  readonly kind: number;
  readonly signer: Address;
  readonly authorityId: Hex;
  readonly roleKey: Hex;
  readonly actionKey: Hex;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly batchId?: string;
  readonly chainBatchId?: string;
  readonly merkleRoot?: Hex;
  readonly merkleProof?: readonly Hex[];
  readonly signed: OffchainReceiptEnvelopeWire;
  readonly createdAt: string;
}

export interface OffchainBatchWire {
  readonly batchId: string;
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly packageId: string;
  readonly merkleRoot: Hex;
  readonly leafCount: number;
  readonly windowStart: string;
  readonly windowEnd: string;
  readonly status: 'prepared' | 'anchored';
  readonly chainBatchId?: string;
  readonly createdAt: string;
}

export interface PreparedOffchainBatchWire {
  readonly batchId: string;
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly packageId: string;
  readonly merkleRoot: Hex;
  readonly leafCount: number;
  readonly windowStart: string;
  readonly windowEnd: string;
  readonly digests: readonly Hex[];
  readonly call: { readonly to: Address; readonly data: Hex };
}

export interface ReleasedOffchainBatchWire {
  readonly batchId: string;
  readonly releasedCount: number;
}

export interface OffchainReceiptDelegationWire {
  readonly mandateId: string;
  readonly verifyingContract: Address;
  readonly kind: number;
}

export type UnifiedProjectionItemWire =
  | {
      readonly substrate: OffchainReceiptSubstrate;
      readonly kind: 'offchain-receipt';
      readonly digest: Hex;
      readonly appId: Hex;
      readonly workflowKey: Hex;
      readonly timestamp: string;
      readonly delegation?: OffchainReceiptDelegationWire;
      readonly record: OffchainReceiptWire;
    }
  | {
      readonly substrate: 'onchain';
      readonly kind: 'chain-event';
      readonly source: string;
      readonly event: string;
      readonly blockNumber: string;
      readonly logIndex: number;
      readonly transactionHash: Hex;
      readonly record: QueryEvent;
    };

export type DelegationMandateWire = JsonWire<Awaited<ReturnType<AvaExtensions['mandate']>>>;

export interface DelegationMandateProjectionWire {
  readonly asOf: QueryHealth;
  readonly mandate: DelegationMandateWire;
  readonly active: boolean;
  readonly currentPrincipalEpoch: string;
  readonly events: QueryEvent[];
}

export type DelegationExecutionFilter = ServicePageOptions & {
  readonly appId?: Hex;
} & (
  | { readonly mandateId?: string | bigint; readonly delegate?: never }
  | { readonly mandateId?: never; readonly delegate?: Address }
);

export interface OffchainReceiptFilter extends ServicePageOptions {
  readonly appId?: Hex;
  readonly workflowKey?: Hex;
  readonly status?: 'signed' | 'batched' | 'anchored' | 'materialized' | 'revoked';
}

export interface OffchainBatchFilter extends ServicePageOptions {
  readonly appId?: Hex;
  readonly workflowKey?: Hex;
  readonly status?: 'prepared' | 'anchored';
}

export interface PrepareOffchainBatchInput {
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly packageId: string | bigint;
  readonly roleKey: Hex;
  readonly authorityId: Hex;
  readonly batchURI?: string;
  readonly maxReceipts?: number;
}

export interface UnifiedProjectionFilter {
  readonly appId: Hex;
  readonly workflowKey?: Hex;
  readonly limit?: number;
}

export type TransferCipherSuite = 'x25519-mlkem768';

export interface MaterialReceiptWire {
  resourceId: Hex;
  appId: Hex;
  caseId: Hex;
  policyId: 1;
  materialClass: Hex;
  ciphertextHash: Hex;
  uri: string;
}

export interface TransferRecipientPublicKey {
  version: 1;
  suite: TransferCipherSuite;
  recipientKeyId: Hex;
  x25519PublicKeyBase64: string;
  mlkem768PublicKeyBase64: string;
}

export interface SealedTransferBundle {
  version: 1;
  suite: TransferCipherSuite;
  recipientKeyId: Hex;
  receipt: MaterialReceiptWire;
  envelopeBase64: string;
  x25519EphemeralPublicKeyBase64: string;
  mlkem768CiphertextBase64: string;
  wrapNonceBase64: string;
  wrappedContentKeyBase64: string;
}

export interface CanonicalReadBlockWire {
  readonly blockNumber: string;
  readonly blockHash: Hex;
}

export interface RequestSummaryWire {
  readonly id: string;
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly packageId: string;
  readonly recognisedStateId: string;
  readonly recognisedStateTransitionId: string;
  readonly executor: Address;
  readonly creator: Address;
  readonly creatorRoleKey: Hex;
  readonly creatorAuthorityId: Hex;
  readonly allocator: Address;
  readonly allocatorRoleKey: Hex;
  readonly allocatorAuthorityId: Hex;
  readonly triggeredBy: Address;
  readonly approved: boolean;
  readonly cancelled: boolean;
  readonly consumed: boolean;
  readonly completed: boolean;
  readonly effectHash: Hex;
  readonly splitMode: boolean;
  readonly createdAt: string;
  readonly approvedAt: string;
  readonly consumedAt: string;
  readonly completedAt: string;
}

export interface RequestDecisionWitnessWire {
  readonly recognisedStateId: string;
  readonly transitionId: string;
  readonly scope: {
    readonly claimHash: Hex;
    readonly useHash: Hex;
    readonly burdenHash: Hex;
  };
}

export interface RequestDecisionSummaryWire {
  readonly decisionRequestId: string;
  readonly decisionId: string;
  readonly optionKey: Hex;
  readonly optionKind: number;
  readonly actor: Address;
  readonly roleKey: Hex;
  readonly authorityId: Hex;
  readonly evaluatedAt: string;
  readonly reasonHash: Hex;
  readonly supportRevision: string;
  readonly witnessHash: Hex;
  readonly witnesses: readonly RequestDecisionWitnessWire[];
  readonly procedureDispositionId: string;
  readonly procedureReviewId: string;
  readonly constitutionalReviewId: string;
  readonly procedureCurrent: boolean | null;
}

export interface AuthorityDelegationMandateWire {
  readonly mandateId: string;
  readonly principalAccount: Address;
  readonly principalSubjectId: Hex;
  readonly delegate: Address;
  readonly active: boolean;
  readonly revoked: boolean;
  readonly frozen: boolean;
  readonly validAfter: string;
  readonly validUntil: string;
  readonly usedCount: number;
  readonly maxUses: number;
}

export interface AuthoritySubjectSummaryWire {
  readonly role: 'creator' | 'allocator';
  readonly account: Address;
  readonly roleKey: Hex;
  readonly authorityId: Hex;
  readonly subjectRegistered: boolean;
  readonly active: boolean;
  readonly assignedAt: string;
  readonly deactivatedAt: string;
  readonly uri: string;
  readonly delegation?: AuthorityDelegationMandateWire;
}

export interface RecognisedStateTransitionSummaryWire {
  readonly transitionId: string;
  readonly fromStatus: number;
  readonly toStatus: number;
  readonly kind: number;
  readonly packageId: string;
  readonly decisionPackageId: string;
  readonly sourceRecordId: string;
  readonly authorityId: Hex;
  readonly createdBy: Address;
  readonly createdAt: string;
  readonly reasonHash: Hex;
}

export interface ExplainedRecognisedStateWire {
  readonly role: 'primary' | 'witness';
  readonly stateId: string;
  readonly governedObjectId: string;
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly stage: number;
  readonly status: number;
  readonly packageId: string;
  readonly subjectId: Hex;
  readonly evidenceReceiptId: string;
  readonly evidenceCommitment: Hex;
  readonly evidenceStatus: number;
  readonly evidenceAvailableForPackage: boolean;
  readonly lastTransitionId: string;
  readonly pinnedTransitionId: string;
  readonly transitions: readonly RecognisedStateTransitionSummaryWire[];
  readonly dependenciesCurrent: boolean;
}

export interface UpstreamDependencyNodeWire {
  readonly depth: number;
  readonly childObjectId: string;
  readonly recognisedStateId: string;
  readonly pinnedTransitionId: string;
  readonly governedObjectId: string;
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly packageId: string;
  readonly stage: number;
  readonly status: number;
  readonly lastTransitionId: string;
  readonly evidenceReceiptId: string;
  readonly evidenceCommitment: Hex;
  readonly evidenceStatus: number;
  readonly evidenceAvailableForPackage: boolean;
  readonly dependenciesCurrent: boolean;
  readonly sourceEligible: boolean;
}

export interface RequestChallengeSummaryWire {
  readonly challengeId: string;
  readonly requestId: string;
  readonly target: number;
  readonly outcome: number;
  readonly challengerSubjectId: Hex;
  readonly evidenceId: string;
  readonly decisionEvidenceId: string;
  readonly filedBy: Address;
  readonly resolvedBy: Address;
  readonly filedAt: string;
  readonly resolvedAt: string;
  readonly correctionCaseId: string;
}

export interface CoreChallengeSummaryWire {
  readonly challengeId: string;
  readonly challengedRecognisedStateId: string;
  readonly challengeRecognisedStateId: string;
  readonly status: number;
  readonly outcome: number;
  readonly packageId: string;
  readonly targetPackageId: string;
  readonly challengerSubjectId: Hex;
  readonly evidenceReceiptId: string;
  readonly decisionEvidenceReceiptId: string;
  readonly filedBy: Address;
  readonly filedAt: string;
  readonly correctionCaseId: string;
}

export interface CorrectionCaseSummaryWire {
  readonly caseId: string;
  readonly origin: Address;
  readonly originCaseId: string;
  readonly kind: number;
  readonly targetId: string;
  readonly sourceStateId: string;
  readonly acceptedAt: string;
  readonly reviewId: string;
  readonly reviewOutcome: number | null;
  readonly reviewedAt: string | null;
  readonly findingId: string;
  readonly findingClaimHash: Hex | null;
  readonly findingUseScopeHash: Hex | null;
  readonly findingSupersededBy: string;
  readonly activeDispositionOutcome: number | null;
}

export interface ChallengesAndCorrectionsWire {
  readonly requestChallenges: readonly RequestChallengeSummaryWire[];
  readonly coreChallenges: readonly CoreChallengeSummaryWire[];
  readonly correctionCases: readonly CorrectionCaseSummaryWire[];
}

export interface RulePackageSummaryWire {
  readonly packageId: string;
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly version: string;
  readonly compatibilityKey: Hex;
  readonly active: boolean;
  readonly activePackageIdForWorkflow: string;
  readonly superseded: boolean;
  readonly uri: string;
}

export interface RequestExplanation {
  readonly readBlock: CanonicalReadBlockWire;
  readonly request: RequestSummaryWire;
  readonly decision: RequestDecisionSummaryWire | null;
  readonly authorityChain: readonly AuthoritySubjectSummaryWire[];
  readonly recognisedStates: readonly ExplainedRecognisedStateWire[];
  readonly upstreamDependencies: readonly UpstreamDependencyNodeWire[];
  readonly challengesAndCorrections: ChallengesAndCorrectionsWire;
  readonly rulePackages: readonly RulePackageSummaryWire[];
  readonly truncated: boolean;
  readonly limitations: readonly string[];
}

export interface CorrectionImpactRootStateWire {
  readonly stateId: string;
  readonly governedObjectId: string;
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly packageId: string;
  readonly stage: number;
  readonly status: number;
  readonly lastTransitionId: string;
  readonly evidenceReceiptId: string;
  readonly evidenceCommitment: Hex;
  readonly evidenceStatus: number;
  readonly evidenceAvailableForPackage: boolean;
}

export interface DownstreamDependentStateWire {
  readonly depth: number;
  readonly stateId: string | null;
  readonly governedObjectId: string;
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly packageId: string;
  readonly stage: number | null;
  readonly status: number | null;
  readonly lastTransitionId: string | null;
  readonly parentStateId: string;
  readonly pinnedSourceTransitionId: string;
  readonly liveDependenciesCurrent: boolean;
  readonly historicalPreserved: true;
}

export interface DownstreamAffectedRequestWire {
  readonly requestId: string;
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly packageId: string;
  readonly recognisedStateId: string;
  readonly matchedVia: 'primary' | 'witness' | 'both';
  readonly matchedStateIds: readonly string[];
  readonly approved: boolean;
  readonly cancelled: boolean;
  readonly consumed: boolean;
  readonly completed: boolean;
  readonly effectHash: Hex;
  readonly liveSupportCurrent: boolean | null;
  readonly supportRejectionCode?: string;
}

export interface CorrectionImpactSummaryWire {
  readonly downstreamStateCount: number;
  readonly invalidatedDownstreamStateCount: number;
  readonly downstreamRequestCount: number;
  readonly completedEffectCount: number;
  readonly openRequestCount: number;
}

export interface CorrectionImpactReport {
  readonly readBlock: CanonicalReadBlockWire;
  readonly rootState: CorrectionImpactRootStateWire;
  readonly corrections: ChallengesAndCorrectionsWire;
  readonly downstreamStates: readonly DownstreamDependentStateWire[];
  readonly downstreamRequests: readonly DownstreamAffectedRequestWire[];
  readonly summary: CorrectionImpactSummaryWire;
  readonly truncated: boolean;
  readonly limitations: readonly string[];
}
