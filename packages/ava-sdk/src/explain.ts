import {
  parseAbi,
  zeroAddress,
  zeroHash,
  type Abi,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import {
  readContractsCanonical,
  readContractsCanonicalSettled,
  unwrapCanonicalResult,
  type CanonicalReadCall,
  type CanonicalSettledReadResult,
} from './canonical-batch.js';
import { recognitionDependenciesAbi } from './dependencies-abi.js';
import type { AvaExtensions } from './extensions.js';
import { createPinnedHelperPoint, hasPinnedHelperScope, peekValidScopedHelper, storeScopedHelper } from './helper-scope.js';
import type { AvaSdk, ReadPoint } from './index.js';
import { AvaReadError, readRejection } from './read-errors.js';
import { assertValidReadPoint, runCanonicalSnapshotRead, withVerifiedCanonicalSnapshot } from './read-point.js';
import type {
  AuthorityDelegationMandateWire,
  AuthoritySubjectSummaryWire,
  ChallengesAndCorrectionsWire,
  CoreChallengeSummaryWire,
  CorrectionCaseSummaryWire,
  ExplainedRecognisedStateWire,
  RecognisedStateTransitionSummaryWire,
  RequestChallengeSummaryWire,
  RequestDecisionSummaryWire,
  RequestExplanation,
  RequestSummaryWire,
  RulePackageSummaryWire,
  UpstreamDependencyNodeWire,
} from './service-types.js';
import { assertPositiveBigInt, isNonZeroAddress } from './validation.js';

/** The request or recognised state lookup reverted at the canonical block. */
export class ExplainTargetNotFoundError extends Error {
  declare readonly kind: 'request' | 'recognition';
  declare readonly id: bigint;
  constructor(kind: 'request' | 'recognition', id: bigint) {
    super(`AVA ${kind} ${id} not found`);
    this.name = 'ExplainTargetNotFoundError';
    this.kind = kind;
    this.id = id;
  }
}

const isContractRevert = (error: unknown): boolean => Boolean(readRejection(error));

const bind = (address: Address, abi: Abi) =>
  (functionName: string, ...args: unknown[]): CanonicalReadCall =>
    args.length ? { address, abi, functionName, args } : { address, abi, functionName };

const readMany = (client: PublicClient, sdk: AvaSdk, point: ReadPoint, calls: readonly CanonicalReadCall[]) =>
  calls.length ? readContractsCanonical(client, calls, point, sdk.batchOptions) : Promise.resolve<unknown[]>([]);

function unwrapOrRevert<T, F>(entry: CanonicalSettledReadResult, fallback: F): T | F {
  if (entry.status === 'success') return entry.result as T;
  if (isContractRevert(entry.error)) return fallback;
  throw new AvaReadError();
}

const str = (v: bigint): string => v.toString();
const low = (s: string): string => s.toLowerCase();
const wfKeyOf = (appId: string, workflowKey: string): string => `${low(appId)}:${low(workflowKey)}`;
const sortBig = (xs: bigint[]): bigint[] => xs.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

/** On-chain AVARecognitionDependencies.MAX_TRAVERSAL bound. */
export const MAX_EXPLAIN_DEPENDENCY_DEPTH = 64;
const DEFAULT_MAX_DEPENDENCY_NODES = 256;
// Matches Stage.Verification (2) and RecognitionStatus.Vested (5) | Restored (9) without circular index.ts import.
const STAGE_VERIFICATION = 2;
const ELIGIBLE_STATUSES = /*#__PURE__*/ new Set([5, 9]);

export const explainDependenciesAbi = recognitionDependenciesAbi;

const explainAbi = /*#__PURE__*/ parseAbi([
  'function EXECUTION() view returns (address)',
  'function DEPENDENCIES() view returns (address)',
  'function CORRECTIONS() view returns (address)',
  'function isSplit(uint) view returns (bool)',
  'function getRequest(uint) view returns ((uint,(uint,address,bytes32,bytes32,bytes32,uint64),uint,uint,bytes32,bytes32,uint,bytes32,uint,address,bytes32,bytes32,address,bytes32,bytes32,address,bool,bool,bool,bytes32,uint64,uint64,uint64,uint64))',
  'function getSupportWitness(uint) view returns ((uint,uint,(bytes32,bytes32,bytes32))[])',
  'function decisionRequestIdByExecution(uint) view returns (uint)',
  'function lastResolutionIdByRequest(uint) view returns (uint)',
  'function getRequestChallenge(uint) view returns ((uint,uint,uint8,bytes32,uint,uint,uint8,bytes32,bytes32,bytes32,uint,address,address,bytes32,uint64,uint64,bool,bool,bytes32,uint,uint8,bool,bool,bytes32,uint,uint8))',
  'function correctionReviewCaseIdByChallenge(uint) view returns (uint)',
  'function getRecognisedState(uint) view returns ((uint,uint,bytes32,bytes32,uint,uint8,uint8,bytes32,uint,uint,bytes32,uint,address,uint64))',
  'function getRecognisedStateTransition(uint) view returns ((uint,uint,uint,bytes32,bytes32,uint,uint,uint,uint8,uint8,uint8,uint,uint,bytes32,bytes32,string,address,uint64))',
  'function getEvidenceReference(uint) view returns ((uint,bytes32,bytes32,uint,bytes32,bytes32,bytes32,uint,bytes32,uint8,uint,uint))',
  'function areEvidenceAvailableForPackages(uint[],uint[]) view returns (bool[])',
  'function getSubject(bytes32) view returns ((bytes32,bytes32,bytes32,address,string,bool,uint64,uint64))',
  'function getRulePackageById(uint) view returns ((uint,bytes32,bytes32,bytes32,bytes32,bytes32,uint64,bytes32,string,bytes32,address,bool))',
  'function getActivePackageId(bytes32,bytes32) view returns (uint)',
  'function getChallenge(uint) view returns ((uint,bytes32,bytes32,uint,uint,uint,uint,uint,bytes32,uint,uint,uint8,uint,uint,uint,uint,uint8,uint8,uint,address,uint64,uint))',
  'function getCase(uint) view returns ((uint,address,(uint8,bytes32,bytes32,uint,uint,uint,uint,uint,uint,uint,bytes32,address,address,address),uint64,uint))',
  'function findingIdByCase(uint) view returns (uint)',
  'function getReview(uint) view returns ((uint,(uint,uint,uint8,uint,bytes32,bytes32,bytes32,address,address,uint,(uint,uint,bytes32,bytes32,bytes32)),address,uint64,bytes32))',
  'function getFinding(uint) view returns ((uint,uint,uint,bytes32,bytes32,bytes32,uint,bytes32,address,bytes32,uint,bool,uint64))',
  'function supersededByFindingId(uint) view returns (uint)',
  'function getMandate(uint) view returns ((uint,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,address,uint64,uint32,address,uint64,uint32,address,bytes4,uint64,address,uint64,bool,bool,bool))',
  'function isMandateActive(uint) view returns (bool)',
  'error UnknownReference(uint256)',
  'error InvalidState(uint256)',
]);

const explainDecisionsAbi = /*#__PURE__*/ parseAbi([
  'function getRequest(uint) view returns ((uint,(bytes32,bytes32,uint,bytes32,address,bytes32,bytes32,uint64),address,bytes32,bytes32,uint64,uint,uint,uint,bool,bool))',
  'function getDecision(uint) view returns ((uint,uint,(bytes32,uint8,bytes32,bytes32,uint64,bytes32),address,bytes32,bytes32,uint64,bytes32,uint,uint,bytes32,(uint,uint,uint,uint,bytes32,bytes32,uint,(bytes32,bytes32,bytes32))[],uint))',
  'function procedureDisposition(uint) view returns (uint)',
  'function procedureReviewIdByDecision(uint) view returns (uint)',
  'function constitutionalReviewIdByDecision(uint) view returns (uint)',
  'function isProcedureCurrent(uint) view returns (bool)',
  'error UnknownReference(uint256)',
  'error InvalidState(uint256)',
]);

type OnChainRequestRecord = readonly [
  id: bigint,
  input: readonly [recognisedStateId: bigint, executor: Address, Hex, Hex, Hex, bigint],
  recognisedStateTransitionId: bigint,
  supersedesRequestId: bigint,
  appId: Hex,
  workflowKey: Hex,
  packageId: bigint,
  subjectId: Hex,
  evidenceReceiptId: bigint,
  creator: Address,
  creatorRoleKey: Hex,
  creatorAuthorityId: Hex,
  allocator: Address,
  allocatorRoleKey: Hex,
  allocatorAuthorityId: Hex,
  triggeredBy: Address,
  cancelled: boolean,
  consumed: boolean,
  completed: boolean,
  effectHash: Hex,
  createdAt: bigint,
  approvedAt: bigint,
  consumedAt: bigint,
  completedAt: bigint,
];
type OnChainWitness = readonly [recognisedStateId: bigint, transitionId: bigint, scope: readonly [Hex, Hex, Hex]];
type OnChainState = readonly [
  id: bigint, governedObjectId: bigint, appId: Hex, workflowKey: Hex, packageId: bigint,
  stage: number, status: number, subjectId: Hex, evidenceReceiptId: bigint, bigint, Hex,
  lastTransitionId: bigint, Address, bigint,
];
type OnChainTransition = readonly [
  id: bigint, bigint, bigint, appId: Hex, workflowKey: Hex, packageId: bigint, decisionPackageId: bigint,
  sourceRecordId: bigint, fromStatus: number, toStatus: number, kind: number, bigint, bigint,
  authorityId: Hex, reasonHash: Hex, string, createdBy: Address, createdAt: bigint,
];
type OnChainEvidenceRef = readonly [bigint, Hex, Hex, bigint, commitment: Hex, Hex, Hex, bigint, Hex, status: number, bigint, bigint];
type OnChainRulePackage = readonly [
  packageId: bigint, appId: Hex, workflowKey: Hex, Hex, Hex, Hex,
  version: bigint, compatibilityKey: Hex, uri: string, Hex, Address, active: boolean,
];
type OnChainSubject = readonly [Hex, Hex, Hex, Address, uri: string, active: boolean, assignedAt: bigint, deactivatedAt: bigint];
type OnChainRequestChallenge = readonly [
  id: bigint, requestId: bigint, target: number, challengerSubjectId: Hex, evidenceId: bigint, decisionEvidenceId: bigint,
  outcome: number, Hex, Hex, Hex, bigint, filedBy: Address, resolvedBy: Address, Hex, filedAt: bigint, resolvedAt: bigint,
  ...unknown[],
];
type OnChainCoreChallenge = readonly [
  id: bigint, Hex, Hex, packageId: bigint, targetPackageId: bigint, bigint,
  challengeRecognisedStateId: bigint, challengedRecognisedStateId: bigint, challengerSubjectId: Hex, evidenceReceiptId: bigint,
  bigint, number, bigint, bigint, bigint, bigint, status: number, outcome: number, bigint,
  filedBy: Address, filedAt: bigint, decisionEvidenceReceiptId: bigint,
];
type OnChainCase = readonly [
  id: bigint, origin: Address,
  input: readonly [kind: number, Hex, Hex, bigint, bigint, sourceStateId: bigint, originCaseId: bigint, targetId: bigint, ...unknown[]],
  acceptedAt: bigint, reviewId: bigint,
];
type OnChainReview = readonly [id: bigint, input: readonly [bigint, bigint, outcome: number, ...unknown[]], Address, reviewedAt: bigint, Hex];
type OnChainFinding = readonly [id: bigint, bigint, bigint, claimHash: Hex, useScopeHash: Hex, ...unknown[]];
type OnChainDecisionRequest = readonly [id: bigint, unknown, Address, Hex, Hex, bigint, bigint, lastDecisionId: bigint, allocationDecisionId: bigint, boolean, boolean];
type OnChainDecision = readonly [
  id: bigint, requestId: bigint, option: readonly [key: Hex, kind: number, ...unknown[]],
  actor: Address, roleKey: Hex, authorityId: Hex, evaluatedAt: bigint, reasonHash: Hex, bigint,
  supportRevision: bigint, witnessHash: Hex,
  witness: readonly (readonly [recognisedStateId: bigint, transitionId: bigint, bigint, bigint, Hex, Hex, bigint, readonly [claimHash: Hex, useHash: Hex, burdenHash: Hex]])[],
  executionRequestId: bigint,
];
type OnChainMandate = readonly [
  id: bigint, Hex, Hex, Hex, Hex, principalSubjectId: Hex, Hex, Hex, Hex, principalAccount: Address,
  bigint, maxUses: number, delegate: Address, validAfter: bigint, usedCount: number, target: Address, Hex,
  validUntil: bigint, Address, bigint, boolean, revoked: boolean, frozen: boolean,
];

export interface UpstreamDependencyTraceOptions {
  /** Optional explicit canonical read point (defaults to latest canonical snapshot). */
  readonly point?: ReadPoint;
  /** Optional pre-resolved AVARecognitionDependencies contract address. */
  readonly dependenciesAddress?: Address;
  /** Maximum traversal depth (1..64, default 64). */
  readonly maxDepth?: number;
  /** Maximum total dependency nodes returned (1..1024, default 256). */
  readonly maxNodes?: number;
}

export interface UpstreamDependencyTraceResult {
  readonly nodes: readonly UpstreamDependencyNodeWire[];
  readonly truncated: boolean;
  readonly cycleDetected: boolean;
  readonly referencedPackageIds: readonly bigint[];
}

export interface ExplainRequestSupplemental {
  /** Optional synchronous lookup of indexed state transition IDs and core challenge IDs for supporting or upstream states. */
  readonly resolveStateHistory?: (
    stateIds: readonly bigint[],
    options?: { readonly includeTransitions?: boolean },
  ) => {
    readonly transitionIdsByStateId?: ReadonlyMap<bigint, readonly bigint[]>;
    readonly coreChallengeIds?: readonly bigint[];
    readonly truncated?: boolean;
    readonly limitations?: readonly string[];
  };
  /** Optional indexed request challenge IDs for this request. */
  readonly requestChallengeIds?: readonly bigint[];
  /** Optional indexed correction case IDs already known to reference this request or its supporting states. */
  readonly correctionCaseIds?: readonly bigint[];
  /** Optional lookup (sync or async) of delegated mandate IDs matching creator/allocator actions. */
  readonly resolveDelegationMandates?: (params: {
    readonly creator: Address;
    readonly creatorAuthorityId: Hex;
    readonly allocator: Address;
    readonly allocatorAuthorityId: Hex;
    readonly decisionRequestId: bigint;
  }) =>
    | {
        readonly creatorMandateId?: bigint;
        readonly allocatorMandateId?: bigint;
        readonly truncated?: boolean;
        readonly limitations?: readonly string[];
      }
    | Promise<{
        readonly creatorMandateId?: bigint;
        readonly allocatorMandateId?: bigint;
        readonly truncated?: boolean;
        readonly limitations?: readonly string[];
      }>;
  /** True when any indexed supplemental lookup hit a cap or was unavailable (e.g., unsynced index). */
  readonly truncated?: boolean;
  /** Additional limits on the indexed evidence, appended to `limitations`. */
  readonly extraLimitations?: readonly string[];
}

export interface ExplainRequestOptions {
  /** Optional explicit canonical read point (defaults to latest canonical snapshot). */
  readonly point?: ReadPoint;
  /**
   * Optional pre-verified canonical block number for a blockHash `point` (e.g., from a synced indexer).
   * Skips the two pre-read `getBlock` calls while preserving the post-read canonicality check.
   */
  readonly pinnedBlockNumber?: bigint;
  /** Optional AvaExtensions client to enrich decision and delegation provenance. */
  readonly extensions?: AvaExtensions;
  /** Maximum upstream dependency traversal depth (1..64, default 64). */
  readonly maxDepth?: number;
  /** Maximum total upstream dependency nodes returned (1..1024, default 256). */
  readonly maxNodes?: number;
  /** Optional indexed history from ava-service. */
  readonly supplemental?: ExplainRequestSupplemental;
}

function assertBound(v: number, max: number, name: string): number {
  if (!Number.isSafeInteger(v) || v < 1 || v > max) {
    throw new RangeError(`${name} must be an integer between 1 and ${max}`);
  }
  return v;
}

function validateDepthAndNodes(maxDepth = MAX_EXPLAIN_DEPENDENCY_DEPTH, maxNodes = DEFAULT_MAX_DEPENDENCY_NODES): {
  maxDepth: number;
  maxNodes: number;
} {
  return {
    maxDepth: assertBound(maxDepth, MAX_EXPLAIN_DEPENDENCY_DEPTH, 'maxDepth'),
    maxNodes: assertBound(maxNodes, 1024, 'maxNodes'),
  };
}

function uniqueSortedBigInts(values: Iterable<bigint>): bigint[] {
  const seen = new Set<bigint>();
  for (const value of values) {
    if (value > 0n) seen.add(value);
  }
  return sortBig([...seen]);
}

interface PackedDepEvidencePlan {
  readonly depStart: number;
  readonly depChunks: bigint[][];
  readonly evStart: number;
  readonly uniqueEvidenceIds: bigint[];
  readonly availIdx: number;
  readonly uniquePairs: { readonly evidenceId: bigint; readonly packageId: bigint; readonly key: string }[];
}

interface HydrationDedupeState {
  readonly objectIds: Set<bigint>;
  readonly evidenceIds: Set<bigint>;
  readonly pairs: Set<string>;
}

function appendDepAndEvidenceCalls(
  calls: CanonicalReadCall[],
  dependenciesAddress: Address,
  evidenceAddress: Address,
  objectIds: readonly bigint[],
  pairs: readonly { readonly evidenceId: bigint; readonly packageId: bigint }[],
  seen?: HydrationDedupeState,
): PackedDepEvidencePlan {
  const deps = bind(dependenciesAddress, explainDependenciesAbi);
  const ev = bind(evidenceAddress, explainAbi);
  const uniqueObjIds = uniqueSortedBigInts(objectIds).filter(id => !seen?.objectIds.has(id));
  if (seen) for (const id of uniqueObjIds) seen.objectIds.add(id);
  const depStart = calls.length;
  const depChunks: bigint[][] = [];
  for (let i = 0; i < uniqueObjIds.length; i += 128) {
    const slice = uniqueObjIds.slice(i, i + 128);
    depChunks.push(slice);
    calls.push(deps('dependenciesCurrentBatch', slice));
  }
  const evIdSet = new Set<bigint>();
  const uniquePairs: { evidenceId: bigint; packageId: bigint; key: string }[] = [];
  const pairEvIds: bigint[] = [];
  const pairPkgIds: bigint[] = [];
  const seenPairs = seen?.pairs ?? new Set<string>();
  for (const pair of pairs) {
    if (pair.evidenceId > 0n && !seen?.evidenceIds.has(pair.evidenceId)) evIdSet.add(pair.evidenceId);
    if (pair.evidenceId <= 0n || pair.packageId <= 0n) continue;
    const key = `${pair.evidenceId}:${pair.packageId}`;
    if (!seenPairs.has(key)) {
      seenPairs.add(key);
      uniquePairs.push({ ...pair, key });
      pairEvIds.push(pair.evidenceId);
      pairPkgIds.push(pair.packageId);
    }
  }
  const uniqueEvidenceIds = sortBig([...evIdSet]);
  if (seen) for (const id of uniqueEvidenceIds) seen.evidenceIds.add(id);
  const evStart = calls.length;
  for (const id of uniqueEvidenceIds) calls.push(ev('getEvidenceReference', id));
  const availIdx = uniquePairs.length
    ? calls.push(ev('areEvidenceAvailableForPackages', pairEvIds, pairPkgIds)) - 1
    : -1;
  return { depStart, depChunks, evStart, uniqueEvidenceIds, availIdx, uniquePairs };
}

function stateDetails() {
  return {
    depCurrency: new Map<bigint, boolean>(),
    evidenceById: new Map<bigint, OnChainEvidenceRef>(),
    availableByPair: new Map<string, boolean>(),
  };
}

function decodeDepAndEvidence(
  plan: PackedDepEvidencePlan,
  getResult: <T>(idx: number) => T,
  details = stateDetails(),
) {
  const { depCurrency, evidenceById, availableByPair } = details;
  for (let c = 0; c < plan.depChunks.length; c++) {
    const slice = plan.depChunks[c]!;
    const flags = getResult<readonly boolean[]>(plan.depStart + c);
    for (let j = 0; j < slice.length; j++) depCurrency.set(slice[j]!, !!flags[j]);
  }
  for (let i = 0; i < plan.uniqueEvidenceIds.length; i++) {
    evidenceById.set(plan.uniqueEvidenceIds[i]!, getResult<OnChainEvidenceRef>(plan.evStart + i));
  }
  if (plan.availIdx !== -1) {
    const flags = getResult<readonly boolean[]>(plan.availIdx);
    for (let i = 0; i < plan.uniquePairs.length; i++) {
      availableByPair.set(plan.uniquePairs[i]!.key, !!flags[i]);
    }
  }
  return details;
}

const buildAuthorityEntry = (
  role: 'creator' | 'allocator',
  account: Address,
  roleKey: Hex,
  authorityId: Hex,
  subject: OnChainSubject | null,
  delegation?: AuthorityDelegationMandateWire,
): AuthoritySubjectSummaryWire => ({
  role,
  account,
  roleKey,
  authorityId,
  subjectRegistered: subject !== null,
  active: !!subject?.[5],
  assignedAt: subject ? str(subject[6]) : '0',
  deactivatedAt: subject ? str(subject[7]) : '0',
  uri: subject ? subject[4] : '',
  ...(delegation ? { delegation } : {}),
});

interface ChallengeCaseDedupe {
  readonly claimedCaseIds: Set<bigint>;
  readonly waitForClaimed?: Promise<void>;
  readonly onWave1Done?: () => void;
}

/**
 * Read request challenges, core challenges, and linked correction cases/findings/dispositions at one pinned read point.
 */
export function readChallengesAndCorrectionsAtPoint(
  client: PublicClient,
  sdk: AvaSdk,
  correctionsAddress: Address,
  input: {
    readonly requestChallengeIds?: readonly bigint[];
    readonly coreChallengeIds?: readonly bigint[];
    readonly correctionCaseIds?: readonly bigint[];
  },
  point: ReadPoint,
): Promise<ChallengesAndCorrectionsWire> {
  return readChallengesAndCorrectionsInternal(client, sdk, correctionsAddress, input, point);
}

async function readChallengesAndCorrectionsInternal(
  client: PublicClient,
  sdk: AvaSdk,
  correctionsAddress: Address,
  input: {
    readonly requestChallengeIds?: readonly bigint[];
    readonly coreChallengeIds?: readonly bigint[];
    readonly correctionCaseIds?: readonly bigint[];
  },
  point: ReadPoint,
  dedupe?: ChallengeCaseDedupe,
): Promise<ChallengesAndCorrectionsWire> {
  const a = sdk.deployment.addresses;
  const req = bind(a.requests, explainAbi);
  const ch = bind(a.challenges, explainAbi);
  const corr = bind(correctionsAddress, explainAbi);
  const read = (calls: readonly CanonicalReadCall[]) => readMany(client, sdk, point, calls);

  let initialCaseIds: readonly bigint[];
  let knownCaseIds: Set<bigint>;
  let discoveredCaseIds: Set<bigint>;
  let initialCaseStart: number;
  let wave1: unknown[];
  let requestChallenges: RequestChallengeSummaryWire[];
  let coreChallenges: CoreChallengeSummaryWire[];

  const pushCaseReads = (calls: CanonicalReadCall[], ids: readonly bigint[]) => {
    for (const caseId of ids) calls.push(corr('getCase', caseId), corr('findingIdByCase', caseId));
  };
  const decodeCaseReads = (
    targetCases: Map<bigint, OnChainCase>,
    targetFindings: Map<bigint, bigint>,
    ids: readonly bigint[],
    results: readonly unknown[],
    offset = 0,
  ) => {
    for (let i = 0; i < ids.length; i++) {
      const caseId = ids[i]!;
      targetCases.set(caseId, results[offset + i * 2] as OnChainCase);
      targetFindings.set(caseId, results[offset + i * 2 + 1] as bigint);
    }
  };

  // Always signal wave-1 completion on exit so concurrent extra-challenge readers never deadlock.
  try {
    const reqChallengeIds = uniqueSortedBigInts(input.requestChallengeIds ?? []);
    const coreChallengeIds = uniqueSortedBigInts(input.coreChallengeIds ?? []);
    initialCaseIds = uniqueSortedBigInts(input.correctionCaseIds ?? []);
    knownCaseIds = new Set<bigint>(initialCaseIds);
    discoveredCaseIds = new Set<bigint>(initialCaseIds);

    const wave1Calls: CanonicalReadCall[] = [];
    for (const id of reqChallengeIds) {
      wave1Calls.push(req('getRequestChallenge', id), req('correctionReviewCaseIdByChallenge', id));
    }
    const coreStart = wave1Calls.length;
    for (const id of coreChallengeIds) {
      wave1Calls.push(ch('getChallenge', id), ch('correctionReviewCaseIdByChallenge', id));
    }
    initialCaseStart = wave1Calls.length;
    pushCaseReads(wave1Calls, initialCaseIds);
    wave1 = await read(wave1Calls);

    requestChallenges = reqChallengeIds.map((_, i) => {
      const [
        id, requestId, target, challengerSubjectId, evidenceId, decisionEvidenceId, outcome,
        , , , , filedBy, resolvedBy, , filedAt, resolvedAt,
      ] = wave1[i * 2] as OnChainRequestChallenge;
      const caseId = wave1[i * 2 + 1] as bigint;
      if (caseId > 0n) discoveredCaseIds.add(caseId);
      return {
        challengeId: str(id),
        requestId: str(requestId),
        target,
        outcome,
        challengerSubjectId,
        evidenceId: str(evidenceId),
        decisionEvidenceId: str(decisionEvidenceId),
        filedBy,
        resolvedBy,
        filedAt: str(filedAt),
        resolvedAt: str(resolvedAt),
        correctionCaseId: str(caseId),
      };
    });

    coreChallenges = coreChallengeIds.map((_, i) => {
      const [
        id, , , packageId, targetPackageId, , challengeRecognisedStateId, challengedRecognisedStateId,
        challengerSubjectId, evidenceReceiptId, , , , , , , status, outcome, ,
        filedBy, filedAt, decisionEvidenceReceiptId,
      ] = wave1[coreStart + i * 2] as OnChainCoreChallenge;
      const caseId = wave1[coreStart + i * 2 + 1] as bigint;
      if (caseId > 0n) discoveredCaseIds.add(caseId);
      return {
        challengeId: str(id),
        challengedRecognisedStateId: str(challengedRecognisedStateId),
        challengeRecognisedStateId: str(challengeRecognisedStateId),
        status,
        outcome,
        packageId: str(packageId),
        targetPackageId: str(targetPackageId),
        challengerSubjectId,
        evidenceReceiptId: str(evidenceReceiptId),
        decisionEvidenceReceiptId: str(decisionEvidenceReceiptId),
        filedBy,
        filedAt: str(filedAt),
        correctionCaseId: str(caseId),
      };
    });

    if (dedupe) {
      if (dedupe.waitForClaimed) {
        if (discoveredCaseIds.size > 0) {
          await dedupe.waitForClaimed;
          for (const id of dedupe.claimedCaseIds) discoveredCaseIds.delete(id);
        }
      } else {
        for (const id of discoveredCaseIds) dedupe.claimedCaseIds.add(id);
      }
    }
  } finally {
    if (dedupe && !dedupe.waitForClaimed) dedupe.onWave1Done?.();
  }

  const allCaseIds = sortBig([...discoveredCaseIds]);
  if (allCaseIds.length === 0) {
    return { requestChallenges, coreChallenges, correctionCases: [] };
  }

  const caseRecordById = new Map<bigint, OnChainCase>();
  const findingIdByCaseId = new Map<bigint, bigint>();
  decodeCaseReads(caseRecordById, findingIdByCaseId, initialCaseIds, wave1, initialCaseStart);

  const extraCaseIds = allCaseIds.filter(caseId => !knownCaseIds.has(caseId));
  if (extraCaseIds.length > 0) {
    const caseCalls: CanonicalReadCall[] = [];
    pushCaseReads(caseCalls, extraCaseIds);
    decodeCaseReads(caseRecordById, findingIdByCaseId, extraCaseIds, await read(caseCalls));
  }

  const caseRecords: OnChainCase[] = [];
  const findingIds: bigint[] = [];
  const detailCalls: CanonicalReadCall[] = [];
  const reviewIdxById = new Map<bigint, number>();
  const findingIdxById = new Map<bigint, number>();
  for (let i = 0; i < allCaseIds.length; i++) {
    const caseId = allCaseIds[i]!;
    const rec = caseRecordById.get(caseId)!;
    const findingId = findingIdByCaseId.get(caseId)!;
    const reviewId = rec[4];
    caseRecords.push(rec);
    findingIds.push(findingId);
    if (reviewId > 0n && !reviewIdxById.has(reviewId)) {
      reviewIdxById.set(reviewId, detailCalls.length);
      detailCalls.push(corr('getReview', reviewId));
    }
    if (findingId > 0n && !findingIdxById.has(findingId)) {
      findingIdxById.set(findingId, detailCalls.length);
      detailCalls.push(corr('getFinding', findingId), corr('supersededByFindingId', findingId));
    }
  }
  const detailResults = await read(detailCalls);

  const correctionCases: CorrectionCaseSummaryWire[] = allCaseIds.map((_, i) => {
    const [id, origin, inputTuple, acceptedAt, reviewId] = caseRecords[i]!;
    const [kind, , , , , sourceStateId, originCaseId, targetId] = inputTuple;
    const findingId = findingIds[i]!;
    const review = reviewId > 0n ? (detailResults[reviewIdxById.get(reviewId)!] as OnChainReview) : null;
    const fIdx = findingId > 0n ? findingIdxById.get(findingId)! : -1;
    const finding = fIdx !== -1 ? (detailResults[fIdx] as OnChainFinding) : null;
    const supersededBy = fIdx !== -1 ? (detailResults[fIdx + 1] as bigint) : 0n;
    const reviewOutcome = review ? review[1][2] : null;
    return {
      caseId: str(id),
      origin,
      originCaseId: str(originCaseId),
      kind,
      targetId: str(targetId),
      sourceStateId: str(sourceStateId),
      acceptedAt: str(acceptedAt),
      reviewId: str(reviewId),
      reviewOutcome,
      reviewedAt: review ? str(review[3]) : null,
      findingId: str(findingId),
      findingClaimHash: finding ? finding[3] : null,
      findingUseScopeHash: finding ? finding[4] : null,
      findingSupersededBy: str(supersededBy),
      activeDispositionOutcome: reviewOutcome,
    };
  });

  return { requestChallenges, coreChallenges, correctionCases };
}

type DependencyEdge = { readonly recognisedStateId: bigint; readonly transitionId: bigint };
type WorkflowPair = { readonly appId: Hex; readonly workflowKey: Hex; readonly key: string };

async function traceUpstreamAtPoint(
  client: PublicClient,
  sdk: AvaSdk,
  rootObjectIds: readonly bigint[],
  dependenciesAddress: Address,
  point: ReadPoint,
  maxDepth: number,
  maxNodes: number,
  supporting?: {
    readonly dependencies: ReadonlyMap<bigint, readonly DependencyEdge[]>;
    readonly states: readonly OnChainState[];
    readonly details: ReturnType<typeof stateDetails>;
  },
  verifyKernelAddress?: Address,
): Promise<UpstreamDependencyTraceResult> {
  const initialObjects = uniqueSortedBigInts(rootObjectIds);
  if (!initialObjects.length || (supporting && initialObjects.every(id => supporting.dependencies.get(id)?.length === 0))) {
    return { nodes: [], truncated: false, cycleDetected: false, referencedPackageIds: [] };
  }

  const read = (calls: readonly CanonicalReadCall[]) => readMany(client, sdk, point, calls);
  const a = sdk.deployment.addresses;
  const deps = bind(dependenciesAddress, explainDependenciesAbi);
  const kern = bind(a.kernel, explainAbi);
  const expandedObjects = new Set<bigint>(initialObjects);
  const visitedEdges = new Set<string>();
  const rawEdges: {
    readonly depth: number;
    readonly childObjectId: bigint;
    readonly recognisedStateId: bigint;
    readonly pinnedTransitionId: bigint;
  }[] = [];
  // Reuse reads for states reached through multiple edges. Check the pinned transition on each edge.
  const stateById = new Map<bigint, OnChainState>();
  if (supporting) for (const state of supporting.states) stateById.set(state[0], state);
  const details = supporting?.details ?? stateDetails();
  const { depCurrency, evidenceById, availableByPair } = details;
  const pendingHydrationStates: OnChainState[] = [];
  const hydrationSeen: HydrationDedupeState = {
    objectIds: new Set(depCurrency.keys()),
    evidenceIds: new Set(evidenceById.keys()),
    pairs: new Set(availableByPair.keys()),
  };
  const packedHydrationPlans: {
    readonly plan: PackedDepEvidencePlan;
    readonly settled: CanonicalSettledReadResult[];
  }[] = [];
  let pendingKernelCheck = verifyKernelAddress;
  const readDepsWithPendingHydration = async (
    targetObjects: readonly bigint[],
  ): Promise<(readonly DependencyEdge[])[]> => {
    const depCalls = targetObjects.map(objectId => deps('getDependencies', objectId));
    if (pendingKernelCheck !== undefined) {
      const expectedKernel = pendingKernelCheck;
      pendingKernelCheck = undefined;
      const results = await read([deps('GOVERNANCE_KERNEL'), ...depCalls]);
      const depsKernel = results[0];
      if (!isNonZeroAddress(depsKernel) || low(depsKernel) !== low(expectedKernel)) {
        throw new AvaReadError();
      }
      return results.slice(1) as (readonly DependencyEdge[])[];
    }
    if (pendingHydrationStates.length === 0) {
      return (await read(depCalls)) as (readonly DependencyEdge[])[];
    }
    const packedCalls: CanonicalReadCall[] = [...depCalls];
    const plan = appendDepAndEvidenceCalls(
      packedCalls,
      dependenciesAddress,
      a.evidence,
      pendingHydrationStates.map(s => s[1]),
      pendingHydrationStates.map(s => ({ evidenceId: s[8], packageId: s[4] })),
      hydrationSeen,
    );
    pendingHydrationStates.length = 0;
    if (packedCalls.length === depCalls.length) {
      return (await read(depCalls)) as (readonly DependencyEdge[])[];
    }
    // Report dependency lookup failures before errors in the supporting records read alongside them.
    const settled = await readContractsCanonicalSettled(client, packedCalls, point, sdk.batchOptions);
    const depLists = targetObjects.map((_, i) => unwrapCanonicalResult<readonly DependencyEdge[]>(settled[i]!));
    packedHydrationPlans.push({ plan, settled });
    return depLists;
  };
  let frontier = initialObjects;
  let truncated = false;
  let cycleDetected = false;

  for (let depth = 1; depth <= maxDepth && frontier.length > 0; depth++) {
    const depLists = depth === 1 && supporting
      ? frontier.map(objectId => supporting.dependencies.get(objectId)!)
      : await readDepsWithPendingHydration(frontier);

    const newEdges: typeof rawEdges = [];
    const newStateIds = new Set<bigint>();
    for (let i = 0; i < frontier.length; i++) {
      const childObjectId = frontier[i]!;
      for (const dep of depLists[i] ?? []) {
        if (dep.recognisedStateId <= 0n || dep.transitionId <= 0n) continue;
        const edgeKey = `${childObjectId}:${dep.recognisedStateId}:${dep.transitionId}`;
        if (visitedEdges.has(edgeKey)) continue;
        if (rawEdges.length + newEdges.length >= maxNodes) {
          truncated = true;
          break;
        }
        visitedEdges.add(edgeKey);
        newEdges.push({
          depth,
          childObjectId,
          recognisedStateId: dep.recognisedStateId,
          pinnedTransitionId: dep.transitionId,
        });
        if (!stateById.has(dep.recognisedStateId)) newStateIds.add(dep.recognisedStateId);
      }
      if (truncated) break;
    }

    if (newStateIds.size > 0) {
      const sortedIds = sortBig([...newStateIds]);
      const states = (await read(sortedIds.map(id => kern('getRecognisedState', id)))) as OnChainState[];
      for (let i = 0; i < sortedIds.length; i++) {
        const st = states[i]!;
        stateById.set(sortedIds[i]!, st);
        pendingHydrationStates.push(st);
      }
    }

    rawEdges.push(...newEdges);
    const nextFrontierSet = new Set<bigint>();
    for (const edge of newEdges) {
      const state = stateById.get(edge.recognisedStateId);
      const governedObjectId = state?.[1] ?? 0n;
      if (governedObjectId <= 0n) continue;
      if (governedObjectId >= edge.childObjectId) cycleDetected = true;
      if (expandedObjects.has(governedObjectId)) continue;
      expandedObjects.add(governedObjectId);
      nextFrontierSet.add(governedObjectId);
    }

    const nextFrontier = sortBig([...nextFrontierSet]);
    if (truncated) break;
    if (depth === maxDepth && nextFrontier.length > 0) {
      // Check whether objects at the depth limit have more ancestors before marking the trace truncated.
      const boundaryDeps = await readDepsWithPendingHydration(nextFrontier);
      if (boundaryDeps.some((list, idx) => {
        const childObjectId = nextFrontier[idx]!;
        return list.some(dep =>
          dep.recognisedStateId > 0n
          && dep.transitionId > 0n
          && !visitedEdges.has(`${childObjectId}:${dep.recognisedStateId}:${dep.transitionId}`),
        );
      })) truncated = true;
      break;
    }
    frontier = nextFrontier;
  }

  if (rawEdges.length === 0) {
    return { nodes: [], truncated, cycleDetected, referencedPackageIds: [] };
  }

  for (const { plan, settled } of packedHydrationPlans) {
    decodeDepAndEvidence(plan, idx => unwrapCanonicalResult(settled[idx]!), details);
  }
  if (pendingHydrationStates.length > 0) {
    const finalCalls: CanonicalReadCall[] = [];
    const finalPlan = appendDepAndEvidenceCalls(
      finalCalls,
      dependenciesAddress,
      a.evidence,
      pendingHydrationStates.map(s => s[1]),
      pendingHydrationStates.map(s => ({ evidenceId: s[8], packageId: s[4] })),
      hydrationSeen,
    );
    if (finalCalls.length > 0) {
      const finalResults = await read(finalCalls);
      decodeDepAndEvidence(finalPlan, idx => finalResults[idx] as never, details);
    }
  }

  const nodes: UpstreamDependencyNodeWire[] = rawEdges.map(edge => {
    const [, governedObjectId, appId, workflowKey, packageId, stage, status, , evidenceReceiptId, , , lastTransitionId] = stateById.get(edge.recognisedStateId)!;
    const evRef = evidenceById.get(evidenceReceiptId);
    const evidenceAvailable = availableByPair.get(`${evidenceReceiptId}:${packageId}`) ?? false;
    const depsCurrent = depCurrency.get(governedObjectId) ?? false;
    const sourceEligible = stage === STAGE_VERIFICATION
      && lastTransitionId === edge.pinnedTransitionId
      && ELIGIBLE_STATUSES.has(status)
      && evidenceAvailable
      && depsCurrent;
    return {
      depth: edge.depth,
      childObjectId: str(edge.childObjectId),
      recognisedStateId: str(edge.recognisedStateId),
      pinnedTransitionId: str(edge.pinnedTransitionId),
      governedObjectId: str(governedObjectId),
      appId,
      workflowKey,
      packageId: str(packageId),
      stage,
      status,
      lastTransitionId: str(lastTransitionId),
      evidenceReceiptId: str(evidenceReceiptId),
      evidenceCommitment: evRef ? evRef[4] : zeroHash,
      evidenceStatus: evRef ? evRef[9] : 0,
      evidenceAvailableForPackage: evidenceAvailable,
      dependenciesCurrent: depsCurrent,
      sourceEligible,
    };
  });

  return {
    nodes,
    truncated,
    cycleDetected,
    referencedPackageIds: uniqueSortedBigInts(rawEdges.map(edge => stateById.get(edge.recognisedStateId)![4])),
  };
}

/**
 * Follow upstream dependencies for one or more governed objects at one canonical block.
 * Report cycles and whether the depth or node limit truncated the trace.
 */
export async function buildUpstreamDependencyTrace(
  client: PublicClient,
  sdk: AvaSdk,
  rootObjectIds: readonly bigint[],
  options: UpstreamDependencyTraceOptions = {},
): Promise<UpstreamDependencyTraceResult> {
  for (const id of rootObjectIds) assertPositiveBigInt(id, 'objectId');
  const { maxDepth, maxNodes } = validateDepthAndNodes(options.maxDepth, options.maxNodes);
  const explicitDependenciesAddress = options.dependenciesAddress;
  if (explicitDependenciesAddress !== undefined && !isNonZeroAddress(explicitDependenciesAddress)) {
    throw new Error('Invalid dependenciesAddress');
  }
  let verifiedDependenciesToCache: Address | undefined;
  const result = await withVerifiedCanonicalSnapshot(client, sdk.deployment.chainId, async snapshot => {
    if (rootObjectIds.length === 0) {
      return { nodes: [], truncated: false, cycleDetected: false, referencedPackageIds: [] };
    }
    const kernelAddress = sdk.deployment.addresses.kernel;
    let dependenciesAddress = explicitDependenciesAddress
      ?? await peekValidScopedHelper(options.point, client, 'dependencies', kernelAddress);
    let verifyForCache = false;
    if (!dependenciesAddress) {
      dependenciesAddress = (await readMany(client, sdk, snapshot.point, [
        bind(kernelAddress, explainAbi)('DEPENDENCIES'),
      ]))[0] as Address;
      verifyForCache = isNonZeroAddress(dependenciesAddress) && hasPinnedHelperScope(options.point);
    }
    const trace = await traceUpstreamAtPoint(
      client,
      sdk,
      rootObjectIds,
      dependenciesAddress,
      snapshot.point,
      maxDepth,
      maxNodes,
      undefined,
      verifyForCache ? kernelAddress : undefined,
    );
    if (verifyForCache) verifiedDependenciesToCache = dependenciesAddress;
    return trace;
  }, options.point);
  if (verifiedDependenciesToCache) {
    storeScopedHelper(options.point, client, 'dependencies', sdk.deployment.addresses.kernel, verifiedDependenciesToCache);
  }
  return result;
}

/**
 * Trace the request, supporting states and any recorded effect at one canonical block.
 * Use RPC alone or supply indexed history from the AVA query service.
 */
export async function explainRequestOnChain(
  client: PublicClient,
  sdk: AvaSdk,
  requestId: bigint,
  options: ExplainRequestOptions = {},
): Promise<RequestExplanation> {
  assertPositiveBigInt(requestId, 'requestId');
  const { maxDepth, maxNodes } = validateDepthAndNodes(options.maxDepth, options.maxNodes);
  const ext = options.extensions;
  if (ext) {
    const extDep = ext.sdk.deployment;
    const sameCore = extDep.chainId === sdk.deployment.chainId
      && (Object.keys(sdk.deployment.addresses) as (keyof typeof sdk.deployment.addresses)[]).every(
        k => extDep.addresses[k].toLowerCase() === sdk.deployment.addresses[k].toLowerCase(),
      );
    if (!sameCore) {
      throw new Error('Explain extensions deployment does not match sdk deployment');
    }
  }
  const supplemental = options.supplemental;
  const pinnedBlockNumber = options.pinnedBlockNumber;
  if (pinnedBlockNumber !== undefined) {
    if (typeof pinnedBlockNumber !== 'bigint' || pinnedBlockNumber < 0n) {
      throw new TypeError('Invalid pinnedBlockNumber');
    }
    if (options.point === undefined || typeof options.point === 'bigint') {
      throw new TypeError('pinnedBlockNumber requires a canonical blockHash point');
    }
    assertValidReadPoint(options.point);
  }

  const pendingHelperStores: Array<['execution' | 'dependencies' | 'corrections', Address, Address]> = [];
  const hasHelperScope = hasPinnedHelperScope(options.point);

  const runAtSnapshot = async (snapshot: {
    readonly blockNumber: bigint;
    readonly blockHash: Hex;
    readonly point: Readonly<{ blockHash: Hex; requireCanonical: true }>;
  }): Promise<RequestExplanation | ExplainTargetNotFoundError> => {
    pendingHelperStores.length = 0;
    const point = snapshot.point;
    const a = sdk.deployment.addresses;
    const read = (calls: readonly CanonicalReadCall[]) => readMany(client, sdk, point, calls);
    const req = bind(a.requests, explainAbi);
    const kern = bind(a.kernel, explainAbi);
    const iden = bind(a.identities, explainAbi);
    const pkgs = bind(a.packages, explainAbi);

    // Read the request and links needed to plan the remaining calls.
    const [cachedExecution, cachedDependencies, cachedCorrections] = await Promise.all([
      peekValidScopedHelper(options.point, client, 'execution', a.requests),
      peekValidScopedHelper(options.point, client, 'dependencies', a.kernel),
      peekValidScopedHelper(options.point, client, 'corrections', a.kernel),
    ]);
    const wave1Calls: CanonicalReadCall[] = [
      req('getRequest', requestId),
      req('getSupportWitness', requestId),
      req('decisionRequestIdByExecution', requestId),
      req('lastResolutionIdByRequest', requestId),
    ];
    const execIdx = cachedExecution ? -1 : wave1Calls.push(req('EXECUTION')) - 1;
    const depsIdx = cachedDependencies ? -1 : wave1Calls.push(kern('DEPENDENCIES')) - 1;
    const corrIdx = cachedCorrections ? -1 : wave1Calls.push(kern('CORRECTIONS')) - 1;
    const wave1Settled = await readContractsCanonicalSettled(client, wave1Calls, point, sdk.batchOptions);

    // Confirm the block before reporting a root lookup revert as missing data.
    const requestEntry = wave1Settled[0]!;
    if (requestEntry.status === 'failure') {
      if (isContractRevert(requestEntry.error)) {
        return new ExplainTargetNotFoundError('request', requestId);
      }
      throw requestEntry.error;
    }
    const [
      reqId, [primaryStateId, executor], primaryTransitionId, , reqAppId, reqWorkflowKey, reqPackageId, , ,
      creator, creatorRoleKey, creatorAuthorityId, allocator, allocatorRoleKey, allocatorAuthorityId,
      triggeredBy, cancelled, consumed, completed, effectHash, createdAt, approvedAt, consumedAt, completedAt,
    ] = requestEntry.result as OnChainRequestRecord;
    const scopedWitnesses = unwrapCanonicalResult<readonly OnChainWitness[]>(wave1Settled[1]!);
    const decisionRequestId = unwrapCanonicalResult<bigint>(wave1Settled[2]!);
    const lastResolutionId = unwrapCanonicalResult<bigint>(wave1Settled[3]!);
    const executionAddress = cachedExecution ?? unwrapCanonicalResult<Address>(wave1Settled[execIdx]!);
    const dependenciesAddress = cachedDependencies ?? unwrapCanonicalResult<Address>(wave1Settled[depsIdx]!);
    const correctionsAddress = cachedCorrections ?? unwrapCanonicalResult<Address>(wave1Settled[corrIdx]!);
    const verifyDepsForCache = !cachedDependencies && hasHelperScope && isNonZeroAddress(dependenciesAddress);
    if (hasHelperScope) {
      if (!cachedExecution && isNonZeroAddress(executionAddress)) {
        pendingHelperStores.push(['execution', a.requests, executionAddress]);
      }
      if (!cachedCorrections && isNonZeroAddress(correctionsAddress)) {
        pendingHelperStores.push(['corrections', a.kernel, correctionsAddress]);
      }
    }

    // Collect ordered unique supporting states: primary first, then scoped witnesses.
    const supportingSpecs: { readonly role: 'primary' | 'witness'; readonly stateId: bigint; readonly pinnedTransitionId: bigint }[] = [
      { role: 'primary', stateId: primaryStateId, pinnedTransitionId: primaryTransitionId },
    ];
    const seenSupportingIds = new Set<bigint>([primaryStateId]);
    for (const [wStateId, wTransitionId] of scopedWitnesses) {
      if (wStateId > 0n && !seenSupportingIds.has(wStateId)) {
        seenSupportingIds.add(wStateId);
        supportingSpecs.push({ role: 'witness', stateId: wStateId, pinnedTransitionId: wTransitionId });
      }
    }

    const supportingStateIds = supportingSpecs.map(spec => spec.stateId);
    const indexedStateHistory = supplemental?.resolveStateHistory?.(supportingStateIds);

    // Known challenges and corrections can load while resolving delegation and supporting states.
    const knownCoreChallengeIds = uniqueSortedBigInts(indexedStateHistory?.coreChallengeIds ?? []);
    const knownCoreChallengeIdSet = new Set<bigint>(knownCoreChallengeIds);
    const claimedCaseIds = new Set<bigint>();
    let markKnownCasesReady!: () => void;
    const knownCasesReady = new Promise<void>(resolve => { markKnownCasesReady = resolve; });
    const knownChallengesPromise = readChallengesAndCorrectionsInternal(
      client,
      sdk,
      correctionsAddress,
      {
        requestChallengeIds: [...(lastResolutionId > 0n ? [lastResolutionId] : []), ...(supplemental?.requestChallengeIds ?? [])],
        coreChallengeIds: knownCoreChallengeIds,
        correctionCaseIds: supplemental?.correctionCaseIds,
      },
      point,
      { claimedCaseIds, onWave1Done: markKnownCasesReady },
    );
    knownChallengesPromise.catch(() => {});

    try {
      const delegationMatches = await supplemental?.resolveDelegationMandates?.({
        creator,
        creatorAuthorityId,
        allocator,
        allocatorAuthorityId,
        decisionRequestId,
      });
      const hasAllocator = low(allocator) !== zeroAddress;
      const decisionsAddress = ext?.addresses.decisions;
      const delegationAddress = ext?.addresses.delegation;
      const decCall = decisionsAddress ? bind(decisionsAddress, explainDecisionsAbi) : undefined;
      const delCall = delegationAddress ? bind(delegationAddress, explainAbi) : undefined;

      // Load each known actor and supporting state once at this read point.
      const wave2Calls: CanonicalReadCall[] = [
        bind(executionAddress, explainAbi)('isSplit', requestId),
      ];
      const pushSubject = (id: Hex) => id === zeroHash ? -1 : wave2Calls.push(iden('getSubject', id)) - 1;
      const creatorSubjectIdx = pushSubject(creatorAuthorityId);
      const allocatorSubjectIdx = !hasAllocator ? -1
        : allocatorAuthorityId === creatorAuthorityId ? creatorSubjectIdx : pushSubject(allocatorAuthorityId);
      const stateStartIdx = wave2Calls.length;
      for (const stateId of supportingStateIds) {
        wave2Calls.push(kern('getRecognisedState', stateId));
      }
      const decisionReqIdx = decisionRequestId > 0n && decCall
        ? wave2Calls.push(decCall('getRequest', decisionRequestId)) - 1
        : -1;
      const pushMandate = (mandateId?: bigint): number =>
        mandateId && mandateId > 0n && delCall
          ? wave2Calls.push(delCall('getMandate', mandateId), delCall('isMandateActive', mandateId)) - 2
          : -1;
      const creatorMandateIdx = pushMandate(delegationMatches?.creatorMandateId);
      // Look up mandates separately for each action, even when the subject matches.
      const allocatorMandateIdx = !hasAllocator
        ? -1
        : delegationMatches?.allocatorMandateId === delegationMatches?.creatorMandateId
          ? creatorMandateIdx
          : pushMandate(delegationMatches?.allocatorMandateId);

      const wave2Settled = await readContractsCanonicalSettled(client, wave2Calls, point, sdk.batchOptions);
      const splitMode = unwrapCanonicalResult<boolean>(wave2Settled[0]!);
      const creatorSubject = creatorSubjectIdx === -1 ? null : unwrapOrRevert<OnChainSubject, null>(wave2Settled[creatorSubjectIdx]!, null);
      const allocatorSubject = allocatorSubjectIdx === -1 ? null : unwrapOrRevert<OnChainSubject, null>(wave2Settled[allocatorSubjectIdx]!, null);
      const supportingStates = supportingStateIds.map((_, i) =>
        unwrapCanonicalResult<OnChainState>(wave2Settled[stateStartIdx + i]!),
      );
      const decisionRequestRecord = decisionReqIdx === -1
        ? null
        : unwrapCanonicalResult<OnChainDecisionRequest>(wave2Settled[decisionReqIdx]!);

      const delegationLimitations: string[] = [];
      const decodeMandate = (
        role: 'creator' | 'allocator',
        suppliedMandateId: bigint | undefined,
        idx: number,
        expectedAccount: Address,
        expectedRoleKey: Hex,
        expectedSubjectId: Hex,
      ): AuthorityDelegationMandateWire | undefined => {
        if (idx === -1) return undefined;
        const m = unwrapOrRevert<OnChainMandate, undefined>(wave2Settled[idx]!, undefined);
        if (!m) {
          delegationLimitations.push(
            `Delegation mandate #${suppliedMandateId} supplied for ${role} could not be read (reverted); no attributable delegation reported.`,
          );
          return undefined;
        }
        const active = unwrapOrRevert<boolean, undefined>(wave2Settled[idx + 1]!, undefined);
        if (active === undefined) {
          delegationLimitations.push(
            `Delegation mandate #${suppliedMandateId} supplied for ${role} active status could not be read (reverted); no attributable delegation reported.`,
          );
          return undefined;
        }
        const [id, appId, workflowKey, roleKey, , principalSubjectId, , , , principalAccount, , maxUses, delegate, validAfter, usedCount, target, , validUntil, , , allowOffchainReceipts, revoked, frozen] = m;
        if (id !== suppliedMandateId) throw new AvaReadError();
        const nonExecutionMandate = allowOffchainReceipts === true || usedCount === 0;
        const targetMismatch = !(
          low(target) === low(a.requests)
          || (role === 'allocator' && decisionRequestId > 0n && Boolean(decisionsAddress) && low(target) === low(decisionsAddress!))
        );
        if (
          low(appId) !== low(reqAppId)
          || low(workflowKey) !== low(reqWorkflowKey)
          || low(roleKey) !== low(expectedRoleKey)
          || low(principalSubjectId) !== low(expectedSubjectId)
          || low(principalAccount) !== low(expectedAccount)
          || targetMismatch
          || nonExecutionMandate
        ) {
          delegationLimitations.push(
            nonExecutionMandate
              ? `Delegation mandate #${id} supplied for ${role} is not a consumed on-chain execution mandate for request #${requestId} (allowOffchainReceipts=${allowOffchainReceipts}, usedCount=${usedCount}); no attributable delegation reported.`
              : targetMismatch
                ? `Delegation mandate #${id} supplied for ${role} targets ${target}, which does not match request #${requestId} execution target; no attributable delegation reported.`
                : `Delegation mandate #${id} supplied for ${role} does not match request #${requestId} app/workflow/role/principal scope; no attributable delegation reported.`,
          );
          return undefined;
        }
        return {
          mandateId: str(id),
          principalAccount,
          principalSubjectId,
          delegate,
          active,
          revoked,
          frozen,
          validAfter: str(validAfter),
          validUntil: str(validUntil),
          usedCount,
          maxUses,
        };
      };
      const creatorDelegation = decodeMandate('creator', delegationMatches?.creatorMandateId, creatorMandateIdx, creator, creatorRoleKey, creatorAuthorityId);
      const allocatorDelegation = decodeMandate('allocator', delegationMatches?.allocatorMandateId, allocatorMandateIdx, allocator, allocatorRoleKey, allocatorAuthorityId);

      // Batch the first dependency edges with evidence, transitions and known packages.
      const transitionIdsByState = new Map<bigint, bigint[]>();
      const allTransitionIdsSet = new Set<bigint>();
      for (let i = 0; i < supportingSpecs.length; i++) {
        const spec = supportingSpecs[i]!;
        const ids = uniqueSortedBigInts([
          spec.pinnedTransitionId,
          supportingStates[i]![11],
          ...(indexedStateHistory?.transitionIdsByStateId?.get(spec.stateId) ?? []),
        ]);
        transitionIdsByState.set(spec.stateId, ids);
        for (const tid of ids) allTransitionIdsSet.add(tid);
      }
      const allTransitionIds = sortBig([...allTransitionIdsSet]);

      const chosenDecisionId = decisionRequestRecord
        ? (decisionRequestRecord[8] > 0n ? decisionRequestRecord[8] : decisionRequestRecord[7])
        : 0n;

      const supportingObjIds = supportingStates.map(s => s[1]);
      const depth1ObjIds = uniqueSortedBigInts(supportingObjIds);
      const knownPackageIds = uniqueSortedBigInts([
        reqPackageId,
        ...supportingStates.map(s => s[4]),
      ]);
      const knownWfPairs: WorkflowPair[] = [];
      const seenKnownWf = new Set<string>();
      const addKnownWf = (appId: Hex, workflowKey: Hex) => {
        const key = wfKeyOf(appId, workflowKey);
        if (!seenKnownWf.has(key)) {
          seenKnownWf.add(key);
          knownWfPairs.push({ appId, workflowKey, key });
        }
      };
      if (knownPackageIds.length > 0) {
        addKnownWf(reqAppId, reqWorkflowKey);
        for (const s of supportingStates) addKnownWf(s[2], s[3]);
      }

      const deps = bind(dependenciesAddress, explainDependenciesAbi);
      const wave3Calls: CanonicalReadCall[] = [];
      const supportingPlan = appendDepAndEvidenceCalls(
        wave3Calls,
        dependenciesAddress,
        a.evidence,
        supportingObjIds,
        supportingStates.map(s => ({ evidenceId: s[8], packageId: s[4] })),
      );
      const transitionsStart = wave3Calls.length;
      for (const id of allTransitionIds) wave3Calls.push(kern('getRecognisedStateTransition', id));
      const decStart = decCall && decisionRequestRecord && chosenDecisionId > 0n
        ? wave3Calls.push(
            decCall('getDecision', chosenDecisionId),
            decCall('procedureDisposition', chosenDecisionId),
            decCall('procedureReviewIdByDecision', chosenDecisionId),
            decCall('constitutionalReviewIdByDecision', chosenDecisionId),
            decCall('isProcedureCurrent', chosenDecisionId),
          ) - 5
        : -1;
      const depth1DepsStart = wave3Calls.length;
      for (const objId of depth1ObjIds) wave3Calls.push(deps('getDependencies', objId));
      const knownPkgStart = wave3Calls.length;
      for (const id of knownPackageIds) wave3Calls.push(pkgs('getRulePackageById', id));
      const knownActivePkgStart = wave3Calls.length;
      for (const p of knownWfPairs) wave3Calls.push(pkgs('getActivePackageId', p.appId, p.workflowKey));
      const depsKernelIdx = verifyDepsForCache ? wave3Calls.push(deps('GOVERNANCE_KERNEL')) - 1 : -1;

      const wave3Settled = wave3Calls.length > 0
        ? await readContractsCanonicalSettled(client, wave3Calls, point, sdk.batchOptions)
        : [];
      if (depsKernelIdx !== -1) {
        const depsKernel = unwrapCanonicalResult<Address>(wave3Settled[depsKernelIdx]!);
        if (!isNonZeroAddress(depsKernel) || low(depsKernel) !== low(a.kernel)) {
          throw new AvaReadError();
        }
        pendingHelperStores.push(['dependencies', a.kernel, dependenciesAddress]);
      }

      const details = decodeDepAndEvidence(supportingPlan, idx => unwrapCanonicalResult(wave3Settled[idx]!));

      const transitionById = new Map<bigint, OnChainTransition>();
      for (let i = 0; i < allTransitionIds.length; i++) {
        transitionById.set(allTransitionIds[i]!, unwrapCanonicalResult<OnChainTransition>(wave3Settled[transitionsStart + i]!));
      }

      let decisionSummary: RequestDecisionSummaryWire | null = null;
      let decisionLimitation: string | undefined;
      if (decStart !== -1 && decisionRequestRecord) {
        const [
          decId, , [optionKey, optionKind], actor, roleKey, authorityId, evaluatedAt, reasonHash, ,
          supportRevision, witnessHash, witness, executionRequestId,
        ] = unwrapCanonicalResult<OnChainDecision>(wave3Settled[decStart]!);
        if (executionRequestId !== requestId) {
          decisionLimitation = `Decision #${decId} on decision request #${decisionRequestRecord[0]} is bound to executionRequestId ${executionRequestId} rather than request #${requestId}; no attributable decision reported.`;
        } else {
          const procDisp = unwrapCanonicalResult<bigint>(wave3Settled[decStart + 1]!);
          const procRev = unwrapCanonicalResult<bigint>(wave3Settled[decStart + 2]!);
          const constRev = unwrapCanonicalResult<bigint>(wave3Settled[decStart + 3]!);
          const procCurr = unwrapOrRevert<boolean, null>(wave3Settled[decStart + 4]!, null);
          decisionSummary = {
            decisionRequestId: str(decisionRequestRecord[0]),
            decisionId: str(decId),
            optionKey,
            optionKind,
            actor,
            roleKey,
            authorityId,
            evaluatedAt: str(evaluatedAt),
            reasonHash,
            supportRevision: str(supportRevision),
            witnessHash,
            witnesses: witness.map(([recognisedStateId, transitionId, , , , , , [claimHash, useHash, burdenHash]]) => ({
              recognisedStateId: str(recognisedStateId),
              transitionId: str(transitionId),
              scope: { claimHash, useHash, burdenHash },
            })),
            procedureDispositionId: str(procDisp),
            procedureReviewId: str(procRev),
            constitutionalReviewId: str(constRev),
            procedureCurrent: procCurr,
          };
        }
      }

      const prefetchedDepth1Deps = new Map<bigint, readonly DependencyEdge[]>();
      for (let i = 0; i < depth1ObjIds.length; i++) {
        prefetchedDepth1Deps.set(
          depth1ObjIds[i]!,
          unwrapCanonicalResult<readonly DependencyEdge[]>(wave3Settled[depth1DepsStart + i]!),
        );
      }

      const upstreamTrace = await traceUpstreamAtPoint(
        client,
        sdk,
        depth1ObjIds,
        dependenciesAddress,
        point,
        maxDepth,
        maxNodes,
        { dependencies: prefetchedDepth1Deps, states: supportingStates, details },
      );

      const upstreamStateIds = uniqueSortedBigInts(upstreamTrace.nodes.map(n => BigInt(n.recognisedStateId)))
        .filter(id => !seenSupportingIds.has(id));
      const upstreamHistory = upstreamStateIds.length > 0
        ? supplemental?.resolveStateHistory?.(upstreamStateIds, { includeTransitions: false })
        : undefined;

      // The trace or a transition may refer to a package from a different workflow.
      const packageIdSet = new Set<bigint>([reqPackageId]);
      for (const s of supportingStates) packageIdSet.add(s[4]);
      for (const id of upstreamTrace.referencedPackageIds) packageIdSet.add(id);
      for (const t of transitionById.values()) {
        packageIdSet.add(t[5]);
        packageIdSet.add(t[6]);
      }
      const distinctPackageIds = uniqueSortedBigInts(packageIdSet);

      const loadRulePackages = async (): Promise<RulePackageSummaryWire[]> => {
        if (distinctPackageIds.length === 0) return [];
        const packageById = new Map<bigint, OnChainRulePackage>();
        for (let i = 0; i < knownPackageIds.length; i++) {
          packageById.set(
            knownPackageIds[i]!,
            unwrapCanonicalResult<OnChainRulePackage>(wave3Settled[knownPkgStart + i]!),
          );
        }
        const activePkgByWorkflow = new Map<string, bigint>();
        for (let i = 0; i < knownWfPairs.length; i++) {
          activePkgByWorkflow.set(
            knownWfPairs[i]!.key,
            unwrapCanonicalResult<bigint>(wave3Settled[knownActivePkgStart + i]!),
          );
        }

        const deltaPackageIds = distinctPackageIds.filter(id => !packageById.has(id));
        const deltaWfPairs: WorkflowPair[] = [];
        const queuedWf = new Set<string>(activePkgByWorkflow.keys());
        const queueWf = (appId: Hex, workflowKey: Hex, target: WorkflowPair[]) => {
          const key = wfKeyOf(appId, workflowKey);
          if (!queuedWf.has(key)) {
            queuedWf.add(key);
            target.push({ appId, workflowKey, key });
          }
        };
        for (const pkg of packageById.values()) queueWf(pkg[1], pkg[2], deltaWfPairs);
        if (deltaPackageIds.length > 0) {
          for (const n of upstreamTrace.nodes) queueWf(n.appId, n.workflowKey, deltaWfPairs);
          for (const t of transitionById.values()) queueWf(t[3], t[4], deltaWfPairs);
        }

        if (deltaPackageIds.length > 0 || deltaWfPairs.length > 0) {
          const pkgRes = await read([
            ...deltaPackageIds.map(id => pkgs('getRulePackageById', id)),
            ...deltaWfPairs.map(p => pkgs('getActivePackageId', p.appId, p.workflowKey)),
          ]);
          const pkgCount = deltaPackageIds.length;
          const fetchedPackages = pkgRes.slice(0, pkgCount) as OnChainRulePackage[];
          for (let i = 0; i < pkgCount; i++) {
            packageById.set(deltaPackageIds[i]!, fetchedPackages[i]!);
          }
          for (let i = 0; i < deltaWfPairs.length; i++) {
            activePkgByWorkflow.set(deltaWfPairs[i]!.key, pkgRes[pkgCount + i] as bigint);
          }

          const missingPairs: WorkflowPair[] = [];
          for (const pkg of fetchedPackages) queueWf(pkg[1], pkg[2], missingPairs);
          if (missingPairs.length > 0) {
            const extraActive = (await read(
              missingPairs.map(p => pkgs('getActivePackageId', p.appId, p.workflowKey)),
            )) as bigint[];
            for (let i = 0; i < missingPairs.length; i++) {
              activePkgByWorkflow.set(missingPairs[i]!.key, extraActive[i]!);
            }
          }
        }

        return distinctPackageIds.map(id => {
          const [packageId, appId, workflowKey, , , , version, compatibilityKey, uri, , , active] = packageById.get(id)!;
          const activeForWf = activePkgByWorkflow.get(wfKeyOf(appId, workflowKey)) ?? 0n;
          return {
            packageId: str(packageId),
            appId,
            workflowKey,
            version: str(version),
            compatibilityKey,
            active,
            activePackageIdForWorkflow: str(activeForWf),
            superseded: activeForWf > 0n && activeForWf !== packageId,
            uri,
          };
        });
      };

      const extraCoreChallengeIds = uniqueSortedBigInts(upstreamHistory?.coreChallengeIds ?? [])
        .filter(id => !knownCoreChallengeIdSet.has(id));
      const [knownChallengesRes, extraChallengesRes, rulePackagesRes] = await Promise.allSettled([
        knownChallengesPromise,
        extraCoreChallengeIds.length > 0
          ? readChallengesAndCorrectionsInternal(
            client,
            sdk,
            correctionsAddress,
            { coreChallengeIds: extraCoreChallengeIds },
            point,
            { claimedCaseIds, waitForClaimed: knownCasesReady },
          )
          : Promise.resolve<ChallengesAndCorrectionsWire | null>(null),
        loadRulePackages(),
      ]);
      if (knownChallengesRes.status === 'rejected') throw knownChallengesRes.reason;
      if (extraChallengesRes.status === 'rejected') throw extraChallengesRes.reason;
      if (rulePackagesRes.status === 'rejected') throw rulePackagesRes.reason;
      const knownChallenges = knownChallengesRes.value;
      const extraChallenges = extraChallengesRes.value;
      const rulePackages = rulePackagesRes.value;

      let challengesAndCorrections: ChallengesAndCorrectionsWire;
      if (!extraChallenges) {
        challengesAndCorrections = knownChallenges;
      } else {
        const coreById = new Map<bigint, CoreChallengeSummaryWire>();
        for (const item of knownChallenges.coreChallenges) coreById.set(BigInt(item.challengeId), item);
        for (const item of extraChallenges.coreChallenges) coreById.set(BigInt(item.challengeId), item);
        const caseById = new Map<bigint, CorrectionCaseSummaryWire>();
        for (const item of knownChallenges.correctionCases) caseById.set(BigInt(item.caseId), item);
        for (const item of extraChallenges.correctionCases) caseById.set(BigInt(item.caseId), item);
        challengesAndCorrections = {
          requestChallenges: knownChallenges.requestChallenges,
          coreChallenges: sortBig([...coreById.keys()]).map(id => coreById.get(id)!),
          correctionCases: sortBig([...caseById.keys()]).map(id => caseById.get(id)!),
        };
      }

      const requestSummary: RequestSummaryWire = {
        id: str(reqId),
        appId: reqAppId,
        workflowKey: reqWorkflowKey,
        packageId: str(reqPackageId),
        recognisedStateId: str(primaryStateId),
        recognisedStateTransitionId: str(primaryTransitionId),
        executor,
        creator,
        creatorRoleKey,
        creatorAuthorityId,
        allocator,
        allocatorRoleKey,
        allocatorAuthorityId,
        triggeredBy,
        approved: hasAllocator,
        cancelled,
        consumed,
        completed,
        effectHash,
        splitMode,
        createdAt: str(createdAt),
        approvedAt: str(approvedAt),
        consumedAt: str(consumedAt),
        completedAt: str(completedAt),
      };

      const authorityChain: AuthoritySubjectSummaryWire[] = [
        buildAuthorityEntry('creator', creator, creatorRoleKey, creatorAuthorityId, creatorSubject, creatorDelegation),
        ...(hasAllocator
          ? [buildAuthorityEntry('allocator', allocator, allocatorRoleKey, allocatorAuthorityId, allocatorSubject, allocatorDelegation)]
          : []),
      ];

      const recognisedStates: ExplainedRecognisedStateWire[] = supportingSpecs.map((spec, i) => {
        const [id, governedObjectId, appId, workflowKey, packageId, stage, status, subjectId, evidenceReceiptId, , , lastTransitionId] = supportingStates[i]!;
        const evRef = details.evidenceById.get(evidenceReceiptId);
        const transitions: RecognisedStateTransitionSummaryWire[] = [];
        for (const tid of transitionIdsByState.get(spec.stateId) ?? []) {
          const t = transitionById.get(tid);
          if (!t) continue;
          transitions.push({
            transitionId: str(t[0]),
            fromStatus: t[8],
            toStatus: t[9],
            kind: t[10],
            packageId: str(t[5]),
            decisionPackageId: str(t[6]),
            sourceRecordId: str(t[7]),
            authorityId: t[13],
            createdBy: t[16],
            createdAt: str(t[17]),
            reasonHash: t[14],
          });
        }
        return {
          role: spec.role,
          stateId: str(id),
          governedObjectId: str(governedObjectId),
          appId,
          workflowKey,
          stage,
          status,
          packageId: str(packageId),
          subjectId,
          evidenceReceiptId: str(evidenceReceiptId),
          evidenceCommitment: evRef ? evRef[4] : zeroHash,
          evidenceStatus: evRef ? evRef[9] : 0,
          evidenceAvailableForPackage: details.availableByPair.get(`${evidenceReceiptId}:${packageId}`) ?? false,
          lastTransitionId: str(lastTransitionId),
          pinnedTransitionId: str(spec.pinnedTransitionId),
          transitions,
          dependenciesCurrent: details.depCurrency.get(governedObjectId) ?? false,
        };
      });

      const seenLimitations = new Set<string>();
      const pushLimitation = (note: string): void => { seenLimitations.add(note); };
      pushLimitation(delegationAddress
        ? 'Delegation provenance is scoped to single-hop AVADelegationRegistry mandates and does not trace hierarchical AVAHierarchicalDelegation mandate trees.'
        : 'Delegation registry is not configured; delegated mandate provenance is not evaluated (neither single-hop AVADelegationRegistry nor hierarchical AVAHierarchicalDelegation mandate trees).');
      if (decisionRequestId > 0n && !decisionsAddress) {
        pushLimitation('Decision registry is not configured; decision choice and witness details are unavailable.');
      }
      if (decisionLimitation) pushLimitation(decisionLimitation);
      for (const note of delegationLimitations) pushLimitation(note);
      if (!supplemental) {
        pushLimitation('Standalone RPC explanation without indexed event history includes only pinned/latest state transitions and latest request resolution; full historical transition logs, prior challenges, and delegated execution attribution require indexed event history from the AVA query service.');
      }
      if (upstreamTrace.truncated) {
        pushLimitation(`Upstream dependency traversal reached configured bound (maxDepth=${maxDepth}, maxNodes=${maxNodes}); deeper ancestors may exist.`);
      }
      if (upstreamTrace.cycleDetected) {
        pushLimitation('Cyclic or non-monotonic upstream dependency link was encountered and guarded without infinite recursion.');
      }
      for (const notes of [
        indexedStateHistory?.limitations,
        upstreamHistory?.limitations,
        delegationMatches?.limitations,
        supplemental?.extraLimitations,
      ]) {
        if (notes) for (const note of notes) pushLimitation(note);
      }

      const truncated = Boolean(
        upstreamTrace.truncated
        || supplemental?.truncated
        || indexedStateHistory?.truncated
        || upstreamHistory?.truncated
        || delegationMatches?.truncated,
      );

      return {
        readBlock: {
          blockNumber: str(snapshot.blockNumber),
          blockHash: snapshot.blockHash,
        },
        request: requestSummary,
        decision: decisionSummary,
        authorityChain,
        recognisedStates,
        upstreamDependencies: upstreamTrace.nodes,
        challengesAndCorrections,
        rulePackages,
        truncated,
        limitations: [...seenLimitations],
      };
    } finally {
      await knownChallengesPromise.catch(() => {});
    }
  };

  let result: RequestExplanation | ExplainTargetNotFoundError;
  if (pinnedBlockNumber !== undefined) {
    const blockHash = (options.point as { readonly blockHash: Hex; readonly requireCanonical: true }).blockHash;
    const snapshot = Object.freeze({
      blockNumber: pinnedBlockNumber,
      blockHash,
      point: createPinnedHelperPoint({ blockHash, requireCanonical: true as const }, pinnedBlockNumber),
    });
    const [chainIdRes, workRes] = await Promise.allSettled([
      Promise.resolve().then(() => client.getChainId()),
      runCanonicalSnapshotRead(client, snapshot, runAtSnapshot),
    ]);
    if (chainIdRes.status === 'rejected' || chainIdRes.value !== sdk.deployment.chainId) {
      throw new AvaReadError();
    }
    if (workRes.status === 'rejected') throw workRes.reason;
    result = workRes.value;
  } else {
    result = await withVerifiedCanonicalSnapshot(client, sdk.deployment.chainId, runAtSnapshot, options.point);
  }
  if (result instanceof ExplainTargetNotFoundError) throw result;
  for (const [helper, host, addr] of pendingHelperStores) {
    storeScopedHelper(options.point, client, helper, host, addr);
  }
  return result;
}

/** Alias for `explainRequestOnChain` when explaining a request's recorded effect. */
export const explainEffectOnChain = explainRequestOnChain;
