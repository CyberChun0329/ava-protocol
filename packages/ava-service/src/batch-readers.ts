import type { Abi, Address, Hex, PublicClient } from 'viem';
import {
  AvaReadError,
  AvaSdk,
  AvaExtensions,
  RequestResolutionOutcome,
  challengesAbi,
  correctionsAbi,
  decisionsAbi,
  executionAbi,
  kernelAbi,
  procedureAbi,
  readContractsCanonical,
  readContractsCanonicalSettled,
  readRejection,
  requestsAbi,
  unwrapCanonicalResult,
  type CanonicalBlockPoint,
  type CanonicalReadCall,
  type CanonicalSettledReadResult,
  type CoreContracts,
} from '@ava-protocol/sdk';
import { mapChunksBounded, runBounded, runLinkedPair } from './concurrency.ts';
import { directReadCall, isRevertError } from './settled-read.ts';
import { WorkQueueCancelledError } from './work-queue.ts';

export const MULTICALL_CHUNK = 128;
export const MULTICALL_CHUNK_CONCURRENCY = 4;
export const FALLBACK_CONCURRENCY = 8;

const CROSS_KERNEL_EVIDENCE_ERRORS_ABI = [
  {
    type: 'error',
    name: 'ForeignEvidenceNotLive',
    inputs: [
      { name: 'evidenceId', type: 'uint256' },
      { name: 'reason', type: 'uint8' },
    ],
  },
  {
    type: 'error',
    name: 'ForeignProofNotRegistered',
    inputs: [
      { name: 'localAppId', type: 'bytes32' },
      { name: 'evidenceCommitment', type: 'bytes32' },
    ],
  },
  {
    type: 'error',
    name: 'UnsupportedEvidenceType',
    inputs: [{ name: 'evidenceTypeHash', type: 'bytes32' }],
  },
  {
    type: 'error',
    name: 'InvalidRequestPolicyContext',
    inputs: [{ name: 'requestId', type: 'uint256' }],
  },
  {
    type: 'error',
    name: 'InnerModuleIdentityMismatch',
    inputs: [{ name: 'module', type: 'address' }],
  },
] as const;

export const requestsSupportAbi: Abi = [...requestsAbi, ...CROSS_KERNEL_EVIDENCE_ERRORS_ABI];

function enqueueCall<K>(
  calls: CanonicalReadCall[],
  index: Map<K, number>,
  key: K,
  address: Address,
  abi: Abi,
  functionName: string,
  args?: readonly unknown[],
): boolean {
  if (index.has(key)) return false;
  index.set(key, calls.length);
  calls.push(args === undefined ? { address, abi, functionName } : { address, abi, functionName, args });
  return true;
}

export type RequestSupportT = Awaited<ReturnType<AvaSdk['support']>>;
export type CoreRequestItemT = Awaited<ReturnType<AvaSdk['request']>>;
export type CorrectionCaseItem =
  | Awaited<ReturnType<AvaSdk['correctionCase']>>
  | Awaited<ReturnType<AvaExtensions['correctionCase']>>;

function classifySettledSupports(
  requestCount: number,
  settled: readonly CanonicalSettledReadResult[],
): { supports: RequestSupportT[]; fallbackIndices: number[] } {
  if (settled.length !== requestCount) throw new AvaReadError();
  const supports = new Array<RequestSupportT>(requestCount);
  const fallbackIndices: number[] = [];
  for (let i = 0; i < requestCount; i++) {
    const res = settled[i]!;
    if (res.status === 'success') {
      supports[i] = { usable: true as const };
      continue;
    }
    const rejection = readRejection(res.error);
    if (rejection) {
      supports[i] = { usable: false as const, ...rejection };
    } else if (isRevertError(res.error)) {
      // Retry a subcall directly when Multicall3 provides too little data to establish a contract revert.
      fallbackIndices.push(i);
    } else {
      throw new AvaReadError();
    }
  }
  return { supports, fallbackIndices };
}

interface ResolveSupportFallbacksOptions {
  readonly client: PublicClient;
  readonly requestsAddress: Address;
  readonly requestIds: readonly bigint[];
  readonly supports: RequestSupportT[];
  readonly fallbackIndices: readonly number[];
  readonly point: CanonicalBlockPoint;
  readonly signal?: AbortSignal;
}

/** Read validateCurrentSupport directly with cross-kernel error decoding. */
export async function readRequestSupport(
  client: PublicClient,
  requestsAddress: Address,
  requestId: bigint,
  point: CanonicalBlockPoint,
): Promise<RequestSupportT> {
  const readDirect = directReadCall<void>(
    client,
    {
      address: requestsAddress,
      abi: requestsSupportAbi,
      functionName: 'validateCurrentSupport',
      args: [requestId],
    },
    point,
  );
  try {
    await readDirect();
    return { usable: true as const };
  } catch (directError) {
    const directRejection = readRejection(directError);
    if (!directRejection) throw new AvaReadError();
    return { usable: false as const, ...directRejection };
  }
}

async function resolveSupportFallbacks(options: ResolveSupportFallbacksOptions): Promise<RequestSupportT[]> {
  const { client, requestsAddress, requestIds, supports, fallbackIndices, point, signal } = options;
  if (fallbackIndices.length > 0) {
    await runBounded(fallbackIndices.length, FALLBACK_CONCURRENCY, async pos => {
      const idx = fallbackIndices[pos]!;
      supports[idx] = await readRequestSupport(client, requestsAddress, requestIds[idx]!, point);
    }, signal);
  }
  return supports;
}

export async function resolveSettledSupports(
  client: PublicClient,
  sdk: AvaSdk,
  requestIds: readonly bigint[],
  settled: readonly CanonicalSettledReadResult[],
  point: CanonicalBlockPoint,
  signal?: AbortSignal,
): Promise<RequestSupportT[]> {
  if (signal?.aborted) throw new WorkQueueCancelledError();
  const { supports, fallbackIndices } = classifySettledSupports(requestIds.length, settled);
  return resolveSupportFallbacks({
    client,
    requestsAddress: sdk.deployment.addresses.requests,
    requestIds,
    supports,
    fallbackIndices,
    point,
    signal,
  });
}

export interface BatchReadersContext {
  readonly client: PublicClient;
  readonly sdk: AvaSdk;
  readonly extensions?: AvaExtensions;
  readonly correctionsAddress: Address;
  readonly executionAddress: Address;
}

export function createBatchReaders(ctx: BatchReadersContext) {
  const { client, sdk, extensions, correctionsAddress, executionAddress } = ctx;
  const readCanonicalChunked = (
    calls: readonly CanonicalReadCall[],
    pinned: CanonicalBlockPoint,
    signal?: AbortSignal,
  ) => mapChunksBounded(
    calls,
    MULTICALL_CHUNK,
    MULTICALL_CHUNK_CONCURRENCY,
    chunk => readContractsCanonical(client, chunk, pinned, sdk.batchOptions),
    signal,
  );
  const readCanonicalSettledChunked = (
    calls: readonly CanonicalReadCall[],
    pinned: CanonicalBlockPoint,
    signal?: AbortSignal,
  ) => mapChunksBounded(
    calls,
    MULTICALL_CHUNK,
    MULTICALL_CHUNK_CONCURRENCY,
    chunk => readContractsCanonicalSettled(client, chunk, pinned, sdk.batchOptions),
    signal,
  );
  type ExecutionHelperT = Awaited<ReturnType<AvaSdk['execution']>>;
  type ExecutionRecordT = NonNullable<CoreRequestItemT['execution']>;
  type ExecutionDeclarationT = Awaited<ReturnType<ExecutionHelperT['read']['getDeclaration']>>;
  type ExecutionAttemptT = Awaited<ReturnType<ExecutionHelperT['read']['getAttempt']>>;
  type ExecutionReportT = Awaited<ReturnType<ExecutionHelperT['read']['getReport']>>;
  type ExecutionRecoveryT = Awaited<ReturnType<ExecutionHelperT['read']['getRecovery']>>;

  const readSplitExecutionDetails = async (
    helperAddress: Address,
    requestCount: number,
    splitIndices: readonly number[],
    declarations: readonly ExecutionDeclarationT[],
    pinned: CanonicalBlockPoint,
    signal?: AbortSignal,
  ): Promise<(ExecutionRecordT | null)[]> => {
    if (signal?.aborted) throw new WorkQueueCancelledError();
    const executions = new Array<ExecutionRecordT | null>(requestCount).fill(null);
    if (splitIndices.length === 0) return executions;
    const execCalls: CanonicalReadCall[] = [];
    const attemptIdxById = new Map<bigint, number>();
    const reportIdxById = new Map<bigint, number>();
    const recoveryIdxById = new Map<bigint, number>();
    for (const declaration of declarations) {
      if (declaration.latestAttemptId !== 0n) {
        enqueueCall(execCalls, attemptIdxById, declaration.latestAttemptId, helperAddress, executionAbi, 'getAttempt', [declaration.latestAttemptId]);
      }
      if (declaration.liveAttemptId !== 0n) {
        enqueueCall(execCalls, attemptIdxById, declaration.liveAttemptId, helperAddress, executionAbi, 'getAttempt', [declaration.liveAttemptId]);
      }
      if (declaration.latestReportId !== 0n) {
        enqueueCall(execCalls, reportIdxById, declaration.latestReportId, helperAddress, executionAbi, 'getReport', [declaration.latestReportId]);
      }
      if (declaration.latestRecoveryId !== 0n) {
        enqueueCall(execCalls, recoveryIdxById, declaration.latestRecoveryId, helperAddress, executionAbi, 'getRecovery', [declaration.latestRecoveryId]);
      }
    }
    const execResults = execCalls.length > 0
      ? await readCanonicalChunked(execCalls, pinned, signal)
      : [];
    if (signal?.aborted) throw new WorkQueueCancelledError();
    for (let k = 0; k < splitIndices.length; k++) {
      const declaration = declarations[k]!;
      executions[splitIndices[k]!] = {
        helper: helperAddress,
        declaration,
        latestAttempt: declaration.latestAttemptId === 0n ? null : (execResults[attemptIdxById.get(declaration.latestAttemptId)!] as ExecutionAttemptT),
        liveAttempt: declaration.liveAttemptId === 0n ? null : (execResults[attemptIdxById.get(declaration.liveAttemptId)!] as ExecutionAttemptT),
        latestReport: declaration.latestReportId === 0n ? null : (execResults[reportIdxById.get(declaration.latestReportId)!] as ExecutionReportT),
        latestRecovery: declaration.latestRecoveryId === 0n ? null : (execResults[recoveryIdxById.get(declaration.latestRecoveryId)!] as ExecutionRecoveryT),
      };
    }
    return executions;
  };

  const readSplitExecutions = async (
    helperAddress: Address,
    requestIds: readonly bigint[],
    splitIndices: readonly number[],
    pinned: CanonicalBlockPoint,
    signal?: AbortSignal,
  ): Promise<(ExecutionRecordT | null)[]> => {
    if (signal?.aborted) throw new WorkQueueCancelledError();
    if (splitIndices.length === 0) return new Array<ExecutionRecordT | null>(requestIds.length).fill(null);
    const declarations = (await readCanonicalChunked(
      splitIndices.map(i => ({
        address: helperAddress,
        abi: executionAbi,
        functionName: 'getDeclaration',
        args: [requestIds[i]!],
      })),
      pinned,
      signal,
    )) as ExecutionDeclarationT[];
    if (signal?.aborted) throw new WorkQueueCancelledError();
    return readSplitExecutionDetails(helperAddress, requestIds.length, splitIndices, declarations, pinned, signal);
  };

  async function batchCoreRequests(
    requestIds: readonly bigint[],
    pinned: CanonicalBlockPoint,
    includeSupport?: false,
    signal?: AbortSignal,
  ): Promise<CoreRequestItemT[]>;
  async function batchCoreRequests(
    requestIds: readonly bigint[],
    pinned: CanonicalBlockPoint,
    includeSupport: true,
    signal?: AbortSignal,
  ): Promise<(CoreRequestItemT & { support: RequestSupportT })[]>;
  async function batchCoreRequests(
    requestIds: readonly bigint[],
    pinned: CanonicalBlockPoint,
    includeSupport = false,
    signal?: AbortSignal,
  ): Promise<CoreRequestItemT[] | (CoreRequestItemT & { support: RequestSupportT })[]> {
    if (signal?.aborted) throw new WorkQueueCancelledError();
    if (requestIds.length === 0) return [];
    type RequestT = Awaited<ReturnType<CoreContracts['requests']['read']['getRequest']>>;
    type ChallengeT = Awaited<ReturnType<CoreContracts['requests']['read']['getRequestChallenge']>>;
    const requestsAddress = sdk.deployment.addresses.requests;
    const initialCalls: CanonicalReadCall[] = [
      { address: requestsAddress, abi: requestsAbi, functionName: 'EXECUTION' },
    ];
    for (const requestId of requestIds) {
      initialCalls.push(
        { address: requestsAddress, abi: requestsAbi, functionName: 'getRequest', args: [requestId] },
        { address: requestsAddress, abi: requestsAbi, functionName: 'lastResolutionIdByRequest', args: [requestId] },
      );
      if (includeSupport) {
        initialCalls.push({ address: requestsAddress, abi: requestsSupportAbi, functionName: 'validateCurrentSupport', args: [requestId] });
      }
      initialCalls.push({ address: executionAddress, abi: executionAbi, functionName: 'isSplit', args: [requestId] });
    }
    const initialResults = await readCanonicalSettledChunked(initialCalls, pinned, signal);
    if (signal?.aborted) throw new WorkQueueCancelledError();
    const actualExecution = unwrapCanonicalResult<Address>(initialResults[0]!);
    const executionMatches = actualExecution.toLowerCase() === executionAddress.toLowerCase();
    const stride = includeSupport ? 4 : 3;
    const records = new Array<RequestT>(requestIds.length);
    const resolutionIds = new Array<bigint>(requestIds.length);
    const supportSettled = includeSupport ? new Array<CanonicalSettledReadResult>(requestIds.length) : undefined;
    const splitIndices: number[] = [];
    for (let i = 0; i < requestIds.length; i++) {
      const base = 1 + i * stride;
      records[i] = unwrapCanonicalResult<RequestT>(initialResults[base]!);
      resolutionIds[i] = unwrapCanonicalResult<bigint>(initialResults[base + 1]!);
      if (includeSupport) {
        supportSettled![i] = initialResults[base + 2]!;
      }
      if (executionMatches && unwrapCanonicalResult<boolean>(initialResults[base + stride - 1]!)) {
        splitIndices.push(i);
      }
    }
    const classifiedSupports = includeSupport
      ? classifySettledSupports(requestIds.length, supportSettled!)
      : undefined;
    const [supports, detail] = await runLinkedPair(
      legSignal => classifiedSupports && classifiedSupports.fallbackIndices.length > 0
        ? resolveSupportFallbacks({
            client,
            requestsAddress,
            requestIds,
            supports: classifiedSupports.supports,
            fallbackIndices: classifiedSupports.fallbackIndices,
            point: pinned,
            signal: legSignal,
          })
        : Promise.resolve(classifiedSupports?.supports ?? []),
      async legSignal => {
        const detailCalls: CanonicalReadCall[] = [];
        const challengeIdxById = new Map<bigint, number>();
        for (let i = 0; i < requestIds.length; i++) {
          const resolutionId = resolutionIds[i]!;
          if (resolutionId !== 0n) {
            enqueueCall(detailCalls, challengeIdxById, resolutionId, requestsAddress, requestsAbi, 'getRequestChallenge', [resolutionId]);
          }
        }
        const execStartIdx = detailCalls.length;
        if (executionMatches) {
          for (const i of splitIndices) {
            detailCalls.push({
              address: actualExecution,
              abi: executionAbi,
              functionName: 'getDeclaration',
              args: [requestIds[i]!],
            });
          }
        } else {
          for (const requestId of requestIds) {
            detailCalls.push({
              address: actualExecution,
              abi: executionAbi,
              functionName: 'isSplit',
              args: [requestId],
            });
          }
        }
        const detailResults = detailCalls.length > 0
          ? await readCanonicalChunked(detailCalls, pinned, legSignal)
          : [];
        if (legSignal.aborted) throw new WorkQueueCancelledError();
        let executions: (ExecutionRecordT | null)[];
        if (executionMatches) {
          const declarations = detailResults.slice(execStartIdx, execStartIdx + splitIndices.length) as ExecutionDeclarationT[];
          executions = await readSplitExecutionDetails(actualExecution, requestIds.length, splitIndices, declarations, pinned, legSignal);
        } else {
          const actualSplitIndices: number[] = [];
          for (let i = 0; i < requestIds.length; i++) {
            if (detailResults[execStartIdx + i] as boolean) actualSplitIndices.push(i);
          }
          executions = await readSplitExecutions(actualExecution, requestIds, actualSplitIndices, pinned, legSignal);
        }
        return { challengeIdxById, detailResults, executions };
      },
      signal,
    );
    const { challengeIdxById, detailResults, executions } = detail;
    const out = new Array<CoreRequestItemT & { support?: RequestSupportT }>(requestIds.length);
    for (let i = 0; i < requestIds.length; i++) {
      const resolutionId = resolutionIds[i]!;
      const resolution = resolutionId === 0n ? null : (detailResults[challengeIdxById.get(resolutionId)!] as ChallengeT);
      out[i] = includeSupport
        ? { record: records[i]!, resolutionId, resolution, execution: executions[i] ?? null, support: supports[i]! }
        : { record: records[i]!, resolutionId, resolution, execution: executions[i] ?? null };
    }
    return out as CoreRequestItemT[] | (CoreRequestItemT & { support: RequestSupportT })[];
  }

  const batchCorrections = async (
    caseIdStrings: string[],
    appId: Hex,
    pinned: CanonicalBlockPoint,
    signal?: AbortSignal,
  ): Promise<CorrectionCaseItem[]> => {
    if (signal?.aborted) throw new WorkQueueCancelledError();
    if (caseIdStrings.length === 0) return [];
    type CoreCorrectionT = Awaited<ReturnType<AvaSdk['correctionCase']>>;
    type CaseT = CoreCorrectionT['record'];
    type ReviewT = NonNullable<CoreCorrectionT['review']>;
    type FindingT = NonNullable<CoreCorrectionT['finding']>;
    type SourceChallengeT = Awaited<ReturnType<CoreContracts['challenges']['read']['getChallenge']>>;
    type RequestChallengeT = Awaited<ReturnType<CoreContracts['requests']['read']['getRequestChallenge']>>;
    type CompensationT = NonNullable<CoreCorrectionT['compensation']>;
    type ExtCorrectionT = Awaited<ReturnType<AvaExtensions['correctionCase']>>;
    type ProcedureOriginT = Extract<NonNullable<ExtCorrectionT['originRecord']>, { family: 'procedure' }>;
    type ProcedureChallengeT = ProcedureOriginT['record'];
    type ProcedureResolutionT = NonNullable<ProcedureOriginT['resolution']>;
    type DecisionT = ProcedureOriginT['decision']['record'];

    const caseIds = caseIdStrings.map(id => BigInt(id));
    const a = sdk.deployment.addresses;
    const initialCalls: CanonicalReadCall[] = [
      { address: a.kernel, abi: kernelAbi, functionName: 'CORRECTIONS' },
    ];
    for (const caseId of caseIds) {
      initialCalls.push(
        { address: correctionsAddress, abi: correctionsAbi, functionName: 'getCase', args: [caseId] },
        { address: correctionsAddress, abi: correctionsAbi, functionName: 'findingIdByCase', args: [caseId] },
      );
    }
    const initialResults = await readCanonicalChunked(initialCalls, pinned, signal);
    if (signal?.aborted) throw new WorkQueueCancelledError();
    const registryAddress = initialResults[0] as Address;
    if (registryAddress.toLowerCase() !== correctionsAddress.toLowerCase()) {
      throw new Error('Inconsistent correction case projection');
    }
    const appIdLower = appId.toLowerCase();
    const records = new Array<CaseT>(caseIds.length);
    const findingIds = new Array<bigint>(caseIds.length);
    for (let i = 0; i < caseIds.length; i++) {
      const base = 1 + i * 2;
      const record = initialResults[base] as CaseT;
      const findingId = initialResults[base + 1] as bigint;
      if (record.id !== caseIds[i]! || record.input.appId.toLowerCase() !== appIdLower) {
        throw new Error('Inconsistent correction case projection');
      }
      records[i] = record;
      findingIds[i] = findingId;
    }

    const challengesLower = a.challenges.toLowerCase();
    const requestsLower = a.requests.toLowerCase();
    const procedureAddress = extensions?.addresses.procedure;
    const procedureLower = procedureAddress?.toLowerCase();

    const originCalls: CanonicalReadCall[] = [];
    const reviewIdxById = new Map<bigint, number>();
    const sourceChallengeIdxById = new Map<bigint, number>();
    const requestChallengeIdxById = new Map<bigint, number>();
    const compensationIdxById = new Map<bigint, number>();
    const procedureChallengeIdxById = new Map<bigint, number>();
    let procedureDecisionRegistryIdx = -1;
    const findingIdxById = new Map<bigint, number>();
    const supersededIdxById = new Map<bigint, number>();
    const originKinds = new Array<'none' | 'source' | 'request' | 'procedure'>(caseIds.length);

    for (let i = 0; i < caseIds.length; i++) {
      const record = records[i]!;
      const findingId = findingIds[i]!;
      const originLower = record.origin.toLowerCase();
      const isSourceOrigin = record.input.kind === 0 && originLower === challengesLower;
      const isRequestOrigin = (record.input.kind === 1 || record.input.kind === 2) && originLower === requestsLower;
      const isProcedureOrigin = record.input.kind === 3 && procedureAddress !== undefined && originLower === procedureLower;
      originKinds[i] = isSourceOrigin ? 'source' : isRequestOrigin ? 'request' : isProcedureOrigin ? 'procedure' : 'none';

      if (record.reviewId !== 0n) {
        enqueueCall(originCalls, reviewIdxById, record.reviewId, registryAddress, correctionsAbi, 'getReview', [record.reviewId]);
      }
      if (isSourceOrigin) {
        enqueueCall(originCalls, sourceChallengeIdxById, record.input.originCaseId, a.challenges, challengesAbi, 'getChallenge', [record.input.originCaseId]);
      } else if (isRequestOrigin) {
        if (enqueueCall(originCalls, requestChallengeIdxById, record.input.originCaseId, a.requests, requestsAbi, 'getRequestChallenge', [record.input.originCaseId])) {
          // A known challenge can have an empty compensation record. Read compensation alongside the challenge.
          compensationIdxById.set(record.input.originCaseId, originCalls.length);
          originCalls.push({ address: a.requests, abi: requestsAbi, functionName: 'getCompensation', args: [record.input.originCaseId] });
        }
      } else if (isProcedureOrigin) {
        enqueueCall(originCalls, procedureChallengeIdxById, record.input.originCaseId, procedureAddress, procedureAbi, 'getChallenge', [record.input.originCaseId]);
        if (procedureDecisionRegistryIdx === -1) {
          procedureDecisionRegistryIdx = originCalls.length;
          originCalls.push({ address: procedureAddress, abi: procedureAbi, functionName: 'DECISION_REGISTRY' });
        }
      }
      if (findingId !== 0n && enqueueCall(originCalls, findingIdxById, findingId, registryAddress, correctionsAbi, 'getFinding', [findingId])) {
        supersededIdxById.set(findingId, originCalls.length);
        originCalls.push({ address: registryAddress, abi: correctionsAbi, functionName: 'supersededByFindingId', args: [findingId] });
      }
    }

    const originResults = originCalls.length > 0
      ? await readCanonicalChunked(originCalls, pinned, signal)
      : [];
    if (signal?.aborted) throw new WorkQueueCancelledError();

    const decisionCalls: CanonicalReadCall[] = [];
    const procedureResolutionIdxById = new Map<bigint, number>();
    const decisionBaseIdxById = new Map<bigint, number>();
    const decisionRegistry = procedureDecisionRegistryIdx === -1
      ? undefined
      : (originResults[procedureDecisionRegistryIdx] as Address);

    if (procedureAddress && decisionRegistry) {
      for (let i = 0; i < caseIds.length; i++) {
        if (originKinds[i] !== 'procedure') continue;
        const record = records[i]!;
        const procRecord = originResults[procedureChallengeIdxById.get(record.input.originCaseId)!] as ProcedureChallengeT;
        if (procRecord.resolutionId !== 0n) {
          enqueueCall(decisionCalls, procedureResolutionIdxById, procRecord.resolutionId, procedureAddress, procedureAbi, 'getResolution', [procRecord.resolutionId]);
        }
        if (enqueueCall(decisionCalls, decisionBaseIdxById, procRecord.decisionId, decisionRegistry, decisionsAbi, 'getDecision', [procRecord.decisionId])) {
          decisionCalls.push(
            { address: decisionRegistry, abi: decisionsAbi, functionName: 'procedureDisposition', args: [procRecord.decisionId] },
            { address: decisionRegistry, abi: decisionsAbi, functionName: 'procedureReviewIdByDecision', args: [procRecord.decisionId] },
            { address: decisionRegistry, abi: decisionsAbi, functionName: 'constitutionalReviewIdByDecision', args: [procRecord.decisionId] },
          );
        }
      }
    }

    const decisionResults = decisionCalls.length > 0
      ? await readCanonicalChunked(decisionCalls, pinned, signal)
      : [];
    if (signal?.aborted) throw new WorkQueueCancelledError();

    const execRequestById = new Map<bigint, CoreRequestItemT>();
    if (decisionBaseIdxById.size > 0) {
      const seenExecReqIds = new Set<bigint>();
      for (const baseIdx of decisionBaseIdxById.values()) {
        const decRecord = decisionResults[baseIdx] as DecisionT;
        if (decRecord.executionRequestId !== 0n) seenExecReqIds.add(decRecord.executionRequestId);
      }
      if (seenExecReqIds.size > 0) {
        const uniqueExecReqIds = [...seenExecReqIds];
        const loadedExecRequests = await batchCoreRequests(uniqueExecReqIds, pinned, false, signal);
        for (let k = 0; k < uniqueExecReqIds.length; k++) {
          execRequestById.set(uniqueExecReqIds[k]!, loadedExecRequests[k]!);
        }
      }
    }

    return caseIds.map((_, i): CorrectionCaseItem => {
      const record = records[i]!;
      const findingId = findingIds[i]!;
      const review = record.reviewId === 0n ? null : (originResults[reviewIdxById.get(record.reviewId)!] as ReviewT);
      const finding = findingId === 0n ? null : (originResults[findingIdxById.get(findingId)!] as FindingT);
      const supersededBy = findingId === 0n ? 0n : (originResults[supersededIdxById.get(findingId)!] as bigint);
      const originKind = originKinds[i]!;
      if (originKind === 'procedure') {
        const procRecord = originResults[procedureChallengeIdxById.get(record.input.originCaseId)!] as ProcedureChallengeT;
        const resolution = procRecord.resolutionId === 0n
          ? null
          : (decisionResults[procedureResolutionIdxById.get(procRecord.resolutionId)!] as ProcedureResolutionT);
        const baseIdx = decisionBaseIdxById.get(procRecord.decisionId)!;
        const decRecord = decisionResults[baseIdx] as DecisionT;
        const decision = {
          record: decRecord,
          procedureDispositionId: decisionResults[baseIdx + 1] as bigint,
          procedureReviewId: decisionResults[baseIdx + 2] as bigint,
          constitutionalReviewId: decisionResults[baseIdx + 3] as bigint,
          execution: decRecord.executionRequestId === 0n ? null : execRequestById.get(decRecord.executionRequestId)!,
        };
        return {
          registry: registryAddress,
          record,
          finding,
          supersededBy,
          review,
          originRecord: { family: 'procedure' as const, record: procRecord, resolution, decision },
          compensation: null,
        };
      }
      const originRecord = originKind === 'source'
        ? { family: 'source' as const, record: originResults[sourceChallengeIdxById.get(record.input.originCaseId)!] as SourceChallengeT }
        : originKind === 'request'
          ? { family: 'request' as const, record: originResults[requestChallengeIdxById.get(record.input.originCaseId)!] as RequestChallengeT }
          : null;
      const compensation = originRecord?.family === 'request'
        && originRecord.record.outcome === RequestResolutionOutcome.Compensate
        ? (originResults[compensationIdxById.get(record.input.originCaseId)!] as CompensationT)
        : null;
      return { registry: registryAddress, record, finding, supersededBy, review, originRecord, compensation };
    });
  };

  const batchObjects = async (ids: string[], pinned: CanonicalBlockPoint, signal?: AbortSignal) => {
    if (signal?.aborted) throw new WorkQueueCancelledError();
    const results = (await readCanonicalChunked(
      ids.map(id => ({
        address: sdk.deployment.addresses.kernel,
        abi: kernelAbi,
        functionName: 'getGovernedObject',
        args: [BigInt(id)],
      })),
      pinned,
      signal,
    )) as Awaited<ReturnType<CoreContracts['kernel']['read']['getGovernedObject']>>[];
    if (signal?.aborted) throw new WorkQueueCancelledError();
    return results;
  };

  const batchRecognitions = async (ids: string[], pinned: CanonicalBlockPoint, signal?: AbortSignal) => {
    if (signal?.aborted) throw new WorkQueueCancelledError();
    type RecognisedStateT = Awaited<ReturnType<CoreContracts['kernel']['read']['getRecognisedState']>>;
    type GovernedObjectT = Awaited<ReturnType<CoreContracts['kernel']['read']['getGovernedObject']>>;
    type TransitionT = Awaited<ReturnType<CoreContracts['kernel']['read']['getRecognisedStateTransition']>>;
    const kernelAddress = sdk.deployment.addresses.kernel;
    const states = (await readCanonicalChunked(
      ids.map(id => ({
        address: kernelAddress,
        abi: kernelAbi,
        functionName: 'getRecognisedState',
        args: [BigInt(id)],
      })),
      pinned,
      signal,
    )) as RecognisedStateT[];
    if (signal?.aborted) throw new WorkQueueCancelledError();
    const detailCalls: CanonicalReadCall[] = [];
    const objectIdxById = new Map<bigint, number>();
    const transitionIdxById = new Map<bigint, number>();
    for (const state of states) {
      enqueueCall(detailCalls, objectIdxById, state.governedObjectId, kernelAddress, kernelAbi, 'getGovernedObject', [state.governedObjectId]);
      enqueueCall(detailCalls, transitionIdxById, state.lastTransitionId, kernelAddress, kernelAbi, 'getRecognisedStateTransition', [state.lastTransitionId]);
    }
    const details = await readCanonicalChunked(detailCalls, pinned, signal);
    if (signal?.aborted) throw new WorkQueueCancelledError();
    return states.map(state => ({
      state,
      object: details[objectIdxById.get(state.governedObjectId)!] as GovernedObjectT,
      transition: details[transitionIdxById.get(state.lastTransitionId)!] as TransitionT,
    }));
  };

  const batchRequests = (ids: string[], pinned: CanonicalBlockPoint, signal?: AbortSignal) =>
    batchCoreRequests(ids.map(id => BigInt(id)), pinned, true, signal);

  return {
    batchCoreRequests,
    batchCorrections,
    batchObjects,
    batchRecognitions,
    batchRequests,
  };
}
