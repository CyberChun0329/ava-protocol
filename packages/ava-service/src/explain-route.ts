import { toFunctionSelector, zeroHash, type Abi, type AbiFunction, type Address, type Hex } from 'viem';
import {
  AvaExtensions,
  ExplainTargetNotFoundError,
  decisionsAbi,
  explainRequestOnChain,
  readContractsCanonicalSettled,
  requestsAbi,
  type CanonicalBlockPoint,
  type CanonicalReadCall,
  type CanonicalSettledReadResult,
  type QueryEvent,
} from '@ava-protocol/sdk';
import { FALLBACK_CONCURRENCY, MULTICALL_CHUNK, MULTICALL_CHUNK_CONCURRENCY } from './batch-readers.ts';
import { parsePositiveUint256Input, parseUint256Decimal } from './chain-policy.ts';
import { mapChunksBounded, runBounded } from './concurrency.ts';
import type { AvaQuery } from './query.ts';
import type { ServiceRouteRuntime } from './route-runtime.ts';
import { directReadCall, resolveSettledRead } from './settled-read.ts';
import { WorkQueueCancelledError } from './work-queue.ts';

function abiFunctionSelector(abi: Abi, name: string): Hex {
  const item = abi.find((entry): entry is AbiFunction => entry.type === 'function' && entry.name === name);
  if (!item) throw new Error(`Missing ABI function ${name}`);
  return toFunctionSelector(item).toLowerCase() as Hex;
}

const REQUEST_CREATED_SELECTORS: ReadonlySet<string> = new Set([
  abiFunctionSelector(requestsAbi, 'createRequest'),
  abiFunctionSelector(requestsAbi, 'createAndApproveRequest'),
  abiFunctionSelector(requestsAbi, 'createSupportedRequest'),
  abiFunctionSelector(requestsAbi, 'createSupportedAndApproveRequest'),
  abiFunctionSelector(requestsAbi, 'createDecisionRequest'),
  abiFunctionSelector(requestsAbi, 'createDecisionRequestForPackage'),
]);
const REQUEST_APPROVED_SELECTORS: ReadonlySet<string> = new Set([
  abiFunctionSelector(requestsAbi, 'approve'),
  abiFunctionSelector(requestsAbi, 'createAndApproveRequest'),
  abiFunctionSelector(requestsAbi, 'createSupportedAndApproveRequest'),
]);
const DECISION_CHOOSE_SELECTORS: ReadonlySet<string> = new Set([
  abiFunctionSelector(decisionsAbi, 'choose'),
]);

type DecisionCandidateMatch =
  | { readonly candidate: QueryEvent; readonly status: 'unique'; readonly decision: QueryEvent; readonly decisionId?: string }
  | { readonly candidate: QueryEvent; readonly status: 'none' }
  | { readonly candidate: QueryEvent; readonly status: 'multiple' };

function matchDecisionCandidates(
  candidates: readonly QueryEvent[],
  sameTxDecisions: readonly QueryEvent[],
): DecisionCandidateMatch[] {
  const matches: DecisionCandidateMatch[] = [];
  let dcIdx = 0;
  for (const candidate of candidates) {
    const candLogIndex = Number(candidate.logIndex);
    while (dcIdx < sameTxDecisions.length && Number(sameTxDecisions[dcIdx]!.logIndex) <= candLogIndex) {
      dcIdx++;
    }
    const remaining = sameTxDecisions.length - dcIdx;
    if (remaining === 0) {
      matches.push({ candidate, status: 'none' });
    } else if (remaining > 1) {
      matches.push({ candidate, status: 'multiple' });
    } else {
      const decision = sameTxDecisions[dcIdx]!;
      const rawDecisionId = decision.args.decisionId;
      const decIdStr = rawDecisionId !== undefined ? String(rawDecisionId) : undefined;
      matches.push({
        candidate,
        status: 'unique',
        decision,
        ...(decIdStr !== undefined && parseUint256Decimal(decIdStr) !== undefined ? { decisionId: decIdStr } : {}),
      });
    }
  }
  return matches;
}

export function resolveIndexedStateHistory(
  query: AvaQuery,
  maxBlock: bigint | undefined,
  stateIds: readonly bigint[],
  options?: { readonly includeTransitions?: boolean },
): {
  readonly transitionIdsByStateId: Map<bigint, bigint[]>;
  readonly coreChallengeIds: bigint[];
  readonly truncated: boolean;
  readonly limitations: string[];
} {
  const includeTransitions = options?.includeTransitions !== false;
  const transitionIdsByStateId = new Map<bigint, bigint[]>();
  const coreChallengeIds: bigint[] = [];
  let truncated = false;
  const limitations: string[] = [];
  if (maxBlock !== undefined && stateIds.length > 0) {
    const challengesByState = query.coreChallengeIdsForStates(stateIds, maxBlock, 100);
    const formedByState = includeTransitions
      ? query.recognisedStateFormedMetaForStates(stateIds, maxBlock)
      : undefined;
    const transitionsByState = includeTransitions
      ? query.recognisedStateTransitionIdsForStates(stateIds, maxBlock, 200)
      : undefined;
    for (const stateId of stateIds) {
      if (includeTransitions) {
        const tids: bigint[] = [];
        const formed = formedByState!.get(stateId);
        if (formed?.transitionId !== undefined) {
          tids.push(formed.transitionId);
        }
        const trRes = transitionsByState!.get(stateId);
        if (trRes) {
          for (const tid of trRes.items) tids.push(tid);
          if (trRes.truncated) {
            truncated = true;
            limitations.push(`RecognisedStateTransitioned lookup for state #${stateId} reached cap (200); additional transitions may exist.`);
          }
        }
        if (tids.length > 0) transitionIdsByStateId.set(stateId, tids);
      }
      const chRes = challengesByState.get(stateId);
      if (chRes) {
        for (const cid of chRes.items) coreChallengeIds.push(cid);
        if (chRes.truncated) {
          truncated = true;
          limitations.push(`ChallengeFiled lookup for state #${stateId} reached cap (100); additional core challenges may exist.`);
        }
      }
    }
  }
  return {
    transitionIdsByStateId,
    coreChallengeIds,
    truncated,
    limitations,
  };
}

export interface ExplainRouteContext extends ServiceRouteRuntime {
  readonly extensions?: AvaExtensions;
  readonly hasDecisionsSource: boolean;
}

export function registerExplainRoute(ctx: ExplainRouteContext): void {
  const {
    app,
    client,
    sdk,
    extensions,
    query,
    hasDecisionsSource,
    recordQueryWork,
    positiveIdParamsSchema,
    admittedQuery,
    readSnapshot,
  } = ctx;

  app.get<{ Params: { id: string } }>('/v1/requests/:id/explain', {
    schema: positiveIdParamsSchema,
  }, async (request, reply) => admittedQuery(request, reply, recordQueryWork, async signal => {
    const requestId = BigInt(request.params.id);
    const asOf = await readSnapshot(async () => query.health(), signal);
    if (signal.aborted) throw new WorkQueueCancelledError();
    const indexSynced = asOf.status === 'synced' && asOf.indexedBlock !== undefined && asOf.indexedBlockHash !== undefined;
    const maxBlock = indexSynced ? BigInt(asOf.indexedBlock!) : undefined;
    const pinnedPoint: CanonicalBlockPoint | undefined = indexSynced
      ? { blockHash: asOf.indexedBlockHash!, requireCanonical: true }
      : undefined;

    let supplementalTruncated = !indexSynced;
    const extraLimitations: string[] = [];

    const hasDelegation = Boolean(extensions?.addresses.delegation);
    let createdEvent: QueryEvent | undefined;
    let approvedEvent: QueryEvent | undefined;
    let requestChallengeIds: bigint[] = [];
    if (maxBlock !== undefined) {
      if (hasDelegation) {
        const createdRes = query.requestEventsByRequestId('RequestCreated', requestId, maxBlock, 1);
        createdEvent = createdRes.items[0];
        if (createdRes.truncated) {
          supplementalTruncated = true;
          extraLimitations.push(`RequestCreated lookup for request #${requestId} exceeded cap (1); additional indexed events were omitted.`);
        }
        const approvedRes = query.requestEventsByRequestId('RequestApproved', requestId, maxBlock, 1);
        approvedEvent = approvedRes.items[0];
        if (approvedRes.truncated) {
          supplementalTruncated = true;
          extraLimitations.push(`RequestApproved lookup for request #${requestId} exceeded cap (1); additional indexed events were omitted.`);
        }
      }
      const reqChallengesRes = query.requestChallengeIds(requestId, maxBlock, 100);
      requestChallengeIds = reqChallengesRes.items;
      if (reqChallengesRes.truncated) {
        supplementalTruncated = true;
        extraLimitations.push(`RequestChallengeFiled lookup for request #${requestId} reached cap (100); additional request challenges may exist.`);
      }
      extraLimitations.push(
        `Indexed event provenance (transition history, challenges, and delegated executions) covers canonical indexed history up to block ${asOf.indexedBlock}.`,
      );
    } else {
      extraLimitations.push(
        'index_not_synced: local index is not currently synced; explanation reflects live on-chain storage only and omits indexed transition history, prior challenges, and delegated execution attribution.',
      );
    }
    extraLimitations.push(
      'Events whose Solidity ABI omits workflowKey are attributed via canonical on-chain request/state/object references rather than workflowKey event filters.',
    );

    const blockEventsCache = new Map<string, ReturnType<AvaQuery['sourceEventsAtBlock']>>();
    const cachedBlockEvents = (
      source: string,
      event: string,
      blockNumber: string,
      transactionHash: Hex,
    ): ReturnType<AvaQuery['sourceEventsAtBlock']> => {
      const txLower = transactionHash.toLowerCase() as Hex;
      const cacheKey = `${source}:${event}:${blockNumber}:${txLower}`;
      let res = blockEventsCache.get(cacheKey);
      if (!res) {
        res = query.sourceEventsAtBlock(source, event, BigInt(blockNumber), 200, txLower);
        blockEventsCache.set(cacheKey, res);
      }
      return res;
    };

    interface SameTxDelegationWindow {
      readonly delegationTruncated: boolean;
      readonly boundaryTruncated: boolean;
      readonly prevBoundaryLogIndex: number;
      readonly targetLogIndex: number;
      readonly windowDelegations: readonly QueryEvent[];
    }
    const resolveSameTxWindow = (
      kind: 'created' | 'approved',
      targetEvent: QueryEvent,
    ): SameTxDelegationWindow => {
      const boundaryEventName = kind === 'created' ? 'RequestCreated' : 'RequestApproved';
      const delegationRes = cachedBlockEvents('delegation', 'DelegatedActionExecuted', targetEvent.blockNumber, targetEvent.transactionHash);
      const boundaryRes = cachedBlockEvents('requests', boundaryEventName, targetEvent.blockNumber, targetEvent.transactionHash);
      const targetLogIndex = Number(targetEvent.logIndex);
      if (delegationRes.truncated || boundaryRes.truncated) {
        return {
          delegationTruncated: delegationRes.truncated,
          boundaryTruncated: boundaryRes.truncated,
          prevBoundaryLogIndex: -1,
          targetLogIndex,
          windowDelegations: [],
        };
      }
      let prevBoundaryLogIndex = -1;
      for (const e of boundaryRes.items) {
        const evLogIndex = Number(e.logIndex);
        if (evLogIndex < targetLogIndex && evLogIndex > prevBoundaryLogIndex) {
          prevBoundaryLogIndex = evLogIndex;
        }
      }
      const windowDelegations: QueryEvent[] = [];
      for (const e of delegationRes.items) {
        const evLogIndex = Number(e.logIndex);
        if (evLogIndex > prevBoundaryLogIndex && evLogIndex < targetLogIndex) {
          windowDelegations.push(e);
        }
      }
      return {
        delegationTruncated: false,
        boundaryTruncated: false,
        prevBoundaryLogIndex,
        targetLogIndex,
        windowDelegations,
      };
    };
    const resolveApprovedDecisionsWindow = (
      window: SameTxDelegationWindow,
      targetEvent: QueryEvent,
    ): { readonly truncated: boolean; readonly decisions: readonly QueryEvent[] } => {
      const decisionChosenRes = cachedBlockEvents('decisions', 'DecisionChosen', targetEvent.blockNumber, targetEvent.transactionHash);
      if (decisionChosenRes.truncated) return { truncated: true, decisions: [] };
      const decisions: QueryEvent[] = [];
      for (const e of decisionChosenRes.items) {
        const evLogIndex = Number(e.logIndex);
        if (evLogIndex > window.prevBoundaryLogIndex && evLogIndex < window.targetLogIndex) {
          decisions.push(e);
        }
      }
      return { truncated: false, decisions };
    };

    const decisionsAddress = extensions?.addresses.decisions;
    type ImmutableDecisionRef = { readonly requestId: bigint; readonly executionRequestId: bigint };
    type ApprovedDecisionCheck =
      | { readonly boundDecisionReqId: bigint; readonly decisionsById: ReadonlyMap<string, ImmutableDecisionRef> }
      | 'unavailable';
    let approvedWindow: SameTxDelegationWindow | undefined;
    let approvedDecisionsWindow: { readonly truncated: boolean; readonly decisions: readonly QueryEvent[] } | undefined;
    let approvedDecisionCheck: ApprovedDecisionCheck = 'unavailable';
    let pendingDecisionRead:
      | {
          readonly orderedIds: readonly string[];
          readonly calls: readonly CanonicalReadCall[];
          readonly abort: () => void;
          readonly settled: Promise<
            | { readonly ok: true; readonly value: CanonicalSettledReadResult[] }
            | { readonly ok: false; readonly reason: unknown }
          >;
        }
      | undefined;
    if (signal.aborted) throw new WorkQueueCancelledError();
    if (hasDelegation && approvedEvent && pinnedPoint && decisionsAddress && hasDecisionsSource) {
      approvedWindow = resolveSameTxWindow('approved', approvedEvent);
      if (!approvedWindow.delegationTruncated && !approvedWindow.boundaryTruncated) {
        const decisionsLower = decisionsAddress.toLowerCase();
        const decisionsCandidates = approvedWindow.windowDelegations.filter(e =>
          typeof e.args.target === 'string'
          && e.args.target.toLowerCase() === decisionsLower
          && typeof e.args.selector === 'string'
          && DECISION_CHOOSE_SELECTORS.has(e.args.selector.toLowerCase()),
        );
        if (decisionsCandidates.length > 0) {
          approvedDecisionsWindow = resolveApprovedDecisionsWindow(approvedWindow, approvedEvent);
          if (!approvedDecisionsWindow.truncated) {
            const candidateDecisionIds = new Set<string>();
            for (const match of matchDecisionCandidates(decisionsCandidates, approvedDecisionsWindow.decisions)) {
              if (match.status === 'unique' && match.decisionId !== undefined) {
                candidateDecisionIds.add(match.decisionId);
              }
            }
            if (candidateDecisionIds.size > 0) {
              const orderedIds = [...candidateDecisionIds];
              const calls: CanonicalReadCall[] = orderedIds.map((decId): CanonicalReadCall => ({
                address: decisionsAddress,
                abi: decisionsAbi,
                functionName: 'getDecision',
                args: [BigInt(decId)],
              }));
              const decisionReadController = new AbortController();
              const onOuterAbort = () => decisionReadController.abort();
              signal.addEventListener('abort', onOuterAbort, { once: true });
              const abortDecisionRead = () => {
                signal.removeEventListener('abort', onOuterAbort);
                if (!decisionReadController.signal.aborted) {
                  decisionReadController.abort();
                }
              };
              pendingDecisionRead = {
                orderedIds,
                calls,
                abort: abortDecisionRead,
                settled: mapChunksBounded(
                  calls,
                  MULTICALL_CHUNK,
                  MULTICALL_CHUNK_CONCURRENCY,
                  chunk => readContractsCanonicalSettled(client, chunk, pinnedPoint, sdk.batchOptions),
                  decisionReadController.signal,
                ).then(
                  value => ({ ok: true as const, value }),
                  reason => ({ ok: false as const, reason }),
                ),
              };
            }
          }
        }
      }
    }

    const findMandateForEvent = (
      kind: 'created' | 'approved',
      authorityId: Hex,
      targetEvent: QueryEvent | undefined,
      expectedTargetSelectors: ReadonlyArray<{ readonly target: Address; readonly selectors: ReadonlySet<string> }>,
    ): {
      readonly mandateId?: bigint;
      readonly truncated: boolean;
      readonly limitation?: string;
    } => {
      if (!hasDelegation || !targetEvent || authorityId === zeroHash || expectedTargetSelectors.length === 0) {
        return { truncated: false };
      }
      const boundaryEventName = kind === 'created' ? 'RequestCreated' : 'RequestApproved';
      const window = kind === 'approved' && approvedWindow !== undefined
        ? approvedWindow
        : resolveSameTxWindow(kind, targetEvent);
      if (window.delegationTruncated || window.boundaryTruncated) {
        const reasons: string[] = [];
        if (window.delegationTruncated) {
          reasons.push(`DelegatedActionExecuted lookup at block ${targetEvent.blockNumber} reached cap (200)`);
        }
        if (window.boundaryTruncated) {
          reasons.push(`${boundaryEventName} lookup at block ${targetEvent.blockNumber} reached cap (200)`);
        }
        return {
          truncated: true,
          limitation: `${reasons.join('; ')}; delegated execution attribution for ${boundaryEventName} could not be uniquely determined from logs.`,
        };
      }

      const authLower = authorityId.toLowerCase();
      const selectorsByTarget = new Map<string, ReadonlySet<string>>(
        expectedTargetSelectors.map(entry => [entry.target.toLowerCase(), entry.selectors]),
      );
      const candidates: QueryEvent[] = [];
      for (const e of window.windowDelegations) {
        if (
          typeof e.args.principalSubjectId !== 'string'
          || e.args.principalSubjectId.toLowerCase() !== authLower
          || typeof e.args.target !== 'string'
          || typeof e.args.selector !== 'string'
          || e.args.mandateId === undefined
        ) {
          continue;
        }
        const allowedSelectors = selectorsByTarget.get(e.args.target.toLowerCase());
        if (!allowedSelectors || !allowedSelectors.has(e.args.selector.toLowerCase())) continue;
        candidates.push(e);
      }

      if (candidates.length === 0) {
        return { truncated: false };
      }

      let liveCandidates = candidates;
      if (kind === 'approved' && decisionsAddress) {
        const decisionsLower = decisionsAddress.toLowerCase();
        const hasDecisionsCandidate = candidates.some(
          e => typeof e.args.target === 'string' && e.args.target.toLowerCase() === decisionsLower,
        );
        if (hasDecisionsCandidate) {
          if (!hasDecisionsSource) {
            return {
              truncated: false,
              limitation: `Delegated execution attribution for RequestApproved at block ${targetEvent.blockNumber} could not be uniquely determined from logs because AVADecisionRegistry events are not indexed.`,
            };
          }
          const dcWindow = approvedDecisionsWindow ?? resolveApprovedDecisionsWindow(window, targetEvent);
          if (dcWindow.truncated) {
            return {
              truncated: true,
              limitation: `DecisionChosen lookup at block ${targetEvent.blockNumber} reached cap (200); delegated execution attribution for RequestApproved could not be uniquely determined from logs.`,
            };
          }
          const filtered: QueryEvent[] = [];
          const decisionsCandidates: QueryEvent[] = [];
          for (const candidate of candidates) {
            if (String(candidate.args.target).toLowerCase() !== decisionsLower) {
              filtered.push(candidate);
            } else {
              decisionsCandidates.push(candidate);
            }
          }
          let unmatchedDecisionsAmbiguity = false;
          for (const match of matchDecisionCandidates(decisionsCandidates, dcWindow.decisions)) {
            if (match.status !== 'unique') {
              unmatchedDecisionsAmbiguity = true;
              continue;
            }
            const dc = match.decision;
            if (approvedDecisionCheck === 'unavailable') {
              unmatchedDecisionsAmbiguity = true;
              continue;
            }
            const dec = match.decisionId !== undefined
              ? approvedDecisionCheck.decisionsById.get(match.decisionId)
              : undefined;
            if (dec === undefined) {
              unmatchedDecisionsAmbiguity = true;
              continue;
            }
            if (
              dec.requestId === approvedDecisionCheck.boundDecisionReqId
              && String(dec.requestId) === String(dc.args.requestId)
              && dec.executionRequestId === requestId
            ) {
              filtered.push(match.candidate);
            }
          }
          if (unmatchedDecisionsAmbiguity) {
            return {
              truncated: false,
              limitation: `Delegated execution attribution for RequestApproved at block ${targetEvent.blockNumber} could not be uniquely determined from logs.`,
            };
          }
          liveCandidates = filtered;
        }
      }

      if (liveCandidates.length === 0) {
        return { truncated: false };
      }
      if (liveCandidates.length > 1) {
        return {
          truncated: false,
          limitation: `Multiple unmatched DelegatedActionExecuted events preceded ${boundaryEventName} at block ${targetEvent.blockNumber}; delegation attribution could not be uniquely determined from logs.`,
        };
      }
      const mandateId = parsePositiveUint256Input(liveCandidates[0]!.args.mandateId);
      if (mandateId === undefined) {
        return {
          truncated: false,
          limitation: `Delegated execution attribution for ${boundaryEventName} at block ${targetEvent.blockNumber} could not be uniquely determined from logs.`,
        };
      }
      return {
        mandateId,
        truncated: false,
      };
    };

    try {
      if (signal.aborted) throw new WorkQueueCancelledError();
      return await explainRequestOnChain(client, sdk, requestId, {
        point: pinnedPoint,
        ...(maxBlock !== undefined ? { pinnedBlockNumber: maxBlock } : {}),
        extensions,
        supplemental: {
          requestChallengeIds,
          truncated: supplementalTruncated,
          resolveStateHistory: (stateIds: readonly bigint[], options?: { readonly includeTransitions?: boolean }) => {
            if (signal.aborted) throw new WorkQueueCancelledError();
            return resolveIndexedStateHistory(query, maxBlock, stateIds, options);
          },
          resolveDelegationMandates: async ({ creatorAuthorityId, allocatorAuthorityId, decisionRequestId }) => {
            if (signal.aborted) throw new WorkQueueCancelledError();
            if (pendingDecisionRead) {
              if (decisionRequestId > 0n) {
                const readOutcome = await pendingDecisionRead.settled;
                if (signal.aborted) throw new WorkQueueCancelledError();
                if (!readOutcome.ok) throw readOutcome.reason;
                const decisionsById = new Map<string, ImmutableDecisionRef>();
                await runBounded(
                  pendingDecisionRead.orderedIds.length,
                  FALLBACK_CONCURRENCY,
                  async i => {
                    const entry = readOutcome.value[i]!;
                    const resolved = await resolveSettledRead<{ readonly requestId: bigint; readonly executionRequestId: bigint }>(
                      entry,
                      directReadCall(client, pendingDecisionRead.calls[i]!, pinnedPoint!),
                    );
                    if (resolved.ok) {
                      decisionsById.set(pendingDecisionRead.orderedIds[i]!, {
                        requestId: resolved.value.requestId,
                        executionRequestId: resolved.value.executionRequestId,
                      });
                    }
                  },
                  signal,
                );
                approvedDecisionCheck = { boundDecisionReqId: decisionRequestId, decisionsById };
              } else {
                pendingDecisionRead.abort();
              }
            }
            const creatorTargetSelectors = [
              { target: sdk.deployment.addresses.requests, selectors: REQUEST_CREATED_SELECTORS },
            ];
            const allocatorTargetSelectors = decisionsAddress && decisionRequestId > 0n
              ? [
                  { target: sdk.deployment.addresses.requests, selectors: REQUEST_APPROVED_SELECTORS },
                  { target: decisionsAddress, selectors: DECISION_CHOOSE_SELECTORS },
                ]
              : [{ target: sdk.deployment.addresses.requests, selectors: REQUEST_APPROVED_SELECTORS }];
            const creatorMatch = findMandateForEvent('created', creatorAuthorityId, createdEvent, creatorTargetSelectors);
            const allocatorMatch = findMandateForEvent('approved', allocatorAuthorityId, approvedEvent, allocatorTargetSelectors);
            const delegationLimitations: string[] = [];
            if (creatorMatch.limitation) delegationLimitations.push(creatorMatch.limitation);
            if (allocatorMatch.limitation) delegationLimitations.push(allocatorMatch.limitation);
            return {
              creatorMandateId: creatorMatch.mandateId,
              allocatorMandateId: allocatorMatch.mandateId,
              truncated: creatorMatch.truncated || allocatorMatch.truncated,
              limitations: delegationLimitations,
            };
          },
          extraLimitations,
        },
      });
    } catch (error) {
      if (!(error instanceof ExplainTargetNotFoundError)) throw error;
      reply.code(404);
      return { error: 'request_not_found' };
    } finally {
      if (pendingDecisionRead) {
        pendingDecisionRead.abort();
        await pendingDecisionRead.settled;
      }
    }
  }));
}
