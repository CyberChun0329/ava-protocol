import { zeroAddress, zeroHash, type Address, type Hex } from 'viem';
import {
  AvaReadError,
  AvaSdk,
  ExplainTargetNotFoundError,
  MAX_EXPLAIN_DEPENDENCY_DEPTH,
  evidenceAbi,
  explainDependenciesAbi,
  kernelAbi,
  readChallengesAndCorrectionsAtPoint,
  readContractsCanonical,
  readContractsCanonicalSettled,
  requestsAbi,
  unwrapCanonicalResult,
  type CanonicalBlockPoint,
  type CanonicalReadCall,
  type CorrectionImpactReport,
  type DownstreamAffectedRequestWire,
  type DownstreamDependentStateWire,
} from '@ava-protocol/sdk';
import {
  FALLBACK_CONCURRENCY,
  MULTICALL_CHUNK,
  MULTICALL_CHUNK_CONCURRENCY,
  requestsSupportAbi,
  resolveSettledSupports,
} from './batch-readers.ts';
import { mapChunksBounded, readPair, runLinkedPair } from './concurrency.ts';
import type { BoundedItems } from './query.ts';
import type { ServiceRouteRuntime } from './route-runtime.ts';
import { directReadCall, resolveSettledRead } from './settled-read.ts';
import { WorkQueueCancelledError } from './work-queue.ts';

const IMPACT_SCAN_LIMIT = 2000;
const MAX_IMPACT_DOWNSTREAM_NODES = 1024;
const FORMED_STATES_PER_OBJECT_CAP = 16;

export interface ImpactRouteContext extends ServiceRouteRuntime {
  readonly coreContracts: ReturnType<AvaSdk['contracts']>;
  readonly canBatchReads: boolean;
  readonly readAtIndexedSnapshot: <T>(
    indexedBlock: string,
    indexedBlockHash: Hex,
    read: (point: CanonicalBlockPoint) => Promise<T>,
    signal?: AbortSignal,
  ) => Promise<T>;
}

export function registerImpactRoute(ctx: ImpactRouteContext): void {
  const {
    app,
    client,
    sdk,
    coreContracts,
    query,
    canBatchReads,
    recordQueryWork,
    positiveIdParamsSchema,
    admittedQuery,
    readSnapshot,
    readAtIndexedSnapshot,
  } = ctx;

  app.get<{ Params: { id: string } }>('/v1/recognitions/:id/impact', {
    schema: positiveIdParamsSchema,
  }, async (request, reply) => admittedQuery(request, reply, recordQueryWork, async signal => {
    const rootStateId = BigInt(request.params.id);
    const asOf = await readSnapshot(async () => query.health(), signal);
    if (signal.aborted) throw new WorkQueueCancelledError();
    if (asOf.status !== 'synced' || asOf.indexedBlock === undefined || !asOf.indexedBlockHash) {
      return reply.code(503).send({
        error: 'index_not_synced',
        message: 'Local index is not synced; downstream impact analysis requires indexed chain blocks.',
      });
    }
    const indexedBlock = asOf.indexedBlock;
    const indexedBlockHash = asOf.indexedBlockHash;
    const maxBlock = BigInt(indexedBlock);
    const impactChunkSize = canBatchReads ? MULTICALL_CHUNK : 1;
    const impactChunkConcurrency = canBatchReads ? MULTICALL_CHUNK_CONCURRENCY : FALLBACK_CONCURRENCY;

    try {
      return await readAtIndexedSnapshot(indexedBlock, indexedBlockHash, async point => {
        if (signal.aborted) throw new WorkQueueCancelledError();
        const a = sdk.deployment.addresses;
        type StateT = Awaited<ReturnType<typeof coreContracts.kernel.read.getRecognisedState>>;
        type ObjectT = Awaited<ReturnType<typeof coreContracts.kernel.read.getGovernedObject>>;
        type EvidenceRefT = Awaited<ReturnType<typeof coreContracts.evidence.read.getEvidenceReference>>;
        type RequestT = Awaited<ReturnType<typeof coreContracts.requests.read.getRequest>>;
        type WitnessT = Awaited<ReturnType<typeof coreContracts.requests.read.getSupportWitness>>[number];

        const initialCalls: CanonicalReadCall[] = [
          { address: a.kernel, abi: kernelAbi, functionName: 'getRecognisedState', args: [rootStateId] },
          { address: a.kernel, abi: kernelAbi, functionName: 'DEPENDENCIES' },
          { address: a.kernel, abi: kernelAbi, functionName: 'CORRECTIONS' },
        ];
        const initialWave = await readContractsCanonicalSettled(client, initialCalls, point, sdk.batchOptions);
        if (signal.aborted) throw new WorkQueueCancelledError();
        const rootResolved = await resolveSettledRead<StateT>(
          initialWave[0]!,
          directReadCall(client, initialCalls[0]!, point),
        );
        if (!rootResolved.ok) {
          throw new ExplainTargetNotFoundError('recognition', rootStateId);
        }
        const rootState = rootResolved.value;
        const dependenciesAddress = unwrapCanonicalResult<Address>(initialWave[1]!);
        const correctionsAddress = unwrapCanonicalResult<Address>(initialWave[2]!);
        if (signal.aborted) throw new WorkQueueCancelledError();

        let truncated = false;
        const limitations: string[] = [];

        const rootCoreChallengesRes = query.coreChallengeIdsForState(rootStateId, maxBlock, 100);
        const rootCoreChallengeIds = rootCoreChallengesRes.items;
        if (rootCoreChallengesRes.truncated) {
          truncated = true;
          limitations.push(`ChallengeFiled lookup for root state #${rootStateId} reached cap (100); additional core challenges may exist.`);
        }

        const formedMeta = query.recognisedStateFormedMeta(rootStateId, maxBlock);
        const fromBlock = formedMeta?.blockNumber;
        if (!formedMeta && asOf.startBlock !== undefined && BigInt(asOf.startBlock) > 0n) {
          truncated = true;
          limitations.push(
            `Root state formation event predates configured startBlock (${asOf.startBlock}); earlier downstream dependents or requests may be missing from the index.`,
          );
        }

        limitations.push(
          `Downstream discovery scans indexed chain events up to canonical block ${maxBlock}; historical descendants and completed effects are never mutated.`,
        );
        limitations.push(
          'Events whose Solidity ABI omits workflowKey are not globally filtered by workflowKey; impact discovery scopes by appId and canonical on-chain dependency links.',
        );

        // Synchronous SQLite discovery windows for candidate downstream objects and requests.
        const objWindow = query.governedObjectIdsInWindow(rootState.appId, {
          fromBlock,
          toBlock: maxBlock,
          limit: IMPACT_SCAN_LIMIT,
        });
        const candidateObjectSet = new Set<bigint>();
        for (const objId of objWindow.items) {
          if (objId > rootState.governedObjectId) candidateObjectSet.add(objId);
        }
        const candidateObjectIds = [...candidateObjectSet];

        const reqWindow = query.requestCreatedSummariesInWindow(rootState.appId, {
          fromBlock,
          toBlock: maxBlock,
          limit: IMPACT_SCAN_LIMIT,
          includeSupport: true,
        });
        const seenReqIds = new Set<bigint>();
        const candidateRequests = reqWindow.items.filter(({ requestId }) => {
          if (seenReqIds.has(requestId)) return false;
          seenReqIds.add(requestId);
          return true;
        });

        interface DiscoveredDownstreamEntry {
          readonly depth: number;
          readonly stateId: bigint | null;
          readonly governedObjectId: bigint;
          readonly parentStateId: bigint;
          readonly pinnedSourceTransitionId: bigint;
        }

        // Walk the dependency graph before loading records for affected requests.
        const discoverDownstreamGraph = async (legSignal: AbortSignal) => {
          if (legSignal.aborted) throw new WorkQueueCancelledError();
          const downstreamLimitations: string[] = [];
          let downstreamTruncated = false;
          if (objWindow.truncated) {
            downstreamTruncated = true;
            downstreamLimitations.push(`GovernedObjectRegistered scan reached cap (${IMPACT_SCAN_LIMIT} events); additional downstream objects may exist.`);
          }
          const reverseAdj = new Map<bigint, { readonly objectId: bigint; readonly pinnedSourceTransitionId: bigint }[]>();
          const depLists = await mapChunksBounded(
            candidateObjectIds,
            impactChunkSize,
            impactChunkConcurrency,
            chunk =>
              readContractsCanonical(client, chunk.map(objectId => ({
                address: dependenciesAddress, abi: explainDependenciesAbi, functionName: 'getDependencies', args: [objectId],
              })), point, sdk.batchOptions) as Promise<(readonly { readonly recognisedStateId: bigint; readonly transitionId: bigint }[])[]>,
            legSignal,
          );
          if (legSignal.aborted) throw new WorkQueueCancelledError();
          for (let i = 0; i < candidateObjectIds.length; i++) {
            const objId = candidateObjectIds[i]!;
            for (const dep of depLists[i] ?? []) {
              if (dep.recognisedStateId <= 0n) continue;
              let bucket = reverseAdj.get(dep.recognisedStateId);
              if (!bucket) { bucket = []; reverseAdj.set(dep.recognisedStateId, bucket); }
              bucket.push({ objectId: objId, pinnedSourceTransitionId: dep.transitionId });
            }
          }

          const discoveredDownstream: DiscoveredDownstreamEntry[] = [];
          const affectedStateIds = new Set<bigint>([rootStateId]);
          const formedStatesCache = new Map<bigint, BoundedItems<bigint>>();
          const truncatedFormedObjects = new Set<bigint>();
          const prefetchFrontierFormedStates = (frontierIds: readonly bigint[]) => {
            const uncached = new Set<bigint>();
            for (const parentStateId of frontierIds) {
              for (const child of reverseAdj.get(parentStateId) ?? []) {
                if (!formedStatesCache.has(child.objectId)) uncached.add(child.objectId);
              }
            }
            if (uncached.size === 0) return;
            const batched = query.recognisedStateIdsFormedForObjects(
              [...uncached],
              maxBlock,
              FORMED_STATES_PER_OBJECT_CAP,
            );
            for (const [objectId, res] of batched) {
              formedStatesCache.set(objectId, res);
            }
          };
          const getFormedStateIds = (objectId: bigint): readonly bigint[] => {
            const cached = formedStatesCache.get(objectId)!;
            if (cached.truncated && !truncatedFormedObjects.has(objectId)) {
              truncatedFormedObjects.add(objectId);
              downstreamTruncated = true;
              downstreamLimitations.push(
                `RecognisedStateFormed lookup for governed object #${objectId} reached cap (${FORMED_STATES_PER_OBJECT_CAP}); additional states may exist.`,
              );
            }
            return cached.items;
          };

          let frontier: bigint[] = [rootStateId];
          const visitedEdges = new Set<string>();
          let depthTruncated = false;
          let nodeTruncated = false;
          for (let depth = 1; depth <= MAX_EXPLAIN_DEPENDENCY_DEPTH && frontier.length > 0 && !nodeTruncated; depth++) {
            prefetchFrontierFormedStates(frontier);
            const nextFrontier: bigint[] = [];
            for (const parentStateId of frontier) {
              for (const child of reverseAdj.get(parentStateId) ?? []) {
                const edgeKey = `${parentStateId}:${child.objectId}:${child.pinnedSourceTransitionId}`;
                if (visitedEdges.has(edgeKey)) continue;
                visitedEdges.add(edgeKey);
                const formedStateIds = getFormedStateIds(child.objectId);
                if (formedStateIds.length === 0) {
                  if (discoveredDownstream.length >= MAX_IMPACT_DOWNSTREAM_NODES) {
                    nodeTruncated = true;
                    break;
                  }
                  discoveredDownstream.push({
                    depth,
                    stateId: null,
                    governedObjectId: child.objectId,
                    parentStateId,
                    pinnedSourceTransitionId: child.pinnedSourceTransitionId,
                  });
                } else {
                  for (const childStateId of formedStateIds) {
                    if (discoveredDownstream.length >= MAX_IMPACT_DOWNSTREAM_NODES) {
                      nodeTruncated = true;
                      break;
                    }
                    discoveredDownstream.push({
                      depth,
                      stateId: childStateId,
                      governedObjectId: child.objectId,
                      parentStateId,
                      pinnedSourceTransitionId: child.pinnedSourceTransitionId,
                    });
                    if (!affectedStateIds.has(childStateId)) {
                      affectedStateIds.add(childStateId);
                      nextFrontier.push(childStateId);
                    }
                  }
                }
                if (nodeTruncated) break;
              }
              if (nodeTruncated) break;
            }
            if (!nodeTruncated && depth === MAX_EXPLAIN_DEPENDENCY_DEPTH && nextFrontier.some(sid => (reverseAdj.get(sid)?.length ?? 0) > 0)) {
              depthTruncated = true;
            }
            frontier = nextFrontier;
          }
          if (nodeTruncated) {
            downstreamTruncated = true;
            downstreamLimitations.push(`Downstream dependency traversal reached node cap (${MAX_IMPACT_DOWNSTREAM_NODES} entries); additional dependents may exist.`);
          }
          if (depthTruncated) {
            downstreamTruncated = true;
            downstreamLimitations.push(`Downstream dependency BFS reached maximum depth (${MAX_EXPLAIN_DEPENDENCY_DEPTH}); deeper dependents may exist.`);
          }

          return {
            discoveredDownstream,
            affectedStateIds,
            truncated: downstreamTruncated,
            limitations: downstreamLimitations,
          };
        };

        // Batch the state, object and dependency checks for the discovered graph.
        const hydrateDownstreamStates = async (
          discoveredDownstream: readonly DiscoveredDownstreamEntry[],
          legSignal: AbortSignal,
        ) => {
          if (legSignal.aborted) throw new WorkQueueCancelledError();
          const downStateIds = new Set<bigint>();
          const statelessObjIds = new Set<bigint>();
          const downObjIds = new Set<bigint>();
          for (const d of discoveredDownstream) {
            downObjIds.add(d.governedObjectId);
            if (d.stateId !== null) downStateIds.add(d.stateId);
            else statelessObjIds.add(d.governedObjectId);
          }

          const hydrationCalls: CanonicalReadCall[] = [];
          for (const sid of downStateIds) {
            hydrationCalls.push({ address: a.kernel, abi: kernelAbi, functionName: 'getRecognisedState', args: [sid] });
          }
          const statelessStart = hydrationCalls.length;
          for (const oid of statelessObjIds) {
            hydrationCalls.push({ address: a.kernel, abi: kernelAbi, functionName: 'getGovernedObject', args: [oid] });
          }
          const depBatchStart = hydrationCalls.length;
          const uniqueDownstreamObjectIds = [...downObjIds];
          const depSlices: bigint[][] = [];
          for (let offset = 0; offset < uniqueDownstreamObjectIds.length; offset += MULTICALL_CHUNK) {
            const slice = uniqueDownstreamObjectIds.slice(offset, offset + MULTICALL_CHUNK);
            depSlices.push(slice);
            hydrationCalls.push({
              address: dependenciesAddress,
              abi: explainDependenciesAbi,
              functionName: 'dependenciesCurrentBatch',
              args: [slice],
            });
          }

          const hydrationResults = await mapChunksBounded(
            hydrationCalls,
            impactChunkSize,
            impactChunkConcurrency,
            chunk => readContractsCanonical(client, chunk, point, sdk.batchOptions),
            legSignal,
          );

          const stateMap = new Map<bigint, StateT>();
          let resIdx = 0;
          for (const sid of downStateIds) stateMap.set(sid, hydrationResults[resIdx++] as StateT);
          const objectMap = new Map<bigint, ObjectT>();
          resIdx = statelessStart;
          for (const oid of statelessObjIds) objectMap.set(oid, hydrationResults[resIdx++] as ObjectT);
          const depCurrentMap = new Map<bigint, boolean>();
          for (let c = 0; c < depSlices.length; c++) {
            const slice = depSlices[c]!;
            const flags = hydrationResults[depBatchStart + c];
            if (!Array.isArray(flags) || flags.length !== slice.length) {
              throw new AvaReadError();
            }
            for (let i = 0; i < slice.length; i++) {
              if (typeof flags[i] !== 'boolean') throw new AvaReadError();
              depCurrentMap.set(slice[i]!, flags[i] as boolean);
            }
          }

          // Count each downstream state once when several dependency paths reach it.
          const seenDownstreamKeys = new Set<string>();
          let invalidatedDownstreamStateCount = 0;
          const downstreamStates: DownstreamDependentStateWire[] = discoveredDownstream.map(item => {
            const liveDependenciesCurrent = depCurrentMap.get(item.governedObjectId) ?? false;
            const dedupKey = item.stateId !== null ? `s:${item.stateId}` : `o:${item.governedObjectId}`;
            if (!seenDownstreamKeys.has(dedupKey)) {
              seenDownstreamKeys.add(dedupKey);
              if (!liveDependenciesCurrent) invalidatedDownstreamStateCount += 1;
            }
            const st = item.stateId !== null ? stateMap.get(item.stateId)! : undefined;
            const src = st ?? objectMap.get(item.governedObjectId)!;
            return {
              depth: item.depth,
              stateId: st ? st.id.toString() : null,
              governedObjectId: (st ? st.governedObjectId : src.id).toString(),
              appId: src.appId,
              workflowKey: src.workflowKey,
              packageId: src.packageId.toString(),
              stage: st ? Number(st.stage) : null,
              status: st ? Number(st.status) : null,
              lastTransitionId: st ? st.lastTransitionId.toString() : null,
              parentStateId: item.parentStateId.toString(),
              pinnedSourceTransitionId: item.pinnedSourceTransitionId.toString(),
              liveDependenciesCurrent,
              historicalPreserved: true as const,
            };
          });

          return {
            downstreamStates,
            downstreamStateCount: seenDownstreamKeys.size,
            invalidatedDownstreamStateCount,
          };
        };

        // Exact requests only reference their primary state. Scoped requests can name additional witnesses.
        const fetchRequestWitnesses = async (legSignal: AbortSignal) => {
          if (legSignal.aborted) throw new WorkQueueCancelledError();
          const calls: CanonicalReadCall[] = [];
          const lookups: { requestId: bigint; mode: number; witness: number }[] = [];
          for (const { requestId, exactCommitment } of candidateRequests) {
            if (exactCommitment === true) continue;
            const call = { address: a.requests, abi: requestsAbi, args: [requestId] };
            const mode = exactCommitment === undefined
              ? calls.push({ ...call, functionName: 'scopedSupportByRequest' }) - 1
              : -1;
            const witness = calls.push({ ...call, functionName: 'getSupportWitness' }) - 1;
            lookups.push({ requestId, mode, witness });
          }
          const results = await mapChunksBounded(
            calls,
            impactChunkSize,
            impactChunkConcurrency,
            slice => readContractsCanonical(client, slice, point, sdk.batchOptions),
            legSignal,
          );
          const witnessesByRequest = new Map<bigint, readonly WitnessT[]>();
          for (const { requestId, mode, witness } of lookups) {
            if (mode === -1 || results[mode]) witnessesByRequest.set(requestId, results[witness] as readonly WitnessT[]);
          }
          return witnessesByRequest;
        };

        type MatchedRequest = {
          readonly requestId: bigint;
          readonly matchedVia: 'primary' | 'witness' | 'both';
          readonly matchedStateIds: readonly string[];
        };
        const hydrateMatchedRequests = async (
          matchedRequests: readonly MatchedRequest[],
          legSignal: AbortSignal,
        ) => {
          if (legSignal.aborted) throw new WorkQueueCancelledError();
          const downstreamRequests: DownstreamAffectedRequestWire[] = [];
          let completedEffectCount = 0;
          let openRequestCount = 0;
          if (matchedRequests.length === 0) {
            return { downstreamRequests, completedEffectCount, openRequestCount };
          }

          const records = await mapChunksBounded(
            matchedRequests,
            impactChunkSize,
            impactChunkConcurrency,
            slice =>
              readContractsCanonical(client, slice.map(m => ({
                address: a.requests, abi: requestsAbi, functionName: 'getRequest', args: [m.requestId],
              })), point, sdk.batchOptions) as Promise<RequestT[]>,
            legSignal,
          );

          const isOpen = (rec: RequestT) => !rec.cancelled && !rec.consumed && !rec.completed;
          const openRequestIds = matchedRequests.filter((_, i) => isOpen(records[i]!)).map(m => m.requestId);
          const openSupportSettled = await mapChunksBounded(
            openRequestIds,
            impactChunkSize,
            impactChunkConcurrency,
            chunk =>
              readContractsCanonicalSettled(client, chunk.map(requestId => ({
                address: a.requests, abi: requestsSupportAbi, functionName: 'validateCurrentSupport', args: [requestId],
              })), point, sdk.batchOptions),
            legSignal,
          );
          const openSupports = await resolveSettledSupports(client, sdk, openRequestIds, openSupportSettled, point, legSignal);

          for (let i = 0; i < matchedRequests.length; i++) {
            const match = matchedRequests[i]!;
            const rec = records[i]!;
            if (rec.completed) completedEffectCount += 1;
            const liveSupport = isOpen(rec) ? openSupports[openRequestCount++] : undefined;
            downstreamRequests.push({
              requestId: rec.id.toString(),
              appId: rec.appId,
              workflowKey: rec.workflowKey,
              packageId: rec.packageId.toString(),
              recognisedStateId: rec.input.recognisedStateId.toString(),
              matchedVia: match.matchedVia,
              matchedStateIds: match.matchedStateIds,
              approved: rec.allocator.toLowerCase() !== zeroAddress,
              cancelled: Boolean(rec.cancelled),
              consumed: Boolean(rec.consumed),
              completed: Boolean(rec.completed),
              effectHash: rec.effectHash,
              liveSupportCurrent: liveSupport ? liveSupport.usable : null,
              ...(liveSupport && !liveSupport.usable && liveSupport.reason ? { supportRejectionCode: liveSupport.reason } : {}),
            });
          }

          return { downstreamRequests, completedEffectCount, openRequestCount };
        };

        // Link root and downstream legs so any failure cancels remaining sibling chunks while preserving root error precedence.
        const [[rootEvidenceBatch, rootCorrections], [states, requests]] = await runLinkedPair(
          async rootSignal => {
            if (rootSignal.aborted) throw new WorkQueueCancelledError();
            return readPair(
              rootState.evidenceReceiptId > 0n
                ? readContractsCanonical(client, [
                    { address: a.evidence, abi: evidenceAbi, functionName: 'getEvidenceReference', args: [rootState.evidenceReceiptId] },
                    { address: a.evidence, abi: evidenceAbi, functionName: 'isEvidenceAvailableForPackage', args: [rootState.evidenceReceiptId, rootState.packageId] },
                  ], point, sdk.batchOptions)
                : Promise.resolve([null, false]),
              readChallengesAndCorrectionsAtPoint(
                client, sdk, correctionsAddress, { coreChallengeIds: rootCoreChallengeIds }, point,
              ),
            );
          },
          async downstreamSignal => {
            const [graph, witnesses] = await runLinkedPair(
              legSignal => discoverDownstreamGraph(legSignal),
              legSignal => fetchRequestWitnesses(legSignal),
              downstreamSignal,
            );
            if (downstreamSignal.aborted) throw new WorkQueueCancelledError();
            if (graph.truncated) truncated = true;
            limitations.push(...graph.limitations);
            if (reqWindow.truncated) {
              truncated = true;
              limitations.push(`RequestCreated scan reached cap (${IMPACT_SCAN_LIMIT} events); additional downstream requests may exist.`);
            }

            const matches: MatchedRequest[] = [];
            for (const { requestId, recognisedStateId } of candidateRequests) {
              const primary = graph.affectedStateIds.has(recognisedStateId);
              let matched: Set<bigint> | undefined;
              for (const witness of witnesses.get(requestId) ?? []) {
                if (graph.affectedStateIds.has(witness.recognisedStateId)) {
                  (matched ??= new Set()).add(witness.recognisedStateId);
                }
              }
              if (!primary && !matched) continue;
              if (primary) matched?.add(recognisedStateId);
              matches.push({
                requestId,
                matchedVia: matched ? (primary ? 'both' : 'witness') : 'primary',
                matchedStateIds: matched
                  ? [...matched].sort((x, y) => (x < y ? -1 : x > y ? 1 : 0)).map(String)
                  : [recognisedStateId.toString()],
              });
            }
            return runLinkedPair(
              legSignal => hydrateDownstreamStates(graph.discoveredDownstream, legSignal),
              legSignal => hydrateMatchedRequests(matches, legSignal),
              downstreamSignal,
            );
          },
          signal,
        );
        if (signal.aborted) throw new WorkQueueCancelledError();
        const rootEvidenceRef = rootEvidenceBatch[0] as EvidenceRefT | null;
        const rootEvidenceAvailable = Boolean(rootEvidenceBatch[1]);
        const { downstreamStates, downstreamStateCount, invalidatedDownstreamStateCount } = states;
        const { downstreamRequests, completedEffectCount, openRequestCount } = requests;

        const report: CorrectionImpactReport = {
          readBlock: {
            blockNumber: indexedBlock,
            blockHash: indexedBlockHash,
          },
          rootState: {
            stateId: rootState.id.toString(),
            governedObjectId: rootState.governedObjectId.toString(),
            appId: rootState.appId,
            workflowKey: rootState.workflowKey,
            packageId: rootState.packageId.toString(),
            stage: Number(rootState.stage),
            status: Number(rootState.status),
            lastTransitionId: rootState.lastTransitionId.toString(),
            evidenceReceiptId: rootState.evidenceReceiptId.toString(),
            evidenceCommitment: rootEvidenceRef ? rootEvidenceRef.commitment : zeroHash,
            evidenceStatus: rootEvidenceRef ? Number(rootEvidenceRef.status) : 0,
            evidenceAvailableForPackage: rootEvidenceAvailable,
          },
          corrections: rootCorrections,
          downstreamStates,
          downstreamRequests,
          summary: {
            downstreamStateCount,
            invalidatedDownstreamStateCount,
            downstreamRequestCount: downstreamRequests.length,
            completedEffectCount,
            openRequestCount,
          },
          truncated,
          limitations,
        };
        return report;
      }, signal);
    } catch (error) {
      if (error instanceof ExplainTargetNotFoundError) return reply.code(404).send({ error: 'recognition_not_found' });
      throw error;
    }
  }));
}
