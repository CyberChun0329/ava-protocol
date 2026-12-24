import type { Abi, Address, GetContractReturnType, PublicClient } from 'viem';
import { challengesAbi, correctionsAbi, requestsAbi } from './abi.js';
import { readContractsCanonical, type CanonicalReadCall } from './canonical-batch.js';
import { withResolvedReadPoint } from './read-point.js';
import type { AvaSdk, CoreContracts, ReadPoint } from './index.js';

// Matches RequestResolutionOutcome.Compensate (4) without circular runtime import from index.ts.
const REQUEST_OUTCOME_COMPENSATE = 4;

type CorrectionsContract = GetContractReturnType<typeof correctionsAbi, PublicClient, Address>;
export type CoreCorrectionCaseRecord = Awaited<ReturnType<CorrectionsContract['read']['getCase']>>;

/**
 * Read a Core correction case and batch any extension reads that depend on its origin.
 */
export async function readCoreCorrectionCase(
  sdk: AvaSdk,
  client: PublicClient,
  caseId: bigint,
  point?: ReadPoint,
  extraDetailCalls?: (record: CoreCorrectionCaseRecord) => readonly CanonicalReadCall[],
) {
  return withResolvedReadPoint(client, point, async resolvedPoint => {
    const registry = await sdk.corrections(client, resolvedPoint);
    const [record, findingId] = (await readContractsCanonical(client, [
      { address: registry.address, abi: correctionsAbi, functionName: 'getCase', args: [caseId] },
      { address: registry.address, abi: correctionsAbi, functionName: 'findingIdByCase', args: [caseId] },
    ], resolvedPoint, sdk.batchOptions)) as [CoreCorrectionCaseRecord, bigint];
    const a = sdk.deployment.addresses;
    const isSourceOrigin = record.input.kind === 0 && record.origin.toLowerCase() === a.challenges.toLowerCase();
    const isRequestOrigin = (record.input.kind === 1 || record.input.kind === 2)
      && record.origin.toLowerCase() === a.requests.toLowerCase();
    const detailCalls: CanonicalReadCall[] = [];
    const pushDetail = (address: Address, abi: Abi, functionName: string, arg: bigint) =>
      detailCalls.push({ address, abi, functionName, args: [arg] }) - 1;
    const reviewIdx = record.reviewId === 0n ? -1 : pushDetail(registry.address, correctionsAbi, 'getReview', record.reviewId);
    const originIdx = isSourceOrigin
      ? pushDetail(a.challenges, challengesAbi, 'getChallenge', record.input.originCaseId)
      : isRequestOrigin ? pushDetail(a.requests, requestsAbi, 'getRequestChallenge', record.input.originCaseId) : -1;
    const compensationIdx = isRequestOrigin ? pushDetail(a.requests, requestsAbi, 'getCompensation', record.input.originCaseId) : -1;
    const findingIdx = findingId === 0n ? -1 : pushDetail(registry.address, correctionsAbi, 'getFinding', findingId);
    const supersededIdx = findingId === 0n ? -1 : pushDetail(registry.address, correctionsAbi, 'supersededByFindingId', findingId);
    const extraCalls = extraDetailCalls ? extraDetailCalls(record) : [];
    const extraStart = detailCalls.length;
    if (extraCalls.length > 0) detailCalls.push(...extraCalls);
    const detailResults = await readContractsCanonical(client, detailCalls, resolvedPoint, sdk.batchOptions);
    type ReviewT = Awaited<ReturnType<typeof registry.read.getReview>>;
    type FindingT = Awaited<ReturnType<typeof registry.read.getFinding>>;
    type SourceChallengeT = Awaited<ReturnType<CoreContracts['challenges']['read']['getChallenge']>>;
    type RequestChallengeT = Awaited<ReturnType<CoreContracts['requests']['read']['getRequestChallenge']>>;
    type CompensationT = Awaited<ReturnType<CoreContracts['requests']['read']['getCompensation']>>;
    const review = reviewIdx === -1 ? null : (detailResults[reviewIdx] as ReviewT);
    const originRecord = originIdx === -1 ? null : isSourceOrigin
      ? { family: 'source' as const, record: detailResults[originIdx] as SourceChallengeT }
      : { family: 'request' as const, record: detailResults[originIdx] as RequestChallengeT };
    const finding = findingIdx === -1 ? null : (detailResults[findingIdx] as FindingT);
    const supersededBy = supersededIdx === -1 ? 0n : (detailResults[supersededIdx] as bigint);
    const compensation = compensationIdx !== -1
      && originRecord?.family === 'request'
      && originRecord.record.outcome === REQUEST_OUTCOME_COMPENSATE
      ? (detailResults[compensationIdx] as CompensationT) : null;
    const core = { registry: registry.address, record, finding, supersededBy, review, originRecord, compensation };
    const extraResults = extraCalls.length > 0 ? detailResults.slice(extraStart) : [];
    return { core, extraResults };
  });
}
