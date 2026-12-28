import {
  createPublicClient, encodeFunctionData,
  getContract, http, keccak256, parseTransaction, serializeTransaction, toHex,
  type Abi, type Account, type Address, type Chain, type ContractFunctionArgs, type Hex,
  type GetContractReturnType, type PublicClient, type TransactionSerializable, type Transport, type WalletClient,
} from 'viem';
import { avaAbis, challengesAbi, coreErrorsAbi, correctionsAbi, evidenceAbi, executionAbi, kernelAbi, requestsAbi } from './abi.js';
import { recognitionDependenciesAbi } from './dependencies-abi.js';
import { readContractsCanonical, readContractsCanonicalSettled, unwrapCanonicalResult, type CanonicalBatchOptions } from './canonical-batch.js';
import { assertValidCreatedIdEvent, AvaReceiptError, readCreatedId, readCreatedIdPair, readCreatedIdVerifiedChain, type CreatedIdEvent, type CreatedIdReceipt } from './receipts.js';
import { AvaSigningError, signingStep, type SigningStage } from './signing-errors.js';
import { isSupportedTransactionType, matchesCall, verifyCanonicalSignedPayload } from './signed-intent.js';
import { AvaReadError, readRejection } from './read-errors.js';
import { resolveReadPoint, runPinnedRead, withCanonicalSnapshot, withResolvedReadPoint } from './read-point.js';
import { createPinnedHelperPoint, evictScopedHelper, hasMulticallSupport, peekScopedHelper, readPair, registerScopedHelper, resolveScopedHelper, unwrapSettled, type CanonicalBlockPoint } from './helper-scope.js';
import { readActorContext, readPermissionState, type ActorContextQuery, type PermissionStateQuery } from './actor-context.js';
import { readCoreCorrectionCase } from './correction-case.js';
import { hasDeployedContractCode, hasUrlCredentials, isBytes32Hex, isLoopbackUrl, isNonZeroAddress, MAX_UINT256, readBlockParams } from './validation.js';
export { hasDeployedContractCode } from './validation.js';
export { readPermissionState, type ActorContext, type ActorContextQuery, type PermissionState, type PermissionStateQuery } from './actor-context.js';
export { AvaReadError, readRejection } from './read-errors.js';
export { AvaSigningError, type SigningStage, type SigningErrorCode } from './signing-errors.js';
export * from './abi.js';
export * from './extensions.js';
export * from './optional-extensions.js';
export * from './installation.js';
export {
  AvaReceiptError,
  assertValidCreatedIdEvent,
  observeBroadcastIntent,
  readCanonicalEvent,
  readCanonicalEvents,
  readCreatedId,
  readCreatedIdPair,
  readCreatedIds,
  type BroadcastIntentInput,
  type BroadcastIntentObservation,
  type CanonicalEventInput,
  type CanonicalEventReceipt,
  type CreatedBytes32IdInput,
  type CreatedIdEvent,
  type CreatedIdInput,
  type CreatedIdOptions,
  type CreatedIdReceipt,
  type MultiEventCountOptions,
  type ReceiptErrorCode,
} from './receipts.js';
export * from './event-time.js';
export { CanonicalSnapshotChanged, resolveReadPoint, withCanonicalSnapshot, type CanonicalSnapshot } from './read-point.js';
export type { CanonicalBlockPoint } from './helper-scope.js';
export * from './service-types.js';
export * from './service-client.js';
export { classifyReceiptPlacement } from './receipt-placement.js';
export * from './transaction-recovery.js';
export * from './transaction-flow.js';
export { verifySignedIntent } from './signed-intent.js';
export * from './historical-signature.js';
export * from './canonical-batch.js';
export * from './wallet-batch.js';
export * from './merkle-batch.js';
export * from './offchain-receipt.js';
export * from './delegation.js';
export * from './hierarchical-delegation.js';
export {
  indexWorkflowSubstratePolicy,
  validateWorkflowSubstratePolicy,
  resolveActionSubstrateIndexed,
  resolveActionSubstrate,
  type SubstrateTier,
  type SubstrateActionRule,
  type WorkflowSubstratePolicy,
  type SubstrateResolutionInput,
  type SubstrateResolution,
} from './substrate-policy.js';
export * from './workflow.js';
export * from './explain.js';
export * from './runtime-context.js';
export * from './external-effects.js';
export * from './cross-kernel.js';

export const Stage = { None: 0, Attribution: 1, Verification: 2, Allocation: 3 } as const;
export const RecognitionStatus = {
  None: 0, Draft: 1, Registered: 2, Provisional: 3, Challengeable: 4,
  Vested: 5, Frozen: 6, Downgraded: 7, Voided: 8, Restored: 9,
} as const;
export const RequestChallengeTarget = { Allocation: 0, Effect: 1 } as const;
export type RequestChallengeTarget = typeof RequestChallengeTarget[keyof typeof RequestChallengeTarget];
export const RequestResolutionOutcome = {
  None: 0, Rejected: 1, Withdrawn: 2, Residual: 3, Compensate: 4,
  EvidenceUnavailable: 5, AlreadyWithdrawn: 6, ReviewedResidual: 7,
} as const;
export const CorrectionReviewOutcome = {
  None: 0, Affirmed: 1, Withdrawn: 2, Residual: 3, Compensate: 4,
  EvidenceUnavailable: 5, TargetChanged: 6,
} as const;
export type CoreAddresses = Record<keyof typeof avaAbis, Address>;
export type CreatedIdSource = keyof CoreAddresses | 'corrections' | 'execution';
export type CoreContracts = { [K in keyof CoreAddresses]: GetContractReturnType<typeof avaAbis[K], PublicClient, Address> };
export interface AvaDeployment { chainId: number; addresses: CoreAddresses }
export interface AvaCall { to: Address; data: Hex; value?: bigint }
export interface Authority { roleKey: Hex; authorityId: Hex }
export type EvidenceInput = ContractFunctionArgs<typeof evidenceAbi, 'nonpayable', 'registerEvidence'>[0];
export type SignedEvidenceBatchItem = ContractFunctionArgs<typeof evidenceAbi, 'nonpayable', 'registerSignedEvidenceBatch'>[0][number];
export type ObjectInput = ContractFunctionArgs<typeof kernelAbi, 'nonpayable', 'registerGovernedObject'>[0];
export type SourceOccurrence = ContractFunctionArgs<typeof kernelAbi, 'nonpayable', 'registerGovernedObjectWithDependencies'>[1][number];
export type FormationInput = ContractFunctionArgs<typeof kernelAbi, 'nonpayable', 'formRecognisedState'>[0];
export type TransitionInput = ContractFunctionArgs<typeof kernelAbi, 'nonpayable', 'transitionRecognisedState'>[0];
export type RequestInput = ContractFunctionArgs<typeof requestsAbi, 'nonpayable', 'createRequest'>[0];
export interface RequestCommitmentInput {
  appId: Hex;
  executor: Address;
  responseClass: Hex;
  parametersHash: Hex;
  burdenHash: Hex;
  validUntil: bigint;
}
export type RecoveryInput = ContractFunctionArgs<typeof requestsAbi, 'nonpayable', 'authoriseRecovery'>[0];
export type ChallengeFilingInput = ContractFunctionArgs<typeof challengesAbi, 'nonpayable', 'fileChallenge'>[0];
export type ChallengeResolutionInput = ContractFunctionArgs<typeof challengesAbi, 'nonpayable', 'resolveChallengeWithEvidence'>[0];
export type RequestResolutionInput = ContractFunctionArgs<typeof requestsAbi, 'nonpayable', 'resolveRequestChallenge'>[0];
export type CorrectionReviewInput = ContractFunctionArgs<typeof correctionsAbi, 'nonpayable', 'review'>[0];
export type CorrectionFindingInput = ContractFunctionArgs<typeof correctionsAbi, 'nonpayable', 'review'>[0]['finding'];
export type AvaWallet = WalletClient<Transport, Chain, Account>;
export interface SignTransactionOptions { nonce?: number; maxFeePerGas?: bigint; maxPriorityFeePerGas?: bigint }
export type ReadPoint = bigint | { blockHash: Hex; requireCanonical: true };
const errorsFor = (applicationAbi: Abi): Abi => {
  if (applicationAbi.length === 0) return coreErrorsAbi;
  const extra = applicationAbi.filter(item => item.type === 'error');
  return extra.length === 0 ? coreErrorsAbi : [...coreErrorsAbi, ...extra];
};

export function jsonValue<T>(value: T): unknown {
  return JSON.parse(JSON.stringify(value, (_, item) => typeof item === 'bigint' ? item.toString() : item));
}

/** Core contract client; callers supply their own signer. */
export class AvaSdk {
  constructor(readonly deployment: AvaDeployment, readonly batchOptions?: CanonicalBatchOptions) {
    if (!Number.isSafeInteger(deployment.chainId) || deployment.chainId < 1) throw new Error('Invalid chain ID');
    for (const name of Object.keys(avaAbis) as (keyof CoreAddresses)[]) {
      const address = deployment.addresses[name];
      if (!isNonZeroAddress(address)) throw new Error(`Invalid ${name} address`);
    }
    if (batchOptions?.multicallAddress !== undefined && !isNonZeroAddress(batchOptions.multicallAddress)) {
      throw new Error('Invalid multicallAddress');
    }
  }

  private contract<K extends keyof CoreAddresses>(client: PublicClient, name: K): CoreContracts[K] {
    return getContract({
      address: this.deployment.addresses[name],
      abi: avaAbis[name],
      client,
    }) as CoreContracts[K];
  }

  contracts(client: PublicClient): CoreContracts {
    const addresses = { ...this.deployment.addresses };
    const cache: Partial<CoreContracts> = {};
    const out = {} as CoreContracts;
    for (const name of Object.keys(avaAbis) as (keyof CoreAddresses)[]) {
      Object.defineProperty(out, name, {
        enumerable: true,
        configurable: true,
        get: () => {
          const existing = cache[name];
          if (existing) return existing;
          const created = getContract({ address: addresses[name], abi: avaAbis[name], client });
          (cache as Record<string, unknown>)[name] = created;
          return created;
        },
      });
    }
    return out;
  }

  /** Returns the Core contract ABI for a recognised event source. */
  abiForSource(source: CreatedIdSource): Abi | undefined {
    if (source === 'corrections') return correctionsAbi;
    if (source === 'execution') return executionAbi;
    return Object.hasOwn(avaAbis, source) ? avaAbis[source] : undefined;
  }

  actorContext(client: PublicClient, query: ActorContextQuery, point?: ReadPoint) {
    return readActorContext(this, client, query, point);
  }

  readPermissionState(client: PublicClient, query: PermissionStateQuery, point?: ReadPoint) {
    return readPermissionState(this, client, query, point);
  }

  /** Reuse Core helper addresses within one operation at the supplied block hash. */
  async withPinnedHelpers<T>(point: CanonicalBlockPoint, operation: (pinned: CanonicalBlockPoint) => Promise<T>): Promise<T> {
    const pinned = createPinnedHelperPoint(point);
    return operation(pinned);
  }

  /** Returns the kernel's bound correction registry contract. */
  async corrections(client: PublicClient, point?: ReadPoint): Promise<GetContractReturnType<typeof correctionsAbi, PublicClient, Address>> {
    const address = await resolveScopedHelper(point, client, 'corrections', this.deployment.addresses.kernel,
      () => this.contract(client, 'kernel').read.CORRECTIONS(readBlockParams(point)));
    return getContract({ address, abi: correctionsAbi, client });
  }

  private executionAddress(client: PublicClient, point?: ReadPoint): Promise<Address> {
    return resolveScopedHelper(point, client, 'execution', this.deployment.addresses.requests,
      () => this.contract(client, 'requests').read.EXECUTION(readBlockParams(point)));
  }

  /** Returns the request allocation contract's bound execution helper. */
  async execution(client: PublicClient, point?: ReadPoint): Promise<GetContractReturnType<typeof executionAbi, PublicClient, Address>> {
    const address = await this.executionAddress(client, point);
    return getContract({ address, abi: executionAbi, client });
  }
  /** Reads an object's bound source dependencies from the kernel's dependency registry. */
  async objectDependencies(client: PublicClient, objectId: bigint, point?: ReadPoint): Promise<readonly SourceOccurrence[]> {
    if (point === undefined || typeof point === 'bigint') {
      return withCanonicalSnapshot(client, snapshot => this.objectDependencies(client, objectId, snapshot.point), point);
    }
    const resolvedPoint = await resolveReadPoint(client, point);
    const at = readBlockParams(resolvedPoint);
    const kernelAddress = this.deployment.addresses.kernel;
    let prefetchedDeps: Awaited<ReturnType<typeof readContractsCanonicalSettled>>[number] | undefined;
    const address = await resolveScopedHelper(resolvedPoint, client, 'dependencies', kernelAddress,
      async () => {
        const discovered = await this.contract(client, 'kernel').read.DEPENDENCIES(at);
        const [kernelRes, depsRes] = await readContractsCanonicalSettled(client, [
          { address: discovered, abi: recognitionDependenciesAbi, functionName: 'GOVERNANCE_KERNEL' },
          { address: discovered, abi: recognitionDependenciesAbi, functionName: 'getDependencies', args: [objectId] },
        ], resolvedPoint, this.batchOptions);
        if (unwrapCanonicalResult<Address>(kernelRes).toLowerCase() !== kernelAddress.toLowerCase()) {
          throw new AvaReadError();
        }
        prefetchedDeps = depsRes;
        return discovered;
      });
    if (prefetchedDeps !== undefined) return unwrapCanonicalResult<readonly SourceOccurrence[]>(prefetchedDeps);
    const dependencies = getContract({ address, abi: recognitionDependenciesAbi, client });
    return dependencies.read.getDependencies([objectId], at);
  }

  async verify(client: PublicClient, point?: ReadPoint): Promise<void> {
    const a = this.deployment.addresses;
    let activePoint: CanonicalBlockPoint | undefined;
    let ownedCorrections: Promise<Address> | undefined;
    let ownedExecution: Promise<Address> | undefined;
    try {
      await runPinnedRead(client, this.deployment.chainId, point, async resolvedPoint => {
        activePoint = resolvedPoint;
        const at = readBlockParams(resolvedPoint);
        const entries = Object.entries(a);
        const cachedCorrections = peekScopedHelper(resolvedPoint, client, 'corrections', a.kernel);
        const cachedExecution = peekScopedHelper(resolvedPoint, client, 'execution', a.requests);
        const batchedHelpers = hasMulticallSupport(client, this.batchOptions)
          && !cachedCorrections
          && !cachedExecution
          ? readContractsCanonicalSettled(
              client,
              [
                { address: a.kernel, abi: kernelAbi, functionName: 'CORRECTIONS' },
                { address: a.requests, abi: requestsAbi, functionName: 'EXECUTION' },
              ],
              resolvedPoint,
              this.batchOptions,
            )
          : undefined;
        const unwrapBatchedHelper = (index: 0 | 1): Promise<Address> =>
          batchedHelpers!.then(results => {
            const entry = results[index]!;
            if (entry.status === 'failure') throw entry.error;
            return entry.result as Address;
          });
        const correctionsPromise = cachedCorrections ?? resolveScopedHelper(
          resolvedPoint,
          client,
          'corrections',
          a.kernel,
          () => (batchedHelpers ? unwrapBatchedHelper(0) : this.contract(client, 'kernel').read.CORRECTIONS(at)),
        );
        if (!cachedCorrections) ownedCorrections = correctionsPromise;
        const executionPromise = cachedExecution ?? resolveScopedHelper(
          resolvedPoint,
          client,
          'execution',
          a.requests,
          () => (batchedHelpers ? unwrapBatchedHelper(1) : this.contract(client, 'requests').read.EXECUTION(at)),
        );
        if (!cachedExecution) ownedExecution = executionPromise;
        const [code, helperResults] = await Promise.all([
          Promise.allSettled(entries.map(([, address]) => client.getCode({ address, ...at }))),
          Promise.allSettled([correctionsPromise, executionPromise]),
        ]);
        // Read independent code concurrently, retaining configured-address error precedence.
        for (const [i, [name]] of entries.entries()) {
          const value = unwrapSettled(code[i]);
          if (!hasDeployedContractCode(value)) throw new Error(`No code at ${name}`);
        }
        const correctionsAddr = unwrapSettled(helperResults[0]!), executionAddr = unwrapSettled(helperResults[1]!);
        const linkSpecs: [Address, Abi, string, Address][] = [
          [a.identities, avaAbis.identities, 'APPLICATION_REGISTRY', a.applications],
          [a.authority, avaAbis.authority, 'APPLICATION_REGISTRY', a.applications],
          [a.authority, avaAbis.authority, 'IDENTITY_REGISTRY', a.identities],
          [a.kernel, kernelAbi, 'AUTHORITY_MATRIX', a.authority],
          [a.kernel, kernelAbi, 'IDENTITY_REGISTRY', a.identities],
          [a.kernel, kernelAbi, 'RULE_PACKAGE_REGISTRY', a.packages],
          [a.kernel, kernelAbi, 'EVIDENCE_REGISTRY', a.evidence],
          [a.kernel, kernelAbi, 'DISCLOSURE_REGISTRY', a.disclosure],
          [a.requests, requestsAbi, 'GOVERNANCE_KERNEL', a.kernel],
          [a.challenges, challengesAbi, 'GOVERNANCE_KERNEL', a.kernel],
          [correctionsAddr, correctionsAbi, 'GOVERNANCE_KERNEL', a.kernel],
          [executionAddr, executionAbi, 'REQUEST_ALLOCATION', a.requests],
        ];
        const [helperCodeResults, linkResults] = await Promise.all([
          Promise.allSettled([correctionsAddr, executionAddr].map(async address => client.getCode({ address, ...at }))),
          readContractsCanonicalSettled(
            client,
            linkSpecs.map(([address, abi, functionName]) => ({ address, abi, functionName })),
            resolvedPoint,
            this.batchOptions,
          ),
        ]);
        const correctionCode = unwrapSettled(helperCodeResults[0]);
        if (!hasDeployedContractCode(correctionCode)) throw new Error('No code at corrections');
        const executionCode = unwrapSettled(helperCodeResults[1]);
        if (!hasDeployedContractCode(executionCode)) throw new Error('No code at execution');
        const actualLinks = linkResults.map(entry => unwrapCanonicalResult<Address>(entry));
        if (actualLinks.some((actual, i) => actual.toLowerCase() !== linkSpecs[i]![3].toLowerCase())) {
          throw new Error('AVA deployment components do not share the configured Core');
        }
      }, () => { throw new Error('AVA chain mismatch'); }, true);
    } catch (error) {
      if (activePoint) {
        if (ownedCorrections) evictScopedHelper(activePoint, client, 'corrections', a.kernel, ownedCorrections);
        if (ownedExecution) evictScopedHelper(activePoint, client, 'execution', a.requests, ownedExecution);
      }
      throw error;
    }
  }

  async createdId(client: PublicClient, hash: Hex, event: CreatedIdEvent & { source: CreatedIdSource }, confirmations = 1): Promise<CreatedIdReceipt<bigint>> {
    const { source, eventName, idField } = event, chainId = this.deployment.chainId;
    if (source !== 'corrections' && source !== 'execution') {
      if (!Object.hasOwn(avaAbis, source)) throw new AvaReceiptError('invalid_request');
      return readCreatedId(client, hash, { chainId,
        emitter: this.deployment.addresses[source], abi: avaAbis[source], eventName, idField, confirmations });
    }
    const expectedHost = source === 'corrections' ? this.deployment.addresses.kernel : this.deployment.addresses.requests;
    const abi = source === 'corrections' ? correctionsAbi : executionAbi;
    if (!isBytes32Hex(hash) || !Number.isSafeInteger(confirmations) || confirmations < 1) {
      throw new AvaReceiptError('invalid_request');
    }
    assertValidCreatedIdEvent(abi, eventName, idField, 'uint', true);
    let emitter: Address;
    let receiptRes: PromiseSettledResult<Awaited<ReturnType<PublicClient['getTransactionReceipt']>>>;
    let headBlock: Awaited<ReturnType<PublicClient['getBlock']>> | undefined;
    let confirmedHeadBlock: Awaited<ReturnType<PublicClient['getBlock']>> | undefined;
    let confirmedHeadNum: bigint | undefined;
    let prefetchedReceiptBlock: Promise<PromiseSettledResult<Awaited<ReturnType<PublicClient['getBlock']>>>> | undefined;
    let prefetchedBlockNum: bigint | undefined;
    try {
      const [chainIdRes, headRes, prefetchedReceiptRes] = await Promise.allSettled([
        Promise.resolve().then(() => client.getChainId()),
        Promise.resolve().then(() => client.getBlock({ blockTag: 'latest' })),
        Promise.resolve().then(() => client.getTransactionReceipt({ hash })),
      ]);
      receiptRes = prefetchedReceiptRes;
      if (unwrapSettled(chainIdRes) !== chainId) throw new AvaReceiptError('chain_mismatch');
      const head = unwrapSettled(headRes);
      if (!isBytes32Hex(head?.hash) || typeof head.number !== 'bigint' || head.number < 0n) {
        throw new AvaReceiptError('rpc_unavailable');
      }
      const at = { blockHash: head.hash, requireCanonical: true as const };
      const prefetchedReceipt = receiptRes.status === 'fulfilled' ? receiptRes.value : undefined;
      const hasValidReceiptBlock = Boolean(
        prefetchedReceipt && typeof prefetchedReceipt.blockNumber === 'bigint' && prefetchedReceipt.blockNumber >= 0n,
      );
      headBlock = hasValidReceiptBlock && head.number >= prefetchedReceipt!.blockNumber
        ? head
        : undefined;
      const canPrefetchReceiptBlock = Boolean(
        hasValidReceiptBlock
        && typeof prefetchedReceipt!.transactionHash === 'string'
        && prefetchedReceipt!.transactionHash.toLowerCase() === hash.toLowerCase()
        && prefetchedReceipt!.status === 'success'
        && head.number > prefetchedReceipt!.blockNumber,
      );
      const emitterPromise = Promise.resolve().then(() => (source === 'corrections'
        ? this.contract(client, 'kernel').read.CORRECTIONS(at)
        : this.contract(client, 'requests').read.EXECUTION(at)));
      if (canPrefetchReceiptBlock) {
        prefetchedBlockNum = prefetchedReceipt!.blockNumber;
        prefetchedReceiptBlock = Promise.allSettled([
          Promise.resolve().then(() => client.getBlock({ blockNumber: prefetchedBlockNum! })),
        ]).then(([res]) => res!);
      }
      const confirmHeadCanonical = async () => {
        const confirmedAt = await client.getBlock({ blockNumber: head.number });
        if (!isBytes32Hex(confirmedAt?.hash) || confirmedAt.number !== head.number) {
          throw new AvaReceiptError('rpc_unavailable');
        }
        if (confirmedAt.hash.toLowerCase() !== head.hash.toLowerCase()) {
          throw new AvaReceiptError('orphaned');
        }
        return confirmedAt;
      };
      try {
        emitter = await emitterPromise;
        const [codeRes, hostRes] = await Promise.allSettled([
          Promise.resolve().then(() => client.getCode({ address: emitter, ...at })),
          Promise.resolve().then(() => (source === 'corrections'
            ? client.readContract({ address: emitter, abi: correctionsAbi, functionName: 'GOVERNANCE_KERNEL', ...at })
            : client.readContract({ address: emitter, abi: executionAbi, functionName: 'REQUEST_ALLOCATION', ...at }))),
        ]);
        const code = unwrapSettled(codeRes);
        if (!hasDeployedContractCode(code)) throw new AvaReceiptError('helper_mismatch');
        if (hostRes.status === 'rejected') {
          if (readRejection(hostRes.reason)) throw new AvaReceiptError('helper_mismatch');
          throw hostRes.reason;
        }
        const host = hostRes.value;
        if (host.toLowerCase() !== expectedHost.toLowerCase()) {
          throw new AvaReceiptError('helper_mismatch');
        }
      } catch (helperError) {
        let canonical = false;
        try {
          await confirmHeadCanonical();
          canonical = true;
        } catch (recheckError) {
          if (recheckError instanceof AvaReceiptError && recheckError.code === 'orphaned') {
            throw recheckError;
          }
        }
        if (canonical && helperError instanceof AvaReceiptError) throw helperError;
        throw new AvaReceiptError('rpc_unavailable');
      }
      if (prefetchedReceiptBlock) await prefetchedReceiptBlock;
      // Explicitly re-verify that the helper-verification block (`at`) remained canonical after helper reads.
      const confirmedAt = await confirmHeadCanonical();
      if (headBlock && (canPrefetchReceiptBlock || head.number === prefetchedReceipt!.blockNumber)) {
        confirmedHeadBlock = confirmedAt;
        confirmedHeadNum = head.number;
      }
    } catch (error) {
      if (error instanceof AvaReceiptError) throw error;
      throw new AvaReceiptError('rpc_unavailable');
    }
    const prefetchedClient = Object.assign(Object.create(client), {
      getTransactionReceipt: async () => unwrapSettled(receiptRes),
      ...(headBlock || prefetchedReceiptBlock || confirmedHeadBlock ? {
        getBlock: async (params?: Parameters<PublicClient['getBlock']>[0]) => {
          if (headBlock && params && 'blockTag' in params && params.blockTag === 'latest') {
            const latest = headBlock;
            headBlock = undefined;
            return latest;
          }
          if (confirmedHeadBlock && params && 'blockNumber' in params && params.blockNumber === confirmedHeadNum) {
            const confirmed = confirmedHeadBlock;
            confirmedHeadBlock = undefined;
            return confirmed;
          }
          if (prefetchedReceiptBlock && params && 'blockNumber' in params && params.blockNumber === prefetchedBlockNum) {
            const receiptBlock = prefetchedReceiptBlock;
            prefetchedReceiptBlock = undefined;
            return unwrapSettled(await receiptBlock);
          }
          return client.getBlock(params);
        },
      } : {}),
    }) as PublicClient;
    return readCreatedIdVerifiedChain(prefetchedClient, hash, { chainId, emitter, abi, eventName, idField, confirmations });
  }

  private encode(target: keyof CoreAddresses, functionName: string, args: readonly unknown[]): AvaCall {
    return {
      to: this.deployment.addresses[target],
      data: encodeFunctionData({ abi: avaAbis[target] as Abi, functionName, args }),
    };
  }

  registerEvidence(input: EvidenceInput): AvaCall {
    return this.encode('evidence', 'registerEvidence', [input]);
  }
  registerEvidencePair(first: EvidenceInput, second: EvidenceInput): AvaCall {
    return this.encode('evidence', 'registerEvidencePair', [first, second]);
  }
  /** Build a call to register signed evidence and assign it a Core evidence ID. */
  registerSignedEvidence(input: EvidenceInput, signer: Address, deadline: bigint, nonce: Hex, signature: Hex): AvaCall {
    return this.encode('evidence', 'registerSignedEvidence', [input, signer, deadline, nonce, signature]);
  }
  /** Build one registry call for up to 20 signed evidence registrations. */
  registerSignedEvidenceBatch(items: readonly SignedEvidenceBatchItem[]): AvaCall {
    return this.encode('evidence', 'registerSignedEvidenceBatch', [items]);
  }
  /** Build a call to cancel an unused evidence registration nonce belonging to the sender. */
  cancelSignedEvidenceNonce(nonce: Hex): AvaCall {
    return this.encode('evidence', 'cancelSignedEvidenceNonce', [nonce]);
  }
  createdEvidencePair(client: PublicClient, hash: Hex, { confirmations = 1 }: { confirmations?: number } = {}) {
    return readCreatedIdPair(client, hash, { chainId: this.deployment.chainId,
      emitter: this.deployment.addresses.evidence, abi: evidenceAbi, eventName: 'EvidenceRegistered',
      idField: 'evidenceId', confirmations });
  }
  /** Build a call to register correction evidence. The registry checks eligibility under historical and current rules. */
  registerCorrectionEvidence(input: EvidenceInput, admissionPackageId: bigint, reasonHash: Hex): AvaCall {
    return this.encode('evidence', 'registerCorrectionEvidence', [input, admissionPackageId, reasonHash]);
  }
  registerObject(input: ObjectInput): AvaCall {
    return this.encode('kernel', 'registerGovernedObject', [input]);
  }
  registerObjectWithDependencies(input: ObjectInput, dependencies: readonly SourceOccurrence[]): AvaCall {
    return this.encode('kernel', 'registerGovernedObjectWithDependencies', [input, dependencies]);
  }
  formRecognition(input: FormationInput): AvaCall {
    return this.encode('kernel', 'formRecognisedState', [input]);
  }
  formChallengeable(input: FormationInput, reasonHash: Hex, reasonURI: string): AvaCall {
    return this.encode('kernel', 'formChallengeableState', [input, reasonHash, reasonURI]);
  }
  transition(input: TransitionInput): AvaCall {
    return this.encode('kernel', 'transitionRecognisedState', [input]);
  }
  vest(input: TransitionInput): AvaCall {
    return this.encode('kernel', 'vestRecognisedState', [input]);
  }
  createRequest(input: RequestInput, authority: Authority): AvaCall {
    return this.encode('requests', 'createRequest', [input, authority.roleKey, authority.authorityId]);
  }
  /** Build a call to create and approve a request using the sender's creation and allocation authorities. */
  createAndApproveRequest(input: RequestInput, creation: Authority, allocation: Authority): AvaCall {
    return this.encode('requests', 'createAndApproveRequest', [
      input, creation.roleKey, creation.authorityId, allocation.roleKey, allocation.authorityId,
    ]);
  }
  allocate(requestId: bigint, authority: Authority): AvaCall {
    return this.encode('requests', 'approve', [requestId, authority.roleKey, authority.authorityId]);
  }
  declareSplitMode(requestId: bigint, configurationHash: Hex): AvaCall {
    return this.encode('requests', 'declareSplitMode', [requestId, configurationHash]);
  }
  authoriseRecovery(input: RecoveryInput): AvaCall {
    return this.encode('requests', 'authoriseRecovery', [input]);
  }

  fileChallenge(input: ChallengeFilingInput): AvaCall {
    return this.encode('challenges', 'fileChallenge', [input]);
  }
  screenChallenge(challengeId: bigint, authority: Authority): AvaCall {
    return this.encode('challenges', 'screenChallenge', [challengeId, authority.roleKey, authority.authorityId]);
  }
  /** Resolves a challenge with an explicit decision evidence ID. */
  resolveChallenge(input: ChallengeResolutionInput, explicitDecisionEvidenceId: bigint): AvaCall {
    return this.encode('challenges', 'resolveChallengeWithEvidence', [input, explicitDecisionEvidenceId]);
  }
  closeChallenge(challengeId: bigint, authority: Authority, reasonHash: Hex, reasonURI: string): AvaCall {
    return this.encode('challenges', 'closeChallenge', [challengeId, authority.roleKey, authority.authorityId, reasonHash, reasonURI]);
  }
  recordRestorationAvailability(challengeId: bigint, authority: Authority, reasonHash: Hex, reasonURI: string): AvaCall {
    return this.encode('challenges', 'recordRestorationAvailability', [challengeId, authority.roleKey, authority.authorityId, reasonHash, reasonURI]);
  }
  applyRestoration(challengeId: bigint, authority: Authority, reasonHash: Hex, reasonURI: string): AvaCall {
    return this.encode('challenges', 'applyRestoration', [challengeId, authority.roleKey, authority.authorityId, reasonHash, reasonURI]);
  }
  fileRequestChallenge(requestId: bigint, target: RequestChallengeTarget, evidenceId: bigint,
      authority: Authority, reasonHash: Hex): AvaCall {
    return this.encode('requests', 'fileRequestChallenge', [requestId, target, evidenceId,
      authority.roleKey, authority.authorityId, reasonHash]);
  }
  resolveRequestChallenge(input: RequestResolutionInput): AvaCall {
    return this.encode('requests', 'resolveRequestChallenge', [input]);
  }
  fundRequestCompensation(challengeId: bigint): AvaCall {
    return this.encode('requests', 'fundCompensation', [challengeId]);
  }
  claimRequestCompensation(challengeId: bigint): AvaCall {
    return this.encode('requests', 'claimCompensation', [challengeId]);
  }
  async reviewCorrection(client: PublicClient, input: CorrectionReviewInput): Promise<AvaCall> {
    const registry = await this.corrections(client);
    return { to: registry.address, data: encodeFunctionData({ abi: correctionsAbi,
      functionName: 'review', args: [input] }) };
  }
  async registerReviewEvidence(client: PublicClient, caseId: bigint, input: EvidenceInput): Promise<AvaCall> {
    const registry = await this.corrections(client);
    return this.encode('evidence', 'registerReviewEvidence', [input, registry.address, caseId]);
  }

  /** Reads a recognised state together with its governed object and latest transition. */
  async recognition(client: PublicClient, id: bigint, point?: ReadPoint) {
    return withResolvedReadPoint(client, point, async resolvedPoint => {
      const kernel = this.contract(client, 'kernel'), at = readBlockParams(resolvedPoint);
      const state = await kernel.read.getRecognisedState([id], at);
      const [object, transition] = (await readContractsCanonical(client, [
        { address: kernel.address, abi: kernelAbi, functionName: 'getGovernedObject', args: [state.governedObjectId] },
        { address: kernel.address, abi: kernelAbi, functionName: 'getRecognisedStateTransition', args: [state.lastTransitionId] },
      ], resolvedPoint, this.batchOptions)) as [
        Awaited<ReturnType<typeof kernel.read.getGovernedObject>>,
        Awaited<ReturnType<typeof kernel.read.getRecognisedStateTransition>>,
      ];
      return { state, object, transition };
    });
  }

  /** Read the exact request commitment from the configured allocation contract. */
  requestCommitment(client: PublicClient, input: RequestCommitmentInput, point?: ReadPoint) {
    return this.contract(client, 'requests').read.commitmentFor([
      input.appId, input.executor, input.responseClass, input.parametersHash, input.burdenHash, input.validUntil,
    ], readBlockParams(point));
  }

  async request(client: PublicClient, id: bigint, point?: ReadPoint) {
    return withResolvedReadPoint(client, point, async resolvedPoint => {
      const requestsAddress = this.deployment.addresses.requests;
      type RequestT = Awaited<ReturnType<CoreContracts['requests']['read']['getRequest']>>;
      type ChallengeT = Awaited<ReturnType<CoreContracts['requests']['read']['getRequestChallenge']>>;
      const canMulticall = hasMulticallSupport(client, this.batchOptions);
      const cachedExecution = peekScopedHelper(resolvedPoint, client, 'execution', requestsAddress);
      let record: RequestT;
      let resolutionId: bigint;
      let executionAddress: Address;
      if (!canMulticall || cachedExecution) {
        [[record, resolutionId], executionAddress] = await readPair(
          readContractsCanonical(client, [
            { address: requestsAddress, abi: requestsAbi, functionName: 'getRequest', args: [id] },
            { address: requestsAddress, abi: requestsAbi, functionName: 'lastResolutionIdByRequest', args: [id] },
          ], resolvedPoint, this.batchOptions) as Promise<[RequestT, bigint]>,
          cachedExecution ?? this.executionAddress(client, resolvedPoint),
        );
      } else {
        const wave1Promise = readContractsCanonicalSettled(client, [
          { address: requestsAddress, abi: requestsAbi, functionName: 'getRequest', args: [id] },
          { address: requestsAddress, abi: requestsAbi, functionName: 'lastResolutionIdByRequest', args: [id] },
          { address: requestsAddress, abi: requestsAbi, functionName: 'EXECUTION' },
        ], resolvedPoint, this.batchOptions);
        registerScopedHelper(resolvedPoint, client, 'execution', requestsAddress,
          () => wave1Promise.then(res => unwrapCanonicalResult<Address>(res[2]!)));
        const [recordRes, resolutionIdRes, executionRes] = await wave1Promise;
        record = unwrapCanonicalResult<RequestT>(recordRes!);
        resolutionId = unwrapCanonicalResult<bigint>(resolutionIdRes!);
        executionAddress = unwrapCanonicalResult<Address>(executionRes!);
      }
      const helper = getContract({ address: executionAddress, abi: executionAbi, client });
      type DeclarationT = Awaited<ReturnType<typeof helper.read.getDeclaration>>;
      let resolution: ChallengeT | null = null;
      let split: boolean;
      let declaration: DeclarationT;
      if (canMulticall) {
        const wave2Calls: { address: Address; abi: Abi; functionName: string; args: readonly unknown[] }[] = [
          { address: helper.address, abi: executionAbi, functionName: 'isSplit', args: [id] },
          { address: helper.address, abi: executionAbi, functionName: 'getDeclaration', args: [id] },
        ];
        if (resolutionId !== 0n) {
          wave2Calls.push({ address: requestsAddress, abi: requestsAbi, functionName: 'getRequestChallenge', args: [resolutionId] });
        }
        const [splitRes, declarationRes, resolutionRes] = await readContractsCanonicalSettled(
          client,
          wave2Calls,
          resolvedPoint,
          this.batchOptions,
        );
        resolution = resolutionRes ? unwrapCanonicalResult<ChallengeT>(resolutionRes) : null;
        split = unwrapCanonicalResult<boolean>(splitRes);
        if (!split) return { record, resolutionId, resolution, execution: null };
        declaration = unwrapCanonicalResult<DeclarationT>(declarationRes);
      } else {
        const at = readBlockParams(resolvedPoint);
        if (resolutionId === 0n) {
          split = await helper.read.isSplit([id], at);
        } else {
          const [challenge, isSplit] = (await readContractsCanonical(client, [
            { address: requestsAddress, abi: requestsAbi, functionName: 'getRequestChallenge', args: [resolutionId] },
            { address: helper.address, abi: executionAbi, functionName: 'isSplit', args: [id] },
          ], resolvedPoint, this.batchOptions)) as [ChallengeT, boolean];
          resolution = challenge;
          split = isSplit;
        }
        if (!split) return { record, resolutionId, resolution, execution: null };
        declaration = await helper.read.getDeclaration([id], at);
      }
      const execCalls: { address: Address; abi: Abi; functionName: string; args: readonly unknown[] }[] = [];
      const pushExec = (targetId: bigint, functionName: string) =>
        targetId === 0n ? -1 : execCalls.push({ address: helper.address, abi: executionAbi, functionName, args: [targetId] }) - 1;
      const latestAttemptIdx = pushExec(declaration.latestAttemptId, 'getAttempt');
      // A live attempt can also be the latest attempt. Read that ID only once at this point.
      const liveAttemptIdx = declaration.liveAttemptId === declaration.latestAttemptId ? latestAttemptIdx
        : pushExec(declaration.liveAttemptId, 'getAttempt');
      const latestReportIdx = pushExec(declaration.latestReportId, 'getReport');
      const latestRecoveryIdx = pushExec(declaration.latestRecoveryId, 'getRecovery');
      const execResults = await readContractsCanonical(client, execCalls, resolvedPoint, this.batchOptions);
      type AttemptT = Awaited<ReturnType<typeof helper.read.getAttempt>>;
      type ReportT = Awaited<ReturnType<typeof helper.read.getReport>>;
      type RecoveryT = Awaited<ReturnType<typeof helper.read.getRecovery>>;
      const latestAttempt = latestAttemptIdx === -1 ? null : (execResults[latestAttemptIdx] as AttemptT);
      const liveAttempt = liveAttemptIdx === -1 ? null : (execResults[liveAttemptIdx] as AttemptT);
      const latestReport = latestReportIdx === -1 ? null : (execResults[latestReportIdx] as ReportT);
      const latestRecovery = latestRecoveryIdx === -1 ? null : (execResults[latestRecoveryIdx] as RecoveryT);
      return { record, resolutionId, resolution, execution: { helper: helper.address, declaration,
        latestAttempt, liveAttempt, latestReport, latestRecovery } };
    });
  }

  /** A compensation record belongs to one challenge, independently of later request resolutions. */
  async compensation(client: PublicClient, challengeId: bigint, point?: ReadPoint) {
    return this.contract(client, 'requests').read.getCompensation([challengeId], readBlockParams(point));
  }

  /** Reads a correction case with its associated finding, review, origin challenge, and compensation. */
  async correctionCase(client: PublicClient, caseId: bigint, point?: ReadPoint) {
    return (await readCoreCorrectionCase(this, client, caseId, point)).core;
  }

  /**
   * Check the request's current support. A contract rejection returns `usable: false` with the
   * decoded error name when available. An unavailable read raises `AvaReadError`.
   */
  async support(client: PublicClient, requestId: bigint, point?: ReadPoint) {
    try {
      await this.contract(client, 'requests').read.validateCurrentSupport([requestId], readBlockParams(point));
      return { usable: true as const };
    } catch (error) {
      const rejection = readRejection(error);
      if (!rejection) throw new AvaReadError();
      return { usable: false as const, ...rejection };
    }
  }

  private async runSimulation(client: PublicClient, account: Address, call: AvaCall, errors: Abi, point?: ReadPoint): Promise<void> {
    const intent = { to: call.to, data: call.data, value: call.value ?? 0n };
    const blockParams = point === undefined ? undefined : readBlockParams(point);
    await signingStep('simulation', errors, async () => {
      if (blockParams && 'blockHash' in blockParams) {
        await client.request({ method: 'eth_call', params: [{ from: account, to: intent.to, data: intent.data,
          value: toHex(intent.value) }, blockParams] });
      } else {
        await client.call({ account, ...intent, ...(blockParams?.blockNumber === undefined ? {} : { blockNumber: blockParams.blockNumber }) });
      }
      if (!matchesCall(call, intent)) throw new AvaSigningError('simulation', 'intent_mismatch');
    });
  }

  /** Read-only call simulation at the current head or an explicit read point. */
  async simulate(client: PublicClient, account: Address, call: AvaCall, applicationAbi: Abi = [], point?: ReadPoint): Promise<void> {
    await this.runSimulation(client, account, call, errorsFor(applicationAbi), point);
  }

  /** Simulates, prepares, signs, and verifies a raw transaction for separate broadcast. */
  async sign(client: PublicClient, wallet: AvaWallet, call: AvaCall, applicationAbi: Abi = [],
    options: SignTransactionOptions = {}) {
    const chainId = this.deployment.chainId, actor = wallet.account.address;
    const intent = { to: call.to, data: call.data, value: call.value ?? 0n };
    const { nonce, maxFeePerGas, maxPriorityFeePerGas } = options;
    const unchanged = (stage: SigningStage) => {
      if (!matchesCall(call, intent) || wallet.account.address.toLowerCase() !== actor.toLowerCase()
          || wallet.chain.id !== chainId || this.deployment.chainId !== chainId || !Object.is(options.nonce, nonce)
          || !Object.is(options.maxFeePerGas, maxFeePerGas) || !Object.is(options.maxPriorityFeePerGas, maxPriorityFeePerGas)) {
        throw new AvaSigningError(stage, 'intent_mismatch');
      }
    };
    const errors = errorsFor(applicationAbi);
    await signingStep('chain', errors, async () => {
      if (wallet.chain.id !== chainId) throw new AvaSigningError('chain', 'chain_mismatch');
      const [clientChainId, walletChainId] = await Promise.all([client.getChainId(), wallet.getChainId()]);
      if (clientChainId !== chainId || walletChainId !== chainId) {
        throw new AvaSigningError('chain', 'chain_mismatch');
      }
      unchanged('chain');
    });
    await this.runSimulation(client, actor, call, errors);
    unchanged('simulation');
    const request = await signingStep('preparation', errors, async () => {
      if (nonce !== undefined && (!Number.isSafeInteger(nonce) || nonce < 0)) {
        throw new AvaSigningError('preparation', 'intent_mismatch');
      }
      if ((maxFeePerGas !== undefined && (typeof maxFeePerGas !== 'bigint' || maxFeePerGas < 0n || maxFeePerGas > MAX_UINT256))
          || (maxPriorityFeePerGas !== undefined && (typeof maxPriorityFeePerGas !== 'bigint' || maxPriorityFeePerGas < 0n || maxPriorityFeePerGas > MAX_UINT256))
          || (maxFeePerGas !== undefined && maxPriorityFeePerGas !== undefined && maxPriorityFeePerGas > maxFeePerGas)) {
        throw new AvaSigningError('preparation', 'intent_mismatch');
      }
      const prepared = await wallet.prepareTransactionRequest({ account: wallet.account, chain: wallet.chain, ...intent,
        ...(nonce === undefined ? {} : { nonce }),
        ...(maxFeePerGas === undefined ? {} : { maxFeePerGas }),
        ...(maxPriorityFeePerGas === undefined ? {} : { maxPriorityFeePerGas }) });
      unchanged('preparation');
      if (prepared.chainId !== chainId || !matchesCall(prepared, intent) || (nonce !== undefined && prepared.nonce !== nonce)
          || (maxFeePerGas !== undefined && prepared.maxFeePerGas !== maxFeePerGas)
          || (maxPriorityFeePerGas !== undefined && prepared.maxPriorityFeePerGas !== maxPriorityFeePerGas)) {
        throw new AvaSigningError('preparation', 'intent_mismatch');
      }
      const payload = serializeTransaction(prepared as TransactionSerializable);
      const encoded = parseTransaction(payload);
      if (!isSupportedTransactionType(encoded.type) || (encoded.type === 'eip1559'
          && (encoded.maxPriorityFeePerGas ?? 0n) > (encoded.maxFeePerGas ?? 0n))) {
        throw new AvaSigningError('preparation', 'intent_mismatch');
      }
      if (maxFeePerGas !== undefined || maxPriorityFeePerGas !== undefined) {
        if (encoded.type !== 'eip1559'
            || (maxFeePerGas !== undefined && (encoded.maxFeePerGas ?? 0n) !== maxFeePerGas)
            || (maxPriorityFeePerGas !== undefined && (encoded.maxPriorityFeePerGas ?? 0n) !== maxPriorityFeePerGas)) {
          throw new AvaSigningError('preparation', 'intent_mismatch');
        }
      }
      return { transaction: prepared, payload };
    });
    const serializedTransaction = await signingStep('signing', errors, async () => {
      const signed = await wallet.signTransaction(request.transaction);
      unchanged('signing');
      try {
        await verifyCanonicalSignedPayload(signed, {
          chainId,
          account: actor,
          call: intent,
          unsignedPayload: request.payload,
        });
      } catch { throw new AvaSigningError('signing', 'intent_mismatch'); }
      unchanged('signing');
      return signed;
    });
    return { serializedTransaction, hash: keccak256(serializedTransaction) };
  }
}

export interface RpcClientOptions {
  /** Required opt-in to connect to a non-loopback RPC endpoint over HTTPS. */
  allowRemoteHttps?: boolean;
  /** Per-request timeout in milliseconds (default 10_000, max 120_000). */
  timeoutMs?: number;
  /** Enable HTTP JSON-RPC batching. The default sends individual request objects. */
  batch?: boolean | { batchSize?: number; wait?: number };
}

function createHttpClient(
  rpcUrl: string,
  timeoutMs: number,
  batch?: RpcClientOptions['batch'],
  pollingInterval?: number,
): PublicClient {
  return createPublicClient({
    cacheTime: 0,
    ...(pollingInterval !== undefined ? { pollingInterval } : {}),
    transport: http(rpcUrl, {
      retryCount: 0, timeout: timeoutMs, fetchOptions: { redirect: 'error' },
      ...(batch ? { batch } : {}),
    }),
  });
}

/** Create an RPC client for loopback HTTP or HTTPS. Remote endpoints require HTTPS and opt-in. Reject credentials and redirects. */
export function rpcClient(rpcUrl: string, options: RpcClientOptions = {}): PublicClient {
  const url = new URL(rpcUrl);
  if (hasUrlCredentials(url)) throw new Error('RPC URL credentials are not permitted');
  const timeoutMs = options.timeoutMs ?? 10_000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120_000) {
    throw new RangeError('Invalid RPC timeout');
  }
  if (isLoopbackUrl(url)) {
    if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error('HTTP or HTTPS RPC required');
  } else {
    if (url.protocol !== 'https:') throw new Error('HTTPS required for remote RPC');
    if (options.allowRemoteHttps !== true) throw new Error('Remote HTTPS RPC requires explicit allowRemoteHttps opt-in');
  }
  return createHttpClient(rpcUrl, timeoutMs, options.batch);
}

/** Loopback HTTP-only transport for local development chains; use rpcClient for explicit remote HTTPS endpoints. */
export function localClient(rpcUrl: string): PublicClient {
  const url = new URL(rpcUrl);
  if (url.protocol !== 'http:' || !isLoopbackUrl(url)
      || hasUrlCredentials(url)) throw new Error('Local HTTP RPC required');
  return createHttpClient(rpcUrl, 10_000, undefined, 50);
}

