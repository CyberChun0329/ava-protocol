import { AbiDecodingDataSizeTooSmallError, BaseError, ContractFunctionZeroDataError, InvalidBytesBooleanError,
  encodeFunctionData, getContract, isAddress, parseAbi, zeroAddress, zeroHash,
  type Abi, type Address, type ContractFunctionArgs, type GetContractReturnType, type Hex, type PublicClient } from 'viem';
import { decisionsAbi, procedureAbi, ruleGovernanceAbi, privacyAbi,
  governedDisclosureAbi, evidenceBindingsAbi, offchainAnchorAbi, delegationAbi, avaExtensionAbis } from './abi.js';
import { readCreatedId, type CreatedIdEvent } from './receipts.js';
import { resolveReadPoint, toReadBlockParams } from './read-point.js';
import { readContractsCanonical, readContractsCanonicalSettled, unwrapCanonicalResult, type CanonicalReadCall, type CanonicalSettledReadResult } from './canonical-batch.js';
import { createPinnedHelperPoint, ensurePinnedHelperPoint, memoizeInFlight, peekScopedHelper, readPair, storeScopedHelper, unwrapSettled } from './helper-scope.js';
import { AvaReadError, readRejection } from './read-errors.js';
import { hasDeployedContractCode } from './validation.js';
import { readCoreCorrectionCase } from './correction-case.js';
import type { AvaSdk, AvaCall, Authority, ReadPoint, RequestInput } from './index.js';
import { verifyInstallation, type InstallationExpectations } from './installation.js';
export type { InstallationExpectations, InstallationFinding, InstallationReadiness } from './installation.js';

const authorityProbeAbi = /*#__PURE__*/ parseAbi([
  'function isAuthorisedSubject(address account, bytes32 appId, bytes32 roleKey, bytes32 actionKey, bytes32 authorityId) view returns (bool)',
  'error EmptyValue()',
  'error InvalidState(uint256 id)',
  'error NotAuthorised(address caller, bytes32 actionKey)',
  'error SubjectMismatch(bytes32 expected, bytes32 supplied)',
]);

const packagesProposalAbi = /*#__PURE__*/ parseAbi([
  'struct GovernanceBinding { address controller; bytes32 identityHash; uint256 bootstrapPackageId; }',
  'struct PackageRegistrationInput { bytes32 appId; bytes32 workflowKey; bytes32 roleKey; bytes32 authorityId; uint64 version; bytes32 compatibilityKey; string uri; }',
  'struct ModuleBinding { bytes32 capabilityKey; address module; }',
  'function getGovernanceBinding(bytes32, bytes32) view returns (GovernanceBinding)',
  'function revisionCommitment(PackageRegistrationInput, uint256, ModuleBinding[]) view returns (bytes32)',
]);

const requestsCallAbi = /*#__PURE__*/ parseAbi([
  'struct RequestInput { uint256 recognisedStateId; address executor; bytes32 responseClass; bytes32 parametersHash; bytes32 burdenHash; uint64 validUntil; }',
  'struct RecognitionScope { bytes32 claimHash; bytes32 useHash; bytes32 burdenHash; }',
  'struct WitnessInput { uint256 recognisedStateId; uint256 transitionId; RecognitionScope scope; }',
  'struct ScopedRequestAuthorities { bytes32 creatorRole; bytes32 creatorAuthority; bytes32 allocatorRole; bytes32 allocatorAuthority; }',
  'function createSupportedRequest(RequestInput input, WitnessInput[] witness, bytes32 roleKey, bytes32 authorityId) returns (uint256 id)',
  'function createSupportedAndApproveRequest(RequestInput input, WitnessInput[] witness, ScopedRequestAuthorities authorities) returns (uint256 id)',
  'function createDecisionRequest(uint256 decisionRequestId, RequestInput input, WitnessInput[] witness, bytes32 roleKey, bytes32 authorityId) returns (uint256 id)',
  'function createDecisionRequestForPackage(uint256 decisionRequestId, uint256 receivingPackageId, RequestInput input, WitnessInput[] witness, bytes32 roleKey, bytes32 authorityId) returns (uint256 id)',
]);

const correctionsOriginAbi = /*#__PURE__*/ parseAbi([
  'function setRequestOriginEnabled(bytes32 appId, address origin, bool enabled)',
]);

const kernelCorrectionsAbi = /*#__PURE__*/ parseAbi([
  'function CORRECTIONS() view returns (address)',
]);

export interface AvaExtensionAddresses {
  decisions?: Address;
  procedure?: Address;
  ruleGovernance?: Address;
  privacy?: Address;
  governedDisclosure?: Address;
  evidenceBindings?: Address;
  offchainAnchor?: Address;
  delegation?: Address;
}
export type DelegatableActionConfigInput = ContractFunctionArgs<typeof delegationAbi, 'nonpayable', 'configureDelegatableAction'>[0];
export type OffchainAnchorBatchInput = ContractFunctionArgs<typeof offchainAnchorAbi, 'nonpayable', 'anchorBatch'>[0];
export type OffchainAnchorReceiptInput = ContractFunctionArgs<typeof offchainAnchorAbi, 'nonpayable', 'materializeAnchoredReceipt'>[1];
export type DecisionRequestInput = ContractFunctionArgs<typeof decisionsAbi, 'nonpayable', 'openRequest'>[0];
export type DecisionSupportPool = ContractFunctionArgs<typeof decisionsAbi, 'nonpayable', 'openRequest'>[1];
export type ProcedureResolutionInput = ContractFunctionArgs<typeof procedureAbi, 'nonpayable', 'resolve'>[0];
export type RuleProposalInput = ContractFunctionArgs<typeof ruleGovernanceAbi, 'nonpayable', 'registerProposal'>[0];
export type RulePackageInput = ContractFunctionArgs<typeof ruleGovernanceAbi, 'nonpayable', 'registerProposal'>[1];
export type RuleModuleBindings = ContractFunctionArgs<typeof ruleGovernanceAbi, 'nonpayable', 'registerProposal'>[2];
export type PrivacyRules = ContractFunctionArgs<typeof privacyAbi, 'nonpayable', 'publishPolicy'>[3];
export type PrivacyResourcePair = ContractFunctionArgs<typeof privacyAbi, 'nonpayable', 'registerResourcePair'>[1];
export type PrivacyEvidenceBindingPair = ContractFunctionArgs<typeof evidenceBindingsAbi, 'nonpayable', 'bindEvidencePair'>[1];
export type PrivacyGrantInput = ContractFunctionArgs<typeof privacyAbi, 'nonpayable', 'grantAccessMany'>[0][number];
export type DisclosureParameters = ContractFunctionArgs<typeof governedDisclosureAbi, 'nonpayable', 'executeDisclosure'>[1];
export const DecisionKind = { Substantive: 0, Withhold: 1, Pause: 2, SeekEvidence: 3,
  Escalate: 4, Resume: 5, Close: 6 } as const;
export const ProcedureOutcome = { None: 0, Affirmed: 1, Withdrawn: 2, Replaced: 3,
  EvidenceUnavailable: 4, TargetChanged: 5, ReviewedResidual: 6 } as const;

const readCall = (address: Address, abi: Abi, functionName: string, args?: readonly unknown[]): CanonicalReadCall =>
  args ? { address, abi, functionName, args } : { address, abi, functionName };

const authArgs = (authority: Authority): readonly [Hex, Hex] => [authority.roleKey, authority.authorityId];

/** Client adapter for optional AVA extension contracts. */
export class AvaExtensions {
  constructor(readonly sdk: AvaSdk, readonly addresses: AvaExtensionAddresses) {
    for (const [name, address] of Object.entries(addresses)) {
      if (address !== undefined && (!isAddress(address) || address === zeroAddress)) {
        throw new Error(`Invalid ${name} address`);
      }
    }
  }

  private address(name: keyof AvaExtensionAddresses): Address {
    const address = this.addresses[name];
    if (!address) throw new Error(`Optional ${name} address is not configured`);
    return address;
  }

  private contract<K extends keyof AvaExtensionAddresses>(client: PublicClient, name: K): GetContractReturnType<typeof avaExtensionAbis[K], PublicClient, Address> {
    return getContract({ address: this.address(name), abi: avaExtensionAbis[name], client }) as GetContractReturnType<typeof avaExtensionAbis[K], PublicClient, Address>;
  }

  private encode(target: keyof AvaExtensionAddresses, functionName: string, args: readonly unknown[]): AvaCall {
    return {
      to: this.address(target),
      data: encodeFunctionData({ abi: avaExtensionAbis[target] as Abi, functionName, args }),
    };
  }

  private encodeRequest(functionName: string, args: readonly unknown[]): AvaCall {
    return {
      to: this.sdk.deployment.addresses.requests,
      data: encodeFunctionData({ abi: requestsCallAbi as Abi, functionName, args }),
    };
  }

  decisions(client: PublicClient): GetContractReturnType<typeof decisionsAbi, PublicClient, Address> {
    return this.contract(client, 'decisions');
  }
  createdId(client: PublicClient, hash: Hex, event: CreatedIdEvent & { source: keyof AvaExtensionAddresses }, confirmations = 1) {
    return readCreatedId(client, hash, { chainId: this.sdk.deployment.chainId,
      emitter: this.address(event.source), abi: avaExtensionAbis[event.source],
      eventName: event.eventName, idField: event.idField, confirmations });
  }
  abiForSource(source: keyof AvaExtensionAddresses): Abi | undefined {
    return Object.hasOwn(avaExtensionAbis, source) && this.addresses[source] ? avaExtensionAbis[source] : undefined;
  }
  procedure(client: PublicClient): GetContractReturnType<typeof procedureAbi, PublicClient, Address> {
    return this.contract(client, 'procedure');
  }
  ruleGovernance(client: PublicClient): GetContractReturnType<typeof ruleGovernanceAbi, PublicClient, Address> {
    return this.contract(client, 'ruleGovernance');
  }
  privacy(client: PublicClient): GetContractReturnType<typeof privacyAbi, PublicClient, Address> {
    return this.contract(client, 'privacy');
  }
  governedDisclosure(client: PublicClient): GetContractReturnType<typeof governedDisclosureAbi, PublicClient, Address> {
    return this.contract(client, 'governedDisclosure');
  }
  evidenceBindings(client: PublicClient): GetContractReturnType<typeof evidenceBindingsAbi, PublicClient, Address> {
    return this.contract(client, 'evidenceBindings');
  }
  offchainAnchor(client: PublicClient): GetContractReturnType<typeof offchainAnchorAbi, PublicClient, Address> {
    return this.contract(client, 'offchainAnchor');
  }
  delegation(client: PublicClient): GetContractReturnType<typeof delegationAbi, PublicClient, Address> {
    return this.contract(client, 'delegation');
  }

  /** Check deployed extension code and Core addresses at the supplied read point. */
  async verify(client: PublicClient, point?: ReadPoint) {
    point = await resolveReadPoint(client, point);
    const a = this.sdk.deployment.addresses, at = toReadBlockParams(point);
    // Reuse a successful contract check only within this call at a fixed block hash.
    const fixedBlock = typeof point !== 'bigint';
    const verifiedDecisions = new Map<string, Promise<void>>();
    const verifiedPrivacies = new Map<string, Promise<void>>();
    const verifiedBindings = new Map<string, Promise<Address>>();
    const same = (actual: string, expected: string, label: string) => {
      if (actual.toLowerCase() !== expected.toLowerCase()) throw new Error(`AVA ${label} mismatch`);
    };
    const code = async (address: Address, label: string) => {
      const deployed = await client.getCode({ address, ...at });
      if (!hasDeployedContractCode(deployed)) throw new Error(`No code at ${label}`);
    };
    const decisionCalls = (address: Address): CanonicalReadCall[] => [
      readCall(address, decisionsAbi, 'GOVERNANCE_KERNEL'),
      readCall(address, decisionsAbi, 'REQUEST_ALLOCATION'),
      // Probe with zero authority to check the method without authorizing an action.
      readCall(a.authority, authorityProbeAbi, 'isAuthorisedSubject', [zeroAddress, zeroHash, zeroHash, zeroHash, zeroHash]),
    ];
    const privacyCalls = (address: Address): CanonicalReadCall[] => [readCall(address, privacyAbi, 'AUTHORITY_MATRIX')];
    const bindingsCalls = (address: Address): CanonicalReadCall[] => [
      readCall(address, evidenceBindingsAbi, 'EVIDENCE_REGISTRY'),
      readCall(address, evidenceBindingsAbi, 'PRIVACY_REGISTRY'),
    ];
    const procedureCalls = (address: Address): CanonicalReadCall[] => [
      readCall(address, procedureAbi, 'GOVERNANCE_KERNEL'),
      readCall(address, procedureAbi, 'DECISION_REGISTRY'),
      readCall(address, procedureAbi, 'REVIEW_POLICY'),
      readCall(address, procedureAbi, 'REVIEW_POLICY_IDENTITY'),
    ];
    const ruleGovernanceCalls = (address: Address): CanonicalReadCall[] => [
      readCall(address, ruleGovernanceAbi, 'GOVERNANCE_KERNEL'),
      readCall(address, ruleGovernanceAbi, 'RULE_PACKAGE_REGISTRY'),
    ];
    const governedDisclosureCalls = (address: Address): CanonicalReadCall[] => [
      readCall(address, governedDisclosureAbi, 'REQUEST_ALLOCATION'),
      readCall(address, governedDisclosureAbi, 'PRIVACY_REGISTRY'),
      readCall(address, governedDisclosureAbi, 'EVIDENCE_BINDINGS'),
    ];
    const prefetched = new Map<string, { code: PromiseSettledResult<void>; calls: readonly CanonicalSettledReadResult[] }>();
    const wave1Specs: { key: string; address: Address; label: string; calls: CanonicalReadCall[] }[] = [];
    if (fixedBlock) {
      const addWave1 = (label: string, address: Address | undefined, calls: (addr: Address) => CanonicalReadCall[]) => {
        if (!address) return;
        wave1Specs.push({ key: `${label}:${address.toLowerCase()}`, address, label, calls: calls(address) });
      };
      addWave1('decisions', this.addresses.decisions, decisionCalls);
      addWave1('procedure', this.addresses.procedure, procedureCalls);
      addWave1('ruleGovernance', this.addresses.ruleGovernance, ruleGovernanceCalls);
      addWave1('privacy', this.addresses.privacy, privacyCalls);
      addWave1('evidenceBindings', this.addresses.evidenceBindings, bindingsCalls);
      addWave1('governedDisclosure', this.addresses.governedDisclosure, governedDisclosureCalls);
      addWave1('offchainAnchor', this.addresses.offchainAnchor, addr => [{ address: addr, abi: offchainAnchorAbi, functionName: 'GOVERNANCE_KERNEL' }]);
      addWave1('delegation', this.addresses.delegation, addr => [{ address: addr, abi: delegationAbi, functionName: 'GOVERNANCE_KERNEL' }]);
    }
    const wave1Task = wave1Specs.length > 0
      ? Promise.all([
          Promise.allSettled(wave1Specs.map(spec => code(spec.address, spec.label))),
          readContractsCanonicalSettled(client, wave1Specs.flatMap(spec => spec.calls), point, this.sdk.batchOptions),
        ])
      : undefined;
    // At a fixed block, start extension reads alongside Core verification and report Core errors first.
    const [coreRes, wave1Res] = await Promise.allSettled([
      this.sdk.verify(client, point),
      wave1Task,
    ]);
    unwrapSettled(coreRes);
    const wave1 = unwrapSettled(wave1Res);
    if (wave1) {
      const [codeResults, batchResults] = wave1;
      let offset = 0;
      for (let i = 0; i < wave1Specs.length; i++) {
        const spec = wave1Specs[i]!;
        const end = offset + spec.calls.length;
        prefetched.set(spec.key, { code: codeResults[i]!, calls: batchResults.slice(offset, end) });
        offset = end;
      }
    }
    const readVerified = async (address: Address, label: string, calls: readonly CanonicalReadCall[]) => {
      const cached = prefetched.get(`${label}:${address.toLowerCase()}`);
      if (cached) {
        unwrapSettled(cached.code);
        return cached.calls;
      }
      const [codeRes, batchRes] = await Promise.allSettled([
        code(address, label),
        readContractsCanonicalSettled(client, calls, point, this.sdk.batchOptions),
      ]);
      unwrapSettled(codeRes);
      return unwrapSettled(batchRes);
    };
    const decision = (address: Address): Promise<void> => memoizeInFlight(verifiedDecisions, address.toLowerCase(), fixedBlock, async () => {
      const [kernelRes, requestsRes, capabilityRes] = await readVerified(address, 'decisions', decisionCalls(address));
      same(unwrapCanonicalResult<Address>(kernelRes!), a.kernel, 'decisions GOVERNANCE_KERNEL');
      same(unwrapCanonicalResult<Address>(requestsRes!), a.requests, 'decisions REQUEST_ALLOCATION');
      let supported = false;
      if (capabilityRes!.status === 'success') {
        supported = capabilityRes!.result === false;
      } else {
        const error = capabilityRes!.error;
        const malformed = error instanceof BaseError && error.walk(cause =>
          cause instanceof ContractFunctionZeroDataError || cause instanceof AbiDecodingDataSizeTooSmallError
          || cause instanceof InvalidBytesBooleanError);
        if (!readRejection(error) && !malformed) throw error;
      }
      if (!supported) throw new Error('AVA decisions authority capability mismatch');
    });
    const privacy = (address: Address): Promise<void> => memoizeInFlight(verifiedPrivacies, address.toLowerCase(), fixedBlock, async () => {
      const [authorityRes] = await readVerified(address, 'privacy', privacyCalls(address));
      same(unwrapCanonicalResult<Address>(authorityRes!), a.authority, 'privacy AUTHORITY_MATRIX');
    });
    const bindings = (address: Address): Promise<Address> => memoizeInFlight(verifiedBindings, address.toLowerCase(), fixedBlock, async () => {
      const [evidenceRes, privacyRes] = await readVerified(address, 'evidenceBindings', bindingsCalls(address));
      same(unwrapCanonicalResult<Address>(evidenceRes!), a.evidence, 'evidenceBindings EVIDENCE_REGISTRY');
      const linkedPrivacy = unwrapCanonicalResult<Address>(privacyRes!);
      if (this.addresses.privacy) same(linkedPrivacy, this.addresses.privacy, 'evidenceBindings PRIVACY_REGISTRY');
      await privacy(linkedPrivacy);
      return linkedPrivacy;
    });
    const checks: (() => Promise<unknown>)[] = [];
    if (this.addresses.decisions) checks.push(() => decision(this.addresses.decisions!));
    if (this.addresses.procedure) checks.push(async () => {
      const address = this.address('procedure');
      const [kernelRes, decisionRes, policyRes, policyIdentityRes] = await readVerified(address, 'procedure', procedureCalls(address));
      same(unwrapCanonicalResult<Address>(kernelRes!), a.kernel, 'procedure GOVERNANCE_KERNEL');
      const linkedDecision = unwrapCanonicalResult<Address>(decisionRes!);
      if (this.addresses.decisions) same(linkedDecision, this.addresses.decisions, 'procedure DECISION_REGISTRY');
      const decisionCheck = decision(linkedDecision);
      const policyAddress = policyRes!.status === 'success' ? policyRes!.result as Address : undefined;
      const policyChecks = policyAddress !== undefined
        ? Promise.allSettled([
            code(policyAddress, 'procedure REVIEW_POLICY'),
            (async () => client.readContract({ address: policyAddress, abi: decisionsAbi, functionName: 'moduleIdentityHash', ...at }))(),
          ])
        : undefined;
      // Let both checks finish and report linked Decision errors first.
      const [, policyResults] = await readPair(decisionCheck, policyChecks);
      unwrapCanonicalResult<Address>(policyRes!);
      const [policyCodeRes, identityRes] = policyResults!;
      unwrapSettled(policyCodeRes);
      same(unwrapSettled(identityRes), unwrapCanonicalResult<Hex>(policyIdentityRes!), 'procedure REVIEW_POLICY_IDENTITY');
    });
    if (this.addresses.ruleGovernance) checks.push(async () => {
      const address = this.address('ruleGovernance');
      const [kernelRes, packagesRes] = await readVerified(address, 'ruleGovernance', ruleGovernanceCalls(address));
      same(unwrapCanonicalResult<Address>(kernelRes!), a.kernel, 'ruleGovernance GOVERNANCE_KERNEL');
      same(unwrapCanonicalResult<Address>(packagesRes!), a.packages, 'ruleGovernance RULE_PACKAGE_REGISTRY');
    });
    if (this.addresses.privacy) checks.push(() => privacy(this.addresses.privacy!));
    if (this.addresses.evidenceBindings) checks.push(() => bindings(this.addresses.evidenceBindings!));
    if (this.addresses.governedDisclosure) checks.push(async () => {
      const address = this.address('governedDisclosure');
      const [requestsRes, privacyRes, bindingsRes] = await readVerified(address, 'governedDisclosure', governedDisclosureCalls(address));
      same(unwrapCanonicalResult<Address>(requestsRes!), a.requests, 'governedDisclosure REQUEST_ALLOCATION');
      const linkedPrivacy = unwrapCanonicalResult<Address>(privacyRes!);
      const linkedBindings = unwrapCanonicalResult<Address>(bindingsRes!);
      if (this.addresses.privacy) same(linkedPrivacy, this.addresses.privacy, 'governedDisclosure PRIVACY_REGISTRY');
      if (this.addresses.evidenceBindings) same(linkedBindings, this.addresses.evidenceBindings, 'governedDisclosure EVIDENCE_BINDINGS');
      same(await bindings(linkedBindings), linkedPrivacy, 'governedDisclosure bindings PRIVACY_REGISTRY');
    });
    const checkKernelBound = (label: 'offchainAnchor' | 'delegation', address: Address, abi: Abi) => async () => {
      const [kernelRes] = await readVerified(address, label, [{ address, abi, functionName: 'GOVERNANCE_KERNEL' }]);
      same(unwrapCanonicalResult<Address>(kernelRes!), a.kernel, `${label} GOVERNANCE_KERNEL`);
    };
    if (this.addresses.offchainAnchor) checks.push(checkKernelBound('offchainAnchor', this.address('offchainAnchor'), offchainAnchorAbi));
    if (this.addresses.delegation) checks.push(checkKernelBound('delegation', this.address('delegation'), delegationAbi));
    if (fixedBlock) {
      const results = await Promise.allSettled(checks.map(run => run()));
      for (const result of results) unwrapSettled(result);
    } else {
      for (const run of checks) await run();
    }
  }

  verifyInstallation(client: PublicClient, expected: InstallationExpectations, point?: ReadPoint) {
    return verifyInstallation(this, client, expected, point);
  }

  openDecisionRequest(input: DecisionRequestInput, declaredPool: DecisionSupportPool, authority: Authority): AvaCall {
    return this.encode('decisions', 'openRequest', [input, declaredPool, ...authArgs(authority)]);
  }

  createSupportedRequest(input: RequestInput, witness: DecisionSupportPool, authority: Authority): AvaCall {
    return this.encodeRequest('createSupportedRequest', [input, witness, ...authArgs(authority)]);
  }
  createSupportedAndApproveRequest(input: RequestInput, witness: DecisionSupportPool,
      creation: Authority, allocation: Authority): AvaCall {
    return this.encodeRequest('createSupportedAndApproveRequest', [input, witness, {
      creatorRole: creation.roleKey, creatorAuthority: creation.authorityId,
      allocatorRole: allocation.roleKey, allocatorAuthority: allocation.authorityId,
    }]);
  }
  createDecisionRequest(decisionRequestId: bigint, input: RequestInput,
      witness: DecisionSupportPool, authority: Authority): AvaCall {
    return this.encodeRequest('createDecisionRequest', [decisionRequestId, input, witness, ...authArgs(authority)]);
  }
  createDecisionRequestForPackage(decisionRequestId: bigint, receivingPackageId: bigint,
      input: RequestInput, witness: DecisionSupportPool, authority: Authority): AvaCall {
    return this.encodeRequest('createDecisionRequestForPackage', [
      decisionRequestId, receivingPackageId, input, witness, ...authArgs(authority),
    ]);
  }

  updateDecisionSupport(requestId: bigint, declaredPool: DecisionSupportPool,
      expectedRevision: bigint, authority: Authority): AvaCall {
    return this.encode('decisions', 'updateSupport', [requestId, declaredPool, expectedRevision, ...authArgs(authority)]);
  }
  chooseDecision(requestId: bigint, optionKey: Hex, executionRequestId: bigint,
      expectedPreviousDecisionId: bigint, authority: Authority, reasonHash: Hex): AvaCall {
    return this.encode('decisions', 'choose', [
      requestId, optionKey, executionRequestId, expectedPreviousDecisionId, ...authArgs(authority), reasonHash,
    ]);
  }
  fileProcedureChallenge(decisionId: bigint, evidenceId: bigint, authority: Authority, reasonHash: Hex): AvaCall {
    return this.encode('procedure', 'file', [decisionId, evidenceId, ...authArgs(authority), reasonHash]);
  }
  resolveProcedureChallenge(input: ProcedureResolutionInput): AvaCall {
    return this.encode('procedure', 'resolve', [input]);
  }
  async setRequestOriginEnabled(client: PublicClient, appId: Hex, origin: Address,
      enabled: boolean, point?: ReadPoint): Promise<AvaCall> {
    const registry = await this.sdk.corrections(client, point);
    return { to: registry.address, data: encodeFunctionData({ abi: correctionsOriginAbi,
      functionName: 'setRequestOriginEnabled', args: [appId, origin, enabled] }) };
  }
  registerRuleProposal(input: RuleProposalInput, proposed: RulePackageInput,
      bindings: RuleModuleBindings, authority: Authority): AvaCall {
    return this.encode('ruleGovernance', 'registerProposal', [input, proposed, bindings, ...authArgs(authority)]);
  }
  executeRuleProposal(proposalId: bigint, proposed: RulePackageInput,
      bindings: RuleModuleBindings, authority: Authority): AvaCall {
    return this.encode('ruleGovernance', 'executeProposal', [proposalId, proposed, bindings, ...authArgs(authority)]);
  }
  publishPrivacyPolicy(appId: Hex, authority: Authority, rules: PrivacyRules): AvaCall {
    return this.encode('privacy', 'publishPolicy', [appId, ...authArgs(authority), rules]);
  }
  openPrivacyCase(caseId: Hex, appId: Hex, policyId: bigint, authority: Authority): AvaCall {
    return this.encode('privacy', 'openCase', [caseId, appId, policyId, ...authArgs(authority)]);
  }
  advancePrivacyPhase(caseId: Hex, phase: number, authority: Authority): AvaCall {
    return this.encode('privacy', 'advancePhase', [caseId, phase, ...authArgs(authority)]);
  }
  setPrivacyMember(caseId: Hex, persona: Hex, readerRole: Hex, expiresAt: bigint,
      enabled: boolean, authority: Authority): AvaCall {
    return this.encode('privacy', 'setMember', [caseId, persona, readerRole, expiresAt, enabled, ...authArgs(authority)]);
  }
  registerPrivateResource(resourceId: Hex, caseId: Hex, materialClass: Hex,
      ciphertextHash: Hex, authority: Authority): AvaCall {
    return this.encode('privacy', 'registerResource', [resourceId, caseId, materialClass, ciphertextHash, ...authArgs(authority)]);
  }
  registerPrivateResourcePair(caseId: Hex, registrations: PrivacyResourcePair, authority: Authority): AvaCall {
    return this.encode('privacy', 'registerResourcePair', [caseId, registrations, ...authArgs(authority)]);
  }
  grantPrivacyAccess(resourceId: Hex, persona: Hex, readerRole: Hex, purpose: Hex,
      expiresAt: bigint, authority: Authority): AvaCall {
    return this.encode('privacy', 'grantAccess', [resourceId, persona, readerRole, purpose, expiresAt, ...authArgs(authority)]);
  }
  grantPrivacyAccessMany(grants: readonly PrivacyGrantInput[], authority: Authority): AvaCall {
    return this.encode('privacy', 'grantAccessMany', [grants, ...authArgs(authority)]);
  }
  revokePrivacyAccess(resourceId: Hex, persona: Hex, readerRole: Hex, purpose: Hex, authority: Authority): AvaCall {
    return this.encode('privacy', 'revokeAccess', [resourceId, persona, readerRole, purpose, ...authArgs(authority)]);
  }
  deactivatePrivacyPolicy(policyId: bigint, authority: Authority): AvaCall {
    return this.encode('privacy', 'deactivatePolicy', [policyId, ...authArgs(authority)]);
  }
  deactivatePrivateResource(resourceId: Hex, authority: Authority): AvaCall {
    return this.encode('privacy', 'deactivateResource', [resourceId, ...authArgs(authority)]);
  }
  bindPrivateEvidence(evidenceId: bigint, resourceId: Hex, authority: Authority): AvaCall {
    return this.encode('evidenceBindings', 'bindEvidence', [evidenceId, resourceId, ...authArgs(authority)]);
  }
  bindPrivateEvidencePair(caseId: Hex, input: PrivacyEvidenceBindingPair, authority: Authority): AvaCall {
    return this.encode('evidenceBindings', 'bindEvidencePair', [caseId, input, ...authArgs(authority)]);
  }
  executeDisclosure(requestId: bigint, parameters: DisclosureParameters): AvaCall {
    return this.encode('governedDisclosure', 'executeDisclosure', [requestId, parameters]);
  }
  anchorOffchainBatch(input: OffchainAnchorBatchInput): AvaCall {
    return this.encode('offchainAnchor', 'anchorBatch', [input]);
  }
  materializeAnchoredReceipt(
    batchId: bigint,
    receipt: OffchainAnchorReceiptInput,
    proof: readonly Hex[],
    signature: Hex,
  ): AvaCall {
    return this.encode('offchainAnchor', 'materializeAnchoredReceipt', [batchId, receipt, proof, signature]);
  }
  revokeOwnOffchainReceipt(digest: Hex, reasonHash: Hex): AvaCall {
    return this.encode('offchainAnchor', 'revokeOwnOffchainReceipt', [digest, reasonHash]);
  }
  revokeOffchainReceipt(appId: Hex, authority: Authority, digest: Hex, reasonHash: Hex): AvaCall {
    return this.encode('offchainAnchor', 'revokeOffchainReceipt', [appId, ...authArgs(authority), digest, reasonHash]);
  }

  async decisionRequest(client: PublicClient, id: bigint, point?: ReadPoint) {
    const resolved = await resolveReadPoint(client, point);
    const readPoint = point === undefined && typeof resolved !== 'bigint'
      ? createPinnedHelperPoint(resolved)
      : resolved;
    const address = this.address('decisions'), c = this.decisions(client), at = toReadBlockParams(readPoint);
    type R = typeof c.read;
    const record = await c.read.getRequest([id], at);
    const hasSupport = record.supportRevision !== 0n;
    const hasLatest = record.lastDecisionId !== 0n;
    const sameDecision = record.allocationDecisionId === record.lastDecisionId;
    const hasDistinctAllocation = !sameDecision && record.allocationDecisionId !== 0n;
    const calls: CanonicalReadCall[] = [];
    const supportIdx = hasSupport ? calls.length : -1;
    if (hasSupport) calls.push(readCall(address, decisionsAbi, 'getSupportRevision', [id, record.supportRevision]));
    const latestOffset = hasLatest ? calls.length : -1;
    if (hasLatest) calls.push(...this.decisionReadCalls(address, record.lastDecisionId));
    const allocationOffset = hasDistinctAllocation ? calls.length : -1;
    if (hasDistinctAllocation) calls.push(...this.decisionReadCalls(address, record.allocationDecisionId));
    const wave2 = calls.length > 0 ? await readContractsCanonical(client, calls, readPoint, this.sdk.batchOptions) : [];
    const support = hasSupport ? wave2[supportIdx] as Awaited<ReturnType<R['getSupportRevision']>> : null;
    const latestDecisionRead = hasLatest ? this.finishDecision(client, wave2, latestOffset, readPoint) : null;
    // Reuse the latest decision read when it is also the retained Allocation decision.
    const allocationDecisionRead = sameDecision ? latestDecisionRead
      : hasDistinctAllocation ? this.finishDecision(client, wave2, allocationOffset, readPoint) : null;
    const [latestDecision, allocationDecision] = await readPair(
      latestDecisionRead, allocationDecisionRead,
    );
    return { record, support, latestDecision, allocationDecision };
  }
  async decisionSupport(client: PublicClient, requestId: bigint, revision: bigint, point?: ReadPoint) {
    return this.decisions(client).read.getSupportRevision([requestId, revision], toReadBlockParams(point));
  }
  async eligibleDecisionWitnesses(client: PublicClient, requestId: bigint, point?: ReadPoint) {
    return this.decisions(client).read.getEligibleWitnesses([requestId], toReadBlockParams(point));
  }
  async admissibleDecisions(client: PublicClient, requestId: bigint, actor: Address,
      authority: Authority, point?: ReadPoint) {
    return this.decisions(client).read.getAdmissibleDecisions([
      requestId, actor, authority.roleKey, authority.authorityId], toReadBlockParams(point));
  }
  /** Reads a decision record with its procedure disposition, review links, and linked execution request. */
  async decision(client: PublicClient, id: bigint, point?: ReadPoint) {
    return this.readDecision(client, this.address('decisions'), id, point);
  }
  private decisionReadCalls(address: Address, id: bigint): CanonicalReadCall[] {
    return [
      readCall(address, decisionsAbi, 'getDecision', [id]),
      readCall(address, decisionsAbi, 'procedureDisposition', [id]),
      readCall(address, decisionsAbi, 'procedureReviewIdByDecision', [id]),
      readCall(address, decisionsAbi, 'constitutionalReviewIdByDecision', [id]),
    ];
  }
  private async finishDecision(
    client: PublicClient,
    results: readonly unknown[],
    offset: number,
    point: ReadPoint,
  ) {
    type R = ReturnType<AvaExtensions['decisions']>['read'];
    const record = results[offset] as Awaited<ReturnType<R['getDecision']>>;
    const procedureDispositionId = results[offset + 1] as Awaited<ReturnType<R['procedureDisposition']>>;
    const procedureReviewId = results[offset + 2] as Awaited<ReturnType<R['procedureReviewIdByDecision']>>;
    const constitutionalReviewId = results[offset + 3] as Awaited<ReturnType<R['constitutionalReviewIdByDecision']>>;
    const execution = record.executionRequestId === 0n ? null
      : await this.sdk.request(client, record.executionRequestId, point);
    return { record, procedureDispositionId, procedureReviewId, constitutionalReviewId, execution };
  }
  private async readDecision(client: PublicClient, address: Address, id: bigint, point?: ReadPoint) {
    point = await resolveReadPoint(client, point);
    const results = await readContractsCanonical(client, this.decisionReadCalls(address, id), point, this.sdk.batchOptions);
    return this.finishDecision(client, results, 0, point);
  }
  private async readResolutionAndDecision(
    client: PublicClient,
    procedureAddress: Address,
    resolutionId: bigint,
    decisionRegistry: Address,
    decisionId: bigint,
    point: ReadPoint,
  ) {
    type R = ReturnType<AvaExtensions['procedure']>['read'];
    const hasResolution = resolutionId !== 0n;
    const calls = this.decisionReadCalls(decisionRegistry, decisionId);
    if (hasResolution) calls.unshift(readCall(procedureAddress, procedureAbi, 'getResolution', [resolutionId]));
    const results = await readContractsCanonical(client, calls, point, this.sdk.batchOptions);
    const resolution = hasResolution ? results[0] as Awaited<ReturnType<R['getResolution']>> : null;
    const decision = await this.finishDecision(client, results, hasResolution ? 1 : 0, point);
    return [resolution, decision] as const;
  }
  async procedureChallenge(client: PublicClient, id: bigint, point?: ReadPoint) {
    const resolvedPoint = await resolveReadPoint(client, point);
    const scopedPoint = ensurePinnedHelperPoint(resolvedPoint);
    const address = this.address('procedure'), c = this.procedure(client);
    type R = typeof c.read;
    const kernelAddress = this.sdk.deployment.addresses.kernel;
    const canMulticall = Boolean(
      this.sdk.batchOptions?.multicallAddress
      || this.sdk.batchOptions?.deployless === true
      || client.chain?.contracts?.multicall3?.address,
    );
    const wave1Calls: CanonicalReadCall[] = [
      readCall(address, procedureAbi, 'getChallenge', [id]),
      readCall(address, procedureAbi, 'correctionReviewCaseIdByChallenge', [id]),
      readCall(address, procedureAbi, 'DECISION_REGISTRY'),
    ];
    const packCorrections = canMulticall
      && typeof scopedPoint !== 'bigint'
      && !peekScopedHelper(scopedPoint, client, 'corrections', kernelAddress);
    if (packCorrections) {
      wave1Calls.push(readCall(kernelAddress, kernelCorrectionsAbi, 'CORRECTIONS'));
    }
    let record: Awaited<ReturnType<R['getChallenge']>>;
    let caseId: Awaited<ReturnType<R['correctionReviewCaseIdByChallenge']>>;
    let registry: Awaited<ReturnType<R['DECISION_REGISTRY']>>;
    if (packCorrections) {
      const [recordRes, caseIdRes, registryRes, correctionsRes] = await readContractsCanonicalSettled(
        client,
        wave1Calls,
        scopedPoint,
        this.sdk.batchOptions,
      );
      record = unwrapCanonicalResult<Awaited<ReturnType<R['getChallenge']>>>(recordRes!);
      caseId = unwrapCanonicalResult<Awaited<ReturnType<R['correctionReviewCaseIdByChallenge']>>>(caseIdRes!);
      registry = unwrapCanonicalResult<Awaited<ReturnType<R['DECISION_REGISTRY']>>>(registryRes!);
      if (caseId !== 0n && correctionsRes?.status === 'success') {
        storeScopedHelper(scopedPoint, client, 'corrections', kernelAddress, correctionsRes.result as Address);
      }
    } else {
      [record, caseId, registry] = (await readContractsCanonical(
        client,
        wave1Calls,
        scopedPoint,
        this.sdk.batchOptions,
      )) as [
        Awaited<ReturnType<R['getChallenge']>>,
        Awaited<ReturnType<R['correctionReviewCaseIdByChallenge']>>,
        Awaited<ReturnType<R['DECISION_REGISTRY']>>,
      ];
    }
    const [[resolution, decision], correction] = await readPair(
      this.readResolutionAndDecision(client, address, record.resolutionId, registry, record.decisionId, scopedPoint),
      caseId === 0n ? null : this.sdk.correctionCase(client, caseId, scopedPoint),
    );
    return { record, resolution, decision, correction };
  }
  async procedureResolution(client: PublicClient, id: bigint, point?: ReadPoint) {
    return this.procedure(client).read.getResolution([id], toReadBlockParams(point));
  }
  /** Extends core correctionCase with procedural challenge origin details when applicable. */
  async correctionCase(client: PublicClient, id: bigint, point?: ReadPoint) {
    point = await resolveReadPoint(client, point);
    const procedureAddress = this.addresses.procedure;
    const procedureLower = procedureAddress?.toLowerCase();
    const { core, extraResults } = await readCoreCorrectionCase(this.sdk, client, id, point, record => {
      if (record.input.kind !== 3 || !procedureAddress || record.origin.toLowerCase() !== procedureLower) {
        return [];
      }
      return [
        readCall(procedureAddress, procedureAbi, 'getChallenge', [record.input.originCaseId]),
        readCall(procedureAddress, procedureAbi, 'DECISION_REGISTRY'),
      ];
    });
    if (extraResults.length === 0 || !procedureAddress) return core;
    type R = ReturnType<AvaExtensions['procedure']>['read'];
    const [record, registry] = extraResults as [Awaited<ReturnType<R['getChallenge']>>, Address];
    const [resolution, decision] = await this.readResolutionAndDecision(
      client, procedureAddress, record.resolutionId, registry, record.decisionId, point,
    );
    return { ...core, originRecord: { family: 'procedure' as const, record, resolution, decision } };
  }
  async ruleProposal(client: PublicClient, id: bigint, point?: ReadPoint) {
    point = await resolveReadPoint(client, point);
    const address = this.address('ruleGovernance'), c = this.ruleGovernance(client), at = toReadBlockParams(point);
    type R = typeof c.read;
    const record = await c.read.getProposal([id], at);
    if (record.ratificationId !== 0n && record.activationId !== 0n) {
      const [ratification, activation] = (await readContractsCanonical(client, [
        readCall(address, ruleGovernanceAbi, 'getRatification', [record.ratificationId]),
        readCall(address, ruleGovernanceAbi, 'getActivation', [record.activationId]),
      ], point, this.sdk.batchOptions)) as [
        Awaited<ReturnType<R['getRatification']>>,
        Awaited<ReturnType<R['getActivation']>>,
      ];
      return { record, ratification, activation };
    }
    const [ratification, activation] = await Promise.all([
      record.ratificationId === 0n ? null : c.read.getRatification([record.ratificationId], at),
      record.activationId === 0n ? null : c.read.getActivation([record.activationId], at),
    ]);
    return { record, ratification, activation };
  }
  /** Compares supplied package terms against a sealed rule proposal commitment. */
  async verifyRuleProposalTerms(client: PublicClient, id: bigint, proposed: RulePackageInput,
      bindings: RuleModuleBindings, point?: ReadPoint) {
    const terms = {
      proposed: { ...proposed },
      bindings: bindings.map(item => ({ capabilityKey: item.capabilityKey, module: item.module })),
    };
    const requestedPoint = point;
    const governor = this.ruleGovernance(client), packagesAddress = this.sdk.deployment.addresses.packages;
    const chainId = this.sdk.deployment.chainId;
    try {
      const [chainIdRes, snapshotRes] = await Promise.allSettled([
        client.getChainId(),
        typeof requestedPoint === 'bigint'
          ? client.getBlock({ blockNumber: requestedPoint }).then(block => {
              if (!block.hash || block.number !== requestedPoint) throw new AvaReadError();
              return { blockHash: block.hash, requireCanonical: true as const } satisfies ReadPoint;
            })
          : resolveReadPoint(client, requestedPoint),
      ]);
      if (chainIdRes.status === 'rejected') throw chainIdRes.reason;
      if (chainIdRes.value !== chainId) throw new AvaReadError();
      const snapshot = unwrapSettled(snapshotRes);
      const at = toReadBlockParams(snapshot);
      const proposal = await governor.read.getProposal([id], at);
      const [sealed, identity, revisionCommitment] = (await readContractsCanonical(client, [
        readCall(packagesAddress, packagesProposalAbi, 'getGovernanceBinding', [proposal.appId, proposal.targetWorkflowKey]),
        readCall(governor.address, ruleGovernanceAbi, 'moduleIdentityHash'),
        readCall(packagesAddress, packagesProposalAbi, 'revisionCommitment', [terms.proposed, proposal.expectedTargetPackageId, terms.bindings]),
      ], snapshot, this.sdk.batchOptions)) as [
        { readonly controller: Address; readonly identityHash: Hex; readonly bootstrapPackageId: bigint },
        Hex,
        Hex,
      ];
      if (proposal.id !== id || sealed.controller.toLowerCase() !== governor.address.toLowerCase()
          || identity === zeroHash || identity !== sealed.identityHash) throw new AvaReadError();
      return { matches: revisionCommitment === proposal.revisionCommitment,
        previousPackageId: proposal.expectedTargetPackageId, revisionCommitment, point: snapshot };
    } catch { throw new AvaReadError(); }
  }
  async ruleRatification(client: PublicClient, id: bigint, point?: ReadPoint) {
    return this.ruleGovernance(client).read.getRatification([id], toReadBlockParams(point));
  }
  async ruleActivation(client: PublicClient, id: bigint, point?: ReadPoint) {
    return this.ruleGovernance(client).read.getActivation([id], toReadBlockParams(point));
  }
  async privacyPolicy(client: PublicClient, id: bigint, point?: ReadPoint) {
    point = await resolveReadPoint(client, point);
    const address = this.address('privacy');
    type R = ReturnType<AvaExtensions['privacy']>['read'];
    const [[appId, active], rules] = (await readContractsCanonical(client, [
      readCall(address, privacyAbi, 'policyContext', [id]),
      readCall(address, privacyAbi, 'getPolicyRules', [id]),
    ], point, this.sdk.batchOptions)) as [
      Awaited<ReturnType<R['policyContext']>>,
      Awaited<ReturnType<R['getPolicyRules']>>,
    ];
    return { appId, active, rules };
  }
  async privacyCase(client: PublicClient, caseId: Hex, point?: ReadPoint) {
    const [appId, policyId, phase] = await this.privacy(client).read.caseContext([caseId], toReadBlockParams(point));
    return { appId, policyId, phase };
  }
  async privacyResource(client: PublicClient, resourceId: Hex, point?: ReadPoint) {
    const [appId, caseId, policyId, materialClass, ciphertextHash, active] =
      await this.privacy(client).read.resourceContext([resourceId], toReadBlockParams(point));
    return { appId, caseId, policyId, materialClass, ciphertextHash, active };
  }
  async privacyMembership(client: PublicClient, caseId: Hex, persona: Hex, readerRole: Hex, point?: ReadPoint) {
    point = await resolveReadPoint(client, point);
    const address = this.address('privacy'), args = [caseId, persona, readerRole] as const;
    type R = ReturnType<AvaExtensions['privacy']>['read'];
    const [member, generation, expiresAt] = (await readContractsCanonical(client, [
      readCall(address, privacyAbi, 'isMember', args),
      readCall(address, privacyAbi, 'membershipGeneration', args),
      readCall(address, privacyAbi, 'membershipDeadline', args),
    ], point, this.sdk.batchOptions)) as [
      Awaited<ReturnType<R['isMember']>>,
      Awaited<ReturnType<R['membershipGeneration']>>,
      Awaited<ReturnType<R['membershipDeadline']>>,
    ];
    return { member, generation, expiresAt };
  }
  async privacyAccess(client: PublicClient, resourceId: Hex, persona: Hex,
      readerRole: Hex, purpose: Hex, point?: ReadPoint) {
    point = await resolveReadPoint(client, point);
    const address = this.address('privacy'), args = [resourceId, persona, readerRole, purpose] as const;
    type R = ReturnType<AvaExtensions['privacy']>['read'];
    const [allowed, expiresAt, revision, [executor, requestId, effectHash]] = (await readContractsCanonical(client, [
      readCall(address, privacyAbi, 'canAccess', args),
      readCall(address, privacyAbi, 'accessDeadline', args),
      readCall(address, privacyAbi, 'grantRevision', args),
      readCall(address, privacyAbi, 'accessBasis', args),
    ], point, this.sdk.batchOptions)) as [
      Awaited<ReturnType<R['canAccess']>>,
      Awaited<ReturnType<R['accessDeadline']>>,
      Awaited<ReturnType<R['grantRevision']>>,
      Awaited<ReturnType<R['accessBasis']>>,
    ];
    return { allowed, expiresAt, revision, executor, requestId, effectHash };
  }
  async privateEvidence(client: PublicClient, evidenceId: bigint, point?: ReadPoint) {
    point = await resolveReadPoint(client, point);
    const c = this.evidenceBindings(client), at = toReadBlockParams(point);
    const binding = await c.read.getBinding([evidenceId], at);
    const [, , , , usable] = await c.read.resourceBinding([binding.resourceId], at);
    return { binding, usable };
  }
  /** Reads a disclosure authorization receipt, live grant status, and linked allocation request. */
  async disclosureReceipt(client: PublicClient, requestId: bigint, point?: ReadPoint) {
    point = await resolveReadPoint(client, point);
    const address = this.address('governedDisclosure');
    type R = ReturnType<AvaExtensions['governedDisclosure']>['read'];
    const [[record, current], execution] = await readPair(
      readContractsCanonical(client, [
        readCall(address, governedDisclosureAbi, 'getReceipt', [requestId]),
        readCall(address, governedDisclosureAbi, 'isGrantCurrent', [requestId]),
      ], point, this.sdk.batchOptions) as Promise<[
        Awaited<ReturnType<R['getReceipt']>>,
        boolean,
      ]>,
      this.sdk.request(client, requestId, point),
    );
    return { record, current, execution };
  }
  async offchainBatch(client: PublicClient, batchId: bigint, point?: ReadPoint) {
    return this.offchainAnchor(client).read.getBatch([batchId], toReadBlockParams(point));
  }
  async materializedOffchainReceipt(client: PublicClient, materializedId: bigint, point?: ReadPoint) {
    return this.offchainAnchor(client).read.getMaterializedReceipt([materializedId], toReadBlockParams(point));
  }
  async verifyAnchoredOffchainReceipt(
    client: PublicClient,
    batchId: bigint,
    receipt: OffchainAnchorReceiptInput,
    proof: readonly Hex[],
    signature: Hex,
    point?: ReadPoint,
  ) {
    return this.offchainAnchor(client).read.verifyAnchoredReceipt([batchId, receipt, proof, signature], toReadBlockParams(point));
  }
  async isOffchainReceiptRevoked(client: PublicClient, appId: Hex, signer: Address, digest: Hex, point?: ReadPoint) {
    return this.offchainAnchor(client).read.isReceiptRevoked([appId, signer, digest], toReadBlockParams(point));
  }
  async materializedOffchainReceiptId(client: PublicClient, digest: Hex, point?: ReadPoint) {
    return this.offchainAnchor(client).read.materializedIdByDigest([digest], toReadBlockParams(point));
  }
  async offchainBatchIdByRootKey(client: PublicClient, rootKey: Hex, point?: ReadPoint) {
    return this.offchainAnchor(client).read.batchIdByRootKey([rootKey], toReadBlockParams(point));
  }
  async offchainReceiptDigest(client: PublicClient, receipt: OffchainAnchorReceiptInput, point?: ReadPoint) {
    return this.offchainAnchor(client).read.receiptDigest([receipt], toReadBlockParams(point));
  }
  configureDelegatableAction(input: DelegatableActionConfigInput): AvaCall {
    return this.encode('delegation', 'configureDelegatableAction', [input]);
  }
  freezeMandate(mandateId: bigint, reasonHash: Hex): AvaCall {
    return this.encode('delegation', 'freezeMandate', [mandateId, reasonHash]);
  }
  async delegatableAction(
    client: PublicClient,
    appId: Hex,
    roleKey: Hex,
    actionKey: Hex,
    target: Address,
    selector: Hex,
    point?: ReadPoint,
  ) {
    return this.delegation(client).read.getDelegatableAction(
      [appId, roleKey, actionKey, target, selector],
      toReadBlockParams(point),
    );
  }
  async mandate(client: PublicClient, mandateId: bigint, point?: ReadPoint) {
    return this.delegation(client).read.getMandate([mandateId], toReadBlockParams(point));
  }
  async isMandateActive(client: PublicClient, mandateId: bigint, point?: ReadPoint) {
    return this.delegation(client).read.isMandateActive([mandateId], toReadBlockParams(point));
  }
  async principalEpoch(client: PublicClient, principalAccount: Address, point?: ReadPoint) {
    return this.delegation(client).read.principalEpoch([principalAccount], toReadBlockParams(point));
  }
}
