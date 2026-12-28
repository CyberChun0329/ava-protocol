import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { setImmediate, setTimeout as delay } from 'node:timers/promises';
import {
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeErrorResult,
  encodeFunctionResult,
  keccak256,
  parseAbi,
  stringToHex,
  zeroAddress,
  zeroHash,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import { CanonicalSnapshotChanged } from '../src/read-point.js';
import {
  AvaExtensions,
  AvaReadError,
  AvaSdk,
  AvaServiceClient,
  AvaServiceError,
  ExplainTargetNotFoundError,
  MAX_EXPLAIN_DEPENDENCY_DEPTH,
  RecognitionStatus,
  Stage,
  buildUpstreamDependencyTrace,
  explainEffectOnChain,
  explainRequestOnChain,
  readChallengesAndCorrectionsAtPoint,
  readContractsCanonical,
  type CoreAddresses,
  type CorrectionImpactReport,
  type RequestExplanation,
} from '../src/index.js';

const APP_ID = keccak256(stringToHex('ava.explain.unit.app'));
const WF_KEY = keccak256(stringToHex('ava.explain.unit.wf'));
const ROLE_CREATOR = keccak256(stringToHex('ava.explain.role.creator'));
const ROLE_ALLOCATOR = keccak256(stringToHex('ava.explain.role.allocator'));
const AUTH_CREATOR = keccak256(stringToHex('ava.explain.auth.creator'));
const AUTH_ALLOCATOR = keccak256(stringToHex('ava.explain.auth.allocator'));
const COMMITMENT_A = keccak256(stringToHex('ava.explain.ev.a'));
const COMMITMENT_B = keccak256(stringToHex('ava.explain.ev.b'));
const BLOCK_HASH = keccak256(stringToHex('ava.explain.block.100'));

const ADDRESSES: CoreAddresses = {
  applications: '0x0000000000000000000000000000000000000001',
  identities: '0x0000000000000000000000000000000000000002',
  authority: '0x0000000000000000000000000000000000000003',
  packages: '0x0000000000000000000000000000000000000004',
  disclosure: '0x0000000000000000000000000000000000000005',
  evidence: '0x0000000000000000000000000000000000000006',
  kernel: '0x0000000000000000000000000000000000000007',
  requests: '0x0000000000000000000000000000000000000008',
  challenges: '0x0000000000000000000000000000000000000009',
};
const DEPS_ADDR: Address = '0x0000000000000000000000000000000000000010';
const EXEC_ADDR: Address = '0x0000000000000000000000000000000000000011';
const CORR_ADDR: Address = '0x0000000000000000000000000000000000000012';
const CREATOR_ADDR: Address = '0x00000000000000000000000000000000000000a1';
const ALLOCATOR_ADDR: Address = '0x00000000000000000000000000000000000000a2';
const EXECUTOR_ADDR: Address = '0x00000000000000000000000000000000000000e1';

const mockAbi = parseAbi([
  'struct SourceOccurrence { uint256 recognisedStateId; uint256 transitionId; }',
  'struct RecognisedState { uint256 id; uint256 governedObjectId; bytes32 appId; bytes32 workflowKey; uint256 packageId; uint8 stage; uint8 status; bytes32 subjectId; uint256 evidenceReceiptId; uint256 disclosurePolicyId; bytes32 authorityId; uint256 lastTransitionId; address createdBy; uint64 createdAt; }',
  'struct RecognisedStateTransition { uint256 id; uint256 recognisedStateId; uint256 governedObjectId; bytes32 appId; bytes32 workflowKey; uint256 packageId; uint256 decisionPackageId; uint256 sourceRecordId; uint8 fromStatus; uint8 toStatus; uint8 kind; uint256 evidenceReceiptId; uint256 decisionEvidenceReceiptId; bytes32 authorityId; bytes32 reasonHash; string reasonURI; address createdBy; uint64 createdAt; }',
  'struct EvidenceReference { uint256 id; bytes32 appId; bytes32 workflowKey; uint256 packageId; bytes32 commitment; bytes32 evidenceTypeHash; bytes32 subjectId; uint256 disclosurePolicyId; bytes32 authorityId; uint8 status; uint256 lastLifecycleRecordId; uint256 replacementEvidenceId; }',
  'struct RequestInput { uint256 recognisedStateId; address executor; bytes32 responseClass; bytes32 parametersHash; bytes32 burdenHash; uint64 validUntil; }',
  'struct RequestRecord { uint256 id; RequestInput input; uint256 recognisedStateTransitionId; uint256 supersedesRequestId; bytes32 appId; bytes32 workflowKey; uint256 packageId; bytes32 subjectId; uint256 evidenceReceiptId; address creator; bytes32 creatorRoleKey; bytes32 creatorAuthorityId; address allocator; bytes32 allocatorRoleKey; bytes32 allocatorAuthorityId; address triggeredBy; bool cancelled; bool consumed; bool completed; bytes32 effectHash; uint64 createdAt; uint64 approvedAt; uint64 consumedAt; uint64 completedAt; }',
  'struct RecognitionScope { bytes32 claimHash; bytes32 useHash; bytes32 burdenHash; }',
  'struct WitnessInput { uint256 recognisedStateId; uint256 transitionId; RecognitionScope scope; }',
  'struct Subject { bytes32 subjectId; bytes32 appId; bytes32 roleKey; address account; string uri; bool active; uint64 assignedAt; uint64 deactivatedAt; }',
  'struct RulePackage { uint256 packageId; bytes32 appId; bytes32 workflowKey; bytes32 modulesHash; bytes32 modulesIdentityHash; bytes32 modulesIdentityFingerprint; uint64 version; bytes32 compatibilityKey; string uri; bytes32 authorityId; address registeredBy; bool active; }',
  'function DEPENDENCIES() view returns (address)',
  'function GOVERNANCE_KERNEL() view returns (address)',
  'function CORRECTIONS() view returns (address)',
  'function EXECUTION() view returns (address)',
  'function isSplit(uint256 requestId) view returns (bool)',
  'function getDependencies(uint256 objectId) view returns (SourceOccurrence[])',
  'function dependenciesCurrentBatch(uint256[] objectIds) view returns (bool[])',
  'function getRecognisedState(uint256 id) view returns (RecognisedState)',
  'function getRecognisedStateTransition(uint256 id) view returns (RecognisedStateTransition)',
  'function getEvidenceReference(uint256 evidenceId) view returns (EvidenceReference)',
  'function areEvidenceAvailableForPackages(uint256[] evidenceIds, uint256[] packageIds) view returns (bool[])',
  'function getRequest(uint256 requestId) view returns (RequestRecord)',
  'function getSupportWitness(uint256 requestId) view returns (WitnessInput[])',
  'function decisionRequestIdByExecution(uint256 requestId) view returns (uint256)',
  'function lastResolutionIdByRequest(uint256 requestId) view returns (uint256)',
  'function getSubject(bytes32 subjectId) view returns (Subject)',
  'function getMandate(uint) view returns ((uint,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,address,uint64,uint32,address,uint64,uint32,address,bytes4,uint64,address,uint64,bool,bool,bool))',
  'function isMandateActive(uint) view returns (bool)',
  'function getRulePackageById(uint256 packageId) view returns (RulePackage)',
  'function getActivePackageId(bytes32 appId, bytes32 workflowKey) view returns (uint256)',
  'function getChallenge(uint256 id) view returns ((uint256 id, bytes32 appId, bytes32 workflowKey, uint256 packageId, uint256 targetPackageId, uint256 governedObjectId, uint256 challengeRecognisedStateId, uint256 challengedRecognisedStateId, bytes32 challengerSubjectId, uint256 evidenceReceiptId, uint256 responseEvidenceReceiptId, uint8 reasonCode, uint256 challengeStateId, uint256 filedTransitionId, uint256 resolvedTransitionId, uint256 supersededByChallengeId, uint8 status, uint8 outcome, uint256 bondAmount, address filedBy, uint64 filedAt, uint256 decisionEvidenceReceiptId))',
  'function correctionReviewCaseIdByChallenge(uint256 challengeId) view returns (uint256)',
  'function getCase(uint256 id) view returns ((uint256 id, address origin, (uint8 kind, bytes32 appId, bytes32 workflowKey, uint256 packageId, uint256 targetPackageId, uint256 sourceStateId, uint256 originCaseId, uint256 targetId, uint256 originalTargetVersion, uint256 filingEvidenceId, bytes32 challengerSubjectId, address originalActor, address challenger, address affectedActor) input, uint64 acceptedAt, uint256 reviewId))',
  'function findingIdByCase(uint256 caseId) view returns (uint256)',
]);

function makeMockClient(onCall: (to: Address, fnName: string, args: readonly unknown[]) => unknown) {
  return createPublicClient({
    transport: custom({
      async request({ method, params }) {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByNumber' || method === 'eth_getBlockByHash') {
          return {
            number: '0x64',
            hash: BLOCK_HASH,
            parentHash: zeroHash,
            timestamp: '0x65f00000',
            transactions: [],
          };
        }
        if (method === 'eth_call') {
          const [callObj] = params as [{ to: Address; data: Hex }];
          const decoded = decodeFunctionData({ abi: mockAbi, data: callObj.data });
          const result = onCall(callObj.to.toLowerCase() as Address, decoded.functionName, decoded.args ?? []);
          return encodeFunctionResult({ abi: mockAbi, functionName: decoded.functionName as never, result: result as never });
        }
        throw new Error(`Unexpected mock RPC method: ${method}`);
      },
    }, { retryCount: 0 }),
  });
}

function makeState(id: bigint, objectId: bigint, opts: {
  status?: number;
  lastTransitionId?: bigint;
  packageId?: bigint;
  evidenceReceiptId?: bigint;
} = {}) {
  return {
    id,
    governedObjectId: objectId,
    appId: APP_ID,
    workflowKey: WF_KEY,
    packageId: opts.packageId ?? 1n,
    stage: Stage.Verification,
    status: opts.status ?? RecognitionStatus.Vested,
    subjectId: AUTH_CREATOR,
    evidenceReceiptId: opts.evidenceReceiptId ?? 1n,
    disclosurePolicyId: 1n,
    authorityId: AUTH_CREATOR,
    lastTransitionId: opts.lastTransitionId ?? id,
    createdBy: CREATOR_ADDR,
    createdAt: 1000n,
  };
}

test('explainRequestOnChain and buildUpstreamDependencyTrace validate inputs and export explainEffectOnChain alias', async () => {
  assert.equal(explainEffectOnChain, explainRequestOnChain);
  assert.equal(MAX_EXPLAIN_DEPENDENCY_DEPTH, 64);
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES });
  const client = makeMockClient(() => { throw new Error('should not issue RPC call'); });

  await assert.rejects(() => explainRequestOnChain(client, sdk, 0n), /Invalid requestId/);
  await assert.rejects(() => explainRequestOnChain(client, sdk, -1n), /Invalid requestId/);
  await assert.rejects(() => explainRequestOnChain(client, sdk, 1n, { maxDepth: 0 }), /maxDepth/);
  await assert.rejects(() => explainRequestOnChain(client, sdk, 1n, { maxDepth: 65 }), /maxDepth/);
  await assert.rejects(() => explainRequestOnChain(client, sdk, 1n, { maxNodes: 0 }), /maxNodes/);
  await assert.rejects(() => explainRequestOnChain(client, sdk, 1n, { maxNodes: 1025 }), /maxNodes/);
  await assert.rejects(() => buildUpstreamDependencyTrace(client, sdk, [0n]), /Invalid objectId/);
  await assert.rejects(() => buildUpstreamDependencyTrace(client, sdk, [1n], { maxDepth: 65 }), /maxDepth/);
});

test('buildUpstreamDependencyTrace guards cycles without infinite recursion and enforces depth bounds accurately', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES });

  // Object 2 depends on state 1 of object 1, which depends on state 2 of object 2.
  const cyclicClient = makeMockClient((_to, fn, args) => {
    if (fn === 'DEPENDENCIES') return DEPS_ADDR;
    if (fn === 'getDependencies') {
      const objId = args[0] as bigint;
      if (objId === 2n) return [{ recognisedStateId: 1n, transitionId: 1n }];
      if (objId === 1n) return [{ recognisedStateId: 2n, transitionId: 2n }];
      return [];
    }
    if (fn === 'getRecognisedState') {
      const id = args[0] as bigint;
      return makeState(id, id);
    }
    if (fn === 'dependenciesCurrentBatch') {
      return (args[0] as readonly bigint[]).map(() => false);
    }
    if (fn === 'getEvidenceReference') {
      const id = args[0] as bigint;
      return {
        id, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A,
        evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n,
        authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n,
      };
    }
    if (fn === 'areEvidenceAvailableForPackages') {
      return (args[0] as readonly bigint[]).map(() => true);
    }
    throw new Error(`Unhandled fn: ${fn}`);
  });

  const cyclicTrace = await buildUpstreamDependencyTrace(cyclicClient, sdk, [2n]);
  assert.equal(cyclicTrace.cycleDetected, true);
  assert.equal(cyclicTrace.truncated, false);
  assert.equal(cyclicTrace.nodes.length, 2);
  assert.equal(cyclicTrace.nodes[0]!.depth, 1);
  assert.equal(cyclicTrace.nodes[0]!.recognisedStateId, '1');
  assert.equal(cyclicTrace.nodes[1]!.depth, 2);
  assert.equal(cyclicTrace.nodes[1]!.recognisedStateId, '2');

  // Same 2-node cyclic graph starting from the lower object ID (1 -> 2 -> 1).
  const ascendingCyclicTrace = await buildUpstreamDependencyTrace(cyclicClient, sdk, [1n]);
  assert.equal(ascendingCyclicTrace.cycleDetected, true);
  assert.equal(ascendingCyclicTrace.truncated, false);
  assert.deepEqual(ascendingCyclicTrace.nodes.map(n => [n.depth, n.recognisedStateId]), [[1, '2'], [2, '1']]);

  // Both paths from object 4 reach state 1.
  const diamondClient = makeMockClient((_to, fn, args) => {
    if (fn === 'DEPENDENCIES') return DEPS_ADDR;
    if (fn === 'getDependencies') {
      const objId = args[0] as bigint;
      if (objId === 4n) {
        return [
          { recognisedStateId: 3n, transitionId: 3n },
          { recognisedStateId: 2n, transitionId: 2n },
        ];
      }
      if (objId === 3n || objId === 2n) return [{ recognisedStateId: 1n, transitionId: 1n }];
      return [];
    }
    if (fn === 'getRecognisedState') {
      const id = args[0] as bigint;
      return makeState(id, id);
    }
    if (fn === 'dependenciesCurrentBatch') {
      return (args[0] as readonly bigint[]).map(() => true);
    }
    if (fn === 'getEvidenceReference') {
      const id = args[0] as bigint;
      return {
        id, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A,
        evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n,
        authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n,
      };
    }
    if (fn === 'areEvidenceAvailableForPackages') {
      return (args[0] as readonly bigint[]).map(() => true);
    }
    throw new Error(`Unhandled fn: ${fn}`);
  });

  const diamond = await buildUpstreamDependencyTrace(diamondClient, sdk, [4n]);
  assert.equal(diamond.cycleDetected, false);
  assert.equal(diamond.truncated, false);
  assert.deepEqual(
    diamond.nodes.map(n => [n.depth, n.childObjectId, n.recognisedStateId]),
    [[1, '4', '3'], [1, '4', '2'], [2, '2', '1'], [2, '3', '1']],
  );

  // Use four dependencies in a chain to exercise the depth limit.
  const chainClient = makeMockClient((_to, fn, args) => {
    if (fn === 'DEPENDENCIES') return DEPS_ADDR;
    if (fn === 'getDependencies') {
      const objId = args[0] as bigint;
      if (objId >= 2n && objId <= 5n) return [{ recognisedStateId: objId - 1n, transitionId: objId - 1n }];
      return [];
    }
    if (fn === 'getRecognisedState') {
      const id = args[0] as bigint;
      return makeState(id, id);
    }
    if (fn === 'dependenciesCurrentBatch') {
      return (args[0] as readonly bigint[]).map(() => true);
    }
    if (fn === 'getEvidenceReference') {
      const id = args[0] as bigint;
      return {
        id, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A,
        evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n,
        authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n,
      };
    }
    if (fn === 'areEvidenceAvailableForPackages') {
      return (args[0] as readonly bigint[]).map(() => true);
    }
    throw new Error(`Unhandled fn: ${fn}`);
  });

  const bounded = await buildUpstreamDependencyTrace(chainClient, sdk, [5n], { maxDepth: 2 });
  assert.equal(bounded.truncated, true);
  assert.equal(bounded.cycleDetected, false);
  assert.deepEqual(bounded.nodes.map(n => [n.depth, n.recognisedStateId]), [[1, '4'], [2, '3']]);

  const full = await buildUpstreamDependencyTrace(chainClient, sdk, [5n], { maxDepth: 4 });
  assert.equal(full.truncated, false);
  assert.equal(full.cycleDetected, false);
  assert.deepEqual(full.nodes.map(n => [n.depth, n.recognisedStateId]), [[1, '4'], [2, '3'], [3, '2'], [4, '1']]);
  assert.equal(full.nodes.every(n => n.sourceEligible), true);
});

test('explainRequestOnChain traces authority, support, upstream dependencies and earlier packages and flags gaps', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES });
  const effectHash = keccak256(stringToHex('ava.explain.effect.1'));

  const client = makeMockClient((_to, fn, args) => {
    if (fn === 'DEPENDENCIES') return DEPS_ADDR;
    if (fn === 'CORRECTIONS') return CORR_ADDR;
    if (fn === 'EXECUTION') return EXEC_ADDR;
    if (fn === 'isSplit') return false;
    if (fn === 'decisionRequestIdByExecution') return 0n;
    if (fn === 'lastResolutionIdByRequest') return 0n;
    if (fn === 'getRequest') {
      return {
        id: 1n,
        input: {
          recognisedStateId: 2n,
          executor: EXECUTOR_ADDR,
          responseClass: zeroHash,
          parametersHash: zeroHash,
          burdenHash: zeroHash,
          validUntil: 9999999999n,
        },
        recognisedStateTransitionId: 20n,
        supersedesRequestId: 0n,
        appId: APP_ID,
        workflowKey: WF_KEY,
        packageId: 1n,
        subjectId: AUTH_CREATOR,
        evidenceReceiptId: 2n,
        creator: CREATOR_ADDR,
        creatorRoleKey: ROLE_CREATOR,
        creatorAuthorityId: AUTH_CREATOR,
        allocator: ALLOCATOR_ADDR,
        allocatorRoleKey: ROLE_ALLOCATOR,
        allocatorAuthorityId: AUTH_ALLOCATOR,
        triggeredBy: ALLOCATOR_ADDR,
        cancelled: false,
        consumed: true,
        completed: true,
        effectHash,
        createdAt: 100n,
        approvedAt: 110n,
        consumedAt: 120n,
        completedAt: 120n,
      };
    }
    if (fn === 'getSupportWitness') return [];
    if (fn === 'getSubject') {
      const id = (args[0] as Hex).toLowerCase();
      const isCreator = id === AUTH_CREATOR.toLowerCase();
      return {
        subjectId: args[0] as Hex,
        appId: APP_ID,
        roleKey: isCreator ? ROLE_CREATOR : ROLE_ALLOCATOR,
        account: isCreator ? CREATOR_ADDR : ALLOCATOR_ADDR,
        uri: isCreator ? 'ava://creator' : 'ava://allocator',
        active: true,
        assignedAt: 50n,
        deactivatedAt: 0n,
      };
    }
    if (fn === 'getRecognisedState') {
      const id = args[0] as bigint;
      if (id === 2n) return makeState(2n, 2n, { lastTransitionId: 20n, evidenceReceiptId: 2n });
      return makeState(1n, 1n, { lastTransitionId: 10n, evidenceReceiptId: 1n });
    }
    if (fn === 'getDependencies') {
      const objId = args[0] as bigint;
      return objId === 2n ? [{ recognisedStateId: 1n, transitionId: 10n }] : [];
    }
    if (fn === 'dependenciesCurrentBatch') {
      return (args[0] as readonly bigint[]).map(() => true);
    }
    if (fn === 'getEvidenceReference') {
      const id = args[0] as bigint;
      return {
        id,
        appId: APP_ID,
        workflowKey: WF_KEY,
        packageId: 1n,
        commitment: id === 1n ? COMMITMENT_A : COMMITMENT_B,
        evidenceTypeHash: zeroHash,
        subjectId: AUTH_CREATOR,
        disclosurePolicyId: 1n,
        authorityId: AUTH_CREATOR,
        status: 1,
        lastLifecycleRecordId: 0n,
        replacementEvidenceId: 0n,
      };
    }
    if (fn === 'areEvidenceAvailableForPackages') {
      return (args[0] as readonly bigint[]).map(() => true);
    }
    if (fn === 'getRecognisedStateTransition') {
      const id = args[0] as bigint;
      return {
        id,
        recognisedStateId: 2n,
        governedObjectId: 2n,
        appId: APP_ID,
        workflowKey: WF_KEY,
        packageId: 1n,
        decisionPackageId: 1n,
        sourceRecordId: 0n,
        fromStatus: RecognitionStatus.Challengeable,
        toStatus: RecognitionStatus.Vested,
        kind: 2,
        evidenceReceiptId: 2n,
        decisionEvidenceReceiptId: 0n,
        authorityId: AUTH_CREATOR,
        reasonHash: zeroHash,
        reasonURI: 'ava://vest',
        createdBy: CREATOR_ADDR,
        createdAt: 95n,
      };
    }
    if (fn === 'getRulePackageById') {
      const pkgId = args[0] as bigint;
      return {
        packageId: pkgId,
        appId: APP_ID,
        workflowKey: WF_KEY,
        modulesHash: zeroHash,
        modulesIdentityHash: zeroHash,
        modulesIdentityFingerprint: zeroHash,
        version: 1n,
        compatibilityKey: zeroHash,
        uri: 'ava://pkg/1',
        authorityId: AUTH_CREATOR,
        registeredBy: CREATOR_ADDR,
        active: false,
      };
    }
    if (fn === 'getActivePackageId') return 2n;
    throw new Error(`Unhandled fn: ${fn}`);
  });

  const explanation = await explainRequestOnChain(client, sdk, 1n);
  assert.equal(explanation.readBlock.blockNumber, '100');
  assert.equal(explanation.readBlock.blockHash, BLOCK_HASH);
  assert.equal(explanation.request.id, '1');
  assert.equal(explanation.request.approved, true);
  assert.equal(explanation.request.completed, true);
  assert.equal(explanation.request.effectHash, effectHash);
  assert.equal(explanation.decision, null);
  assert.equal(explanation.authorityChain.length, 2);
  assert.equal(explanation.authorityChain[0]!.role, 'creator');
  assert.equal(explanation.authorityChain[0]!.active, true);
  assert.equal(explanation.authorityChain[1]!.role, 'allocator');
  assert.equal(explanation.authorityChain[1]!.active, true);
  assert.equal(explanation.recognisedStates.length, 1);
  assert.equal(explanation.recognisedStates[0]!.stateId, '2');
  assert.equal(explanation.recognisedStates[0]!.evidenceCommitment, COMMITMENT_B);
  assert.equal(explanation.recognisedStates[0]!.dependenciesCurrent, true);
  assert.equal(explanation.upstreamDependencies.length, 1);
  assert.equal(explanation.upstreamDependencies[0]!.recognisedStateId, '1');
  assert.equal(explanation.upstreamDependencies[0]!.evidenceCommitment, COMMITMENT_A);
  assert.equal(explanation.upstreamDependencies[0]!.sourceEligible, true);
  assert.equal(explanation.rulePackages.length, 1);
  assert.equal(explanation.rulePackages[0]!.superseded, true);
  assert.equal(explanation.rulePackages[0]!.activePackageIdForWorkflow, '2');
  assert.equal(explanation.truncated, false);
  assert.ok(explanation.limitations.some(note => note.includes('Delegation registry is not configured')));
  assert.ok(explanation.limitations.some(note => note.includes('AVAHierarchicalDelegation')));
  assert.ok(explanation.limitations.some(note => note.includes('Standalone RPC explanation')));
});

test('AvaServiceClient.explainRequest and impactOfCorrection validate inputs, errors, and wire responses', async () => {
  const sampleExplanation: RequestExplanation = {
    readBlock: { blockNumber: '42', blockHash: BLOCK_HASH },
    request: {
      id: '7',
      appId: APP_ID,
      workflowKey: WF_KEY,
      packageId: '1',
      recognisedStateId: '2',
      recognisedStateTransitionId: '3',
      executor: EXECUTOR_ADDR,
      creator: CREATOR_ADDR,
      creatorRoleKey: ROLE_CREATOR,
      creatorAuthorityId: AUTH_CREATOR,
      allocator: ALLOCATOR_ADDR,
      allocatorRoleKey: ROLE_ALLOCATOR,
      allocatorAuthorityId: AUTH_ALLOCATOR,
      triggeredBy: zeroAddress,
      approved: true,
      cancelled: false,
      consumed: false,
      completed: false,
      effectHash: zeroHash,
      splitMode: false,
      createdAt: '10',
      approvedAt: '11',
      consumedAt: '0',
      completedAt: '0',
    },
    decision: null,
    authorityChain: [],
    recognisedStates: [],
    upstreamDependencies: [],
    challengesAndCorrections: { requestChallenges: [], coreChallenges: [], correctionCases: [] },
    rulePackages: [],
    truncated: false,
    limitations: ['stub'],
  };

  const sampleImpact: CorrectionImpactReport = {
    readBlock: { blockNumber: '42', blockHash: BLOCK_HASH },
    rootState: {
      stateId: '5',
      governedObjectId: '5',
      appId: APP_ID,
      workflowKey: WF_KEY,
      packageId: '1',
      stage: Stage.Verification,
      status: RecognitionStatus.Downgraded,
      lastTransitionId: '9',
      evidenceReceiptId: '1',
      evidenceCommitment: COMMITMENT_A,
      evidenceStatus: 1,
      evidenceAvailableForPackage: true,
    },
    corrections: { requestChallenges: [], coreChallenges: [], correctionCases: [] },
    downstreamStates: [],
    downstreamRequests: [],
    summary: {
      downstreamStateCount: 0,
      invalidatedDownstreamStateCount: 0,
      downstreamRequestCount: 0,
      completedEffectCount: 0,
      openRequestCount: 0,
    },
    truncated: false,
    limitations: ['stub'],
  };

  const malformedExplains: Record<string, unknown>[] = [
    { ...sampleExplanation, request: { ...sampleExplanation.request, id: '7' } }, // wrong id on /99
    { ...sampleExplanation, authorityChain: null },
    { ...sampleExplanation, rulePackages: 'bad' },
    { ...sampleExplanation, decision: 'invalid' },
    { ...sampleExplanation, challengesAndCorrections: { requestChallenges: [], coreChallenges: [] } },
    { ...sampleExplanation, limitations: [123] },
    { ...sampleExplanation, truncated: 'false' },
  ];
  const malformedImpacts: Record<string, unknown>[] = [
    { ...sampleImpact, readBlock: { blockNumber: 'not-a-number', blockHash: BLOCK_HASH } },
    { ...sampleImpact, corrections: { requestChallenges: [], coreChallenges: [] } },
    { ...sampleImpact, summary: { ...sampleImpact.summary, openRequestCount: -1 } },
    { ...sampleImpact, summary: { downstreamStateCount: 0 } },
    { ...sampleImpact, limitations: [null] },
    { ...sampleImpact, truncated: 'no' },
  ];

  const server = createServer((req, res) => {
    res.setHeader('content-type', 'application/json');
    if (req.url === '/v1/requests/7/explain') {
      res.end(JSON.stringify(sampleExplanation));
      return;
    }
    if (req.url === '/v1/requests/404/explain') {
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'request_not_found' }));
      return;
    }
    const badExpMatch = req.url?.match(/^\/v1\/requests\/(9\d)\/explain$/);
    if (badExpMatch) {
      const idx = Number(badExpMatch[1]) - 90;
      const body = malformedExplains[idx]!;
      const id = idx === 0 ? '7' : badExpMatch[1]!;
      res.end(JSON.stringify({ ...body, request: { ...(body.request as Record<string, unknown>), id } }));
      return;
    }
    if (req.url === '/v1/recognitions/5/impact') {
      res.end(JSON.stringify(sampleImpact));
      return;
    }
    if (req.url === '/v1/recognitions/404/impact') {
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'recognition_not_found' }));
      return;
    }
    if (req.url === '/v1/recognitions/503/impact') {
      res.statusCode = 503;
      res.end(JSON.stringify({ error: 'index_not_synced', message: 'AvaQuery index is not synced' }));
      return;
    }
    const badImpMatch = req.url?.match(/^\/v1\/recognitions\/(9\d)\/impact$/);
    if (badImpMatch) {
      const idx = Number(badImpMatch[1]) - 90;
      const body = malformedImpacts[idx]!;
      res.end(JSON.stringify({ ...body, rootState: { ...sampleImpact.rootState, stateId: badImpMatch[1]! } }));
      return;
    }
    res.statusCode = 400;
    res.end(JSON.stringify({ error: 'invalid_request' }));
  });

  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const addr = server.address();
    assert.ok(addr && typeof addr !== 'string');
    const client = new AvaServiceClient(`http://127.0.0.1:${addr.port}`);

    // Invalid IDs fail synchronously before hitting HTTP.
    await assert.rejects(() => client.explainRequest(0n), /Invalid requestId/);
    await assert.rejects(() => client.explainRequest('0'), /Invalid requestId/);
    await assert.rejects(() => client.explainRequest('abc'), /Invalid requestId/);
    await assert.rejects(() => client.impactOfCorrection(0n), /Invalid stateId/);
    await assert.rejects(() => client.impactOfCorrection('-1'), /Invalid stateId/);

    const exp = await client.explainRequest(7n);
    assert.deepEqual(exp, sampleExplanation);
    const imp = await client.impactOfCorrection('5');
    assert.deepEqual(imp, sampleImpact);

    // Map the service's 404 to the SDK missing-target error.
    await assert.rejects(
      () => client.explainRequest(404n),
      (err: unknown) => err instanceof AvaServiceError && err.kind === 'http' && err.status === 404 && err.code === 'request_not_found',
    );
    await assert.rejects(
      () => client.impactOfCorrection(404n),
      (err: unknown) => err instanceof AvaServiceError && err.kind === 'http' && err.status === 404 && err.code === 'recognition_not_found',
    );
    await assert.rejects(
      () => client.impactOfCorrection(503n),
      (err: unknown) => err instanceof AvaServiceError && err.kind === 'http' && err.status === 503 && err.code === 'index_not_synced',
    );

    // Reject malformed or missing required response fields.
    for (let i = 0; i < malformedExplains.length; i++) {
      await assert.rejects(
        () => client.explainRequest(BigInt(90 + i)),
        (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response',
        `Expected malformed_response for explainRequest case ${i}`,
      );
    }
    for (let i = 0; i < malformedImpacts.length; i++) {
      await assert.rejects(
        () => client.impactOfCorrection(BigInt(90 + i)),
        (err: unknown) => err instanceof AvaServiceError && err.kind === 'malformed_response',
        `Expected malformed_response for impactOfCorrection case ${i}`,
      );
    }
  } finally {
    await new Promise<void>(resolve => server.close(() => resolve()));
  }
});

test('review history supplies the disposition without activeDisposition and propagates transport errors', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES });
  const ext = new AvaExtensions(sdk, {
    delegation: '0x0000000000000000000000000000000000000013',
    decisions: '0x0000000000000000000000000000000000000014',
  });
  const corrAbi = parseAbi([
    'struct CaseInput { uint8 kind; bytes32 appId; bytes32 workflowKey; uint256 packageId; uint256 targetPackageId; uint256 sourceStateId; uint256 originCaseId; uint256 targetId; uint256 originalTargetVersion; uint256 filingEvidenceId; bytes32 challengerSubjectId; address originalActor; address challenger; address affectedActor; }',
    'struct CaseRecord { uint256 id; address origin; CaseInput input; uint64 acceptedAt; uint256 reviewId; }',
    'struct FindingInput { uint256 existingFindingId; uint256 supersedesFindingId; bytes32 claimHash; bytes32 useScopeHash; bytes32 burdenHash; }',
    'struct ReviewInput { uint256 caseId; uint256 expectedTargetVersion; uint8 outcome; uint256 evidenceId; bytes32 roleKey; bytes32 authorityId; bytes32 reasonHash; address asset; address recipient; uint256 amount; FindingInput finding; }',
    'struct ReviewRecord { uint256 id; ReviewInput input; address actor; uint64 reviewedAt; bytes32 reviewHash; }',
    'struct RecognisedFinding { uint256 id; uint256 caseId; uint256 targetVersion; bytes32 claimHash; bytes32 useScopeHash; bytes32 burdenHash; uint256 evidenceId; bytes32 verifierAuthorityId; address verifier; bytes32 formationAction; uint256 supersedesFindingId; bool independentReview; uint64 formedAt; }',
    'function getCase(uint256 id) view returns (CaseRecord)',
    'function findingIdByCase(uint256 caseId) view returns (uint256)',
    'function getReview(uint256 id) view returns (ReviewRecord)',
    'function getFinding(uint256 id) view returns (RecognisedFinding)',
    'function supersededByFindingId(uint256 findingId) view returns (uint256)',
  ]);

  const corrClient = createPublicClient({
    transport: custom({
      async request({ method, params }) {
        if (method === 'eth_call') {
          const [callObj] = params as [{ to: Address; data: Hex }];
          const decoded = decodeFunctionData({ abi: corrAbi, data: callObj.data });
          if (decoded.functionName === 'getCase') {
            return encodeFunctionResult({
              abi: corrAbi,
              functionName: 'getCase',
              result: {
                id: 1n,
                origin: ADDRESSES.challenges,
                input: {
                  kind: 0, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, targetPackageId: 1n,
                  sourceStateId: 1n, originCaseId: 1n, targetId: 1n, originalTargetVersion: 2n,
                  filingEvidenceId: 1n, challengerSubjectId: AUTH_CREATOR,
                  originalActor: CREATOR_ADDR, challenger: ALLOCATOR_ADDR, affectedActor: CREATOR_ADDR,
                },
                acceptedAt: 100n,
                reviewId: 7n,
              },
            });
          }
          if (decoded.functionName === 'findingIdByCase') {
            return encodeFunctionResult({ abi: corrAbi, functionName: 'findingIdByCase', result: 0n });
          }
          if (decoded.functionName === 'getReview') {
            return encodeFunctionResult({
              abi: corrAbi,
              functionName: 'getReview',
              result: {
                id: 7n,
                input: {
                  caseId: 1n, expectedTargetVersion: 2n, outcome: 2, evidenceId: 1n,
                  roleKey: ROLE_ALLOCATOR, authorityId: AUTH_ALLOCATOR, reasonHash: zeroHash,
                  asset: zeroAddress, recipient: zeroAddress, amount: 0n,
                  finding: { existingFindingId: 0n, supersedesFindingId: 0n, claimHash: zeroHash, useScopeHash: zeroHash, burdenHash: zeroHash },
                },
                actor: ALLOCATOR_ADDR,
                reviewedAt: 200n,
                reviewHash: zeroHash,
              },
            });
          }
          throw new Error(`Unexpected call: ${decoded.functionName}`);
        }
        throw new Error(`Unexpected RPC method: ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const corr = await readChallengesAndCorrectionsAtPoint(
    corrClient,
    sdk,
    CORR_ADDR,
    { correctionCaseIds: [1n] },
    { blockHash: BLOCK_HASH, requireCanonical: true },
  );
  assert.equal(corr.correctionCases.length, 1);
  assert.equal(corr.correctionCases[0]!.reviewId, '7');
  assert.equal(corr.correctionCases[0]!.reviewOutcome, 2);
  assert.equal(corr.correctionCases[0]!.activeDispositionOutcome, 2);
  assert.equal(corr.correctionCases[0]!.reviewedAt, '200');

  // Root getRequest revert throws ExplainTargetNotFoundError, while downstream transport failure throws AvaReadError (not NotFound).
  const rootRevertClient = createPublicClient({
    transport: custom({
      async request({ method, params }) {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByNumber' || method === 'eth_getBlockByHash') {
          return { number: '0x64', hash: BLOCK_HASH, parentHash: zeroHash, timestamp: '0x65f00000', transactions: [] };
        }
        if (method === 'eth_call') {
          const [callObj] = params as [{ to: Address; data: Hex }];
          const decoded = decodeFunctionData({ abi: mockAbi, data: callObj.data });
          if (decoded.functionName === 'getRequest') {
            throw Object.assign(new Error('execution reverted'), { code: 3, data: '0x08c379a0' });
          }
          if (decoded.functionName === 'DEPENDENCIES') return encodeFunctionResult({ abi: mockAbi, functionName: 'DEPENDENCIES', result: DEPS_ADDR });
          if (decoded.functionName === 'CORRECTIONS') return encodeFunctionResult({ abi: mockAbi, functionName: 'CORRECTIONS', result: CORR_ADDR });
          if (decoded.functionName === 'EXECUTION') return encodeFunctionResult({ abi: mockAbi, functionName: 'EXECUTION', result: EXEC_ADDR });
          if (decoded.functionName === 'getSupportWitness') return encodeFunctionResult({ abi: mockAbi, functionName: 'getSupportWitness', result: [] });
          return encodeFunctionResult({ abi: mockAbi, functionName: decoded.functionName as never, result: 0n as never });
        }
        throw new Error(`Unexpected method: ${method}`);
      },
    }, { retryCount: 0 }),
  });
  await assert.rejects(
    () => explainRequestOnChain(rootRevertClient, sdk, 999n),
    (err: unknown) => err instanceof ExplainTargetNotFoundError && err.kind === 'request' && err.id === 999n,
  );

  // An unavailable delegation mandate read raises AvaReadError.
  const mandateOutageClient = createPublicClient({
    transport: custom({
      async request({ method, params }) {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByNumber' || method === 'eth_getBlockByHash') {
          return { number: '0x64', hash: BLOCK_HASH, parentHash: zeroHash, timestamp: '0x65f00000', transactions: [] };
        }
        if (method === 'eth_call') {
          const [callObj] = params as [{ to: Address; data: Hex }];
          if (callObj.to.toLowerCase() === '0x0000000000000000000000000000000000000013') {
            throw new Error('upstream RPC connection reset');
          }
          const decoded = decodeFunctionData({ abi: mockAbi, data: callObj.data });
          if (decoded.functionName === 'DEPENDENCIES') return encodeFunctionResult({ abi: mockAbi, functionName: 'DEPENDENCIES', result: DEPS_ADDR });
          if (decoded.functionName === 'CORRECTIONS') return encodeFunctionResult({ abi: mockAbi, functionName: 'CORRECTIONS', result: CORR_ADDR });
          if (decoded.functionName === 'EXECUTION') return encodeFunctionResult({ abi: mockAbi, functionName: 'EXECUTION', result: EXEC_ADDR });
          if (decoded.functionName === 'isSplit') return encodeFunctionResult({ abi: mockAbi, functionName: 'isSplit', result: false });
          if (decoded.functionName === 'decisionRequestIdByExecution') return encodeFunctionResult({ abi: mockAbi, functionName: 'decisionRequestIdByExecution', result: 0n });
          if (decoded.functionName === 'lastResolutionIdByRequest') return encodeFunctionResult({ abi: mockAbi, functionName: 'lastResolutionIdByRequest', result: 0n });
          if (decoded.functionName === 'getSupportWitness') return encodeFunctionResult({ abi: mockAbi, functionName: 'getSupportWitness', result: [] });
          if (decoded.functionName === 'getRequest') {
            return encodeFunctionResult({
              abi: mockAbi,
              functionName: 'getRequest',
              result: {
                id: 1n,
                input: { recognisedStateId: 1n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 9999n },
                recognisedStateTransitionId: 1n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
                packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 1n,
                creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
                allocator: zeroAddress, allocatorRoleKey: zeroHash, allocatorAuthorityId: zeroHash,
                triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
                effectHash: zeroHash, createdAt: 1n, approvedAt: 0n, consumedAt: 0n, completedAt: 0n,
              },
            });
          }
          if (decoded.functionName === 'getSubject') {
            return encodeFunctionResult({
              abi: mockAbi,
              functionName: 'getSubject',
              result: { subjectId: AUTH_CREATOR, appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n },
            });
          }
          if (decoded.functionName === 'getRecognisedState') {
            return encodeFunctionResult({ abi: mockAbi, functionName: 'getRecognisedState', result: makeState(1n, 1n) });
          }
          throw new Error(`Unexpected call: ${decoded.functionName}`);
        }
        throw new Error(`Unexpected method: ${method}`);
      },
    }, { retryCount: 0 }),
  });
  await assert.rejects(
    () => explainRequestOnChain(mandateOutageClient, sdk, 1n, {
      extensions: ext,
      supplemental: { resolveDelegationMandates: () => ({ creatorMandateId: 1n }) },
    }),
    (err: unknown) => err instanceof AvaReadError && !(err instanceof ExplainTargetNotFoundError),
  );
});

test('explainRequestOnChain verifies decision.executionRequestId === requestId and discloses v1/v2 delegation scope', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES });
  const DELEGATION_ADDR: Address = '0x0000000000000000000000000000000000000013';
  const DECISIONS_ADDR: Address = '0x0000000000000000000000000000000000000014';
  const ext = new AvaExtensions(sdk, { delegation: DELEGATION_ADDR, decisions: DECISIONS_ADDR });

  const decisionsMockAbi = parseAbi([
    'struct DecisionRequestInput { bytes32 appId; bytes32 workflowKey; uint256 packageId; bytes32 requestHash; address executor; bytes32 responseClass; bytes32 burdenHash; uint64 validUntil; }',
    'struct DecisionRequestRecord { uint256 id; DecisionRequestInput input; address creator; bytes32 creatorRoleKey; bytes32 creatorAuthorityId; uint64 createdAt; uint256 supportRevision; uint256 lastDecisionId; uint256 allocationDecisionId; bool paused; bool closed; }',
    'struct DecisionOption { bytes32 key; uint8 kind; bytes32 actionKey; bytes32 parametersHash; uint64 notBefore; bytes32 conditionsHash; }',
    'struct RecognitionScope { bytes32 claimHash; bytes32 useHash; bytes32 burdenHash; }',
    'struct ResolvedWitness { uint256 recognisedStateId; uint256 transitionId; uint256 governedObjectId; uint256 packageId; bytes32 objectTypeKey; bytes32 subjectId; uint256 evidenceReceiptId; RecognitionScope scope; }',
    'struct DecisionRecord { uint256 id; uint256 requestId; DecisionOption option; address actor; bytes32 roleKey; bytes32 authorityId; uint64 evaluatedAt; bytes32 reasonHash; uint256 previousDecisionId; uint256 supportRevision; bytes32 witnessHash; ResolvedWitness[] witness; uint256 executionRequestId; }',
    'function getRequest(uint256 id) view returns (DecisionRequestRecord)',
    'function getDecision(uint256 id) view returns (DecisionRecord)',
    'function procedureDisposition(uint256 id) view returns (uint256)',
    'function procedureReviewIdByDecision(uint256 id) view returns (uint256)',
    'function constitutionalReviewIdByDecision(uint256 id) view returns (uint256)',
    'function isProcedureCurrent(uint256 decisionId) view returns (bool)',
  ]);

  const makeDecisionClient = (scenario: {
    allocationDecisionId: bigint;
    lastDecisionId: bigint;
    decisionExecutionRequestId: bigint;
  }) => createPublicClient({
    transport: custom({
      async request({ method, params }) {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByNumber' || method === 'eth_getBlockByHash') {
          return { number: '0x64', hash: BLOCK_HASH, parentHash: zeroHash, timestamp: '0x65f00000', transactions: [] };
        }
        if (method === 'eth_call') {
          const [callObj] = params as [{ to: Address; data: Hex }];
          const to = callObj.to.toLowerCase();
          if (to === DECISIONS_ADDR) {
            const decoded = decodeFunctionData({ abi: decisionsMockAbi, data: callObj.data });
            if (decoded.functionName === 'getRequest') {
              return encodeFunctionResult({
                abi: decisionsMockAbi,
                functionName: 'getRequest',
                result: {
                  id: 5n,
                  input: {
                    appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, requestHash: zeroHash,
                    executor: EXECUTOR_ADDR, responseClass: zeroHash, burdenHash: zeroHash, validUntil: 999999n,
                  },
                  creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
                  createdAt: 90n, supportRevision: 1n,
                  lastDecisionId: scenario.lastDecisionId,
                  allocationDecisionId: scenario.allocationDecisionId,
                  paused: false, closed: false,
                },
              });
            }
            if (decoded.functionName === 'getDecision') {
              const decId = (decoded.args as readonly [bigint])[0];
              return encodeFunctionResult({
                abi: decisionsMockAbi,
                functionName: 'getDecision',
                result: {
                  id: decId,
                  requestId: 5n,
                  option: { key: keccak256(stringToHex('opt.allocate')), kind: 1, actionKey: zeroHash, parametersHash: zeroHash, notBefore: 0n, conditionsHash: zeroHash },
                  actor: ALLOCATOR_ADDR,
                  roleKey: ROLE_ALLOCATOR,
                  authorityId: AUTH_ALLOCATOR,
                  evaluatedAt: 105n,
                  reasonHash: zeroHash,
                  previousDecisionId: 0n,
                  supportRevision: 1n,
                  witnessHash: zeroHash,
                  witness: [],
                  executionRequestId: scenario.decisionExecutionRequestId,
                },
              });
            }
            if (decoded.functionName === 'isProcedureCurrent') {
              return encodeFunctionResult({ abi: decisionsMockAbi, functionName: 'isProcedureCurrent', result: true });
            }
            return encodeFunctionResult({ abi: decisionsMockAbi, functionName: decoded.functionName as 'procedureDisposition', result: 0n });
          }
          const decoded = decodeFunctionData({ abi: mockAbi, data: callObj.data });
          const fn = decoded.functionName;
          const args = decoded.args ?? [];
          let result: unknown;
          if (fn === 'DEPENDENCIES') result = DEPS_ADDR;
          else if (fn === 'CORRECTIONS') result = CORR_ADDR;
          else if (fn === 'EXECUTION') result = EXEC_ADDR;
          else if (fn === 'isSplit') result = false;
          else if (fn === 'decisionRequestIdByExecution') result = 5n;
          else if (fn === 'lastResolutionIdByRequest') result = 0n;
          else if (fn === 'getSupportWitness') result = [];
          else if (fn === 'getDependencies') result = [];
          else if (fn === 'dependenciesCurrentBatch') result = (args[0] as readonly bigint[]).map(() => true);
          else if (fn === 'areEvidenceAvailableForPackages') result = (args[0] as readonly bigint[]).map(() => true);
          else if (fn === 'getActivePackageId') result = 1n;
          else if (fn === 'getRequest') {
            result = {
              id: 1n,
              input: { recognisedStateId: 1n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
              recognisedStateTransitionId: 10n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
              packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 1n,
              creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
              allocator: ALLOCATOR_ADDR, allocatorRoleKey: ROLE_ALLOCATOR, allocatorAuthorityId: AUTH_ALLOCATOR,
              triggeredBy: ALLOCATOR_ADDR, cancelled: false, consumed: false, completed: false,
              effectHash: zeroHash, createdAt: 100n, approvedAt: 110n, consumedAt: 0n, completedAt: 0n,
            };
          } else if (fn === 'getSubject') {
            result = { subjectId: args[0] as Hex, appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
          } else if (fn === 'getRecognisedState') {
            result = makeState(1n, 1n, { lastTransitionId: 10n, evidenceReceiptId: 1n });
          } else if (fn === 'getEvidenceReference') {
            result = { id: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
          } else if (fn === 'getRecognisedStateTransition') {
            result = { id: 10n, recognisedStateId: 1n, governedObjectId: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 1n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 1n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
          } else if (fn === 'getRulePackageById') {
            result = { packageId: 1n, appId: APP_ID, workflowKey: WF_KEY, modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash, version: 1n, compatibilityKey: zeroHash, uri: 'ava://pkg/1', authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: true };
          } else {
            throw new Error(`Unhandled fn: ${fn}`);
          }
          return encodeFunctionResult({ abi: mockAbi, functionName: fn as never, result: result as never });
        }
        throw new Error(`Unexpected method: ${method}`);
      },
    }, { retryCount: 0 }),
  });

  // Without an allocation decision, a latest decision for another request leaves attribution unresolved.
  const mismatchExp = await explainRequestOnChain(
    makeDecisionClient({ allocationDecisionId: 0n, lastDecisionId: 9n, decisionExecutionRequestId: 42n }),
    sdk,
    1n,
    { extensions: ext },
  );
  assert.equal(mismatchExp.decision, null);
  assert.ok(
    mismatchExp.limitations.some(note =>
      note.includes('Decision #9') && note.includes('decision request #5') && note.includes('executionRequestId 42') && note.includes('request #1')),
    `Expected decision mismatch limitation, got: ${JSON.stringify(mismatchExp.limitations)}`,
  );
  assert.ok(
    mismatchExp.limitations.some(note => note.includes('single-hop AVADelegationRegistry') && note.includes('AVAHierarchicalDelegation')),
    'Expected single-hop/hierarchical delegation scope disclosure when delegation registry is configured',
  );

  // A latest decision for this request can provide attribution when there is no allocation decision.
  const matchExp = await explainRequestOnChain(
    makeDecisionClient({ allocationDecisionId: 0n, lastDecisionId: 9n, decisionExecutionRequestId: 1n }),
    sdk,
    1n,
    { extensions: ext },
  );
  assert.ok(matchExp.decision !== null);
  assert.equal(matchExp.decision.decisionRequestId, '5');
  assert.equal(matchExp.decision.decisionId, '9');
  assert.equal(matchExp.decision.procedureCurrent, true);
  assert.equal(matchExp.limitations.some(note => note.includes('no attributable decision')), false);

  // A stored allocation decision for another request also leaves attribution unresolved.
  const allocMismatchExp = await explainRequestOnChain(
    makeDecisionClient({ allocationDecisionId: 10n, lastDecisionId: 10n, decisionExecutionRequestId: 0n }),
    sdk,
    1n,
    { extensions: ext },
  );
  assert.equal(allocMismatchExp.decision, null);
  assert.ok(
    allocMismatchExp.limitations.some(note => note.includes('Decision #10') && note.includes('executionRequestId 0')),
  );
});

test('explainRequestOnChain identifies incomplete results when graph or history limits apply', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES });
  // 3-hop chain: Obj 4 -> State 3 (Obj 3) -> State 2 (Obj 2) -> State 1 (Obj 1).
  const client = makeMockClient((_to, fn, args) => {
    if (fn === 'DEPENDENCIES') return DEPS_ADDR;
    if (fn === 'CORRECTIONS') return CORR_ADDR;
    if (fn === 'EXECUTION') return EXEC_ADDR;
    if (fn === 'isSplit') return false;
    if (fn === 'decisionRequestIdByExecution') return 0n;
    if (fn === 'lastResolutionIdByRequest') return 0n;
    if (fn === 'getSupportWitness') return [];
    if (fn === 'getRequest') {
      return {
        id: 1n,
        input: { recognisedStateId: 4n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
        recognisedStateTransitionId: 4n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
        packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 1n,
        creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
        allocator: zeroAddress, allocatorRoleKey: zeroHash, allocatorAuthorityId: zeroHash,
        triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
        effectHash: zeroHash, createdAt: 100n, approvedAt: 0n, consumedAt: 0n, completedAt: 0n,
      };
    }
    if (fn === 'getSubject') {
      return { subjectId: AUTH_CREATOR, appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
    }
    if (fn === 'getRecognisedState') {
      const id = args[0] as bigint;
      return makeState(id, id, { lastTransitionId: id, evidenceReceiptId: 1n });
    }
    if (fn === 'getDependencies') {
      const objId = args[0] as bigint;
      return objId >= 2n && objId <= 4n ? [{ recognisedStateId: objId - 1n, transitionId: objId - 1n }] : [];
    }
    if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'getEvidenceReference') {
      return { id: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
    }
    if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'getRecognisedStateTransition') {
      const id = args[0] as bigint;
      return { id, recognisedStateId: 4n, governedObjectId: 4n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 1n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 1n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
    }
    if (fn === 'getRulePackageById') {
      return { packageId: 1n, appId: APP_ID, workflowKey: WF_KEY, modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash, version: 1n, compatibilityKey: zeroHash, uri: 'ava://pkg/1', authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: true };
    }
    if (fn === 'getActivePackageId') return 1n;
    throw new Error(`Unhandled fn: ${fn}`);
  });

  const depthBounded = await explainRequestOnChain(client, sdk, 1n, { maxDepth: 1 });
  assert.equal(depthBounded.truncated, true);
  assert.equal(depthBounded.upstreamDependencies.length, 1);
  assert.ok(depthBounded.limitations.some(note => note.includes('maxDepth=1')));

  const nodeBounded = await explainRequestOnChain(client, sdk, 1n, { maxNodes: 1 });
  assert.equal(nodeBounded.truncated, true);
  assert.equal(nodeBounded.upstreamDependencies.length, 1);
  assert.ok(nodeBounded.limitations.some(note => note.includes('maxNodes=1')));

  const full = await explainRequestOnChain(client, sdk, 1n, { maxDepth: 4, maxNodes: 10 });
  assert.equal(full.truncated, false);
  assert.equal(full.upstreamDependencies.length, 3);

  const supplementalBounded = await explainRequestOnChain(client, sdk, 1n, {
    maxDepth: 4,
    maxNodes: 10,
    supplemental: {
      resolveStateHistory: () => ({
        truncated: true,
        limitations: ['RecognisedStateTransitioned lookup reached cap (200); additional transitions may exist.'],
      }),
    },
  });
  assert.equal(supplementalBounded.truncated, true);
  assert.ok(supplementalBounded.limitations.some(note => note.includes('reached cap (200)')));
});

test('request explanations batch known package IDs and look up unfamiliar workflows separately', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES });
  const OTHER_WF = keccak256(stringToHex('ava.explain.unit.other-wf'));
  const activeQueries: string[] = [];

  const client = makeMockClient((_to, fn, args) => {
    if (fn === 'DEPENDENCIES') return DEPS_ADDR;
    if (fn === 'CORRECTIONS') return CORR_ADDR;
    if (fn === 'EXECUTION') return EXEC_ADDR;
    if (fn === 'isSplit') return false;
    if (fn === 'decisionRequestIdByExecution') return 0n;
    if (fn === 'lastResolutionIdByRequest') return 0n;
    if (fn === 'getSupportWitness') return [];
    if (fn === 'getDependencies') return [];
    if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'getRequest') {
      return {
        id: 1n,
        input: { recognisedStateId: 1n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
        recognisedStateTransitionId: 10n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
        packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 1n,
        creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
        allocator: zeroAddress, allocatorRoleKey: zeroHash, allocatorAuthorityId: zeroHash,
        triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
        effectHash: zeroHash, createdAt: 100n, approvedAt: 0n, consumedAt: 0n, completedAt: 0n,
      };
    }
    if (fn === 'getSubject') {
      return { subjectId: AUTH_CREATOR, appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
    }
    if (fn === 'getRecognisedState') return makeState(1n, 1n, { lastTransitionId: 10n, evidenceReceiptId: 1n });
    if (fn === 'getEvidenceReference') {
      return { id: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
    }
    if (fn === 'getRecognisedStateTransition') {
      return { id: 10n, recognisedStateId: 1n, governedObjectId: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 2n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 1n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
    }
    if (fn === 'getRulePackageById') {
      const pkgId = args[0] as bigint;
      return {
        packageId: pkgId,
        appId: APP_ID,
        workflowKey: pkgId === 2n ? OTHER_WF : WF_KEY,
        modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash,
        version: 1n, compatibilityKey: zeroHash, uri: `ava://pkg/${pkgId}`, authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: pkgId === 1n,
      };
    }
    if (fn === 'getActivePackageId') {
      const wf = (args[1] as Hex).toLowerCase();
      activeQueries.push(wf);
      return wf === OTHER_WF.toLowerCase() ? 3n : 1n;
    }
    throw new Error(`Unhandled fn: ${fn}`);
  });

  const exp = await explainRequestOnChain(client, sdk, 1n);
  assert.equal(exp.rulePackages.length, 2);
  assert.equal(exp.rulePackages[0]!.packageId, '1');
  assert.equal(exp.rulePackages[0]!.superseded, false);
  assert.equal(exp.rulePackages[0]!.activePackageIdForWorkflow, '1');
  assert.equal(exp.rulePackages[1]!.packageId, '2');
  assert.equal(exp.rulePackages[1]!.superseded, true);
  assert.equal(exp.rulePackages[1]!.activePackageIdForWorkflow, '3');
  assert.deepEqual(activeQueries, [WF_KEY.toLowerCase(), OTHER_WF.toLowerCase()]);
});

const MULTICALL3_ADDR: Address = '0x00000000000000000000000000000000000000c3';
const multicall3MockAbi = parseAbi([
  'struct Call3 { address target; bool allowFailure; bytes callData; }',
  'struct Result { bool success; bytes returnData; }',
  'function aggregate3(Call3[] calls) view returns (Result[] returnData)',
]);
const revertErrorAbi = parseAbi(['error Error(string)']);

function revertWith(reason: string): never {
  const data = encodeErrorResult({ abi: revertErrorAbi, errorName: 'Error', args: [reason] });
  throw Object.assign(new Error(`execution reverted: ${reason}`), { code: 3, data });
}

function makeMulticallWaveClient(onCall: (to: Address, fnName: string, args: readonly unknown[]) => unknown) {
  const waves: string[][] = [];
  const waveCalls: { fn: string; args: readonly unknown[] }[][] = [];
  const client = createPublicClient({
    transport: custom({
      async request({ method, params }) {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByNumber' || method === 'eth_getBlockByHash') {
          return { number: '0x64', hash: BLOCK_HASH, parentHash: zeroHash, timestamp: '0x65f00000', transactions: [] };
        }
        if (method === 'eth_call') {
          const [callObj] = params as [{ to: Address; data: Hex }];
          if (callObj.to.toLowerCase() === MULTICALL3_ADDR) {
            const decodedMc = decodeFunctionData({ abi: multicall3MockAbi, data: callObj.data });
            assert.equal(decodedMc.functionName, 'aggregate3');
            const waveFns: string[] = [];
            const batchCalls: { fn: string; args: readonly unknown[] }[] = [];
            const results = decodedMc.args[0].map(({ target, callData }) => {
              const inner = decodeFunctionData({ abi: mockAbi, data: callData });
              const innerArgs = inner.args ?? [];
              waveFns.push(inner.functionName);
              batchCalls.push({ fn: inner.functionName, args: innerArgs });
              try {
                const result = onCall(target.toLowerCase() as Address, inner.functionName, innerArgs);
                const returnData = encodeFunctionResult({
                  abi: mockAbi,
                  functionName: inner.functionName as never,
                  result: result as never,
                });
                return { success: true, returnData };
              } catch (err) {
                const revertData = (err as { data?: unknown } | null)?.data;
                if (typeof revertData === 'string' && revertData.startsWith('0x')) {
                  return { success: false, returnData: revertData as Hex };
                }
                throw err;
              }
            });
            waves.push(waveFns);
            waveCalls.push(batchCalls);
            return encodeFunctionResult({ abi: multicall3MockAbi, functionName: 'aggregate3', result: results });
          }
          const decoded = decodeFunctionData({ abi: mockAbi, data: callObj.data });
          const args = decoded.args ?? [];
          waves.push([decoded.functionName]);
          waveCalls.push([{ fn: decoded.functionName, args }]);
          const result = onCall(callObj.to.toLowerCase() as Address, decoded.functionName, args);
          return encodeFunctionResult({ abi: mockAbi, functionName: decoded.functionName as never, result: result as never });
        }
        throw new Error(`Unexpected mock RPC method: ${method}`);
      },
    }, { retryCount: 0 }),
  });
  return { client, waves, waveCalls };
}

function noDependenciesClient(approved: boolean) {
  return makeMulticallWaveClient((_to, fn, args) => {
    if (fn === 'DEPENDENCIES') return DEPS_ADDR;
    if (fn === 'GOVERNANCE_KERNEL') return ADDRESSES.kernel;
    if (fn === 'CORRECTIONS') return CORR_ADDR;
    if (fn === 'EXECUTION') return EXEC_ADDR;
    if (fn === 'isSplit') return false;
    if (fn === 'decisionRequestIdByExecution') return 0n;
    if (fn === 'lastResolutionIdByRequest') return 0n;
    if (fn === 'getSupportWitness') return [];
    if (fn === 'getDependencies') return [];
    if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'getRequest') {
      return {
        id: 1n,
        input: { recognisedStateId: 1n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
        recognisedStateTransitionId: 10n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
        packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 1n,
        creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
        allocator: approved ? CREATOR_ADDR : zeroAddress,
        allocatorRoleKey: approved ? ROLE_CREATOR : zeroHash,
        allocatorAuthorityId: approved ? AUTH_CREATOR : zeroHash,
        triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
        effectHash: zeroHash, createdAt: 100n, approvedAt: approved ? 101n : 0n, consumedAt: 0n, completedAt: 0n,
      };
    }
    if (fn === 'isMandateActive') return true;
    if (fn === 'getMandate') return [
      args[0], APP_ID, WF_KEY, ROLE_CREATOR, zeroHash, AUTH_CREATOR, zeroHash, zeroHash, zeroHash,
      CREATOR_ADDR, 1n, 10, ALLOCATOR_ADDR, 1n, 1, ADDRESSES.requests, '0x00000000', 999n, zeroAddress, 0n, false, false, false,
    ];
    if (fn === 'getSubject') {
      return { subjectId: AUTH_CREATOR, appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
    }
    if (fn === 'getRecognisedState') return makeState(1n, 1n, { lastTransitionId: 10n, evidenceReceiptId: 1n });
    if (fn === 'getEvidenceReference') {
      return { id: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
    }
    if (fn === 'getRecognisedStateTransition') {
      return { id: 10n, recognisedStateId: 1n, governedObjectId: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 1n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 1n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
    }
    if (fn === 'getRulePackageById') {
      return { packageId: 1n, appId: APP_ID, workflowKey: WF_KEY, modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash, version: 1n, compatibilityKey: zeroHash, uri: 'ava://pkg/1', authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: true };
    }
    if (fn === 'getActivePackageId') return 1n;
    throw new Error(`Unhandled fn: ${fn}`);
  });
}

test('one actor can create and approve without conflating the two delegation records', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES }, { multicallAddress: MULTICALL3_ADDR });
  const extensions = new AvaExtensions(sdk, { delegation: '0x0000000000000000000000000000000000000013' });
  for (const allocatorMandateId of [1n, 2n]) {
    const { client, waveCalls } = noDependenciesClient(true);
    const { authorityChain } = await explainRequestOnChain(client, sdk, 1n, {
      extensions,
      supplemental: { resolveDelegationMandates: () => ({ creatorMandateId: 1n, allocatorMandateId }) },
    });
    assert.deepEqual(authorityChain.map(a => [a.role, a.delegation?.mandateId]), [
      ['creator', '1'], ['allocator', String(allocatorMandateId)],
    ]);
    const reads = waveCalls.flat();
    assert.equal(reads.filter(call => call.fn === 'getSubject').length, 1);
    for (const fn of ['getMandate', 'isMandateActive']) {
      assert.deepEqual(reads.filter(call => call.fn === fn).map(c => c.args[0]), allocatorMandateId === 1n ? [1n] : [1n, 2n]);
    }
  }
});

test('request explanation batches known packages and reads only newly discovered workflows', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES }, { multicallAddress: MULTICALL3_ADDR });
  const common0 = noDependenciesClient(false);
  const exp0 = await explainRequestOnChain(common0.client, sdk, 1n);
  assert.equal(common0.waves.length, 3, `Expected 3 sequential read waves, got ${JSON.stringify(common0.waves)}`);
  assert.ok(common0.waves[2]!.includes('getDependencies'), 'include the first dependency lookup in batch 3');
  assert.ok(common0.waves[2]!.includes('getRulePackageById'), 'load the known rule package in batch 3');
  assert.ok(common0.waves[2]!.includes('getActivePackageId'), 'look up the active package in batch 3');
  assert.equal(exp0.upstreamDependencies.length, 0);
  assert.equal(exp0.rulePackages.length, 1);
  assert.equal(exp0.rulePackages[0]!.packageId, '1');
  assert.equal(exp0.rulePackages[0]!.activePackageIdForWorkflow, '1');
  assert.equal(exp0.rulePackages[0]!.superseded, false);

  // When the request and supporting state share a package, fetch it alongside the dependency lookup.
  const depQueriesDepth1: bigint[] = [];
  const depthOneClient = (withWitness: boolean, dependencyTransition = 10n) => makeMulticallWaveClient((_to, fn, args) => {
    if (fn === 'DEPENDENCIES') return DEPS_ADDR;
    if (fn === 'CORRECTIONS') return CORR_ADDR;
    if (fn === 'EXECUTION') return EXEC_ADDR;
    if (fn === 'isSplit') return false;
    if (fn === 'decisionRequestIdByExecution') return 0n;
    if (fn === 'lastResolutionIdByRequest') return 0n;
    if (fn === 'getSupportWitness') return withWitness
      ? [{ recognisedStateId: 1n, transitionId: 10n, scope: { claimHash: COMMITMENT_A, useHash: zeroHash, burdenHash: zeroHash } }]
      : [];
    if (fn === 'getDependencies') {
      const objId = args[0] as bigint;
      depQueriesDepth1.push(objId);
      return objId === 2n ? [{ recognisedStateId: 1n, transitionId: dependencyTransition }] : [];
    }
    if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'getRequest') {
      return {
        id: 1n,
        input: { recognisedStateId: 2n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
        recognisedStateTransitionId: 20n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
        packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 2n,
        creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
        allocator: zeroAddress, allocatorRoleKey: zeroHash, allocatorAuthorityId: zeroHash,
        triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
        effectHash: zeroHash, createdAt: 100n, approvedAt: 0n, consumedAt: 0n, completedAt: 0n,
      };
    }
    if (fn === 'getSubject') {
      return { subjectId: AUTH_CREATOR, appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
    }
    if (fn === 'getRecognisedState') {
      const id = args[0] as bigint;
      return makeState(id, id, { lastTransitionId: id * 10n, evidenceReceiptId: id });
    }
    if (fn === 'getEvidenceReference') {
      const id = args[0] as bigint;
      return { id, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: id === 1n ? COMMITMENT_A : COMMITMENT_B, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
    }
    if (fn === 'getRecognisedStateTransition') {
      const id = args[0] as bigint;
      return { id, recognisedStateId: id / 10n, governedObjectId: id / 10n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 1n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: id / 10n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
    }
    if (fn === 'getRulePackageById') {
      return { packageId: 1n, appId: APP_ID, workflowKey: WF_KEY, modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash, version: 1n, compatibilityKey: zeroHash, uri: 'ava://pkg/1', authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: true };
    }
    if (fn === 'getActivePackageId') return 1n;
    throw new Error(`Unhandled fn: ${fn}`);
  });

  const common1 = depthOneClient(false);
  const exp1 = await explainRequestOnChain(common1.client, sdk, 1n);
  assert.equal(common1.waves.length, 5, `Expected 5 sequential read waves for depth-1 same-package trace, got ${JSON.stringify(common1.waves)}`);
  assert.ok(common1.waves[2]!.includes('getDependencies'), 'include the first dependency lookup in batch 3');
  assert.ok(common1.waves[2]!.includes('getRulePackageById'), 'load the known rule package in batch 3');
  assert.ok(common1.waves[2]!.includes('getActivePackageId'), 'look up the active package in batch 3');
  assert.ok(common1.waves[4]!.includes('getDependencies'), 'read second-level dependencies in batch 5');
  assert.ok(common1.waves[4]!.includes('dependenciesCurrentBatch'), 'check first-level dependencies in batch 5');
  assert.ok(common1.waves[4]!.includes('getEvidenceReference'), 'fetch first-level evidence references in batch 5');
  assert.ok(common1.waves[4]!.includes('areEvidenceAvailableForPackages'), 'check first-level evidence availability in batch 5');
  const postWave3Fns = common1.waves.slice(3).flat();
  assert.equal(postWave3Fns.includes('getRulePackageById'), false, 'reuse the rule package after batch 3');
  assert.equal(postWave3Fns.includes('getActivePackageId'), false, 'reuse the active package ID after batch 3');
  assert.deepEqual(depQueriesDepth1, [2n, 1n]);
  assert.equal(exp1.upstreamDependencies.length, 1);
  assert.equal(exp1.upstreamDependencies[0]!.recognisedStateId, '1');
  assert.equal(exp1.rulePackages.length, 1);

  // A direct witness can also be the source of a dependency. Keep both links in the output.
  const shared = depthOneClient(true);
  const both = await explainRequestOnChain(shared.client, sdk, 1n);
  assert.deepEqual(both.recognisedStates.map(s => s.stateId), ['2', '1']);
  assert.deepEqual(both.upstreamDependencies, exp1.upstreamDependencies);
  assert.equal(shared.waves.length, 3);
  const reads = shared.waveCalls.flat();
  for (const fn of ['getRecognisedState', 'getEvidenceReference', 'getDependencies']) {
    assert.deepEqual(reads.filter(c => c.fn === fn).map(c => c.args[0]).sort(), [1n, 2n], fn);
  }
  assert.equal(reads.filter(c => c.fn === 'areEvidenceAvailableForPackages').length, 1);

  // The same state can support a fresh witness and a stale dependency.
  const stale = depthOneClient(true, 9n);
  const split = await explainRequestOnChain(stale.client, sdk, 1n);
  assert.equal(split.recognisedStates[1]!.pinnedTransitionId, '10');
  assert.equal(split.upstreamDependencies[0]!.pinnedTransitionId, '9');
  assert.equal(split.upstreamDependencies[0]!.sourceEligible, false);
  assert.equal(stale.waves.length, 3);

  // The decision transition and the second upstream state each introduce a package that still needs to be read.
  const WF_DECISION = keccak256(stringToHex('ava.explain.unit.wf-decision'));
  const WF_UPSTREAM = keccak256(stringToHex('ava.explain.unit.wf-upstream'));
  const pkgQueries: bigint[] = [];
  const activeQueries: string[] = [];
  const depQueriesDelta: bigint[] = [];

  const delta = makeMulticallWaveClient((_to, fn, args) => {
    if (fn === 'DEPENDENCIES') return DEPS_ADDR;
    if (fn === 'CORRECTIONS') return CORR_ADDR;
    if (fn === 'EXECUTION') return EXEC_ADDR;
    if (fn === 'isSplit') return false;
    if (fn === 'decisionRequestIdByExecution') return 0n;
    if (fn === 'lastResolutionIdByRequest') return 0n;
    if (fn === 'getSupportWitness') return [];
    if (fn === 'getDependencies') {
      const objId = args[0] as bigint;
      depQueriesDelta.push(objId);
      if (objId === 3n) return [{ recognisedStateId: 2n, transitionId: 20n }];
      if (objId === 2n) return [{ recognisedStateId: 1n, transitionId: 10n }];
      return [];
    }
    if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'getRequest') {
      return {
        id: 1n,
        input: { recognisedStateId: 3n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
        recognisedStateTransitionId: 30n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
        packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 3n,
        creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
        allocator: zeroAddress, allocatorRoleKey: zeroHash, allocatorAuthorityId: zeroHash,
        triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
        effectHash: zeroHash, createdAt: 100n, approvedAt: 0n, consumedAt: 0n, completedAt: 0n,
      };
    }
    if (fn === 'getSubject') {
      return { subjectId: AUTH_CREATOR, appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
    }
    if (fn === 'getRecognisedState') {
      const id = args[0] as bigint;
      if (id === 1n) {
        return { ...makeState(1n, 1n, { lastTransitionId: 10n, packageId: 3n, evidenceReceiptId: 1n }), workflowKey: WF_UPSTREAM };
      }
      return makeState(id, id, { lastTransitionId: id * 10n, packageId: 1n, evidenceReceiptId: id });
    }
    if (fn === 'getEvidenceReference') {
      const id = args[0] as bigint;
      return { id, appId: APP_ID, workflowKey: id === 1n ? WF_UPSTREAM : WF_KEY, packageId: id === 1n ? 3n : 1n, commitment: COMMITMENT_A, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
    }
    if (fn === 'getRecognisedStateTransition') {
      return { id: 30n, recognisedStateId: 3n, governedObjectId: 3n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 2n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 3n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
    }
    if (fn === 'getRulePackageById') {
      const pkgId = args[0] as bigint;
      pkgQueries.push(pkgId);
      const workflowKey = pkgId === 2n ? WF_DECISION : pkgId === 3n ? WF_UPSTREAM : WF_KEY;
      return { packageId: pkgId, appId: APP_ID, workflowKey, modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash, version: pkgId, compatibilityKey: zeroHash, uri: `ava://pkg/${pkgId}`, authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: pkgId === 1n };
    }
    if (fn === 'getActivePackageId') {
      const wf = (args[1] as Hex).toLowerCase();
      activeQueries.push(wf);
      if (wf === WF_DECISION.toLowerCase()) return 4n;
      if (wf === WF_UPSTREAM.toLowerCase()) return 5n;
      return 1n;
    }
    throw new Error(`Unhandled fn: ${fn}`);
  });

  const expDelta = await explainRequestOnChain(delta.client, sdk, 1n);
  assert.equal(delta.waves.length, 9, `Expected 9 sequential read waves for 2-hop delta trace + fallback, got ${JSON.stringify(delta.waves)}`);
  assert.ok(delta.waves[2]!.includes('getDependencies'));
  assert.ok(delta.waves[2]!.includes('getRulePackageById'));
  assert.ok(delta.waves[2]!.includes('getActivePackageId'));
  assert.ok(delta.waves[4]!.includes('getDependencies') && delta.waves[4]!.includes('dependenciesCurrentBatch'));
  assert.ok(delta.waves[6]!.includes('getDependencies') && delta.waves[6]!.includes('dependenciesCurrentBatch'));
  assert.deepEqual(delta.waveCalls[7], [
    { fn: 'getRulePackageById', args: [2n] },
    { fn: 'getRulePackageById', args: [3n] },
    { fn: 'getActivePackageId', args: [APP_ID, WF_UPSTREAM] },
  ]);
  assert.deepEqual(delta.waveCalls[8], [
    { fn: 'getActivePackageId', args: [APP_ID, WF_DECISION] },
  ]);
  assert.deepEqual(depQueriesDelta, [3n, 2n, 1n]);
  assert.deepEqual(pkgQueries, [1n, 2n, 3n]);
  assert.deepEqual(activeQueries, [WF_KEY.toLowerCase(), WF_UPSTREAM.toLowerCase(), WF_DECISION.toLowerCase()]);
  assert.deepEqual(
    expDelta.upstreamDependencies.map(n => [n.depth, n.recognisedStateId, n.packageId, n.workflowKey]),
    [
      [1, '2', '1', WF_KEY],
      [2, '1', '3', WF_UPSTREAM],
    ],
  );
  assert.deepEqual(
    expDelta.rulePackages.map(p => [p.packageId, p.activePackageIdForWorkflow, p.superseded]),
    [
      ['1', '1', false],
      ['2', '4', true],
      ['3', '5', true],
    ],
  );

  // Although the package is already loaded, its workflow still needs an active-package lookup.
  const WF_PKG_OWN = keccak256(stringToHex('ava.explain.unit.wf-pkg-own'));
  const wfDelta = makeMulticallWaveClient((_to, fn, args) => {
    if (fn === 'DEPENDENCIES') return DEPS_ADDR;
    if (fn === 'CORRECTIONS') return CORR_ADDR;
    if (fn === 'EXECUTION') return EXEC_ADDR;
    if (fn === 'isSplit') return false;
    if (fn === 'decisionRequestIdByExecution') return 0n;
    if (fn === 'lastResolutionIdByRequest') return 0n;
    if (fn === 'getSupportWitness') return [];
    if (fn === 'getDependencies') return [];
    if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'getRequest') {
      return {
        id: 1n,
        input: { recognisedStateId: 1n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
        recognisedStateTransitionId: 10n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
        packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 1n,
        creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
        allocator: zeroAddress, allocatorRoleKey: zeroHash, allocatorAuthorityId: zeroHash,
        triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
        effectHash: zeroHash, createdAt: 100n, approvedAt: 0n, consumedAt: 0n, completedAt: 0n,
      };
    }
    if (fn === 'getSubject') {
      return { subjectId: AUTH_CREATOR, appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
    }
    if (fn === 'getRecognisedState') return makeState(1n, 1n, { lastTransitionId: 10n, evidenceReceiptId: 1n });
    if (fn === 'getEvidenceReference') {
      return { id: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
    }
    if (fn === 'getRecognisedStateTransition') {
      return { id: 10n, recognisedStateId: 1n, governedObjectId: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 1n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 1n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
    }
    if (fn === 'getRulePackageById') {
      return { packageId: 1n, appId: APP_ID, workflowKey: WF_PKG_OWN, modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash, version: 1n, compatibilityKey: zeroHash, uri: 'ava://pkg/1', authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: false };
    }
    if (fn === 'getActivePackageId') {
      const wf = (args[1] as Hex).toLowerCase();
      return wf === WF_PKG_OWN.toLowerCase() ? 7n : 1n;
    }
    throw new Error(`Unhandled fn: ${fn}`);
  });

  const expWfDelta = await explainRequestOnChain(wfDelta.client, sdk, 1n);
  assert.equal(wfDelta.waves.length, 4, `Expected 4 waves when prefetched package has unseen workflow, got ${JSON.stringify(wfDelta.waves)}`);
  assert.deepEqual(wfDelta.waveCalls[3], [{ fn: 'getActivePackageId', args: [APP_ID, WF_PKG_OWN] }]);
  assert.equal(expWfDelta.rulePackages.length, 1);
  assert.equal(expWfDelta.rulePackages[0]!.workflowKey, WF_PKG_OWN);
  assert.equal(expWfDelta.rulePackages[0]!.activePackageIdForWorkflow, '7');
  assert.equal(expWfDelta.rulePackages[0]!.superseded, true);

  // Report transition and dependency lookup errors before failures from package reads started early.
  const makeErrorPrecedenceClient = (mode: 'transition' | 'upstream') => makeMulticallWaveClient((_to, fn, args) => {
    if (fn === 'DEPENDENCIES') return DEPS_ADDR;
    if (fn === 'CORRECTIONS') return CORR_ADDR;
    if (fn === 'EXECUTION') return EXEC_ADDR;
    if (fn === 'isSplit') return false;
    if (fn === 'decisionRequestIdByExecution') return 0n;
    if (fn === 'lastResolutionIdByRequest') return 0n;
    if (fn === 'getSupportWitness') return [];
    if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'getRequest') {
      return {
        id: 1n,
        input: { recognisedStateId: 2n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
        recognisedStateTransitionId: 20n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
        packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 2n,
        creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
        allocator: zeroAddress, allocatorRoleKey: zeroHash, allocatorAuthorityId: zeroHash,
        triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
        effectHash: zeroHash, createdAt: 100n, approvedAt: 0n, consumedAt: 0n, completedAt: 0n,
      };
    }
    if (fn === 'getSubject') {
      return { subjectId: AUTH_CREATOR, appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
    }
    if (fn === 'getRecognisedState') {
      const id = args[0] as bigint;
      if (id === 1n && mode === 'upstream') revertWith('upstream_state_failed');
      return makeState(id, id, { lastTransitionId: id * 10n, evidenceReceiptId: id });
    }
    if (fn === 'getDependencies') {
      const objId = args[0] as bigint;
      return objId === 2n && mode === 'upstream' ? [{ recognisedStateId: 1n, transitionId: 10n }] : [];
    }
    if (fn === 'getEvidenceReference') {
      return { id: 2n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_B, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
    }
    if (fn === 'getRecognisedStateTransition') {
      if (mode === 'transition') revertWith('transition_failed');
      return { id: 20n, recognisedStateId: 2n, governedObjectId: 2n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 1n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 2n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
    }
    if (fn === 'getRulePackageById') revertWith('speculative_pkg_failed');
    if (fn === 'getActivePackageId') revertWith('speculative_active_pkg_failed');
    throw new Error(`Unhandled fn: ${fn}`);
  });

  await assert.rejects(
    () => explainRequestOnChain(makeErrorPrecedenceClient('transition').client, sdk, 1n),
    /transition_failed/,
  );
  await assert.rejects(
    () => explainRequestOnChain(makeErrorPrecedenceClient('upstream').client, sdk, 1n),
    /upstream_state_failed/,
  );
});

test('upstream traversal batches node details with the next dependency read and preserves error order', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES }, { multicallAddress: MULTICALL3_ADDR });
  const pinned = { blockHash: BLOCK_HASH, requireCanonical: true as const };

  const makeEvidence = (id: bigint, packageId = 1n) => ({
    id, appId: APP_ID, workflowKey: WF_KEY, packageId,
    commitment: id === 1n ? COMMITMENT_A : COMMITMENT_B,
    evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n,
    authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n,
  });

  // An object with no upstream dependencies needs one lookup.
  const zeroDep = makeMulticallWaveClient((_to, fn) => {
    if (fn === 'getDependencies') return [];
    throw new Error(`Unhandled fn: ${fn}`);
  });
  const res0 = await buildUpstreamDependencyTrace(zeroDep.client, sdk, [1n], { point: pinned, dependenciesAddress: DEPS_ADDR });
  assert.equal(zeroDep.waves.length, 1);
  assert.deepEqual(zeroDep.waves[0], ['getDependencies']);
  assert.deepEqual(res0.nodes, []);
  assert.equal(res0.truncated, false);
  assert.equal(res0.cycleDetected, false);

  // Read details for the first upstream state while checking for further dependencies.
  const oneHop = makeMulticallWaveClient((_to, fn, args) => {
    if (fn === 'getDependencies') return args[0] === 2n ? [{ recognisedStateId: 1n, transitionId: 1n }] : [];
    if (fn === 'getRecognisedState') return makeState(1n, 1n, { evidenceReceiptId: 1n });
    if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'getEvidenceReference') return makeEvidence(args[0] as bigint);
    if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
    throw new Error(`Unhandled fn: ${fn}`);
  });
  const res1 = await buildUpstreamDependencyTrace(oneHop.client, sdk, [2n], { point: pinned, dependenciesAddress: DEPS_ADDR });
  assert.equal(oneHop.waves.length, 3, `Expected 3 waves for 1-hop trace, got ${JSON.stringify(oneHop.waves)}`);
  assert.deepEqual(oneHop.waves[2], ['getDependencies', 'dependenciesCurrentBatch', 'getEvidenceReference', 'areEvidenceAvailableForPackages']);
  assert.equal(res1.nodes.length, 1);
  assert.equal(res1.nodes[0]!.sourceEligible, true);
  assert.equal(res1.nodes[0]!.evidenceCommitment, COMMITMENT_A);

  // Both states use the same evidence and package, so reuse the evidence and availability reads.
  const twoHop = makeMulticallWaveClient((_to, fn, args) => {
    if (fn === 'getDependencies') {
      const objId = args[0] as bigint;
      if (objId === 3n) return [{ recognisedStateId: 2n, transitionId: 2n }];
      if (objId === 2n) return [{ recognisedStateId: 1n, transitionId: 1n }];
      return [];
    }
    if (fn === 'getRecognisedState') {
      const id = args[0] as bigint;
      return makeState(id, id, { evidenceReceiptId: 1n, packageId: 1n });
    }
    if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'getEvidenceReference') return makeEvidence(args[0] as bigint);
    if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
    throw new Error(`Unhandled fn: ${fn}`);
  });
  const res2 = await buildUpstreamDependencyTrace(twoHop.client, sdk, [3n], { point: pinned, dependenciesAddress: DEPS_ADDR });
  assert.equal(twoHop.waves.length, 5, `Expected 5 waves for 2-hop trace, got ${JSON.stringify(twoHop.waves)}`);
  assert.deepEqual(twoHop.waves[2], ['getDependencies', 'dependenciesCurrentBatch', 'getEvidenceReference', 'areEvidenceAvailableForPackages']);
  assert.deepEqual(twoHop.waves[4], ['getDependencies', 'dependenciesCurrentBatch']);
  assert.deepEqual(res2.nodes.map(n => [n.depth, n.recognisedStateId, n.sourceEligible]), [[1, '2', true], [2, '1', true]]);

  // At the depth limit, check for omitted ancestors in the same batch as the last state details.
  const maxDepthProbe = makeMulticallWaveClient((_to, fn, args) => {
    if (fn === 'getDependencies') {
      const objId = args[0] as bigint;
      if (objId === 3n) return [{ recognisedStateId: 2n, transitionId: 2n }];
      if (objId === 2n) return [{ recognisedStateId: 1n, transitionId: 1n }];
      return [];
    }
    if (fn === 'getRecognisedState') {
      const id = args[0] as bigint;
      return makeState(id, id, { evidenceReceiptId: id, packageId: 1n });
    }
    if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'getEvidenceReference') return makeEvidence(args[0] as bigint);
    if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
    throw new Error(`Unhandled fn: ${fn}`);
  });
  const resMaxDepth = await buildUpstreamDependencyTrace(maxDepthProbe.client, sdk, [3n], {
    point: pinned,
    dependenciesAddress: DEPS_ADDR,
    maxDepth: 1,
  });
  assert.equal(maxDepthProbe.waves.length, 3, `Expected 3 waves for maxDepth=1 boundary probe, got ${JSON.stringify(maxDepthProbe.waves)}`);
  assert.deepEqual(maxDepthProbe.waves[2], ['getDependencies', 'dependenciesCurrentBatch', 'getEvidenceReference', 'areEvidenceAvailableForPackages']);
  assert.equal(resMaxDepth.truncated, true);
  assert.equal(resMaxDepth.nodes.length, 1);
  assert.equal(resMaxDepth.nodes[0]!.recognisedStateId, '2');
  assert.equal(resMaxDepth.nodes[0]!.evidenceCommitment, COMMITMENT_B);

  // The cycle returns to object 2. Finish checking that dependency and reuse the evidence already read.
  const cycleWave = makeMulticallWaveClient((_to, fn, args) => {
    if (fn === 'getDependencies') {
      const objId = args[0] as bigint;
      if (objId === 2n) return [{ recognisedStateId: 1n, transitionId: 1n }];
      if (objId === 1n) return [{ recognisedStateId: 2n, transitionId: 2n }];
      return [];
    }
    if (fn === 'getRecognisedState') {
      const id = args[0] as bigint;
      return makeState(id, id, { evidenceReceiptId: 1n, packageId: 1n });
    }
    if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => false);
    if (fn === 'getEvidenceReference') return makeEvidence(args[0] as bigint);
    if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
    throw new Error(`Unhandled fn: ${fn}`);
  });
  const resCycle = await buildUpstreamDependencyTrace(cycleWave.client, sdk, [2n], { point: pinned, dependenciesAddress: DEPS_ADDR });
  assert.equal(cycleWave.waves.length, 5, `Expected 5 waves for cycle trace, got ${JSON.stringify(cycleWave.waves)}`);
  assert.deepEqual(cycleWave.waves[2], ['getDependencies', 'dependenciesCurrentBatch', 'getEvidenceReference', 'areEvidenceAvailableForPackages']);
  assert.deepEqual(cycleWave.waves[4], ['dependenciesCurrentBatch']);
  assert.deepEqual(cycleWave.waveCalls[4], [{ fn: 'dependenciesCurrentBatch', args: [[2n]] }]);
  assert.equal(resCycle.cycleDetected, true);
  assert.equal(resCycle.truncated, false);
  assert.deepEqual(resCycle.nodes.map(n => [n.depth, n.recognisedStateId, n.dependenciesCurrent]), [[1, '1', false], [2, '2', false]]);

  // Report traversal errors before failures in supporting evidence reads.
  const makeHydrationPrecedenceClient = (mode: 'deps' | 'state') => makeMulticallWaveClient((_to, fn, args) => {
    if (fn === 'getDependencies') {
      const objId = args[0] as bigint;
      if (objId === 3n) return [{ recognisedStateId: 2n, transitionId: 2n }];
      if (objId === 2n) {
        if (mode === 'deps') revertWith('depth2_deps_failed');
        return [{ recognisedStateId: 1n, transitionId: 1n }];
      }
      return [];
    }
    if (fn === 'getRecognisedState') {
      const id = args[0] as bigint;
      if (id === 1n && mode === 'state') revertWith('depth2_state_failed');
      return makeState(id, id, { evidenceReceiptId: id, packageId: 1n });
    }
    if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'getEvidenceReference') revertWith('depth1_evidence_failed');
    if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
    throw new Error(`Unhandled fn: ${fn}`);
  });

  await assert.rejects(
    () => buildUpstreamDependencyTrace(makeHydrationPrecedenceClient('deps').client, sdk, [3n], {
      point: pinned,
      dependenciesAddress: DEPS_ADDR,
    }),
    /depth2_deps_failed/,
  );
  await assert.rejects(
    () => buildUpstreamDependencyTrace(makeHydrationPrecedenceClient('state').client, sdk, [3n], {
      point: pinned,
      dependenciesAddress: DEPS_ADDR,
    }),
    /depth2_state_failed/,
  );

  // Supply the decision request ID to the asynchronous mandate lookup.
  let observedDecisionRequestId: bigint | undefined;
  const asyncDelClient = makeMulticallWaveClient((_to, fn, args) => {
    if (fn === 'DEPENDENCIES') return DEPS_ADDR;
    if (fn === 'CORRECTIONS') return CORR_ADDR;
    if (fn === 'EXECUTION') return EXEC_ADDR;
    if (fn === 'isSplit') return false;
    if (fn === 'decisionRequestIdByExecution') return 77n;
    if (fn === 'lastResolutionIdByRequest') return 0n;
    if (fn === 'getSupportWitness') return [];
    if (fn === 'getDependencies') return [];
    if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'getRequest') {
      return {
        id: 1n,
        input: { recognisedStateId: 1n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
        recognisedStateTransitionId: 10n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
        packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 1n,
        creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
        allocator: zeroAddress, allocatorRoleKey: zeroHash, allocatorAuthorityId: zeroHash,
        triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
        effectHash: zeroHash, createdAt: 100n, approvedAt: 0n, consumedAt: 0n, completedAt: 0n,
      };
    }
    if (fn === 'getSubject') {
      return { subjectId: AUTH_CREATOR, appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
    }
    if (fn === 'getRecognisedState') return makeState(1n, 1n, { lastTransitionId: 10n, evidenceReceiptId: 1n });
    if (fn === 'getEvidenceReference') return makeEvidence(1n);
    if (fn === 'getRecognisedStateTransition') {
      return { id: 10n, recognisedStateId: 1n, governedObjectId: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 1n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 1n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
    }
    if (fn === 'getRulePackageById') {
      return { packageId: 1n, appId: APP_ID, workflowKey: WF_KEY, modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash, version: 1n, compatibilityKey: zeroHash, uri: 'ava://pkg/1', authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: true };
    }
    if (fn === 'getActivePackageId') return 1n;
    throw new Error(`Unhandled fn: ${fn}`);
  });
  const asyncExp = await explainRequestOnChain(asyncDelClient.client, sdk, 1n, {
    supplemental: {
      resolveDelegationMandates: async params => {
        observedDecisionRequestId = params.decisionRequestId;
        await Promise.resolve();
        return { limitations: ['async-delegation-hook-ran'] };
      },
    },
  });
  assert.equal(observedDecisionRequestId, 77n);
  assert.ok(asyncExp.limitations.includes('async-delegation-hook-ran'));
});

test('a pinned read skips the initial block lookup but still detects a reorg after the read', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES }, { multicallAddress: MULTICALL3_ADDR });
  const pinnedPoint = { blockHash: BLOCK_HASH, requireCanonical: true as const };
  const reorgedHash = keccak256(stringToHex('ava.explain.block.100.reorged'));

  const dummyClient = makeMockClient(() => { throw new Error('should not issue RPC call'); });
  await assert.rejects(
    () => explainRequestOnChain(dummyClient, sdk, 1n, { pinnedBlockNumber: 100n }),
    (err: unknown) => err instanceof TypeError && /pinnedBlockNumber requires a canonical blockHash point/.test(err.message),
  );
  await assert.rejects(
    () => explainRequestOnChain(dummyClient, sdk, 1n, { point: 100n, pinnedBlockNumber: 100n }),
    (err: unknown) => err instanceof TypeError && /pinnedBlockNumber requires a canonical blockHash point/.test(err.message),
  );
  await assert.rejects(
    () => explainRequestOnChain(dummyClient, sdk, 1n, { point: pinnedPoint, pinnedBlockNumber: -1n }),
    (err: unknown) => err instanceof TypeError && /Invalid pinnedBlockNumber/.test(err.message),
  );

  const makePinnedClient = (postReadHash: Hex) => {
    let blockByHashCalls = 0;
    let blockByNumberCalls = 0;
    let wave1SeenBeforeAnyGetBlock = false;
    let ethCallCount = 0;

    const onCall = (_to: Address, fn: string, args: readonly unknown[]) => {
      if (fn === 'DEPENDENCIES') return DEPS_ADDR;
      if (fn === 'CORRECTIONS') return CORR_ADDR;
      if (fn === 'EXECUTION') return EXEC_ADDR;
      if (fn === 'isSplit') return false;
      if (fn === 'decisionRequestIdByExecution') return 0n;
      if (fn === 'lastResolutionIdByRequest') return 0n;
      if (fn === 'getSupportWitness') return [];
      if (fn === 'getDependencies') return [];
      if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
      if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
      if (fn === 'getRequest') {
        return {
          id: 1n,
          input: { recognisedStateId: 1n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
          recognisedStateTransitionId: 10n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
          packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 1n,
          creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
          allocator: zeroAddress, allocatorRoleKey: zeroHash, allocatorAuthorityId: zeroHash,
          triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
          effectHash: zeroHash, createdAt: 100n, approvedAt: 0n, consumedAt: 0n, completedAt: 0n,
        };
      }
      if (fn === 'getSubject') {
        return { subjectId: AUTH_CREATOR, appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
      }
      if (fn === 'getRecognisedState') return makeState(1n, 1n, { lastTransitionId: 10n, evidenceReceiptId: 1n });
      if (fn === 'getEvidenceReference') {
        return { id: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
      }
      if (fn === 'getRecognisedStateTransition') {
        return { id: 10n, recognisedStateId: 1n, governedObjectId: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 1n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 1n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
      }
      if (fn === 'getRulePackageById') {
        return { packageId: 1n, appId: APP_ID, workflowKey: WF_KEY, modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash, version: 1n, compatibilityKey: zeroHash, uri: 'ava://pkg/1', authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: true };
      }
      if (fn === 'getActivePackageId') return 1n;
      throw new Error(`Unhandled fn: ${fn}`);
    };

    const client = createPublicClient({
      cacheTime: 0,
      transport: custom({
        async request({ method, params }) {
          if (method === 'eth_chainId') return '0x7a69';
          if (method === 'eth_getBlockByHash') {
            blockByHashCalls += 1;
            return { number: '0x64', hash: BLOCK_HASH, parentHash: zeroHash, timestamp: '0x65f00000', transactions: [] };
          }
          if (method === 'eth_getBlockByNumber') {
            blockByNumberCalls += 1;
            const isPostRead = ethCallCount > 0;
            return {
              number: '0x64',
              hash: isPostRead ? postReadHash : BLOCK_HASH,
              parentHash: zeroHash,
              timestamp: '0x65f00000',
              transactions: [],
            };
          }
          if (method === 'eth_call') {
            if (ethCallCount === 0 && blockByHashCalls === 0 && blockByNumberCalls === 0) {
              wave1SeenBeforeAnyGetBlock = true;
            }
            ethCallCount += 1;
            const [callObj] = params as [{ to: Address; data: Hex }];
            if (callObj.to.toLowerCase() === MULTICALL3_ADDR) {
              const decodedMc = decodeFunctionData({ abi: multicall3MockAbi, data: callObj.data });
              const results = decodedMc.args[0].map(({ target, callData }) => {
                const inner = decodeFunctionData({ abi: mockAbi, data: callData });
                const result = onCall(target.toLowerCase() as Address, inner.functionName, inner.args ?? []);
                return {
                  success: true,
                  returnData: encodeFunctionResult({
                    abi: mockAbi,
                    functionName: inner.functionName as never,
                    result: result as never,
                  }),
                };
              });
              return encodeFunctionResult({ abi: multicall3MockAbi, functionName: 'aggregate3', result: results });
            }
            const decoded = decodeFunctionData({ abi: mockAbi, data: callObj.data });
            const result = onCall(callObj.to.toLowerCase() as Address, decoded.functionName, decoded.args ?? []);
            return encodeFunctionResult({ abi: mockAbi, functionName: decoded.functionName as never, result: result as never });
          }
          throw new Error(`Unexpected mock RPC method: ${method}`);
        },
      }, { retryCount: 0 }),
    });

    return {
      client,
      stats: () => ({ blockByHashCalls, blockByNumberCalls, wave1SeenBeforeAnyGetBlock }),
    };
  };

  // A supplied block number skips the initial lookup. Recheck the block after reading the request.
  const ok = makePinnedClient(BLOCK_HASH);
  const exp = await explainRequestOnChain(ok.client, sdk, 1n, { point: pinnedPoint, pinnedBlockNumber: 100n });
  assert.deepEqual(exp.readBlock, { blockNumber: '100', blockHash: BLOCK_HASH });
  assert.deepEqual(ok.stats(), {
    blockByHashCalls: 0,
    blockByNumberCalls: 1,
    wave1SeenBeforeAnyGetBlock: true,
  });

  // The post-read check still detects a replaced block.
  const reorg = makePinnedClient(reorgedHash);
  await assert.rejects(
    () => explainRequestOnChain(reorg.client, sdk, 1n, { point: pinnedPoint, pinnedBlockNumber: 100n }),
    (err: unknown) => err instanceof CanonicalSnapshotChanged && err instanceof AvaReadError,
  );
  assert.deepEqual(reorg.stats(), {
    blockByHashCalls: 0,
    blockByNumberCalls: 1,
    wave1SeenBeforeAnyGetBlock: true,
  });

  // Given only a hash, look up the block and verify its canonicality before and after reading.
  const standalone = makePinnedClient(BLOCK_HASH);
  await explainRequestOnChain(standalone.client, sdk, 1n, { point: pinnedPoint });
  assert.deepEqual(standalone.stats(), {
    blockByHashCalls: 1,
    blockByNumberCalls: 2,
    wave1SeenBeforeAnyGetBlock: false,
  });
});

test('a pinned request read distinguishes a changed snapshot from an RPC failure without reporting a missing request', async () => {
  const sdkDirect = new AvaSdk({ chainId: 31337, addresses: ADDRESSES });
  const sdkMulticall = new AvaSdk({ chainId: 31337, addresses: ADDRESSES }, { multicallAddress: MULTICALL3_ADDR });
  const pinnedPoint = { blockHash: BLOCK_HASH, requireCanonical: true as const };
  const reorgedHash = keccak256(stringToHex('ava.explain.block.100.reorged'));

  const makeFailureClient = (scenario: {
    readonly ethCallMode: 'rpc-block-not-found' | 'root-revert';
    readonly postBlockMode: 'reorged' | 'canonical' | 'outage' | 'null' | 'wrong-height';
  }) => {
    let blockByHashCalls = 0;
    let blockByNumberCalls = 0;
    let startedRead = false;
    const client = createPublicClient({
      cacheTime: 0,
      transport: custom({
        async request({ method, params }) {
          if (method === 'eth_chainId') return '0x7a69';
          if (method === 'eth_getBlockByHash') {
            blockByHashCalls += 1;
            return { number: '0x64', hash: BLOCK_HASH, parentHash: zeroHash, timestamp: '0x65f00000', transactions: [] };
          }
          if (method === 'eth_getBlockByNumber') {
            blockByNumberCalls += 1;
            if (!startedRead) {
              return { number: '0x64', hash: BLOCK_HASH, parentHash: zeroHash, timestamp: '0x65f00000', transactions: [] };
            }
            if (scenario.postBlockMode === 'outage') throw new Error('node_outage_getBlock');
            return {
              number: scenario.postBlockMode === 'wrong-height' ? '0x63' : '0x64',
              hash: scenario.postBlockMode === 'null'
                ? null
                : scenario.postBlockMode === 'reorged'
                  ? reorgedHash
                  : BLOCK_HASH,
              parentHash: zeroHash,
              timestamp: '0x65f00000',
              transactions: [],
            };
          }
          if (method === 'eth_call') {
            startedRead = true;
            if (scenario.ethCallMode === 'rpc-block-not-found') {
              // Viem wraps RPC error -32603 as a revert. Treat it as a read failure.
              throw Object.assign(new Error('header not found'), { code: -32603 });
            }
            const [callObj] = params as [{ to: Address; data: Hex }];
            if (callObj.to.toLowerCase() === MULTICALL3_ADDR) {
              const decodedMc = decodeFunctionData({ abi: multicall3MockAbi, data: callObj.data });
              const results = decodedMc.args[0].map(({ callData }) => {
                const inner = decodeFunctionData({ abi: mockAbi, data: callData });
                if (inner.functionName === 'getRequest') {
                  return {
                    success: false,
                    returnData: encodeErrorResult({ abi: revertErrorAbi, errorName: 'Error', args: ['UnknownReference'] }),
                  };
                }
                const val = inner.functionName === 'DEPENDENCIES' ? DEPS_ADDR
                  : inner.functionName === 'CORRECTIONS' ? CORR_ADDR
                    : inner.functionName === 'EXECUTION' ? EXEC_ADDR
                      : inner.functionName === 'getSupportWitness' ? []
                        : 0n;
                return {
                  success: true,
                  returnData: encodeFunctionResult({ abi: mockAbi, functionName: inner.functionName as never, result: val as never }),
                };
              });
              return encodeFunctionResult({ abi: multicall3MockAbi, functionName: 'aggregate3', result: results });
            }
            const decoded = decodeFunctionData({ abi: mockAbi, data: callObj.data });
            if (decoded.functionName === 'getRequest') revertWith('UnknownReference');
            const val = decoded.functionName === 'DEPENDENCIES' ? DEPS_ADDR
              : decoded.functionName === 'CORRECTIONS' ? CORR_ADDR
                : decoded.functionName === 'EXECUTION' ? EXEC_ADDR
                  : decoded.functionName === 'getSupportWitness' ? []
                    : 0n;
            return encodeFunctionResult({ abi: mockAbi, functionName: decoded.functionName as never, result: val as never });
          }
          throw new Error(`Unexpected mock RPC method: ${method}`);
        },
      }, { retryCount: 0 }),
    });
    return { client, stats: () => ({ blockByHashCalls, blockByNumberCalls }) };
  };

  for (const sdk of [sdkDirect, sdkMulticall]) {
    // An RPC error on a block that has been replaced yields CanonicalSnapshotChanged.
    const reorgRpc = makeFailureClient({ ethCallMode: 'rpc-block-not-found', postBlockMode: 'reorged' });
    await assert.rejects(
      () => explainRequestOnChain(reorgRpc.client, sdk, 1n, { point: pinnedPoint, pinnedBlockNumber: 100n }),
      (err: unknown) => err instanceof CanonicalSnapshotChanged && !(err instanceof ExplainTargetNotFoundError),
    );
    assert.deepEqual(reorgRpc.stats(), { blockByHashCalls: 0, blockByNumberCalls: 1 });

    // A root lookup revert on a replaced block also yields CanonicalSnapshotChanged.
    const reorgRevert = makeFailureClient({ ethCallMode: 'root-revert', postBlockMode: 'reorged' });
    await assert.rejects(
      () => explainRequestOnChain(reorgRevert.client, sdk, 1n, { point: pinnedPoint, pinnedBlockNumber: 100n }),
      (err: unknown) => err instanceof CanonicalSnapshotChanged && !(err instanceof ExplainTargetNotFoundError),
    );
    assert.deepEqual(reorgRevert.stats(), { blockByHashCalls: 0, blockByNumberCalls: 1 });

    // A canonical block with unavailable historical data yields AvaReadError.
    const canonicalRpc = makeFailureClient({ ethCallMode: 'rpc-block-not-found', postBlockMode: 'canonical' });
    await assert.rejects(
      () => explainRequestOnChain(canonicalRpc.client, sdk, 1n, { point: pinnedPoint, pinnedBlockNumber: 100n }),
      (err: unknown) => err instanceof Error && !(err instanceof ExplainTargetNotFoundError) && !(err instanceof CanonicalSnapshotChanged),
    );
    assert.deepEqual(canonicalRpc.stats(), { blockByHashCalls: 0, blockByNumberCalls: 1 });

    // Failure to recheck the block after a root lookup revert yields AvaReadError.
    for (const postBlockMode of ['outage', 'null'] as const) {
      const outage = makeFailureClient({ ethCallMode: 'root-revert', postBlockMode });
      await assert.rejects(
        () => explainRequestOnChain(outage.client, sdk, 1n, { point: pinnedPoint, pinnedBlockNumber: 100n }),
        (err: unknown) => err instanceof AvaReadError && !(err instanceof ExplainTargetNotFoundError),
      );
      assert.deepEqual(outage.stats(), { blockByHashCalls: 0, blockByNumberCalls: 1 });
    }

    // A missing request at a verified canonical block yields ExplainTargetNotFoundError.
    const genuine404 = makeFailureClient({ ethCallMode: 'root-revert', postBlockMode: 'canonical' });
    await assert.rejects(
      () => explainRequestOnChain(genuine404.client, sdk, 999n, { point: pinnedPoint, pinnedBlockNumber: 100n }),
      (err: unknown) => err instanceof ExplainTargetNotFoundError && err.kind === 'request' && err.id === 999n,
    );
    assert.deepEqual(genuine404.stats(), { blockByHashCalls: 0, blockByNumberCalls: 1 });

    // The latest-block (unpinned) path also classifies mid-read RPC reorgs as CanonicalSnapshotChanged.
    const latestReorgRpc = makeFailureClient({ ethCallMode: 'rpc-block-not-found', postBlockMode: 'reorged' });
    await assert.rejects(
      () => explainRequestOnChain(latestReorgRpc.client, sdk, 1n),
      (err: unknown) => err instanceof CanonicalSnapshotChanged && !(err instanceof ExplainTargetNotFoundError),
    );
    assert.deepEqual(latestReorgRpc.stats(), { blockByHashCalls: 0, blockByNumberCalls: 2 });

    const latestCanonicalRpc = makeFailureClient({ ethCallMode: 'rpc-block-not-found', postBlockMode: 'canonical' });
    await assert.rejects(
      () => explainRequestOnChain(latestCanonicalRpc.client, sdk, 1n),
      (err: unknown) => err instanceof Error && !(err instanceof ExplainTargetNotFoundError) && !(err instanceof CanonicalSnapshotChanged),
    );
    assert.deepEqual(latestCanonicalRpc.stats(), { blockByHashCalls: 0, blockByNumberCalls: 2 });

    // The latest-block path must also verify the root lookup against the canonical height.
    const latestReorg = makeFailureClient({ ethCallMode: 'root-revert', postBlockMode: 'reorged' });
    await assert.rejects(
      () => explainRequestOnChain(latestReorg.client, sdk, 1n),
      (err: unknown) => err instanceof CanonicalSnapshotChanged,
    );
    assert.deepEqual(latestReorg.stats(), { blockByHashCalls: 0, blockByNumberCalls: 2 });
    for (const postBlockMode of ['outage', 'null', 'wrong-height'] as const) {
      const unavailable = makeFailureClient({ ethCallMode: 'root-revert', postBlockMode });
      await assert.rejects(() => explainRequestOnChain(unavailable.client, sdk, 1n), { code: 'read_unavailable' });
    }
    const latestMissing = makeFailureClient({ ethCallMode: 'root-revert', postBlockMode: 'canonical' });
    await assert.rejects(
      () => explainRequestOnChain(latestMissing.client, sdk, 999n),
      (err: unknown) => err instanceof ExplainTargetNotFoundError && err.kind === 'request' && err.id === 999n,
    );
  }
});

test('explainRequestOnChain overlaps and drains independent challenge and supplemental reads', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES }, { multicallAddress: MULTICALL3_ADDR });
  const pinnedPoint = { blockHash: BLOCK_HASH, requireCanonical: true as const };
  const drainAbi = parseAbi([
    'function getChallenge(uint256 id) view returns ((uint256,bytes32,bytes32,uint256,uint256,uint256,uint256,uint256,bytes32,uint256,uint256,uint8,uint256,uint256,uint256,uint256,uint8,uint8,uint256,address,uint64,uint256))',
    'function correctionReviewCaseIdByChallenge(uint256 id) view returns (uint256)',
  ]);
  const combinedAbi = [...mockAbi, ...drainAbi] as const;

  const unhandled: unknown[] = [];
  const onUnhandled = (reason: unknown) => { unhandled.push(reason); };
  process.on('unhandledRejection', onUnhandled);
  try {
    const runScenario = async (mode:
      'wave2-fails-slow-known' | 'wave4-known-fails-slow-siblings' | 'async-delegation' | 'async-delegation-rejects',
    ) => {
      const asyncDelegation = mode === 'async-delegation' || mode === 'async-delegation-rejects';
      let inFlightRpcCount = 0;
      let slowChallengeCalls = 0;
      let slowExtraCalls = 0;
      let slowDeltaPkgCalls = 0;
      let challengeStarted = false;

      const makeChallengeTuple = (id: bigint) => [
        id, APP_ID, WF_KEY, 1n, 1n, 0n, 10n, 1n, AUTH_CREATOR, 1n,
        0n, 0, 0n, 0n, 0n, 0n, 1, 0, 0n, CREATOR_ADDR, 100n, 0n,
      ] as const;

      const onCall = (_to: Address, fn: string, args: readonly unknown[]): unknown => {
        if (fn === 'DEPENDENCIES') return DEPS_ADDR;
        if (fn === 'CORRECTIONS') return CORR_ADDR;
        if (fn === 'EXECUTION') return EXEC_ADDR;
        if (fn === 'isSplit') return false;
        if (fn === 'decisionRequestIdByExecution') return 0n;
        if (fn === 'lastResolutionIdByRequest') return 0n;
        if (fn === 'getSupportWitness') return [];
        if (fn === 'getDependencies') {
          const objId = args[0] as bigint;
          return mode === 'wave4-known-fails-slow-siblings' && objId === 2n
            ? [{ recognisedStateId: 1n, transitionId: 10n }]
            : [];
        }
        if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
        if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
        if (fn === 'getRequest') {
          const primaryStateId = mode === 'wave4-known-fails-slow-siblings' ? 2n : 1n;
          return {
            id: 1n,
            input: { recognisedStateId: primaryStateId, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
            recognisedStateTransitionId: primaryStateId * 10n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
            packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 1n,
            creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
            allocator: zeroAddress, allocatorRoleKey: zeroHash, allocatorAuthorityId: zeroHash,
            triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
            effectHash: zeroHash, createdAt: 100n, approvedAt: 0n, consumedAt: 0n, completedAt: 0n,
          };
        }
        if (fn === 'getSubject') {
          return { subjectId: AUTH_CREATOR, appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
        }
        if (fn === 'getRecognisedState') {
          const id = args[0] as bigint;
          return makeState(id, id, {
            lastTransitionId: id * 10n,
            evidenceReceiptId: 1n,
            packageId: mode === 'wave4-known-fails-slow-siblings' && id === 1n ? 2n : 1n,
          });
        }
        if (fn === 'getEvidenceReference') {
          return { id: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
        }
        if (fn === 'getRecognisedStateTransition') {
          const id = args[0] as bigint;
          return { id, recognisedStateId: 2n, governedObjectId: 2n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 1n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 1n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
        }
        if (fn === 'getRulePackageById') {
          const pkgId = args[0] as bigint;
          return { packageId: pkgId, appId: APP_ID, workflowKey: WF_KEY, modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash, version: pkgId, compatibilityKey: zeroHash, uri: `ava://pkg/${pkgId}`, authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: true };
        }
        if (fn === 'getActivePackageId') return 1n;
        if (fn === 'getChallenge') return makeChallengeTuple(args[0] as bigint);
        if (fn === 'correctionReviewCaseIdByChallenge') return 0n;
        throw new Error(`Unhandled fn: ${fn}`);
      };

      const client = createPublicClient({
        cacheTime: 0,
        transport: custom({
          async request({ method, params }) {
            inFlightRpcCount += 1;
            try {
              if (method === 'eth_chainId') return '0x7a69';
              if (method === 'eth_getBlockByNumber' || method === 'eth_getBlockByHash') {
                return { number: '0x64', hash: BLOCK_HASH, parentHash: zeroHash, timestamp: '0x65f00000', transactions: [] };
              }
              if (method === 'eth_call') {
                const [callObj] = params as [{ to: Address; data: Hex }];
                if (callObj.to.toLowerCase() === MULTICALL3_ADDR) {
                  const decodedMc = decodeFunctionData({ abi: multicall3MockAbi, data: callObj.data });
                  const innerCalls = decodedMc.args[0].map(({ target, callData }) => {
                    const inner = decodeFunctionData({ abi: combinedAbi, data: callData });
                    return { target: target.toLowerCase() as Address, fn: inner.functionName, args: inner.args ?? [] };
                  });
                  const fnNames = innerCalls.map(c => c.fn);
                  if (mode === 'wave2-fails-slow-known' && fnNames.includes('isSplit')) {
                    await delay(2);
                    throw new Error('wave2_early_rpc_failure');
                  }
                  if (fnNames.includes('getChallenge')) {
                    const challengeId = innerCalls.find(c => c.fn === 'getChallenge')!.args[0] as bigint;
                    if (challengeId === 11n) {
                      slowChallengeCalls += 1;
                      challengeStarted = true;
                      if (mode !== 'wave4-known-fails-slow-siblings') {
                        await delay(25);
                      } else {
                        await delay(1);
                        throw new Error('known_challenges_fast_failure');
                      }
                    } else if (challengeId === 22n) {
                      slowExtraCalls += 1;
                      await delay(25);
                    }
                  }
                  const results = innerCalls.map(c => ({
                    success: true,
                    returnData: encodeFunctionResult({
                      abi: combinedAbi,
                      functionName: c.fn as never,
                      result: onCall(c.target, c.fn, c.args) as never,
                    }),
                  }));
                  return encodeFunctionResult({ abi: multicall3MockAbi, functionName: 'aggregate3', result: results });
                }
                const decoded = decodeFunctionData({ abi: combinedAbi, data: callObj.data });
                const args = decoded.args ?? [];
                if (mode === 'wave2-fails-slow-known' && decoded.functionName === 'isSplit') {
                  await delay(2);
                  throw new Error('wave2_early_rpc_failure');
                }
                if (decoded.functionName === 'getChallenge') {
                  if (args[0] === 11n) {
                    slowChallengeCalls += 1;
                    if (mode === 'wave2-fails-slow-known') await delay(25);
                    else { await delay(1); throw new Error('known_challenges_fast_failure'); }
                  } else if (args[0] === 22n) {
                    slowExtraCalls += 1;
                    await delay(25);
                  }
                }
                if (mode === 'wave4-known-fails-slow-siblings' && decoded.functionName === 'getRulePackageById' && args[0] === 2n) {
                  slowDeltaPkgCalls += 1;
                  await delay(25);
                }
                return encodeFunctionResult({
                  abi: combinedAbi,
                  functionName: decoded.functionName as never,
                  result: onCall(callObj.to.toLowerCase() as Address, decoded.functionName, args) as never,
                });
              }
              throw new Error(`Unexpected method: ${method}`);
            } finally {
              inFlightRpcCount -= 1;
            }
          },
        }, { retryCount: 0 }),
      });

      const explain = () => explainRequestOnChain(client, sdk, 1n, {
        point: pinnedPoint,
        pinnedBlockNumber: 100n,
        supplemental: {
          resolveStateHistory: stateIds => ({
            coreChallengeIds: stateIds.includes(1n) && mode === 'wave4-known-fails-slow-siblings' ? [22n] : [11n],
          }),
          ...(asyncDelegation ? {
            async resolveDelegationMandates() {
              await setImmediate();
              assert.equal(challengeStarted, true, 'known challenges can start before the optional delegation resolver finishes');
              if (mode === 'async-delegation-rejects') throw new Error('delegation_resolver_failed');
              return { limitations: ['resolved-delegation'] };
            },
          } : {}),
        },
      });
      if (mode === 'async-delegation') {
        const explanation = await explain();
        assert.ok(explanation.limitations.includes('resolved-delegation'));
        assert.equal(slowChallengeCalls, 1);
      } else if (mode === 'async-delegation-rejects') {
        await assert.rejects(explain, /delegation_resolver_failed/);
      } else {
        await assert.rejects(
          explain,
          mode === 'wave2-fails-slow-known' ? /wave2_early_rpc_failure/ : /known_challenges_fast_failure/,
        );
      }
      assert.equal(inFlightRpcCount, 0, `${mode}: all launched RPCs must settle before the explanation settles`);
      assert.ok(slowChallengeCalls >= 1, `${mode}: knownChallengesPromise must have launched`);
      if (mode === 'wave4-known-fails-slow-siblings') {
        assert.ok(slowExtraCalls >= 1, 'extraChallenges must have launched');
        assert.ok(slowDeltaPkgCalls >= 1, 'delta rule package load must have launched');
      }
    };

    await runScenario('async-delegation');
    await runScenario('async-delegation-rejects');
    await runScenario('wave2-fails-slow-known');
    await runScenario('wave4-known-fails-slow-siblings');
    assert.deepEqual(unhandled, [], 'expected zero unhandled rejections while draining');
  } finally {
    process.off('unhandledRejection', onUnhandled);
  }
});

test('readContractsCanonical fallback drains all sibling readSingle RPCs and preserves call-order error precedence', async () => {
  const pinnedPoint = { blockHash: BLOCK_HASH, requireCanonical: true as const };
  const unhandled: unknown[] = [];
  const onUnhandled = (reason: unknown) => { unhandled.push(reason); };
  process.on('unhandledRejection', onUnhandled);

  const runCase = async (mode: 'fast-second-slow-siblings' | 'slow-first-fast-second') => {
    let inFlight = 0;
    let launched = 0;
    const client = createPublicClient({
      cacheTime: 0,
      transport: custom({
        async request({ method, params }) {
          assert.equal(method, 'eth_call');
          inFlight += 1;
          launched += 1;
          try {
            const [callObj] = params as [{ to: Address; data: Hex }];
            const decoded = decodeFunctionData({ abi: mockAbi, data: callObj.data });
            assert.equal(decoded.functionName, 'getDependencies');
            const objId = decoded.args![0] as bigint;
            if (mode === 'fast-second-slow-siblings') {
              if (objId === 1n) {
                await delay(25);
                return encodeFunctionResult({ abi: mockAbi, functionName: 'getDependencies', result: [] });
              }
              if (objId === 2n) {
                await delay(2);
                throw new Error('fallback_call1_failure');
              }
              await delay(20);
              throw new Error('fallback_call2_failure');
            }
            if (objId === 1n) {
              await delay(20);
              throw new Error('fallback_call0_slow_failure');
            }
            await delay(2);
            throw new Error('fallback_call1_fast_failure');
          } finally {
            inFlight -= 1;
          }
        },
      }, { retryCount: 0 }),
    });

    const calls = (mode === 'fast-second-slow-siblings' ? [1n, 2n, 3n] : [1n, 2n]).map(id => ({
      address: DEPS_ADDR,
      abi: mockAbi,
      functionName: 'getDependencies',
      args: [id],
    }));

    await assert.rejects(
      () => readContractsCanonical(client, calls, pinnedPoint),
      mode === 'fast-second-slow-siblings' ? /fallback_call1_failure/ : /fallback_call0_slow_failure/,
    );
    assert.equal(launched, calls.length, `${mode}: all fallback calls must have launched`);
    assert.equal(inFlight, 0, `${mode}: all sibling readSingle RPCs must drain before rejection`);
  };

  try {
    await runCase('fast-second-slow-siblings');
    await runCase('slow-first-fast-second');
    assert.deepEqual(unhandled, [], 'expected zero unhandled rejections in readContractsCanonical fallback');
  } finally {
    process.off('unhandledRejection', onUnhandled);
  }
});

test('explain regressions: verifies chainId, matches extensions deployment, and avoids boundary truncation false-positives', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES });
  const pinnedPoint = { blockHash: BLOCK_HASH, requireCanonical: true as const };

  // 1. Mismatched options.extensions deployment fails before issuing any RPC.
  let rpcCount = 0;
  const zeroRpcClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      async request() {
        rpcCount += 1;
        throw new Error('Unexpected RPC on mismatched extensions');
      },
    }, { retryCount: 0 }),
  });
  const delegationAddr = '0x0000000000000000000000000000000000000013' as Address;
  const wrongChainExt = new AvaExtensions(new AvaSdk({ chainId: 1, addresses: ADDRESSES }), { delegation: delegationAddr });
  const wrongKernelExt = new AvaExtensions(
    new AvaSdk({ chainId: 31337, addresses: { ...ADDRESSES, kernel: '0x00000000000000000000000000000000000000ff' } }),
    { delegation: delegationAddr },
  );
  await assert.rejects(
    () => explainRequestOnChain(zeroRpcClient, sdk, 1n, { extensions: wrongChainExt }),
    /extensions deployment does not match/i,
  );
  await assert.rejects(
    () => explainRequestOnChain(zeroRpcClient, sdk, 1n, { extensions: wrongKernelExt }),
    /extensions deployment does not match/i,
  );
  assert.equal(rpcCount, 0);

  // 2. Wrong eth_chainId is rejected with AvaReadError by both explainRequestOnChain and buildUpstreamDependencyTrace.
  const wrongChainClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      async request({ method, params }) {
        if (method === 'eth_chainId') return '0x1';
        if (method === 'eth_getBlockByNumber' || method === 'eth_getBlockByHash') {
          return { number: '0x64', hash: BLOCK_HASH, parentHash: zeroHash, timestamp: '0x65f00000', transactions: [] };
        }
        if (method === 'eth_call') {
          const [callObj] = params as [{ to: Address; data: Hex }];
          const decoded = decodeFunctionData({ abi: mockAbi, data: callObj.data });
          if (decoded.functionName === 'DEPENDENCIES') return encodeFunctionResult({ abi: mockAbi, functionName: 'DEPENDENCIES', result: DEPS_ADDR });
          if (decoded.functionName === 'CORRECTIONS') return encodeFunctionResult({ abi: mockAbi, functionName: 'CORRECTIONS', result: CORR_ADDR });
          if (decoded.functionName === 'EXECUTION') return encodeFunctionResult({ abi: mockAbi, functionName: 'EXECUTION', result: EXEC_ADDR });
          if (decoded.functionName === 'getDependencies') return encodeFunctionResult({ abi: mockAbi, functionName: 'getDependencies', result: [] });
          if (decoded.functionName === 'getSupportWitness') return encodeFunctionResult({ abi: mockAbi, functionName: 'getSupportWitness', result: [] });
          if (decoded.functionName === 'getRequest') {
            throw Object.assign(new Error('execution reverted'), { code: 3, data: '0x08c379a0' });
          }
          return encodeFunctionResult({ abi: mockAbi, functionName: decoded.functionName as never, result: 0n as never });
        }
        throw new Error(`Unexpected method: ${method}`);
      },
    }, { retryCount: 0 }),
  });
  await assert.rejects(
    () => buildUpstreamDependencyTrace(wrongChainClient, sdk, [1n], { point: pinnedPoint, dependenciesAddress: DEPS_ADDR }),
    (err: unknown) => err instanceof AvaReadError,
  );
  await assert.rejects(
    () => explainRequestOnChain(wrongChainClient, sdk, 1n, { point: pinnedPoint, pinnedBlockNumber: 100n }),
    (err: unknown) => err instanceof AvaReadError && !(err instanceof ExplainTargetNotFoundError),
  );

  // 3. Boundary depth check must ignore zero/invalid or already-visited dependency edges instead of false-flagging truncated=true.
  const boundaryClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      async request({ method, params }) {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByNumber' || method === 'eth_getBlockByHash') {
          return { number: '0x64', hash: BLOCK_HASH, parentHash: zeroHash, timestamp: '0x65f00000', transactions: [] };
        }
        if (method === 'eth_call') {
          const [callObj] = params as [{ to: Address; data: Hex }];
          const decoded = decodeFunctionData({ abi: mockAbi, data: callObj.data });
          if (decoded.functionName === 'getDependencies') {
            const objId = decoded.args![0] as bigint;
            if (objId === 2n) {
              return encodeFunctionResult({
                abi: mockAbi,
                functionName: 'getDependencies',
                result: [{ recognisedStateId: 10n, transitionId: 1n }],
              });
            }
            if (objId === 1n) {
              // Boundary node at maxDepth=1 only returns zero/invalid placeholder entries.
              return encodeFunctionResult({
                abi: mockAbi,
                functionName: 'getDependencies',
                result: [{ recognisedStateId: 0n, transitionId: 0n }],
              });
            }
            return encodeFunctionResult({ abi: mockAbi, functionName: 'getDependencies', result: [] });
          }
          if (decoded.functionName === 'getRecognisedState') {
            return encodeFunctionResult({
              abi: mockAbi,
              functionName: 'getRecognisedState',
              result: makeState(10n, 1n, { lastTransitionId: 1n, evidenceReceiptId: 1n }),
            });
          }
          if (decoded.functionName === 'dependenciesCurrentBatch') {
            return encodeFunctionResult({ abi: mockAbi, functionName: 'dependenciesCurrentBatch', result: [true] });
          }
          if (decoded.functionName === 'getEvidenceReference') {
            return encodeFunctionResult({
              abi: mockAbi,
              functionName: 'getEvidenceReference',
              result: {
                id: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A,
                evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n,
                authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n,
              },
            });
          }
          if (decoded.functionName === 'areEvidenceAvailableForPackages') {
            return encodeFunctionResult({ abi: mockAbi, functionName: 'areEvidenceAvailableForPackages', result: [true] });
          }
          throw new Error(`Unexpected call: ${decoded.functionName}`);
        }
        throw new Error(`Unexpected method: ${method}`);
      },
    }, { retryCount: 0 }),
  });
  const trace = await buildUpstreamDependencyTrace(boundaryClient, sdk, [2n], {
    point: pinnedPoint,
    dependenciesAddress: DEPS_ADDR,
    maxDepth: 1,
  });
  assert.equal(trace.nodes.length, 1);
  assert.equal(trace.truncated, false);
});

test('explainRequestOnChain passes { includeTransitions: false } to resolveStateHistory only for upstream states', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES });
  const effectHash = keccak256(stringToHex('ava.explain.effect.history-opts'));
  const client = makeMockClient((_to, fn, args) => {
    if (fn === 'DEPENDENCIES') return DEPS_ADDR;
    if (fn === 'CORRECTIONS') return CORR_ADDR;
    if (fn === 'EXECUTION') return EXEC_ADDR;
    if (fn === 'isSplit') return false;
    if (fn === 'decisionRequestIdByExecution') return 0n;
    if (fn === 'lastResolutionIdByRequest') return 0n;
    if (fn === 'getRequest') {
      return {
        id: 1n,
        input: {
          recognisedStateId: 2n,
          executor: EXECUTOR_ADDR,
          responseClass: zeroHash,
          parametersHash: zeroHash,
          burdenHash: zeroHash,
          validUntil: 9999999999n,
        },
        recognisedStateTransitionId: 20n,
        supersedesRequestId: 0n,
        appId: APP_ID,
        workflowKey: WF_KEY,
        packageId: 1n,
        subjectId: AUTH_CREATOR,
        evidenceReceiptId: 2n,
        creator: CREATOR_ADDR,
        creatorRoleKey: ROLE_CREATOR,
        creatorAuthorityId: AUTH_CREATOR,
        allocator: ALLOCATOR_ADDR,
        allocatorRoleKey: ROLE_ALLOCATOR,
        allocatorAuthorityId: AUTH_ALLOCATOR,
        triggeredBy: ALLOCATOR_ADDR,
        cancelled: false,
        consumed: true,
        completed: true,
        effectHash,
        createdAt: 100n,
        approvedAt: 110n,
        consumedAt: 120n,
        completedAt: 120n,
      };
    }
    if (fn === 'getSupportWitness') return [];
    if (fn === 'getSubject') {
      return {
        subjectId: args[0] as Hex,
        appId: APP_ID,
        roleKey: ROLE_CREATOR,
        account: CREATOR_ADDR,
        uri: 'ava://actor',
        active: true,
        assignedAt: 50n,
        deactivatedAt: 0n,
      };
    }
    if (fn === 'getRecognisedState') {
      const id = args[0] as bigint;
      return id === 2n
        ? makeState(2n, 2n, { lastTransitionId: 20n, evidenceReceiptId: 2n })
        : makeState(1n, 1n, { lastTransitionId: 10n, evidenceReceiptId: 1n });
    }
    if (fn === 'getDependencies') {
      return (args[0] as bigint) === 2n ? [{ recognisedStateId: 1n, transitionId: 10n }] : [];
    }
    if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'getEvidenceReference') {
      const id = args[0] as bigint;
      return {
        id,
        appId: APP_ID,
        workflowKey: WF_KEY,
        packageId: 1n,
        commitment: id === 1n ? COMMITMENT_A : COMMITMENT_B,
        evidenceTypeHash: zeroHash,
        subjectId: AUTH_CREATOR,
        disclosurePolicyId: 1n,
        authorityId: AUTH_CREATOR,
        status: 1,
        lastLifecycleRecordId: 0n,
        replacementEvidenceId: 0n,
      };
    }
    if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
    if (fn === 'getRecognisedStateTransition') {
      const id = args[0] as bigint;
      return {
        id,
        recognisedStateId: 2n,
        governedObjectId: 2n,
        appId: APP_ID,
        workflowKey: WF_KEY,
        packageId: 1n,
        decisionPackageId: 1n,
        sourceRecordId: 0n,
        fromStatus: RecognitionStatus.Challengeable,
        toStatus: RecognitionStatus.Vested,
        kind: 2,
        evidenceReceiptId: 2n,
        decisionEvidenceReceiptId: 0n,
        authorityId: AUTH_CREATOR,
        reasonHash: zeroHash,
        reasonURI: 'ava://vest',
        createdBy: CREATOR_ADDR,
        createdAt: 95n,
      };
    }
    if (fn === 'getRulePackageById') {
      return {
        packageId: args[0] as bigint,
        appId: APP_ID,
        workflowKey: WF_KEY,
        modulesHash: zeroHash,
        modulesIdentityHash: zeroHash,
        modulesIdentityFingerprint: zeroHash,
        version: 1n,
        compatibilityKey: zeroHash,
        uri: 'ava://pkg/1',
        authorityId: AUTH_CREATOR,
        registeredBy: CREATOR_ADDR,
        active: true,
      };
    }
    if (fn === 'getActivePackageId') return 1n;
    throw new Error(`Unhandled fn: ${fn}`);
  });

  const calls: Array<{ stateIds: readonly bigint[]; options: { readonly includeTransitions?: boolean } | undefined }> = [];
  const explanation = await explainRequestOnChain(client, sdk, 1n, {
    supplemental: {
      resolveStateHistory(stateIds, options) {
        calls.push({ stateIds: [...stateIds], options });
        return {
          transitionIdsByStateId: options?.includeTransitions === false ? undefined : new Map([[2n, [20n]]]),
          coreChallengeIds: [],
        };
      },
    },
  });

  assert.equal(explanation.recognisedStates[0]!.stateId, '2');
  assert.equal(explanation.upstreamDependencies[0]!.recognisedStateId, '1');
  assert.deepEqual(calls, [
    { stateIds: [2n], options: undefined },
    { stateIds: [1n], options: { includeTransitions: false } },
  ]);
});

test('explainRequestOnChain guards allocator mandates when unapproved, validates mandate app/principal scope, and classifies sync getChainId throws', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES }, { multicallAddress: MULTICALL3_ADDR });
  const extensions = new AvaExtensions(sdk, { delegation: '0x0000000000000000000000000000000000000013' });

  // 1. Unapproved request (allocator === zeroAddress) must NOT issue getMandate / isMandateActive for allocatorMandateId.
  {
    const { client, waveCalls } = noDependenciesClient(false);
    const exp = await explainRequestOnChain(client, sdk, 1n, {
      extensions,
      supplemental: { resolveDelegationMandates: () => ({ creatorMandateId: 1n, allocatorMandateId: 2n }) },
    });
    assert.equal(exp.authorityChain.length, 1);
    assert.equal(exp.authorityChain[0]!.delegation?.mandateId, '1');
    const reads = waveCalls.flat();
    for (const fn of ['getMandate', 'isMandateActive']) {
      assert.deepEqual(reads.filter(call => call.fn === fn).map(c => c.args[0]), [1n]);
    }
  }

  // 2. Mismatched appId, workflowKey, roleKey, principalSubjectId, or principalAccount omits delegation and appends a limitation note.
  const otherAppId = keccak256(stringToHex('ava.explain.other-app'));
  const otherWfKey = keccak256(stringToHex('ava.explain.other-wf'));
  const otherRoleKey = keccak256(stringToHex('ava.explain.other-role'));
  const otherAuthId = keccak256(stringToHex('ava.explain.other-auth'));
  const otherAddr = '0x0000000000000000000000000000000000009999' as Address;
  for (const [label, override] of [
    ['appId', { appId: otherAppId, workflowKey: WF_KEY, roleKey: ROLE_CREATOR, subjectId: AUTH_CREATOR, account: CREATOR_ADDR }],
    ['workflowKey', { appId: APP_ID, workflowKey: otherWfKey, roleKey: ROLE_CREATOR, subjectId: AUTH_CREATOR, account: CREATOR_ADDR }],
    ['roleKey', { appId: APP_ID, workflowKey: WF_KEY, roleKey: otherRoleKey, subjectId: AUTH_CREATOR, account: CREATOR_ADDR }],
    ['principalSubjectId', { appId: APP_ID, workflowKey: WF_KEY, roleKey: ROLE_CREATOR, subjectId: otherAuthId, account: CREATOR_ADDR }],
    ['principalAccount', { appId: APP_ID, workflowKey: WF_KEY, roleKey: ROLE_CREATOR, subjectId: AUTH_CREATOR, account: otherAddr }],
  ] as const) {
    const { client } = makeMulticallWaveClient((_to, fn, args) => {
      if (fn === 'DEPENDENCIES') return DEPS_ADDR;
      if (fn === 'CORRECTIONS') return CORR_ADDR;
      if (fn === 'EXECUTION') return EXEC_ADDR;
      if (fn === 'isSplit') return false;
      if (fn === 'decisionRequestIdByExecution') return 0n;
      if (fn === 'lastResolutionIdByRequest') return 0n;
      if (fn === 'getSupportWitness') return [];
      if (fn === 'getDependencies') return [];
      if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
      if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
      if (fn === 'getRequest') {
        return {
          id: 1n,
          input: { recognisedStateId: 1n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
          recognisedStateTransitionId: 10n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
          packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 1n,
          creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
          allocator: ALLOCATOR_ADDR, allocatorRoleKey: ROLE_ALLOCATOR, allocatorAuthorityId: AUTH_ALLOCATOR,
          triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
          effectHash: zeroHash, createdAt: 100n, approvedAt: 101n, consumedAt: 0n, completedAt: 0n,
        };
      }
      if (fn === 'isMandateActive') return true;
      if (fn === 'getMandate') {
        const id = args[0] as bigint;
        if (id === 1n) {
          return [
            1n, override.appId, override.workflowKey, override.roleKey, zeroHash, override.subjectId, zeroHash, zeroHash, zeroHash,
            override.account, 1n, 10, ALLOCATOR_ADDR, 1n, 1, ADDRESSES.requests, '0x00000000', 999n, zeroAddress, 0n, false, false, false,
          ];
        }
        return [
          2n, APP_ID, WF_KEY, ROLE_ALLOCATOR, zeroHash, AUTH_ALLOCATOR, zeroHash, zeroHash, zeroHash,
          ALLOCATOR_ADDR, 1n, 10, CREATOR_ADDR, 1n, 1, ADDRESSES.requests, '0x00000000', 999n, zeroAddress, 0n, false, false, false,
        ];
      }
      if (fn === 'getSubject') {
        return { subjectId: args[0], appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
      }
      if (fn === 'getRecognisedState') return makeState(1n, 1n, { lastTransitionId: 10n, evidenceReceiptId: 1n });
      if (fn === 'getEvidenceReference') {
        return { id: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
      }
      if (fn === 'getRecognisedStateTransition') {
        return { id: 10n, recognisedStateId: 1n, governedObjectId: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 1n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 1n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
      }
      if (fn === 'getRulePackageById') {
        return { packageId: 1n, appId: APP_ID, workflowKey: WF_KEY, modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash, version: 1n, compatibilityKey: zeroHash, uri: 'ava://pkg/1', authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: true };
      }
      if (fn === 'getActivePackageId') return 1n;
      throw new Error(`Unhandled fn: ${fn}`);
    });
    const exp = await explainRequestOnChain(client, sdk, 1n, {
      extensions,
      supplemental: { resolveDelegationMandates: () => ({ creatorMandateId: 1n, allocatorMandateId: 2n }) },
    });
    assert.equal(exp.authorityChain[0]!.delegation, undefined, `creator delegation must be omitted on ${label} mismatch`);
    assert.equal(exp.authorityChain[1]!.delegation?.mandateId, '2', `valid allocator delegation must be retained on ${label} mismatch`);
    assert.ok(
      exp.limitations.some(note => note.includes('Delegation mandate #1') && note.includes('creator') && note.includes('no attributable delegation reported')),
      `expected limitation note for ${label} mismatch, got ${JSON.stringify(exp.limitations)}`,
    );
  }

  // 3. Synchronous getChainId() throw with pinnedBlockNumber classifies as AvaReadError inside Promise.allSettled.
  {
    const { client: baseClient } = noDependenciesClient(false);
    const syncThrowClient = Object.assign(Object.create(baseClient), {
      getChainId: () => { throw new Error('sync chainId boom'); },
    }) as PublicClient;
    await assert.rejects(
      () => explainRequestOnChain(syncThrowClient, sdk, 1n, {
        point: { blockHash: BLOCK_HASH, requireCanonical: true },
        pinnedBlockNumber: 100n,
      }),
      AvaReadError,
    );
  }
});

test('explain reuses pinned helper addresses across calls and deduplicates overlapping correction cases across challenge waves', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES }, { multicallAddress: MULTICALL3_ADDR });

  // 1. Pinned helper scope caches EXECUTION / DEPENDENCIES / CORRECTIONS across explainRequestOnChain and buildUpstreamDependencyTrace.
  {
    const { client, waveCalls } = noDependenciesClient(false);
    await sdk.withPinnedHelpers({ blockHash: BLOCK_HASH, requireCanonical: true }, async pinned => {
      await explainRequestOnChain(client, sdk, 1n, { point: pinned });
      await explainRequestOnChain(client, sdk, 1n, { point: pinned });
      await buildUpstreamDependencyTrace(client, sdk, [1n], { point: pinned });
    });
    const fns = waveCalls.flat().map(call => call.fn);
    assert.equal(fns.filter(fn => fn === 'EXECUTION').length, 1);
    assert.equal(fns.filter(fn => fn === 'DEPENDENCIES').length, 1);
    assert.equal(fns.filter(fn => fn === 'CORRECTIONS').length, 1);
  }

  // 2. Shared correctionCaseId across knownChallengesPromise and extraCoreChallengeIds is fetched only once.
  {
    const { client, waveCalls } = makeMulticallWaveClient((_to, fn, args) => {
      if (fn === 'DEPENDENCIES') return DEPS_ADDR;
      if (fn === 'CORRECTIONS') return CORR_ADDR;
      if (fn === 'EXECUTION') return EXEC_ADDR;
      if (fn === 'isSplit') return false;
      if (fn === 'decisionRequestIdByExecution') return 0n;
      if (fn === 'lastResolutionIdByRequest') return 0n;
      if (fn === 'getSupportWitness') return [];
      if (fn === 'getRequest') {
        return {
          id: 1n,
          input: { recognisedStateId: 2n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
          recognisedStateTransitionId: 20n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
          packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 2n,
          creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
          allocator: zeroAddress, allocatorRoleKey: zeroHash, allocatorAuthorityId: zeroHash,
          triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
          effectHash: zeroHash, createdAt: 100n, approvedAt: 0n, consumedAt: 0n, completedAt: 0n,
        };
      }
      if (fn === 'getSubject') {
        return { subjectId: AUTH_CREATOR, appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
      }
      if (fn === 'getRecognisedState') {
        const id = args[0] as bigint;
        return makeState(id, id, { lastTransitionId: id * 10n, evidenceReceiptId: id });
      }
      if (fn === 'getDependencies') {
        return args[0] === 2n ? [{ recognisedStateId: 1n, transitionId: 10n }] : [];
      }
      if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
      if (fn === 'getEvidenceReference') {
        return { id: args[0], appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
      }
      if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
      if (fn === 'getRecognisedStateTransition') {
        return { id: args[0], recognisedStateId: 2n, governedObjectId: 2n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 1n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 2n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
      }
      if (fn === 'getRulePackageById') {
        return { packageId: 1n, appId: APP_ID, workflowKey: WF_KEY, modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash, version: 1n, compatibilityKey: zeroHash, uri: 'ava://pkg/1', authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: true };
      }
      if (fn === 'getActivePackageId') return 1n;
      if (fn === 'getChallenge') {
        const id = args[0] as bigint;
        return {
          id, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, targetPackageId: 1n,
          governedObjectId: id === 11n ? 2n : 1n, challengeRecognisedStateId: 90n + id,
          challengedRecognisedStateId: id === 11n ? 2n : 1n, challengerSubjectId: AUTH_CREATOR,
          evidenceReceiptId: 1n, responseEvidenceReceiptId: 0n, reasonCode: 1, challengeStateId: 0n,
          filedTransitionId: 0n, resolvedTransitionId: 0n, supersededByChallengeId: 0n,
          status: 2, outcome: 1, bondAmount: 0n, filedBy: CREATOR_ADDR, filedAt: 100n, decisionEvidenceReceiptId: 1n,
        };
      }
      if (fn === 'correctionReviewCaseIdByChallenge') {
        // Both core challenge 11 (known) and core challenge 22 (upstream extra) point to shared case 5; 22 also tests dedupe!
        return 5n;
      }
      if (fn === 'getCase') {
        return {
          id: args[0],
          origin: ADDRESSES.challenges,
          input: {
            kind: 0, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, targetPackageId: 1n,
            sourceStateId: 1n, originCaseId: 11n, targetId: 1n, originalTargetVersion: 1n,
            filingEvidenceId: 1n, challengerSubjectId: AUTH_CREATOR,
            originalActor: CREATOR_ADDR, challenger: ALLOCATOR_ADDR, affectedActor: CREATOR_ADDR,
          },
          acceptedAt: 100n,
          reviewId: 0n,
        };
      }
      if (fn === 'findingIdByCase') return 0n;
      throw new Error(`Unhandled fn: ${fn}`);
    });

    const exp = await explainRequestOnChain(client, sdk, 1n, {
      supplemental: {
        resolveStateHistory: stateIds => ({
          coreChallengeIds: stateIds.includes(2n) ? [11n] : [22n],
        }),
      },
    });
    assert.deepEqual(exp.challengesAndCorrections.coreChallenges.map(c => c.challengeId), ['11', '22']);
    assert.deepEqual(exp.challengesAndCorrections.correctionCases.map(c => c.caseId), ['5']);
    const reads = waveCalls.flat();
    assert.equal(reads.filter(c => c.fn === 'getCase').length, 1, 'overlapping correctionCaseId must be fetched only once');
    assert.equal(reads.filter(c => c.fn === 'findingIdByCase').length, 1, 'overlapping findingIdByCase must be fetched only once');
  }

  // 3. If knownChallengesPromise throws before read(wave1Calls), extraCoreChallengeIds must not deadlock on knownCasesReady.
  {
    const { client } = makeMulticallWaveClient((_to, fn, args) => {
      if (fn === 'DEPENDENCIES') return DEPS_ADDR;
      if (fn === 'CORRECTIONS') return CORR_ADDR;
      if (fn === 'EXECUTION') return EXEC_ADDR;
      if (fn === 'isSplit') return false;
      if (fn === 'decisionRequestIdByExecution') return 0n;
      if (fn === 'lastResolutionIdByRequest') return 0n;
      if (fn === 'getSupportWitness') return [];
      if (fn === 'getRequest') {
        return {
          id: 1n,
          input: { recognisedStateId: 2n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
          recognisedStateTransitionId: 20n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
          packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 2n,
          creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
          allocator: zeroAddress, allocatorRoleKey: zeroHash, allocatorAuthorityId: zeroHash,
          triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
          effectHash: zeroHash, createdAt: 100n, approvedAt: 0n, consumedAt: 0n, completedAt: 0n,
        };
      }
      if (fn === 'getSubject') {
        return { subjectId: AUTH_CREATOR, appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
      }
      if (fn === 'getRecognisedState') {
        const id = args[0] as bigint;
        return makeState(id, id, { lastTransitionId: id * 10n, evidenceReceiptId: id });
      }
      if (fn === 'getDependencies') return args[0] === 2n ? [{ recognisedStateId: 1n, transitionId: 10n }] : [];
      if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
      if (fn === 'getEvidenceReference') {
        return { id: args[0], appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
      }
      if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
      if (fn === 'getRecognisedStateTransition') {
        return { id: args[0], recognisedStateId: 2n, governedObjectId: 2n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 1n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 2n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
      }
      if (fn === 'getRulePackageById') {
        return { packageId: 1n, appId: APP_ID, workflowKey: WF_KEY, modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash, version: 1n, compatibilityKey: zeroHash, uri: 'ava://pkg/1', authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: true };
      }
      if (fn === 'getActivePackageId') return 1n;
      if (fn === 'getChallenge') {
        const id = args[0] as bigint;
        return {
          id, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, targetPackageId: 1n,
          governedObjectId: 1n, challengeRecognisedStateId: 90n + id,
          challengedRecognisedStateId: 1n, challengerSubjectId: AUTH_CREATOR,
          evidenceReceiptId: 1n, responseEvidenceReceiptId: 0n, reasonCode: 1, challengeStateId: 0n,
          filedTransitionId: 0n, resolvedTransitionId: 0n, supersededByChallengeId: 0n,
          status: 2, outcome: 1, bondAmount: 0n, filedBy: CREATOR_ADDR, filedAt: 100n, decisionEvidenceReceiptId: 1n,
        };
      }
      if (fn === 'correctionReviewCaseIdByChallenge') return 5n;
      if (fn === 'getCase') {
        return {
          id: args[0], origin: ADDRESSES.challenges,
          input: {
            kind: 0, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, targetPackageId: 1n,
            sourceStateId: 1n, originCaseId: 22n, targetId: 1n, originalTargetVersion: 1n,
            filingEvidenceId: 1n, challengerSubjectId: AUTH_CREATOR,
            originalActor: CREATOR_ADDR, challenger: ALLOCATOR_ADDR, affectedActor: CREATOR_ADDR,
          },
          acceptedAt: 100n, reviewId: 0n,
        };
      }
      if (fn === 'findingIdByCase') return 0n;
      throw new Error(`Unhandled fn: ${fn}`);
    });
    const throwingIterable = { [Symbol.iterator]() { throw new Error('bad correctionCaseIds iterable'); } } as unknown as readonly bigint[];
    await assert.rejects(
      () => explainRequestOnChain(client, sdk, 1n, {
        supplemental: {
          correctionCaseIds: throwingIterable,
          resolveStateHistory: stateIds => ({ coreChallengeIds: stateIds.includes(1n) ? [22n] : [] }),
        },
      }),
      /bad correctionCaseIds iterable/,
    );
  }

  // 4. Pinned helper scope refuses unverified DEPENDENCIES (GOVERNANCE_KERNEL mismatch) and never caches on chainId mismatch.
  {
    const wrongKernel: Address = '0x000000000000000000000000000000000000dead';
    let depsKernelReturn: Address = wrongKernel;
    const { client, waveCalls } = makeMulticallWaveClient((_to, fn, args) => {
      if (fn === 'DEPENDENCIES') return DEPS_ADDR;
      if (fn === 'GOVERNANCE_KERNEL') return depsKernelReturn;
      if (fn === 'CORRECTIONS') return CORR_ADDR;
      if (fn === 'EXECUTION') return EXEC_ADDR;
      if (fn === 'isSplit') return false;
      if (fn === 'decisionRequestIdByExecution') return 0n;
      if (fn === 'lastResolutionIdByRequest') return 0n;
      if (fn === 'getSupportWitness') return [];
      if (fn === 'getDependencies') return [];
      if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
      if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
      if (fn === 'getRequest') {
        return {
          id: 1n,
          input: { recognisedStateId: 1n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
          recognisedStateTransitionId: 10n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
          packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 1n,
          creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
          allocator: zeroAddress, allocatorRoleKey: zeroHash, allocatorAuthorityId: zeroHash,
          triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
          effectHash: zeroHash, createdAt: 100n, approvedAt: 0n, consumedAt: 0n, completedAt: 0n,
        };
      }
      if (fn === 'getSubject') {
        return { subjectId: AUTH_CREATOR, appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
      }
      if (fn === 'getRecognisedState') return makeState(1n, 1n, { lastTransitionId: 10n, evidenceReceiptId: 1n });
      if (fn === 'getEvidenceReference') {
        return { id: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
      }
      if (fn === 'getRecognisedStateTransition') {
        return { id: 10n, recognisedStateId: 1n, governedObjectId: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 1n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 1n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
      }
      if (fn === 'getRulePackageById') {
        return { packageId: 1n, appId: APP_ID, workflowKey: WF_KEY, modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash, version: 1n, compatibilityKey: zeroHash, uri: 'ava://pkg/1', authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: true };
      }
      if (fn === 'getActivePackageId') return 1n;
      throw new Error(`Unhandled fn: ${fn}`);
    });
    await sdk.withPinnedHelpers({ blockHash: BLOCK_HASH, requireCanonical: true }, async pinned => {
      await assert.rejects(() => explainRequestOnChain(client, sdk, 1n, { point: pinned }), AvaReadError);
      await assert.rejects(() => buildUpstreamDependencyTrace(client, sdk, [1n], { point: pinned }), AvaReadError);
      // Unverified address must not have been cached: subsequent objectDependencies must still check GOVERNANCE_KERNEL and fail.
      await assert.rejects(() => sdk.objectDependencies(client, 1n, pinned), AvaReadError);
      // Once valid, pinned cache succeeds and reuses verified helper across all callers.
      depsKernelReturn = ADDRESSES.kernel;
      const beforeGood = waveCalls.flat().filter(c => c.fn === 'DEPENDENCIES').length;
      await explainRequestOnChain(client, sdk, 1n, { point: pinned });
      await sdk.objectDependencies(client, 1n, pinned);
      assert.equal(waveCalls.flat().filter(c => c.fn === 'DEPENDENCIES').length, beforeGood + 1);
    });

    // Wrong chainId with pinnedBlockNumber must not populate the caller's pinned helper cache.
    const { client: okClient, waveCalls: okWaveCalls } = noDependenciesClient(false);
    const wrongChainClient = Object.assign(Object.create(okClient), {
      getChainId: async () => 999999,
    }) as PublicClient;
    await sdk.withPinnedHelpers({ blockHash: BLOCK_HASH, requireCanonical: true }, async pinned => {
      await assert.rejects(
        () => explainRequestOnChain(wrongChainClient, sdk, 1n, { point: pinned, pinnedBlockNumber: 100n }),
        AvaReadError,
      );
      const callsAfterFailed = okWaveCalls.flat().filter(c => c.fn === 'EXECUTION').length;
      await explainRequestOnChain(okClient, sdk, 1n, { point: pinned });
      assert.equal(
        okWaveCalls.flat().filter(c => c.fn === 'EXECUTION').length,
        callsAfterFailed + 1,
        'failed chainId call must not cache helpers into caller pinned scope',
      );
    });
  }
});

test('buildUpstreamDependencyTrace rejects invalid dependenciesAddress before issuing RPCs', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES });
  let rpcCount = 0;
  const noRpcClient = {
    getChainId: async () => { rpcCount += 1; return 31337; },
    getBlock: async () => { rpcCount += 1; return { number: 1n, hash: BLOCK_HASH, timestamp: 1n }; },
  } as unknown as PublicClient;

  for (const bad of [zeroAddress, '' as Address, 'not-an-address' as Address]) {
    await assert.rejects(
      () => buildUpstreamDependencyTrace(noRpcClient, sdk, [1n], { dependenciesAddress: bad }),
      /Invalid dependenciesAddress/,
    );
  }
  assert.equal(rpcCount, 0);

  // Mutating options.dependenciesAddress while getBlock is in flight must not bypass upfront validation.
  const calledTargets: Address[] = [];
  let releaseBlock!: () => void;
  const blockGate = new Promise<void>(resolve => { releaseBlock = resolve; });
  let blockCalls = 0;
  const toctouClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByNumber') {
          blockCalls += 1;
          if (blockCalls === 1) await blockGate;
          return { number: '0x64', hash: BLOCK_HASH, timestamp: '0x64' };
        }
        if (method === 'eth_call') {
          const [{ to }] = params as [{ to: Address; data: Hex }];
          calledTargets.push(to);
          return encodeFunctionResult({ abi: mockAbi, functionName: 'getDependencies', result: [] });
        }
        throw new Error(`Unexpected method: ${method}`);
      },
    }, { retryCount: 0 }),
  });
  const mutableOptions: { dependenciesAddress: Address } = { dependenciesAddress: DEPS_ADDR };
  const pendingTrace = buildUpstreamDependencyTrace(toctouClient, sdk, [1n], mutableOptions);
  mutableOptions.dependenciesAddress = zeroAddress;
  releaseBlock();
  const trace = await pendingTrace;
  assert.equal(trace.nodes.length, 0);
  assert.deepEqual(calledTargets.map(a => a.toLowerCase()), [DEPS_ADDR.toLowerCase()]);
});

test('explainRequestOnChain decodes UnknownReference and InvalidState reverts inside Multicall3 aggregate3', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES }, { multicallAddress: MULTICALL3_ADDR });
  const DELEGATION_ADDR: Address = '0x0000000000000000000000000000000000000013';
  const DECISIONS_ADDR: Address = '0x0000000000000000000000000000000000000014';
  const ext = new AvaExtensions(sdk, { delegation: DELEGATION_ADDR, decisions: DECISIONS_ADDR });
  const customErrAbi = parseAbi([
    'error UnknownReference(uint256)',
    'error InvalidState(uint256)',
  ]);
  const decisionsMockAbi = parseAbi([
    'struct DecisionRequestInput { bytes32 appId; bytes32 workflowKey; uint256 packageId; bytes32 requestHash; address executor; bytes32 responseClass; bytes32 burdenHash; uint64 validUntil; }',
    'struct DecisionRequestRecord { uint256 id; DecisionRequestInput input; address creator; bytes32 creatorRoleKey; bytes32 creatorAuthorityId; uint64 createdAt; uint256 supportRevision; uint256 lastDecisionId; uint256 allocationDecisionId; bool paused; bool closed; }',
    'struct DecisionOption { bytes32 key; uint8 kind; bytes32 actionKey; bytes32 parametersHash; uint64 notBefore; bytes32 conditionsHash; }',
    'struct RecognitionScope { bytes32 claimHash; bytes32 useHash; bytes32 burdenHash; }',
    'struct ResolvedWitness { uint256 recognisedStateId; uint256 transitionId; uint256 governedObjectId; uint256 packageId; bytes32 objectTypeKey; bytes32 subjectId; uint256 evidenceReceiptId; RecognitionScope scope; }',
    'struct DecisionRecord { uint256 id; uint256 requestId; DecisionOption option; address actor; bytes32 roleKey; bytes32 authorityId; uint64 evaluatedAt; bytes32 reasonHash; uint256 previousDecisionId; uint256 supportRevision; bytes32 witnessHash; ResolvedWitness[] witness; uint256 executionRequestId; }',
    'function getRequest(uint256 id) view returns (DecisionRequestRecord)',
    'function getDecision(uint256 id) view returns (DecisionRecord)',
    'function procedureDisposition(uint256 id) view returns (uint256)',
    'function procedureReviewIdByDecision(uint256 id) view returns (uint256)',
    'function constitutionalReviewIdByDecision(uint256 id) view returns (uint256)',
    'function isProcedureCurrent(uint256 decisionId) view returns (bool)',
  ]);

  const unknownReqData = encodeErrorResult({ abi: customErrAbi, errorName: 'UnknownReference', args: [999n] });
  const unknownMandateData = encodeErrorResult({ abi: customErrAbi, errorName: 'UnknownReference', args: [1n] });
  const invalidProcData = encodeErrorResult({ abi: customErrAbi, errorName: 'InvalidState', args: [9n] });

  const makeClient = (revertRoot: boolean) => createPublicClient({
    transport: custom({
      async request({ method, params }) {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByNumber' || method === 'eth_getBlockByHash') {
          return { number: '0x64', hash: BLOCK_HASH, parentHash: zeroHash, timestamp: '0x65f00000', transactions: [] };
        }
        if (method === 'eth_call') {
          const [callObj] = params as [{ to: Address; data: Hex }];
          assert.equal(callObj.to.toLowerCase(), MULTICALL3_ADDR, 'expected Multicall3 aggregate3 path');
          const decodedMc = decodeFunctionData({ abi: multicall3MockAbi, data: callObj.data });
          assert.equal(decodedMc.functionName, 'aggregate3');
          const results = decodedMc.args[0].map(({ target, callData }) => {
            const to = target.toLowerCase();
            if (to === DECISIONS_ADDR) {
              const inner = decodeFunctionData({ abi: decisionsMockAbi, data: callData });
              if (inner.functionName === 'isProcedureCurrent') {
                return { success: false, returnData: invalidProcData };
              }
              if (inner.functionName === 'getRequest') {
                return {
                  success: true,
                  returnData: encodeFunctionResult({
                    abi: decisionsMockAbi,
                    functionName: 'getRequest',
                    result: {
                      id: 5n,
                      input: {
                        appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, requestHash: zeroHash,
                        executor: EXECUTOR_ADDR, responseClass: zeroHash, burdenHash: zeroHash, validUntil: 999999n,
                      },
                      creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
                      createdAt: 90n, supportRevision: 1n, lastDecisionId: 9n, allocationDecisionId: 9n,
                      paused: false, closed: false,
                    },
                  }),
                };
              }
              if (inner.functionName === 'getDecision') {
                return {
                  success: true,
                  returnData: encodeFunctionResult({
                    abi: decisionsMockAbi,
                    functionName: 'getDecision',
                    result: {
                      id: 9n, requestId: 5n,
                      option: { key: keccak256(stringToHex('opt.allocate')), kind: 1, actionKey: zeroHash, parametersHash: zeroHash, notBefore: 0n, conditionsHash: zeroHash },
                      actor: ALLOCATOR_ADDR, roleKey: ROLE_ALLOCATOR, authorityId: AUTH_ALLOCATOR,
                      evaluatedAt: 105n, reasonHash: zeroHash, previousDecisionId: 0n, supportRevision: 1n,
                      witnessHash: zeroHash, witness: [], executionRequestId: 1n,
                    },
                  }),
                };
              }
              return {
                success: true,
                returnData: encodeFunctionResult({ abi: decisionsMockAbi, functionName: inner.functionName as 'procedureDisposition', result: 0n }),
              };
            }
            const inner = decodeFunctionData({ abi: mockAbi, data: callData });
            const fn = inner.functionName;
            const args = inner.args ?? [];
            if (revertRoot && fn === 'getRequest') return { success: false, returnData: unknownReqData };
            if (fn === 'getMandate' || fn === 'isMandateActive') return { success: false, returnData: unknownMandateData };
            let result: unknown;
            if (fn === 'DEPENDENCIES') result = DEPS_ADDR;
            else if (fn === 'CORRECTIONS') result = CORR_ADDR;
            else if (fn === 'EXECUTION') result = EXEC_ADDR;
            else if (fn === 'isSplit') result = false;
            else if (fn === 'decisionRequestIdByExecution') result = revertRoot ? 0n : 5n;
            else if (fn === 'lastResolutionIdByRequest') result = 0n;
            else if (fn === 'getSupportWitness') result = [];
            else if (fn === 'getDependencies') result = [];
            else if (fn === 'dependenciesCurrentBatch') result = (args[0] as readonly bigint[]).map(() => true);
            else if (fn === 'areEvidenceAvailableForPackages') result = (args[0] as readonly bigint[]).map(() => true);
            else if (fn === 'getActivePackageId') result = 1n;
            else if (fn === 'getRequest') {
              result = {
                id: 1n,
                input: { recognisedStateId: 1n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
                recognisedStateTransitionId: 10n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
                packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 1n,
                creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
                allocator: ALLOCATOR_ADDR, allocatorRoleKey: ROLE_ALLOCATOR, allocatorAuthorityId: AUTH_ALLOCATOR,
                triggeredBy: ALLOCATOR_ADDR, cancelled: false, consumed: false, completed: false,
                effectHash: zeroHash, createdAt: 100n, approvedAt: 110n, consumedAt: 0n, completedAt: 0n,
              };
            } else if (fn === 'getSubject') {
              result = { subjectId: args[0] as Hex, appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
            } else if (fn === 'getRecognisedState') {
              result = makeState(1n, 1n, { lastTransitionId: 10n, evidenceReceiptId: 1n });
            } else if (fn === 'getEvidenceReference') {
              result = { id: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
            } else if (fn === 'getRecognisedStateTransition') {
              result = { id: 10n, recognisedStateId: 1n, governedObjectId: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 1n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 1n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
            } else if (fn === 'getRulePackageById') {
              result = { packageId: 1n, appId: APP_ID, workflowKey: WF_KEY, modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash, version: 1n, compatibilityKey: zeroHash, uri: 'ava://pkg/1', authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: true };
            } else {
              throw new Error(`Unhandled fn: ${fn}`);
            }
            return { success: true, returnData: encodeFunctionResult({ abi: mockAbi, functionName: fn as never, result: result as never }) };
          });
          return encodeFunctionResult({ abi: multicall3MockAbi, functionName: 'aggregate3', result: results });
        }
        throw new Error(`Unexpected mock RPC method: ${method}`);
      },
    }, { retryCount: 0 }),
  });

  await assert.rejects(
    () => explainRequestOnChain(makeClient(true), sdk, 999n),
    (err: unknown) => err instanceof ExplainTargetNotFoundError && err.kind === 'request' && err.id === 999n,
  );

  const exp = await explainRequestOnChain(makeClient(false), sdk, 1n, {
    extensions: ext,
    supplemental: { resolveDelegationMandates: () => ({ creatorMandateId: 1n }) },
  });
  assert.equal(exp.authorityChain[0]!.delegation, undefined);
  assert.ok(
    exp.limitations.some(note => note.includes('Delegation mandate #1') && note.includes('creator') && note.includes('no attributable delegation reported')),
    `expected limitation note when getMandate reverts, got ${JSON.stringify(exp.limitations)}`,
  );
  assert.ok(exp.decision !== null);
  assert.equal(exp.decision.procedureCurrent, null);
});

test('explainRequestOnChain rejects off-chain receipt mandates and unused mandates with delegationLimitations notes', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES }, { multicallAddress: MULTICALL3_ADDR });
  const extensions = new AvaExtensions(sdk, { delegation: '0x0000000000000000000000000000000000000013' });

  for (const [label, usedCount, allowOffchainReceipts] of [
    ['allowOffchainReceipts=true', 1, true],
    ['usedCount=0', 0, false],
  ] as const) {
    const { client } = makeMulticallWaveClient((_to, fn, args) => {
      if (fn === 'DEPENDENCIES') return DEPS_ADDR;
      if (fn === 'CORRECTIONS') return CORR_ADDR;
      if (fn === 'EXECUTION') return EXEC_ADDR;
      if (fn === 'isSplit') return false;
      if (fn === 'decisionRequestIdByExecution') return 0n;
      if (fn === 'lastResolutionIdByRequest') return 0n;
      if (fn === 'getSupportWitness') return [];
      if (fn === 'getDependencies') return [];
      if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
      if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
      if (fn === 'getRequest') {
        return {
          id: 1n,
          input: { recognisedStateId: 1n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
          recognisedStateTransitionId: 10n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
          packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 1n,
          creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
          allocator: zeroAddress, allocatorRoleKey: zeroHash, allocatorAuthorityId: zeroHash,
          triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
          effectHash: zeroHash, createdAt: 100n, approvedAt: 0n, consumedAt: 0n, completedAt: 0n,
        };
      }
      if (fn === 'isMandateActive') return true;
      if (fn === 'getMandate') {
        return [
          1n, APP_ID, WF_KEY, ROLE_CREATOR, zeroHash, AUTH_CREATOR, zeroHash, zeroHash, zeroHash,
          CREATOR_ADDR, 1n, allowOffchainReceipts ? 0 : 10, ALLOCATOR_ADDR, 1n, usedCount,
          ADDRESSES.requests, '0x00000000', 999n, zeroAddress, 0n, allowOffchainReceipts, false, false,
        ];
      }
      if (fn === 'getSubject') {
        return { subjectId: args[0], appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
      }
      if (fn === 'getRecognisedState') return makeState(1n, 1n, { lastTransitionId: 10n, evidenceReceiptId: 1n });
      if (fn === 'getEvidenceReference') {
        return { id: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
      }
      if (fn === 'getRecognisedStateTransition') {
        return { id: 10n, recognisedStateId: 1n, governedObjectId: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 1n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 1n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
      }
      if (fn === 'getRulePackageById') {
        return { packageId: 1n, appId: APP_ID, workflowKey: WF_KEY, modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash, version: 1n, compatibilityKey: zeroHash, uri: 'ava://pkg/1', authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: true };
      }
      if (fn === 'getActivePackageId') return 1n;
      throw new Error(`Unhandled fn: ${fn}`);
    });
    const exp = await explainRequestOnChain(client, sdk, 1n, {
      extensions,
      supplemental: { resolveDelegationMandates: () => ({ creatorMandateId: 1n }) },
    });
    assert.equal(exp.authorityChain[0]!.delegation, undefined, label);
    assert.ok(
      exp.limitations.some(note => note.includes('Delegation mandate #1') && note.includes('creator') && note.includes('no attributable delegation reported')),
      `${label}: expected limitation note, got ${JSON.stringify(exp.limitations)}`,
    );
  }
});

test('explainRequestOnChain throws AvaReadError when getMandate returns a mismatched mandate ID', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES }, { multicallAddress: MULTICALL3_ADDR });
  const extensions = new AvaExtensions(sdk, { delegation: '0x0000000000000000000000000000000000000013' });

  for (const returnedId of [0n, 2n]) {
    const { client } = makeMulticallWaveClient((_to, fn, args) => {
      if (fn === 'DEPENDENCIES') return DEPS_ADDR;
      if (fn === 'CORRECTIONS') return CORR_ADDR;
      if (fn === 'EXECUTION') return EXEC_ADDR;
      if (fn === 'isSplit') return false;
      if (fn === 'decisionRequestIdByExecution') return 0n;
      if (fn === 'lastResolutionIdByRequest') return 0n;
      if (fn === 'getSupportWitness') return [];
      if (fn === 'getDependencies') return [];
      if (fn === 'dependenciesCurrentBatch') return (args[0] as readonly bigint[]).map(() => true);
      if (fn === 'areEvidenceAvailableForPackages') return (args[0] as readonly bigint[]).map(() => true);
      if (fn === 'getRequest') {
        return {
          id: 1n,
          input: { recognisedStateId: 1n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
          recognisedStateTransitionId: 10n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
          packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 1n,
          creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
          allocator: zeroAddress, allocatorRoleKey: zeroHash, allocatorAuthorityId: zeroHash,
          triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
          effectHash: zeroHash, createdAt: 100n, approvedAt: 0n, consumedAt: 0n, completedAt: 0n,
        };
      }
      if (fn === 'isMandateActive') return true;
      if (fn === 'getMandate') {
        return [
          returnedId, APP_ID, WF_KEY, ROLE_CREATOR, zeroHash, AUTH_CREATOR, zeroHash, zeroHash, zeroHash,
          CREATOR_ADDR, 1n, 10, ALLOCATOR_ADDR, 1n, 1,
          ADDRESSES.requests, '0x00000000', 999n, zeroAddress, 0n, false, false, false,
        ];
      }
      if (fn === 'getSubject') {
        return { subjectId: args[0], appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
      }
      if (fn === 'getRecognisedState') return makeState(1n, 1n, { lastTransitionId: 10n, evidenceReceiptId: 1n });
      if (fn === 'getEvidenceReference') {
        return { id: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
      }
      if (fn === 'getRecognisedStateTransition') {
        return { id: 10n, recognisedStateId: 1n, governedObjectId: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 1n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 1n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
      }
      if (fn === 'getRulePackageById') {
        return { packageId: 1n, appId: APP_ID, workflowKey: WF_KEY, modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash, version: 1n, compatibilityKey: zeroHash, uri: 'ava://pkg/1', authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: true };
      }
      if (fn === 'getActivePackageId') return 1n;
      throw new Error(`Unhandled fn: ${fn}`);
    });
    await assert.rejects(
      () => explainRequestOnChain(client, sdk, 1n, {
        extensions,
        supplemental: { resolveDelegationMandates: () => ({ creatorMandateId: 1n }) },
      }),
      AvaReadError,
      `returned mandate ID ${returnedId} must fail with AvaReadError`,
    );
  }
});

test('explainRequestOnChain rejects delegation mandates targeting an unexpected contract', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: ADDRESSES }, { multicallAddress: MULTICALL3_ADDR });
  const decisionsAddr = '0x0000000000000000000000000000000000000014' as Address;
  const wrongTarget = '0x000000000000000000000000000000000000dead' as Address;
  const extensions = new AvaExtensions(sdk, {
    delegation: '0x0000000000000000000000000000000000000013',
    decisions: decisionsAddr,
  });

  const runCase = async (creatorTarget: Address, allocatorTarget: Address, decisionRequestId: bigint) => {
    const decisionGetReqAbi = parseAbi([
      'function getRequest(uint) view returns ((uint,(bytes32,bytes32,uint,bytes32,address,bytes32,bytes32,uint64),address,bytes32,bytes32,uint64,uint,uint,uint,bool,bool))',
    ]);
    const client = createPublicClient({
      transport: custom({
        async request({ method, params }) {
          if (method === 'eth_chainId') return '0x7a69';
          if (method === 'eth_getBlockByNumber' || method === 'eth_getBlockByHash') {
            return { number: '0x64', hash: BLOCK_HASH, parentHash: zeroHash, timestamp: '0x65f00000', transactions: [] };
          }
          if (method === 'eth_call') {
            const [callObj] = params as [{ to: Address; data: Hex }];
            if (callObj.to.toLowerCase() === MULTICALL3_ADDR) {
              const decodedMc = decodeFunctionData({ abi: multicall3MockAbi, data: callObj.data });
              const results = decodedMc.args[0].map(({ target, callData }) => {
                const to = target.toLowerCase() as Address;
                if (to === decisionsAddr.toLowerCase()) {
                  return {
                    success: true,
                    returnData: encodeFunctionResult({
                      abi: decisionGetReqAbi,
                      functionName: 'getRequest',
                      result: [decisionRequestId, [APP_ID, WF_KEY, 1n, zeroHash, EXECUTOR_ADDR, zeroHash, zeroHash, 999n], CREATOR_ADDR, ROLE_CREATOR, AUTH_CREATOR, 90n, 1n, 0n, 0n, false, false] as never,
                    }),
                  };
                }
                const inner = decodeFunctionData({ abi: mockAbi, data: callData });
                const args = inner.args ?? [];
                const fn = inner.functionName;
                let result: unknown;
                if (fn === 'DEPENDENCIES') result = DEPS_ADDR;
                else if (fn === 'CORRECTIONS') result = CORR_ADDR;
                else if (fn === 'EXECUTION') result = EXEC_ADDR;
                else if (fn === 'isSplit') result = false;
                else if (fn === 'decisionRequestIdByExecution') result = decisionRequestId;
                else if (fn === 'lastResolutionIdByRequest') result = 0n;
                else if (fn === 'getSupportWitness') result = [];
                else if (fn === 'getDependencies') result = [];
                else if (fn === 'dependenciesCurrentBatch') result = (args[0] as readonly bigint[]).map(() => true);
                else if (fn === 'areEvidenceAvailableForPackages') result = (args[0] as readonly bigint[]).map(() => true);
                else if (fn === 'getRequest') result = {
                  id: 1n,
                  input: { recognisedStateId: 1n, executor: EXECUTOR_ADDR, responseClass: zeroHash, parametersHash: zeroHash, burdenHash: zeroHash, validUntil: 999999n },
                  recognisedStateTransitionId: 10n, supersedesRequestId: 0n, appId: APP_ID, workflowKey: WF_KEY,
                  packageId: 1n, subjectId: AUTH_CREATOR, evidenceReceiptId: 1n,
                  creator: CREATOR_ADDR, creatorRoleKey: ROLE_CREATOR, creatorAuthorityId: AUTH_CREATOR,
                  allocator: ALLOCATOR_ADDR, allocatorRoleKey: ROLE_ALLOCATOR, allocatorAuthorityId: AUTH_ALLOCATOR,
                  triggeredBy: zeroAddress, cancelled: false, consumed: false, completed: false,
                  effectHash: zeroHash, createdAt: 100n, approvedAt: 101n, consumedAt: 0n, completedAt: 0n,
                };
                else if (fn === 'isMandateActive') result = true;
                else if (fn === 'getMandate') {
                  result = (args[0] as bigint) === 1n
                    ? [1n, APP_ID, WF_KEY, ROLE_CREATOR, zeroHash, AUTH_CREATOR, zeroHash, zeroHash, zeroHash,
                        CREATOR_ADDR, 1n, 10, EXECUTOR_ADDR, 1n, 1, creatorTarget, '0x00000000', 999n, zeroAddress, 0n, false, false, false]
                    : [2n, APP_ID, WF_KEY, ROLE_ALLOCATOR, zeroHash, AUTH_ALLOCATOR, zeroHash, zeroHash, zeroHash,
                        ALLOCATOR_ADDR, 1n, 10, EXECUTOR_ADDR, 1n, 1, allocatorTarget, '0x00000000', 999n, zeroAddress, 0n, false, false, false];
                } else if (fn === 'getSubject') {
                  result = { subjectId: args[0], appId: APP_ID, roleKey: ROLE_CREATOR, account: CREATOR_ADDR, uri: '', active: true, assignedAt: 1n, deactivatedAt: 0n };
                } else if (fn === 'getRecognisedState') result = makeState(1n, 1n, { lastTransitionId: 10n, evidenceReceiptId: 1n });
                else if (fn === 'getEvidenceReference') result = { id: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, commitment: COMMITMENT_A, evidenceTypeHash: zeroHash, subjectId: AUTH_CREATOR, disclosurePolicyId: 1n, authorityId: AUTH_CREATOR, status: 1, lastLifecycleRecordId: 0n, replacementEvidenceId: 0n };
                else if (fn === 'getRecognisedStateTransition') result = { id: 10n, recognisedStateId: 1n, governedObjectId: 1n, appId: APP_ID, workflowKey: WF_KEY, packageId: 1n, decisionPackageId: 1n, sourceRecordId: 0n, fromStatus: 2, toStatus: 5, kind: 2, evidenceReceiptId: 1n, decisionEvidenceReceiptId: 0n, authorityId: AUTH_CREATOR, reasonHash: zeroHash, reasonURI: '', createdBy: CREATOR_ADDR, createdAt: 95n };
                else if (fn === 'getRulePackageById') result = { packageId: 1n, appId: APP_ID, workflowKey: WF_KEY, modulesHash: zeroHash, modulesIdentityHash: zeroHash, modulesIdentityFingerprint: zeroHash, version: 1n, compatibilityKey: zeroHash, uri: 'ava://pkg/1', authorityId: AUTH_CREATOR, registeredBy: CREATOR_ADDR, active: true };
                else if (fn === 'getActivePackageId') result = 1n;
                else throw new Error(`Unhandled fn: ${fn}`);
                return { success: true, returnData: encodeFunctionResult({ abi: mockAbi, functionName: fn as never, result: result as never }) };
              });
              return encodeFunctionResult({ abi: multicall3MockAbi, functionName: 'aggregate3', result: results });
            }
            const decoded = decodeFunctionData({ abi: mockAbi, data: callObj.data });
            const fn = decoded.functionName;
            const res = fn === 'DEPENDENCIES' ? DEPS_ADDR : fn === 'CORRECTIONS' ? CORR_ADDR : fn === 'EXECUTION' ? EXEC_ADDR : undefined;
            if (res === undefined) throw new Error(`Unhandled direct fn: ${fn}`);
            return encodeFunctionResult({ abi: mockAbi, functionName: fn as never, result: res as never });
          }
          throw new Error(`Unexpected RPC method: ${method}`);
        },
      }, { retryCount: 0 }),
    });
    return explainRequestOnChain(client, sdk, 1n, {
      extensions,
      supplemental: { resolveDelegationMandates: () => ({ creatorMandateId: 1n, allocatorMandateId: 2n }) },
    });
  };

  // Wrong target for creator (including decisionsAddr) and allocator without a decision request must be rejected.
  const bad = await runCase(decisionsAddr, wrongTarget, 0n);
  assert.equal(bad.authorityChain[0]!.delegation, undefined);
  assert.equal(bad.authorityChain[1]!.delegation, undefined);
  assert.ok(bad.limitations.some(note => note.includes('Delegation mandate #1')));
  assert.ok(bad.limitations.some(note => note.includes('Delegation mandate #2')));

  // Allocator targeting decisionsAddr without decisionRequestId is rejected.
  const noDecision = await runCase(ADDRESSES.requests, decisionsAddr, 0n);
  assert.equal(noDecision.authorityChain[0]!.delegation?.mandateId, '1');
  assert.equal(noDecision.authorityChain[1]!.delegation, undefined);

  // Allocator targeting decisionsAddr WITH decisionRequestId > 0n is accepted.
  const withDecision = await runCase(ADDRESSES.requests, decisionsAddr, 5n);
  assert.equal(withDecision.authorityChain[0]!.delegation?.mandateId, '1');
  assert.equal(withDecision.authorityChain[1]!.delegation?.mandateId, '2');
});
