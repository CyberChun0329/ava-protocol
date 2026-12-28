import assert from 'node:assert/strict';
import test from 'node:test';
import { encodeAbiParameters, keccak256, toHex, zeroHash, type Address, type Hex, type PublicClient } from 'viem';
import { CanonicalSnapshotChanged } from '../src/read-point.ts';
import {
  AvaExtensions,
  AvaReadError,
  AvaSdk,
  RecognitionStatus,
  avaAbis,
  createWorkflowSpace,
  deriveNodeParentReceiptHash,
  evaluateWorkflowSpace,
  parseWorkflowSpace,
  recordWorkflowNodeCompletion,
  serializeWorkflowSpace,
  syncWorkflowSpace,
  validateWorkflowGraph,
  type CoreAddresses,
  type WorkflowGraph,
  type WorkflowSubstratePolicy,
} from '../src/index.ts';

const APP_ID = keccak256(toHex('ava.workflow.test.app'));
const WORKFLOW_KEY = keccak256(toHex('ava.workflow.test.pipeline'));
const ACTION_SCREEN = keccak256(toHex('ava.workflow.action.screen'));
const ACTION_REVIEW = keccak256(toHex('ava.workflow.action.review'));
const ACTION_VERIFY = keccak256(toHex('ava.workflow.action.verify'));
const ACTION_ALLOCATE = keccak256(toHex('ava.workflow.action.allocate'));
const ACTION_ESCALATE = keccak256(toHex('ava.workflow.action.escalate'));
const PRINCIPAL_ADDR = '0x0000000000000000000000000000000000007701' as Address;

const POLICY: WorkflowSubstratePolicy = {
  version: 'ava.substrate-policy.v1',
  appId: APP_ID,
  workflowKey: WORKFLOW_KEY,
  fallbackTier: 'onchain',
  rules: [
    { actionKey: ACTION_SCREEN, defaultTier: 'anchored-receipt', maxAnchorLagSeconds: 300 },
    { actionKey: ACTION_REVIEW, defaultTier: 'anchored-receipt', maxAnchorLagSeconds: 300 },
    { actionKey: ACTION_ESCALATE, defaultTier: 'offchain-db' },
    { actionKey: ACTION_VERIFY, defaultTier: 'onchain' },
    { actionKey: ACTION_ALLOCATE, defaultTier: 'onchain' },
  ],
};

function enterprisePipelineGraph(): WorkflowGraph {
  return {
    version: 'ava.workflow-graph.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    nodes: [
      {
        id: 'ai_screen',
        stage: 'attribution',
        actionKey: ACTION_SCREEN,
        delegation: { allowed: true, mandateRequired: true },
      },
      {
        id: 'human_escalation',
        stage: 'handoff',
        actionKey: ACTION_ESCALATE,
        dependsOn: ['ai_screen'],
        when: { fromNodeId: 'ai_screen', equalsOutcome: 'abstained' },
        delegation: { allowed: false },
      },
      {
        id: 'reviewer_a',
        stage: 'attribution',
        actionKey: ACTION_REVIEW,
        dependsOn: ['ai_screen'],
        when: { fromNodeId: 'ai_screen', equalsOutcome: 'accepted' },
        delegation: { allowed: true },
      },
      {
        id: 'reviewer_b',
        stage: 'attribution',
        actionKey: ACTION_REVIEW,
        dependsOn: ['ai_screen'],
        when: { fromNodeId: 'ai_screen', equalsOutcome: 'accepted' },
        delegation: { allowed: true },
      },
      {
        id: 'reviewer_c',
        stage: 'attribution',
        actionKey: ACTION_REVIEW,
        dependsOn: ['ai_screen'],
        when: { fromNodeId: 'ai_screen', equalsOutcome: 'accepted' },
        delegation: { allowed: false },
      },
      {
        id: 'verify_milestone',
        stage: 'verification',
        actionKey: ACTION_VERIFY,
        dependsOn: ['reviewer_a', 'reviewer_b', 'reviewer_c'],
        join: 'quorum',
        quorum: 2,
        delegation: { allowed: false },
      },
      {
        id: 'allocate_action',
        stage: 'allocation',
        actionKey: ACTION_ALLOCATE,
        dependsOn: ['verify_milestone'],
        delegation: { allowed: false },
      },
    ],
  };
}

test('validateWorkflowGraph computes deterministic graphHash, topological order, and rejects cycles or bad quorum', () => {
  const graph = enterprisePipelineGraph();
  const v1 = validateWorkflowGraph(graph);
  const v2 = validateWorkflowGraph({ ...graph, nodes: [...graph.nodes].reverse() });
  assert.match(v1.graphHash, /^0x[0-9a-f]{64}$/);
  assert.equal(v1.graphHash, v2.graphHash, 'graphHash must be order-independent over node declaration order');
  assert.equal(v1.order[0], 'ai_screen');
  assert.equal(v1.order[v1.order.length - 1], 'allocate_action');

  // Reject workflow graphs with cycles.
  assert.throws(() => validateWorkflowGraph({
    version: 'ava.workflow-graph.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    nodes: [
      { id: 'a', stage: 'attribution', actionKey: ACTION_SCREEN, dependsOn: ['b'] },
      { id: 'b', stage: 'verification', actionKey: ACTION_VERIFY, dependsOn: ['a'] },
    ],
  }), /cycle/i);

  // Out-of-range quorum rejected.
  assert.throws(() => validateWorkflowGraph({
    version: 'ava.workflow-graph.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    nodes: [
      { id: 'a', stage: 'attribution', actionKey: ACTION_SCREEN },
      { id: 'b', stage: 'verification', actionKey: ACTION_VERIFY, dependsOn: ['a'], join: 'quorum', quorum: 2 },
    ],
  }), /quorum/i);

  // Unknown when.fromNodeId or when not in dependsOn rejected.
  assert.throws(() => validateWorkflowGraph({
    version: 'ava.workflow-graph.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    nodes: [
      { id: 'a', stage: 'attribution', actionKey: ACTION_SCREEN },
      { id: 'b', stage: 'handoff', actionKey: ACTION_ESCALATE, when: { fromNodeId: 'a', equalsOutcome: 'ok' } },
    ],
  }), /dependsOn/i);

  // Malformed node.substrate objects and non-boolean flags are rejected.
  for (const badSubstrate of [
    null,
    'onchain',
    [],
    { multiPartyRecognisedStateChange: 'yes' },
    { triggersAllocationGate: 1 },
    { entersDisputeOrCorrection: null },
  ]) {
    assert.throws(() => validateWorkflowGraph({
      version: 'ava.workflow-graph.v1',
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      nodes: [{ id: 'a', stage: 'attribution', actionKey: ACTION_SCREEN, substrate: badSubstrate as never }],
    }), /substrate/i);
  }
});

test('evaluateWorkflowSpace enforces mandate requirements, conditional branching, quorum resilience, and L0/L1/L2 routing', () => {
  const graph = enterprisePipelineGraph();
  let space = createWorkflowSpace(graph, 'space:workflow-42');

  // ai_screen requires a mandate (mandateRequired: true) -> paused and cascades upstream_paused downstream.
  const ev0 = evaluateWorkflowSpace(graph, space, POLICY);
  assert.deepEqual(ev0.ready, []);
  assert.deepEqual(ev0.paused[0], {
    nodeId: 'ai_screen',
    stage: 'attribution',
    reason: 'mandate_required',
    causedByNodeIds: ['ai_screen'],
  });
  assert.equal(ev0.paused.length, graph.nodes.length);
  assert.ok(ev0.paused.slice(1).every(p => p.reason === 'upstream_paused'));

  // An active mandate makes ai_screen ready to record an anchored receipt.
  space = { ...space, nodes: { ...space.nodes, ai_screen: { status: 'pending', mandateId: 1n } } };
  const ev1 = evaluateWorkflowSpace(graph, space, POLICY, { activeMandateById: { '1': true } });
  assert.equal(ev1.ready.length, 1);
  assert.equal(ev1.ready[0]!.nodeId, 'ai_screen');
  assert.equal(ev1.ready[0]!.substrate.tier, 'anchored-receipt');
  assert.equal(ev1.ready[0]!.suggestedParentReceiptHash, zeroHash);

  // An accepted screening receipt enables the reviewers and skips human escalation.
  const screenDigest = keccak256(toHex('l1.screen.1'));
  space = recordWorkflowNodeCompletion(graph, space, 'ai_screen', {
    outcome: 'accepted',
    l1ReceiptDigest: screenDigest,
    l1Signer: PRINCIPAL_ADDR,
    mandateId: 1n,
  });
  const ev2 = evaluateWorkflowSpace(graph, space, POLICY);
  assert.deepEqual(ev2.ready.map(r => r.nodeId).sort(), ['reviewer_a', 'reviewer_b', 'reviewer_c']);
  assert.deepEqual(ev2.skippedBranches, ['human_escalation']);
  assert.equal(deriveNodeParentReceiptHash(graph, space, 'reviewer_a'), screenDigest);

  // Two completed reviews make verify_milestone ready for on-chain execution with a combined parent hash.
  const revADigest = keccak256(toHex('l1.rev.a'));
  const revBDigest = keccak256(toHex('l1.rev.b'));
  space = recordWorkflowNodeCompletion(graph, space, 'reviewer_a', { outcome: 'approved', l1ReceiptDigest: revADigest, l1Signer: PRINCIPAL_ADDR });
  space = recordWorkflowNodeCompletion(graph, space, 'reviewer_b', { outcome: 'approved', l1ReceiptDigest: revBDigest, l1Signer: PRINCIPAL_ADDR });
  const ev3 = evaluateWorkflowSpace(graph, space, POLICY);
  const verifyReady = ev3.ready.find(r => r.nodeId === 'verify_milestone');
  assert.ok(verifyReady, 'verify_milestone should be ready at 2-of-3 quorum');
  assert.equal(verifyReady.substrate.tier, 'onchain');
  assert.notEqual(verifyReady.suggestedParentReceiptHash, zeroHash);
  assert.notEqual(verifyReady.suggestedParentReceiptHash, revADigest);

  // The other two valid reviews meet quorum when reviewer_c has an inactive mandate.
  const spaceWithBadC = { ...space, nodes: { ...space.nodes, reviewer_c: { status: 'pending' as const, mandateId: 9n } } };
  const ev3b = evaluateWorkflowSpace(graph, spaceWithBadC, POLICY, { activeMandateById: { '9': false } });
  assert.ok(ev3b.ready.some(r => r.nodeId === 'verify_milestone'));
  assert.ok(ev3b.paused.some(p => p.nodeId === 'reviewer_c' && p.reason === 'mandate_disallowed'));
});

test('corrections, lost support and revoked receipts or mandates pause downstream Allocations while preserving history', () => {
  const graph = enterprisePipelineGraph();
  let space = createWorkflowSpace(graph, 'space:workflow-99');
  const screenDigest = keccak256(toHex('l1.screen.99'));
  const revADigest = keccak256(toHex('l1.rev.a.99'));
  const revBDigest = keccak256(toHex('l1.rev.b.99'));

  space = recordWorkflowNodeCompletion(graph, space, 'ai_screen', { outcome: 'accepted', l1ReceiptDigest: screenDigest, l1Signer: PRINCIPAL_ADDR, mandateId: 1n });
  space = recordWorkflowNodeCompletion(graph, space, 'reviewer_a', { outcome: 'approved', l1ReceiptDigest: revADigest, l1Signer: PRINCIPAL_ADDR });
  space = recordWorkflowNodeCompletion(graph, space, 'reviewer_b', { outcome: 'approved', l1ReceiptDigest: revBDigest, l1Signer: PRINCIPAL_ADDR });
  space = recordWorkflowNodeCompletion(graph, space, 'verify_milestone', {
    outcome: 'vested',
    governedObjectId: 10n,
    recognisedStateId: 20n,
    transitionId: 3n,
  });

  // The healthy on-chain records leave reviewer_c and allocate_action ready.
  const healthy = evaluateWorkflowSpace(graph, space, POLICY, {
    dependencyCurrentByObjectId: { '10': true },
    recognisedStateById: { '20': { status: RecognitionStatus.Vested, lastTransitionId: 3n } },
  });
  assert.deepEqual(healthy.ready.map(r => r.nodeId), ['reviewer_c', 'allocate_action']);
  assert.deepEqual(healthy.invalidatedReliances, []);

  // A correction or superseding transition pauses allocation and preserves the recorded milestone completion.
  const corrected = evaluateWorkflowSpace(graph, space, POLICY, {
    dependencyCurrentByObjectId: { '10': true },
    recognisedStateById: { '20': { status: RecognitionStatus.Frozen, lastTransitionId: 4n } },
  });
  assert.equal(corrected.ready.some(r => r.nodeId === 'allocate_action'), false);
  assert.ok(corrected.completed.includes('verify_milestone'), 'historical completion preserved');
  assert.ok(corrected.invalidatedReliances.some(i => i.nodeId === 'verify_milestone' && i.reason === 'upstream_state_changed'));
  assert.ok(corrected.paused.some(p => p.nodeId === 'allocate_action' && p.reason === 'upstream_state_changed'));

  // Revoking reviewer_a's receipt breaks quorum and pauses the dependent allocation.
  const l1Revoked = evaluateWorkflowSpace(graph, space, POLICY, {
    revokedL1Digests: new Set([revADigest.toLowerCase()]),
    dependencyCurrentByObjectId: { '10': true },
    recognisedStateById: { '20': { status: RecognitionStatus.Vested, lastTransitionId: 3n } },
  });
  assert.ok(l1Revoked.invalidatedReliances.some(i => i.nodeId === 'reviewer_a' && i.reason === 'l1_receipt_revoked'));
  assert.ok(l1Revoked.paused.some(p => p.nodeId === 'allocate_action' && p.reason === 'upstream_paused'));

  // An invalid dependency on object 10 pauses allocation.
  const depLost = evaluateWorkflowSpace(graph, space, POLICY, {
    dependencyCurrentByObjectId: { '10': false },
    recognisedStateById: { '20': { status: RecognitionStatus.Vested, lastTransitionId: 3n } },
  });
  assert.ok(depLost.invalidatedReliances.some(i => i.nodeId === 'verify_milestone' && i.reason === 'dependency_invalidated'));
  assert.ok(depLost.paused.some(p => p.nodeId === 'allocate_action' && p.reason === 'dependency_invalidated'));

  // Reload saved IDs as bigints and reject a changed graph hash.
  const wire = serializeWorkflowSpace(graph, space);
  const restored = parseWorkflowSpace(graph, wire);
  assert.deepEqual(restored, space);
  assert.throws(() => parseWorkflowSpace(graph, wire.replace(space.graphHash, zeroHash)), /graphHash mismatch/);
});

test('workflow execution checks conditions, quorum, mandate activity and the signer of each L1 digest', () => {
  const gatedQuorumGraph: WorkflowGraph = {
    version: 'ava.workflow-graph.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    nodes: [
      { id: 'gate', stage: 'decision', actionKey: ACTION_SCREEN, delegation: { allowed: true } },
      { id: 'worker_a', stage: 'attribution', actionKey: ACTION_REVIEW, delegation: { allowed: true } },
      {
        id: 'guarded_join',
        stage: 'verification',
        actionKey: ACTION_VERIFY,
        dependsOn: ['gate', 'worker_a'],
        join: 'quorum',
        quorum: 1,
        when: { fromNodeId: 'gate', equalsOutcome: 'go' },
        delegation: { allowed: true },
      },
      {
        id: 'downstream_alloc',
        stage: 'allocation',
        actionKey: ACTION_ALLOCATE,
        dependsOn: ['guarded_join'],
        delegation: { allowed: false },
      },
    ],
  };

  let space = createWorkflowSpace(gatedQuorumGraph, 'space:when-quorum');
  // One completed worker meets quorum. The join waits for the branch condition.
  const workerDigest = keccak256(toHex('l1.worker.a'));
  space = recordWorkflowNodeCompletion(gatedQuorumGraph, space, 'worker_a', {
    outcome: 'done',
    l1ReceiptDigest: workerDigest,
    l1Signer: PRINCIPAL_ADDR,
  });
  const evWait = evaluateWorkflowSpace(gatedQuorumGraph, space, POLICY);
  assert.ok(evWait.waiting.includes('guarded_join'), 'when guard must prevent early quorum readiness');
  assert.ok(evWait.waiting.includes('downstream_alloc'));

  // A recorded receipt digest requires a signer.
  assert.throws(
    () => recordWorkflowNodeCompletion(gatedQuorumGraph, space, 'gate', { outcome: 'go', l1ReceiptDigest: workerDigest }),
    /l1Signer/,
  );

  // An inactive mandate pauses the gate and the steps that depend on it.
  const inactiveSpace = { ...space, nodes: { ...space.nodes, gate: { status: 'pending' as const, mandateId: 7n } } };
  const evKilled = evaluateWorkflowSpace(gatedQuorumGraph, inactiveSpace, POLICY, { activeMandateById: { '7': false } });
  assert.deepEqual(evKilled.paused.map(p => [p.nodeId, p.reason]), [
    ['gate', 'mandate_inactive'],
    ['guarded_join', 'upstream_paused'],
    ['downstream_alloc', 'upstream_paused'],
  ]);

  // Revocation matches the receipt digest even when the supplied hex uses a different case.
  const gateDigest = keccak256(toHex('l1.gate.go'));
  space = recordWorkflowNodeCompletion(gatedQuorumGraph, space, 'gate', {
    outcome: 'go',
    l1ReceiptDigest: gateDigest,
    l1Signer: PRINCIPAL_ADDR,
  });
  const evRevoked = evaluateWorkflowSpace(gatedQuorumGraph, space, POLICY, {
    revokedL1Digests: new Set([gateDigest.toUpperCase()]),
  });
  assert.ok(evRevoked.invalidatedReliances.some(i => i.nodeId === 'gate' && i.reason === 'l1_receipt_revoked'));
  assert.deepEqual(evRevoked.paused.map(p => [p.nodeId, p.reason]), [
    ['guarded_join', 'l1_receipt_revoked'],
    ['downstream_alloc', 'upstream_paused'],
  ]);
});

test('the runtime checks restored states and abstentions and rejects malformed data and duplicate completion', async () => {
  const graph = enterprisePipelineGraph();

  // Reject reserved object keys as node IDs when validating a graph or loading a saved state.
  for (const badId of ['__proto__', 'constructor', 'prototype', 'toString']) {
    assert.throws(() => validateWorkflowGraph({
      version: 'ava.workflow-graph.v1',
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      nodes: [{ id: badId, stage: 'attribution', actionKey: ACTION_SCREEN }],
    }), /Invalid workflow node id/);
  }
  const baseSpace = createWorkflowSpace(graph, 'space:hardening');
  const rawWire = serializeWorkflowSpace(graph, baseSpace);
  const protoInjected = rawWire.replace('"nodes":{', '"nodes":{"__proto__":{"status":"evil"},');
  assert.throws(() => parseWorkflowSpace(graph, protoInjected), /Unknown node __proto__/);

  // Loading a saved state requires a record for each node declared by the graph.
  const parsedWire = JSON.parse(rawWire) as { nodes: Record<string, unknown> };
  delete parsedWire.nodes.allocate_action;
  assert.throws(() => parseWorkflowSpace(graph, JSON.stringify(parsedWire)), /Missing node allocate_action/);

  // Abstention starts human escalation off-chain and skips the review, verification and allocation steps.
  let abstainedSpace = recordWorkflowNodeCompletion(graph, baseSpace, 'ai_screen', {
    outcome: 'abstained',
    l1ReceiptDigest: keccak256(toHex('l1.abstained')),
    l1Signer: PRINCIPAL_ADDR,
  });
  const evAbstained = evaluateWorkflowSpace(graph, abstainedSpace, POLICY);
  assert.deepEqual(evAbstained.ready.map(r => [r.nodeId, r.substrate.tier]), [['human_escalation', 'offchain-db']]);
  assert.deepEqual([...evAbstained.skippedBranches].sort(), [
    'allocate_action', 'reviewer_a', 'reviewer_b', 'reviewer_c', 'verify_milestone',
  ]);

  // Reject repeated completion and ignore a status field supplied with completion data.
  assert.throws(
    () => recordWorkflowNodeCompletion(graph, abstainedSpace, 'ai_screen', { outcome: 'accepted' }),
    /already completed/,
  );
  const withSneakyStatus = recordWorkflowNodeCompletion(
    graph,
    abstainedSpace,
    'human_escalation',
    { outcome: 'escalated', status: 'pending' } as unknown as { outcome: string },
  );
  assert.equal(withSneakyStatus.nodes.human_escalation?.status, 'completed');

  // A restored state at the same transition stays eligible for allocation.
  let restoredSpace = createWorkflowSpace(graph, 'space:restored');
  restoredSpace = recordWorkflowNodeCompletion(graph, restoredSpace, 'ai_screen', { outcome: 'accepted' });
  restoredSpace = recordWorkflowNodeCompletion(graph, restoredSpace, 'reviewer_a', { outcome: 'approved' });
  restoredSpace = recordWorkflowNodeCompletion(graph, restoredSpace, 'reviewer_b', { outcome: 'approved' });
  restoredSpace = recordWorkflowNodeCompletion(graph, restoredSpace, 'verify_milestone', {
    outcome: 'restored',
    recognisedStateId: 20n,
    transitionId: 5n,
  });
  const evRestored = evaluateWorkflowSpace(graph, restoredSpace, POLICY, {
    recognisedStateById: { '20': { status: RecognitionStatus.Restored, lastTransitionId: 5n } },
  });
  assert.equal(evRestored.invalidatedReliances.length, 0);
  assert.ok(evRestored.ready.some(r => r.nodeId === 'allocate_action'));

  // Check that incomplete read results and extensions from another deployment stop synchronization.
  const coreAddresses = Object.fromEntries(
    Object.keys(avaAbis).map((k, i) => [k, `0x${(i + 1).toString(16).padStart(40, '0')}`]),
  ) as CoreAddresses;
  const multicallAddress = '0x00000000000000000000000000000000000000f2' as Address;
  const sdk = new AvaSdk({ chainId: 31337, addresses: coreAddresses }, { multicallAddress });
  const offchainAnchor = '0x00000000000000000000000000000000000000f1' as Address;
  const extensions = new AvaExtensions(sdk, { offchainAnchor });
  const wrongChainSdk = new AvaSdk({ chainId: 1, addresses: coreAddresses });
  const wrongExt = new AvaExtensions(wrongChainSdk, { offchainAnchor });

  let twoL1Space = recordWorkflowNodeCompletion(graph, baseSpace, 'ai_screen', {
    outcome: 'accepted',
    l1ReceiptDigest: keccak256(toHex('l1.trunc.1')),
    l1Signer: PRINCIPAL_ADDR,
  });
  twoL1Space = recordWorkflowNodeCompletion(graph, twoL1Space, 'reviewer_a', {
    outcome: 'approved',
    l1ReceiptDigest: keccak256(toHex('l1.trunc.2')),
    l1Signer: PRINCIPAL_ADDR,
  });

  const blockHash = keccak256(toHex('block.10'));
  // Simulate an aggregate response with one result for two receipt checks.
  const truncatedAggregate3 = encodeAbiParameters(
    [{ type: 'tuple[]', components: [{ type: 'bool', name: 'success' }, { type: 'bytes', name: 'returnData' }] }],
    [[{ success: true, returnData: zeroHash }]],
  );
  const truncatedClient = {
    getChainId: async () => 31337,
    getBlock: async () => ({ number: 10n, hash: blockHash, timestamp: 1_700_000_000n }),
    request: async ({ method }: { method: string }) => {
      if (method === 'eth_call') return truncatedAggregate3;
      throw new Error(`Unexpected RPC method ${method}`);
    },
    readContract: async ({ functionName }: { functionName: string }) =>
      functionName === 'DEPENDENCIES' ? '0x00000000000000000000000000000000000000f3' : [],
  } as unknown as PublicClient;

  await assert.rejects(
    () => syncWorkflowSpace(truncatedClient, sdk, graph, twoL1Space, POLICY, { extensions: wrongExt }),
    /does not match sdk deployment/,
  );
  await assert.rejects(
    () => syncWorkflowSpace(truncatedClient, sdk, graph, twoL1Space, POLICY, { extensions }),
    AvaReadError,
  );
  const depSpace = recordWorkflowNodeCompletion(graph, baseSpace, 'ai_screen', {
    outcome: 'abstained',
    governedObjectId: 1n,
  });
  await assert.rejects(
    () => syncWorkflowSpace(truncatedClient, sdk, graph, depSpace, POLICY),
    AvaReadError,
  );

  // Extra completion fields have no effect on the saved state hash.
  const polluted = recordWorkflowNodeCompletion(graph, baseSpace, 'ai_screen', {
    outcome: 'accepted',
    extraUnknown: 'should-be-dropped',
  } as unknown as Parameters<typeof recordWorkflowNodeCompletion>[3]);
  const clean = recordWorkflowNodeCompletion(graph, baseSpace, 'ai_screen', { outcome: 'accepted' });
  assert.equal(
    evaluateWorkflowSpace(graph, polluted, POLICY).spaceStateHash,
    evaluateWorkflowSpace(graph, clean, POLICY).spaceStateHash,
  );

  const l1A = keccak256(toHex('quorum.l1.a'));
  const l1B = keccak256(toHex('quorum.l1.b'));
  const l1C = keccak256(toHex('quorum.l1.c'));
  let quorumSpace = recordWorkflowNodeCompletion(graph, baseSpace, 'ai_screen', { outcome: 'accepted' });
  quorumSpace = recordWorkflowNodeCompletion(graph, quorumSpace, 'reviewer_a', {
    outcome: 'approved', l1ReceiptDigest: l1A, l1Signer: PRINCIPAL_ADDR,
  });
  quorumSpace = recordWorkflowNodeCompletion(graph, quorumSpace, 'reviewer_b', {
    outcome: 'approved', l1ReceiptDigest: l1B, l1Signer: PRINCIPAL_ADDR,
  });
  quorumSpace = recordWorkflowNodeCompletion(graph, quorumSpace, 'reviewer_c', {
    outcome: 'approved', l1ReceiptDigest: l1C, l1Signer: PRINCIPAL_ADDR,
  });
  const evWithOneRevoked = evaluateWorkflowSpace(graph, quorumSpace, POLICY, {
    revokedL1Digests: new Set([l1C]),
  });
  const readyJoin = evWithOneRevoked.ready.find(r => r.nodeId === 'verify_milestone');
  assert.ok(readyJoin, 'verify_milestone remains ready with 2/3 valid reviewers');
  // Derive the join parent hash from the two valid receipts.
  let twoOnlySpace = recordWorkflowNodeCompletion(graph, baseSpace, 'ai_screen', { outcome: 'accepted' });
  twoOnlySpace = recordWorkflowNodeCompletion(graph, twoOnlySpace, 'reviewer_a', {
    outcome: 'approved', l1ReceiptDigest: l1A, l1Signer: PRINCIPAL_ADDR,
  });
  twoOnlySpace = recordWorkflowNodeCompletion(graph, twoOnlySpace, 'reviewer_b', {
    outcome: 'approved', l1ReceiptDigest: l1B, l1Signer: PRINCIPAL_ADDR,
  });
  assert.equal(readyJoin.suggestedParentReceiptHash, deriveNodeParentReceiptHash(graph, twoOnlySpace, 'verify_milestone'));

  assert.throws(() => validateWorkflowGraph({
    ...graph,
    nodes: [{ id: 'bad', stage: 'attribution', actionKey: ACTION_SCREEN, dependsOn: 'not-an-array' as unknown as string[] }],
  }), /Invalid dependsOn/);
  assert.throws(() => validateWorkflowGraph({
    ...graph,
    nodes: [
      { id: 'a', stage: 'attribution', actionKey: ACTION_SCREEN },
      { id: 'b', stage: 'verification', actionKey: ACTION_VERIFY, dependsOn: ['a'], when: 'bad' as unknown as { fromNodeId: string; equalsOutcome: string } },
    ],
  }), /Invalid branch guard/);
  assert.throws(() => validateWorkflowGraph({
    ...graph,
    nodes: [{ id: 'bad', stage: 'attribution', actionKey: ACTION_SCREEN, delegation: { allowed: 'yes' as unknown as boolean } }],
  }), /Invalid delegation configuration/);
});

test('workflow regressions: signer-scoped L1 revocation, chunked dependency reads with kernel verification, and picked spaceStateHash', async () => {
  const ALICE = '0x000000000000000000000000000000000000a11c' as Address;
  const BOB = '0x000000000000000000000000000000000000b0b0' as Address;
  const SHARED_DIGEST = keccak256(toHex('shared.l1.digest'));
  const coreAddresses = Object.fromEntries(
    Object.keys(avaAbis).map((k, i) => [k, `0x${(i + 1).toString(16).padStart(40, '0')}`]),
  ) as CoreAddresses;
  const sdk = new AvaSdk({ chainId: 31337, addresses: coreAddresses });
  const offchainAnchor = '0x00000000000000000000000000000000000000f1' as Address;
  const extensions = new AvaExtensions(sdk, { offchainAnchor });
  const blockHash = keccak256(toHex('block.regression'));

  // 1. Bob revoking digest D must NOT invalidate Alice's node with the same digest D.
  const dualSignerGraph: WorkflowGraph = {
    version: 'ava.workflow-graph.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    nodes: [
      { id: 'alice_node', stage: 'attribution', actionKey: ACTION_REVIEW },
      { id: 'bob_node', stage: 'attribution', actionKey: ACTION_REVIEW },
    ],
  };
  let dualSpace = createWorkflowSpace(dualSignerGraph, 'space:dual-signer');
  dualSpace = recordWorkflowNodeCompletion(dualSignerGraph, dualSpace, 'alice_node', {
    outcome: 'ok', l1ReceiptDigest: SHARED_DIGEST, l1Signer: ALICE,
  });
  dualSpace = recordWorkflowNodeCompletion(dualSignerGraph, dualSpace, 'bob_node', {
    outcome: 'ok', l1ReceiptDigest: SHARED_DIGEST, l1Signer: BOB,
  });
  const dualClient = {
    getChainId: async () => 31337,
    getBlock: async () => ({ number: 20n, hash: blockHash, timestamp: 1_700_000_000n }),
    request: async ({ method, params }: { method: string; params?: unknown[] }) => {
      assert.equal(method, 'eth_call');
      const call = (params as [{ data: Hex }])[0];
      const isBob = call.data.toLowerCase().includes(BOB.slice(2).toLowerCase());
      return encodeAbiParameters([{ type: 'bool' }], [isBob]);
    },
  } as unknown as PublicClient;

  const syncedDual = await syncWorkflowSpace(dualClient, sdk, dualSignerGraph, dualSpace, POLICY, { extensions });
  assert.deepEqual(syncedDual.evaluation.invalidatedReliances.map(i => i.nodeId), ['bob_node']);

  // 2. dependenciesCurrentBatch is chunked into <=128-ID calls and verifies GOVERNANCE_KERNEL().
  const manyNodes = Array.from({ length: 130 }, (_, idx) => ({
    id: `n_${idx}`,
    stage: 'verification' as const,
    actionKey: ACTION_VERIFY,
  }));
  const manyGraph: WorkflowGraph = {
    version: 'ava.workflow-graph.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    nodes: manyNodes,
  };
  let manySpace = createWorkflowSpace(manyGraph, 'space:many-deps');
  for (let i = 0; i < 130; i++) {
    manySpace = recordWorkflowNodeCompletion(manyGraph, manySpace, `n_${i}`, {
      outcome: 'vested',
      governedObjectId: BigInt(i + 1),
    });
  }
  const depsAddr = '0x00000000000000000000000000000000000000d1' as Address;
  const { decodeFunctionData, encodeFunctionResult, parseAbi } = await import('viem');
  const syncTestAbi = parseAbi([
    'function DEPENDENCIES() view returns (address)',
    'function GOVERNANCE_KERNEL() view returns (address)',
    'function dependenciesCurrentBatch(uint256[] objectIds) view returns (bool[])',
  ]);
  const chunkSizes: number[] = [];
  let kernelChecked = false;
  let badKernelHost = false;
  const chunkClient = {
    getChainId: async () => 31337,
    getBlock: async () => ({ number: 21n, hash: blockHash, timestamp: 1_700_000_000n }),
    request: async ({ method, params }: { method: string; params?: unknown[] }) => {
      assert.equal(method, 'eth_call');
      const call = (params as [{ to: Address; data: Hex }])[0];
      const decoded = decodeFunctionData({ abi: syncTestAbi, data: call.data });
      if (decoded.functionName === 'DEPENDENCIES') {
        return encodeFunctionResult({ abi: syncTestAbi, functionName: 'DEPENDENCIES', result: depsAddr });
      }
      if (decoded.functionName === 'GOVERNANCE_KERNEL') {
        kernelChecked = true;
        return encodeFunctionResult({
          abi: syncTestAbi,
          functionName: 'GOVERNANCE_KERNEL',
          result: badKernelHost ? ALICE : coreAddresses.kernel,
        });
      }
      if (decoded.functionName === 'dependenciesCurrentBatch') {
        const ids = decoded.args[0] as readonly bigint[];
        chunkSizes.push(ids.length);
        return encodeFunctionResult({
          abi: syncTestAbi,
          functionName: 'dependenciesCurrentBatch',
          result: ids.map(() => true),
        });
      }
      throw new Error('Unexpected call');
    },
  } as unknown as PublicClient;

  const syncedMany = await syncWorkflowSpace(chunkClient, sdk, manyGraph, manySpace, POLICY);
  assert.equal(kernelChecked, true, 'GOVERNANCE_KERNEL() must be verified on discovered DEPENDENCIES host');
  assert.deepEqual(chunkSizes, [128, 2]);
  assert.equal(Object.keys(syncedMany.liveChecks.dependencyCurrentByObjectId ?? {}).length, 130);

  badKernelHost = true;
  await assert.rejects(() => syncWorkflowSpace(chunkClient, sdk, manyGraph, manySpace, POLICY), AvaReadError);

  // 2b. A mid-read reorg during syncWorkflowSpace classifies as CanonicalSnapshotChanged instead of generic AvaReadError.
  const reorgedBlockHash = keccak256(toHex('block.regression.reorged'));
  const reorgClient = {
    getChainId: async () => 31337,
    getBlock: async (params: { blockTag?: string; blockNumber?: bigint }) => ({
      number: 21n,
      hash: params.blockTag === 'latest' ? blockHash : reorgedBlockHash,
      timestamp: 1_700_000_000n,
    }),
    request: async () => {
      throw Object.assign(new Error('header not found'), { code: -32603 });
    },
  } as unknown as PublicClient;
  await assert.rejects(
    () => syncWorkflowSpace(reorgClient, sdk, dualSignerGraph, dualSpace, POLICY, { extensions }),
    (err: unknown) => err instanceof CanonicalSnapshotChanged,
  );

  // 3. spaceStateHash matches pre- and post-serialization even if raw state.nodes has extra own properties.
  const rawWithExtra = {
    ...dualSpace,
    nodes: {
      ...dualSpace.nodes,
      alice_node: { ...dualSpace.nodes.alice_node!, extraVolatileProp: 'ignored-on-serialize' },
    },
  };
  const roundtripped = parseWorkflowSpace(dualSignerGraph, serializeWorkflowSpace(dualSignerGraph, rawWithExtra));
  assert.equal(
    evaluateWorkflowSpace(dualSignerGraph, rawWithExtra, POLICY).spaceStateHash,
    evaluateWorkflowSpace(dualSignerGraph, roundtripped, POLICY).spaceStateHash,
  );
});

test('syncWorkflowSpace shares the pinned dependencies helper cache with sdk.objectDependencies', async () => {
  const { createPublicClient, custom, decodeFunctionData, encodeFunctionResult, parseAbi } = await import('viem');
  const coreAddresses: CoreAddresses = {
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
  const depsAddr = '0x00000000000000000000000000000000000000d1' as Address;
  const blockHash = keccak256(toHex('block.pinned.dependencies.share'));
  const sdk = new AvaSdk({ chainId: 31337, addresses: coreAddresses });
  const graph: WorkflowGraph = {
    version: 'ava.workflow-graph.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    nodes: [{ id: 'verify', stage: 'verification', actionKey: ACTION_VERIFY }],
  };
  const space = recordWorkflowNodeCompletion(graph, createWorkflowSpace(graph, 'space:pinned-deps'), 'verify', {
    outcome: 'vested',
    governedObjectId: 11n,
  });

  const helperAbi = parseAbi([
    'function DEPENDENCIES() view returns (address)',
    'function GOVERNANCE_KERNEL() view returns (address)',
    'function dependenciesCurrentBatch(uint256[] objectIds) view returns (bool[])',
    'function getDependencies(uint256 objectId) view returns ((uint256 recognisedStateId,uint256 transitionId)[])',
  ]);
  const calls: string[] = [];
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      async request({ method, params }) {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getBlockByHash' || method === 'eth_getBlockByNumber') {
          return { number: '0x15', hash: blockHash, timestamp: '0x65f00000', transactions: [] };
        }
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        const decoded = decodeFunctionData({ abi: helperAbi, data });
        calls.push(decoded.functionName);
        if (decoded.functionName === 'DEPENDENCIES') {
          assert.equal(to.toLowerCase(), coreAddresses.kernel.toLowerCase());
          return encodeFunctionResult({ abi: helperAbi, functionName: 'DEPENDENCIES', result: depsAddr });
        }
        if (decoded.functionName === 'GOVERNANCE_KERNEL') {
          assert.equal(to.toLowerCase(), depsAddr.toLowerCase());
          return encodeFunctionResult({ abi: helperAbi, functionName: 'GOVERNANCE_KERNEL', result: coreAddresses.kernel });
        }
        if (decoded.functionName === 'dependenciesCurrentBatch') {
          assert.equal(to.toLowerCase(), depsAddr.toLowerCase());
          const ids = decoded.args[0] as readonly bigint[];
          return encodeFunctionResult({ abi: helperAbi, functionName: 'dependenciesCurrentBatch', result: ids.map(() => true) });
        }
        if (decoded.functionName === 'getDependencies') {
          assert.equal(to.toLowerCase(), depsAddr.toLowerCase());
          return encodeFunctionResult({
            abi: helperAbi,
            functionName: 'getDependencies',
            result: [{ recognisedStateId: 3n, transitionId: 9n }],
          });
        }
        throw new Error(`Unexpected call: ${data}`);
      },
    }, { retryCount: 0 }),
  });

  await sdk.withPinnedHelpers({ blockHash, requireCanonical: true }, async pinned => {
    const synced = await syncWorkflowSpace(client, sdk, graph, space, POLICY, { point: pinned });
    assert.equal(synced.liveChecks.dependencyCurrentByObjectId?.['11'], true);
    const depsAfterSync = calls.filter(fn => fn === 'DEPENDENCIES').length;
    const kernelAfterSync = calls.filter(fn => fn === 'GOVERNANCE_KERNEL').length;
    assert.equal(depsAfterSync, 1);
    assert.equal(kernelAfterSync, 1);

    const deps = await sdk.objectDependencies(client, 11n, pinned);
    assert.deepEqual(deps, [{ recognisedStateId: 3n, transitionId: 9n }]);
    assert.equal(calls.filter(fn => fn === 'DEPENDENCIES').length, 1, 'objectDependencies must reuse cached dependencies helper without extra DEPENDENCIES() RPC');
    assert.equal(calls.filter(fn => fn === 'GOVERNANCE_KERNEL').length, 1, 'objectDependencies must reuse cached dependencies helper without extra GOVERNANCE_KERNEL() RPC');
    assert.equal(calls.filter(fn => fn === 'getDependencies').length, 1);
  });
});

test('syncWorkflowSpace validates recognised state reference id and marks cross-app or cross-workflow states ineligible', async () => {
  const { decodeFunctionData, encodeFunctionResult, parseAbi } = await import('viem');
  const coreAddresses = Object.fromEntries(
    Object.keys(avaAbis).map((k, i) => [k, `0x${(i + 1).toString(16).padStart(40, '0')}`]),
  ) as CoreAddresses;
  const sdk = new AvaSdk({ chainId: 31337, addresses: coreAddresses });
  const graph: WorkflowGraph = {
    version: 'ava.workflow-graph.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    nodes: [
      { id: 'verify_milestone', stage: 'verification', actionKey: ACTION_VERIFY },
      { id: 'allocate_action', stage: 'allocation', actionKey: ACTION_ALLOCATE, dependsOn: ['verify_milestone'] },
    ],
  };
  const space = recordWorkflowNodeCompletion(graph, createWorkflowSpace(graph, 'space:ref-scope'), 'verify_milestone', {
    outcome: 'vested',
    recognisedStateId: 20n,
    transitionId: 3n,
  });
  const blockHash = keccak256(toHex('block.ref.scope'));
  const depsAddr = '0x00000000000000000000000000000000000000d2' as Address;
  const refAbi = parseAbi([
    'function DEPENDENCIES() view returns (address)',
    'function GOVERNANCE_KERNEL() view returns (address)',
    'function dependenciesCurrentBatch(uint256[] objectIds) view returns (bool[])',
    'function getRecognisedStateReference(uint256 id) view returns ((uint256 id, uint256 governedObjectId, bytes32 appId, bytes32 workflowKey, uint256 packageId, uint8 stage, uint8 status, bytes32 subjectId, uint256 evidenceReceiptId, uint256 disclosurePolicyId, uint256 lastTransitionId) stateRef)',
  ]);

  const makeRefClient = (ref: { id: bigint; appId: Hex; workflowKey: Hex; status?: number; lastTransitionId?: bigint }) => ({
    getChainId: async () => 31337,
    getBlock: async () => ({ number: 30n, hash: blockHash, timestamp: 1_700_000_000n }),
    request: async ({ method, params }: { method: string; params?: unknown[] }) => {
      assert.equal(method, 'eth_call');
      const [{ data }] = params as [{ data: Hex }];
      const decoded = decodeFunctionData({ abi: refAbi, data });
      if (decoded.functionName === 'DEPENDENCIES') {
        return encodeFunctionResult({ abi: refAbi, functionName: 'DEPENDENCIES', result: depsAddr });
      }
      if (decoded.functionName === 'GOVERNANCE_KERNEL') {
        return encodeFunctionResult({ abi: refAbi, functionName: 'GOVERNANCE_KERNEL', result: coreAddresses.kernel });
      }
      if (decoded.functionName === 'dependenciesCurrentBatch') {
        const ids = decoded.args[0] as readonly bigint[];
        return encodeFunctionResult({ abi: refAbi, functionName: 'dependenciesCurrentBatch', result: ids.map(() => true) });
      }
      assert.equal(decoded.functionName, 'getRecognisedStateReference');
      return encodeFunctionResult({
        abi: refAbi,
        functionName: 'getRecognisedStateReference',
        result: {
          id: ref.id,
          governedObjectId: 10n,
          appId: ref.appId,
          workflowKey: ref.workflowKey,
          packageId: 1n,
          stage: 2,
          status: ref.status ?? RecognitionStatus.Vested,
          subjectId: zeroHash,
          evidenceReceiptId: 1n,
          disclosurePolicyId: 1n,
          lastTransitionId: ref.lastTransitionId ?? 3n,
        },
      });
    },
  } as unknown as PublicClient);

  // 1. Matching id, appId, and workflowKey stays eligible and leaves downstream ready.
  const ok = await syncWorkflowSpace(makeRefClient({ id: 20n, appId: APP_ID, workflowKey: WORKFLOW_KEY }), sdk, graph, space, POLICY);
  assert.deepEqual(ok.evaluation.invalidatedReliances, []);
  assert.deepEqual(ok.evaluation.ready.map(r => r.nodeId), ['allocate_action']);

  // 2. Mismatched ref.id throws AvaReadError.
  await assert.rejects(
    () => syncWorkflowSpace(makeRefClient({ id: 999n, appId: APP_ID, workflowKey: WORKFLOW_KEY }), sdk, graph, space, POLICY),
    AvaReadError,
  );

  // 3. Cross-app or cross-workflow state is marked ineligible/invalidated and pauses downstream allocation.
  const otherApp = keccak256(toHex('ava.workflow.other.app'));
  const otherWf = keccak256(toHex('ava.workflow.other.pipeline'));
  for (const foreign of [
    { id: 20n, appId: otherApp, workflowKey: WORKFLOW_KEY },
    { id: 20n, appId: APP_ID, workflowKey: otherWf },
  ]) {
    const synced = await syncWorkflowSpace(makeRefClient(foreign), sdk, graph, space, POLICY);
    assert.equal(synced.liveChecks.recognisedStateById?.['20']?.status, RecognitionStatus.None);
    assert.deepEqual(synced.evaluation.ready, []);
    assert.ok(synced.evaluation.invalidatedReliances.some(i => i.nodeId === 'verify_milestone' && i.reason === 'upstream_state_changed'));
    assert.ok(synced.evaluation.paused.some(p => p.nodeId === 'allocate_action' && p.reason === 'upstream_state_changed'));
  }
});

test('syncWorkflowSpace does not poison pinned helper cache on wrong chainId or mid-read reorg', async () => {
  const { createPublicClient, custom, decodeFunctionData, encodeFunctionResult, parseAbi } = await import('viem');
  const coreAddresses: CoreAddresses = {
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
  const poisonedDepsAddr = '0x000000000000000000000000000000000000bad1' as Address;
  const realDepsAddr = '0x00000000000000000000000000000000000000d1' as Address;
  const blockHash = keccak256(toHex('block.pinned.cache.safety'));
  const reorgedHash = keccak256(toHex('block.pinned.cache.reorged'));
  const sdk = new AvaSdk({ chainId: 31337, addresses: coreAddresses });
  const graph: WorkflowGraph = {
    version: 'ava.workflow-graph.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    nodes: [{ id: 'verify', stage: 'verification', actionKey: ACTION_VERIFY }],
  };
  const space = recordWorkflowNodeCompletion(graph, createWorkflowSpace(graph, 'space:pinned-safety'), 'verify', {
    outcome: 'vested',
    governedObjectId: 11n,
  });
  const helperAbi = parseAbi([
    'function DEPENDENCIES() view returns (address)',
    'function GOVERNANCE_KERNEL() view returns (address)',
    'function dependenciesCurrentBatch(uint256[] objectIds) view returns (bool[])',
    'function getDependencies(uint256 objectId) view returns ((uint256 recognisedStateId,uint256 transitionId)[])',
  ]);

  // Case 1: Wrong chainId during syncWorkflowSpace must not poison pinned cache.
  {
    let chainIdHex: Hex = '0x1';
    let advertisedDeps: Address = poisonedDepsAddr;
    const callTargets: { fn: string; to: Address }[] = [];
    const client = createPublicClient({
      cacheTime: 0,
      transport: custom({
        async request({ method, params }) {
          if (method === 'eth_chainId') return chainIdHex;
          if (method === 'eth_getBlockByHash' || method === 'eth_getBlockByNumber') {
            return { number: '0x15', hash: blockHash, timestamp: '0x65f00000', transactions: [] };
          }
          assert.equal(method, 'eth_call');
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const decoded = decodeFunctionData({ abi: helperAbi, data });
          callTargets.push({ fn: decoded.functionName, to });
          if (decoded.functionName === 'DEPENDENCIES') {
            return encodeFunctionResult({ abi: helperAbi, functionName: 'DEPENDENCIES', result: advertisedDeps });
          }
          if (decoded.functionName === 'GOVERNANCE_KERNEL') {
            return encodeFunctionResult({ abi: helperAbi, functionName: 'GOVERNANCE_KERNEL', result: coreAddresses.kernel });
          }
          if (decoded.functionName === 'dependenciesCurrentBatch') {
            const ids = decoded.args[0] as readonly bigint[];
            return encodeFunctionResult({ abi: helperAbi, functionName: 'dependenciesCurrentBatch', result: ids.map(() => true) });
          }
          if (decoded.functionName === 'getDependencies') {
            return encodeFunctionResult({
              abi: helperAbi,
              functionName: 'getDependencies',
              result: [{ recognisedStateId: 5n, transitionId: 2n }],
            });
          }
          throw new Error(`Unexpected call: ${data}`);
        },
      }, { retryCount: 0 }),
    });

    await sdk.withPinnedHelpers({ blockHash, requireCanonical: true }, async pinned => {
      await assert.rejects(() => syncWorkflowSpace(client, sdk, graph, space, POLICY, { point: pinned }), AvaReadError);

      // Switch to the expected chain and real dependencies helper; subsequent reads must not reuse poisonedDepsAddr.
      chainIdHex = '0x7a69';
      advertisedDeps = realDepsAddr;
      callTargets.length = 0;

      const deps = await sdk.objectDependencies(client, 11n, pinned);
      assert.deepEqual(deps, [{ recognisedStateId: 5n, transitionId: 2n }]);
      assert.equal(callTargets.some(c => c.to.toLowerCase() === poisonedDepsAddr.toLowerCase()), false);
      assert.equal(callTargets.some(c => c.fn === 'DEPENDENCIES'), true);
      assert.equal(callTargets.some(c => c.fn === 'getDependencies' && c.to.toLowerCase() === realDepsAddr.toLowerCase()), true);

      // Subsequent syncWorkflowSpace reuses the valid cached realDepsAddr without hitting poisonedDepsAddr.
      callTargets.length = 0;
      const synced = await syncWorkflowSpace(client, sdk, graph, space, POLICY, { point: pinned });
      assert.equal(synced.liveChecks.dependencyCurrentByObjectId?.['11'], true);
      assert.equal(callTargets.some(c => c.to.toLowerCase() === poisonedDepsAddr.toLowerCase()), false);
      assert.equal(callTargets.some(c => c.fn === 'dependenciesCurrentBatch' && c.to.toLowerCase() === realDepsAddr.toLowerCase()), true);
    });
  }

  // Case 2: Mid-read reorg (CanonicalSnapshotChanged) after GOVERNANCE_KERNEL() check must not poison pinned cache.
  {
    let triggerReorgAfterDepRead = true;
    let reorgActive = false;
    let advertisedDeps: Address = poisonedDepsAddr;
    const callTargets: { fn: string; to: Address }[] = [];
    const client = createPublicClient({
      cacheTime: 0,
      transport: custom({
        async request({ method, params }) {
          if (method === 'eth_chainId') return '0x7a69';
          if (method === 'eth_getBlockByHash') {
            return { number: '0x15', hash: blockHash, timestamp: '0x65f00000', transactions: [] };
          }
          if (method === 'eth_getBlockByNumber') {
            return { number: '0x15', hash: reorgActive ? reorgedHash : blockHash, timestamp: '0x65f00000', transactions: [] };
          }
          assert.equal(method, 'eth_call');
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const decoded = decodeFunctionData({ abi: helperAbi, data });
          callTargets.push({ fn: decoded.functionName, to });
          if (decoded.functionName === 'DEPENDENCIES') {
            return encodeFunctionResult({ abi: helperAbi, functionName: 'DEPENDENCIES', result: advertisedDeps });
          }
          if (decoded.functionName === 'GOVERNANCE_KERNEL') {
            return encodeFunctionResult({ abi: helperAbi, functionName: 'GOVERNANCE_KERNEL', result: coreAddresses.kernel });
          }
          if (decoded.functionName === 'dependenciesCurrentBatch') {
            if (triggerReorgAfterDepRead) reorgActive = true;
            const ids = decoded.args[0] as readonly bigint[];
            return encodeFunctionResult({ abi: helperAbi, functionName: 'dependenciesCurrentBatch', result: ids.map(() => true) });
          }
          if (decoded.functionName === 'getDependencies') {
            return encodeFunctionResult({
              abi: helperAbi,
              functionName: 'getDependencies',
              result: [{ recognisedStateId: 8n, transitionId: 4n }],
            });
          }
          throw new Error(`Unexpected call: ${data}`);
        },
      }, { retryCount: 0 }),
    });

    await sdk.withPinnedHelpers({ blockHash, requireCanonical: true }, async pinned => {
      await assert.rejects(
        () => syncWorkflowSpace(client, sdk, graph, space, POLICY, { point: pinned }),
        (err: unknown) => err instanceof CanonicalSnapshotChanged,
      );

      // Restore canonical view and legitimate helper address; subsequent calls must rediscover realDepsAddr.
      triggerReorgAfterDepRead = false;
      reorgActive = false;
      advertisedDeps = realDepsAddr;
      callTargets.length = 0;

      const synced = await syncWorkflowSpace(client, sdk, graph, space, POLICY, { point: pinned });
      assert.equal(synced.liveChecks.dependencyCurrentByObjectId?.['11'], true);
      assert.equal(callTargets.some(c => c.to.toLowerCase() === poisonedDepsAddr.toLowerCase()), false);
      assert.equal(callTargets.some(c => c.fn === 'DEPENDENCIES'), true);
      assert.equal(callTargets.some(c => c.fn === 'dependenciesCurrentBatch' && c.to.toLowerCase() === realDepsAddr.toLowerCase()), true);

      callTargets.length = 0;
      const deps = await sdk.objectDependencies(client, 11n, pinned);
      assert.deepEqual(deps, [{ recognisedStateId: 8n, transitionId: 4n }]);
      assert.equal(callTargets.some(c => c.to.toLowerCase() === poisonedDepsAddr.toLowerCase()), false);
      assert.equal(callTargets.some(c => c.fn === 'getDependencies' && c.to.toLowerCase() === realDepsAddr.toLowerCase()), true);
    });
  }
});

test('parseWorkflowSpace rejects oversized decimal strings before BigInt parsing', () => {
  const graph = enterprisePipelineGraph();
  const base = createWorkflowSpace(graph, 'space:bigint-cap');
  const completed = recordWorkflowNodeCompletion(graph, base, 'verify_milestone', {
    outcome: 'vested',
    recognisedStateId: 20n,
    transitionId: 3n,
  });
  const parsedWire = JSON.parse(serializeWorkflowSpace(graph, completed)) as {
    nodes: Record<string, Record<string, unknown>>;
  };
  parsedWire.nodes.verify_milestone!.recognisedStateId = '9'.repeat(200_000);
  const t0 = performance.now();
  assert.throws(
    () => parseWorkflowSpace(graph, JSON.stringify(parsedWire)),
    /Invalid serialized bigint field/,
  );
  assert.ok(performance.now() - t0 < 250, 'oversized serialized bigint must fail fast');
});

test('syncWorkflowSpace rejects out-of-range uint8 status words in getRecognisedStateReference with AvaReadError', async () => {
  const { parseAbiParameters } = await import('viem');
  const coreAddresses: CoreAddresses = {
    applications: '0x0000000000000000000000000000000000000011',
    identities: '0x0000000000000000000000000000000000000012',
    authority: '0x0000000000000000000000000000000000000013',
    packages: '0x0000000000000000000000000000000000000014',
    disclosure: '0x0000000000000000000000000000000000000015',
    evidence: '0x0000000000000000000000000000000000000016',
    kernel: '0x0000000000000000000000000000000000000017',
    requests: '0x0000000000000000000000000000000000000018',
    challenges: '0x0000000000000000000000000000000000000019',
  };
  const sdk = new AvaSdk({ chainId: 31337, addresses: coreAddresses });
  const graph: WorkflowGraph = {
    version: 'ava.workflow-graph.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    nodes: [
      { id: 'verify_milestone', stage: 'verification', actionKey: ACTION_VERIFY },
      { id: 'allocate_action', stage: 'allocation', actionKey: ACTION_ALLOCATE, dependsOn: ['verify_milestone'] },
    ],
  };
  const space = recordWorkflowNodeCompletion(graph, createWorkflowSpace(graph, 'space:ref-status-bounds'), 'verify_milestone', {
    outcome: 'vested',
    recognisedStateId: 20n,
    transitionId: 3n,
  });
  const blockHash = keccak256(toHex('block.ref.status.bounds'));
  for (const dirtyStatusWord of [256n, 1n << 60n]) {
    const encoded = encodeAbiParameters(
      parseAbiParameters('(uint256,uint256,bytes32,bytes32,uint256,uint256,uint256,bytes32,uint256,uint256,uint256)'),
      [[20n, 10n, APP_ID, WORKFLOW_KEY, 1n, 2n, dirtyStatusWord, zeroHash, 1n, 1n, 3n]],
    );
    const client = {
      getChainId: async () => 31337,
      getBlock: async () => ({ number: 30n, hash: blockHash, timestamp: 1_700_000_000n }),
      request: async ({ method }: { method: string }) => {
        assert.equal(method, 'eth_call');
        return encoded;
      },
    } as unknown as PublicClient;
    await assert.rejects(
      () => syncWorkflowSpace(client, sdk, graph, space, POLICY),
      AvaReadError,
      `dirty uint8 status word ${dirtyStatusWord} must throw AvaReadError`,
    );
  }
});

test('syncWorkflowSpace validates ref.governedObjectId, checks omitted object dependencies, and validates pending mandate scope and type', async () => {
  const { decodeFunctionData, encodeFunctionResult, parseAbi } = await import('viem');
  const coreAddresses = Object.fromEntries(
    Object.keys(avaAbis).map((k, i) => [k, `0x${(i + 1).toString(16).padStart(40, '0')}`]),
  ) as CoreAddresses;
  const delegation = '0x00000000000000000000000000000000000000f5' as Address;
  const depsAddr = '0x00000000000000000000000000000000000000d5' as Address;
  const sdk = new AvaSdk({ chainId: 31337, addresses: coreAddresses });
  const extensions = new AvaExtensions(sdk, { delegation });
  const blockHash = keccak256(toHex('block.workflow.mandate-scope'));
  const syncAbi = parseAbi([
    'function DEPENDENCIES() view returns (address)',
    'function GOVERNANCE_KERNEL() view returns (address)',
    'function dependenciesCurrentBatch(uint256[] objectIds) view returns (bool[])',
    'function getRecognisedStateReference(uint256 id) view returns ((uint256 id, uint256 governedObjectId, bytes32 appId, bytes32 workflowKey, uint256 packageId, uint8 stage, uint8 status, bytes32 subjectId, uint256 evidenceReceiptId, uint256 disclosurePolicyId, uint256 lastTransitionId) stateRef)',
    'function isMandateActive(uint256 mandateId) view returns (bool)',
    'function getMandate(uint256 mandateId) view returns ((uint256 id, bytes32 appId, bytes32 workflowKey, bytes32 roleKey, bytes32 actionKey, bytes32 principalSubjectId, bytes32 scopeHash, bytes32 exactCallHash, bytes32 policyModuleIdentityHash, address principalAccount, uint64 principalEpoch, uint32 maxUses, address delegate, uint64 validAfter, uint32 usedCount, address target, bytes4 selector, uint64 validUntil, address policyModule, uint64 grantedAt, bool allowOffchainReceipts, bool revoked, bool frozen) mandate)',
  ]);

  const graph: WorkflowGraph = {
    version: 'ava.workflow-graph.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    nodes: [
      { id: 'verify_milestone', stage: 'verification', actionKey: ACTION_VERIFY },
      {
        id: 'allocate_action',
        stage: 'allocation',
        actionKey: ACTION_ALLOCATE,
        dependsOn: ['verify_milestone'],
        delegation: { allowed: true, mandateRequired: true },
      },
    ],
  };

  const makeClient = (opts: {
    refObjectId?: bigint;
    depCurrent?: Record<string, boolean>;
    mandate?: {
      appId?: Hex;
      workflowKey?: Hex;
      actionKey?: Hex;
      allowOffchainReceipts?: boolean;
      active?: boolean;
      revert?: boolean;
    };
  }) => {
    const queriedObjectIds: bigint[] = [];
    const client = {
      getChainId: async () => 31337,
      getBlock: async () => ({ number: 40n, hash: blockHash, timestamp: 1_700_000_000n }),
      request: async ({ method, params }: { method: string; params?: unknown[] }) => {
        assert.equal(method, 'eth_call');
        const [{ data }] = params as [{ to: Address; data: Hex }];
        const decoded = decodeFunctionData({ abi: syncAbi, data });
        if (decoded.functionName === 'DEPENDENCIES') {
          return encodeFunctionResult({ abi: syncAbi, functionName: 'DEPENDENCIES', result: depsAddr });
        }
        if (decoded.functionName === 'GOVERNANCE_KERNEL') {
          return encodeFunctionResult({ abi: syncAbi, functionName: 'GOVERNANCE_KERNEL', result: coreAddresses.kernel });
        }
        if (decoded.functionName === 'dependenciesCurrentBatch') {
          const ids = decoded.args[0] as readonly bigint[];
          queriedObjectIds.push(...ids);
          return encodeFunctionResult({
            abi: syncAbi,
            functionName: 'dependenciesCurrentBatch',
            result: ids.map(id => opts.depCurrent?.[id.toString()] ?? true),
          });
        }
        if (decoded.functionName === 'getRecognisedStateReference') {
          return encodeFunctionResult({
            abi: syncAbi,
            functionName: 'getRecognisedStateReference',
            result: {
              id: 20n,
              governedObjectId: opts.refObjectId ?? 10n,
              appId: APP_ID,
              workflowKey: WORKFLOW_KEY,
              packageId: 1n,
              stage: 2,
              status: RecognitionStatus.Vested,
              subjectId: zeroHash,
              evidenceReceiptId: 1n,
              disclosurePolicyId: 1n,
              lastTransitionId: 3n,
            },
          });
        }
        if (decoded.functionName === 'isMandateActive') {
          return encodeFunctionResult({ abi: syncAbi, functionName: 'isMandateActive', result: opts.mandate?.active ?? true });
        }
        if (decoded.functionName === 'getMandate') {
          if (opts.mandate?.revert) {
            throw Object.assign(new Error('execution reverted'), { code: 3, data: '0x08c379a0' });
          }
          return encodeFunctionResult({
            abi: syncAbi,
            functionName: 'getMandate',
            result: {
              id: decoded.args[0] as bigint,
              appId: opts.mandate?.appId ?? APP_ID,
              workflowKey: opts.mandate?.workflowKey ?? WORKFLOW_KEY,
              roleKey: zeroHash,
              actionKey: opts.mandate?.actionKey ?? ACTION_ALLOCATE,
              principalSubjectId: zeroHash,
              scopeHash: zeroHash,
              exactCallHash: zeroHash,
              policyModuleIdentityHash: zeroHash,
              principalAccount: PRINCIPAL_ADDR,
              principalEpoch: 1n,
              maxUses: opts.mandate?.allowOffchainReceipts ? 0 : 1,
              delegate: PRINCIPAL_ADDR,
              validAfter: 1n,
              usedCount: 0,
              target: coreAddresses.requests,
              selector: '0x00000001',
              validUntil: 999999n,
              policyModule: '0x0000000000000000000000000000000000000000',
              grantedAt: 1n,
              allowOffchainReceipts: opts.mandate?.allowOffchainReceipts ?? false,
              revoked: false,
              frozen: false,
            },
          });
        }
        throw new Error(`Unexpected call: ${(decoded as { functionName: string }).functionName}`);
      },
    } as unknown as PublicClient;
    return { client, queriedObjectIds };
  };

  const makeSpace = (governedObjectId?: bigint) => {
    let space = recordWorkflowNodeCompletion(graph, createWorkflowSpace(graph, 'space:workflow-mandate-scope'), 'verify_milestone', {
      outcome: 'vested',
      recognisedStateId: 20n,
      transitionId: 3n,
      ...(governedObjectId !== undefined ? { governedObjectId } : {}),
    });
    return { ...space, nodes: { ...space.nodes, allocate_action: { status: 'pending' as const, mandateId: 7n } } };
  };

  // 1. Healthy matching object and on-chain mandate marks allocate_action ready.
  {
    const { client, queriedObjectIds } = makeClient({ refObjectId: 10n, depCurrent: { '10': true }, mandate: {} });
    const synced = await syncWorkflowSpace(client, sdk, graph, makeSpace(10n), POLICY, { extensions });
    assert.deepEqual(synced.evaluation.ready.map(r => r.nodeId), ['allocate_action']);
    assert.deepEqual(queriedObjectIds, [10n]);
  }

  // 2. Mismatched node-pinned governedObjectId marks recognisedStateById['20'].status = 0 and pauses allocate_action.
  {
    const { client, queriedObjectIds } = makeClient({ refObjectId: 10n, depCurrent: { '10': true, '99': true }, mandate: {} });
    const synced = await syncWorkflowSpace(client, sdk, graph, makeSpace(99n), POLICY, { extensions });
    assert.equal(synced.liveChecks.recognisedStateById?.['20']?.status, 0);
    assert.ok(queriedObjectIds.includes(10n), 'ref.governedObjectId must be checked in dependenciesCurrentBatch');
    assert.deepEqual(synced.evaluation.ready, []);
  }

  // 3. Omitted governedObjectId with stale ref.governedObjectId dependency is NOT marked ready.
  {
    const { client, queriedObjectIds } = makeClient({ refObjectId: 10n, depCurrent: { '10': false }, mandate: {} });
    const synced = await syncWorkflowSpace(client, sdk, graph, makeSpace(undefined), POLICY, { extensions });
    assert.ok(queriedObjectIds.includes(10n));
    assert.equal(synced.liveChecks.dependencyCurrentByObjectId?.['10'], false);
    assert.deepEqual(synced.evaluation.ready, []);
    assert.ok(synced.evaluation.invalidatedReliances.some(i => i.nodeId === 'verify_milestone' && i.reason === 'dependency_invalidated'));
  }

  // 4. Wrong appId / workflowKey / actionKey or allowOffchainReceipts=true marks mandate inactive and pauses allocate_action.
  const otherBytes32 = keccak256(toHex('ava.workflow.wrong.scope'));
  for (const [label, mandateOverride] of [
    ['wrong appId', { appId: otherBytes32 }],
    ['wrong workflowKey', { workflowKey: otherBytes32 }],
    ['wrong actionKey', { actionKey: otherBytes32 }],
    ['offchain mandate', { allowOffchainReceipts: true }],
  ] as const) {
    const { client } = makeClient({ refObjectId: 10n, depCurrent: { '10': true }, mandate: mandateOverride });
    const synced = await syncWorkflowSpace(client, sdk, graph, makeSpace(10n), POLICY, { extensions });
    assert.equal(synced.liveChecks.activeMandateById?.['7'], false, label);
    assert.deepEqual(synced.evaluation.ready, [], label);
    assert.ok(synced.evaluation.paused.some(p => p.nodeId === 'allocate_action' && p.reason === 'mandate_inactive'), label);
  }

  // 5. Inactive mandate whose getMandate reverts marks activeMandateById['7'] = false instead of throwing AvaReadError.
  {
    const { client } = makeClient({ refObjectId: 10n, depCurrent: { '10': true }, mandate: { active: false, revert: true } });
    const synced = await syncWorkflowSpace(client, sdk, graph, makeSpace(10n), POLICY, { extensions });
    assert.equal(synced.liveChecks.activeMandateById?.['7'], false);
    assert.deepEqual(synced.evaluation.ready, []);
  }

  // 6. Symmetric 4-tier mandate rule:
  //    - 'anchored-receipt' and 'signed-receipt' require allowOffchainReceipts=true (false rejected);
  //    - 'offchain-db' and conflicting tiers sharing one mandateId fail closed.
  const anchoredGraph: WorkflowGraph = {
    version: 'ava.workflow-graph.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    nodes: [
      { id: 'agent_review', stage: 'attribution', actionKey: ACTION_REVIEW, delegation: { allowed: true, mandateRequired: true } },
    ],
  };
  const anchoredSpace = {
    ...createWorkflowSpace(anchoredGraph, 'space:workflow-anchored-mandate'),
    nodes: { agent_review: { status: 'pending' as const, mandateId: 7n } },
  };
  {
    const { client } = makeClient({ mandate: { actionKey: ACTION_REVIEW, allowOffchainReceipts: true } });
    const synced = await syncWorkflowSpace(client, sdk, anchoredGraph, anchoredSpace, POLICY, { extensions });
    assert.equal(synced.liveChecks.activeMandateById?.['7'], true);
    assert.deepEqual(synced.evaluation.ready.map(r => [r.nodeId, r.substrate.tier]), [['agent_review', 'anchored-receipt']]);
  }
  for (const [label, mandate] of [
    ['wrong actionKey', { actionKey: otherBytes32, allowOffchainReceipts: true }],
    ['onchain mandate on anchored-receipt node', { actionKey: ACTION_REVIEW, allowOffchainReceipts: false }],
  ] as const) {
    const { client } = makeClient({ mandate });
    const synced = await syncWorkflowSpace(client, sdk, anchoredGraph, anchoredSpace, POLICY, { extensions });
    assert.equal(synced.liveChecks.activeMandateById?.['7'], false, label);
    assert.deepEqual(synced.evaluation.ready, [], label);
  }

  const ACTION_SIGNED = keccak256(toHex('ava.workflow.action.signed'));
  const signedPolicy: WorkflowSubstratePolicy = {
    ...POLICY,
    rules: [...POLICY.rules, { actionKey: ACTION_SIGNED, defaultTier: 'signed-receipt' }],
  };
  const signedGraph: WorkflowGraph = {
    version: 'ava.workflow-graph.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    nodes: [
      { id: 'signed_review', stage: 'attribution', actionKey: ACTION_SIGNED, delegation: { allowed: true, mandateRequired: true } },
    ],
  };
  const signedSpace = {
    ...createWorkflowSpace(signedGraph, 'space:workflow-signed-mandate'),
    nodes: { signed_review: { status: 'pending' as const, mandateId: 7n } },
  };
  {
    const { client } = makeClient({ mandate: { actionKey: ACTION_SIGNED, allowOffchainReceipts: true } });
    const synced = await syncWorkflowSpace(client, sdk, signedGraph, signedSpace, signedPolicy, { extensions });
    assert.equal(synced.liveChecks.activeMandateById?.['7'], true);
    assert.deepEqual(synced.evaluation.ready.map(r => [r.nodeId, r.substrate.tier]), [['signed_review', 'signed-receipt']]);
  }
  {
    const { client } = makeClient({ mandate: { actionKey: ACTION_SIGNED, allowOffchainReceipts: false } });
    const synced = await syncWorkflowSpace(client, sdk, signedGraph, signedSpace, signedPolicy, { extensions });
    assert.equal(synced.liveChecks.activeMandateById?.['7'], false);
    assert.deepEqual(synced.evaluation.ready, []);
  }

  const offchainDbGraph: WorkflowGraph = {
    version: 'ava.workflow-graph.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    nodes: [
      { id: 'db_step', stage: 'handoff', actionKey: ACTION_ESCALATE, delegation: { allowed: true, mandateRequired: true } },
    ],
  };
  const offchainDbSpace = {
    ...createWorkflowSpace(offchainDbGraph, 'space:workflow-offchain-db-mandate'),
    nodes: { db_step: { status: 'pending' as const, mandateId: 7n } },
  };
  for (const allowOffchainReceipts of [true, false]) {
    const { client } = makeClient({ mandate: { actionKey: ACTION_ESCALATE, allowOffchainReceipts } });
    const synced = await syncWorkflowSpace(client, sdk, offchainDbGraph, offchainDbSpace, POLICY, { extensions });
    assert.equal(synced.liveChecks.activeMandateById?.['7'], false);
    assert.deepEqual(synced.evaluation.ready, []);
  }

  const conflictGraph: WorkflowGraph = {
    version: 'ava.workflow-graph.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    nodes: [
      { id: 'receipt_step', stage: 'attribution', actionKey: ACTION_REVIEW, delegation: { allowed: true, mandateRequired: true } },
      { id: 'onchain_step', stage: 'allocation', actionKey: ACTION_REVIEW, delegation: { allowed: true, mandateRequired: true } },
    ],
  };
  const conflictSpace = {
    ...createWorkflowSpace(conflictGraph, 'space:workflow-conflict-mandate'),
    nodes: {
      receipt_step: { status: 'pending' as const, mandateId: 7n },
      onchain_step: { status: 'pending' as const, mandateId: 7n },
    },
  };
  for (const allowOffchainReceipts of [true, false]) {
    const { client } = makeClient({ mandate: { actionKey: ACTION_REVIEW, allowOffchainReceipts } });
    const synced = await syncWorkflowSpace(client, sdk, conflictGraph, conflictSpace, POLICY, { extensions });
    assert.equal(synced.liveChecks.activeMandateById?.['7'], false);
    assert.deepEqual(synced.evaluation.ready, []);
  }
});

test('syncWorkflowSpace throws AvaReadError when a non-None recognised state reference has zero governedObjectId', async () => {
  const { decodeFunctionData, encodeFunctionResult, parseAbi } = await import('viem');
  const coreAddresses = Object.fromEntries(
    Object.keys(avaAbis).map((k, i) => [k, `0x${(i + 1).toString(16).padStart(40, '0')}`]),
  ) as CoreAddresses;
  const sdk = new AvaSdk({ chainId: 31337, addresses: coreAddresses });
  const graph: WorkflowGraph = {
    version: 'ava.workflow-graph.v1',
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    nodes: [
      { id: 'verify_milestone', stage: 'verification', actionKey: ACTION_VERIFY },
      { id: 'allocate_action', stage: 'allocation', actionKey: ACTION_ALLOCATE, dependsOn: ['verify_milestone'] },
    ],
  };
  const space = recordWorkflowNodeCompletion(graph, createWorkflowSpace(graph, 'space:zero-object-id'), 'verify_milestone', {
    outcome: 'vested',
    recognisedStateId: 20n,
    transitionId: 3n,
  });
  const blockHash = keccak256(toHex('block.workflow.zero-object-id'));
  const syncAbi = parseAbi([
    'function DEPENDENCIES() view returns (address)',
    'function getRecognisedStateReference(uint256 id) view returns ((uint256 id, uint256 governedObjectId, bytes32 appId, bytes32 workflowKey, uint256 packageId, uint8 stage, uint8 status, bytes32 subjectId, uint256 evidenceReceiptId, uint256 disclosurePolicyId, uint256 lastTransitionId) stateRef)',
  ]);
  const makeRefClient = (status: number, governedObjectId: bigint) => ({
    getChainId: async () => 31337,
    getBlock: async () => ({ number: 50n, hash: blockHash, timestamp: 1_700_000_000n }),
    request: async ({ method, params }: { method: string; params?: unknown[] }) => {
      assert.equal(method, 'eth_call');
      const [{ data }] = params as [{ to: Address; data: Hex }];
      const decoded = decodeFunctionData({ abi: syncAbi, data });
      if (decoded.functionName === 'DEPENDENCIES') {
        return encodeFunctionResult({ abi: syncAbi, functionName: 'DEPENDENCIES', result: '0x00000000000000000000000000000000000000d9' });
      }
      return encodeFunctionResult({
        abi: syncAbi,
        functionName: 'getRecognisedStateReference',
        result: {
          id: 20n,
          governedObjectId,
          appId: APP_ID,
          workflowKey: WORKFLOW_KEY,
          packageId: 1n,
          stage: 2,
          status,
          subjectId: zeroHash,
          evidenceReceiptId: 1n,
          disclosurePolicyId: 1n,
          lastTransitionId: 3n,
        },
      });
    },
  }) as unknown as PublicClient;

  for (const status of [RecognitionStatus.Vested, RecognitionStatus.Restored]) {
    await assert.rejects(
      () => syncWorkflowSpace(makeRefClient(status, 0n), sdk, graph, space, POLICY),
      AvaReadError,
      `non-None status ${status} with governedObjectId=0n must throw AvaReadError`,
    );
  }

  // status === None (0) with governedObjectId === 0n remains valid and invalidates the reliance.
  const noneSynced = await syncWorkflowSpace(makeRefClient(RecognitionStatus.None, 0n), sdk, graph, space, POLICY);
  assert.equal(noneSynced.liveChecks.recognisedStateById?.['20']?.status, RecognitionStatus.None);
  assert.deepEqual(noneSynced.evaluation.ready, []);
  assert.ok(noneSynced.evaluation.invalidatedReliances.some(i => i.nodeId === 'verify_milestone' && i.reason === 'upstream_state_changed'));
});

test('pending workflow nodes reject completion-only fields and parseWorkflowSpace canonicalizes graphHash', () => {
  const graph = enterprisePipelineGraph();
  const baseSpace = createWorkflowSpace(graph, 'space:workflow-pending-integrity');
  const validated = validateWorkflowGraph(graph);
  const digest = keccak256(toHex('l1.pending.forbidden'));

  const upperGraphHash = `0x${validated.graphHash.slice(2).toUpperCase()}` as Hex;
  const parsedUpper = parseWorkflowSpace(
    graph,
    JSON.stringify({ ...baseSpace, graphHash: upperGraphHash }),
  );
  assert.equal(parsedUpper.graphHash, validated.graphHash);

  const pendingWithMandate = parseWorkflowSpace(
    graph,
    JSON.stringify({
      ...baseSpace,
      nodes: { ...baseSpace.nodes, ai_screen: { status: 'pending', mandateId: '1' } },
    }),
  );
  assert.equal(pendingWithMandate.nodes.ai_screen?.mandateId, 1n);

  const forbiddenCases: ReadonlyArray<Record<string, unknown>> = [
    { status: 'pending', outcome: 'forged_outcome' },
    { status: 'pending', governedObjectId: '1' },
    { status: 'pending', recognisedStateId: '1', transitionId: '1' },
    { status: 'pending', recognisedStateId: '1' },
    { status: 'pending', transitionId: '1' },
    { status: 'pending', l1ReceiptDigest: digest, l1Signer: PRINCIPAL_ADDR },
    { status: 'pending', l1ReceiptDigest: digest },
    { status: 'pending', l1Signer: PRINCIPAL_ADDR },
    { status: 'pending', l1ParentReceiptHash: digest },
  ];
  for (const node of forbiddenCases) {
    assert.throws(
      () => parseWorkflowSpace(
        graph,
        JSON.stringify({ ...baseSpace, nodes: { ...baseSpace.nodes, ai_screen: node } }),
      ),
      /Pending workflow node ai_screen must not carry completion field/,
    );
  }
});

test('recordWorkflowNodeCompletion canonicalizes graphHash and strips extra top-level properties', () => {
  const graph = enterprisePipelineGraph();
  const baseSpace = createWorkflowSpace(graph, 'space:workflow-canonical-record');
  const validated = validateWorkflowGraph(graph);
  const upperGraphHash = `0x${validated.graphHash.slice(2).toUpperCase()}` as Hex;
  const decorated = { ...baseSpace, graphHash: upperGraphHash, extraField: 'should-be-stripped' } as typeof baseSpace;
  const updated = recordWorkflowNodeCompletion(graph, decorated, 'ai_screen', { outcome: 'accepted' });
  assert.equal(updated.graphHash, validated.graphHash);
  assert.deepEqual(Object.keys(updated).sort(), ['graphHash', 'nodes', 'spaceId', 'version']);
  assert.equal('extraField' in updated, false);
});
