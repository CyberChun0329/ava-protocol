import assert from 'node:assert/strict';
import test from 'node:test';
import { encodeAbiParameters, keccak256, toHex, zeroHash, type Address, type Hex, type PublicClient } from 'viem';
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
