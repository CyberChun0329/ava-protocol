import {
  encodeAbiParameters,
  keccak256,
  parseAbi,
  zeroHash,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import { readContractsCanonical, readContractsCanonicalSettled, unwrapCanonicalResult, type CanonicalReadCall } from './canonical-batch.js';
import { recognitionDependenciesAbi } from './dependencies-abi.js';
import type { AvaExtensions } from './extensions.js';
import { peekValidScopedHelper, storeScopedHelper } from './helper-scope.js';
import type { AvaSdk, ReadPoint } from './index.js';
import { AvaReadError, readRejection } from './read-errors.js';
import { assertValidReadPoint, withVerifiedCanonicalSnapshot, type CanonicalSnapshot } from './read-point.js';
import {
  indexWorkflowSubstratePolicy,
  resolveActionSubstrateIndexed,
  type SubstrateActionRule,
  type SubstrateResolution,
  type WorkflowSubstratePolicy,
} from './substrate-policy.js';
import {
  assertPositiveBigInt,
  isBytes32Hex,
  isNonZeroAddress,
  isNonZeroBytes32,
  isRecord,
  MAX_UINT256,
  parseBigIntField,
} from './validation.js';

export type WorkflowStage = 'attribution' | 'verification' | 'allocation' | 'decision' | 'handoff';

export interface WorkflowNodeSpec {
  readonly id: string;
  readonly stage: WorkflowStage;
  readonly actionKey: Hex;
  readonly dependsOn?: readonly string[];
  /** Join semantics across dependsOn (default 'all'). */
  readonly join?: 'all' | 'quorum';
  /** Required distinct valid upstream completions when join === 'quorum' (1..dependsOn.length). */
  readonly quorum?: number;
  /** Optional branch guard against a direct dependency's recorded outcome. */
  readonly when?: { readonly fromNodeId: string; readonly equalsOutcome: string };
  /** Action properties that can require on-chain execution under the workflow policy. */
  readonly substrate?: {
    readonly multiPartyRecognisedStateChange?: boolean;
    readonly triggersAllocationGate?: boolean;
    readonly entersDisputeOrCorrection?: boolean;
  };
  /** Optional delegation constraints for AI agents operating on this node. */
  readonly delegation?: {
    readonly allowed: boolean;
    readonly mandateRequired?: boolean;
  };
}

export interface WorkflowGraph {
  readonly version: 'ava.workflow-graph.v1';
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly nodes: readonly WorkflowNodeSpec[];
}

export interface ValidatedWorkflowGraph {
  readonly graph: WorkflowGraph;
  readonly graphHash: Hex;
  readonly order: readonly string[];
  readonly nodesById: Readonly<Record<string, WorkflowNodeSpec>>;
  readonly dependentsById: Readonly<Record<string, readonly string[]>>;
}

export type WorkflowNodeStatus = 'pending' | 'completed';

export interface WorkflowNodeState {
  readonly status: WorkflowNodeStatus;
  readonly outcome?: string;
  readonly governedObjectId?: bigint;
  readonly recognisedStateId?: bigint;
  readonly transitionId?: bigint;
  readonly l1ReceiptDigest?: Hex;
  readonly l1Signer?: Address;
  readonly l1ParentReceiptHash?: Hex;
  readonly mandateId?: bigint;
}

export interface WorkflowSpaceState {
  readonly version: 'ava.workflow-space.v1';
  readonly spaceId: string;
  readonly graphHash: Hex;
  readonly nodes: Readonly<Record<string, WorkflowNodeState>>;
}

export interface WorkflowLiveChecks {
  readonly dependencyCurrentByObjectId?: Readonly<Record<string, boolean>>;
  readonly recognisedStateById?: Readonly<Record<string, { readonly status: number; readonly lastTransitionId: bigint }>>;
  readonly revokedL1Digests?: ReadonlySet<string>;
  readonly activeMandateById?: Readonly<Record<string, boolean>>;
}

export type WorkflowInvalidationReason =
  | 'upstream_state_changed'
  | 'dependency_invalidated'
  | 'l1_receipt_revoked';

export type WorkflowPauseReason =
  | WorkflowInvalidationReason
  | 'mandate_inactive'
  | 'mandate_disallowed'
  | 'mandate_required'
  | 'upstream_paused';

export interface WorkflowReadyNode {
  readonly nodeId: string;
  readonly stage: WorkflowStage;
  readonly actionKey: Hex;
  readonly substrate: SubstrateResolution;
  readonly delegationAllowed: boolean;
  readonly mandateId?: bigint;
  readonly suggestedParentReceiptHash: Hex;
}

export interface WorkflowPausedNode {
  readonly nodeId: string;
  readonly stage: WorkflowStage;
  readonly reason: WorkflowPauseReason;
  readonly causedByNodeIds: readonly string[];
}

export interface WorkflowInvalidatedReliance {
  readonly nodeId: string;
  readonly reason: WorkflowInvalidationReason;
  readonly details: string;
}

export interface WorkflowEvaluationResult {
  readonly spaceId: string;
  readonly graphHash: Hex;
  readonly spaceStateHash: Hex;
  readonly ready: readonly WorkflowReadyNode[];
  readonly paused: readonly WorkflowPausedNode[];
  readonly completed: readonly string[];
  readonly skippedBranches: readonly string[];
  readonly waiting: readonly string[];
  readonly invalidatedReliances: readonly WorkflowInvalidatedReliance[];
}

export interface WorkflowSyncResult {
  readonly snapshot: CanonicalSnapshot;
  readonly liveChecks: WorkflowLiveChecks;
  readonly evaluation: WorkflowEvaluationResult;
}

const UTF8 = /*#__PURE__*/ new TextEncoder();
const VALID_STAGES: ReadonlySet<string> = /*#__PURE__*/ new Set(['attribution', 'verification', 'allocation', 'decision', 'handoff']);
const NODE_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const RESERVED_KEYS: ReadonlySet<string> = /*#__PURE__*/ new Set(['__proto__', 'constructor', 'prototype']);
const GRAPH_DOMAIN = /*#__PURE__*/ keccak256(/*#__PURE__*/ UTF8.encode('ava.workflow-graph.v1'));
const SPACE_STATE_DOMAIN = /*#__PURE__*/ keccak256(/*#__PURE__*/ UTF8.encode('ava.workflow-space.v1'));
const JOIN_PARENT_RECEIPT_DOMAIN = /*#__PURE__*/ keccak256(/*#__PURE__*/ UTF8.encode('ava.workflow.join-parent-receipt.v1'));
// Matches RecognitionStatus.Vested (5) and RecognitionStatus.Restored (9) in index.ts
// without creating an ESM circular value import with index.ts re-exports.
const ELIGIBLE_RECOGNITION_STATUSES: ReadonlySet<number> = /*#__PURE__*/ new Set([5, 9]);

const NODE_STRING_FIELDS = ['outcome', 'l1ReceiptDigest', 'l1Signer', 'l1ParentReceiptHash'] as const;
const NODE_BIGINT_FIELDS = ['governedObjectId', 'recognisedStateId', 'transitionId', 'mandateId'] as const;
const PENDING_FORBIDDEN_FIELDS = [
  'outcome',
  'governedObjectId',
  'recognisedStateId',
  'transitionId',
  'l1ReceiptDigest',
  'l1Signer',
  'l1ParentReceiptHash',
] as const;

const DEPENDENCY_BATCH_CHUNK_SIZE = 128;

const workflowSyncAbi = /*#__PURE__*/ parseAbi([
  'function DEPENDENCIES() view returns (address)',
  'function getRecognisedStateReference(uint256 id) view returns ((uint256 id, uint256 governedObjectId, bytes32 appId, bytes32 workflowKey, uint256 packageId, uint8 stage, uint8 status, bytes32 subjectId, uint256 evidenceReceiptId, uint256 disclosurePolicyId, uint256 lastTransitionId) stateRef)',
  'function isReceiptRevoked(bytes32 appId, address signer, bytes32 digest) view returns (bool)',
  'function isMandateActive(uint256 mandateId) view returns (bool)',
  'function getMandate(uint256 mandateId) view returns ((uint256 id, bytes32 appId, bytes32 workflowKey, bytes32 roleKey, bytes32 actionKey, bytes32 principalSubjectId, bytes32 scopeHash, bytes32 exactCallHash, bytes32 policyModuleIdentityHash, address principalAccount, uint64 principalEpoch, uint32 maxUses, address delegate, uint64 validAfter, uint32 usedCount, address target, bytes4 selector, uint64 validUntil, address policyModule, uint64 grantedAt, bool allowOffchainReceipts, bool revoked, bool frozen) mandate)',
]);

function chunkBigInts(ids: readonly bigint[]): bigint[][] {
  const chunks: bigint[][] = [];
  for (let i = 0; i < ids.length; i += DEPENDENCY_BATCH_CHUNK_SIZE) {
    chunks.push(ids.slice(i, i + DEPENDENCY_BATCH_CHUNK_SIZE));
  }
  return chunks;
}

function coerceUint256(value: unknown): bigint | undefined {
  if (typeof value === 'bigint') {
    return value >= 0n && value <= MAX_UINT256 ? value : undefined;
  }
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
    return BigInt(value);
  }
  return undefined;
}

function resolveNodeSubstrate(
  policy: WorkflowSubstratePolicy,
  rulesByKey: ReadonlyMap<string, SubstrateActionRule>,
  spec: WorkflowNodeSpec,
): SubstrateResolution {
  return resolveActionSubstrateIndexed(policy, rulesByKey, {
    actionKey: spec.actionKey,
    multiPartyRecognisedStateChange: spec.substrate?.multiPartyRecognisedStateChange ?? (spec.stage === 'verification'),
    triggersAllocationGate: spec.substrate?.triggersAllocationGate ?? (spec.stage === 'allocation'),
    entersDisputeOrCorrection: spec.substrate?.entersDisputeOrCorrection,
  });
}

function makeDepBatchCalls(depsAddr: Address, chunks: readonly (readonly bigint[])[]): CanonicalReadCall[] {
  return chunks.map(chunk => ({
    address: depsAddr,
    abi: recognitionDependenciesAbi,
    functionName: 'dependenciesCurrentBatch',
    args: [chunk],
  }));
}

function isSafeIdentifier(value: unknown): value is string {
  return typeof value === 'string' && NODE_ID_RE.test(value) && !RESERVED_KEYS.has(value) && !(value in Object.prototype);
}

function ownNodeState(nodes: Readonly<Record<string, WorkflowNodeState>>, nodeId: string): WorkflowNodeState | undefined {
  return Object.hasOwn(nodes, nodeId) ? nodes[nodeId] : undefined;
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(typeof value === 'bigint' ? value.toString() : value);
  }
  if (Array.isArray(value)) {
    let out = '[';
    for (let i = 0; i < value.length; i++) {
      if (i > 0) out += ',';
      out += canonicalJson(value[i]);
    }
    return `${out}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  let out = '{';
  let first = true;
  for (const k of keys) {
    const v = obj[k];
    if (v === undefined) continue;
    if (!first) out += ',';
    first = false;
    out += `${JSON.stringify(k)}:${canonicalJson(v)}`;
  }
  return `${out}}`;
}

function normalizeNodeForHash(node: WorkflowNodeSpec) {
  return {
    id: node.id,
    stage: node.stage,
    actionKey: node.actionKey.toLowerCase(),
    dependsOn: [...(node.dependsOn ?? [])].sort(),
    join: node.join ?? 'all',
    quorum: node.quorum,
    when: node.when ? { fromNodeId: node.when.fromNodeId, equalsOutcome: node.when.equalsOutcome } : undefined,
    substrate: node.substrate
      ? {
          multiPartyRecognisedStateChange: node.substrate.multiPartyRecognisedStateChange,
          triggersAllocationGate: node.substrate.triggersAllocationGate,
          entersDisputeOrCorrection: node.substrate.entersDisputeOrCorrection,
        }
      : undefined,
    delegation: node.delegation
      ? {
          allowed: node.delegation.allowed,
          mandateRequired: node.delegation.mandateRequired,
        }
      : undefined,
  };
}

/** Validate an acyclic multi-step WorkflowGraph, compute its canonical graphHash, and produce a deterministic topological order. */
export function validateWorkflowGraph(graph: WorkflowGraph): ValidatedWorkflowGraph {
  if (!graph || graph.version !== 'ava.workflow-graph.v1') throw new Error('Invalid workflow graph version');
  if (!isNonZeroBytes32(graph.appId) || !isNonZeroBytes32(graph.workflowKey)) {
    throw new Error('Invalid appId or workflowKey in workflow graph');
  }
  if (!Array.isArray(graph.nodes) || graph.nodes.length === 0) {
    throw new Error('Workflow graph must declare at least one node');
  }

  const nodesById: Record<string, WorkflowNodeSpec> = Object.create(null);
  const dependentsMap: Record<string, string[]> = Object.create(null);
  for (const node of graph.nodes) {
    if (!node || !isSafeIdentifier(node.id)) {
      throw new Error(`Invalid workflow node id: ${String(node?.id)}`);
    }
    if (Object.hasOwn(nodesById, node.id)) throw new Error(`Duplicate workflow node id: ${node.id}`);
    if (!VALID_STAGES.has(node.stage)) throw new Error(`Invalid workflow stage on node ${node.id}`);
    if (!isNonZeroBytes32(node.actionKey)) throw new Error(`Invalid actionKey on node ${node.id}`);
    if (node.substrate !== undefined) {
      if (
        !isRecord(node.substrate)
        || (node.substrate.multiPartyRecognisedStateChange !== undefined && typeof node.substrate.multiPartyRecognisedStateChange !== 'boolean')
        || (node.substrate.triggersAllocationGate !== undefined && typeof node.substrate.triggersAllocationGate !== 'boolean')
        || (node.substrate.entersDisputeOrCorrection !== undefined && typeof node.substrate.entersDisputeOrCorrection !== 'boolean')
      ) {
        throw new Error(`Invalid substrate configuration on node ${node.id}`);
      }
    }
    if (node.delegation !== undefined) {
      if (
        !isRecord(node.delegation)
        || typeof node.delegation.allowed !== 'boolean'
        || (node.delegation.mandateRequired !== undefined && typeof node.delegation.mandateRequired !== 'boolean')
      ) {
        throw new Error(`Invalid delegation configuration on node ${node.id}`);
      }
      if (node.delegation.mandateRequired && !node.delegation.allowed) {
        throw new Error(`Node ${node.id} cannot require a mandate when delegation is disallowed`);
      }
    }
    nodesById[node.id] = node;
    dependentsMap[node.id] = [];
  }

  const inDegree: Record<string, number> = {};
  for (const node of graph.nodes) {
    if (node.dependsOn !== undefined && !Array.isArray(node.dependsOn)) {
      throw new Error(`Invalid dependsOn on node ${node.id}`);
    }
    const deps = node.dependsOn ?? [];
    const seenDeps = new Set<string>();
    for (const depId of deps) {
      if (!Object.hasOwn(nodesById, depId)) throw new Error(`Unknown dependency ${depId} on node ${node.id}`);
      if (depId === node.id) throw new Error(`Self-dependency cycle on node ${node.id}`);
      if (seenDeps.has(depId)) throw new Error(`Duplicate dependency ${depId} on node ${node.id}`);
      seenDeps.add(depId);
      dependentsMap[depId]!.push(node.id);
    }
    const join = node.join ?? 'all';
    if (join !== 'all' && join !== 'quorum') throw new Error(`Invalid join mode on node ${node.id}`);
    if (join === 'quorum') {
      if (!Number.isSafeInteger(node.quorum) || node.quorum! < 1 || node.quorum! > deps.length) {
        throw new Error(`Invalid quorum on node ${node.id}: must be 1..${deps.length}`);
      }
    } else if (node.quorum !== undefined) {
      throw new Error(`Node ${node.id} sets quorum without join='quorum'`);
    }
    if (node.when !== undefined) {
      if (!isRecord(node.when)) {
        throw new Error(`Invalid branch guard on node ${node.id}`);
      }
      if (!seenDeps.has(node.when.fromNodeId)) {
        throw new Error(`Branch guard on node ${node.id} must reference a node listed in dependsOn`);
      }
      if (typeof node.when.equalsOutcome !== 'string' || node.when.equalsOutcome.length === 0) {
        throw new Error(`Invalid equalsOutcome on node ${node.id}`);
      }
    }
    inDegree[node.id] = deps.length;
  }

  const dependentsById: Record<string, readonly string[]> = Object.create(null);
  for (const [id, list] of Object.entries(dependentsMap)) {
    list.sort();
    dependentsById[id] = Object.freeze(list);
  }

  // Deterministic Kahn topological sort (lexicographic tie-breaking via binary-inserted array queue).
  const queue = Object.keys(nodesById).filter(id => inDegree[id] === 0).sort();
  const order: string[] = [];
  let head = 0;
  while (head < queue.length) {
    const current = queue[head++]!;
    order.push(current);
    for (const next of dependentsById[current]!) {
      const remaining = inDegree[next]! - 1;
      inDegree[next] = remaining;
      if (remaining === 0) {
        let lo = head;
        let hi = queue.length;
        while (lo < hi) {
          const mid = (lo + hi) >>> 1;
          if (queue[mid]! < next) lo = mid + 1;
          else hi = mid;
        }
        queue.splice(lo, 0, next);
      }
    }
  }
  if (order.length !== graph.nodes.length) {
    throw new Error('Workflow graph contains a dependency cycle');
  }

  const canonicalPayload = canonicalJson({
    domain: GRAPH_DOMAIN,
    version: graph.version,
    appId: graph.appId.toLowerCase(),
    workflowKey: graph.workflowKey.toLowerCase(),
    nodes: graph.nodes.map(normalizeNodeForHash).sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
  });
  const graphHash = keccak256(UTF8.encode(canonicalPayload));

  return Object.freeze({
    graph,
    graphHash,
    order: Object.freeze(order),
    nodesById: Object.freeze(nodesById),
    dependentsById: Object.freeze(dependentsById),
  });
}

function assertValidNodeState(nodeId: string, nodeState: WorkflowNodeState): void {
  if (!nodeState || (nodeState.status !== 'pending' && nodeState.status !== 'completed')) {
    throw new Error(`Invalid status for workflow node ${nodeId}`);
  }
  if (nodeState.status === 'pending') {
    for (const field of PENDING_FORBIDDEN_FIELDS) {
      if (nodeState[field] !== undefined) {
        throw new Error(`Pending workflow node ${nodeId} must not carry completion field ${field}`);
      }
    }
  }
  if (nodeState.outcome !== undefined && (typeof nodeState.outcome !== 'string' || nodeState.outcome.length === 0)) {
    throw new Error(`Invalid outcome for workflow node ${nodeId}`);
  }
  if (nodeState.governedObjectId !== undefined) assertPositiveBigInt(nodeState.governedObjectId, 'governedObjectId');
  if (nodeState.recognisedStateId !== undefined) {
    assertPositiveBigInt(nodeState.recognisedStateId, 'recognisedStateId');
    if (nodeState.transitionId === undefined) {
      throw new Error(`Node ${nodeId} pinning recognisedStateId must also pin transitionId`);
    }
  }
  if (nodeState.transitionId !== undefined) {
    assertPositiveBigInt(nodeState.transitionId, 'transitionId');
    if (nodeState.recognisedStateId === undefined) {
      throw new Error(`Node ${nodeId} pinning transitionId must also pin recognisedStateId`);
    }
  }
  if (nodeState.l1ReceiptDigest !== undefined) {
    if (!isNonZeroBytes32(nodeState.l1ReceiptDigest)) {
      throw new Error(`Invalid l1ReceiptDigest on node ${nodeId}`);
    }
    if (nodeState.l1Signer === undefined) {
      throw new Error(`Node ${nodeId} pinning l1ReceiptDigest must also pin l1Signer`);
    }
  }
  if (nodeState.l1Signer !== undefined) {
    if (!isNonZeroAddress(nodeState.l1Signer)) {
      throw new Error(`Invalid l1Signer on node ${nodeId}`);
    }
    if (nodeState.l1ReceiptDigest === undefined) {
      throw new Error(`Node ${nodeId} pinning l1Signer must also pin l1ReceiptDigest`);
    }
  }
  if (nodeState.l1ParentReceiptHash !== undefined && !isBytes32Hex(nodeState.l1ParentReceiptHash)) {
    throw new Error(`Invalid l1ParentReceiptHash on node ${nodeId}`);
  }
  if (nodeState.mandateId !== undefined) assertPositiveBigInt(nodeState.mandateId, 'mandateId');
}

function assertSpaceEnvelope(
  validated: ValidatedWorkflowGraph,
  obj: Record<string, unknown> | undefined | null,
): { spaceId: string; graphHash: Hex; nodes: Record<string, unknown> } {
  if (!obj || obj.version !== 'ava.workflow-space.v1') throw new Error('Invalid workflow space version');
  if (!isSafeIdentifier(obj.spaceId)) throw new Error('Invalid workflow spaceId');
  if (!isBytes32Hex(obj.graphHash) || obj.graphHash.toLowerCase() !== validated.graphHash.toLowerCase()) {
    throw new Error('Workflow space graphHash mismatch');
  }
  if (!isRecord(obj.nodes)) throw new Error('Invalid workflow space nodes');
  return { spaceId: obj.spaceId, graphHash: validated.graphHash, nodes: obj.nodes };
}

function assertAllNodesPresent(validated: ValidatedWorkflowGraph, nodes: Record<string, unknown>): void {
  for (const nodeId of validated.order) {
    if (!Object.hasOwn(nodes, nodeId)) {
      throw new Error(`Missing node ${nodeId} in workflow space`);
    }
  }
}

function assertValidSpaceState(validated: ValidatedWorkflowGraph, state: WorkflowSpaceState): void {
  const { nodes } = assertSpaceEnvelope(validated, state as unknown as Record<string, unknown>);
  for (const [nodeId, nodeState] of Object.entries(nodes)) {
    if (!Object.hasOwn(validated.nodesById, nodeId)) {
      throw new Error(`Unknown node ${nodeId} in workflow space`);
    }
    assertValidNodeState(nodeId, nodeState as WorkflowNodeState);
  }
  assertAllNodesPresent(validated, nodes);
}

/** Initialize a fresh off-chain WorkflowSpaceState bound to a validated WorkflowGraph. */
export function createWorkflowSpace(graph: WorkflowGraph, spaceId: string): WorkflowSpaceState {
  const validated = validateWorkflowGraph(graph);
  if (!isSafeIdentifier(spaceId)) throw new Error('Invalid workflow spaceId');
  const nodes: Record<string, WorkflowNodeState> = {};
  for (const id of validated.order) nodes[id] = { status: 'pending' };
  return {
    version: 'ava.workflow-space.v1',
    spaceId,
    graphHash: validated.graphHash,
    nodes,
  };
}

function pickNodeState(
  status: WorkflowNodeStatus,
  raw: Record<string, unknown>,
  transformBigInt: (value: unknown, field: string) => unknown = v => v,
): Record<string, unknown> {
  const out: Record<string, unknown> = { status };
  for (const k of NODE_STRING_FIELDS) {
    if (raw[k] !== undefined) out[k] = raw[k];
  }
  for (const k of NODE_BIGINT_FIELDS) {
    if (raw[k] !== undefined) out[k] = transformBigInt(raw[k], k);
  }
  return out;
}

/** Immutably record completion provenance for a node without overwriting prior sibling history. */
export function recordWorkflowNodeCompletion(
  graph: WorkflowGraph,
  state: WorkflowSpaceState,
  nodeId: string,
  completion: Omit<WorkflowNodeState, 'status'>,
): WorkflowSpaceState {
  const validated = validateWorkflowGraph(graph);
  assertValidSpaceState(validated, state);
  if (!Object.hasOwn(validated.nodesById, nodeId)) throw new Error(`Unknown workflow node ${nodeId}`);
  if (ownNodeState(state.nodes, nodeId)?.status === 'completed') {
    throw new Error(`Workflow node ${nodeId} is already completed; history is append-only`);
  }
  if (!isRecord(completion)) {
    throw new Error(`Invalid completion for workflow node ${nodeId}`);
  }
  const nextNode = pickNodeState('completed', completion as Record<string, unknown>) as unknown as WorkflowNodeState;
  assertValidNodeState(nodeId, nextNode);
  return {
    version: 'ava.workflow-space.v1',
    spaceId: state.spaceId,
    graphHash: validated.graphHash,
    nodes: {
      ...state.nodes,
      [nodeId]: nextNode,
    },
  };
}

function deriveNodeParentReceiptHashValidated(
  validated: ValidatedWorkflowGraph,
  state: WorkflowSpaceState,
  nodeId: string,
  directInvalidated?: ReadonlyMap<string, WorkflowInvalidationReason>,
  brokenCompleted?: ReadonlySet<string>,
): Hex {
  const spec = Object.hasOwn(validated.nodesById, nodeId) ? validated.nodesById[nodeId] : undefined;
  if (!spec) throw new Error(`Unknown workflow node ${nodeId}`);
  const upstreamDigests: Hex[] = [];
  for (const depId of spec.dependsOn ?? []) {
    if (directInvalidated?.has(depId) || brokenCompleted?.has(depId)) continue;
    const dep = ownNodeState(state.nodes, depId);
    if (dep?.status === 'completed' && dep.l1ReceiptDigest !== undefined) {
      upstreamDigests.push(dep.l1ReceiptDigest.toLowerCase() as Hex);
    }
  }
  upstreamDigests.sort();
  if (upstreamDigests.length === 0) return zeroHash;
  if (upstreamDigests.length === 1) return upstreamDigests[0]!;
  return keccak256(
    encodeAbiParameters(
      [{ type: 'bytes32' }, { type: 'bytes32[]' }],
      [JOIN_PARENT_RECEIPT_DOMAIN, upstreamDigests],
    ),
  );
}

/** Derive the canonical off-chain receipt parentReceiptHash for a node from its completed upstream off-chain receipts. */
export function deriveNodeParentReceiptHash(
  graph: WorkflowGraph,
  state: WorkflowSpaceState,
  nodeId: string,
): Hex {
  const validated = validateWorkflowGraph(graph);
  assertValidSpaceState(validated, state);
  return deriveNodeParentReceiptHashValidated(validated, state, nodeId);
}

function validateWorkflowContext(
  graph: WorkflowGraph,
  state: WorkflowSpaceState,
  policy: WorkflowSubstratePolicy,
): { validated: ValidatedWorkflowGraph; rulesByKey: ReadonlyMap<string, SubstrateActionRule> } {
  const validated = validateWorkflowGraph(graph);
  assertValidSpaceState(validated, state);
  const rulesByKey = indexWorkflowSubstratePolicy(policy);
  if (
    policy.appId.toLowerCase() !== graph.appId.toLowerCase()
    || policy.workflowKey.toLowerCase() !== graph.workflowKey.toLowerCase()
  ) {
    throw new Error('WorkflowSubstratePolicy appId/workflowKey does not match WorkflowGraph');
  }
  return { validated, rulesByKey };
}

/**
 * Evaluate workflow readiness under the policy and any supplied on-chain checks.
 * Preserve completion history and pause affected downstream nodes when an upstream correction,
 * lost dependency, revoked receipt or inactive mandate makes that history unusable.
 */
export function evaluateWorkflowSpace(
  graph: WorkflowGraph,
  state: WorkflowSpaceState,
  policy: WorkflowSubstratePolicy,
  liveChecks: WorkflowLiveChecks = {},
): WorkflowEvaluationResult {
  const { validated, rulesByKey } = validateWorkflowContext(graph, state, policy);
  return evaluateWorkflowSpaceValidated(validated, state, policy, rulesByKey, liveChecks);
}

function evaluateWorkflowSpaceValidated(
  validated: ValidatedWorkflowGraph,
  state: WorkflowSpaceState,
  policy: WorkflowSubstratePolicy,
  rulesByKey: ReadonlyMap<string, SubstrateActionRule>,
  liveChecks: WorkflowLiveChecks,
  resolvedObjectIdByStateId?: ReadonlyMap<string, bigint>,
): WorkflowEvaluationResult {

  const ready: WorkflowReadyNode[] = [];
  const paused: WorkflowPausedNode[] = [];
  const completed: string[] = [];
  const skippedBranches: string[] = [];
  const waiting: string[] = [];
  const invalidatedReliances: WorkflowInvalidatedReliance[] = [];

  const directInvalidationByNode = new Map<string, WorkflowInvalidationReason>();
  const brokenCompletedNodes = new Set<string>();
  const pausedSet = new Set<string>();
  const skippedSet = new Set<string>();
  let revokedL1Set: Set<string> | undefined;
  if (liveChecks.revokedL1Digests && liveChecks.revokedL1Digests.size > 0) {
    revokedL1Set = new Set<string>();
    for (const digest of liveChecks.revokedL1Digests) revokedL1Set.add(digest.toLowerCase());
  }

  const markInvalidated = (nodeId: string, reason: WorkflowInvalidationReason, details: string) => {
    directInvalidationByNode.set(nodeId, reason);
    invalidatedReliances.push({ nodeId, reason, details });
  };
  const markPaused = (nodeId: string, stage: WorkflowStage, reason: WorkflowPauseReason, causedByNodeIds: readonly string[]) => {
    pausedSet.add(nodeId);
    paused.push({ nodeId, stage, reason, causedByNodeIds });
  };
  const markSkipped = (nodeId: string) => {
    skippedSet.add(nodeId);
    skippedBranches.push(nodeId);
  };

  for (const nodeId of validated.order) {
    const spec = validated.nodesById[nodeId]!;
    const nodeState = state.nodes[nodeId]!;
    const deps = spec.dependsOn ?? [];
    const requiredCount = spec.join === 'quorum' ? spec.quorum! : deps.length;

    if (nodeState.status === 'completed') {
      completed.push(nodeId);

      // Check whether the recorded completion is still usable.
      if (nodeState.recognisedStateId !== undefined && nodeState.transitionId !== undefined) {
        const liveState = liveChecks.recognisedStateById?.[nodeState.recognisedStateId.toString()];
        if (
          liveState !== undefined
          && (!ELIGIBLE_RECOGNITION_STATUSES.has(liveState.status)
            || liveState.lastTransitionId !== nodeState.transitionId)
        ) {
          markInvalidated(
            nodeId,
            'upstream_state_changed',
            `state ${nodeState.recognisedStateId} status=${liveState.status} transition=${liveState.lastTransitionId} (pinned ${nodeState.transitionId})`,
          );
        }
      }
      const effectiveObjectId = nodeState.governedObjectId
        ?? (nodeState.recognisedStateId !== undefined ? resolvedObjectIdByStateId?.get(nodeState.recognisedStateId.toString()) : undefined);
      if (!directInvalidationByNode.has(nodeId) && effectiveObjectId !== undefined) {
        if (liveChecks.dependencyCurrentByObjectId?.[effectiveObjectId.toString()] === false) {
          markInvalidated(nodeId, 'dependency_invalidated', `governedObject ${effectiveObjectId} dependenciesCurrent=false`);
        }
      }
      if (!directInvalidationByNode.has(nodeId) && nodeState.l1ReceiptDigest !== undefined && revokedL1Set) {
        const digestLower = nodeState.l1ReceiptDigest.toLowerCase();
        const scopedKey = nodeState.l1Signer !== undefined ? `${nodeState.l1Signer.toLowerCase()}:${digestLower}` : undefined;
        if ((scopedKey !== undefined && revokedL1Set.has(scopedKey)) || revokedL1Set.has(digestLower)) {
          markInvalidated(nodeId, 'l1_receipt_revoked', `Off-chain receipt ${nodeState.l1ReceiptDigest} revoked`);
        }
      }

      // Re-evaluate the branch condition and dependency requirements for this completed node.
      let upstreamBroken = false;
      if (spec.when !== undefined) {
        const fromId = spec.when.fromNodeId;
        const fromState = ownNodeState(state.nodes, fromId);
        if (
          fromState?.status !== 'completed'
          || directInvalidationByNode.has(fromId)
          || brokenCompletedNodes.has(fromId)
          || fromState.outcome !== spec.when.equalsOutcome
        ) {
          upstreamBroken = true;
        }
      }
      if (!upstreamBroken && deps.length > 0) {
        let validCompletedCount = 0;
        for (const depId of deps) {
          const depState = ownNodeState(state.nodes, depId);
          if (
            depState?.status === 'completed'
            && !directInvalidationByNode.has(depId)
            && !brokenCompletedNodes.has(depId)
          ) {
            validCompletedCount += 1;
          }
        }
        if (validCompletedCount < requiredCount) upstreamBroken = true;
      }
      if (upstreamBroken) brokenCompletedNodes.add(nodeId);
      continue;
    }

    // Pending node evaluation: evaluate explicit branch guard (spec.when) first for terminal/invalidated upstream states.
    if (spec.when !== undefined) {
      const fromId = spec.when.fromNodeId;
      const fromState = ownNodeState(state.nodes, fromId);
      if (directInvalidationByNode.has(fromId)) {
        markPaused(nodeId, spec.stage, directInvalidationByNode.get(fromId)!, [fromId]);
        continue;
      }
      if (brokenCompletedNodes.has(fromId) || pausedSet.has(fromId)) {
        markPaused(nodeId, spec.stage, 'upstream_paused', [fromId]);
        continue;
      }
      if (
        skippedSet.has(fromId)
        || (fromState?.status === 'completed' && fromState.outcome !== spec.when.equalsOutcome)
      ) {
        markSkipped(nodeId);
        continue;
      }
    }

    let validCompletedCount = 0;
    let skippedDepCount = 0;
    const directBadDeps: string[] = [];
    const transitiveBadDeps: string[] = [];

    for (const depId of deps) {
      const depState = ownNodeState(state.nodes, depId);
      if (depState?.status === 'completed') {
        if (directInvalidationByNode.has(depId)) directBadDeps.push(depId);
        else if (brokenCompletedNodes.has(depId)) transitiveBadDeps.push(depId);
        else validCompletedCount += 1;
      } else if (pausedSet.has(depId)) {
        transitiveBadDeps.push(depId);
      } else if (skippedSet.has(depId)) {
        skippedDepCount += 1;
      }
    }

    const badCount = directBadDeps.length + transitiveBadDeps.length;
    const remainingPotential = deps.length - badCount - skippedDepCount;

    if (deps.length > 0 && validCompletedCount < requiredCount) {
      if (remainingPotential < requiredCount) {
        if (badCount > 0) {
          const reason: WorkflowPauseReason = directBadDeps.length === 1 && transitiveBadDeps.length === 0
            ? directInvalidationByNode.get(directBadDeps[0]!)!
            : 'upstream_paused';
          markPaused(nodeId, spec.stage, reason, [...directBadDeps, ...transitiveBadDeps]);
        } else {
          markSkipped(nodeId);
        }
      } else {
        waiting.push(nodeId);
      }
      continue;
    }

    if (spec.when !== undefined && ownNodeState(state.nodes, spec.when.fromNodeId)?.status !== 'completed') {
      waiting.push(nodeId);
      continue;
    }

    // Upstream satisfied; check delegation constraints before marking ready.
    if (nodeState.mandateId !== undefined) {
      if (spec.delegation?.allowed !== true) {
        markPaused(nodeId, spec.stage, 'mandate_disallowed', [nodeId]);
        continue;
      }
      if (liveChecks.activeMandateById?.[nodeState.mandateId.toString()] === false) {
        markPaused(nodeId, spec.stage, 'mandate_inactive', [nodeId]);
        continue;
      }
    } else if (spec.delegation?.mandateRequired === true) {
      markPaused(nodeId, spec.stage, 'mandate_required', [nodeId]);
      continue;
    }

    const substrate = resolveNodeSubstrate(policy, rulesByKey, spec);

    ready.push({
      nodeId,
      stage: spec.stage,
      actionKey: spec.actionKey,
      substrate,
      delegationAllowed: spec.delegation?.allowed === true,
      ...(nodeState.mandateId !== undefined ? { mandateId: nodeState.mandateId } : {}),
      suggestedParentReceiptHash: deriveNodeParentReceiptHashValidated(
        validated, state, nodeId, directInvalidationByNode, brokenCompletedNodes,
      ),
    });
  }

  const pickedNodes: Record<string, Record<string, unknown>> = {};
  for (const id of validated.order) {
    const n = state.nodes[id]!;
    pickedNodes[id] = pickNodeState(n.status, n as unknown as Record<string, unknown>, String);
  }
  const spaceStateHash = keccak256(
    UTF8.encode(canonicalJson({
      domain: SPACE_STATE_DOMAIN,
      spaceId: state.spaceId,
      graphHash: validated.graphHash,
      nodes: pickedNodes,
    })),
  );

  return {
    spaceId: state.spaceId,
    graphHash: validated.graphHash,
    spaceStateHash,
    ready,
    paused,
    completed,
    skippedBranches,
    waiting,
    invalidatedReliances,
  };
}

/**
 * Refresh workflow readiness at one canonical block. Read current dependency and recognised-state
 * records, plus receipt revocation and mandate status when the corresponding extensions are configured.
 */
export async function syncWorkflowSpace(
  client: PublicClient,
  sdk: AvaSdk,
  graph: WorkflowGraph,
  state: WorkflowSpaceState,
  policy: WorkflowSubstratePolicy,
  options: { readonly extensions?: AvaExtensions; readonly point?: ReadPoint } = {},
): Promise<WorkflowSyncResult> {
  const { validated, rulesByKey } = validateWorkflowContext(graph, state, policy);
  const requestedPoint = options.point;
  if (requestedPoint !== undefined) assertValidReadPoint(requestedPoint);

  if (options.extensions) {
    const extDep = options.extensions.sdk.deployment;
    if (
      extDep.chainId !== sdk.deployment.chainId
      || extDep.addresses.kernel.toLowerCase() !== sdk.deployment.addresses.kernel.toLowerCase()
    ) {
      throw new Error('Workflow sync extensions deployment does not match sdk deployment');
    }
  }

  const offchainAnchorAddress = options.extensions?.addresses.offchainAnchor;
  const delegationAddress = options.extensions?.addresses.delegation;

  const objectIdSet = new Set<bigint>();
  const recognisedStateIdSet = new Set<bigint>();
  const pinnedObjectIdsByStateId = new Map<string, Set<bigint>>();
  const seenL1Keys = new Set<string>();
  const l1Checks: { digest: Hex; signer: Address }[] = [];
  const pendingMandateIdSet = new Set<bigint>();
  const pendingMandateActionKeys = new Map<string, Set<string>>();
  const pendingMandateExpectedOffchain = new Map<string, boolean | null>();
  for (const [nodeId, node] of Object.entries(state.nodes)) {
    if (node.status === 'completed') {
      if (node.governedObjectId !== undefined) objectIdSet.add(node.governedObjectId);
      if (node.recognisedStateId !== undefined) {
        recognisedStateIdSet.add(node.recognisedStateId);
        if (node.governedObjectId !== undefined) {
          const stateKey = node.recognisedStateId.toString();
          let pinned = pinnedObjectIdsByStateId.get(stateKey);
          if (!pinned) {
            pinned = new Set<bigint>();
            pinnedObjectIdsByStateId.set(stateKey, pinned);
          }
          pinned.add(node.governedObjectId);
        }
      }
      if (node.l1ReceiptDigest !== undefined && node.l1Signer !== undefined) {
        const key = `${node.l1Signer.toLowerCase()}:${node.l1ReceiptDigest.toLowerCase()}`;
        if (!seenL1Keys.has(key)) {
          seenL1Keys.add(key);
          l1Checks.push({ digest: node.l1ReceiptDigest, signer: node.l1Signer });
        }
      }
    } else if (node.mandateId !== undefined) {
      pendingMandateIdSet.add(node.mandateId);
      const spec = validated.nodesById[nodeId]!;
      const mandateKey = node.mandateId.toString();
      let actions = pendingMandateActionKeys.get(mandateKey);
      if (!actions) {
        actions = new Set<string>();
        pendingMandateActionKeys.set(mandateKey, actions);
      }
      actions.add(spec.actionKey.toLowerCase());
      const substrate = resolveNodeSubstrate(policy, rulesByKey, spec);
      const expectedOffchain: boolean | null = substrate.tier === 'onchain'
        ? false
        : substrate.tier === 'signed-receipt' || substrate.tier === 'anchored-receipt'
          ? true
          : null;
      const prior = pendingMandateExpectedOffchain.get(mandateKey);
      pendingMandateExpectedOffchain.set(
        mandateKey,
        prior === undefined ? expectedOffchain : prior === expectedOffchain ? prior : null,
      );
    }
  }
  const objectIds = [...objectIdSet];
  const recognisedStateIds = [...recognisedStateIdSet];
  const pendingMandateIds = [...pendingMandateIdSet];

  if (l1Checks.length > 0 && !offchainAnchorAddress) {
    throw new Error('syncWorkflowSpace requires options.extensions.addresses.offchainAnchor to verify off-chain receipts');
  }
  if (pendingMandateIds.length > 0 && !delegationAddress) {
    throw new Error('syncWorkflowSpace requires options.extensions.addresses.delegation to verify pending mandates');
  }

  const kernelAddress = sdk.deployment.addresses.kernel;
  let verifiedDepsAddr: Address | undefined;

  const runAtSnapshot = async (snapshot: CanonicalSnapshot): Promise<WorkflowSyncResult> => {
    verifiedDepsAddr = undefined;
    const point = snapshot.point;

    const dependencyCurrentByObjectId: Record<string, boolean> = {};
    const recognisedStateById: Record<string, { readonly status: number; readonly lastTransitionId: bigint }> = {};
    const resolvedObjectIdByStateId = new Map<string, bigint>();
    const revokedL1Digests = new Set<string>();
    const activeMandateById: Record<string, boolean> = {};

    const objectIdChunks = chunkBigInts(objectIds);
    const extraObjectIdSet = new Set<bigint>();

    const applyDepChunks = (chunks: readonly (readonly bigint[])[], getChunkResult: (i: number) => unknown) => {
      for (let i = 0; i < chunks.length; i++) {
        const chunkIds = chunks[i]!;
        const depResults = getChunkResult(i);
        if (!Array.isArray(depResults) || depResults.length !== chunkIds.length || !depResults.every(v => typeof v === 'boolean')) {
          throw new AvaReadError();
        }
        for (let j = 0; j < chunkIds.length; j++) {
          dependencyCurrentByObjectId[chunkIds[j]!.toString()] = depResults[j]!;
        }
      }
    };

    try {
      const needsDepsHost = objectIds.length > 0 || recognisedStateIds.length > 0;
      const cachedDepsAddr = needsDepsHost
        ? await peekValidScopedHelper(requestedPoint, client, 'dependencies', kernelAddress)
        : undefined;

      const batchCalls: CanonicalReadCall[] = [];
      let depsCallIdx = -1;
      let depsBatchOffset = -1;
      if (needsDepsHost) {
        if (cachedDepsAddr !== undefined) {
          if (objectIds.length > 0) {
            depsBatchOffset = batchCalls.length;
            batchCalls.push(...makeDepBatchCalls(cachedDepsAddr, objectIdChunks));
          }
        } else {
          depsCallIdx = batchCalls.length;
          batchCalls.push({ address: kernelAddress, abi: workflowSyncAbi, functionName: 'DEPENDENCIES' });
        }
      }
      const recognisedOffset = batchCalls.length;
      for (const id of recognisedStateIds) {
        batchCalls.push({ address: kernelAddress, abi: workflowSyncAbi, functionName: 'getRecognisedStateReference', args: [id] });
      }
      const l1Offset = batchCalls.length;
      if (l1Checks.length > 0 && offchainAnchorAddress) {
        for (const item of l1Checks) {
          batchCalls.push({ address: offchainAnchorAddress, abi: workflowSyncAbi, functionName: 'isReceiptRevoked', args: [graph.appId, item.signer, item.digest] });
        }
      }
      const mandateOffset = batchCalls.length;
      if (pendingMandateIds.length > 0 && delegationAddress) {
        for (const id of pendingMandateIds) {
          batchCalls.push(
            { address: delegationAddress, abi: workflowSyncAbi, functionName: 'isMandateActive', args: [id] },
            { address: delegationAddress, abi: workflowSyncAbi, functionName: 'getMandate', args: [id] },
          );
        }
      }

      if (batchCalls.length > 0) {
        const settled = await readContractsCanonicalSettled(client, batchCalls, point, sdk.batchOptions);
        if (!Array.isArray(settled) || settled.length !== batchCalls.length) {
          throw new AvaReadError();
        }
        const getResult = (index: number): unknown => unwrapCanonicalResult(settled[index]!);
        for (let i = 0; i < recognisedStateIds.length; i++) {
          const expectedId = recognisedStateIds[i]!;
          const ref = getResult(recognisedOffset + i) as {
            id?: unknown;
            governedObjectId?: unknown;
            appId?: unknown;
            workflowKey?: unknown;
            status?: unknown;
            lastTransitionId?: unknown;
          } | null | undefined;
          const refId = coerceUint256(ref?.id);
          const refGovernedObjectId = coerceUint256(ref?.governedObjectId);
          const rawStatus = coerceUint256(ref?.status);
          const refStatus = rawStatus !== undefined && rawStatus <= 255n ? Number(rawStatus) : undefined;
          const refLastTransitionId = coerceUint256(ref?.lastTransitionId);
          if (
            !ref
            || refId !== expectedId
            || refGovernedObjectId === undefined
            || !isBytes32Hex(ref.appId)
            || !isBytes32Hex(ref.workflowKey)
            || refStatus === undefined
            || refLastTransitionId === undefined
            || (refStatus !== 0 && refGovernedObjectId === 0n)
          ) {
            throw new AvaReadError();
          }
          const stateKey = expectedId.toString();
          const pinnedObjIds = pinnedObjectIdsByStateId.get(stateKey);
          const objectMatches = !pinnedObjIds || (pinnedObjIds.size === 1 && pinnedObjIds.has(refGovernedObjectId));
          const scopeMatches = ref.appId.toLowerCase() === graph.appId.toLowerCase()
            && ref.workflowKey.toLowerCase() === graph.workflowKey.toLowerCase();
          recognisedStateById[stateKey] = {
            status: scopeMatches && objectMatches ? refStatus : 0,
            lastTransitionId: refLastTransitionId,
          };
          if (scopeMatches && refGovernedObjectId > 0n) {
            resolvedObjectIdByStateId.set(stateKey, refGovernedObjectId);
            if (!objectIdSet.has(refGovernedObjectId)) {
              extraObjectIdSet.add(refGovernedObjectId);
            }
          }
        }
        if (offchainAnchorAddress) {
          for (let i = 0; i < l1Checks.length; i++) {
            const flag = getResult(l1Offset + i);
            if (typeof flag !== 'boolean') throw new AvaReadError();
            if (flag) {
              const item = l1Checks[i]!;
              revokedL1Digests.add(`${item.signer.toLowerCase()}:${item.digest.toLowerCase()}`);
            }
          }
        }
        if (delegationAddress) {
          for (let i = 0; i < pendingMandateIds.length; i++) {
            const expectedId = pendingMandateIds[i]!;
            const mandateKey = expectedId.toString();
            const flag = getResult(mandateOffset + i * 2);
            if (typeof flag !== 'boolean') throw new AvaReadError();
            const mandateEntry = settled[mandateOffset + i * 2 + 1]!;
            if (!flag && mandateEntry.status === 'failure' && readRejection(mandateEntry.error)) {
              activeMandateById[mandateKey] = false;
              continue;
            }
            const mandate = unwrapCanonicalResult(mandateEntry) as {
              id?: unknown;
              appId?: unknown;
              workflowKey?: unknown;
              actionKey?: unknown;
              allowOffchainReceipts?: unknown;
            } | null | undefined;
            const mandateId = coerceUint256(mandate?.id);
            if (
              !mandate
              || mandateId !== expectedId
              || !isBytes32Hex(mandate.appId)
              || !isBytes32Hex(mandate.workflowKey)
              || !isBytes32Hex(mandate.actionKey)
              || typeof mandate.allowOffchainReceipts !== 'boolean'
            ) {
              throw new AvaReadError();
            }
            const expectedActions = pendingMandateActionKeys.get(mandateKey);
            const scopeMatches = mandate.appId.toLowerCase() === graph.appId.toLowerCase()
              && mandate.workflowKey.toLowerCase() === graph.workflowKey.toLowerCase()
              && expectedActions !== undefined
              && expectedActions.size === 1
              && expectedActions.has(mandate.actionKey.toLowerCase());
            const expectedOffchain = pendingMandateExpectedOffchain.get(mandateKey);
            const typeMatches = expectedOffchain !== null && expectedOffchain !== undefined
              && mandate.allowOffchainReceipts === expectedOffchain;
            activeMandateById[mandateKey] = flag && scopeMatches && typeMatches;
          }
        }
        const extraObjectIds = [...extraObjectIdSet];
        if (cachedDepsAddr !== undefined) {
          if (depsBatchOffset >= 0) {
            applyDepChunks(objectIdChunks, i => getResult(depsBatchOffset + i));
          }
          if (extraObjectIds.length > 0) {
            const extraChunks = chunkBigInts(extraObjectIds);
            const extraCalls = makeDepBatchCalls(cachedDepsAddr, extraChunks);
            const extraResults = await readContractsCanonical(client, extraCalls, point, sdk.batchOptions);
            if (!Array.isArray(extraResults) || extraResults.length !== extraCalls.length) {
              throw new AvaReadError();
            }
            applyDepChunks(extraChunks, i => extraResults[i]);
          }
        } else if (depsCallIdx >= 0) {
          const allObjectIds = extraObjectIds.length > 0 ? [...objectIds, ...extraObjectIds] : objectIds;
          if (allObjectIds.length > 0) {
            const depsAddr = getResult(depsCallIdx);
            if (!isNonZeroAddress(depsAddr)) {
              throw new AvaReadError();
            }
            const allObjectChunks = chunkBigInts(allObjectIds);
            const depCalls: CanonicalReadCall[] = [
              { address: depsAddr, abi: recognitionDependenciesAbi, functionName: 'GOVERNANCE_KERNEL' },
              ...makeDepBatchCalls(depsAddr, allObjectChunks),
            ];
            const depReadResults = await readContractsCanonical(client, depCalls, point, sdk.batchOptions);
            if (!Array.isArray(depReadResults) || depReadResults.length !== depCalls.length) {
              throw new AvaReadError();
            }
            const depsKernel = depReadResults[0];
            if (!isNonZeroAddress(depsKernel) || depsKernel.toLowerCase() !== kernelAddress.toLowerCase()) {
              throw new AvaReadError();
            }
            verifiedDepsAddr = depsAddr;
            applyDepChunks(allObjectChunks, i => depReadResults[1 + i]);
          }
        }
      }
    } catch (error) {
      if (error instanceof AvaReadError) throw error;
      throw new AvaReadError();
    }

    const liveChecks: WorkflowLiveChecks = {
      dependencyCurrentByObjectId,
      recognisedStateById,
      revokedL1Digests,
      activeMandateById,
    };
    const evaluation = evaluateWorkflowSpaceValidated(validated, state, policy, rulesByKey, liveChecks, resolvedObjectIdByStateId);
    return { snapshot, liveChecks, evaluation };
  };

  // Check the chain ID alongside the snapshot reads and report chain errors first.
  const result = await withVerifiedCanonicalSnapshot(client, sdk.deployment.chainId, runAtSnapshot, requestedPoint);
  if (verifiedDepsAddr !== undefined) {
    storeScopedHelper(requestedPoint, client, 'dependencies', kernelAddress, verifiedDepsAddr);
  }
  return result;
}

/** Serialize a WorkflowSpaceState deterministically (encoding bigint fields as decimal strings). */
export function serializeWorkflowSpace(graph: WorkflowGraph, state: WorkflowSpaceState): string {
  const validated = validateWorkflowGraph(graph);
  assertValidSpaceState(validated, state);
  const wireNodes: Record<string, Record<string, unknown>> = {};
  for (const id of validated.order) {
    const n = state.nodes[id]!;
    wireNodes[id] = pickNodeState(n.status, n as unknown as Record<string, unknown>, String);
  }
  return JSON.stringify({
    version: state.version,
    spaceId: state.spaceId,
    graphHash: validated.graphHash,
    nodes: wireNodes,
  });
}

/** Parse a saved workflow state and validate it against its graph. */
export function parseWorkflowSpace(graph: WorkflowGraph, serialized: string): WorkflowSpaceState {
  const validated = validateWorkflowGraph(graph);
  let raw: unknown;
  try { raw = JSON.parse(serialized); } catch { throw new Error('Malformed workflow space JSON'); }
  if (!isRecord(raw)) throw new Error('Invalid workflow space envelope');
  const { spaceId, graphHash, nodes: rawNodes } = assertSpaceEnvelope(validated, raw);
  const nodes: Record<string, WorkflowNodeState> = {};
  for (const [nodeId, rawNode] of Object.entries(rawNodes)) {
    if (!Object.hasOwn(validated.nodesById, nodeId)) {
      throw new Error(`Unknown node ${nodeId} in workflow space`);
    }
    if (!isRecord(rawNode)) {
      throw new Error(`Invalid node state for ${nodeId}`);
    }
    const parsedNode = pickNodeState(rawNode.status as WorkflowNodeStatus, rawNode, parseBigIntField) as unknown as WorkflowNodeState;
    assertValidNodeState(nodeId, parsedNode);
    nodes[nodeId] = parsedNode;
  }
  assertAllNodesPresent(validated, nodes);
  return { version: 'ava.workflow-space.v1', spaceId, graphHash, nodes };
}
