# Coordinate a workflow with the SDK

Use `@ava-protocol/sdk` to evaluate a graph of workflow steps in the browser or Node.js. Each step can build on earlier Attribution, Verification, or Allocation records. A completed step can pin a recognised state and the transition on which it relied. The state records a claim accepted under a specific rule and scope.

## What a completed step records

- `WorkflowGraph` defines a directed acyclic graph with `all` or `quorum` joins, outcome guards, substrate policy inputs, and optional delegation requirements. Validation produces a stable `graphHash` independent of node order.
- `WorkflowSpaceState` records completed steps. Evaluation preserves earlier completions and lists detected losses of direct support in `invalidatedReliances`.
- The application must dispatch only steps in `evaluation.ready` that also pass its own checks. A step missing from `evaluation.paused` may still be waiting on a dependency or belong to a skipped branch. Contracts check authority, support and execution when called.

## SDK functions

| Export | Responsibility |
| --- | --- |
| `validateWorkflowGraph(graph)` | Validates graph structure, joins, branches, and delegation declarations. Returns `{ graph, graphHash, order, nodesById, dependentsById }`. |
| `createWorkflowSpace(graph, spaceId)` | Initializes all nodes as pending in a space pinned to the graph hash. |
| `recordWorkflowNodeCompletion(graph, space, nodeId, completion)` | Returns a new space recording the outcome and any supplied provenance, including governed object, recognised state and transition, signed receipt and signer, or mandate. |
| `deriveNodeParentReceiptHash(graph, space, nodeId)` | Derives the L1 parent hash from completed direct dependencies. Uses `zeroHash` for none, the digest for one, and a domain-separated hash over sorted digests for multiple parents. |
| `evaluateWorkflowSpace(graph, space, policy, liveChecks?)` | Evaluates readiness and routes ready nodes by substrate. The caller supplies optional live checks. Missing entries leave the corresponding live condition unchecked. |
| `syncWorkflowSpace(client, sdk, graph, space, policy, { extensions?, point? })` | Reads on-chain conditions at one canonical block and returns `{ snapshot, liveChecks, evaluation }`. The optional read point supports historical evaluation. |
| `serializeWorkflowSpace` / `parseWorkflowSpace` | Encode a space as JSON with decimal strings for bigint IDs, or parse and validate it against the graph. |

Use `syncWorkflowSpace` before a dispatch that depends on current chain state. It checks whether the dependencies of each recorded object are still current and compares the recorded transitions with the kernel.

- For completed nodes with L1 receipt digests and signers, include `extensions.addresses.offchainAnchor`.
- For pending nodes with mandate IDs, include `extensions.addresses.delegation`.

A missing required extension or failed chain read stops synchronisation. Refresh the evaluation before dispatching again.

## When a workflow pauses

| Reason | Trigger |
| --- | --- |
| `upstream_state_changed` | A pinned state has left `Vested` or `Restored`, or its `lastTransitionId` has changed. |
| `dependency_invalidated` | A recorded governed object's dependencies are no longer current. |
| `l1_receipt_revoked` | The anchor extension reports a pinned receipt as revoked. |
| `mandate_required` | A pending node requires a mandate and has none. |
| `mandate_disallowed` | A pending node carries a mandate and its specification disallows delegation. |
| `mandate_inactive` | A live check reports the pending node's mandate as inactive. |
| `upstream_paused` | A downstream guard or join is blocked by a lost or paused upstream reliance. A quorum with enough eligible inputs can still proceed. |

## Record a step and check its dependencies

Given the application's `graph`, `policy` and contract deployment, record a verified completion and evaluate its effect on the workflow.

```ts
import {
  createWorkflowSpace,
  recordWorkflowNodeCompletion,
  syncWorkflowSpace,
} from '@ava-protocol/sdk';

const space = createWorkflowSpace(graph, 'space:workflow-42');
const withCompletion = recordWorkflowNodeCompletion(graph, space, 'verify_milestone', {
  outcome: 'vested',
  governedObjectId: 1n,
  recognisedStateId: 1n,
  transitionId: 2n,
});

const { snapshot, evaluation } = await syncWorkflowSpace(
  client,
  sdk,
  graph,
  withCompletion,
  policy,
  { extensions },
);
```

If a later sync finds that the transition changed, the completion stays in history. The application withholds any downstream step the new evaluation pauses.

## Related guides

- [Protocol architecture](architecture.md)
- [On-chain and off-chain records](offchain-substrate.md)
- [Scoped AI agent delegation](agent-delegation.md)
- [Decisions agent example](../examples/decisions-agent/README.md)
