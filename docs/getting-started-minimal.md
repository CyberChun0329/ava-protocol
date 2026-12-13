# Build a workflow with AVA Protocol

Start with one proposed action. In [WorkOrder](../examples/independent-app/README.md) the action is to close a repair order. What assessment could justify closure? Who can make that assessment, who can authorise closure and what would count as evidence that the order closed?

## Run WorkOrder locally

Follow the [root setup commands](../README.md#run-it-locally) through `npm run pack:sdk`. For the last step, [run with an output directory](../examples/independent-app/README.md#inspect-the-results) so you can open `evidence.json` beside the [runner](../examples/independent-app/check.ts). If you already ran the default check, repeat only that last step.

## Follow one order

The application first installs its roles, permissions and rule package. The steps below follow one order through that installation. A workflow can stop with a recognised state. Here a manager also approves closure, the order ledger executes it, and a reviewer later considers a challenge.

| Question | What WorkOrder does | What to inspect |
| --- | --- | --- |
| What claim is being made? | Register a commitment to the inspection with `registerEvidence`. Use `registerObject` to attribute the order to a subject and link the evidence. | The returned evidence and object IDs. The original report stays with its custodian. |
| What was accepted? | The inspector uses `formChallengeable` to form a provisional state and make it challengeable in one call. `vest` is a separate authorised transition. | `originalRecognition`, including the object, state and latest transition. |
| What may happen next? | `createRequest` names the state, executor, closure terms, evidence burden and expiry. A manager uses `allocate` to approve. | `originalRequest`, including the source transition and the allocator. The read-only `commitmentFor` helper computes a hash. Only a write creates the request. |
| What happened? | [`closeOrder`](../examples/independent-app/src/WorkOrder.sol) consumes the approval, records the closure and completes the request in one transaction. | `originalReceipt.effectHash` must match `originalRequest.effectHash`. A second closure fails. |
| What did review establish? | Someone challenges the completed effect. An authorised reviewer records a finding limited to this order. | `correction` and the HTTP history. The review leaves the recorded closure intact. |

Inspect the refused calls after `prepareOrder`. The example checks premature closure, revoked permission and changed parameters. Its default approval policy checks manager authority again at consumption. [Other policies can retain a valid approval](governance.md#authority-after-approval).

## Read related records at one block

For a running installation, [connect the SDK](../packages/ava-sdk/README.md#install) using its public deployment declaration and the matching RPC. The saved WorkOrder file is an example of the result. The temporary chain stops when the runner exits.

Use `sdk.createdId` with the expected source and event to get IDs from a verified receipt. For a request and its source, pass the same `point` to each read. The example assumes an installed `sdk`, a public `client` and a confirmed `requestId` for an exact request.

```ts
import { withCanonicalSnapshot } from '@ava-protocol/sdk';

const result = await withCanonicalSnapshot(client, async ({ point, blockHash }) => {
  const { record } = await sdk.request(client, requestId, point);
  const source = await sdk.recognition(client, record.input.recognisedStateId, point);
  const sameOccurrence = record.recognisedStateTransitionId === source.state.lastTransitionId;
  return { blockHash, record, source, sameOccurrence };
});
```

`sdk.recognition` returns the latest transition at that block. `sameOccurrence` tells you whether the request still cites that transition. Its evidence, scope and other [support conditions](spec/protocol-spec.md#22-verification-and-state-transitions-sm-verify) still need to hold.

[`withCanonicalSnapshot`](../packages/ava-sdk/src/read-point.ts) checks the chosen block again after the callback returns. If the block changed, discard the result and repeat the reads at a fresh point. A failed read leaves support undetermined. For the full support trail, use [`explainRequestOnChain`](../packages/ava-sdk/src/explain.ts).

## Adapt the rules

Start with one change to WorkOrder. Suppose the same repair report can justify closure **only for the original order**. Keep the actor and evidence fixed and change the order ID in the proposed call. The [executor](../examples/independent-app/src/WorkOrder.sol) binds that ID and the completion hash when consuming the approval. The changed call must fail and the authorised closure must still succeed once.

1. **Define the scope.** Specify the application, workflow, claim, intended use and burden of evidence. Decide which prior occurrences can support the request. A repair inspection can justify closure while leaving safety certification open.
2. **Assign authority.** Separate submission, verification, approval and review where the rules require it. Test [recusal](../test/patterns/SeparationAndRecusalPattern.t.sol) and revocation. Keep operational credentials separate from administration.
3. **Bind the rule modules.** Derive [module identity](../src/interfaces/IRuleModuleIdentity.sol) from stable configuration. For a mutable register, bind its address and check its current contents when needed. Test the installed subjects, permissions and package with [`verifyInstallation`](../packages/ava-sdk/src/installation.ts).
4. **Specify time and failure handling.** Define what to do at the deadline and when order is unknown. [`AVAEventTime`](../src/core/AVAEventTime.sol) can compare positions within one verified timeline. A log position orders log emissions on the chain. Establish the time of the underlying event separately.
5. **Keep review available.** Test how guards, expiry, missing material and conflicts affect challenge admission and resolution. Preserve a route to a neutral disposition when the rules allow one. Before [sealing governance](migration-guide.md), rehearse a revision with an outstanding approval and a pending review.

## Choose extensions by need

- [Architecture](architecture.md) and the [specification](spec/protocol-spec.md) identify which checks come with Core. [Governance records](governance.md) distinguish recognition, decision, execution and correction.
- For several possible responses, use the [decision registry](../src/extensions/decisions/AVADecisionRegistry.sol). For an external action, design [duplicate prevention and recovery](spec/external-effects.md).
- For [delegated actions](agent-delegation.md), [agent advice](decisions-agents.md) or [workflow coordination](workflow-runtime.md), decide which checks the application must perform before it signs or dispatches anything.
- Review [implementation patterns](patterns/README.md), [deployment assumptions](trust-tiers.md) and [cross-kernel reliance](cross-kernel-recognition.md) before accepting records from another installation.
