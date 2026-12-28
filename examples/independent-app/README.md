# Independent WorkOrder consumer

WorkOrder demonstrates closing a repair order on a disposable Anvil chain (ID `31337`). The runner installs three local archives in a separate project. The Solidity contracts import `@ava-protocol/contracts`. The runner uses `@ava-protocol/sdk` and `@ava-protocol/local-service` over loopback HTTP.

## Run

Follow the [checkout and build instructions](../../README.md#run-it-locally). Once you have packed the archives, run the consumer from the repository root.

```sh
npm run test:consumer:new-app
```

Look for `"status": "scoped-checks-passed"`. The [runner](check.ts) checks this sequence.

1. Install the workflow, verify its deployment declaration and exercise a two-step application admin handover. The runner rejects a wrong module or subject and checks how to resume an interrupted permission batch.
2. Register a synthetic inspection and its order. The inspector forms a recognised state and vests it. A manager approves the request to close the order.
3. Check that a different actor cannot approve, and that the order cannot close before approval or while the manager lacks authority under this policy. Restore permission, reject a changed inspection, then close once.
4. Challenge the completed effect. The reviewer records a limited finding. Read the original recognition, request and receipt again, check the correction through HTTP and reject a second closure.

## Compare configurations

Use `npm run test:consumer:new-app -- --all-modes` for the default and rule change runs together. For a single comparison, set one variable below and run `npm run test:consumer:new-app`.

| Environment variable | What changes |
| --- | --- |
| `AVA_WORK_ORDER_PROFILES=1` | Compare separate and combined formation with fresh policies, then combined formation with shared policies. Each run starts from the same pre-installation chain snapshot. |
| `AVA_WORK_ORDER_RULE_LIFECYCLE=1` | Seal the workflows, propose, ratify and activate a successor package. Close old intake, recover an interrupted relay submission using its original signed bytes, execute the earlier approval once and check correction history. |

## Inspect the results

A successful run normally cleans up its temporary project. To keep the records, run this from the repository root after packing.

```sh
mkdir -p ./orders
AVA_TEST_OUTPUT_ROOT="$PWD/orders" npm run test:consumer:new-app
```

Open the file printed in the `evidence` field. The default run writes `evidence.json`. The rule change run writes `lifecycle-evidence.json`. The runner stops the local services when it exits. You can inspect the saved records offline. In a profile comparison, look up the fields below inside each entry of `profiles[]`. For either single run, start at the top level.

1. Compare `originalRequest.recognisedStateTransitionId` with `originalRecognition.state.lastTransitionId`. They match for this order.
2. Compare `originalReceipt.effectHash` with `originalRequest.effectHash`. Both identify the same recorded effect.
3. Check `correction.record.input.targetId` against `originalRequest.id`. The finding concerns this order. In the default run, `http.effectCount` and `http.correctionCount` are both `1`.

[Follow the calls behind those fields](../../docs/getting-started-minimal.md#follow-one-order). The report also groups gas and calldata by phase. The profile run reports each configuration separately.

`packageHashes` identifies the three **input archives**. The [installation check](../../scripts/check_contract_app.mjs) also rejects workspace links and compares the installed contract sources, scripts and licence files byte for byte with the checkout. WorkOrder uses synthetic evidence and an on-chain ledger. An application that acts on an external system needs its own [effect controls](../../docs/spec/external-effects.md).
