# Delegate an action to an agent

Use this optional extension to let a delegate key sign or execute a specified action on behalf of an authorized principal. The principal registers an [`AVADelegatedAccount`](../src/extensions/delegation/AVADelegatedAccount.sol) in `AVAIdentityRegistry`. The owner can still call `execute` directly and sign through the account's ERC-1271 interface. The owner grants agent mandates through [`AVADelegationRegistry`](../src/extensions/delegation/AVADelegationRegistry.sol).

Single-hop delegation is v1. For sub-mandates with shared on-chain execution quotas and revocation across a branch, see [Hierarchical delegation](hierarchical-delegation.md).

## Who can grant and use a mandate

1. An application admin enables each `(appId, roleKey, actionKey, target, selector)` through `configureDelegatableAction`. The action is disabled by default. Enable either `allowL1` (signed off-chain receipts and signed evidence, read-only) or `allowL2` (on-chain contract calls). `allowL2` requires a positive `maxUsesCap`. The registry also forbids its own address, the Core application, identity, authority, rule package, disclosure policy and correction registries, rule-governance contracts, AVA delegated accounts and the workflow’s sealed governance controller as targets.
2. The principal calls `grantMandate` for a delegate key. The registry checks the principal's current subject and action permission, requires a nonzero `workflowKey` and sets a finite validity window `[validAfter, validUntil)` (strictly before `validUntil`). The configuration can also cap duration. A mandate can pin an [`IAVADelegationPolicy`](../src/extensions/delegation/IAVADelegationPolicy.sol) and its `moduleIdentityHash()`.
3. The principal can revoke a single mandate with `revokeMandate` or invalidate its current mandates in one write with `bumpPrincipalEpoch()`. The application admin can freeze a mandate or disable the action. A delegate can renounce a mandate or cancel a nonce for relayed on-chain execution. Deactivating the principal's subject or revoking the relevant Core permission also blocks use.

## Sign a receipt or execute a call

**Signed off-chain receipts and evidence (`allowL1`).** The envelope starts with the eight-byte `DELEGATED_SIG_MAGIC` prefix and encodes `(mandateId, verifyingContract, kind, encodedPreimage, delegateSig)`. `AVADelegatedAccount.isValidSignature` calls `AVADelegationRegistry.verifyDelegatedL1Signature`. The registry recomputes the receipt or signed-evidence digest and checks the mandate’s scope and current validity, including its time window. A valid signature returns `0x1626ba7e` under ERC-1271. Off-chain signature verification is read-only and `maxUses` is zero.

**On-chain execution (`allowL2`).** Call `AVADelegatedAccount.executeDelegated` or relay an EIP-712 `DelegatedExecution` signature through `executeDelegatedWithSignature` with a one-use nonce. Each successful call consumes quota and emits `DelegatedActionExecuted`.

The registry decodes `registerEvidence`, `registerGovernedObject`, `AVADecisionRegistry.choose`, `createRequest` and `createSupportedRequest`. For `choose` it checks the selected option’s `actionKey`. A custom selector needs either an `exactCallHash` or a pinned policy module that can check the call arguments.

## SDK calls and service queries

Use `@ava-protocol/agent-sdk` to evaluate inputs and prepare advice. The host uses `@ava-protocol/sdk` to build calls and sign for the delegate.

| Task | SDK entry points |
| --- | --- |
| Find the registry and read a mandate | `extensions.delegation(client)`, `extensions.mandate`, `extensions.isMandateActive`, `extensions.principalEpoch` |
| Configure an action or freeze a mandate | `extensions.configureDelegatableAction`, `extensions.freezeMandate` |
| Manage mandates | `buildGrantMandateCall`, `buildRevokeMandateCall`, `buildBumpPrincipalEpochCall`, `buildRenounceMandateCall` |
| Sign and decode off-chain records | `DELEGATION_SELECTORS`, `signDelegatedOffchainReceipt`, `signDelegatedSignedEvidence`, `decodeDelegatedL1Signature` |
| Prepare an on-chain call | `buildDelegatedExecutionCall` for a direct call, or `signDelegatedExecution` and `buildRelayedDelegatedExecutionCall` for a relay. Use `decisionRequestScopeHash` to scope a decision request. |
| Execute as the owner | `buildDelegatedAccountExecuteCall` |

`exportPublicDeployment` from `@ava-protocol/sdk/deployment` includes optional standard extension addresses when the Foundry broadcasts identify them unambiguously.

With the v1 registry configured, `@ava-protocol/local-service` exposes two dedicated audit routes.

- `GET /v1/delegation/mandates/:id` (`client.delegationMandate`) returns the mandate, its status, the principal epoch and up to 100 indexed events for that ID in ascending order.
- `GET /v1/delegation/executions` (`client.delegationExecutions`) pages execution events in descending order. `appId`, `mandateId` and `delegate` are optional filters. Use at most one of `mandateId` and `delegate`.

Where off-chain receipts are enabled, `GET /v1/projections/unified` adds `delegation: { mandateId, verifyingContract, kind }` to an off-chain receipt when its v1 or v2 signature envelope decodes. This metadata comes from the signature bytes. Query the corresponding registry for current mandate status.

Run the [Decisions Agent Example](../examples/decisions-agent/README.md) with `--delegated` for a local v1 walkthrough of off-chain receipt signing, on-chain execution, audit queries, workflow sync and epoch invalidation.
