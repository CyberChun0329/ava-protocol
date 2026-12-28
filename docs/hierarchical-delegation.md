# Delegate a narrower mandate

Use v2 when a delegate needs to pass part or all of an action’s scope to another delegate. Each step reduces the remaining depth. Mandates support signed off-chain receipts and evidence (`allowL1`) or scoped on-chain calls (`allowL2`). You can run v2 alongside Core and v1 delegation.

- [Single-Hop Agent Delegation](./agent-delegation.md)
- [Lean 4 Model-to-Contract Traceability Manifest](./spec/lean-traceability.md)
- [Application patterns](./patterns/README.md)
- [Architecture Overview](./architecture.md)

## 1. Use hierarchical delegation alongside v1

| Contract | Role |
| --- | --- |
| [`AVAHierarchicalDelegation`](../src/extensions/delegation/AVAHierarchicalDelegation.sol) | Configures enabled actions, stores mandates and validates the full chain. |
| [`AVAHierarchicalDelegatedAccount`](../src/extensions/delegation/AVAHierarchicalDelegatedAccount.sol) | Represents the root principal in `AVAIdentityRegistry`. The owner can execute directly, grant or revoke mandates and bump the epoch. The account checks ERC-1271 signatures and forwards allowed on-chain calls. |

Enable actions individually with `configureHierarchicalAction`. The EIP-712 domain name is `"AVA Hierarchical Delegation"` and its version is `"1"`. Both `HierarchicalL1Signature` and `HierarchicalExecution` bind the mandate depth.

The v2 L1 envelope starts with `bytes8(keccak256("ava.hierarchical-delegated-l1-signature.v1"))`. Separate domains and prefixes distinguish v1 and v2 signatures.

## 2. What the contracts enforce

**Enable the action.** An application admin enables a specific `(appId, roleKey, actionKey, target, selector)`. The root has depth 0 and `maxDepthCap` cannot exceed 4, so the longest path has five mandates. Disabling the action or lowering the cap blocks use of any mandate that no longer qualifies.

The registry excludes itself, Core administration registries, v1 delegation, standard rule governance and AVA delegated accounts. It checks configured addresses and probes known interfaces. Scope generic forwarders separately. A custom on-chain selector requires a nonzero `workflowKey` and either an exact call hash or a policy on the root mandate. The target cannot be the workflow’s sealed governance controller, even if it becomes the controller after the grant.

**Choose the root.** The principal needs an active subject and current permission for `(appId, roleKey, actionKey)`. A directly registered multisig can be the principal. A v2 account must belong to this registry and have an owner outside the AVA delegated-account types the registry can detect. The registry rejects v1 accounts and foreign or nested v2 accounts as root granters.

**Grant a child.** Only the delegate of an active parent that permits sub-delegation can grant a child. The delegate address must be nonzero and distinct from the granter, the root principal and every granter and delegate already on the path.

| Constraint | What the child may do |
| --- | --- |
| Principal subject, application, role, action, target and selector | Keep all six unchanged. |
| `workflowKey`, `scopeHash` and `exactCallHash` | Keep each nonzero value. An unset field may remain unset or become more specific where the selector permits it. |
| Depth | Increase `depth` by one and strictly reduce `maxSubDelegationDepth`. |
| Time | Keep or narrow `[validAfter, validUntil)`. The window must be nonempty, end in the future at grant time and fit any configured `maxDuration`. |
| On-chain quota (`allowL2`) | Request at least one use, up to the smaller of `maxUsesCap` and the parent’s remaining uses. A successful call consumes one use at every node on its path. Siblings share their parent’s quota. |
| Off-chain signatures (`allowL1`) | Use `maxUses = 0`. ERC-1271 verification is read-only and consumes no quota. |
| Policy | Add a policy while retaining all ancestor checks. A mandate pins an [`IAVADelegationPolicy`](../src/extensions/delegation/IAVADelegationPolicy.sol) by `moduleIdentityHash()`. |

**Check the whole path at use time.** The registry checks the root epoch, action configuration and current Core authority. It checks the time window, revocation, freeze and policy identity at every node. On-chain execution also requires remaining quota throughout the path. `isMandateActive` checks policy identity. Both off-chain signature verification and on-chain execution invoke the applicable policies on the leaf and its ancestors.

**Stop a branch or the whole tree.** The granter, an ancestor granter, the root principal or the application admin can call `revokeMandate`. The delegate can renounce its mandate and the admin can freeze it. Each action blocks use of the affected branch. The principal can invalidate all its current trees in one write with `bumpPrincipalEpoch()`.

## 3. Use a mandate

### Execute a call

1. The application admin enables the action with `allowL2: true` (on-chain calls), a positive `maxUsesCap` and a `maxDepthCap` through `configureHierarchicalAction`.
2. Register the [`AVAHierarchicalDelegatedAccount`](../src/extensions/delegation/AVAHierarchicalDelegatedAccount.sol) as the principal's account and have the owner call `principalAccount.grantRootMandate(...)`. Intermediate delegates call `AVAHierarchicalDelegation.grantSubMandate(...)` for narrower mandates.
3. The leaf delegate calls `principalAccount.executeDelegated(mandateId, target, callData)` or signs a `HierarchicalExecution` for a relayer to submit via `executeDelegatedWithSignature` with a one-use nonce and deadline.
4. Built-in decoders check scoped fields on `registerEvidence`, `registerGovernedObject`, `AVADecisionRegistry.choose` (including its option action), `createRequest` and `createSupportedRequest`. For a custom selector, use the workflow key and exact call hash or policy described above. A policy can validate the custom calldata.

### Sign receipts and evidence

1. The application admin enables `SELECTOR_OFFCHAIN_RECEIPT` or `SELECTOR_SIGNED_EVIDENCE` with `allowL1: true` (signed off-chain receipts and evidence), `allowL2: false`, `maxUsesCap: 0` and `maxDepthCap <= 4`.
2. The principal and intermediate delegates set `allowOffchainReceipts` on their mandates and build the chain.
3. The leaf delegate signs `hierarchicalL1Digest(rootPrincipalAccount, mandateId, depth, targetDigest)` and wraps `(mandateId, verifyingContract, kind, encodedPreimage, delegateSig)` with the eight-byte v2 envelope prefix.
4. `AVAOffchainAnchorExtension.materializeAnchoredReceipt` and `AVAEvidenceRegistry.registerSignedEvidence` check ERC-1271 signatures through the root account. It calls `isValidHierarchicalL1Signature` on the registry and returns the four-byte ERC-1271 success value `0x1626ba7e` when valid.

### SDK and Local Service support

- `@ava-protocol/sdk` exports `hierarchicalDelegationDomain`, `signHierarchicalL1Signature`, `encodeHierarchicalL1SignatureEnvelope`, `decodeHierarchicalL1SignatureEnvelope` and `signHierarchicalExecution`.
- The dedicated `@ava-protocol/local-service` audit routes `GET /v1/delegation/mandates/:id` and `GET /v1/delegation/executions` cover v1. Read v2 mandate trees directly from the registry with `getMandate`, `getMandateChain` and `isMandateActive`. The unified projection can decode delegation metadata from both versions' off-chain signature envelopes when off-chain receipts are enabled.

## 4. What the tests cover

[Contract tests](../test/HierarchicalDelegation.t.sol) exercise depth 4, all five built-in on-chain decoders, custom workflows, direct and relayed calls, anchored receipts and signed evidence. They also check quota sharing, narrowing, cycles, revocation, epoch and depth changes, root and target restrictions, ancestor policies, live Core authority, signature isolation, reentrancy and runtime size.

[`HierarchicalDelegation.lean`](../formal/lean/AVAFormal/HierarchicalDelegation.lean) states and proves properties of the model, including bounded depth, acyclicity, narrowing, on-chain quota and subtree invalidation. The [traceability manifest](./spec/lean-traceability.md#4-hierarchical-delegation--bounded-sub-delegation-invariants) maps the model to the contracts and tests.
