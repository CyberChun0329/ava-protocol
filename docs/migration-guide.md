# Changing rules, deployments and custody keys

Choose the smallest change that meets the need.

| Change | What stays in place |
| --- | --- |
| Replace a rule package | The kernel, historic package bindings and records |
| Move to a new kernel | The old deployment and its outstanding cases, approvals and obligations |
| Add an optional extension | Core and the history produced by earlier extensions |
| Rotate a custody key | Material bytes, commitments and receipts |

Core contracts have no implementation upgrade switch. Administrators still control permissions and operational access. Before a change, identify who will be able to finish a request, admit a challenge and conduct an independent review after it.

## Upgrade from 0.1.0 to 0.2.0

If you build from source, move the previous archives out of `.local/sdk-artifacts/` before running `npm run pack:sdk`. The packer preserves files whose names do not belong to the new version.

Start with the [matching archives](../README.md#install-the-packages). Keep the previous lockfile, archives, deployment declaration and chain checkpoints for outstanding work. Choose the change you need.

| Goal | What to change | What to check |
| --- | --- | --- |
| Evaluate the commitment decision table offline | Install the matching SDK and import `@ava-protocol/sdk/portable-rules`. | Run the [role-change example](../packages/ava-sdk/README.md#try-a-rule-without-a-chain) and pin the `@ava-protocol/sdk/portable-rules/spec.json` digest recorded in the [SDK README](../packages/ava-sdk/README.md#connect-the-evaluation-to-an-application). |
| Read revocations since approval | Use a Core installation whose `AVAAuthorityMatrix` exposes `permissionState` (and `revocationEpochOf` if callers query epochs directly). | An older matrix (such as v0.1.0) cannot supply an epoch. Treat a failed read as unknown. Never substitute zero. |
| Settle a batch and track notices | Deploy `AVADispatchTrackGuard`, `AVABatchCommitmentExtension`, and optionally `AVANoticeObligationExtension` against the matching 0.2.0 Core release. | Follow the [batch setup](commitment-fulfillment.md#settle-a-batch) and [notice lifecycle guide](commitment-fulfillment.md#does-anyone-still-need-notice), and use the matching SDK ABI exports in the [SDK README](../packages/ava-sdk/README.md#connect-the-evaluation-to-an-application). |

An SDK update leaves deployed bytecode unchanged. The supported release combination pairs the 0.2.0 extensions with the matching 0.2.0 Core contracts (arbitrary mixed-version deployments are not supported). Before migrating a kernel, scope capability checks to the extensions you actually install rather than migrating solely because an optional, unused view is absent:

- **Missing Core capabilities:**
  - `AVABatchCommitmentExtension` requires `AVAAuthorityMatrix.permissionState` (which supplies the permission epoch directly; a separate `revocationEpochOf` call is not a batch prerequisite), `AVAGovernanceKernel.fetchSourceStateTuple`, `AVACoreRulePackageRegistry.hasVerifiedPackageDrift`, and matching application and authority bindings.
  - Optional `AVANoticeObligationExtension` requires the matching authority binding on `AVAGovernanceKernel`, plus `AVAGovernanceKernel.getRecognisedStateReference` and `AVAGovernanceKernel.getRecognisedStateTransitionLink`.
  - If your deployment lacks a Core view required by the extensions you install, follow [Move to a new kernel](#move-to-a-new-kernel). Because a revocation epoch belongs to one matrix and permission tuple, finish existing obligations under their original deployment and preserve their historical payloads, signatures, receipts, and proofs.
- **Guard-only mismatch on a compatible Core:** `AVABatchCommitmentExtension` also checks `AVADispatchTrackGuard.effectiveProducedRecord` and matching application and authority bindings. If Core exposes the views required by the extensions you install and only an existing `AVADispatchTrackGuard` lacks `effectiveProducedRecord`, deploy a new `AVADispatchTrackGuard` against the existing `AVAAuthorityMatrix` and bind new `AVABatchCommitmentExtension` (and optional `AVANoticeObligationExtension` supporting `effectiveNotice`, 11-value `getNoticeState` with `voided` and `latestCorrectionId`, and `recordNoticeCorrection`) instances to that Guard. Because a new Guard starts with separate `dispatchStates`, `handoffEpoch`, and `effectiveProducedRecord` state, keep existing obligations on their original Guard or enforce a cutover that prevents duplicate execution across deployments, preserving original signatures, receipts, and correction history.

Public 0.1.0 did not ship the optional batch-commitment or notice-obligation extensions. For any earlier experimental deployment with a different ABI, wire encoding, EIP-712 domain, or tuple layout, continue auditing those records with their original contract ABI and schema rather than replaying or reinterpreting them against 0.2.0 contracts.

## Revise a rule package

### Seal the workflows

An authorised registrar with `ACTION_REGISTER_RULE_PACKAGE` can call `registerRulePackage` and `supersedeRulePackage` while the workflow is unsealed. Complete these steps before accepting production work.

1. Verify the modules, correction bindings, authority assignments and active package ID.
2. Have the application administrator call [`sealGovernance(appId, workflowKey, expectedPackageId, controller)`](../src/core/AVACoreRulePackageRegistry.sol).
3. If the active ID changed, inspect the new package before retrying.

Sealing is permanent. The registry accepts further revisions only through that controller with the pinned module identity. With [`AVARecognisedRuleGovernance`](../src/extensions/governance/AVARecognisedRuleGovernance.sol), the governance workflow and target workflow must share the controller. Seal each distinct workflow once, using its own current package ID. [WorkOrder](../examples/independent-app/script/InstallRuleLifecycle.s.sol) uses two workflows.

```solidity
registry.sealGovernance(WorkOrder.APP, GOVERNANCE_WORKFLOW, governing, controller);
registry.sealGovernance(WorkOrder.APP, WorkOrder.WORKFLOW, target, controller);
```

### Propose and activate a revision

1. Prepare the successor with the same application, workflow and compatibility key and the next version number. Verify each module identity and its configuration. Compute `registry.revisionCommitment(proposed, previousPackageId, bindings)`.
2. Call `controller.proposalCommitmentFor(revisionHash, correctionOfAppliedProposal)`. Use zero for an ordinary revision. For a correction, identify the applied proposal being corrected. Use the result for both the proposal object's commitment and its metadata hash.
3. Register evidence and the proposal object on the governance workflow. Obtain a `Vested` or `Restored` Verification state. Call `registerProposal` with the exact source transition, expected target package and proposed bindings.
4. Apply the existing governing package’s revision policy, including any required waiting period, even when revising that package itself. An authorised reviser calls `executeProposal`. The controller rechecks the source, active packages, proposer and reviser. Ratification, activation and inheritance of the kernel's package bindings succeed or revert together.
5. Verify the active ID, inherited requester, guard and hook bindings, and installation declaration. Recheck an old approval and an old correction case. Existing records still identify the earlier package. Whether an action can proceed depends on its terms, current support, authority and the applicable [execution policy](governance.md#authority-after-approval).

A revision can close intake while leaving existing work serviceable. Run the [WorkOrder lifecycle example](../examples/independent-app/README.md#compare-configurations). For contested changes see [rule governance tests](../test/RuleGovernance.t.sol) and [revision under correction](../test/patterns/RuleRevisionUnderCorrectionPattern.t.sol).

### Keep batch items open to review

A pending WorkOrder approval and a settled batch item follow different paths. The [batch extension](../src/extensions/commitment/AVABatchCommitmentExtension.sol) binds its package and disclosure policy once. Activating a successor prevents new settlements under the old binding. It also blocks `materializeLeaf` because registering evidence and a governed object requires the active package. An open challenge window alone cannot keep that route available.

Before activation, stop new batches and account for outstanding signatures. Keep the original package, disclosure policy and bridge permissions available for as long as items may need review. Wait for the applicable windows to close or materialise the items that still need that route and verify that review can continue. A zero window sets no expiry in this contract. Plan explicitly for those items. Configure a separate batch instance for the successor and preserve the original receipts, proofs and dispatch history.

## Move to a new kernel

Core contracts and standard extensions are non-upgradeable; adopting a different contract bytecode or storage layout requires deploying fresh contracts and keeping pending work and history at the original addresses.

- [`AVARequestAllocation`](../src/extensions/requests/AVARequestAllocation.sol) packs four 64-bit request IDs per storage slot and exposes lookups through the external `requestIdByRecognisedState(uint256)` getter.
- [`AVAAuthorityMatrix`](../src/core/AVAAuthorityMatrix.sol) stores permission and revocation history together. See the [cost of revoking and restoring a permission](performance-benchmarks.md).

### Establish the new installation

1. Choose the [trust model](trust-tiers.md), signers, finality policy and independent observer. Deploy with a fresh salt if using [deterministic deployment](../script/DeployAVACore.s.sol). When the bootstrap and target admins differ, have the proposed admin call `acceptAdmin` and check `ADMIN` and `pendingAdmin`.
2. Check the initial deployment with [`exportPublicDeployment`](../packages/ava-sdk/README.md). Supply `verification: { client, confirmations }` and set `allowCoreOnly: true` until applications are installed. Check network finality separately. Verify the configured contract links and compare deployed runtime hashes with your expected build.
3. Register applications and subjects, grant the intended permissions, install the rule packages and seal the workflows. Run [`verifyInstallation`](../packages/ava-sdk/src/installation.ts) against the expected configuration. Include forbidden permissions and required correction paths. Require `ready === true` and inspect `findings` if it fails. Verify both a refused call and a legitimate one before redirecting clients.

### Close intake without stranding work

Before cutover, reconcile pending and consumed requests and assign each business occurrence to one deployment. The contract and the [SDK’s effect key](spec/external-effects.md#22-deterministic-idempotencykey-derivation-eff-1-eff-2) both scope duplicate protection to a contract address. Recreating a request at a new address can pay the same obligation twice.

Route new work to the new deployment. Keep authorised callers available to finish old requests at their original address.

- Prefer a final rule package that refuses new objects. Before revoking permissions, check every operation that still uses them. For example, [`cancel`](../src/extensions/requests/AVARequestAllocation.sol) needs the original creator and current `ACTION_CREATE_REQUEST` permission on an unapproved request.
- Inventory outstanding approvals by original chain, contract and request ID. Keep authority for review, reporting, recovery and any payments still due. Test whether each existing approval survives the intended role changes.
- Reconcile consumed requests, split attempts and external receipts individually. Expiry limits further execution. An expired request with `OutcomeUnknown` still needs reconciliation. Resolve open challenges and account for partial effects or compensation before retiring the corresponding operators.

### Establish a basis for further reliance

A record on the old kernel can supply evidence to the new one. The receiving application decides what it accepts and which uses it permits.

- For continuing reliance, configure a [cross-kernel source](cross-kernel-recognition.md) with the source domain, finality rule and freshness window. Check proof inclusion and relay relevant revocations. A recent source checkpoint alone does not prove inclusion of a particular recognition in the latest root.
- For a fixed migration, export at one verified block hash. Pass the pinned read point to every page, retain the checkpoint and commit the export as evidence. Authorised verifiers on the receiving kernel assess the proposed claims under its own rules. Record which entries depend on later source changes.

### Preserve the record

Retain deployment declarations, receipts, headers, events, rule modules, prior IDs and correction links for the required review period. Retain the historical chain data needed to call contract wallets at the original block. A saved hash alone cannot answer those calls. Keep signed receipts, parent hashes and inclusion proofs with the checkpoint used for [historical verification](../packages/ava-sdk/src/historical-signature.ts).

Keep encrypted vault backups and material receipt manifests separately from the keys needed to restore them. Before decommissioning a node, restore a copy, read an old record and verify a prior signature and a linked correction. Document any outstanding obligation and who can fulfil it.

## Add a delegation extension

[Single-hop](agent-delegation.md) and [hierarchical](hierarchical-delegation.md) delegation can coexist. Deploy the v2 contracts, register the new smart accounts and enable the intended actions with `configureHierarchicalAction`.

Earlier grants stay in the original registry. Let them expire or revoke them individually. To invalidate all mandates from the principal’s current epoch in that registry, use `bumpPrincipalEpoch`. Keep the registry and its records available for historical checks.

## Rotate a local custody key

Schedule a write pause. The [operator](../packages/ava-service/src/custody-operator.ts) requires `--stopped` for preparation and activation. The flag records the operator's acknowledgement that writers have stopped.

1. Stop writers and retain a verified backup. Prepare a project-local configuration with `vaultPath`, the existing `masterKeyFile` or `credentialProfileFile`, `newMasterKeyFile` pointing to a fresh 32-byte key, and the expected material receipts in `expectedReceipts`.
2. Run `prepare` and check the returned `generationId`. The [credential profile](../rust/ava-custody/src/credentials.rs) stores previous key material encrypted under the new key in `sealedHistory`. Existing material and receipts stay unchanged.
3. Run `activate` with the same `vaultPath` and that `generationId`. Use `inspect` to confirm which generation is active. If interrupted, inspect the active profile before deciding whether to resume.
4. Point `credentialProfileFile` to the active profile. Call `verifyConfiguration()`, open material from before the rotation and check a new write before restarting normal traffic. See the [mixed-version rotation test](../packages/ava-service/test/custody.test.ts).

After building the local service, run the following from the repository root using separate operation-specific JSON files. The inspection file needs only `vaultPath` for the default binary.

```sh
node packages/ava-service/dist/custody-operator.js prepare prepare.json --stopped
node packages/ava-service/dist/custody-operator.js activate activate.json --stopped
node packages/ava-service/dist/custody-operator.js inspect inspect.json
```

### Vault v2 key-committing rollout order

1. Upgrade readers, transfer recipients, backup tools and export consumers first. Check archived v1 records on the new readers.
2. Upgrade writers, including any `AVA_CUSTODY_BIN` or `custodyBin` override. [`LocalMaterialCustody`](../packages/ava-service/src/custody.ts) checks `writeVaultVersion === 2` during configuration verification and before staging new material. Vault v2 adds a key commitment and derives the encryption key.
3. Local v1 records remain readable. Incoming legacy transfer bundles require explicit opt-in for an identified archive. Use `open_transfer_with_options(..., true)` in Rust or `allowLegacyV1: true` with `openSealedTransfer`. Keep the default rejection for new transfers.

See [version compatibility](versioning-and-stability.md) and the [review checklist](audit-readiness.md).
