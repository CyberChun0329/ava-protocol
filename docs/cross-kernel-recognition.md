# Use a recognised state from another kernel

Applications can use a recognised-state occurrence from another kernel as evidence. The receiving kernel checks a quorum-signed anchor, a Merkle proof of the occurrence, and the proof's live validity at the time of use.

- [Architecture](architecture.md)
- [Trust tiers](trust-tiers.md)
- [Protocol specification](spec/protocol-spec.md)
- [Liveness, lease and keeper extensions](liveness-extensions.md)

## 1. When foreign evidence is usable

Within one kernel, [`AVARecognitionDependencies`](../src/core/AVARecognitionDependencies.sol) checks the upstream `SourceOccurrence(recognisedStateId, transitionId)` in the same state transition. A withdrawal or correction can therefore affect the next live use as soon as it is recorded.

Across kernels, the receiving application relies on its authorised anchorers to report the source state and relay revocations. A foreign proof identifies one occurrence in an anchored snapshot, and remains eligible for live use only while all of the following hold.

1. The anchor is active. Its source is enabled, and its finality rule matches the current rule for that source.
2. The destination block time is strictly before `expiresAt`, which equals the anchor's source timestamp plus the proof's requested freshness window. At intake, the window must satisfy `1 < freshnessWindowSeconds <= maxFreshnessWindowSeconds`. A later reduction of the source maximum can invalidate an existing proof.
3. No recorded revocation covers the occurrence. If the source also requires recent confirmation, the separate [source confirmation check](#4-how-soon-does-the-receiving-kernel-learn-of-a-correction) must pass.

At either time cutoff, [`AVAEventTime.compareSeconds`](../src/core/AVAEventTime.sol) returns `Unknown` at equality and `After` later. Both block live use.

## 2. Configure the receiving kernel

| Contract | Responsibility |
| --- | --- |
| [`AVACrossKernelAnchor`](../src/extensions/crosskernel/AVACrossKernelAnchor.sol) | Configures sources, checks anchorer signatures and Merkle inclusion, tracks the latest source confirmation, and records upstream revocations. |
| [`AVACrossKernelEvidencePolicy`](../src/extensions/crosskernel/AVACrossKernelEvidencePolicy.sol) | Admits and refreshes foreign proofs and checks them when the receiving workflow uses the evidence. The policy supports evidence, verification, transition and request/allocation interfaces. |

### Register and use a proof

1. **Choose who can attest to the source.** The receiving application admin calls `configureSource` with the local application, source chain and kernel, `finalityRuleHash`, freshness and confirmation limits, and `anchorQuorum`. The receiving kernel cannot be its own source. Use `setAnchorer` or `setAnchorers` to authorise signers.
2. **Record the root.** Anchorers verify source consensus and attest to `sourceBlockHash`, the root and the source finality rule. A relayer passes the `CrossKernelStateAnchor` payload and signatures from at least `anchorQuorum` distinct authorised signers to `submitAnchor`. The receiving contract checks the signatures and the configured rule hash. Between checkpoint resets, the source block number and anchor sequence must increase strictly. The source timestamp can stay equal or increase up to the receiving block time.
3. **Prove an occurrence.** Build a `ForeignRecognitionLeaf` from the source chain, kernel, application, recognised state, transition, governed object, status, state commitment and rule-package hash. The source status must be `Vested` or `Restored`. Supply the leaf's Merkle path and the requested freshness window to `registerForeignEvidenceProof`. To register signed evidence in the same transaction, use `registerSignedForeignEvidence`, which can also refresh an existing proof under the renewal rules below.
4. **Require live evidence in the receiving workflow.** Bind the policy to the receiving package's evidence and other applicable rule interfaces before relying on foreign evidence. A stale or revoked proof produces `EvidenceUnavailable` in the evidence-availability check, so `AVAEvidenceRegistry.isEvidenceAvailableForPackage` returns `false`. Vesting, restoration and request or allocation checks that require live evidence then fail.

**Can a reviewer still freeze the case?** Yes. Expired or revoked foreign evidence alone does not block a protective `Challengeable → Frozen` transition. This includes timeout freezes through `AVALivenessGuard` and `AVAKeeperGateway`. Authority, deadlines, transition guards and other applicable rules still apply.

Unfreezing, vesting, restoration and other positive actions require live foreign evidence. Invalidation and authorised repair follow their own rules. Challenge resolution checks the scope and existence of the original proof.

### Renew a proof or reset a checkpoint

**Renew an individual proof.** The local application, finality rule and leaf determine the evidence commitment. Use `refreshForeignEvidenceProof` to prove inclusion of the same leaf on the same eligible anchor or a newer one. You can change the anchor ID and expiry under that commitment. If the stored proof is live, its expiry must increase.

**Recover after a bad anchor.** As the receiving application admin, deactivate the latest anchor before calling `resetSourceCheckpoint(CheckpointResetInput)`, even if the source is disabled. Roll back at least one of the latest source block, sequence or timestamp values. Each value must stay at or below its current value. Supply a nonzero reason hash and a nonzero, previously unused `newFinalityRuleHash`.

The reset clears source confirmation and permanently retires every rule previously configured for that source. Check the old and new rule hashes in `SourceCheckpointReset`. Remove compromised anchorers before accepting new anchors.

| Operation | How to resume live use |
| --- | --- |
| Routine renewal under the same finality rule | Refresh the proof and continue using the same evidence ID and commitment. |
| Checkpoint reset to a new finality rule | Register fresh foreign evidence under the new rule, with a new commitment and evidence ID. The old record remains available for historical inspection. |

Use `getForeignEvidenceProof(localAppId, evidenceCommitment)` to read the stored proof and `isForeignEvidenceLive(evidenceId)` to check current usability.

## 3. Link installations across networks

- A consortium application can use an anchored snapshot from a single-organisation chain. The local deployment's [external verification requirements](trust-tiers.md#tier-1--single-organisation-local-org) apply to that use.
- A public-chain application can use a consortium snapshot by pinning its finality rule and requiring signatures from the configured quorum.
- Applications that rely on each other configure each direction separately. Disabling a source, rotating its finality rule or deactivating an anchor can block live use of affected proofs immediately.

## 4. How soon does the receiving kernel learn of a correction?

The receiving kernel learns of a source correction when it records the signed revocation. Until then, a proof can remain live up to its existing expiry. The freshness window is measured from the source timestamp in the proof's anchor. Clock skew and what the anchorers attest when they admit or renew proofs affect how long the receiving application may rely on stale evidence.

For workflows that require more frequent source updates, set `requireSyncConfirmation = true` and choose `1 < syncConfirmationWindowSeconds <= maxFreshnessWindowSeconds`. The latest source anchor must be active under the current rule, and the receiving block time must be strictly before both deadlines.

- **Individual proof deadline.** `expiresAt = proofAnchor.sourceTimestamp + freshnessWindowSeconds`.
- **Source confirmation deadline.** `latestSyncConfirmedAt + syncConfirmationWindowSeconds`, measured from the source timestamp carried in an accepted anchor. A newly relayed anchor can carry the same source timestamp as its predecessor.

Submit a current anchor to restore confirmation of the source. An older proof can then become usable again based on its own inclusion and expiry, even if the new root omits that occurrence. To extend that individual proof, submit a Merkle path for the same leaf to `refreshForeignEvidenceProof`. A recorded revocation still blocks the affected occurrence. Set both windows using the [deployment timing margin](trust-tiers.md#allow-for-clock-skew-and-finality).

## 5. Revoke evidence and retain history

1. Authorised anchorers sign a `CrossKernelUpstreamRevocation` payload carrying a nonzero `revocationSequence`. A relayer submits it to `recordUpstreamRevocation` on the receiving chain.
2. Revocations are recorded once per source, recognised state and transition. An unseen occurrence with sequence `4` can still be recorded after sequence `5`. A duplicate occurrence is rejected.
3. A nonzero `sourceTransitionId` revokes the exact occurrence. A zero transition ID covers every occurrence of the source recognised state in that source configuration.
4. Once recorded, `isForeignRecognitionRevoked` reports the revocation. Subsequent live reliance, proof refresh and new proof admission reject the affected occurrence. Historical evidence receipts, recognised-state records and transitions remain available at their original IDs. Any downstream correction follows the receiving application's own procedures.

## 6. What the tests cover

The EIP-712 domain binds the receiving chain ID and anchor contract. Signed messages also bind the local application and the source chain and kernel. The contract checks distinct authorised EOA or ERC-1271 signers and remembers submitted anchor digests across resets. Merkle leaves and internal nodes use distinct prefixes (`0x01` and `0x02`) and sorted pairs. Optional inner policy modules have their identities pinned and checked before use.

[`test/CrossKernelRecognition.t.sol`](../test/CrossKernelRecognition.t.sol) covers the dual-kernel path, exact cutoffs, source confirmation, revocation and retained history, checkpoint recovery, and runtime size limits.

## 7. TypeScript SDK helpers

`@ava-protocol/sdk` exports [cross-kernel helpers](../packages/ava-sdk/src/cross-kernel.ts) for source keys, leaf hashes, evidence commitments, Merkle trees, and EIP-712 anchor and revocation signing. The [browser test](../packages/ava-sdk/test/browser-bundle.test.ts) checks a minified helper-only entry against a 6,000-byte budget with `viem` external. See [Versioning & Stability](versioning-and-stability.md#typescript-sdk-and-local-service-packages).
