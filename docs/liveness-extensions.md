# Deadlines, leases and keepers

An application can attach a deadline to a recognised state, require time-bounded leases in addition to Core authority, and let keepers submit eligible timeout transactions. These optional extensions use existing Core interfaces.

- [Architecture](./architecture.md)
- [Protocol specification](./spec/protocol-spec.md)
- [Application patterns](./patterns/README.md)
- [Agent delegation](./agent-delegation.md)

## 1. Choose an extension

| Contract | Interface or entry point | Responsibility |
| --- | --- | --- |
| [`AVALivenessGuard`](../src/extensions/liveness/AVALivenessGuard.sol) | `IAVATransitionGuard`, `IAVATransitionRuleModule` | Applies deadlines and optional timeout behavior. Can call an inner guard or transition rule. |
| [`AVALeasePolicy`](../src/extensions/liveness/AVALeasePolicy.sol) | `IAVAAuthorityPolicyModule`, `IAVADelegationPolicy` | Requires a live lease for a subject in a specific application, workflow and role. |
| [`AVAKeeperGateway`](../src/extensions/liveness/AVAKeeperGateway.sol) | `AVAGovernanceKernel.transitionRecognisedState` | Lets eligible callers trigger `Challengeable -> Frozen` after a configured deadline. |
| [`IAVATimelinePointFeed`](../src/extensions/liveness/IAVATimelinePointFeed.sol) | `currentEventPoint` | Supplies a point for same-second ordering when the application trusts a configured feed. |

The guard and lease policy bind their module identities to immutable configuration. Setting a deadline or changing a lease leaves the published module identity intact.

## 2. What happens when time order is unknown?

An application administrator or authorised configurator can set one deadline per recognised state while it is in an active pre-terminal status. Both `setDeadline` and `setPointDeadline` require a future cutoff second. They reject `Vested`, `Frozen`, `Downgraded`, `Voided` and `Restored` states.

- **Second-based deadlines.** With `setDeadline`, [`AVAEventTime.compareSeconds`](../src/core/AVAEventTime.sol) returns `Before` before the cutoff, `After` after it, and `Unknown` at equality. Progression requires `Before`. An enabled timeout requires `After`.
- **Shared-timeline deadlines.** With `setPointDeadline`, different seconds settle the order directly. In the cutoff second, the guard uses the feed’s `orderInSecond` only when the reported point matches the block second and the deadline’s nonzero timeline.
  - A missing feed, a failed read or a mismatched point gives `Unknown`. Both `Unknown` and `SamePoint` block progression and timeout.
  - The application chooses who can attest to the order and must establish that the feed is accurate.

| `TimeoutOutcome` | Behavior |
| --- | --- |
| `RejectOnExpiry` | Progression requires `Before`. The deadline permits no freeze timeout. |
| `DefaultFreezeOnExpiry` | A timeout can move `Challengeable -> Frozen` strictly after the deadline with zero open challenges. |
| `EscalateOnExpiry` | The same freeze is available, and the keeper gateway emits `EscalationRecorded` with the configured workflow key and policy hash. The receiving workflow handles any follow-up action. |

`Challengeable -> Frozen` is the generic freeze edge in [Core's transition rules](../src/core/AVACoreTransitionRules.sol). Unfreezing and other forward progression require `Before` where the deadline applies. The deadline check leaves downgrade, voiding, challenge correction, restoration and authorised repair to the rules governing those transitions.

If the workflow accepts challenges, set the guard’s `CHALLENGE_EXTENSION` to the challenge contract. Configured inner guard and rule modules are probed at construction time (treating any return or revert with data for state ID `0` as implementing `openChallengeCountByRecognisedState`). Direct lookups on `CHALLENGE_EXTENSION` and those constructor-detected inner modules fail closed: any revert (including an empty revert or out-of-gas failure) or malformed response blocks the freeze.

For package-bound requesters and guards, as well as configured inner guard and rule modules that did not classify as challenge query providers at construction time (for example, because probing state ID `0` reverted without data), the guard falls back to a deduplicated dynamic probe with the real recognised state ID. A nonzero count, a malformed successful response or a revert with data blocks timeout. Only these dynamic probes treat an empty revert on the real state ID as an unsupported selector, so a failed dynamic probe that returns no data (including an out-of-gas failure) can go undetected.

## 3. What a keeper can trigger

Configure a dedicated gateway subject and grant its role only `ACTION_TRANSITION_RECOGNISED_STATE`. External keepers need no Core subject or authority. When `allowlistOnly` is enabled for the application, allow callers through `setKeeperAllowed`.

The gateway requires the configured subject's live transition permission and rejects six specific permissions with `GatewayRoleOverPrivileged`.

- `ACTION_FORM_RECOGNISED_STATE`
- `ACTION_VEST_RECOGNISED_STATE`
- `ACTION_REGISTER_GOVERNED_OBJECT`
- `ACTION_REGISTER_EVIDENCE`
- `ACTION_RECORD_ALLOCATION`
- `ACTION_REVIEW_CORRECTION`

These checks run at configuration and during execution. A batch can reuse a successful check across consecutive items with the same application and package when no post-transition hook can run. Verify the rest of the role's grants as part of application installation.

The gateway requires a guard bound to the package, a configured freeze on expiry, a time strictly after the deadline and zero open challenges. It matches the supplied commitment against `computeTransitionCommitment(recognisedStateId)`. The commitment binds the current transition ID and state status, configured target and outcome, chain ID and gateway address.

The gateway’s only Core write is a transition to `Frozen`. A batch holds at most 32 items, uses a transient reentrancy lock and reverts as a unit.

Bind `AVALivenessGuard` as `AVACapabilityKeys.TRANSITION_RULE` and call `setKeeperGateway(appId, gateway, true)` to enforce the timeout-only restriction for that gateway's address in the workflow rule as well.

## 4. Limit authority with a lease

`AVALeasePolicy` requires live Core authority on both `validateAuthority` and `validateDelegation`. For a role that requires a lease, the lease must be active for its `(appId, workflowKey, roleKey, subjectId)` scope. Deactivating the subject or revoking the underlying authority blocks use even while the lease is current.

- **Grant.** Use `grantLease` as an application admin or authorised lease manager. Set `leasedUntil > leasedAfter + 1` and choose a future `leasedUntil`. Use `leasedAfter = 0` to allow use as soon as the grant is recorded. Both window endpoints are exclusive.
- **Renew.** Before expiry, call `renewLease(leaseId, newLeasedUntil)` for the current unrevoked lease on an active subject. A renewable lease requires positive `maxRenewals` and `maxRenewalExtension`, and each renewal must extend the window within that bound and the `maxRenewals` limit.
- **Revoke.** Use `revokeLease` to revoke one lease. Use `revokeSubjectLeases` to invalidate existing leases across all roles and workflows for that subject in the application.

For a Core workflow, bind the deployed policy to `AVACapabilityKeys.AUTHORITY_POLICY` in the rule package. For roles intentionally outside the lease requirement, such as a timeout gateway in the same package, use `setRoleLeaseExempt(appId, workflowKey, roleKey, true)`. Core authority still applies to exempt roles.

For scoped delegation, set `MandateInput.policyModule` to the lease policy when granting the mandate. Execution is subject to the mandate bounds and the lease check for `principalSubjectId`.

## 5. Verification

[`test/LivenessAndLeaseExtension.t.sol`](../test/LivenessAndLeaseExtension.t.sol) covers deadline boundaries, timeout outcomes, keeper permissions and reentrancy, correction after expiry, lease validation and revocation, delegated use, and runtime size limits.
