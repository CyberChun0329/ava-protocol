# Application patterns

Start with the rule you need to enforce. Each example below installs application rules over the existing [Core and extensions](../architecture.md). The linked Foundry tests exercise particular configurations. They are useful starting points for a new application's own tests.

## 1. Choose a pattern

| Rule to implement | Reference | Check before reusing it |
| --- | --- | --- |
| A producer cannot verify or approve their own work. | [Separation and recusal](../../test/patterns/SeparationAndRecusalPattern.t.sol) | Compare the accounts behind different roles. Apply both recorded and self-declared conflicts. |
| Several independent assessments must support a claim. | [Quorum](../../test/patterns/QuorumMultiStagePattern.t.sol) | Count distinct verifiers and match the claim. Pin the exact supporting occurrences. |
| A case needs independent review. | [Appeal and compensation](../../test/patterns/MultiLevelAppealPattern.t.sol) | Check who can file, who admits the case and which reviewers have a conflict. |
| Someone may act for a principal. | [Single-hop mandate](../../test/patterns/AuthorityChainDelegationPattern.t.sol) and [subdelegation](../../test/HierarchicalDelegation.t.sol) | Bind the action, signer, account, scope and expiry. Test revocation while work is pending. |
| A missed deadline changes what can happen next. | [Deadline](../../test/patterns/DeadlineDefaultOutcomePattern.t.sol) and [lease](../../test/LivenessAndLeaseExtension.t.sol) | Test both sides of the cutoff and the exact second. Identify who can trigger a timeout. |
| A review calls for changing a rule. | [Rule revision](../../test/patterns/RuleRevisionUnderCorrectionPattern.t.sol) | Bind the proposal to its source finding and test continued review under the earlier package. |
| A model's assessment can inform a decision. | [Bounded evaluator](../../test/patterns/BoundedAIVerifierPattern.t.sol) | Define what abstention means. Keep the model output, signature, verification and approval distinguishable. |

## 2. What the examples establish

**Recusal.** A producer cannot self-verify through another role on the same account. An evidence author cannot verify or transition the associated object. The application checks an external `ConflictRecusalBook` so a change in conflicts leaves module identity intact.

**Quorum.** The example draws on three peer verifiers. Its rule requires two matching, current assessments from distinct accounts and subjects. When a cited source loses eligibility, the original combined assessment loses current support. A new assessment can cite a different valid pair.

The [dependency registry](../../src/core/AVARecognitionDependencies.sol) allows up to 16 direct dependencies per object and a traversal budget of 64. For larger groups, check both bounds and verify that intermediate assessments still come from independent sources.

**Appeal.** Once a source case has been admitted, independent review can proceed even when ordinary resolution and evidence registration are blocked by the domain policy. The original actor, challenger and affected actor cannot conduct that review. In the effect example, compensation requires remedy authority, funding and a separate claim.

**Delegation.** The application admin enables an action and the principal issues a scoped mandate. The example covers a delegated call and an ERC-1271 receipt. Advancing the principal’s epoch invalidates earlier mandates. [Single-hop delegation](../agent-delegation.md) and [hierarchical delegation](../hierarchical-delegation.md) use separate signing domains.

**Deadlines.** In this example the guard permits vesting before the deadline. With only equal timestamps the order is unknown, so both vesting and timeout fail. After the deadline a keeper can trigger a freeze. Request expiry is a separate check. At `validUntil` the request has already expired.

**Revision.** The policy in the example requires a delay before ratification. The proposal cites the correction case and finding. Activation rejects substituted bindings and preserves the earlier package history. See the [migration guide](../migration-guide.md).

**Model assessment.** The fixture uses a signing account and a relay to register a verdict. It rejects an unknown verdict at intake and keeps an `Abstain` record without allowing it to support recognition. `Pass` still requires separately authorised verification and approval. The [agent SDK](../../packages/ava-agent-sdk/README.md) leaves credentials and submission with the host.

## 3. Actor Provenance Encoding Convention

The [provenance test](../../test/patterns/BoundedAIVerifierPattern.t.sol) uses three existing fields. Applications that adopt the convention must agree on the encoding and retain the material needed to recompute the hashes.

| Field | What a reader can verify |
| --- | --- |
| `AVAIdentityRegistry` (`SubjectRecord.uri`) | The pointer recorded for this subject. Verify the referenced manifest separately. Changing the recorded pointer requires a new subject. |
| Evidence `commitment` and `evidenceTypeHash` | The verdict type and a commitment to the domain, claim, verdict, model, version, prompt hash and toolset hash. |
| Object `metadataHash` | The binding between the metadata domain, claim hash and provenance hash. |

A policy that distinguishes models or prompts needs the corresponding input or a list of approved composite hashes. A digest alone cannot answer a query about one of its fields.

## 4. Choosing an extension

A rule about who can decide, which assessments count or how to handle an appeal usually fits an application module and the existing [governance interfaces](../governance.md). Use a dedicated extension for [mandate trees](../hierarchical-delegation.md), [deadlines and keepers](../liveness-extensions.md) or [foreign evidence](../cross-kernel-recognition.md). The [specification](../spec/protocol-spec.md) identifies which checks each component performs.
