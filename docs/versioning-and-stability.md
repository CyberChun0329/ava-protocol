# Versioning and compatibility

**0.3.0 is a developer preview.** The four packages and the Rust crate share a release number. Install archives from one build and record the source revision, archive hashes and platform with your deployment declaration. For an existing installation, [check the changes since 0.2.0](migration-guide.md#upgrade-from-020-to-030).

## 1. Independently versioned components

### Protocol specification

The [specification](spec/protocol-spec.md) defines behaviour. Each clause has one ID and one enforcement label in the [matrix](spec/traceability-matrix.md). The [documentation checks](../test/release/docs-architecture.test.mjs) compare the two lists and check cited symbols. Review the meaning of each claim against its source and tests.

- An editorial clarification preserves the operation and its guarantees without changing the specification's requirements or release thresholds. For example, `SIZE-1` classifies AVA's extra bytecode margin as a release check while the underlying EVM limits remain unchanged.
- An additive revision may introduce an optional profile without relaxing existing requirements.
- Changing allowed transitions, eligibility for reliance, split execution freezes or access to independent review requires a major specification revision. Revisit the affected [Lean models and assumptions](spec/lean-traceability.md).

### Core contracts and ABI

Core contracts have fixed implementations. Changing an application rule can use a new package under the installed controller. A breaking Core ABI or state-machine change requires a new deployment. Follow the [migration guide](migration-guide.md) to keep prior history accessible and outstanding work actionable.

Use the [default compiler profile](../foundry.toml) and compare generated [SDK ABIs](../packages/ava-sdk/src/abi.ts) with the compiled artifacts. Runtime bytecode identity depends on the build, linked libraries and constructor bindings. Keep the chain ID out of runtime immutable values. Compute chain-specific signature domains using the current chain.

### Optional extensions

Install an extension only for the operations that need it. Record its version, address, module identity and dependencies. [Single-hop](agent-delegation.md) and [hierarchical](hierarchical-delegation.md) delegation can coexist. Each uses its own action configuration and signature domain. An earlier grant does not authorise use of a later extension.

For [batch fulfilment](commitment-fulfillment.md), record the authority matrix, dispatch guard, batch contract and any notice ledger. Keep the rule configuration hash from each receipt and the digest of the SDK rule specification. The release number and the rule format version change independently.

For [deadline rules](liveness-extensions.md), record the configured guard and challenge contract. For [foreign evidence](cross-kernel-recognition.md), record the source, finality rule and freshness window. Preserve the old configuration when later decisions still depend on it.

### TypeScript SDK and Local Service packages

Use Node.js 24 or later. The packages expose ES modules. Synchronous entry points also support Node's `require(esm)`, while the service CLI and custody operator use `import`. See the [SDK](../packages/ava-sdk/README.md), [agent SDK](../packages/ava-agent-sdk/README.md) and [local service](../packages/ava-service/README.md) for their public entry points.

From 1.0.0 onward, patch versions cover compatible fixes, documentation and internal improvements. Minor versions can add optional exports or fields. Breaking API changes, removal of deprecated exports and incompatible Core ABI changes require a major version.

The default SDK and `@ava-protocol/sdk/portable-rules` browser entries must bundle without Node built-ins. The [bundle tests](../packages/ava-sdk/test/browser-bundle.test.ts) and [portable-rules tests](../packages/ava-sdk/test/portable-rules.test.ts) measure individual minified imports with `viem` external.

| Import | Limit |
| --- | ---: |
| Optional extension names | `< 500 B` |
| `event-time` helpers | `< 4,000 B` |
| `evaluateNoticeLifecycle` | `< 5,000 B` (`< 2,200 B` gzip) |
| `cross-kernel` helpers | `< 6,000 B` |
| `historical-signature` helpers | `< 6,000 B` |
| `readPermissionState` | `< 6,000 B` |
| `hierarchical-delegation` helpers | `< 8,000 B` |
| `optional-extensions` verifier | `< 10,000 B` (`< 4,700 B` gzip) |
| `external-effects` adapter | `< 12,000 B` (`< 4,900 B` gzip) |
| `offchain-substrate` primitives | `< 12,000 B` |
| `delegation` helpers | `< 12,000 B` |
| `AvaTransactionFlow` | `< 12,500 B` (`< 4,900 B` gzip) |
| `workflow-runtime` helpers | `< 16,000 B` |
| `AvaServiceClient` | `< 18,000 B` (`< 7,600 B` gzip) |
| `@ava-protocol/sdk/portable-rules` (evaluator-only) | `< 26,000 B` |
| `AvaSdk` | `< 65,000 B` |
| `@ava-protocol/sdk/portable-rules` (full entry) | `< 75,000 B` |

### Rust custody and stored formats

The [crate](../rust/ava-custody/Cargo.toml) builds `ava-custody` and `ava-evidence`. The Local Service bundles the native `ava-custody` executable for its build platform. Both commands reject non-UTF-8 arguments with exit status 1.

If `ava-evidence` cannot write or flush its JSON result, it exits with status 1. A `put` may already have stored the evidence, and a `read` may already have written its output file. Check the store or destination before retrying.

| Format | Read and write rules |
| --- | --- |
| [Vault records](../rust/ava-custody/src/vault.rs) | New records use v2 with a key commitment, derived encryption key and context-bound AES-256-GCM. Local readers can still open v1. Retain the original bytes so `ciphertextHash` stays verifiable. |
| [Credential profiles](../rust/ava-custody/src/credentials.rs) | Profile version 1 supports multiple generations. Rotation preserves access to earlier keys. |
| [Backups](../rust/ava-custody/src/backup.rs) | `MAGIC_V1` identifies a single-key archive. `MAGIC_V2` identifies a profile-backed archive. The version must agree with the header. An encrypted archive holds 1–128 records and at most 32 MiB, including the header, nonce and authentication tag. |
| [Transfers](../rust/ava-custody/src/transfer.rs) | Transfer version 1 uses `x25519-mlkem768`. The enclosed vault record has its own version. Older v1 vault records require explicit acceptance on import. |

Follow the [reader-first upgrade order](migration-guide.md#vault-v2-key-committing-rollout-order) and test restoration before changing writers.

## 2. Release checks

Run all nine checks on the same candidate. [CI](../.github/workflows/ci.yml) distributes them across jobs. The [local sequence](audit-readiness.md#6-run-the-checks) lists the setup and commands. Investigate failures and skips before accepting a candidate.

| # | Check | Acceptance condition |
| --- | --- | --- |
| 1 | Solidity | All unit, pattern, fuzz and invariant tests pass under the default profile. |
| 2 | Gas | The tracked entries match [`.gas-snapshot`](../.gas-snapshot). Review intentional changes separately. |
| 3 | Contract sizes | Production contracts meet the EVM limits. The [nine Core, allocation, and decision contracts and ten optional extensions](../test/RuntimeSizeAndStoragePacking.t.sol) keep at least 1,024 B of runtime and 4,096 B of initcode headroom, counting encoded constructor arguments. |
| 4 | ABI | The SDK's generated interfaces match the compiled Solidity artifacts. |
| 5 | Custody | Locked Rust tests and Clippy pass with warnings treated as errors by Clippy. |
| 6 | TypeScript | Type checking, Node tests, Anvil integrations, browser budgets and documentation checks pass. |
| 7 | Lean | The pinned build and [axiom checks](../formal/lean/README.md) pass for every exported theorem, with no unfinished proofs or custom axioms. |
| 8 | WorkOrder | A separate project installs the packed dependencies, checks the contracts and completes the default and rule-revision runs. |
| 9 | Deployment profiles | [Smoke checks](../deploy/trust-tiers/README.md) validate templates, links, sample roles, signature domains and runtime hashes on two local chain IDs. Validate operators, independent observers and actual finality on the intended network separately. |

## 3. Local packaging and compatibility

The [preview workflow](../.github/workflows/preview.yml) builds the packages on Linux x64 and macOS arm64 on request. Each runner installs its archives outside the checkout, runs the offline agent example and reads back a test payload using the packaged custody executable. The workflow only uploads candidate archives. Before publishing a preview, check that the three portable archives match across platforms and verify the [release checks](#2-release-checks) on the same commit. Publish one Local Service archive per platform and a SHA-256 manifest for the five downloads.

`npm run pack:sdk` builds four archives in `.local/sdk-artifacts/`. These workspace packages are marked private. The workflow installs local files and makes no registry publication.

- `ava-protocol-contracts-<version>.tgz` contains Solidity sources, deployment scripts, package metadata and notices.
- `ava-protocol-sdk-<version>.tgz` and `ava-protocol-agent-sdk-<version>.tgz` contain their respective TypeScript builds.
- `ava-protocol-local-service-<version>.tgz` includes `dist/bin/ava-custody`. Its native build may carry a platform-specific identifier, code signature or build paths. Inspect the actual binary before distributing it.

The [build script](../scripts/build_runtime.mjs) checks inputs before reusing artifacts. Calculate a SHA-256 hash for each archive you distribute. That hash identifies the exact file. Two builds from the same source may produce different native binaries.

The [WorkOrder runner](../scripts/check_contract_app.mjs) records the three input archive hashes, rejects workspace links and checks the contracts file list. It compares the installed Solidity sources, scripts and licence files with the checkout. The [agent example](../examples/decisions-agent/README.md) exercises the agent SDK separately.

### Deprecation

- Keep old contracts, declarations and historical data available for as long as outstanding actions and review obligations require them. Document which versions new applications should use.
- From 1.0.0 onward, mark deprecated TypeScript exports and HTTP routes with `@deprecated`. Keep them functional for at least one full minor release cycle. Remove them only in a major release.
- Retire a custody format only in a major release with a documented offline migration. Confirm that the migrated material can be read under its existing disclosure rules.
