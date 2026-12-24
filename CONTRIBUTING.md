# Contributing to AVA Protocol

For security concerns, follow the [private reporting instructions](SECURITY.md). For a bug or proposed change, start with the smallest workflow that shows the problem. Include the relevant role, rule, starting state, expected result and actual result. Use synthetic data.

## Set up a checkout

Use Linux or macOS with Node.js 24 or later, npm, stable Rust with Cargo, and Foundry with `forge` and `anvil`. The [CI workflow](.github/workflows/ci.yml) pins Foundry 1.5.1. Run from the repository root.

```sh
npm ci --ignore-scripts --cache .tmp/npm-cache
forge build src script test/RequestAllocation.t.sol
npm run build:runtime
```

Forge fetches Solidity 0.8.26 if needed. The Anvil tests use the optional extensions under `src/` and the `RequestExecutor` fixture from the Solidity test file. The runtime build compiles the workspace packages and the native custody binary. Solidity tests run offline once the compiler is installed.

## Choose checks for the change

| Change | Local check |
| --- | --- |
| Contracts or rules | `npm run test:sol:fast` for iteration. Use the default profile for final tests and gas comparisons. |
| SDK, local service or agent SDK | `npm run typecheck` followed by `npm run test:ts`. To focus on a file, use `npm run test:ts -- packages/ava-sdk/test/workflow.test.ts`. |
| Documentation | `npm run test:ts -- test/release/docs-architecture.test.mjs test/release/decisions-agent-example.test.mjs` |
| Custody | `npm run test:rust` and `CARGO_TARGET_DIR=.build/rust-target cargo clippy --manifest-path rust/ava-custody/Cargo.toml --all-targets --locked -- -D warnings` |
| Formal models | Install the [pinned Lean toolchain](formal/lean/lean-toolchain) with elan, run `npm run test:lean` and follow the [axiom checks](formal/lean/README.md). |
| Package contents or installation | Rebuild the archives and run both [independent consumer checks](examples/independent-app/README.md). |

For changes spanning packages, follow the [full local check sequence](docs/audit-readiness.md#6-run-the-checks) on one checkout. Before release, record the results of [all nine checks](docs/versioning-and-stability.md#2-release-checks).

## Prepare a change for review

- Describe the observable behaviour and how to reproduce it. For a governance change, show which actor may act, when the rule is checked and which previous records must survive. Include a refused action and the legitimate path that follows.
- Link the relevant [protocol clause](docs/spec/protocol-spec.md) and update the [traceability matrix](docs/spec/traceability-matrix.md) if the guarantee changes. Distinguish contract checks from requirements on operators.
- After an intentional ABI change, rebuild with the default Foundry profile, run `npm run abi` and review the generated SDK diff. Verify it with `npm run abi -- --check`.
- For a change to commitment rules, check the portable evaluator, the batch contract and the [role-change example](packages/ava-sdk/README.md#try-a-rule-without-a-chain).
- For cost changes, compare the same successful outcome under the same role and compiler settings. Separate deployment from repeated use. Explain any intentional `.gas-snapshot` update and request explicit review. See the [measurement guide](docs/performance-benchmarks.md).
- List the checks you ran and any limits. Exclude credentials, private records, local state, compiled packages and test outputs from the diff.

See the [compatibility and release checks](docs/versioning-and-stability.md) for changes that affect existing applications.
