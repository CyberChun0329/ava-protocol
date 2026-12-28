# Try a decision agent

Run a decision assessment, sign an off-chain receipt and build unsigned calldata for an on-chain choice. The offline walkthrough uses fixture providers and a simulated `AVADecisionRegistry` read. The Anvil modes exercise live local contracts.

## Files

- [`consumer/workflow.ts`](consumer/workflow.ts) evaluates predicates, choices and scores, uses one policy for routing and assessment, and links the results of a separate escalation step. It signs an off-chain receipt and verifies its Merkle proof locally. It also checks decision advice and builds unsigned `choose` calldata. [Consumer import check](../../scripts/consumer-imports.ts)
- [`local-runtime.ts`](local-runtime.ts) starts a disposable Anvil chain and a local service for the two Anvil modes.
- [`anvil-l1-demo.ts`](anvil-l1-demo.ts) submits a signed receipt through `AvaServiceClient`, anchors a batch in `AVAOffchainAnchorExtension` and materializes the receipt from a separate relayer account. Signing consumes no chain gas. Anchoring and materialization are separate transactions.
- [`anvil-delegated-demo.ts`](anvil-delegated-demo.ts) uses the v1 `AVADelegationRegistry` and `AVADelegatedAccount` to sign an off-chain receipt and submit an on-chain call. It checks the unified projection and delegation audit routes, syncs the workflow with `syncWorkflowSpace`, and invalidates the mandates with `bumpPrincipalEpoch()`.
- [`run.ts`](run.ts) selects the mode and prints the result.

## Run the example

Install Node.js 24 or later, npm and a stable Rust toolchain with `cargo` and `rustc`. Run these commands from the repository root. The runtime build also compiles the local service's native custody binary. Setup may download npm packages and Rust crates.

```sh
npm ci --ignore-scripts
npm run build:runtime
```

### 1. Evaluate a fixture offline

After setup, this command runs entirely on local fixtures and needs no API keys.

```sh
node --import tsx examples/decisions-agent/run.ts
```

### 2. Anchor a receipt and verify it on Anvil

Both Anvil modes require Foundry and compiled artifacts in `.build/out/`.

```sh
forge build src script test/helpers/PermissiveApplicationModule.sol
node --import tsx examples/decisions-agent/run.ts --anvil
```

### 3. Exercise a delegated mandate (`--delegated`)

```sh
node --import tsx examples/decisions-agent/run.ts --delegated
```

### 4. Call OpenAI Decisions with `gpt-6-luna`

Set `OPENAI_API_KEY` in your shell before running the live mode. The default model is `gpt-6-luna`. To change it, set `AVA_OPENAI_DECISIONS_MODEL`. This mode makes two live model calls—one for the escalated off-chain evaluation batch (memoized and reused for the follow-up handoff step) and one for decision advice against the simulated registry read—and asserts the fixture's expected outcomes (`eligible: true`, `route: 'auto_settle'`, `rubric: 'complete'`, `status: 'recommended'`).

```sh
node --import tsx examples/decisions-agent/run.ts --live-openai
```

- [Decisions AI Agents guide](../../docs/decisions-agents.md)
- [Agent SDK README](../../packages/ava-agent-sdk/README.md)
