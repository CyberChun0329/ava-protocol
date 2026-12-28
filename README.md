# AVA Protocol

**Who approved this action, what justified it, and what happened next?**

AVA Protocol provides Solidity contracts and TypeScript tools for applications where people or agents make decisions under shared rules. You can check permission before acting, record the outcome and review a decision without erasing its history.

**Developer preview · 0.3.0** · [Install the packages](#install-the-packages) · [Run WorkOrder](#run-it-locally) · [Explore the architecture](docs/architecture.md) · [Check the guarantees](#check-the-guarantees-and-costs)

## Start here

A pump passes a repair inspection. **Can the work order close?** The inspector can confirm the repair. Only a manager can approve closure. Neither decision certifies the pump for every future use.

In [WorkOrder](examples/independent-app/README.md), the inspector's assessment becomes a **recognised state**. It identifies what the inspector accepted, under which rule and for what purpose. The manager's **Allocation** authorises a specific action. The executor checks the approval and closes the order once.

The application checks the recorded effect and the executor’s `WorkOrderClosed` event for that request. The inspection evidence supports the claim about the repair.

```mermaid
flowchart TB
    A["Accepted repair"] --> C["Approval to close"]
    B["Manager authority"] --> C
    C --> D["Closure receipt"]
```

A later report reveals a limitation. The reviewer records a [finding about this closure](docs/governance.md#correction-and-history). Anyone inspecting the case can still see the original assessment, approval and receipt.

**What if the manager leaves before the repair shop closes the order?** A new approval requires authority today. WorkOrder checks the manager’s permission again at execution. Other applications can honour an earlier approval after a role change. The [fulfilment guide](docs/commitment-fulfillment.md) shows how to choose a rule, check for a pause and establish whether anyone still owes a notice.

**Use AVA** when different parties need to verify a decision, enforce its limits or challenge its effects. Your application defines the terms, evidence policy and real-world action. For a private task list with a single trusted operator, a database may be enough.

## Choose a path

| I want to… | Start with | Then |
| --- | --- | --- |
| Understand AVA | [Who checks what](docs/architecture.md) | [Follow a record through review](docs/governance.md) |
| Build my first application | [Run the example](#run-it-locally) | [Adapt the rules to my workflow](docs/getting-started-minimal.md) |
| Integrate the SDK | [Connect to an installation](packages/ava-sdk/README.md#install) | [Recover an interrupted transaction](docs/transaction-recovery.md) |
| Honour an earlier approval | [Compare fulfilment rules](docs/commitment-fulfillment.md) | [Try them in the SDK](packages/ava-sdk/README.md#try-a-rule-without-a-chain) |
| Review the guarantees | [Read the specification](docs/spec/protocol-spec.md) | [Find the code and tests](docs/spec/traceability-matrix.md) |

## Install the packages

Use Node.js 24 or later. To build the packages yourself, [run WorkOrder from source](#run-it-locally). To install prebuilt packages, look for **0.3.0** on [GitHub Releases](https://github.com/CyberChun0329/ava-protocol/releases).

A complete release has five archives and `SHA256SUMS`. The contracts, SDK and agent SDK are shared across platforms. The Local Service has separate Linux x64 and macOS arm64 builds. Download all six files to one directory, then run the commands there to check the files and install the four packages for your host.

```sh
target=$(node -p 'process.platform + "-" + process.arch') &&
case "$target" in
  linux-x64) sha256sum -c SHA256SUMS ;;
  darwin-arm64) shasum -a 256 -c SHA256SUMS ;;
  *) echo "Build the service from source on a supported Unix host." >&2; false ;;
esac &&
npm install ./ava-protocol-contracts-0.3.0.tgz ./ava-protocol-sdk-0.3.0.tgz \
  ./ava-protocol-agent-sdk-0.3.0.tgz "./ava-protocol-local-service-0.3.0-$target.tgz"
```

If you only need the [SDK](packages/ava-sdk/README.md), install its archive alone. When adding the agent SDK or Local Service, include the matching SDK archive in the same command. Keep the referenced files available for future installs from your lockfile.

**Upgrading an existing application?** [Check what changes in 0.3.0](docs/migration-guide.md#upgrade-from-020-to-030) before replacing a policy, changing a service or rebuilding a deployment.

## Run it locally

To build WorkOrder from source, use Linux or macOS with Node.js 24 or later, npm, stable Rust with Cargo, and Foundry (`forge` and `anvil`, tested with 1.5.1). From the repository root, run the following commands. The first build may download Solidity 0.8.26.

```sh
npm ci --ignore-scripts --cache .tmp/npm-cache
node scripts/run_sol_shard.mjs --build-prod --online
npm run pack:sdk
npm run test:consumer:new-app
```

Look for `"status": "scoped-checks-passed"`. WorkOrder runs in a separate project on a disposable Anvil chain with a local HTTP service. It rejects a wrong actor and changed terms, completes one closure and rejects a second. You need no funded wallet or model credentials.

To examine the records yourself, [keep the run](examples/independent-app/README.md#inspect-the-results) and [follow one order](docs/getting-started-minimal.md#follow-one-order). The default run removes its temporary files on success.

To change the rules with an approval still pending, run the following after packing.

```sh
AVA_WORK_ORDER_RULE_LIFECYCLE=1 npm run test:consumer:new-app
```

The [rule change example](examples/independent-app/README.md#compare-configurations) recovers an interrupted submission, executes the earlier approval once and checks that the correction remains linked to the original record.

## Choose what your application needs

`npm run pack:sdk` writes four archives to `.local/sdk-artifacts/`. The locally built service archive is named `ava-protocol-local-service-0.3.0.tgz` and runs on the build platform.

| Package | Use it to |
| --- | --- |
| [`@ava-protocol/contracts`](packages/ava-contracts/README.md) | Deploy the governance kernel and registries. Select extensions for your [application pattern](docs/patterns/README.md). |
| [`@ava-protocol/sdk`](packages/ava-sdk/README.md) | Verify installations, read permissions at one block, compare rules and simulate calls. |
| [`@ava-protocol/local-service`](packages/ava-service/README.md) | Index events, query history over HTTP, relay signed transactions and store encrypted material. |
| [`@ava-protocol/agent-sdk`](packages/ava-agent-sdk/README.md) | Evaluate bounded questions and return advice or abstention. |

- **Storage and trust.** [Choose which records go on-chain](docs/offchain-substrate.md), then select a [trust model](docs/trust-tiers.md) and [deployment template](deploy/trust-tiers/README.md). For records from another installation, check [cross-kernel recognition](docs/cross-kernel-recognition.md).
- **Execution.** Coordinate [dependent tasks](docs/workflow-runtime.md), handle [deadlines](docs/liveness-extensions.md) and [prevent duplicate effects](docs/spec/external-effects.md) in external systems.

## People and agents

An application can ask a model for advice, route an abstention to a person or authorise an agent under a revocable mandate. A recommendation alone grants no permission.

After building the packages, try the [offline example](examples/decisions-agent/README.md) with fixture providers.

```sh
node --import tsx examples/decisions-agent/run.ts
```

[Choose a provider](docs/decisions-agents.md) · [Coordinate agents](docs/agent-collaboration-architecture.md) · [Grant a mandate](docs/agent-delegation.md) · [Limit subdelegation](docs/hierarchical-delegation.md)

## Check the guarantees and costs

The [Lean models](formal/lean/README.md) cover selected properties of dependencies, execution, correction, delegation and commitment fulfilment. The [proof map](docs/spec/lean-traceability.md) identifies the assumptions and corresponding Solidity code. Equivalence to deployed bytecode remains unproven.

The [local benchmark](docs/performance-benchmarks.md) used **7 transactions** per workflow with separate actors for creation and approval. For consecutive recognised states with stable terms, workflows 2–100 used a median of **1,895,772 gas**. Deployment and sparse workloads have different costs.

Use synthetic data and disposable accounts. Independent security review and production-network validation are pending.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Review scope](docs/audit-readiness.md) · [Compatibility](docs/versioning-and-stability.md) · [Migration](docs/migration-guide.md)

## Licence

AVA-authored code uses [Apache-2.0](LICENSE). See [NOTICE](NOTICE) and [licensing details](docs/licensing.md) for attribution and third-party terms.
