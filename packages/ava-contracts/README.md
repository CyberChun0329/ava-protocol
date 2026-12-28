# AVA Protocol Contracts

Use `@ava-protocol/contracts` for Solidity interfaces, registries, the governance kernel and optional extensions. This source archive matches the 0.3.0 SDK developer preview. The application supplies its own rules, permissions, executor and effect records.

## Install and configure

Download the matching contracts archive from [GitHub Releases](https://github.com/CyberChun0329/ava-protocol/releases), or run `npm run pack:sdk` at the repository root and copy the archive from `.local/sdk-artifacts/`. Install it in your application.

```sh
npm install ./ava-protocol-contracts-0.3.0.tgz
```

Merge the following settings into `foundry.toml`, retaining any existing library paths and remappings.

```toml
[profile.default]
solc_version = "0.8.26"
evm_version = "cancun"
optimizer = true
optimizer_runs = 200
via_ir = true
bytecode_hash = "none"
libs = ["node_modules"]
remappings = ["@ava-protocol/contracts/=node_modules/@ava-protocol/contracts/"]
```

```solidity
import {IAVAApplicationModule} from "@ava-protocol/contracts/src/interfaces/IAVAApplicationModule.sol";
import {RuleModuleIdentity} from "@ava-protocol/contracts/src/interfaces/IRuleModuleIdentity.sol";
```

## Optional commitment contracts

For a batch of approved obligations, use `src/extensions/commitment/AVABatchCommitmentExtension.sol` with `AVADispatchTrackGuard.sol`. Wire every execution route to the same guard. If recipients need notice after an assessment changes, configure `AVANoticeObligationExtension.sol` and verify the notice record separately from the batch receipt.

## Choose imports

- Start with `src/interfaces/` and `src/core/interfaces/` to implement an application policy. `script/AVADefaultBindings.sol` assembles standard bindings. `script/AVADefaultPolicies.sol` checks reusable stateless defaults.
- Use `src/core/` for evidence, governed objects, recognition and dependencies. `AVAEvidenceRegistry.registerSignedEvidenceBatch` accepts up to 20 signed items. Signed evidence and an authorised assessment are separate records.
- Select modules in `src/extensions/` for decisions, requests, challenges, rule revisions, disclosure, downstream records, delegation, timers, anchors or cross-kernel evidence. `src/canonical/AVAProtocolSurface.sol` is an umbrella compilation file that imports the protocol's core and extension contracts together for build and bytecode verification. Importing it does not deploy or install those modules.

Use the public ABI for history reads. Private storage layouts can differ between deployments.

## Local Core bootstrap

Start a disposable Anvil instance on loopback with chain ID `31337`. In a second terminal set `AVA_ROOT_ADMIN` to one of that instance's unlocked test addresses. Run the script from the consumer project.

```sh
forge script node_modules/@ava-protocol/contracts/script/DeployAVACore.s.sol:DeployAVACore \
  --sig 'run(address)' "$AVA_ROOT_ADMIN" --sender "$AVA_ROOT_ADMIN" \
  --rpc-url http://127.0.0.1:8545 --chain-id 31337 --unlocked --broadcast
```

`run()` and `run(address)` check the local chain ID. The script deploys the registries and kernel plus request and challenge contracts. Install applications, subjects, rules and permissions separately.

For other networks, `runOnChain` checks the expected chain ID and uses the configured Forge signer. `runDeterministic` also deploys the anchor and default policies with CREATE2. When a distinct nonzero target administrator is supplied, the bootstrap account proposes the handover. The target must call `acceptAdmin`. Verify `ADMIN` and `pendingAdmin` afterwards.

To export a deployment declaration from Foundry broadcasts, use `exportPublicDeployment` and `foundryArtifactLoader` from `@ava-protocol/sdk/deployment`. Pass `allowCoreOnly: true` for a Core-only declaration. For an application, include its installation broadcasts and check the resulting installation with `verifyInstallation`.

## License

AVA-authored source is licensed under Apache-2.0 (see `LICENSE` and `NOTICE`). Vendored OpenZeppelin 4.9.6 signature utilities under `src/vendor/openzeppelin-v4.9.6/` retain their MIT license and notices.
