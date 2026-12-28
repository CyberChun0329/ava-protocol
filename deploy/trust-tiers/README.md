# Set up a network profile and run local checks

Use these optional Besu QBFT templates to start a persistent private chain, and the smoke script to compare AVA deployments on two local Anvil chains. See [Trust tiers](../../docs/trust-tiers.md) for deployment requirements.

## Contents

| Path | Purpose |
| --- | --- |
| [`profiles.json`](profiles.json) | Trust-profile settings for single-organisation, consortium and public deployments. |
| [Single-validator Compose](local-org/besu-qbft-single.compose.yml) and [genesis](local-org/genesis-local-qbft.json) | Besu 26.11.3 with one validator and a separate observer service on chain `313371`. |
| [Three-validator Compose](consortium/besu-qbft-3val.compose.yml) and [genesis](consortium/genesis-consortium-qbft.json) | Besu 26.11.3 staging network with three validators and a separate observer service on chain `313372`. |
| [`smoke-trust-tiers.mjs`](smoke-trust-tiers.mjs) | Static checks of the profile and templates, followed by two temporary Anvil deployments. |
| [`live-besu-verify.mjs`](live-besu-verify.mjs) | Automated Tier 1 and Tier 2 live Besu QBFT deployment and independent-observer verifier (also runnable with `--dry-run` without Docker, and via [`.github/workflows/live-besu-verify.yml`](../../.github/workflows/live-besu-verify.yml)). |
| [`verify-public-testnet.mjs`](verify-public-testnet.mjs) | Automated Tier 3 public-testnet deterministic deployment, admin handover, independent-observer and cross-tier bytecode verifier (allowlisted testnets only; supports `--local-rehearsal`). |

## Tier 1 — Single-organisation QBFT

1. Generate a validator key outside the repository. Export the validator address and public key.

   ```bash
   besu --node-private-key-file=/path/to/validator-1/key public-key export-address --to=/path/to/validator-1.address
   besu --node-private-key-file=/path/to/validator-1/key public-key export --to=/path/to/validator-1.pub
   ```

2. Put the exported address in the validator list in `validators.json`. Encode QBFT extra data, copy [the genesis template](local-org/genesis-local-qbft.json) outside the repository, and replace `extraData` (plus the example `alloc`) in your copy before starting the chain. Both templates have a 2 s active block period, a 30 s empty-block period and a zero base fee.

   ```bash
   besu rlp encode --from=validators.json --type=QBFT_EXTRA_DATA
   ```

3. Create `static-nodes.json` outside version control. Use the exported public key without the `0x` prefix. The Compose template uses static DNS peering with discovery disabled.

   ```json
   [
     "enode://<validator-1-pubkey-without-0x>@validator-1:30303"
   ]
   ```

4. **Set key and data directory access, then start the services.** Both containers run strictly as non-root UID and GID `1000:1000` with `read_only: true`, `cap_drop: [ALL]` and a bounded exec-enabled `/tmp` tmpfs for Besu native libraries. Pre-create persistent host data directories outside the repository (owner `1000:1000`, mode `0700`) and grant key read access (owner `1000:1000`, mode `0400`) without giving other users access. If the runtime remaps UIDs, use the corresponding ownership or ACL.

   Start the validator and observer. You can set `BESU_IMAGE` to a vetted tag or image digest, and `GENESIS_FILE` to your external genesis copy (defaults to `./genesis-local-qbft.json`). `STATIC_NODES_FILE` and `VALIDATOR_1_KEY_FILE` are required and fail fast if unset. Both RPC endpoints expose `ETH,NET,WEB3`. Keep QBFT validator management on a separate authenticated administration endpoint.

   ```bash
   BESU_IMAGE=hyperledger/besu:26.11.3 \
   GENESIS_FILE=/path/to/local-org/genesis.json \
   VALIDATOR_1_KEY_FILE=/path/to/validator-1/key \
   VALIDATOR_1_DATA_DIR=/path/to/data/validator-1 \
   OBSERVER_DATA_DIR=/path/to/data/observer-verifier \
   STATIC_NODES_FILE=/path/to/local-org/static-nodes.json \
   docker compose -f deploy/trust-tiers/local-org/besu-qbft-single.compose.yml up -d
   ```

5. **Choose the deployer and root administrator.** Select a Forge keystore with `AVA_DEPLOYER_ACCOUNT` and set `AVA_DEPLOYER_ADDRESS` to its signer address. This signer must be separate from the validator. Set `AVA_ROOT_ADMIN` to the intended Core administrator.

   The configured broadcaster signs the deployment transactions. The registry constructor assigns `AVA_ROOT_ADMIN` as root. The command uses the template's zero-fee settings.

   ```bash
   forge script script/DeployAVACore.s.sol:DeployAVACore \
     --sig "runOnChain(address,uint256)" "$AVA_ROOT_ADMIN" 313371 \
     --rpc-url http://127.0.0.1:8545 --account "$AVA_DEPLOYER_ACCOUNT" \
     --sender "$AVA_DEPLOYER_ADDRESS" --legacy --with-gas-price 0 --gas-price 0 --slow --broadcast
   ```

6. Read the deployment through the observer RPC at `http://127.0.0.1:8546`. For external reliance, operate the observer independently and publish periodic anchors to a higher trust tier. Run the [deployment checks](../../docs/trust-tiers.md#verify-an-installation).

## Tier 2 — Three-validator QBFT with a separate observer

1. Provision independent validator keys, copy [the genesis template](consortium/genesis-consortium-qbft.json) outside the repository, and replace the sorted validator addresses in your copy using the same QBFT encoding command. The three-validator template can tolerate one honest offline validator. For one Byzantine fault, use at least four independent validators with a quorum of three. [Consortium sizing](../../docs/trust-tiers.md#tier-2--consortium-consortium)
2. Make each validator key (`0400`, read-only) and persistent data directory (`0700`, read-write) accessible to its container under the same `1000:1000` requirements as [Tier 1](#tier-1--single-organisation-qbft). Create a `static-nodes.json` with the three actual validator enodes. Use the Compose service names `org-a-validator`, `org-b-validator` and `org-c-validator` at port `30303`. Set `GENESIS_FILE` to your external genesis copy (defaults to `./genesis-consortium-qbft.json`); `STATIC_NODES_FILE` and `ORG_*_KEY_FILE` are required and fail fast if unset.

   ```bash
   BESU_IMAGE=hyperledger/besu:26.11.3 \
   GENESIS_FILE=/path/to/consortium/genesis.json \
   ORG_A_KEY_FILE=/path/to/org-a/key \
   ORG_B_KEY_FILE=/path/to/org-b/key \
   ORG_C_KEY_FILE=/path/to/org-c/key \
   ORG_A_DATA_DIR=/path/to/data/org-a \
   ORG_B_DATA_DIR=/path/to/data/org-b \
   ORG_C_DATA_DIR=/path/to/data/org-c \
   CONSORTIUM_OBSERVER_DATA_DIR=/path/to/data/consortium-observer \
   STATIC_NODES_FILE=/path/to/consortium/static-nodes.json \
   docker compose -f deploy/trust-tiers/consortium/besu-qbft-3val.compose.yml up -d
   ```

3. The validators disable HTTP RPC and the observer exposes loopback RPC at `http://127.0.0.1:8555`. Use a dedicated non-validator relay for write traffic in a deployment that requires a separate transaction endpoint. For a Core deployment with that relay, adapt the [Tier 1 signer command](#tier-1--single-organisation-qbft) to chain ID `313372` and the relay RPC. Verify against the independent observer after commit.

## Tier 3 — Public chain or rollup

Choose [`runOnChain`](../../script/DeployAVACore.s.sol) for a standard deployment or [`runDeterministic`](../../script/DeployAVACore.s.sol) to reproduce addresses across chains.

Before a deterministic deployment, match the CREATE2 deployer and its code, the build profile, the bootstrap address, the salt and the other constructor inputs across chains. Pre-deploy the same linked-library code at matching addresses and configure those links in Forge. The SDK broadcast verifier recognises the standard CREATE2 proxy at `0x4e59b44847b379578588920ca78fbf26c0b4956c`.

For a multisig handover, set `AVA_BOOTSTRAP_ACCOUNT` to the funded Forge keystore for `AVA_BOOTSTRAP_ADMIN`. The script explicitly broadcasts as that address when the target admin differs. Set `AVA_TARGET_MULTISIG_ADMIN` to the intended multisig on the target chain.

```bash
forge script script/DeployAVACore.s.sol:DeployAVACore \
  --sig "runDeterministic(address,address,bytes32,uint256)" \
  "$AVA_BOOTSTRAP_ADMIN" "$AVA_TARGET_MULTISIG_ADMIN" "$AVA_DEPLOY_SALT" "$CHAIN_ID" \
  --rpc-url "$PUBLIC_RPC_URL" --account "$AVA_BOOTSTRAP_ACCOUNT" \
  --sender "$AVA_BOOTSTRAP_ADMIN" --broadcast
```

The deployment assigns the bootstrap account as root. If the target is a different, nonzero address, the script also calls `proposeAdmin`. Use these readbacks on the deployed application registry before and after acceptance.

1. Before accepting, check that `ADMIN()` is the bootstrap address and `pendingAdmin()` points to the target multisig.
2. Have the nominated multisig send `acceptAdmin()` to the registry.
3. After acceptance reaches the required finality, run the readbacks again. Expect the target multisig as root and a zero pending admin.

```bash
cast call "$AVA_APPLICATION_REGISTRY" "ADMIN()(address)" --rpc-url "$OBSERVER_RPC_URL"
cast call "$AVA_APPLICATION_REGISTRY" "pendingAdmin()(address)" --rpc-url "$OBSERVER_RPC_URL"
```

For each installed application, use [`verifyInstallation`](../../packages/ava-sdk/src/installation.ts) to check the administrator and any nominee still eligible to accept. A root handover invalidates earlier application nominations even if the nominee address remains in storage. Require `ready === true` and inspect `findings` on failure.

Use the public Node SDK export to check Foundry deployment transactions through an independent observer. Pass the parsed Foundry broadcast JSON in transaction order and use the matching artifacts. In this example, `client` is the observer's viem public client and `confirmations` is the required receipt depth.

```js
import { exportPublicDeployment, foundryArtifactLoader } from '@ava-protocol/sdk/deployment';

const config = await exportPublicDeployment({
  broadcasts,
  artifact: foundryArtifactLoader('./.build/out'),
  verification: { client, confirmations },
  allowCoreOnly: true,
});
```

Use `allowCoreOnly: true` for the Core-only deployment shown here. Once application setup is complete, supply the deployment and setup broadcasts in order and use the default `allowCoreOnly: false`.

The public profile's `recommendedConfirmations: 12` counts from the latest canonical head. Check the chain's finalized checkpoint or required L1 settlement separately.

## Run the local smoke test

Install the [repository prerequisites](../../README.md) and use the default [Foundry profile](../../foundry.toml). From the repository root, build the Solidity artifacts and SDK runtime, then run the smoke script. The first Forge build may download the pinned solc 0.8.26 compiler.

```bash
npm ci --ignore-scripts
node scripts/run_sol_shard.mjs --build-prod --online
npm run build:runtime
node deploy/trust-tiers/smoke-trust-tiers.mjs
```

The script reads the prebuilt artifacts in `.build/out` and checks fields in the profile, the Besu genesis files and the Compose templates. The template checks cover chain IDs, validator counts, peering, RPC exposure, persistent volumes, container permissions and known secret patterns.

For the runtime checks, the script starts one Anvil node per chain ID, `313371` and `313372`, in a temporary directory. Both deployments use the same starting account, nonce sequence and artifacts.

- It checks equal addresses, equal runtime hashes and EIP-170 sizes for 14 deployed contracts. The evidence and off-chain anchor domains and allocation commitments must differ across the two chains.
- It runs `AvaExtensions.verify` with the Core SDK on the same RPC used to deploy each stack.
- It reads the root and application administrators back. The executor must pass the allowed action check, fail the forbidden action check and be unable to act as application admin.

The live portion exercises only those two Anvil chains. Independent observer operation, `verifyInstallation`, live Besu consensus and public finality are deployment checks in the [audit checklist](../../docs/trust-tiers.md#verify-an-installation).

## Automated Besu QBFT and public-testnet verifiers

Run the live Besu QBFT verifier on any Docker Compose host (or trigger [`.github/workflows/live-besu-verify.yml`](../../.github/workflows/live-besu-verify.yml)):

```bash
node scripts/run_sol_shard.mjs --build-prod --online
forge build --offline test/helpers/PermissiveApplicationModule.sol
npm run build:runtime
node deploy/trust-tiers/live-besu-verify.mjs            # real Besu 26.11.3 Tier 1 + Tier 2
node deploy/trust-tiers/live-besu-verify.mjs --dry-run  # validate generated manifests without Docker
```

Run the Tier 3 public-testnet verifier locally before spending testnet ETH, then point it at a funded Foundry keystore (`--account` or `--keystore` with `--password-file`, or `--touch-id` with Foundry v1.8+ Touch ID keystores, optional `--sender` and `--foundry-bin-dir`) or macOS Keychain entry (`--keychain-service`) on an allowlisted testnet (default Base Sepolia `84532`; mainnets are rejected):

```bash
node deploy/trust-tiers/verify-public-testnet.mjs --local-rehearsal
node deploy/trust-tiers/verify-public-testnet.mjs \
  --account "$AVA_BOOTSTRAP_ACCOUNT" --password-file "$AVA_KEYSTORE_PASSWORD_FILE" --confirmations 12
node deploy/trust-tiers/verify-public-testnet.mjs \
  --keystore "$AVA_TOUCH_ID_KEYSTORE" --touch-id --sender "$AVA_BOOTSTRAP_ADMIN" \
  --foundry-bin-dir "$FOUNDRY_V18_BIN_DIR" --confirmations 12
```
