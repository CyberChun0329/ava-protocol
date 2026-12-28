# AVA Protocol Local Service

The Node.js 24+ Local Service indexes AVA events, serves queries, and optionally relays caller-signed transactions. It defaults to relay mode on local chain `31337`. Set a chain policy to use a different network or a read-only deployment.

[Connect the service](#install) · [Query receipts](#signed-receipts) · [Audit delegation](#delegation-audit) · [Recover a transaction](#transaction-recovery) · [Store private material](#custody-startup)

## Install

For a prebuilt installation, download all five **0.3.0** archives and `SHA256SUMS` from [GitHub Releases](https://github.com/CyberChun0329/ava-protocol/releases) to one directory. From there, verify the files and install the SDK and the service for your host.

```sh
target=$(node -p 'process.platform + "-" + process.arch') &&
case "$target" in
  linux-x64) sha256sum -c SHA256SUMS ;;
  darwin-arm64) shasum -a 256 -c SHA256SUMS ;;
  *) echo "Build the service from source on a supported Unix host." >&2; false ;;
esac &&
npm install ./ava-protocol-sdk-0.3.0.tgz "./ava-protocol-local-service-0.3.0-$target.tgz"
```

When you build from source on your own host, the local archive omits the platform suffix.

```sh
npm install ./ava-protocol-sdk-0.3.0.tgz ./ava-protocol-local-service-0.3.0.tgz
```

```js
import { buildAvaService } from '@ava-protocol/local-service';

const service = await buildAvaService({ client, sdk, databasePath, token });
await service.app.listen({ host: '127.0.0.1', port: 8787 });
```

Provide an RPC client, an `AvaSdk` for the deployment, a SQLite path, and a private random bearer token of 32–128 base64url characters. Close a programmatic service with `service.app.close()`.

By default, GET requests can read the service without a token. Set `requireAuthOnReads: true` to require bearer authentication on GET queries while keeping `/health` and the opt-in `/metrics` route open on loopback. Non-GET requests require the bearer token. Browser requests carrying a non-loopback `Origin` or a cross-site `Sec-Fetch-Site` header receive `403 cross_origin_forbidden`. The contracts enforce application permissions when a transaction executes.

## Indexing, chain identity and live queries

- **Query freshness.** Reads sync by default. Set `readFreshness: 'cached'` to serve the current index, and use `service.sync()` to refresh it. Read `asOf` with query results that carry an index checkpoint. Record pages that load contract state still need RPC access at the indexed block. A provider's change in hexadecimal letter case preserves existing event cursors.
- **Log catch-up.** The default `logFetchMode: 'per-block'` reads individual blocks. The `'range'` mode reads windows and can fall back to individual blocks. If a window fails, the service finishes outstanding reads and retains the last committed checkpoint. Check `syncMetrics` on `/health` before retrying.
- **Source expansion.** With `allowSourceExpansion: true`, add sources through `additionalSources` and let the service backfill their history. Keep the existing source addresses and ABIs when adding sources.
- **Chain policy.** For networks other than local chain `31337`, set the expected `chainId` and `expectedGenesisHash` in `chainPolicy`. The mode defaults to `'read-only'` and transaction routes return `403 relay_disabled_read_only`. To enable relay, set `mode: 'relay'`. If the chain is outside the built-in allowlist, also set `allowMainnetRelay: true`. Use `rpcClient(url, { allowRemoteHttps: true })` for remote HTTPS.
- **Pruned RPC history.** Choose a `startBlock` the RPC can serve. If you configure a nonzero `chainAnchorBlock`, set `expectedGenesisHash` to the hash of that block. The health response then reports the anchor hash as `genesisHash` and its height as `anchorBlock`. The SDK's `readRuntimeContext` reads block zero from the RPC and requires the service to be pinned at block zero.
- **Request and correction queries.** `GET /v1/requests/:id/explain` traces authority, recognised-state support, and correction records for a request. `GET /v1/recognitions/:id/impact` traces downstream dependencies and open requests that rely on a recognised state.

  Check `truncated` and `limitations` for gaps due to index coverage, query limits, or extension configuration. If the index has no synced block, impact returns `503 index_not_synced`. The explanation can still return live fields with `truncated: true`.

### Signed receipts

Set `enableOffchainReceipts: true` and configure the anchor address: pass `extensions: new AvaExtensions(sdk, { offchainAnchor })` or `offchainAnchorAddress` to `buildAvaService`, or set `extensions.offchainAnchor` or `offchainAnchorAddress` in the CLI JSON config. Keep private files and signing keys with the caller. The service stores signed envelopes and batch metadata in SQLite.

Start with the result of `signOffchainReceipt`. The SDK serializer encodes the receipt’s bigint fields as decimal strings.

```js
import { serializeSignedOffchainReceipt } from '@ava-protocol/sdk';

const receipt = serializeSignedOffchainReceipt(signedReceipt);
const body = JSON.stringify({ receipt });
```

1. Send `body` to `POST /v1/offchain/receipts` with the bearer token and `Content-Type: application/json`. If you use `AvaServiceClient`, call `client.submitOffchainReceipt(receipt)` and let the client wrap it.
2. Use the returned digest in `GET /v1/offchain/receipts/:digest`.
3. Compare receipts and indexed events with `GET /v1/projections/unified?appId=<bytes32>`. Replace `<bytes32>` with the application ID. Check `asOf` after a reorganisation.

To anchor receipts, send `POST /v1/offchain/batches/prepare` with `appId`, `workflowKey`, `packageId` (a decimal string), `roleKey` and `authorityId`. An authorised operator must submit the returned call. Verify the signature, inclusion proof and canonical anchor separately.

### Delegation audit

Configure `extensions.addresses.delegation` for the v1 registry. Read `GET /v1/delegation/mandates/:id` for the mandate, status and principal epoch. Page through `GET /v1/delegation/executions` to see past use. Filter by `mandateId` or `delegate`, one at a time. A past execution alone cannot establish current permission.

## Transaction recovery

The relay saves the key, transaction hash and signed bytes in SQLite before broadcast. Keep the database private. Responses omit the signed bytes.

- Read `GET /v1/transactions/:key` first. A receipt must match the saved sender, target and hash, and its position in the canonical block. A later read can withdraw confirmation.
- Use `POST /v1/transactions/:key/recover` only when you intend to resend the same signed bytes.
- Use `POST /v1/transactions/:key/replace` for a higher fee on an unmined transaction. The relay checks the sender, nonce, target and fee increase (`minReplacementBumpPercent` defaults to `10%`). If verification is unavailable, retry observation before requesting a replacement.

If a receipt disappears, keep the original hash and inspect the chain again. A failed lookup leaves the outcome open. For an external action, reconcile the downstream record before attempting the action again.

## Subpath exports

| Entry | Use |
| --- | --- |
| `@ava-protocol/local-service` or `./server` | Build the Fastify HTTP service with `buildAvaService`. |
| `./query` | Index canonical chain events using SQLite and `AvaQuery`. |
| `./queue` | Run bounded FIFO work with `WorkQueue`. |
| `./offchain` | Store signed off-chain receipts and prepare Merkle batches with `AvaOffchainStore`. |
| `./signing-read` | Pin reads used to prepare external signing requests. |
| `./custody` | Store encrypted material with `LocalMaterialCustody` and make recipient-bound X25519 + ML-KEM-768 transfers with `generateTransferRecipientKey`, `LocalMaterialCustody.sealTransfer`, and `openSealedTransfer`. |
| `./custody-operator` | Run local key rotation and profile maintenance through the native Rust custody binary. |
| `./bin/ava-custody` | Bundled native Rust custody helper executable used by `./custody` and `./custody-operator`. |
| `./testing` | Run local Foundry fixtures, including `localChain`, `deployLocalCore`, `bootstrapLocalApp`, and `deployDecisionHost`. Use synthetic accounts. |
| `./cli` | Run the local service from a JSON configuration file. |

## Custody startup

Custody is separate from the query and transaction relay. The custody helper's `rootDirectory` defaults to the current working directory. An explicit `custodyBin` or `AVA_CUSTODY_BIN` override must point to an executable binary.

For latency-sensitive uploads, create one `LocalMaterialCustody` instance per configuration. Run `await custody.verifyConfiguration()` before accepting uploads and reuse that instance for `stage`. If the check fails, keep writes disabled. The check loads the configured credentials, can create the Vault directory and confirms v2 write support. To check access to existing material, read a known receipt.

Without this startup step, the first `stage` waits for the same check. After 3,000 ms of inactivity by default (configurable via `workerIdleMs`, `50–2,147,483,647` ms), the service shuts down the worker. Clean idle respawns reuse the verified check while the binary's path and file metadata are unchanged; binary changes or worker faults trigger a fresh check before storing material.

Stop Vault writers before running `prepare`, `activate`, or `install-profile`. Pass `--stopped` to the custody operator CLI after the operation's project-local JSON path to acknowledge the pause. The operator relies on that acknowledgement. The flag is optional for `inspect` and `export-profile`.

## Service CLI

Start the service CLI from the project working directory. It listens on loopback.

| Environment | Command |
| --- | --- |
| Installed package | `node node_modules/@ava-protocol/local-service/dist/cli.js config.json` |
| Source checkout | `node --import tsx packages/ava-service/src/cli.ts config.json` |
| Built checkout | `node packages/ava-service/dist/cli.js config.json` |

The configuration file must be inside the working directory after symlinks are resolved. Relative `tokenPath` and `databasePath` also resolve from the working directory. Use nonnegative decimal strings in JSON for `startBlock` and `chainPolicy.chainAnchorBlock`.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
