# Transaction recovery

If the relay loses a broadcast response, **observe the saved transaction first**. The node may have accepted it. The Local Service saves the relay key, hash and signed bytes before broadcasting.

## Read status together with receipt evidence

All keys for a hash share its latest observation. The relay checks its chain anchor, matches the receipt to the signed transaction’s hash, sender and target, and checks the hash at the receipt’s index in the canonical block. A reorg or a failed read can withdraw a previous confirmation.

| Status and evidence | Meaning | Caller action |
| --- | --- | --- |
| `pending`, with `blockHash` | A canonical receipt is below the configured confirmation depth | Keep observing. Recovery leaves the mined transaction in place |
| `pending`, without `blockHash` | The node sees the transaction without a receipt, or an earlier receipt lost canonical placement | Keep observing the same hash |
| `unknown` | Broadcast or execution evidence is uncertain | Preserve the transaction identity and investigate before explicit recovery |
| `confirmed` / `reverted` | A canonical success or revert meets the configured confirmation depth | For success, verify the application effect in the relevant contract records |

## Observe the original transaction

1. Retain the original key, transaction hash, and exact signed bytes in secure storage. The relay stores a copy of the bytes and omits them from responses. Anyone with the bytes can broadcast them, so protect the caller's copy and the service database.
2. Observe via `GET /v1/transactions/:key` or `AvaServiceClient.observeTransaction({ key, hash })`. Use the same chain and original hash to investigate external causes such as insufficient sender funds.
3. To refresh an existing submission, use the same key or an alias with the same bytes. Ordinary `submit` refreshes the record without a second broadcast.

## Explicitly rebroadcast the original bytes

Call `AvaServiceClient.recoverSubmit(key, originalSignedBytes)` or send `{ "serializedTransaction": originalSignedBytes }` to `POST /v1/transactions/:key/recover`.

The key must exist and the bytes must match its current binding. If the relay cannot verify its chain, it stops. If it finds a canonical receipt, it returns the observation even when the transaction still needs confirmations.

After verifying the chain and target, explicit recovery can resend the same bytes even if a receipt read fails. A retry cannot change the fee or the call. Waiting for the node to recover is usually enough when it already knows the transaction.

Recovery and submission use the same bounded queue. Cancellation can remove a queued operation. An active broadcast runs to completion.

### Fee replacement

For an unmined transaction, `POST /v1/transactions/:key/replace` accepts a new signature with the same sender, nonce and target. The fee must meet the configured increase (`minReplacementBumpPercent`, default `10%`). The application checks that the calldata and value still express the intended action.

If you retry `replaceTransaction` with the signed bytes already bound to the current transaction, the relay treats it as explicit recovery. It can rebroadcast those bytes even if the receipt read fails.

If the relay cannot verify the chain or reconcile the receipt evidence, it refuses to bind a new hash. For an HTTP `503`, keep the original key and check its status again. An absent transaction and a failed RPC read have different implications for replacement.

After a restart, observe the original hash with any known replacement hashes in `acceptedHashes`, or use the settled hash.

- If the key points to a replacement, recovery with the original bytes returns HTTP `409 transaction_conflict`.
- If the original transaction is mined first, observation can restore its binding.
- For an independently identified replacement, supply the original sender and nonce to `verifyNonceReplacement`. It checks the candidate against these values and verifies its position in a canonical block. It does not fetch the original transaction.

### Browser wallet broadcasts

When the browser wallet sends via `eth_sendTransaction`, keep the returned hash and the expected call. Use `observeBroadcastIntent` to check the sender, destination, calldata, value, and receipt on the expected chain. A `pending` result can be checked again using the same hash. The relay recovery procedure requires raw signed bytes and an existing relay key.
