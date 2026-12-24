import { keccak256, type Abi, type Address, type Hex, type PublicClient } from 'viem';
import type { AvaExtensions, AvaExtensionAddresses } from './extensions.js';
import type { AvaCall, AvaSdk, AvaWallet, CreatedIdSource, SignTransactionOptions } from './index.js';
import {
  assertValidCreatedIdEvent, AvaReceiptError, readCreatedId, type CreatedIdEvent, type CreatedIdReceipt,
} from './receipts.js';
import type { AvaServiceClient, TransactionObservationOptions } from './service-client.js';
import { AvaServiceError } from './service-error.js';
import type { TransactionRecord } from './service-types.js';
import {
  copyFields, isBytes32Hex, isIntInRange, isNonEmptyHexBytes, isNonZeroAddress, isSafeTxKey, matchesTransaction, snapshotAcceptedHashes, validObservation,
} from './validation.js';

const validMs = (ms: number | undefined, min: number) => ms === undefined || isIntInRange(ms, min, 2_147_483_647);
const isTerminal = (status: unknown): status is 'confirmed' | 'reverted' => status === 'confirmed' || status === 'reverted';

function invalidRequest(): never { throw new AvaReceiptError('invalid_request'); }
function malformed(code = 'transaction_identity_mismatch'): never { throw new AvaServiceError('malformed_response', code); }

function requireKey(key: string) {
  if (!isSafeTxKey(key)) throw new TypeError('Invalid transaction key');
}

export type TransactionServiceAdapter = Pick<
  AvaServiceClient,
  'submit' | 'recoverSubmit' | 'observeTransaction'
>;

export interface SignedTransactionIdentity {
  readonly key: string;
  readonly hash: Hex;
  readonly serializedTransaction: Hex;
}

export type TransactionCreatedIdSpec =
  | ({ kind: 'core'; source: CreatedIdSource; confirmations?: number } & CreatedIdEvent)
  | ({ kind: 'extension'; source: keyof AvaExtensionAddresses; confirmations?: number } & CreatedIdEvent)
  | ({
      kind: 'contract';
      emitter: Address;
      abi: Abi;
      confirmations?: number;
      idType?: 'uint' | 'bytes32';
      allowZeroId?: boolean;
    } & CreatedIdEvent);

export interface AvaTransactionFlowDependencies {
  sdk: AvaSdk;
  client: PublicClient;
  service: TransactionServiceAdapter;
  extensions?: AvaExtensions;
  defaultPollIntervalMs?: number;
  defaultTimeoutMs?: number;
  defaultConfirmations?: number;
}

export interface TransactionObserveInput extends TransactionObservationOptions {
  key: string;
  hash: Hex;
  createdId?: TransactionCreatedIdSpec;
}

export type TransactionKeyInput = string | ((signed: { readonly hash: Hex; readonly serializedTransaction: Hex }) => string);

export interface TransactionExecutionInput extends TransactionObservationOptions {
  wallet: AvaWallet;
  /** Fixed key or callback that allocates a key after signing succeeds. */
  key: TransactionKeyInput;
  call: AvaCall;
  applicationAbi?: Abi;
  signOptions?: SignTransactionOptions;
  /** Persist the key, hash and signed bytes here. The SDK awaits this callback before submitting. */
  onSigned: (signed: SignedTransactionIdentity) => void | Promise<void>;
  createdId?: TransactionCreatedIdSpec;
}

export interface TransactionRecoveryInput extends TransactionObservationOptions {
  key: string;
  serializedTransaction: Hex;
  /** The hash of the saved signed bytes (`originalHash`), even after a fee replacement. */
  expectedHash?: Hex;
  createdId?: TransactionCreatedIdSpec;
}

export interface TransactionObservationResult {
  readonly key: string;
  readonly hash: Hex;
  readonly transaction: TransactionRecord;
  readonly outcome: 'confirmed' | 'reverted';
  readonly createdId?: CreatedIdReceipt<bigint | Hex>;
}

export interface TransactionFlowResult extends TransactionObservationResult {
  /** Hash of `serializedTransaction`. After a fee replacement settles, `hash` identifies the settled transaction. */
  readonly originalHash: Hex;
  readonly serializedTransaction: Hex;
}

type Observation = TransactionObservationOptions & { createdId?: TransactionCreatedIdSpec };

// Capture the event selector and any caller-supplied event definition before signing.
function prepareIdReader(
  { client, sdk, extensions, defaultConfirmations }: AvaTransactionFlowDependencies,
  spec?: TransactionCreatedIdSpec,
) {
  if (spec === undefined) return;
  if (!spec) invalidRequest();
  const { eventName, idField, confirmations = defaultConfirmations ?? 1 } = spec;
  if (!isIntInRange(confirmations, 1)) invalidRequest();
  if (spec.kind === 'contract') {
    const { emitter, abi, idType = 'uint', allowZeroId } = spec;
    if (!isNonZeroAddress(emitter)) invalidRequest();
    try {
      const definition = assertValidCreatedIdEvent(abi, eventName, idField, idType, true);
      const event = {
        chainId: sdk.deployment.chainId, emitter, eventName, abi: [structuredClone(definition)],
        idField, idType, allowZeroId, confirmations,
      };
      return (hash: Hex) => readCreatedId(client, hash, event);
    } catch { invalidRequest(); }
  }
  const { kind, source } = spec;
  const host = kind === 'core' ? sdk : kind === 'extension' ? extensions : undefined;
  if (!host) invalidRequest();
  assertValidCreatedIdEvent(host.abiForSource(source as never) ?? invalidRequest(), eventName, idField, 'uint', true);
  return (hash: Hex) => host.createdId(client, hash, { source, eventName, idField } as never, confirmations);
}

function snapshotObservation(deps: AvaTransactionFlowDependencies, input: Observation) {
  const { signal, pollIntervalMs = deps.defaultPollIntervalMs, timeoutMs = deps.defaultTimeoutMs, acceptedHashes } = input;
  if (!validMs(timeoutMs, 0) || !validMs(pollIntervalMs, 1)) throw new RangeError('Invalid timing');
  const options: TransactionObservationOptions = {
    signal, pollIntervalMs, timeoutMs, ...copyFields(input, ['maxRetries', 'retryBaseDelayMs']),
  };
  if (acceptedHashes !== undefined) options.acceptedHashes = snapshotAcceptedHashes(acceptedHashes);
  return { options, readId: prepareIdReader(deps, input.createdId) };
}

const RECORD_FIELDS = /*#__PURE__*/ 'key hash from to nonce status blockNumber blockHash confirmations error updatedAt'.split(' ') as readonly (keyof TransactionRecord)[];
const DEP_FIELDS = /*#__PURE__*/ 'sdk client service extensions defaultPollIntervalMs defaultTimeoutMs defaultConfirmations'.split(' ') as readonly (keyof AvaTransactionFlowDependencies)[];

function snapshotRecord(record: TransactionRecord) {
  return copyFields(record, RECORD_FIELDS);
}

async function settle(
  deps: AvaTransactionFlowDependencies, key: string, hash: Hex,
  { options, readId }: ReturnType<typeof snapshotObservation>,
  submitted?: TransactionRecord,
): Promise<TransactionObservationResult> {
  const { acceptedHashes, signal, timeoutMs } = options;
  const { service } = deps;
  const matches = (rec: TransactionRecord) => matchesTransaction(rec, key, hash, acceptedHashes);
  // A complete relay response saves a poll. Custom adapters must meet the same receipt requirements.
  let tx = submitted && snapshotRecord(submitted);
  if (!tx || signal?.aborted || timeoutMs === 0 || !isTerminal(tx.status) || !matches(tx) || !validObservation(tx)) {
    tx = snapshotRecord(await service.observeTransaction({ key, hash }, options));
    if (!matches(tx)) malformed();
    if (!validObservation(tx)) malformed('malformed_response');
  }
  const { hash: txHash, status } = tx;
  if (!isTerminal(status)) malformed('malformed_response');
  const result = { key, hash: txHash, transaction: tx, outcome: status } as const;
  if (status === 'reverted' || !readId) return result;
  const { blockNumber, blockHash } = result.transaction;
  const createdId = await readId(txHash);
  // The same transaction can produce different IDs after a reorg.
  if (blockNumber !== String(createdId.blockNumber) || blockHash?.toLowerCase() !== createdId.blockHash.toLowerCase()) {
    throw new AvaReceiptError('receipt_mismatch');
  }
  return { ...result, createdId };
}

async function submit(
  deps: AvaTransactionFlowDependencies, method: 'submit' | 'recoverSubmit', signed: SignedTransactionIdentity,
  observation: ReturnType<typeof snapshotObservation>,
): Promise<TransactionFlowResult> {
  const { key, hash, serializedTransaction } = signed;
  const { signal, timeoutMs, acceptedHashes } = observation.options;
  const submitted = await deps.service[method](key, serializedTransaction, {
    signal,
    ...(timeoutMs && timeoutMs > 0 ? { timeoutMs } : {}),
    ...(method === 'recoverSubmit' && acceptedHashes ? { acceptedHashes } : {}),
  });
  return { ...await settle(deps, key, hash, observation, submitted), originalHash: hash, serializedTransaction };
}

/** Signs and submits new transactions, observes existing ones, and recovers from saved signed bytes. */
export class AvaTransactionFlow {
  readonly #deps: AvaTransactionFlowDependencies;

  constructor(dependencies: AvaTransactionFlowDependencies) {
    this.#deps = copyFields(dependencies, DEP_FIELDS);
  }

  /** Sign once, await `onSigned`, then submit under the supplied key and wait for the outcome. */
  async execute(input: TransactionExecutionInput): Promise<TransactionFlowResult> {
    const { key: keyInput, onSigned } = input;
    if (typeof keyInput !== 'function') requireKey(keyInput);
    if (typeof onSigned !== 'function') {
      throw new TypeError('execute requires an onSigned callback to retain original signed bytes before submission');
    }
    const deps = this.#deps;
    const observation = snapshotObservation(deps, input);
    const { hash, serializedTransaction } = await deps.sdk.sign(
      deps.client, input.wallet, input.call, input.applicationAbi, input.signOptions,
    );
    const key = typeof keyInput === 'function' ? keyInput.call(input, { hash, serializedTransaction }) : keyInput;
    requireKey(key);
    const signed = Object.freeze({ key, hash, serializedTransaction });
    await onSigned.call(input, signed);
    return submit(deps, 'submit', signed, observation);
  }

  /** Recover the original bytes under the saved key. Observe known fee replacements first. */
  async recover(input: TransactionRecoveryInput): Promise<TransactionFlowResult> {
    const { key, serializedTransaction, expectedHash } = input;
    requireKey(key);
    if (!isNonEmptyHexBytes(serializedTransaction)) throw new TypeError('Invalid serialized transaction bytes');
    const hash = keccak256(serializedTransaction);
    if (expectedHash !== undefined && (typeof expectedHash !== 'string' || expectedHash.toLowerCase() !== hash)) malformed();
    return submit(this.#deps, 'recoverSubmit', { key, hash, serializedTransaction }, snapshotObservation(this.#deps, input));
  }

  /** Wait for confirmation or reversion without submitting the transaction. */
  async observe(input: TransactionObserveInput): Promise<TransactionObservationResult> {
    const { key, hash } = input;
    requireKey(key);
    if (!isBytes32Hex(hash)) throw new TypeError('Invalid transaction observation identity');
    return settle(this.#deps, key, hash, snapshotObservation(this.#deps, input));
  }
}
