import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  decodeFunctionData,
  encodeAbiParameters,
  encodeEventTopics,
  encodeFunctionResult,
  keccak256,
  toHex,
  TransactionReceiptNotFoundError,
  zeroAddress,
  zeroHash,
  type Abi,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  AvaExtensions,
  AvaSdk,
  AvaServiceClient,
  avaAbis,
  buildReceiptMerkleBatch,
  correctionsAbi,
  executionAbi,
  offchainAnchorAbi,
  offchainReceiptHash,
  OffchainReceiptKind,
  serializeSignedOffchainReceipt,
  signedEvidenceDigest,
  signedEvidenceTypedData,
  signOffchainReceipt,
  verifyReceiptMerkleProof,
  type CoreAddresses,
  type OffchainReceipt,
  type OffchainReceiptDomain,
} from '@ava-protocol/sdk';
import { AvaOffchainStore, OffchainReceiptValidationError } from '../src/offchain-store.ts';
import { buildAvaService } from '../src/server.ts';
import { AvaTransactions } from '../src/transactions.ts';
import { WorkQueueCancelledError } from '../src/work-queue.ts';
import { bootstrapLocalApp, deployLocalCore, localChain } from '../src/testing.ts';
import {
  AvaDecisionEvaluator,
  openAIDecisionsProvider,
  prepareDecisionOffchainReceipt,
} from '../../ava-agent-sdk/src/index.ts';

const SIGNER = privateKeyToAccount(generatePrivateKey());
const OTHER_SIGNER = privateKeyToAccount(generatePrivateKey());
const TOKEN = 'offchain-service-bearer-token-32-chars-minimum';
const ZERO_BLOOM = `0x${'00'.repeat(256)}` as Hex;
const APP_ID = keccak256(toHex('ava.service.offchain.test.app'));
const OTHER_APP_ID = keccak256(toHex('ava.service.offchain.other.app'));
const WORKFLOW_KEY = keccak256(toHex('ava.service.offchain.test.workflow'));
const ROLE_SIGNER = keccak256(toHex('ava.service.offchain.role.signer'));
const ROLE_ANCHOR = keccak256(toHex('ava.service.offchain.role.anchor'));
const ACTION_ATTEST = keccak256(toHex('ava.service.offchain.action.attest'));
const ACTION_REGISTER_EVIDENCE = keccak256(toHex('ava.core.register-evidence.v1'));
const ACTION_ANCHOR_BATCH = keccak256(toHex('ava.extension.offchain.anchor-batch.v1'));

function fakeBlock(number: bigint, timestamp = 1_700_000_000n, forkSalt = '') {
  const hash = forkSalt && number >= 2n
    ? keccak256(toHex(`${forkSalt}:${number}`))
    : (`0x${number.toString(16).padStart(64, '0')}` as Hex);
  const parentHash = number > 0n
    ? (forkSalt && number - 1n >= 2n
      ? keccak256(toHex(`${forkSalt}:${number - 1n}`))
      : (`0x${(number - 1n).toString(16).padStart(64, '0')}` as Hex))
    : (`0x${'0'.repeat(64)}` as Hex);
  return { number, hash, parentHash, logsBloom: ZERO_BLOOM, timestamp: timestamp + number };
}

function makeReceipt(
  nonceLabel: string,
  overrides: Partial<OffchainReceipt> = {},
): OffchainReceipt {
  return {
    version: 'ava.offchain-receipt.v1',
    kind: OffchainReceiptKind.Attestation,
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: ROLE_SIGNER,
    actionKey: ACTION_ATTEST,
    authorityId: keccak256(toHex('auth.signer')),
    signer: SIGNER.address,
    subjectId: keccak256(toHex('auth.signer')),
    commitment: keccak256(toHex(`commit:${nonceLabel}`)),
    scopeHash: keccak256(toHex(`scope:${nonceLabel}`)),
    parentReceiptHash: zeroHash,
    issuedAt: 1_700_000_000n,
    expiresAt: 1_700_086_400n,
    nonce: keccak256(toHex(`nonce:${nonceLabel}`)),
    uri: `ava://offchain/${nonceLabel}`,
    ...overrides,
  };
}

describe('offchain service and transaction relay', { concurrency: 4 }, () => {
test('the service keeps applications separate across off-chain receipt intake, batching, event reconciliation and queries', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-srv-'));
  const databasePath = join(dir, 'service.sqlite');
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, i) => [name, `0x${(i + 1).toString(16).padStart(40, '0')}`]),
  ) as CoreAddresses;
  const correctionAddr = '0x000000000000000000000000000000000000000a' as Address;
  const executionAddr = '0x000000000000000000000000000000000000000b' as Address;
  const anchorAddr = '0x000000000000000000000000000000000000000c' as Address;

  const links: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications,
    IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority,
    RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence,
    DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel,
    REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: correctionAddr,
    EXECUTION: executionAddr,
  };

  let head = 1n;
  let forkSalt = '';
  let isAuthorised = true;
  let pkgAppId: Hex = APP_ID;
  const revokedSet = new Set<string>();
  const materializedSet = new Set<string>();
  const logsByBlockHash = new Map<string, unknown[]>();
  const anchoredEvent = offchainAnchorAbi.find(e => e.type === 'event' && e.name === 'OffchainBatchAnchored')!;
  const matEvent = offchainAnchorAbi.find(e => e.type === 'event' && e.name === 'OffchainReceiptMaterialized')!;
  const revEvent = offchainAnchorAbi.find(e => e.type === 'event' && e.name === 'OffchainReceiptRevoked')!;
  const reqEvent = avaAbis.requests.find(e => e.type === 'event' && e.name === 'RequestCreated')!;

  const client = {
    getChainId: async () => 31337,
    getBlockNumber: async () => head,
    getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) => fakeBlock(args.blockNumber ?? head, 1_700_000_000n, forkSalt),
    getCode: async (args: { address: Address }) => {
      const lower = args.address.toLowerCase();
      if (lower === SIGNER.address.toLowerCase() || lower === OTHER_SIGNER.address.toLowerCase()) return '0x';
      return '0x6001';
    },
    getLogs: async (args: { blockHash?: Hex }) => logsByBlockHash.get((args.blockHash ?? '').toLowerCase()) ?? [],
    readContract: async (args: { functionName: string; args?: readonly unknown[] }) => {
      if (args.functionName === 'isAuthorisedSubject') return isAuthorised;
      if (args.functionName === 'isReceiptRevoked') {
        const [app, signer, digest] = args.args as [Hex, Address, Hex];
        return revokedSet.has(`${app.toLowerCase()}:${digest.toLowerCase()}`)
          || revokedSet.has(`${signer.toLowerCase()}:${digest.toLowerCase()}`);
      }
      if (args.functionName === 'materializedIdByDigest') {
        const [digest] = args.args as [Hex];
        return materializedSet.has(digest.toLowerCase()) ? 1n : 0n;
      }
      if (args.functionName === 'requireActiveSubjectReference') return undefined;
      if (args.functionName === 'getVerifiedPackageContext') {
        return {
          packageId: 1n,
          appId: pkgAppId,
          workflowKey: WORKFLOW_KEY,
          version: 1n,
          compatibilityKey: zeroHash,
          authorityId: zeroHash,
        };
      }
      const target = links[args.functionName];
      if (!target) throw new Error(`Unexpected readContract ${args.functionName}`);
      return target;
    },
    call: async (args: { to: Address; data: Hex }) => {
      const abiList: Abi[] = [...Object.values(avaAbis), correctionsAbi, executionAbi, offchainAnchorAbi];
      for (const abi of abiList) {
        let decoded: { functionName: string; args?: readonly unknown[] };
        try {
          decoded = decodeFunctionData({ abi, data: args.data });
        } catch { continue; }
        const result = await client.readContract({
          address: args.to,
          abi,
          functionName: decoded.functionName,
          args: decoded.args,
        } as Parameters<PublicClient['readContract']>[0]);
        return {
          data: result === undefined
            ? ('0x' as Hex)
            : encodeFunctionResult({ abi, functionName: decoded.functionName, result }),
        };
      }
      throw new Error(`Unexpected call to ${args.to}`);
    },
  } as unknown as PublicClient;

  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const extensions = new AvaExtensions(sdk, { offchainAnchor: anchorAddr });
  const service = await buildAvaService({
    client,
    sdk,
    extensions,
    databasePath,
    token: TOKEN,
    enableOffchainReceipts: true,
  });

  try {
    const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };
    const signWith = (acct: typeof SIGNER, r: OffchainReceipt) => signOffchainReceipt(
      { signTypedData: a => acct.signTypedData(a as Parameters<typeof acct.signTypedData>[0]) },
      domain,
      r,
    );

    const r1 = await signWith(SIGNER, makeReceipt('s1'));
    const r2 = await signWith(SIGNER, makeReceipt('s2'));
    const r3 = await signWith(SIGNER, makeReceipt('s3'));

    // POST /v1/offchain/receipts requires Bearer token.
    const unauth = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1' },
      payload: { receipt: serializeSignedOffchainReceipt(r1) },
    });
    assert.equal(unauth.statusCode, 401);

    // Return 400 for an expired receipt.
    const expired = await signWith(SIGNER, makeReceipt('exp', { issuedAt: 1_600_000_000n, expiresAt: 1_600_000_100n }));
    const expRes = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { receipt: serializeSignedOffchainReceipt(expired) },
    });
    assert.equal(expRes.statusCode, 400);
    assert.equal(expRes.json().error, 'invalid_offchain_receipt');

    // Return 400 for a signer who lacks authority.
    isAuthorised = false;
    const unauthSignerRes = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { receipt: serializeSignedOffchainReceipt(r1) },
    });
    assert.equal(unauthSignerRes.statusCode, 400);
    isAuthorised = true;

    // Return 400 for revoked or materialized receipts and for a mismatched rule package.
    revokedSet.add(`${APP_ID.toLowerCase()}:${r1.digest.toLowerCase()}`);
    const revRes = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { receipt: serializeSignedOffchainReceipt(r1) },
    });
    assert.equal(revRes.statusCode, 400);
    revokedSet.clear();

    materializedSet.add(r1.digest.toLowerCase());
    const matRejectRes = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { receipt: serializeSignedOffchainReceipt(r1) },
    });
    assert.equal(matRejectRes.statusCode, 400);
    materializedSet.clear();

    pkgAppId = OTHER_APP_ID;
    const wrongPkgRes = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { receipt: serializeSignedOffchainReceipt(r1) },
    });
    assert.equal(wrongPkgRes.statusCode, 400);
    pkgAppId = APP_ID;

    // Concurrent copies of r1 return 200 for the same stored receipt. Submit r2 and r3 separately.
    const r1JsonObject = JSON.parse(serializeSignedOffchainReceipt(r1)) as Record<string, unknown>;
    const [c1, c2] = await Promise.all([
      service.app.inject({
        method: 'POST',
        url: '/v1/offchain/receipts',
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
        payload: { receipt: r1JsonObject },
      }),
      service.app.inject({
        method: 'POST',
        url: '/v1/offchain/receipts',
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
        payload: { receipt: r1JsonObject },
      }),
    ]);
    assert.equal(c1.statusCode, 200);
    assert.equal(c2.statusCode, 200);
    assert.equal(c1.json().substrate, 'signed-receipt');

    for (const r of [r2, r3]) {
      const ok = await service.app.inject({
        method: 'POST',
        url: '/v1/offchain/receipts',
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
        payload: { receipt: serializeSignedOffchainReceipt(r) },
      });
      assert.equal(ok.statusCode, 200);
      assert.equal(ok.json().substrate, 'signed-receipt');
    }
    const retry = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { receipt: serializeSignedOffchainReceipt(r1) },
    });
    assert.equal(retry.statusCode, 200);
    assert.equal(retry.json().digest, r1.digest);

    const conflicting = await signWith(OTHER_SIGNER, r1.receipt);
    const conflictRes = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { receipt: serializeSignedOffchainReceipt(conflicting) },
    });
    assert.equal(conflictRes.statusCode, 409);
    assert.equal(conflictRes.json().error, 'offchain_receipt_conflict');

    // Prepare batch, inspect via GET /v1/offchain/batches, release unanchored batch back to 'signed', then re-prepare.
    const firstPrepRes = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/batches/prepare',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: {
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId: '1',
        roleKey: ROLE_ANCHOR,
        authorityId: keccak256(toHex('auth.anchor')),
      },
    });
    assert.equal(firstPrepRes.statusCode, 200);
    const firstBatchId = firstPrepRes.json().batchId as string;

    const batchesRes = await service.app.inject({
      method: 'GET',
      url: `/v1/offchain/batches?appId=${APP_ID}&status=prepared`,
      headers: { host: '127.0.0.1' },
    });
    assert.equal(batchesRes.statusCode, 200);
    assert.equal(batchesRes.json().items.length, 1);

    const releaseRes = await service.app.inject({
      method: 'POST',
      url: `/v1/offchain/batches/${firstBatchId}/release`,
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
    });
    assert.equal(releaseRes.statusCode, 200);
    assert.equal(releaseRes.json().releasedCount, 3);

    const prepRes = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/batches/prepare',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: {
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId: '1',
        roleKey: ROLE_ANCHOR,
        authorityId: keccak256(toHex('auth.anchor')),
      },
    });
    assert.equal(prepRes.statusCode, 200);
    const prepared = prepRes.json() as {
      batchId: string; merkleRoot: Hex; leafCount: number; digests: Hex[]; call: { to: Address; data: Hex };
    };
    assert.equal(prepared.leafCount, 3);
    assert.equal(prepared.call.to.toLowerCase(), anchorAddr.toLowerCase());
    const expectedTree = buildReceiptMerkleBatch(prepared.digests);
    assert.equal(prepared.merkleRoot, expectedTree.root);

    const listBatched = await service.app.inject({
      method: 'GET',
      url: `/v1/offchain/receipts?appId=${APP_ID}`,
      headers: { host: '127.0.0.1' },
    });
    assert.equal(listBatched.statusCode, 200);
    const batchedItems = listBatched.json().items as Array<{
      digest: Hex; substrate: string; merkleRoot: Hex; merkleProof: Hex[];
    }>;
    assert.equal(batchedItems.length, 3);
    for (const item of batchedItems) {
      assert.equal(item.substrate, 'batched-receipt');
      assert.equal(verifyReceiptMerkleProof(item.digest, item.merkleProof, item.merkleRoot), true);
    }

    // Reconcile receipt events by scope. The matching application anchors the batch and materializes r1.
    // An event from another application leaves r2 active, and the signer's own revocation of r3 applies.
    head = 2n;
    const b2 = fakeBlock(2n);
    logsByBlockHash.set(b2.hash.toLowerCase(), [
      {
        // This anchor shares the root but belongs to another application.
        address: anchorAddr,
        topics: encodeEventTopics({
          abi: [anchoredEvent],
          eventName: 'OffchainBatchAnchored',
          args: { batchId: 99n, appId: OTHER_APP_ID, workflowKey: WORKFLOW_KEY },
        }),
        data: encodeAbiParameters(
          [{ type: 'uint256' }, { type: 'bytes32' }, { type: 'uint32' }, { type: 'address' }],
          [1n, prepared.merkleRoot, 3, OTHER_SIGNER.address],
        ),
        blockNumber: 2n, blockHash: b2.hash, transactionHash: `0x${'a0'.repeat(32)}`,
        transactionIndex: 0, logIndex: 0, removed: false,
      },
      {
        address: anchorAddr,
        topics: encodeEventTopics({
          abi: [anchoredEvent],
          eventName: 'OffchainBatchAnchored',
          args: { batchId: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY },
        }),
        data: encodeAbiParameters(
          [{ type: 'uint256' }, { type: 'bytes32' }, { type: 'uint32' }, { type: 'address' }],
          [1n, prepared.merkleRoot, 3, SIGNER.address],
        ),
        blockNumber: 2n, blockHash: b2.hash, transactionHash: `0x${'a1'.repeat(32)}`,
        transactionIndex: 1, logIndex: 1, removed: false,
      },
      {
        address: anchorAddr,
        topics: encodeEventTopics({
          abi: [matEvent],
          eventName: 'OffchainReceiptMaterialized',
          args: { materializedId: 1n, batchId: 1n, appId: APP_ID },
        }),
        data: encodeAbiParameters(
          [{ type: 'bytes32' }, { type: 'address' }, { type: 'address' }],
          [r1.digest, SIGNER.address, OTHER_SIGNER.address],
        ),
        blockNumber: 2n, blockHash: b2.hash, transactionHash: `0x${'a2'.repeat(32)}`,
        transactionIndex: 2, logIndex: 2, removed: false,
      },
      {
        // Another application submits a revocation for r2.
        address: anchorAddr,
        topics: encodeEventTopics({
          abi: [revEvent],
          eventName: 'OffchainReceiptRevoked',
          args: { appId: OTHER_APP_ID, receiptDigest: r2.digest, actor: OTHER_SIGNER.address },
        }),
        data: encodeAbiParameters([{ type: 'bytes32' }], [keccak256(toHex('cross-app'))]),
        blockNumber: 2n, blockHash: b2.hash, transactionHash: `0x${'a3'.repeat(32)}`,
        transactionIndex: 3, logIndex: 3, removed: false,
      },
      {
        // The zero application ID denotes revocation by the signer.
        address: anchorAddr,
        topics: encodeEventTopics({
          abi: [revEvent],
          eventName: 'OffchainReceiptRevoked',
          args: { appId: zeroHash, receiptDigest: r3.digest, actor: SIGNER.address },
        }),
        data: encodeAbiParameters([{ type: 'bytes32' }], [keccak256(toHex('self-revoked'))]),
        blockNumber: 2n, blockHash: b2.hash, transactionHash: `0x${'a4'.repeat(32)}`,
        transactionIndex: 4, logIndex: 4, removed: false,
      },
      {
        address: addresses.requests,
        topics: encodeEventTopics({
          abi: [reqEvent],
          eventName: 'RequestCreated',
          args: { requestId: 9n, recognisedStateId: 1n, appId: APP_ID },
        }),
        data: encodeAbiParameters([{ type: 'address' }], [SIGNER.address]),
        blockNumber: 2n, blockHash: b2.hash, transactionHash: `0x${'a5'.repeat(32)}`,
        transactionIndex: 5, logIndex: 5, removed: false,
      },
    ]);

    const unifiedRes = await service.app.inject({
      method: 'GET',
      url: `/v1/projections/unified?appId=${APP_ID}`,
      headers: { host: '127.0.0.1' },
    });
    assert.equal(unifiedRes.statusCode, 200);
    const unified = unifiedRes.json().items as Array<{
      substrate: string; kind: string; digest?: Hex; event?: string; record?: { chainBatchId?: string };
    }>;
    const byDigest = new Map(
      unified.filter(i => i.kind === 'offchain-receipt').map(i => [i.digest!.toLowerCase(), i]),
    );
    assert.equal(byDigest.get(r1.digest.toLowerCase())?.substrate, 'materialized');
    assert.equal(byDigest.get(r2.digest.toLowerCase())?.substrate, 'anchored-receipt');
    assert.equal(byDigest.get(r2.digest.toLowerCase())?.record?.chainBatchId, '1');
    assert.equal(byDigest.get(r3.digest.toLowerCase())?.substrate, 'revoked');
    assert.ok(unified.some(i => i.kind === 'chain-event' && i.substrate === 'onchain' && i.event === 'RequestCreated'));

    // Releasing an anchored batch returns 409.
    const releaseAnchoredRes = await service.app.inject({
      method: 'POST',
      url: `/v1/offchain/batches/${prepared.batchId}/release`,
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
    });
    assert.equal(releaseAnchoredRes.statusCode, 409);

    // Reorg test: fork at block 2 and advance to block 3 where r1 materialization was orphaned and only batch anchor survived.
    forkSalt = 'reorg-fork-v2';
    head = 3n;
    const b2Fork = fakeBlock(2n, 1_700_000_000n, forkSalt);
    logsByBlockHash.set(b2Fork.hash.toLowerCase(), [
      {
        address: anchorAddr,
        topics: encodeEventTopics({
          abi: [anchoredEvent],
          eventName: 'OffchainBatchAnchored',
          args: { batchId: 2n, appId: APP_ID, workflowKey: WORKFLOW_KEY },
        }),
        data: encodeAbiParameters(
          [{ type: 'uint256' }, { type: 'bytes32' }, { type: 'uint32' }, { type: 'address' }],
          [1n, prepared.merkleRoot, 3, SIGNER.address],
        ),
        blockNumber: 2n, blockHash: b2Fork.hash, transactionHash: `0x${'b1'.repeat(32)}`,
        transactionIndex: 0, logIndex: 0, removed: false,
      },
    ]);
    await service.sync();
    const afterReorg = (await service.app.inject({
      method: 'GET',
      url: `/v1/offchain/receipts?appId=${APP_ID}`,
      headers: { host: '127.0.0.1' },
    })).json().items as Array<{ digest: Hex; substrate: string; chainBatchId?: string }>;
    const r1AfterReorg = afterReorg.find(i => i.digest.toLowerCase() === r1.digest.toLowerCase())!;
    const r3AfterReorg = afterReorg.find(i => i.digest.toLowerCase() === r3.digest.toLowerCase())!;
    assert.equal(r1AfterReorg.substrate, 'anchored-receipt', 'orphaned materialization must roll back on reorg');
    assert.equal(r1AfterReorg.chainBatchId, '2', 'reorged batchId must update to canonical chainBatchId 2');
    assert.equal(r3AfterReorg.substrate, 'anchored-receipt', 'orphaned revocation must roll back on reorg');

    // Verify AvaServiceClient typed methods, cursor pagination (limit=2 -> page 1 + page 2), and SQLite indexes/user_version.
    await service.app.listen({ host: '127.0.0.1', port: 0 });
    const httpClient = new AvaServiceClient(service.app.listeningOrigin, TOKEN);
    const page1 = await httpClient.offchainReceipts({ appId: APP_ID, limit: 2 });
    assert.equal(page1.items.length, 2);
    assert.ok(page1.nextCursor, 'expected nextCursor when 3 receipts exist and limit=2');
    const page2 = await httpClient.offchainReceipts({ appId: APP_ID, after: page1.nextCursor, limit: 2 });
    assert.equal(page2.items.length, 1);
    assert.equal(page2.nextCursor, undefined);
    // A receipt cursor reused on another filter or batch route returns invalid_cursor.
    const badFilterCursor = await service.app.inject({
      method: 'GET',
      url: `/v1/offchain/receipts?appId=${OTHER_APP_ID}&after=${encodeURIComponent(page1.nextCursor)}`,
      headers: { host: '127.0.0.1' },
    });
    assert.equal(badFilterCursor.statusCode, 400);
    assert.equal(badFilterCursor.json().error, 'invalid_cursor');
    const badTableCursor = await service.app.inject({
      method: 'GET',
      url: `/v1/offchain/batches?appId=${APP_ID}&after=${encodeURIComponent(page1.nextCursor)}`,
      headers: { host: '127.0.0.1' },
    });
    assert.equal(badTableCursor.statusCode, 400);
    assert.equal(badTableCursor.json().error, 'invalid_cursor');
    assert.throws(() => service.offchainStore!.listPage({ appId: APP_ID, limit: Number.NaN }), /limit must be an integer/);
    const batches = await httpClient.offchainBatches({ appId: APP_ID, status: 'anchored' });
    assert.equal(batches.items.length, 1);
    assert.equal(batches.items[0]!.chainBatchId, '2');
    // Single-record lookup routes + AvaServiceClient.offchainReceipt / offchainBatch + 404 error codes.
    const singleReceipt = await httpClient.offchainReceipt(r1.digest);
    assert.equal(singleReceipt.digest.toLowerCase(), r1.digest.toLowerCase());
    assert.equal(singleReceipt.chainBatchId, '2');
    await assert.rejects(
      () => httpClient.offchainReceipt(`0x${'fe'.repeat(32)}`),
      (err: { code?: string; status?: number }) => err.code === 'offchain_receipt_not_found' && err.status === 404,
    );
    const singleBatch = await httpClient.offchainBatch(batches.items[0]!.batchId);
    assert.equal(singleBatch.batchId, batches.items[0]!.batchId);
    assert.equal(singleBatch.chainBatchId, '2');
    await assert.rejects(
      () => httpClient.offchainBatch('missing-batch-id'),
      (err: { code?: string; status?: number }) => err.code === 'offchain_batch_not_found' && err.status === 404,
    );
    const unifiedTyped = await httpClient.unifiedProjection({ appId: APP_ID, workflowKey: WORKFLOW_KEY });
    assert.ok(unifiedTyped.items.some(i => i.kind === 'offchain-receipt'));
    assert.ok(unifiedTyped.items.some(i => i.kind === 'chain-event' && i.event === 'OffchainBatchAnchored'));

    const inspectDb = new DatabaseSync(databasePath);
    try {
      const userVersion = inspectDb.prepare('PRAGMA user_version').get() as { user_version: number };
      assert.equal(userVersion.user_version, 1, 'PRAGMA user_version must remain 1');
      const indexes = (inspectDb.prepare("SELECT name FROM sqlite_master WHERE type = 'index'").all() as { name: string }[])
        .map(r => r.name);
      for (const expectedIndex of ['q_events_source_height', 'q_events_workflow_order', 'q_events_receipt_digest', 'o_batches_scope_order', 'o_receipts_order']) {
        assert.ok(indexes.includes(expectedIndex), `missing SQLite index ${expectedIndex}`);
      }
      assert.ok(service.offchainStore!.getReconcileCheckpoint(), 'reconcile checkpoint must be persisted');
    } finally {
      inspectDb.close();
    }
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('live Anvil cross-language parity: SDK digests, Merkle proofs, anchorBatch, materialize, and registerSignedEvidence', async () => {
  const chain = await localChain(6);
  const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-anvil-'));
  try {
    const admin = chain.wallets[0]!;
    const signer = chain.wallets[1]!;
    const anchorActor = chain.wallets[2]!;
    const relayer = chain.wallets[3]!;
    const client = chain.client;

    const coreDeployment = await deployLocalCore(chain, { offchainAnchor: true });
    const { sdk, extensions, send } = coreDeployment;
    const { evidence } = coreDeployment.addresses;
    const offchainAnchor = coreDeployment.offchainAnchor!;
    const core = sdk.contracts(client);

    // Bootstrap app, subjects, permissions, disclosure policy, and rule package.
    const adminAuth = keccak256(toHex('auth.admin'));
    const signerAuth = keccak256(toHex('auth.signer'));
    const anchorAuth = keccak256(toHex('auth.anchor'));
    const roleAdmin = keccak256(toHex('role.admin'));

    await bootstrapLocalApp(chain, coreDeployment, {
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      adminRole: roleAdmin,
      adminAuthorityId: adminAuth,
      appUri: 'test:app',
      disclosureUri: 'ava://policy/1',
      packageUri: 'ava://pkg/1',
      subjects: [
        [admin.account.address, roleAdmin, adminAuth, 'test:admin'],
        [signer.account.address, ROLE_SIGNER, signerAuth, 'test:signer'],
        [anchorActor.account.address, ROLE_ANCHOR, anchorAuth, 'test:anchor'],
      ],
      permissions: [
        [ROLE_SIGNER, ACTION_ATTEST],
        [ROLE_SIGNER, ACTION_REGISTER_EVIDENCE],
        [ROLE_ANCHOR, ACTION_ANCHOR_BATCH],
      ],
    });

    // Verify extensions.verify() passes with offchainAnchor wired.
    await extensions.verify(client);

    // Start buildAvaService with enableOffchainReceipts against live Anvil.
    const service = await buildAvaService({
      client,
      sdk,
      extensions,
      databasePath: join(dir, 'anvil-service.sqlite'),
      token: TOKEN,
      enableOffchainReceipts: true,
    });
    try {
      const now = (await client.getBlock()).timestamp;
      const receiptDomain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: offchainAnchor };
      const r0Input = makeReceipt('live-0', {
        signer: signer.account.address, authorityId: signerAuth, subjectId: signerAuth,
        issuedAt: now, expiresAt: now + 3600n,
      });
      const r1Input = makeReceipt('live-1', {
        signer: signer.account.address, authorityId: signerAuth, subjectId: signerAuth,
        issuedAt: now, expiresAt: now + 3600n,
      });

      // Compare the SDK receipt digest to the deployed extension's digest.
      const onchainDigest0 = await extensions.offchainAnchor(client).read.receiptDigest([r0Input]);
      assert.equal(offchainReceiptHash(receiptDomain, r0Input), onchainDigest0);

      const signed0 = await signOffchainReceipt(
        { signTypedData: a => signer.signTypedData(a as Parameters<typeof signer.signTypedData>[0]) },
        receiptDomain,
        r0Input,
      );
      const signed1 = await signOffchainReceipt(
        { signTypedData: a => signer.signTypedData(a as Parameters<typeof signer.signTypedData>[0]) },
        receiptDomain,
        r1Input,
      );

      // The service prepares the batch. The anchor operator and relayer submit the on-chain transactions.
      for (const s of [signed0, signed1]) {
        const res = await service.app.inject({
          method: 'POST', url: '/v1/offchain/receipts',
          headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
          payload: { receipt: serializeSignedOffchainReceipt(s) },
        });
        assert.equal(res.statusCode, 200);
      }

      const prep = (await service.app.inject({
        method: 'POST', url: '/v1/offchain/batches/prepare',
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
        payload: {
          appId: APP_ID, workflowKey: WORKFLOW_KEY, packageId: '1',
          roleKey: ROLE_ANCHOR, authorityId: anchorAuth,
        },
      })).json() as { call: { to: Address; data: Hex } };

      await send(anchorActor, prep.call);
      await service.sync();

      const afterAnchor = (await service.app.inject({
        method: 'GET', url: `/v1/offchain/receipts?appId=${APP_ID}`,
        headers: { host: '127.0.0.1' },
      })).json().items as Array<{ digest: Hex; substrate: string; chainBatchId: string; merkleProof: Hex[] }>;
      const item0 = afterAnchor.find(i => i.digest.toLowerCase() === signed0.digest.toLowerCase())!;
      assert.equal(item0.substrate, 'anchored-receipt');
      assert.equal(item0.chainBatchId, '1');

      // A third-party relayer materializes the receipt on-chain.
      const matCall = extensions.materializeAnchoredReceipt(
        BigInt(item0.chainBatchId), r0Input, item0.merkleProof, signed0.signature,
      );
      await send(relayer, matCall);
      await service.sync();

      const matRecord = await extensions.materializedOffchainReceipt(client, 1n);
      assert.equal(matRecord.receiptDigest, signed0.digest);
      assert.equal(matRecord.signer.toLowerCase(), signer.account.address.toLowerCase());
      assert.equal(matRecord.materializedBy.toLowerCase(), relayer.account.address.toLowerCase());

      // Compare signed evidence digests and register the evidence in Core through a relayer.
      const evInput = {
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId: 1n,
        roleKey: ROLE_SIGNER,
        subjectId: signerAuth,
        commitment: keccak256(toHex('live.signed.ev.commit')),
        evidenceTypeHash: keccak256(toHex('live.signed.ev.type')),
        disclosurePolicyId: 1n,
        authorityId: signerAuth,
        uri: 'ava://live-signed-evidence/1',
      };
      const evDeadline = now + 3600n;
      const evNonce = keccak256(toHex('live.signed.ev.nonce'));
      const evDomain = { chainId: 31337, verifyingContract: evidence };
      const evRegistration = { ...evInput, signer: signer.account.address, deadline: evDeadline, nonce: evNonce };
      const onchainEvDigest = await core.evidence.read.signedEvidenceDigest([
        evInput, signer.account.address, evDeadline, evNonce,
      ]);
      assert.equal(signedEvidenceDigest(evDomain, evRegistration), onchainEvDigest);

      const evTyped = signedEvidenceTypedData(evDomain, evRegistration);
      const evSig = await signer.signTypedData(evTyped as Parameters<typeof signer.signTypedData>[0]);
      await send(relayer, sdk.registerSignedEvidence(evInput, signer.account.address, evDeadline, evNonce, evSig));

      const storedEv = await core.evidence.read.getEvidence([1n]);
      assert.equal(storedEv.registeredBy.toLowerCase(), signer.account.address.toLowerCase());
      assert.equal(storedEv.commitment, evInput.commitment);

      // Turn an assessment into a signed receipt, prepare the batch over HTTP, and verify receipt materialization on Anvil.
      await service.app.listen({ host: '127.0.0.1', port: 0 });
      const httpClient = new AvaServiceClient(service.app.listeningOrigin, TOKEN);
      const evaluator = new AvaDecisionEvaluator();
      const decisionProvider = openAIDecisionsProvider({
        create: async () => ({
          id: 'resp_live_anvil_1',
          model: 'gpt-6-luna',
          answers: [
            { type: 'predicate', name: 'eligible', probability: 0.94 },
            {
              type: 'choice',
              name: 'route',
              choice: 'auto_settle',
              confidence: 0.92,
              probabilities: [
                { value: 'auto_settle', probability: 0.92 },
                { value: 'manual_audit', probability: 0.08 },
              ],
            },
          ],
          usage: { input_tokens: 48, output_tokens: 0, total_tokens: 48 },
        }),
      });
      const assessed = await evaluator.evaluate(decisionProvider, {
        configurationId: 'live-anvil.decision.v1',
        systemInstructions: 'Apply AVA eligibility policy strictly.',
        input: { type: 'json', data: { itemId: 'ITEM-101', completedUnits: 60 } },
        questions: [
          { type: 'predicate', name: 'eligible', instructions: 'Deliverable completed in full?' },
          {
            type: 'choice',
            name: 'route',
            instructions: 'Select settlement route.',
            choices: [
              { value: 'auto_settle', description: 'Settle automatically' },
              { value: 'manual_audit', description: 'Escalate to committee' },
            ],
          },
        ],
        predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
        minimumConfidence: 0.8,
        minimumMargin: 0.2,
      });
      assert.equal(assessed.status, 'assessed');

      const latestNow = (await client.getBlock()).timestamp;
      const decisionL1 = prepareDecisionOffchainReceipt(assessed, {
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId: 1n,
        roleKey: ROLE_SIGNER,
        actionKey: ACTION_ATTEST,
        authorityId: signerAuth,
        signer: signer.account.address,
        subjectId: signerAuth,
        issuedAt: latestNow,
        expiresAt: latestNow + 3600n,
        uri: 'ipfs://live-anvil-decision-receipt-1',
      });
      const signedDecision = await signOffchainReceipt(
        { signTypedData: a => signer.signTypedData(a as Parameters<typeof signer.signTypedData>[0]) },
        receiptDomain,
        decisionL1,
      );
      const submitted = await httpClient.submitOffchainReceipt(serializeSignedOffchainReceipt(signedDecision));
      assert.equal(submitted.digest.toLowerCase(), signedDecision.digest.toLowerCase());
      assert.equal(submitted.substrate, 'signed-receipt');

      const preparedDecisionBatch = await httpClient.prepareOffchainBatch({
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId: 1n,
        roleKey: ROLE_ANCHOR,
        authorityId: anchorAuth,
      });
      await send(anchorActor, preparedDecisionBatch.call);
      await service.sync();

      const anchoredDecision = await httpClient.offchainReceipt(signedDecision.digest);
      assert.equal(anchoredDecision.substrate, 'anchored-receipt');
      assert.equal(anchoredDecision.chainBatchId, '2');
      assert.ok(Array.isArray(anchoredDecision.merkleProof));

      const decisionMatCall = extensions.materializeAnchoredReceipt(
        BigInt(anchoredDecision.chainBatchId!),
        decisionL1,
        anchoredDecision.merkleProof!,
        signedDecision.signature,
      );
      await send(relayer, decisionMatCall);
      await service.sync();

      const decisionMatRecord = await extensions.materializedOffchainReceipt(client, 2n);
      assert.equal(decisionMatRecord.receiptDigest, signedDecision.digest);
      assert.equal(decisionMatRecord.commitment, assessed.receiptHash);
      assert.equal(decisionMatRecord.scopeHash, assessed.receipt.questionsHash);
      assert.equal(decisionMatRecord.signer.toLowerCase(), signer.account.address.toLowerCase());
    } finally {
      await service.app.close();
    }
  } finally {
    await chain.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('AvaTransactions migrates legacy UNIQUE(sender, nonce), enforces fee-bump replacement, and resolves dual-hash race', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-tx-replace-'));
  const dbPath = join(dir, 'legacy-tx.sqlite');
  const target = '0x0000000000000000000000000000000000000020' as Address;
  const genesis = fakeBlock(0n);
  const block1 = fakeBlock(1n);

  // Create a legacy DB with the old UNIQUE(sender, nonce) constraint first.
  const seed = new DatabaseSync(dbPath);
  seed.exec(`
    CREATE TABLE t_meta (id TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE t_transactions (
      hash TEXT PRIMARY KEY, raw TEXT NOT NULL, sender TEXT NOT NULL,
      target TEXT NOT NULL, nonce TEXT NOT NULL, status TEXT NOT NULL,
      block_number TEXT, block_hash TEXT, confirmations INTEGER NOT NULL DEFAULT 0,
      error TEXT, updated_at TEXT NOT NULL, UNIQUE(sender, nonce)
    );
    CREATE TABLE t_keys (key TEXT PRIMARY KEY, hash TEXT NOT NULL);
  `);
  seed.close();

  const lowFeeRaw = await SIGNER.signTransaction({
    chainId: 31337, to: target, nonce: 0, gas: 21_000n,
    maxFeePerGas: 10n, maxPriorityFeePerGas: 2n, type: 'eip1559',
  });
  const sameFeeRaw = await SIGNER.signTransaction({
    chainId: 31337, to: target, nonce: 0, gas: 22_000n,
    maxFeePerGas: 10n, maxPriorityFeePerGas: 2n, type: 'eip1559',
  });
  const highFeeRaw = await SIGNER.signTransaction({
    chainId: 31337, to: target, nonce: 0, gas: 21_000n,
    maxFeePerGas: 20n, maxPriorityFeePerGas: 4n, type: 'eip1559',
  });
  const lowHash = keccak256(lowFeeRaw);
  const highHash = keccak256(highFeeRaw);

  let minedHash: Hex | undefined;
  const mockClient = {
    getChainId: async () => 31337,
    getCode: async () => '0x6001',
    getBlockNumber: async () => 1n,
    getBlock: async ({ blockNumber }: { blockNumber?: bigint }) =>
      blockNumber === 0n ? genesis : { ...block1, transactions: minedHash ? [minedHash] : [] },
    sendRawTransaction: async ({ serializedTransaction }: { serializedTransaction: Hex }) => keccak256(serializedTransaction),
    getTransaction: async ({ hash }: { hash: Hex }) => ({ hash }),
    getTransactionReceipt: async ({ hash }: { hash: Hex }) => {
      if (minedHash && hash.toLowerCase() === minedHash.toLowerCase()) {
        return { transactionHash: minedHash, blockNumber: 1n, blockHash: block1.hash, status: 'success',
          transactionIndex: 0, from: SIGNER.address, to: target };
      }
      throw new TransactionReceiptNotFoundError({ hash });
    },
  } as unknown as PublicClient;

  const relay = new AvaTransactions({ client: mockClient, databasePath: dbPath, allowedTargets: [target] });
  try {
    const first = await relay.submit('op-1', lowFeeRaw);
    assert.equal(first.hash, lowHash);
    assert.equal(first.status, 'pending');
    // Alias key sharing the exact original bytes.
    const alias = await relay.submit('op-1-alias', lowFeeRaw);
    assert.equal(alias.hash, lowHash);

    // Reject replacements with an unchanged fee or unchanged priority fee.
    await assert.rejects(() => relay.replace('op-1', sameFeeRaw), /strictly increase fee/);
    const flatTipRaw = await SIGNER.signTransaction({
      chainId: 31337, to: target, nonce: 0, gas: 21_000n,
      maxFeePerGas: 20n, maxPriorityFeePerGas: 2n, type: 'eip1559',
    });
    await assert.rejects(() => relay.replace('op-1', flatTipRaw), /strictly increase fee/);

    // A higher-fee replacement works after opening the legacy table.
    const replaced = await relay.replace('op-1', highFeeRaw);
    assert.equal(replaced.hash, highHash);
    assert.equal(replaced.status, 'pending');

    // Retrying with the active replacement bytes returns the same hash.
    const retried = await relay.replace('op-1', highFeeRaw);
    assert.equal(retried.hash, highHash);
    assert.equal(retried.status, 'pending');

    // An alias resolves to the active replacement for subsequent fee checks.
    const aliasBeforeMine = await relay.get('op-1-alias');
    assert.equal(aliasBeforeMine?.hash, highHash);
    await assert.rejects(() => relay.replace('op-1-alias', flatTipRaw), /strictly increase fee/);

    // When the original transaction mines first, both keys follow its canonical receipt.
    minedHash = lowHash;
    const settled = await relay.get('op-1');
    assert.equal(settled?.status, 'confirmed');
    assert.equal(settled?.hash, lowHash);
    const aliasSettled = await relay.get('op-1-alias');
    assert.equal(aliasSettled?.status, 'confirmed');
    assert.equal(aliasSettled?.hash, lowHash);

    // Replacing a mined transaction through either key returns a conflict.
    await assert.rejects(() => relay.replace('op-1', highFeeRaw), /already mined/);
    await assert.rejects(() => relay.replace('op-1-alias', highFeeRaw), /already mined/);
  } finally {
    relay.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('receipt and batch checks reject high-s signatures and invalid roots, refresh Merkle proofs and limit results', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-hardening-'));
  const databasePath = join(dir, 'service.sqlite');
  const addr = (n: number) => `0x${n.toString(16).padStart(40, '0')}` as Address;
  const ROLE_KEY = ROLE_SIGNER;
  const AUTHORITY_ID = keccak256(toHex('auth.signer'));
  const makeSignedReceipt = (domain: OffchainReceiptDomain, label: string, signer = SIGNER) =>
    signOffchainReceipt(
      { signTypedData: args => signer.signTypedData(args as Parameters<typeof signer.signTypedData>[0]) },
      domain,
      makeReceipt(label, { signer: signer.address }),
    );
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, idx) => [name, addr(idx + 1)]),
  ) as CoreAddresses;
  const anchorAddr = addr(101);
  const correctionsAddr = addr(102);
  const executionAddr = addr(103);
  const links: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications,
    IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority,
    RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence,
    DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel,
    REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: correctionsAddr,
    EXECUTION: executionAddr,
  };
  const b0 = fakeBlock(0n, 1_700_000_000n);
  const b1 = fakeBlock(1n, 1_700_000_012n);
  const b2 = fakeBlock(2n, 1_700_000_024n);
  const logsByHash = new Map<string, unknown[]>();
  let head = 1n;

  const client = {
    getChainId: async () => 31337,
    getBlockNumber: async () => head,
    getBlock: async ({ blockNumber, blockTag }: { blockNumber?: bigint; blockTag?: string }) => {
      const n = blockTag === 'latest' ? head : (blockNumber ?? head);
      return n === 0n ? b0 : n === 1n ? b1 : b2;
    },
    getCode: async ({ address }: { address: Address }) =>
      address.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6001',
    getLogs: async ({ blockHash }: { blockHash?: Hex }) =>
      blockHash ? (logsByHash.get(blockHash.toLowerCase()) ?? []) : [],
    readContract: async ({ functionName }: { functionName: string }) => {
      if (functionName === 'isAuthorisedSubject') return true;
      if (functionName === 'isReceiptRevoked') return false;
      if (functionName === 'materializedIdByDigest') return 0n;
      if (functionName === 'requireActiveSubjectReference') return undefined;
      if (functionName === 'getVerifiedPackageContext') {
        return {
          packageId: 1n,
          appId: APP_ID,
          workflowKey: WORKFLOW_KEY,
          version: 1n,
          compatibilityKey: zeroHash,
          authorityId: zeroHash,
        };
      }
      const target = links[functionName];
      if (target) return target;
      throw new Error(`Unexpected readContract ${functionName}`);
    },
    call: async (args: { to: Address; data: Hex }) => {
      const abiList: Abi[] = [...Object.values(avaAbis), correctionsAbi, executionAbi, offchainAnchorAbi];
      for (const abi of abiList) {
        let decoded: { functionName: string; args?: readonly unknown[] };
        try {
          decoded = decodeFunctionData({ abi, data: args.data });
        } catch { continue; }
        const result = await client.readContract({
          address: args.to,
          abi,
          functionName: decoded.functionName,
          args: decoded.args,
        } as Parameters<PublicClient['readContract']>[0]);
        return {
          data: result === undefined
            ? ('0x' as Hex)
            : encodeFunctionResult({ abi, functionName: decoded.functionName, result }),
        };
      }
      throw new Error(`Unexpected call to ${args.to}`);
    },
  } as unknown as PublicClient;

  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const service = await buildAvaService({
    client,
    sdk,
    databasePath,
    token: TOKEN,
    enableOffchainReceipts: true,
    offchainAnchorAddress: anchorAddr,
  });

  try {
    const domain = { chainId: 31337, verifyingContract: anchorAddr };
    const canonical = await makeSignedReceipt(domain, 'harden-1', SIGNER);
    // A high-s equivalent of the canonical signature returns 400 and leaves the digest available for valid submission.
    const secp256k1N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
    const r = canonical.signature.slice(2, 66);
    const s = BigInt(`0x${canonical.signature.slice(66, 130)}`);
    const v = Number.parseInt(canonical.signature.slice(130, 132), 16);
    const highSSig = `0x${r}${(secp256k1N - s).toString(16).padStart(64, '0')}${(v === 27 ? 28 : 27).toString(16).padStart(2, '0')}` as Hex;

    const malleableRes = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { receipt: serializeSignedOffchainReceipt({ ...canonical, signature: highSSig }) },
    });
    assert.equal(malleableRes.statusCode, 400);
    assert.equal(malleableRes.json().error, 'invalid_offchain_receipt');

    // The canonical low-s signature is accepted after rejection of its high-s equivalent.
    const okRes = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { receipt: serializeSignedOffchainReceipt(canonical) },
    });
    assert.equal(okRes.statusCode, 200);

    // Submit 5 more receipts so we have 6 total L1 receipts.
    const extras = await Promise.all(['h2', 'h3', 'h4', 'h5', 'h6'].map(l => makeSignedReceipt(domain, l, SIGNER)));
    for (const item of extras) {
      await service.offchainStore!.submit(item);
    }

    // prepareBatch rejects zeroHash roleKey/authorityId/appId/workflowKey, packageId 0n, and out-of-range maxReceipts.
    assert.throws(
      () => service.offchainStore!.prepareBatch({
        appId: APP_ID, workflowKey: WORKFLOW_KEY, packageId: 1n, roleKey: zeroHash, authorityId: AUTHORITY_ID,
      }),
      /non-zero bytes32/i,
    );
    assert.throws(
      () => service.offchainStore!.prepareBatch({
        appId: APP_ID, workflowKey: WORKFLOW_KEY, packageId: 1n, roleKey: ROLE_KEY, authorityId: zeroHash,
      }),
      /non-zero bytes32/i,
    );
    assert.throws(
      () => service.offchainStore!.prepareBatch({
        appId: APP_ID, workflowKey: WORKFLOW_KEY, packageId: 0n, roleKey: ROLE_KEY, authorityId: AUTHORITY_ID,
      }),
      /packageId/i,
    );
    for (const badMax of [0, 1001, 1.5, Number.NaN]) {
      assert.throws(
        () => service.offchainStore!.prepareBatch({
          appId: APP_ID, workflowKey: WORKFLOW_KEY, packageId: 1n, roleKey: ROLE_KEY, authorityId: AUTHORITY_ID, maxReceipts: badMax,
        }),
        /maxReceipts/i,
      );
    }
    const zeroRoleHttp = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/batches/prepare',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { appId: APP_ID, workflowKey: WORKFLOW_KEY, packageId: '1', roleKey: zeroHash, authorityId: AUTHORITY_ID },
    });
    assert.equal(zeroRoleHttp.statusCode, 400);

    // Warm the Merkle cache. Anchoring exposes chain batch 7, and a reorg clears the cached anchor.
    const prepared = service.offchainStore!.prepareBatch({
      appId: APP_ID, workflowKey: WORKFLOW_KEY, packageId: 1n, roleKey: ROLE_KEY, authorityId: AUTHORITY_ID, maxReceipts: 2,
    });
    const beforeAnchor = service.offchainStore!.get(prepared.digests[0]!)!;
    assert.equal(beforeAnchor.chainBatchId, undefined);
    assert.ok(beforeAnchor.merkleProof && beforeAnchor.merkleProof.length === 1);

    service.offchainStore!.markBatchAnchored({
      merkleRoot: prepared.merkleRoot,
      chainBatchId: 7n,
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      leafCount: 2,
    });
    const afterAnchor = service.offchainStore!.get(prepared.digests[0]!)!;
    assert.equal(afterAnchor.chainBatchId, '7', 'Merkle batch cache must invalidate on anchor so chainBatchId updates');

    service.offchainStore!.reconcileEvents([], { fullReset: true });
    const afterReset = service.offchainStore!.get(prepared.digests[0]!)!;
    assert.equal(afterReset.chainBatchId, undefined, 'Merkle batch cache must clear on fullReset reorg');

    // Releasing the batch clears the cached proof and returns the receipt to signed status.
    const released = service.offchainStore!.releasePreparedBatch(prepared.batchId);
    assert.equal(released.releasedCount, 2);
    assert.equal(service.offchainStore!.get(prepared.digests[0]!)?.merkleProof, undefined);

    // Emit 6 L2 chain events in block 2 so both L1 (6 receipts) and L2 (6 events) exceed limit=5.
    const reqEvent = avaAbis.requests.find(i => i.type === 'event' && i.name === 'RequestCreated')!;
    head = 2n;
    logsByHash.set(b2.hash.toLowerCase(), Array.from({ length: 6 }, (_, i) => ({
      address: addresses.requests,
      topics: encodeEventTopics({
        abi: [reqEvent],
        eventName: 'RequestCreated',
        args: { requestId: BigInt(i + 1), recognisedStateId: 1n, appId: APP_ID },
      }),
      data: encodeAbiParameters([{ type: 'address' }], [SIGNER.address]),
      blockNumber: 2n,
      blockHash: b2.hash,
      transactionHash: `0x${(i + 10).toString(16).padStart(64, '0')}`,
      transactionIndex: i,
      logIndex: i,
      removed: false,
    })));
    await service.sync();

    const unifiedRes = await service.app.inject({
      method: 'GET',
      url: `/v1/projections/unified?appId=${APP_ID}&limit=5`,
      headers: { host: '127.0.0.1' },
    });
    assert.equal(unifiedRes.statusCode, 200);
    const items = unifiedRes.json().items as Array<{ kind: string }>;
    assert.equal(items.length, 5, 'unified projection must strictly respect limit');
    assert.equal(items.filter(i => i.kind === 'offchain-receipt').length, 3, 'balanced L1 split ceil(5/2)=3');
    assert.equal(items.filter(i => i.kind === 'chain-event').length, 2, 'balanced L2 split floor(5/2)=2');
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('AvaTransactions enforces >=10% EIP-1559 replacement fee bump, rejects 0->0, and keeps SQLite untouched on rejection', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-tx-bump-'));
  const dbPath = join(dir, 'tx-bump.sqlite');
  const target = '0x0000000000000000000000000000000000000020' as Address;
  const genesis = fakeBlock(0n);
  const block1 = fakeBlock(1n);

  const mockClient = {
    getChainId: async () => 31337,
    getCode: async () => '0x6001',
    getBlockNumber: async () => 1n,
    getBlock: async ({ blockNumber }: { blockNumber?: bigint }) => (blockNumber === 0n ? genesis : block1),
    sendRawTransaction: async ({ serializedTransaction }: { serializedTransaction: Hex }) => keccak256(serializedTransaction),
    getTransaction: async ({ hash }: { hash: Hex }) => ({ hash }),
    getTransactionReceipt: async ({ hash }: { hash: Hex }) => {
      throw new TransactionReceiptNotFoundError({ hash });
    },
  } as unknown as PublicClient;

  // Validate constructor bounds for minReplacementBumpPercent.
  for (const invalidBump of [-1, 1001, 10.5, Number.NaN]) {
    assert.throws(
      () => new AvaTransactions({
        client: mockClient,
        databasePath: dbPath,
        allowedTargets: [target],
        minReplacementBumpPercent: invalidBump,
      }),
      /minReplacementBumpPercent/,
    );
  }

  const relay = new AvaTransactions({ client: mockClient, databasePath: dbPath, allowedTargets: [target] });
  try {
    const signEip1559 = (nonce: number, maxFeePerGas: bigint, maxPriorityFeePerGas: bigint, gas = 21_000n) =>
      SIGNER.signTransaction({
        chainId: 31337, to: target, nonce, gas, maxFeePerGas, maxPriorityFeePerGas, type: 'eip1559',
      });

    // Reject each replacement when either fee component rises by less than 10%. The original database record stays intact.
    const baseRaw = await signEip1559(0, 100n, 20n);
    const baseHash = keccak256(baseRaw);
    await relay.submit('bump-100', baseRaw);

    const subMaxRaw = await signEip1559(0, 109n, 22n);
    const subTipRaw = await signEip1559(0, 110n, 21n);
    const subBothRaw = await signEip1559(0, 109n, 21n);
    await assert.rejects(() => relay.replace('bump-100', subMaxRaw), /strictly increase fee/);
    await assert.rejects(() => relay.replace('bump-100', subTipRaw), /strictly increase fee/);
    await assert.rejects(() => relay.replace('bump-100', subBothRaw), /strictly increase fee/);

    // Verify SQLite table remains untouched after all three sub-10% rejections.
    const inspectDb = new DatabaseSync(dbPath);
    try {
      const txCount = (inspectDb.prepare('SELECT COUNT(*) AS n FROM t_transactions').get() as { n: number }).n;
      const keyRow = inspectDb.prepare('SELECT hash FROM t_keys WHERE key = ?').get('bump-100') as { hash: string };
      assert.equal(txCount, 1, 'rejected replacements must not insert rows into t_transactions');
      assert.equal(keyRow.hash, baseHash, 'rejected replacements must not rebind t_keys');
    } finally {
      inspectDb.close();
    }

    // The relay accepts exact 10% increases in max fee and priority fee.
    const exact10Raw = await signEip1559(0, 110n, 22n);
    const replaced10 = await relay.replace('bump-100', exact10Raw);
    assert.equal(replaced10.hash, keccak256(exact10Raw));

    // A zero-fee transaction still requires a fee increase for replacement.
    const zeroRaw = await signEip1559(1, 0n, 0n, 21_000n);
    const zeroDupRaw = await signEip1559(1, 0n, 0n, 22_000n);
    const oneWeiRaw = await signEip1559(1, 1n, 1n, 21_000n);
    await relay.submit('bump-zero', zeroRaw);
    await assert.rejects(() => relay.replace('bump-zero', zeroDupRaw), /strictly increase fee/);
    const replacedZero = await relay.replace('bump-zero', oneWeiRaw);
    assert.equal(replacedZero.hash, keccak256(oneWeiRaw));
  } finally {
    relay.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('batch release clears links on revoked receipts so a reorg can return them to the signed queue', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-release-revoked-'));
  const dbPath = join(dir, 'offchain.sqlite');
  const authorityAddr = '0x0000000000000000000000000000000000000003' as Address;
  const anchorAddr = '0x000000000000000000000000000000000000000c' as Address;
  const b1 = fakeBlock(1n);
  const mockClient = {
    getChainId: async () => 31337,
    getBlockNumber: async () => 1n,
    getBlock: async () => b1,
    getCode: async () => '0x',
    readContract: async ({ functionName }: { functionName: string }) => {
      if (functionName === 'isAuthorisedSubject') return true;
      if (functionName === 'isReceiptRevoked') return false;
      if (functionName === 'materializedIdByDigest') return 0n;
      throw new Error(`Unexpected readContract ${functionName}`);
    },
    call: async (args: { to: Address; data: Hex }) => {
      for (const abi of [avaAbis.authority, offchainAnchorAbi] as Abi[]) {
        let decoded: { functionName: string; args?: readonly unknown[] };
        try {
          decoded = decodeFunctionData({ abi, data: args.data });
        } catch { continue; }
        const result = await mockClient.readContract({
          address: args.to,
          abi,
          functionName: decoded.functionName,
          args: decoded.args,
        } as Parameters<PublicClient['readContract']>[0]);
        return { data: encodeFunctionResult({ abi, functionName: decoded.functionName, result }) };
      }
      throw new Error(`Unexpected call to ${args.to}`);
    },
  } as unknown as PublicClient;

  const store = new AvaOffchainStore({
    client: mockClient,
    databasePath: dbPath,
    chainId: 31337,
    authorityMatrixAddress: authorityAddr,
    anchorAddress: anchorAddr,
  });
  try {
    const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };
    const signWith = (r: OffchainReceipt) => signOffchainReceipt(
      { signTypedData: a => SIGNER.signTypedData(a as Parameters<typeof SIGNER.signTypedData>[0]) },
      domain,
      r,
    );
    const rRevoked = await signWith(makeReceipt('release-revoked-1'));
    const rKept = await signWith(makeReceipt('release-revoked-2'));
    await store.submit(rRevoked);
    await store.submit(rKept);

    const prepared = store.prepareBatch({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_ANCHOR,
      authorityId: keccak256(toHex('auth.anchor')),
    });
    assert.equal(prepared.leafCount, 2);
    assert.equal(store.get(rRevoked.digest)?.batchId, prepared.batchId);

    // Revoke rRevoked while it belongs to the prepared (unanchored) batch.
    store.markReceiptRevoked(rRevoked.digest, { appId: APP_ID, actor: SIGNER.address });
    assert.equal(store.get(rRevoked.digest)?.substrate, 'revoked');

    // Release the prepared batch: only rKept counts as returned to 'signed', while rRevoked's dangling batch_id is cleared.
    const released = store.releasePreparedBatch(prepared.batchId);
    assert.equal(released.releasedCount, 1);

    const afterRelease = store.get(rRevoked.digest)!;
    assert.equal(afterRelease.substrate, 'revoked');
    assert.equal(afterRelease.batchId, undefined);
    assert.equal(afterRelease.merkleRoot, undefined);
    assert.equal(afterRelease.merkleProof, undefined);

    // Replaying after a reorg returns the receipt to signed status and clears its deleted batch reference.
    store.reconcileEvents([], { fullReset: true });
    const afterReorg = store.get(rRevoked.digest)!;
    assert.equal(afterReorg.substrate, 'signed-receipt');
    assert.equal(afterReorg.batchId, undefined);

    // Both receipts can enter a new batch.
    const rebatched = store.prepareBatch({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_ANCHOR,
      authorityId: keccak256(toHex('auth.anchor')),
    });
    assert.equal(rebatched.leafCount, 2);
    assert.ok(rebatched.digests.includes(rRevoked.digest.toLowerCase() as Hex));
    const finalReceipt = store.get(rRevoked.digest)!;
    assert.equal(finalReceipt.substrate, 'batched-receipt');
    assert.equal(finalReceipt.batchId, rebatched.batchId);
    assert.equal(verifyReceiptMerkleProof(finalReceipt.digest, finalReceipt.merkleProof!, finalReceipt.merkleRoot!), true);
  } finally {
    store.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('AvaOffchainStore reads authoritative chainBatchId across instances sharing one WAL database', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-wal-cache-'));
  const dbPath = join(dir, 'offchain.sqlite');
  const authorityAddr = '0x00000000000000000000000000000000000000a1' as Address;
  const anchorAddr = '0x00000000000000000000000000000000000000a2' as Address;
  const blockHash = `0x${'22'.repeat(32)}` as Hex;
  const mockClient = {
    getChainId: async () => 31337,
    getBlock: async () => ({ number: 1n, hash: blockHash, timestamp: 1_700_000_000n }),
    call: async (args: { to: Address; data: Hex }) => {
      if (args.to.toLowerCase() === authorityAddr.toLowerCase()) {
        const abi = avaAbis.authority;
        const decoded = decodeFunctionData({ abi, data: args.data });
        const result = decoded.functionName === 'isAuthorisedSubject' ? true : undefined;
        return { data: encodeFunctionResult({ abi, functionName: decoded.functionName, result }) };
      }
      if (args.to.toLowerCase() === anchorAddr.toLowerCase()) {
        const abi = offchainAnchorAbi;
        const decoded = decodeFunctionData({ abi, data: args.data });
        const result = decoded.functionName === 'isReceiptRevoked' ? false : 0n;
        return { data: encodeFunctionResult({ abi, functionName: decoded.functionName, result }) };
      }
      throw new Error(`Unexpected call to ${args.to}`);
    },
  } as unknown as PublicClient;

  const opts = {
    client: mockClient,
    databasePath: dbPath,
    chainId: 31337,
    authorityMatrixAddress: authorityAddr,
    anchorAddress: anchorAddr,
  };
  const storeA = new AvaOffchainStore(opts);
  const storeB = new AvaOffchainStore(opts);
  try {
    const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };
    const receipt = await signOffchainReceipt(
      { signTypedData: a => SIGNER.signTypedData(a as Parameters<typeof SIGNER.signTypedData>[0]) },
      domain,
      makeReceipt('cross-instance-chain-batch-id'),
    );
    await storeA.submit(receipt);
    const prepared = storeA.prepareBatch({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_ANCHOR,
      authorityId: keccak256(toHex('auth.anchor')),
    });
    // Warm storeA's Merkle cache before storeB anchors the batch.
    assert.equal(storeA.get(receipt.digest)?.substrate, 'batched-receipt');
    assert.equal(storeA.get(receipt.digest)?.chainBatchId, undefined);

    storeB.markBatchAnchored({
      merkleRoot: prepared.merkleRoot,
      chainBatchId: 99n,
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      leafCount: prepared.leafCount,
    });
    assert.equal(storeA.get(receipt.digest)?.substrate, 'anchored-receipt');
    assert.equal(storeA.get(receipt.digest)?.chainBatchId, '99');
    assert.equal(storeA.listPage({ appId: APP_ID }).items[0]?.chainBatchId, '99');

    storeB.reconcileEvents([], { fullReset: true });
    assert.equal(storeA.get(receipt.digest)?.substrate, 'batched-receipt');
    assert.equal(storeA.get(receipt.digest)?.chainBatchId, undefined);
    assert.equal(storeA.listPage({ appId: APP_ID }).items[0]?.chainBatchId, undefined);
  } finally {
    storeA.close();
    storeB.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('AvaOffchainStore.submit skips redundant checkpoint RPCs for ERC-1271, ERC-6492, and invalid EOA receipts while still catching reorgs', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-rpc-budget-'));
  const dbPath = join(dir, 'offchain.sqlite');
  const authorityAddr = '0x00000000000000000000000000000000000000a1' as Address;
  const anchorAddr = '0x00000000000000000000000000000000000000a2' as Address;
  const smartWallet = '0x000000000000000000000000000000000000b101' as Address;
  const erc6492Sig = `0x${'cd'.repeat(40)}${'6492'.repeat(16)}` as Hex;
  const b2 = fakeBlock(2n);
  const b2Fork = fakeBlock(2n, 1_700_000_000n, 'reorg');
  let activeBlock = b2;
  let getBlockCalls = 0;
  let getCodeCalls = 0;
  let walletCallCalls = 0;
  let triggerReorgOnVerify = false;

  const mockClient = {
    getChainId: async () => 31337,
    getBlock: async ({ blockTag }: { blockTag?: string }) => {
      getBlockCalls += 1;
      return blockTag === 'latest' ? b2 : activeBlock;
    },
    getCode: async ({ address }: { address: Address }) => {
      getCodeCalls += 1;
      return address.toLowerCase() === smartWallet.toLowerCase() ? '0x6001' : '0x';
    },
    call: async (args: { to: Address; data: Hex }) => {
      if (args.to.toLowerCase() === authorityAddr.toLowerCase()) {
        const decoded = decodeFunctionData({ abi: avaAbis.authority, data: args.data });
        return { data: encodeFunctionResult({ abi: avaAbis.authority, functionName: decoded.functionName, result: true }) };
      }
      if (args.to.toLowerCase() === anchorAddr.toLowerCase()) {
        const decoded = decodeFunctionData({ abi: offchainAnchorAbi, data: args.data });
        const result = decoded.functionName === 'isReceiptRevoked' ? false : 0n;
        return { data: encodeFunctionResult({ abi: offchainAnchorAbi, functionName: decoded.functionName, result }) };
      }
      throw new Error(`Unexpected call to ${args.to}`);
    },
    request: async ({ method, params }: { method: string; params?: readonly unknown[] }) => {
      if (method === 'eth_call' && Array.isArray(params) && params[0] && typeof params[0] === 'object') {
        const req = params[0] as { to?: Address; data: Hex };
        walletCallCalls += 1;
        if (triggerReorgOnVerify) activeBlock = b2Fork;
        if (req.to?.toLowerCase() === smartWallet.toLowerCase()) {
          return `0x1626ba7e${'0'.repeat(56)}`;
        }
        if (!req.to) return '0x01';
      }
      throw new Error(`Unexpected request ${method}`);
    },
  } as unknown as PublicClient;

  const store = new AvaOffchainStore({
    client: mockClient,
    databasePath: dbPath,
    chainId: 31337,
    authorityMatrixAddress: authorityAddr,
    anchorAddress: anchorAddr,
  });
  try {
    const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };

    // 0. Valid 65-byte EOA receipt uses 2 getBlock calls and 0 getCode / wallet eth_call RPCs.
    const validEoa = await signOffchainReceipt(
      { signTypedData: a => SIGNER.signTypedData(a as Parameters<typeof SIGNER.signTypedData>[0]) },
      domain,
      makeReceipt('valid-eoa-budget', { signer: SIGNER.address }),
    );
    getBlockCalls = 0;
    getCodeCalls = 0;
    walletCallCalls = 0;
    await store.submit(validEoa);
    assert.equal(getBlockCalls, 2, 'valid EOA submit must use only 2 getBlock calls');
    assert.equal(getCodeCalls, 0, 'valid EOA submit must not call getCode');
    assert.equal(walletCallCalls, 0, 'valid EOA submit must not call wallet eth_call');

    // High-s malleable equivalent of a valid 65-byte EOA signature is rejected with 2 getBlock calls.
    const secp256k1N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
    const highEoa = await signOffchainReceipt(
      { signTypedData: a => SIGNER.signTypedData(a as Parameters<typeof SIGNER.signTypedData>[0]) },
      domain,
      makeReceipt('high-s-eoa-budget', { signer: SIGNER.address }),
    );
    const rPart = highEoa.signature.slice(2, 66);
    const sVal = BigInt(`0x${highEoa.signature.slice(66, 130)}`);
    const vVal = Number.parseInt(highEoa.signature.slice(130, 132), 16);
    const highSSig = `0x${rPart}${(secp256k1N - sVal).toString(16).padStart(64, '0')}${(vVal === 27 ? 28 : 27).toString(16).padStart(2, '0')}` as Hex;
    getBlockCalls = 0;
    await assert.rejects(() => store.submit({ ...highEoa, signature: highSSig }), /signature is invalid/i);
    assert.equal(getBlockCalls, 2, 'high-s EOA submit must not make redundant assertCanonicalCheckpoint RPCs');

    // 1. ERC-1271 receipt uses exactly 2 getBlock calls (latest + trailing confirmCanonicalSnapshot).
    const r1271 = makeReceipt('erc1271-budget', { signer: smartWallet });
    const d1271 = offchainReceiptHash(domain, r1271);
    getBlockCalls = 0;
    await store.submit({ domain, receipt: r1271, digest: d1271, signature: '0x1234' });
    assert.equal(getBlockCalls, 2, 'ERC-1271 submit must not make redundant assertCanonicalCheckpoint RPCs');

    // 2. ERC-6492 counterfactual receipt also uses exactly 2 getBlock calls.
    const r6492 = makeReceipt('erc6492-budget', { signer: smartWallet });
    const d6492 = offchainReceiptHash(domain, r6492);
    getBlockCalls = 0;
    await store.submit({ domain, receipt: r6492, digest: d6492, signature: erc6492Sig }, { allowCounterfactualErc6492: true });
    assert.equal(getBlockCalls, 2, 'ERC-6492 submit must not make redundant assertCanonicalCheckpoint RPCs');

    // 3. Invalid 65-byte EOA signature also uses only 2 getBlock calls.
    const wrongSigned = await signOffchainReceipt(
      { signTypedData: a => OTHER_SIGNER.signTypedData(a as Parameters<typeof OTHER_SIGNER.signTypedData>[0]) },
      domain,
      makeReceipt('bad-eoa-budget', { signer: SIGNER.address }),
    );
    getBlockCalls = 0;
    await assert.rejects(() => store.submit(wrongSigned), /signature is invalid/i);
    assert.equal(getBlockCalls, 2, 'invalid EOA submit must not make redundant assertCanonicalCheckpoint RPCs');

    // Conflicting timestamp between latest and trailing height read rejects with AvaReadError without storing, then succeeds once consistent.
    const rTimeDrift = makeReceipt('erc1271-time-drift', {
      signer: smartWallet, expiresAt: b2.timestamp + 1n,
    });
    const dTimeDrift = offchainReceiptHash(domain, rTimeDrift);
    const timeDriftInput = { domain, receipt: rTimeDrift, digest: dTimeDrift, signature: '0x1234' as Hex };
    activeBlock = { ...b2, timestamp: b2.timestamp + 2n };
    getBlockCalls = 0;
    await assert.rejects(
      () => store.submit(timeDriftInput),
      (e: unknown) => e instanceof Error && e.name === 'AvaReadError',
    );
    assert.equal(getBlockCalls, 2);
    assert.equal(store.get(dTimeDrift), undefined);

    activeBlock = b2;
    getBlockCalls = 0;
    await store.submit(timeDriftInput);
    assert.equal(getBlockCalls, 2);
    assert.ok(store.get(dTimeDrift));

    // 4. Reorg during ERC-1271 verification fails closed with CanonicalSnapshotChanged and inserts no row.
    const rReorg = makeReceipt('erc1271-reorg', { signer: smartWallet });
    const dReorg = offchainReceiptHash(domain, rReorg);
    triggerReorgOnVerify = true;
    activeBlock = b2;
    await assert.rejects(
      () => store.submit({ domain, receipt: rReorg, digest: dReorg, signature: '0x1234' }),
      (error: unknown) => error instanceof Error && error.name === 'CanonicalSnapshotChanged',
    );
    assert.equal(store.get(dReorg), undefined);
  } finally {
    store.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('AvaOffchainStore enforces uri and signature length bounds on both object and string envelopes', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-bounds-'));
  const dbPath = join(dir, 'offchain.sqlite');
  const authorityAddr = '0x00000000000000000000000000000000000000a1' as Address;
  const anchorAddr = '0x00000000000000000000000000000000000000a2' as Address;
  let rpcCalled = false;
  const mockClient = {
    getChainId: async () => { rpcCalled = true; return 31337; },
    getBlock: async () => { rpcCalled = true; return fakeBlock(1n); },
    call: async () => { rpcCalled = true; throw new Error('unexpected rpc'); },
  } as unknown as PublicClient;

  const store = new AvaOffchainStore({
    client: mockClient,
    databasePath: dbPath,
    chainId: 31337,
    authorityMatrixAddress: authorityAddr,
    anchorAddress: anchorAddr,
  });
  try {
    const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };
    const overUriReceipt = makeReceipt('over-uri', { uri: `ava://${'a'.repeat(2043)}` });
    const overUriDigest = offchainReceiptHash(domain, overUriReceipt);
    await assert.rejects(
      () => store.submit({ domain, receipt: overUriReceipt, digest: overUriDigest, signature: '0x1234' }),
      OffchainReceiptValidationError,
    );
    await assert.rejects(
      () => store.submit(serializeSignedOffchainReceipt({
        domain, receipt: overUriReceipt, digest: overUriDigest, signature: '0x1234',
      })),
      OffchainReceiptValidationError,
    );

    const normalReceipt = makeReceipt('over-sig');
    const normalDigest = offchainReceiptHash(domain, normalReceipt);
    const overSig = `0x${'ab'.repeat(32_769)}` as Hex; // length 65_540 > 65_538
    await assert.rejects(
      () => store.submit({ domain, receipt: normalReceipt, digest: normalDigest, signature: overSig }),
      OffchainReceiptValidationError,
    );
    await assert.rejects(
      () => store.submit(serializeSignedOffchainReceipt({
        domain, receipt: normalReceipt, digest: normalDigest, signature: overSig,
      })),
      OffchainReceiptValidationError,
    );
    assert.equal(rpcCalled, false, 'oversized uri/signature must reject before any RPC call');
  } finally {
    store.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('post-submit offchain reconciliation failure marks checkpoint dirty and replays on next sync', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-postsubmit-dirty-'));
  const databasePath = join(dir, 'service.sqlite');
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, i) => [name, `0x${(i + 1).toString(16).padStart(40, '0')}`]),
  ) as CoreAddresses;
  const correctionAddr = '0x000000000000000000000000000000000000000a' as Address;
  const executionAddr = '0x000000000000000000000000000000000000000b' as Address;
  const anchorAddr = '0x000000000000000000000000000000000000000c' as Address;
  const links: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications,
    IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority,
    RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence,
    DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel,
    REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: correctionAddr,
    EXECUTION: executionAddr,
  };
  const revEvent = offchainAnchorAbi.find(e => e.type === 'event' && e.name === 'OffchainReceiptRevoked')!;
  let head = 2n;
  let verifyAtBlock1 = false;
  const logsByBlockHash = new Map<string, unknown[]>();
  const client = {
    getChainId: async () => 31337,
    getBlockNumber: async () => head,
    getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) =>
      fakeBlock(args.blockTag === 'latest' && verifyAtBlock1 ? 1n : (args.blockNumber ?? head)),
    getCode: async (args: { address: Address }) =>
      args.address.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6001',
    getLogs: async (args: { blockHash?: Hex }) => logsByBlockHash.get((args.blockHash ?? '').toLowerCase()) ?? [],
    readContract: async (args: { functionName: string }) => {
      if (args.functionName === 'isAuthorisedSubject') return true;
      if (args.functionName === 'isReceiptRevoked') return false;
      if (args.functionName === 'materializedIdByDigest') return 0n;
      if (args.functionName === 'requireActiveSubjectReference') return undefined;
      if (args.functionName === 'getVerifiedPackageContext') {
        return { packageId: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY, version: 1n, compatibilityKey: zeroHash, authorityId: zeroHash };
      }
      const target = links[args.functionName];
      if (!target) throw new Error(`Unexpected readContract ${args.functionName}`);
      return target;
    },
    call: async (args: { to: Address; data: Hex }) => {
      for (const abi of [...Object.values(avaAbis), correctionsAbi, executionAbi, offchainAnchorAbi] as Abi[]) {
        let decoded: { functionName: string; args?: readonly unknown[] };
        try { decoded = decodeFunctionData({ abi, data: args.data }); } catch { continue; }
        const result = await client.readContract({ address: args.to, abi, functionName: decoded.functionName, args: decoded.args } as Parameters<PublicClient['readContract']>[0]);
        return { data: result === undefined ? ('0x' as Hex) : encodeFunctionResult({ abi, functionName: decoded.functionName, result }) };
      }
      throw new Error(`Unexpected call to ${args.to}`);
    },
  } as unknown as PublicClient;

  const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };
  const signed = await signOffchainReceipt(
    { signTypedData: a => SIGNER.signTypedData(a as Parameters<typeof SIGNER.signTypedData>[0]) },
    domain,
    makeReceipt('post-submit-dirty'),
  );
  const b2 = fakeBlock(2n);
  logsByBlockHash.set(b2.hash.toLowerCase(), [{
    address: anchorAddr,
    topics: encodeEventTopics({
      abi: [revEvent],
      eventName: 'OffchainReceiptRevoked',
      args: { appId: APP_ID, receiptDigest: signed.digest, actor: SIGNER.address },
    }),
    data: encodeAbiParameters([{ type: 'bytes32' }], [keccak256(toHex('reason'))]),
    blockNumber: 2n,
    blockHash: b2.hash,
    transactionHash: `0x${'c1'.repeat(32)}`,
    transactionIndex: 0,
    logIndex: 0,
    removed: false,
  }]);

  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const service = await buildAvaService({
    client,
    sdk,
    extensions: new AvaExtensions(sdk, { offchainAnchor: anchorAddr }),
    databasePath,
    token: TOKEN,
    enableOffchainReceipts: true,
  });
  try {
    assert.ok(service.offchainStore!.getReconcileCheckpoint());
    const originalReconcile = service.offchainStore!.reconcileEvents.bind(service.offchainStore!);
    service.offchainStore!.reconcileEvents = () => {
      throw new Error('simulated SQLITE_BUSY');
    };
    verifyAtBlock1 = true;
    const failedRes = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { receipt: serializeSignedOffchainReceipt(signed) },
    });
    verifyAtBlock1 = false;
    assert.equal(failedRes.statusCode, 503);
    assert.equal(service.offchainStore!.getReconcileCheckpoint(), undefined, 'failed post-submit reconcile must clear checkpoint');
    assert.equal(service.offchainStore!.get(signed.digest)?.substrate, 'signed-receipt');

    service.offchainStore!.reconcileEvents = originalReconcile;
    await service.sync();
    assert.equal(service.offchainStore!.get(signed.digest)?.substrate, 'revoked', 'next sync must replay and revoke receipt');
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('service.sync rejects immediately once app.close begins so shutdown cannot race closeStores', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-service-close-race-'));
  const databasePath = join(dir, 'service.sqlite');
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, i) => [name, `0x${(i + 1).toString(16).padStart(40, '0')}`]),
  ) as CoreAddresses;
  const correctionAddr = '0x000000000000000000000000000000000000000a' as Address;
  const executionAddr = '0x000000000000000000000000000000000000000b' as Address;
  const links: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications,
    IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority,
    RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence,
    DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel,
    REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: correctionAddr,
    EXECUTION: executionAddr,
  };
  let blockNumberGate: Promise<void> | undefined;
  let releaseGate: (() => void) | undefined;
  let enteredGate: (() => void) | undefined;
  let gateEntered: Promise<void> | undefined;
  const client = {
    getChainId: async () => 31337,
    getBlockNumber: async () => {
      if (blockNumberGate) {
        enteredGate?.();
        await blockNumberGate;
      }
      return 1n;
    },
    getBlock: async (args: { blockNumber?: bigint }) => fakeBlock(args.blockNumber ?? 1n),
    getCode: async () => '0x6001',
    getLogs: async () => [],
    readContract: async (args: { functionName: string }) => {
      const target = links[args.functionName];
      if (!target) throw new Error(`Unexpected readContract ${args.functionName}`);
      return target;
    },
    call: async (args: { to: Address; data: Hex }) => {
      for (const abi of [...Object.values(avaAbis), correctionsAbi, executionAbi] as Abi[]) {
        let decoded: { functionName: string; args?: readonly unknown[] };
        try { decoded = decodeFunctionData({ abi, data: args.data }); } catch { continue; }
        const result = await client.readContract({
          address: args.to,
          abi,
          functionName: decoded.functionName,
          args: decoded.args,
        } as Parameters<PublicClient['readContract']>[0]);
        return { data: result === undefined ? ('0x' as Hex) : encodeFunctionResult({ abi, functionName: decoded.functionName, result }) };
      }
      throw new Error(`Unexpected call to ${args.to}`);
    },
  } as unknown as PublicClient;

  const service = await buildAvaService({
    client,
    sdk: new AvaSdk({ chainId: 31337, addresses }),
    databasePath,
    token: TOKEN,
  });
  try {
    gateEntered = new Promise<void>(resolve => { enteredGate = resolve; });
    blockNumberGate = new Promise<void>(resolve => { releaseGate = resolve; });
    const inFlightSync = service.sync();
    await gateEntered;

    const closePromise = service.app.close();
    await new Promise(resolve => setTimeout(resolve, 10));
    await assert.rejects(() => service.sync(), WorkQueueCancelledError);

    releaseGate?.();
    await inFlightSync;
    await closePromise;
    await service.app.close(); // idempotent closeStores
  } finally {
    releaseGate?.();
    await rm(dir, { recursive: true, force: true });
  }
});

test('AvaOffchainStore.submit rejects a wrong-chain RPC client concurrently with snapshot fetch', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-wrong-chain-'));
  const databasePath = join(dir, 'offchain.sqlite');
  const authorityAddr = '0x00000000000000000000000000000000000000a1' as Address;
  const anchorAddr = '0x00000000000000000000000000000000000000a2' as Address;
  const b1 = fakeBlock(1n);
  let chainIdCalls = 0;
  const wrongChainClient = {
    getChainId: async () => {
      chainIdCalls += 1;
      return 1; // Mismatch vs configured chainId 31337
    },
    getBlock: async () => b1,
    call: async (args: { to: Address; data: Hex }) => {
      if (args.to.toLowerCase() === authorityAddr.toLowerCase()) {
        const decoded = decodeFunctionData({ abi: avaAbis.authority, data: args.data });
        return { data: encodeFunctionResult({ abi: avaAbis.authority, functionName: decoded.functionName, result: true }) };
      }
      if (args.to.toLowerCase() === anchorAddr.toLowerCase()) {
        const decoded = decodeFunctionData({ abi: offchainAnchorAbi, data: args.data });
        const result = decoded.functionName === 'isReceiptRevoked' ? false : 0n;
        return { data: encodeFunctionResult({ abi: offchainAnchorAbi, functionName: decoded.functionName, result }) };
      }
      throw new Error(`Unexpected call to ${args.to}`);
    },
  } as unknown as PublicClient;

  const store = new AvaOffchainStore({
    client: wrongChainClient,
    databasePath,
    chainId: 31337,
    authorityMatrixAddress: authorityAddr,
    anchorAddress: anchorAddr,
  });
  try {
    const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };
    const signed = await signOffchainReceipt(
      { signTypedData: a => SIGNER.signTypedData(a as Parameters<typeof SIGNER.signTypedData>[0]) },
      domain,
      makeReceipt('wrong-chain-reject'),
    );
    await assert.rejects(
      () => store.submit(signed),
      (err: unknown) => err instanceof Error && err.name === 'AvaReadError',
    );
    assert.equal(chainIdCalls, 1);
    assert.equal(store.get(signed.digest), undefined);
  } finally {
    store.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('POST /v1/offchain/batches/prepare reconciles an already-indexed OffchainBatchAnchored event immediately', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-reprepare-anchored-'));
  const databasePath = join(dir, 'service.sqlite');
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, i) => [name, `0x${(i + 1).toString(16).padStart(40, '0')}`]),
  ) as CoreAddresses;
  const correctionAddr = '0x000000000000000000000000000000000000000a' as Address;
  const executionAddr = '0x000000000000000000000000000000000000000b' as Address;
  const anchorAddr = '0x000000000000000000000000000000000000000c' as Address;
  const links: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications,
    IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority,
    RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence,
    DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel,
    REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: correctionAddr,
    EXECUTION: executionAddr,
  };
  const anchoredEvent = offchainAnchorAbi.find(e => e.type === 'event' && e.name === 'OffchainBatchAnchored')!;
  let head = 1n;
  const logsByBlockHash = new Map<string, unknown[]>();
  const client = {
    getChainId: async () => 31337,
    getBlockNumber: async () => head,
    getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) => fakeBlock(args.blockNumber ?? head),
    getCode: async (args: { address: Address }) =>
      args.address.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6001',
    getLogs: async (args: { blockHash?: Hex }) => logsByBlockHash.get((args.blockHash ?? '').toLowerCase()) ?? [],
    readContract: async (args: { functionName: string }) => {
      if (args.functionName === 'isAuthorisedSubject') return true;
      if (args.functionName === 'isReceiptRevoked') return false;
      if (args.functionName === 'materializedIdByDigest') return 0n;
      if (args.functionName === 'requireActiveSubjectReference') return undefined;
      if (args.functionName === 'getVerifiedPackageContext') {
        return { packageId: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY, version: 1n, compatibilityKey: zeroHash, authorityId: zeroHash };
      }
      const target = links[args.functionName];
      if (!target) throw new Error(`Unexpected readContract ${args.functionName}`);
      return target;
    },
    call: async (args: { to: Address; data: Hex }) => {
      for (const abi of [...Object.values(avaAbis), correctionsAbi, executionAbi, offchainAnchorAbi] as Abi[]) {
        let decoded: { functionName: string; args?: readonly unknown[] };
        try { decoded = decodeFunctionData({ abi, data: args.data }); } catch { continue; }
        const result = await client.readContract({ address: args.to, abi, functionName: decoded.functionName, args: decoded.args } as Parameters<PublicClient['readContract']>[0]);
        return { data: result === undefined ? ('0x' as Hex) : encodeFunctionResult({ abi, functionName: decoded.functionName, result }) };
      }
      throw new Error(`Unexpected call to ${args.to}`);
    },
  } as unknown as PublicClient;

  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const service = await buildAvaService({
    client,
    sdk,
    extensions: new AvaExtensions(sdk, { offchainAnchor: anchorAddr }),
    databasePath,
    token: TOKEN,
    enableOffchainReceipts: true,
  });
  try {
    const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };
    const signed = await signOffchainReceipt(
      { signTypedData: a => SIGNER.signTypedData(a as Parameters<typeof SIGNER.signTypedData>[0]) },
      domain,
      makeReceipt('reprepare-anchored'),
    );
    const submitRes = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { receipt: serializeSignedOffchainReceipt(signed) },
    });
    assert.equal(submitRes.statusCode, 200);

    const prepBody = {
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: '1',
      roleKey: ROLE_ANCHOR,
      authorityId: keccak256(toHex('auth.anchor')),
    };
    const b1Res = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/batches/prepare',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: prepBody,
    });
    assert.equal(b1Res.statusCode, 200);
    const b1 = b1Res.json() as { batchId: string; merkleRoot: Hex };

    // Caller releases B1 before the anchor transaction in block 2 is synced.
    const relRes = await service.app.inject({
      method: 'POST',
      url: `/v1/offchain/batches/${b1.batchId}/release`,
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
    });
    assert.equal(relRes.statusCode, 200);

    // Block 2 indexes OffchainBatchAnchored for the same root while no row exists in o_batches.
    head = 2n;
    const b2Block = fakeBlock(2n);
    logsByBlockHash.set(b2Block.hash.toLowerCase(), [{
      address: anchorAddr,
      topics: encodeEventTopics({
        abi: [anchoredEvent],
        eventName: 'OffchainBatchAnchored',
        args: { batchId: 42n, appId: APP_ID, workflowKey: WORKFLOW_KEY },
      }),
      data: encodeAbiParameters(
        [{ type: 'uint256' }, { type: 'bytes32' }, { type: 'uint32' }, { type: 'address' }],
        [1n, b1.merkleRoot, 1, SIGNER.address],
      ),
      blockNumber: 2n,
      blockHash: b2Block.hash,
      transactionHash: `0x${'e1'.repeat(32)}`,
      transactionIndex: 0,
      logIndex: 0,
      removed: false,
    }]);
    await service.sync();

    // Re-preparing the same root must reconcile immediately to anchored instead of stranding in prepared.
    const b2Res = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/batches/prepare',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: prepBody,
    });
    assert.equal(b2Res.statusCode, 200);
    const b2 = b2Res.json() as { batchId: string; merkleRoot: Hex };
    assert.equal(b2.merkleRoot, b1.merkleRoot);
    const storedBatch = service.offchainStore!.getBatch(b2.batchId);
    assert.equal(storedBatch?.status, 'anchored');
    assert.equal(storedBatch?.chainBatchId, '42');
    const storedReceipt = service.offchainStore!.get(signed.digest);
    assert.equal(storedReceipt?.substrate, 'anchored-receipt');
    assert.equal(storedReceipt?.chainBatchId, '42');
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('POST /v1/offchain/receipts returns fresh anchored state when idempotent resubmit triggers waitForSync', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-resubmit-sync-'));
  const databasePath = join(dir, 'service.sqlite');
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, i) => [name, `0x${(i + 1).toString(16).padStart(40, '0')}`]),
  ) as CoreAddresses;
  const correctionAddr = '0x000000000000000000000000000000000000000a' as Address;
  const executionAddr = '0x000000000000000000000000000000000000000b' as Address;
  const anchorAddr = '0x000000000000000000000000000000000000000c' as Address;
  const links: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications,
    IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority,
    RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence,
    DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel,
    REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: correctionAddr,
    EXECUTION: executionAddr,
  };
  const anchoredEvent = offchainAnchorAbi.find(e => e.type === 'event' && e.name === 'OffchainBatchAnchored')!;
  let head = 1n;
  const logsByBlockHash = new Map<string, unknown[]>();
  const client = {
    getChainId: async () => 31337,
    getBlockNumber: async () => head,
    getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) => fakeBlock(args.blockNumber ?? head),
    getCode: async (args: { address: Address }) =>
      args.address.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6001',
    getLogs: async (args: { blockHash?: Hex }) => logsByBlockHash.get((args.blockHash ?? '').toLowerCase()) ?? [],
    readContract: async (args: { functionName: string }) => {
      if (args.functionName === 'isAuthorisedSubject') return true;
      if (args.functionName === 'isReceiptRevoked') return false;
      if (args.functionName === 'materializedIdByDigest') return 0n;
      if (args.functionName === 'requireActiveSubjectReference') return undefined;
      if (args.functionName === 'getVerifiedPackageContext') {
        return { packageId: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY, version: 1n, compatibilityKey: zeroHash, authorityId: zeroHash };
      }
      const target = links[args.functionName];
      if (!target) throw new Error(`Unexpected readContract ${args.functionName}`);
      return target;
    },
    call: async (args: { to: Address; data: Hex }) => {
      for (const abi of [...Object.values(avaAbis), correctionsAbi, executionAbi, offchainAnchorAbi] as Abi[]) {
        let decoded: { functionName: string; args?: readonly unknown[] };
        try { decoded = decodeFunctionData({ abi, data: args.data }); } catch { continue; }
        const result = await client.readContract({ address: args.to, abi, functionName: decoded.functionName, args: decoded.args } as Parameters<PublicClient['readContract']>[0]);
        return { data: result === undefined ? ('0x' as Hex) : encodeFunctionResult({ abi, functionName: decoded.functionName, result }) };
      }
      throw new Error(`Unexpected call to ${args.to}`);
    },
  } as unknown as PublicClient;

  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const service = await buildAvaService({
    client,
    sdk,
    extensions: new AvaExtensions(sdk, { offchainAnchor: anchorAddr }),
    databasePath,
    token: TOKEN,
    enableOffchainReceipts: true,
  });
  try {
    const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };
    const signed = await signOffchainReceipt(
      { signTypedData: a => SIGNER.signTypedData(a as Parameters<typeof SIGNER.signTypedData>[0]) },
      domain,
      makeReceipt('resubmit-sync-fresh'),
    );
    const submitRes = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { receipt: serializeSignedOffchainReceipt(signed) },
    });
    assert.equal(submitRes.statusCode, 200);

    const prepared = service.offchainStore!.prepareBatch({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_ANCHOR,
      authorityId: keccak256(toHex('auth.anchor')),
    });
    // Mark verified snapshot as an orphaned block 1 hash so idempotent resubmit triggers waitForSync(signal).
    service.offchainStore!.setVerifiedSnapshot(signed.digest, {
      blockNumber: 1n,
      blockHash: `0x${'ff'.repeat(32)}` as Hex,
    });

    // Block 2 anchors the batch (no receiptDigest in OffchainBatchAnchored, so eventsByReceiptDigest returns []).
    head = 2n;
    const b2Block = fakeBlock(2n);
    logsByBlockHash.set(b2Block.hash.toLowerCase(), [{
      address: anchorAddr,
      topics: encodeEventTopics({
        abi: [anchoredEvent],
        eventName: 'OffchainBatchAnchored',
        args: { batchId: 77n, appId: APP_ID, workflowKey: WORKFLOW_KEY },
      }),
      data: encodeAbiParameters(
        [{ type: 'uint256' }, { type: 'bytes32' }, { type: 'uint32' }, { type: 'address' }],
        [1n, prepared.merkleRoot, 1, SIGNER.address],
      ),
      blockNumber: 2n,
      blockHash: b2Block.hash,
      transactionHash: `0x${'f1'.repeat(32)}`,
      transactionIndex: 0,
      logIndex: 0,
      removed: false,
    }]);

    const resubmitRes = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { receipt: serializeSignedOffchainReceipt(signed) },
    });
    assert.equal(resubmitRes.statusCode, 200);
    const body = resubmitRes.json() as { substrate: string; chainBatchId?: string };
    assert.equal(body.substrate, 'anchored-receipt');
    assert.equal(body.chainBatchId, '77');
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('POST /v1/offchain/batches/prepare reconciles a pre-anchored batch via indexed root lookup', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-prep-reconcile-'));
  const databasePath = join(dir, 'service.sqlite');
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, i) => [name, `0x${(i + 1).toString(16).padStart(40, '0')}`]),
  ) as CoreAddresses;
  const correctionAddr = '0x000000000000000000000000000000000000000a' as Address;
  const executionAddr = '0x000000000000000000000000000000000000000b' as Address;
  const anchorAddr = '0x000000000000000000000000000000000000000c' as Address;
  const links: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications,
    IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority,
    RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence,
    DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel,
    REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: correctionAddr,
    EXECUTION: executionAddr,
  };
  const anchoredEvent = offchainAnchorAbi.find(e => e.type === 'event' && e.name === 'OffchainBatchAnchored')!;
  let head = 1n;
  const logsByBlockHash = new Map<string, unknown[]>();
  const client = {
    getChainId: async () => 31337,
    getBlockNumber: async () => head,
    getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) => fakeBlock(args.blockNumber ?? head),
    getCode: async (args: { address: Address }) => (args.address.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6001'),
    getLogs: async (args: { blockHash?: Hex }) => logsByBlockHash.get((args.blockHash ?? '').toLowerCase()) ?? [],
    readContract: async (args: { functionName: string }) => {
      if (args.functionName === 'isAuthorisedSubject') return true;
      if (args.functionName === 'isReceiptRevoked') return false;
      if (args.functionName === 'materializedIdByDigest') return 0n;
      if (args.functionName === 'requireActiveSubjectReference') return undefined;
      if (args.functionName === 'getVerifiedPackageContext') {
        return { packageId: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY, version: 1n, compatibilityKey: zeroHash, authorityId: zeroHash };
      }
      const target = links[args.functionName];
      if (!target) throw new Error(`Unexpected readContract ${args.functionName}`);
      return target;
    },
    call: async (args: { to: Address; data: Hex }) => {
      const abiList: Abi[] = [...Object.values(avaAbis), correctionsAbi, executionAbi, offchainAnchorAbi];
      for (const abi of abiList) {
        let decoded: { functionName: string; args?: readonly unknown[] };
        try {
          decoded = decodeFunctionData({ abi, data: args.data });
        } catch { continue; }
        const result = await client.readContract({
          address: args.to, abi, functionName: decoded.functionName, args: decoded.args,
        } as Parameters<PublicClient['readContract']>[0]);
        return {
          data: result === undefined
            ? ('0x' as Hex)
            : encodeFunctionResult({ abi, functionName: decoded.functionName, result }),
        };
      }
      throw new Error(`Unexpected call to ${args.to}`);
    },
  } as unknown as PublicClient;

  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const extensions = new AvaExtensions(sdk, { offchainAnchor: anchorAddr });
  const service = await buildAvaService({
    client, sdk, extensions, databasePath, token: TOKEN, enableOffchainReceipts: true,
  });
  try {
    const signed = await signOffchainReceipt(
      { signTypedData: a => SIGNER.signTypedData(a as Parameters<typeof SIGNER.signTypedData>[0]) },
      { chainId: 31337, verifyingContract: anchorAddr },
      makeReceipt('prep-reconcile'),
    );
    const submitRes = await service.app.inject({
      method: 'POST', url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { receipt: serializeSignedOffchainReceipt(signed) },
    });
    assert.equal(submitRes.statusCode, 200);

    const firstPrep = await service.app.inject({
      method: 'POST', url: '/v1/offchain/batches/prepare',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { appId: APP_ID, workflowKey: WORKFLOW_KEY, packageId: '1', roleKey: ROLE_ANCHOR, authorityId: keccak256(toHex('auth.anchor')) },
    });
    assert.equal(firstPrep.statusCode, 200);
    const firstBody = firstPrep.json() as { batchId: string; merkleRoot: Hex };
    const releaseRes = await service.app.inject({
      method: 'POST', url: `/v1/offchain/batches/${firstBody.batchId}/release`,
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
    });
    assert.equal(releaseRes.statusCode, 200);

    // Index unrelated batches plus an exact match and a newer mismatched leafCount sharing the same root.
    head = 2n;
    const b2 = fakeBlock(2n);
    const anchorLogs: unknown[] = [];
    for (let i = 1; i <= 25; i += 1) {
      anchorLogs.push({
        address: anchorAddr,
        topics: encodeEventTopics({
          abi: [anchoredEvent], eventName: 'OffchainBatchAnchored',
          args: { batchId: BigInt(i), appId: APP_ID, workflowKey: WORKFLOW_KEY },
        }),
        data: encodeAbiParameters(
          [{ type: 'uint256' }, { type: 'bytes32' }, { type: 'uint32' }, { type: 'address' }],
          [1n, keccak256(toHex(`unrelated-batch-${i}`)), 1, SIGNER.address],
        ),
        blockNumber: 2n, blockHash: b2.hash, transactionHash: `0x${i.toString(16).padStart(64, 'a')}` as Hex,
        transactionIndex: i, logIndex: i - 1, removed: false,
      });
    }
    anchorLogs.push(
      {
        address: anchorAddr,
        topics: encodeEventTopics({
          abi: [anchoredEvent], eventName: 'OffchainBatchAnchored',
          args: { batchId: 88n, appId: APP_ID, workflowKey: WORKFLOW_KEY },
        }),
        data: encodeAbiParameters(
          [{ type: 'uint256' }, { type: 'bytes32' }, { type: 'uint32' }, { type: 'address' }],
          [1n, firstBody.merkleRoot, 1, SIGNER.address],
        ),
        blockNumber: 2n, blockHash: b2.hash, transactionHash: `0x${'c1'.repeat(32)}` as Hex,
        transactionIndex: 30, logIndex: 30, removed: false,
      },
      {
        address: anchorAddr,
        topics: encodeEventTopics({
          abi: [anchoredEvent], eventName: 'OffchainBatchAnchored',
          args: { batchId: 89n, appId: APP_ID, workflowKey: WORKFLOW_KEY },
        }),
        data: encodeAbiParameters(
          [{ type: 'uint256' }, { type: 'bytes32' }, { type: 'uint32' }, { type: 'address' }],
          [1n, firstBody.merkleRoot, 2, SIGNER.address],
        ),
        blockNumber: 2n, blockHash: b2.hash, transactionHash: `0x${'c2'.repeat(32)}` as Hex,
        transactionIndex: 31, logIndex: 31, removed: false,
      },
    );
    logsByBlockHash.set(b2.hash.toLowerCase(), anchorLogs);
    await service.sync();

    const rePrep = await service.app.inject({
      method: 'POST', url: '/v1/offchain/batches/prepare',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { appId: APP_ID, workflowKey: WORKFLOW_KEY, packageId: '1', roleKey: ROLE_ANCHOR, authorityId: keccak256(toHex('auth.anchor')) },
    });
    assert.equal(rePrep.statusCode, 200);
    const rePrepBody = rePrep.json() as { batchId: string };
    const storedBatch = service.offchainStore!.getBatch(rePrepBody.batchId);
    assert.equal(storedBatch?.status, 'anchored');
    assert.equal(storedBatch?.chainBatchId, '88');
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});
});
