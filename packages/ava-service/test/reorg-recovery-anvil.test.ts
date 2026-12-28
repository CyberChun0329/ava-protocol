import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  BaseError,
  ResourceNotFoundRpcError,
  createPublicClient,
  custom,
  keccak256,
  toHex,
  zeroHash,
  type Hex,
  type WalletClient,
} from 'viem';
import {
  AvaReadError,
  AvaServiceClient,
  CanonicalSnapshotChanged,
  OffchainReceiptKind,
  RecognitionStatus,
  Stage,
  avaAbis,
  serializeSignedOffchainReceipt,
  signOffchainReceipt,
  withCanonicalSnapshot,
  type OffchainReceipt,
  type OffchainReceiptDomain,
} from '@ava-protocol/sdk';
import {
  bootstrapLocalApp,
  deployLocalCore,
  localChain,
  type LocalChain,
} from '../src/local-chain.ts';
import { AvaOffchainStore } from '../src/offchain-store.ts';
import { AvaQuery, QueryCursorError } from '../src/query.ts';
import { buildAvaService } from '../src/server.ts';

const APP_ID = keccak256(toHex('ava.service.reorg-anvil.app'));
const WORKFLOW_KEY = keccak256(toHex('ava.service.reorg-anvil.workflow'));
const ROLE_ADMIN = keccak256(toHex('ava.service.reorg-anvil.role.admin'));
const ROLE_SOURCE = keccak256(toHex('ava.service.reorg-anvil.role.source'));
const ROLE_ANCHOR = keccak256(toHex('ava.service.reorg-anvil.role.anchor'));
const AUTH_ADMIN = keccak256(toHex('ava.service.reorg-anvil.auth.admin'));
const AUTH_SOURCE = keccak256(toHex('ava.service.reorg-anvil.auth.source'));
const AUTH_ANCHOR = keccak256(toHex('ava.service.reorg-anvil.auth.anchor'));
const EVIDENCE_TYPE = keccak256(toHex('ava.service.reorg-anvil.evidence.type'));
const OBJECT_TYPE = keccak256(toHex('ava.service.reorg-anvil.object.type'));
const ACTION_REGISTER_EVIDENCE = keccak256(toHex('ava.core.register-evidence.v1'));
const ACTION_REGISTER_OBJECT = keccak256(toHex('ava.core.register-governed-object.v1'));
const ACTION_FORM_STATE = keccak256(toHex('ava.core.form-recognised-state.v1'));
const ACTION_VEST_STATE = keccak256(toHex('ava.core.vest-recognised-state.v1'));
const ACTION_ANCHOR_BATCH = keccak256(toHex('ava.extension.offchain.anchor-batch.v1'));
const ACTION_ATTEST = keccak256(toHex('ava.service.reorg-anvil.action.attest'));
const SERVICE_TOKEN = 'reorg-recovery-anvil-bearer-token-32-chars';

const makeReceipt = (
  label: string,
  signer: `0x${string}`,
  now: bigint,
): OffchainReceipt => ({
  version: 'ava.offchain-receipt.v1',
  kind: OffchainReceiptKind.Attestation,
  appId: APP_ID,
  workflowKey: WORKFLOW_KEY,
  packageId: 1n,
  roleKey: ROLE_SOURCE,
  actionKey: ACTION_ATTEST,
  authorityId: AUTH_SOURCE,
  signer,
  subjectId: AUTH_SOURCE,
  commitment: keccak256(toHex(`reorg:commit:${label}`)),
  scopeHash: keccak256(toHex(`reorg:scope:${label}`)),
  parentReceiptHash: zeroHash,
  issuedAt: now,
  expiresAt: now + 3600n,
  nonce: keccak256(toHex(`reorg:nonce:${label}`)),
  uri: `ava://offchain/${label}`,
});

async function assertReadFailsClosed(
  fn: () => Promise<unknown>,
  label: string,
  expected: 'ava-read-error' | 'ava-snapshot-changed' | 'viem',
): Promise<void> {
  await assert.rejects(
    fn,
    (error: unknown) => {
      if (expected === 'ava-snapshot-changed') {
        return error instanceof CanonicalSnapshotChanged;
      }
      if (expected === 'ava-read-error') {
        return error instanceof AvaReadError && !(error instanceof CanonicalSnapshotChanged);
      }
      if (!(error instanceof BaseError)) return false;
      const rpcNotFound = error.walk(
        cause =>
          cause instanceof ResourceNotFoundRpcError
          || (!!cause && typeof cause === 'object' && 'code' in cause && (cause.code === -32001 || cause.code === -32000)),
      );
      if (rpcNotFound) return true;
      return /resource not found|block not found|unknown block|canonical/i.test(error.message);
    },
    `${label} must fail closed (${expected})`,
  );
}

async function setupCoreAndApp(chain: LocalChain) {
  const admin = chain.wallets[0]!;
  const source = chain.wallets[2]!;
  const anchor = chain.wallets[3]!;
  const relayer = chain.wallets[4]!;
  const core = await deployLocalCore(chain, { offchainAnchor: true });
  await bootstrapLocalApp(chain, core, {
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    adminRole: ROLE_ADMIN,
    adminAuthorityId: AUTH_ADMIN,
    appUri: 'ava://reorg/app',
    disclosureUri: 'ava://reorg/disc/1',
    packageUri: 'ava://reorg/pkg/1',
    subjects: [
      [admin.account.address, ROLE_ADMIN, AUTH_ADMIN, 'reorg:admin'],
      [source.account.address, ROLE_SOURCE, AUTH_SOURCE, 'reorg:source'],
      [anchor.account.address, ROLE_ANCHOR, AUTH_ANCHOR, 'reorg:anchor'],
    ],
    permissions: [
      [ROLE_SOURCE, ACTION_REGISTER_EVIDENCE],
      [ROLE_SOURCE, ACTION_REGISTER_OBJECT],
      [ROLE_SOURCE, ACTION_FORM_STATE],
      [ROLE_SOURCE, ACTION_VEST_STATE],
      [ROLE_SOURCE, ACTION_ATTEST],
      [ROLE_ANCHOR, ACTION_ANCHOR_BATCH],
    ],
  });
  return {
    publicClient: chain.client,
    admin,
    source,
    anchor,
    relayer,
    core,
    addresses: core.addresses,
    offchainAnchor: core.offchainAnchor!,
    sdk: core.sdk,
    extensions: core.extensions,
  };
}

describe('real Anvil reorg recovery', () => {
  let chain: LocalChain;
  let env: Awaited<ReturnType<typeof setupCoreAndApp>>;
  let cleanSnapshot: string;

  before(async () => {
    chain = await localChain();
    env = await setupCoreAndApp(chain);
    cleanSnapshot = await env.publicClient.request({ method: 'evm_snapshot', params: [] } as never) as string;
  });

  after(async () => {
    await chain?.close();
  });

  test('orphaned ReadPoint and mid-read snapshot change fail closed, and AvaService/AvaQuery/AvaOffchainStore persist branch B recovery', async t => {
    const runDir = await mkdtemp(join(tmpdir(), 'ava-reorg-recovery-anvil-'));
    t.after(() => rm(runDir, { recursive: true, force: true }));
    t.after(async () => {
      await env.publicClient.request({ method: 'evm_revert', params: [cleanSnapshot] } as never);
      cleanSnapshot = await env.publicClient.request({ method: 'evm_snapshot', params: [] } as never) as string;
    });

    const { publicClient, source, anchor, relayer, core, addresses, offchainAnchor, sdk, extensions } = env;
    const databasePath = join(runDir, 'service.sqlite');

  const service = await buildAvaService({
    client: publicClient,
    sdk,
    extensions,
    databasePath,
    token: SERVICE_TOKEN,
    confirmations: 1,
    enableOffchainReceipts: true,
  });
  await service.app.listen({ host: '127.0.0.1', port: 0 });
  const httpClient = new AvaServiceClient(service.app.listeningOrigin, SERVICE_TOKEN);

  try {
    // Snapshot at canonical common ancestor block N.
    const ancestorBlock = await publicClient.getBlock({ blockTag: 'latest' });
    const snapshotId = await publicClient.request({ method: 'evm_snapshot', params: [] } as never) as string;
    const receiptDomain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: offchainAnchor };

    // ─── Branch A: blocks N+1..N+6 ───
    const evCommitmentA = keccak256(toHex('branch-a:evidence:1'));
    const objCommitmentA = keccak256(toHex('branch-a:object:1'));
    const evReceiptA = await core.send(source, sdk.registerEvidence({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_SOURCE,
      subjectId: AUTH_SOURCE,
      commitment: evCommitmentA,
      evidenceTypeHash: EVIDENCE_TYPE,
      disclosurePolicyId: 1n,
      authorityId: AUTH_SOURCE,
      uri: 'ava://branch-a/ev/1',
    }));
    const objReceiptA = await core.send(source, sdk.registerObject({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_SOURCE,
      objectTypeKey: OBJECT_TYPE,
      objectCommitment: objCommitmentA,
      parentObjectId: 0n,
      subjectId: AUTH_SOURCE,
      evidenceReceiptId: 1n,
      disclosurePolicyId: 1n,
      metadataHash: keccak256(toHex('branch-a:meta:1')),
      authorityId: AUTH_SOURCE,
      uri: 'ava://branch-a/obj/1',
    }));
    const formReceiptA = await core.send(source, sdk.formRecognition({
      governedObjectId: 1n,
      roleKey: ROLE_SOURCE,
      authorityId: AUTH_SOURCE,
      stage: Stage.Verification,
      status: RecognitionStatus.Challengeable,
      reasonHash: keccak256(toHex('branch-a:form:1')),
      reasonURI: 'ava://branch-a/form/1',
    }));
    const vestReceiptA = await core.send(source, sdk.vest({
      recognisedStateId: 1n,
      roleKey: ROLE_SOURCE,
      authorityId: AUTH_SOURCE,
      toStatus: RecognitionStatus.Vested,
      reasonHash: keccak256(toHex('branch-a:vest:1')),
      reasonURI: 'ava://branch-a/vest/1',
    }));

    // Submit, batch, anchor, and materialize off-chain receipt A on branch A.
    const nowA = (await publicClient.getBlock({ blockTag: 'latest' })).timestamp;
    const rAInput = makeReceipt('branch-a-receipt-1', source.account.address, nowA);
    const signedA = await signOffchainReceipt(
      {
        signTypedData: a => source.signTypedData({
          ...(a as unknown as Omit<Parameters<WalletClient['signTypedData']>[0], 'account'>),
          account: source.account,
        }),
      },
      receiptDomain,
      rAInput,
    );
    const submitARes = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1', authorization: `Bearer ${SERVICE_TOKEN}` },
      payload: { receipt: serializeSignedOffchainReceipt(signedA) },
    });
    assert.equal(submitARes.statusCode, 200);
    const prepA = service.offchainStore!.prepareBatch({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_ANCHOR,
      authorityId: AUTH_ANCHOR,
    });
    const anchorReceiptA = await core.send(anchor, prepA.call);
    await service.sync();
    const storedABeforeMat = service.offchainStore!.get(signedA.digest)!;
    assert.equal(storedABeforeMat.substrate, 'anchored-receipt');
    assert.equal(storedABeforeMat.chainBatchId, '1');
    const matReceiptA = await core.send(
      relayer,
      extensions.materializeAnchoredReceipt(1n, rAInput, storedABeforeMat.merkleProof!, signedA.signature),
    );

    // Index full branch A and verify canonical ReadPoint reads succeed.
    const healthA = await service.sync();
    assert.equal(healthA.status, 'synced');
    assert.equal(healthA.indexedBlock, matReceiptA.blockNumber.toString());
    assert.equal(healthA.indexedBlockHash, matReceiptA.blockHash);
    assert.equal(service.offchainStore!.get(signedA.digest)!.substrate, 'materialized');

    const branchARecognitionPoint = { blockHash: vestReceiptA.blockHash, requireCanonical: true as const };
    const recA = await withCanonicalSnapshot(
      publicClient,
      snap => sdk.recognition(publicClient, 1n, snap.point),
      branchARecognitionPoint,
    );
    assert.equal(recA.object.objectCommitment, objCommitmentA);
    assert.equal(recA.state.status, RecognitionStatus.Vested);

    const branchACursorPage = service.query.events({
      fromBlock: ancestorBlock.number + 1n,
      limit: 1,
    });
    assert.ok(branchACursorPage.nextCursor, 'expected branch A continuation cursor');
    assert.equal(branchACursorPage.items[0]!.args.commitment, evCommitmentA);
    assert.equal(service.query.hasCanonicalBlock(vestReceiptA.blockNumber, vestReceiptA.blockHash), true);
    assert.deepEqual(service.query.ids('objects', APP_ID), ['1']);
    assert.deepEqual(service.query.ids('recognitions', APP_ID), ['1']);

    const branchABlocks = [evReceiptA, objReceiptA, formReceiptA, vestReceiptA, anchorReceiptA, matReceiptA];
    assert.equal(branchABlocks[0]!.blockNumber, ancestorBlock.number + 1n);
    assert.equal(branchABlocks[5]!.blockNumber, ancestorBlock.number + 6n);

    // ─── Reorg: revert to canonical block N and mine divergent Branch B across N+1..N+6 ───
    const reverted = await publicClient.request({ method: 'evm_revert', params: [snapshotId] } as never);
    assert.equal(reverted, true);
    const backAtAncestor = await publicClient.getBlock({ blockTag: 'latest' });
    assert.equal(backAtAncestor.number, ancestorBlock.number);
    assert.equal(backAtAncestor.hash, ancestorBlock.hash);

    const evCommitmentB = keccak256(toHex('branch-b:evidence:1'));
    const objCommitmentB = keccak256(toHex('branch-b:object:1'));
    const evReceiptB = await core.send(source, sdk.registerEvidence({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_SOURCE,
      subjectId: AUTH_SOURCE,
      commitment: evCommitmentB,
      evidenceTypeHash: EVIDENCE_TYPE,
      disclosurePolicyId: 1n,
      authorityId: AUTH_SOURCE,
      uri: 'ava://branch-b/ev/1',
    }));
    const objReceiptB = await core.send(source, sdk.registerObject({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_SOURCE,
      objectTypeKey: OBJECT_TYPE,
      objectCommitment: objCommitmentB,
      parentObjectId: 0n,
      subjectId: AUTH_SOURCE,
      evidenceReceiptId: 1n,
      disclosurePolicyId: 1n,
      metadataHash: keccak256(toHex('branch-b:meta:1')),
      authorityId: AUTH_SOURCE,
      uri: 'ava://branch-b/obj/1',
    }));
    const formReceiptB = await core.send(source, sdk.formRecognition({
      governedObjectId: 1n,
      roleKey: ROLE_SOURCE,
      authorityId: AUTH_SOURCE,
      stage: Stage.Verification,
      status: RecognitionStatus.Challengeable,
      reasonHash: keccak256(toHex('branch-b:form:1')),
      reasonURI: 'ava://branch-b/form/1',
    }));
    // Distinct state on Branch B: remains Challengeable and adds a second evidence item at N+4.
    const ev2ReceiptB = await core.send(source, sdk.registerEvidence({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_SOURCE,
      subjectId: AUTH_SOURCE,
      commitment: keccak256(toHex('branch-b:evidence:2')),
      evidenceTypeHash: EVIDENCE_TYPE,
      disclosurePolicyId: 1n,
      authorityId: AUTH_SOURCE,
      uri: 'ava://branch-b/ev/2',
    }));

    // Submit, batch, and anchor a distinct receipt B on Branch B (leaving rA unanchored on Branch B).
    const nowB = (await publicClient.getBlock({ blockTag: 'latest' })).timestamp;
    const rBInput = makeReceipt('branch-b-receipt-1', source.account.address, nowB);
    const signedB = await signOffchainReceipt(
      {
        signTypedData: a => source.signTypedData({
          ...(a as unknown as Omit<Parameters<WalletClient['signTypedData']>[0], 'account'>),
          account: source.account,
        }),
      },
      receiptDomain,
      rBInput,
    );
    const submitBRes = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1', authorization: `Bearer ${SERVICE_TOKEN}` },
      payload: { receipt: serializeSignedOffchainReceipt(signedB) },
    });
    assert.equal(submitBRes.statusCode, 200);
    const prepB = service.offchainStore!.prepareBatch({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_ANCHOR,
      authorityId: AUTH_ANCHOR,
    });
    const anchorReceiptB = await core.send(anchor, prepB.call);
    await publicClient.request({ method: 'evm_mine', params: [] } as never);
    const branchBHead = await publicClient.getBlock({ blockTag: 'latest' });

    // Assert identical block heights N+1..N+6 with strictly distinct block hashes.
    const branchBBlocks: readonly { blockNumber: bigint; blockHash: Hex }[] = [
      { blockNumber: evReceiptB.blockNumber, blockHash: evReceiptB.blockHash },
      { blockNumber: objReceiptB.blockNumber, blockHash: objReceiptB.blockHash },
      { blockNumber: formReceiptB.blockNumber, blockHash: formReceiptB.blockHash },
      { blockNumber: ev2ReceiptB.blockNumber, blockHash: ev2ReceiptB.blockHash },
      { blockNumber: anchorReceiptB.blockNumber, blockHash: anchorReceiptB.blockHash },
      { blockNumber: branchBHead.number, blockHash: branchBHead.hash },
    ];
    for (let i = 0; i < branchABlocks.length; i += 1) {
      assert.equal(branchBBlocks[i]!.blockNumber, branchABlocks[i]!.blockNumber);
      assert.notEqual(branchBBlocks[i]!.blockHash, branchABlocks[i]!.blockHash);
    }

    // ─── (a) Orphaned blockHash fails closed with exact error classification ───
    await assertReadFailsClosed(
      () => withCanonicalSnapshot(publicClient, snap => sdk.recognition(publicClient, 1n, snap.point), branchARecognitionPoint),
      'withCanonicalSnapshot(branchA)',
      'ava-read-error',
    );
    await assertReadFailsClosed(
      () => sdk.recognition(publicClient, 1n, branchARecognitionPoint),
      'sdk.recognition(branchA)',
      'viem',
    );
    await assertReadFailsClosed(
      () => publicClient.readContract({
        address: addresses.kernel,
        abi: avaAbis.kernel,
        functionName: 'getGovernedObject',
        args: [1n],
        blockHash: vestReceiptA.blockHash,
        requireCanonical: true,
      }),
      'readContract(branchA)',
      'viem',
    );

    // ─── (b) AvaQuery + AvaOffchainStore detect mismatch, purge branch A, and recover branch B ───
    const healthB = await service.sync();
    assert.equal(healthB.status, 'synced');
    assert.equal(healthB.indexedBlock, branchBHead.number.toString());
    assert.equal(healthB.indexedBlockHash, branchBHead.hash);

    // Orphaned branch-A snapshot query and pagination cursor must fail closed.
    assert.equal(service.query.hasCanonicalBlock(vestReceiptA.blockNumber, vestReceiptA.blockHash), false);
    assert.equal(service.query.hasCanonicalBlock(ev2ReceiptB.blockNumber, ev2ReceiptB.blockHash), true);
    assert.throws(
      () => service.query.events({ at: { blockNumber: vestReceiptA.blockNumber, blockHash: vestReceiptA.blockHash } }),
      /event snapshot unavailable/,
    );
    assert.throws(
      () => service.query.events({ fromBlock: ancestorBlock.number + 1n, after: branchACursorPage.nextCursor }),
      QueryCursorError,
    );

    // Verify zero branch-A events survive and branch-B events are canonically indexed.
    const postReorgEvents = service.query.events({ fromBlock: ancestorBlock.number + 1n, limit: 100 }).items;
    const serializedEvents = JSON.stringify(postReorgEvents);
    assert.equal(serializedEvents.includes('branch-a'), false, 'orphaned branch-A URI leaked after reorg');
    assert.equal(serializedEvents.includes(evCommitmentA), false, 'orphaned branch-A evidence leaked after reorg');
    assert.equal(serializedEvents.includes(objCommitmentA), false, 'orphaned branch-A object leaked after reorg');

    const evEvents = postReorgEvents.filter(e => e.event === 'EvidenceRegistered');
    assert.equal(evEvents.length, 2);
    assert.equal(evEvents[0]!.args.commitment, evCommitmentB);
    assert.equal(evEvents[0]!.blockHash, evReceiptB.blockHash);
    const objEvents = postReorgEvents.filter(e => e.event === 'GovernedObjectRegistered');
    assert.equal(objEvents.length, 1);
    assert.equal(objEvents[0]!.args.objectCommitment, objCommitmentB);
    assert.equal(objEvents[0]!.blockHash, objReceiptB.blockHash);
    const transitionEvents = postReorgEvents.filter(e => e.event === 'RecognisedStateTransitioned');
    assert.equal(transitionEvents.length, 1, 'branch B must have only the formation transition');
    assert.equal(transitionEvents[0]!.args.toStatus, RecognitionStatus.Challengeable);
    assert.equal(transitionEvents[0]!.blockHash, formReceiptB.blockHash);

    // Verify canonical HTTP projection serves branch B state only.
    const objectsRes = await service.app.inject({
      method: 'GET',
      url: `/v1/objects?appId=${APP_ID}`,
      headers: { host: '127.0.0.1' },
    });
    assert.equal(objectsRes.statusCode, 200);
    assert.equal(objectsRes.json().items[0].objectCommitment, objCommitmentB);
    const recsRes = await service.app.inject({
      method: 'GET',
      url: `/v1/recognitions?appId=${APP_ID}`,
      headers: { host: '127.0.0.1' },
    });
    assert.equal(recsRes.statusCode, 200);
    assert.equal(recsRes.json().items[0].state.status, RecognitionStatus.Challengeable);

    // Verify AvaOffchainStore rolled back branch A's orphaned anchor/materialization and indexed branch B's anchor.
    const rAAfter = await httpClient.offchainReceipt(signedA.digest);
    const rBAfter = await httpClient.offchainReceipt(signedB.digest);
    assert.equal(rAAfter.substrate, 'batched-receipt', 'orphaned materialization/anchor must roll back to batched-receipt');
    assert.equal(rAAfter.chainBatchId, undefined, 'orphaned chainBatchId must be cleared on reorg');
    assert.equal((await httpClient.offchainBatch(prepA.batchId)).status, 'prepared');
    assert.equal(rBAfter.substrate, 'anchored-receipt');
    assert.equal(rBAfter.chainBatchId, '1');
    assert.equal((await httpClient.offchainBatch(prepB.batchId)).status, 'anchored');

    // Verify branch-B canonical ReadPoint succeeds and reflects branch B.
    const recB = await withCanonicalSnapshot(
      publicClient,
      snap => sdk.recognition(publicClient, 1n, snap.point),
      { blockHash: formReceiptB.blockHash, requireCanonical: true },
    );
    assert.equal(recB.object.objectCommitment, objCommitmentB);
    assert.equal(recB.state.status, RecognitionStatus.Challengeable);

    // ─── (c) Close service and verify persisted SQLite recovery BEFORE calling reopened.sync() ───
    await service.app.close();
    const reopened = new AvaQuery({
      client: publicClient,
      databasePath,
      sources: {
        applications: { address: addresses.applications, abi: avaAbis.applications },
        identities: { address: addresses.identities, abi: avaAbis.identities },
        authority: { address: addresses.authority, abi: avaAbis.authority },
        packages: { address: addresses.packages, abi: avaAbis.packages },
        disclosure: { address: addresses.disclosure, abi: avaAbis.disclosure },
        evidence: { address: addresses.evidence, abi: avaAbis.evidence },
        kernel: { address: addresses.kernel, abi: avaAbis.kernel },
        requests: { address: addresses.requests, abi: avaAbis.requests },
        challenges: { address: addresses.challenges, abi: avaAbis.challenges },
        corrections: { address: await sdk.corrections(publicClient).then(c => c.address), abi: sdk.abiForSource('corrections')! },
        execution: { address: await sdk.execution(publicClient).then(c => c.address), abi: sdk.abiForSource('execution')! },
        offchainAnchor: { address: offchainAnchor, abi: extensions.offchainAnchor(publicClient).abi },
      },
      confirmations: 1,
    });
    const reopenedStore = new AvaOffchainStore({
      client: publicClient,
      databasePath,
      chainId: 31337,
      authorityMatrixAddress: addresses.authority,
      identityRegistryAddress: addresses.identities,
      rulePackageRegistryAddress: addresses.packages,
      anchorAddress: offchainAnchor,
    });
    try {
      // Assert persisted AvaQuery disk state BEFORE reopened.sync() can repair anything from Anvil.
      const preSyncHealth = reopened.health();
      assert.equal(preSyncHealth.indexedBlock, branchBHead.number.toString());
      assert.equal(preSyncHealth.indexedBlockHash, branchBHead.hash);
      assert.equal(reopened.hasCanonicalBlock(vestReceiptA.blockNumber, vestReceiptA.blockHash), false);
      assert.equal(reopened.hasCanonicalBlock(ev2ReceiptB.blockNumber, ev2ReceiptB.blockHash), true);
      const preSyncEvents = reopened.events({ fromBlock: ancestorBlock.number + 1n, limit: 100 }).items;
      assert.equal(JSON.stringify(preSyncEvents).includes('branch-a'), false, 'branch-A row survived on disk before sync');
      assert.equal(
        reopened.events({ fromBlock: ancestorBlock.number + 1n, event: 'GovernedObjectRegistered' }).items[0]!.args.objectCommitment,
        objCommitmentB,
      );

      // Assert persisted AvaOffchainStore disk state (reconcile_checkpoint + rolled-back receipt/batch status) BEFORE sync.
      assert.deepEqual(reopenedStore.getReconcileCheckpoint(), {
        block: branchBHead.number,
        hash: branchBHead.hash,
      });
      const persistedRA = reopenedStore.get(signedA.digest);
      assert.equal(persistedRA?.substrate, 'batched-receipt');
      assert.equal(persistedRA?.chainBatchId, undefined);
      assert.equal(reopenedStore.getBatch(prepA.batchId)?.status, 'prepared');
      const persistedRB = reopenedStore.get(signedB.digest);
      assert.equal(persistedRB?.substrate, 'anchored-receipt');
      assert.equal(persistedRB?.chainBatchId, '1');
      assert.equal(reopenedStore.getBatch(prepB.batchId)?.status, 'anchored');
      assert.equal(reopenedStore.releasePreparedBatch(prepA.batchId).releasedCount, 1);
      assert.equal(reopenedStore.get(signedA.digest)?.substrate, 'signed-receipt');

      // Re-syncing after disk verification stays on branch B.
      const reopenedHealth = await reopened.sync();
      assert.equal(reopenedHealth.indexedBlockHash, branchBHead.hash);
    } finally {
      reopenedStore.close();
      reopened.close();
    }

    // ─── (d) Explicit CanonicalSnapshotChanged test: mid-read reorg replaces block at same height ───
    const midReadSnapshot = await publicClient.request({ method: 'evm_snapshot', params: [] } as never) as string;
    const b1Receipt = await core.send(source, sdk.registerEvidence({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_SOURCE,
      subjectId: AUTH_SOURCE,
      commitment: keccak256(toHex('mid-read:fork-1')),
      evidenceTypeHash: EVIDENCE_TYPE,
      disclosurePolicyId: 1n,
      authorityId: AUTH_SOURCE,
      uri: 'ava://mid-read/fork-1',
    }));
    await assertReadFailsClosed(
      () => withCanonicalSnapshot(publicClient, async snap => {
        assert.equal(snap.blockNumber, b1Receipt.blockNumber);
        assert.equal(snap.blockHash, b1Receipt.blockHash);
        const rec = await sdk.recognition(publicClient, 1n, snap.point);
        const didRevert = await publicClient.request({ method: 'evm_revert', params: [midReadSnapshot] } as never);
        assert.equal(didRevert, true);
        const b2Receipt = await core.send(source, sdk.registerEvidence({
          appId: APP_ID,
          workflowKey: WORKFLOW_KEY,
          packageId: 1n,
          roleKey: ROLE_SOURCE,
          subjectId: AUTH_SOURCE,
          commitment: keccak256(toHex('mid-read:fork-2')),
          evidenceTypeHash: EVIDENCE_TYPE,
          disclosurePolicyId: 1n,
          authorityId: AUTH_SOURCE,
          uri: 'ava://mid-read/fork-2',
        }));
        assert.equal(b2Receipt.blockNumber, snap.blockNumber);
        assert.notEqual(b2Receipt.blockHash, snap.blockHash);
        return rec;
      }),
      'withCanonicalSnapshot(mid-read same-height reorg)',
      'ava-snapshot-changed',
    );
  } finally {
    await service.app.close().catch(() => {});
  }
});

  test('mid-sync reorg fails closed in both per-block and range modes without advancing past mismatch, then recovers', async t => {
    const runDir = await mkdtemp(join(tmpdir(), 'ava-reorg-mid-sync-anvil-'));
    t.after(() => rm(runDir, { recursive: true, force: true }));
    t.after(async () => {
      await env.publicClient.request({ method: 'evm_revert', params: [cleanSnapshot] } as never);
      cleanSnapshot = await env.publicClient.request({ method: 'evm_snapshot', params: [] } as never) as string;
    });

    const { publicClient, source, core, addresses, sdk } = env;

  for (const logFetchMode of ['per-block', 'range'] as const) {
    const baseSnap = await publicClient.request({ method: 'evm_snapshot', params: [] } as never) as string;
    const databasePath = join(runDir, `mid-sync-${logFetchMode}.sqlite`);

    let triggerReorgOnLogs = false;
    let snapshotId = '';
    const replacementCommit1 = keccak256(toHex(`mid-sync:${logFetchMode}:branch-b:1`));
    const replacementCommit2 = keccak256(toHex(`mid-sync:${logFetchMode}:branch-b:2`));
    const racingClient = createPublicClient({
      cacheTime: 0,
      transport: custom({
        request: async ({ method, params }) => {
          const result = await publicClient.request({ method, params } as never);
          if (triggerReorgOnLogs && method === 'eth_getLogs') {
            triggerReorgOnLogs = false;
            await publicClient.request({ method: 'evm_revert', params: [snapshotId] } as never);
            await core.send(source, sdk.registerEvidence({
              appId: APP_ID,
              workflowKey: WORKFLOW_KEY,
              packageId: 1n,
              roleKey: ROLE_SOURCE,
              subjectId: AUTH_SOURCE,
              commitment: replacementCommit1,
              evidenceTypeHash: EVIDENCE_TYPE,
              disclosurePolicyId: 1n,
              authorityId: AUTH_SOURCE,
              uri: `ava://mid-sync/${logFetchMode}/branch-b/1`,
            }));
            if (logFetchMode === 'range') {
              await core.send(source, sdk.registerEvidence({
                appId: APP_ID,
                workflowKey: WORKFLOW_KEY,
                packageId: 1n,
                roleKey: ROLE_SOURCE,
                subjectId: AUTH_SOURCE,
                commitment: replacementCommit2,
                evidenceTypeHash: EVIDENCE_TYPE,
                disclosurePolicyId: 1n,
                authorityId: AUTH_SOURCE,
                uri: `ava://mid-sync/${logFetchMode}/branch-b/2`,
              }));
            }
          }
          return result;
        },
      }, { retryCount: 0 }),
    });

    const query = new AvaQuery({
      client: racingClient,
      databasePath,
      sources: {
        evidence: { address: addresses.evidence, abi: avaAbis.evidence },
        kernel: { address: addresses.kernel, abi: avaAbis.kernel },
      },
      confirmations: 1,
      logFetchMode,
      syncBatchSize: 4,
    });
    try {
      const before = await query.sync();
      snapshotId = await publicClient.request({ method: 'evm_snapshot', params: [] } as never) as string;
      const orphanCommit1 = keccak256(toHex(`mid-sync:${logFetchMode}:branch-a:1`));
      const orphanReceipt1 = await core.send(source, sdk.registerEvidence({
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId: 1n,
        roleKey: ROLE_SOURCE,
        subjectId: AUTH_SOURCE,
        commitment: orphanCommit1,
        evidenceTypeHash: EVIDENCE_TYPE,
        disclosurePolicyId: 1n,
        authorityId: AUTH_SOURCE,
        uri: `ava://mid-sync/${logFetchMode}/branch-a/1`,
      }));
      if (logFetchMode === 'range') {
        // Mine a second block so fetchWindow enters the multi-block range eth_getLogs path.
        await core.send(source, sdk.registerEvidence({
          appId: APP_ID,
          workflowKey: WORKFLOW_KEY,
          packageId: 1n,
          roleKey: ROLE_SOURCE,
          subjectId: AUTH_SOURCE,
          commitment: keccak256(toHex(`mid-sync:${logFetchMode}:branch-a:2`)),
          evidenceTypeHash: EVIDENCE_TYPE,
          disclosurePolicyId: 1n,
          authorityId: AUTH_SOURCE,
          uri: `ava://mid-sync/${logFetchMode}/branch-a/2`,
        }));
      }

      triggerReorgOnLogs = true;
      await assert.rejects(() => query.sync(), /chain changed/);
      assert.equal(query.health().status, 'unavailable');
      assert.equal(query.health().indexedBlock, before.indexedBlock);
      assert.equal(query.events({ fromBlock: orphanReceipt1.blockNumber }).items.length, 0);

      const recovered = await query.sync();
      assert.equal(recovered.status, 'synced');
      assert.equal(recovered.syncMetrics?.logFetchMode, logFetchMode);
      if (logFetchMode === 'range') {
        assert.ok((recovered.syncMetrics?.rangeWindows ?? 0) >= 1, 'range mode must exercise range eth_getLogs windows');
      }
      const items = query.events({ fromBlock: orphanReceipt1.blockNumber, event: 'EvidenceRegistered' }).items;
      assert.equal(items.length, logFetchMode === 'range' ? 2 : 1);
      assert.equal(items[0]!.args.commitment, replacementCommit1);
      assert.notEqual(items[0]!.blockHash, orphanReceipt1.blockHash);
      if (logFetchMode === 'range') {
        assert.equal(items[1]!.args.commitment, replacementCommit2);
      }
      assert.equal(JSON.stringify(items).includes('branch-a'), false);
    } finally {
      query.close();
      await publicClient.request({ method: 'evm_revert', params: [baseSnap] } as never);
    }
  }
  });
});
