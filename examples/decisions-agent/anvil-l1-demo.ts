import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { keccak256, toHex, type Hex } from 'viem';
import { serializeSignedOffchainReceipt, type OffchainReceiptDomain } from '@ava-protocol/sdk';
import { deployLocalCore } from '@ava-protocol/local-service/testing';
import { DEMO_ACTION_ATTEST, DEMO_APP_ID, DEMO_ROLE_SIGNER, DEMO_WORKFLOW_KEY, runL1DecisionsWorkflow, type DemoSignerLike } from './consumer/workflow.ts';
import { bootstrapDemoApp, withLocalAnvil, withLocalService } from './local-runtime.ts';

const hash = (label: string) => keccak256(toHex(label));
const ACTION_ANCHOR_BATCH = hash('ava.extension.offchain.anchor-batch.v1');
const ROLE_ANCHOR = hash('ava.example.decisions-agent.role.anchor');
const DEMO_SERVICE_TOKEN = randomBytes(32).toString('base64url');

export interface LiveAnvilDemoResult {
  readonly extensionsVerified: boolean;
  readonly submittedSubstrate: string;
  readonly anchoredSubstrate: string;
  readonly chainBatchId: string;
  readonly materializedReceiptDigest: Hex;
  readonly materializedCommitment: Hex;
  readonly materializedScopeHash: Hex;
  readonly assessmentReceiptHash: Hex;
  readonly assessmentQuestionsHash: Hex;
}

/**
 * Submit an off-chain decision receipt to the local service over loopback HTTP.
 * Anchor its batch on Anvil and materialize the receipt from a separate relayer account.
 */
export async function runLiveAnvilL1Demo(): Promise<LiveAnvilDemoResult> {
  return withLocalAnvil('ava-decisions-agent-example-', async (ctx) => {
    const { chain } = ctx;
    const [admin, signer, anchorActor, relayer] = chain.wallets;
    const { client } = chain;

    const core = await deployLocalCore(chain, { offchainAnchor: true });
    const { extensions, send } = core;
    const offchainAnchor = core.offchainAnchor!;
    const roleAdmin = hash('ava.example.role.admin');
    const adminAuth = hash('ava.example.auth.admin');
    const signerAuth = hash('ava.example.auth.signer');
    const anchorAuth = hash('ava.example.auth.anchor');

    await bootstrapDemoApp(chain, core, {
      adminRole: roleAdmin,
      adminAuthorityId: adminAuth,
      appUri: 'example:app',
      subjects: [
        [admin!.account.address, roleAdmin, adminAuth, 'example:admin'],
        [signer!.account.address, DEMO_ROLE_SIGNER, signerAuth, 'example:signer'],
        [anchorActor!.account.address, ROLE_ANCHOR, anchorAuth, 'example:anchor'],
      ],
      permissions: [[DEMO_ROLE_SIGNER, DEMO_ACTION_ATTEST], [ROLE_ANCHOR, ACTION_ANCHOR_BATCH]],
    });
    await extensions.verify(client);

    return withLocalService(ctx, core, { token: DEMO_SERVICE_TOKEN }, async ({ service, httpClient }) => {
      const now = (await client.getBlock()).timestamp;
      const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: offchainAnchor };
      const signerLike: DemoSignerLike = {
        address: signer!.account.address,
        signTypedData: a => signer!.signTypedData(a as Parameters<typeof signer.signTypedData>[0]),
      };
      const l1 = await runL1DecisionsWorkflow({
        signer: signerLike, domain, authorityId: signerAuth, subjectId: signerAuth, issuedAt: now, expiresAt: now + 3600n,
      });

      const submitted = await httpClient.submitOffchainReceipt(serializeSignedOffchainReceipt(l1.signedReceipt));
      const prepared = await httpClient.prepareOffchainBatch({
        appId: DEMO_APP_ID, workflowKey: DEMO_WORKFLOW_KEY, packageId: 1n, roleKey: ROLE_ANCHOR, authorityId: anchorAuth,
      });
      await send(anchorActor!, prepared.call);
      await service.sync();

      const anchored = await httpClient.offchainReceipt(l1.signedReceipt.digest);
      await send(relayer!, extensions.materializeAnchoredReceipt(
        BigInt(anchored.chainBatchId!), l1.unsignedReceipt, anchored.merkleProof!, l1.signedReceipt.signature,
      ));
      await service.sync();

      const matRecord = await extensions.materializedOffchainReceipt(client, 1n);
      assert.equal(matRecord.receiptDigest, l1.signedReceipt.digest);
      assert.equal(matRecord.commitment, l1.assessed.receiptHash);
      assert.equal(matRecord.scopeHash, l1.assessed.receipt.questionsHash);

      return {
        extensionsVerified: true,
        submittedSubstrate: submitted.substrate,
        anchoredSubstrate: anchored.substrate,
        chainBatchId: anchored.chainBatchId!,
        materializedReceiptDigest: matRecord.receiptDigest,
        materializedCommitment: matRecord.commitment,
        materializedScopeHash: matRecord.scopeHash,
        assessmentReceiptHash: l1.assessed.receiptHash,
        assessmentQuestionsHash: l1.assessed.receipt.questionsHash,
      };
    });
  });
}
