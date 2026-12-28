import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { keccak256, toHex, zeroAddress, zeroHash, type Address } from 'viem';
import {
  DELEGATION_SELECTORS, buildBumpPrincipalEpochCall, buildDelegatedExecutionCall, buildGrantMandateCall,
  createWorkflowSpace, recordWorkflowNodeCompletion, serializeSignedOffchainReceipt, signDelegatedOffchainReceipt,
  syncWorkflowSpace, type DelegationDomain, type OffchainReceiptDomain, type WorkflowGraph, type WorkflowSubstratePolicy,
} from '@ava-protocol/sdk';
import { AvaDecisionEvaluator, openAIDecisionsProvider, prepareDecisionOffchainReceipt } from '@ava-protocol/agent-sdk';
import { deployLocalCore } from '@ava-protocol/local-service/testing';
import { DEMO_ACTION_ATTEST, DEMO_APP_ID, DEMO_ROLE_SIGNER, DEMO_WORKFLOW_KEY } from './consumer/workflow.ts';
import { bootstrapDemoApp, withLocalAnvil, withLocalService } from './local-runtime.ts';

const hash = (label: string) => keccak256(toHex(label));
const ACTION_REGISTER_EVIDENCE = hash('ava.core.register-evidence.v1');
const ACTION_ALLOCATE = hash('ava.example.decisions-agent.action.allocate');
const EVIDENCE_TYPE = hash('ava.example.decisions-agent.evidence.v1');
const DEMO_SERVICE_TOKEN = randomBytes(32).toString('base64url');

export interface LiveAnvilDelegatedDemoResult {
  readonly extensionsVerified: boolean;
  readonly l1MandateId: string;
  readonly l2MandateId: string;
  readonly unifiedDelegationMandateId: string;
  readonly l2ExecutionsIndexed: number;
  readonly workflowReadyBeforeKillSwitch: readonly string[];
  readonly workflowPausedAfterKillSwitch: readonly { readonly nodeId: string; readonly reason: string }[];
  readonly l2MandateActiveBeforeKillSwitch: boolean;
  readonly l2MandateActiveAfterKillSwitch: boolean;
  readonly principalEpochAfterKillSwitch: string;
}

/**
 * Use delegation on Anvil to sign an off-chain receipt and register evidence on-chain.
 * Check the audit routes and sync the workflow before and after bumping the principal epoch.
 */
export async function runLiveAnvilDelegatedDemo(): Promise<LiveAnvilDelegatedDemoResult> {
  return withLocalAnvil('ava-delegated-agent-example-', async (ctx) => {
    const { chain } = ctx;
    const [admin, principalOwner, agentWallet] = chain.wallets;
    const { client } = chain;

    const core = await deployLocalCore(chain, { offchainAnchor: true, delegation: true });
    const { sdk, extensions, deploy, send } = core;
    const { evidence } = core.addresses;
    const offchainAnchor = core.offchainAnchor!, delegation = core.delegation!;

    const principalAccount = await deploy('AVADelegatedAccount', [principalOwner!.account.address, delegation]);
    await extensions.verify(client);

    const roleAdmin = hash('ava.example.delegated.role.admin');
    const adminAuth = hash('ava.example.delegated.auth.admin');
    const principalAuth = hash('ava.example.delegated.auth.principal');
    await bootstrapDemoApp(chain, core, {
      adminRole: roleAdmin,
      adminAuthorityId: adminAuth,
      appUri: 'example:delegated',
      subjects: [
        [admin!.account.address, roleAdmin, adminAuth, 'example:admin'],
        [principalAccount, DEMO_ROLE_SIGNER, principalAuth, 'example:principal-account'],
      ],
      permissions: [[DEMO_ROLE_SIGNER, DEMO_ACTION_ATTEST], [DEMO_ROLE_SIGNER, ACTION_REGISTER_EVIDENCE]],
    });

    // Enable off-chain receipt signing and on-chain evidence registration.
    const delegatableBase = { appId: DEMO_APP_ID, roleKey: DEMO_ROLE_SIGNER, maxDuration: 7200n, enabled: true };
    await send(admin!, extensions.configureDelegatableAction({
      ...delegatableBase, actionKey: DEMO_ACTION_ATTEST, target: offchainAnchor,
      selector: DELEGATION_SELECTORS.offchainReceipt, allowL1: true, allowL2: false, maxUsesCap: 0,
    }));
    await send(admin!, extensions.configureDelegatableAction({
      ...delegatableBase, actionKey: ACTION_REGISTER_EVIDENCE, target: evidence,
      selector: DELEGATION_SELECTORS.registerEvidence, allowL1: false, allowL2: true, maxUsesCap: 2,
    }));

    // Evaluate the assessment before preparing the receipt and evidence.
    const evaluator = new AvaDecisionEvaluator();
    const provider = openAIDecisionsProvider({
      create: async () => ({
        id: 'dec_delegated_demo_1', model: 'gpt-6-luna',
        answers: [{ type: 'predicate', name: 'deliverable_verified', probability: 0.94 }],
        usage: { input_tokens: 28, output_tokens: 0, total_tokens: 28 },
      }),
    });
    const [assessment, latestBlock] = await Promise.all([
      evaluator.evaluate(provider, {
        configurationId: 'example.delegated.v1',
        input: 'Milestone M1 deliverable verified with reproducible build artifact.',
        questions: [{ type: 'predicate', name: 'deliverable_verified', instructions: 'Is deliverable M1 verified?' }],
        predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
      }),
      client.getBlock(),
    ]);
    assert.equal(assessment.status, 'assessed');
    const now = latestBlock.timestamp;

    // Grant separate off-chain receipt and on-chain execution mandates to the delegate key.
    const mandateBase = {
      appId: DEMO_APP_ID, workflowKey: DEMO_WORKFLOW_KEY, roleKey: DEMO_ROLE_SIGNER, principalSubjectId: principalAuth,
      delegate: agentWallet!.account.address, exactCallHash: zeroHash, policyModule: zeroAddress,
      validAfter: now - 10n, validUntil: now + 3600n,
    };
    await send(principalOwner!, buildGrantMandateCall(principalAccount, {
      ...mandateBase, actionKey: DEMO_ACTION_ATTEST, target: offchainAnchor,
      selector: DELEGATION_SELECTORS.offchainReceipt, scopeHash: assessment.receipt.questionsHash,
      maxUses: 0, allowOffchainReceipts: true,
    }));
    const l1MandateId = 1n;

    await send(principalOwner!, buildGrantMandateCall(principalAccount, {
      ...mandateBase, actionKey: ACTION_REGISTER_EVIDENCE, target: evidence,
      selector: DELEGATION_SELECTORS.registerEvidence, scopeHash: EVIDENCE_TYPE,
      maxUses: 2, allowOffchainReceipts: false,
    }));
    const l2MandateId = 2n;

    // Sign the off-chain receipt and register evidence under the on-chain mandate.
    const delegationDomain: DelegationDomain = { chainId: 31337, verifyingContract: delegation };
    const receiptDomain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: offchainAnchor };
    const unsignedReceipt = prepareDecisionOffchainReceipt(assessment, {
      appId: DEMO_APP_ID, workflowKey: DEMO_WORKFLOW_KEY, packageId: 1n, roleKey: DEMO_ROLE_SIGNER,
      actionKey: DEMO_ACTION_ATTEST, authorityId: principalAuth, signer: principalAccount, subjectId: principalAuth,
      issuedAt: now, expiresAt: now + 1800n, uri: 'ava://example/delegated/l1/1',
    });
    const signedReceipt = await signDelegatedOffchainReceipt(
      agentWallet!.account, delegationDomain, receiptDomain, l1MandateId, unsignedReceipt,
    );
    const l2EvidenceCall = sdk.registerEvidence({
      appId: DEMO_APP_ID, workflowKey: DEMO_WORKFLOW_KEY, packageId: 1n, roleKey: DEMO_ROLE_SIGNER,
      subjectId: principalAuth, commitment: assessment.receiptHash, evidenceTypeHash: EVIDENCE_TYPE,
      disclosurePolicyId: 1n, authorityId: principalAuth, uri: 'ava://example/delegated/l2/ev/1',
    });
    await send(agentWallet!, buildDelegatedExecutionCall(principalAccount, l2MandateId, l2EvidenceCall));

    // Check the receipt metadata, mandate status and indexed execution.
    return withLocalService(ctx, core, { token: DEMO_SERVICE_TOKEN, confirmations: 1 }, async ({ httpClient }) => {
      await httpClient.submitOffchainReceipt(serializeSignedOffchainReceipt(signedReceipt));
      await httpClient.sync();

      const [unified, mandateBefore, executions] = await Promise.all([
        httpClient.unifiedProjection({ appId: DEMO_APP_ID, workflowKey: DEMO_WORKFLOW_KEY, limit: 20 }),
        httpClient.delegationMandate(l2MandateId),
        httpClient.delegationExecutions({ appId: DEMO_APP_ID, delegate: agentWallet!.account.address.toLowerCase() as Address }),
      ]);
      const l1Item = unified.items.find(
        (item): item is Extract<typeof item, { kind: 'offchain-receipt' }> =>
          item.kind === 'offchain-receipt' && item.digest.toLowerCase() === signedReceipt.digest.toLowerCase(),
      );
      assert.ok(l1Item?.delegation, 'Unified projection must surface delegation mandate attribution');

      // Compare the workflow before and after invalidating the mandates.
      const graph: WorkflowGraph = {
        version: 'ava.workflow-graph.v1', appId: DEMO_APP_ID, workflowKey: DEMO_WORKFLOW_KEY,
        nodes: [
          { id: 'ai_screen', stage: 'attribution', actionKey: DEMO_ACTION_ATTEST, delegation: { allowed: true, mandateRequired: true } },
          { id: 'ai_followup', stage: 'attribution', actionKey: DEMO_ACTION_ATTEST, dependsOn: ['ai_screen'], delegation: { allowed: true, mandateRequired: true } },
          { id: 'allocate_action', stage: 'allocation', actionKey: ACTION_ALLOCATE, dependsOn: ['ai_followup'], delegation: { allowed: false } },
        ],
      };
      const policy: WorkflowSubstratePolicy = {
        version: 'ava.substrate-policy.v1', appId: DEMO_APP_ID, workflowKey: DEMO_WORKFLOW_KEY, fallbackTier: 'onchain',
        rules: [
          { actionKey: DEMO_ACTION_ATTEST, defaultTier: 'anchored-receipt', maxAnchorLagSeconds: 300 },
          { actionKey: ACTION_ALLOCATE, defaultTier: 'onchain' },
        ],
      };
      let space = createWorkflowSpace(graph, 'space:delegated-demo');
      space = recordWorkflowNodeCompletion(graph, space, 'ai_screen', {
        outcome: 'accepted', l1ReceiptDigest: signedReceipt.digest, l1Signer: principalAccount, mandateId: l1MandateId,
      });
      space = { ...space, nodes: { ...space.nodes, ai_followup: { status: 'pending', mandateId: l1MandateId } } };

      const syncBefore = await syncWorkflowSpace(client, sdk, graph, space, policy, { extensions });

      // Bumping the epoch invalidates the principal's existing mandates.
      await send(principalOwner!, buildBumpPrincipalEpochCall(principalAccount));
      await httpClient.sync();

      const [mandateAfter, syncAfter] = await Promise.all([
        httpClient.delegationMandate(l2MandateId),
        syncWorkflowSpace(client, sdk, graph, space, policy, { extensions }),
      ]);

      return {
        extensionsVerified: true,
        l1MandateId: l1MandateId.toString(),
        l2MandateId: l2MandateId.toString(),
        unifiedDelegationMandateId: l1Item.delegation.mandateId,
        l2ExecutionsIndexed: executions.items.length,
        workflowReadyBeforeKillSwitch: syncBefore.evaluation.ready.map(r => r.nodeId),
        workflowPausedAfterKillSwitch: syncAfter.evaluation.paused.map(p => ({ nodeId: p.nodeId, reason: p.reason })),
        l2MandateActiveBeforeKillSwitch: mandateBefore.active,
        l2MandateActiveAfterKillSwitch: mandateAfter.active,
        principalEpochAfterKillSwitch: mandateAfter.currentPrincipalEpoch,
      };
    });
  });
}
