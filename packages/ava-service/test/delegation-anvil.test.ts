import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  keccak256,
  toHex,
  zeroAddress,
  zeroHash,
  type Address,
  type Hex,
} from 'viem';
import {
  AvaExtensions,
  AvaServiceClient,
  AvaServiceError,
  DELEGATION_SELECTORS,
  RecognitionStatus,
  Stage,
  avaAbis,
  buildBumpPrincipalEpochCall,
  buildDelegatedExecutionCall,
  buildGrantMandateCall,
  buildReceiptMerkleBatch,
  buildRelayedDelegatedExecutionCall,
  createWorkflowSpace,
  decodeDelegatedL1Signature,
  delegatedAccountAbi,
  recordWorkflowNodeCompletion,
  serializeSignedOffchainReceipt,
  signDelegatedExecution,
  signDelegatedOffchainReceipt,
  signDelegatedSignedEvidence,
  signOffchainReceipt,
  syncWorkflowSpace,
  verifyOffchainReceiptSignature,
  type DelegationDomain,
  type OffchainReceiptDomain,
  type SignedEvidenceRegistration,
  type WorkflowGraph,
  type WorkflowSubstratePolicy,
} from '@ava-protocol/sdk';
import {
  AvaDecisionEvaluator,
  openAIDecisionsProvider,
  prepareDecisionOffchainReceipt,
} from '../../ava-agent-sdk/src/index.ts';
import { buildAvaService } from '../src/server.ts';
import { bootstrapLocalApp, deployLocalCore, localChain } from '../src/testing.ts';

const APP_ID = keccak256(toHex('ava.delegation.anvil.e2e.app'));
const WORKFLOW_KEY = keccak256(toHex('ava.delegation.anvil.e2e.workflow'));
const ROLE_ADMIN = keccak256(toHex('ava.delegation.anvil.role.admin'));
const ROLE_PRINCIPAL = keccak256(toHex('ava.delegation.anvil.role.principal'));
const ROLE_ANCHOR = keccak256(toHex('ava.delegation.anvil.role.anchor'));
const ACTION_REGISTER_EVIDENCE = keccak256(toHex('ava.core.register-evidence.v1'));
const ACTION_REGISTER_OBJECT = keccak256(toHex('ava.core.register-governed-object.v1'));
const ACTION_FORM_STATE = keccak256(toHex('ava.core.form-recognised-state.v1'));
const ACTION_VEST_STATE = keccak256(toHex('ava.core.vest-recognised-state.v1'));
const ACTION_FILE_CHALLENGE = keccak256(toHex('ava.extension.challenge.file.v1'));
const ACTION_SCREEN_CHALLENGE = keccak256(toHex('ava.extension.challenge.screen.v1'));
const ACTION_RESOLVE_CHALLENGE = keccak256(toHex('ava.extension.challenge.resolve.v1'));
const ACTION_ANCHOR_BATCH = keccak256(toHex('ava.extension.offchain.anchor-batch.v1'));
const ACTION_ATTEST = keccak256(toHex('ava.delegation.anvil.action.attest'));
const ACTION_ALLOCATE = keccak256(toHex('ava.delegation.anvil.action.allocate'));
const EVIDENCE_TYPE = keccak256(toHex('ava.delegation.anvil.evidence.type'));
const OBJECT_TYPE = keccak256(toHex('ava.delegation.anvil.object.type'));
const SERVICE_TOKEN = 'delegation-anvil-service-token-32-chars-min';

test('a principal epoch change invalidates delegated L1 signatures and blocks L2 calls under the old mandate', async () => {
  const chain = await localChain();
  try {
    const admin = chain.wallets[0]!;
    const principalOwner = chain.wallets[1]!;
    const agentWallet = chain.wallets[2]!;
    const anchorActor = chain.wallets[3]!;
    const relayer = chain.wallets[4]!;
    const client = chain.client;

    const core = await deployLocalCore(chain, { offchainAnchor: true, delegation: true });
    const { sdk, extensions, deploy, send } = core;
    const { evidence } = core.addresses;
    const offchainAnchor = core.offchainAnchor!;
    const delegation = core.delegation!;
    const principalAccount = await deploy('AVADelegatedAccount', [principalOwner.account.address, delegation]);

    // Verify the delegation registry is bound to the configured governance kernel.
    await extensions.verify(client);

    // Register the application, principal account, permissions, policy, and rule package.
    const adminAuth = keccak256(toHex('e2e.auth.admin'));
    const principalAuth = keccak256(toHex('e2e.auth.principal'));
    const anchorAuth = keccak256(toHex('e2e.auth.anchor'));

    await bootstrapLocalApp(chain, core, {
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      adminRole: ROLE_ADMIN,
      adminAuthorityId: adminAuth,
      appUri: 'test:e2e',
      disclosureUri: 'ava://disc',
      packageUri: 'ava://pkg/1',
      bindChallenges: true,
      subjects: [
        [admin.account.address, ROLE_ADMIN, adminAuth, 'test:admin'],
        [principalAccount, ROLE_PRINCIPAL, principalAuth, 'test:principal-delegated-account'],
        [anchorActor.account.address, ROLE_ANCHOR, anchorAuth, 'test:anchor'],
      ],
      permissions: [
        [ROLE_ADMIN, ACTION_REGISTER_EVIDENCE],
        [ROLE_ADMIN, ACTION_REGISTER_OBJECT],
        [ROLE_ADMIN, ACTION_FORM_STATE],
        [ROLE_ADMIN, ACTION_VEST_STATE],
        [ROLE_ADMIN, ACTION_FILE_CHALLENGE],
        [ROLE_ANCHOR, ACTION_SCREEN_CHALLENGE],
        [ROLE_ANCHOR, ACTION_RESOLVE_CHALLENGE],
        [ROLE_ANCHOR, ACTION_REGISTER_EVIDENCE],
        [ROLE_PRINCIPAL, ACTION_ATTEST],
        [ROLE_PRINCIPAL, ACTION_REGISTER_EVIDENCE],
        [ROLE_ANCHOR, ACTION_ANCHOR_BATCH],
      ],
    });

    // Enable delegated receipt signing, signed-evidence submission, and on-chain evidence registration.
    await send(admin, extensions.configureDelegatableAction({
      appId: APP_ID,
      roleKey: ROLE_PRINCIPAL,
      actionKey: ACTION_ATTEST,
      target: offchainAnchor,
      selector: DELEGATION_SELECTORS.offchainReceipt,
      allowL1: true,
      allowL2: false,
      maxDuration: 7200n,
      maxUsesCap: 0,
      enabled: true,
    }));
    await send(admin, extensions.configureDelegatableAction({
      appId: APP_ID,
      roleKey: ROLE_PRINCIPAL,
      actionKey: ACTION_REGISTER_EVIDENCE,
      target: evidence,
      selector: DELEGATION_SELECTORS.signedEvidence,
      allowL1: true,
      allowL2: false,
      maxDuration: 7200n,
      maxUsesCap: 0,
      enabled: true,
    }));
    await send(admin, extensions.configureDelegatableAction({
      appId: APP_ID,
      roleKey: ROLE_PRINCIPAL,
      actionKey: ACTION_REGISTER_EVIDENCE,
      target: evidence,
      selector: DELEGATION_SELECTORS.registerEvidence,
      allowL1: false,
      allowL2: true,
      maxDuration: 7200n,
      maxUsesCap: 3,
      enabled: true,
    }));

    // Use the Agent SDK to evaluate the question before the delegate signs a receipt.
    const evaluator = new AvaDecisionEvaluator();
    const decisionProvider = openAIDecisionsProvider({
      create: async () => ({
        id: 'dec_e2e_1',
        model: 'gpt-6-luna',
        answers: [{ type: 'predicate', name: 'milestone_met', probability: 0.95 }],
        usage: { input_tokens: 32, output_tokens: 0, total_tokens: 32 },
      }),
    });
    const assessment = await evaluator.evaluate(decisionProvider, {
      configurationId: 'delegation.e2e.v1',
      input: 'Milestone M1 deliverables verified with signed commit receipt.',
      questions: [{ type: 'predicate', name: 'milestone_met', instructions: 'Were all M1 deliverables met?' }],
      predicateThresholds: { rejectAtMost: 0.2, acceptAtLeast: 0.8 },
    });
    assert.equal(assessment.status, 'assessed');

    const block = await client.getBlock();
    const nowTs = block.timestamp;

    // The principal grants an L1 mandate scoped to the assessment's questions hash.
    await send(principalOwner, buildGrantMandateCall(principalAccount, {
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      roleKey: ROLE_PRINCIPAL,
      actionKey: ACTION_ATTEST,
      principalSubjectId: principalAuth,
      delegate: agentWallet.account.address,
      target: offchainAnchor,
      selector: DELEGATION_SELECTORS.offchainReceipt,
      scopeHash: assessment.receipt.questionsHash,
      exactCallHash: zeroHash,
      policyModule: zeroAddress,
      validAfter: nowTs - 10n,
      validUntil: nowTs + 3600n,
      maxUses: 0,
      allowOffchainReceipts: true,
    }));
    const l1MandateId = 1n;
    assert.equal(await extensions.isMandateActive(client, l1MandateId), true);

    // Verify the agent's signature under the L1 mandate at a historical block, then anchor and materialize the receipt.
    const receipt = prepareDecisionOffchainReceipt(assessment, {
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_PRINCIPAL,
      actionKey: ACTION_ATTEST,
      authorityId: principalAuth,
      signer: principalAccount,
      subjectId: principalAuth,
      issuedAt: nowTs,
      expiresAt: nowTs + 1800n,
      uri: 'ava://decisions/e2e/1',
    });
    const delegationDomain: DelegationDomain = { chainId: 31337, verifyingContract: delegation };
    const receiptDomain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: offchainAnchor };
    const signedReceipt = await signDelegatedOffchainReceipt(
      agentWallet.account,
      delegationDomain,
      receiptDomain,
      l1MandateId,
      receipt,
    );
    const decodedSig = decodeDelegatedL1Signature(signedReceipt.signature);
    assert.equal(decodedSig?.mandateId, l1MandateId);

    const checkpointBlock = await client.getBlock();
    const validHist = await verifyOffchainReceiptSignature(client, signedReceipt, {
      blockNumber: checkpointBlock.number,
      blockHash: checkpointBlock.hash,
      timestamp: checkpointBlock.timestamp,
    });
    assert.equal(validHist, true, 'ERC-1271 historical verification of delegated L1 receipt must pass');

    const tree = buildReceiptMerkleBatch([signedReceipt.digest]);
    await client.waitForTransactionReceipt({
      hash: await anchorActor.writeContract({
        address: offchainAnchor,
        abi: extensions.offchainAnchor(client).abi,
        functionName: 'anchorBatch',
        args: [{
          appId: APP_ID,
          workflowKey: WORKFLOW_KEY,
          packageId: 1n,
          roleKey: ROLE_ANCHOR,
          authorityId: anchorAuth,
          batchRoot: tree.root,
          leafCount: 1,
          windowStart: nowTs,
          windowEnd: nowTs,
          batchURI: 'ava://batch/e2e/1',
        }],
      }),
    });
    await client.waitForTransactionReceipt({
      hash: await relayer.writeContract({
        address: offchainAnchor,
        abi: extensions.offchainAnchor(client).abi,
        functionName: 'materializeAnchoredReceipt',
        args: [1n, signedReceipt.receipt, tree.getProof(0), signedReceipt.signature],
      }),
    });
    const mat = await extensions.materializedOffchainReceipt(client, 1n);
    assert.equal(mat.signer.toLowerCase(), principalAccount.toLowerCase());
    assert.equal(mat.commitment, assessment.receiptHash);

    // Relay the signed evidence and read its Core ID after the contract verifies the delegate's signature via ERC-1271.
    await send(principalOwner, buildGrantMandateCall(principalAccount, {
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      roleKey: ROLE_PRINCIPAL,
      actionKey: ACTION_REGISTER_EVIDENCE,
      principalSubjectId: principalAuth,
      delegate: agentWallet.account.address,
      target: evidence,
      selector: DELEGATION_SELECTORS.signedEvidence,
      scopeHash: EVIDENCE_TYPE,
      exactCallHash: zeroHash,
      policyModule: zeroAddress,
      validAfter: nowTs - 10n,
      validUntil: nowTs + 3600n,
      maxUses: 0,
      allowOffchainReceipts: true,
    }));
    const l1EvMandateId = 2n;
    const evReg: SignedEvidenceRegistration = {
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_PRINCIPAL,
      subjectId: principalAuth,
      commitment: keccak256(toHex('e2e.l1.ev')),
      evidenceTypeHash: EVIDENCE_TYPE,
      disclosurePolicyId: 1n,
      authorityId: principalAuth,
      uri: 'ava://e2e/l1-ev',
      signer: principalAccount,
      deadline: nowTs + 1800n,
      nonce: keccak256(toHex('e2e.l1.ev.nonce')),
    };
    const signedEv = await signDelegatedSignedEvidence(
      agentWallet.account,
      delegationDomain,
      { chainId: 31337, verifyingContract: evidence },
      l1EvMandateId,
      evReg,
    );
    await client.waitForTransactionReceipt({
      hash: await relayer.writeContract({
        address: evidence,
        abi: avaAbis.evidence,
        functionName: 'registerSignedEvidence',
        args: [
          {
            appId: evReg.appId,
            workflowKey: evReg.workflowKey,
            packageId: evReg.packageId,
            roleKey: evReg.roleKey,
            subjectId: evReg.subjectId,
            commitment: evReg.commitment,
            evidenceTypeHash: evReg.evidenceTypeHash,
            disclosurePolicyId: evReg.disclosurePolicyId,
            authorityId: evReg.authorityId,
            uri: evReg.uri,
          },
          principalAccount,
          evReg.deadline,
          evReg.nonce,
          signedEv.signature,
        ],
      }),
    });
    const ev1 = await sdk.contracts(client).evidence.read.getEvidence([1n]);
    assert.equal(ev1.registeredBy.toLowerCase(), principalAccount.toLowerCase());

    // Check direct and EIP-712 relayed execution and invalidate the mandates by bumping the principal epoch.
    await send(principalOwner, buildGrantMandateCall(principalAccount, {
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      roleKey: ROLE_PRINCIPAL,
      actionKey: ACTION_REGISTER_EVIDENCE,
      principalSubjectId: principalAuth,
      delegate: agentWallet.account.address,
      target: evidence,
      selector: DELEGATION_SELECTORS.registerEvidence,
      scopeHash: EVIDENCE_TYPE,
      exactCallHash: zeroHash,
      policyModule: zeroAddress,
      validAfter: nowTs - 10n,
      validUntil: nowTs + 3600n,
      maxUses: 3,
      allowOffchainReceipts: false,
    }));
    const l2MandateId = 3n;

    const l2EvCall1 = sdk.registerEvidence({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_PRINCIPAL,
      subjectId: principalAuth,
      commitment: keccak256(toHex('e2e.l2.direct')),
      evidenceTypeHash: EVIDENCE_TYPE,
      disclosurePolicyId: 1n,
      authorityId: principalAuth,
      uri: 'ava://e2e/l2-direct',
    });
    await send(agentWallet, buildDelegatedExecutionCall(principalAccount, l2MandateId, l2EvCall1));

    const l2EvCall2 = sdk.registerEvidence({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_PRINCIPAL,
      subjectId: principalAuth,
      commitment: keccak256(toHex('e2e.l2.relayed')),
      evidenceTypeHash: EVIDENCE_TYPE,
      disclosurePolicyId: 1n,
      authorityId: principalAuth,
      uri: 'ava://e2e/l2-relayed',
    });
    const signedExec = await signDelegatedExecution(agentWallet.account, delegationDomain, {
      principalAccount,
      mandateId: l2MandateId,
      call: l2EvCall2,
      deadline: nowTs + 1800n,
    });
    await send(relayer, buildRelayedDelegatedExecutionCall(signedExec));
    assert.equal((await extensions.mandate(client, l2MandateId)).usedCount, 2);

    // Check the service’s delegation routes against the events indexed on Anvil.
    const serviceDir = await mkdtemp(join(tmpdir(), 'ava-delegation-svc-'));
    const service = await buildAvaService({
      client,
      sdk,
      extensions,
      databasePath: join(serviceDir, 'service.sqlite'),
      token: SERVICE_TOKEN,
      confirmations: 1,
      enableOffchainReceipts: true,
    });
    const mineOne = async () => {
      await client.request({ method: 'evm_mine' as never });
    };
    try {
      const address = await service.app.listen({ host: '127.0.0.1', port: 0 });
      const svc = new AvaServiceClient(address, SERVICE_TOKEN);

      // Submit one receipt signed under the mandate and one signed directly by the owner, then sync the service.
      const serviceReceipt = await signDelegatedOffchainReceipt(
        agentWallet.account,
        delegationDomain,
        receiptDomain,
        l1MandateId,
        { ...receipt, nonce: keccak256(toHex('e2e.service.l1.nonce')), uri: 'ava://decisions/e2e/service' },
      );
      const ownerDirectReceipt = await signOffchainReceipt(
        principalOwner.account,
        receiptDomain,
        { ...receipt, nonce: keccak256(toHex('e2e.service.l1.owner-direct')), uri: 'ava://decisions/e2e/owner-direct' },
      );
      await svc.submitOffchainReceipt(serializeSignedOffchainReceipt(serviceReceipt));
      await svc.submitOffchainReceipt(serializeSignedOffchainReceipt(ownerDirectReceipt));
      await mineOne();
      await svc.sync();

      // The unified projection returns both receipts and attaches mandate metadata to the delegated one.
      const unified = await svc.unifiedProjection({ appId: APP_ID, workflowKey: WORKFLOW_KEY, limit: 20 });
      const delegatedItem = unified.items.find(
        (item): item is Extract<typeof item, { kind: 'offchain-receipt' }> =>
          item.kind === 'offchain-receipt' && item.digest.toLowerCase() === serviceReceipt.digest.toLowerCase(),
      );
      assert.ok(delegatedItem, 'unified projection must contain submitted delegated L1 receipt');
      assert.ok(delegatedItem.delegation, 'unified projection must include delegation metadata');
      assert.equal(delegatedItem.delegation.mandateId, l1MandateId.toString());
      assert.equal(delegatedItem.delegation.verifyingContract.toLowerCase(), offchainAnchor.toLowerCase());
      assert.equal(delegatedItem.delegation.kind, 1);

      const directItem = unified.items.find(
        (item): item is Extract<typeof item, { kind: 'offchain-receipt' }> =>
          item.kind === 'offchain-receipt' && item.digest.toLowerCase() === ownerDirectReceipt.digest.toLowerCase(),
      );
      assert.ok(directItem, 'unified projection must contain owner-direct L1 receipt');
      assert.equal(directItem.delegation, undefined, 'non-delegated L1 receipt must omit delegation metadata');

      // Read the mandate’s active status along with its grant and execution events.
      const mandateProj = await svc.delegationMandate(l2MandateId);
      assert.equal(mandateProj.active, true);
      assert.equal(mandateProj.currentPrincipalEpoch, '0');
      assert.equal(mandateProj.mandate.usedCount, 2);
      assert.ok(mandateProj.events.some(e => e.event === 'MandateGranted'));
      assert.equal(mandateProj.events.filter(e => e.event === 'DelegatedActionExecuted').length, 2);

      // A missing mandate returns 404 mandate_not_found.
      await assert.rejects(
        () => svc.delegationMandate(999n),
        (err: unknown) => err instanceof AvaServiceError && err.status === 404 && err.code === 'mandate_not_found',
      );

      // Query executions by mandate ID or delegate address. Both all-lowercase and all-uppercase address bodies are accepted.
      const byMandate = await svc.delegationExecutions({ appId: APP_ID, mandateId: l2MandateId });
      assert.equal(byMandate.items.length, 2);
      const byLowerDelegate = await svc.delegationExecutions({
        appId: APP_ID,
        delegate: agentWallet.account.address.toLowerCase() as Address,
      });
      assert.equal(byLowerDelegate.items.length, 2);
      const upperDelegateRes = await fetch(
        `${address}/v1/delegation/executions?appId=${APP_ID}&delegate=0x${agentWallet.account.address.slice(2).toUpperCase()}`,
      );
      assert.equal(upperDelegateRes.status, 200);
      assert.equal((await upperDelegateRes.json() as { items: unknown[] }).items.length, 2);

      // An invalid checksum or a combination of mandateId and delegate returns 400 invalid_request.
      const badChecksum = `0x${agentWallet.account.address.slice(2).replace(/[a-fA-F]/g, ch => (ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase()))}`;
      const badChecksumRes = await fetch(`${address}/v1/delegation/executions?delegate=${badChecksum}`);
      assert.equal(badChecksumRes.status, 400);
      assert.deepEqual(await badChecksumRes.json(), { error: 'invalid_request' });

      const combinedRes = await fetch(`${address}/v1/delegation/executions?mandateId=3&delegate=${agentWallet.account.address}`);
      assert.equal(combinedRes.status, 400);
      assert.deepEqual(await combinedRes.json(), { error: 'invalid_request' });

      // Vest milestone state 1 at transition 2, then register object 2 with a dependency on that transition.
      // The SDK uses those records to evaluate workflow readiness.
      await send(admin, sdk.registerObject({
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId: 1n,
        roleKey: ROLE_ADMIN,
        objectTypeKey: OBJECT_TYPE,
        objectCommitment: keccak256(toHex('wf.obj.milestone')),
        parentObjectId: 0n,
        subjectId: principalAuth,
        evidenceReceiptId: 1n,
        disclosurePolicyId: 1n,
        metadataHash: keccak256(toHex('wf.meta.milestone')),
        authorityId: adminAuth,
        uri: 'ava://wf/obj/1',
      }));
      await send(admin, sdk.formRecognition({
        governedObjectId: 1n,
        roleKey: ROLE_ADMIN,
        authorityId: adminAuth,
        stage: Stage.Verification,
        status: RecognitionStatus.Challengeable,
        reasonHash: keccak256(toHex('wf.form.1')),
        reasonURI: 'ava://wf/form/1',
      }));
      await send(admin, sdk.vest({
        recognisedStateId: 1n,
        roleKey: ROLE_ADMIN,
        authorityId: adminAuth,
        toStatus: RecognitionStatus.Vested,
        reasonHash: keccak256(toHex('wf.vest.1')),
        reasonURI: 'ava://wf/vest/1',
      }));
      await send(admin, sdk.registerObjectWithDependencies({
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId: 1n,
        roleKey: ROLE_ADMIN,
        objectTypeKey: OBJECT_TYPE,
        objectCommitment: keccak256(toHex('wf.obj.dependent')),
        parentObjectId: 0n,
        subjectId: principalAuth,
        evidenceReceiptId: 1n,
        disclosurePolicyId: 1n,
        metadataHash: keccak256(toHex('wf.meta.dependent')),
        authorityId: adminAuth,
        uri: 'ava://wf/obj/2',
      }, [{ recognisedStateId: 1n, transitionId: 2n }]));

      const workflowGraph: WorkflowGraph = {
        version: 'ava.workflow-graph.v1',
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        nodes: [
          { id: 'ai_screen', stage: 'attribution', actionKey: ACTION_ATTEST, delegation: { allowed: true, mandateRequired: true } },
          { id: 'verify_milestone', stage: 'verification', actionKey: ACTION_VEST_STATE, dependsOn: ['ai_screen'], delegation: { allowed: false } },
          { id: 'dependent_check', stage: 'verification', actionKey: ACTION_REGISTER_OBJECT, dependsOn: ['verify_milestone'], delegation: { allowed: false } },
          { id: 'allocate_action', stage: 'allocation', actionKey: ACTION_ALLOCATE, dependsOn: ['dependent_check'], delegation: { allowed: false } },
          { id: 'pending_agent_step', stage: 'attribution', actionKey: ACTION_ATTEST, dependsOn: ['ai_screen'], delegation: { allowed: true, mandateRequired: true } },
        ],
      };
      const workflowPolicy: WorkflowSubstratePolicy = {
        version: 'ava.substrate-policy.v1',
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        fallbackTier: 'onchain',
        rules: [
          { actionKey: ACTION_ATTEST, defaultTier: 'anchored-receipt', maxAnchorLagSeconds: 300 },
          { actionKey: ACTION_VEST_STATE, defaultTier: 'onchain' },
          { actionKey: ACTION_REGISTER_OBJECT, defaultTier: 'onchain' },
          { actionKey: ACTION_ALLOCATE, defaultTier: 'onchain' },
        ],
      };

      let space = createWorkflowSpace(workflowGraph, 'space:anvil-workflow');
      space = recordWorkflowNodeCompletion(workflowGraph, space, 'ai_screen', {
        outcome: 'accepted',
        l1ReceiptDigest: signedReceipt.digest,
        l1Signer: principalAccount,
        mandateId: l1MandateId,
      });
      space = recordWorkflowNodeCompletion(workflowGraph, space, 'verify_milestone', {
        outcome: 'vested',
        governedObjectId: 1n,
        recognisedStateId: 1n,
        transitionId: 2n,
      });
      space = recordWorkflowNodeCompletion(workflowGraph, space, 'dependent_check', {
        outcome: 'registered',
        governedObjectId: 2n,
      });
      space = {
        ...space,
        nodes: {
          ...space.nodes,
          pending_agent_step: { status: 'pending', mandateId: l1MandateId },
        },
      };

      // Workflow sync requires the anchor extension for pinned L1 receipts and delegation for pending mandates.
      await assert.rejects(
        () => syncWorkflowSpace(client, sdk, workflowGraph, space, workflowPolicy),
        /addresses\.offchainAnchor/,
      );
      await assert.rejects(
        () => syncWorkflowSpace(client, sdk, workflowGraph, space, workflowPolicy, {
          extensions: new AvaExtensions(sdk, { offchainAnchor }),
        }),
        /addresses\.delegation/,
      );

      // With current support, the SDK lists the Allocation and agent steps as ready on their respective substrates.
      const healthySync = await syncWorkflowSpace(client, sdk, workflowGraph, space, workflowPolicy, { extensions });
      assert.equal(healthySync.evaluation.invalidatedReliances.length, 0);
      assert.deepEqual(
        healthySync.evaluation.ready.map(r => [r.nodeId, r.substrate.tier]),
        [['pending_agent_step', 'anchored-receipt'], ['allocate_action', 'onchain']],
      );
      const healthyBlock = healthySync.snapshot.blockNumber;

      // Correct state 1 to Downgraded. The correction advances its transition and invalidates object 2’s dependency.
      await send(admin, sdk.registerEvidence({
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId: 1n,
        roleKey: ROLE_ADMIN,
        subjectId: adminAuth,
        commitment: keccak256(toHex('wf.ev.challenge')),
        evidenceTypeHash: EVIDENCE_TYPE,
        disclosurePolicyId: 1n,
        authorityId: adminAuth,
        uri: 'ava://wf/ev/challenge',
      }));
      await send(admin, sdk.registerObject({
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId: 1n,
        roleKey: ROLE_ADMIN,
        objectTypeKey: OBJECT_TYPE,
        objectCommitment: keccak256(toHex('wf.obj.challenge')),
        parentObjectId: 1n,
        subjectId: adminAuth,
        evidenceReceiptId: 4n,
        disclosurePolicyId: 1n,
        metadataHash: keccak256(toHex('wf.meta.challenge')),
        authorityId: adminAuth,
        uri: 'ava://wf/obj/3',
      }));
      await send(admin, sdk.formRecognition({
        governedObjectId: 3n,
        roleKey: ROLE_ADMIN,
        authorityId: adminAuth,
        stage: Stage.Verification,
        status: RecognitionStatus.Registered,
        reasonHash: keccak256(toHex('wf.challenge.form')),
        reasonURI: 'ava://wf/challenge/form',
      }));
      await send(admin, sdk.fileChallenge({
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId: 1n,
        challengeRecognisedStateId: 2n,
        challengedRecognisedStateId: 1n,
        roleKey: ROLE_ADMIN,
        reasonHash: keccak256(toHex('wf.challenge.file')),
        reasonURI: 'ava://wf/challenge/file',
      }));
      await send(anchorActor, sdk.registerEvidence({
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId: 1n,
        roleKey: ROLE_ANCHOR,
        subjectId: anchorAuth,
        commitment: keccak256(toHex('wf.ev.decision')),
        evidenceTypeHash: EVIDENCE_TYPE,
        disclosurePolicyId: 1n,
        authorityId: anchorAuth,
        uri: 'ava://wf/ev/decision',
      }));
      await send(anchorActor, sdk.screenChallenge(1n, { roleKey: ROLE_ANCHOR, authorityId: anchorAuth }));
      await send(anchorActor, sdk.resolveChallenge({
        challengeId: 1n,
        roleKey: ROLE_ANCHOR,
        authorityId: anchorAuth,
        outcome: 1, // Upheld
        correctionStatus: RecognitionStatus.Downgraded,
        reasonHash: keccak256(toHex('wf.challenge.resolve')),
        reasonURI: 'ava://wf/challenge/resolve',
        finding: {
          existingFindingId: 0n,
          supersedesFindingId: 0n,
          claimHash: keccak256(toHex('wf.finding.claim')),
          useScopeHash: keccak256(toHex('wf.finding.scope')),
          burdenHash: keccak256(toHex('wf.finding.burden')),
        },
      }, 5n));

      // After correction, the SDK keeps the completions, reports invalidated reliance, and lists the Allocation step as paused.
      const correctedSync = await syncWorkflowSpace(client, sdk, workflowGraph, space, workflowPolicy, { extensions });
      assert.ok(correctedSync.evaluation.completed.includes('verify_milestone'), 'historical completion preserved');
      assert.ok(
        correctedSync.evaluation.invalidatedReliances.some(
          i => i.nodeId === 'verify_milestone' && i.reason === 'upstream_state_changed',
        ),
      );
      assert.ok(
        correctedSync.evaluation.invalidatedReliances.some(
          i => i.nodeId === 'dependent_check' && i.reason === 'dependency_invalidated',
        ),
      );
      assert.ok(
        correctedSync.evaluation.paused.some(
          p => p.nodeId === 'allocate_action' && p.reason === 'dependency_invalidated',
        ),
      );
      assert.equal(correctedSync.evaluation.ready.some(r => r.nodeId === 'allocate_action'), false);

      // Evaluation at the earlier canonical block still lists the Allocation step as ready.
      const historicalSync = await syncWorkflowSpace(client, sdk, workflowGraph, space, workflowPolicy, {
        extensions,
        point: healthyBlock,
      });
      assert.equal(historicalSync.snapshot.blockNumber, healthyBlock);
      assert.ok(historicalSync.evaluation.ready.some(r => r.nodeId === 'allocate_action'));

      // Bumping the principal epoch invalidates the existing mandates in one operation.
      await send(principalOwner, buildBumpPrincipalEpochCall(principalAccount));
      assert.equal(await extensions.principalEpoch(client, principalAccount), 1n);
      assert.equal(await extensions.isMandateActive(client, l1MandateId), false);
      assert.equal(await extensions.isMandateActive(client, l2MandateId), false);

      // The service projects the mandate as inactive. SDK workflow sync reports the pending agent step as paused.
      await mineOne();
      await svc.sync();
      const killedMandateProj = await svc.delegationMandate(l2MandateId);
      assert.equal(killedMandateProj.active, false);
      assert.equal(killedMandateProj.currentPrincipalEpoch, '1');

      const killedSync = await syncWorkflowSpace(client, sdk, workflowGraph, space, workflowPolicy, { extensions });
      assert.ok(
        killedSync.evaluation.paused.some(
          p => p.nodeId === 'pending_agent_step' && p.reason === 'mandate_inactive',
        ),
      );
    } finally {
      await service.app.close();
      await rm(serviceDir, { recursive: true, force: true });
    }

    // The ERC-1271 signature check rejects the inactive mandate after the epoch bump.
    const postBumpBlock = await client.getBlock();
    const stillValid = await verifyOffchainReceiptSignature(client, signedReceipt, {
      blockNumber: postBumpBlock.number,
      blockHash: postBumpBlock.hash,
      timestamp: postBumpBlock.timestamp,
    });
    assert.equal(stillValid, false, 'Post-epoch-bump ERC-1271 check must return false');

    // On-chain execution under the inactive mandate reverts.
    await assert.rejects(() => client.simulateContract({
      account: agentWallet.account.address,
      address: principalAccount,
      abi: delegatedAccountAbi,
      functionName: 'executeDelegated',
      args: [l2MandateId, l2EvCall1.to, l2EvCall1.data],
    }));
  } finally {
    await chain.close();
  }
});
