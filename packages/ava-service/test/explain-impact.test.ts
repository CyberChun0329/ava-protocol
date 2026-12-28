import assert from 'node:assert/strict';
import { copyFile, mkdtemp, rm } from 'node:fs/promises';
import { DatabaseSync } from 'node:sqlite';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  BaseError,
  ContractFunctionRevertedError,
  InternalRpcError,
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeFunctionData,
  encodeFunctionResult,
  keccak256,
  toFunctionSelector,
  toHex,
  zeroAddress,
  zeroHash,
  type Abi,
  type AbiFunction,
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
  decisionsAbi,
  delegationAbi,
  explainRequestOnChain,
  readRejection,
  requestsAbi,
  type buildGrantMandateCall,
} from '@ava-protocol/sdk';
import { buildAvaService } from '../src/server.ts';
import { registerExplainRoute } from '../src/explain-route.ts';
import { WorkQueue } from '../src/work-queue.ts';
import { artifact, bootstrapLocalApp, deployDecisionHost, deployLocalCore, localChain } from '../src/testing.ts';

const APP_ID = keccak256(toHex('ava.explain.impact.e2e.app'));
const WORKFLOW_KEY = keccak256(toHex('ava.explain.impact.e2e.workflow'));
const ROLE_ADMIN = keccak256(toHex('ava.explain.role.admin'));
const ROLE_ALLOCATOR = keccak256(toHex('ava.explain.role.allocator'));
const ROLE_REVIEWER = keccak256(toHex('ava.explain.role.reviewer'));
const ROLE_CHALLENGER = keccak256(toHex('ava.explain.role.challenger'));

const ACTION_REGISTER_EVIDENCE = keccak256(toHex('ava.core.register-evidence.v1'));
const ACTION_REGISTER_OBJECT = keccak256(toHex('ava.core.register-governed-object.v1'));
const ACTION_FORM_STATE = keccak256(toHex('ava.core.form-recognised-state.v1'));
const ACTION_VEST_STATE = keccak256(toHex('ava.core.vest-recognised-state.v1'));
const ACTION_CREATE_REQUEST = keccak256(toHex('ava.extension.request.create.v1'));
const ACTION_RECORD_ALLOCATION = keccak256(toHex('ava.extension.allocation.record.v1'));
const ACTION_FILE_CHALLENGE = keccak256(toHex('ava.extension.challenge.file.v1'));
const ACTION_SCREEN_CHALLENGE = keccak256(toHex('ava.extension.challenge.screen.v1'));
const ACTION_RESOLVE_CHALLENGE = keccak256(toHex('ava.extension.challenge.resolve.v1'));

const EVIDENCE_TYPE = keccak256(toHex('ava.explain.evidence.type'));
const OBJECT_TYPE = keccak256(toHex('ava.explain.object.type'));
const RESPONSE_CLASS = keccak256(toHex('ava.explain.response.class'));
const BURDEN_HASH = keccak256(toHex('ava.explain.burden'));
const SERVICE_TOKEN = 'explain-impact-e2e-token-32-characters-min';

function assertIndexedNoTempBTree(db: DatabaseSync, label: string, sql: string, params: readonly (string | number)[]): string[] {
  const rows = db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all(...params) as { detail?: string }[];
  const details = rows.map(r => String(r.detail ?? ''));
  const joined = details.join(' | ');
  assert.ok(
    details.some(d => /SEARCH e USING INDEX q_events_/.test(d)),
    `${label}: expected SEARCH e USING INDEX q_events_*, got: ${joined}`,
  );
  assert.doesNotMatch(joined, /\bSCAN\b/i, `${label}: unexpected table scan: ${joined}`);
  assert.doesNotMatch(joined, /TEMP B-TREE/i, `${label}: unexpected TEMP B-TREE: ${joined}`);
  return details;
}

test('Anvil history traces requests and effects through an upstream correction and checks the query plans', async () => {
  const chain = await localChain();
  const serviceDir = await mkdtemp(join(tmpdir(), 'ava-explain-impact-'));
  const dbPath = join(serviceDir, 'service.sqlite');
  let service: Awaited<ReturnType<typeof buildAvaService>> | undefined;

  try {
    const admin = chain.wallets[0]!;
    const allocator = chain.wallets[1]!;
    const executor = chain.wallets[2]!;
    const reviewer = chain.wallets[3]!;
    const challenger = chain.wallets[4]!;
    const client = chain.client;

    const core = await deployLocalCore(chain, { delegation: true });
    const { sdk, extensions, deploy, send } = core;
    const executorContract = await deploy('RequestExecutor', [], 'RequestAllocation.t.sol');
    const executorArtifact = await artifact('RequestExecutor', 'RequestAllocation.t.sol');

    const adminAuth = keccak256(toHex('explain.auth.admin'));
    const allocatorAuth = keccak256(toHex('explain.auth.allocator'));
    const reviewerAuth = keccak256(toHex('explain.auth.reviewer'));
    const challengerAuth = keccak256(toHex('explain.auth.challenger'));

    await bootstrapLocalApp(chain, core, {
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      adminRole: ROLE_ADMIN,
      adminAuthorityId: adminAuth,
      appUri: 'ava://explain-app',
      disclosureUri: 'ava://explain-disc',
      packageUri: 'ava://explain-pkg/1',
      bindChallenges: true,
      subjects: [
        [admin.account.address, ROLE_ADMIN, adminAuth, 'ava://subject/admin'],
        [allocator.account.address, ROLE_ALLOCATOR, allocatorAuth, 'ava://subject/allocator'],
        [reviewer.account.address, ROLE_REVIEWER, reviewerAuth, 'ava://subject/reviewer'],
        [challenger.account.address, ROLE_CHALLENGER, challengerAuth, 'ava://subject/challenger'],
      ],
      permissions: [
        [ROLE_ADMIN, ACTION_REGISTER_EVIDENCE],
        [ROLE_ADMIN, ACTION_REGISTER_OBJECT],
        [ROLE_ADMIN, ACTION_FORM_STATE],
        [ROLE_ADMIN, ACTION_VEST_STATE],
        [ROLE_ADMIN, ACTION_CREATE_REQUEST],
        [ROLE_ALLOCATOR, ACTION_RECORD_ALLOCATION],
        [ROLE_CHALLENGER, ACTION_REGISTER_EVIDENCE],
        [ROLE_CHALLENGER, ACTION_REGISTER_OBJECT],
        [ROLE_CHALLENGER, ACTION_FORM_STATE],
        [ROLE_CHALLENGER, ACTION_FILE_CHALLENGE],
        [ROLE_REVIEWER, ACTION_REGISTER_EVIDENCE],
        [ROLE_REVIEWER, ACTION_SCREEN_CHALLENGE],
        [ROLE_REVIEWER, ACTION_RESOLVE_CHALLENGE],
      ],
    });

    // Evidence 1 (for Object A), Evidence 2 (for Object B), Evidence 3 (for Object C).
    const commitmentA = keccak256(toHex('explain.ev.A'));
    const commitmentB = keccak256(toHex('explain.ev.B'));
    const commitmentC = keccak256(toHex('explain.ev.C'));
    for (const [label, commitment] of [['A', commitmentA], ['B', commitmentB], ['C', commitmentC]] as const) {
      await send(admin, sdk.registerEvidence({
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId: 1n,
        roleKey: ROLE_ADMIN,
        subjectId: adminAuth,
        commitment,
        evidenceTypeHash: EVIDENCE_TYPE,
        disclosurePolicyId: 1n,
        authorityId: adminAuth,
        uri: `ava://explain/ev/${label}`,
      }));
    }

    const latestBlock = await client.getBlock();
    const validUntil = latestBlock.timestamp + 3600n;
    const paramsHash1 = keccak256(toHex('explain.req.1.params'));
    const paramsHash2 = keccak256(toHex('explain.req.2.params'));
    const commitmentReq1 = await sdk.requestCommitment(client, {
      appId: APP_ID,
      executor: executorContract,
      responseClass: RESPONSE_CLASS,
      parametersHash: paramsHash1,
      burdenHash: BURDEN_HASH,
      validUntil,
    });
    const commitmentReq2 = await sdk.requestCommitment(client, {
      appId: APP_ID,
      executor: executorContract,
      responseClass: RESPONSE_CLASS,
      parametersHash: paramsHash2,
      burdenHash: BURDEN_HASH,
      validUntil,
    });

    // Object A forms state 1, which vests at transition 2.
    await send(admin, sdk.registerObject({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_ADMIN,
      objectTypeKey: OBJECT_TYPE,
      objectCommitment: keccak256(toHex('explain.obj.A')),
      parentObjectId: 0n,
      subjectId: adminAuth,
      evidenceReceiptId: 1n,
      disclosurePolicyId: 1n,
      metadataHash: keccak256(toHex('explain.meta.A')),
      authorityId: adminAuth,
      uri: 'ava://explain/obj/A',
    }));
    await send(admin, sdk.formRecognition({
      governedObjectId: 1n,
      roleKey: ROLE_ADMIN,
      authorityId: adminAuth,
      stage: Stage.Verification,
      status: RecognitionStatus.Challengeable,
      reasonHash: keccak256(toHex('explain.form.A')),
      reasonURI: 'ava://explain/form/A',
    }));
    await send(admin, sdk.vest({
      recognisedStateId: 1n,
      roleKey: ROLE_ADMIN,
      authorityId: adminAuth,
      toStatus: RecognitionStatus.Vested,
      reasonHash: keccak256(toHex('explain.vest.A')),
      reasonURI: 'ava://explain/vest/A',
    }));

    // Object B relies on state 1 at transition 2 and forms state 2, which vests at transition 4.
    await send(admin, sdk.registerObjectWithDependencies({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_ADMIN,
      objectTypeKey: OBJECT_TYPE,
      objectCommitment: commitmentReq1,
      parentObjectId: 0n,
      subjectId: adminAuth,
      evidenceReceiptId: 2n,
      disclosurePolicyId: 1n,
      metadataHash: keccak256(toHex('explain.meta.B')),
      authorityId: adminAuth,
      uri: 'ava://explain/obj/B',
    }, [{ recognisedStateId: 1n, transitionId: 2n }]));
    await send(admin, sdk.formRecognition({
      governedObjectId: 2n,
      roleKey: ROLE_ADMIN,
      authorityId: adminAuth,
      stage: Stage.Verification,
      status: RecognitionStatus.Challengeable,
      reasonHash: keccak256(toHex('explain.form.B')),
      reasonURI: 'ava://explain/form/B',
    }));
    await send(admin, sdk.vest({
      recognisedStateId: 2n,
      roleKey: ROLE_ADMIN,
      authorityId: adminAuth,
      toStatus: RecognitionStatus.Vested,
      reasonHash: keccak256(toHex('explain.vest.B')),
      reasonURI: 'ava://explain/vest/B',
    }));

    // Object C relies on state 2 at transition 4 and forms state 3, which vests at transition 6.
    await send(admin, sdk.registerObjectWithDependencies({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_ADMIN,
      objectTypeKey: OBJECT_TYPE,
      objectCommitment: commitmentReq2,
      parentObjectId: 0n,
      subjectId: adminAuth,
      evidenceReceiptId: 3n,
      disclosurePolicyId: 1n,
      metadataHash: keccak256(toHex('explain.meta.C')),
      authorityId: adminAuth,
      uri: 'ava://explain/obj/C',
    }, [{ recognisedStateId: 2n, transitionId: 4n }]));
    await send(admin, sdk.formRecognition({
      governedObjectId: 3n,
      roleKey: ROLE_ADMIN,
      authorityId: adminAuth,
      stage: Stage.Verification,
      status: RecognitionStatus.Challengeable,
      reasonHash: keccak256(toHex('explain.form.C')),
      reasonURI: 'ava://explain/form/C',
    }));
    await send(admin, sdk.vest({
      recognisedStateId: 3n,
      roleKey: ROLE_ADMIN,
      authorityId: adminAuth,
      toStatus: RecognitionStatus.Vested,
      reasonHash: keccak256(toHex('explain.vest.C')),
      reasonURI: 'ava://explain/vest/C',
    }));

    // Object B2 also relies on state 1 at transition 2. Its state vests at transition 8.
    // Object D relies on state 2 at transition 4 and state 4 at transition 8. Its state vests at transition 10.
    await send(admin, sdk.registerObjectWithDependencies({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_ADMIN,
      objectTypeKey: OBJECT_TYPE,
      objectCommitment: keccak256(toHex('explain.obj.B2')),
      parentObjectId: 0n,
      subjectId: adminAuth,
      evidenceReceiptId: 2n,
      disclosurePolicyId: 1n,
      metadataHash: keccak256(toHex('explain.meta.B2')),
      authorityId: adminAuth,
      uri: 'ava://explain/obj/B2',
    }, [{ recognisedStateId: 1n, transitionId: 2n }]));
    await send(admin, sdk.formRecognition({
      governedObjectId: 4n,
      roleKey: ROLE_ADMIN,
      authorityId: adminAuth,
      stage: Stage.Verification,
      status: RecognitionStatus.Challengeable,
      reasonHash: keccak256(toHex('explain.form.B2')),
      reasonURI: 'ava://explain/form/B2',
    }));
    await send(admin, sdk.vest({
      recognisedStateId: 4n,
      roleKey: ROLE_ADMIN,
      authorityId: adminAuth,
      toStatus: RecognitionStatus.Vested,
      reasonHash: keccak256(toHex('explain.vest.B2')),
      reasonURI: 'ava://explain/vest/B2',
    }));
    await send(admin, sdk.registerObjectWithDependencies({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_ADMIN,
      objectTypeKey: OBJECT_TYPE,
      objectCommitment: keccak256(toHex('explain.obj.D')),
      parentObjectId: 0n,
      subjectId: adminAuth,
      evidenceReceiptId: 3n,
      disclosurePolicyId: 1n,
      metadataHash: keccak256(toHex('explain.meta.D')),
      authorityId: adminAuth,
      uri: 'ava://explain/obj/D',
    }, [
      { recognisedStateId: 2n, transitionId: 4n },
      { recognisedStateId: 4n, transitionId: 8n },
    ]));
    await send(admin, sdk.formRecognition({
      governedObjectId: 5n,
      roleKey: ROLE_ADMIN,
      authorityId: adminAuth,
      stage: Stage.Verification,
      status: RecognitionStatus.Challengeable,
      reasonHash: keccak256(toHex('explain.form.D')),
      reasonURI: 'ava://explain/form/D',
    }));
    await send(admin, sdk.vest({
      recognisedStateId: 5n,
      roleKey: ROLE_ADMIN,
      authorityId: adminAuth,
      toStatus: RecognitionStatus.Vested,
      reasonHash: keccak256(toHex('explain.vest.D')),
      reasonURI: 'ava://explain/vest/D',
    }));

    // Approve and complete request 1 on State B through RequestExecutor.
    await send(admin, sdk.createRequest({
      recognisedStateId: 2n,
      executor: executorContract,
      responseClass: RESPONSE_CLASS,
      parametersHash: paramsHash1,
      burdenHash: BURDEN_HASH,
      validUntil,
    }, { roleKey: ROLE_ADMIN, authorityId: adminAuth }));
    await send(allocator, sdk.allocate(1n, { roleKey: ROLE_ALLOCATOR, authorityId: allocatorAuth }));
    await client.waitForTransactionReceipt({
      hash: await executor.writeContract({
        address: executorContract,
        abi: executorArtifact.abi,
        functionName: 'execute',
        args: [core.addresses.requests, 1n, RESPONSE_CLASS, paramsHash1, false],
      }),
    });
    const req1OnChain = await sdk.request(client, 1n);
    const effectHash1 = req1OnChain.record.effectHash;
    assert.notEqual(effectHash1, '0x0000000000000000000000000000000000000000000000000000000000000000');

    // Approve request 2 on State C and leave it open.
    await send(admin, sdk.createRequest({
      recognisedStateId: 3n,
      executor: executorContract,
      responseClass: RESPONSE_CLASS,
      parametersHash: paramsHash2,
      burdenHash: BURDEN_HASH,
      validUntil,
    }, { roleKey: ROLE_ADMIN, authorityId: adminAuth }));
    await send(allocator, sdk.allocate(2n, { roleKey: ROLE_ALLOCATOR, authorityId: allocatorAuth }));

    // The SDK reads Request R2's two-hop support graph directly over RPC.
    const standaloneExp = await explainRequestOnChain(client, sdk, 2n, { extensions });
    assert.equal(standaloneExp.request.id, '2');
    assert.equal(standaloneExp.request.approved, true);
    assert.equal(standaloneExp.request.completed, false);
    assert.equal(standaloneExp.recognisedStates.length, 1);
    assert.equal(standaloneExp.recognisedStates[0]!.stateId, '3');
    assert.equal(standaloneExp.recognisedStates[0]!.dependenciesCurrent, true);
    assert.deepEqual(
      standaloneExp.upstreamDependencies.map(n => [n.depth, n.recognisedStateId, n.sourceEligible]),
      [[1, '2', true], [2, '1', true]],
    );

    // Verify the service's indexed explanation and impact routes before correction.
    service = await buildAvaService({
      client,
      sdk,
      extensions,
      databasePath: dbPath,
      token: SERVICE_TOKEN,
      confirmations: 1,
    });
    const baseUrl = await service.app.listen({ host: '127.0.0.1', port: 0 });
    const svc = new AvaServiceClient(baseUrl, SERVICE_TOKEN);
    await svc.sync();

    const summaries = service.query.requestCreatedSummariesInWindow(APP_ID);
    const withBindings = service.query.requestCreatedSummariesInWindow(APP_ID, { includeSupport: true });
    assert.deepEqual(summaries.items, [
      { requestId: 1n, recognisedStateId: 2n },
      { requestId: 2n, recognisedStateId: 3n },
    ]);
    assert.deepEqual(withBindings.items, summaries.items.map(item => ({ ...item, exactCommitment: true })));

    // Read the explanation for completed request 1.
    const exp1Before = await svc.explainRequest(1n);
    assert.equal(exp1Before.request.id, '1');
    assert.equal(exp1Before.request.approved, true);
    assert.equal(exp1Before.request.consumed, true);
    assert.equal(exp1Before.request.completed, true);
    assert.equal(exp1Before.request.effectHash, effectHash1);
    assert.equal(exp1Before.request.splitMode, false);
    assert.equal(exp1Before.decision, null);
    assert.equal(exp1Before.authorityChain.length, 2);
    assert.equal(exp1Before.authorityChain[0]!.role, 'creator');
    assert.equal(exp1Before.authorityChain[0]!.account.toLowerCase(), admin.account.address.toLowerCase());
    assert.equal(exp1Before.authorityChain[0]!.active, true);
    assert.equal(exp1Before.authorityChain[1]!.role, 'allocator');
    assert.equal(exp1Before.authorityChain[1]!.account.toLowerCase(), allocator.account.address.toLowerCase());
    assert.equal(exp1Before.authorityChain[1]!.active, true);
    assert.equal(exp1Before.recognisedStates.length, 1);
    assert.equal(exp1Before.recognisedStates[0]!.stateId, '2');
    assert.equal(exp1Before.recognisedStates[0]!.evidenceCommitment, commitmentB);
    assert.equal(exp1Before.recognisedStates[0]!.dependenciesCurrent, true);
    // Indexed history includes formation at transition 3 and vesting at transition 4.
    assert.deepEqual(exp1Before.recognisedStates[0]!.transitions.map(t => t.transitionId), ['3', '4']);
    assert.equal(exp1Before.upstreamDependencies.length, 1);
    assert.equal(exp1Before.upstreamDependencies[0]!.recognisedStateId, '1');
    assert.equal(exp1Before.upstreamDependencies[0]!.evidenceCommitment, commitmentA);
    assert.equal(exp1Before.upstreamDependencies[0]!.sourceEligible, true);
    assert.equal(exp1Before.rulePackages.length, 1);
    assert.equal(exp1Before.rulePackages[0]!.packageId, '1');
    assert.equal(exp1Before.rulePackages[0]!.active, true);
    assert.equal(exp1Before.rulePackages[0]!.superseded, false);
    assert.equal(exp1Before.challengesAndCorrections.coreChallenges.length, 0);
    assert.equal(exp1Before.challengesAndCorrections.correctionCases.length, 0);
    assert.equal(exp1Before.truncated, false);
    assert.ok(exp1Before.limitations.some(note => note.includes('single-hop AVADelegationRegistry') && note.includes('AVAHierarchicalDelegation')));

    // Before correction the graph has five edges to four distinct downstream states. Two paths reach State D.
    const impactBefore = await svc.impactOfCorrection(1n);
    assert.equal(impactBefore.rootState.stateId, '1');
    assert.equal(impactBefore.rootState.status, RecognitionStatus.Vested);
    assert.equal(impactBefore.corrections.coreChallenges.length, 0);
    assert.equal(impactBefore.downstreamStates.length, 5, 'diamond DAG produces 5 causal edges across 4 unique states');
    assert.equal(impactBefore.downstreamStates.filter(d => d.stateId === '5').length, 2, 'State D reached via both B and B2');
    assert.equal(impactBefore.downstreamStates.every(d => d.liveDependenciesCurrent && d.historicalPreserved), true);
    assert.equal(impactBefore.downstreamRequests.length, 2);
    const req1Before = impactBefore.downstreamRequests.find(r => r.requestId === '1')!;
    const req2Before = impactBefore.downstreamRequests.find(r => r.requestId === '2')!;
    assert.equal(req1Before.completed, true);
    assert.equal(req1Before.effectHash, effectHash1);
    assert.equal(req1Before.liveSupportCurrent, null);
    assert.equal(req2Before.completed, false);
    assert.equal(req2Before.liveSupportCurrent, true);
    assert.deepEqual(impactBefore.summary, {
      downstreamStateCount: 4,
      invalidatedDownstreamStateCount: 0,
      downstreamRequestCount: 2,
      completedEffectCount: 1,
      openRequestCount: 1,
    });
    assert.equal(impactBefore.truncated, false);

    // Challenge State A and record a correction that downgrades it.
    await send(challenger, sdk.registerEvidence({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_CHALLENGER,
      subjectId: challengerAuth,
      commitment: keccak256(toHex('explain.ev.challenge')),
      evidenceTypeHash: EVIDENCE_TYPE,
      disclosurePolicyId: 1n,
      authorityId: challengerAuth,
      uri: 'ava://explain/ev/challenge',
    }));
    await send(challenger, sdk.registerObject({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_CHALLENGER,
      objectTypeKey: OBJECT_TYPE,
      objectCommitment: keccak256(toHex('explain.obj.challenge')),
      parentObjectId: 1n,
      subjectId: challengerAuth,
      evidenceReceiptId: 4n,
      disclosurePolicyId: 1n,
      metadataHash: keccak256(toHex('explain.meta.challenge')),
      authorityId: challengerAuth,
      uri: 'ava://explain/obj/challenge',
    }));
    await send(challenger, sdk.formRecognition({
      governedObjectId: 6n,
      roleKey: ROLE_CHALLENGER,
      authorityId: challengerAuth,
      stage: Stage.Verification,
      status: RecognitionStatus.Registered,
      reasonHash: keccak256(toHex('explain.form.challenge')),
      reasonURI: 'ava://explain/form/challenge',
    }));
    await send(challenger, sdk.fileChallenge({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      challengeRecognisedStateId: 6n,
      challengedRecognisedStateId: 1n,
      roleKey: ROLE_CHALLENGER,
      reasonHash: keccak256(toHex('explain.challenge.file')),
      reasonURI: 'ava://explain/challenge/file',
    }));
    await send(reviewer, sdk.registerEvidence({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_REVIEWER,
      subjectId: reviewerAuth,
      commitment: keccak256(toHex('explain.ev.decision')),
      evidenceTypeHash: EVIDENCE_TYPE,
      disclosurePolicyId: 1n,
      authorityId: reviewerAuth,
      uri: 'ava://explain/ev/decision',
    }));
    await send(reviewer, sdk.screenChallenge(1n, { roleKey: ROLE_REVIEWER, authorityId: reviewerAuth }));
    await send(reviewer, sdk.resolveChallenge({
      challengeId: 1n,
      roleKey: ROLE_REVIEWER,
      authorityId: reviewerAuth,
      outcome: 1, // Upheld
      correctionStatus: RecognitionStatus.Downgraded,
      reasonHash: keccak256(toHex('explain.challenge.resolve')),
      reasonURI: 'ava://explain/challenge/resolve',
      finding: {
        existingFindingId: 0n,
        supersedesFindingId: 0n,
        claimHash: keccak256(toHex('explain.finding.claim')),
        useScopeHash: keccak256(toHex('explain.finding.scope')),
        burdenHash: keccak256(toHex('explain.finding.burden')),
      },
    }, 5n));

    await svc.sync();

    // Read State A's downstream impact after correction.
    const impactAfter = await svc.impactOfCorrection(1n);
    assert.equal(impactAfter.rootState.stateId, '1');
    assert.equal(impactAfter.rootState.status, RecognitionStatus.Downgraded);
    assert.equal(impactAfter.corrections.coreChallenges.length, 1);
    assert.equal(impactAfter.corrections.coreChallenges[0]!.challengeId, '1');
    assert.equal(impactAfter.corrections.coreChallenges[0]!.challengedRecognisedStateId, '1');
    assert.equal(impactAfter.corrections.correctionCases.length, 1);
    assert.equal(impactAfter.corrections.correctionCases[0]!.findingId, '1');
    assert.equal(impactAfter.corrections.correctionCases[0]!.findingClaimHash, keccak256(toHex('explain.finding.claim')));

    // The four downstream states lose current support and retain their historical records.
    assert.equal(impactAfter.downstreamStates.length, 5);
    assert.equal(impactAfter.downstreamStates.every(d => d.liveDependenciesCurrent === false && d.historicalPreserved === true), true);
    assert.deepEqual(
      [...new Set(impactAfter.downstreamStates.map(d => d.stateId))].sort(),
      ['2', '3', '4', '5'],
    );

    // The result preserves R1's completed effect and reports that open request R2 lost support.
    assert.equal(impactAfter.downstreamRequests.length, 2);
    const req1After = impactAfter.downstreamRequests.find(r => r.requestId === '1')!;
    const req2After = impactAfter.downstreamRequests.find(r => r.requestId === '2')!;
    assert.equal(req1After.completed, true);
    assert.equal(req1After.effectHash, effectHash1);
    assert.equal(req1After.liveSupportCurrent, null);
    assert.equal(req2After.completed, false);
    assert.equal(req2After.liveSupportCurrent, false);
    assert.ok(typeof req2After.supportRejectionCode === 'string' && req2After.supportRejectionCode.length > 0);
    assert.deepEqual(impactAfter.summary, {
      downstreamStateCount: 4,
      invalidatedDownstreamStateCount: 4,
      downstreamRequestCount: 2,
      completedEffectCount: 1,
      openRequestCount: 1,
    });
    assert.equal(impactAfter.truncated, false);
    assert.ok(impactAfter.limitations.some(note => note.includes('never mutated')));

    // State 1 has three indexed transition events. A limit of two reports truncation and a limit of three returns the full result.
    const trTruncated = service.query.recognisedStateTransitions(1n, undefined, 2);
    assert.equal(trTruncated.items.length, 2);
    assert.equal(trTruncated.truncated, true);
    const trExact = service.query.recognisedStateTransitions(1n, undefined, 3);
    assert.equal(trExact.items.length, 3);
    assert.equal(trExact.truncated, false);
    const reqCreatedExact = service.query.requestEventsByRequestId('RequestCreated', 1n, undefined, 1);
    assert.equal(reqCreatedExact.items.length, 1);
    assert.equal(reqCreatedExact.truncated, false);

    // Read both request explanations after correction.
    const exp1After = await svc.explainRequest(1n);
    assert.equal(exp1After.request.completed, true);
    assert.equal(exp1After.request.effectHash, effectHash1);
    assert.equal(exp1After.recognisedStates[0]!.dependenciesCurrent, false);
    assert.equal(exp1After.upstreamDependencies[0]!.recognisedStateId, '1');
    assert.equal(exp1After.upstreamDependencies[0]!.status, RecognitionStatus.Downgraded);
    assert.equal(exp1After.upstreamDependencies[0]!.sourceEligible, false);
    assert.equal(exp1After.challengesAndCorrections.coreChallenges.length, 1);
    assert.equal(exp1After.challengesAndCorrections.correctionCases.length, 1);

    const exp2After = await svc.explainRequest(2n);
    assert.equal(exp2After.recognisedStates[0]!.stateId, '3');
    assert.equal(exp2After.recognisedStates[0]!.dependenciesCurrent, false);
    assert.deepEqual(
      exp2After.upstreamDependencies.map(n => [n.depth, n.recognisedStateId, n.sourceEligible]),
      [[1, '2', false], [2, '1', false]],
    );
    assert.equal(exp2After.challengesAndCorrections.coreChallenges.length, 1);
    assert.equal(exp2After.challengesAndCorrections.correctionCases.length, 1);

    // Verify route responses for missing records and invalid inputs.
    await assert.rejects(
      () => svc.explainRequest(9999n),
      (err: unknown) => err instanceof AvaServiceError && err.status === 404 && err.code === 'request_not_found',
    );
    await assert.rejects(
      () => svc.impactOfCorrection(9999n),
      (err: unknown) => err instanceof AvaServiceError && err.status === 404 && err.code === 'recognition_not_found',
    );
    for (const badPath of [
      '/v1/requests/0/explain',
      '/v1/requests/abc/explain',
      '/v1/recognitions/0/impact',
      '/v1/recognitions/abc/impact',
    ]) {
      const res = await fetch(`${baseUrl}${badPath}`);
      assert.equal(res.status, 400, `Expected 400 for ${badPath}`);
      assert.deepEqual(await res.json(), { error: 'invalid_request' });
    }

    // Verify indexed SQLite plans avoid table scans and temporary B-trees.
    const inspectDb = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const maxHeight = '9'.padStart(78, '0');
      const minHeight = '0'.padStart(78, '0');
      const appIdLower = APP_ID.toLowerCase();

      assertIndexedNoTempBTree(
        inspectDb,
        'recognisedStateFormedEvent',
        "SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE e.source = 'kernel' AND e.event = 'RecognisedStateFormed' AND CAST(json_extract(e.args, '$.id') AS TEXT) = ? AND e.height <= ? ORDER BY e.height ASC, e.log_index ASC LIMIT 1",
        ['1', maxHeight],
      );
      assertIndexedNoTempBTree(
        inspectDb,
        'recognisedStatesFormedForObject',
        "SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE e.source = 'kernel' AND e.event = 'RecognisedStateFormed' AND CAST(json_extract(e.args, '$.governedObjectId') AS TEXT) = ? AND e.height <= ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
        ['2', maxHeight, 17],
      );
      assertIndexedNoTempBTree(
        inspectDb,
        'recognisedStateTransitions',
        "SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE e.source = 'kernel' AND e.event = 'RecognisedStateTransitioned' AND CAST(json_extract(e.args, '$.recognisedStateId') AS TEXT) = ? AND e.height <= ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
        ['2', maxHeight, 201],
      );
      assertIndexedNoTempBTree(
        inspectDb,
        'coreChallengesForState',
        "SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE e.source = 'challenges' AND e.event = 'ChallengeFiled' AND CAST(json_extract(e.args, '$.challengedRecognisedStateId') AS TEXT) = ? AND e.height <= ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
        ['1', maxHeight, 101],
      );
      assertIndexedNoTempBTree(
        inspectDb,
        'requestEventsByRequestId(RequestChallengeFiled)',
        "SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE e.source = 'requests' AND e.event = ? AND CAST(json_extract(e.args, '$.requestId') AS TEXT) = ? AND e.height <= ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
        ['RequestChallengeFiled', '1', maxHeight, 101],
      );
      assertIndexedNoTempBTree(
        inspectDb,
        'requestsCreatedForState',
        "SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE e.source = 'requests' AND e.event = 'RequestCreated' AND CAST(json_extract(e.args, '$.recognisedStateId') AS TEXT) = ? AND e.height <= ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
        ['2', maxHeight, 201],
      );
      assertIndexedNoTempBTree(
        inspectDb,
        'appEventsInWindow(GovernedObjectRegistered)',
        "SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE e.source = ? AND e.event = ? AND lower(json_extract(e.args, '$.appId')) = ? AND e.height >= ? AND e.height <= ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
        ['kernel', 'GovernedObjectRegistered', appIdLower, minHeight, maxHeight, 2001],
      );
      assertIndexedNoTempBTree(
        inspectDb,
        'appEventsInWindow(RequestCreated)',
        "SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE e.source = ? AND e.event = ? AND lower(json_extract(e.args, '$.appId')) = ? AND e.height >= ? AND e.height <= ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
        ['requests', 'RequestCreated', appIdLower, minHeight, maxHeight, 2001],
      );
      assertIndexedNoTempBTree(
        inspectDb,
        'sourceEventsAtBlock(DelegatedActionExecuted)',
        'SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE e.source = ? AND e.event = ? AND e.height = ? ORDER BY e.log_index ASC LIMIT ?',
        ['delegation', 'DelegatedActionExecuted', maxHeight, 201],
      );
      assertIndexedNoTempBTree(
        inspectDb,
        'sourceEventsAtBlock(DelegatedActionExecuted, transactionHash)',
        'SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE e.source = ? AND e.event = ? AND e.height = ? AND lower(e.transaction_hash) = ? ORDER BY e.log_index ASC LIMIT ?',
        ['delegation', 'DelegatedActionExecuted', maxHeight, zeroHash, 201],
      );
      assertIndexedNoTempBTree(
        inspectDb,
        'scalar:recognisedStateFormedMeta',
        "SELECT e.height, json_extract(e.args, '$.transitionId') AS transition_id FROM q_events e WHERE e.source = 'kernel' AND e.event = 'RecognisedStateFormed' AND CAST(json_extract(e.args, '$.id') AS TEXT) = ? AND e.height <= ? ORDER BY e.height ASC, e.log_index ASC LIMIT 1",
        ['1', maxHeight],
      );
      assertIndexedNoTempBTree(
        inspectDb,
        'scalar:recognisedStateIdsFormedForObject',
        "SELECT json_extract(e.args, '$.id') AS val FROM q_events e WHERE e.source = 'kernel' AND e.event = 'RecognisedStateFormed' AND CAST(json_extract(e.args, '$.governedObjectId') AS TEXT) = ? AND e.height <= ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
        ['2', maxHeight, 17],
      );
      assertIndexedNoTempBTree(
        inspectDb,
        'scalar:recognisedStateTransitionIds',
        "SELECT json_extract(e.args, '$.transitionId') AS val FROM q_events e WHERE e.source = 'kernel' AND e.event = 'RecognisedStateTransitioned' AND CAST(json_extract(e.args, '$.recognisedStateId') AS TEXT) = ? AND e.height <= ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
        ['2', maxHeight, 201],
      );
      assertIndexedNoTempBTree(
        inspectDb,
        'scalar:coreChallengeIdsForState',
        "SELECT json_extract(e.args, '$.challengeId') AS val FROM q_events e WHERE e.source = 'challenges' AND e.event = 'ChallengeFiled' AND CAST(json_extract(e.args, '$.challengedRecognisedStateId') AS TEXT) = ? AND e.height <= ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
        ['1', maxHeight, 101],
      );
      const batchedChallengePlan = (inspectDb.prepare(`EXPLAIN QUERY PLAN
        SELECT ids.value AS state_id,
          (SELECT json_group_array(val) FROM (
            SELECT json_extract(e.args, '$.challengeId') AS val
            FROM q_events e
            WHERE e.source = 'challenges'
              AND e.event = 'ChallengeFiled'
              AND CAST(json_extract(e.args, '$.challengedRecognisedStateId') AS TEXT) = ids.value
              AND e.height <= ?
            ORDER BY e.height ASC, e.log_index ASC
            LIMIT ?
          )) AS vals
        FROM json_each(?) AS ids`).all(maxHeight, 101, JSON.stringify(['1', '2'])) as { detail?: string }[])
        .map(r => String(r.detail ?? ''));
      const batchedChallengeJoined = batchedChallengePlan.join(' | ');
      assert.ok(
        batchedChallengePlan.some(d => d.includes('SEARCH e USING INDEX q_events_challenges_by_target_state')),
        `batched:coreChallengeIdsForStates expected q_events_challenges_by_target_state, got: ${batchedChallengeJoined}`,
      );
      assert.doesNotMatch(batchedChallengeJoined, /\bSCAN\s+(?:e|q_events)\b/i);
      assert.doesNotMatch(batchedChallengeJoined, /TEMP B-TREE/i);
      assertIndexedNoTempBTree(
        inspectDb,
        'scalar:requestChallengeIds',
        "SELECT json_extract(e.args, '$.challengeId') AS val FROM q_events e WHERE e.source = 'requests' AND e.event = ? AND CAST(json_extract(e.args, '$.requestId') AS TEXT) = ? AND e.height <= ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
        ['RequestChallengeFiled', '1', maxHeight, 101],
      );
      assertIndexedNoTempBTree(
        inspectDb,
        'scalar:governedObjectIdsInWindow',
        "SELECT json_extract(e.args, '$.id') AS val FROM q_events e WHERE e.source = ? AND e.event = ? AND lower(json_extract(e.args, '$.appId')) = ? AND e.height >= ? AND e.height <= ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
        ['kernel', 'GovernedObjectRegistered', appIdLower, minHeight, maxHeight, 2001],
      );
      assertIndexedNoTempBTree(
        inspectDb,
        'scalar:requestCreatedSummariesInWindow',
        "SELECT json_extract(e.args, '$.requestId') AS request_id, json_extract(e.args, '$.recognisedStateId') AS state_id FROM q_events e WHERE e.source = ? AND e.event = ? AND lower(json_extract(e.args, '$.appId')) = ? AND e.height >= ? AND e.height <= ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
        ['requests', 'RequestCreated', appIdLower, minHeight, maxHeight, 2001],
      );
      const plan = assertIndexedNoTempBTree(
        inspectDb,
        'request support mode',
        `SELECT json_extract(e.args, '$.requestId') AS request_id, json_extract(e.args, '$.recognisedStateId') AS state_id, json_type(s.args, '$.exactCommitment') AS binding FROM q_events e
          LEFT JOIN q_events s ON s.height = e.height AND s.log_index = e.log_index - 1 AND s.source = e.source
            AND s.address = e.address AND s.transaction_hash = e.transaction_hash AND s.event = 'RequestSupportBound'
            AND json_extract(s.args, '$.requestId') = json_extract(e.args, '$.requestId')
          WHERE e.source = ? AND e.event = ? AND lower(json_extract(e.args, '$.appId')) = ?
            AND e.height >= ? AND e.height <= ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?`,
        ['requests', 'RequestCreated', appIdLower, minHeight, maxHeight, 2001],
      );
      assert.ok(plan.some(detail => detail.includes('SEARCH s USING INDEX')), plan.join(' | '));
    } finally {
      inspectDb.close();
    }

    // Downstream read failures cannot turn a known request into a missing request.
    const revertDir = await mkdtemp(join(tmpdir(), 'ava-explain-downstream-revert-'));
    let revertService: Awaited<ReturnType<typeof buildAvaService>> | undefined;
    try {
      const depsAddress = await sdk.contracts(client).kernel.read.DEPENDENCIES();
      let injectRevert = false;
      const wrappedClient = Object.assign(Object.create(client), {
        call: async (params: Parameters<typeof client.call>[0]) => {
          if (injectRevert && typeof params.to === 'string' && params.to.toLowerCase() === depsAddress.toLowerCase()) {
            throw Object.assign(new Error('execution reverted'), { code: 3, data: '0x815506a80000000000000000000000000000000000000000000000000000000000000001' });
          }
          return client.call(params);
        },
        readContract: async (params: Parameters<typeof client.readContract>[0]) => {
          if (injectRevert && typeof params.address === 'string' && params.address.toLowerCase() === depsAddress.toLowerCase()) {
            throw Object.assign(new Error('execution reverted'), { code: 3, data: '0x815506a80000000000000000000000000000000000000000000000000000000000000001' });
          }
          return client.readContract(params);
        },
      });
      revertService = await buildAvaService({
        client: wrappedClient,
        sdk,
        extensions,
        databasePath: join(revertDir, 'revert.sqlite'),
        token: SERVICE_TOKEN,
        confirmations: 1,
        readFreshness: 'cached',
      });
      const revertUrl = await revertService.app.listen({ host: '127.0.0.1', port: 0 });
      injectRevert = true;

      const expRes = await fetch(`${revertUrl}/v1/requests/1/explain`);
      assert.equal(expRes.status, 503, 'downstream revert on explain must return 503, not false 404');
      assert.deepEqual(await expRes.json(), { error: 'chain_or_query_unavailable' });

      const impRes = await fetch(`${revertUrl}/v1/recognitions/1/impact`);
      assert.equal(impRes.status, 503, 'downstream revert on impact must return 503, not false 404');
      assert.deepEqual(await impRes.json(), { error: 'chain_or_query_unavailable' });
    } finally {
      await revertService?.app.close();
      await rm(revertDir, { recursive: true, force: true });
    }

    // Before indexing, impact returns 503 index_not_synced and explanation reports truncated live data.
    const emptyDir = await mkdtemp(join(tmpdir(), 'ava-explain-empty-index-'));
    let emptyService: Awaited<ReturnType<typeof buildAvaService>> | undefined;
    try {
      const headNow = await client.getBlockNumber();
      emptyService = await buildAvaService({
        client,
        sdk,
        extensions,
        databasePath: join(emptyDir, 'empty.sqlite'),
        token: SERVICE_TOKEN,
        confirmations: 1,
        startBlock: headNow + 1000n,
        readFreshness: 'cached',
      });
      const emptyUrl = await emptyService.app.listen({ host: '127.0.0.1', port: 0 });
      const emptySvc = new AvaServiceClient(emptyUrl, SERVICE_TOKEN);

      const health = await emptySvc.health();
      assert.equal(health.indexedBlock, undefined);

      const rawImpactRes = await fetch(`${emptyUrl}/v1/recognitions/1/impact`);
      assert.equal(rawImpactRes.status, 503, 'return 503 while the impact index is unavailable');
      const rawImpactBody = await rawImpactRes.json() as { error: string; message?: string };
      assert.equal(rawImpactBody.error, 'index_not_synced');

      await assert.rejects(
        () => emptySvc.impactOfCorrection(1n),
        (err: unknown) => err instanceof AvaServiceError && err.kind === 'http' && err.status === 503 && err.code === 'index_not_synced',
      );

      const unsyncedExp = await emptySvc.explainRequest(1n);
      assert.equal(unsyncedExp.request.id, '1');
      assert.equal(unsyncedExp.truncated, true);
      assert.ok(unsyncedExp.limitations.some(note => note.includes('index_not_synced')));
    } finally {
      await emptyService?.app.close();
      await rm(emptyDir, { recursive: true, force: true });
    }

    // Stage delegation actions and mandates once, then clone baseline SQLite DBs for the cached-DB sub-cases.
    const withSqliteTxn = (path: string, fn: (db: DatabaseSync) => void) => {
      const db = new DatabaseSync(path);
      try {
        db.exec('BEGIN');
        try {
          fn(db);
          db.exec('COMMIT');
        } catch (error) {
          db.exec('ROLLBACK');
          throw error;
        }
      } finally {
        db.close();
      }
    };

    const cachedBaseDir = await mkdtemp(join(tmpdir(), 'ava-explain-cached-bases-'));
    try {
      await send(admin, extensions.configureDelegatableAction({
        appId: APP_ID,
        roleKey: ROLE_ADMIN,
        actionKey: ACTION_REGISTER_EVIDENCE,
        target: core.addresses.evidence,
        selector: DELEGATION_SELECTORS.registerEvidence,
        allowL1: false,
        allowL2: true,
        maxDuration: 7200n,
        maxUsesCap: 3,
        enabled: true,
      }));
      await send(admin, extensions.configureDelegatableAction({
        appId: APP_ID,
        roleKey: ROLE_ADMIN,
        actionKey: ACTION_CREATE_REQUEST,
        target: core.addresses.requests,
        selector: DELEGATION_SELECTORS.createRequest,
        allowL1: false,
        allowL2: true,
        maxDuration: 7200n,
        maxUsesCap: 3,
        enabled: true,
      }));
      const delNow = (await client.getBlock()).timestamp;
      const validAfter = delNow > 10n ? delNow - 10n : 0n;
      const validUntilDel = delNow + 3600n;
      const grantDirectMandate = (input: Parameters<typeof buildGrantMandateCall>[1]) => ({
        to: core.delegation!,
        data: encodeFunctionData({ abi: delegationAbi, functionName: 'grantMandate', args: [input] }),
      });
      await send(admin, grantDirectMandate({
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        roleKey: ROLE_ADMIN,
        actionKey: ACTION_REGISTER_EVIDENCE,
        principalSubjectId: adminAuth,
        delegate: executor.account.address,
        target: core.addresses.evidence,
        selector: DELEGATION_SELECTORS.registerEvidence,
        scopeHash: zeroHash,
        exactCallHash: zeroHash,
        policyModule: zeroAddress,
        validAfter,
        validUntil: validUntilDel,
        maxUses: 2,
        allowOffchainReceipts: false,
      }));
      await send(admin, grantDirectMandate({
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        roleKey: ROLE_ADMIN,
        actionKey: ACTION_CREATE_REQUEST,
        principalSubjectId: adminAuth,
        delegate: executor.account.address,
        target: core.addresses.requests,
        selector: DELEGATION_SELECTORS.createRequest,
        scopeHash: zeroHash,
        exactCallHash: zeroHash,
        policyModule: zeroAddress,
        validAfter,
        validUntil: validUntilDel,
        maxUses: 2,
        allowOffchainReceipts: false,
      }));
      assert.equal((await extensions.mandate(client, 1n)).id, 1n);
      assert.equal((await extensions.mandate(client, 2n)).id, 2n);
      // Record one on-chain use of mandate #2 so its usedCount >= 1 matches explainRequestOnChain's invariant.
      const createReqCalldata = sdk.createRequest({
        recognisedStateId: 2n,
        executor: executorContract,
        responseClass: RESPONSE_CLASS,
        parametersHash: paramsHash1,
        burdenHash: BURDEN_HASH,
        validUntil,
      }, { roleKey: ROLE_ADMIN, authorityId: adminAuth }).data;
      await send(admin, {
        to: core.delegation!,
        data: encodeFunctionData({
          abi: delegationAbi,
          functionName: 'consumeExecution',
          args: [2n, executor.account.address, core.addresses.requests, createReqCalldata],
        }),
      });
      assert.equal((await extensions.mandate(client, 2n)).usedCount, 1);

      const baseExtDbPath = join(cachedBaseDir, 'base-ext.sqlite');
      const seedExt = await buildAvaService({
        client,
        sdk,
        extensions,
        databasePath: baseExtDbPath,
        token: SERVICE_TOKEN,
        confirmations: 1,
      });
      try {
        await seedExt.sync();
      } finally {
        await seedExt.app.close();
      }

      const approveFn = (requestsAbi as Abi).find(
        (item): item is AbiFunction => item.type === 'function' && item.name === 'approve',
      )!;
      const approveSelector = toFunctionSelector(approveFn).toLowerCase() as Hex;

      const decisionHost = await deployDecisionHost(chain, sdk);
      const decisionsAddress = decisionHost.extensions.addresses.decisions!;
      const extensionsWithDecisions = new AvaExtensions(sdk, {
        delegation: core.delegation,
        decisions: decisionsAddress,
      });

      await send(admin, extensions.configureDelegatableAction({
        appId: APP_ID,
        roleKey: ROLE_ALLOCATOR,
        actionKey: ACTION_RECORD_ALLOCATION,
        target: decisionsAddress,
        selector: DELEGATION_SELECTORS.decisionChoose,
        allowL1: false,
        allowL2: true,
        maxDuration: 7200n,
        maxUsesCap: 3,
        enabled: true,
      }));
      const allocDelNow = (await client.getBlock()).timestamp;
      await send(allocator, {
        to: core.delegation!,
        data: encodeFunctionData({
          abi: delegationAbi,
          functionName: 'grantMandate',
          args: [{
            appId: APP_ID,
            workflowKey: WORKFLOW_KEY,
            roleKey: ROLE_ALLOCATOR,
            actionKey: ACTION_RECORD_ALLOCATION,
            principalSubjectId: allocatorAuth,
            delegate: executor.account.address,
            target: decisionsAddress,
            selector: DELEGATION_SELECTORS.decisionChoose,
            scopeHash: zeroHash,
            exactCallHash: zeroHash,
            policyModule: zeroAddress,
            validAfter: allocDelNow > 10n ? allocDelNow - 10n : 0n,
            validUntil: allocDelNow + 3600n,
            maxUses: 2,
            allowOffchainReceipts: false,
          }],
        }),
      });
      assert.equal((await extensions.mandate(client, 3n)).id, 3n);

      const baseDecDbPath = join(cachedBaseDir, 'base-dec.sqlite');
      const seedDec = await buildAvaService({
        client,
        sdk,
        extensions: extensionsWithDecisions,
        databasePath: baseDecDbPath,
        token: SERVICE_TOKEN,
        confirmations: 1,
      });
      try {
        await seedDec.sync();
      } finally {
        await seedDec.app.close();
      }

      const capDbPath = join(cachedBaseDir, 'cap.sqlite');
      const batchDbPath = join(cachedBaseDir, 'batch-delegation.sqlite');
      const boundaryDbPath = join(cachedBaseDir, 'boundary.sqlite');
      const failedMultiDbPath = join(cachedBaseDir, 'failed-historical-multi.sqlite');
      const ambiguityDbPath = join(cachedBaseDir, 'ambiguity.sqlite');
      const busyDbPath = join(cachedBaseDir, 'busy-block.sqlite');
      await Promise.all([
        copyFile(baseExtDbPath, capDbPath),
        copyFile(baseExtDbPath, batchDbPath),
        copyFile(baseExtDbPath, ambiguityDbPath),
        copyFile(baseExtDbPath, busyDbPath),
        copyFile(baseDecDbPath, boundaryDbPath),
        copyFile(baseDecDbPath, failedMultiDbPath),
      ]);

      // Beyond 200 transitions or 100 challenges, the relevant route reports its query cap and truncation.
      const runCapCase = async () => {
        let capService: Awaited<ReturnType<typeof buildAvaService>> | undefined;
        try {
          withSqliteTxn(capDbPath, seedDb => {
            const tipRow = seedDb.prepare('SELECT height FROM q_blocks ORDER BY height DESC LIMIT 1').get() as { height: string };
            const insertEv = seedDb.prepare('INSERT OR IGNORE INTO q_events VALUES (?, ?, ?, ?, ?, ?, ?)');
            const txHash = keccak256(toHex('ava.explain.cap.synthetic.tx'));
            for (let i = 0; i < 201; i++) {
              insertEv.run(
                tipRow.height,
                10_000 + i,
                'kernel',
                core.addresses.kernel.toLowerCase(),
                'RecognisedStateTransitioned',
                JSON.stringify({ recognisedStateId: '2', transitionId: '4' }),
                txHash,
              );
            }
            for (let i = 0; i < 101; i++) {
              insertEv.run(
                tipRow.height,
                20_000 + i,
                'challenges',
                core.addresses.challenges.toLowerCase(),
                'ChallengeFiled',
                JSON.stringify({ challengedRecognisedStateId: '1', challengeId: '1' }),
                txHash,
              );
            }
          });

          capService = await buildAvaService({
            client,
            sdk,
            extensions,
            databasePath: capDbPath,
            token: SERVICE_TOKEN,
            confirmations: 1,
            readFreshness: 'cached',
          });
          const capUrl = await capService.app.listen({ host: '127.0.0.1', port: 0 });
          const capSvc = new AvaServiceClient(capUrl, SERVICE_TOKEN);

          const capExp = await capSvc.explainRequest(1n);
          assert.equal(capExp.truncated, true);
          assert.ok(
            capExp.limitations.some(note => note.includes('RecognisedStateTransitioned lookup for state #2 reached cap (200)')),
            `Expected transition cap limitation, got: ${JSON.stringify(capExp.limitations)}`,
          );

          const capImpact = await capSvc.impactOfCorrection(1n);
          assert.equal(capImpact.truncated, true);
          assert.ok(
            capImpact.limitations.some(note => note.includes('ChallengeFiled lookup for root state #1 reached cap (100)')),
            `Expected challenge cap limitation, got: ${JSON.stringify(capImpact.limitations)}`,
          );
        } finally {
          await capService?.app.close();
        }
      };

      // Attribute a request to the preceding mandate for its target. A later delegated call leaves the earlier owner request unattributed.
      const runBatchCase = async () => {
        let batchService: Awaited<ReturnType<typeof buildAvaService>> | undefined;
        try {
          withSqliteTxn(batchDbPath, batchDb => {
            const req1Row = batchDb.prepare(
              "SELECT height, log_index, transaction_hash FROM q_events WHERE source = 'requests' AND event = 'RequestCreated' AND CAST(json_extract(args, '$.requestId') AS TEXT) = '1'",
            ).get() as { height: string; log_index: number; transaction_hash: string } | undefined;
            const req2Row = batchDb.prepare(
              "SELECT height, log_index, transaction_hash FROM q_events WHERE source = 'requests' AND event = 'RequestCreated' AND CAST(json_extract(args, '$.requestId') AS TEXT) = '2'",
            ).get() as { height: string; log_index: number; transaction_hash: string } | undefined;
            assert.ok(req1Row && req2Row && req1Row.height !== req2Row.height);

            const shiftBlockLogs = batchDb.prepare('UPDATE q_events SET log_index = 1000 + log_index WHERE height = ?');
            const setReqLogIndex = batchDb.prepare(
              "UPDATE q_events SET log_index = ? WHERE source = 'requests' AND event = 'RequestCreated' AND CAST(json_extract(args, '$.requestId') AS TEXT) = ?",
            );
            const insertEv = batchDb.prepare('INSERT INTO q_events VALUES (?, ?, ?, ?, ?, ?, ?)');

            // For request 1, the evidence mandate at log 0 precedes the request mandate at log 2 and creation at log 3.
            shiftBlockLogs.run(req1Row.height);
            setReqLogIndex.run(3, '1');
            insertEv.run(
              req1Row.height,
              0,
              'delegation',
              core.delegation!.toLowerCase(),
              'DelegatedActionExecuted',
              JSON.stringify({
                mandateId: '1',
                appId: APP_ID,
                principalSubjectId: adminAuth,
                target: core.addresses.evidence,
                selector: DELEGATION_SELECTORS.registerEvidence,
              }),
              req1Row.transaction_hash,
            );
            insertEv.run(
              req1Row.height,
              2,
              'delegation',
              core.delegation!.toLowerCase(),
              'DelegatedActionExecuted',
              JSON.stringify({
                mandateId: '2',
                appId: APP_ID,
                principalSubjectId: adminAuth,
                target: core.addresses.requests,
                selector: DELEGATION_SELECTORS.createRequest,
              }),
              req1Row.transaction_hash,
            );

            // For request 2, the owner creates the request at log 0 before the delegated request call at log 2.
            shiftBlockLogs.run(req2Row.height);
            setReqLogIndex.run(0, '2');
            insertEv.run(
              req2Row.height,
              2,
              'delegation',
              core.delegation!.toLowerCase(),
              'DelegatedActionExecuted',
              JSON.stringify({
                mandateId: '2',
                appId: APP_ID,
                principalSubjectId: adminAuth,
                target: core.addresses.requests,
                selector: DELEGATION_SELECTORS.createRequest,
              }),
              req2Row.transaction_hash,
            );
          });

          batchService = await buildAvaService({
            client,
            sdk,
            extensions,
            databasePath: batchDbPath,
            token: SERVICE_TOKEN,
            confirmations: 1,
            readFreshness: 'cached',
          });
          const batchUrl = await batchService.app.listen({ host: '127.0.0.1', port: 0 });
          const batchSvc = new AvaServiceClient(batchUrl, SERVICE_TOKEN);

          const expBatched = await batchSvc.explainRequest(1n);
          assert.equal(expBatched.authorityChain[0]!.role, 'creator');
          assert.equal(
            expBatched.authorityChain[0]!.delegation?.mandateId,
            '2',
            'batched tx must attribute closest preceding requests mandate #2, not earlier evidence mandate #1',
          );

          const expDirectThenDelegated = await batchSvc.explainRequest(2n);
          assert.equal(expDirectThenDelegated.authorityChain[0]!.role, 'creator');
          assert.equal(
            expDirectThenDelegated.authorityChain[0]!.delegation,
            undefined,
            'direct owner RequestCreated at logIndex 0 must not be attributed to later delegated call at logIndex 2',
          );
        } finally {
          await batchService?.app.close();
        }
      };

      // Match delegation to the operation's selector and event boundaries. Leave attribution empty for direct calls,
      // a different selector, or multiple unmatched candidates. A delegated procedural decision alone is insufficient
      // to attribute a direct approval.
      const runBoundaryCase = async () => {
        let boundaryService: Awaited<ReturnType<typeof buildAvaService>> | undefined;
        let redecidedService: Awaited<ReturnType<typeof buildAvaService>> | undefined;
        let failedHistoricalSoloService: Awaited<ReturnType<typeof buildAvaService>> | undefined;
        let failedHistoricalMultiService: Awaited<ReturnType<typeof buildAvaService>> | undefined;
        try {
          withSqliteTxn(boundaryDbPath, boundaryDb => {
            const req1Created = boundaryDb.prepare(
              "SELECT height, transaction_hash FROM q_events WHERE source = 'requests' AND event = 'RequestCreated' AND CAST(json_extract(args, '$.requestId') AS TEXT) = '1'",
            ).get() as { height: string; transaction_hash: string } | undefined;
            const req1Approved = boundaryDb.prepare(
              "SELECT height, transaction_hash FROM q_events WHERE source = 'requests' AND event = 'RequestApproved' AND CAST(json_extract(args, '$.requestId') AS TEXT) = '1'",
            ).get() as { height: string; transaction_hash: string } | undefined;
            assert.ok(req1Created && req1Approved && req1Created.height !== req1Approved.height);

            const shiftBlockLogs = boundaryDb.prepare('UPDATE q_events SET log_index = 1000 + log_index WHERE height = ?');
            const insertEv = boundaryDb.prepare('INSERT INTO q_events VALUES (?, ?, ?, ?, ?, ?, ?)');

            shiftBlockLogs.run(req1Created.height);
            boundaryDb.prepare(
              "UPDATE q_events SET log_index = 2 WHERE source = 'requests' AND event = 'RequestCreated' AND CAST(json_extract(args, '$.requestId') AS TEXT) = '1'",
            ).run();
            boundaryDb.prepare(
              "UPDATE q_events SET height = ?, log_index = 4, transaction_hash = ? WHERE source = 'requests' AND event = 'RequestCreated' AND CAST(json_extract(args, '$.requestId') AS TEXT) = '2'",
            ).run(req1Created.height, req1Created.transaction_hash);
            insertEv.run(
              req1Created.height,
              0,
              'delegation',
              core.delegation!.toLowerCase(),
              'DelegatedActionExecuted',
              JSON.stringify({
                mandateId: '2',
                appId: APP_ID,
                principalSubjectId: adminAuth,
                target: core.addresses.requests,
                selector: DELEGATION_SELECTORS.createRequest,
              }),
              req1Created.transaction_hash,
            );

            shiftBlockLogs.run(req1Approved.height);
            boundaryDb.prepare(
              "UPDATE q_events SET log_index = 2 WHERE source = 'requests' AND event = 'RequestApproved' AND CAST(json_extract(args, '$.requestId') AS TEXT) = '1'",
            ).run();
            insertEv.run(
              req1Approved.height,
              0,
              'delegation',
              core.delegation!.toLowerCase(),
              'DelegatedActionExecuted',
              JSON.stringify({
                mandateId: '3',
                appId: APP_ID,
                principalSubjectId: allocatorAuth,
                target: decisionsAddress,
                selector: DELEGATION_SELECTORS.decisionChoose,
              }),
              req1Approved.transaction_hash,
            );
            insertEv.run(
              req1Approved.height,
              1,
              'decisions',
              decisionsAddress.toLowerCase(),
              'DecisionChosen',
              JSON.stringify({
                decisionId: '1',
                requestId: '1',
                optionKey: keccak256(toHex('explain.procedural.pause')),
              }),
              req1Approved.transaction_hash,
            );
          });

          boundaryService = await buildAvaService({
            client,
            sdk,
            extensions: extensionsWithDecisions,
            databasePath: boundaryDbPath,
            token: SERVICE_TOKEN,
            confirmations: 1,
            readFreshness: 'cached',
          });
          const boundaryUrl = await boundaryService.app.listen({ host: '127.0.0.1', port: 0 });
          const boundarySvc = new AvaServiceClient(boundaryUrl, SERVICE_TOKEN);

          const expBatchA = await boundarySvc.explainRequest(1n);
          assert.equal(expBatchA.authorityChain[0]!.role, 'creator');
          assert.equal(
            expBatchA.authorityChain[0]!.delegation?.mandateId,
            '2',
            'delegated createRequest A must keep its mandate #2',
          );
          assert.equal(expBatchA.authorityChain[1]!.role, 'allocator');
          assert.equal(
            expBatchA.authorityChain[1]!.delegation,
            undefined,
            'a preceding delegated procedural choice does not identify the actor behind direct approval',
          );

          const expBatchB = await boundarySvc.explainRequest(2n);
          assert.equal(expBatchB.authorityChain[0]!.role, 'creator');
          assert.equal(
            expBatchB.authorityChain[0]!.delegation,
            undefined,
            'direct createRequest B after earlier delegated createRequest A in same tx must not inherit A mandate',
          );

          const callDecReqOf1 = encodeFunctionData({
            abi: requestsAbi,
            functionName: 'decisionRequestIdByExecution',
            args: [1n],
          }).toLowerCase();
          const callGetDecReq1 = encodeFunctionData({
            abi: decisionsAbi,
            functionName: 'getRequest',
            args: [1n],
          }).toLowerCase();
          const callGetDec1 = encodeFunctionData({
            abi: decisionsAbi,
            functionName: 'getDecision',
            args: [1n],
          }).toLowerCase();
          const callGetDec2 = encodeFunctionData({
            abi: decisionsAbi,
            functionName: 'getDecision',
            args: [2n],
          }).toLowerCase();
          const resDecReqOf1 = encodeFunctionResult({
            abi: requestsAbi,
            functionName: 'decisionRequestIdByExecution',
            result: 1n,
          });
          const mockDecReq1 = {
            id: 1n,
            input: {
              appId: APP_ID,
              workflowKey: WORKFLOW_KEY,
              packageId: 1n,
              requestHash: keccak256(toHex('explain.redecided.req')),
              executor: executorContract,
              responseClass: RESPONSE_CLASS,
              burdenHash: BURDEN_HASH,
              validUntil,
            },
            creator: admin.account.address,
            creatorRoleKey: ROLE_ADMIN,
            creatorAuthorityId: adminAuth,
            createdAt: 1n,
            supportRevision: 1n,
            lastDecisionId: 2n,
            allocationDecisionId: 2n,
            paused: false,
            closed: false,
          } as const;
          const mockDec1 = {
            id: 1n,
            requestId: 1n,
            option: {
              key: keccak256(toHex('explain.redecided.optA')),
              kind: 0,
              actionKey: ACTION_RECORD_ALLOCATION,
              parametersHash: paramsHash1,
              notBefore: 0n,
              conditionsHash: zeroHash,
            },
            actor: allocator.account.address,
            roleKey: ROLE_ALLOCATOR,
            authorityId: allocatorAuth,
            evaluatedAt: 1n,
            reasonHash: keccak256(toHex('explain.redecided.reasonA')),
            previousDecisionId: 0n,
            supportRevision: 1n,
            witnessHash: zeroHash,
            witness: [],
            executionRequestId: 1n,
          } as const;
          const mockDec2 = {
            id: 2n,
            requestId: 1n,
            option: {
              key: keccak256(toHex('explain.redecided.optB')),
              kind: 0,
              actionKey: ACTION_RECORD_ALLOCATION,
              parametersHash: paramsHash2,
              notBefore: 0n,
              conditionsHash: zeroHash,
            },
            actor: allocator.account.address,
            roleKey: ROLE_ALLOCATOR,
            authorityId: allocatorAuth,
            evaluatedAt: 2n,
            reasonHash: keccak256(toHex('explain.redecided.reasonB')),
            previousDecisionId: 1n,
            supportRevision: 1n,
            witnessHash: zeroHash,
            witness: [],
            executionRequestId: 2n,
          } as const;
          const resGetDecReq1 = encodeFunctionResult({
            abi: decisionsAbi,
            functionName: 'getRequest',
            result: mockDecReq1,
          });
          const resGetDec1 = encodeFunctionResult({
            abi: decisionsAbi,
            functionName: 'getDecision',
            result: mockDec1,
          });
          const resGetDec2 = encodeFunctionResult({
            abi: decisionsAbi,
            functionName: 'getDecision',
            result: mockDec2,
          });
          const realMandate3 = await extensions.mandate(client, 3n);
          const mockMandate3 = { ...realMandate3, usedCount: 1 };
          const callGetMandate3 = encodeFunctionData({
            abi: delegationAbi,
            functionName: 'getMandate',
            args: [3n],
          }).toLowerCase();
          const resGetMandate3 = encodeFunctionResult({
            abi: delegationAbi,
            functionName: 'getMandate',
            result: mockMandate3,
          });
          const redecidedClient = Object.assign(Object.create(client), {
            call: async (params: Parameters<typeof client.call>[0]) => {
              const toLower = typeof params.to === 'string' ? params.to.toLowerCase() : '';
              const dataLower = typeof params.data === 'string' ? params.data.toLowerCase() : '';
              if (toLower === core.addresses.requests.toLowerCase() && dataLower === callDecReqOf1) {
                return { data: resDecReqOf1 };
              }
              if (toLower === core.delegation!.toLowerCase() && dataLower === callGetMandate3) {
                return { data: resGetMandate3 };
              }
              if (toLower === decisionsAddress.toLowerCase()) {
                if (dataLower === callGetDecReq1) return { data: resGetDecReq1 };
                if (dataLower === callGetDec1) return { data: resGetDec1 };
                if (dataLower === callGetDec2) return { data: resGetDec2 };
              }
              return client.call(params);
            },
            readContract: async (params: Parameters<typeof client.readContract>[0]) => {
              const addrLower = typeof params.address === 'string' ? params.address.toLowerCase() : '';
              if (
                addrLower === core.addresses.requests.toLowerCase()
                && params.functionName === 'decisionRequestIdByExecution'
                && params.args?.[0] === 1n
              ) {
                return 1n;
              }
              if (
                addrLower === core.delegation!.toLowerCase()
                && params.functionName === 'getMandate'
                && params.args?.[0] === 3n
              ) {
                return mockMandate3;
              }
              if (addrLower === decisionsAddress.toLowerCase()) {
                if (params.functionName === 'getRequest' && params.args?.[0] === 1n) return mockDecReq1;
                if (params.functionName === 'getDecision' && params.args?.[0] === 1n) return mockDec1;
                if (params.functionName === 'getDecision' && params.args?.[0] === 2n) return mockDec2;
              }
              return client.readContract(params);
            },
          });

          redecidedService = await buildAvaService({
            client: redecidedClient,
            sdk,
            extensions: extensionsWithDecisions,
            databasePath: boundaryDbPath,
            token: SERVICE_TOKEN,
            confirmations: 1,
            readFreshness: 'cached',
          });
          const redecidedUrl = await redecidedService.app.listen({ host: '127.0.0.1', port: 0 });
          const redecidedSvc = new AvaServiceClient(redecidedUrl, SERVICE_TOKEN);

          const expRedecided = await redecidedSvc.explainRequest(1n);
          assert.equal(expRedecided.authorityChain[1]!.role, 'allocator');
          assert.equal(
            expRedecided.authorityChain[1]!.delegation?.mandateId,
            '3',
            'withdrawn and re-decided ER1 must retain its historical delegated choose mandate #3 via immutable getDecision(1)',
          );
          assert.equal(
            expRedecided.decision,
            null,
            'current decision request allocationDecisionId #2 belongs to ER2, so ER1 decision summary stays null with limitation',
          );

          const makeFailedHistoricalClient = (mode: 'revert' | 'wrapped-rpc') => {
            let getDecision1Calls = 0;
            let getDecision2Calls = 0;
            const makeCallError = () => mode === 'revert'
              ? Object.assign(new BaseError('execution reverted'), { code: 3 })
              : new InternalRpcError(new Error('historical decision state unavailable'));
            const makeReadContractError = () => new ContractFunctionRevertedError({
              abi: decisionsAbi,
              functionName: 'getDecision',
              message: 'execution reverted',
              cause: makeCallError(),
            });
            if (mode === 'wrapped-rpc') {
              assert.equal(
                readRejection(makeReadContractError()),
                undefined,
                'wrapped-rpc fixture must exercise isRevertError without EVM code 3 or ABI revert data',
              );
            }
            const wrapped = Object.assign(Object.create(client), {
              call: async (params: Parameters<typeof client.call>[0]) => {
                const toLower = typeof params.to === 'string' ? params.to.toLowerCase() : '';
                const dataLower = typeof params.data === 'string' ? params.data.toLowerCase() : '';
                if (toLower === core.addresses.requests.toLowerCase() && dataLower === callDecReqOf1) {
                  return { data: resDecReqOf1 };
                }
                if (toLower === decisionsAddress.toLowerCase()) {
                  if (dataLower === callGetDecReq1) return { data: resGetDecReq1 };
                  if (dataLower === callGetDec1) {
                    getDecision1Calls++;
                    throw mode === 'wrapped-rpc' ? makeReadContractError() : makeCallError();
                  }
                  if (dataLower === callGetDec2) {
                    getDecision2Calls++;
                    return { data: resGetDec2 };
                  }
                }
                return client.call(params);
              },
              readContract: async (params: Parameters<typeof client.readContract>[0]) => {
                const addrLower = typeof params.address === 'string' ? params.address.toLowerCase() : '';
                if (
                  addrLower === core.addresses.requests.toLowerCase()
                  && params.functionName === 'decisionRequestIdByExecution'
                  && params.args?.[0] === 1n
                ) {
                  return 1n;
                }
                if (addrLower === decisionsAddress.toLowerCase()) {
                  if (params.functionName === 'getRequest' && params.args?.[0] === 1n) return mockDecReq1;
                  if (params.functionName === 'getDecision' && params.args?.[0] === 1n) {
                    getDecision1Calls++;
                    throw makeReadContractError();
                  }
                  if (params.functionName === 'getDecision' && params.args?.[0] === 2n) {
                    getDecision2Calls++;
                    return mockDec2;
                  }
                }
                return client.readContract(params);
              },
            });
            return {
              client: wrapped,
              counts: () => ({ getDecision1Calls, getDecision2Calls }),
            };
          };

          const soloFailure = makeFailedHistoricalClient('revert');
          failedHistoricalSoloService = await buildAvaService({
            client: soloFailure.client,
            sdk,
            extensions: extensionsWithDecisions,
            databasePath: boundaryDbPath,
            token: SERVICE_TOKEN,
            confirmations: 1,
            readFreshness: 'cached',
          });
          const failedSoloUrl = await failedHistoricalSoloService.app.listen({ host: '127.0.0.1', port: 0 });
          const failedSoloSvc = new AvaServiceClient(failedSoloUrl, SERVICE_TOKEN);

          const expFailedSolo = await failedSoloSvc.explainRequest(1n);
          assert.ok(soloFailure.counts().getDecision1Calls >= 1, 'historical getDecision(1) must be queried');
          assert.ok(soloFailure.counts().getDecision2Calls >= 1, 'current getDecision(2) must succeed');
          assert.equal(expFailedSolo.authorityChain[1]!.role, 'allocator');
          assert.equal(
            expFailedSolo.authorityChain[1]!.delegation,
            undefined,
            'leave mandateId unset when the historical decision cannot be read',
          );
          assert.ok(
            expFailedSolo.limitations.some(note => /delegated execution attribution for RequestApproved.*could not be uniquely determined/i.test(note)),
            `Expected explicit attribution limitation when historical getDecision(1) fails, got: ${JSON.stringify(expFailedSolo.limitations)}`,
          );

          withSqliteTxn(failedMultiDbPath, failedMultiDb => {
            const req1Approved = failedMultiDb.prepare(
              "SELECT height, transaction_hash FROM q_events WHERE source = 'requests' AND event = 'RequestApproved' AND CAST(json_extract(args, '$.requestId') AS TEXT) = '1'",
            ).get() as { height: string; transaction_hash: string } | undefined;
            assert.ok(req1Approved);

            failedMultiDb.prepare('UPDATE q_events SET log_index = 1000 + log_index WHERE height = ?').run(req1Approved.height);
            failedMultiDb.prepare(
              "UPDATE q_events SET log_index = 5 WHERE source = 'requests' AND event = 'RequestApproved' AND CAST(json_extract(args, '$.requestId') AS TEXT) = '1'",
            ).run();
            const insertEv = failedMultiDb.prepare('INSERT INTO q_events VALUES (?, ?, ?, ?, ?, ?, ?)');
            insertEv.run(
              req1Approved.height,
              0,
              'delegation',
              core.delegation!.toLowerCase(),
              'DelegatedActionExecuted',
              JSON.stringify({
                mandateId: '1',
                appId: APP_ID,
                principalSubjectId: allocatorAuth,
                target: core.addresses.requests,
                selector: approveSelector,
              }),
              req1Approved.transaction_hash,
            );
            insertEv.run(
              req1Approved.height,
              1,
              'delegation',
              core.delegation!.toLowerCase(),
              'DelegatedActionExecuted',
              JSON.stringify({
                mandateId: '1',
                appId: APP_ID,
                principalSubjectId: allocatorAuth,
                target: decisionsAddress,
                selector: DELEGATION_SELECTORS.decisionChoose,
              }),
              req1Approved.transaction_hash,
            );
            insertEv.run(
              req1Approved.height,
              2,
              'decisions',
              decisionsAddress.toLowerCase(),
              'DecisionChosen',
              JSON.stringify({
                decisionId: '2',
                requestId: '1',
                optionKey: keccak256(toHex('explain.redecided.optB')),
              }),
              req1Approved.transaction_hash,
            );
            insertEv.run(
              req1Approved.height,
              3,
              'delegation',
              core.delegation!.toLowerCase(),
              'DelegatedActionExecuted',
              JSON.stringify({
                mandateId: '2',
                appId: APP_ID,
                principalSubjectId: allocatorAuth,
                target: decisionsAddress,
                selector: DELEGATION_SELECTORS.decisionChoose,
              }),
              req1Approved.transaction_hash,
            );
            insertEv.run(
              req1Approved.height,
              4,
              'decisions',
              decisionsAddress.toLowerCase(),
              'DecisionChosen',
              JSON.stringify({
                decisionId: '1',
                requestId: '1',
                optionKey: keccak256(toHex('explain.redecided.optA')),
              }),
              req1Approved.transaction_hash,
            );
          });

          const multiRevert = makeFailedHistoricalClient('revert');
          failedHistoricalMultiService = await buildAvaService({
            client: multiRevert.client,
            sdk,
            extensions: extensionsWithDecisions,
            databasePath: failedMultiDbPath,
            token: SERVICE_TOKEN,
            confirmations: 1,
            readFreshness: 'cached',
          });
          const failedMultiUrl = await failedHistoricalMultiService.app.listen({ host: '127.0.0.1', port: 0 });
          const failedMultiSvc = new AvaServiceClient(failedMultiUrl, SERVICE_TOKEN);

          const expFailedMulti = await failedMultiSvc.explainRequest(1n);
          assert.ok(multiRevert.counts().getDecision1Calls >= 1, 'historical getDecision(1) must be queried');
          assert.ok(multiRevert.counts().getDecision2Calls >= 1, 'current getDecision(2) must succeed');
          assert.equal(expFailedMulti.authorityChain[1]!.role, 'allocator');
          assert.equal(
            expFailedMulti.authorityChain[1]!.delegation,
            undefined,
            'another decision in the same transaction cannot supply a missing mandateId',
          );
          assert.ok(
            expFailedMulti.limitations.some(note => /delegated execution attribution for RequestApproved.*could not be uniquely determined/i.test(note)),
            `Expected explicit attribution limitation in multi-decision tx when historical getDecision(1) reverts, got: ${JSON.stringify(expFailedMulti.limitations)}`,
          );

          const multiWrappedRpc = makeFailedHistoricalClient('wrapped-rpc');
          const wrappedRpcService = await buildAvaService({
            client: multiWrappedRpc.client,
            sdk,
            extensions: extensionsWithDecisions,
            databasePath: failedMultiDbPath,
            token: SERVICE_TOKEN,
            confirmations: 1,
            readFreshness: 'cached',
          });
          try {
            const wrappedRpcUrl = await wrappedRpcService.app.listen({ host: '127.0.0.1', port: 0 });
            const wrappedRpcSvc = new AvaServiceClient(wrappedRpcUrl, SERVICE_TOKEN);
            await assert.rejects(
              () => wrappedRpcSvc.explainRequest(1n),
              (err: unknown) => err instanceof AvaServiceError && err.status === 503 && err.code === 'chain_or_query_unavailable',
            );
            assert.ok(multiWrappedRpc.counts().getDecision1Calls >= 1, 'historical getDecision(1) must be attempted');
          } finally {
            await wrappedRpcService.app.close();
          }
        } finally {
          await boundaryService?.app.close();
          await redecidedService?.app.close();
          await failedHistoricalSoloService?.app.close();
          await failedHistoricalMultiService?.app.close();
        }
      };

      const runAmbiguityCase = async () => {
        let ambiguityService: Awaited<ReturnType<typeof buildAvaService>> | undefined;
        try {
          withSqliteTxn(ambiguityDbPath, ambiguityDb => {
            const req1Row = ambiguityDb.prepare(
              "SELECT height, transaction_hash FROM q_events WHERE source = 'requests' AND event = 'RequestCreated' AND CAST(json_extract(args, '$.requestId') AS TEXT) = '1'",
            ).get() as { height: string; transaction_hash: string } | undefined;
            const req2Row = ambiguityDb.prepare(
              "SELECT height, transaction_hash FROM q_events WHERE source = 'requests' AND event = 'RequestCreated' AND CAST(json_extract(args, '$.requestId') AS TEXT) = '2'",
            ).get() as { height: string; transaction_hash: string } | undefined;
            assert.ok(req1Row && req2Row && req1Row.height !== req2Row.height);

            const shiftBlockLogs = ambiguityDb.prepare('UPDATE q_events SET log_index = 1000 + log_index WHERE height = ?');
            const setReqLogIndex = ambiguityDb.prepare(
              "UPDATE q_events SET log_index = ? WHERE source = 'requests' AND event = 'RequestCreated' AND CAST(json_extract(args, '$.requestId') AS TEXT) = ?",
            );
            const insertEv = ambiguityDb.prepare('INSERT INTO q_events VALUES (?, ?, ?, ?, ?, ?, ?)');

            shiftBlockLogs.run(req1Row.height);
            setReqLogIndex.run(2, '1');
            insertEv.run(
              req1Row.height,
              0,
              'delegation',
              core.delegation!.toLowerCase(),
              'DelegatedActionExecuted',
              JSON.stringify({
                mandateId: '2',
                appId: APP_ID,
                principalSubjectId: adminAuth,
                target: core.addresses.requests,
                selector: approveSelector,
              }),
              req1Row.transaction_hash,
            );

            shiftBlockLogs.run(req2Row.height);
            setReqLogIndex.run(3, '2');
            insertEv.run(
              req2Row.height,
              0,
              'delegation',
              core.delegation!.toLowerCase(),
              'DelegatedActionExecuted',
              JSON.stringify({
                mandateId: '1',
                appId: APP_ID,
                principalSubjectId: adminAuth,
                target: core.addresses.requests,
                selector: DELEGATION_SELECTORS.createRequest,
              }),
              req2Row.transaction_hash,
            );
            insertEv.run(
              req2Row.height,
              1,
              'delegation',
              core.delegation!.toLowerCase(),
              'DelegatedActionExecuted',
              JSON.stringify({
                mandateId: '2',
                appId: APP_ID,
                principalSubjectId: adminAuth,
                target: core.addresses.requests,
                selector: DELEGATION_SELECTORS.createRequest,
              }),
              req2Row.transaction_hash,
            );
          });

          ambiguityService = await buildAvaService({
            client,
            sdk,
            extensions,
            databasePath: ambiguityDbPath,
            token: SERVICE_TOKEN,
            confirmations: 1,
            readFreshness: 'cached',
          });
          const ambiguityUrl = await ambiguityService.app.listen({ host: '127.0.0.1', port: 0 });
          const ambiguitySvc = new AvaServiceClient(ambiguityUrl, SERVICE_TOKEN);

          const expWrongSelector = await ambiguitySvc.explainRequest(1n);
          assert.equal(expWrongSelector.authorityChain[0]!.role, 'creator');
          assert.equal(
            expWrongSelector.authorityChain[0]!.delegation,
            undefined,
            'wrong selector (approve) on requests target must not attribute RequestCreated',
          );

          const expAmbiguous = await ambiguitySvc.explainRequest(2n);
          assert.equal(expAmbiguous.authorityChain[0]!.role, 'creator');
          assert.equal(
            expAmbiguous.authorityChain[0]!.delegation,
            undefined,
            'leave delegation unset when several creation events could match',
          );
          assert.ok(
            expAmbiguous.limitations.some(note => /delegation attribution could not be uniquely determined/i.test(note)),
            `Expected explicit delegation ambiguity limitation, got: ${JSON.stringify(expAmbiguous.limitations)}`,
          );
        } finally {
          await ambiguityService?.app.close();
        }
      };

      const runBusyBlockCase = async () => {
        let busyBlockService: Awaited<ReturnType<typeof buildAvaService>> | undefined;
        try {
          let req1Height!: bigint;
          let req1TxHash!: Hex;
          let req2Height!: bigint;
          let req2TxHash!: Hex;
          withSqliteTxn(busyDbPath, busyDb => {
            const req1Row = busyDb.prepare(
              "SELECT height, transaction_hash FROM q_events WHERE source = 'requests' AND event = 'RequestCreated' AND CAST(json_extract(args, '$.requestId') AS TEXT) = '1'",
            ).get() as { height: string; transaction_hash: string } | undefined;
            const req2Row = busyDb.prepare(
              "SELECT height, transaction_hash FROM q_events WHERE source = 'requests' AND event = 'RequestCreated' AND CAST(json_extract(args, '$.requestId') AS TEXT) = '2'",
            ).get() as { height: string; transaction_hash: string } | undefined;
            assert.ok(req1Row && req2Row && req1Row.height !== req2Row.height);
            req1Height = BigInt(req1Row.height);
            req1TxHash = req1Row.transaction_hash as Hex;
            req2Height = BigInt(req2Row.height);
            req2TxHash = req2Row.transaction_hash as Hex;

            const shiftBlockLogs = busyDb.prepare('UPDATE q_events SET log_index = 10000 + log_index WHERE height = ?');
            const setReqLogIndex = busyDb.prepare(
              "UPDATE q_events SET log_index = ? WHERE source = 'requests' AND event = 'RequestCreated' AND CAST(json_extract(args, '$.requestId') AS TEXT) = ?",
            );
            const insertEv = busyDb.prepare('INSERT INTO q_events VALUES (?, ?, ?, ?, ?, ?, ?)');

            shiftBlockLogs.run(req1Row.height);
            setReqLogIndex.run(211, '1');
            const otherTxHash = keccak256(toHex('ava.explain.busy-block.other-tx'));
            for (let i = 0; i < 205; i++) {
              insertEv.run(
                req1Row.height,
                i,
                'delegation',
                core.delegation!.toLowerCase(),
                'DelegatedActionExecuted',
                JSON.stringify({
                  mandateId: '1',
                  appId: APP_ID,
                  principalSubjectId: adminAuth,
                  target: core.addresses.requests,
                  selector: DELEGATION_SELECTORS.createRequest,
                }),
                otherTxHash,
              );
            }
            insertEv.run(
              req1Row.height,
              210,
              'delegation',
              core.delegation!.toLowerCase(),
              'DelegatedActionExecuted',
              JSON.stringify({
                mandateId: '2',
                appId: APP_ID,
                principalSubjectId: adminAuth,
                target: core.addresses.requests,
                selector: DELEGATION_SELECTORS.createRequest,
              }),
              req1Row.transaction_hash,
            );

            shiftBlockLogs.run(req2Row.height);
            setReqLogIndex.run(205, '2');
            for (let i = 0; i < 201; i++) {
              insertEv.run(
                req2Row.height,
                i,
                'delegation',
                core.delegation!.toLowerCase(),
                'DelegatedActionExecuted',
                JSON.stringify({
                  mandateId: '1',
                  appId: APP_ID,
                  principalSubjectId: adminAuth,
                  target: core.addresses.evidence,
                  selector: DELEGATION_SELECTORS.registerEvidence,
                }),
                req2Row.transaction_hash,
              );
            }
          });

          busyBlockService = await buildAvaService({
            client,
            sdk,
            extensions,
            databasePath: busyDbPath,
            token: SERVICE_TOKEN,
            confirmations: 1,
            readFreshness: 'cached',
          });
          const busyUrl = await busyBlockService.app.listen({ host: '127.0.0.1', port: 0 });
          const busySvc = new AvaServiceClient(busyUrl, SERVICE_TOKEN);

          const txScopedReq1 = busyBlockService.query.sourceEventsAtBlock('delegation', 'DelegatedActionExecuted', req1Height, 200, req1TxHash);
          assert.equal(txScopedReq1.items.length, 1);
          assert.equal(txScopedReq1.truncated, false);
          const txScopedReq2 = busyBlockService.query.sourceEventsAtBlock('delegation', 'DelegatedActionExecuted', req2Height, 200, req2TxHash);
          assert.equal(txScopedReq2.items.length, 200);
          assert.equal(txScopedReq2.truncated, true);

          const expBusyOtherTx = await busySvc.explainRequest(1n);
          assert.equal(expBusyOtherTx.truncated, false, 'sibling events in other transactions must not falsely truncate');
          assert.equal(expBusyOtherTx.authorityChain[0]!.role, 'creator');
          assert.equal(
            expBusyOtherTx.authorityChain[0]!.delegation?.mandateId,
            '2',
            'busy block with >200 events in other txs must still attribute same-tx mandate #2',
          );

          const expBusySameTx = await busySvc.explainRequest(2n);
          assert.equal(expBusySameTx.truncated, true, '>200 events in the same transaction must report truncation');
          assert.equal(expBusySameTx.authorityChain[0]!.role, 'creator');
          assert.equal(
            expBusySameTx.authorityChain[0]!.delegation,
            undefined,
            'leave delegation unset above the 200-event limit for one transaction',
          );
          assert.ok(
            expBusySameTx.limitations.some(note => /DelegatedActionExecuted lookup at block \d+ reached cap \(200\)/.test(note)),
            `Expected same-tx truncation limitation, got: ${JSON.stringify(expBusySameTx.limitations)}`,
          );
        } finally {
          await busyBlockService?.app.close();
        }
      };

      await Promise.all([
        runCapCase(),
        runBatchCase(),
        runBoundaryCase(),
        runAmbiguityCase(),
        runBusyBlockCase(),
      ]);
    } finally {
      await rm(cachedBaseDir, { recursive: true, force: true });
    }
  } finally {
    await service?.app.close();
    await rm(serviceDir, { recursive: true, force: true });
    await chain.close();
  }
});

test('explain route links a child AbortController to speculative pendingDecisionRead and aborts on decisionRequestId === 0n or early error', async () => {
  const { default: Fastify } = await import('fastify');
  const { AvaSdk } = await import('@ava-protocol/sdk');
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, index) => [name, toHex(BigInt(index + 1), { size: 20 })]),
  ) as Record<keyof typeof avaAbis, `0x${string}`>;
  const decisionsAddress = toHex(20n, { size: 20 });
  const delegationAddress = toHex(21n, { size: 20 });
  const executionAddress = toHex(22n, { size: 20 });
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const extensions = new AvaExtensions(sdk, { delegation: delegationAddress, decisions: decisionsAddress });
  const blockHash = `0x${'ab'.repeat(32)}` as Hex;
  const txHash = `0x${'cd'.repeat(32)}` as Hex;
  const authId = `0x${'11'.repeat(32)}` as Hex;
  const zeroRequestEvent = {
    source: 'requests',
    address: addresses.requests,
    event: 'RequestApproved',
    args: { requestId: '1' },
    blockNumber: '5',
    blockHash,
    parentHash: zeroHash,
    transactionHash: txHash,
    logIndex: 5,
  };
  const delegatedChooseEvent = {
    source: 'delegation',
    address: delegationAddress,
    event: 'DelegatedActionExecuted',
    args: {
      mandateId: '7',
      principalSubjectId: authId,
      target: decisionsAddress,
      selector: DELEGATION_SELECTORS.decisionChoose,
    },
    blockNumber: '5',
    blockHash,
    parentHash: zeroHash,
    transactionHash: txHash,
    logIndex: 1,
  };
  const decisionChosenEvent = {
    source: 'decisions',
    address: decisionsAddress,
    event: 'DecisionChosen',
    args: { decisionId: '1', requestId: '9' },
    blockNumber: '5',
    blockHash,
    parentHash: zeroHash,
    transactionHash: txHash,
    logIndex: 2,
  };
  const queryStub = {
    health: () => ({ status: 'synced', indexedBlock: '5', indexedBlockHash: blockHash }),
    requestEventsByRequestId: (event: string) => ({
      items: event === 'RequestApproved' ? [zeroRequestEvent] : [],
      truncated: false,
    }),
    requestChallengeIds: () => ({ items: [], truncated: false }),
    coreChallengeIdsForStates: () => new Map(),
    recognisedStateFormedMetaForStates: () => new Map(),
    recognisedStateTransitionIdsForStates: () => new Map(),
    sourceEventsAtBlock: (source: string) => ({
      items: source === 'delegation' ? [delegatedChooseEvent]
        : source === 'decisions' ? [decisionChosenEvent]
          : [zeroRequestEvent],
      truncated: false,
    }),
  };
  const { kernelAbi, executionAbi } = await import('@ava-protocol/sdk');
  const abisByAddress = new Map<string, Abi>([
    [addresses.requests.toLowerCase(), requestsAbi as Abi],
    [addresses.kernel.toLowerCase(), kernelAbi as Abi],
    [executionAddress.toLowerCase(), executionAbi as Abi],
    [decisionsAddress.toLowerCase(), decisionsAbi as Abi],
  ]);

  for (const mode of ['zero-decision-id', 'early-error'] as const) {
    let releaseDecisionRead!: () => void;
    let decisionReadSettled = false;
    let decisionReadStarted = false;
    let sawAbortBeforeRelease = false;
    let wave2Started = false;
    let sawAbortBeforeWave2 = false;
    const origAbort = AbortController.prototype.abort;
    let abortCalls = 0;
    const OrigAbortController = globalThis.AbortController;
    globalThis.AbortController = class TrackingAbortController extends OrigAbortController {
      override abort(reason?: unknown) {
        abortCalls += 1;
        if (decisionReadStarted && !decisionReadSettled) sawAbortBeforeRelease = true;
        if (decisionReadStarted && !wave2Started) sawAbortBeforeWave2 = true;
        return origAbort.call(this, reason);
      }
    };
    const decisionGate = new Promise<void>(resolveGate => { releaseDecisionRead = resolveGate; });
    const mockClient = createPublicClient({
      cacheTime: 0,
      transport: custom({
        request: async ({ method, params }) => {
          if (method !== 'eth_call') throw new Error(`Unexpected RPC ${method}`);
          const call = (params as [{ to: `0x${string}`; data: Hex }])[0];
          const abi = abisByAddress.get(call.to.toLowerCase());
          if (!abi) throw new Error(`Unknown target ${call.to}`);
          const decoded = decodeFunctionData({ abi, data: call.data });
          if (call.to.toLowerCase() === decisionsAddress.toLowerCase() && decoded.functionName === 'getDecision') {
            decisionReadStarted = true;
            await decisionGate;
            decisionReadSettled = true;
            return encodeFunctionResult({
              abi,
              functionName: 'getDecision',
              result: {
                id: 1n,
                requestId: 9n,
                option: { key: zeroHash, kind: 0, actionKey: zeroHash, parametersHash: zeroHash, notBefore: 0n, conditionsHash: zeroHash },
                actor: zeroAddress,
                roleKey: zeroHash,
                authorityId: zeroHash,
                evaluatedAt: 0n,
                reasonHash: zeroHash,
                previousDecisionId: 0n,
                supportRevision: 0n,
                witnessHash: zeroHash,
                witness: [],
                executionRequestId: 0n,
              },
            });
          }
          if (decoded.functionName === 'getRequest') {
            if (mode === 'early-error') {
              throw new Error('simulated early explain failure');
            }
            return encodeFunctionResult({
              abi,
              functionName: 'getRequest',
              result: {
                id: 1n,
                input: {
                  recognisedStateId: 1n,
                  executor: zeroAddress,
                  responseClass: zeroHash,
                  parametersHash: zeroHash,
                  burdenHash: zeroHash,
                  validUntil: 100n,
                },
                recognisedStateTransitionId: 0n,
                supersedesRequestId: 0n,
                appId: APP_ID,
                workflowKey: WORKFLOW_KEY,
                packageId: 1n,
                subjectId: zeroHash,
                evidenceReceiptId: 0n,
                creator: zeroAddress,
                creatorRoleKey: zeroHash,
                creatorAuthorityId: zeroHash,
                allocator: zeroAddress,
                allocatorRoleKey: zeroHash,
                allocatorAuthorityId: zeroHash,
                triggeredBy: zeroAddress,
                cancelled: false,
                consumed: false,
                completed: false,
                effectHash: zeroHash,
                createdAt: 1n,
                approvedAt: 0n,
                consumedAt: 0n,
                completedAt: 0n,
              },
            });
          }
          if (decoded.functionName === 'getSupportWitness') {
            return encodeFunctionResult({ abi, functionName: 'getSupportWitness', result: [] });
          }
          if (decoded.functionName === 'decisionRequestIdByExecution') {
            return encodeFunctionResult({ abi, functionName: 'decisionRequestIdByExecution', result: 0n });
          }
          if (decoded.functionName === 'lastResolutionIdByRequest') {
            return encodeFunctionResult({ abi, functionName: 'lastResolutionIdByRequest', result: 0n });
          }
          if (decoded.functionName === 'EXECUTION') {
            return encodeFunctionResult({ abi, functionName: 'EXECUTION', result: executionAddress });
          }
          if (decoded.functionName === 'DEPENDENCIES' || decoded.functionName === 'CORRECTIONS') {
            return encodeFunctionResult({ abi, functionName: decoded.functionName, result: zeroAddress });
          }
          if (decoded.functionName === 'isSplit') {
            wave2Started = true;
            throw new Error('stop after wave2 check');
          }
          throw new Error(`Unexpected function ${decoded.functionName}`);
        },
      }, { retryCount: 0 }),
    });
    const app = Fastify({ logger: false });
    const work = new WorkQueue(4, 4);
    try {
      registerExplainRoute({
        app,
        client: mockClient as never,
        sdk,
        extensions,
        hasDecisionsSource: true,
        query: queryStub as never,
        recordQueryWork: work,
        positiveIdParamsSchema: { params: { type: 'object', required: ['id'], properties: { id: { type: 'string' } } } },
        admittedQuery: async (_req, _reply, _queue, fn) => fn(new OrigAbortController().signal),
        readSnapshot: async fn => fn(),
      });
      const pending = app.inject({ method: 'GET', url: '/v1/requests/1/explain' });
      for (let i = 0; i < 100 && abortCalls === 0; i++) {
        await new Promise(resolveTick => setTimeout(resolveTick, 5));
      }
      assert.equal(decisionReadStarted, true, `${mode}: expected speculative getDecision read to start`);
      assert.ok(abortCalls >= 1, `${mode}: expected child AbortController.abort() before settled read returned`);
      assert.equal(sawAbortBeforeRelease, true, `${mode}: child AbortController must abort before speculative read settles`);
      if (mode === 'zero-decision-id') {
        assert.equal(sawAbortBeforeWave2, true, 'zero-decision-id must abort speculative read inside resolveDelegationMandates before wave2');
      }
      releaseDecisionRead();
      const res = await pending;
      assert.equal(decisionReadSettled, true, `${mode}: route must await pendingDecisionRead.settled before returning`);
      assert.equal(res.statusCode, 500);
    } finally {
      releaseDecisionRead();
      globalThis.AbortController = OrigAbortController;
      await app.close();
    }
  }
});
