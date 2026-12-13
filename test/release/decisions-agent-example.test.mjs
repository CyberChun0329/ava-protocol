import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { assertIndependentSdkImports } from '../../scripts/consumer-imports.ts';

const execFileAsync = promisify(execFile);
const root = fileURLToPath(new URL('../..', import.meta.url));
const exampleDir = resolve(root, 'examples/decisions-agent');

test('examples/decisions-agent/consumer/workflow.ts uses only public consumer SDK imports', async () => {
  const workflowPath = resolve(exampleDir, 'consumer/workflow.ts');
  assert.equal(existsSync(workflowPath), true, 'examples/decisions-agent/consumer/workflow.ts must exist');
  await assertIndependentSdkImports(resolve(exampleDir, 'consumer'));
});

test('the decision example runs through L0 to L2 offline and requires an API key in live OpenAI mode', async () => {
  const { stdout } = await execFileAsync(
    process.execPath,
    ['--import', 'tsx', resolve(exampleDir, 'run.ts')],
    { cwd: root, env: { ...process.env, OPENAI_API_KEY: '' } },
  );
  const summary = JSON.parse(stdout);

  assert.equal(summary.mode, 'offline');
  assert.equal(summary.l1.status, 'assessed');
  assert.equal(summary.l1.commitmentVerified, true);
  assert.equal(summary.l1.roundTripVerified, true);
  assert.deepEqual(summary.l1.tieredProviders, ['ollama', 'openai-decisions']);
  assert.equal(summary.l1.handoff.version, 'ava.decision-handoff.v1');
  assert.deepEqual(summary.l1.handoff.unresolvedNames, ['eligible', 'route']);
  assert.equal(summary.l1.offchainReceipt.commitment, summary.l1.receiptHash);
  assert.equal(summary.l1.offchainReceipt.scopeHash, summary.l1.questionsHash);
  assert.equal(summary.l1.offchainReceipt.merkleVerified, true);

  assert.equal(summary.l2.status, 'recommended');
  assert.equal(summary.l2.commitmentVerified, true);
  assert.equal(summary.l2.roundTripVerified, true);
  assert.equal(summary.l2.decodedFunction, 'choose');
  assert.deepEqual(summary.l2.commandKeys, ['data', 'to']);

  // Live mode exits before contacting the provider if OPENAI_API_KEY is missing.
  await assert.rejects(
    () => execFileAsync(
      process.execPath,
      ['--import', 'tsx', resolve(exampleDir, 'run.ts'), '--live-openai'],
      { cwd: root, env: { ...process.env, OPENAI_API_KEY: '' } },
    ),
    (err) => err?.code === 1 && typeof err?.stderr === 'string' && err.stderr.includes('OPENAI_API_KEY'),
  );
});

describe('examples/decisions-agent live Anvil flows', { concurrency: 2 }, () => {
  test('examples/decisions-agent/run.ts --anvil completes live Anvil HTTP L1 anchoring and permissionless materialization', async () => {
    const { stdout } = await execFileAsync(
      process.execPath,
      ['--import', 'tsx', resolve(exampleDir, 'run.ts'), '--anvil'],
      { cwd: root, env: { ...process.env, OPENAI_API_KEY: '' }, timeout: 60_000 },
    );
    const summary = JSON.parse(stdout);

    assert.equal(summary.mode, 'anvil');
    assert.equal(summary.anvil.extensionsVerified, true);
    assert.equal(summary.anvil.submittedSubstrate, 'signed-receipt');
    assert.equal(summary.anvil.anchoredSubstrate, 'anchored-receipt');
    assert.equal(summary.anvil.chainBatchId, '1');
    assert.equal(summary.anvil.materializedCommitment, summary.anvil.assessmentReceiptHash);
    assert.equal(summary.anvil.materializedScopeHash, summary.anvil.assessmentQuestionsHash);
    assert.equal(summary.l2.status, 'recommended');
    assert.equal(summary.l2.decodedFunction, 'choose');
  });

  test('the delegated example records scoped execution, synchronises the workflow and checks epoch revocation', async () => {
    const { stdout } = await execFileAsync(
      process.execPath,
      ['--import', 'tsx', resolve(exampleDir, 'run.ts'), '--delegated'],
      { cwd: root, env: { ...process.env, OPENAI_API_KEY: '' }, timeout: 60_000 },
    );
    const summary = JSON.parse(stdout);

    assert.equal(summary.mode, 'delegated');
    assert.equal(summary.delegated.extensionsVerified, true);
    assert.equal(summary.delegated.l1MandateId, '1');
    assert.equal(summary.delegated.l2MandateId, '2');
    assert.equal(summary.delegated.unifiedDelegationMandateId, '1');
    assert.equal(summary.delegated.l2ExecutionsIndexed, 1);
    assert.deepEqual(summary.delegated.workflowReadyBeforeKillSwitch, ['ai_followup']);
    assert.deepEqual(summary.delegated.workflowPausedAfterKillSwitch, [
      { nodeId: 'ai_followup', reason: 'mandate_inactive' },
      { nodeId: 'allocate_action', reason: 'upstream_paused' },
    ]);
    assert.equal(summary.delegated.l2MandateActiveBeforeKillSwitch, true);
    assert.equal(summary.delegated.l2MandateActiveAfterKillSwitch, false);
    assert.equal(summary.delegated.principalEpochAfterKillSwitch, '1');
  });
});

test('the decisions guide links to existing files and uses public agent SDK exports', async () => {
  const rootReadme = await readFile(resolve(root, 'README.md'), 'utf8');
  assert.match(rootReadme, /docs\/decisions-agents\.md/);
  assert.match(rootReadme, /examples\/decisions-agent\/README\.md/);

  const substrateDoc = await readFile(resolve(root, 'docs/offchain-substrate.md'), 'utf8');
  assert.match(substrateDoc, /decisions-agents\.md/);

  const governanceDoc = await readFile(resolve(root, 'docs/governance.md'), 'utf8');
  assert.match(governanceDoc, /decisions-agents\.md/);

  const guideDoc = await readFile(resolve(root, 'docs/decisions-agents.md'), 'utf8');
  const agentSdk = await import('@ava-protocol/agent-sdk');
  for (const symbol of [
    'AvaDecisionEvaluator',
    'AvaDecisionAgent',
    'openAIDecisionsProvider',
    'anthropicDecisions',
    'geminiDecisionsProvider',
    'jevDecisions',
    'ollamaDecisions',
    'openAICompatibleDecisions',
    'localDecisionEngine',
    'tieredDecisionProvider',
    'committeeDecisionProvider',
    'unresolvedQuestions',
    'linkAssessment',
    'prepareDecisionOffchainReceipt',
    'verifyAssessmentInputCommitment',
    'parseAssessment',
    'parseAdvice',
  ]) {
    assert.ok(symbol in agentSdk, `Expected @ava-protocol/agent-sdk export ${symbol}`);
    assert.ok(guideDoc.includes(symbol), `Expected docs/decisions-agents.md to document ${symbol}`);
  }
});
