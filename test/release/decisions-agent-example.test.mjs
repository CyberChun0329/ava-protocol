import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import { readFile, rm } from 'node:fs/promises';
import { resolve } from 'node:path';
import { createInterface } from 'node:readline';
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

describe('examples/decisions-agent live Anvil flows', { concurrency: 4 }, () => {
  test('the decision example runs through L0 to L2 offline and requires an API key in live OpenAI mode', async () => {
    const [{ stdout }] = await Promise.all([
      execFileAsync(
        process.execPath,
        ['--import', 'tsx', resolve(exampleDir, 'run.ts')],
        { cwd: root, env: { ...process.env, OPENAI_API_KEY: '' } },
      ),
      // Live mode exits before contacting the provider if OPENAI_API_KEY is missing.
      assert.rejects(
        () => execFileAsync(
          process.execPath,
          ['--import', 'tsx', resolve(exampleDir, 'run.ts'), '--live-openai'],
          { cwd: root, env: { ...process.env, OPENAI_API_KEY: '' } },
        ),
        (err) => err?.code === 1 && typeof err?.stderr === 'string' && err.stderr.includes('OPENAI_API_KEY'),
      ),
    ]);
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
  });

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

  test('examples/decisions-agent/local-runtime.ts closes its service, stops Anvil, and removes its temp dir on SIGTERM', { timeout: 30_000 }, async () => {
    const script = `
      import { deployLocalCore } from '@ava-protocol/local-service/testing';
      import { withLocalAnvil, withLocalService } from './examples/decisions-agent/local-runtime.ts';
      await withLocalAnvil('ava-decisions-agent-sigterm-', async (ctx) => {
        const core = await deployLocalCore(ctx.chain, { offchainAnchor: true });
        await withLocalService(ctx, core, { token: 'ava-decisions-sigterm-test-token-32ch' }, async ({ service }) => {
          console.log(JSON.stringify({
            dir: ctx.dir,
            anvilPid: ctx.chain.process.pid,
            rpcUrl: ctx.chain.rpcUrl,
            serviceOrigin: service.app.listeningOrigin,
          }));
          await new Promise(() => {});
        });
      });
    `;
    const child = spawn(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', script], {
      cwd: root,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stderr = '';
    child.stderr.on('data', chunk => { stderr += chunk.toString('utf8'); });
    const exitPromise = once(child, 'exit');
    const rl = createInterface({ input: child.stdout });
    const readyPromise = once(rl, 'line').then(([line]) => JSON.parse(line));
    let info;
    let verifiedClean = false;
    try {
      info = await Promise.race([
        readyPromise,
        exitPromise.then(([code, signal]) => {
          throw new Error(`Child exited before ready (${signal ?? code}): ${stderr}`);
        }),
      ]);
      assert.equal(existsSync(info.dir), true, 'temp dir should exist while active');
      child.kill('SIGTERM');
      const [code, signal] = await exitPromise;
      assert.equal(signal, null, `expected exit code 143, got signal ${signal}`);
      assert.equal(code, 143, `expected exit code 143, stderr: ${stderr}`);
      assert.equal(existsSync(info.dir), false, 'temp dir must be removed on SIGTERM');
      if (info.anvilPid !== undefined) {
        assert.throws(() => process.kill(info.anvilPid, 0), { code: 'ESRCH' });
      }
      for (const url of [info.rpcUrl, info.serviceOrigin]) {
        await assert.rejects(() => fetch(url, { signal: AbortSignal.timeout(2_000) }));
      }
      verifiedClean = true;
    } finally {
      rl.close();
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
      if (!verifiedClean && info) {
        if (info.anvilPid !== undefined) {
          try { process.kill(info.anvilPid, 'SIGKILL'); } catch {}
        }
        await rm(info.dir, { recursive: true, force: true });
      }
    }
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
