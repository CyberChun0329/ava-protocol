import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, mkdirSync, readFileSync, statSync, utimesSync, writeFileSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const generator = resolve('scripts/generate_sdk_abi.mjs');
const contracts = ['AVAApplicationRegistry', 'AVAIdentityRegistry', 'AVAAuthorityMatrix',
  'AVACoreRulePackageRegistry', 'AVADisclosurePolicyRegistry', 'AVAEvidenceRegistry',
  'AVAGovernanceKernel', 'AVARequestAllocation', 'AVAChallengeExtension', 'AVACorrectionRegistry',
  'AVAExecutionLifecycle', 'AVADelegatedAccount', 'AVADecisionRegistry', 'AVAProcedureAdjudication',
  'AVARecognisedRuleGovernance', 'AVAPrivacyRegistry', 'AVAGovernedDisclosure', 'AVAEvidenceResourceBinding',
  'AVAOffchainAnchorExtension', 'AVADelegationRegistry'];
const commitmentContracts = ['AVANoticeObligationExtension', 'AVADispatchTrackGuard', 'AVABatchCommitmentExtension'];

const extraErrorArtifacts = [
  ['AVACoreTypes.sol', 'AVACoreTypes.json'],
  ['DefaultAVACoreRuleModules.sol', 'DefaultCoreExactRequestPolicy.json'],
  ['AVARecognisedDecisionPolicy.sol', 'AVARecognisedDecisionPolicy.json'],
];

test('ABI check rejects stale source without silently regenerating it', () => {
  mkdirSync(resolve('.tmp'), { recursive: true });
  const directory = mkdtempSync(resolve('.tmp/release-abi-'));
  try {
    for (const name of contracts) {
      const path = resolve(directory, '.build/out', `${name}.sol`);
      mkdirSync(path, { recursive: true });
      writeFileSync(resolve(path, `${name}.json`), JSON.stringify({ abi: [] }));
    }
    for (const [dir, file] of extraErrorArtifacts) {
      const path = resolve(directory, '.build/out', dir);
      mkdirSync(path, { recursive: true });
      writeFileSync(resolve(path, file), JSON.stringify({ abi: [] }));
    }
    const target = resolve(directory, 'packages/ava-sdk/src/abi.ts');
    mkdirSync(resolve(directory, 'packages/ava-sdk/src'), { recursive: true });
    writeFileSync(target, '// deliberately stale ABI\n');
    const checked = spawnSync(process.execPath, [generator, '--check'], { cwd: directory });
    assert.notEqual(checked.status, 0, 'stale ABI must fail the release');
    assert.equal(readFileSync(target, 'utf8'), '// deliberately stale ABI\n');
    const generated = spawnSync(process.execPath, [generator], { cwd: directory });
    assert.equal(generated.status, 0);
    assert.equal(spawnSync(process.execPath, [generator, '--check'], { cwd: directory }).status, 0);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

test('ABI generator deduplicates custom errors by canonical signature and preserves unchanged portable ABI mtime', async () => {
  mkdirSync(resolve('.tmp'), { recursive: true });
  const directory = mkdtempSync(resolve('.tmp/release-abi-sigs-'));
  try {
    for (const name of contracts) {
      const path = resolve(directory, '.build/out', `${name}.sol`);
      mkdirSync(path, { recursive: true });
      const abi = name === 'AVAApplicationRegistry'
        ? [
            { type: 'error', name: 'BadInput', inputs: [{ name: 'a', type: 'uint256' }] },
            { type: 'error', name: 'BadInput', inputs: [{ name: 'b', type: 'bytes32' }] },
          ]
        : name === 'AVAIdentityRegistry'
          ? [{ type: 'error', name: 'BadInput', inputs: [{ name: 'dup', type: 'uint256' }] }]
          : [];
      writeFileSync(resolve(path, `${name}.json`), JSON.stringify({ abi }));
    }
    for (const [dir, file] of extraErrorArtifacts) {
      const path = resolve(directory, '.build/out', dir);
      mkdirSync(path, { recursive: true });
      writeFileSync(resolve(path, file), JSON.stringify({ abi: [] }));
    }
    for (const name of commitmentContracts) {
      const path = resolve(directory, '.build/out', `${name}.sol`);
      mkdirSync(path, { recursive: true });
      writeFileSync(resolve(path, `${name}.json`), JSON.stringify({ abi: [] }));
    }

    assert.equal(spawnSync(process.execPath, [generator], { cwd: directory }).status, 0);
    copyFileSync(resolve('packages/ava-sdk/src/abi-codec.ts'), resolve(directory, 'packages/ava-sdk/src/abi-codec.ts'));
    copyFileSync(resolve('packages/ava-sdk/src/validation.ts'), resolve(directory, 'packages/ava-sdk/src/validation.ts'));
    const generatedAbi = await import(pathToFileURL(resolve(directory, 'packages/ava-sdk/src/abi.ts')).href);
    const coreErrors = generatedAbi.coreErrorsAbi;
    assert.equal(coreErrors.length, 2, 'distinct error overloads must both be retained while duplicates are collapsed');
    assert.deepEqual(coreErrors.map(e => e.inputs[0].type), ['uint256', 'bytes32']);

    const portableTarget = resolve(directory, 'packages/ava-sdk/src/portable-rules-abi.ts');
    const fixedTime = new Date(Date.now() - 60_000);
    utimesSync(portableTarget, fixedTime, fixedTime);
    const beforeMtime = statSync(portableTarget).mtimeMs;
    assert.equal(spawnSync(process.execPath, [generator], { cwd: directory }).status, 0);
    assert.equal(statSync(portableTarget).mtimeMs, beforeMtime, 'unchanged portable-rules-abi.ts must not be rewritten');

    // Verify portable-rules-spec.ts generation, staleness detection, and mtime preservation.
    const specDir = resolve(directory, 'packages/ava-sdk/spec');
    mkdirSync(specDir, { recursive: true });
    writeFileSync(resolve(specDir, 'portable-rule-v1.json'), readFileSync(resolve('packages/ava-sdk/spec/portable-rule-v1.json'), 'utf8'));
    assert.equal(spawnSync(process.execPath, [generator], { cwd: directory }).status, 0);
    const specTarget = resolve(directory, 'packages/ava-sdk/src/portable-rules-spec.ts');
    const validSpec = readFileSync(specTarget, 'utf8');
    utimesSync(specTarget, fixedTime, fixedTime);
    const beforeSpecMtime = statSync(specTarget).mtimeMs;
    assert.equal(spawnSync(process.execPath, [generator], { cwd: directory }).status, 0);
    assert.equal(statSync(specTarget).mtimeMs, beforeSpecMtime, 'unchanged portable-rules-spec.ts must not be rewritten');
    writeFileSync(specTarget, '// stale spec\n');
    assert.notEqual(spawnSync(process.execPath, [generator, '--check'], { cwd: directory }).status, 0, 'stale portable-rules-spec.ts must fail --check');
    writeFileSync(specTarget, validSpec);
    assert.equal(spawnSync(process.execPath, [generator, '--check'], { cwd: directory }).status, 0);
    // Unexpected top-level or nested keys in portable-rule-v1.json must fail closed rather than being silently dropped.
    const parsedSpec = JSON.parse(readFileSync(resolve(specDir, 'portable-rule-v1.json'), 'utf8'));
    writeFileSync(resolve(specDir, 'portable-rule-v1.json'), JSON.stringify({ ...parsedSpec, unexpectedField: 1 }));
    assert.notEqual(spawnSync(process.execPath, [generator], { cwd: directory }).status, 0, 'unexpected spec key must fail generator');
    writeFileSync(
      resolve(specDir, 'portable-rule-v1.json'),
      JSON.stringify({ ...parsedSpec, ruleSpace: { ...parsedSpec.ruleSpace, unexpectedRuleSpaceField: true } }),
    );
    assert.notEqual(spawnSync(process.execPath, [generator], { cwd: directory }).status, 0, 'unexpected ruleSpace key must fail generator');
    // Deleting spec JSON while portable-rules-spec.ts exists must fail closed.
    rmSync(resolve(specDir, 'portable-rule-v1.json'));
    assert.notEqual(spawnSync(process.execPath, [generator, '--check'], { cwd: directory }).status, 0, 'missing spec JSON must fail --check');
  } finally { rmSync(directory, { recursive: true, force: true }); }
});
