import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { LocalMaterialCustody, MaterialCustodyUnavailableError } from '@ava-protocol/local-service/custody';
import { execNode } from './_node-exec.ts';
const base = { appId: `0x${'01'.repeat(32)}` as const, vaultPath: '.local/synthetic-vault' };
describe('custody profile rotation', { concurrency: true }, () => {
test('custody requires exactly one credential mode; a profile cannot silently use a legacy key', () => {
  assert.throws(() => new LocalMaterialCustody(base as any), MaterialCustodyUnavailableError);
  assert.throws(() => new LocalMaterialCustody({ ...base, masterKeyFile: 'old.key', credentialProfileFile: 'profile.json' } as any), MaterialCustodyUnavailableError);
  assert.throws(() => new LocalMaterialCustody({ ...base, credentialProfileFile: '' }), MaterialCustodyUnavailableError);
});

test('public custody operator preserves old receipts, isolates new writes and survives removal of the old key path', async t => {
  const { randomBytes } = await import('node:crypto');
  const { mkdtemp, realpath, writeFile, readFile, rename, copyFile, mkdir, rm } = await import('node:fs/promises');
  const { resolve, join } = await import('node:path');
  const { runCustodyOperator } = await import('@ava-protocol/local-service/custody');
  const rootDirectory = await realpath(await mkdtemp(resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp', 'custody-profile-')));
  t.after(() => rm(rootDirectory, { recursive: true, force: true }));
  const vaultPath = join(rootDirectory, 'vault'), masterKeyFile = join(rootDirectory, 'old.key'),
    newKey = join(rootDirectory, 'new.key');
  await writeFile(masterKeyFile, randomBytes(32), { mode: 0o600 });
  await writeFile(newKey, randomBytes(32), { mode: 0o600 });
  const options = { ...base, rootDirectory, vaultPath, masterKeyFile };
  const legacy = new LocalMaterialCustody(options), bytes = Buffer.from('Synthetic historical signed material.');
  const receipt = await legacy.stage(`0x${'02'.repeat(32)}`, `0x${'03'.repeat(32)}`, bytes, { author: 'synthetic' });
  const encoded = await readFile(join(vaultPath, receipt.resourceId.slice(2) + '.json'));
  const operator = { vaultPath, rootDirectory };
  const prepared = await runCustodyOperator(operator, { operation: 'prepare', masterKeyFile,
    newMasterKeyFile: newKey, expectedReceipts: [receipt] });
  assert.equal(prepared.mode, 'prepared');
  assert.deepEqual((await legacy.read(receipt)).payload, bytes, 'preparation leaves the old generation live');
  await runCustodyOperator(operator, { operation: 'activate', generationId: prepared.generationId! });
  await assert.rejects(legacy.read(receipt), MaterialCustodyUnavailableError);
  const profile = new LocalMaterialCustody({ ...base, rootDirectory, vaultPath,
    credentialProfileFile: join(vaultPath, '.ava-custody-profile.json') });
  const profileStatus = await profile.verifyConfiguration();
  assert.equal(profileStatus.mode, 'profile');
  assert.equal(profileStatus.writeVaultVersion, 2);
  assert.deepEqual((await profile.read(receipt)).payload, bytes);
  assert.deepEqual(await readFile(join(vaultPath, receipt.resourceId.slice(2) + '.json')), encoded);
  const fresh = await profile.stage(receipt.caseId, receipt.materialClass, Buffer.from('New generation material'), {});
  const detached = join(rootDirectory, 'independent-records'); await mkdir(detached, { mode: 0o700 });
  await copyFile(join(vaultPath, fresh.resourceId.slice(2) + '.json'), join(detached, fresh.resourceId.slice(2) + '.json'));
  await assert.rejects(new LocalMaterialCustody({ ...options, vaultPath: detached }).read(fresh), MaterialCustodyUnavailableError);
  assert.equal((await new LocalMaterialCustody({ ...options, vaultPath: detached, masterKeyFile: newKey }).read(fresh)).payload.toString(), 'New generation material');
  await rename(masterKeyFile, masterKeyFile + '.retired');
  assert.deepEqual((await profile.read(receipt)).payload, bytes);
  await rename(newKey, newKey + '.missing');
  await assert.rejects(profile.verifyConfiguration(), MaterialCustodyUnavailableError);
  await assert.rejects(profile.read(receipt), MaterialCustodyUnavailableError);
  await rename(newKey + '.missing', newKey);
  assert.deepEqual((await profile.read(receipt)).payload, bytes);
});

test('a retry resumes the prepared generation when activation stops before replacing the selector', async t => {
  const { createHash, randomBytes } = await import('node:crypto');
  const { chmod, mkdtemp, realpath, writeFile, rm, readFile } = await import('node:fs/promises');
  const { resolve, join } = await import('node:path');
  const { runCustodyOperator } = await import('@ava-protocol/local-service/custody');
  const rootDirectory = await realpath(await mkdtemp(resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp', 'custody-killed-')));
  const vaultPath = join(rootDirectory, 'vault'),
    masterKeyFile = join(rootDirectory, 'old.key'), newKey = join(rootDirectory, 'new.key');
  t.after(() => rm(rootDirectory, { recursive: true, force: true }));
  await writeFile(masterKeyFile, randomBytes(32), { mode: 0o600 });
  await writeFile(newKey, randomBytes(32), { mode: 0o600 });
  const local = new LocalMaterialCustody({ ...base, rootDirectory, vaultPath, masterKeyFile });
  const record = await local.stage(`0x${'02'.repeat(32)}`, `0x${'03'.repeat(32)}`, Buffer.from('Synthetic crash-recovery material'), {});
  const recordPath = join(vaultPath, record.resourceId.slice(2) + '.json'), before = await readFile(recordPath);
  const options = { rootDirectory, vaultPath };
  const prepared = await runCustodyOperator(options, { operation: 'prepare', masterKeyFile,
    newMasterKeyFile: newKey, expectedReceipts: [record] });
  // Construct the exact interrupted-activation on-disk state right before atomic selector replacement
  // (no production fault switch in the native binary).
  const managedPath = join(vaultPath, '.ava-custody-managed');
  await writeFile(managedPath, 'ava-custody-managed:v1\n', { mode: 0o600 });
  await chmod(managedPath, 0o600);
  const generationBytes = await readFile(join(vaultPath, '.ava-credentials', prepared.generationId!, 'generation.json'));
  const tempSelectorPath = join(vaultPath, `.ava-selector-${randomBytes(16).toString('hex')}`);
  const tempSelector = JSON.stringify({
    generationHash: createHash('sha256').update(generationBytes).digest('hex'),
    generationId: prepared.generationId!,
    version: 1,
  });
  await writeFile(tempSelectorPath, tempSelector, { mode: 0o600 });
  await chmod(tempSelectorPath, 0o600);
  const inspected = await runCustodyOperator(options, { operation: 'inspect' });
  assert.equal(inspected.mode, 'activation_incomplete');
  assert.deepEqual(inspected.candidateGenerationIds, [prepared.generationId]);
  await assert.rejects(local.read(record), MaterialCustodyUnavailableError);
  const resumed = await runCustodyOperator(options, { operation: 'activate', generationId: prepared.generationId! });
  assert.equal(resumed.mode, 'profile');
  assert.equal(resumed.generationId, prepared.generationId);
  const reopened = new LocalMaterialCustody({ ...base, rootDirectory, vaultPath,
    credentialProfileFile: join(vaultPath, '.ava-custody-profile.json') });
  assert.equal((await reopened.read(record)).payload.toString(), 'Synthetic crash-recovery material');
  assert.deepEqual(await readFile(recordPath), before);
});

test('a foreign profile is refused before taking over historical material, then legitimate rotation works', async t => {
  const { randomBytes } = await import('node:crypto');
  const { mkdtemp, realpath, writeFile, rm } = await import('node:fs/promises');
  const { resolve, join } = await import('node:path');
  const { runCustodyOperator } = await import('@ava-protocol/local-service/custody');
  const rootDirectory = await realpath(await mkdtemp(resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp', 'custody-foreign-')));
  t.after(() => rm(rootDirectory, { recursive: true, force: true }));
  const aKey = join(rootDirectory, 'a.key'),
    bKey = join(rootDirectory, 'b.key'), bNext = join(rootDirectory, 'b-next.key'), aNext = join(rootDirectory, 'a-next.key');
  for (const key of [aKey, bKey, bNext, aNext]) await writeFile(key, randomBytes(32), { mode: 0o600 });
  const aPath = join(rootDirectory, 'a'), bPath = join(rootDirectory, 'b'),
    a = new LocalMaterialCustody({ ...base, rootDirectory, vaultPath: aPath, masterKeyFile: aKey }),
    b = new LocalMaterialCustody({ ...base, rootDirectory, vaultPath: bPath, masterKeyFile: bKey });
  const id = `0x${'02'.repeat(32)}` as const;
  const aReceipt = await a.stage(id, id, Buffer.from('Historical A must survive wrong import'), {});
  const bReceipt = await b.stage(id, id, Buffer.from('Unrelated B'), {});
  const bOptions = { rootDirectory, vaultPath: bPath }, aOptions = { rootDirectory, vaultPath: aPath };
  const candidateB = await runCustodyOperator(bOptions, { operation: 'prepare', masterKeyFile: bKey,
    newMasterKeyFile: bNext, expectedReceipts: [bReceipt] });
  await runCustodyOperator(bOptions, { operation: 'activate', generationId: candidateB.generationId! });
  const portable = await runCustodyOperator(bOptions, { operation: 'export-profile', credentialProfileFile: join(bPath, '.ava-custody-profile.json') });
  await assert.rejects(runCustodyOperator(aOptions, { operation: 'install-profile', activeKeyFile: bNext,
    profile: portable.profile! }), MaterialCustodyUnavailableError);
  assert.equal((await a.read(aReceipt)).payload.toString(), 'Historical A must survive wrong import');
  const candidateA = await runCustodyOperator(aOptions, { operation: 'prepare', masterKeyFile: aKey,
    newMasterKeyFile: aNext, expectedReceipts: [aReceipt] });
  await runCustodyOperator(aOptions, { operation: 'activate', generationId: candidateA.generationId! });
  const reopened = new LocalMaterialCustody({ ...base, rootDirectory, vaultPath: aPath,
    credentialProfileFile: join(aPath, '.ava-custody-profile.json') });
  assert.equal((await reopened.read(aReceipt)).payload.toString(), 'Historical A must survive wrong import');
});

test('export-profile rejects masterKeyFile in custodyOperatorMain before spawning the native binary', async t => {
  const { access, mkdtemp, realpath, writeFile, rm } = await import('node:fs/promises');
  const { resolve, join } = await import('node:path');
  const { fileURLToPath } = await import('node:url');
  const rootDirectory = await realpath(await mkdtemp(resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp', 'custody-export-master-key-')));
  t.after(() => rm(rootDirectory, { recursive: true, force: true }));
  const vaultPath = join(rootDirectory, 'missing-vault');
  const cfgPath = join(rootDirectory, 'export-profile.json');
  await writeFile(cfgPath, JSON.stringify({
    vaultPath,
    custodyBin: join(rootDirectory, 'does-not-exist-ava-custody'),
    masterKeyFile: join(rootDirectory, 'old.key'),
  }));
  const custodyOperator = fileURLToPath(new URL('../src/custody-operator.ts', import.meta.url));
  const probe = await execNode(
    [
      '--import', import.meta.resolve('tsx'),
      '--input-type=module',
      '-e',
      `import assert from 'node:assert/strict';
       import { custodyOperatorMain } from ${JSON.stringify(custodyOperator)};
       await assert.rejects(
         custodyOperatorMain(['export-profile', ${JSON.stringify(cfgPath)}]),
         err => err instanceof Error && err.message === 'E_CUSTODY',
       );`,
    ],
    { cwd: rootDirectory },
  );
  assert.equal(probe.status, 0, probe.stderr);
  await assert.rejects(access(vaultPath), { code: 'ENOENT' });
});
});
