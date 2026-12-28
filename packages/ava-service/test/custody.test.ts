import assert from 'node:assert/strict';
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, realpath, rm, stat, symlink, utimes, writeFile } from 'node:fs/promises';
import { Socket } from 'node:net';
import { join, resolve } from 'node:path';
import { describe, test } from 'node:test';
import {
  LocalMaterialCustody, MaterialCustodyUnavailableError, resolveCustodyBinary, runCustodyOperator,
  type MaterialCustody, type MaterialReceipt,
} from '@ava-protocol/local-service/custody';

const id = (value: number): `0x${string}` => `0x${value.toString(16).padStart(64, '0')}`;
async function fixture() {
  const parent = resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp');
  await mkdir(parent, { recursive: true, mode: 0o700 });
  const rootDirectory = await realpath(await mkdtemp(resolve(parent, 'custody-host-')));
  const vaultPath = join(rootDirectory, 'vault'), masterKeyFile = join(rootDirectory, 'master.key');
  await writeFile(masterKeyFile, randomBytes(32), { mode: 0o600 });
  return { rootDirectory, vaultPath, masterKeyFile, appId: id(1) };
}

describe('local material custody isolated host tests', { concurrency: 4 }, () => {
test('public custody stages encrypted material in its host directory and reads it after reopening', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));
  const body = Buffer.from('Synthetic private statement for the installed custody adapter.');
  const metadata = { title: 'Synthetic private title', scope: ['local-fixture'] };
  const first: MaterialCustody = new LocalMaterialCustody(options);
  const receipt = await first.stage(id(2), id(3), body, metadata);
  assert.deepEqual(Object.keys(receipt).sort(), ['appId', 'caseId', 'ciphertextHash', 'materialClass', 'policyId', 'resourceId', 'uri']);
  assert.equal(receipt.appId, id(1));
  assert.equal(receipt.caseId, id(2));
  assert.equal(receipt.materialClass, id(3));
  assert.equal(receipt.policyId, 1);
  assert.equal(receipt.uri, `ava-private:v1:${receipt.resourceId.slice(2)}`);
  const encrypted = await readFile(join(options.vaultPath, `${receipt.resourceId.slice(2)}.json`));
  assert.equal(encrypted.includes(body), false);
  assert.equal(encrypted.includes(Buffer.from(metadata.title)), false);
  assert.equal(createHash('sha256').update(encrypted).digest('hex'), receipt.ciphertextHash.slice(2));
  const envelope = JSON.parse(encrypted.toString('utf8'));
  assert.deepEqual(Object.keys(envelope).sort(), [
    'ciphertext',
    'context',
    'dataNonce',
    'keyCommitment',
    'version',
    'wrapNonce',
    'wrappedKey',
  ]);
  assert.equal(envelope.version, 2);
  assert.equal(typeof envelope.keyCommitment, 'string');
  assert.equal(envelope.keyCommitment.length, 44);
  assert.equal(Buffer.from(envelope.keyCommitment, 'base64').length, 32);
  assert.deepEqual(envelope.context, { resourceId: receipt.resourceId, appId: id(1), caseId: id(2), policyId: 1, materialClass: id(3) });
  const reopened = await new LocalMaterialCustody(options).read(receipt);
  assert.deepEqual(reopened.payload, body);
  assert.deepEqual(reopened.metadata, metadata);
});

test('receipt app, case, class and ciphertext changes refuse without breaking the original read', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));
  const store = new LocalMaterialCustody(options);
  const receipt = await store.stage(id(2), id(3), Buffer.from('Synthetic scoped statement'), {});
  const invalid: MaterialReceipt[] = [
    { ...receipt, appId: id(9) }, { ...receipt, caseId: id(9) }, { ...receipt, materialClass: id(9) },
    { ...receipt, ciphertextHash: id(9) }, { ...receipt, policyId: 2 as 1 }, { ...receipt, uri: 'file:///private-data' },
  ];
  for (const forged of invalid) await assert.rejects(store.read(forged), MaterialCustodyUnavailableError);
  assert.equal((await store.read(receipt)).payload.toString(), 'Synthetic scoped statement');
});

test('wrong keys, unsafe key and Vault modes refuse and a corrected host can still read', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));
  const store = new LocalMaterialCustody(options);
  const receipt = await store.stage(id(2), id(3), Buffer.from('Synthetic recoverable statement'), {});
  const wrongKey = join(options.rootDirectory, 'wrong.key');
  await writeFile(wrongKey, randomBytes(32), { mode: 0o600 });
  await assert.rejects(new LocalMaterialCustody({ ...options, masterKeyFile: wrongKey }).read(receipt), MaterialCustodyUnavailableError);
  await chmod(options.masterKeyFile, 0o644);
  await assert.rejects(store.read(receipt), error => {
    assert(error instanceof MaterialCustodyUnavailableError);
    assert.equal(error.name, 'DraftCustodyUnavailableError');
    assert.equal(error.message, 'Draft custody request failed (E_CUSTODY)');
    assert.equal(error.cause, undefined);
    assert(!JSON.stringify(error).includes(options.masterKeyFile));
    return true;
  });
  await chmod(options.masterKeyFile, 0o600);
  await chmod(options.vaultPath, 0o755);
  await assert.rejects(store.read(receipt), MaterialCustodyUnavailableError);
  await chmod(options.vaultPath, 0o700);
  const ciphertext = join(options.vaultPath, `${receipt.resourceId.slice(2)}.json`);
  await chmod(ciphertext, 0o644);
  await assert.rejects(store.read(receipt), MaterialCustodyUnavailableError);
  await chmod(ciphertext, 0o600);
  assert.equal((await store.read(receipt)).payload.toString(), 'Synthetic recoverable statement');
});

test('the operator stops an unresponsive child after excess output', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));
  const pidFile = join(options.rootDirectory, 'stub.pid');
  const stubBin = join(options.rootDirectory, 'stub-custody.mjs');
  await writeFile(
    stubBin,
    `#!${process.execPath}
import { writeFileSync } from 'node:fs';
writeFileSync(${JSON.stringify(pidFile)}, String(process.pid), 'utf8');
process.on('SIGTERM', () => {});
process.stdout.on('error', () => {});
const chunk = Buffer.alloc(512 * 1024, 0x61);
let remaining = 10;
const pump = () => {
  while (remaining > 0) {
    remaining -= 1;
    if (!process.stdout.write(chunk)) {
      process.stdout.once('drain', pump);
      return;
    }
  }
};
pump();
setInterval(() => {}, 60_000);
`,
    { mode: 0o700 },
  );

  await assert.rejects(
    runCustodyOperator(
      { vaultPath: options.vaultPath, rootDirectory: options.rootDirectory, custodyBin: stubBin },
      { operation: 'inspect' },
    ),
    MaterialCustodyUnavailableError,
  );

  const pid = Number((await readFile(pidFile, 'utf8')).trim());
  assert.ok(Number.isSafeInteger(pid) && pid > 0, 'stub child must have recorded its PID');
  const deadline = Date.now() + 2_500;
  let alive = true;
  while (Date.now() < deadline) {
    try {
      process.kill(pid, 0);
      await new Promise(resolve => setTimeout(resolve, 40));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ESRCH') {
        alive = false;
        break;
      }
      throw error;
    }
  }
  if (alive) {
    try { process.kill(pid, 'SIGKILL'); } catch { /* ignore */ }
  }
  assert.equal(alive, false, 'child ignoring SIGTERM must be terminated by SIGKILL escalation');
});

test('legacy version 1 records on disk remain readable alongside version 2 records and survive rotation', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));
  await mkdir(options.vaultPath, { recursive: true, mode: 0o700 });
  await chmod(options.vaultPath, 0o700);
  const masterKey = await readFile(options.masterKeyFile);

  const resourceId = id(0x401);
  const caseId = id(2);
  const materialClass = id(3);
  const payload = Buffer.from('Legacy version 1 Vault record payload.');
  const metadata = { origin: 'v1-legacy' };
  const context = {
    appId: options.appId,
    caseId,
    materialClass,
    policyId: 1,
    resourceId,
  };
  const ctxJson = JSON.stringify(context);
  const dek = randomBytes(32);
  const wrapNonce = randomBytes(12);
  const dataNonce = randomBytes(12);

  const wrapCipher = createCipheriv('aes-256-gcm', masterKey, wrapNonce);
  wrapCipher.setAAD(Buffer.from(`ava-private:v1:key\0${ctxJson}`, 'utf8'));
  const wrappedKey = Buffer.concat([wrapCipher.update(dek), wrapCipher.final(), wrapCipher.getAuthTag()]);

  const metaBytes = Buffer.from(JSON.stringify(metadata), 'utf8');
  const lenPrefix = Buffer.alloc(4);
  lenPrefix.writeUInt32BE(metaBytes.length, 0);
  const plaintext = Buffer.concat([lenPrefix, metaBytes, payload]);
  const dataCipher = createCipheriv('aes-256-gcm', dek, dataNonce);
  dataCipher.setAAD(Buffer.from(`ava-private:v1:content\0${ctxJson}`, 'utf8'));
  const ciphertext = Buffer.concat([dataCipher.update(plaintext), dataCipher.final(), dataCipher.getAuthTag()]);

  const v1Record = JSON.stringify({
    ciphertext: ciphertext.toString('base64'),
    context,
    dataNonce: dataNonce.toString('base64'),
    version: 1,
    wrapNonce: wrapNonce.toString('base64'),
    wrappedKey: wrappedKey.toString('base64'),
  });
  const v1Bytes = Buffer.from(v1Record, 'utf8');
  await writeFile(join(options.vaultPath, `${resourceId.slice(2)}.json`), v1Bytes, { mode: 0o600 });

  const v1Receipt: MaterialReceipt = {
    appId: options.appId,
    caseId,
    ciphertextHash: `0x${createHash('sha256').update(v1Bytes).digest('hex')}`,
    materialClass,
    policyId: 1,
    resourceId,
    uri: `ava-private:v1:${resourceId.slice(2)}`,
  };

  const store = new LocalMaterialCustody(options);
  const readV1 = await store.read(v1Receipt);
  assert.deepEqual(readV1.payload, payload);
  assert.deepEqual(readV1.metadata, metadata);

  // Stage a fresh v2 record alongside the v1 record, rotate credentials, and verify both still read
  const v2Payload = Buffer.from('Fresh version 2 key-committing Vault record payload.');
  const v2Receipt = await store.stage(caseId, materialClass, v2Payload, { origin: 'vault-v2' });
  const v2Disk = JSON.parse(await readFile(join(options.vaultPath, `${v2Receipt.resourceId.slice(2)}.json`), 'utf8'));
  assert.equal(v2Disk.version, 2);
  assert.equal(typeof v2Disk.keyCommitment, 'string');

  const nextKey = join(options.rootDirectory, 'next.key');
  await writeFile(nextKey, randomBytes(32), { mode: 0o600 });
  const operator = { vaultPath: options.vaultPath, rootDirectory: options.rootDirectory };
  const prep = await runCustodyOperator(operator, {
    operation: 'prepare',
    masterKeyFile: options.masterKeyFile,
    newMasterKeyFile: nextKey,
    expectedReceipts: [v1Receipt, v2Receipt],
  });
  await runCustodyOperator(operator, { operation: 'activate', generationId: prep.generationId! });

  const rotated = new LocalMaterialCustody({
    appId: options.appId,
    vaultPath: options.vaultPath,
    rootDirectory: options.rootDirectory,
    credentialProfileFile: join(options.vaultPath, '.ava-custody-profile.json'),
  });
  const rotatedStatus = await rotated.verifyConfiguration();
  assert.equal(rotatedStatus.mode, 'profile');
  assert.equal(rotatedStatus.writeVaultVersion, 2);
  assert.deepEqual((await rotated.read(v1Receipt)).payload, payload);
  assert.deepEqual((await rotated.read(v2Receipt)).payload, v2Payload);
});

test('an older custody binary can still read but cannot pass the v2 write check or receive a put command', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));

  // Confirm bundled native binary advertises writeVaultVersion: 2 in legacy mode.
  const nativeStore = new LocalMaterialCustody(options);
  const nativeStatus = await nativeStore.verifyConfiguration();
  assert.equal(nativeStatus.mode, 'legacy');
  assert.equal(nativeStatus.writeVaultVersion, 2);

  const opsLogFile = join(options.rootDirectory, 'stale-v1-ops.log');
  const staleBin = join(options.rootDirectory, 'stale-v1-custody.mjs');
  const expectedPayload = Buffer.from('Readable via stale v1 worker');
  const expectedMetadata = { origin: 'stale-v1-reader' };
  await writeFile(
    staleBin,
    `#!${process.execPath}
import { appendFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

const opsLogFile = ${JSON.stringify(opsLogFile)};
const payloadBase64 = ${JSON.stringify(expectedPayload.toString('base64'))};
const metadata = ${JSON.stringify(expectedMetadata)};

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  let req;
  try {
    req = JSON.parse(line);
  } catch {
    process.stdout.write('{"ok":false}\\n');
    return;
  }
  appendFileSync(opsLogFile, String(req.operation) + '\\n', 'utf8');
  if (req.operation === 'check') {
    process.stdout.write('{"ok":true,"result":{"mode":"legacy"}}\\n');
    return;
  }
  if (req.operation === 'read') {
    process.stdout.write(JSON.stringify({ ok: true, result: { metadata, payloadBase64 } }) + '\\n');
    return;
  }
  process.stdout.write('{"ok":false}\\n');
});
`,
    { mode: 0o700 },
  );

  const staleStore = new LocalMaterialCustody({ ...options, custodyBin: staleBin });
  await assert.rejects(staleStore.verifyConfiguration(), MaterialCustodyUnavailableError);
  await assert.rejects(
    staleStore.stage(id(2), id(3), Buffer.from('Must never stage on stale v1 binary'), {}),
    MaterialCustodyUnavailableError,
  );
  // Concurrent stage calls reject before sending a put request.
  const concurrentResults = await Promise.allSettled([
    staleStore.stage(id(2), id(3), Buffer.from('Concurrent A'), {}),
    staleStore.stage(id(2), id(3), Buffer.from('Concurrent B'), {}),
  ]);
  assert.equal(concurrentResults.length, 2);
  for (const res of concurrentResults) {
    assert.equal(res.status, 'rejected');
    assert(res.reason instanceof MaterialCustodyUnavailableError);
  }

  const dummyResourceId = id(0x701);
  const validReceipt: MaterialReceipt = {
    appId: options.appId,
    caseId: id(2),
    ciphertextHash: id(0x702),
    materialClass: id(3),
    policyId: 1,
    resourceId: dummyResourceId,
    uri: `ava-private:v1:${dummyResourceId.slice(2)}`,
  };
  const opened = await staleStore.read(validReceipt);
  assert.deepEqual(opened.payload, expectedPayload);
  assert.deepEqual(opened.metadata, expectedMetadata);

  const recordedOps = (await readFile(opsLogFile, 'utf8')).trim().split('\n');
  assert.ok(recordedOps.includes('check'), 'expected stale worker to receive check frames');
  assert.ok(recordedOps.includes('read'), 'expected stale worker to receive read frame');
  assert.equal(recordedOps.includes('put'), false, 'stale v1 worker must NEVER receive a put frame');
});

test('a replacement worker with an older protocol cannot run a queued write', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));

  const spawnCountFile = join(options.rootDirectory, 'spawn-count.txt');
  const opsLogFile = join(options.rootDirectory, 'respawn-ops.log');
  const mockBin = join(options.rootDirectory, 'crash-then-downgrade-custody.mjs');
  await writeFile(
    mockBin,
    `#!${process.execPath}
import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

const spawnCountFile = ${JSON.stringify(spawnCountFile)};
const opsLogFile = ${JSON.stringify(opsLogFile)};
const spawnId = existsSync(spawnCountFile) ? Number(readFileSync(spawnCountFile, 'utf8').trim()) + 1 : 1;
writeFileSync(spawnCountFile, String(spawnId), 'utf8');

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const req = JSON.parse(line);
  appendFileSync(opsLogFile, \`spawn:\${spawnId}:\${req.operation}\\n\`, 'utf8');
  if (req.operation === 'check') {
    if (spawnId === 1) {
      process.stdout.write('{"ok":true,"result":{"mode":"legacy","writeVaultVersion":2}}\\n');
    } else {
      // Simulate binary downgraded to stale v1 after respawn.
      process.stdout.write('{"ok":true,"result":{"mode":"legacy"}}\\n');
    }
    return;
  }
  if (req.operation === 'read' && spawnId === 1) {
    // Crash worker generation 1 mid-request while a verified put is queued behind it.
    process.exit(1);
  }
  process.stdout.write('{"ok":false}\\n');
});
`,
    { mode: 0o700 },
  );

  const store = new LocalMaterialCustody({ ...options, custodyBin: mockBin });
  const initialStatus = await store.verifyConfiguration();
  assert.equal(initialStatus.mode, 'legacy');
  assert.equal(initialStatus.writeVaultVersion, 2);

  const dummyResourceId = id(0x801);
  const dummyReceipt: MaterialReceipt = {
    appId: options.appId,
    caseId: id(2),
    ciphertextHash: id(0x802),
    materialClass: id(3),
    policyId: 1,
    resourceId: dummyResourceId,
    uri: `ava-private:v1:${dummyResourceId.slice(2)}`,
  };

  // Queue a stage operation on the verified worker while its read is about to make that worker exit.
  const [readResult, queuedStageResult] = await Promise.allSettled([
    store.read(dummyReceipt),
    store.stage(id(2), id(3), Buffer.from('Queued behind crashing read'), {}),
  ]);
  assert.equal(readResult.status, 'rejected');
  assert(readResult.reason instanceof MaterialCustodyUnavailableError);
  assert.equal(queuedStageResult.status, 'rejected');
  assert(queuedStageResult.reason instanceof MaterialCustodyUnavailableError);

  // Staging checks the replacement worker's version and rejects v1 before sending a put request.
  await assert.rejects(
    store.stage(id(2), id(3), Buffer.from('Must fail closed on downgraded generation 2'), {}),
    MaterialCustodyUnavailableError,
  );

  const recordedOps = (await readFile(opsLogFile, 'utf8')).trim().split('\n');
  assert.deepEqual(recordedOps, ['spawn:1:check', 'spawn:1:read', 'spawn:2:check', 'spawn:2:check']);
  assert.equal(recordedOps.some(op => op.endsWith(':put')), false, 'downgraded generation 2 must never receive a put frame');
});

test('queued stage re-verifies once and succeeds when a concurrent read recycles the worker to a valid v2 generation', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));

  const spawnCountFile = join(options.rootDirectory, 'recycle-spawn-count.txt');
  const opsLogFile = join(options.rootDirectory, 'recycle-ops.log');
  const mockBin = join(options.rootDirectory, 'recycle-v2-custody.mjs');
  await writeFile(
    mockBin,
    `#!${process.execPath}
import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

const spawnCountFile = ${JSON.stringify(spawnCountFile)};
const opsLogFile = ${JSON.stringify(opsLogFile)};
const spawnId = existsSync(spawnCountFile) ? Number(readFileSync(spawnCountFile, 'utf8').trim()) + 1 : 1;
writeFileSync(spawnCountFile, String(spawnId), 'utf8');
let putCounter = 0;

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const req = JSON.parse(line);
  appendFileSync(opsLogFile, \`spawn:\${spawnId}:\${req.operation}\\n\`, 'utf8');
  if (req.operation === 'check') {
    process.stdout.write('{"ok":true,"result":{"mode":"legacy","writeVaultVersion":2}}\\n');
    return;
  }
  if (req.operation === 'read' && spawnId === 1) {
    // Crash worker generation 1 while a verified put is queued behind this read.
    process.exit(1);
  }
  if (req.operation === 'put') {
    if (req.metadata?.crashAfterDispatch === true) {
      // Simulate a post-dispatch crash during put; stage must NOT retry after stdin.write.
      process.exit(1);
    }
    putCounter += 1;
    const resourceId = '0x' + (0xb00 + putCounter).toString(16).padStart(64, '0');
    const receipt = {
      appId: req.appId,
      caseId: req.caseId,
      ciphertextHash: '0x' + (0xc00 + putCounter).toString(16).padStart(64, '0'),
      materialClass: req.materialClass,
      policyId: 1,
      resourceId,
      uri: \`ava-private:v1:\${resourceId.slice(2)}\`,
    };
    process.stdout.write(JSON.stringify({ ok: true, result: receipt }) + '\\n');
    return;
  }
  process.stdout.write('{"ok":false}\\n');
});
`,
    { mode: 0o700 },
  );

  const store = new LocalMaterialCustody({ ...options, custodyBin: mockBin });
  const initialStatus = await store.verifyConfiguration();
  assert.equal(initialStatus.writeVaultVersion, 2);

  const dummyResourceId = id(0x811);
  const dummyReceipt: MaterialReceipt = {
    appId: options.appId,
    caseId: id(2),
    ciphertextHash: id(0x812),
    materialClass: id(3),
    policyId: 1,
    resourceId: dummyResourceId,
    uri: `ava-private:v1:${dummyResourceId.slice(2)}`,
  };

  const payload = Buffer.from('Queued behind crashing read on valid v2 replacement');
  const [readResult, stageResult] = await Promise.allSettled([
    store.read(dummyReceipt),
    store.stage(id(2), id(3), payload, { label: 'queued-stage' }),
  ]);
  assert.equal(readResult.status, 'rejected');
  assert(readResult.reason instanceof MaterialCustodyUnavailableError);
  assert.equal(stageResult.status, 'fulfilled', 'queued stage should re-verify and succeed on generation 2');
  assert.equal(stageResult.value.caseId, id(2));
  assert.equal(stageResult.value.materialClass, id(3));

  // A post-dispatch crash during put must fail closed without retrying.
  await assert.rejects(
    store.stage(id(2), id(3), Buffer.from('Crash after dispatch'), { crashAfterDispatch: true }),
    MaterialCustodyUnavailableError,
  );

  const recordedOps = (await readFile(opsLogFile, 'utf8')).trim().split('\n');
  assert.deepEqual(recordedOps, [
    'spawn:1:check',
    'spawn:1:read',
    'spawn:2:check',
    'spawn:2:put',
    'spawn:2:put',
  ]);
});

test('an unsupported or malformed writeVaultVersion blocks verification and staging before any put', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));

  const versionFile = join(options.rootDirectory, 'check-version.json');
  const opsLogFile = join(options.rootDirectory, 'bad-version-ops.log');
  const mockBin = join(options.rootDirectory, 'bad-version-custody.mjs');
  await writeFile(
    mockBin,
    `#!${process.execPath}
import { appendFileSync, readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

const versionFile = ${JSON.stringify(versionFile)};
const opsLogFile = ${JSON.stringify(opsLogFile)};

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const req = JSON.parse(line);
  appendFileSync(opsLogFile, String(req.operation) + '\\n', 'utf8');
  if (req.operation === 'check') {
    const cfg = JSON.parse(readFileSync(versionFile, 'utf8'));
    process.stdout.write(JSON.stringify({ ok: true, result: { mode: 'legacy', writeVaultVersion: cfg.version } }) + '\\n');
    return;
  }
  process.stdout.write('{"ok":false}\\n');
});
`,
    { mode: 0o700 },
  );

  const store = new LocalMaterialCustody({ ...options, custodyBin: mockBin });
  for (const badVersion of [1, '2', null, 3]) {
    await writeFile(versionFile, JSON.stringify({ version: badVersion }), 'utf8');
    await assert.rejects(store.verifyConfiguration(), MaterialCustodyUnavailableError);
    await assert.rejects(
      store.stage(id(2), id(3), Buffer.from(`Reject version ${String(badVersion)}`), {}),
      MaterialCustodyUnavailableError,
    );
  }

  const recordedOps = (await readFile(opsLogFile, 'utf8')).trim().split('\n');
  assert.equal(recordedOps.length, 8);
  assert.ok(recordedOps.every(op => op === 'check'), 'malformed writeVaultVersion must never send put');
});

test('stage freezes payload and metadata synchronously before writeVaultVersion check on cold and warm workers', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));

  const custody = new LocalMaterialCustody(options);

  // On the first write, mutate the caller's inputs while the worker checks its vault version.
  const coldPayload = Buffer.from('draft-A');
  const coldMetadata = { label: 'A', nested: { rev: 1 } };
  const coldPending = custody.stage(id(2), id(3), coldPayload, coldMetadata);
  coldPayload.fill(0x42);
  coldPayload.write('draft-B');
  coldMetadata.label = 'B';
  coldMetadata.nested.rev = 2;

  const coldReceipt = await coldPending;
  const coldDisk = JSON.parse(
    await readFile(join(options.vaultPath, `${coldReceipt.resourceId.slice(2)}.json`), 'utf8'),
  );
  assert.equal(coldDisk.version, 2);
  assert.equal(typeof coldDisk.keyCommitment, 'string');
  const coldOpened = await custody.read(coldReceipt);
  assert.equal(coldOpened.payload.toString('utf8'), 'draft-A');
  assert.deepEqual(coldOpened.metadata, { label: 'A', nested: { rev: 1 } });

  const status = await custody.verifyConfiguration();
  assert.equal(status.mode, 'legacy');
  assert.equal(status.writeVaultVersion, 2);

  // Repeat the mutation test after the worker has verified that it writes version 2.
  const warmPayload = Buffer.from('draft-A');
  const warmMetadata = { label: 'A', nested: { rev: 1 } };
  const warmPending = custody.stage(id(4), id(5), warmPayload, warmMetadata);
  warmPayload.fill(0x42);
  warmPayload.write('draft-B');
  warmMetadata.label = 'B';
  warmMetadata.nested.rev = 2;

  const warmReceipt = await warmPending;
  const warmDisk = JSON.parse(
    await readFile(join(options.vaultPath, `${warmReceipt.resourceId.slice(2)}.json`), 'utf8'),
  );
  assert.equal(warmDisk.version, 2);
  assert.equal(typeof warmDisk.keyCommitment, 'string');
  const warmOpened = await custody.read(warmReceipt);
  assert.equal(warmOpened.payload.toString('utf8'), 'draft-A');
  assert.deepEqual(warmOpened.metadata, { label: 'A', nested: { rev: 1 } });

  // Invalid metadata rejects before the worker is spawned or checked.
  const spyLogFile = join(options.rootDirectory, 'unserializable-spy.log');
  const spyBin = join(options.rootDirectory, 'unserializable-spy.mjs');
  await writeFile(
    spyBin,
    `#!${process.execPath}
import { appendFileSync } from 'node:fs';
appendFileSync(${JSON.stringify(spyLogFile)}, 'spawned\\n', 'utf8');
process.exitCode = 1;
`,
    { mode: 0o700 },
  );
  const spyCustody = new LocalMaterialCustody({ ...options, custodyBin: spyBin });
  const circular: Record<string, unknown> = { label: 'loop' };
  circular.self = circular;
  await assert.rejects(
    spyCustody.stage(id(6), id(7), Buffer.from('never-sent'), circular),
    MaterialCustodyUnavailableError,
  );
  await assert.rejects(stat(spyLogFile), { code: 'ENOENT' });
});

test('runCustodyOperator rejects non-string mode values', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));
  const stubBin = join(options.rootDirectory, 'non-string-mode.mjs');
  await writeFile(
    stubBin,
    `#!${process.execPath}
process.stdin.resume();
process.stdin.on('end', () => {
  process.stdout.write(JSON.stringify({ mode: ['legacy'] }));
});
`,
    { mode: 0o700 },
  );
  await assert.rejects(
    runCustodyOperator(
      { vaultPath: options.vaultPath, rootDirectory: options.rootDirectory, custodyBin: stubBin },
      { operation: 'inspect' },
    ),
    MaterialCustodyUnavailableError,
  );
});

test('LocalMaterialCustody constructor fails closed with MaterialCustodyUnavailableError on invalid options', () => {
  const base = { appId: id(1), vaultPath: 'vault', masterKeyFile: 'master.key' };
  for (const invalid of [
    null,
    undefined,
    'not-an-object',
    { ...base, vaultPath: '' },
    { ...base, vaultPath: 123 },
    { ...base, rootDirectory: 42 },
  ]) {
    assert.throws(
      () => new LocalMaterialCustody(invalid as never),
      error => error instanceof MaterialCustodyUnavailableError
        && error.name === 'DraftCustodyUnavailableError'
        && error.message === 'Draft custody request failed (E_CUSTODY)',
    );
  }
});

test('runCustodyOperator rejects invalid options and operation inputs with MaterialCustodyUnavailableError', async () => {
  for (const [opts, op] of [
    [null, { operation: 'inspect' }],
    [{}, { operation: 'inspect' }],
    [{ vaultPath: '' }, { operation: 'inspect' }],
    [{ vaultPath: 'vault', custodyBin: 123 }, { operation: 'inspect' }],
    [{ vaultPath: 'vault', rootDirectory: 123 }, { operation: 'inspect' }],
    [{ vaultPath: 'vault' }, null],
    [{ vaultPath: 'vault' }, {}],
    [{ vaultPath: 'vault' }, { operation: '' }],
    [{ vaultPath: 'vault' }, { operation: 42 }],
  ] as const) {
    await assert.rejects(
      () => runCustodyOperator(opts as never, op as never),
      MaterialCustodyUnavailableError,
    );
  }
});

test('LocalMaterialCustody.close terminates the worker, rejects in-flight and queued requests, and is idempotent', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));
  const pidFile = join(options.rootDirectory, 'worker.pid');
  const stubBin = join(options.rootDirectory, 'hanging-worker.mjs');
  await writeFile(
    stubBin,
    `#!${process.execPath}
import { writeFileSync } from 'node:fs';
writeFileSync(${JSON.stringify(pidFile)}, String(process.pid), 'utf8');
process.stdin.resume();
setInterval(() => {}, 60_000);
`,
    { mode: 0o700 },
  );

  const store = new LocalMaterialCustody({ ...options, custodyBin: stubBin });
  const resourceId = id(0x901);
  const receipt: MaterialReceipt = {
    appId: options.appId,
    caseId: id(2),
    ciphertextHash: id(0x902),
    materialClass: id(3),
    policyId: 1,
    resourceId,
    uri: `ava-private:v1:${resourceId.slice(2)}`,
  };
  const activeReq = store.read(receipt);
  const queuedReq = store.read(receipt);

  const deadline = Date.now() + 5_000;
  let pid: number | undefined;
  while (Date.now() < deadline) {
    try {
      const text = (await readFile(pidFile, 'utf8')).trim();
      if (text) { pid = Number(text); break; }
    } catch {
      await new Promise(resolve => setTimeout(resolve, 20));
    }
  }
  assert.ok(pid && Number.isSafeInteger(pid), 'worker stub must record its PID');

  store.close();
  store.close(); // idempotent

  await assert.rejects(() => activeReq, MaterialCustodyUnavailableError);
  await assert.rejects(() => queuedReq, MaterialCustodyUnavailableError);
  await assert.rejects(() => store.read(receipt), MaterialCustodyUnavailableError);

  const exitDeadline = Date.now() + 5_000;
  let alive = true;
  while (Date.now() < exitDeadline) {
    try {
      process.kill(pid!, 0);
      await new Promise(resolve => setTimeout(resolve, 20));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ESRCH') {
        alive = false;
        break;
      }
      throw error;
    }
  }
  if (alive) {
    try { process.kill(pid!, 'SIGKILL'); } catch { /* ignore */ }
  }
  assert.equal(alive, false, 'close() must terminate the active worker process');
});

test('graceful idle respawn skips redundant check only while binary metadata matches and verifyConfiguration stays live', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));

  const createIdleMock = async (label: string) => {
    const spawnCountFile = join(options.rootDirectory, `${label}-spawn.txt`);
    const pidFile = join(options.rootDirectory, `${label}-pid.txt`);
    const opsLogFile = join(options.rootDirectory, `${label}-ops.log`);
    const mockBin = join(options.rootDirectory, `${label}-custody.mjs`);
    await writeFile(
      mockBin,
      `#!${process.execPath}
import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

const spawnCountFile = ${JSON.stringify(spawnCountFile)};
const pidFile = ${JSON.stringify(pidFile)};
const opsLogFile = ${JSON.stringify(opsLogFile)};
const spawnId = existsSync(spawnCountFile) ? Number(readFileSync(spawnCountFile, 'utf8').trim()) + 1 : 1;
writeFileSync(spawnCountFile, String(spawnId), 'utf8');
writeFileSync(pidFile, String(process.pid), 'utf8');
let putCounter = 0;

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('close', () => process.exit(0));
rl.on('line', (line) => {
  const req = JSON.parse(line);
  appendFileSync(opsLogFile, \`spawn:\${spawnId}:\${req.operation}\\n\`, 'utf8');
  if (req.operation === 'check') {
    process.stdout.write('{"ok":true,"result":{"mode":"legacy","writeVaultVersion":2}}\\n');
    return;
  }
  if (req.operation === 'put') {
    putCounter += 1;
    const resourceId = '0x' + (0xd00 + putCounter).toString(16).padStart(64, '0');
    process.stdout.write(JSON.stringify({
      ok: true,
      result: {
        appId: req.appId,
        caseId: req.caseId,
        ciphertextHash: '0x' + (0xe00 + putCounter).toString(16).padStart(64, '0'),
        materialClass: req.materialClass,
        policyId: 1,
        resourceId,
        uri: \`ava-private:v1:\${resourceId.slice(2)}\`,
      },
    }) + '\\n');
    return;
  }
  process.stdout.write('{"ok":false}\\n');
});
`,
      { mode: 0o700 },
    );
    return {
      mockBin,
      pidFile,
      opsLogFile,
      store: new LocalMaterialCustody({ ...options, custodyBin: mockBin, workerIdleMs: 100 }),
    };
  };

  const waitForPidExit = async (pid: number) => {
    const deadline = Date.now() + 2_000;
    while (Date.now() < deadline) {
      try {
        process.kill(pid, 0);
        await new Promise(resolveTick => setTimeout(resolveTick, 15));
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ESRCH') return;
        throw error;
      }
    }
    throw new Error(`Timed out waiting for idle worker ${pid} to exit`);
  };

  const unchanged = await createIdleMock('idle-same');
  const modified = await createIdleMock('idle-changed');
  t.after(() => {
    unchanged.store.close();
    modified.store.close();
  });

  await Promise.all([
    (async () => {
      await unchanged.store.stage(id(2), id(3), Buffer.from('same-1'), {});
      await waitForPidExit(Number((await readFile(unchanged.pidFile, 'utf8')).trim()));
      await unchanged.store.stage(id(2), id(3), Buffer.from('same-2'), {});
      assert.deepEqual(
        (await readFile(unchanged.opsLogFile, 'utf8')).trim().split('\n'),
        ['spawn:1:check', 'spawn:1:put', 'spawn:2:put'],
      );
      await unchanged.store.verifyConfiguration();
      assert.deepEqual(
        (await readFile(unchanged.opsLogFile, 'utf8')).trim().split('\n'),
        ['spawn:1:check', 'spawn:1:put', 'spawn:2:put', 'spawn:2:check'],
      );
    })(),
    (async () => {
      await modified.store.stage(id(2), id(3), Buffer.from('changed-1'), {});
      await waitForPidExit(Number((await readFile(modified.pidFile, 'utf8')).trim()));
      const future = new Date(Date.now() + 5_000);
      await utimes(modified.mockBin, future, future);
      await modified.store.stage(id(2), id(3), Buffer.from('changed-2'), {});
      assert.deepEqual(
        (await readFile(modified.opsLogFile, 'utf8')).trim().split('\n'),
        ['spawn:1:check', 'spawn:1:put', 'spawn:2:check', 'spawn:2:put'],
      );
    })(),
  ]);
});

test('external custody override still enforces strict canonical base64 on read payloadBase64', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));
  const badB64Bin = join(options.rootDirectory, 'bad-b64-custody.mjs');
  await writeFile(
    badB64Bin,
    `#!${process.execPath}
import { createInterface } from 'node:readline';
const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', () => {
  process.stdout.write(JSON.stringify({ ok: true, result: { metadata: {}, payloadBase64: 'YR==' } }) + '\\n');
});
`,
    { mode: 0o700 },
  );
  const store = new LocalMaterialCustody({ ...options, custodyBin: badB64Bin });
  t.after(() => store.close());
  const resourceId = id(0xf01);
  const receipt: MaterialReceipt = {
    appId: options.appId,
    caseId: id(2),
    ciphertextHash: id(0xf02),
    materialClass: id(3),
    policyId: 1,
    resourceId,
    uri: `ava-private:v1:${resourceId.slice(2)}`,
  };
  await assert.rejects(() => store.read(receipt), MaterialCustodyUnavailableError);
});

test('LocalMaterialCustody rejects out-of-range or non-integer workerIdleMs', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));
  for (const workerIdleMs of [0, 49, -1, 100.5, Number.NaN, 2_147_483_648]) {
    assert.throws(() => new LocalMaterialCustody({ ...options, workerIdleMs }), MaterialCustodyUnavailableError);
  }
});
});

test('the host root confines Vault and key paths, rejects symlink escapes and overrides inherited environment', async t => {
  const options = await fixture(), outside = await fixture();
  t.after(() => Promise.all([options, outside].map(f => rm(f.rootDirectory, { recursive: true, force: true }))));
  const outsideVault = new LocalMaterialCustody({ ...options, vaultPath: outside.vaultPath });
  await assert.rejects(outsideVault.stage(id(2), id(3), Buffer.from('Never written outside root'), {}), MaterialCustodyUnavailableError);
  await assert.rejects(stat(outside.vaultPath), { code: 'ENOENT' });
  const store = new LocalMaterialCustody(options);
  const receipt = await store.stage(id(2), id(3), Buffer.from('Synthetic confined statement'), { rootDirectory: outside.rootDirectory });
  await assert.rejects(new LocalMaterialCustody({ ...options, masterKeyFile: outside.masterKeyFile }).read(receipt), MaterialCustodyUnavailableError);
  await assert.rejects(new LocalMaterialCustody({ ...options, vaultPath: '../outside-vault' })
    .stage(id(2), id(3), Buffer.from('Never written through traversal'), {}), MaterialCustodyUnavailableError);
  const linked = join(options.rootDirectory, 'linked');
  await symlink(outside.rootDirectory, linked);
  await assert.rejects(new LocalMaterialCustody({ ...options, vaultPath: join(linked, 'vault') })
    .stage(id(2), id(3), Buffer.from('Never written through symlink'), {}), MaterialCustodyUnavailableError);
  const inherited = process.env.AVA_CUSTODY_ROOT;
  try {
    process.env.AVA_CUSTODY_ROOT = outside.rootDirectory;
    assert.equal((await store.read(receipt)).payload.toString(), 'Synthetic confined statement');
  } finally {
    if (inherited === undefined) delete process.env.AVA_CUSTODY_ROOT;
    else process.env.AVA_CUSTODY_ROOT = inherited;
  }
});

test('the default host root is captured from cwd and accepts relative data paths', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));
  const cwd = process.cwd();
  let store: LocalMaterialCustody;
  try {
    process.chdir(options.rootDirectory);
    store = new LocalMaterialCustody({ appId: id(1), vaultPath: 'vault', masterKeyFile: 'master.key' });
  } finally { process.chdir(cwd); }
  const receipt = await store.stage(id(2), id(3), Buffer.from('Synthetic cwd-scoped statement'), {});
  assert.equal((await store.read(receipt)).payload.toString(), 'Synthetic cwd-scoped statement');
  await assert.rejects(store.stage(id(2), id(3), Buffer.alloc(2 * 1024 * 1024 + 1), {}), MaterialCustodyUnavailableError);
  assert.equal((await store.read(receipt)).payload.toString(), 'Synthetic cwd-scoped statement');
});

test('an invalid custody binary override blocks the operation without falling back to the bundled binary', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));
  const missingBin = join(options.rootDirectory, 'missing-ava-custody');
  const nonExecBin = join(options.rootDirectory, 'not-executable-ava-custody');
  await writeFile(nonExecBin, '#!/bin/sh\nexit 0\n', { mode: 0o600 });

  await assert.rejects(new LocalMaterialCustody({ ...options, custodyBin: missingBin })
    .stage(id(2), id(3), Buffer.from('Must fail closed on missing custodyBin'), {}), MaterialCustodyUnavailableError);
  await assert.rejects(new LocalMaterialCustody({ ...options, custodyBin: nonExecBin })
    .stage(id(2), id(3), Buffer.from('Must fail closed on non-executable custodyBin'), {}), MaterialCustodyUnavailableError);
  await assert.rejects(new LocalMaterialCustody({ ...options, custodyBin: '   ' })
    .stage(id(2), id(3), Buffer.from('Must fail closed on blank custodyBin'), {}), MaterialCustodyUnavailableError);
  await assert.rejects(runCustodyOperator({ vaultPath: options.vaultPath, rootDirectory: options.rootDirectory, custodyBin: missingBin },
    { operation: 'inspect' }), MaterialCustodyUnavailableError);
  assert.throws(() => resolveCustodyBinary(missingBin), MaterialCustodyUnavailableError);
  assert.throws(() => resolveCustodyBinary(nonExecBin), MaterialCustodyUnavailableError);
  assert.throws(() => resolveCustodyBinary(''), MaterialCustodyUnavailableError);

  const inherited = process.env.AVA_CUSTODY_BIN;
  try {
    process.env.AVA_CUSTODY_BIN = missingBin;
    assert.throws(() => resolveCustodyBinary(), MaterialCustodyUnavailableError);
    await assert.rejects(new LocalMaterialCustody(options)
      .stage(id(2), id(3), Buffer.from('Must fail closed on missing AVA_CUSTODY_BIN'), {}), MaterialCustodyUnavailableError);
    await assert.rejects(runCustodyOperator({ vaultPath: options.vaultPath, rootDirectory: options.rootDirectory },
      { operation: 'inspect' }), MaterialCustodyUnavailableError);
  } finally {
    if (inherited === undefined) delete process.env.AVA_CUSTODY_BIN;
    else process.env.AVA_CUSTODY_BIN = inherited;
  }

  const bundled = new LocalMaterialCustody(options);
  const receipt = await bundled.stage(id(2), id(3), Buffer.from('Bundled binary recovered'), {});
  assert.equal((await bundled.read(receipt)).payload.toString(), 'Bundled binary recovered');
});

test('concurrent writes share one capability check and recover from a worker crash without unhandled rejections', async t => {
  const options = await fixture();
  const unhandled: unknown[] = [];
  const onUnhandled = (reason: unknown) => { unhandled.push(reason); };
  process.on('unhandledRejection', onUnhandled);
  t.after(async () => {
    process.off('unhandledRejection', onUnhandled);
    await rm(options.rootDirectory, { recursive: true, force: true });
  });

  const spawnCountFile = join(options.rootDirectory, 'mid-check-spawn.txt');
  const opsLogFile = join(options.rootDirectory, 'mid-check-ops.log');
  const mockBin = join(options.rootDirectory, 'mid-check-crash-custody.mjs');
  await writeFile(
    mockBin,
    `#!${process.execPath}
import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

const spawnCountFile = ${JSON.stringify(spawnCountFile)};
const opsLogFile = ${JSON.stringify(opsLogFile)};
const spawnId = existsSync(spawnCountFile) ? Number(readFileSync(spawnCountFile, 'utf8').trim()) + 1 : 1;
writeFileSync(spawnCountFile, String(spawnId), 'utf8');
let putCounter = 0;

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const req = JSON.parse(line);
  appendFileSync(opsLogFile, \`spawn:\${spawnId}:\${req.operation}\\n\`, 'utf8');
  if (req.operation === 'check') {
    if (spawnId === 1) {
      process.exit(1);
    }
    process.stdout.write('{"ok":true,"result":{"mode":"legacy","writeVaultVersion":2}}\\n');
    return;
  }
  if (req.operation === 'put') {
    putCounter += 1;
    const resourceId = '0x' + (0x900 + putCounter).toString(16).padStart(64, '0');
    const receipt = {
      appId: req.appId,
      caseId: req.caseId,
      ciphertextHash: '0x' + (0xa00 + putCounter).toString(16).padStart(64, '0'),
      materialClass: req.materialClass,
      policyId: 1,
      resourceId,
      uri: \`ava-private:v1:\${resourceId.slice(2)}\`,
    };
    process.stdout.write(JSON.stringify({ ok: true, result: receipt }) + '\\n');
    return;
  }
  process.stdout.write('{"ok":false}\\n');
});
`,
    { mode: 0o700 },
  );

  const store = new LocalMaterialCustody({ ...options, custodyBin: mockBin });

  // Concurrent stage calls share one version check and both reject if the worker exits during it.
  const firstBatch = await Promise.allSettled([
    store.stage(id(2), id(3), Buffer.from('Crash A'), {}),
    store.stage(id(2), id(3), Buffer.from('Crash B'), {}),
  ]);
  for (const res of firstBatch) {
    assert.equal(res.status, 'rejected');
    assert(res.reason instanceof MaterialCustodyUnavailableError);
  }

  // After restart, three concurrent writes share one version check on the new worker.
  const recovered = await Promise.all([
    store.stage(id(2), id(3), Buffer.from('Recover A'), {}),
    store.stage(id(2), id(3), Buffer.from('Recover B'), {}),
    store.stage(id(2), id(3), Buffer.from('Recover C'), {}),
  ]);
  assert.equal(recovered.length, 3);
  assert.equal(new Set(recovered.map(r => r.resourceId)).size, 3);

  await new Promise(resolveTick => setTimeout(resolveTick, 20));
  assert.equal(unhandled.length, 0, 'mid-check crash must emit zero unhandled rejections');

  const recordedOps = (await readFile(opsLogFile, 'utf8')).trim().split('\n');
  assert.deepEqual(recordedOps, [
    'spawn:1:check',
    'spawn:2:check',
    'spawn:2:put',
    'spawn:2:put',
    'spawn:2:put',
  ]);
});

test('runCustodyOperator zeroes serialized input buffer when child exits 0 before consuming stdin', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));
  const stubBin = join(options.rootDirectory, 'early-exit-custody.mjs');
  await writeFile(
    stubBin,
    `#!${process.execPath}
process.stdout.write('{"mode":"legacy"}\\n', () => process.exit(0));
`,
    { mode: 0o700 },
  );

  const sentinel = `early-exit-sentinel-${randomBytes(8).toString('hex')}`;
  const originalFrom = Buffer.from;
  const originalEnd = Socket.prototype.end;
  const captured: Buffer[] = [];
  let endIntercepted = false;
  Buffer.from = function patchedFrom(this: typeof Buffer, value: unknown, ...args: unknown[]) {
    const buf = Reflect.apply(originalFrom, this, [value, ...args]) as Buffer;
    if (typeof value === 'string' && value.includes(sentinel)) captured.push(buf);
    return buf;
  } as typeof Buffer.from;
  Socket.prototype.end = function patchedEnd(this: Socket, chunk?: unknown, ...args: unknown[]) {
    if (Buffer.isBuffer(chunk) && captured.includes(chunk)) {
      endIntercepted = true;
      return originalEnd.call(this, chunk);
    }
    return Reflect.apply(originalEnd, this, [chunk, ...args]) as Socket;
  } as typeof Socket.prototype.end;
  t.after(() => {
    Buffer.from = originalFrom;
    Socket.prototype.end = originalEnd;
  });

  const status = await runCustodyOperator(
    { vaultPath: options.vaultPath, rootDirectory: options.rootDirectory, custodyBin: stubBin },
    { operation: 'activate', generationId: sentinel },
  );
  assert.equal(status.mode, 'legacy');
  assert.equal(captured.length, 1);
  assert.equal(endIntercepted, true);
  assert.equal(captured[0]!.every(byte => byte === 0), true, 'input buffer must be zeroed on early exit 0');
});

test('stage rejects non-plain metadata objects (Map, Set, Date, class instance) fail-closed before spawning worker', async t => {
  const options = await fixture();
  t.after(() => rm(options.rootDirectory, { recursive: true, force: true }));
  const markerPath = join(options.rootDirectory, 'spawned.txt');
  const mockBin = join(options.rootDirectory, 'never-spawn.mjs');
  await writeFile(
    mockBin,
    `#!${process.execPath}
import { writeFileSync } from 'node:fs';
writeFileSync(${JSON.stringify(markerPath)}, 'spawned');
process.exit(1);
`,
    { mode: 0o700 },
  );
  class CustomMeta { label = 'x'; }
  const store = new LocalMaterialCustody({ ...options, custodyBin: mockBin });
  try {
    for (const badMeta of [new Map([['a', 1]]), new Set(['a']), new Date(), new CustomMeta()]) {
      await assert.rejects(
        () => store.stage(id(2), id(3), Buffer.from('payload'), badMeta as unknown as Record<string, unknown>),
        MaterialCustodyUnavailableError,
      );
    }
    await assert.rejects(() => readFile(markerPath), { code: 'ENOENT' });
  } finally {
    store.close();
  }
});
