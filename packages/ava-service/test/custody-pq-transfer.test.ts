import assert from 'node:assert/strict';
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, realpath, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { describe, test } from 'node:test';
import type {
  MaterialReceiptWire,
  SealedTransferBundle as SdkSealedTransferBundle,
  TransferCipherSuite as SdkTransferCipherSuite,
  TransferRecipientPublicKey as SdkTransferRecipientPublicKey,
} from '@ava-protocol/sdk';
import {
  LocalMaterialCustody,
  MaterialCustodyUnavailableError,
  generateTransferRecipientKey,
  openSealedTransfer,
  runCustodyOperator,
  type MaterialReceipt,
  type SealedTransferBundle,
  type TransferCipherSuite,
  type TransferHostOptions,
  type TransferRecipientPublicKey,
} from '@ava-protocol/local-service/custody';

// Check at compile time that the SDK and custody module agree on transfer types.
type _AssertSuiteAligned = TransferCipherSuite extends SdkTransferCipherSuite ? true : never;
type _AssertReceiptAligned = MaterialReceipt extends MaterialReceiptWire ? true : never;
type _AssertRecipientKeyAligned = TransferRecipientPublicKey extends SdkTransferRecipientPublicKey ? true : never;
type _AssertBundleAligned = SealedTransferBundle extends SdkSealedTransferBundle ? true : never;
const _typeAssertions: [_AssertSuiteAligned, _AssertReceiptAligned, _AssertRecipientKeyAligned, _AssertBundleAligned] = [
  true, true, true, true,
];
void _typeAssertions;

const id = (value: number): `0x${string}` => `0x${value.toString(16).padStart(64, '0')}`;

async function createHostRoot(prefix: string): Promise<string> {
  const parent = resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp');
  await mkdir(parent, { recursive: true, mode: 0o700 });
  return realpath(await mkdtemp(resolve(parent, prefix)));
}

async function createSenderFixture() {
  const rootDirectory = await createHostRoot('pq-transfer-sender-');
  const vaultPath = join(rootDirectory, 'vault');
  const masterKeyFile = join(rootDirectory, 'master.key');
  const masterKeyBytes = randomBytes(32);
  await writeFile(masterKeyFile, masterKeyBytes, { mode: 0o600 });
  return { rootDirectory, vaultPath, masterKeyFile, masterKeyBytes, appId: id(1) };
}

function sha256Hex(bytes: Buffer): `0x${string}` {
  return `0x${createHash('sha256').update(bytes).digest('hex')}`;
}

function flipBase64Bit(encoded: string, byteIndex = 0): string {
  const bytes = Buffer.from(encoded, 'base64');
  assert.ok(byteIndex < bytes.length, 'bit-flip byteIndex must be within buffer bounds');
  bytes[byteIndex] ^= 0x01;
  return bytes.toString('base64');
}

function assertSanitizedCustodyError(error: unknown, forbiddenSubstrings: readonly string[]): true {
  assert(error instanceof MaterialCustodyUnavailableError);
  assert.equal(error.name, 'DraftCustodyUnavailableError');
  assert.equal(error.message, 'Draft custody request failed (E_CUSTODY)');
  assert.equal(error.cause, undefined);
  const serialized = `${error.message}\n${error.stack ?? ''}\n${JSON.stringify(error)}`;
  for (const forbidden of forbiddenSubstrings) {
    if (forbidden.length > 0) {
      assert.equal(serialized.includes(forbidden), false, `Custody error leaked sensitive substring: ${forbidden}`);
    }
  }
  return true;
}

describe('hybrid post-quantum privacy transfer envelope (X25519 + ML-KEM-768)', { concurrency: 2 }, () => {
  test('host-isolated roundtrip works across legacy masterKeyFile and rotated credentialProfileFile modes', async t => {
    const sender = await createSenderFixture();
    const recipientRoot = await createHostRoot('pq-transfer-recipient-');
    t.after(() => Promise.all([
      rm(sender.rootDirectory, { recursive: true, force: true }),
      rm(recipientRoot, { recursive: true, force: true }),
    ]));

    const recipientKeyFile = join(recipientRoot, 'recipient.pq.key');
    const recipientHost: TransferHostOptions & { recipientKeyFile: string } = {
      rootDirectory: recipientRoot,
      recipientKeyFile,
    };

    const recipientPublicKey = await generateTransferRecipientKey(recipientHost);
    assert.equal((await stat(recipientKeyFile)).mode & 0o777, 0o600);
    assert.deepEqual(Object.keys(recipientPublicKey).sort(), [
      'mlkem768PublicKeyBase64',
      'recipientKeyId',
      'suite',
      'version',
      'x25519PublicKeyBase64',
    ]);
    assert.equal(recipientPublicKey.version, 1);
    assert.equal(recipientPublicKey.suite, 'x25519-mlkem768');
    assert.match(recipientPublicKey.recipientKeyId, /^0x[0-9a-f]{64}$/);
    assert.equal(Buffer.from(recipientPublicKey.x25519PublicKeyBase64, 'base64').length, 32);
    assert.equal(Buffer.from(recipientPublicKey.mlkem768PublicKeyBase64, 'base64').length, 1184);

    // Seal a record using the original master key.
    const legacySender = new LocalMaterialCustody({
      appId: sender.appId,
      vaultPath: sender.vaultPath,
      masterKeyFile: sender.masterKeyFile,
      rootDirectory: sender.rootDirectory,
    });
    const legacyPayload = Buffer.from('Synthetic confidential payload for legacy PQ transfer roundtrip.');
    const legacyMetadata = { title: 'Confidential Legacy Dossier', tags: ['pq-v1', 'legacy'] };
    const legacyReceipt = await legacySender.stage(id(2), id(3), legacyPayload, legacyMetadata);
    const legacyBundle = await legacySender.sealTransfer(legacyReceipt, recipientPublicKey);

    assert.deepEqual(Object.keys(legacyBundle).sort(), [
      'envelopeBase64',
      'mlkem768CiphertextBase64',
      'receipt',
      'recipientKeyId',
      'suite',
      'version',
      'wrapNonceBase64',
      'wrappedContentKeyBase64',
      'x25519EphemeralPublicKeyBase64',
    ]);
    assert.equal(legacyBundle.version, 1);
    assert.equal(legacyBundle.suite, 'x25519-mlkem768');
    assert.equal(legacyBundle.recipientKeyId, recipientPublicKey.recipientKeyId);
    assert.deepEqual(legacyBundle.receipt, legacyReceipt);
    assert.equal(Buffer.from(legacyBundle.x25519EphemeralPublicKeyBase64, 'base64').length, 32);
    assert.equal(Buffer.from(legacyBundle.mlkem768CiphertextBase64, 'base64').length, 1088);
    assert.equal(Buffer.from(legacyBundle.wrapNonceBase64, 'base64').length, 12);
    assert.equal(Buffer.from(legacyBundle.wrappedContentKeyBase64, 'base64').length, 48);

    const legacyEnvelopeBytes = Buffer.from(legacyBundle.envelopeBase64, 'base64');
    assert.equal(sha256Hex(legacyEnvelopeBytes), legacyReceipt.ciphertextHash);
    const legacyEnvelopeJson = JSON.parse(legacyEnvelopeBytes.toString('utf8'));
    assert.equal(legacyEnvelopeJson.version, 2);
    assert.equal(typeof legacyEnvelopeJson.keyCommitment, 'string');
    assert.equal(Buffer.from(legacyEnvelopeJson.keyCommitment, 'base64').length, 32);

    const serializedBundle = JSON.stringify(legacyBundle);
    assert.equal(serializedBundle.includes(legacyPayload.toString('utf8')), false);
    assert.equal(serializedBundle.includes(legacyPayload.toString('base64')), false);
    assert.equal(serializedBundle.includes(legacyMetadata.title), false);
    assert.equal(serializedBundle.includes(sender.masterKeyBytes.toString('base64')), false);
    assert.equal(serializedBundle.includes(sender.masterKeyBytes.toString('hex')), false);

    const openedLegacy = await openSealedTransfer(recipientHost, legacyBundle);
    assert.deepEqual(openedLegacy.receipt, legacyReceipt);
    assert.deepEqual(openedLegacy.payload, legacyPayload);
    assert.deepEqual(openedLegacy.metadata, legacyMetadata);

    // Use the rotated credential profile to seal both old and new records.
    const rotatedKeyFile = join(sender.rootDirectory, 'rotated.key');
    await writeFile(rotatedKeyFile, randomBytes(32), { mode: 0o600 });
    const operator = { vaultPath: sender.vaultPath, rootDirectory: sender.rootDirectory };
    const prepared = await runCustodyOperator(operator, {
      operation: 'prepare',
      masterKeyFile: sender.masterKeyFile,
      newMasterKeyFile: rotatedKeyFile,
      expectedReceipts: [legacyReceipt],
    });
    assert.equal(prepared.mode, 'prepared');
    await runCustodyOperator(operator, { operation: 'activate', generationId: prepared.generationId! });

    const profileSender = new LocalMaterialCustody({
      appId: sender.appId,
      vaultPath: sender.vaultPath,
      credentialProfileFile: join(sender.vaultPath, '.ava-custody-profile.json'),
      rootDirectory: sender.rootDirectory,
    });
    const profileStatus = await profileSender.verifyConfiguration();
    assert.equal(profileStatus.mode, 'profile');
    assert.equal(profileStatus.writeVaultVersion, 2);

    const historicalBundle = await profileSender.sealTransfer(legacyReceipt, recipientPublicKey);
    assert.equal(sha256Hex(Buffer.from(historicalBundle.envelopeBase64, 'base64')), legacyReceipt.ciphertextHash);
    const openedHistorical = await openSealedTransfer(recipientHost, historicalBundle);
    assert.deepEqual(openedHistorical.receipt, legacyReceipt);
    assert.deepEqual(openedHistorical.payload, legacyPayload);
    assert.deepEqual(openedHistorical.metadata, legacyMetadata);

    const rotatedPayload = Buffer.from('Synthetic post-rotation payload sealed under credential profile.');
    const rotatedMetadata = { title: 'Post-Rotation Dossier', generation: 2 };
    const rotatedReceipt = await profileSender.stage(id(4), id(5), rotatedPayload, rotatedMetadata);
    const rotatedBundle = await profileSender.sealTransfer(rotatedReceipt, recipientPublicKey);
    assert.equal(sha256Hex(Buffer.from(rotatedBundle.envelopeBase64, 'base64')), rotatedReceipt.ciphertextHash);
    assert.equal(JSON.stringify(rotatedBundle).includes(rotatedPayload.toString('utf8')), false);
    assert.equal(JSON.stringify(rotatedBundle).includes(rotatedMetadata.title), false);

    const openedRotated = await openSealedTransfer(recipientHost, rotatedBundle);
    assert.deepEqual(openedRotated.receipt, rotatedReceipt);
    assert.deepEqual(openedRotated.payload, rotatedPayload);
    assert.deepEqual(openedRotated.metadata, rotatedMetadata);
  });

  test('custody rejects altered bundles, wrong keys, unsafe paths and overwrites without revealing secrets', async t => {
    const sender = await createSenderFixture();
    const recipientRoot = await createHostRoot('pq-transfer-failclosed-');
    const outsideRoot = await createHostRoot('pq-transfer-outside-');
    t.after(() => Promise.all([
      rm(sender.rootDirectory, { recursive: true, force: true }),
      rm(recipientRoot, { recursive: true, force: true }),
      rm(outsideRoot, { recursive: true, force: true }),
    ]));

    const recipientKeyFile = join(recipientRoot, 'recipient.pq.key');
    const otherKeyFile = join(recipientRoot, 'other-recipient.pq.key');
    const outsideKeyFile = join(outsideRoot, 'outside-recipient.pq.key');
    const recipientHost = { rootDirectory: recipientRoot, recipientKeyFile };

    const recipientPublicKey = await generateTransferRecipientKey(recipientHost);
    const otherPublicKey = await generateTransferRecipientKey({
      rootDirectory: recipientRoot,
      recipientKeyFile: otherKeyFile,
    });
    const originalKeyBytes = await readFile(recipientKeyFile);
    const recipientKeyJson = JSON.parse(originalKeyBytes.toString('utf8')) as {
      mlkem768SeedBase64: string;
      x25519SecretKeyBase64: string;
    };
    const forbidden = [
      recipientKeyFile,
      otherKeyFile,
      outsideKeyFile,
      sender.vaultPath,
      sender.masterKeyFile,
      recipientKeyJson.mlkem768SeedBase64,
      recipientKeyJson.x25519SecretKeyBase64,
    ];

    const store = new LocalMaterialCustody({
      appId: sender.appId,
      vaultPath: sender.vaultPath,
      masterKeyFile: sender.masterKeyFile,
      rootDirectory: sender.rootDirectory,
    });
    const payload = Buffer.from('Synthetic fail-closed transfer payload.');
    const metadata = { classification: 'restricted' };
    const receipt = await store.stage(id(10), id(11), payload, metadata);
    const bundle = await store.sealTransfer(receipt, recipientPublicKey);

    // Tampered transfer fields
    const tamperedCases: readonly SealedTransferBundle[] = [
      { ...bundle, mlkem768CiphertextBase64: flipBase64Bit(bundle.mlkem768CiphertextBase64, 17) },
      { ...bundle, x25519EphemeralPublicKeyBase64: flipBase64Bit(bundle.x25519EphemeralPublicKeyBase64, 5) },
      { ...bundle, wrappedContentKeyBase64: flipBase64Bit(bundle.wrappedContentKeyBase64, 3) },
      { ...bundle, envelopeBase64: flipBase64Bit(bundle.envelopeBase64, 10) },
      { ...bundle, receipt: { ...bundle.receipt, caseId: id(999) } },
    ];
    for (const tampered of tamperedCases) {
      await assert.rejects(
        openSealedTransfer(recipientHost, tampered),
        error => assertSanitizedCustodyError(error, forbidden),
      );
    }

    // Opening with the wrong private key fails with either the original or a rewritten recipient ID.
    await assert.rejects(
      openSealedTransfer({ rootDirectory: recipientRoot, recipientKeyFile: otherKeyFile }, bundle),
      error => assertSanitizedCustodyError(error, forbidden),
    );
    await assert.rejects(
      openSealedTransfer(
        { rootDirectory: recipientRoot, recipientKeyFile: otherKeyFile },
        { ...bundle, recipientKeyId: otherPublicKey.recipientKeyId },
      ),
      error => assertSanitizedCustodyError(error, forbidden),
    );

    // Opening rejects a key file with mode 0o644. Restore mode 0o600 for later checks.
    await chmod(recipientKeyFile, 0o644);
    await assert.rejects(
      openSealedTransfer(recipientHost, bundle),
      error => assertSanitizedCustodyError(error, forbidden),
    );
    await chmod(recipientKeyFile, 0o600);

    // Opening rejects a symlink to the key file.
    const linkedKeyFile = join(recipientRoot, 'linked-recipient.pq.key');
    await symlink(recipientKeyFile, linkedKeyFile);
    await assert.rejects(
      openSealedTransfer({ rootDirectory: recipientRoot, recipientKeyFile: linkedKeyFile }, bundle),
      error => assertSanitizedCustodyError(error, [...forbidden, linkedKeyFile]),
    );

    // Reading or generating a recipient key outside the configured root is rejected.
    await generateTransferRecipientKey({ rootDirectory: outsideRoot, recipientKeyFile: outsideKeyFile });
    await assert.rejects(
      openSealedTransfer({ rootDirectory: recipientRoot, recipientKeyFile: outsideKeyFile }, bundle),
      error => assertSanitizedCustodyError(error, forbidden),
    );
    await assert.rejects(
      generateTransferRecipientKey({ rootDirectory: recipientRoot, recipientKeyFile: join(outsideRoot, 'escape.pq.key') }),
      error => assertSanitizedCustodyError(error, [...forbidden, 'escape.pq.key']),
    );
    await assert.rejects(
      generateTransferRecipientKey({ rootDirectory: recipientRoot, recipientKeyFile: '../traversal.pq.key' }),
      error => assertSanitizedCustodyError(error, [...forbidden, 'traversal.pq.key']),
    );

    // Key generation rejects an existing path and preserves its bytes.
    await assert.rejects(
      generateTransferRecipientKey(recipientHost),
      error => assertSanitizedCustodyError(error, forbidden),
    );
    assert.deepEqual(await readFile(recipientKeyFile), originalKeyBytes);

    // Sealing rejects an invalid recipient public key.
    await assert.rejects(
      store.sealTransfer(receipt, { ...recipientPublicKey, recipientKeyId: id(404) }),
      error => assertSanitizedCustodyError(error, forbidden),
    );
    await assert.rejects(
      store.sealTransfer(receipt, {
        ...recipientPublicKey,
        x25519PublicKeyBase64: randomBytes(16).toString('base64'),
      }),
      error => assertSanitizedCustodyError(error, forbidden),
    );

    // The original bundle still opens after the invalid requests.
    const opened = await openSealedTransfer(recipientHost, bundle);
    assert.deepEqual(opened.receipt, receipt);
    assert.deepEqual(opened.payload, payload);
    assert.deepEqual(opened.metadata, metadata);
  });

  test('max-size (~2 MiB) payload roundtrips through worker sealTransfer and openSealedTransfer within 4 MiB wire cap', async t => {
    const sender = await createSenderFixture();
    const recipientRoot = await createHostRoot('pq-transfer-maxsize-');
    t.after(() => Promise.all([
      rm(sender.rootDirectory, { recursive: true, force: true }),
      rm(recipientRoot, { recursive: true, force: true }),
    ]));

    const recipientHost = {
      rootDirectory: recipientRoot,
      recipientKeyFile: join(recipientRoot, 'recipient.pq.key'),
    };
    const recipientPublicKey = await generateTransferRecipientKey(recipientHost);

    const store = new LocalMaterialCustody({
      appId: sender.appId,
      vaultPath: sender.vaultPath,
      masterKeyFile: sender.masterKeyFile,
      rootDirectory: sender.rootDirectory,
    });

    const payload = randomBytes(2 * 1024 * 1024 - 64);
    const metadata = { kind: 'max-size-pq-transfer' };
    const receipt = await store.stage(id(20), id(21), payload, metadata);
    const bundle = await store.sealTransfer(receipt, recipientPublicKey);

    const wireBytes = Buffer.byteLength(JSON.stringify(bundle), 'utf8');
    assert.ok(wireBytes < 4 * 1024 * 1024, `Expected bundle wire size ${wireBytes} to stay under 4 MiB`);
    assert.equal(sha256Hex(Buffer.from(bundle.envelopeBase64, 'base64')), receipt.ciphertextHash);

    const opened = await openSealedTransfer(recipientHost, bundle);
    assert.deepEqual(opened.receipt, receipt);
    assert.deepEqual(opened.metadata, metadata);
    assert.equal(Buffer.compare(opened.payload, payload), 0);
  });

  test('a 2 MiB plaintext frame with fractional metadata survives storage, retrieval and sealed transfer', async t => {
    const sender = await createSenderFixture();
    const recipientRoot = await createHostRoot('pq-transfer-float-boundary-');
    t.after(() => Promise.all([
      rm(sender.rootDirectory, { recursive: true, force: true }),
      rm(recipientRoot, { recursive: true, force: true }),
    ]));

    const recipientHost = {
      rootDirectory: recipientRoot,
      recipientKeyFile: join(recipientRoot, 'recipient.pq.key'),
    };
    const recipientPublicKey = await generateTransferRecipientKey(recipientHost);

    const store = new LocalMaterialCustody({
      appId: sender.appId,
      vaultPath: sender.vaultPath,
      masterKeyFile: sender.masterKeyFile,
      rootDirectory: sender.rootDirectory,
    });

    // The custody kernel encodes the metadata as 11 bytes. The four-byte prefix, that metadata, and the payload total exactly 2 MiB.
    const metadata = { x: 1e-6 };
    const canonicalRustMetadataBytes = Buffer.byteLength('{"x":1e-06}', 'utf8');
    const payload = randomBytes(2 * 1024 * 1024 - 4 - canonicalRustMetadataBytes);
    assert.ok(
      payload.length + Buffer.byteLength(JSON.stringify(metadata), 'utf8') + 4 > 2 * 1024 * 1024,
      'expected JS JSON.stringify metadata length to exceed canonical Rust JSON length at the 2 MiB boundary',
    );

    const receipt = await store.stage(id(22), id(23), payload, metadata);
    const readBack = await store.read(receipt);
    assert.deepEqual(readBack.metadata, metadata);
    assert.equal(Buffer.compare(readBack.payload, payload), 0);

    const bundle = await store.sealTransfer(receipt, recipientPublicKey);
    const opened = await openSealedTransfer(recipientHost, bundle);
    assert.deepEqual(opened.receipt, receipt);
    assert.deepEqual(opened.metadata, metadata);
    assert.equal(Buffer.compare(opened.payload, payload), 0);
  });

  test('opening a v1 transfer requires an explicit boolean allowLegacyV1', async t => {
    const sender = await createSenderFixture();
    const recipientRoot = await createHostRoot('pq-transfer-v1compat-');
    t.after(() => Promise.all([
      rm(sender.rootDirectory, { recursive: true, force: true }),
      rm(recipientRoot, { recursive: true, force: true }),
    ]));

    await mkdir(sender.vaultPath, { recursive: true, mode: 0o700 });
    await chmod(sender.vaultPath, 0o700);

    const recipientHost = {
      rootDirectory: recipientRoot,
      recipientKeyFile: join(recipientRoot, 'recipient.pq.key'),
    };
    const recipientPublicKey = await generateTransferRecipientKey(recipientHost);

    // Construct a canonical legacy version 1 Vault record directly on disk
    const resourceId = id(0x505);
    const caseId = id(30);
    const materialClass = id(31);
    const payload = Buffer.from('Legacy version 1 Vault record sealed over hybrid PQ transfer.');
    const metadata = { compat: true, format: 'vault-v1' };
    const context = {
      appId: sender.appId,
      caseId,
      materialClass,
      policyId: 1,
      resourceId,
    };
    const ctxJson = JSON.stringify(context);
    const dek = randomBytes(32);
    const wrapNonce = randomBytes(12);
    const dataNonce = randomBytes(12);

    const wrapCipher = createCipheriv('aes-256-gcm', sender.masterKeyBytes, wrapNonce);
    wrapCipher.setAAD(Buffer.from(`ava-private:v1:key\0${ctxJson}`, 'utf8'));
    const wrappedKey = Buffer.concat([wrapCipher.update(dek), wrapCipher.final(), wrapCipher.getAuthTag()]);

    const metaBytes = Buffer.from(JSON.stringify(metadata), 'utf8');
    const lenPrefix = Buffer.alloc(4);
    lenPrefix.writeUInt32BE(metaBytes.length, 0);
    const plaintext = Buffer.concat([lenPrefix, metaBytes, payload]);
    const dataCipher = createCipheriv('aes-256-gcm', dek, dataNonce);
    dataCipher.setAAD(Buffer.from(`ava-private:v1:content\0${ctxJson}`, 'utf8'));
    const ciphertext = Buffer.concat([dataCipher.update(plaintext), dataCipher.final(), dataCipher.getAuthTag()]);

    const v1Bytes = Buffer.from(JSON.stringify({
      ciphertext: ciphertext.toString('base64'),
      context,
      dataNonce: dataNonce.toString('base64'),
      version: 1,
      wrapNonce: wrapNonce.toString('base64'),
      wrappedKey: wrappedKey.toString('base64'),
    }), 'utf8');
    await writeFile(join(sender.vaultPath, `${resourceId.slice(2)}.json`), v1Bytes, { mode: 0o600 });

    const v1Receipt: MaterialReceipt = {
      appId: sender.appId,
      caseId,
      ciphertextHash: sha256Hex(v1Bytes),
      materialClass,
      policyId: 1,
      resourceId,
      uri: `ava-private:v1:${resourceId.slice(2)}`,
    };

    const store = new LocalMaterialCustody({
      appId: sender.appId,
      vaultPath: sender.vaultPath,
      masterKeyFile: sender.masterKeyFile,
      rootDirectory: sender.rootDirectory,
    });

    const bundle = await store.sealTransfer(v1Receipt, recipientPublicKey);
    const envelopeBytes = Buffer.from(bundle.envelopeBase64, 'base64');
    assert.equal(sha256Hex(envelopeBytes), v1Receipt.ciphertextHash);
    const envelopeObj = JSON.parse(envelopeBytes.toString('utf8'));
    assert.equal(envelopeObj.version, 1);
    assert.equal('keyCommitment' in envelopeObj, false);

    // Both default options and allowLegacyV1: false reject a legacy v1 transfer.
    await assert.rejects(
      openSealedTransfer(recipientHost, bundle),
      error => assertSanitizedCustodyError(error, [sender.vaultPath, recipientHost.recipientKeyFile]),
    );
    await assert.rejects(
      openSealedTransfer({ ...recipientHost, allowLegacyV1: false }, bundle),
      error => assertSanitizedCustodyError(error, [sender.vaultPath, recipientHost.recipientKeyFile]),
    );

    // Non-boolean legacy options are rejected for both transfer versions.
    const v2Receipt = await store.stage(id(32), id(33), Buffer.from('v2 transfer check'), {});
    const v2Bundle = await store.sealTransfer(v2Receipt, recipientPublicKey);
    for (const badFlag of ['true', 1, null, {}]) {
      await assert.rejects(
        openSealedTransfer({ ...recipientHost, allowLegacyV1: badFlag as unknown as boolean }, bundle),
        MaterialCustodyUnavailableError,
      );
      await assert.rejects(
        openSealedTransfer({ ...recipientHost, allowLegacyV1: badFlag as unknown as boolean }, v2Bundle),
        MaterialCustodyUnavailableError,
      );
    }

    // Explicitly allowing v1 opens the legacy transfer.
    const opened = await openSealedTransfer({ ...recipientHost, allowLegacyV1: true }, bundle);
    assert.deepEqual(opened.receipt, v1Receipt);
    assert.deepEqual(opened.payload, payload);
    assert.deepEqual(opened.metadata, metadata);
  });

  test('openSealedTransfer sends the legacy flag explicitly and rejects binaries that cannot enforce it', async t => {
    const sender = await createSenderFixture();
    const recipientRoot = await createHostRoot('pq-transfer-legacy-bin-');
    t.after(() => Promise.all([
      rm(sender.rootDirectory, { recursive: true, force: true }),
      rm(recipientRoot, { recursive: true, force: true }),
    ]));

    const recipientHost = {
      rootDirectory: recipientRoot,
      recipientKeyFile: join(recipientRoot, 'recipient.pq.key'),
    };
    const recipientPublicKey = await generateTransferRecipientKey(recipientHost);

    const store = new LocalMaterialCustody({
      appId: sender.appId,
      vaultPath: sender.vaultPath,
      masterKeyFile: sender.masterKeyFile,
      rootDirectory: sender.rootDirectory,
    });
    const payload = Buffer.from('Synthetic payload verifying explicit allowLegacyV1 wire contract.');
    const metadata = { wireCheck: 'explicit-allowLegacyV1' };
    const receipt = await store.stage(id(40), id(41), payload, metadata);
    const bundle = await store.sealTransfer(receipt, recipientPublicKey);

    // Mock a worker whose open-transfer schema accepts only operation, recipientKeyFile, and transfer.
    const opsLogFile = join(recipientRoot, 'legacy-open-transfer-ops.jsonl');
    const olderBin = join(recipientRoot, 'older-53346b0-custody.mjs');
    await writeFile(
      olderBin,
      `#!${process.execPath}
import { appendFileSync } from 'node:fs';

const opsLogFile = ${JSON.stringify(opsLogFile)};
let raw = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => { raw += chunk; });
process.stdin.on('end', () => {
  let req;
  try {
    req = JSON.parse(raw);
  } catch {
    process.exitCode = 1;
    return;
  }
  const keys = Object.keys(req).sort();
  appendFileSync(
    opsLogFile,
    JSON.stringify({
      keys,
      hasAllowLegacyV1: Object.prototype.hasOwnProperty.call(req, 'allowLegacyV1'),
      allowLegacyV1: req.allowLegacyV1,
    }) + '\\n',
    'utf8',
  );
  if (req.operation === 'open-transfer'
      && keys.length === 3
      && keys.join(',') === 'operation,recipientKeyFile,transfer') {
    process.stdout.end(JSON.stringify({
      metadata: { openedBy: 'older-3-key-binary' },
      payloadBase64: Buffer.from('legacy-opened').toString('base64'),
      receipt: req.transfer.receipt,
    }));
    return;
  }
  process.exitCode = 1;
});
`,
      { mode: 0o700 },
    );

    const olderHost = { ...recipientHost, custodyBin: olderBin };
    const forbidden = [sender.vaultPath, recipientHost.recipientKeyFile, olderBin];

    // The older worker rejects each call because its schema has no allowLegacyV1 field.
    await assert.rejects(
      openSealedTransfer(olderHost, bundle),
      error => assertSanitizedCustodyError(error, forbidden),
    );
    await assert.rejects(
      openSealedTransfer({ ...olderHost, allowLegacyV1: false }, bundle),
      error => assertSanitizedCustodyError(error, forbidden),
    );
    await assert.rejects(
      openSealedTransfer({ ...olderHost, allowLegacyV1: true }, bundle),
      error => assertSanitizedCustodyError(error, forbidden),
    );

    const recorded = (await readFile(opsLogFile, 'utf8'))
      .trim()
      .split('\n')
      .map(line => JSON.parse(line) as { keys: string[]; hasAllowLegacyV1: boolean; allowLegacyV1: unknown });
    assert.equal(recorded.length, 3);
    assert.deepEqual(recorded[0], {
      keys: ['allowLegacyV1', 'operation', 'recipientKeyFile', 'transfer'],
      hasAllowLegacyV1: true,
      allowLegacyV1: false,
    });
    assert.deepEqual(recorded[1], {
      keys: ['allowLegacyV1', 'operation', 'recipientKeyFile', 'transfer'],
      hasAllowLegacyV1: true,
      allowLegacyV1: false,
    });
    assert.deepEqual(recorded[2], {
      keys: ['allowLegacyV1', 'operation', 'recipientKeyFile', 'transfer'],
      hasAllowLegacyV1: true,
      allowLegacyV1: true,
    });

    // The bundled worker opens a v2 bundle with legacy transfers disabled.
    const opened = await openSealedTransfer(recipientHost, bundle);
    assert.deepEqual(opened.receipt, receipt);
    assert.deepEqual(opened.payload, payload);
    assert.deepEqual(opened.metadata, metadata);
  });

  test('changes to caller inputs during a sealed transfer cannot alter the receipt, recipient or bundle in use', async t => {
    const sender = await createSenderFixture();
    const recipientRoot = await createHostRoot('pq-transfer-mutation-');
    t.after(() => Promise.all([
      rm(sender.rootDirectory, { recursive: true, force: true }),
      rm(recipientRoot, { recursive: true, force: true }),
    ]));

    const recipientHost = {
      rootDirectory: recipientRoot,
      recipientKeyFile: join(recipientRoot, 'recipient.pq.key'),
    };
    const originalRecipientKey = await generateTransferRecipientKey(recipientHost);

    const store = new LocalMaterialCustody({
      appId: sender.appId,
      vaultPath: sender.vaultPath,
      masterKeyFile: sender.masterKeyFile,
      rootDirectory: sender.rootDirectory,
    });
    const payload = Buffer.from('Synthetic payload verifying immutable snapshots during PQ transfer.');
    const metadata = { testCase: 'mid-flight-mutation' };
    const originalReceipt = await store.stage(id(50), id(51), payload, metadata);

    // Mutate receipt and recipientPublicKey synchronously while sealTransfer is in flight.
    const mutableReceipt: MaterialReceipt = { ...originalReceipt };
    const mutableRecipientKey: TransferRecipientPublicKey = { ...originalRecipientKey };
    const sealPromise = store.sealTransfer(mutableReceipt, mutableRecipientKey);
    mutableReceipt.resourceId = id(9991);
    mutableReceipt.caseId = id(9992);
    mutableReceipt.uri = 'ava-private:v1:mutated';
    mutableRecipientKey.recipientKeyId = id(9993);
    mutableRecipientKey.x25519PublicKeyBase64 = 'mutated-key-bytes';

    const sealed = await sealPromise;
    assert.equal(sealed.recipientKeyId, originalRecipientKey.recipientKeyId);
    assert.deepEqual(sealed.receipt, originalReceipt);

    // Null out transfer.receipt and mutate bundle fields synchronously while openSealedTransfer is in flight.
    const mutableBundleNullReceipt: SealedTransferBundle = { ...sealed, receipt: { ...sealed.receipt } };
    const openNullPromise = openSealedTransfer(recipientHost, mutableBundleNullReceipt);
    (mutableBundleNullReceipt as unknown as { receipt: unknown }).receipt = null;
    mutableBundleNullReceipt.recipientKeyId = id(9994);
    mutableBundleNullReceipt.envelopeBase64 = 'mutated-envelope';

    const openedAfterNull = await openNullPromise;
    assert.deepEqual(openedAfterNull.receipt, originalReceipt);
    assert.deepEqual(openedAfterNull.payload, payload);
    assert.deepEqual(openedAfterNull.metadata, metadata);

    // Mutate nested transfer.receipt fields in place while openSealedTransfer is in flight.
    const mutableBundleFieldEdit: SealedTransferBundle = { ...sealed, receipt: { ...sealed.receipt } };
    const openFieldPromise = openSealedTransfer(recipientHost, mutableBundleFieldEdit);
    mutableBundleFieldEdit.receipt.resourceId = id(9995);
    mutableBundleFieldEdit.receipt.caseId = id(9996);
    mutableBundleFieldEdit.receipt.uri = 'ava-private:v1:mutated-in-place';

    const openedAfterFieldEdit = await openFieldPromise;
    assert.deepEqual(openedAfterFieldEdit.receipt, originalReceipt);
    assert.deepEqual(openedAfterFieldEdit.payload, payload);
    assert.deepEqual(openedAfterFieldEdit.metadata, metadata);
  });

  test('openSealedTransfer decodes envelopeBase64 only once while preserving extra-key and getter-TOCTOU rejection', async t => {
    const sender = await createSenderFixture();
    const recipientRoot = await createHostRoot('pq-transfer-single-decode-');
    t.after(() => Promise.all([
      rm(sender.rootDirectory, { recursive: true, force: true }),
      rm(recipientRoot, { recursive: true, force: true }),
    ]));

    const recipientHost = {
      rootDirectory: recipientRoot,
      recipientKeyFile: join(recipientRoot, 'recipient.pq.key'),
    };
    const recipientPublicKey = await generateTransferRecipientKey(recipientHost);

    const store = new LocalMaterialCustody({
      appId: sender.appId,
      vaultPath: sender.vaultPath,
      masterKeyFile: sender.masterKeyFile,
      rootDirectory: sender.rootDirectory,
    });
    const payload = Buffer.from('Synthetic payload verifying single Base64 decode on openSealedTransfer.');
    const metadata = { testCase: 'single-base64-decode' };
    const receipt = await store.stage(id(60), id(61), payload, metadata);
    const bundle = await store.sealTransfer(receipt, recipientPublicKey);

    let envelopeGetterReads = 0;
    let envelopeBase64Decodes = 0;
    const origBufferFrom = Buffer.from;
    (Buffer as unknown as { from: (...args: unknown[]) => Buffer }).from = function patchedFrom(
      ...args: unknown[]
    ): Buffer {
      if (args[0] === bundle.envelopeBase64 && args[1] === 'base64') {
        envelopeBase64Decodes++;
      }
      return (origBufferFrom as (...inner: unknown[]) => Buffer).apply(Buffer, args);
    };

    try {
      // An extra bundle or receipt key is rejected before the envelope is read or decoded.
      const extraTopBundle = { ...bundle, extraKey: true } as unknown as SealedTransferBundle;
      Object.defineProperty(extraTopBundle, 'envelopeBase64', {
        enumerable: true,
        get() {
          envelopeGetterReads++;
          return bundle.envelopeBase64;
        },
      });
      await assert.rejects(
        openSealedTransfer(recipientHost, extraTopBundle),
        error => assertSanitizedCustodyError(error, [sender.vaultPath, recipientHost.recipientKeyFile]),
      );
      assert.equal(envelopeGetterReads, 0);
      assert.equal(envelopeBase64Decodes, 0);

      const extraReceiptBundle = {
        ...bundle,
        receipt: { ...bundle.receipt, extraKey: true },
      } as unknown as SealedTransferBundle;
      await assert.rejects(
        openSealedTransfer(recipientHost, extraReceiptBundle),
        error => assertSanitizedCustodyError(error, [sender.vaultPath, recipientHost.recipientKeyFile]),
      );
      assert.equal(envelopeBase64Decodes, 0);

      // An unstable or throwing receipt getter produces a sanitized custody error.
      let receiptReads = 0;
      const flippingReceiptBundle = { ...bundle } as SealedTransferBundle;
      Object.defineProperty(flippingReceiptBundle, 'receipt', {
        enumerable: true,
        get() {
          receiptReads++;
          return receiptReads === 1 ? { ...bundle.receipt } : null;
        },
      });
      await assert.rejects(
        openSealedTransfer(recipientHost, flippingReceiptBundle),
        error => assertSanitizedCustodyError(error, [sender.vaultPath, recipientHost.recipientKeyFile]),
      );
      const throwingReceiptBundle = { ...bundle } as SealedTransferBundle;
      Object.defineProperty(throwingReceiptBundle, 'receipt', {
        enumerable: true,
        get() {
          throw new Error(`secret-leak:${recipientHost.recipientKeyFile}`);
        },
      });
      await assert.rejects(
        openSealedTransfer(recipientHost, throwingReceiptBundle),
        error => assertSanitizedCustodyError(error, [sender.vaultPath, recipientHost.recipientKeyFile, 'secret-leak']),
      );
      assert.equal(envelopeBase64Decodes, 0);

      // Validation reads the envelope getter once and avoids decoding it into a Buffer.
      const trackedBundle = { ...bundle, receipt: { ...bundle.receipt } } as SealedTransferBundle;
      Object.defineProperty(trackedBundle, 'envelopeBase64', {
        enumerable: true,
        get() {
          envelopeGetterReads++;
          return bundle.envelopeBase64;
        },
      });
      const opened = await openSealedTransfer(recipientHost, trackedBundle);
      assert.deepEqual(opened.receipt, receipt);
      assert.deepEqual(opened.payload, payload);
      assert.deepEqual(opened.metadata, metadata);
      assert.equal(envelopeGetterReads, 1, 'envelopeBase64 getter must be read only once');
      assert.equal(envelopeBase64Decodes, 0, 'envelopeBase64 must be validated without Base64 Buffer allocation');
    } finally {
      (Buffer as unknown as { from: typeof Buffer.from }).from = origBufferFrom;
    }
  });

  test('openSealedTransfer keeps strict JS envelopeBase64 validation for overrides and rejects invalid bundled envelopes', async t => {
    const sender = await createSenderFixture();
    const recipientRoot = await createHostRoot('pq-transfer-b64-bounds-');
    t.after(() => Promise.all([
      rm(sender.rootDirectory, { recursive: true, force: true }),
      rm(recipientRoot, { recursive: true, force: true }),
    ]));

    const recipientHost = {
      rootDirectory: recipientRoot,
      recipientKeyFile: join(recipientRoot, 'recipient.pq.key'),
    };
    const recipientPublicKey = await generateTransferRecipientKey(recipientHost);
    const store = new LocalMaterialCustody({
      appId: sender.appId,
      vaultPath: sender.vaultPath,
      masterKeyFile: sender.masterKeyFile,
      rootDirectory: sender.rootDirectory,
    });
    const receipt = await store.stage(id(62), id(63), Buffer.from('envelope validation'), {});
    const bundle = await store.sealTransfer(receipt, recipientPublicKey);

    const spyLog = join(recipientRoot, 'override-spy.log');
    const spyBin = join(recipientRoot, 'override-spy.mjs');
    await writeFile(
      spyBin,
      `#!${process.execPath}
import { appendFileSync } from 'node:fs';
appendFileSync(${JSON.stringify(spyLog)}, 'spawned\\n', 'utf8');
process.exitCode = 1;
`,
      { mode: 0o700 },
    );

    const forbidden = [sender.vaultPath, recipientHost.recipientKeyFile, spyBin];
    for (const badEnv of ['YR==', 'AA==AA==']) {
      await assert.rejects(
        openSealedTransfer({ ...recipientHost, custodyBin: spyBin }, { ...bundle, envelopeBase64: badEnv }),
        error => assertSanitizedCustodyError(error, forbidden),
      );
    }
    await assert.rejects(stat(spyLog), { code: 'ENOENT' });

    for (const badBundledEnv of ['====', 'A'.repeat(3_733_764)]) {
      await assert.rejects(
        openSealedTransfer(recipientHost, { ...bundle, envelopeBase64: badBundledEnv }),
        error => assertSanitizedCustodyError(error, forbidden),
      );
    }
  });
});
