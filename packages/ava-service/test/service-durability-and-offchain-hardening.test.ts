import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Worker } from 'node:worker_threads';
import {
  decodeFunctionData,
  encodeAbiParameters,
  encodeEventTopics,
  encodeFunctionResult,
  getAddress,
  keccak256,
  parseAbi,
  toHex,
  zeroHash,
  type Abi,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  AvaReadError,
  AvaSdk,
  avaAbis,
  correctionsAbi,
  DelegatedL1PreimageKind,
  encodeDelegatedL1Signature,
  encodeHierarchicalL1SignatureEnvelope,
  executionAbi,
  HierarchicalL1PreimageKind,
  offchainAnchorAbi,
  offchainReceiptHash,
  OffchainReceiptKind,
  signOffchainReceipt,
  type CoreAddresses,
  type OffchainReceipt,
  type OffchainReceiptDomain,
  type SignedOffchainReceipt,
} from '@ava-protocol/sdk';
import { AvaOffchainStore, OffchainReceiptValidationError } from '../src/offchain-store.ts';
import { AvaQuery } from '../src/query.ts';
import { buildAvaService } from '../src/server.ts';
import { openWalDatabase } from '../src/sqlite.ts';
import { AvaTransactions } from '../src/transactions.ts';

const SIGNER = privateKeyToAccount(generatePrivateKey());
const TOKEN = 'hardening-bearer-token-32-chars-minimum';
const ZERO_BLOOM = `0x${'00'.repeat(256)}` as Hex;
const APP_ID = keccak256(toHex('ava.service.offchain.app'));
const WORKFLOW_KEY = keccak256(toHex('ava.service.offchain.workflow'));
const ROLE_SIGNER = keccak256(toHex('ava.service.offchain.role.signer'));
const ACTION_ATTEST = keccak256(toHex('ava.service.offchain.action.attest'));
const AUTHORITY_ID = keccak256(toHex('ava.service.offchain.authority.signer'));
const SMART_ACCOUNT_V1 = '0x000000000000000000000000000000000000d101' as Address;
const SMART_ACCOUNT_V2 = '0x000000000000000000000000000000000000d202' as Address;

function makeAddresses(): { addresses: CoreAddresses; anchorAddr: Address; links: Record<string, Address> } {
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, i) => [name, `0x${(i + 1).toString(16).padStart(40, '0')}`]),
  ) as CoreAddresses;
  const anchorAddr = '0x000000000000000000000000000000000000000c' as Address;
  const links: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications,
    IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority,
    RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence,
    DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel,
    REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: '0x000000000000000000000000000000000000000a',
    EXECUTION: '0x000000000000000000000000000000000000000b',
  };
  return { addresses, anchorAddr, links };
}

function makeReceipt(nonceLabel: string, overrides: Partial<OffchainReceipt> = {}): OffchainReceipt {
  return {
    version: 'ava.offchain-receipt.v1',
    kind: OffchainReceiptKind.Attestation,
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: ROLE_SIGNER,
    actionKey: ACTION_ATTEST,
    authorityId: AUTHORITY_ID,
    signer: SIGNER.address,
    subjectId: AUTHORITY_ID,
    commitment: keccak256(toHex(`commit:${nonceLabel}`)),
    scopeHash: keccak256(toHex(`scope:${nonceLabel}`)),
    parentReceiptHash: zeroHash,
    issuedAt: 1_700_000_000n,
    expiresAt: 1_700_086_400n,
    nonce: keccak256(toHex(`nonce:${nonceLabel}`)),
    uri: `ava://offchain/${nonceLabel}`,
    ...overrides,
  };
}

function toReceiptPayload(signed: SignedOffchainReceipt) {
  return {
    receipt: {
      ...signed,
      receipt: {
        ...signed.receipt,
        packageId: signed.receipt.packageId.toString(),
        issuedAt: signed.receipt.issuedAt.toString(),
        expiresAt: signed.receipt.expiresAt.toString(),
      },
    },
  };
}

const ERC1271_ABI = parseAbi(['function isValidSignature(bytes32 hash, bytes signature) view returns (bytes4)']);

function makeCallHandler(
  links: Record<string, Address>,
  erc1271Valid = false,
  onReadContract?: (functionName: string) => Promise<unknown>,
) {
  const abiList: Abi[] = [...Object.values(avaAbis), correctionsAbi, executionAbi, offchainAnchorAbi, ERC1271_ABI];
  return async (args: { to: Address; data: Hex }) => {
    for (const abi of abiList) {
      let decoded: { functionName: string; args?: readonly unknown[] };
      try {
        decoded = decodeFunctionData({ abi, data: args.data });
      } catch { continue; }
      if (decoded.functionName === 'isValidSignature' && erc1271Valid) {
        return { data: encodeFunctionResult({ abi, functionName: 'isValidSignature', result: '0x1626ba7e' }) };
      }
      const target = links[decoded.functionName];
      if (target) {
        return { data: encodeFunctionResult({ abi, functionName: decoded.functionName, result: target }) };
      }
      if (onReadContract) {
        const result = await onReadContract(decoded.functionName);
        return {
          data: result === undefined
            ? ('0x' as Hex)
            : encodeFunctionResult({ abi, functionName: decoded.functionName, result }),
        };
      }
    }
    throw new Error(`Unexpected call to ${args.to}`);
  };
}

function assertZeroScanZeroTempBTree(db: DatabaseSync, label: string, sql: string, params: readonly (string | number)[] = []) {
  const rows = db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all(...params) as { detail?: string }[];
  const joined = rows.map(r => r.detail ?? '').join(' | ');
  assert.doesNotMatch(joined, /\bSCAN\b/i, `${label}: unexpected table SCAN: ${joined}`);
  assert.doesNotMatch(joined, /TEMP B-TREE/i, `${label}: unexpected TEMP B-TREE: ${joined}`);
}

describe('service storage and off-chain receipt admission', { concurrency: 2 }, () => {
  test('SQLite uses FULL sync for transactions and receipts, NORMAL for queries and indexed plans without temporary sorts', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ava-sqlite-sync-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const { addresses, anchorAddr } = makeAddresses();
    const blocks = Array.from({ length: 6 }, (_, i) => {
      const n = BigInt(i);
      return {
        number: n,
        hash: `0x${(i + 1).toString(16).padStart(64, '0')}` as Hex,
        parentHash: i === 0 ? zeroHash : (`0x${i.toString(16).padStart(64, '0')}` as Hex),
        logsBloom: ZERO_BLOOM,
        timestamp: 1_700_000_000n + n,
      };
    });
    const syncClient = {
      getChainId: async () => 31337,
      getBlockNumber: async () => 5n,
      getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) =>
        blocks[Number(args.blockTag === 'latest' ? 5n : (args.blockNumber ?? 5n))]!,
      getLogs: async () => [],
    } as unknown as PublicClient;

    // Direct openWalDatabase checks
    const defaultDb = openWalDatabase(join(dir, 'default.sqlite'));
    const fullDb = openWalDatabase(join(dir, 'full.sqlite'), { synchronous: 'FULL' });
    try {
      assert.equal((defaultDb.prepare('PRAGMA synchronous').get() as { synchronous: number }).synchronous, 1);
      assert.equal((defaultDb.prepare('PRAGMA journal_mode').get() as { journal_mode: string }).journal_mode, 'wal');
      assert.equal((fullDb.prepare('PRAGMA synchronous').get() as { synchronous: number }).synchronous, 2);
      assert.equal((fullDb.prepare('PRAGMA journal_mode').get() as { journal_mode: string }).journal_mode, 'wal');
      assert.throws(
        () => openWalDatabase(join(dir, 'bad.sqlite'), { synchronous: 'OFF' as 'NORMAL' }),
        RangeError,
      );
    } finally {
      defaultDb.close();
      fullDb.close();
    }

    const txStore = new AvaTransactions({
      client: syncClient,
      databasePath: join(dir, 'tx.sqlite'),
      allowedTargets: [addresses.requests],
    });
    const offchainStore = new AvaOffchainStore({
      client: syncClient,
      databasePath: join(dir, 'offchain.sqlite'),
      chainId: 31337,
      authorityMatrixAddress: addresses.authority,
      anchorAddress: anchorAddr,
    });
    const queryStore = new AvaQuery({
      client: syncClient,
      databasePath: join(dir, 'query.sqlite'),
      sources: { kernel: { address: addresses.kernel, abi: avaAbis.kernel } },
    });
    try {
      await queryStore.sync();
      const txDb = (txStore as unknown as { db: DatabaseSync }).db;
      const offchainDb = (offchainStore as unknown as { db: DatabaseSync }).db;
      const queryDb = (queryStore as unknown as { db: DatabaseSync }).db;

      assert.equal((txDb.prepare('PRAGMA synchronous').get() as { synchronous: number }).synchronous, 2, 'AvaTransactions must use synchronous=FULL');
      assert.equal((offchainDb.prepare('PRAGMA synchronous').get() as { synchronous: number }).synchronous, 2, 'AvaOffchainStore must use synchronous=FULL');
      assert.equal((queryDb.prepare('PRAGMA synchronous').get() as { synchronous: number }).synchronous, 1, 'AvaQuery must keep synchronous=NORMAL');

      assertZeroScanZeroTempBTree(
        txDb,
        'AvaTransactions lookup by sender+nonce',
        'SELECT * FROM t_transactions WHERE sender = ? AND nonce = ? AND superseded_by IS NULL',
        [SIGNER.address.toLowerCase(), '0'],
      );
      assertZeroScanZeroTempBTree(
        offchainDb,
        'AvaOffchainStore list receipts by app+workflow+status',
        'SELECT * FROM o_receipts WHERE app_id = ? AND workflow_key = ? AND status = ? ORDER BY created_at ASC, digest ASC LIMIT 50',
        [APP_ID.toLowerCase(), WORKFLOW_KEY.toLowerCase(), 'signed'],
      );
      assertZeroScanZeroTempBTree(
        offchainDb,
        'AvaOffchainStore select unbatched',
        "SELECT digest, issued_at FROM o_receipts WHERE status = 'signed' AND app_id = ? AND workflow_key = ? AND package_id = ? ORDER BY created_at ASC, digest ASC LIMIT 50",
        [APP_ID.toLowerCase(), WORKFLOW_KEY.toLowerCase(), '1'],
      );
      queryStore.events({ source: 'kernel', limit: 10 });
      assertZeroScanZeroTempBTree(
        queryDb,
        'AvaQuery canonical events by source',
        'SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE e.source = ? ORDER BY e.height ASC, e.log_index ASC LIMIT 50',
        ['kernel'],
      );
    } finally {
      txStore.close();
      offchainStore.close();
      queryStore.close();
    }
  });

  test('a reorg during receipt admission returns 503 without inserting rows, while invalid input returns 400', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-reorg-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const { addresses, anchorAddr, links } = makeAddresses();
    const databasePath = join(dir, 'service.sqlite');

    const block0 = {
      number: 0n,
      hash: `0x${'00'.repeat(31)}01` as Hex,
      parentHash: zeroHash,
      logsBloom: ZERO_BLOOM,
      timestamp: 1_700_000_000n,
    };
    const block1A = {
      number: 1n,
      hash: keccak256(toHex('fork-A:1')),
      parentHash: block0.hash,
      logsBloom: ZERO_BLOOM,
      timestamp: 1_700_000_010n,
    };
    const block1B = {
      number: 1n,
      hash: keccak256(toHex('fork-B:1')),
      parentHash: block0.hash,
      logsBloom: ZERO_BLOOM,
      timestamp: 1_700_000_010n,
    };

    let activeBlock1 = block1A;
    let reorgAfterFirstBlockCheck = false;
    let block1ChecksSinceArm = 0;

    const client = {
      getChainId: async () => 31337,
      getBlockNumber: async () => 1n,
      getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) => {
        if (args.blockTag === 'latest') return activeBlock1;
        const n = args.blockNumber ?? 1n;
        if (n === 0n) return block0;
        if (reorgAfterFirstBlockCheck) {
          block1ChecksSinceArm += 1;
          // Local 65-byte EOA verification avoids an extra getBlock; the trailing canonicality check observes the reorg.
          if (block1ChecksSinceArm >= 1) {
            activeBlock1 = block1B;
          }
        }
        return activeBlock1;
      },
      getCode: async ({ address }: { address: Address }) =>
        address.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6001',
      getLogs: async () => [],
      readContract: async ({ functionName }: { functionName: string }) => {
        if (functionName in links) return links[functionName];
        if (functionName === 'isAuthorisedSubject') return true;
        if (functionName === 'isReceiptRevoked') return false;
        if (functionName === 'materializedIdByDigest') return 0n;
        if (functionName === 'requireActiveSubjectReference') return undefined;
        if (functionName === 'getVerifiedPackageContext') {
          return {
            packageId: 1n,
            appId: APP_ID,
            workflowKey: WORKFLOW_KEY,
            version: 1n,
            compatibilityKey: zeroHash,
            authorityId: AUTHORITY_ID,
          };
        }
        throw new Error(`Unexpected readContract: ${functionName}`);
      },
      call: makeCallHandler(links, false, functionName => client.readContract({ functionName } as never)),
    } as unknown as PublicClient;

    const sdk = new AvaSdk({ chainId: 31337, addresses });
    const service = await buildAvaService({
      client,
      sdk,
      databasePath,
      token: TOKEN,
      enableOffchainReceipts: true,
      offchainAnchorAddress: anchorAddr,
      readFreshness: 'cached',
    });

    try {
      const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };
      const receipt = makeReceipt('reorg-test-1');
      const signed = await signOffchainReceipt(SIGNER, domain, receipt);

      // Store admission rejects a changed snapshot and inserts no receipt.
      activeBlock1 = block1A;
      reorgAfterFirstBlockCheck = true;
      block1ChecksSinceArm = 0;
      await assert.rejects(
        () => service.offchainStore!.submit(signed),
        (error: unknown) => error instanceof AvaReadError && error.constructor.name === 'CanonicalSnapshotChanged',
      );
      assert.equal(service.offchainStore!.get(signed.digest), undefined);

      // A reorg during receipt admission returns 503 and leaves the receipt table empty.
      activeBlock1 = block1A;
      reorgAfterFirstBlockCheck = true;
      block1ChecksSinceArm = 0;
      const reorgRes = await service.app.inject({
        method: 'POST',
        url: '/v1/offchain/receipts',
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
        payload: toReceiptPayload(signed),
      });
      assert.equal(reorgRes.statusCode, 503);
      assert.deepEqual(reorgRes.json(), { error: 'chain_or_query_unavailable' });

      const inspectDb = new DatabaseSync(databasePath, { readOnly: true });
      try {
        const count = (inspectDb.prepare('SELECT COUNT(*) AS c FROM o_receipts').get() as { c: number }).c;
        assert.equal(count, 0, 'SQLite o_receipts must have 0 rows after reorg-aborted admission');
      } finally {
        inspectDb.close();
      }

      // An expired receipt returns 400.
      reorgAfterFirstBlockCheck = false;
      const expiredSigned = await signOffchainReceipt(SIGNER, domain, makeReceipt('expired-1', { expiresAt: 1_700_000_005n }));
      await assert.rejects(() => service.offchainStore!.submit(expiredSigned), OffchainReceiptValidationError);
      const expiredRes = await service.app.inject({
        method: 'POST',
        url: '/v1/offchain/receipts',
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
        payload: toReceiptPayload(expiredSigned),
      });
      assert.equal(expiredRes.statusCode, 400);
      assert.deepEqual(expiredRes.json(), { error: 'invalid_offchain_receipt' });

      // After the head stabilizes, resubmission returns 200 and stores one receipt.
      const okRes = await service.app.inject({
        method: 'POST',
        url: '/v1/offchain/receipts',
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
        payload: toReceiptPayload(signed),
      });
      assert.equal(okRes.statusCode, 200);
      assert.equal(service.offchainStore!.get(signed.digest)?.digest, signed.digest.toLowerCase());
    } finally {
      await service.app.close();
    }
  });

  test('GET /v1/projections/unified decodes both v1 delegated and v2 hierarchical L1 signature attribution', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ava-unified-v2-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const { addresses, anchorAddr, links } = makeAddresses();
    const databasePath = join(dir, 'service.sqlite');

    const block0 = {
      number: 0n,
      hash: `0x${'00'.repeat(31)}01` as Hex,
      parentHash: zeroHash,
      logsBloom: ZERO_BLOOM,
      timestamp: 1_700_000_000n,
    };
    const block1 = {
      number: 1n,
      hash: `0x${'00'.repeat(31)}02` as Hex,
      parentHash: block0.hash,
      logsBloom: ZERO_BLOOM,
      timestamp: 1_700_000_010n,
    };

    const client = {
      getChainId: async () => 31337,
      getBlockNumber: async () => 1n,
      getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) =>
        (args.blockTag === 'latest' ? 1n : (args.blockNumber ?? 1n)) === 0n ? block0 : block1,
      getCode: async () => '0x6001',
      getLogs: async () => [],
      readContract: async ({ functionName }: { functionName: string }) => {
        if (functionName in links) return links[functionName];
        if (functionName === 'isValidSignature') return '0x1626ba7e';
        if (functionName === 'isAuthorisedSubject') return true;
        if (functionName === 'isReceiptRevoked') return false;
        if (functionName === 'materializedIdByDigest') return 0n;
        if (functionName === 'requireActiveSubjectReference') return undefined;
        if (functionName === 'getVerifiedPackageContext') {
          return {
            packageId: 1n,
            appId: APP_ID,
            workflowKey: WORKFLOW_KEY,
            version: 1n,
            compatibilityKey: zeroHash,
            authorityId: AUTHORITY_ID,
          };
        }
        throw new Error(`Unexpected readContract: ${functionName}`);
      },
      call: makeCallHandler(links, true, functionName => client.readContract({ functionName } as never)),
      request: async ({ method, params }: { method: string; params?: readonly unknown[] }) => {
        if (method === 'eth_call' && Array.isArray(params) && params[0] && typeof params[0] === 'object') {
          const callObj = params[0] as { to: Address; data: Hex };
          const res = await makeCallHandler(links, true)(callObj);
          return res.data;
        }
        throw new Error(`Unexpected request: ${method}`);
      },
    } as unknown as PublicClient;

    const sdk = new AvaSdk({ chainId: 31337, addresses });
    const service = await buildAvaService({
      client,
      sdk,
      databasePath,
      token: TOKEN,
      enableOffchainReceipts: true,
      offchainAnchorAddress: anchorAddr,
      readFreshness: 'cached',
    });

    try {
      const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };

      const v1Receipt = makeReceipt('delegated-v1', { signer: SMART_ACCOUNT_V1 });
      const v1Digest = offchainReceiptHash(domain, v1Receipt);
      const v1Signature = encodeDelegatedL1Signature({
        mandateId: 7n,
        verifyingContract: anchorAddr,
        kind: DelegatedL1PreimageKind.OffchainReceipt,
        encodedPreimage: '0x1234',
        delegateSignature: `0x${'ab'.repeat(65)}` as Hex,
      });
      const v1Signed: SignedOffchainReceipt = {
        receipt: v1Receipt,
        domain,
        digest: v1Digest,
        signature: v1Signature,
      };

      const v2Receipt = makeReceipt('hierarchical-v2', { signer: SMART_ACCOUNT_V2 });
      const v2Digest = offchainReceiptHash(domain, v2Receipt);
      const v2Signature = encodeHierarchicalL1SignatureEnvelope({
        mandateId: 42n,
        verifyingContract: anchorAddr,
        kind: HierarchicalL1PreimageKind.OffchainReceipt,
        encodedPreimage: '0x5678',
        delegateSignature: `0x${'cd'.repeat(65)}` as Hex,
      });
      const v2Signed: SignedOffchainReceipt = {
        receipt: v2Receipt,
        domain,
        digest: v2Digest,
        signature: v2Signature,
      };

      await service.offchainStore!.submit(v1Signed);
      await service.offchainStore!.submit(v2Signed);

      const res = await service.app.inject({
        method: 'GET',
        url: `/v1/projections/unified?appId=${APP_ID}&workflowKey=${WORKFLOW_KEY}`,
        headers: { host: '127.0.0.1' },
      });
      assert.equal(res.statusCode, 200);
      const body = res.json() as {
        items: Array<{
          kind: string;
          digest?: Hex;
          delegation?: { mandateId: string; verifyingContract: Address; kind: number };
        }>;
      };

      const v1Item = body.items.find(i => i.digest === v1Digest.toLowerCase());
      const v2Item = body.items.find(i => i.digest === v2Digest.toLowerCase());
      assert.ok(v1Item, 'expected v1 delegated receipt in unified projection');
      assert.ok(v2Item, 'expected v2 hierarchical receipt in unified projection');
      assert.deepEqual(v1Item.delegation, {
        mandateId: '7',
        verifyingContract: getAddress(anchorAddr),
        kind: DelegatedL1PreimageKind.OffchainReceipt,
      });
      assert.deepEqual(v2Item.delegation, {
        mandateId: '42',
        verifyingContract: getAddress(anchorAddr),
        kind: HierarchicalL1PreimageKind.OffchainReceipt,
      });
    } finally {
      await service.app.close();
    }
  });
});

test('openWalDatabase sets busy_timeout before switching to WAL and closes the handle if pragma setup fails', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ava-sqlite-wal-order-'));
    t.after(() => rm(dir, { recursive: true, force: true }));

    // 1. Hold an exclusive lock on a non-WAL database in a worker thread for ~150ms.
    // Because PRAGMA busy_timeout = 5000 must run BEFORE PRAGMA journal_mode = WAL,
    // openWalDatabase must wait for the lock instead of throwing SQLITE_BUSY immediately.
    const contendedPath = join(dir, 'contended.sqlite');
    const initDb = new DatabaseSync(contendedPath);
    initDb.exec('CREATE TABLE t (id INTEGER PRIMARY KEY)');
    initDb.close();

    const workerCode = `
      const { parentPort, workerData } = require('node:worker_threads');
      const { DatabaseSync } = require('node:sqlite');
      const db = new DatabaseSync(workerData.path);
      db.exec('BEGIN EXCLUSIVE');
      parentPort.postMessage('locked');
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 150);
      db.exec('COMMIT');
      db.close();
      parentPort.postMessage('released');
    `;
    const worker = new Worker(workerCode, { eval: true, workerData: { path: contendedPath } });
    const workerMessages: string[] = [];
    await new Promise<void>((resolveReady, rejectReady) => {
      worker.on('message', msg => {
        workerMessages.push(String(msg));
        if (msg === 'locked') resolveReady();
      });
      worker.on('error', rejectReady);
    });

    let opened: DatabaseSync | undefined;
    try {
      opened = openWalDatabase(contendedPath);
      assert.equal((opened.prepare('PRAGMA journal_mode').get() as { journal_mode: string }).journal_mode, 'wal');
      assert.equal((opened.prepare('PRAGMA busy_timeout').get() as { timeout: number }).timeout, 5000);
    } finally {
      opened?.close();
      await worker.terminate();
    }

    // 2. Verify pragma order and handle cleanup on exec failure without leaking an open handle.
    const corruptPath = join(dir, 'corrupt.sqlite');
    await writeFile(corruptPath, 'not a valid sqlite database file');
    const origExec = DatabaseSync.prototype.exec;
    const origClose = DatabaseSync.prototype.close;
    const executedSql: string[] = [];
    let closedOnFailure = 0;
    let failedDb: DatabaseSync | undefined;
    DatabaseSync.prototype.exec = function patchedExec(sql: string) {
      executedSql.push(sql);
      try {
        return origExec.call(this, sql);
      } catch (err) {
        failedDb = this;
        throw err;
      }
    };
    DatabaseSync.prototype.close = function patchedClose() {
      if (this === failedDb) closedOnFailure += 1;
      return origClose.call(this);
    };
    try {
      assert.throws(() => openWalDatabase(corruptPath));
      assert.equal(closedOnFailure, 1, 'openWalDatabase must close the SQLite handle when pragma setup throws');
      assert.ok(failedDb, 'expected exec to throw on corrupt SQLite file');
      assert.equal(failedDb.isOpen, false, 'failed SQLite handle must be closed (no FD leak)');
      const combinedSql = executedSql.join('\n').toLowerCase();
      const busyIdx = combinedSql.indexOf('pragma busy_timeout = 5000');
      const walIdx = combinedSql.indexOf('pragma journal_mode = wal');
      assert.ok(busyIdx >= 0 && walIdx >= 0 && busyIdx < walIdx, `expected busy_timeout before journal_mode = WAL, got: ${combinedSql}`);
    } finally {
      DatabaseSync.prototype.exec = origExec;
      DatabaseSync.prototype.close = origClose;
    }
  });

  test('AvaQuery, AvaTransactions, and AvaOffchainStore close DatabaseSync handles when constructor initialization fails', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ava-ctor-close-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const { addresses, anchorAddr } = makeAddresses();
    const dummyClient = {} as unknown as PublicClient;

    const assertClosedAndCheckpointable = (label: string, dbPath: string, construct: () => unknown) => {
      const origPrepare = DatabaseSync.prototype.prepare;
      const origExec = DatabaseSync.prototype.exec;
      const seen = new Set<DatabaseSync>();
      DatabaseSync.prototype.prepare = function patchedPrepare(sql: string) {
        seen.add(this);
        return origPrepare.call(this, sql);
      };
      DatabaseSync.prototype.exec = function patchedExec(sql: string) {
        seen.add(this);
        return origExec.call(this, sql);
      };
      try {
        assert.throws(construct, `${label}: expected constructor to throw`);
      } finally {
        DatabaseSync.prototype.prepare = origPrepare;
        DatabaseSync.prototype.exec = origExec;
      }
      assert.ok(seen.size > 0, `${label}: expected openWalDatabase to open a DatabaseSync handle`);
      for (const db of seen) {
        assert.equal(db.isOpen, false, `${label}: failed constructor leaked an open DatabaseSync handle`);
      }
      const checkDb = new DatabaseSync(dbPath);
      try {
        const res = checkDb.prepare('PRAGMA wal_checkpoint(TRUNCATE)').get() as { busy: number };
        assert.equal(res.busy, 0, `${label}: expected WAL checkpoint truncate with zero active locks`);
      } finally {
        checkDb.close();
      }
    };

    // 1. AvaQuery: broken q_blocks schema causes statement preparation to fail after openWalDatabase.
    const badQueryPath = join(dir, 'bad-query.sqlite');
    {
      const setup = openWalDatabase(badQueryPath);
      setup.exec('CREATE TABLE q_blocks (corrupted TEXT PRIMARY KEY)');
      setup.close();
    }
    assertClosedAndCheckpointable('AvaQuery (bad schema)', badQueryPath, () => new AvaQuery({
      client: dummyClient,
      databasePath: badQueryPath,
      sources: { kernel: { address: addresses.kernel, abi: avaAbis.kernel } },
    }));

    // 2. AvaTransactions: corrupted JSON in t_meta context causes this.context() to throw after openWalDatabase.
    const badTxPath = join(dir, 'bad-tx.sqlite');
    {
      const setup = openWalDatabase(badTxPath, { synchronous: 'FULL' });
      setup.exec("CREATE TABLE t_meta (id TEXT PRIMARY KEY, value TEXT NOT NULL); INSERT INTO t_meta VALUES ('context', '{not-json');");
      setup.close();
    }
    assertClosedAndCheckpointable('AvaTransactions (corrupted metadata)', badTxPath, () => new AvaTransactions({
      client: dummyClient,
      databasePath: badTxPath,
      allowedTargets: [addresses.requests],
    }));

    // 3. AvaOffchainStore: invalid o_receipts schema causes index creation to throw after openWalDatabase.
    const badOffchainPath = join(dir, 'bad-offchain.sqlite');
    {
      const setup = openWalDatabase(badOffchainPath, { synchronous: 'FULL' });
      setup.exec('CREATE TABLE o_receipts (corrupted TEXT PRIMARY KEY)');
      setup.close();
    }
    assertClosedAndCheckpointable('AvaOffchainStore (bad schema)', badOffchainPath, () => new AvaOffchainStore({
      client: dummyClient,
      databasePath: badOffchainPath,
      chainId: 31337,
      authorityMatrixAddress: addresses.authority,
      anchorAddress: anchorAddr,
    }));
  });

describe('off-chain reconciliation, post-submit revocation, and reorg recovery', { concurrency: 4 }, () => {
  test('AvaQuery.iterateSourceEvents matches sourceEvents and AvaOffchainStore.reconcileEvents consumes single-pass iterables', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ava-stream-reconcile-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const { addresses, anchorAddr, links } = makeAddresses();
    const databasePath = join(dir, 'shared.sqlite');

    const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };
    const signed1 = await signOffchainReceipt(SIGNER, domain, makeReceipt('stream-1'));
    const signed2 = await signOffchainReceipt(SIGNER, domain, makeReceipt('stream-2'));

    const blocks = [0n, 1n, 2n, 3n].map(n => ({
      number: n,
      hash: `0x${(n + 1n).toString(16).padStart(64, '0')}` as Hex,
      parentHash: n === 0n ? zeroHash : (`0x${n.toString(16).padStart(64, '0')}` as Hex),
      logsBloom: ZERO_BLOOM,
      timestamp: 1_700_000_000n + n,
    }));

    const batchAnchoredEv = offchainAnchorAbi.find(i => i.type === 'event' && i.name === 'OffchainBatchAnchored')!;
    const materializedEv = offchainAnchorAbi.find(i => i.type === 'event' && i.name === 'OffchainReceiptMaterialized')!;
    const revokedEv = offchainAnchorAbi.find(i => i.type === 'event' && i.name === 'OffchainReceiptRevoked')!;

    const logsByBlockHash = new Map<string, unknown[]>();
    const client = {
      getChainId: async () => 31337,
      getBlockNumber: async () => 3n,
      getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) =>
        blocks[Number(args.blockTag === 'latest' ? 3n : (args.blockNumber ?? 3n))]!,
      getCode: async ({ address }: { address: Address }) =>
        address.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6001',
      getLogs: async (args: { blockHash?: Hex }) =>
        args.blockHash ? (logsByBlockHash.get(args.blockHash.toLowerCase()) ?? []) : [],
      readContract: async ({ functionName }: { functionName: string }) => {
        if (functionName in links) return links[functionName];
        if (functionName === 'isAuthorisedSubject') return true;
        if (functionName === 'isReceiptRevoked') return false;
        if (functionName === 'materializedIdByDigest') return 0n;
        if (functionName === 'requireActiveSubjectReference') return undefined;
        if (functionName === 'getVerifiedPackageContext') {
          return {
            packageId: 1n,
            appId: APP_ID,
            workflowKey: WORKFLOW_KEY,
            version: 1n,
            compatibilityKey: zeroHash,
            authorityId: AUTHORITY_ID,
          };
        }
        throw new Error(`Unexpected readContract: ${functionName}`);
      },
      call: makeCallHandler(links, false, functionName => client.readContract({ functionName } as never)),
    } as unknown as PublicClient;

    const store = new AvaOffchainStore({
      client,
      databasePath,
      chainId: 31337,
      authorityMatrixAddress: addresses.authority,
      identityRegistryAddress: addresses.identities,
      rulePackageRegistryAddress: addresses.packages,
      anchorAddress: anchorAddr,
    });
    const query = new AvaQuery({
      client,
      databasePath,
      sources: { offchainAnchor: { address: anchorAddr, abi: offchainAnchorAbi } },
    });

    try {
      await store.submit(signed1);
      await store.submit(signed2);
      const batch = store.prepareBatch({
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId: 1n,
        roleKey: ROLE_SIGNER,
        authorityId: AUTHORITY_ID,
      });

      logsByBlockHash.set(blocks[1]!.hash.toLowerCase(), [{
        address: anchorAddr,
        topics: encodeEventTopics({
          abi: [batchAnchoredEv],
          eventName: 'OffchainBatchAnchored',
          args: { batchId: 9n, appId: APP_ID, workflowKey: WORKFLOW_KEY },
        }),
        data: encodeAbiParameters(
          [{ type: 'uint256' }, { type: 'bytes32' }, { type: 'uint32' }, { type: 'address' }],
          [1n, batch.merkleRoot, 2, SIGNER.address],
        ),
        blockNumber: 1n,
        blockHash: blocks[1]!.hash,
        transactionHash: `0x${'a1'.repeat(32)}` as Hex,
        transactionIndex: 0,
        logIndex: 0,
        removed: false,
      }]);
      logsByBlockHash.set(blocks[2]!.hash.toLowerCase(), [{
        address: anchorAddr,
        topics: encodeEventTopics({
          abi: [materializedEv],
          eventName: 'OffchainReceiptMaterialized',
          args: { materializedId: 77n, batchId: 9n, appId: APP_ID },
        }),
        data: encodeAbiParameters(
          [{ type: 'bytes32' }, { type: 'address' }, { type: 'address' }],
          [signed1.digest, SIGNER.address, SIGNER.address],
        ),
        blockNumber: 2n,
        blockHash: blocks[2]!.hash,
        transactionHash: `0x${'a2'.repeat(32)}` as Hex,
        transactionIndex: 0,
        logIndex: 0,
        removed: false,
      }]);
      logsByBlockHash.set(blocks[3]!.hash.toLowerCase(), [{
        address: anchorAddr,
        topics: encodeEventTopics({
          abi: [revokedEv],
          eventName: 'OffchainReceiptRevoked',
          args: { receiptDigest: signed2.digest, appId: APP_ID, actor: SIGNER.address },
        }),
        data: encodeAbiParameters([{ type: 'bytes32' }], [zeroHash]),
        blockNumber: 3n,
        blockHash: blocks[3]!.hash,
        transactionHash: `0x${'a3'.repeat(32)}` as Hex,
        transactionIndex: 0,
        logIndex: 0,
        removed: false,
      }]);

      await query.sync();

      // iterateSourceEvents matches sourceEvents across both full scan and fromBlock scan.
      assert.throws(() => query.iterateSourceEvents('offchainAnchor', -1n), /nonnegative/);
      const allExpected = query.sourceEvents('offchainAnchor');
      assert.equal(allExpected.length, 3);
      assert.deepEqual([...query.iterateSourceEvents('offchainAnchor')], allExpected);
      assert.deepEqual([...query.iterateSourceEvents('offchainAnchor', 2n)], query.sourceEvents('offchainAnchor', 2n));

      // Interleaved iterateSourceEvents and sourceEvents scans use isolated SQLite cursors without corrupting or truncating each other.
      const interA = query.iterateSourceEvents('offchainAnchor');
      const interB = query.iterateSourceEvents('offchainAnchor', 2n);
      const a0 = interA.next();
      assert.equal(a0.done, false);
      assert.deepEqual(query.sourceEvents('otherSource'), []);
      const b0 = interB.next();
      assert.equal(b0.done, false);
      const aRest = [...interA];
      const bRest = [...interB];
      assert.deepEqual([a0.value, ...aRest], allExpected);
      assert.deepEqual([b0.value, ...bRest], allExpected.slice(1));

      // Empty single-pass generator is accepted cleanly (both no-op and checkpointed).
      let emptySteps = 0;
      const emptyGen = (function* () { emptySteps += 1; })();
      store.reconcileEvents(emptyGen, { fullReset: false });
      assert.equal(emptySteps, 1);
      assert.equal(store.getBatch(batch.batchId)?.status, 'prepared');

      // Non-empty single-pass generator from liveQuery.iterateSourceEvents reconciles fullReset cleanly on shared WAL DB.
      store.reconcileEvents(query.iterateSourceEvents('offchainAnchor'), {
        fullReset: true,
        checkpoint: { block: 3n, hash: blocks[3]!.hash },
      });
      assert.equal(store.getBatch(batch.batchId)?.status, 'anchored');
      assert.equal(store.getBatch(batch.batchId)?.chainBatchId, '9');
      assert.equal(store.get(signed1.digest)?.substrate, 'materialized');
      assert.equal(store.get(signed2.digest)?.substrate, 'revoked');
      assert.deepEqual(store.getReconcileCheckpoint(), { block: 3n, hash: blocks[3]!.hash });

      // Single-pass non-empty generator also works without fullReset or checkpoint (lazy txn path).
      store.reconcileEvents([], { fullReset: true, checkpoint: null });
      assert.equal(store.get(signed1.digest)?.substrate, 'batched-receipt');
      const oneShot = (function* () {
        yield* allExpected;
      })();
      store.reconcileEvents(oneShot, { fullReset: false });
      assert.equal(store.getBatch(batch.batchId)?.status, 'anchored');
      assert.equal(store.get(signed1.digest)?.substrate, 'materialized');
      assert.equal(store.get(signed2.digest)?.substrate, 'revoked');

      // Direct reconcileEvents with checkpoint/fullReset closes an already-started SQLite iterator if BEGIN IMMEDIATE fails.
      const startedIter = query.iterateSourceEvents('offchainAnchor');
      let returnCalls = 0;
      const origReturn = startedIter.return!.bind(startedIter);
      startedIter.return = (...args: [] | [undefined]) => {
        returnCalls += 1;
        return origReturn(...args);
      };
      const peeked = startedIter.next();
      assert.equal(peeked.done, false);
      const storeDb = (store as unknown as { db: DatabaseSync }).db;
      const origStoreExec = storeDb.exec.bind(storeDb);
      storeDb.exec = ((sql: string) => {
        if (sql === 'BEGIN IMMEDIATE') throw new Error('SQLITE_BUSY_SIMULATED');
        return origStoreExec(sql);
      }) as DatabaseSync['exec'];
      try {
        assert.throws(
          () => store.reconcileEvents(startedIter, { fullReset: false, checkpoint: { block: 3n, hash: blocks[3]!.hash } }),
          /SQLITE_BUSY_SIMULATED/,
        );
      } finally {
        storeDb.exec = origStoreExec;
      }
      assert.equal(returnCalls, 1);
      const cpDirect = (query as unknown as { db: DatabaseSync }).db.prepare('PRAGMA wal_checkpoint(TRUNCATE)').get() as { busy: number };
      assert.equal(cpDirect.busy, 0, 'direct reconcileEvents failure must close iterator so WAL truncate is unblocked');

      // When iter.return() also throws during unwind, reconcileEvents preserves the original error per ES IteratorClose.
      let throwingReturnCalls = 0;
      const throwingIter: IterableIterator<typeof allExpected[number]> = {
        [Symbol.iterator]() { return this; },
        next() { return { value: allExpected[0]!, done: false }; },
        return() {
          throwingReturnCalls += 1;
          throw new Error('CLOSE_FAILURE_MUST_NOT_MASK');
        },
      };
      storeDb.exec = ((sql: string) => {
        if (sql === 'BEGIN IMMEDIATE') throw new Error('ORIGINAL_TXN_FAILURE');
        return origStoreExec(sql);
      }) as DatabaseSync['exec'];
      try {
        assert.throws(
          () => store.reconcileEvents(throwingIter, { fullReset: false, checkpoint: { block: 3n, hash: blocks[3]!.hash } }),
          /ORIGINAL_TXN_FAILURE/,
        );
      } finally {
        storeDb.exec = origStoreExec;
      }
      assert.equal(throwingReturnCalls, 1);
    } finally {
      query.close();
      store.close();
    }

    // End-to-end buildAvaService !isFinal peek path closes liveQuery's SQLite iterator even when reconcileEvents throws before stepping prependEvent.
    const svcDbPath = join(dir, 'svc-peek-cleanup.sqlite');
    let headBlock = 1n;
    const svcLogs = new Map<string, unknown[]>([
      [blocks[1]!.hash.toLowerCase(), [{
        address: anchorAddr,
        topics: encodeEventTopics({
          abi: [batchAnchoredEv],
          eventName: 'OffchainBatchAnchored',
          args: { batchId: 9n, appId: APP_ID, workflowKey: WORKFLOW_KEY },
        }),
        data: encodeAbiParameters(
          [{ type: 'uint256' }, { type: 'bytes32' }, { type: 'uint32' }, { type: 'address' }],
          [1n, keccak256(toHex('batch-root-1')), 1, SIGNER.address],
        ),
        blockNumber: 1n,
        blockHash: blocks[1]!.hash,
        transactionHash: `0x${'b1'.repeat(32)}` as Hex,
        transactionIndex: 0,
        logIndex: 0,
        removed: false,
      }]],
      [blocks[2]!.hash.toLowerCase(), [{
        address: anchorAddr,
        topics: encodeEventTopics({
          abi: [materializedEv],
          eventName: 'OffchainReceiptMaterialized',
          args: { materializedId: 77n, batchId: 9n, appId: APP_ID },
        }),
        data: encodeAbiParameters(
          [{ type: 'bytes32' }, { type: 'address' }, { type: 'address' }],
          [signed1.digest, SIGNER.address, SIGNER.address],
        ),
        blockNumber: 2n,
        blockHash: blocks[2]!.hash,
        transactionHash: `0x${'b2'.repeat(32)}` as Hex,
        transactionIndex: 0,
        logIndex: 0,
        removed: false,
      }]],
    ]);
    const svcClient = {
      ...client,
      getBlockNumber: async () => headBlock,
      getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) =>
        blocks[Number(args.blockTag === 'latest' ? headBlock : (args.blockNumber ?? headBlock))]!,
      getLogs: async (args: { blockHash?: Hex }) =>
        args.blockHash ? (svcLogs.get(args.blockHash.toLowerCase()) ?? []) : [],
    } as unknown as PublicClient;
    const sdk = new AvaSdk({ chainId: 31337, addresses });
    const service = await buildAvaService({
      sdk,
      client: svcClient,
      databasePath: svcDbPath,
      token: TOKEN,
      enableOffchainReceipts: true,
      offchainAnchorAddress: anchorAddr,
      readFreshness: 'cached',
    });
    try {
      await service.sync();
      headBlock = 2n;
      let failOnce = true;
      const serviceQueryDb = (service.query as unknown as { db: DatabaseSync }).db;
      const offchainDb = (service.offchainStore as unknown as { db: DatabaseSync }).db;
      const origOffchainExec = offchainDb.exec.bind(offchainDb);
      offchainDb.exec = ((sql: string) => {
        if (failOnce && sql === 'BEGIN IMMEDIATE') {
          failOnce = false;
          throw new Error('SQLITE_BUSY_PEEK_SIMULATED');
        }
        return origOffchainExec(sql);
      }) as DatabaseSync['exec'];
      try {
        await assert.rejects(() => service.sync(), /SQLITE_BUSY_PEEK_SIMULATED/);
      } finally {
        offchainDb.exec = origOffchainExec;
      }
      assert.equal(failOnce, false);
      const cpAfterPeekThrow = serviceQueryDb.prepare('PRAGMA wal_checkpoint(TRUNCATE)').get() as { busy: number };
      assert.equal(cpAfterPeekThrow.busy, 0, 'server !isFinal peek path must close SQLite iterator on reconcileEvents throw');
      // Subsequent sync recovers cleanly and reconciles block 2.
      await service.sync();
      assert.deepEqual(service.offchainStore?.getReconcileCheckpoint(), { block: 2n, hash: blocks[2]!.hash });
    } finally {
      await service.app.close();
    }
  });

  test('post-submit revocation applied after an onQueryCommitted failure resets cleanly on subsequent reorg', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-post-submit-reorg-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const { addresses, anchorAddr, links } = makeAddresses();
    const databasePath = join(dir, 'service.sqlite');
    const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };
    const signed = await signOffchainReceipt(SIGNER, domain, makeReceipt('post-submit-reorg-1'));
    const revokedEv = offchainAnchorAbi.find(i => i.type === 'event' && i.name === 'OffchainReceiptRevoked')!;

    const block0 = { number: 0n, hash: `0x${'01'.padStart(64, '0')}` as Hex, parentHash: zeroHash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_000n };
    const block1 = { number: 1n, hash: `0x${'02'.padStart(64, '0')}` as Hex, parentHash: block0.hash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_001n };
    const block2A = { number: 2n, hash: keccak256(toHex('post-submit-fork-A:2')), parentHash: block1.hash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_002n };
    const block2B = { number: 2n, hash: keccak256(toHex('post-submit-fork-B:2')), parentHash: block1.hash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_002n };

    let head = 1n;
    let activeBlock2 = block2A;
    let submitBlock = block1;
    const revokeLog = {
      address: anchorAddr,
      topics: encodeEventTopics({
        abi: [revokedEv],
        eventName: 'OffchainReceiptRevoked',
        args: { receiptDigest: signed.digest, appId: APP_ID, actor: SIGNER.address },
      }),
      data: encodeAbiParameters([{ type: 'bytes32' }], [zeroHash]),
      blockNumber: 2n,
      blockHash: block2A.hash,
      transactionHash: `0x${'c2'.repeat(32)}` as Hex,
      transactionIndex: 0,
      logIndex: 0,
      removed: false,
    };

    const client = {
      getChainId: async () => 31337,
      getBlockNumber: async () => head,
      getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) => {
        if (args.blockTag === 'latest') return submitBlock;
        const n = args.blockNumber ?? head;
        if (n === 0n) return block0;
        if (n === 1n) return block1;
        return activeBlock2;
      },
      getCode: async ({ address }: { address: Address }) =>
        address.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6001',
      getLogs: async (args: { blockHash?: Hex }) =>
        args.blockHash?.toLowerCase() === block2A.hash.toLowerCase() ? [revokeLog] : [],
      readContract: async ({ functionName }: { functionName: string }) => {
        if (functionName in links) return links[functionName];
        if (functionName === 'isAuthorisedSubject') return true;
        if (functionName === 'isReceiptRevoked') return false;
        if (functionName === 'materializedIdByDigest') return 0n;
        if (functionName === 'requireActiveSubjectReference') return undefined;
        if (functionName === 'getVerifiedPackageContext') {
          return { packageId: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY, version: 1n, compatibilityKey: zeroHash, authorityId: AUTHORITY_ID };
        }
        throw new Error(`Unexpected readContract: ${functionName}`);
      },
      call: makeCallHandler(links, false, functionName => client.readContract({ functionName } as never)),
    } as unknown as PublicClient;

    const service = await buildAvaService({
      sdk: new AvaSdk({ chainId: 31337, addresses }),
      client,
      databasePath,
      token: TOKEN,
      enableOffchainReceipts: true,
      offchainAnchorAddress: anchorAddr,
      readFreshness: 'cached',
    });
    try {
      // Index block 2A with a revocation, but fail the off-chain reconcile commit hook so lastOffchainAnchorBlock stays at 1.
      head = 2n;
      const offchainDb = (service.offchainStore as unknown as { db: DatabaseSync }).db;
      const origExec = offchainDb.exec.bind(offchainDb);
      let failReconcileOnce = true;
      offchainDb.exec = ((sql: string) => {
        if (failReconcileOnce && sql === 'BEGIN IMMEDIATE') {
          failReconcileOnce = false;
          throw new Error('SQLITE_BUSY_RECONCILE');
        }
        return origExec(sql);
      }) as DatabaseSync['exec'];
      try {
        await assert.rejects(() => service.sync(), /SQLITE_BUSY_RECONCILE/);
      } finally {
        offchainDb.exec = origExec;
      }
      assert.equal(failReconcileOnce, false);

      // Submit the receipt verified at block 1; post-submit catch-up reads block 2A's revocation and marks it revoked.
      submitBlock = block1;
      const submittedRes = await service.app.inject({
        method: 'POST',
        url: '/v1/offchain/receipts',
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
        payload: toReceiptPayload(signed),
      });
      assert.equal(submittedRes.statusCode, 200);
      assert.equal((submittedRes.json() as { substrate: string }).substrate, 'revoked');
      assert.equal(service.offchainStore?.getReconcileCheckpoint(), undefined, 'unanchored post-submit apply must clear persisted checkpoint');

      // Now block 2A reorgs to block 2B (no revocation). The next sync must force a full reset and restore 'signed-receipt'.
      activeBlock2 = block2B;
      submitBlock = block2B;
      await service.sync();
      assert.equal(service.offchainStore?.get(signed.digest)?.substrate, 'signed-receipt');
    } finally {
      await service.app.close();
    }
  });

  test('post-submit revocation clears persisted checkpoint across restart into reorg or empty index', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-restart-reorg-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const { addresses, anchorAddr, links } = makeAddresses();
    const databasePath = join(dir, 'service.sqlite');
    const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };
    const signed = await signOffchainReceipt(SIGNER, domain, makeReceipt('restart-reorg-1'));
    const revokedEv = offchainAnchorAbi.find(i => i.type === 'event' && i.name === 'OffchainReceiptRevoked')!;

    const block0 = { number: 0n, hash: `0x${'01'.padStart(64, '0')}` as Hex, parentHash: zeroHash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_000n };
    const block1 = { number: 1n, hash: `0x${'02'.padStart(64, '0')}` as Hex, parentHash: block0.hash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_001n };
    const block2A = { number: 2n, hash: keccak256(toHex('restart-fork-A:2')), parentHash: block1.hash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_002n };
    const block2B = { number: 2n, hash: keccak256(toHex('restart-fork-B:2')), parentHash: block1.hash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_002n };
    const revokeLog = {
      address: anchorAddr,
      topics: encodeEventTopics({
        abi: [revokedEv],
        eventName: 'OffchainReceiptRevoked',
        args: { receiptDigest: signed.digest, appId: APP_ID, actor: SIGNER.address },
      }),
      data: encodeAbiParameters([{ type: 'bytes32' }], [zeroHash]),
      blockNumber: 2n,
      blockHash: block2A.hash,
      transactionHash: `0x${'d2'.repeat(32)}` as Hex,
      transactionIndex: 0,
      logIndex: 0,
      removed: false,
    };

    let head = 1n;
    let activeBlock2 = block2A;
    let submitBlock = block1;
    const makeClient = () => {
      const client = {
        getChainId: async () => 31337,
        getBlockNumber: async () => head,
        getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) => {
          if (args.blockTag === 'latest') return submitBlock;
          const n = args.blockNumber ?? head;
          if (n === 0n) return block0;
          if (n === 1n) return block1;
          return activeBlock2;
        },
        getCode: async ({ address }: { address: Address }) =>
          address.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6001',
        getLogs: async (args: { blockHash?: Hex }) =>
          args.blockHash?.toLowerCase() === block2A.hash.toLowerCase() ? [revokeLog] : [],
        readContract: async ({ functionName }: { functionName: string }) => {
          if (functionName in links) return links[functionName];
          if (functionName === 'isAuthorisedSubject') return true;
          if (functionName === 'isReceiptRevoked') return false;
          if (functionName === 'materializedIdByDigest') return 0n;
          if (functionName === 'requireActiveSubjectReference') return undefined;
          if (functionName === 'getVerifiedPackageContext') {
            return { packageId: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY, version: 1n, compatibilityKey: zeroHash, authorityId: AUTHORITY_ID };
          }
          throw new Error(`Unexpected readContract: ${functionName}`);
        },
        call: makeCallHandler(links, false, functionName => client.readContract({ functionName } as never)),
      } as unknown as PublicClient;
      return client;
    };

    const failNextBeginImmediate = (svc: Awaited<ReturnType<typeof buildAvaService>>) => {
      const offchainDb = (svc.offchainStore as unknown as { db: DatabaseSync }).db;
      const origExec = offchainDb.exec.bind(offchainDb);
      let armed = true;
      offchainDb.exec = ((sql: string) => {
        if (armed && sql === 'BEGIN IMMEDIATE') {
          armed = false;
          throw new Error('SQLITE_BUSY_RESTART');
        }
        return origExec(sql);
      }) as DatabaseSync['exec'];
      return () => { offchainDb.exec = origExec; };
    };

    const first = await buildAvaService({
      sdk: new AvaSdk({ chainId: 31337, addresses }),
      client: makeClient(),
      databasePath,
      token: TOKEN,
      enableOffchainReceipts: true,
      offchainAnchorAddress: anchorAddr,
      readFreshness: 'cached',
    });
    try {
      head = 2n;
      const restore = failNextBeginImmediate(first);
      try {
        await assert.rejects(() => first.sync(), /SQLITE_BUSY_RESTART/);
      } finally {
        restore();
      }
      submitBlock = block1;
      const res = await first.app.inject({
        method: 'POST',
        url: '/v1/offchain/receipts',
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
        payload: toReceiptPayload(signed),
      });
      assert.equal(res.statusCode, 200);
      assert.equal((res.json() as { substrate: string }).substrate, 'revoked');
      assert.equal(first.offchainStore?.getReconcileCheckpoint(), undefined);
    } finally {
      await first.app.close();
    }

    // Restart after block 2A reorgs to block 2B: startup sync must reset o_receipts to 'signed-receipt'.
    activeBlock2 = block2B;
    submitBlock = block2B;
    const restartedReorg = await buildAvaService({
      sdk: new AvaSdk({ chainId: 31337, addresses }),
      client: makeClient(),
      databasePath,
      token: TOKEN,
      enableOffchainReceipts: true,
      offchainAnchorAddress: anchorAddr,
      readFreshness: 'cached',
    });
    try {
      assert.equal(restartedReorg.offchainStore?.get(signed.digest)?.substrate, 'signed-receipt');
    } finally {
      await restartedReorg.app.close();
    }

    // Restart-into-empty check: write stale revocation with cleared checkpoint, reopen with target < 0 (empty index).
    const emptyDbPath = join(dir, 'empty-restart.sqlite');
    const emptyFirst = await buildAvaService({
      sdk: new AvaSdk({ chainId: 31337, addresses }),
      client: makeClient(),
      databasePath: emptyDbPath,
      token: TOKEN,
      enableOffchainReceipts: true,
      offchainAnchorAddress: anchorAddr,
      readFreshness: 'cached',
      confirmations: 2,
    });
    try {
      await emptyFirst.offchainStore!.submit(signed);
      emptyFirst.offchainStore!.reconcileEvents([
        {
          source: 'offchainAnchor',
          address: anchorAddr,
          event: 'OffchainReceiptRevoked',
          args: { receiptDigest: signed.digest, appId: APP_ID, actor: SIGNER.address },
          blockNumber: '2',
          blockHash: block2A.hash,
          parentHash: block1.hash,
          transactionHash: revokeLog.transactionHash,
          logIndex: 0,
        },
      ], { fullReset: false, checkpoint: null });
      assert.equal(emptyFirst.offchainStore?.get(signed.digest)?.substrate, 'revoked');
      assert.equal(emptyFirst.offchainStore?.getReconcileCheckpoint(), undefined);
    } finally {
      await emptyFirst.app.close();
    }
    head = 0n;
    const emptyRestart = await buildAvaService({
      sdk: new AvaSdk({ chainId: 31337, addresses }),
      client: makeClient(),
      databasePath: emptyDbPath,
      token: TOKEN,
      enableOffchainReceipts: true,
      offchainAnchorAddress: anchorAddr,
      readFreshness: 'cached',
      confirmations: 2,
    });
    try {
      assert.equal(emptyRestart.query.health().indexedBlock, undefined);
      assert.equal(emptyRestart.offchainStore?.get(signed.digest)?.substrate, 'signed-receipt');
    } finally {
      await emptyRestart.app.close();
    }
  });

  test('in-process A-B-A reorg invalidates non-canonical anchor when post-submit catch-up applies lower-height revocation', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-aba-reorg-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const { addresses, anchorAddr, links } = makeAddresses();
    const databasePath = join(dir, 'service.sqlite');
    const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };
    const signed = await signOffchainReceipt(SIGNER, domain, makeReceipt('aba-reorg-1'));
    const revokedEv = offchainAnchorAbi.find(i => i.type === 'event' && i.name === 'OffchainReceiptRevoked')!;

    const block0 = { number: 0n, hash: `0x${'01'.padStart(64, '0')}` as Hex, parentHash: zeroHash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_000n };
    const block1 = { number: 1n, hash: `0x${'02'.padStart(64, '0')}` as Hex, parentHash: block0.hash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_001n };
    const block2A = { number: 2n, hash: keccak256(toHex('aba-fork-A:2')), parentHash: block1.hash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_002n };
    const block3A = { number: 3n, hash: keccak256(toHex('aba-fork-A:3')), parentHash: block2A.hash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_003n };
    const block2B = { number: 2n, hash: keccak256(toHex('aba-fork-B:2')), parentHash: block1.hash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_002n };
    const revokeIn2B = {
      address: anchorAddr,
      topics: encodeEventTopics({
        abi: [revokedEv],
        eventName: 'OffchainReceiptRevoked',
        args: { receiptDigest: signed.digest, appId: APP_ID, actor: SIGNER.address },
      }),
      data: encodeAbiParameters([{ type: 'bytes32' }], [zeroHash]),
      blockNumber: 2n,
      blockHash: block2B.hash,
      transactionHash: `0x${'e2'.repeat(32)}` as Hex,
      transactionIndex: 0,
      logIndex: 0,
      removed: false,
    };

    let head = 3n;
    let activeFork: 'A' | 'B' = 'A';
    let submitBlock = block1;
    const client = {
      getChainId: async () => 31337,
      getBlockNumber: async () => head,
      getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) => {
        if (args.blockTag === 'latest') return submitBlock;
        const n = args.blockNumber ?? head;
        if (n === 0n) return block0;
        if (n === 1n) return block1;
        if (n === 2n) return activeFork === 'A' ? block2A : block2B;
        return block3A;
      },
      getCode: async ({ address }: { address: Address }) =>
        address.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6001',
      getLogs: async (args: { blockHash?: Hex }) =>
        args.blockHash?.toLowerCase() === block2B.hash.toLowerCase() ? [revokeIn2B] : [],
      readContract: async ({ functionName }: { functionName: string }) => {
        if (functionName in links) return links[functionName];
        if (functionName === 'isAuthorisedSubject') return true;
        if (functionName === 'isReceiptRevoked') return false;
        if (functionName === 'materializedIdByDigest') return 0n;
        if (functionName === 'requireActiveSubjectReference') return undefined;
        if (functionName === 'getVerifiedPackageContext') {
          return { packageId: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY, version: 1n, compatibilityKey: zeroHash, authorityId: AUTHORITY_ID };
        }
        throw new Error(`Unexpected readContract: ${functionName}`);
      },
      call: makeCallHandler(links, false, functionName => client.readContract({ functionName } as never)),
    } as unknown as PublicClient;

    const service = await buildAvaService({
      sdk: new AvaSdk({ chainId: 31337, addresses }),
      client,
      databasePath,
      token: TOKEN,
      enableOffchainReceipts: true,
      offchainAnchorAddress: anchorAddr,
      readFreshness: 'cached',
    });
    try {
      assert.deepEqual(service.offchainStore?.getReconcileCheckpoint(), { block: 3n, hash: block3A.hash });

      // Reorg to 0->1->2B and fail reconcile on both rollback(1) and indexing(2B), keeping anchor at 3A.
      activeFork = 'B';
      head = 2n;
      const offchainDb = (service.offchainStore as unknown as { db: DatabaseSync }).db;
      const origExec = offchainDb.exec.bind(offchainDb);
      let failRemaining = 2;
      offchainDb.exec = ((sql: string) => {
        if (failRemaining > 0 && sql === 'BEGIN IMMEDIATE') {
          failRemaining -= 1;
          throw new Error('SQLITE_BUSY_ABA');
        }
        return origExec(sql);
      }) as DatabaseSync['exec'];
      try {
        await assert.rejects(() => service.sync(), /SQLITE_BUSY_ABA/);
      } finally {
        offchainDb.exec = origExec;
      }
      // Retry so 2B commits to q_blocks/q_events while reconcile fails again on 2B.
      failRemaining = 1;
      offchainDb.exec = ((sql: string) => {
        if (failRemaining > 0 && sql === 'BEGIN IMMEDIATE') {
          failRemaining -= 1;
          throw new Error('SQLITE_BUSY_ABA_2B');
        }
        return origExec(sql);
      }) as DatabaseSync['exec'];
      try {
        await assert.rejects(() => service.sync(), /SQLITE_BUSY_ABA_2B/);
      } finally {
        offchainDb.exec = origExec;
      }
      assert.deepEqual(service.offchainStore?.getReconcileCheckpoint(), { block: 3n, hash: block3A.hash });

      // Post-submit catch-up applies 2B's revocation (2n <= 3n while anchor 3A is no longer canonical).
      submitBlock = block1;
      const res = await service.app.inject({
        method: 'POST',
        url: '/v1/offchain/receipts',
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
        payload: toReceiptPayload(signed),
      });
      assert.equal(res.statusCode, 200);
      assert.equal((res.json() as { substrate: string }).substrate, 'revoked');
      assert.equal(service.offchainStore?.getReconcileCheckpoint(), undefined);

      // Reorg back to 0->1->2A->3A; even if rollback onCommitted(1) fails and next sync batch-indexes 2A+3A,
      // the next reconcile must force a full reset and restore 'signed-receipt'.
      activeFork = 'A';
      head = 3n;
      submitBlock = block3A;
      failRemaining = 1;
      offchainDb.exec = ((sql: string) => {
        if (failRemaining > 0 && sql === 'BEGIN IMMEDIATE') {
          failRemaining -= 1;
          throw new Error('SQLITE_BUSY_ABA_ROLLBACK');
        }
        return origExec(sql);
      }) as DatabaseSync['exec'];
      try {
        await assert.rejects(() => service.sync(), /SQLITE_BUSY_ABA_ROLLBACK/);
      } finally {
        offchainDb.exec = origExec;
      }
      await service.sync();
      assert.equal(service.offchainStore?.get(signed.digest)?.substrate, 'signed-receipt');
      assert.deepEqual(service.offchainStore?.getReconcileCheckpoint(), { block: 3n, hash: block3A.hash });
    } finally {
      await service.app.close();
    }
  });

  test('POST /v1/offchain/receipts catches lower-height fork revocation when indexedBlock < verifiedAt.blockNumber and refreshes stale orphaned verified_block_hash', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-reorg-race-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const { addresses, anchorAddr, links } = makeAddresses();
    const databasePath = join(dir, 'service.sqlite');
    const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };
    const signed = await signOffchainReceipt(SIGNER, domain, makeReceipt('lower-height-reorg'));
    const revokedEv = offchainAnchorAbi.find(i => i.type === 'event' && i.name === 'OffchainReceiptRevoked')!;

    const block0 = { number: 0n, hash: `0x${'01'.padStart(64, '0')}` as Hex, parentHash: zeroHash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_000n };
    const block1 = { number: 1n, hash: `0x${'02'.padStart(64, '0')}` as Hex, parentHash: block0.hash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_001n };
    const block2A = { number: 2n, hash: keccak256(toHex('fork-A:2')), parentHash: block1.hash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_002n };
    const block3A = { number: 3n, hash: keccak256(toHex('fork-A:3')), parentHash: block2A.hash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_003n };
    const block2B = { number: 2n, hash: keccak256(toHex('fork-B:2')), parentHash: block1.hash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_002n };
    const block3B = { number: 3n, hash: keccak256(toHex('fork-B:3')), parentHash: block2B.hash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_003n };

    const revokeAt2B = {
      address: anchorAddr,
      topics: encodeEventTopics({
        abi: [revokedEv],
        eventName: 'OffchainReceiptRevoked',
        args: { receiptDigest: signed.digest, appId: APP_ID, actor: SIGNER.address },
      }),
      data: encodeAbiParameters([{ type: 'bytes32' }], [zeroHash]),
      blockNumber: 2n,
      blockHash: block2B.hash,
      transactionHash: `0x${'f2'.repeat(32)}` as Hex,
      transactionIndex: 0,
      logIndex: 0,
      removed: false,
    };

    let activeFork: 'A' | 'B' = 'A';
    let head = 3n;
    let triggerConcurrentForkBSync = false;
    let getBlockNumberCalls = 0;
    let serviceRef: Awaited<ReturnType<typeof buildAvaService>> | undefined;

    const blockFor = (n: bigint) => {
      if (n === 0n) return block0;
      if (n === 1n) return block1;
      if (n === 2n) return activeFork === 'A' ? block2A : block2B;
      return activeFork === 'A' ? block3A : block3B;
    };

    const client = {
      getChainId: async () => 31337,
      getBlockNumber: async () => {
        getBlockNumberCalls += 1;
        return head;
      },
      getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) => {
        if (args.blockTag === 'latest') return blockFor(head);
        const n = args.blockNumber ?? head;
        const result = blockFor(n);
        // Right as store.submit's trailing confirmCanonicalSnapshot(3, H_3A) returns on Fork A,
        // simulate the chain reorging to Fork B (with OffchainReceiptRevoked at block 2B) and a
        // concurrent sync() advancing liveQuery + reconcile_checkpoint to (2, H_2B) before insert.
        if (triggerConcurrentForkBSync && n === 3n && activeFork === 'A') {
          triggerConcurrentForkBSync = false;
          activeFork = 'B';
          await serviceRef!.sync();
        }
        return result;
      },
      getCode: async ({ address }: { address: Address }) =>
        address.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6001',
      getLogs: async (args: { blockHash?: Hex }) =>
        args.blockHash?.toLowerCase() === block2B.hash.toLowerCase() ? [revokeAt2B] : [],
      readContract: async ({ functionName }: { functionName: string }) => {
        if (functionName in links) return links[functionName];
        if (functionName === 'isAuthorisedSubject') return true;
        if (functionName === 'isReceiptRevoked') return false;
        if (functionName === 'materializedIdByDigest') return 0n;
        if (functionName === 'requireActiveSubjectReference') return undefined;
        if (functionName === 'getVerifiedPackageContext') {
          return { packageId: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY, version: 1n, compatibilityKey: zeroHash, authorityId: AUTHORITY_ID };
        }
        throw new Error(`Unexpected readContract: ${functionName}`);
      },
      call: makeCallHandler(links, false, functionName => client.readContract({ functionName } as never)),
    } as unknown as PublicClient;

    const service = await buildAvaService({
      sdk: new AvaSdk({ chainId: 31337, addresses }),
      client,
      databasePath,
      token: TOKEN,
      confirmations: 2,
      enableOffchainReceipts: true,
      offchainAnchorAddress: anchorAddr,
      readFreshness: 'cached',
    });
    serviceRef = service;
    try {
      assert.equal(service.query.health().indexedBlock, '2');
      assert.equal(service.query.health().indexedBlockHash, block2A.hash);

      // Reproduce exact lower-height reorg race: store.submit verifies at (3, H_3A), concurrent sync reorgs liveQuery
      // + reconcile_checkpoint to (2, H_2B) with revocation at block 2B before o_receipts insert commits.
      triggerConcurrentForkBSync = true;
      const res = await service.app.inject({
        method: 'POST',
        url: '/v1/offchain/receipts',
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
        payload: toReceiptPayload(signed),
      });
      assert.equal(res.statusCode, 200, res.body);
      assert.equal((res.json() as { substrate: string }).substrate, 'revoked', 'lower-height fork revocation must not be lost');
      assert.equal(service.offchainStore?.get(signed.digest)?.substrate, 'revoked');

      // Subsequent syncs must preserve revoked status and receipt must not be batchable.
      await service.sync();
      assert.equal(service.offchainStore?.get(signed.digest)?.substrate, 'revoked');
      assert.throws(
        () => service.offchainStore!.prepareBatch({
          appId: APP_ID,
          workflowKey: WORKFLOW_KEY,
          packageId: 1n,
          roleKey: ROLE_SIGNER,
          authorityId: AUTHORITY_ID,
        }),
        OffchainReceiptValidationError,
      );

      // Idempotent re-submission after verified_block_hash was orphaned: after one refresh,
      // subsequent retries must not force unnecessary sync() calls.
      const callsBeforeRetry = getBlockNumberCalls;
      const retry1 = await service.app.inject({
        method: 'POST',
        url: '/v1/offchain/receipts',
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
        payload: toReceiptPayload(signed),
      });
      assert.equal(retry1.statusCode, 200);
      assert.equal((retry1.json() as { substrate: string }).substrate, 'revoked');
      const callsAfterRetry1 = getBlockNumberCalls;
      const retry2 = await service.app.inject({
        method: 'POST',
        url: '/v1/offchain/receipts',
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
        payload: toReceiptPayload(signed),
      });
      assert.equal(retry2.statusCode, 200);
      assert.equal((retry2.json() as { substrate: string }).substrate, 'revoked');
      assert.equal(
        getBlockNumberCalls,
        callsAfterRetry1,
        `idempotent retry must not force repeated sync() after orphaned verified_block_hash refresh (before=${callsBeforeRetry}, after1=${callsAfterRetry1}, after2=${getBlockNumberCalls})`,
      );
    } finally {
      await service.app.close();
    }
  });

  test('POST /v1/offchain/receipts respects AbortSignal during post-submit sync wait and forces full reconcile after abort', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-abort-sync-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const { addresses, anchorAddr, links } = makeAddresses();
    const databasePath = join(dir, 'service.sqlite');
    const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };
    const signed = await signOffchainReceipt(SIGNER, domain, makeReceipt('abort-during-sync'));
    const revokedEv = offchainAnchorAbi.find(i => i.type === 'event' && i.name === 'OffchainReceiptRevoked')!;

    const block0 = { number: 0n, hash: `0x${'01'.padStart(64, '0')}` as Hex, parentHash: zeroHash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_000n };
    const block1A = { number: 1n, hash: keccak256(toHex('abort-sync-A:1')), parentHash: block0.hash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_001n };
    const block1B = { number: 1n, hash: keccak256(toHex('abort-sync-B:1')), parentHash: block0.hash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_001n };
    const revokeAt1B = {
      address: anchorAddr,
      topics: encodeEventTopics({
        abi: [revokedEv],
        eventName: 'OffchainReceiptRevoked',
        args: { receiptDigest: signed.digest, appId: APP_ID, actor: SIGNER.address },
      }),
      data: encodeAbiParameters([{ type: 'bytes32' }], [zeroHash]),
      blockNumber: 1n,
      blockHash: block1B.hash,
      transactionHash: `0x${'f3'.repeat(32)}` as Hex,
      transactionIndex: 0,
      logIndex: 0,
      removed: false,
    };

    let reorged = false;
    let stallSync = false;
    let releaseSlowSync: (() => void) | undefined;
    let slowSyncStarted: (() => void) | undefined;
    const slowSyncEntered = new Promise<void>(r => { slowSyncStarted = r; });

    const client = {
      getChainId: async () => 31337,
      getBlockNumber: async () => {
        if (stallSync) {
          slowSyncStarted?.();
          await new Promise<void>(r => { releaseSlowSync = r; });
        }
        return 1n;
      },
      getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) => {
        if (args.blockTag === 'latest') return reorged ? block1B : block1A;
        if (args.blockNumber === 0n) return block0;
        return reorged ? block1B : block1A;
      },
      getCode: async ({ address }: { address: Address }) =>
        address.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6001',
      getLogs: async (args: { blockHash?: Hex }) =>
        args.blockHash?.toLowerCase() === block1B.hash.toLowerCase() ? [revokeAt1B] : [],
      readContract: async ({ functionName }: { functionName: string }) => {
        if (functionName in links) return links[functionName];
        if (functionName === 'isAuthorisedSubject') return true;
        if (functionName === 'isReceiptRevoked') return false;
        if (functionName === 'materializedIdByDigest') return 0n;
        if (functionName === 'requireActiveSubjectReference') return undefined;
        if (functionName === 'getVerifiedPackageContext') {
          return { packageId: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY, version: 1n, compatibilityKey: zeroHash, authorityId: AUTHORITY_ID };
        }
        throw new Error(`Unexpected readContract: ${functionName}`);
      },
      call: makeCallHandler(links, false, functionName => client.readContract({ functionName } as never)),
    } as unknown as PublicClient;

    const service = await buildAvaService({
      sdk: new AvaSdk({ chainId: 31337, addresses }),
      client,
      databasePath,
      token: TOKEN,
      recordQueryConcurrency: 1,
      recordQueryQueueLimit: 0,
      enableOffchainReceipts: true,
      offchainAnchorAddress: anchorAddr,
      readFreshness: 'cached',
    });
    await service.app.listen({ host: '127.0.0.1', port: 0 });
    try {
      reorged = true;
      stallSync = true;
      const ac = new AbortController();
      const firstReq = fetch(`${service.app.listeningOrigin}/v1/offchain/receipts`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${TOKEN}` },
        body: JSON.stringify(toReceiptPayload(signed)),
        signal: ac.signal,
      });
      await slowSyncEntered;
      // Disconnect client while post-submit sync is still blocked.
      ac.abort();
      await assert.rejects(() => firstReq);
      // Wait briefly for server disconnect handler to release the single recordQueryWork slot.
      let released = false;
      for (let i = 0; i < 40; i++) {
        const probe = await fetch(`${service.app.listeningOrigin}/v1/objects`, {
          headers: { authorization: `Bearer ${TOKEN}` },
        });
        if (probe.status !== 429) {
          released = true;
          break;
        }
        await new Promise(r => setTimeout(r, 25));
      }
      assert.equal(released, true, 'aborting POST /v1/offchain/receipts during sync wait must release recordQueryWork slot');
      // Reconcile checkpoint must have been cleared on abort so that once the in-flight sync finishes,
      // full reconciliation revokes the receipt even when the client disconnected mid-sync.
      assert.equal(service.offchainStore?.getReconcileCheckpoint(), undefined);
      stallSync = false;
      releaseSlowSync?.();
      await service.sync();
      assert.equal(service.offchainStore?.get(signed.digest)?.substrate, 'revoked');
    } finally {
      stallSync = false;
      releaseSlowSync?.();
      await service.app.close();
    }
  });

  test('batch prepare and release sync canonical events in sync mode while preserving cached mode', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-batch-sync-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const { addresses, anchorAddr, links } = makeAddresses();
    const domain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: anchorAddr };
    const signed1 = await signOffchainReceipt(SIGNER, domain, makeReceipt('batch-anchor-race'));
    const signed2 = await signOffchainReceipt(SIGNER, domain, makeReceipt('batch-revoke-race'));
    const batchAnchoredEv = offchainAnchorAbi.find(i => i.type === 'event' && i.name === 'OffchainBatchAnchored')!;
    const revokedEv = offchainAnchorAbi.find(i => i.type === 'event' && i.name === 'OffchainReceiptRevoked')!;

    const blocks = [0n, 1n, 2n, 3n].map(n => ({
      number: n,
      hash: keccak256(toHex(`batch-sync-block:${n}`)),
      parentHash: n === 0n ? zeroHash : keccak256(toHex(`batch-sync-block:${n - 1n}`)),
      logsBloom: ZERO_BLOOM,
      timestamp: 1_700_000_000n + n,
    }));

    let head = 1n;
    const logsByBlockHash = new Map<string, unknown[]>();
    const makeClient = () => {
      const client = {
        getChainId: async () => 31337,
        getBlockNumber: async () => head,
        getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) =>
          blocks[Number(args.blockTag === 'latest' ? head : (args.blockNumber ?? head))]!,
        getCode: async ({ address }: { address: Address }) =>
          address.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6001',
        getLogs: async (args: { blockHash?: Hex }) =>
          args.blockHash ? (logsByBlockHash.get(args.blockHash.toLowerCase()) ?? []) : [],
        readContract: async ({ functionName }: { functionName: string }) => {
          if (functionName in links) return links[functionName];
          if (functionName === 'isAuthorisedSubject') return true;
          if (functionName === 'isReceiptRevoked') return false;
          if (functionName === 'materializedIdByDigest') return 0n;
          if (functionName === 'requireActiveSubjectReference') return undefined;
          if (functionName === 'getVerifiedPackageContext') {
            return { packageId: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY, version: 1n, compatibilityKey: zeroHash, authorityId: AUTHORITY_ID };
          }
          throw new Error(`Unexpected readContract: ${functionName}`);
        },
        call: makeCallHandler(links, false, functionName => client.readContract({ functionName } as never)),
      } as unknown as PublicClient;
      return client;
    };

    // 1. Default readFreshness: 'sync' mode reconciles before release and prepare.
    const syncService = await buildAvaService({
      sdk: new AvaSdk({ chainId: 31337, addresses }),
      client: makeClient(),
      databasePath: join(dir, 'sync.sqlite'),
      token: TOKEN,
      enableOffchainReceipts: true,
      offchainAnchorAddress: anchorAddr,
      readFreshness: 'sync',
    });
    try {
      await syncService.offchainStore!.submit(signed1);
      const prepRes = await syncService.app.inject({
        method: 'POST',
        url: '/v1/offchain/batches/prepare',
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
        payload: {
          appId: APP_ID,
          workflowKey: WORKFLOW_KEY,
          packageId: '1',
          roleKey: ROLE_SIGNER,
          authorityId: AUTHORITY_ID,
        },
      });
      assert.equal(prepRes.statusCode, 200, prepRes.body);
      const batch = prepRes.json() as { batchId: string; merkleRoot: Hex };

      // Anchor mines in block 2 BEFORE service.sync() runs.
      logsByBlockHash.set(blocks[2]!.hash.toLowerCase(), [{
        address: anchorAddr,
        topics: encodeEventTopics({
          abi: [batchAnchoredEv],
          eventName: 'OffchainBatchAnchored',
          args: { batchId: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY },
        }),
        data: encodeAbiParameters(
          [{ type: 'uint256' }, { type: 'bytes32' }, { type: 'uint32' }, { type: 'address' }],
          [1n, batch.merkleRoot, 1, SIGNER.address],
        ),
        blockNumber: 2n,
        blockHash: blocks[2]!.hash,
        transactionHash: `0x${'a1'.repeat(32)}` as Hex,
        transactionIndex: 0,
        logIndex: 0,
        removed: false,
      }]);
      head = 2n;

      // Releasing an already-anchored batch must sync first and reject with 409 instead of deleting it.
      const relRes = await syncService.app.inject({
        method: 'POST',
        url: `/v1/offchain/batches/${batch.batchId}/release`,
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      });
      assert.equal(relRes.statusCode, 409, relRes.body);
      assert.deepEqual(relRes.json(), { error: 'offchain_receipt_conflict' });
      assert.equal(syncService.offchainStore?.getBatch(batch.batchId)?.status, 'anchored');
      assert.equal(syncService.offchainStore?.get(signed1.digest)?.substrate, 'anchored-receipt');

      // Submit signed2, then mine OffchainReceiptRevoked(signed2) in block 3 BEFORE sync runs.
      await syncService.offchainStore!.submit(signed2);
      logsByBlockHash.set(blocks[3]!.hash.toLowerCase(), [{
        address: anchorAddr,
        topics: encodeEventTopics({
          abi: [revokedEv],
          eventName: 'OffchainReceiptRevoked',
          args: { receiptDigest: signed2.digest, appId: APP_ID, actor: SIGNER.address },
        }),
        data: encodeAbiParameters([{ type: 'bytes32' }], [zeroHash]),
        blockNumber: 3n,
        blockHash: blocks[3]!.hash,
        transactionHash: `0x${'a2'.repeat(32)}` as Hex,
        transactionIndex: 0,
        logIndex: 0,
        removed: false,
      }]);
      head = 3n;

      // Preparing a batch must sync first, apply the revocation, and refuse to pack the revoked receipt.
      const prepRevokedRes = await syncService.app.inject({
        method: 'POST',
        url: '/v1/offchain/batches/prepare',
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
        payload: {
          appId: APP_ID,
          workflowKey: WORKFLOW_KEY,
          packageId: '1',
          roleKey: ROLE_SIGNER,
          authorityId: AUTHORITY_ID,
        },
      });
      assert.equal(prepRevokedRes.statusCode, 400, prepRevokedRes.body);
      assert.equal(syncService.offchainStore?.get(signed2.digest)?.substrate, 'revoked');
    } finally {
      await syncService.app.close();
    }

    // 2. readFreshness: 'cached' mode does NOT trigger sync on prepare/release.
    head = 1n;
    logsByBlockHash.clear();
    let cachedBlockNumberCalls = 0;
    const cachedClient = {
      ...makeClient(),
      getBlockNumber: async () => {
        cachedBlockNumberCalls += 1;
        return head;
      },
    } as unknown as PublicClient;
    const cachedService = await buildAvaService({
      sdk: new AvaSdk({ chainId: 31337, addresses }),
      client: cachedClient,
      databasePath: join(dir, 'cached.sqlite'),
      token: TOKEN,
      enableOffchainReceipts: true,
      offchainAnchorAddress: anchorAddr,
      readFreshness: 'cached',
    });
    try {
      await cachedService.offchainStore!.submit(signed1);
      const callsBefore = cachedBlockNumberCalls;
      const prepCached = await cachedService.app.inject({
        method: 'POST',
        url: '/v1/offchain/batches/prepare',
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
        payload: {
          appId: APP_ID,
          workflowKey: WORKFLOW_KEY,
          packageId: '1',
          roleKey: ROLE_SIGNER,
          authorityId: AUTHORITY_ID,
        },
      });
      assert.equal(prepCached.statusCode, 200);
      const batchId = (prepCached.json() as { batchId: string }).batchId;
      const relCached = await cachedService.app.inject({
        method: 'POST',
        url: `/v1/offchain/batches/${batchId}/release`,
        headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      });
      assert.equal(relCached.statusCode, 200);
      assert.equal(cachedBlockNumberCalls, callsBefore, 'cached mode must not trigger sync on prepare/release');
    } finally {
      await cachedService.app.close();
    }
  });
});
