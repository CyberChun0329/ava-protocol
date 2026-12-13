import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  decodeFunctionData,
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
import { privateKeyToAccount } from 'viem/accounts';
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

const SIGNER = privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80');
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

function makeCallHandler(links: Record<string, Address>, erc1271Valid = false) {
  const abiList: Abi[] = [...Object.values(avaAbis), correctionsAbi, executionAbi, offchainAnchorAbi, ERC1271_ABI];
  return async (args: { to: Address; data: Hex }) => {
    for (const abi of abiList) {
      try {
        const decoded = decodeFunctionData({ abi, data: args.data });
        if (decoded.functionName === 'isValidSignature' && erc1271Valid) {
          return { data: encodeFunctionResult({ abi, functionName: 'isValidSignature', result: '0x1626ba7e' }) };
        }
        const target = links[decoded.functionName];
        if (target) {
          return { data: encodeFunctionResult({ abi, functionName: decoded.functionName, result: target }) };
        }
      } catch { /* try next abi */ }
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
          // The historical signature check sees the original block. The final canonicality check observes the reorg.
          if (block1ChecksSinceArm >= 2) {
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
          return { appId: APP_ID, workflowKey: WORKFLOW_KEY };
        }
        throw new Error(`Unexpected readContract: ${functionName}`);
      },
      call: makeCallHandler(links, false),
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
          return { appId: APP_ID, workflowKey: WORKFLOW_KEY };
        }
        throw new Error(`Unexpected readContract: ${functionName}`);
      },
      call: makeCallHandler(links, true),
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
