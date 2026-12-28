import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { encodeAbiParameters, encodeEventTopics, encodeFunctionData, zeroHash, type Hex, type PublicClient } from 'viem';
import { disclosureAbi, packagesAbi } from '../src/abi.js';
import { exportPublicDeployment, foundryArtifactLoader } from '../src/deployment.js';
import { quantity } from '../src/deployment-verification.js';
import { AvaReceiptError } from '../src/receipts.js';

test('loads named contracts from independent Foundry output and rejects ambiguous and invalid names', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-artifacts-'));
  try {
    await mkdir(join(dir, 'Bindings.sol'));
    await writeFile(join(dir, 'Bindings.sol', 'Policy.json'), JSON.stringify({ abi: [], bytecode: '0x01' }));
    const load = foundryArtifactLoader(dir);
    assert.deepEqual(await load('Policy'), { abi: [], bytecode: '0x01' });
    // Newly created artifacts after caching are discovered via miss-triggered rescan.
    await writeFile(join(dir, 'Bindings.sol', 'Late.json'), JSON.stringify({ abi: [], bytecode: '0x02' }));
    assert.deepEqual(await load('Late'), { abi: [], bytecode: '0x02' });
    // Moved artifacts invalidate the stale cached path on ENOENT instead of failing permanently.
    await mkdir(join(dir, 'Moved.sol'));
    await rm(join(dir, 'Bindings.sol', 'Late.json'));
    await writeFile(join(dir, 'Moved.sol', 'Late.json'), JSON.stringify({ abi: [], bytecode: '0x03' }));
    assert.deepEqual(await load('Late'), { abi: [], bytecode: '0x03' });
    // Deleted artifacts surface the contract-missing error rather than raw ENOENT.
    await rm(join(dir, 'Moved.sol', 'Late.json'));
    await assert.rejects(load('Late'), /Missing contract artifact: Late/);
    await assert.rejects(load('../Policy'), /Invalid contract name/);
    await mkdir(join(dir, 'Other.sol'));
    await writeFile(join(dir, 'Other.sol', 'Policy.json'), JSON.stringify({ abi: [] }));
    const ambiguousLoad = foundryArtifactLoader(dir);
    await assert.rejects(ambiguousLoad('Policy'), /Ambiguous/);
    // Deleting the duplicate recovers on the same loader instance rather than caching the ambiguity forever.
    await rm(join(dir, 'Other.sol', 'Policy.json'));
    assert.deepEqual(await ambiguousLoad('Policy'), { abi: [], bytecode: '0x01' });
  } finally { await rm(dir, { recursive: true, force: true }); }
});

const hex = (n: number, bytes: number) => `0x${n.toString(16).padStart(bytes * 2, '0')}` as Hex;
const names = ['AVAApplicationRegistry', 'AVAIdentityRegistry', 'AVAAuthorityMatrix', 'AVACoreRulePackageRegistry',
  'AVADisclosurePolicyRegistry', 'AVAEvidenceRegistry', 'AVAGovernanceKernel', 'AVARequestAllocation', 'AVAChallengeExtension'];

test('verified deployment export rejects wrong associations and ordering without changing offline output', async () => {
  const from = hex(1, 20), blockHash = hex(10, 32), headHash = hex(12, 32);
  const transactions = names.map((contractName, index) => ({ hash: hex(index + 1, 32), transactionType: 'CREATE', contractName,
    contractAddress: hex(index + 30, 20), transaction: { from, input: hex(index + 10, 1), nonce: hex(index, 1), chainId: '0x7a69' } }));
  const broadcasts = { chain: 31337, transactions, receipts: transactions.map(tx => ({ transactionHash: tx.hash, status: '0x1', logs: [] })) };
  let wrongInput = true, reverted = false, orphaned = false, wrongBlockOrder = false, replacedHead = false;
  const locate = (hash: Hex) => transactions.findIndex(tx => tx.hash === hash);
  const client = {
    getChainId: async () => 31337,
    getBlock: async ({ blockNumber }: { blockNumber?: bigint }) => ({
      number: blockNumber ?? 12n,
      hash: blockNumber === 10n ? (orphaned ? hex(19, 32) : blockHash)
        : blockNumber === 12n && replacedHead ? hex(20, 32) : headHash,
      timestamp: 10n,
      transactions: blockNumber === 10n ? (wrongBlockOrder ? [...transactions].reverse() : transactions).map(tx => tx.hash) : [],
    }),
    getTransaction: async ({ hash }: { hash: Hex }) => ({ hash, blockHash, blockNumber: 10n, transactionIndex: locate(hash),
      from, to: null, value: 0n, nonce: locate(hash), chainId: 31337,
      input: wrongInput && locate(hash) === 0 ? '0x1234' : transactions[locate(hash)].transaction.input }),
    getTransactionReceipt: async ({ hash }: { hash: Hex }) => ({ transactionHash: hash, blockHash, blockNumber: 10n,
      transactionIndex: locate(hash), from, to: null, status: reverted ? 'reverted' : 'success',
      contractAddress: transactions[locate(hash)].contractAddress, logs: [] }),
    getCode: async () => '0x6000',
  } as unknown as PublicClient;
  const options = { broadcasts, artifact: async () => ({ abi: [] }), allowCoreOnly: true };
  const live = { ...options, verification: { client, confirmations: 3 } };
  const code = (wanted: AvaReceiptError['code']) => (error: unknown) => error instanceof AvaReceiptError && error.code === wanted;
  const offline = await exportPublicDeployment(options);
  await assert.rejects(exportPublicDeployment({ ...options, verification: false as never }), code('invalid_request'));
  const incomplete = { ...broadcasts, transactions: [{ ...transactions[0], transaction: undefined }, ...transactions.slice(1)] };
  await assert.rejects(exportPublicDeployment({ ...live, broadcasts: incomplete as unknown as typeof broadcasts }),
    code('invalid_request'));
  await assert.rejects(exportPublicDeployment({ ...live, broadcasts: { ...broadcasts, pending: ['pending'] } }),
    code('invalid_request'));
  await assert.rejects(exportPublicDeployment({ ...live, broadcasts: [broadcasts, { ...broadcasts, chain: 1 }] }),
    code('chain_mismatch'));
  // Verify boolean chain coercion is rejected before RPC chainId check (offline and live with matching chainId=1).
  const chain1Run = {
    ...broadcasts,
    chain: 1,
    transactions: transactions.map(tx => ({ ...tx, transaction: { ...tx.transaction, chainId: '0x1' } })),
  };
  await assert.rejects(exportPublicDeployment({
    ...options,
    broadcasts: { ...chain1Run, chain: true as unknown as number },
  }), /Invalid deployment chain/);
  await assert.rejects(exportPublicDeployment({
    ...options,
    broadcasts: [chain1Run, { ...chain1Run, chain: true as unknown as number }],
  }), /Conflicting deployment chains/);
  const badTxChainRun = {
    ...chain1Run,
    transactions: [
      { ...chain1Run.transactions[0], transaction: { ...chain1Run.transactions[0].transaction, chainId: true as unknown as string } },
      ...chain1Run.transactions.slice(1),
    ],
  };
  await assert.rejects(exportPublicDeployment({
    ...options,
    broadcasts: badTxChainRun,
  }), /Conflicting transaction chain/);
  let chain1Calls = 0;
  const chain1Client = { ...client, getChainId: async () => { chain1Calls += 1; return 1; } } as unknown as PublicClient;
  await assert.rejects(exportPublicDeployment({
    ...options,
    broadcasts: [chain1Run, { ...chain1Run, chain: true as unknown as number }],
    verification: { client: chain1Client, confirmations: 1 },
  }), code('chain_mismatch'));
  assert.equal(chain1Calls, 0);
  await assert.rejects(exportPublicDeployment(live), code('receipt_mismatch'));
  wrongInput = false;
  assert.deepEqual(await exportPublicDeployment(live), offline);
  wrongBlockOrder = true;
  await assert.rejects(exportPublicDeployment(live), code('receipt_mismatch'));
  wrongBlockOrder = false;
  for (const override of [{ from: hex(2, 20) }, { nonce: '0x2' }, { value: '0x1' }, { to: hex(3, 20) }]) {
    const changed = { ...transactions[0], transaction: { ...transactions[0].transaction, ...override } };
    await assert.rejects(exportPublicDeployment({ ...live, broadcasts: { ...broadcasts, transactions: [changed, ...transactions.slice(1)] } }),
      code('receipt_mismatch'));
  }
  const wrongAddress = { ...transactions[0], contractAddress: hex(33, 20) };
  await assert.rejects(exportPublicDeployment({ ...live, broadcasts: { ...broadcasts, transactions: [wrongAddress, ...transactions.slice(1)] } }),
    code('receipt_mismatch'));
  await assert.rejects(exportPublicDeployment({ ...live, verification: { client, confirmations: 4 } }), code('not_confirmed'));
  await assert.rejects(exportPublicDeployment({ ...live, broadcasts: { ...broadcasts, transactions: [...transactions].reverse() } }),
    code('receipt_mismatch'));
  reverted = true;
  await assert.rejects(exportPublicDeployment(live), code('reverted'));
  reverted = false;
  orphaned = true;
  await assert.rejects(exportPublicDeployment(live), code('orphaned'));
  orphaned = false;
  replacedHead = true;
  await assert.rejects(exportPublicDeployment(live), code('orphaned'));
});

test('exportPublicDeployment discovers unambiguous optional AVA extensions and omits Core-only or ambiguous duplicates', async () => {
  const from = hex(1, 20);
  const coreTxs = names.map((contractName, index) => ({
    hash: hex(index + 1, 32),
    transactionType: 'CREATE',
    contractName,
    contractAddress: hex(index + 30, 20),
    transaction: { from, input: hex(index + 10, 1), nonce: hex(index, 1), chainId: '0x7a69' },
  }));
  const coreRun = {
    chain: 31337,
    transactions: coreTxs,
    receipts: coreTxs.map(tx => ({ transactionHash: tx.hash, status: '0x1', logs: [] })),
  };
  const coreOnly = await exportPublicDeployment({
    broadcasts: coreRun,
    artifact: async () => ({ abi: [] }),
    allowCoreOnly: true,
  });
  assert.equal(coreOnly.extensions, undefined, 'Core-only broadcasts omit extensions');

  const offchainAddr = hex(200, 20);
  const delegationAddr = hex(201, 20);
  const extRun = {
    chain: 31337,
    transactions: [
      {
        hash: hex(101, 32),
        transactionType: 'CREATE',
        contractName: 'AVAOffchainAnchorExtension',
        contractAddress: offchainAddr,
        transaction: { from, input: '0x01' as Hex, nonce: '0x20', chainId: '0x7a69' },
      },
      {
        hash: hex(102, 32),
        transactionType: 'CREATE',
        contractName: 'AVADelegationRegistry',
        contractAddress: delegationAddr,
        transaction: { from, input: '0x02' as Hex, nonce: '0x21', chainId: '0x7a69' },
      },
    ],
    receipts: [
      { transactionHash: hex(101, 32), status: '0x1', logs: [] },
      { transactionHash: hex(102, 32), status: '0x1', logs: [] },
    ],
  };
  const withExts = await exportPublicDeployment({
    broadcasts: [coreRun, extRun],
    artifact: async () => ({ abi: [] }),
    allowCoreOnly: true,
  });
  assert.deepEqual(withExts.extensions, {
    offchainAnchor: offchainAddr,
    delegation: delegationAddr,
  });

  // A second conflicting AVADelegationRegistry deployment across runs makes delegation ambiguous (omitted),
  // while the unambiguous offchainAnchor remains discovered.
  const duplicateRun = {
    chain: 31337,
    transactions: [
      {
        hash: hex(103, 32),
        transactionType: 'CREATE',
        contractName: 'AVADelegationRegistry',
        contractAddress: hex(202, 20),
        transaction: { from, input: '0x03' as Hex, nonce: '0x22', chainId: '0x7a69' },
      },
    ],
    receipts: [{ transactionHash: hex(103, 32), status: '0x1', logs: [] }],
  };
  const withAmbiguous = await exportPublicDeployment({
    broadcasts: [coreRun, extRun, duplicateRun],
    artifact: async () => ({ abi: [] }),
    allowCoreOnly: true,
  });
  assert.deepEqual(withAmbiguous.extensions, { offchainAnchor: offchainAddr });
});

test('verified deployment export rejects EIP-7702 delegation designators on created contracts', async () => {
  const from = hex(1, 20), blockHash = hex(10, 32), headHash = hex(12, 32);
  const transactions = names.map((contractName, index) => ({
    hash: hex(index + 1, 32),
    transactionType: 'CREATE',
    contractName,
    contractAddress: hex(index + 30, 20),
    transaction: { from, input: hex(index + 10, 1), nonce: hex(index, 1), chainId: '0x7a69' },
  }));
  const broadcasts = {
    chain: 31337,
    transactions,
    receipts: transactions.map(tx => ({ transactionHash: tx.hash, status: '0x1', logs: [] })),
  };
  const locate = (hash: Hex) => transactions.findIndex(tx => tx.hash === hash);
  let targetCode: Hex = '0x6000';
  const client = {
    getChainId: async () => 31337,
    getBlock: async ({ blockNumber }: { blockNumber?: bigint }) => ({
      number: blockNumber ?? 12n,
      hash: blockNumber === 10n ? blockHash : headHash,
      timestamp: 10n,
      transactions: blockNumber === 10n ? transactions.map(tx => tx.hash) : [],
    }),
    getTransaction: async ({ hash }: { hash: Hex }) => ({
      hash,
      blockHash,
      blockNumber: 10n,
      transactionIndex: locate(hash),
      from,
      to: null,
      value: 0n,
      nonce: locate(hash),
      chainId: 31337,
      input: transactions[locate(hash)].transaction.input,
    }),
    getTransactionReceipt: async ({ hash }: { hash: Hex }) => ({
      transactionHash: hash,
      blockHash,
      blockNumber: 10n,
      transactionIndex: locate(hash),
      from,
      to: null,
      status: 'success',
      contractAddress: transactions[locate(hash)].contractAddress,
      logs: [],
    }),
    getCode: async ({ address }: { address: string }) =>
      address.toLowerCase() === transactions[0].contractAddress.toLowerCase() ? targetCode : '0x6000',
  } as unknown as PublicClient;

  const options = { broadcasts, artifact: async () => ({ abi: [] }), allowCoreOnly: true };
  const live = { ...options, verification: { client, confirmations: 3 } };
  const offline = await exportPublicDeployment(options);

  for (const designator of [`0xef0100${'ab'.repeat(20)}`, `0xEF0100${'CD'.repeat(20)}`] as Hex[]) {
    targetCode = designator;
    await assert.rejects(
      exportPublicDeployment(live),
      error => error instanceof AvaReceiptError && error.code === 'receipt_mismatch',
    );
  }
  for (const validCode of [`0x600000${'11'.repeat(20)}`, `0xef0100${'22'.repeat(21)}`] as Hex[]) {
    targetCode = validCode;
    assert.deepEqual(await exportPublicDeployment(live), offline);
  }
});

test('exportPublicDeployment rejects prototype property lookups and unknown keys in primaryWorkflows', async () => {
  const from = hex(1, 20);
  const appId = hex(1, 32);
  const workflowKey = hex(2, 32);
  const roleKey = hex(3, 32);
  const authorityId = hex(4, 32);
  const compatibilityKey = hex(5, 32);
  const policyKey = hex(6, 32);

  const coreTxs = names.map((contractName, index) => ({
    hash: hex(index + 1, 32),
    transactionType: 'CREATE',
    contractName,
    contractAddress: hex(index + 30, 20),
    transaction: { from, input: hex(index + 10, 1), nonce: hex(index, 1), chainId: '0x7a69' },
  }));
  const packagesAddr = hex(33, 20);
  const disclosureAddr = hex(34, 20);
  const pkgTxHash = hex(50, 32);
  const policyTxHash = hex(51, 32);

  const broadcasts = {
    chain: 31337,
    transactions: [
      ...coreTxs,
      {
        hash: pkgTxHash,
        transactionType: 'CALL',
        transaction: {
          from,
          to: packagesAddr,
          input: encodeFunctionData({
            abi: packagesAbi,
            functionName: 'registerRulePackage',
            args: [
              { appId, workflowKey, roleKey, authorityId, version: 1n, compatibilityKey, uri: 'ava://pkg/1' },
              [],
            ],
          }),
          nonce: '0x10',
          chainId: '0x7a69',
        },
      },
      {
        hash: policyTxHash,
        transactionType: 'CALL',
        transaction: {
          from,
          to: disclosureAddr,
          input: encodeFunctionData({
            abi: disclosureAbi,
            functionName: 'registerPolicy',
            args: [appId, roleKey, authorityId, policyKey, 'public', 'ava://policy/1'],
          }),
          nonce: '0x11',
          chainId: '0x7a69',
        },
      },
    ],
    receipts: [
      ...coreTxs.map(tx => ({ transactionHash: tx.hash, status: '0x1', logs: [] })),
      {
        transactionHash: pkgTxHash,
        status: '0x1',
        logs: [
          {
            address: packagesAddr,
            topics: encodeEventTopics({
              abi: packagesAbi,
              eventName: 'RulePackageRegistered',
              args: { packageId: 1n, appId, workflowKey },
            }) as Hex[],
            data: encodeAbiParameters(
              [{ name: 'modulesHash', type: 'bytes32' }, { name: 'registeredBy', type: 'address' }],
              [zeroHash, from],
            ),
          },
        ],
      },
      {
        transactionHash: policyTxHash,
        status: '0x1',
        logs: [
          {
            address: disclosureAddr,
            topics: encodeEventTopics({
              abi: disclosureAbi,
              eventName: 'DisclosurePolicyRegistered',
              args: { policyId: 1n, appId, policyKey },
            }) as Hex[],
            data: encodeAbiParameters(
              [{ name: 'authorityId', type: 'bytes32' }, { name: 'registeredBy', type: 'address' }],
              [authorityId, from],
            ),
          },
        ],
      },
    ],
  };

  const artifact = async () => ({ abi: [] });
  const exported = await exportPublicDeployment({
    broadcasts,
    artifact,
    primaryWorkflows: { [appId]: workflowKey },
  });
  assert.equal(exported.apps[appId]?.workflowKey, workflowKey);

  const inherited = Object.create({ [appId]: 'toString' }) as Record<Hex, Hex>;
  const exportedInherited = await exportPublicDeployment({
    broadcasts,
    artifact,
    primaryWorkflows: inherited,
  });
  assert.equal(exportedInherited.apps[appId]?.workflowKey, workflowKey);

  for (const invalid of [
    { [appId]: 'toString' as Hex },
    { [appId]: 'constructor' as Hex },
    { ['toString' as Hex]: workflowKey },
    { ['constructor' as Hex]: workflowKey },
    { [hex(99, 32)]: workflowKey },
  ]) {
    await assert.rejects(
      exportPublicDeployment({ broadcasts, artifact, primaryWorkflows: invalid }),
      /Invalid primary workflow selection/,
    );
  }
});

test('exportPublicDeployment rejects prototype-mutating contract names', async () => {
  const from = hex(1, 20);
  const coreTxs = names.map((contractName, index) => ({
    hash: hex(index + 1, 32),
    transactionType: 'CREATE',
    contractName,
    contractAddress: hex(index + 30, 20),
    transaction: { from, input: hex(index + 10, 1), nonce: hex(index, 1), chainId: '0x7a69' },
  }));

  for (const forbidden of ['__proto__', 'constructor', 'prototype']) {
    const badTx = {
      hash: hex(99, 32),
      transactionType: 'CREATE',
      contractName: forbidden,
      contractAddress: hex(99, 20),
      transaction: { from, input: '0x01' as Hex, nonce: '0x20', chainId: '0x7a69' },
    };
    const broadcasts = {
      chain: 31337,
      transactions: [...coreTxs, badTx],
      receipts: [...coreTxs, badTx].map(tx => ({ transactionHash: tx.hash, status: '0x1', logs: [] })),
    };
    await assert.rejects(
      exportPublicDeployment({ broadcasts, artifact: async () => ({ abi: [] }), allowCoreOnly: true }),
      /Invalid contract name/,
    );
  }
});

test('deployment quantity() bounds decimal and hex length to uint256 before BigInt parsing', () => {
  const maxUint256 = (1n << 256n) - 1n;
  assert.equal(quantity(0), 0n);
  assert.equal(quantity(31337), 31337n);
  assert.equal(quantity('0'), 0n);
  assert.equal(quantity(maxUint256.toString()), maxUint256);
  assert.equal(quantity(`0x${'f'.repeat(64)}`), maxUint256);
  assert.equal(quantity(`0x${'0'.repeat(63)}1`), 1n);

  const t0 = performance.now();
  for (const bad of [
    '9'.repeat(78), // 78 nines > MAX_UINT256
    '1'.repeat(79),
    '9'.repeat(200_000),
    `0x${'f'.repeat(65)}`,
    `0x${'0'.repeat(200_000)}1`,
    `0x${'f'.repeat(200_000)}`,
    -1,
    1.5,
  ]) {
    assert.equal(quantity(bad), undefined, `expected quantity(${String(bad).slice(0, 24)}...) to return undefined`);
  }
  assert.ok(performance.now() - t0 < 250, 'oversized quantity strings must fail fast without BigInt DoS');
});

test('verified deployment export classifies malformed RPC tx.nonce as receipt_mismatch instead of rpc_unavailable', async () => {
  const from = hex(1, 20), blockHash = hex(10, 32), headHash = hex(12, 32);
  const transactions = names.map((contractName, index) => ({
    hash: hex(index + 1, 32),
    transactionType: 'CREATE',
    contractName,
    contractAddress: hex(index + 30, 20),
    transaction: { from, input: hex(index + 10, 1), nonce: hex(index, 1), chainId: '0x7a69' },
  }));
  const broadcasts = {
    chain: 31337,
    transactions,
    receipts: transactions.map(tx => ({ transactionHash: tx.hash, status: '0x1', logs: [] })),
  };
  const locate = (hash: Hex) => transactions.findIndex(tx => tx.hash === hash);
  for (const badNonce of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
    const client = {
      getChainId: async () => 31337,
      getBlock: async ({ blockNumber }: { blockNumber?: bigint }) => ({
        number: blockNumber ?? 12n,
        hash: blockNumber === 10n ? blockHash : headHash,
        timestamp: 10n,
        transactions: blockNumber === 10n ? transactions.map(tx => tx.hash) : [],
      }),
      getTransaction: async ({ hash }: { hash: Hex }) => ({
        hash,
        blockHash,
        blockNumber: 10n,
        transactionIndex: locate(hash),
        from,
        to: null,
        value: 0n,
        nonce: locate(hash) === 0 ? badNonce : locate(hash),
        chainId: 31337,
        input: transactions[locate(hash)]!.transaction.input,
      }),
      getTransactionReceipt: async ({ hash }: { hash: Hex }) => ({
        transactionHash: hash,
        blockHash,
        blockNumber: 10n,
        transactionIndex: locate(hash),
        from,
        to: null,
        status: 'success',
        contractAddress: transactions[locate(hash)]!.contractAddress,
        logs: [],
      }),
      getCode: async () => '0x6000',
    } as unknown as PublicClient;
    await assert.rejects(
      exportPublicDeployment({
        broadcasts,
        artifact: async () => ({ abi: [] }),
        allowCoreOnly: true,
        verification: { client, confirmations: 1 },
      }),
      (error: unknown) => error instanceof AvaReceiptError && error.code === 'receipt_mismatch',
      `bad tx.nonce=${badNonce} must fail with receipt_mismatch`,
    );
  }
});

test('exportPublicDeployment rejects duplicate receipt transactionHash entries', async () => {
  const from = hex(1, 20);
  const transactions = names.map((contractName, index) => ({
    hash: hex(index + 1, 32),
    transactionType: 'CREATE',
    contractName,
    contractAddress: hex(index + 30, 20),
    transaction: { from, input: hex(index + 10, 1), nonce: hex(index, 1), chainId: '0x7a69' },
  }));
  const receipts = transactions.map(tx => ({ transactionHash: tx.hash, status: '0x1', logs: [] }));
  receipts.push({
    transactionHash: transactions[0]!.hash.toUpperCase().replace('0X', '0x') as Hex,
    status: '0x1',
    logs: [],
  });
  await assert.rejects(
    exportPublicDeployment({
      broadcasts: { chain: 31337, transactions, receipts },
      artifact: async () => ({ abi: [] }),
      allowCoreOnly: true,
    }),
    /Duplicate deployment receipt/,
  );
});
