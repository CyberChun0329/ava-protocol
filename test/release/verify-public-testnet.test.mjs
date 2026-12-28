import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  createPublicClient,
  custom,
  defineChain,
  encodeErrorResult,
  http,
  toFunctionSelector,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { applicationsAbi } from '@ava-protocol/sdk';
import { startEphemeralAnvil, withTempScope } from '../../scripts/local-core-harness.mjs';
import {
  assertRejectedNotAdmin,
  collectNamedContractsAndDomains,
  fetchRawReceiptsBatched,
  inspectRuntimeContracts,
  jsonRpcCall,
  runCommandCapture,
  selectLastBroadcastReceipt as sharedSelectLastBroadcastReceipt,
  waitForObserverConfirmations,
  writeEphemeralKeystore,
} from '../../deploy/trust-tiers/trust-tier-helpers.mjs';
import {
  ALLOWED_TESTNET_CHAIN_IDS,
  assertAccountKeystoreSenderMatches,
  assertAllowedTestnetChainId,
  assertKeystoreSenderMatches,
  assertTouchIdEnrolled,
  compareCrossTierRuntime,
  parseTestnetCliArgs,
  redactRpcUrl,
  resolveFoundryBinaries,
  runDeterministicBroadcast,
  runPublicTestnetVerification,
  scrubRpcUrlsFromError,
  selectLastBroadcastReceipt,
  summarizeOpStackReceipts,
} from '../../deploy/trust-tiers/verify-public-testnet.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

test('writeEphemeralKeystore produces a Foundry-compatible Web3 v3 keystore verified by cast', async () => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-keystore-test-'));
  try {
    const priv = generatePrivateKey();
    const expected = privateKeyToAccount(priv).address.toLowerCase();
    const ks = await writeEphemeralKeystore(dir, 'deployer', priv);
    assert.equal(ks.address, expected);

    const { stdout } = await runCommandCapture('cast', [
      'wallet',
      'address',
      '--keystore',
      ks.keystorePath,
      '--password-file',
      ks.passwordPath,
    ]);
    assert.equal(stdout.trim().toLowerCase(), expected);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('assertAllowedTestnetChainId permits Base Sepolia and fails closed on mainnets', () => {
  assert.equal(ALLOWED_TESTNET_CHAIN_IDS.has(84532), true);
  assert.equal(assertAllowedTestnetChainId(84532), 84532);
  assert.equal(assertAllowedTestnetChainId(11155111), 11155111);
  assert.equal(assertAllowedTestnetChainId(11155420), 11155420);

  for (const forbidden of [1, 10, 8453, 42161, 0, -1, 31337, '84532', NaN]) {
    assert.throws(
      () => assertAllowedTestnetChainId(forbidden),
      /mainnet|allowed testnet|chain id/i,
      `Expected chainId ${String(forbidden)} to be rejected`,
    );
  }
});

test('redactRpcUrl and scrubRpcUrlsFromError strip credentials, API-key paths, and query params from reports and errors', () => {
  const secretUrl = 'https://user:supersecret@base-sepolia.g.alchemy.com/v2/API_KEY_12345?apikey=abc#frag';
  assert.equal(redactRpcUrl(secretUrl), 'https://base-sepolia.g.alchemy.com');
  assert.equal(redactRpcUrl('http://127.0.0.1:8545/secret-path'), 'http://127.0.0.1:8545');
  assert.throws(() => redactRpcUrl('ws://127.0.0.1:8545'), /unsupported rpc url protocol/i);

  // Mimic HTTP client normalized error variants:
  // - userinfo + trailing slash stripped
  // - #frag / default :443 or :80 stripped, or mixed-case host + explicit default port preserved
  // - userinfo retained while #frag, ?query, or trailing '/' before '?' is stripped (e.g. reqwest/Foundry stderr)
  const slashUrl = 'https://user:supersecret@base-sepolia.g.alchemy.com/v2/API_KEY_12345/';
  const fragUrl = 'https://BASE-SEPOLIA.G.ALCHEMY.COM:443/v2/OTHER_KEY_999?apikey=abc#frag';
  const comboUrl = 'https://ops:topsecret@rpc.example.net/v3/COMBO_KEY_777/?token=xyz#section';
  const http80Url = 'http://user80:pass80@MIXED.CASE.EXAMPLE:80/v1/KEY_80?k=1#h';
  const ipv6Url = 'https://[2001:DB8::1]:443/v2/KEY_V6?k=2';
  const viemErr = Object.assign(
    new Error(
      'HTTP request failed.\n'
      + 'URL: https://base-sepolia.g.alchemy.com/v2/API_KEY_12345\n'
      + 'Fallback: https://base-sepolia.g.alchemy.com/v2/OTHER_KEY_999?apikey=abc\n'
      + 'RawPortCase: https://BASE-SEPOLIA.G.ALCHEMY.COM:443/v2/OTHER_KEY_999?apikey=abc\n'
      + 'LowerPort: https://base-sepolia.g.alchemy.com:443/v2/OTHER_KEY_999\n'
      + 'UpperNoPort: https://BASE-SEPOLIA.G.ALCHEMY.COM/v2/OTHER_KEY_999\n'
      + 'Http80Raw: http://user80:pass80@MIXED.CASE.EXAMPLE:80/v1/KEY_80?k=1\n'
      + 'Http80Lower: http://mixed.case.example:80/v1/KEY_80\n'
      + 'Ipv6Raw: https://[2001:DB8::1]:443/v2/KEY_V6\n'
      + 'Reqwest1: https://ops:topsecret@rpc.example.net/v3/COMBO_KEY_777?token=xyz\n'
      + 'Reqwest2: https://ops:topsecret@rpc.example.net/v3/COMBO_KEY_777\n'
      + 'OriginAuth: https://ops:topsecret@rpc.example.net',
    ),
    {
      url: slashUrl,
      metaMessages: ['URL: https://base-sepolia.g.alchemy.com/v2/OTHER_KEY_999?apikey=abc'],
      cause: new Error(`fetch failed for ${slashUrl}, ${fragUrl}, ${comboUrl}, ${http80Url}, and ${ipv6Url}`),
    },
  );
  scrubRpcUrlsFromError(viemErr, [slashUrl, fragUrl, comboUrl, http80Url, ipv6Url]);
  const serialized = JSON.stringify({
    message: viemErr.message,
    url: viemErr.url,
    metaMessages: viemErr.metaMessages,
    cause: viemErr.cause.message,
  });
  for (const leaked of ['supersecret', 'topsecret', 'pass80', 'API_KEY_12345', 'OTHER_KEY_999', 'COMBO_KEY_777', 'KEY_80', 'KEY_V6', 'apikey=abc', 'token=xyz']) {
    assert.equal(serialized.includes(leaked), false, `Expected "${leaked}" to be scrubbed from error`);
  }
  assert.equal(viemErr.url, 'https://base-sepolia.g.alchemy.com');
});

test('parseTestnetCliArgs enforces safe defaults, independent observer distinctness, and rejects raw private keys', () => {
  const defaults = parseTestnetCliArgs([]);
  assert.equal(defaults.chainId, 84532);
  assert.equal(defaults.confirmations, 12);
  assert.equal(defaults.localRehearsal, false);
  assert.equal(defaults.rpcUrl, 'https://sepolia.base.org');
  assert.equal(defaults.observerRpcUrl, 'https://base-sepolia-rpc.publicnode.com');

  const rehearsal = parseTestnetCliArgs(['--local-rehearsal', '--output', '.tmp/rehearsal.json']);
  assert.equal(rehearsal.localRehearsal, true);
  assert.equal(rehearsal.chainId, 84532);
  assert.equal(rehearsal.confirmations, 1);
  assert.equal(rehearsal.outputPath, '.tmp/rehearsal.json');

  const keychain = parseTestnetCliArgs([
    '--keychain-service', 'ava-base-sepolia',
    '--keychain-account', 'deployer',
    '--confirmations', '12',
  ]);
  assert.equal(keychain.keychainService, 'ava-base-sepolia');
  assert.equal(keychain.keychainAccount, 'deployer');
  assert.equal(keychain.confirmations, 12);

  const touchId = parseTestnetCliArgs([
    '--keystore', '/tmp/ava-admin',
    '--touch-id',
    '--sender', '0x1111111111111111111111111111111111111111',
    '--foundry-bin-dir', '/tmp/foundry-bin',
  ]);
  assert.equal(touchId.touchId, true);
  assert.equal(touchId.keystore, '/tmp/ava-admin');
  assert.equal(touchId.sender, '0x1111111111111111111111111111111111111111');
  assert.equal(touchId.foundryBinDir, '/tmp/foundry-bin');

  const touchIdAccount = parseTestnetCliArgs(['--account', 'ava-admin', '--touch-id']);
  assert.equal(touchIdAccount.touchId, true);
  assert.equal(touchIdAccount.account, 'ava-admin');
  assert.equal(touchIdAccount.keystore, null);

  assert.throws(() => parseTestnetCliArgs(['--touch-id']), /requires --keystore or --account/i);
  assert.throws(
    () => parseTestnetCliArgs(['--keychain-service', 'ava-svc', '--touch-id']),
    /requires --keystore or --account/i,
  );
  assert.throws(
    () => parseTestnetCliArgs(['--keystore', '/tmp/k', '--keychain-service', 'ava-svc', '--touch-id']),
    /at most one signer source/i,
  );
  assert.throws(
    () => parseTestnetCliArgs(['--keystore', '/tmp/k', '--touch-id', '--password-file', '/tmp/p']),
    /cannot be combined with --password-file/i,
  );
  assert.throws(
    () => parseTestnetCliArgs(['--local-rehearsal', '--touch-id']),
    /requires --keystore or --account/i,
  );
  assert.throws(
    () => parseTestnetCliArgs(['--local-rehearsal', '--keystore', '/tmp/k', '--touch-id']),
    /cannot be combined with an external signer/i,
  );

  for (const misplacedPasswordFile of [
    ['--password-file', '/tmp/p'],
    ['--local-rehearsal', '--password-file', '/tmp/p'],
    ['--keychain-service', 'ava-svc', '--password-file', '/tmp/p'],
  ]) {
    assert.throws(
      () => parseTestnetCliArgs(misplacedPasswordFile),
      /--password-file requires --keystore or --account/i,
    );
  }
  for (const misplacedKeychainAccount of [
    ['--keychain-account', 'deployer'],
    ['--local-rehearsal', '--keychain-account', 'deployer'],
    ['--keystore', '/tmp/k', '--keychain-account', 'deployer'],
    ['--account', 'ava', '--keychain-account', 'deployer'],
  ]) {
    assert.throws(
      () => parseTestnetCliArgs(misplacedKeychainAccount),
      /--keychain-account requires --keychain-service/i,
    );
  }
  for (const badSender of [
    ['--sender'],
    ['--sender', 'not-an-address'],
    ['--sender', '0x0000000000000000000000000000000000000000'],
  ]) {
    assert.throws(() => parseTestnetCliArgs(badSender), /Expected nonzero address after --sender/i);
  }
  for (const misplacedSender of [
    ['--sender', '0x1111111111111111111111111111111111111111'],
    ['--local-rehearsal', '--sender', '0x1111111111111111111111111111111111111111'],
    ['--keychain-service', 'ava-svc', '--sender', '0x1111111111111111111111111111111111111111'],
  ]) {
    assert.throws(() => parseTestnetCliArgs(misplacedSender), /--sender requires --keystore or --account/i);
  }
  for (const badBinDir of [
    ['--foundry-bin-dir'],
    ['--foundry-bin-dir', '--touch-id'],
  ]) {
    assert.throws(() => parseTestnetCliArgs(badBinDir), /Expected Foundry toolchain directory after --foundry-bin-dir/i);
  }

  // Live mode must reject colliding write and observer RPC URLs without leaking API-key paths or query params.
  assert.throws(
    () => parseTestnetCliArgs(['--rpc-url', 'https://base-sepolia-rpc.publicnode.com']),
    /independent --observer-rpc-url/i,
  );
  let collideErr;
  try {
    parseTestnetCliArgs([
      '--rpc-url', 'https://user:sec@rpc.example.com/v2/MY_SECRET_KEY/?apikey=999',
      '--observer-rpc-url', 'https://user:sec@rpc.example.com/v2/MY_SECRET_KEY?apikey=999',
    ]);
  } catch (err) {
    collideErr = err;
  }
  assert.ok(collideErr, 'Expected colliding RPC URLs to throw');
  assert.match(collideErr.message, /independent --observer-rpc-url/i);
  assert.equal(JSON.stringify({ msg: collideErr.message, actual: collideErr.actual, expected: collideErr.expected }).includes('MY_SECRET_KEY'), false);

  for (const leakArg of [
    ['--private-key', `0x${'11'.repeat(32)}`],
    [`-k=0x${'11'.repeat(32)}`],
    [`-k0x${'11'.repeat(32)}`],
  ]) {
    let keyErr;
    try {
      parseTestnetCliArgs(leakArg);
    } catch (err) {
      keyErr = err;
    }
    assert.ok(keyErr, `Expected ${leakArg[0]} to throw`);
    assert.match(keyErr.message, /private key|keystore|keychain/i);
    assert.equal(keyErr.message.includes('1111111111111111'), false);
  }
  // Malformed or equals-syntax RPC URLs must fail without echoing secret paths/credentials.
  for (const badRpcArgs of [
    ['--rpc-url', 'https://user:sec@rpc.example.com:bad/v2/LEAKED_KEY'],
    ['--rpc-url=https://user:sec@rpc.example.com/v2/LEAKED_KEY'],
    ['--observer-rpc-url=https://user:sec@rpc.example.com/v2/LEAKED_KEY'],
  ]) {
    let urlErr;
    try {
      parseTestnetCliArgs(badRpcArgs);
    } catch (err) {
      urlErr = err;
    }
    assert.ok(urlErr, `Expected ${badRpcArgs.join(' ')} to throw`);
    assert.equal(JSON.stringify({ msg: urlErr.message, input: urlErr.input }).includes('LEAKED_KEY'), false);
  }

  assert.throws(() => parseTestnetCliArgs(['--chain-id', '8453']), /mainnet|allowed testnet/i);
  assert.throws(() => parseTestnetCliArgs(['--salt', `0x${'00'.repeat(32)}`]), /nonzero/i);
  assert.throws(() => parseTestnetCliArgs(['--account', 'a', '--keychain-service', 'b']), /at most one signer/i);
  assert.throws(() => parseTestnetCliArgs(['--unknown']), /unknown option/i);
});

test('summarizeOpStackReceipts accurately totals L2 execution fees and OP-Stack L1 data fees', () => {
  const summary = summarizeOpStackReceipts([
    {
      transactionHash: `0x${'11'.repeat(32)}`,
      blockNumber: '0x48dac00',
      gasUsed: '0x12710',
      effectiveGasPrice: '0x5b8d80',
      l1Fee: '0x123',
      l1GasUsed: '0x640',
      l1GasPrice: '0x35',
    },
    {
      transactionHash: `0x${'22'.repeat(32)}`,
      blockNumber: '0x48dac01',
      gasUsed: '0x128b5',
      effectiveGasPrice: '0x6acfc1',
      l1Fee: '0x355',
      l1GasUsed: '0xf02',
      l1GasPrice: '0x34',
    },
  ]);

  const expectedL2 = 75536n * 6000000n + 75957n * 7000001n;
  const expectedL1 = 291n + 853n;
  assert.equal(summary.transactionCount, 2);
  assert.equal(summary.totalGasUsed, '151493');
  assert.equal(summary.totalL2FeeWei, expectedL2.toString());
  assert.equal(summary.totalL1FeeWei, expectedL1.toString());
  assert.equal(summary.totalFeeWei, (expectedL2 + expectedL1).toString());
  assert.equal(summary.totalL1GasUsed, '5442');
  assert.equal(summary.hasOpStackL1FeeFields, true);
});

test('compareCrossTierRuntime enforces identical addresses, sizes, code hashes, and distinct chain domains', () => {
  const rtA = {
    AVAApplicationRegistry: { address: '0x0000000000000000000000000000000000000001', sizeBytes: 3350, headroomBytes: 21226, extcodehash: `0x${'aa'.repeat(32)}` },
    AVAEvidenceRegistry: { address: '0x0000000000000000000000000000000000000002', sizeBytes: 21702, headroomBytes: 2874, extcodehash: `0x${'bb'.repeat(32)}` },
  };
  const domA = {
    evidenceDomainSeparator: `0x${'01'.repeat(32)}`,
    offchainAnchorDomainSeparator: `0x${'02'.repeat(32)}`,
    requestCommitment: `0x${'03'.repeat(32)}`,
  };
  const domB = {
    evidenceDomainSeparator: `0x${'11'.repeat(32)}`,
    offchainAnchorDomainSeparator: `0x${'12'.repeat(32)}`,
    requestCommitment: `0x${'13'.repeat(32)}`,
  };

  const ok = compareCrossTierRuntime(rtA, rtA, domA, domB);
  assert.equal(ok.contractsCompared, 2);
  assert.equal(ok.identicalAddresses, true);
  assert.equal(ok.identicalRuntimeCodeHashes, true);
  assert.equal(ok.maxRuntimeSize.contract, 'AVAEvidenceRegistry');
  assert.equal(ok.maxRuntimeSize.bytes, 21702);

  const drifted = structuredClone(rtA);
  drifted.AVAEvidenceRegistry.extcodehash = `0x${'cc'.repeat(32)}`;
  assert.throws(() => compareCrossTierRuntime(rtA, drifted, domA, domB), /extcodehash mismatch/i);
  assert.throws(() => compareCrossTierRuntime(rtA, rtA, domA, domA), /domainSeparator/i);
});

test('resolveFoundryBinaries resolves defaults or validates custom forge and cast paths', async () => {
  assert.deepEqual(resolveFoundryBinaries(null), { forgeBin: 'forge', castBin: 'cast' });

  const dir = await mkdtemp(resolve(tmpdir(), 'ava-foundry-bin-test-'));
  try {
    assert.throws(() => resolveFoundryBinaries(dir), /Foundry forge binary not found/i);
    await writeFile(resolve(dir, 'forge'), '');
    assert.throws(() => resolveFoundryBinaries(dir), /Foundry cast binary not found/i);
    await writeFile(resolve(dir, 'cast'), '');
    assert.deepEqual(resolveFoundryBinaries(dir), {
      forgeBin: resolve(dir, 'forge'),
      castBin: resolve(dir, 'cast'),
    });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('assertTouchIdEnrolled accepts enrolled status and fails closed on negative outputs', () => {
  assert.doesNotThrow(() => assertTouchIdEnrolled('ava-admin: enrolled (user-presence)\n'));
  assert.doesNotThrow(() => assertTouchIdEnrolled('Keystore is enrolled with Touch ID (biometry)\n'));
  assert.doesNotThrow(() => assertTouchIdEnrolled('Enrolled'));

  for (const negative of [
    'ava-admin: not enrolled\n',
    'ava-admin: not-enrolled',
    'Status: Not   Enrolled',
    'ava-admin: not yet enrolled',
    'Keystore is not currently enrolled',
    'ava-admin: unenrolled',
    'Touch ID enrolled: false',
    'enrolled: no',
    'enrolled=0',
    'Touch ID: disabled, enrolled: disabled',
    '',
    'unknown status',
  ]) {
    assert.throws(
      () => assertTouchIdEnrolled(negative),
      /not enrolled for Touch ID/i,
      `Expected negative Touch ID status "${negative}" to fail`,
    );
  }
});

test('assertKeystoreSenderMatches validates present keystore addresses and permits omitted metadata', () => {
  const addrA = '0x1111111111111111111111111111111111111111';
  const addrB = '0x2222222222222222222222222222222222222222';
  assert.doesNotThrow(() => assertKeystoreSenderMatches({ version: 3, address: addrA.slice(2) }, addrA));
  assert.doesNotThrow(() => assertKeystoreSenderMatches({ version: 3, address: addrA.toUpperCase() }, addrA));
  assert.doesNotThrow(() => assertKeystoreSenderMatches({ version: 3, crypto: {} }, addrA));
  assert.throws(
    () => assertKeystoreSenderMatches({ version: 3, address: addrA.slice(2) }, addrB),
    /does not match keystore address/i,
  );
  assert.throws(
    () => assertKeystoreSenderMatches({ version: 3, address: 'not-hex' }, addrA),
    /Invalid address field in keystore JSON/i,
  );
});

test('selectLastBroadcastReceipt rejects conflicting block hashes at the highest block', () => {
  const hashA = `0x${'aa'.repeat(32)}`;
  const hashB = `0x${'bb'.repeat(32)}`;
  assert.deepEqual(
    selectLastBroadcastReceipt([
      { blockNumber: '0x0', blockHash: hashA },
    ], 'chain-84532'),
    { blockNumber: 0n, blockHash: hashA },
  );
  assert.deepEqual(
    selectLastBroadcastReceipt([
      { blockNumber: '0x5', blockHash: hashA },
      { blockNumber: '0x7', blockHash: undefined },
      { blockNumber: '0x7', blockHash: hashB },
    ], 'chain-84532'),
    { blockNumber: 7n, blockHash: hashB },
  );
  assert.throws(
    () => selectLastBroadcastReceipt([
      { blockNumber: '0x7', blockHash: hashA },
      { blockNumber: '0x7', blockHash: hashB },
    ], 'chain-84532'),
    /conflicting broadcast block hashes at block 7/,
  );
});

test('assertAccountKeystoreSenderMatches checks FOUNDRY_KEYSTORE_DIR account JSON when present', async () => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-account-ks-test-'));
  const addrA = '0x1111111111111111111111111111111111111111';
  const addrB = '0x2222222222222222222222222222222222222222';
  try {
    await writeFile(resolve(dir, 'ava-admin'), JSON.stringify({ version: 3, address: addrA.slice(2) }));
    await writeFile(resolve(dir, 'broken'), '{bad-json');
    const env = { FOUNDRY_KEYSTORE_DIR: dir };

    await assert.doesNotReject(() => assertAccountKeystoreSenderMatches('ava-admin', addrA, { env }));
    await assert.doesNotReject(() => assertAccountKeystoreSenderMatches('missing-account', addrB, { env }));
    await assert.rejects(
      () => assertAccountKeystoreSenderMatches('ava-admin', addrB, { env }),
      /does not match keystore address/i,
    );
    await assert.rejects(
      () => assertAccountKeystoreSenderMatches('broken', addrA, { env }),
      /Invalid keystore JSON/i,
    );
    await assert.rejects(
      () => assertAccountKeystoreSenderMatches('../outside', addrA, { env }),
      /Invalid Foundry account name/i,
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('runCommandCapture omits environment variables explicitly cleared with undefined', async () => {
  const prev = process.env.ETH_PASSWORD;
  process.env.ETH_PASSWORD = 'must-not-leak-to-touch-id-child';
  try {
    const { stdout } = await runCommandCapture(
      process.execPath,
      ['-e', 'process.stdout.write(String(Object.hasOwn(process.env, "ETH_PASSWORD")))'],
      { env: { ETH_PASSWORD: undefined } },
    );
    assert.equal(stdout, 'false');
  } finally {
    if (prev === undefined) delete process.env.ETH_PASSWORD;
    else process.env.ETH_PASSWORD = prev;
  }
});

test('scrubRpcUrlsFromError redacts secret URLs nested in AggregateError.errors', () => {
  const secretA = 'https://user:pass@rpc-a.example.com/v2/KEY_AAA?token=1';
  const secretB = 'https://rpc-b.example.com/v3/KEY_BBB/';
  const inner = new AggregateError(
    [
      new Error(`inner failure calling ${secretB}`),
      `string error with ${secretA}`,
    ],
    `inner agg ${secretA}`,
  );
  const outer = new AggregateError(
    [new Error(`outer failure calling ${secretA}`), inner],
    `outer agg ${secretB}`,
  );
  scrubRpcUrlsFromError(outer, [secretA, secretB]);
  const serialized = JSON.stringify({
    message: outer.message,
    e0: outer.errors[0].message,
    innerMsg: outer.errors[1].message,
    ie0: outer.errors[1].errors[0].message,
    ie1: outer.errors[1].errors[1],
  });
  for (const leaked of ['KEY_AAA', 'KEY_BBB', 'user:pass', 'token=1']) {
    assert.equal(serialized.includes(leaked), false, `Expected "${leaked}" to be scrubbed from AggregateError`);
  }
  assert.match(outer.errors[0].message, /https:\/\/rpc-a\.example\.com/);
  assert.match(outer.errors[1].errors[0].message, /https:\/\/rpc-b\.example\.com/);
});

test('jsonRpcCall aborts stalled requests after timeoutMs and respects caller signal', async () => {
  const server = createServer((_req, _res) => {
    // Intentionally stall response to trigger request timeout.
  });
  await new Promise(resolveListen => server.listen(0, '127.0.0.1', resolveListen));
  const { port } = server.address();
  const url = `http://127.0.0.1:${port}`;
  try {
    const started = Date.now();
    await assert.rejects(
      jsonRpcCall(url, 'eth_blockNumber', [], { timeoutMs: 80 }),
      err => err?.name === 'TimeoutError' || err?.name === 'AbortError' || /timeout|aborted/i.test(String(err?.message)),
    );
    assert.ok(Date.now() - started < 2_000, 'jsonRpcCall must time out quickly');

    const ac = new AbortController();
    const abortErr = new Error('caller cancelled');
    setTimeout(() => ac.abort(abortErr), 30);
    await assert.rejects(
      jsonRpcCall(url, 'eth_blockNumber', [], { timeoutMs: 5_000, signal: ac.signal }),
      err => err === abortErr || /caller cancelled|abort/i.test(String(err?.message)),
    );
  } finally {
    server.closeAllConnections?.();
    await new Promise(resolveClose => server.close(resolveClose));
  }
});

test('waitForObserverConfirmations records and reports lastError on timeout', async () => {
  const observerClient = {
    async getBlockNumber() {
      throw new Error('HTTP 429 rate limited');
    },
    async getBlock() {
      throw new Error('should not be reached');
    },
  };
  await assert.rejects(
    waitForObserverConfirmations(observerClient, 42n, { confirmations: 2, timeoutMs: 100, pollMs: 20 }),
    /lastHead=-1.*HTTP 429 rate limited/,
  );
});

test('waitForObserverConfirmations passes { cacheTime: 0 } and avoids viem 4000ms block-number cache stall', async () => {
  const seenOpts = [];
  let mockPolls = 0;
  const targetHash = `0x${'ab'.repeat(32)}`;
  const mockObserver = {
    async getBlockNumber(opts) {
      seenOpts.push(opts);
      mockPolls += 1;
      return mockPolls >= 2 ? 12n : 10n;
    },
    async getBlock({ blockNumber }) {
      return { number: blockNumber, hash: targetHash };
    },
  };
  const mockResult = await waitForObserverConfirmations(mockObserver, 10n, {
    expectedBlockHash: targetHash,
    confirmations: 3,
    timeoutMs: 1_000,
    pollMs: 5,
  });
  assert.equal(mockResult.observedConfirmations, 3);
  assert.equal(seenOpts.length, 2);
  for (const opt of seenOpts) {
    assert.deepEqual(opt, { cacheTime: 0 });
  }

  // Real viem client using default cacheTime (4,000ms): without `{ cacheTime: 0 }` on getBlockNumber,
  // the second poll returns the cached 0x1 head for 4,000ms and exceeds the 1,500ms timeout.
  let rpcBlockCalls = 0;
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const reply = result => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }));
    };
    if (body.method === 'eth_blockNumber') {
      rpcBlockCalls += 1;
      return reply(rpcBlockCalls >= 2 ? '0x3' : '0x1');
    }
    if (body.method === 'eth_getBlockByNumber') {
      return reply({
        number: '0x1',
        hash: targetHash,
        parentHash: `0x${'00'.repeat(32)}`,
        nonce: '0x0000000000000000',
        sha3Uncles: `0x${'00'.repeat(32)}`,
        logsBloom: `0x${'00'.repeat(256)}`,
        transactionsRoot: `0x${'00'.repeat(32)}`,
        stateRoot: `0x${'00'.repeat(32)}`,
        receiptsRoot: `0x${'00'.repeat(32)}`,
        miner: '0x0000000000000000000000000000000000000000',
        difficulty: '0x0',
        extraData: '0x',
        size: '0x1',
        gasLimit: '0x1c9c380',
        gasUsed: '0x0',
        timestamp: '0x1',
        transactions: [],
        uncles: [],
      });
    }
    return reply('0x0');
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const rpcUrl = `http://127.0.0.1:${server.address().port}`;
  try {
    const chain = defineChain({
      id: 84532,
      name: 'mock-cache-bypass',
      nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
      rpcUrls: { default: { http: [rpcUrl] } },
    });
    const viemObserver = createPublicClient({ chain, transport: http(rpcUrl, { retryCount: 0 }) });
    const started = Date.now();
    const res = await waitForObserverConfirmations(viemObserver, 1n, {
      expectedBlockHash: targetHash,
      confirmations: 3,
      timeoutMs: 1_500,
      pollMs: 10,
    });
    const elapsed = Date.now() - started;
    assert.equal(res.headBlockNumber, 3n);
    assert.equal(res.observedConfirmations, 3);
    assert.ok(rpcBlockCalls >= 2, `Expected >= 2 live eth_blockNumber RPC calls, got ${rpcBlockCalls}`);
    assert.ok(elapsed < 1_000, `Expected confirmation wait without 4000ms cache stall, took ${elapsed}ms`);
  } finally {
    server.closeAllConnections?.();
    await new Promise(r => server.close(r));
  }
});

test('fetchRawReceiptsBatched batches calls, retries null/transient failures, and preserves order', async () => {
  let active = 0;
  let maxActive = 0;
  const attempts = new Map();
  const hashes = ['0x1', '0x2', '0x3', '0x4', '0x5', '0x6', '0x7'];

  const receipts = await fetchRawReceiptsBatched('https://observer.example.com', hashes, {
    batchSize: 3,
    maxAttempts: 3,
    retryDelayMs: 5,
    rpcCall: async (_url, method, [hash]) => {
      assert.equal(method, 'eth_getTransactionReceipt');
      active += 1;
      if (active > maxActive) maxActive = active;
      try {
        const count = (attempts.get(hash) ?? 0) + 1;
        attempts.set(hash, count);
        await new Promise(r => setTimeout(r, 5));
        if (hash === '0x2' && count === 1) return null;
        if (hash === '0x5' && count === 1) throw new Error('temporary 503');
        return {
          transactionHash: hash,
          blockNumber: '0x1',
          gasUsed: '0x5208',
          effectiveGasPrice: '0x0',
          ok: true,
        };
      } finally {
        active -= 1;
      }
    },
  });

  assert.ok(maxActive <= 3, `Expected max concurrent RPC calls <= 3, got ${maxActive}`);
  assert.deepEqual(receipts.map(r => r.transactionHash), hashes);
  assert.equal(attempts.get('0x2'), 2);
  assert.equal(attempts.get('0x5'), 2);

  await assert.rejects(
    fetchRawReceiptsBatched('https://observer.example.com', ['0xmissing'], {
      maxAttempts: 2,
      retryDelayMs: 1,
      rpcCall: async () => null,
    }),
    /Missing raw receipt for 0xmissing/,
  );
  await assert.rejects(
    fetchRawReceiptsBatched('https://observer.example.com', ['0xboom'], {
      maxAttempts: 2,
      retryDelayMs: 1,
      rpcCall: async () => { throw new Error('HTTP 502 bad gateway'); },
    }),
    /HTTP 502 bad gateway/,
  );

  const ac = new AbortController();
  const stopErr = new Error('aborted receipt fetch');
  ac.abort(stopErr);
  let called = 0;
  await assert.rejects(
    fetchRawReceiptsBatched('https://observer.example.com', ['0xstop'], {
      signal: ac.signal,
      rpcCall: async () => {
        called += 1;
        throw stopErr;
      },
    }),
    err => err === stopErr,
  );
  assert.equal(called, 1);
});

test('selectLastBroadcastReceipt is shared from trust-tier-helpers and re-exported by verify-public-testnet', () => {
  assert.equal(selectLastBroadcastReceipt, sharedSelectLastBroadcastReceipt);
});

test('runDeterministicBroadcast isolates FOUNDRY_BROADCAST, preserves preexisting files and live failure evidence, and supports concurrent runs', async () => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-det-broadcast-'));
  const fakeForge = resolve(dir, 'fake-forge.mjs');
  const sharedChainId = 999888777;
  const fixtureRepo = resolve(dir, 'fixture-repo');
  const fixtureBroadcastDir = resolve(fixtureRepo, 'broadcast', 'DeployAVACore.s.sol', String(sharedChainId));
  const fixtureLatestPath = resolve(fixtureBroadcastDir, 'runDeterministic-latest.json');
  const fixtureOlderPath = resolve(fixtureBroadcastDir, 'older.json');
  const fixtureLatestBytes = Buffer.from('{"sentinel":"preexisting-live-receipt","seq":2}\n');
  const fixtureOlderBytes = Buffer.from('{"sentinel":"preexisting-older-receipt","seq":1}\n');
  const liveBaseDir = resolve(dir, 'live-broadcasts');
  const preexistingLiveDir = resolve(liveBaseDir, 'ava-broadcast-preexisting');
  const preexistingLivePath = resolve(preexistingLiveDir, 'runDeterministic-latest.json');
  const preexistingLiveBytes = Buffer.from('{"sentinel":"preexisting-sibling-live-recovery"}\n');
  const addr = '0x1111111111111111111111111111111111111111';
  const target = '0x2222222222222222222222222222222222222222';
  const salt = `0x${'11'.repeat(32)}`;
  const assertPreexistingIntact = async msg => {
    assert.equal(Buffer.compare(await readFile(fixtureLatestPath), fixtureLatestBytes), 0, `${msg}: latest`);
    assert.equal(Buffer.compare(await readFile(fixtureOlderPath), fixtureOlderBytes), 0, `${msg}: older`);
    assert.equal(Buffer.compare(await readFile(preexistingLivePath), preexistingLiveBytes), 0, `${msg}: live sibling`);
  };
  try {
    // Seed preexisting broadcast receipts exclusively inside this test's temporary fixture repo
    // (never touching REPO_ROOT/broadcast).
    await mkdir(fixtureBroadcastDir, { recursive: true });
    await writeFile(fixtureLatestPath, fixtureLatestBytes);
    await writeFile(fixtureOlderPath, fixtureOlderBytes);
    await mkdir(preexistingLiveDir, { recursive: true });
    await writeFile(preexistingLivePath, preexistingLiveBytes);

    await writeFile(
      fakeForge,
      `#!${process.execPath}
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
const args = process.argv.slice(2);
const bRoot = process.env.FOUNDRY_BROADCAST || resolve(process.cwd(), 'broadcast');
const bDir = resolve(bRoot, 'DeployAVACore.s.sol', '${sharedChainId}');
await mkdir(bDir, { recursive: true });
if (process.env.RECORD_META) {
  await writeFile(process.env.RECORD_META, JSON.stringify({
    args,
    cwd: process.cwd(),
    hasBroadcastEnv: Boolean(process.env.FOUNDRY_BROADCAST),
    broadcastRoot: bRoot,
  }));
}
if (process.env.WRITE_PARTIAL === '1') {
  await writeFile(resolve(bDir, 'runDeterministic-latest.json'), JSON.stringify({ partial: true, run: process.env.RUN_TAG ?? 'x' }));
}
if (process.env.FAIL_FORGE === '1') {
  process.stderr.write('simulated forge failure\\n');
  process.exit(1);
}
const outDir = args[args.indexOf('--out') + 1];
await writeFile(resolve(bDir, 'runDeterministic-latest.json'), JSON.stringify({ transactions: [], receipts: [], run: process.env.RUN_TAG ?? 'ok' }));
await mkdir(resolve(outDir, 'Fake.sol'), { recursive: true });
await writeFile(resolve(outDir, 'Fake.sol/Fake.json'), '{"ok":true}');
`,
    );
    await chmod(fakeForge, 0o755);

    // 1. Two simultaneous runs on the same chainId must use distinct FOUNDRY_BROADCAST roots and not touch fixture broadcast/.
    const metaA = resolve(dir, 'meta-a.json');
    const metaB = resolve(dir, 'meta-b.json');
    const [resA, resB] = await Promise.all([
      runDeterministicBroadcast({
        chainId: sharedChainId,
        bootstrapAddress: addr,
        targetAdminAddress: target,
        salt,
        rpcUrl: 'http://127.0.0.1:8545',
        walletArgs: ['--unlocked'],
        repoRoot: fixtureRepo,
        runDir: dir,
        execCtx: { forgeBin: fakeForge, env: { RECORD_META: metaA, RUN_TAG: 'run-a' } },
      }),
      runDeterministicBroadcast({
        chainId: sharedChainId,
        bootstrapAddress: addr,
        targetAdminAddress: target,
        salt,
        rpcUrl: 'http://127.0.0.1:8545',
        walletArgs: ['--unlocked'],
        repoRoot: fixtureRepo,
        runDir: dir,
        execCtx: { forgeBin: fakeForge, env: { RECORD_META: metaB, RUN_TAG: 'run-b' } },
      }),
    ]);
    const recA = JSON.parse(await readFile(metaA, 'utf8'));
    const recB = JSON.parse(await readFile(metaB, 'utf8'));
    assert.equal(recA.hasBroadcastEnv, true);
    assert.equal(recB.hasBroadcastEnv, true);
    assert.ok(recA.args.includes('--offline'), 'forge script must run with --offline');
    assert.notEqual(recA.broadcastRoot, recB.broadcastRoot, 'concurrent runs must use distinct FOUNDRY_BROADCAST roots');
    assert.notEqual(recA.broadcastRoot, resolve(fixtureRepo, 'broadcast'));
    assert.equal(resA.broadcastJson.run, 'run-a');
    assert.equal(resB.broadcastJson.run, 'run-b');
    assert.ok(recA.broadcastRoot.startsWith(dir) && recB.broadcastRoot.startsWith(dir));
    await assertPreexistingIntact('after concurrent runs');

    const outDirA = recA.args[recA.args.indexOf('--out') + 1];
    const cacheDirA = recA.args[recA.args.indexOf('--cache-path') + 1];
    assert.equal(outDirA, resA.stagedOutDir);
    assert.equal(JSON.parse(await readFile(resolve(outDirA, 'Fake.sol/Fake.json'), 'utf8')).ok, true);
    await resA.cleanup();
    await resB.cleanup();
    assert.equal(existsSync(outDirA), false, 'stagedOutDir must be cleaned up on cleanup()');
    assert.equal(existsSync(cacheDirA), false, 'stagedCacheDir must be cleaned up on cleanup()');
    assert.equal(existsSync(recA.broadcastRoot), false, 'owned rehearsal broadcast root must be cleaned up');
    await assertPreexistingIntact('after concurrent cleanup');

    // 2. Failed rehearsal run cleans up its owned stage and broadcast dirs without touching preexisting files.
    const metaFail = resolve(dir, 'meta-fail.json');
    await assert.rejects(
      runDeterministicBroadcast({
        chainId: sharedChainId,
        bootstrapAddress: addr,
        targetAdminAddress: target,
        salt,
        rpcUrl: 'http://127.0.0.1:8545',
        walletArgs: ['--unlocked'],
        repoRoot: fixtureRepo,
        runDir: dir,
        execCtx: { forgeBin: fakeForge, env: { RECORD_META: metaFail, WRITE_PARTIAL: '1', FAIL_FORGE: '1' } },
      }),
      /simulated forge failure/,
    );
    const failRec = JSON.parse(await readFile(metaFail, 'utf8'));
    assert.equal(existsSync(failRec.args[failRec.args.indexOf('--out') + 1]), false);
    assert.equal(existsSync(failRec.args[failRec.args.indexOf('--cache-path') + 1]), false);
    assert.equal(existsSync(failRec.broadcastRoot), false, 'failed rehearsal must remove owned rehearsal broadcast');
    await assertPreexistingIntact('after failed rehearsal');

    // 3. Failed live run (preserveBroadcastOnFailure: true) keeps run-specific partial broadcast receipts for recovery and attaches path to error.
    const metaLiveFail = resolve(dir, 'meta-live-fail.json');
    const liveCleanupHooks = [];
    let liveFailErr = null;
    try {
      await runDeterministicBroadcast({
        chainId: sharedChainId,
        bootstrapAddress: addr,
        targetAdminAddress: target,
        salt,
        rpcUrl: 'http://127.0.0.1:8545',
        walletArgs: ['--unlocked'],
        preserveBroadcastOnFailure: true,
        broadcastBaseDir: liveBaseDir,
        repoRoot: fixtureRepo,
        registerCleanup: fn => liveCleanupHooks.push(fn),
        runDir: dir,
        execCtx: { forgeBin: fakeForge, env: { RECORD_META: metaLiveFail, WRITE_PARTIAL: '1', FAIL_FORGE: '1', RUN_TAG: 'live-partial' } },
      });
    } catch (err) {
      liveFailErr = err;
    }
    assert.match(liveFailErr?.message ?? '', /simulated forge failure/);
    for (const hook of liveCleanupHooks) await hook();
    const liveFailRec = JSON.parse(await readFile(metaLiveFail, 'utf8'));
    assert.equal(liveFailErr.preservedBroadcastRoot, liveFailRec.broadcastRoot);
    const partialPath = resolve(liveFailRec.broadcastRoot, 'DeployAVACore.s.sol', String(sharedChainId), 'runDeterministic-latest.json');
    assert.equal(existsSync(liveFailRec.args[liveFailRec.args.indexOf('--out') + 1]), false, 'stage dir cleaned up');
    assert.equal(existsSync(partialPath), true, 'partial live broadcast evidence must be preserved on failure');
    assert.equal(JSON.parse(await readFile(partialPath, 'utf8')).run, 'live-partial');
    await rm(liveFailRec.broadcastRoot, { recursive: true, force: true });
    await assertPreexistingIntact('after failed live run teardown');

    // 4. Live run post-broadcast cleanupStage() removes temp stage dirs while retaining live broadcast receipts until cleanupBroadcast().
    const metaLiveOk = resolve(dir, 'meta-live-ok.json');
    const liveOkHooks = [];
    const liveOk = await runDeterministicBroadcast({
      chainId: sharedChainId,
      bootstrapAddress: addr,
      targetAdminAddress: target,
      salt,
      rpcUrl: 'http://127.0.0.1:8545',
      walletArgs: ['--unlocked'],
      preserveBroadcastOnFailure: true,
      broadcastBaseDir: liveBaseDir,
      repoRoot: fixtureRepo,
      registerCleanup: fn => liveOkHooks.push(fn),
      runDir: dir,
      execCtx: { forgeBin: fakeForge, env: { RECORD_META: metaLiveOk, RUN_TAG: 'live-ok' } },
    });
    assert.equal(liveOk.broadcastJson.run, 'live-ok');
    assert.equal(existsSync(liveOk.broadcastRoot), true);
    // Simulating a post-broadcast failure: cleanupStage + registered abort hooks must NOT delete broadcastRoot.
    await liveOk.cleanupStage();
    for (const hook of liveOkHooks) await hook();
    assert.equal(existsSync(liveOk.stagedOutDir), false, 'stagedOutDir removed by cleanupStage');
    assert.equal(existsSync(liveOk.broadcastRoot), true, 'live broadcastRoot preserved across post-broadcast failure');
    // Only explicit cleanupBroadcast() after full completion removes the owned live broadcast directory.
    await liveOk.cleanupBroadcast();
    assert.equal(existsSync(liveOk.broadcastRoot), false);
    await assertPreexistingIntact('after full teardown');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('assertRejectedNotAdmin requires exact NotAdmin(executor) revert and rejects RPC faults, other reverts, and wrong caller', async () => {
  const applicationsAddr = '0x1111111111111111111111111111111111111111';
  const executorAddr = '0x2222222222222222222222222222222222222222';
  const otherAddr = '0x3333333333333333333333333333333333333333';
  const appId = `0x${'aa'.repeat(32)}`;
  const pinnedHash = `0x${'bb'.repeat(32)}`;
  const notAdminExecutorData = encodeErrorResult({ abi: applicationsAbi, errorName: 'NotAdmin', args: [executorAddr] });
  const notAdminOtherData = encodeErrorResult({ abi: applicationsAbi, errorName: 'NotAdmin', args: [otherAddr] });
  const unknownRefData = encodeErrorResult({ abi: applicationsAbi, errorName: 'UnknownReference', args: [BigInt(appId)] });

  let mode = 'not-admin-code3';
  let lastBlockParam = null;
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    lastBlockParam = body.params?.[1] ?? null;
    if (mode === 'http-502') {
      res.writeHead(502, { 'content-type': 'text/plain' });
      res.end('bad gateway');
      return;
    }
    if (mode === 'http-502-with-not-admin') {
      res.writeHead(502, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        jsonrpc: '2.0',
        id: body.id,
        error: { code: 3, message: 'execution reverted', data: notAdminExecutorData },
      }));
      return;
    }
    if (mode === 'http-500-with-not-admin-legacy') {
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        jsonrpc: '2.0',
        id: body.id,
        error: { code: -32000, message: 'execution reverted', data: notAdminExecutorData },
      }));
      return;
    }
    const reply = payload => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, ...payload }));
    };
    if (mode === 'not-admin-code3') {
      reply({ error: { code: 3, message: 'execution reverted', data: notAdminExecutorData } });
    } else if (mode === 'not-admin-legacy') {
      reply({ error: { code: -32000, message: 'execution reverted', data: notAdminExecutorData } });
    } else if (mode === 'success') {
      reply({ result: '0x' });
    } else if (mode === 'wrong-caller') {
      reply({ error: { code: 3, message: 'execution reverted', data: notAdminOtherData } });
    } else if (mode === 'unknown-ref') {
      reply({ error: { code: 3, message: 'execution reverted', data: unknownRefData } });
    } else if (mode === 'empty-revert') {
      reply({ error: { code: 3, message: 'execution reverted', data: '0x' } });
    } else if (mode === 'rpc-32602') {
      reply({ error: { code: -32602, message: 'invalid params' } });
    } else if (mode === 'rpc-32602-with-data') {
      reply({ error: { code: -32602, message: 'invalid params', data: notAdminExecutorData } });
    }
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const chain = defineChain({
    id: 84532,
    name: 'mock-not-admin',
    nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
    rpcUrls: { default: { http: [`http://127.0.0.1:${port}`] } },
  });
  const client = createPublicClient({ chain, transport: http(`http://127.0.0.1:${port}`, { retryCount: 0 }) });
  try {
    mode = 'not-admin-code3';
    await assertRejectedNotAdmin(client, applicationsAddr, executorAddr, appId, {
      blockHash: pinnedHash,
      requireCanonical: true,
      label: 'unit',
    });
    assert.deepEqual(lastBlockParam, { blockHash: pinnedHash, requireCanonical: true });

    mode = 'not-admin-legacy';
    await assertRejectedNotAdmin(client, applicationsAddr, executorAddr, appId, {
      blockHash: pinnedHash,
      requireCanonical: true,
      label: 'unit',
    });

    for (const [badMode, expectedRe] of [
      ['success', /unexpectedly passed requireApplicationAdmin/],
      ['wrong-caller', /expected NotAdmin\(0x2222/i],
      ['unknown-ref', /UnknownReference/],
      ['empty-revert', /expected NotAdmin/],
      ['rpc-32602', /expected NotAdmin/],
      ['rpc-32602-with-data', /expected NotAdmin/],
      ['http-502', /expected NotAdmin/],
      ['http-502-with-not-admin', /expected NotAdmin.*HTTP 502/],
      ['http-500-with-not-admin-legacy', /expected NotAdmin.*HTTP 500/],
    ]) {
      mode = badMode;
      await assert.rejects(
        assertRejectedNotAdmin(client, applicationsAddr, executorAddr, appId, {
          blockHash: pinnedHash,
          requireCanonical: true,
          label: 'unit',
        }),
        expectedRe,
        `Mode "${badMode}" must fail closed`,
      );
    }
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('runPublicTestnetVerification preserves live recovery broadcast on late output/fee failures and cleans up only after write succeeds', async t => {
  if (!existsSync(resolve(REPO_ROOT, '.build/out/AVAGovernanceKernel.sol/AVAGovernanceKernel.json'))) {
    t.skip('Prebuilt Forge artifacts not present in .build/out');
    return;
  }
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-live-recovery-'));
  const liveBroadcastBase = resolve(dir, 'live-broadcasts');
  const eisdirBase = resolve(liveBroadcastBase, 'eisdir');
  const malformedBase = resolve(liveBroadcastBase, 'malformed');
  const okBase = resolve(liveBroadcastBase, 'ok');
  const preexistingSibling = resolve(okBase, 'ava-broadcast-preexisting');
  const preexistingFile = resolve(preexistingSibling, 'keep.json');
  const preexistingBytes = Buffer.from('{"preexisting":true}\n');
  await mkdir(preexistingSibling, { recursive: true });
  await writeFile(preexistingFile, preexistingBytes);

  try {
    await withTempScope(resolve(dir, 'anvil'), async (spawned, runDir, signal) => {
      const startLiveCaseNode = async (tag, { corruptFee = false } = {}) => {
        const anvil = await startEphemeralAnvil(84532, runDir, spawned, `live-${tag}`, { signal });
        const proxy = createServer(async (req, res) => {
          try {
            const chunks = [];
            for await (const c of req) chunks.push(c);
            const bodyText = Buffer.concat(chunks).toString('utf8');
            const upstream = await fetch(anvil.rpcUrl, {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: bodyText,
            });
            let respText = await upstream.text();
            if (corruptFee && bodyText.includes('eth_getTransactionReceipt')) {
              const parsed = JSON.parse(respText);
              if (parsed?.result?.gasUsed) {
                parsed.result.l1Fee = 'not-a-valid-bigint';
                respText = JSON.stringify(parsed);
              }
            }
            if (!res.writableEnded) {
              res.writeHead(upstream.status, { 'content-type': 'application/json' });
              res.end(respText);
            }
          } catch (err) {
            if (!res.headersSent) {
              res.writeHead(502, { 'content-type': 'text/plain' });
            }
            if (!res.writableEnded) {
              res.end(err instanceof Error ? err.message : String(err));
            }
          }
        });
        await new Promise(r => proxy.listen(0, '127.0.0.1', r));
        const observerUrl = `http://127.0.0.1:${proxy.address().port}`;
        return {
          rpcUrl: anvil.rpcUrl,
          observerUrl,
          close: () => new Promise(r => {
            proxy.closeIdleConnections?.();
            proxy.closeAllConnections?.();
            proxy.close(r);
          }),
        };
      };

      const runLiveAttempt = async ({ tag, outputPath, corruptFee = false, broadcastBaseDir }, verifyFn) => {
        const node = await startLiveCaseNode(tag, { corruptFee });
        try {
          const priv = generatePrivateKey();
          const acct = privateKeyToAccount(priv);
          const target = privateKeyToAccount(generatePrivateKey()).address;
          await jsonRpcCall(node.rpcUrl, 'anvil_setBalance', [acct.address, '0x21e19e0c9bab2400000'], { signal });
          const ks = await writeEphemeralKeystore(resolve(dir, `ks-${tag}`), 'boot', priv);
          const promise = runPublicTestnetVerification({
            ...parseTestnetCliArgs([
              '--rpc-url', node.rpcUrl,
              '--observer-rpc-url', node.observerUrl,
              '--keystore', ks.keystorePath,
              '--password-file', ks.passwordPath,
              '--sender', acct.address,
              '--target-admin', target,
              '--confirmations', '1',
              '--skip-app-setup',
              '--skip-mirror-check',
              ...(outputPath ? ['--output', outputPath] : []),
            ]),
            broadcastBaseDir,
          });
          await verifyFn({ acct, rpcUrl: node.rpcUrl, promise });
        } finally {
          await node.close();
        }
      };

      const existingDirOut = resolve(dir, 'out-is-directory');
      await mkdir(existingDirOut, { recursive: true });
      const okReportPath = resolve(dir, 'report-ok.json');

      // Run all three independent live-recovery scenarios concurrently on isolated Anvil chains,
      // waiting for all attempts (and their proxy teardown) to settle before releasing Anvil or temp dirs.
      const outcomes = await Promise.allSettled([
        // 1. Late output write failure (EISDIR) must retain the run's broadcast recovery directory.
        runLiveAttempt({ tag: 'eisdir', outputPath: existingDirOut, broadcastBaseDir: eisdirBase }, async ({ acct, rpcUrl, promise }) => {
          let err1 = null;
          try {
            await promise;
          } catch (err) {
            err1 = err;
          }
          assert.equal(err1?.code, 'EISDIR');
          assert.ok(err1?.preservedBroadcastRoot && err1.preservedBroadcastRoot.startsWith(eisdirBase));
          const receipt1Path = resolve(err1.preservedBroadcastRoot, 'DeployAVACore.s.sol/84532/runDeterministic-latest.json');
          assert.equal(existsSync(receipt1Path), true, 'Broadcast recovery JSON must survive EISDIR output failure');
          const broadcast1 = JSON.parse(await readFile(receipt1Path, 'utf8'));
          const nonce1 = Number(BigInt(await jsonRpcCall(rpcUrl, 'eth_getTransactionCount', [acct.address, 'latest'], { signal })));
          assert.equal(broadcast1.transactions.length, nonce1, 'Preserved broadcast must account for all sent transactions');
          await rm(err1.preservedBroadcastRoot, { recursive: true, force: true });
        }),
        // 2. Malformed fee data during final report building must retain the run's broadcast recovery directory.
        runLiveAttempt({
          tag: 'malformed',
          outputPath: resolve(dir, 'report-malformed.json'),
          corruptFee: true,
          broadcastBaseDir: malformedBase,
        }, async ({ promise }) => {
          let err2 = null;
          try {
            await promise;
          } catch (err) {
            err2 = err;
          }
          assert.match(err2?.message ?? '', /BigInt|not-a-valid-bigint/i);
          assert.ok(err2?.preservedBroadcastRoot && err2.preservedBroadcastRoot.startsWith(malformedBase));
          const receipt2Path = resolve(err2.preservedBroadcastRoot, 'DeployAVACore.s.sol/84532/runDeterministic-latest.json');
          assert.equal(existsSync(receipt2Path), true, 'Broadcast recovery JSON must survive fee summarization failure');
          await rm(err2.preservedBroadcastRoot, { recursive: true, force: true });
        }),
        // 3. Normal live completion writes the output report and removes only its own broadcast directory.
        runLiveAttempt({
          tag: 'ok',
          outputPath: okReportPath,
          corruptFee: false,
          broadcastBaseDir: okBase,
        }, async ({ promise }) => {
          const report3 = await promise;
          assert.equal(report3.status, 'ok');
          const written3 = JSON.parse(await readFile(okReportPath, 'utf8'));
          assert.equal(written3.status, 'ok');
          assert.deepEqual(await readdir(okBase), ['ava-broadcast-preexisting']);
          assert.equal(Buffer.compare(await readFile(preexistingFile), preexistingBytes), 0);
        }),
      ]);
      const firstFailure = outcomes.find(o => o.status === 'rejected');
      if (firstFailure) throw firstFailure.reason;
    });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('local rehearsal honors requested --confirmations depth for final app installation, pins reads to canonical hash, and rejects RPC faults on requireApplicationAdmin', async t => {
  if (!existsSync(resolve(REPO_ROOT, '.build/out/AVAGovernanceKernel.sol/AVAGovernanceKernel.json'))) {
    t.skip('Prebuilt Forge artifacts not present in .build/out');
    return;
  }
  const latestPath = resolve(REPO_ROOT, 'broadcast/DeployAVACore.s.sol/84532/runDeterministic-latest.json');
  const beforeStat = existsSync(latestPath) ? await readFile(latestPath, 'utf8') : null;
  const reqAdminSel = toFunctionSelector('requireApplicationAdmin(address,bytes32)').toLowerCase();
  const activePkgSel = toFunctionSelector('getActivePackageId(bytes32,bytes32)').toLowerCase();
  const origFetch = globalThis.fetch;

  // 1. Normal local rehearsal: verify depth >= 3 and confirm both getActivePackageId and requireApplicationAdmin
  //    pin to EIP-1898 { blockHash, requireCanonical: true } matching the canonical installation hash.
  const observedBlockParams = { activePkg: [], reqAdmin: [] };
  globalThis.fetch = async (input, init) => {
    if (init?.body && typeof init.body === 'string') {
      try {
        const parsed = JSON.parse(init.body);
        const calls = Array.isArray(parsed) ? parsed : [parsed];
        for (const c of calls) {
          if (c?.method === 'eth_call' && typeof c?.params?.[0]?.data === 'string') {
            const d = c.params[0].data.toLowerCase();
            if (d.startsWith(activePkgSel)) observedBlockParams.activePkg.push(c.params[1]);
            if (d.startsWith(reqAdminSel)) observedBlockParams.reqAdmin.push(c.params[1]);
          }
        }
      } catch {}
    }
    return origFetch(input, init);
  };
  let report;
  try {
    report = await runPublicTestnetVerification(
      parseTestnetCliArgs(['--local-rehearsal', '--skip-mirror-check', '--confirmations', '3']),
    );
  } finally {
    globalThis.fetch = origFetch;
  }
  assert.equal(report.status, 'ok');
  assert.equal(report.observerVerification.requiredConfirmations, 3);
  assert.ok(report.observerVerification.observedConfirmations >= 3);
  assert.equal(report.installation.skipped, false);
  assert.equal(report.installation.ready, true);
  assert.equal(report.installation.requiredConfirmations, 3);
  assert.ok(report.installation.observedConfirmations >= 3);
  assert.ok(
    report.installation.headBlockNumber - report.installation.verifiedBlockNumber + 1 >= 3,
    'Final installation must be verified at >= requested confirmation depth',
  );
  assert.equal(
    report.installation.verifiedBlockHash.toLowerCase(),
    report.installation.canonicalBlockHash.toLowerCase(),
    'Installation read point must match confirmed final setup block hash',
  );
  const expectedPin = {
    blockHash: report.installation.canonicalBlockHash.toLowerCase(),
    requireCanonical: true,
  };
  assert.ok(observedBlockParams.activePkg.length >= 1, 'Expected getActivePackageId eth_call');
  assert.ok(observedBlockParams.reqAdmin.length >= 1, 'Expected requireApplicationAdmin eth_call');
  for (const bp of [...observedBlockParams.activePkg, ...observedBlockParams.reqAdmin]) {
    assert.equal(typeof bp, 'object', `Expected EIP-1898 blockHash object, got ${JSON.stringify(bp)}`);
    assert.equal(bp.blockHash?.toLowerCase(), expectedPin.blockHash);
    assert.equal(bp.requireCanonical, true);
  }

  // 2. Injected JSON-RPC -32602 on requireApplicationAdmin must fail closed instead of returning status=ok.
  let injectedFaultHits = 0;
  globalThis.fetch = async (input, init) => {
    if (init?.body && typeof init.body === 'string') {
      try {
        const parsed = JSON.parse(init.body);
        const calls = Array.isArray(parsed) ? parsed : [parsed];
        const hit = calls.find(
          c => c?.method === 'eth_call' && typeof c?.params?.[0]?.data === 'string'
            && c.params[0].data.toLowerCase().startsWith(reqAdminSel),
        );
        if (hit && !Array.isArray(parsed)) {
          injectedFaultHits += 1;
          return new Response(
            JSON.stringify({ jsonrpc: '2.0', id: hit.id, error: { code: -32602, message: 'injected invalid params' } }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }
      } catch {}
    }
    return origFetch(input, init);
  };
  try {
    await assert.rejects(
      runPublicTestnetVerification(
        parseTestnetCliArgs(['--local-rehearsal', '--skip-mirror-check', '--confirmations', '3']),
      ),
      /expected NotAdmin.*requireApplicationAdmin/i,
    );
  } finally {
    globalThis.fetch = origFetch;
  }
  assert.ok(injectedFaultHits >= 1, 'Expected injected -32602 fault on requireApplicationAdmin');

  const afterStat = existsSync(latestPath) ? await readFile(latestPath, 'utf8') : null;
  assert.equal(afterStat, beforeStat, 'Local rehearsal must never create or overwrite repository broadcast receipts');
});

test('jsonRpcCall rejects malformed HTTP 200 JSON-RPC bodies and allows result: null', async () => {
  let payload = 'null';
  const server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(payload);
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${server.address().port}`;
  try {
    for (const bad of ['null', '[]', '"text"', '42', '{}', '{"jsonrpc":"2.0","id":1}']) {
      payload = bad;
      await assert.rejects(
        jsonRpcCall(url, 'eth_blockNumber', []),
        /malformed/i,
        `Expected HTTP 200 body ${bad} to fail closed`,
      );
    }
    payload = '{"jsonrpc":"2.0","id":1,"result":null}';
    assert.equal(await jsonRpcCall(url, 'eth_getTransactionReceipt', ['0x1']), null);
  } finally {
    server.closeAllConnections?.();
    await new Promise(r => server.close(r));
  }
});

test('fetchRawReceiptsBatched rejects malformed non-null receipts and checks abort after retry sleep', async () => {
  for (const badReceipt of ['bad', [], {}, { transactionHash: '0x1' }, { gasUsed: '0x1' }, { transactionHash: '', gasUsed: '0x1' }]) {
    await assert.rejects(
      fetchRawReceiptsBatched('https://observer.example.com', ['0x1'], {
        maxAttempts: 2,
        retryDelayMs: 1,
        rpcCall: async () => badReceipt,
      }),
      /Malformed raw receipt/i,
      `Expected malformed receipt ${JSON.stringify(badReceipt)} to fail closed`,
    );
  }

  const ac = new AbortController();
  const stopErr = new Error('post-sleep abort');
  let calls = 0;
  await assert.rejects(
    fetchRawReceiptsBatched('https://observer.example.com', ['0x1'], {
      maxAttempts: 3,
      retryDelayMs: 25,
      signal: ac.signal,
      rpcCall: async () => {
        calls += 1;
        setTimeout(() => ac.abort(stopErr), 5);
        return null;
      },
    }),
    err => err === stopErr,
  );
  assert.equal(calls, 1);
});

test('waitForTransactionReceiptAbortable enforces timeoutMs and abort signal', async () => {
  const { waitForTransactionReceiptAbortable } = await import('../../deploy/trust-tiers/trust-tier-helpers.mjs');
  assert.equal(typeof waitForTransactionReceiptAbortable, 'function');

  const stalledClient = {
    waitForTransactionReceipt: ({ timeout }) => new Promise((_resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`timed out after ${timeout}ms`)), timeout);
      t.unref?.();
    }),
  };
  await assert.rejects(
    waitForTransactionReceiptAbortable(stalledClient, { hash: `0x${'11'.repeat(32)}`, timeoutMs: 40 }),
    /timed out after 40ms/i,
  );

  const ac = new AbortController();
  const abortErr = new Error('cancelled receipt wait');
  setTimeout(() => ac.abort(abortErr), 20);
  const started = Date.now();
  await assert.rejects(
    waitForTransactionReceiptAbortable(stalledClient, { hash: `0x${'22'.repeat(32)}`, timeoutMs: 5_000, signal: ac.signal }),
    err => err === abortErr,
  );
  assert.ok(Date.now() - started < 1_000, 'waitForTransactionReceiptAbortable must abort promptly');
});

test('waitForTransactionReceiptAbortable cancels real viem polling with zero post-abort RPC calls', async () => {
  const { waitForTransactionReceiptAbortable } = await import('../../deploy/trust-tiers/trust-tier-helpers.mjs');
  const hash = `0x${'ab'.repeat(32)}`;
  const chain = defineChain({
    id: 84532,
    name: 'mock-abort-viem',
    nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
    rpcUrls: { default: { http: ['http://127.0.0.1:1'] } },
  });

  const runAbortCase = async (abortFn, checkErr) => {
    let blockNumber = 0n;
    let rpcCalls = 0;
    const client = createPublicClient({
      chain,
      cacheTime: 0,
      transport: custom({
        async request({ method }) {
          rpcCalls += 1;
          if (method === 'eth_blockNumber') {
            blockNumber += 1n;
            return `0x${blockNumber.toString(16)}`;
          }
          if (method === 'eth_getTransactionReceipt' || method === 'eth_getTransactionByHash') {
            return null;
          }
          return null;
        },
      }),
    });

    const ac = new AbortController();
    const waitPromise = waitForTransactionReceiptAbortable(client, {
      hash,
      pollingInterval: 15,
      timeoutMs: 5_000,
      signal: ac.signal,
    });
    // Wait until polling is actively running without pinning an exact pre-abort count.
    await new Promise(r => setTimeout(r, 45));
    assert.ok(rpcCalls >= 1, 'Expected viem to start polling before abort');
    abortFn(ac);
    const callsAtAbort = rpcCalls;
    await assert.rejects(waitPromise, checkErr);
    await new Promise(r => setTimeout(r, 200));
    const afterAbort = rpcCalls - callsAtAbort;
    assert.equal(afterAbort, 0, `Expected zero RPC calls after abort, observed ${afterAbort}`);
  };

  await runAbortCase(
    ac => ac.abort(),
    err => err?.name === 'AbortError',
  );

  const customReason = new Error('custom cancel reason');
  await runAbortCase(
    ac => ac.abort(customReason),
    err => err === customReason,
  );

  // Timeout path still fires cleanly when not aborted.
  let timeoutRpcCalls = 0;
  let timeoutBlock = 0n;
  const timeoutClient = createPublicClient({
    chain,
    cacheTime: 0,
    transport: custom({
      async request({ method }) {
        timeoutRpcCalls += 1;
        if (method === 'eth_blockNumber') {
          timeoutBlock += 1n;
          return `0x${timeoutBlock.toString(16)}`;
        }
        return null;
      },
    }),
  });
  await assert.rejects(
    waitForTransactionReceiptAbortable(timeoutClient, { hash, pollingInterval: 15, timeoutMs: 60 }),
    /timed out/i,
  );
  assert.ok(timeoutRpcCalls >= 1);
});

test('fetchRawReceiptsBatched and summarizeOpStackReceipts reject wrong transactionHash and mismatched expectedHashes', async () => {
  const hashA = `0x${'aa'.repeat(32)}`;
  const hashB = `0x${'bb'.repeat(32)}`;
  const receiptA = { transactionHash: hashA, blockNumber: '0x1', gasUsed: '0x5208', effectiveGasPrice: '0x1' };
  const receiptB = { transactionHash: hashB, blockNumber: '0x1', gasUsed: '0x5208', effectiveGasPrice: '0x1' };

  await assert.rejects(
    fetchRawReceiptsBatched('https://observer.example.com', [hashA], {
      maxAttempts: 1,
      retryDelayMs: 1,
      rpcCall: async () => receiptB,
    }),
    /Malformed raw receipt|mismatch/i,
  );

  assert.throws(
    () => summarizeOpStackReceipts([receiptB], { expectedHashes: [hashA] }),
    /Malformed raw receipt|mismatch/i,
  );
  assert.throws(
    () => summarizeOpStackReceipts([receiptA], { expectedHashes: [hashA, hashB] }),
    /count mismatch/i,
  );
  assert.throws(
    () => summarizeOpStackReceipts([receiptB, receiptA], { expectedHashes: [hashA, hashB] }),
    /Malformed raw receipt|mismatch/i,
  );
  assert.doesNotThrow(
    () => summarizeOpStackReceipts([receiptA, receiptB], { expectedHashes: [`0x${hashA.slice(2).toUpperCase()}`, hashB] }),
  );
});

test('fetchRawReceiptsBatched and summarizeOpStackReceipts reject missing or malformed required receipt fields', async () => {
  const hashA = `0x${'aa'.repeat(32)}`;
  const baseReceipt = {
    transactionHash: hashA,
    blockNumber: '0x10',
    gasUsed: '0x5208',
    effectiveGasPrice: '0x3b9aca00',
  };

  for (const field of ['blockNumber', 'gasUsed', 'effectiveGasPrice']) {
    const omitted = { ...baseReceipt };
    delete omitted[field];
    await assert.rejects(
      fetchRawReceiptsBatched('https://observer.example.com', [hashA], {
        maxAttempts: 1,
        retryDelayMs: 1,
        rpcCall: async () => omitted,
      }),
      /Malformed raw receipt/i,
      `fetchRawReceiptsBatched must reject missing ${field}`,
    );
    assert.throws(
      () => summarizeOpStackReceipts([omitted]),
      /Malformed raw receipt/i,
      `summarizeOpStackReceipts must reject missing ${field}`,
    );

    for (const badVal of [null, '', '   ', '-1', '-0x1', '0x', '1.5', '1e3', 'abc', true, NaN, -1n, 1.5]) {
      const badReceipt = { ...baseReceipt, [field]: badVal };
      await assert.rejects(
        fetchRawReceiptsBatched('https://observer.example.com', [hashA], {
          maxAttempts: 1,
          retryDelayMs: 1,
          rpcCall: async () => badReceipt,
        }),
        /Malformed raw receipt/i,
        `fetchRawReceiptsBatched must reject ${field}=${String(badVal)}`,
      );
      assert.throws(
        () => summarizeOpStackReceipts([badReceipt]),
        /Malformed raw receipt/i,
        `summarizeOpStackReceipts must reject ${field}=${String(badVal)}`,
      );
    }
  }

  for (const badHash of [undefined, null, '', 'not-hex', '0xzz']) {
    const badReceipt = { ...baseReceipt, transactionHash: badHash };
    await assert.rejects(
      fetchRawReceiptsBatched('https://observer.example.com', [hashA], {
        maxAttempts: 1,
        retryDelayMs: 1,
        rpcCall: async () => badReceipt,
      }),
      /Malformed raw receipt/i,
    );
    assert.throws(
      () => summarizeOpStackReceipts([badReceipt]),
      /Malformed raw receipt/i,
    );
  }

  for (const nonPlain of [null, 'str', [], new Date()]) {
    assert.throws(() => summarizeOpStackReceipts([nonPlain]), /Malformed raw receipt/i);
  }

  assert.throws(
    () => summarizeOpStackReceipts([{ ...baseReceipt, blockNumber: BigInt(Number.MAX_SAFE_INTEGER) + 1n }]),
    /MAX_SAFE_INTEGER/i,
  );
});

test('fetchRawReceiptsBatched and summarizeOpStackReceipts accept valid zero effectiveGasPrice', async () => {
  const hashA = `0x${'cc'.repeat(32)}`;
  const hashB = `0x${'dd'.repeat(32)}`;
  const hexZero = { transactionHash: hashA, blockNumber: '0x1', gasUsed: '0x5208', effectiveGasPrice: '0x0' };
  const bigintZero = { transactionHash: hashB, blockNumber: 2n, gasUsed: 21000n, effectiveGasPrice: 0n };

  const fetched = await fetchRawReceiptsBatched('https://observer.example.com', [hashA, hashB], {
    maxAttempts: 1,
    rpcCall: async (_u, _m, [h]) => (h === hashA ? hexZero : bigintZero),
  });
  assert.deepEqual(fetched, [hexZero, bigintZero]);

  const summary = summarizeOpStackReceipts(fetched, { expectedHashes: [hashA, hashB] });
  assert.equal(summary.transactionCount, 2);
  assert.equal(summary.totalGasUsed, '42000');
  assert.equal(summary.totalL2FeeWei, '0');
  assert.equal(summary.totalFeeWei, '0');
  assert.equal(summary.minEffectiveGasPriceWei, '0');
  assert.equal(summary.maxEffectiveGasPriceWei, '0');
  assert.equal(summary.hasOpStackL1FeeFields, false);
  for (const tx of summary.transactions) {
    assert.equal(tx.effectiveGasPriceWei, '0');
    assert.equal(tx.l2FeeWei, '0');
  }
});

test('fetchRawReceiptsBatched preserves null/undefined retry semantics and validates optional OP-Stack L1 fields', async () => {
  const hashA = `0x${'ee'.repeat(32)}`;
  const validReceipt = { transactionHash: hashA, blockNumber: '0x5', gasUsed: '0x5208', effectiveGasPrice: '0x1' };

  let nullAttempts = 0;
  const retriedNull = await fetchRawReceiptsBatched('https://observer.example.com', [hashA], {
    maxAttempts: 3,
    retryDelayMs: 1,
    rpcCall: async () => {
      nullAttempts += 1;
      return nullAttempts === 1 ? null : nullAttempts === 2 ? undefined : validReceipt;
    },
  });
  assert.equal(nullAttempts, 3);
  assert.deepEqual(retriedNull, [validReceipt]);

  const omittedSummary = summarizeOpStackReceipts(retriedNull, { expectedHashes: [hashA] });
  assert.equal(omittedSummary.hasOpStackL1FeeFields, false);
  assert.equal('l1FeeWei' in omittedSummary.transactions[0], false);
  assert.equal('l1GasUsed' in omittedSummary.transactions[0], false);
  assert.equal('l1GasPriceWei' in omittedSummary.transactions[0], false);

  for (const l1Field of ['l1Fee', 'l1GasUsed', 'l1GasPrice']) {
    const badL1 = { ...validReceipt, [l1Field]: 'not-a-valid-bigint' };
    await assert.rejects(
      fetchRawReceiptsBatched('https://observer.example.com', [hashA], {
        maxAttempts: 1,
        retryDelayMs: 1,
        rpcCall: async () => badL1,
      }),
      /not-a-valid-bigint/i,
      `fetchRawReceiptsBatched must reject malformed optional ${l1Field}`,
    );
    assert.throws(
      () => summarizeOpStackReceipts([badL1]),
      /not-a-valid-bigint/i,
      `summarizeOpStackReceipts must reject malformed optional ${l1Field}`,
    );
  }
});

test('waitForObserverConfirmations rejects null/missing block hash and inspectRuntimeContracts/collectNamedContractsAndDomains pin blockHash', async () => {
  const badObserver = {
    getBlockNumber: async () => 50n,
    getBlock: async () => ({ number: 50n, hash: null }),
  };
  await assert.rejects(
    waitForObserverConfirmations(badObserver, 50n, { confirmations: 1, timeoutMs: 100, pollMs: 10 }),
    /block hash/i,
  );

  const pinnedHash = `0x${'cc'.repeat(32)}`;
  const seenCodeOpts = [];
  const seenReadOpts = [];
  const addr = '0x1111111111111111111111111111111111111111';
  const mockObserver = {
    getCode: async args => {
      seenCodeOpts.push(args);
      return '0x6000';
    },
    readContract: async args => {
      seenReadOpts.push(args);
      if (['domainSeparator', 'commitmentFor'].includes(args.functionName)) return `0x${'01'.repeat(32)}`;
      return addr;
    },
  };
  await inspectRuntimeContracts(mockObserver, { TestContract: addr }, { label: 'pin', blockHash: pinnedHash, requireCanonical: true });
  assert.equal(seenCodeOpts.length, 1);
  assert.equal(seenCodeOpts[0].blockHash, pinnedHash);
  assert.equal(seenCodeOpts[0].requireCanonical, true);

  await collectNamedContractsAndDomains(
    mockObserver,
    {
      applications: addr, identities: addr, authority: addr, packages: addr,
      disclosure: addr, evidence: addr, kernel: addr, requests: addr, challenges: addr,
    },
    addr,
    { appId: `0x${'aa'.repeat(32)}`, executorAddress: addr, blockHash: pinnedHash, requireCanonical: true },
  );
  assert.equal(seenReadOpts.length, 7);
  for (const call of seenReadOpts) {
    assert.equal(call.blockHash, pinnedHash);
    assert.equal(call.requireCanonical, true);
  }
});

test('runPublicTestnetVerification announces preserved live broadcast or removes empty dir on SIGTERM', async () => {
  const { spawn } = await import('node:child_process');
  const { once } = await import('node:events');
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-live-sigterm-'));
  const fakeBin = resolve(dir, 'bin');
  const fakeForge = resolve(fakeBin, 'forge');
  const fakeCast = resolve(fakeBin, 'cast');
  const basePartial = resolve(dir, 'broadcasts-partial');
  const baseEmpty = resolve(dir, 'broadcasts-empty');
  const writePriv = generatePrivateKey();
  const writeAcct = privateKeyToAccount(writePriv);
  const targetAddr = privateKeyToAccount(generatePrivateKey()).address;
  const ks = await writeEphemeralKeystore(resolve(dir, 'ks'), 'boot', writePriv);
  const makeRpcServer = () => createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const reply = result => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }));
    };
    if (body.method === 'eth_chainId') return reply('0x14a34');
    if (body.method === 'eth_getBalance') return reply('0x21e19e0c9bab2400000');
    if (body.method === 'eth_gasPrice') return reply('0x1');
    return reply('0x0');
  });
  const writeSrv = makeRpcServer();
  const obsSrv = makeRpcServer();
  await Promise.all([
    mkdir(fakeBin, { recursive: true }),
    new Promise(r => writeSrv.listen(0, '127.0.0.1', r)),
    new Promise(r => obsSrv.listen(0, '127.0.0.1', r)),
  ]);
  const writeUrl = `http://127.0.0.1:${writeSrv.address().port}`;
  const obsUrl = `http://127.0.0.1:${obsSrv.address().port}`;
  const verifyUrl = new URL('../../deploy/trust-tiers/verify-public-testnet.mjs', import.meta.url).href;
  try {
    await writeFile(fakeCast, '#!/bin/sh\nexit 0\n');
    await chmod(fakeCast, 0o755);
    await writeFile(
      fakeForge,
      `#!${process.execPath}
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
if (process.env.WRITE_PARTIAL === '1') {
  const bDir = resolve(process.env.FOUNDRY_BROADCAST, 'DeployAVACore.s.sol', '84532');
  await mkdir(bDir, { recursive: true });
  await writeFile(resolve(bDir, 'runDeterministic-latest.json'), '{"partial":true}\\n');
}
process.stdout.write('FORGE_READY\\n');
setInterval(() => {}, 1000);
`,
    );
    await chmod(fakeForge, 0o755);

    const runSigtermCase = async (broadcastBaseDir, writePartial) => {
      const driver = `
        import { parseTestnetCliArgs, runPublicTestnetVerification } from ${JSON.stringify(verifyUrl)};
        await runPublicTestnetVerification({
          ...parseTestnetCliArgs([
            '--rpc-url', ${JSON.stringify(writeUrl)},
            '--observer-rpc-url', ${JSON.stringify(obsUrl)},
            '--keystore', ${JSON.stringify(ks.keystorePath)},
            '--password-file', ${JSON.stringify(ks.passwordPath)},
            '--sender', ${JSON.stringify(writeAcct.address)},
            '--target-admin', ${JSON.stringify(targetAddr)},
            '--foundry-bin-dir', ${JSON.stringify(fakeBin)},
            '--confirmations', '1',
            '--skip-app-setup',
            '--skip-mirror-check',
          ]),
          broadcastBaseDir: ${JSON.stringify(broadcastBaseDir)},
        });
      `;
      const child = spawn(process.execPath, ['--input-type=module', '-e', driver], {
        env: { ...process.env, WRITE_PARTIAL: writePartial ? '1' : '0' },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let stderr = '';
      child.stderr.on('data', chunk => { stderr += chunk.toString('utf8'); });
      await new Promise((resolveReady, rejectReady) => {
        const timer = setTimeout(() => rejectReady(new Error(`Timed out waiting for fake forge. stderr=${stderr}`)), 10_000);
        child.once('exit', (code, sig) => {
          clearTimeout(timer);
          rejectReady(new Error(`Child exited early (${sig ?? code}). stderr=${stderr}`));
        });
        // Poll broadcastBaseDir until forge has created the run dir and (when requested) written the partial file.
        const poll = setInterval(async () => {
          try {
            const dirs = await readdir(broadcastBaseDir);
            if (dirs.length === 0) return;
            if (!writePartial) {
              clearInterval(poll);
              clearTimeout(timer);
              setTimeout(resolveReady, 150);
              return;
            }
            const receipt = resolve(broadcastBaseDir, dirs[0], 'DeployAVACore.s.sol/84532/runDeterministic-latest.json');
            if (existsSync(receipt)) {
              clearInterval(poll);
              clearTimeout(timer);
              resolveReady();
            }
          } catch {}
        }, 20);
        timer.unref?.();
        poll.unref?.();
      });
      child.kill('SIGTERM');
      const [code, sig] = await once(child, 'close');
      return { code, sig, stderr, entries: await readdir(broadcastBaseDir) };
    };

    const partialRes = await runSigtermCase(basePartial, true);
    assert.equal(partialRes.sig, null);
    assert.equal(partialRes.code, 143, partialRes.stderr);
    assert.equal(partialRes.entries.length, 1);
    const preservedPath = resolve(basePartial, partialRes.entries[0]);
    assert.match(partialRes.stderr, new RegExp(`Preserved live broadcast recovery directory: ${preservedPath.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
    assert.equal(existsSync(resolve(preservedPath, 'DeployAVACore.s.sol/84532/runDeterministic-latest.json')), true);

    const emptyRes = await runSigtermCase(baseEmpty, false);
    assert.equal(emptyRes.sig, null);
    assert.equal(emptyRes.code, 143, emptyRes.stderr);
    assert.deepEqual(emptyRes.entries, [], 'empty/pre-forge broadcastRoot must be removed on SIGTERM');
    assert.doesNotMatch(emptyRes.stderr, /Preserved live broadcast recovery directory:/);
  } finally {
    writeSrv.closeAllConnections?.();
    obsSrv.closeAllConnections?.();
    await Promise.all([
      new Promise(r => writeSrv.close(r)),
      new Promise(r => obsSrv.close(r)),
    ]);
    await rm(dir, { recursive: true, force: true });
  }
});

test('pre-write non-abort failure removes empty live broadcastRoot without announcing preservation', async () => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-live-prewrite-fail-'));
  const fakeBin = resolve(dir, 'bin');
  const fakeForge = resolve(fakeBin, 'forge');
  const fakeCast = resolve(fakeBin, 'cast');
  const directBase = resolve(dir, 'broadcasts-direct');
  const liveBase = resolve(dir, 'broadcasts-live');
  const writePriv = generatePrivateKey();
  const writeAcct = privateKeyToAccount(writePriv);
  const targetAddr = privateKeyToAccount(generatePrivateKey()).address;
  const ks = await writeEphemeralKeystore(resolve(dir, 'ks'), 'boot', writePriv);
  const makeRpcServer = () => createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const reply = result => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }));
    };
    if (body.method === 'eth_chainId') return reply('0x14a34');
    if (body.method === 'eth_getBalance') return reply('0x21e19e0c9bab2400000');
    if (body.method === 'eth_gasPrice') return reply('0x1');
    return reply('0x0');
  });
  const writeSrv = makeRpcServer();
  const obsSrv = makeRpcServer();
  await Promise.all([
    mkdir(fakeBin, { recursive: true }),
    new Promise(r => writeSrv.listen(0, '127.0.0.1', r)),
    new Promise(r => obsSrv.listen(0, '127.0.0.1', r)),
  ]);
  const writeUrl = `http://127.0.0.1:${writeSrv.address().port}`;
  const obsUrl = `http://127.0.0.1:${obsSrv.address().port}`;
  try {
    await writeFile(fakeCast, '#!/bin/sh\nexit 0\n');
    await chmod(fakeCast, 0o755);
    await writeFile(fakeForge, '#!/bin/sh\necho "pre-write forge failure" >&2\nexit 1\n');
    await chmod(fakeForge, 0o755);

    // 1. Direct runDeterministicBroadcast with preserveBroadcastOnFailure: true
    let directErr = null;
    try {
      await runDeterministicBroadcast({
        chainId: 84532,
        bootstrapAddress: writeAcct.address,
        targetAdminAddress: targetAddr,
        salt: `0x${'11'.repeat(32)}`,
        rpcUrl: writeUrl,
        walletArgs: ['--unlocked'],
        preserveBroadcastOnFailure: true,
        broadcastBaseDir: directBase,
        runDir: dir,
        execCtx: { forgeBin: fakeForge },
      });
    } catch (err) {
      directErr = err;
    }
    assert.match(directErr?.message ?? '', /pre-write forge failure/);
    assert.equal(directErr?.preservedBroadcastRoot, undefined, 'empty broadcastRoot must not be marked preserved');
    assert.deepEqual(await readdir(directBase), [], 'empty broadcastRoot must be removed on non-abort pre-write failure');

    // 2. End-to-end runPublicTestnetVerification live mode
    let liveErr = null;
    const stderrChunks = [];
    const origWrite = process.stderr.write.bind(process.stderr);
    process.stderr.write = (chunk, ...rest) => {
      stderrChunks.push(String(chunk));
      return origWrite(chunk, ...rest);
    };
    try {
      await runPublicTestnetVerification({
        ...parseTestnetCliArgs([
          '--rpc-url', writeUrl,
          '--observer-rpc-url', obsUrl,
          '--keystore', ks.keystorePath,
          '--password-file', ks.passwordPath,
          '--sender', writeAcct.address,
          '--target-admin', targetAddr,
          '--foundry-bin-dir', fakeBin,
          '--confirmations', '1',
          '--skip-app-setup',
          '--skip-mirror-check',
        ]),
        broadcastBaseDir: liveBase,
      });
    } catch (err) {
      liveErr = err;
    } finally {
      process.stderr.write = origWrite;
    }
    assert.match(liveErr?.message ?? '', /pre-write forge failure/);
    assert.equal(liveErr?.preservedBroadcastRoot, undefined, 'live pre-write failure must not attach preservedBroadcastRoot');
    assert.deepEqual(await readdir(liveBase), [], 'live pre-write failure must remove empty broadcastRoot');
    assert.doesNotMatch(stderrChunks.join(''), /Preserved live broadcast recovery directory:/);
  } finally {
    writeSrv.closeAllConnections?.();
    obsSrv.closeAllConnections?.();
    await Promise.all([
      new Promise(r => writeSrv.close(r)),
      new Promise(r => obsSrv.close(r)),
    ]);
    await rm(dir, { recursive: true, force: true });
  }
});
