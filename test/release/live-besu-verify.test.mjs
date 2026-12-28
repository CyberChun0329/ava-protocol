import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { fromRlp } from 'viem';
import {
  buildComposeOverrideYaml,
  buildGenesisForRun,
  buildStaticNodesJson,
  createComposeTeardownRemover,
  encodeQbftExtraData,
  executeLiveTiers,
  parseCliArgs,
  prepareBesuDataDir,
  prepareBesuKeyFile,
  prepareTierForgeCache,
  prepareTierForgeOut,
  runDryRun,
  stageTierFiles,
  validatePinnedBesuImage,
} from '../../deploy/trust-tiers/live-besu-verify.mjs';
import { validateComposeYaml } from '../../deploy/trust-tiers/smoke-trust-tiers.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

test('encodeQbftExtraData matches committed Tier 1 and Tier 2 genesis templates byte-for-byte', async () => {
  const localGenesis = JSON.parse(
    await readFile(resolve(REPO_ROOT, 'deploy/trust-tiers/local-org/genesis-local-qbft.json'), 'utf8'),
  );
  const consortiumGenesis = JSON.parse(
    await readFile(resolve(REPO_ROOT, 'deploy/trust-tiers/consortium/genesis-consortium-qbft.json'), 'utf8'),
  );

  const localEncoded = encodeQbftExtraData(['0x0000000000000000000000000000000000010001']);
  assert.equal(localEncoded.toLowerCase(), localGenesis.extraData.toLowerCase());

  const consortiumEncoded = encodeQbftExtraData([
    '0x0000000000000000000000000000000000020003',
    '0x0000000000000000000000000000000000020001',
    '0x0000000000000000000000000000000000020002',
  ]);
  assert.equal(consortiumEncoded.toLowerCase(), consortiumGenesis.extraData.toLowerCase());

  const decoded = fromRlp(consortiumEncoded, 'hex');
  assert.equal(decoded.length, 5);
  assert.equal(decoded[0], `0x${'00'.repeat(32)}`);
  assert.deepEqual(decoded[1], [
    '0x0000000000000000000000000000000000020001',
    '0x0000000000000000000000000000000000020002',
    '0x0000000000000000000000000000000000020003',
  ]);
  assert.deepEqual(decoded[2], []);
  assert.equal(decoded[3], '0x');
  assert.deepEqual(decoded[4], []);

  assert.throws(() => encodeQbftExtraData([]), /validator/i);
  assert.throws(
    () => encodeQbftExtraData(['0x0000000000000000000000000000000000010001', '0x0000000000000000000000000000000000010001']),
    /duplicate/i,
  );
  assert.throws(() => encodeQbftExtraData(['0x1234']), /invalid validator address/i);
});

test('buildGenesisForRun enforces validator/deployer separation and preserves chain parameters', async () => {
  const template = JSON.parse(
    await readFile(resolve(REPO_ROOT, 'deploy/trust-tiers/local-org/genesis-local-qbft.json'), 'utf8'),
  );
  const validator = '0x1111111111111111111111111111111111111111';
  const deployer = '0x2222222222222222222222222222222222222222';
  const appAdmin = '0x3333333333333333333333333333333333333333';

  const patched = buildGenesisForRun(template, {
    validatorAddresses: [validator],
    allocAddresses: [deployer, appAdmin],
  });

  assert.equal(patched.config.chainId, 313371);
  assert.equal(patched.baseFeePerGas, '0x0');
  assert.equal(patched.extraData, encodeQbftExtraData([validator]));
  assert.deepEqual(Object.keys(patched.alloc).sort(), [deployer, appAdmin]);
  assert.equal(Object.hasOwn(patched.alloc, validator), false);
  assert.notEqual(template.extraData, patched.extraData);

  assert.throws(
    () => buildGenesisForRun(template, { validatorAddresses: [validator], allocAddresses: [validator] }),
    /separate|overlap/i,
  );
});

test('buildStaticNodesJson strips uncompressed 0x04 prefix and formats Besu enode URLs', () => {
  const pubKey = `0x04${'ab'.repeat(64)}`;
  const enodes = buildStaticNodesJson([{ publicKey: pubKey, host: 'validator-1' }]);
  assert.equal(enodes.length, 1);
  assert.match(enodes[0], /^enode:\/\/[0-9a-f]{128}@validator-1:30303$/);
  assert.equal(enodes[0], `enode://${pubKey.slice(4).toLowerCase()}@validator-1:30303`);

  assert.throws(() => buildStaticNodesJson([]), /peer/i);
  assert.throws(() => buildStaticNodesJson([{ publicKey: '0x04abcd', host: 'validator-1' }]), /public key/i);
  assert.throws(() => buildStaticNodesJson([{ publicKey: pubKey, host: 'bad host!' }]), /host/i);
});

test('validatePinnedBesuImage and buildComposeOverrideYaml prevent YAML injection and enforce pinned Besu versions', async () => {
  assert.equal(validatePinnedBesuImage('hyperledger/besu:26.11.3'), 'hyperledger/besu:26.11.3');
  assert.equal(
    validatePinnedBesuImage(`hyperledger/besu:26.11.3@sha256:${'a'.repeat(64)}`),
    `hyperledger/besu:26.11.3@sha256:${'a'.repeat(64)}`,
  );
  assert.throws(() => validatePinnedBesuImage('hyperledger/besu:latest'), /pinned/i);
  assert.throws(() => validatePinnedBesuImage('hyperledger/besu:26.8.0'), />= 26\.8\.1/);
  assert.throws(() => validatePinnedBesuImage('hyperledger/besu:26.11.3}\n    privileged: true'), /pinned/i);

  const tier1Yaml = buildComposeOverrideYaml({
    tier: 'local-org',
    genesisPath: '/tmp/run/genesis-local.json',
    staticNodesPath: '/tmp/run/static-nodes-local.json',
  });
  assert.equal(tier1Yaml, 'services: {}\n');
  assert.equal(tier1Yaml.includes('/opt/besu/config/genesis.json:ro'), false);

  const tier2Yaml = buildComposeOverrideYaml({
    tier: 'consortium',
    genesisPath: '/tmp/run/genesis-consortium.json',
    staticNodesPath: '/tmp/run/static-nodes-consortium.json',
    besuImage: 'hyperledger/besu:26.11.3',
    relayRpcPort: 8554,
    relayDataDir: '/tmp/run/data/consortium-tx-relay',
  });
  assert.match(tier2Yaml, /consortium-tx-relay:/);
  assert.equal(tier2Yaml.includes('  org-a-validator:'), false);
  assert.equal(tier2Yaml.includes('  org-b-validator:'), false);
  assert.equal(tier2Yaml.includes('  org-c-validator:'), false);
  assert.equal(tier2Yaml.includes('  consortium-observer:'), false);
  assert.equal(tier2Yaml.match(/\/opt\/besu\/config\/genesis\.json:ro/g)?.length, 1);
  assert.match(tier2Yaml, /user:\s*"1000:1000"/);
  assert.match(tier2Yaml, /read_only:\s*true/);
  assert.match(tier2Yaml, /cap_drop:\s*\n\s*-\s*ALL/);
  assert.match(tier2Yaml, /no-new-privileges:true/);
  assert.match(tier2Yaml, /\/tmp:rw,exec,nosuid,nodev,size=128m/);
  assert.match(tier2Yaml, /\/tmp\/run\/data\/consortium-tx-relay:\/opt\/besu\/data/);
  assert.match(tier2Yaml, /--rpc-http-api=ETH,NET,WEB3/);
  assert.match(tier2Yaml, /127\.0\.0\.1:8554:8545/);
  assert.equal(tier2Yaml.includes('--node-private-key-file'), false);
  assert.equal(/\t/.test(tier2Yaml), false);

  for (const badPath of [
    '/tmp/"evil"\nprivileged: true',
    '/tmp/$HOME/g.json',
    '/tmp/a\\b.json',
    '/tmp/a:ro',
    './data/bad:path',
    'relay-data',
    'genesis.json',
  ]) {
    assert.throws(
      () => buildComposeOverrideYaml({ tier: 'local-org', genesisPath: badPath, staticNodesPath: '/tmp/s.json' }),
      /Invalid genesisPath/i,
    );
    assert.throws(
      () => buildComposeOverrideYaml({ tier: 'consortium', genesisPath: '/tmp/g.json', staticNodesPath: '/tmp/s.json', relayDataDir: badPath }),
      /Invalid relayDataDir/i,
    );
  }
  for (const protoTier of ['toString', 'constructor', '__proto__']) {
    assert.throws(
      () => buildComposeOverrideYaml({
        tier: protoTier,
        genesisPath: '/tmp/run/genesis.json',
        staticNodesPath: '/tmp/run/static-nodes.json',
      }),
      /Unsupported tier/i,
    );
    await assert.rejects(
      runDryRun({ repoRoot: REPO_ROOT, tier: protoTier }),
      /Invalid tier/i,
    );
  }
  assert.throws(
    () => buildComposeOverrideYaml({
      tier: 'consortium',
      genesisPath: '/tmp/g.json',
      staticNodesPath: '/tmp/s.json',
      relayRpcPort: 70000,
    }),
    /Invalid relayRpcPort/i,
  );
});

test('prepareBesuKeyFile sets mode 0400 before sudo chown 1000:1000 on Linux and fails closed on chown failure', async () => {
  const ops = [];
  const res = await prepareBesuKeyFile('/tmp/validator.key', '0x' + '11'.repeat(32), {
    platform: 'linux',
    uid: 1001,
    writeFileFn: async (p, _d, opts) => { ops.push(['write', p, opts.mode]); },
    chmodFn: async (p, mode) => { ops.push(['chmod', p, mode]); },
    runCmd: async (cmd, args) => { ops.push(['cmd', cmd, args]); return { stdout: '', stderr: '' }; },
  });
  assert.deepEqual(res, { mode: '0400', owner: '1000:1000' });
  assert.deepEqual(ops, [
    ['write', '/tmp/validator.key', 0o600],
    ['chmod', '/tmp/validator.key', 0o400],
    ['cmd', 'sudo', ['-n', 'chown', '1000:1000', '--', '/tmp/validator.key']],
  ]);

  // Chown failure must throw rather than falling back to world-readable 0444.
  const failOps = [];
  await assert.rejects(
    prepareBesuKeyFile('/tmp/validator.key', '0x' + '11'.repeat(32), {
      platform: 'linux',
      uid: 1001,
      writeFileFn: async () => {},
      chmodFn: async (_p, mode) => { failOps.push(mode); },
      runCmd: async () => { throw new Error('sudo not permitted'); },
    }),
    /Unable to assign 1000:1000 ownership/i,
  );
  assert.deepEqual(failOps, [0o400]);
});

test('prepareBesuDataDir sets mode 0700 before chown 1000:1000 on Linux and fails closed on chown failure', async () => {
  const ops = [];
  const res = await prepareBesuDataDir('/tmp/besu-data', {
    platform: 'linux',
    uid: 1001,
    mkdirFn: async (p, opts) => { ops.push(['mkdir', p, opts.mode]); },
    chmodFn: async (p, mode) => { ops.push(['chmod', p, mode]); },
    runCmd: async (cmd, args) => { ops.push(['cmd', cmd, args]); return { stdout: '', stderr: '' }; },
  });
  assert.deepEqual(res, { mode: '0700', owner: '1000:1000' });
  assert.deepEqual(ops, [
    ['mkdir', '/tmp/besu-data', 0o700],
    ['chmod', '/tmp/besu-data', 0o700],
    ['cmd', 'sudo', ['-n', 'chown', '1000:1000', '--', '/tmp/besu-data']],
  ]);

  const direct = await prepareBesuDataDir('/tmp/besu-data-1000', {
    platform: 'linux',
    uid: 1000,
    mkdirFn: async () => {},
    chmodFn: async () => {},
    runCmd: async () => { throw new Error('should not run chown'); },
  });
  assert.deepEqual(direct, { mode: '0700', owner: '1000:1000' });

  const failOps = [];
  await assert.rejects(
    prepareBesuDataDir('/tmp/besu-data', {
      platform: 'linux',
      uid: 1001,
      mkdirFn: async () => {},
      chmodFn: async (_p, mode) => { failOps.push(mode); },
      runCmd: async () => { throw new Error('sudo not permitted'); },
    }),
    /Unable to assign 1000:1000 ownership on Besu data directory/i,
  );
  assert.deepEqual(failOps, [0o700]);
});

test('parseCliArgs validates flags and rejects unknown options or unpinned images', () => {
  assert.deepEqual(parseCliArgs([]), {
    dryRun: false,
    tier: 'all',
    besuImage: 'hyperledger/besu:26.11.3',
    outputPath: null,
    skipPrewarm: false,
    help: false,
  });
  assert.deepEqual(parseCliArgs(['--dry-run', '--tier', 'consortium', '--output', '.tmp/out.json', '--skip-prewarm']), {
    dryRun: true,
    tier: 'consortium',
    besuImage: 'hyperledger/besu:26.11.3',
    outputPath: '.tmp/out.json',
    skipPrewarm: true,
    help: false,
  });
  assert.throws(() => parseCliArgs(['--tier', 'mainnet']), /invalid --tier/i);
  assert.throws(() => parseCliArgs(['--besu-image', 'hyperledger/besu:latest']), /pinned/i);
  assert.throws(() => parseCliArgs(['--unknown-flag']), /unknown option/i);
});

test('validateComposeYaml rejects unexpected, malformed, commented, and duplicate services in Compose templates', async () => {
  const raw = await readFile(resolve(REPO_ROOT, 'deploy/trust-tiers/local-org/besu-qbft-single.compose.yml'), 'utf8');
  const opts = {
    expectedServices: ['validator-1', 'observer-verifier'],
    observerService: 'observer-verifier',
    validatorServices: ['validator-1'],
    validatorsDisableRpc: false,
  };
  const cases = [
    ['debug-shell:\n    image: alpine:latest\n    privileged: true', /unexpected services in Compose template/],
    ['debug_shell:\n    image: alpine:latest', /unexpected services in Compose template/],
    ['Evil.Svc:\n    image: alpine:latest', /unexpected services in Compose template/],
    ['rogue: # extra\n    image: alpine:latest', /unexpected services in Compose template/],
    ['rogue: { image: alpine }', /unrecognized or unsupported service declaration/],
    ['validator-1:\n    image: alpine:latest\n    privileged: true', /duplicate service declaration "validator-1"/],
  ];
  for (const [snippet, expectedError] of cases) {
    const injected = raw.replace(/^networks:/m, `  ${snippet}\n\nnetworks:`);
    assert.throws(
      () => validateComposeYaml('besu-qbft-single.compose.yml', injected, opts),
      expectedError,
      `Expected Compose snippet to fail closed: ${snippet}`,
    );
  }
});

test('runDryRun validates both Besu templates, honors outputPath, and cleans up temp manifests', async () => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-besu-dryrun-'));
  const outPath = resolve(dir, 'dry-run-report.json');
  try {
    const result = await runDryRun({ repoRoot: REPO_ROOT, outputPath: outPath });
    assert.equal(result.mode, 'dry-run');
    assert.equal(result.status, 'ok');
    assert.deepEqual(Object.keys(result.tiers).sort(), ['consortium', 'local-org']);
    assert.equal(result.tiers['local-org'].chainId, 313371);
    assert.equal(result.tiers['local-org'].validatorCount, 1);
    assert.equal(result.tiers.consortium.chainId, 313372);
    assert.equal(result.tiers.consortium.validatorCount, 3);
    assert.equal(result.tiers.consortium.relayService, 'consortium-tx-relay');

    const written = JSON.parse(await readFile(outPath, 'utf8'));
    assert.deepEqual(written, result);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('live-besu-verify GitHub Actions workflow pins actions to SHAs and runs with minimal read permissions', async () => {
  const workflowPath = resolve(REPO_ROOT, '.github/workflows/live-besu-verify.yml');
  const yaml = await readFile(workflowPath, 'utf8');
  assert.match(yaml, /workflow_dispatch:/);
  assert.match(yaml, /permissions:\s*\n\s*contents:\s*read/);
  assert.match(yaml, /persist-credentials:\s*false/);
  assert.match(yaml, /test\/helpers\/\*\*/);
  assert.match(yaml, /node deploy\/trust-tiers\/live-besu-verify\.mjs --tier "\$BESU_VERIFY_TIER" --skip-prewarm/);
  const usesMatches = [...yaml.matchAll(/uses:\s*([^\s#]+)/g)];
  assert.ok(usesMatches.length >= 3, 'Expected pinned GitHub Actions steps');
  for (const [, target] of usesMatches) {
    assert.match(target, /@[0-9a-f]{40}$/, `Action must be pinned to a 40-char commit SHA: ${target}`);
  }
});

test('prepareTierForgeCache isolates per-tier Foundry caches and copies shared cache when present', async () => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-besu-cache-'));
  try {
    const repoA = resolve(dir, 'repo-with-cache');
    await mkdir(resolve(repoA, '.build/cache'), { recursive: true });
    await writeFile(resolve(repoA, '.build/cache/solidity-files-cache.json'), '{"format":"1","files":{}}\n');

    const localCache = await prepareTierForgeCache(repoA, resolve(dir, 'run/local-org'));
    const consortiumCache = await prepareTierForgeCache(repoA, resolve(dir, 'run/consortium'));
    assert.notEqual(localCache, consortiumCache);
    assert.equal(await readFile(resolve(localCache, 'solidity-files-cache.json'), 'utf8'), '{"format":"1","files":{}}\n');
    assert.equal(await readFile(resolve(consortiumCache, 'solidity-files-cache.json'), 'utf8'), '{"format":"1","files":{}}\n');

    // Mutating one tier's cache must not affect the sibling tier or the shared cache.
    await writeFile(resolve(localCache, 'solidity-files-cache.json'), '{"mutated":true}\n');
    assert.equal(await readFile(resolve(consortiumCache, 'solidity-files-cache.json'), 'utf8'), '{"format":"1","files":{}}\n');
    assert.equal(await readFile(resolve(repoA, '.build/cache/solidity-files-cache.json'), 'utf8'), '{"format":"1","files":{}}\n');

    const repoEmpty = resolve(dir, 'repo-empty');
    const emptyCache = await prepareTierForgeCache(repoEmpty, resolve(dir, 'run/empty-tier'));
    assert.equal(emptyCache, resolve(dir, 'run/empty-tier/forge-cache'));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('prepareTierForgeOut and stageTierFiles isolate per-tier --out dirs and pass GENESIS_FILE in composeEnv', async () => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-besu-out-'));
  try {
    const repo = resolve(dir, 'repo');
    await mkdir(resolve(repo, '.build/out/Core.sol'), { recursive: true });
    await writeFile(resolve(repo, '.build/out/Core.sol/Core.json'), '{"v":1}\n');

    const localOut = await prepareTierForgeOut(repo, resolve(dir, 'run/local-org'));
    const consortiumOut = await prepareTierForgeOut(repo, resolve(dir, 'run/consortium'));
    assert.notEqual(localOut, consortiumOut);
    assert.equal(await readFile(resolve(localOut, 'Core.sol/Core.json'), 'utf8'), '{"v":1}\n');
    await writeFile(resolve(localOut, 'Core.sol/Core.json'), '{"mutated":true}\n');
    assert.equal(await readFile(resolve(consortiumOut, 'Core.sol/Core.json'), 'utf8'), '{"v":1}\n');
    assert.equal(await readFile(resolve(repo, '.build/out/Core.sol/Core.json'), 'utf8'), '{"v":1}\n');

    await mkdir(resolve(repo, '.build/cache'), { recursive: true });
    await writeFile(
      resolve(repo, '.build/cache/solidity-files-cache.json'),
      JSON.stringify({ paths: { artifacts: '.build/out', build_infos: '.build/out/build-info' }, files: {} }),
    );
    const localCacheDir = await prepareTierForgeCache(repo, resolve(dir, 'run/local-org'), { forgeOutDir: localOut });
    const rewrittenCache = JSON.parse(await readFile(resolve(localCacheDir, 'solidity-files-cache.json'), 'utf8'));
    assert.equal(rewrittenCache.paths.artifacts, localOut);
    assert.equal(rewrittenCache.paths.build_infos, resolve(localOut, 'build-info'));

    const inRepoTierDir = resolve(repo, '.tmp/live-besu-verify-test/local-org');
    const inRepoOut = await prepareTierForgeOut(repo, inRepoTierDir);
    const inRepoCacheDir = await prepareTierForgeCache(repo, inRepoTierDir, { forgeOutDir: inRepoOut });
    const inRepoCache = JSON.parse(await readFile(resolve(inRepoCacheDir, 'solidity-files-cache.json'), 'utf8'));
    assert.equal(inRepoCache.paths.artifacts, '.tmp/live-besu-verify-test/local-org/forge-out');
    assert.equal(inRepoCache.paths.build_infos, '.tmp/live-besu-verify-test/local-org/forge-out/build-info');

    // Relative forgeOutDir resolves against repoRoot rather than process.cwd().
    const inRepoRelTierDir = resolve(repo, '.tmp/live-besu-verify-test/local-org-rel');
    const relCacheDir = await prepareTierForgeCache(repo, inRepoRelTierDir, {
      forgeOutDir: '.tmp/live-besu-verify-test/local-org/forge-out',
    });
    const relCache = JSON.parse(await readFile(resolve(relCacheDir, 'solidity-files-cache.json'), 'utf8'));
    assert.equal(relCache.paths.artifacts, '.tmp/live-besu-verify-test/local-org/forge-out');
    assert.equal(relCache.paths.build_infos, '.tmp/live-besu-verify-test/local-org/forge-out/build-info');

    // Sibling path sharing repo directory name prefix must remain absolute.
    const siblingOut = resolve(dir, 'repo-other/forge-out');
    const siblingCacheDir = await prepareTierForgeCache(repo, resolve(dir, 'run/sibling'), { forgeOutDir: siblingOut });
    const siblingCache = JSON.parse(await readFile(resolve(siblingCacheDir, 'solidity-files-cache.json'), 'utf8'));
    assert.equal(siblingCache.paths.artifacts, siblingOut);
    assert.equal(siblingCache.paths.build_infos, resolve(siblingOut, 'build-info'));

    // forgeOutDir equal to repoRoot (absolute or '.') maps to '.' and 'build-info'.
    const repoRootCacheDir = await prepareTierForgeCache(repo, resolve(dir, 'run/repo-root-abs'), { forgeOutDir: repo });
    const repoRootCache = JSON.parse(await readFile(resolve(repoRootCacheDir, 'solidity-files-cache.json'), 'utf8'));
    assert.equal(repoRootCache.paths.artifacts, '.');
    assert.equal(repoRootCache.paths.build_infos, 'build-info');

    const dotRootCacheDir = await prepareTierForgeCache(repo, resolve(dir, 'run/repo-root-dot'), { forgeOutDir: '.' });
    const dotRootCache = JSON.parse(await readFile(resolve(dotRootCacheDir, 'solidity-files-cache.json'), 'utf8'));
    assert.equal(dotRootCache.paths.artifacts, '.');
    assert.equal(dotRootCache.paths.build_infos, 'build-info');

    const acct = { address: '0x2222222222222222222222222222222222222222' };
    const actors = { deployer: acct, rootAdmin: acct, appAdmin: acct, executor: acct };
    const localStaged = await stageTierFiles(REPO_ROOT, resolve(dir, 'run'), 'local-org', actors, { prepareForDocker: false });
    const consortiumStaged = await stageTierFiles(REPO_ROOT, resolve(dir, 'run'), 'consortium', actors, { prepareForDocker: false });
    assert.equal(localStaged.composeEnv.GENESIS_FILE, localStaged.genesisPath);
    assert.equal(consortiumStaged.composeEnv.GENESIS_FILE, consortiumStaged.genesisPath);
    assert.ok(localStaged.forgeBroadcastDir.startsWith(resolve(dir, 'run')));
    assert.ok(consortiumStaged.forgeBroadcastDir.startsWith(resolve(dir, 'run')));
    assert.notEqual(localStaged.forgeBroadcastDir, consortiumStaged.forgeBroadcastDir);

    // runDryRun must fail when the Compose template is missing even if the genesis template exists.
    const noComposeRepo = resolve(dir, 'no-compose-repo');
    await mkdir(resolve(noComposeRepo, 'deploy/trust-tiers/local-org'), { recursive: true });
    await writeFile(
      resolve(noComposeRepo, 'deploy/trust-tiers/local-org/genesis-local-qbft.json'),
      await readFile(resolve(REPO_ROOT, 'deploy/trust-tiers/local-org/genesis-local-qbft.json'), 'utf8'),
    );
    await assert.rejects(
      runDryRun({ repoRoot: noComposeRepo, tier: 'local-org' }),
      /Missing Besu compose template/i,
    );

    // Cache-scoped prepareTierForgeOut copies only artifacts and build-infos referenced by non-test entries.
    const scopedRepo = resolve(dir, 'scoped-repo');
    await mkdir(resolve(scopedRepo, '.build/out/Core.sol'), { recursive: true });
    await mkdir(resolve(scopedRepo, '.build/out/Suite.t.sol'), { recursive: true });
    await mkdir(resolve(scopedRepo, '.build/out/Unref.sol'), { recursive: true });
    await mkdir(resolve(scopedRepo, '.build/out/build-info'), { recursive: true });
    await mkdir(resolve(scopedRepo, '.build/cache'), { recursive: true });
    await writeFile(resolve(scopedRepo, '.build/out/Core.sol/Core.json'), '{"core":1}');
    await writeFile(resolve(scopedRepo, '.build/out/Suite.t.sol/Suite.json'), '{"test":1}');
    await writeFile(resolve(scopedRepo, '.build/out/Unref.sol/Unref.json'), '{"unref":1}');
    await writeFile(resolve(scopedRepo, '.build/out/build-info/bid-core.json'), '{"id":"bid-core"}');
    await writeFile(resolve(scopedRepo, '.build/out/build-info/bid-test.json'), '{"id":"bid-test"}');
    await writeFile(resolve(scopedRepo, '.build/out/build-info/bid-orphan.json'), '{"id":"bid-orphan"}');
    await writeFile(
      resolve(scopedRepo, '.build/cache/solidity-files-cache.json'),
      JSON.stringify({
        _format: 'hh-sol-cache-2',
        paths: { artifacts: '.build/out', build_infos: '.build/out/build-info' },
        files: {
          'src/Core.sol': {
            artifacts: { Core: { '0.8.26': { default: { path: 'Core.sol/Core.json', build_id: 'bid-core' } } } },
          },
          'test/Suite.t.sol': {
            artifacts: { Suite: { '0.8.26': { default: { path: 'Suite.t.sol/Suite.json', build_id: 'bid-test' } } } },
          },
        },
        builds: ['bid-core', 'bid-test'],
        profiles: {},
      }),
    );
    const scopedOut = await prepareTierForgeOut(scopedRepo, resolve(dir, 'run/scoped'));
    assert.equal(await readFile(resolve(scopedOut, 'Core.sol/Core.json'), 'utf8'), '{"core":1}');
    assert.equal(await readFile(resolve(scopedOut, 'build-info/bid-core.json'), 'utf8'), '{"id":"bid-core"}');
    await assert.rejects(() => readFile(resolve(scopedOut, 'Suite.t.sol/Suite.json')), { code: 'ENOENT' });
    await assert.rejects(() => readFile(resolve(scopedOut, 'Unref.sol/Unref.json')), { code: 'ENOENT' });
    await assert.rejects(() => readFile(resolve(scopedOut, 'build-info/bid-test.json')), { code: 'ENOENT' });
    await assert.rejects(() => readFile(resolve(scopedOut, 'build-info/bid-orphan.json')), { code: 'ENOENT' });
    // Matching cache rewrites canonical paths and prunes test/ entries whose artifacts were omitted.
    const scopedCacheDir = await prepareTierForgeCache(scopedRepo, resolve(dir, 'run/scoped'), { forgeOutDir: scopedOut });
    const scopedCache = JSON.parse(await readFile(resolve(scopedCacheDir, 'solidity-files-cache.json'), 'utf8'));
    assert.equal(scopedCache.paths.artifacts, scopedOut);
    assert.equal(scopedCache.paths.build_infos, resolve(scopedOut, 'build-info'));
    assert.deepEqual(Object.keys(scopedCache.files), ['src/Core.sol']);
    assert.deepEqual(scopedCache.builds, ['bid-core']);

    // Shared build_id between a retained src/ entry and a pruned test/ entry stays in builds,
    // while a test/ entry whose artifact & build-info are both present in forgeOutDir is retained.
    const mixedRepo = resolve(dir, 'mixed-repo');
    await mkdir(resolve(mixedRepo, '.build/out/Core.sol'), { recursive: true });
    await mkdir(resolve(mixedRepo, '.build/out/Keep.t.sol'), { recursive: true });
    await mkdir(resolve(mixedRepo, '.build/out/build-info'), { recursive: true });
    await mkdir(resolve(mixedRepo, '.build/cache'), { recursive: true });
    await writeFile(resolve(mixedRepo, '.build/out/Core.sol/Core.json'), '{"core":1}');
    await writeFile(resolve(mixedRepo, '.build/out/Keep.t.sol/Keep.json'), '{"keep":1}');
    await writeFile(resolve(mixedRepo, '.build/out/build-info/bid-shared.json'), '{"id":"bid-shared"}');
    await writeFile(
      resolve(mixedRepo, '.build/cache/solidity-files-cache.json'),
      JSON.stringify({
        _format: 'hh-sol-cache-2',
        paths: { artifacts: '.build/out', build_infos: '.build/out/build-info' },
        files: {
          'src/Core.sol': {
            artifacts: { Core: { '0.8.26': { default: { path: 'Core.sol/Core.json', build_id: 'bid-shared' } } } },
          },
          'test/Pruned.t.sol': {
            artifacts: { Pruned: { '0.8.26': { default: { path: 'Pruned.t.sol/Pruned.json', build_id: 'bid-shared' } } } },
          },
          'test/Keep.t.sol': {
            artifacts: { Keep: { '0.8.26': { default: { path: 'Keep.t.sol/Keep.json', build_id: 'bid-shared' } } } },
          },
        },
        builds: ['bid-shared', 'bid-orphan'],
        profiles: {},
      }),
    );
    const mixedOut = resolve(mixedRepo, '.build/out');
    const mixedCacheDir = await prepareTierForgeCache(mixedRepo, resolve(dir, 'run/mixed'), { forgeOutDir: mixedOut });
    const mixedCache = JSON.parse(await readFile(resolve(mixedCacheDir, 'solidity-files-cache.json'), 'utf8'));
    assert.deepEqual(Object.keys(mixedCache.files).sort(), ['src/Core.sol', 'test/Keep.t.sol']);
    assert.deepEqual(mixedCache.builds, ['bid-shared']);

    // Non-conforming cache entry falls back gracefully in both prepareTierForgeOut and prepareTierForgeCache.
    const fallbackRepo = resolve(dir, 'fallback-repo');
    await mkdir(resolve(fallbackRepo, '.build/out/Core.sol'), { recursive: true });
    await mkdir(resolve(fallbackRepo, '.build/cache'), { recursive: true });
    await writeFile(resolve(fallbackRepo, '.build/out/Core.sol/Core.json'), '{"fallback":1}');
    await writeFile(
      resolve(fallbackRepo, '.build/cache/solidity-files-cache.json'),
      JSON.stringify({
        _format: 'hh-sol-cache-2',
        paths: { artifacts: '.build/out', build_infos: '.build/out/build-info' },
        files: { 'src/Core.sol': { legacyEntryWithoutArtifacts: true } },
        builds: ['bid-legacy'],
      }),
    );
    const fallbackOut = await prepareTierForgeOut(fallbackRepo, resolve(dir, 'run/fallback'));
    assert.equal(await readFile(resolve(fallbackOut, 'Core.sol/Core.json'), 'utf8'), '{"fallback":1}');
    const fallbackCacheDir = await prepareTierForgeCache(fallbackRepo, resolve(dir, 'run/fallback'), { forgeOutDir: fallbackOut });
    const fallbackCache = JSON.parse(await readFile(resolve(fallbackCacheDir, 'solidity-files-cache.json'), 'utf8'));
    assert.deepEqual(Object.keys(fallbackCache.files), ['src/Core.sol']);
    assert.deepEqual(fallbackCache.builds, ['bid-legacy']);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('executeLiveTiers preserves deterministic key order under parallel completion and aborts sibling on failure', async () => {
  const started = [];
  const results = await executeLiveTiers(['local-org', 'consortium'], async tier => {
    started.push(tier);
    if (tier === 'local-org') {
      await new Promise(done => setTimeout(done, 40));
    }
    return { tier };
  });
  assert.deepEqual(started, ['local-org', 'consortium']);
  assert.deepEqual(Object.keys(results), ['local-org', 'consortium']);
  assert.deepEqual(results, {
    'local-org': { tier: 'local-org' },
    consortium: { tier: 'consortium' },
  });

  let siblingAborted = false;
  let siblingSettled = false;
  await assert.rejects(
    () => executeLiveTiers(['local-org', 'consortium'], async (tier, signal) => {
      if (tier === 'consortium') {
        await new Promise(done => setTimeout(done, 10));
        throw new Error('consortium boom');
      }
      await new Promise(done => signal.addEventListener('abort', done, { once: true }));
      siblingAborted = true;
      await new Promise(done => setTimeout(done, 15));
      siblingSettled = true;
      return { tier };
    }),
    /consortium boom/,
  );
  assert.equal(siblingAborted, true);
  assert.equal(siblingSettled, true);

  const preAborted = new AbortController();
  const reason = new Error('pre-aborted live tiers');
  preAborted.abort(reason);
  await assert.rejects(
    () => executeLiveTiers(['local-org'], async () => ({ tier: 'local-org' }), preAborted.signal),
    err => err === reason,
  );
  assert.deepEqual(
    await executeLiveTiers([], async () => { throw new Error('must not run'); }),
    {},
  );
});

test('createComposeTeardownRemover runs teardowns concurrently, reclaims data dirs, and always calls rm', async () => {
  const events = [];
  let releaseAll;
  const barrier = new Promise(resolveBarrier => { releaseAll = resolveBarrier; });
  let entered = 0;

  const teardowns = [
    async () => {
      events.push('down-1-start');
      entered += 1;
      if (entered === 2) releaseAll();
      await barrier;
      events.push('down-1-done');
      throw new Error('first teardown failed');
    },
    async () => {
      events.push('down-2-start');
      entered += 1;
      if (entered === 2) releaseAll();
      await barrier;
      events.push('down-2-done');
    },
  ];
  const pendingReclaims = new Set(['/tmp/data-a', '/tmp/data-b']);
  const remover = createComposeTeardownRemover(teardowns, pendingReclaims, {
    reclaimDir: async dir => { events.push(`reclaim:${dir}`); },
    rmFn: async (dir, options) => { events.push(`rm:${dir}:${options.recursive}`); },
  });

  await remover('/tmp/run-dir', { recursive: true, force: true });
  assert.equal(teardowns.length, 0);
  assert.equal(pendingReclaims.size, 0);
  assert.deepEqual(events.slice(0, 2), ['down-2-start', 'down-1-start']);
  assert.ok(events.includes('down-1-done'));
  assert.ok(events.includes('down-2-done'));
  assert.deepEqual(events.slice(-3), ['reclaim:/tmp/data-a', 'reclaim:/tmp/data-b', 'rm:/tmp/run-dir:true']);
});

test('validateComposeYaml enforces discovery disabled, CORS/host-allowlist, loopback ports, and no validator RPC ports', async () => {
  const localRaw = await readFile(resolve(REPO_ROOT, 'deploy/trust-tiers/local-org/besu-qbft-single.compose.yml'), 'utf8');
  const localOpts = {
    expectedServices: ['validator-1', 'observer-verifier'],
    observerService: 'observer-verifier',
    validatorServices: ['validator-1'],
    validatorsDisableRpc: false,
  };
  assert.doesNotThrow(() => validateComposeYaml('local', localRaw, localOpts));

  // Missing --discovery-enabled=false fails closed.
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('      - --discovery-enabled=false\n', ''), localOpts),
    /discovery-enabled=false/i,
  );
  // RPC-enabled service missing --rpc-http-cors-origins=none fails closed.
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('      - --rpc-http-cors-origins=none\n', ''), localOpts),
    /rpc-http-cors-origins=none/i,
  );
  // RPC-enabled service missing --host-allowlist= (or empty value) fails closed.
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('      - --host-allowlist=validator-1,localhost,127.0.0.1\n', ''), localOpts),
    /host-allowlist/i,
  );
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('--host-allowlist=validator-1,localhost,127.0.0.1', '--host-allowlist='), localOpts),
    /host-allowlist/i,
  );
  // RPC-enabled service with non-loopback or missing ports fails closed.
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('127.0.0.1:8545:8545', '8545:8545'), localOpts),
    /127\.0\.0\.1|loopback/i,
  );
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('127.0.0.1:8545:8545', '0.0.0.0:8545:8545'), localOpts),
    /127\.0\.0\.1|loopback/i,
  );
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('    ports:\n      - "127.0.0.1:8545:8545"\n', ''), localOpts),
    /ports/i,
  );

  // RPC-disabled consortium validators must not publish host ports.
  const consRaw = await readFile(resolve(REPO_ROOT, 'deploy/trust-tiers/consortium/besu-qbft-3val.compose.yml'), 'utf8');
  const consOpts = {
    expectedServices: ['org-a-validator', 'org-b-validator', 'org-c-validator', 'consortium-observer'],
    observerService: 'consortium-observer',
    validatorServices: ['org-a-validator', 'org-b-validator', 'org-c-validator'],
    validatorsDisableRpc: true,
  };
  assert.doesNotThrow(() => validateComposeYaml('consortium', consRaw, consOpts));
  const valWithPort = consRaw.replace(
    '      - --rpc-http-enabled=false\n',
    '      - --rpc-http-enabled=false\n    ports:\n      - "127.0.0.1:30303:30303"\n',
  );
  assert.throws(
    () => validateComposeYaml('consortium', valWithPort, consOpts),
    /ports/i,
  );

  // Duplicate ports: block must fail closed even if the first block is loopback-only.
  const dupPorts = localRaw.replace(
    '    ports:\n      - "127.0.0.1:8545:8545"\n',
    '    ports:\n      - "127.0.0.1:8545:8545"\n    ports:\n      - "0.0.0.0:8545:8545"\n',
  );
  assert.throws(
    () => validateComposeYaml('local', dupPorts, localOpts),
    /duplicate ports/i,
  );

  // Omitted or bare --rpc-http-enabled and conflicting overrides must fail closed.
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('      - --rpc-http-enabled=true\n', ''), localOpts),
    /rpc-http-enabled/i,
  );
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('--rpc-http-enabled=true', '--rpc-http-enabled'), localOpts),
    /rpc-http-enabled/i,
  );
  assert.throws(
    () => validateComposeYaml('consortium', consRaw.replace('      - --rpc-http-enabled=false\n', '      - --rpc-http-enabled=false\n      - --rpc-http-enabled=true\n'), consOpts),
    /rpc-http-enabled/i,
  );

  // Commented-out or overridden --discovery-enabled must fail closed.
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('      - --discovery-enabled=false\n', '      # - --discovery-enabled=false\n'), localOpts),
    /discovery-enabled=false/i,
  );
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('      - --discovery-enabled=false\n', '      - --discovery-enabled=false\n      - --discovery-enabled=true\n'), localOpts),
    /discovery-enabled/i,
  );

  // Commented-out or overridden --rpc-http-cors-origins must fail closed.
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('      - --rpc-http-cors-origins=none\n', '      # - --rpc-http-cors-origins=none\n'), localOpts),
    /rpc-http-cors-origins=none/i,
  );
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('      - --rpc-http-cors-origins=none\n', '      - --rpc-http-cors-origins=none\n      - --rpc-http-cors-origins=*\n'), localOpts),
    /rpc-http-cors-origins/i,
  );

  // Empty, quoted-empty, wildcard, commented, or overridden --host-allowlist must fail closed.
  for (const badAllowlist of [
    '      # - --host-allowlist=validator-1,localhost,127.0.0.1\n',
    '      - --host-allowlist=\n',
    '      - --host-allowlist=""\n',
    "      - --host-allowlist=''\n",
    '      - --host-allowlist=*\n',
    '      - --host-allowlist=all\n',
    '      - --host-allowlist=ALL\n',
    '      - --host-allowlist=localhost,*\n',
    '      - --host-allowlist=validator-1,localhost,127.0.0.1\n      - --host-allowlist=*\n',
  ]) {
    assert.throws(
      () => validateComposeYaml('local', localRaw.replace('      - --host-allowlist=validator-1,localhost,127.0.0.1\n', badAllowlist), localOpts),
      /host-allowlist/i,
      `Expected bad allowlist to fail closed: ${badAllowlist.trim()}`,
    );
  }

  // Conflicting --rpc-http-api override must fail closed.
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('      - --rpc-http-api=ETH,NET,WEB3\n', '      - --rpc-http-api=ETH,NET,WEB3\n      - --rpc-http-api=ETH,ADMIN\n'), localOpts),
    /rpc-http-api/i,
  );

  // network_mode, env_file, entrypoint, YAML merge, mismatched port quotes, observer sync override, and any BESU_* env overrides must fail closed.
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('    restart: unless-stopped\n', '    network_mode: host\n    restart: unless-stopped\n'), localOpts),
    /network_mode/i,
  );
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('    restart: unless-stopped\n', '    env_file:\n      - ./override.env\n    restart: unless-stopped\n'), localOpts),
    /env_file/i,
  );
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('    restart: unless-stopped\n', '    entrypoint: ["/bin/sh"]\n    restart: unless-stopped\n'), localOpts),
    /entrypoint/i,
  );
  for (const [snippet, pattern] of [
    ['    privileged: true\n', /privileged/i],
    ['    cap_add:\n      - NET_ADMIN\n', /cap_add/i],
    ['    pid: host\n', /pid/i],
    ['    ipc: host\n', /ipc/i],
    ['    devices:\n      - /dev/fuse:/dev/fuse\n', /devices/i],
  ]) {
    assert.throws(
      () => validateComposeYaml('local', localRaw.replace('    restart: unless-stopped\n', `${snippet}    restart: unless-stopped\n`), localOpts),
      pattern,
      `Expected forbidden Compose key ${snippet.trim()} to fail closed`,
    );
  }
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('    restart: unless-stopped\n', '    <<: *defaults\n    restart: unless-stopped\n'), localOpts),
    /YAML merge/i,
  );
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('"127.0.0.1:8545:8545"', `"127.0.0.1:8545:8545'`), localOpts),
    /127\.0\.0\.1/i,
  );
  assert.throws(
    () => validateComposeYaml('local', localRaw.replace('      - --sync-mode=FULL\n', '      - --sync-mode=FULL\n      - --sync-mode=SNAP\n'), localOpts),
    /FULL sync/i,
  );
  for (const envName of [
    'BESU_RPC_HTTP_ENABLED',
    'BESU_DISCOVERY_ENABLED',
    'BESU_RPC_HTTP_CORS_ORIGINS',
    'BESU_HOST_ALLOWLIST',
    'BESU_NODE_PRIVATE_KEY_FILE',
    'BESU_BOOTNODES',
    'BESU_RPC_HTTP_API',
    'BESU_RPC_WS_ENABLED',
    'BESU_CONFIG_FILE',
  ]) {
    assert.throws(
      () => validateComposeYaml('local', localRaw.replace('    restart: unless-stopped\n', `    environment:\n      - ${envName}=override\n    restart: unless-stopped\n`), localOpts),
      new RegExp(envName),
      `Expected ${envName} env override to fail closed`,
    );
  }
});
