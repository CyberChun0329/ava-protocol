#!/usr/bin/env node
/**
 * Live Hyperledger Besu QBFT verification runner for AVA Protocol Tier 1 (313371)
 * and Tier 2 (313372) reference templates.
 *
 * Follows `deploy/trust-tiers/README.md`:
 * - Generates ephemeral non-committed validator keys and operational keys outside VCS.
 * - Encodes QBFT_EXTRA_DATA and generates static-nodes.json + hardened Compose overrides
 *   without modifying committed templates.
 * - Starts real `hyperledger/besu` containers (`besu-qbft-single.compose.yml` and
 *   `besu-qbft-3val.compose.yml` + hardened non-validator `consortium-tx-relay`).
 * - Deploys AVA Core with `forge script script/DeployAVACore.s.sol:DeployAVACore`
 *   using `--legacy --with-gas-price 0 --broadcast --slow` and an ephemeral keystore.
 * - Reads and verifies deployments exclusively through each tier's independent observer RPC
 *   (`exportPublicDeployment`, `AvaExtensions.verify`, `verifyInstallation`, cross-tier
 *   14-contract address & runtime `extcodehash` identity, and EIP-712 domain separation).
 * - Tears down all containers, volumes and temporary keys on completion or interruption.
 */
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { chmod, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import {
  createPublicClient,
  createWalletClient,
  defineChain,
  fromRlp,
  http,
  isAddress,
  toRlp,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { AvaExtensions, AvaSdk } from '@ava-protocol/sdk';
import { exportPublicDeployment, foundryArtifactLoader } from '@ava-protocol/sdk/deployment';
import {
  REPO_ROOT,
  idHash,
  withTempScope,
} from '../../scripts/local-core-harness.mjs';
import { isMainModule, runParallelFailFast, throwIfAborted } from '../../scripts/script-helpers.mjs';
import {
  MIN_BESU_VERSION,
  PINNED_BESU_IMAGE_RE,
  collectNamedContractsAndDomains,
  compareCrossTierRuntime,
  compareSemver,
  inspectRuntimeContracts,
  loadFoundryBroadcastJson,
  loadSingleArtifact,
  prepareTierForgeCache,
  prepareTierForgeOut,
  runCommandCapture,
  runSyntheticAppSetupAndVerifyInstallation,
  selectLastBroadcastReceipt,
  waitForEvmNode,
  waitForObserverConfirmations,
  waitForTransactionReceiptAbortable,
  writeEphemeralKeystore,
  writeJsonReport,
} from './trust-tier-helpers.mjs';

export { prepareTierForgeCache, prepareTierForgeOut };

const DEFAULT_BESU_IMAGE = 'hyperledger/besu:26.11.3';
const SAFE_YAML_PATH_RE = /^(?:\/|\.\.?\/)[^\r\n\t"'\\$`:]+$/;
const DEFAULT_ALLOC_BALANCE = '0x200000000000000000000000000000000000000000000000000000000000000';
const TEMP_PREFIX = resolve(REPO_ROOT, '.tmp/live-besu-verify');
const SAFE_HOSTNAME_RE = /^[a-z0-9][a-z0-9.-]*$/;
const PUBKEY_128_RE = /^[0-9a-fA-F]{128}$/;

const CONSORTIUM_RELAY_RPC_PORT = 8554;

const TIER_SPECS = Object.freeze(Object.assign(Object.create(null), {
  'local-org': {
    templateGenesis: 'deploy/trust-tiers/local-org/genesis-local-qbft.json',
    composeTemplate: 'deploy/trust-tiers/local-org/besu-qbft-single.compose.yml',
    validatorHosts: ['validator-1'],
    dataServices: ['validator-1', 'observer-verifier'],
    writeRpcUrl: 'http://127.0.0.1:8545',
    observerRpcUrl: 'http://127.0.0.1:8546',
    minWritePeers: 1,
    relayService: null,
    buildComposeEnv: ({ besuImage, validators, dataDirs, genesisPath, staticNodesPath }) => ({
      BESU_IMAGE: besuImage,
      GENESIS_FILE: genesisPath,
      VALIDATOR_1_KEY_FILE: validators[0].keyFile,
      VALIDATOR_1_DATA_DIR: dataDirs['validator-1'],
      OBSERVER_DATA_DIR: dataDirs['observer-verifier'],
      STATIC_NODES_FILE: staticNodesPath,
    }),
  },
  consortium: {
    templateGenesis: 'deploy/trust-tiers/consortium/genesis-consortium-qbft.json',
    composeTemplate: 'deploy/trust-tiers/consortium/besu-qbft-3val.compose.yml',
    validatorHosts: ['org-a-validator', 'org-b-validator', 'org-c-validator'],
    dataServices: ['org-a-validator', 'org-b-validator', 'org-c-validator', 'consortium-observer', 'consortium-tx-relay'],
    relayRpcPort: CONSORTIUM_RELAY_RPC_PORT,
    writeRpcUrl: `http://127.0.0.1:${CONSORTIUM_RELAY_RPC_PORT}`,
    observerRpcUrl: 'http://127.0.0.1:8555',
    minWritePeers: 3,
    relayService: 'consortium-tx-relay',
    buildComposeEnv: ({ besuImage, validators, dataDirs, genesisPath, staticNodesPath }) => ({
      BESU_IMAGE: besuImage,
      GENESIS_FILE: genesisPath,
      ORG_A_KEY_FILE: validators[0].keyFile,
      ORG_B_KEY_FILE: validators[1].keyFile,
      ORG_C_KEY_FILE: validators[2].keyFile,
      ORG_A_DATA_DIR: dataDirs['org-a-validator'],
      ORG_B_DATA_DIR: dataDirs['org-b-validator'],
      ORG_C_DATA_DIR: dataDirs['org-c-validator'],
      CONSORTIUM_OBSERVER_DATA_DIR: dataDirs['consortium-observer'],
      STATIC_NODES_FILE: staticNodesPath,
    }),
  },
}));

const ALLOWED_TIERS = new Set([...Object.keys(TIER_SPECS), 'all']);

export function validatePinnedBesuImage(image) {
  assert.equal(typeof image, 'string', 'Besu image must be a string');
  const match = image.match(PINNED_BESU_IMAGE_RE);
  assert.ok(
    match,
    `Besu image must be pinned as hyperledger/besu:X.Y.Z[@sha256:<digest>] (got "${image}")`,
  );
  const version = [Number(match[1]), Number(match[2]), Number(match[3])];
  assert.ok(
    compareSemver(version, MIN_BESU_VERSION) >= 0,
    `Besu image version ${version.join('.')} must be >= ${MIN_BESU_VERSION.join('.')}`,
  );
  return image;
}

export function encodeQbftExtraData(validatorAddresses) {
  assert.ok(Array.isArray(validatorAddresses) && validatorAddresses.length > 0, 'At least one QBFT validator address is required');
  const seen = new Set();
  const normalized = validatorAddresses.map(raw => {
    assert.ok(typeof raw === 'string' && isAddress(raw), `Invalid validator address: ${String(raw)}`);
    const lower = raw.toLowerCase();
    assert.equal(seen.has(lower), false, `Duplicate validator address: ${lower}`);
    seen.add(lower);
    return lower;
  });
  normalized.sort();
  return toRlp([`0x${'00'.repeat(32)}`, normalized, [], '0x', []]);
}

export function buildGenesisForRun(
  templateGenesis,
  { validatorAddresses, allocAddresses, balanceHex = DEFAULT_ALLOC_BALANCE },
) {
  assert.ok(templateGenesis && typeof templateGenesis === 'object', 'templateGenesis object is required');
  assert.ok(Array.isArray(allocAddresses) && allocAddresses.length > 0, 'At least one alloc address is required');
  const validatorSet = new Set(validatorAddresses.map(a => a.toLowerCase()));
  const alloc = {};
  for (const raw of allocAddresses) {
    assert.ok(typeof raw === 'string' && isAddress(raw), `Invalid alloc address: ${String(raw)}`);
    const lower = raw.toLowerCase();
    assert.equal(
      validatorSet.has(lower),
      false,
      `Operational/deployer address ${lower} must remain separate from QBFT validator keys (overlap detected)`,
    );
    alloc[lower] = { balance: balanceHex };
  }
  const cloned = structuredClone(templateGenesis);
  cloned.extraData = encodeQbftExtraData(validatorAddresses);
  cloned.alloc = alloc;
  return cloned;
}

export function buildStaticNodesJson(peers) {
  assert.ok(Array.isArray(peers) && peers.length > 0, 'At least one static peer is required');
  return peers.map(({ publicKey, host, port = 30303 }) => {
    assert.ok(typeof host === 'string' && SAFE_HOSTNAME_RE.test(host), `Invalid static-node host: ${String(host)}`);
    assert.ok(Number.isInteger(port) && port >= 1 && port <= 65535, `Invalid static-node port: ${String(port)}`);
    assert.equal(typeof publicKey, 'string', 'Invalid peer public key');
    let hex = publicKey.startsWith('0x') ? publicKey.slice(2) : publicKey;
    if (hex.length === 130 && hex.toLowerCase().startsWith('04')) {
      hex = hex.slice(2);
    }
    assert.match(hex, PUBKEY_128_RE, 'Peer public key must be a 64-byte uncompressed secp256k1 key');
    return `enode://${hex.toLowerCase()}@${host}:${port}`;
  });
}

export function buildComposeOverrideYaml({
  tier,
  genesisPath,
  staticNodesPath,
  besuImage = DEFAULT_BESU_IMAGE,
  relayRpcPort = TIER_SPECS.consortium.relayRpcPort,
  relayDataDir = './data/consortium-tx-relay',
}) {
  const spec = TIER_SPECS[tier];
  assert.ok(spec, `Unsupported tier: ${String(tier)}`);
  validatePinnedBesuImage(besuImage);
  assert.ok(typeof genesisPath === 'string' && SAFE_YAML_PATH_RE.test(genesisPath), 'Invalid genesisPath for Compose YAML');
  assert.ok(typeof staticNodesPath === 'string' && SAFE_YAML_PATH_RE.test(staticNodesPath), 'Invalid staticNodesPath for Compose YAML');
  assert.ok(typeof relayDataDir === 'string' && SAFE_YAML_PATH_RE.test(relayDataDir), 'Invalid relayDataDir for Compose YAML');
  assert.ok(Number.isInteger(relayRpcPort) && relayRpcPort >= 1 && relayRpcPort <= 65535, `Invalid relayRpcPort: ${String(relayRpcPort)}`);

  if (!spec.relayService) {
    return 'services: {}\n';
  }
  const lines = ['services:'];

  lines.push(
    `  ${spec.relayService}:`,
    `    image: \${BESU_IMAGE:-${besuImage}}`,
    '    user: "1000:1000"',
    '    read_only: true',
    '    cap_drop:',
    '      - ALL',
    '    security_opt:',
    '      - no-new-privileges:true',
    '    tmpfs:',
    '      - /tmp:rw,exec,nosuid,nodev,size=128m',
    '    restart: unless-stopped',
    '    depends_on:',
    ...spec.validatorHosts.map(host => `      - ${host}`),
    '    command:',
    '      - --genesis-file=/opt/besu/config/genesis.json',
    '      - --data-path=/opt/besu/data',
    '      - --static-nodes-file=/opt/besu/config/static-nodes.json',
    '      - --Xdns-enabled=true',
    '      - --Xdns-update-enabled=true',
    '      - --min-gas-price=0',
    '      - --p2p-host=0.0.0.0',
    '      - --p2p-port=30303',
    '      - --discovery-enabled=false',
    '      - --sync-mode=FULL',
    '      - --rpc-http-enabled=true',
    '      - --rpc-http-host=0.0.0.0',
    '      - --rpc-http-port=8545',
    '      - --rpc-http-api=ETH,NET,WEB3',
    '      - --rpc-http-cors-origins=none',
    `      - --host-allowlist=${spec.relayService},localhost,127.0.0.1`,
    '    ports:',
    `      - "127.0.0.1:${relayRpcPort}:8545"`,
    '    volumes:',
    `      - "${genesisPath}:/opt/besu/config/genesis.json:ro"`,
    `      - "${staticNodesPath}:/opt/besu/config/static-nodes.json:ro"`,
    `      - "${relayDataDir}:/opt/besu/data"`,
    '    networks:',
    '      - ava_consortium_p2p',
    '      - ava_consortium_rpc',
    '',
  );
  return lines.join('\n');
}

export function parseCliArgs(argv) {
  const opts = {
    dryRun: false,
    tier: 'all',
    besuImage: DEFAULT_BESU_IMAGE,
    outputPath: null,
    skipPrewarm: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--dry-run') {
      opts.dryRun = true;
    } else if (arg === '--skip-prewarm') {
      opts.skipPrewarm = true;
    } else if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--tier') {
      const value = argv[++i];
      assert.ok(value && ALLOWED_TIERS.has(value), `Invalid --tier "${String(value)}" (expected local-org, consortium, or all)`);
      opts.tier = value;
    } else if (arg === '--besu-image') {
      const value = argv[++i];
      assert.ok(value && !value.startsWith('-'), 'Expected image reference after --besu-image');
      opts.besuImage = validatePinnedBesuImage(value);
    } else if (arg === '--output') {
      const value = argv[++i];
      assert.ok(value && !value.startsWith('-'), 'Expected file path after --output');
      opts.outputPath = value;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }
  return opts;
}

async function assignBesuOwner1000(
  targetPath,
  { kindLabel, modeLabel, platform = process.platform, uid = process.getuid?.(), runCmd = runCommandCapture, spawned, signal },
) {
  if (uid === 1000) {
    return { mode: modeLabel, owner: '1000:1000' };
  }
  if (platform === 'linux') {
    const chownCmd = uid === 0 ? 'chown' : 'sudo';
    const chownArgs = uid === 0
      ? ['1000:1000', '--', targetPath]
      : ['-n', 'chown', '1000:1000', '--', targetPath];
    try {
      await runCmd(chownCmd, chownArgs, { cwd: REPO_ROOT, spawned, signal });
    } catch (err) {
      throw new Error(
        `Unable to assign 1000:1000 ownership on ${kindLabel} (host UID ${uid}). `
        + `Run as UID 1000 or grant passwordless sudo for chown so mode ${modeLabel} paths remain private. (${err.message})`,
      );
    }
    return { mode: modeLabel, owner: '1000:1000' };
  }
  return { mode: modeLabel, owner: 'host-mapped' };
}

/**
 * Writes an ephemeral Besu validator private key file with mode 0400 and UID/GID 1000:1000
 * ownership on Linux. Always sets mode 0400 BEFORE transferring ownership so non-root hosts
 * using `sudo -n chown` never hit EPERM, and never falls back to world-readable permissions.
 */
export async function prepareBesuKeyFile(
  filePath,
  privateKeyHex,
  {
    platform = process.platform,
    uid = process.getuid?.(),
    runCmd = runCommandCapture,
    writeFileFn = writeFile,
    chmodFn = chmod,
    spawned,
    signal,
  } = {},
) {
  throwIfAborted(signal, 'Aborted preparing Besu validator key');
  await writeFileFn(filePath, `${privateKeyHex}\n`, { mode: 0o600 });
  await chmodFn(filePath, 0o400);
  return assignBesuOwner1000(filePath, {
    kindLabel: 'validator key',
    modeLabel: '0400',
    platform,
    uid,
    runCmd,
    spawned,
    signal,
  });
}

/**
 * Creates an ephemeral Besu persistent data directory with mode 0700 and UID/GID 1000:1000
 * ownership on Linux so strictly non-root (`1000:1000`) Besu containers can write `/opt/besu/data`
 * without any root init container or relaxed permissions.
 */
export async function prepareBesuDataDir(
  dirPath,
  {
    platform = process.platform,
    uid = process.getuid?.(),
    runCmd = runCommandCapture,
    mkdirFn = mkdir,
    chmodFn = chmod,
    spawned,
    signal,
  } = {},
) {
  throwIfAborted(signal, 'Aborted preparing Besu data directory');
  await mkdirFn(dirPath, { recursive: true, mode: 0o700 });
  await chmodFn(dirPath, 0o700);
  return assignBesuOwner1000(dirPath, {
    kindLabel: 'Besu data directory',
    modeLabel: '0700',
    platform,
    uid,
    runCmd,
    spawned,
    signal,
  });
}

function generateActorSet() {
  const mk = () => {
    const privateKey = generatePrivateKey();
    const account = privateKeyToAccount(privateKey);
    return { privateKey, account, address: account.address, publicKey: account.publicKey };
  };
  return {
    deployer: mk(),
    rootAdmin: mk(),
    appAdmin: mk(),
    executor: mk(),
  };
}

async function reclaimBesuDataDir(dataRootDir) {
  const hostUid = process.getuid?.();
  const hostGid = process.getgid?.();
  if (process.platform === 'linux' && hostUid !== undefined && hostUid !== 1000 && hostUid !== 0 && dataRootDir) {
    await runCommandCapture('sudo', ['-n', 'chown', '-R', `${hostUid}:${hostGid ?? hostUid}`, '--', dataRootDir], {
      cwd: REPO_ROOT,
    }).catch(() => {});
  }
}

export async function executeLiveTiers(tiersToRun, runTier, signal) {
  throwIfAborted(signal, 'Aborted before running live Besu tiers');
  if (tiersToRun.length === 0) return {};
  const entries = tiersToRun.length > 1
    ? await runParallelFailFast(
      tiersToRun.map(tier => tierSignal => runTier(tier, tierSignal).then(result => [tier, result])),
      { signal },
    )
    : [[tiersToRun[0], await runTier(tiersToRun[0], signal)]];
  return Object.fromEntries(entries);
}

export function createComposeTeardownRemover(
  activeTeardowns,
  pendingDataDirReclaims,
  { reclaimDir = reclaimBesuDataDir, rmFn = rm } = {},
) {
  return async (dir, options) => {
    await Promise.allSettled(
      activeTeardowns.splice(0).reverse().map(fn => Promise.resolve().then(fn)),
    );
    const reclaims = [...pendingDataDirReclaims];
    pendingDataDirReclaims.clear();
    await Promise.allSettled(reclaims.map(dataRootDir => Promise.resolve().then(() => reclaimDir(dataRootDir))));
    await rmFn(dir, options);
  };
}

export async function stageTierFiles(
  repoRoot,
  runDir,
  tier,
  actors,
  { besuImage = DEFAULT_BESU_IMAGE, prepareForDocker = false, spawned, signal, onDataDirCreated } = {},
) {
  throwIfAborted(signal, `Aborted before staging ${tier}`);
  const spec = TIER_SPECS[tier];
  assert.ok(spec, `Unsupported tier: ${String(tier)}`);
  const tierDir = resolve(runDir, tier);
  const keysDir = resolve(tierDir, 'keys');
  const dataRootDir = resolve(tierDir, 'data');
  await mkdir(keysDir, { recursive: true, mode: 0o755 });
  await mkdir(dataRootDir, { recursive: true, mode: 0o755 });
  onDataDirCreated?.(dataRootDir);
  await chmod(tierDir, 0o755);
  await chmod(keysDir, 0o755);
  await chmod(dataRootDir, 0o755);

  const templatePath = resolve(repoRoot, spec.templateGenesis);
  const composePath = resolve(repoRoot, spec.composeTemplate);
  assert.ok(existsSync(composePath), `Missing Besu compose template: ${composePath}`);
  const templateGenesis = JSON.parse(await readFile(templatePath, 'utf8'));

  const validators = [];
  for (const host of spec.validatorHosts) {
    const privateKey = generatePrivateKey();
    const account = privateKeyToAccount(privateKey);
    const keyFile = resolve(keysDir, `${host}.key`);
    let keyPerms = { mode: 'dry-run', owner: 'dry-run' };
    if (prepareForDocker) {
      keyPerms = await prepareBesuKeyFile(keyFile, privateKey, { spawned, signal });
    } else {
      await writeFile(keyFile, `${privateKey}\n`, { mode: 0o600 });
    }
    validators.push({ host, address: account.address, publicKey: account.publicKey, keyFile, keyPerms });
  }

  const patchedGenesis = buildGenesisForRun(templateGenesis, {
    validatorAddresses: validators.map(v => v.address),
    allocAddresses: [actors.deployer.address, actors.rootAdmin.address, actors.appAdmin.address, actors.executor.address],
  });
  const staticNodes = buildStaticNodesJson(validators.map(v => ({ publicKey: v.publicKey, host: v.host })));

  const dataDirs = {};
  for (const svc of spec.dataServices) {
    const dir = resolve(dataRootDir, svc);
    if (prepareForDocker) {
      await prepareBesuDataDir(dir, { spawned, signal });
    } else {
      await mkdir(dir, { recursive: true, mode: 0o700 });
    }
    dataDirs[svc] = dir;
  }

  const genesisPath = resolve(tierDir, 'genesis.json');
  const staticNodesPath = resolve(tierDir, 'static-nodes.json');
  const overridePath = resolve(tierDir, 'compose.override.yml');

  await writeFile(genesisPath, `${JSON.stringify(patchedGenesis, null, 2)}\n`, { mode: 0o444 });
  await chmod(genesisPath, 0o444);
  await writeFile(staticNodesPath, `${JSON.stringify(staticNodes, null, 2)}\n`, { mode: 0o444 });
  await chmod(staticNodesPath, 0o444);
  const overrideYaml = buildComposeOverrideYaml({
    tier,
    genesisPath,
    staticNodesPath,
    besuImage,
    ...(spec.relayService ? { relayDataDir: dataDirs[spec.relayService], relayRpcPort: spec.relayRpcPort } : {}),
  });
  await writeFile(overridePath, overrideYaml, { mode: 0o444 });
  await chmod(overridePath, 0o444);

  const decoded = fromRlp(patchedGenesis.extraData, 'hex');
  assert.equal(decoded.length, 5);
  assert.equal(decoded[1].length, validators.length);

  const forgeOutDir = prepareForDocker ? await prepareTierForgeOut(repoRoot, tierDir) : null;
  const forgeCacheDir = prepareForDocker ? await prepareTierForgeCache(repoRoot, tierDir, { forgeOutDir }) : null;
  const forgeBroadcastDir = resolve(tierDir, 'broadcast');
  await mkdir(forgeBroadcastDir, { recursive: true, mode: 0o700 });

  return {
    tier,
    chainId: patchedGenesis.config.chainId,
    composePath,
    overridePath,
    genesisPath,
    staticNodesPath,
    dataRootDir,
    forgeBroadcastDir,
    forgeCacheDir,
    forgeOutDir,
    validatorHosts: spec.validatorHosts,
    remainingServices: spec.dataServices.filter(svc => !spec.validatorHosts.includes(svc)),
    validators,
    writeRpcUrl: spec.writeRpcUrl,
    observerRpcUrl: spec.observerRpcUrl,
    minWritePeers: spec.minWritePeers,
    expectedObserverPeers: validators.length,
    relayService: spec.relayService,
    composeEnv: spec.buildComposeEnv({ besuImage, validators, dataDirs, genesisPath, staticNodesPath }),
  };
}

export async function runDryRun({ repoRoot = REPO_ROOT, tier = 'all', besuImage = DEFAULT_BESU_IMAGE, outputPath = null } = {}) {
  assert.ok(ALLOWED_TIERS.has(tier), `Invalid tier "${String(tier)}" (expected local-org, consortium, or all)`);
  validatePinnedBesuImage(besuImage);
  const tiersToCheck = tier === 'all' ? Object.keys(TIER_SPECS) : [tier];
  const actors = generateActorSet();
  const report = await withTempScope(TEMP_PREFIX, async (_spawned, runDir) => {
    await chmod(runDir, 0o755);
    const tiers = {};
    for (const t of tiersToCheck) {
      const staged = await stageTierFiles(repoRoot, runDir, t, actors, { besuImage, prepareForDocker: false });
      tiers[t] = {
        chainId: staged.chainId,
        validatorCount: staged.validators.length,
        writeRpcUrl: staged.writeRpcUrl,
        observerRpcUrl: staged.observerRpcUrl,
        relayService: staged.relayService,
        composeTemplate: TIER_SPECS[t].composeTemplate,
      };
    }
    return {
      status: 'ok',
      mode: 'dry-run',
      besuImage,
      tiers,
    };
  });
  await writeJsonReport(outputPath, report);
  return report;
}

async function runLiveTier(staged, actors, artifacts, runDir, spawned, signal, registerTeardown) {
  const projectName = `ava-besu-${staged.tier}-${process.pid}`;
  const composeArgs = ['-p', projectName, '-f', staged.composePath, '-f', staged.overridePath];
  const env = staged.composeEnv;

  let downPromise = null;
  const down = () => {
    downPromise ??= (async () => {
      try {
        await runCommandCapture('docker', ['compose', ...composeArgs, 'down', '-v', '--remove-orphans'], {
          cwd: REPO_ROOT,
          env,
        });
      } catch {
        // Best-effort cleanup if stack was not started.
      }
      // On Linux hosts where non-1000 UIDs transferred data dir ownership to 1000:1000,
      // reclaim ownership so withTempScope can remove Besu-created database files cleanly.
      await reclaimBesuDataDir(staged.dataRootDir);
    })();
    return downPromise;
  };

  registerTeardown(down);
  try {
    await runCommandCapture('docker', ['compose', ...composeArgs, 'down', '-v', '--remove-orphans'], {
      cwd: REPO_ROOT,
      env,
      spawned,
      signal,
    }).catch(() => {});
    throwIfAborted(signal, `Aborted starting ${staged.tier}`);
    await runCommandCapture('docker', ['compose', ...composeArgs, 'up', '-d', ...staged.validatorHosts], {
      cwd: REPO_ROOT,
      env,
      spawned,
      signal,
    });
    if (!staged.relayService) {
      await waitForEvmNode(staged.writeRpcUrl, {
        expectedChainId: staged.chainId,
        minPeerCount: 0,
        minBlockNumber: 0n,
        timeoutMs: 120_000,
        pollMs: 250,
        signal,
      });
    }
    if (staged.remainingServices.length > 0) {
      await runCommandCapture('docker', ['compose', ...composeArgs, 'up', '-d', ...staged.remainingServices], {
        cwd: REPO_ROOT,
        env,
        spawned,
        signal,
      });
    }

    const [writeNode, observerNode] = await Promise.all([
      waitForEvmNode(staged.writeRpcUrl, {
        expectedChainId: staged.chainId,
        minPeerCount: staged.minWritePeers,
        minBlockNumber: 1n,
        timeoutMs: 120_000,
        pollMs: 1_000,
        signal,
      }),
      waitForEvmNode(staged.observerRpcUrl, {
        expectedChainId: staged.chainId,
        minPeerCount: staged.expectedObserverPeers,
        minBlockNumber: 1n,
        timeoutMs: 120_000,
        pollMs: 1_000,
        signal,
      }),
    ]);

    const keystoreDir = resolve(runDir, `keystore-${staged.tier}`);
    const deployerKeystore = await writeEphemeralKeystore(keystoreDir, 'deployer', actors.deployer.privateKey);

    const deployStart = Date.now();
    await runCommandCapture(
      'forge',
      [
        'script',
        'script/DeployAVACore.s.sol:DeployAVACore',
        '--sig',
        'runOnChain(address,uint256)',
        actors.rootAdmin.address,
        String(staged.chainId),
        '--rpc-url',
        staged.writeRpcUrl,
        '--keystore',
        deployerKeystore.keystorePath,
        '--password-file',
        deployerKeystore.passwordPath,
        '--sender',
        actors.deployer.address,
        '--legacy',
        '--with-gas-price',
        '0',
        '--gas-price',
        '0',
        '--slow',
        '--broadcast',
        '--offline',
        '--out',
        staged.forgeOutDir,
        '--cache-path',
        staged.forgeCacheDir,
      ],
      { cwd: REPO_ROOT, env: { FOUNDRY_BROADCAST: staged.forgeBroadcastDir }, spawned, signal },
    );
    const coreDeployMs = Date.now() - deployStart;

    const broadcastDir = resolve(staged.forgeBroadcastDir, 'DeployAVACore.s.sol', String(staged.chainId));
    const broadcastJson = await loadFoundryBroadcastJson(broadcastDir, 'runOnChain');
    const { blockNumber: maxBroadcastBlock, blockHash: maxBroadcastBlockHash } =
      selectLastBroadcastReceipt(broadcastJson.receipts, staged.tier);

    const chain = defineChain({
      id: staged.chainId,
      name: `ava-besu-${staged.tier}`,
      nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
      rpcUrls: { default: { http: [staged.observerRpcUrl] } },
    });
    const writeTransport = http(staged.writeRpcUrl);
    const writeClient = createPublicClient({ chain, transport: writeTransport });
    const observerClient = createPublicClient({ chain, transport: http(staged.observerRpcUrl), cacheTime: 0 });
    const deployerWallet = createWalletClient({ account: actors.deployer.account, chain, transport: writeTransport });
    const rootWallet = createWalletClient({ account: actors.rootAdmin.account, chain, transport: writeTransport });
    const appAdminWallet = createWalletClient({ account: actors.appAdmin.account, chain, transport: writeTransport });

    const observerSync = await waitForObserverConfirmations(observerClient, maxBroadcastBlock, {
      ...(maxBroadcastBlockHash ? { expectedBlockHash: maxBroadcastBlockHash } : {}),
      confirmations: 1,
      timeoutMs: 60_000,
      pollMs: 500,
      signal,
    });

    const exported = await exportPublicDeployment({
      broadcasts: [broadcastJson],
      artifact: foundryArtifactLoader(staged.forgeOutDir),
      verification: { client: observerClient, confirmations: 1 },
      allowCoreOnly: true,
    });
    const coreAddresses = exported.deployment.addresses;
    const sdk = new AvaSdk(exported.deployment);
    await sdk.verify(observerClient);

    // Wait on writeClient first so sequential dependent writes never race relay P2P sync,
    // then wait for observerClient before readback.
    const deployLegacy = async (wallet, artifact, args = []) => {
      const hash = await wallet.deployContract({
        abi: artifact.abi,
        bytecode: artifact.bytecode,
        args,
        gasPrice: 0n,
        type: 'legacy',
      });
      const receipt = await waitForTransactionReceiptAbortable(writeClient, { hash, pollingInterval: 500, timeoutMs: 60_000, signal });
      assert.equal(receipt.status, 'success', `${staged.tier}: legacy deploy reverted`);
      assert.ok(receipt.contractAddress, `${staged.tier}: missing contractAddress`);
      return receipt;
    };
    const sendLegacy = async (wallet, params) => {
      const hash = await wallet.writeContract({ ...params, gasPrice: 0n, type: 'legacy' });
      const receipt = await waitForTransactionReceiptAbortable(writeClient, { hash, pollingInterval: 500, timeoutMs: 60_000, signal });
      assert.equal(receipt.status, 'success', `${staged.tier}: tx reverted for ${params.functionName}`);
      return receipt;
    };

    const offchainReceipt = await deployLegacy(deployerWallet, artifacts.AVAOffchainAnchorExtension, [coreAddresses.kernel]);
    const corePolicyReceipt = await deployLegacy(deployerWallet, artifacts.DefaultAVACorePolicyBundle);
    const extPolicyReceipt = await deployLegacy(deployerWallet, artifacts.DefaultAVAExtensionPolicyModule);
    const offchainAnchor = offchainReceipt.contractAddress;
    const defaultCorePolicy = corePolicyReceipt.contractAddress;
    const defaultExtPolicy = extPolicyReceipt.contractAddress;

    const extConfirmation = await waitForObserverConfirmations(observerClient, extPolicyReceipt.blockNumber, {
      expectedBlockHash: extPolicyReceipt.blockHash,
      confirmations: 1,
      timeoutMs: 60_000,
      pollMs: 500,
      signal,
    });

    const extensions = new AvaExtensions(sdk, { offchainAnchor });
    await extensions.verify(observerClient);

    const appId = idHash('ava.live-besu-verify.app.v1');
    const workflowKey = idHash('ava.live-besu-verify.workflow.v1');
    const installation = await runSyntheticAppSetupAndVerifyInstallation({
      label: staged.tier,
      tag: 'live-besu-verify',
      appId,
      workflowKey,
      coreAddresses,
      extensions,
      defaultCorePolicy,
      defaultExtPolicy,
      appModArtifact: artifacts.PermissiveApplicationModule,
      rootWallet,
      appAdminWallet,
      rootAdminAddress: actors.rootAdmin.address,
      appAdminAddress: actors.appAdmin.address,
      executorAddress: actors.executor.address,
      observerClient,
      deployTx: deployLegacy,
      writeTx: sendLegacy,
      pollMs: 500,
      signal,
    });

    const runtimePin = { blockHash: extConfirmation.targetBlockHash, requireCanonical: true };
    const { namedContracts, domains } = await collectNamedContractsAndDomains(
      observerClient,
      coreAddresses,
      offchainAnchor,
      { appId, executorAddress: actors.executor.address, domainTag: 'live-besu', ...runtimePin },
    );
    const runtimeInfo = await inspectRuntimeContracts(observerClient, namedContracts, { label: staged.tier, ...runtimePin });
    const coreBroadcastGas = broadcastJson.receipts.reduce((sum, r) => sum + BigInt(r.gasUsed), 0n);

    return {
      chainId: staged.chainId,
      validatorCount: staged.validators.length,
      writeNodePeerCount: writeNode.peerCount,
      observerNodePeerCount: observerNode.peerCount,
      coreBroadcastTransactions: broadcastJson.transactions.length,
      coreBroadcastGas: Number(coreBroadcastGas),
      coreDeployMs,
      observerSyncBlock: Number(observerSync.targetBlockNumber),
      observerVerifiedBroadcast: true,
      observerVerifyInstallationReady: installation.ready,
      runtimeInfo,
      domains,
    };
  } finally {
    await down();
  }
}

async function runLive({ tier = 'all', besuImage = DEFAULT_BESU_IMAGE, outputPath = null, skipPrewarm = false } = {}) {
  assert.ok(ALLOWED_TIERS.has(tier), `Invalid tier "${String(tier)}" (expected local-org, consortium, or all)`);
  validatePinnedBesuImage(besuImage);
  try {
    await runCommandCapture('docker', ['compose', 'version'], { cwd: REPO_ROOT });
  } catch (err) {
    throw new Error(`Docker Compose v2 is required for live Besu QBFT verification (or pass --dry-run). ${err.message}`);
  }

  const actors = generateActorSet();
  const tiersToRun = tier === 'all' ? Object.keys(TIER_SPECS) : [tier];
  const activeTeardowns = [];
  const pendingDataDirReclaims = new Set();

  // Run Compose teardowns and reclaim any non-1000 Linux data dirs created during staging
  // BEFORE `runDir` (and compose.override.yml) is removed — including on SIGINT/SIGTERM.
  const removeDirAfterComposeTeardown = createComposeTeardownRemover(activeTeardowns, pendingDataDirReclaims);

  const report = await withTempScope(TEMP_PREFIX, async (spawned, runDir, signal) => {
    await chmod(runDir, 0o755);
    // Pre-warm shared .build/out and .build/cache once before loading artifacts or running parallel `forge script`.
    const prewarmHint = 'forge build src script test/helpers/PermissiveApplicationModule.sol';
    if (!skipPrewarm) {
      await runCommandCapture('forge', ['build', '--offline', 'src', 'script', 'test/helpers/PermissiveApplicationModule.sol'], {
        cwd: REPO_ROOT,
        spawned,
        signal,
      });
    }
    throwIfAborted(signal, 'Aborted before loading pre-warmed artifacts');
    const artifactOpts = { buildHint: prewarmHint };
    const [AVAOffchainAnchorExtension, DefaultAVACorePolicyBundle, DefaultAVAExtensionPolicyModule, PermissiveApplicationModule] =
      await Promise.all([
        loadSingleArtifact('AVAOffchainAnchorExtension.sol', 'AVAOffchainAnchorExtension', artifactOpts),
        loadSingleArtifact('DefaultAVACoreRuleModules.sol', 'DefaultAVACorePolicyBundle', artifactOpts),
        loadSingleArtifact('DefaultAVAExtensionPolicyModule.sol', 'DefaultAVAExtensionPolicyModule', artifactOpts),
        loadSingleArtifact('PermissiveApplicationModule.sol', 'PermissiveApplicationModule', artifactOpts),
      ]);
    const artifacts = {
      AVAOffchainAnchorExtension,
      DefaultAVACorePolicyBundle,
      DefaultAVAExtensionPolicyModule,
      PermissiveApplicationModule,
    };
    const results = await executeLiveTiers(tiersToRun, async (t, tierSignal) => {
      throwIfAborted(tierSignal, `Aborted before ${t}`);
      const staged = await stageTierFiles(REPO_ROOT, runDir, t, actors, {
        besuImage,
        prepareForDocker: true,
        spawned,
        signal: tierSignal,
        onDataDirCreated: dataRootDir => pendingDataDirReclaims.add(dataRootDir),
      });
      return runLiveTier(
        staged,
        actors,
        artifacts,
        runDir,
        spawned,
        tierSignal,
        fn => {
          pendingDataDirReclaims.delete(staged.dataRootDir);
          activeTeardowns.push(fn);
        },
      );
    }, signal);

    const crossTierComparison = results['local-org'] && results.consortium
      ? compareCrossTierRuntime(
          results['local-org'].runtimeInfo,
          results.consortium.runtimeInfo,
          results['local-org'].domains,
          results.consortium.domains,
        )
      : null;

    return {
      status: 'ok',
      mode: 'live-besu',
      besuImage,
      tiers: results,
      ...(crossTierComparison ? { crossTierComparison } : {}),
    };
  }, { removeDir: removeDirAfterComposeTeardown });

  await writeJsonReport(outputPath, report);
  return report;
}

if (isMainModule(import.meta.url)) {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.help) {
    console.log([
      'Usage: node deploy/trust-tiers/live-besu-verify.mjs [options]',
      '',
      'Options:',
      '  --dry-run                Check template paths and generate ephemeral manifests without Docker (use smoke-trust-tiers.mjs for structural Compose checks)',
      '  --tier <name>            local-org | consortium | all (default: all)',
      '  --besu-image <image>     Pinned Besu image hyperledger/besu:X.Y.Z (default: hyperledger/besu:26.11.3)',
      '  --output <path>          Write JSON verification report to file',
      '  --skip-prewarm           Skip initial forge build when artifacts are already built',
    ].join('\n'));
    process.exit(0);
  }
  const result = opts.dryRun ? await runDryRun(opts) : await runLive(opts);
  console.log(JSON.stringify(result, null, 2));
}
