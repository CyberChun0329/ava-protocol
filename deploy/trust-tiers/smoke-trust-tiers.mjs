#!/usr/bin/env node
/**
 * Checks profile, genesis and Compose files, then deploys the prebuilt Core and
 * standard extensions on two temporary Anvil nodes with chain IDs 313371 and 313372.
 * Compares addresses and runtime hashes, checks EIP-170 sizes and SDK contract
 * links, exercises sample role permissions, and checks chain-bound hashes.
 * The public client and deployer both use the same Anvil RPC for each chain.
 */
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fromRlp } from 'viem';
import {
  AvaExtensions,
  AvaSdk,
  applicationsAbi,
  authorityAbi,
  identitiesAbi,
  withCanonicalSnapshot,
} from '@ava-protocol/sdk';
import {
  ANVIL_ACCOUNTS,
  EIP_170_LIMIT,
  REPO_ROOT,
  createAnvilClients,
  deployCoreStack,
  idHash,
  loadCoreArtifacts,
  startEphemeralAnvil,
  withTempScope,
} from '../../scripts/local-core-harness.mjs';
import { isMainModule } from '../../scripts/script-helpers.mjs';
import {
  MIN_BESU_VERSION,
  PINNED_BESU_IMAGE_RE,
  assertRejectedNotAdmin,
  collectNamedContractsAndDomains,
  compareCrossTierRuntime,
  compareSemver,
} from './trust-tier-helpers.mjs';

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const TEMP_PREFIX = resolve(REPO_ROOT, '.tmp/trust-tier-smoke');
// Exact 32-byte Besu QBFT genesis mixHash ("ctical byzantine fault tolerance").
const QBFT_MIX_HASH = '0x63746963616c2062797a616e74696e65206661756c7420746f6c6572616e6365';

const SECRET_LEAK_PATTERNS = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\b(?:private[_-]?key|mnemonic|seed[_-]?phrase)\s*[:=]\s*["']?(?:0x)?[0-9a-fA-F]{32,}/i,
  // Reject well-known Anvil/Hardhat dev private keys in committed config templates.
  /ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80/i,
  /59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d/i,
  /5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a/i,
];

function checkNoCommittedSecrets(label, text) {
  for (const re of SECRET_LEAK_PATTERNS) {
    assert.equal(re.test(text), false, `${label} must not contain committed private keys or secrets`);
  }
}

const COMPOSE_BESU_IMAGE_RE = /image:\s*\$\{BESU_IMAGE:-([^}\s]+)\}/;
const VALIDATOR_KEY_RE = /--node-private-key-file=\/opt\/besu\/keys\/node\.key/;
const DISALLOWED_BESU_ENV_RE = /\b(BESU_(?!IMAGE\b)[A-Z0-9_]+)\b/;
const COMPOSE_REQUIRED_SERVICE_CHECKS = [
  [/user:\s*"1000:1000"/, 'non-root user required'],
  [/read_only:\s*true/, 'read_only rootfs required'],
  [/cap_drop:\s*\n\s*-\s*ALL/, 'cap_drop ALL required'],
  [/no-new-privileges:true/, 'no-new-privileges required'],
  [/tmpfs:\s*\n\s*-\s*\/tmp:rw,exec,nosuid,nodev,size=\d+[kmg](?:\s|$)/i, 'bounded exec-enabled /tmp tmpfs required for Besu native libraries under read_only rootfs'],
  [/--genesis-file=\/opt\/besu\/config\/genesis\.json/, 'genesis mount flag required'],
  [/--data-path=\/opt\/besu\/data/, 'persistent data path required'],
  [/-\s+(?:\$\{[A-Z0-9_]+_DATA_DIR:-\.\/[^}\s]+\}|(?:\.?\/)[^\s:]+):\/opt\/besu\/data(?:\s|$)/, 'host bind-mounted /opt/besu/data directory required (named volumes default to root:root 0755)'],
  [/--static-nodes-file=\/opt\/besu\/config\/static-nodes\.json/, '--static-nodes-file required for discovery-disabled peering'],
  [/\/opt\/besu\/config\/static-nodes\.json:ro/, 'read-only static-nodes.json volume mount required'],
  [/--Xdns-enabled=true/, '--Xdns-enabled=true required for Docker service hostnames in static-nodes.json'],
  [/--Xdns-update-enabled=true/, '--Xdns-update-enabled=true required for Docker service hostnames in static-nodes.json'],
];

const LOOPBACK_PORT_MAPPING_RE = /^(?:"127\.0\.0\.1:\d+:\d+(?:\/(?:tcp|udp))?"|'127\.0\.0\.1:\d+:\d+(?:\/(?:tcp|udp))?'|127\.0\.0\.1:\d+:\d+(?:\/(?:tcp|udp))?)$/;

function stripYamlComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote === "'") {
      if (ch === "'") {
        if (line[i + 1] === "'") i += 1;
        else quote = null;
      }
    } else if (quote === '"') {
      if (ch === '\\' && i + 1 < line.length) i += 1;
      else if (ch === '"') quote = null;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === '#' && (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t')) {
      return line.slice(0, i);
    }
  }
  return line;
}

function unquoteYamlScalar(raw) {
  const trimmed = raw.trim();
  if (
    trimmed.length >= 2
    && ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function parseServiceListBlock(label, name, body, keyName, { inlineError, duplicateError, entryLabel }) {
  const lines = body.split('\n');
  const keyRe = new RegExp(`^[ \\t]+${keyName}:[ \\t]*(.*)$`);
  let foundIdx = -1;
  for (let i = 0; i < lines.length; i += 1) {
    const active = stripYamlComment(lines[i]);
    const match = active.match(keyRe);
    if (!match) continue;
    if (match[1].trim() !== '') {
      assert.fail(`${label}/${name}: ${inlineError}`);
    }
    if (foundIdx !== -1) {
      assert.fail(`${label}/${name}: ${duplicateError}`);
    }
    foundIdx = i;
  }
  if (foundIdx === -1) return null;
  const baseIndent = lines[foundIdx].match(/^([ \t]*)/)[1].length;
  const items = [];
  for (let i = foundIdx + 1; i < lines.length; i += 1) {
    const active = stripYamlComment(lines[i]);
    if (!active.trim()) continue;
    const indent = active.match(/^([ \t]*)/)[1].length;
    if (indent <= baseIndent) break;
    const item = active.match(/^[ \t]*-[ \t]*(.*?)[ \t]*$/);
    assert.ok(item, `${label}/${name}: unsupported ${entryLabel} entry "${lines[i]}"`);
    items.push(item[1]);
  }
  return items;
}

function parseServicePorts(label, name, body) {
  return parseServiceListBlock(label, name, body, 'ports', {
    inlineError: 'inline ports: syntax is not supported; use list entries bound to 127.0.0.1',
    duplicateError: 'duplicate ports: block is not allowed',
    entryLabel: 'ports',
  });
}

function parseServiceCommandArgs(label, name, body) {
  const items = parseServiceListBlock(label, name, body, 'command', {
    inlineError: 'inline command: syntax is not supported; use YAML list entries',
    duplicateError: 'duplicate command: block is not allowed',
    entryLabel: 'command',
  });
  assert.ok(items && items.length > 0, `${label}/${name}: non-empty command: list is required`);
  return items.map(unquoteYamlScalar);
}

function findCliFlags(args, flagName) {
  return args.filter(arg => arg === flagName || arg.startsWith(`${flagName}=`));
}

export function validateComposeYaml(label, text, { expectedServices, observerService, validatorServices, validatorsDisableRpc }) {
  checkNoCommittedSecrets(label, text);
  assert.match(text, /^services:\s*$/m, `${label}: missing top-level services block`);
  assert.equal(
    /^volumes:\s*$/m.test(text),
    false,
    `${label}: must use host bind-mounted /opt/besu/data directories rather than root-owned top-level named volumes`,
  );
  assert.match(text, /^networks:\s*$/m, `${label}: missing top-level networks block`);
  assert.equal(/\t/.test(text), false, `${label}: YAML must not contain tabs`);

  const servicesMatch = text.match(/^services:\n([\s\S]*?)^networks:/m);
  assert.ok(servicesMatch, `${label}: unable to parse services section`);
  const rawBlocks = new Map();
  let current = null;
  for (const line of servicesMatch[1].split('\n')) {
    if (/^  [^\s#]/.test(line)) {
      const svcMatch = line.match(/^  ([A-Za-z0-9._-]+):\s*(?:#.*)?$/);
      if (!svcMatch) {
        assert.fail(`${label}: unrecognized or unsupported service declaration under services: ${line}`);
      }
      const name = svcMatch[1];
      assert.equal(rawBlocks.has(name), false, `${label}: duplicate service declaration "${name}"`);
      current = name;
      rawBlocks.set(current, []);
    } else if (current) {
      rawBlocks.get(current).push(line);
    }
  }
  const blocks = new Map([...rawBlocks].map(([k, lines]) => [k, lines.join('\n')]));
  assert.deepEqual(
    [...blocks.keys()].sort(),
    [...expectedServices].sort(),
    `${label}: unexpected services in Compose template`,
  );

  const activeBodies = new Map();
  const serviceCommandArgs = new Map();
  const serviceRpcEnabled = new Map();

  for (const name of expectedServices) {
    const body = blocks.get(name);
    const activeLines = body.split('\n').map(stripYamlComment).filter(line => line.trim() !== '');
    const activeBody = activeLines.join('\n');
    activeBodies.set(name, activeBody);

    assert.equal(
      /^[ \t]+(?:network_mode|env_file|entrypoint|privileged|cap_add|pid|ipc|devices|<<):(?:[ \t]|$)/m.test(activeBody),
      false,
      `${label}/${name}: network_mode:, env_file:, entrypoint:, privileged:, cap_add:, pid:, ipc:, devices:, and YAML merge (<<:) overrides are not allowed`,
    );
    const envOverride = activeBody.match(DISALLOWED_BESU_ENV_RE);
    assert.equal(
      envOverride,
      null,
      `${label}/${name}: disallowed environment override ${envOverride?.[1] ?? ''} in Compose service`,
    );

    const rawImage = activeBody.match(COMPOSE_BESU_IMAGE_RE)?.[1];
    const imgMatch = rawImage?.match(PINNED_BESU_IMAGE_RE);
    assert.ok(imgMatch, `${label}/${name}: pinned Besu semver image required (optional @sha256 digest)`);
    const version = [Number(imgMatch[1]), Number(imgMatch[2]), Number(imgMatch[3])];
    assert.ok(
      compareSemver(version, MIN_BESU_VERSION) >= 0,
      `${label}/${name}: Besu default tag ${version.join('.')} must be >= ${MIN_BESU_VERSION.join('.')}`,
    );
    for (const [re, msg] of COMPOSE_REQUIRED_SERVICE_CHECKS) {
      assert.match(activeBody, re, `${label}/${name}: ${msg}`);
    }

    const commandArgs = parseServiceCommandArgs(label, name, body);
    serviceCommandArgs.set(name, commandArgs);

    assert.deepEqual(
      findCliFlags(commandArgs, '--bootnodes'),
      [],
      `${label}/${name}: must not rely on --bootnodes when --discovery-enabled=false`,
    );

    const discoveryFlags = findCliFlags(commandArgs, '--discovery-enabled');
    assert.deepEqual(
      discoveryFlags,
      ['--discovery-enabled=false'],
      `${label}/${name}: must specify exactly --discovery-enabled=false with no overrides`,
    );

    const rpcEnabledFlags = findCliFlags(commandArgs, '--rpc-http-enabled');
    assert.equal(
      rpcEnabledFlags.length,
      1,
      `${label}/${name}: must specify exactly one --rpc-http-enabled=true|false flag (found ${rpcEnabledFlags.length})`,
    );
    assert.ok(
      rpcEnabledFlags[0] === '--rpc-http-enabled=true' || rpcEnabledFlags[0] === '--rpc-http-enabled=false',
      `${label}/${name}: invalid --rpc-http-enabled flag "${rpcEnabledFlags[0]}" (expected true or false)`,
    );
    const rpcEnabled = rpcEnabledFlags[0] === '--rpc-http-enabled=true';
    serviceRpcEnabled.set(name, rpcEnabled);

    const ports = parseServicePorts(label, name, body);
    if (rpcEnabled) {
      const corsFlags = findCliFlags(commandArgs, '--rpc-http-cors-origins');
      assert.deepEqual(
        corsFlags,
        ['--rpc-http-cors-origins=none'],
        `${label}/${name}: RPC-enabled service requires exactly --rpc-http-cors-origins=none`,
      );

      const allowlistFlags = findCliFlags(commandArgs, '--host-allowlist');
      assert.equal(
        allowlistFlags.length,
        1,
        `${label}/${name}: RPC-enabled service requires exactly one --host-allowlist= flag`,
      );
      assert.ok(
        allowlistFlags[0].startsWith('--host-allowlist='),
        `${label}/${name}: --host-allowlist must use explicit --host-allowlist=<hosts> syntax`,
      );
      const rawAllowlist = allowlistFlags[0].slice('--host-allowlist='.length);
      const unquotedAllowlist = unquoteYamlScalar(rawAllowlist);
      const hostTokens = unquotedAllowlist.split(',').map(token => token.trim());
      assert.ok(
        unquotedAllowlist.length > 0
          && hostTokens.length > 0
          && hostTokens.every(token => /^[^\s"']+$/.test(token) && token !== '*' && token.toLowerCase() !== 'all'),
        `${label}/${name}: --host-allowlist must contain non-empty, non-wildcard host tokens (got "${rawAllowlist}")`,
      );

      const apiFlags = findCliFlags(commandArgs, '--rpc-http-api');
      assert.deepEqual(
        apiFlags,
        ['--rpc-http-api=ETH,NET,WEB3'],
        `${label}/${name}: RPC-enabled service requires exactly --rpc-http-api=ETH,NET,WEB3`,
      );

      assert.ok(ports && ports.length > 0, `${label}/${name}: RPC-enabled service must declare loopback-only ports:`);
      for (const mapping of ports) {
        assert.match(
          mapping,
          LOOPBACK_PORT_MAPPING_RE,
          `${label}/${name}: RPC-enabled service ports mapping "${mapping}" must be bound to 127.0.0.1:`,
        );
      }
    } else {
      assert.equal(
        ports,
        null,
        `${label}/${name}: RPC-disabled service must not expose ports:`,
      );
    }
  }

  const observerBody = activeBodies.get(observerService);
  const observerArgs = serviceCommandArgs.get(observerService);
  assert.equal(
    observerBody.includes('--node-private-key-file'),
    false,
    `${label}/${observerService}: read-only observer must not mount a validator signing key`,
  );
  assert.deepEqual(
    findCliFlags(observerArgs, '--sync-mode'),
    ['--sync-mode=FULL'],
    `${label}/${observerService}: observer must run FULL sync with no overrides`,
  );
  assert.equal(serviceRpcEnabled.get(observerService), true, `${label}/${observerService}: observer must expose read-only RPC`);

  for (const val of validatorServices) {
    const valBody = activeBodies.get(val);
    assert.match(valBody, VALIDATOR_KEY_RE, `${label}/${val}: validator key path required`);
    if (validatorsDisableRpc) {
      assert.equal(serviceRpcEnabled.get(val), false, `${label}/${val}: consortium validators must disable HTTP RPC`);
    }
  }
}

async function validateStaticTemplates() {
  const profilesRaw = await readFile(resolve(SCRIPT_DIR, 'profiles.json'), 'utf8');
  checkNoCommittedSecrets('profiles.json', profilesRaw);
  const manifest = JSON.parse(profilesRaw);

  assert.equal(manifest.schemaVersion, 1);
  assert.equal(manifest.coreBytecodePolicy, 'identical-immutable');
  assert.equal(manifest.evmVersion, 'cancun');
  assert.equal(manifest.eip170MaxRuntimeBytes, EIP_170_LIMIT);
  assert.equal(manifest.developmentNodePolicy?.client, 'anvil');
  assert.equal(manifest.developmentNodePolicy?.productionAllowed, false);

  for (const [key, expectedTier, expectedAnchoring] of [
    ['local-org', 1, true],
    ['consortium', 2, false],
    ['public', 3, false],
  ]) {
    const p = manifest.profiles?.[key];
    assert.ok(p, `profiles.json missing profile "${key}"`);
    assert.equal(p.tier, expectedTier);
    assert.equal(typeof p.chainKind, 'string');
    assert.equal(typeof p.finalityModel, 'string');
    assert.equal(p.requiresExternalAnchoring, expectedAnchoring);
    assert.equal(typeof p.maxTimestampSkewSeconds, 'number');
    assert.ok(p.maxTimestampSkewSeconds > 0);
    assert.equal(p.executorMustNotHoldBlockProducerKey, true);
    assert.equal(p.executorMustNotHoldAdminKey, true);
    assert.equal(p.accountableRootSubjectRequired, true);
    assert.equal(p.coreBytecodePolicy, 'identical-immutable');
  }

  const [localGenesisRaw, consortiumGenesisRaw, localComposeRaw, consortiumComposeRaw] = await Promise.all([
    readFile(resolve(REPO_ROOT, manifest.profiles['local-org'].templates.genesis), 'utf8'),
    readFile(resolve(REPO_ROOT, manifest.profiles.consortium.templates.genesis), 'utf8'),
    readFile(resolve(REPO_ROOT, manifest.profiles['local-org'].templates.compose), 'utf8'),
    readFile(resolve(REPO_ROOT, manifest.profiles.consortium.templates.compose), 'utf8'),
  ]);

  const validateGenesis = (label, raw, expectedChainId, expectedValidatorCount) => {
    checkNoCommittedSecrets(label, raw);
    const g = JSON.parse(raw);
    assert.equal(g.config?.chainId, expectedChainId, `${label}: chainId mismatch`);
    assert.notEqual(g.config.chainId, 31337, `${label}: must not reuse dev Anvil chainId 31337`);
    assert.equal(g.config?.shanghaiTime, 0, `${label}: shanghaiTime must be 0`);
    assert.equal(g.config?.cancunTime, 0, `${label}: cancunTime must be 0`);
    assert.equal(g.baseFeePerGas, '0x0', `${label}: explicit baseFeePerGas "0x0" required`);
    assert.ok(g.config?.qbft?.blockperiodseconds > 0, `${label}: qbft.blockperiodseconds required`);
    assert.ok(
      Number.isInteger(g.config?.qbft?.emptyblockperiodseconds)
        && g.config.qbft.emptyblockperiodseconds >= g.config.qbft.blockperiodseconds,
      `${label}: qbft.emptyblockperiodseconds required (>= blockperiodseconds)`,
    );
    assert.ok(g.config?.qbft?.epochlength > 0, `${label}: qbft.epochlength required`);
    assert.equal(g.mixHash?.toLowerCase(), QBFT_MIX_HASH, `${label}: mixHash must be exact 32-byte Besu QBFT digest (${QBFT_MIX_HASH})`);
    assert.equal(typeof g.extraData, 'string');

    const decoded = fromRlp(g.extraData, 'hex');
    assert.ok(Array.isArray(decoded) && decoded.length === 5, `${label}: extraData must be 5-element QBFT RLP list`);
    const [vanity, validators, vote, round, seals] = decoded;
    assert.equal(vanity, '0x' + '00'.repeat(32), `${label}: extraData vanity must be 32 zero bytes`);
    assert.ok(Array.isArray(validators) && validators.length === expectedValidatorCount,
      `${label}: expected ${expectedValidatorCount} QBFT validators, found ${validators?.length}`);
    const seen = new Set();
    for (let i = 0; i < validators.length; i++) {
      assert.match(validators[i], /^0x[0-9a-f]{40}$/i, `${label}: invalid validator address ${validators[i]}`);
      const lower = validators[i].toLowerCase();
      assert.equal(seen.has(lower), false, `${label}: duplicate validator address ${lower}`);
      seen.add(lower);
      if (i > 0) assert.ok(validators[i - 1].toLowerCase() < lower, `${label}: validator addresses must be sorted ascending`);
    }
    assert.deepEqual(vote, [], `${label}: genesis QBFT vote list must be empty`);
    assert.equal(round, '0x', `${label}: genesis QBFT round must be 0 (0x)`);
    assert.deepEqual(seals, [], `${label}: genesis QBFT seals list must be empty`);
    return { chainId: g.config.chainId, validators };
  };

  const localGenesis = validateGenesis('genesis-local-qbft.json', localGenesisRaw, manifest.profiles['local-org'].referenceChainId, 1);
  const consortiumGenesis = validateGenesis('genesis-consortium-qbft.json', consortiumGenesisRaw, manifest.profiles.consortium.referenceChainId, 3);
  assert.notEqual(localGenesis.chainId, consortiumGenesis.chainId, 'Local-Org and Consortium chainIds must not overlap');

  validateComposeYaml('besu-qbft-single.compose.yml', localComposeRaw, {
    expectedServices: ['validator-1', 'observer-verifier'],
    observerService: 'observer-verifier',
    validatorServices: ['validator-1'],
    validatorsDisableRpc: false,
  });
  validateComposeYaml('besu-qbft-3val.compose.yml', consortiumComposeRaw, {
    expectedServices: ['org-a-validator', 'org-b-validator', 'org-c-validator', 'consortium-observer'],
    observerService: 'consortium-observer',
    validatorServices: ['org-a-validator', 'org-b-validator', 'org-c-validator'],
    validatorsDisableRpc: true,
  });

  return { localChainId: localGenesis.chainId, consortiumChainId: consortiumGenesis.chainId };
}

async function deployAndVerifyTier(tierLabel, rpcUrl, chainId, artifacts) {
  const { rootAdmin, appAdmin, source: executor } = ANVIL_ACCOUNTS;
  const { publicClient: observerClient, wallets: { rootAdmin: rootWallet, appAdmin: appAdminWallet } } =
    createAnvilClients(chainId, `ava-smoke-${tierLabel}`, rpcUrl, ['rootAdmin', 'appAdmin']);
  assert.equal(await observerClient.getChainId(), chainId, `${tierLabel}: unexpected RPC chainId`);

  const core = await deployCoreStack(rootWallet, observerClient, artifacts, rootAdmin.address, { tierLabel });
  const {
    applications, identities, authority, packages, disclosure, evidence,
    kernel, requests, challenges, offchainAnchor,
  } = core.addresses;
  const runtimeInfo = Object.fromEntries(
    Object.entries(core.runtimeContracts).map(([name, info]) => [
      name,
      { address: info.address, sizeBytes: info.bytes, extcodehash: info.extcodehash },
    ]),
  );

  const sdk = new AvaSdk({
    chainId,
    addresses: { applications, identities, authority, packages, disclosure, evidence, kernel, requests, challenges },
  });
  await new AvaExtensions(sdk, { offchainAnchor }).verify(observerClient);

  // Register an executor with one allowed action and separate administration accounts.
  const appId = idHash('ava.trust-tier-smoke.app.v1');
  const executorRole = idHash('ava.role.operational-executor.v1');
  const allowedAction = idHash('ava.action.execute-bounded-task.v1');
  const forbiddenAdminAction = idHash('ava.action.admin-governance.v1');

  const sendTx = async (wallet, params) => {
    const receipt = await observerClient.waitForTransactionReceipt({ hash: await wallet.writeContract(params) });
    assert.equal(receipt.status, 'success', `${tierLabel}: transaction reverted for ${params.functionName}`);
    return receipt;
  };
  await sendTx(rootWallet, {
    address: applications, abi: applicationsAbi, functionName: 'registerApplication',
    args: [appId, idHash('ava.trust-tier-smoke.identity.v1'), idHash('ava.trust-tier-smoke.root-authority.v1'), appAdmin.address, 'urn:ava:smoke:app'],
  });
  await sendTx(appAdminWallet, {
    address: identities, abi: identitiesAbi, functionName: 'assignSubject',
    args: [executor.address, appId, executorRole, idHash('ava.subject.accountable-principal-executor.v1'), 'urn:ava:accountable-entity:org-officer-1'],
  });
  await sendTx(appAdminWallet, {
    address: authority, abi: authorityAbi, functionName: 'setPermission',
    args: [appId, executorRole, allowedAction, true],
  });

  const [
    {
      onchainRootAdmin,
      onchainAppAdmin,
      executorAllowed,
      executorForbidden,
    },
    { domains },
  ] = await Promise.all([
    withCanonicalSnapshot(observerClient, async snap => {
      const blockParams = { blockHash: snap.blockHash, requireCanonical: true };
      const [root, app, allowed, forbidden] = await Promise.all([
        observerClient.readContract({ address: applications, abi: applicationsAbi, functionName: 'ADMIN', ...blockParams }),
        observerClient.readContract({ address: applications, abi: applicationsAbi, functionName: 'applicationAdmin', args: [appId], ...blockParams }),
        observerClient.readContract({ address: authority, abi: authorityAbi, functionName: 'isAuthorised', args: [executor.address, appId, executorRole, allowedAction], ...blockParams }),
        observerClient.readContract({ address: authority, abi: authorityAbi, functionName: 'isAuthorised', args: [executor.address, appId, executorRole, forbiddenAdminAction], ...blockParams }),
        assertRejectedNotAdmin(observerClient, applications, executor.address, appId, {
          ...blockParams,
          label: tierLabel,
        }),
      ]);
      return { onchainRootAdmin: root, onchainAppAdmin: app, executorAllowed: allowed, executorForbidden: forbidden };
    }),
    collectNamedContractsAndDomains(observerClient, core.addresses, offchainAnchor, {
      appId,
      executorAddress: executor.address,
      domainTag: 'smoke',
    }),
  ]);

  assert.equal(onchainRootAdmin.toLowerCase(), rootAdmin.address.toLowerCase());
  assert.equal(onchainAppAdmin.toLowerCase(), appAdmin.address.toLowerCase());
  assert.notEqual(executor.address.toLowerCase(), onchainRootAdmin.toLowerCase());
  assert.notEqual(executor.address.toLowerCase(), onchainAppAdmin.toLowerCase());
  assert.equal(executorAllowed, true);
  assert.equal(executorForbidden, false);

  return {
    chainId,
    runtimeInfo,
    domains,
  };
}

async function main() {
  const [{ localChainId, consortiumChainId }, artifacts] = await Promise.all([
    validateStaticTemplates(),
    loadCoreArtifacts(),
  ]);

  await withTempScope(TEMP_PREFIX, async (spawned, runDir, signal) => {
    const [localNode, consortiumNode] = await Promise.all([
      startEphemeralAnvil(localChainId, runDir, spawned, 'chain', { signal }),
      startEphemeralAnvil(consortiumChainId, runDir, spawned, 'chain', { signal }),
    ]);
    const [localTier, consortiumTier] = await Promise.all([
      deployAndVerifyTier('local-org', localNode.rpcUrl, localChainId, artifacts),
      deployAndVerifyTier('consortium', consortiumNode.rpcUrl, consortiumChainId, artifacts),
    ]);

    const comparison = compareCrossTierRuntime(
      localTier.runtimeInfo,
      consortiumTier.runtimeInfo,
      localTier.domains,
      consortiumTier.domains,
    );

    console.log(JSON.stringify({
      status: 'ok',
      templatesValidated: [
        'deploy/trust-tiers/profiles.json',
        'deploy/trust-tiers/local-org/genesis-local-qbft.json',
        'deploy/trust-tiers/local-org/besu-qbft-single.compose.yml',
        'deploy/trust-tiers/consortium/genesis-consortium-qbft.json',
        'deploy/trust-tiers/consortium/besu-qbft-3val.compose.yml',
      ],
      simulatedTiers: { localOrgChainId: localChainId, consortiumChainId },
      contractsVerified: comparison.contractsCompared,
      identicalRuntimeCodeHashesAcrossTiers: comparison.identicalRuntimeCodeHashes,
      maxRuntimeSize: comparison.maxRuntimeSize,
      observerSdkVerifyPassed: true,
      roleSeparationVerified: true,
      crossChainDomainSeparation: comparison.crossChainDomainSeparation,
    }, null, 2));
  });
}

if (isMainModule(import.meta.url)) {
  await main();
}
