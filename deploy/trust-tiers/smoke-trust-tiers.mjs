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
import { fromRlp, keccak256, toHex } from 'viem';
import {
  AvaExtensions,
  AvaSdk,
  applicationsAbi,
  authorityAbi,
  evidenceAbi,
  identitiesAbi,
  offchainAnchorAbi,
  requestsAbi,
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

function compareSemver(a, b) {
  for (let i = 0; i < 3; i += 1) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

const MIN_BESU_VERSION = [26, 8, 1];
const BESU_IMAGE_RE = /image:\s*\$\{BESU_IMAGE:-hyperledger\/besu:(\d+)\.(\d+)\.(\d+)\}/;
const RPC_HTTP_API_RE = /--rpc-http-api=([^\s]+)/g;
const ALLOWED_RPC_APIS = new Set(['ETH', 'NET', 'WEB3']);
const SAFE_RPC_API_RE = /--rpc-http-api=ETH,NET,WEB3(?:\s|$)/;
const VALIDATOR_KEY_RE = /--node-private-key-file=\/opt\/besu\/keys\/node\.key/;
const COMPOSE_REQUIRED_SERVICE_CHECKS = [
  [/user:\s*"1000:1000"/, 'non-root user required'],
  [/read_only:\s*true/, 'read_only rootfs required'],
  [/cap_drop:\s*\n\s*-\s*ALL/, 'cap_drop ALL required'],
  [/no-new-privileges:true/, 'no-new-privileges required'],
  [/--genesis-file=\/opt\/besu\/config\/genesis\.json/, 'genesis mount flag required'],
  [/--data-path=\/opt\/besu\/data/, 'persistent data path required'],
  [/--static-nodes-file=\/opt\/besu\/config\/static-nodes\.json/, '--static-nodes-file required for discovery-disabled peering'],
  [/\/opt\/besu\/config\/static-nodes\.json:ro/, 'read-only static-nodes.json volume mount required'],
  [/--Xdns-enabled=true/, '--Xdns-enabled=true required for Docker service hostnames in static-nodes.json'],
  [/--Xdns-update-enabled=true/, '--Xdns-update-enabled=true required for Docker service hostnames in static-nodes.json'],
];

function validateComposeYaml(label, text, { expectedServices, observerService, validatorServices, validatorsDisableRpc }) {
  checkNoCommittedSecrets(label, text);
  assert.match(text, /^services:\s*$/m, `${label}: missing top-level services block`);
  assert.match(text, /^volumes:\s*$/m, `${label}: missing top-level volumes block`);
  assert.match(text, /^networks:\s*$/m, `${label}: missing top-level networks block`);
  assert.equal(/\t/.test(text), false, `${label}: YAML must not contain tabs`);

  const servicesMatch = text.match(/^services:\n([\s\S]*?)^(?:volumes|networks):/m);
  assert.ok(servicesMatch, `${label}: unable to parse services section`);
  const rawBlocks = new Map();
  let current = null;
  for (const line of servicesMatch[1].split('\n')) {
    const svcMatch = line.match(/^  ([a-z0-9-]+):\s*$/);
    if (svcMatch) {
      current = svcMatch[1];
      rawBlocks.set(current, []);
    } else if (current) {
      rawBlocks.get(current).push(line);
    }
  }
  const blocks = new Map([...rawBlocks].map(([k, lines]) => [k, lines.join('\n')]));

  for (const name of expectedServices) {
    assert.ok(blocks.has(name), `${label}: missing expected service "${name}"`);
    const body = blocks.get(name);
    const imgMatch = body.match(BESU_IMAGE_RE);
    assert.ok(imgMatch, `${label}/${name}: pinned Besu semver image required`);
    const version = [Number(imgMatch[1]), Number(imgMatch[2]), Number(imgMatch[3])];
    assert.ok(
      compareSemver(version, MIN_BESU_VERSION) >= 0,
      `${label}/${name}: Besu default tag ${version.join('.')} must be >= ${MIN_BESU_VERSION.join('.')}`,
    );
    for (const [re, msg] of COMPOSE_REQUIRED_SERVICE_CHECKS) {
      assert.match(body, re, `${label}/${name}: ${msg}`);
    }
    assert.equal(body.includes('--bootnodes='), false, `${label}/${name}: must not rely on --bootnodes when --discovery-enabled=false`);

    for (const apiMatch of body.matchAll(RPC_HTTP_API_RE)) {
      const rawApis = apiMatch[1].replace(/^(['"])(.*)\1$/, '$2');
      const apis = rawApis.split(',').map(api => api.trim().toUpperCase());
      const disallowed = apis.filter(api => !api || !ALLOWED_RPC_APIS.has(api));
      assert.deepEqual(
        disallowed,
        [],
        `${label}/${name}: disallowed RPC API(s) in --rpc-http-api (${apiMatch[1]}); only ETH,NET,WEB3 are allowed`,
      );
    }
  }

  const observerBody = blocks.get(observerService);
  assert.equal(
    observerBody.includes('--node-private-key-file'),
    false,
    `${label}/${observerService}: read-only observer must not mount a validator signing key`,
  );
  assert.match(observerBody, /--sync-mode=FULL/, `${label}/${observerService}: observer should run FULL sync`);
  assert.match(observerBody, /--rpc-http-enabled=true/, `${label}/${observerService}: observer must expose read-only RPC`);
  assert.match(observerBody, SAFE_RPC_API_RE, `${label}/${observerService}: observer RPC API must be restricted to ETH,NET,WEB3`);

  for (const val of validatorServices) {
    const valBody = blocks.get(val);
    assert.match(valBody, VALIDATOR_KEY_RE, `${label}/${val}: validator key path required`);
    if (validatorsDisableRpc) {
      assert.match(valBody, /--rpc-http-enabled=false/, `${label}/${val}: consortium validators must disable HTTP RPC`);
    } else if (valBody.includes('--rpc-http-enabled=true')) {
      assert.match(valBody, SAFE_RPC_API_RE, `${label}/${val}: validator RPC API must be restricted to ETH,NET,WEB3`);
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
    onchainRootAdmin,
    onchainAppAdmin,
    executorAllowed,
    executorForbidden,
    ,
    evidenceDomainSeparator,
    offchainAnchorDomainSeparator,
    requestCommitment,
  ] = await Promise.all([
    observerClient.readContract({ address: applications, abi: applicationsAbi, functionName: 'ADMIN' }),
    observerClient.readContract({ address: applications, abi: applicationsAbi, functionName: 'applicationAdmin', args: [appId] }),
    observerClient.readContract({ address: authority, abi: authorityAbi, functionName: 'isAuthorised', args: [executor.address, appId, executorRole, allowedAction] }),
    observerClient.readContract({ address: authority, abi: authorityAbi, functionName: 'isAuthorised', args: [executor.address, appId, executorRole, forbiddenAdminAction] }),
    assert.rejects(
      observerClient.readContract({ address: applications, abi: applicationsAbi, functionName: 'requireApplicationAdmin', args: [executor.address, appId] }),
      'Operational executor must be rejected by requireApplicationAdmin',
    ),
    observerClient.readContract({ address: evidence, abi: evidenceAbi, functionName: 'domainSeparator' }),
    observerClient.readContract({ address: offchainAnchor, abi: offchainAnchorAbi, functionName: 'domainSeparator' }),
    observerClient.readContract({
      address: requests,
      abi: requestsAbi,
      functionName: 'commitmentFor',
      args: [
        appId, executor.address,
        keccak256(toHex('ava.response.execute.v1')),
        keccak256(toHex('ava.params.smoke.v1')),
        keccak256(toHex('ava.burden.smoke.v1')),
        1_900_000_000n,
      ],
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
    domains: { evidenceDomainSeparator, offchainAnchorDomainSeparator, requestCommitment },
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

    const contractNames = Object.keys(localTier.runtimeInfo);
    let maxRuntimeBytes = 0;
    let maxContractName = '';
    for (const name of contractNames) {
      const a = localTier.runtimeInfo[name];
      const b = consortiumTier.runtimeInfo[name];
      assert.equal(a.address.toLowerCase(), b.address.toLowerCase(), `Address mismatch for ${name}`);
      assert.equal(a.sizeBytes, b.sizeBytes, `Runtime size mismatch for ${name}`);
      assert.equal(a.extcodehash, b.extcodehash, `Runtime extcodehash mismatch for ${name}`);
      if (a.sizeBytes > maxRuntimeBytes) {
        maxRuntimeBytes = a.sizeBytes;
        maxContractName = name;
      }
    }

    assert.notEqual(localTier.domains.evidenceDomainSeparator, consortiumTier.domains.evidenceDomainSeparator, 'AVAEvidenceRegistry.domainSeparator() must differ across chainIds');
    assert.notEqual(localTier.domains.offchainAnchorDomainSeparator, consortiumTier.domains.offchainAnchorDomainSeparator, 'AVAOffchainAnchorExtension.domainSeparator() must differ across chainIds');
    assert.notEqual(localTier.domains.requestCommitment, consortiumTier.domains.requestCommitment, 'AVARequestAllocation.commitmentFor() must differ across chainIds');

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
      contractsVerified: contractNames.length,
      identicalRuntimeCodeHashesAcrossTiers: true,
      maxRuntimeSize: {
        contract: maxContractName,
        bytes: maxRuntimeBytes,
        eip170Limit: EIP_170_LIMIT,
        headroomBytes: EIP_170_LIMIT - maxRuntimeBytes,
      },
      observerSdkVerifyPassed: true,
      roleSeparationVerified: true,
      crossChainDomainSeparation: {
        evidenceDomainDiffers: true,
        offchainAnchorDomainDiffers: true,
        requestCommitmentDiffers: true,
      },
    }, null, 2));
  });
}

await main();
