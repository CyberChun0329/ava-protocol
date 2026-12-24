import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { dirname, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  createPublicClient,
  createWalletClient,
  custom,
  decodeFunctionData,
  encodeFunctionResult,
  http,
  keccak256,
  parseAbi,
  stringToHex,
  zeroAddress,
  zeroHash,
  type Abi,
  type Address,
  type Chain,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  AvaSdk,
  OPTIONAL_EXTENSION_CONTRACT_NAMES,
  avaAbis,
  correctionsAbi,
  executionAbi,
  verifyOptionalExtensions,
  type AvaDeployment,
  type AvaOptionalExtensionAddresses,
  type CoreAddresses,
} from '../src/index.ts';

const addr = (n: number) => `0x${n.toString(16).padStart(40, '0')}` as Address;
const word = (n: number) => `0x${n.toString(16).padStart(64, '0')}` as Hex;

const coreAddresses = Object.fromEntries(
  ['applications', 'identities', 'authority', 'packages', 'disclosure', 'evidence', 'kernel', 'requests', 'challenges']
    .map((name, i) => [name, addr(i + 1)]),
) as CoreAddresses;

const deployment: AvaDeployment = { chainId: 31337, addresses: coreAddresses };
const sdk = new AvaSdk(deployment);

const optionalAddrs: Required<AvaOptionalExtensionAddresses> = {
  hierarchicalDelegation: addr(101),
  livenessGuard: addr(102),
  keeperGateway: addr(103),
  leasePolicy: addr(104),
  crossKernelAnchor: addr(105),
  crossKernelEvidencePolicy: addr(106),
};

const v1DelegationAddr = addr(120);
const ruleGovernanceAddr = addr(121);
const innerGuardAddr = addr(130);
const innerRuleAddr = addr(131);
const pointFeedAddr = addr(132);
const challengeExtAddr = addr(133);
const innerAuthPolicyAddr = addr(134);
const innerDelPolicyAddr = addr(135);
const innerEvPolicyAddr = addr(136);
const innerVerModAddr = addr(137);
const innerReqPolicyAddr = addr(138);
const correctionAddr = addr(190);
const executionAddr = addr(191);

const fixedPoint = { blockHash: word(0x41), requireCanonical: true as const };

const eip7702DelegatedEoa = `0xef0100${'ab'.repeat(20)}` as Hex;
const eip7702DelegatedEoaUpper = `0xEF0100${'CD'.repeat(20)}` as Hex;
const non7702Bytecode23 = `0x600000${'11'.repeat(20)}` as Hex;
const bytecode24StartingWith7702 = `0xef0100${'22'.repeat(21)}` as Hex;

const optionalProbeAbi = parseAbi([
  'function GOVERNANCE_KERNEL() view returns (address)',
  'function APPLICATION_REGISTRY() view returns (address)',
  'function IDENTITY_REGISTRY() view returns (address)',
  'function AUTHORITY_MATRIX() view returns (address)',
  'function EVIDENCE_REGISTRY() view returns (address)',
  'function RULE_PACKAGE_REGISTRY() view returns (address)',
  'function DISCLOSURE_REGISTRY() view returns (address)',
  'function V1_DELEGATION_REGISTRY() view returns (address)',
  'function RULE_GOVERNANCE() view returns (address)',
  'function INNER_TRANSITION_GUARD() view returns (address)',
  'function INNER_TRANSITION_GUARD_IDENTITY() view returns (bytes32)',
  'function INNER_TRANSITION_RULE() view returns (address)',
  'function INNER_TRANSITION_RULE_IDENTITY() view returns (bytes32)',
  'function POINT_FEED() view returns (address)',
  'function CHALLENGE_EXTENSION() view returns (address)',
  'function LIVENESS_GUARD() view returns (address)',
  'function INNER_AUTHORITY_POLICY() view returns (address)',
  'function INNER_AUTHORITY_POLICY_IDENTITY() view returns (bytes32)',
  'function INNER_DELEGATION_POLICY() view returns (address)',
  'function INNER_DELEGATION_POLICY_IDENTITY() view returns (bytes32)',
  'function CROSS_KERNEL_ANCHOR() view returns (address)',
  'function INNER_EVIDENCE_POLICY() view returns (address)',
  'function INNER_EVIDENCE_POLICY_IDENTITY() view returns (bytes32)',
  'function INNER_VERIFICATION_MODULE() view returns (address)',
  'function INNER_VERIFICATION_MODULE_IDENTITY() view returns (bytes32)',
  'function INNER_REQUEST_POLICY() view returns (address)',
  'function INNER_REQUEST_POLICY_IDENTITY() view returns (bytes32)',
  'function moduleIdentityHash() view returns (bytes32)',
]);

type RpcEntry = { abi: Abi; values: Record<string, unknown> };

function makeEntries(): Record<Address, RpcEntry> {
  const coreLinks = {
    APPLICATION_REGISTRY: coreAddresses.applications,
    IDENTITY_REGISTRY: coreAddresses.identities,
    AUTHORITY_MATRIX: coreAddresses.authority,
    RULE_PACKAGE_REGISTRY: coreAddresses.packages,
    EVIDENCE_REGISTRY: coreAddresses.evidence,
    DISCLOSURE_REGISTRY: coreAddresses.disclosure,
    GOVERNANCE_KERNEL: coreAddresses.kernel,
    CORRECTIONS: correctionAddr,
    EXECUTION: executionAddr,
    REQUEST_ALLOCATION: coreAddresses.requests,
  };
  const entries = Object.fromEntries(
    Object.entries(coreAddresses).map(([name, to]) => [
      to,
      { abi: avaAbis[name as keyof typeof avaAbis], values: { ...coreLinks } },
    ]),
  ) as Record<Address, RpcEntry>;
  entries[correctionAddr] = { abi: correctionsAbi, values: { GOVERNANCE_KERNEL: coreAddresses.kernel } };
  entries[executionAddr] = { abi: executionAbi, values: { REQUEST_ALLOCATION: coreAddresses.requests } };

  entries[optionalAddrs.hierarchicalDelegation] = {
    abi: optionalProbeAbi,
    values: {
      GOVERNANCE_KERNEL: coreAddresses.kernel,
      APPLICATION_REGISTRY: coreAddresses.applications,
      IDENTITY_REGISTRY: coreAddresses.identities,
      AUTHORITY_MATRIX: coreAddresses.authority,
      EVIDENCE_REGISTRY: coreAddresses.evidence,
      RULE_PACKAGE_REGISTRY: coreAddresses.packages,
      DISCLOSURE_REGISTRY: coreAddresses.disclosure,
      V1_DELEGATION_REGISTRY: v1DelegationAddr,
      RULE_GOVERNANCE: ruleGovernanceAddr,
    },
  };
  entries[optionalAddrs.livenessGuard] = {
    abi: optionalProbeAbi,
    values: {
      GOVERNANCE_KERNEL: coreAddresses.kernel,
      APPLICATION_REGISTRY: coreAddresses.applications,
      INNER_TRANSITION_GUARD: innerGuardAddr,
      INNER_TRANSITION_GUARD_IDENTITY: word(130),
      INNER_TRANSITION_RULE: innerRuleAddr,
      INNER_TRANSITION_RULE_IDENTITY: word(131),
      POINT_FEED: pointFeedAddr,
      CHALLENGE_EXTENSION: challengeExtAddr,
    },
  };
  entries[optionalAddrs.keeperGateway] = {
    abi: optionalProbeAbi,
    values: {
      GOVERNANCE_KERNEL: coreAddresses.kernel,
      APPLICATION_REGISTRY: coreAddresses.applications,
      AUTHORITY_MATRIX: coreAddresses.authority,
      RULE_PACKAGE_REGISTRY: coreAddresses.packages,
      LIVENESS_GUARD: optionalAddrs.livenessGuard,
    },
  };
  entries[optionalAddrs.leasePolicy] = {
    abi: optionalProbeAbi,
    values: {
      AUTHORITY_MATRIX: coreAddresses.authority,
      APPLICATION_REGISTRY: coreAddresses.applications,
      IDENTITY_REGISTRY: coreAddresses.identities,
      INNER_AUTHORITY_POLICY: innerAuthPolicyAddr,
      INNER_AUTHORITY_POLICY_IDENTITY: word(134),
      INNER_DELEGATION_POLICY: innerDelPolicyAddr,
      INNER_DELEGATION_POLICY_IDENTITY: word(135),
    },
  };
  entries[optionalAddrs.crossKernelAnchor] = {
    abi: optionalProbeAbi,
    values: {
      GOVERNANCE_KERNEL: coreAddresses.kernel,
      APPLICATION_REGISTRY: coreAddresses.applications,
    },
  };
  entries[optionalAddrs.crossKernelEvidencePolicy] = {
    abi: optionalProbeAbi,
    values: {
      GOVERNANCE_KERNEL: coreAddresses.kernel,
      EVIDENCE_REGISTRY: coreAddresses.evidence,
      CROSS_KERNEL_ANCHOR: optionalAddrs.crossKernelAnchor,
      INNER_EVIDENCE_POLICY: innerEvPolicyAddr,
      INNER_EVIDENCE_POLICY_IDENTITY: word(136),
      INNER_VERIFICATION_MODULE: innerVerModAddr,
      INNER_VERIFICATION_MODULE_IDENTITY: word(137),
      INNER_REQUEST_POLICY: innerReqPolicyAddr,
      INNER_REQUEST_POLICY_IDENTITY: word(138),
    },
  };

  for (const [modAddr, id] of [
    [innerGuardAddr, word(130)],
    [innerRuleAddr, word(131)],
    [innerAuthPolicyAddr, word(134)],
    [innerDelPolicyAddr, word(135)],
    [innerEvPolicyAddr, word(136)],
    [innerVerModAddr, word(137)],
    [innerReqPolicyAddr, word(138)],
  ] as const) {
    entries[modAddr] = { abi: optionalProbeAbi, values: { moduleIdentityHash: id } };
  }
  return entries;
}

function mockRpc(
  entries: Record<Address, RpcEntry>,
  code: Record<Address, Hex> = {},
  hooks: {
    expectedBlock?: unknown;
    onCall?: (target: Address, op: string) => void;
    chainId?: number;
  } = {},
) {
  return createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return `0x${(hooks.chainId ?? 31337).toString(16)}`;
        if (method === 'eth_getBlockByNumber') {
          return { hash: fixedPoint.blockHash, number: '0x2a', transactions: [] };
        }
        if (method === 'eth_getCode') {
          const [to, block] = params as [Address, unknown];
          if (hooks.expectedBlock !== undefined) assert.deepEqual(block, hooks.expectedBlock);
          hooks.onCall?.(to.toLowerCase() as Address, 'eth_getCode');
          return code[to.toLowerCase() as Address] ?? '0x6000';
        }
        assert.equal(method, 'eth_call');
        const [call, block] = params as [{ to: Address; data: Hex }, unknown];
        if (hooks.expectedBlock !== undefined) assert.deepEqual(block, hooks.expectedBlock);
        const target = call.to.toLowerCase() as Address;
        const entry = entries[target];
        assert.ok(entry, `Unexpected RPC target ${target}`);
        const decoded = decodeFunctionData({ abi: entry.abi, data: call.data });
        hooks.onCall?.(target, decoded.functionName);
        assert.ok(Object.hasOwn(entry.values, decoded.functionName), `Unexpected getter ${decoded.functionName} on ${target}`);
        const value = entry.values[decoded.functionName];
        if (value instanceof Error) throw value;
        return encodeFunctionResult({ abi: entry.abi, functionName: decoded.functionName, result: value });
      },
    }, { retryCount: 0 }),
  });
}

test('OPTIONAL_EXTENSION_CONTRACT_NAMES maps all 6 optional extension contracts accurately', () => {
  assert.deepEqual(OPTIONAL_EXTENSION_CONTRACT_NAMES, {
    hierarchicalDelegation: 'AVAHierarchicalDelegation',
    livenessGuard: 'AVALivenessGuard',
    keeperGateway: 'AVAKeeperGateway',
    leasePolicy: 'AVALeasePolicy',
    crossKernelAnchor: 'AVACrossKernelAnchor',
    crossKernelEvidencePolicy: 'AVACrossKernelEvidencePolicy',
  });
  assert.equal(Object.isFrozen(OPTIONAL_EXTENSION_CONTRACT_NAMES), true);
});

test('verifyOptionalExtensions validates all 6 extensions with plain AvaDeployment and AvaSdk targets', async () => {
  const entries = makeEntries();
  const client = mockRpc(entries, {}, { expectedBlock: fixedPoint });

  // Plain AvaDeployment with explicit point and options.extensions
  await verifyOptionalExtensions(deployment, client, optionalAddrs, {
    point: fixedPoint,
    extensions: { delegation: v1DelegationAddr, ruleGovernance: ruleGovernanceAddr },
  });

  // AvaSdk target with verifyCore: true and implicit latest block resolution
  await verifyOptionalExtensions(sdk, client, optionalAddrs, {
    verifyCore: true,
    extensions: { delegation: v1DelegationAddr, ruleGovernance: ruleGovernanceAddr },
  });

  // Omitting a delegation or rule governance expectation allows a zero binding.
  // Supplying an expected address requires a matching binding.
  entries[optionalAddrs.hierarchicalDelegation].values.V1_DELEGATION_REGISTRY = zeroAddress;
  entries[optionalAddrs.hierarchicalDelegation].values.RULE_GOVERNANCE = zeroAddress;
  entries[optionalAddrs.livenessGuard].values.INNER_TRANSITION_GUARD = zeroAddress;
  entries[optionalAddrs.livenessGuard].values.INNER_TRANSITION_GUARD_IDENTITY = zeroHash;
  entries[optionalAddrs.livenessGuard].values.INNER_TRANSITION_RULE = zeroAddress;
  entries[optionalAddrs.livenessGuard].values.INNER_TRANSITION_RULE_IDENTITY = zeroHash;
  entries[optionalAddrs.livenessGuard].values.POINT_FEED = zeroAddress;
  entries[optionalAddrs.livenessGuard].values.CHALLENGE_EXTENSION = zeroAddress;
  entries[optionalAddrs.leasePolicy].values.INNER_AUTHORITY_POLICY = zeroAddress;
  entries[optionalAddrs.leasePolicy].values.INNER_AUTHORITY_POLICY_IDENTITY = zeroHash;
  entries[optionalAddrs.leasePolicy].values.INNER_DELEGATION_POLICY = zeroAddress;
  entries[optionalAddrs.leasePolicy].values.INNER_DELEGATION_POLICY_IDENTITY = zeroHash;
  entries[optionalAddrs.crossKernelEvidencePolicy].values.INNER_EVIDENCE_POLICY = zeroAddress;
  entries[optionalAddrs.crossKernelEvidencePolicy].values.INNER_EVIDENCE_POLICY_IDENTITY = zeroHash;
  entries[optionalAddrs.crossKernelEvidencePolicy].values.INNER_VERIFICATION_MODULE = zeroAddress;
  entries[optionalAddrs.crossKernelEvidencePolicy].values.INNER_VERIFICATION_MODULE_IDENTITY = zeroHash;
  entries[optionalAddrs.crossKernelEvidencePolicy].values.INNER_REQUEST_POLICY = zeroAddress;
  entries[optionalAddrs.crossKernelEvidencePolicy].values.INNER_REQUEST_POLICY_IDENTITY = zeroHash;

  await assert.rejects(
    verifyOptionalExtensions(deployment, client, optionalAddrs, {
      point: fixedPoint,
      extensions: { delegation: v1DelegationAddr },
    }),
    /AVA hierarchicalDelegation V1_DELEGATION_REGISTRY mismatch/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, client, optionalAddrs, {
      point: fixedPoint,
      extensions: { ruleGovernance: ruleGovernanceAddr },
    }),
    /AVA hierarchicalDelegation RULE_GOVERNANCE mismatch/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, client, optionalAddrs, {
      point: fixedPoint,
      extensions: { delegation: v1DelegationAddr, ruleGovernance: ruleGovernanceAddr },
    }),
    /AVA hierarchicalDelegation V1_DELEGATION_REGISTRY mismatch/,
  );

  // Omitting delegation and ruleGovernance allows standalone on-chain zeroAddress
  await verifyOptionalExtensions(deployment, client, optionalAddrs, {
    point: fixedPoint,
  });
  await verifyOptionalExtensions(deployment, client, optionalAddrs, {
    point: fixedPoint,
    extensions: { decisions: addr(201) },
  });

  // Partial explicit binding: delegation bound & matched while ruleGovernance omitted allows on-chain RULE_GOVERNANCE=0
  entries[optionalAddrs.hierarchicalDelegation].values.V1_DELEGATION_REGISTRY = v1DelegationAddr;
  await verifyOptionalExtensions(deployment, client, { hierarchicalDelegation: optionalAddrs.hierarchicalDelegation }, {
    point: fixedPoint,
    extensions: { delegation: v1DelegationAddr },
  });
  await assert.rejects(
    verifyOptionalExtensions(deployment, client, { hierarchicalDelegation: optionalAddrs.hierarchicalDelegation }, {
      point: fixedPoint,
      extensions: { delegation: v1DelegationAddr, ruleGovernance: ruleGovernanceAddr },
    }),
    /AVA hierarchicalDelegation RULE_GOVERNANCE mismatch/,
  );
});

test('verifyOptionalExtensions rejects every Core, linked-extension, optional-dep, and inner-module mismatch path', async () => {
  const wrongAddr = addr(999);

  // Check hierarchical delegation against Core, v1 delegation and rule governance.
  for (const getter of [
    'GOVERNANCE_KERNEL',
    'APPLICATION_REGISTRY',
    'IDENTITY_REGISTRY',
    'AUTHORITY_MATRIX',
    'EVIDENCE_REGISTRY',
    'RULE_PACKAGE_REGISTRY',
    'DISCLOSURE_REGISTRY',
  ]) {
    const entries = makeEntries();
    entries[optionalAddrs.hierarchicalDelegation].values[getter] = wrongAddr;
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(entries), { hierarchicalDelegation: optionalAddrs.hierarchicalDelegation }, { point: fixedPoint }),
      new RegExp(`hierarchicalDelegation ${getter} mismatch`),
    );
  }
  {
    const entries = makeEntries();
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(entries), { hierarchicalDelegation: optionalAddrs.hierarchicalDelegation }, {
        point: fixedPoint,
        extensions: { delegation: wrongAddr },
      }),
      /hierarchicalDelegation V1_DELEGATION_REGISTRY mismatch/,
    );
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(entries), { hierarchicalDelegation: optionalAddrs.hierarchicalDelegation }, {
        point: fixedPoint,
        extensions: { ruleGovernance: wrongAddr },
      }),
      /hierarchicalDelegation RULE_GOVERNANCE mismatch/,
    );
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(entries, { [v1DelegationAddr]: '0x' }), { hierarchicalDelegation: optionalAddrs.hierarchicalDelegation }, { point: fixedPoint }),
      /No code at hierarchicalDelegation V1_DELEGATION_REGISTRY/,
    );
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(entries, { [ruleGovernanceAddr]: '0x' }), { hierarchicalDelegation: optionalAddrs.hierarchicalDelegation }, { point: fixedPoint }),
      /No code at hierarchicalDelegation RULE_GOVERNANCE/,
    );
  }

  // Check the liveness guard against Core and its inner modules.
  for (const getter of ['GOVERNANCE_KERNEL', 'APPLICATION_REGISTRY']) {
    const entries = makeEntries();
    entries[optionalAddrs.livenessGuard].values[getter] = wrongAddr;
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(entries), { livenessGuard: optionalAddrs.livenessGuard }, { point: fixedPoint }),
      new RegExp(`livenessGuard ${getter} mismatch`),
    );
  }
  for (const [modGetter, idGetter, modAddr] of [
    ['INNER_TRANSITION_GUARD', 'INNER_TRANSITION_GUARD_IDENTITY', innerGuardAddr],
    ['INNER_TRANSITION_RULE', 'INNER_TRANSITION_RULE_IDENTITY', innerRuleAddr],
  ] as const) {
    // Missing code
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(makeEntries(), { [modAddr]: '0x' }), { livenessGuard: optionalAddrs.livenessGuard }, { point: fixedPoint }),
      new RegExp(`No code at livenessGuard ${modGetter}`),
    );
    // Reject a configured zero identity hash even when the module reports zero.
    const zeroEntries = makeEntries();
    zeroEntries[optionalAddrs.livenessGuard].values[idGetter] = zeroHash;
    zeroEntries[modAddr].values.moduleIdentityHash = zeroHash;
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(zeroEntries), { livenessGuard: optionalAddrs.livenessGuard }, { point: fixedPoint }),
      new RegExp(`livenessGuard ${idGetter} mismatch`),
    );
    // Reject a nonzero identity hash paired with a zero module address.
    const spoofEntries = makeEntries();
    spoofEntries[optionalAddrs.livenessGuard].values[modGetter] = zeroAddress;
    spoofEntries[optionalAddrs.livenessGuard].values[idGetter] = word(777);
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(spoofEntries), { livenessGuard: optionalAddrs.livenessGuard }, { point: fixedPoint }),
      new RegExp(`livenessGuard ${idGetter} mismatch`),
    );
    // Identity mismatch
    const badEntries = makeEntries();
    badEntries[modAddr].values.moduleIdentityHash = word(999);
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(badEntries), { livenessGuard: optionalAddrs.livenessGuard }, { point: fixedPoint }),
      new RegExp(`livenessGuard ${idGetter} mismatch`),
    );
  }
  await assert.rejects(
    verifyOptionalExtensions(deployment, mockRpc(makeEntries(), { [pointFeedAddr]: '0x' }), { livenessGuard: optionalAddrs.livenessGuard }, { point: fixedPoint }),
    /No code at livenessGuard POINT_FEED/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, mockRpc(makeEntries(), { [challengeExtAddr]: '0x' }), { livenessGuard: optionalAddrs.livenessGuard }, { point: fixedPoint }),
    /No code at livenessGuard CHALLENGE_EXTENSION/,
  );

  // Verify the keeper gateway and follow its link to the liveness guard.
  for (const getter of ['GOVERNANCE_KERNEL', 'APPLICATION_REGISTRY', 'AUTHORITY_MATRIX', 'RULE_PACKAGE_REGISTRY']) {
    const entries = makeEntries();
    entries[optionalAddrs.keeperGateway].values[getter] = wrongAddr;
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(entries), { keeperGateway: optionalAddrs.keeperGateway }, { point: fixedPoint }),
      new RegExp(`keeperGateway ${getter} mismatch`),
    );
  }
  {
    const entries = makeEntries();
    entries[optionalAddrs.keeperGateway].values.LIVENESS_GUARD = zeroAddress;
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(entries), { keeperGateway: optionalAddrs.keeperGateway }, { point: fixedPoint }),
      /keeperGateway LIVENESS_GUARD mismatch/,
    );
  }
  {
    const entries = makeEntries();
    entries[optionalAddrs.keeperGateway].values.LIVENESS_GUARD = wrongAddr;
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(entries), {
        keeperGateway: optionalAddrs.keeperGateway,
        livenessGuard: optionalAddrs.livenessGuard,
      }, { point: fixedPoint }),
      /keeperGateway LIVENESS_GUARD mismatch/,
    );
  }
  {
    // Recursive verification when addresses.livenessGuard is NOT configured
    const entries = makeEntries();
    entries[optionalAddrs.livenessGuard].values.APPLICATION_REGISTRY = wrongAddr;
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(entries), { keeperGateway: optionalAddrs.keeperGateway }, { point: fixedPoint }),
      /livenessGuard APPLICATION_REGISTRY mismatch/,
    );
  }

  // Verify the lease policy and its authority and delegation policies.
  for (const getter of ['AUTHORITY_MATRIX', 'APPLICATION_REGISTRY', 'IDENTITY_REGISTRY']) {
    const entries = makeEntries();
    entries[optionalAddrs.leasePolicy].values[getter] = wrongAddr;
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(entries), { leasePolicy: optionalAddrs.leasePolicy }, { point: fixedPoint }),
      new RegExp(`leasePolicy ${getter} mismatch`),
    );
  }
  for (const [modGetter, idGetter, modAddr] of [
    ['INNER_AUTHORITY_POLICY', 'INNER_AUTHORITY_POLICY_IDENTITY', innerAuthPolicyAddr],
    ['INNER_DELEGATION_POLICY', 'INNER_DELEGATION_POLICY_IDENTITY', innerDelPolicyAddr],
  ] as const) {
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(makeEntries(), { [modAddr]: '0x' }), { leasePolicy: optionalAddrs.leasePolicy }, { point: fixedPoint }),
      new RegExp(`No code at leasePolicy ${modGetter}`),
    );
    const zeroEntries = makeEntries();
    zeroEntries[optionalAddrs.leasePolicy].values[idGetter] = zeroHash;
    zeroEntries[modAddr].values.moduleIdentityHash = zeroHash;
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(zeroEntries), { leasePolicy: optionalAddrs.leasePolicy }, { point: fixedPoint }),
      new RegExp(`leasePolicy ${idGetter} mismatch`),
    );
    const spoofEntries = makeEntries();
    spoofEntries[optionalAddrs.leasePolicy].values[modGetter] = zeroAddress;
    spoofEntries[optionalAddrs.leasePolicy].values[idGetter] = word(778);
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(spoofEntries), { leasePolicy: optionalAddrs.leasePolicy }, { point: fixedPoint }),
      new RegExp(`leasePolicy ${idGetter} mismatch`),
    );
    const badEntries = makeEntries();
    badEntries[modAddr].values.moduleIdentityHash = word(999);
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(badEntries), { leasePolicy: optionalAddrs.leasePolicy }, { point: fixedPoint }),
      new RegExp(`leasePolicy ${idGetter} mismatch`),
    );
  }

  // Verify the anchor against the governance kernel and application registry.
  for (const getter of ['GOVERNANCE_KERNEL', 'APPLICATION_REGISTRY']) {
    const entries = makeEntries();
    entries[optionalAddrs.crossKernelAnchor].values[getter] = wrongAddr;
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(entries), { crossKernelAnchor: optionalAddrs.crossKernelAnchor }, { point: fixedPoint }),
      new RegExp(`crossKernelAnchor ${getter} mismatch`),
    );
  }

  // Verify the evidence policy and report errors in its linked anchor before inner module errors.
  for (const getter of ['GOVERNANCE_KERNEL', 'EVIDENCE_REGISTRY']) {
    const entries = makeEntries();
    entries[optionalAddrs.crossKernelEvidencePolicy].values[getter] = wrongAddr;
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(entries), { crossKernelEvidencePolicy: optionalAddrs.crossKernelEvidencePolicy }, { point: fixedPoint }),
      new RegExp(`crossKernelEvidencePolicy ${getter} mismatch`),
    );
  }
  {
    const entries = makeEntries();
    entries[optionalAddrs.crossKernelEvidencePolicy].values.CROSS_KERNEL_ANCHOR = zeroAddress;
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(entries), { crossKernelEvidencePolicy: optionalAddrs.crossKernelEvidencePolicy }, { point: fixedPoint }),
      /crossKernelEvidencePolicy CROSS_KERNEL_ANCHOR mismatch/,
    );
  }
  {
    const entries = makeEntries();
    entries[optionalAddrs.crossKernelEvidencePolicy].values.CROSS_KERNEL_ANCHOR = wrongAddr;
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(entries), {
        crossKernelEvidencePolicy: optionalAddrs.crossKernelEvidencePolicy,
        crossKernelAnchor: optionalAddrs.crossKernelAnchor,
      }, { point: fixedPoint }),
      /crossKernelEvidencePolicy CROSS_KERNEL_ANCHOR mismatch/,
    );
  }
  {
    // Linked anchor error takes precedence over inner module error
    const entries = makeEntries();
    entries[optionalAddrs.crossKernelAnchor].values.APPLICATION_REGISTRY = wrongAddr;
    entries[innerEvPolicyAddr].values.moduleIdentityHash = word(999);
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(entries), { crossKernelEvidencePolicy: optionalAddrs.crossKernelEvidencePolicy }, { point: fixedPoint }),
      /crossKernelAnchor APPLICATION_REGISTRY mismatch/,
    );
  }
  for (const [modGetter, idGetter, modAddr] of [
    ['INNER_EVIDENCE_POLICY', 'INNER_EVIDENCE_POLICY_IDENTITY', innerEvPolicyAddr],
    ['INNER_VERIFICATION_MODULE', 'INNER_VERIFICATION_MODULE_IDENTITY', innerVerModAddr],
    ['INNER_REQUEST_POLICY', 'INNER_REQUEST_POLICY_IDENTITY', innerReqPolicyAddr],
  ] as const) {
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(makeEntries(), { [modAddr]: '0x' }), { crossKernelEvidencePolicy: optionalAddrs.crossKernelEvidencePolicy }, { point: fixedPoint }),
      new RegExp(`No code at crossKernelEvidencePolicy ${modGetter}`),
    );
    const zeroEntries = makeEntries();
    zeroEntries[optionalAddrs.crossKernelEvidencePolicy].values[idGetter] = zeroHash;
    zeroEntries[modAddr].values.moduleIdentityHash = zeroHash;
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(zeroEntries), { crossKernelEvidencePolicy: optionalAddrs.crossKernelEvidencePolicy }, { point: fixedPoint }),
      new RegExp(`crossKernelEvidencePolicy ${idGetter} mismatch`),
    );
    const spoofEntries = makeEntries();
    spoofEntries[optionalAddrs.crossKernelEvidencePolicy].values[modGetter] = zeroAddress;
    spoofEntries[optionalAddrs.crossKernelEvidencePolicy].values[idGetter] = word(779);
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(spoofEntries), { crossKernelEvidencePolicy: optionalAddrs.crossKernelEvidencePolicy }, { point: fixedPoint }),
      new RegExp(`crossKernelEvidencePolicy ${idGetter} mismatch`),
    );
    const badEntries = makeEntries();
    badEntries[modAddr].values.moduleIdentityHash = word(999);
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(badEntries), { crossKernelEvidencePolicy: optionalAddrs.crossKernelEvidencePolicy }, { point: fixedPoint }),
      new RegExp(`crossKernelEvidencePolicy ${idGetter} mismatch`),
    );
  }
});

test('verifyOptionalExtensions rejects EIP-7702 delegation at a contract, dependency or module address', async () => {
  // Reject lowercase and uppercase 23-byte 0xef0100... delegated EOAs
  await assert.rejects(
    verifyOptionalExtensions(deployment, mockRpc(makeEntries(), { [optionalAddrs.crossKernelAnchor]: eip7702DelegatedEoa }), {
      crossKernelAnchor: optionalAddrs.crossKernelAnchor,
    }, { point: fixedPoint }),
    /No code at crossKernelAnchor/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, mockRpc(makeEntries(), { [optionalAddrs.livenessGuard]: eip7702DelegatedEoaUpper }), {
      keeperGateway: optionalAddrs.keeperGateway,
    }, { point: fixedPoint }),
    /No code at livenessGuard/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, mockRpc(makeEntries(), { [v1DelegationAddr]: eip7702DelegatedEoa }), {
      hierarchicalDelegation: optionalAddrs.hierarchicalDelegation,
    }, { point: fixedPoint }),
    /No code at hierarchicalDelegation V1_DELEGATION_REGISTRY/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, mockRpc(makeEntries(), { [pointFeedAddr]: eip7702DelegatedEoaUpper }), {
      livenessGuard: optionalAddrs.livenessGuard,
    }, { point: fixedPoint }),
    /No code at livenessGuard POINT_FEED/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, mockRpc(makeEntries(), { [innerAuthPolicyAddr]: eip7702DelegatedEoa }), {
      leasePolicy: optionalAddrs.leasePolicy,
    }, { point: fixedPoint }),
    /No code at leasePolicy INNER_AUTHORITY_POLICY/,
  );

  // Extra properties on options.point (e.g. address/blockTag) cannot override getCode target or leak into RPC block params
  const spoofedPoint = {
    blockHash: fixedPoint.blockHash,
    requireCanonical: true as const,
    address: optionalAddrs.livenessGuard,
    blockTag: 'latest',
  };
  await assert.rejects(
    verifyOptionalExtensions(
      deployment,
      mockRpc(makeEntries(), { [optionalAddrs.crossKernelAnchor]: '0x' }, { expectedBlock: fixedPoint }),
      { crossKernelAnchor: optionalAddrs.crossKernelAnchor },
      { point: spoofedPoint as any },
    ),
    /No code at crossKernelAnchor/,
  );
  await assert.rejects(
    verifyOptionalExtensions(
      deployment,
      mockRpc(makeEntries(), { [optionalAddrs.crossKernelAnchor]: eip7702DelegatedEoa }, { expectedBlock: fixedPoint }),
      { crossKernelAnchor: optionalAddrs.crossKernelAnchor },
      { point: spoofedPoint as any },
    ),
    /No code at crossKernelAnchor/,
  );

  // Accept non-7702 23-byte bytecode and 24-byte bytecode starting with 0xef0100
  await verifyOptionalExtensions(deployment, mockRpc(makeEntries(), {
    [optionalAddrs.crossKernelAnchor]: non7702Bytecode23,
    [optionalAddrs.leasePolicy]: bytecode24StartingWith7702,
  }), {
    crossKernelAnchor: optionalAddrs.crossKernelAnchor,
    leasePolicy: optionalAddrs.leasePolicy,
  }, { point: fixedPoint });
});

test('verifyOptionalExtensions validates input addresses, unknown keys, options.extensions, and used Core addresses', async () => {
  const client = mockRpc(makeEntries());

  // Invalid / zero / unknown keys in addresses (and array / non-object rejection)
  await assert.rejects(
    verifyOptionalExtensions(deployment, client, [] as any),
    /Invalid addresses/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, client, null as any),
    /Invalid addresses/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, client, { livenessGuard: zeroAddress }),
    /Invalid livenessGuard address/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, client, { leasePolicy: 'not-an-address' as Address }),
    /Invalid leasePolicy address/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, client, { unknownExt: addr(200) } as any),
    /Invalid unknownExt address/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, client, { unknownExt: undefined } as any),
    /Invalid unknownExt address/,
  );

  // Full AvaExtensionAddresses (e.g. from exportPublicDeployment().extensions) is accepted cleanly
  await verifyOptionalExtensions(deployment, client, { hierarchicalDelegation: optionalAddrs.hierarchicalDelegation }, {
    point: fixedPoint,
    extensions: {
      decisions: addr(201),
      procedure: addr(202),
      privacy: addr(203),
      governedDisclosure: addr(204),
      evidenceBindings: addr(205),
      offchainAnchor: addr(206),
      delegation: v1DelegationAddr,
      ruleGovernance: ruleGovernanceAddr,
    },
  });

  // Invalid / zero delegation or ruleGovernance, or non-object options.extensions, is rejected
  await assert.rejects(
    verifyOptionalExtensions(deployment, client, { hierarchicalDelegation: optionalAddrs.hierarchicalDelegation }, {
      extensions: { delegation: zeroAddress },
    }),
    /Invalid delegation address/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, client, { hierarchicalDelegation: optionalAddrs.hierarchicalDelegation }, {
      extensions: { ruleGovernance: 'bad' as Address },
    }),
    /Invalid ruleGovernance address/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, client, { hierarchicalDelegation: optionalAddrs.hierarchicalDelegation }, {
      extensions: null as any,
    }),
    /Invalid extensions/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, client, { hierarchicalDelegation: optionalAddrs.hierarchicalDelegation }, {
      extensions: [] as any,
    }),
    /Invalid extensions/,
  );

  // Reject invalid verifier options, chain ID and read point before issuing any RPC calls.
  let guardCalls = 0;
  const zeroRpcClient = mockRpc(makeEntries(), {}, { onCall: () => { guardCalls++; } });
  await assert.rejects(
    verifyOptionalExtensions(deployment, zeroRpcClient, { crossKernelAnchor: optionalAddrs.crossKernelAnchor }, null as any),
    /Invalid options/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, zeroRpcClient, { crossKernelAnchor: optionalAddrs.crossKernelAnchor }, [] as any),
    /Invalid options/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, zeroRpcClient, { crossKernelAnchor: optionalAddrs.crossKernelAnchor }, {
      batchOptions: [] as any,
    }),
    /Invalid batchOptions/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, zeroRpcClient, { crossKernelAnchor: optionalAddrs.crossKernelAnchor }, {
      batchOptions: null as any,
    }),
    /Invalid batchOptions/,
  );
  // Wrapper target.batchOptions is also validated as a plain object when options.batchOptions is omitted
  for (const badWrapperBatch of [null, [], 'bad'] as const) {
    await assert.rejects(
      verifyOptionalExtensions(
        { deployment, batchOptions: badWrapperBatch as any, async verify() {} },
        zeroRpcClient,
        { crossKernelAnchor: optionalAddrs.crossKernelAnchor },
      ),
      /Invalid batchOptions/,
    );
  }
  for (const badPoint of [
    { blockHash: fixedPoint.blockHash }, // missing requireCanonical: true
    { blockHash: fixedPoint.blockHash, requireCanonical: false },
    { blockHash: '0x1234', requireCanonical: true },
    -1n,
    [] as any,
    null as any,
  ]) {
    await assert.rejects(
      verifyOptionalExtensions(deployment, zeroRpcClient, { crossKernelAnchor: optionalAddrs.crossKernelAnchor }, {
        point: badPoint as any,
      }),
      /Invalid read point/,
    );
  }
  for (const badChainId of [0, -1, 1.5, Number.NaN]) {
    await assert.rejects(
      verifyOptionalExtensions({ chainId: badChainId, addresses: coreAddresses }, zeroRpcClient, {
        crossKernelAnchor: optionalAddrs.crossKernelAnchor,
      }),
      /Invalid chain ID/,
    );
  }
  assert.equal(guardCalls, 0);

  // Wrong chain eth_chainId rejected even when verifyCore is false (CREATE2 multi-chain protection)
  await assert.rejects(
    verifyOptionalExtensions(deployment, mockRpc(makeEntries(), {}, { chainId: 1 }), {
      crossKernelAnchor: optionalAddrs.crossKernelAnchor,
    }, { point: fixedPoint }),
    /AVA chain mismatch/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, mockRpc(makeEntries(), {}, { chainId: 1 }), {
      crossKernelAnchor: optionalAddrs.crossKernelAnchor,
    }, { point: 42n }),
    /AVA chain mismatch/,
  );
  // Report a chain mismatch before missing-code errors.
  await assert.rejects(
    verifyOptionalExtensions(deployment, mockRpc(makeEntries(), { [optionalAddrs.crossKernelAnchor]: '0x' }, { chainId: 1 }), {
      crossKernelAnchor: optionalAddrs.crossKernelAnchor,
    }, { point: fixedPoint }),
    /AVA chain mismatch/,
  );

  // Invalid Core address used by the configured extension
  const badDeployment: AvaDeployment = {
    chainId: 31337,
    addresses: { ...coreAddresses, kernel: zeroAddress },
  };
  await assert.rejects(
    verifyOptionalExtensions(badDeployment, client, { crossKernelAnchor: optionalAddrs.crossKernelAnchor }, { point: fixedPoint }),
    /Invalid kernel address/,
  );
  // leasePolicy only uses authority/applications/identities, so unused kernel doesn't block it
  await verifyOptionalExtensions(badDeployment, client, { leasePolicy: optionalAddrs.leasePolicy }, { point: fixedPoint });

  // Invalid multicallAddress
  await assert.rejects(
    verifyOptionalExtensions(deployment, client, { crossKernelAnchor: optionalAddrs.crossKernelAnchor }, {
      batchOptions: { multicallAddress: zeroAddress },
    }),
    /Invalid multicallAddress/,
  );

  // Empty addresses without verifyCore performs zero RPC calls
  let calls = 0;
  const countingClient = mockRpc(makeEntries(), {}, { onCall: () => { calls++; } });
  await verifyOptionalExtensions(deployment, countingClient, {});
  assert.equal(calls, 0);
});

test('verifyOptionalExtensions enforces expectedCodeHashes with zero extra RPCs and validates inputs upfront', async () => {
  // Reject invalid expected bytecode hashes before issuing any RPC calls.
  let guardCalls = 0;
  const zeroRpcClient = mockRpc(makeEntries(), {}, { onCall: () => { guardCalls++; } });
  for (const badHashes of [null, [], '0x1234', 42]) {
    await assert.rejects(
      verifyOptionalExtensions(deployment, zeroRpcClient, { crossKernelAnchor: optionalAddrs.crossKernelAnchor }, {
        expectedCodeHashes: badHashes as any,
      }),
      /Invalid expectedCodeHashes/,
    );
  }
  await assert.rejects(
    verifyOptionalExtensions(deployment, zeroRpcClient, { crossKernelAnchor: optionalAddrs.crossKernelAnchor }, {
      expectedCodeHashes: { unknownExt: word(1) } as any,
    }),
    /Invalid unknownExt codeHash/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, zeroRpcClient, { crossKernelAnchor: optionalAddrs.crossKernelAnchor }, {
      expectedCodeHashes: { unknownExt: undefined } as any,
    }),
    /Invalid unknownExt codeHash/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, zeroRpcClient, { livenessGuard: optionalAddrs.livenessGuard }, {
      expectedCodeHashes: { livenessGuard: zeroHash },
    }),
    /Invalid livenessGuard codeHash/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, zeroRpcClient, { leasePolicy: optionalAddrs.leasePolicy }, {
      expectedCodeHashes: { leasePolicy: '0x1234' as Hex },
    }),
    /Invalid leasePolicy codeHash/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, zeroRpcClient, { crossKernelAnchor: optionalAddrs.crossKernelAnchor }, {
      expectedCodeHashes: { crossKernelAnchor: 123 as any },
    }),
    /Invalid crossKernelAnchor codeHash/,
  );
  assert.equal(guardCalls, 0);

  // Assign each extension distinct deployed bytecode so an address swap would change its expected hash.
  const bytecodes: Record<Address, Hex> = {
    [optionalAddrs.hierarchicalDelegation]: '0x608060405201',
    [optionalAddrs.livenessGuard]: '0x608060405202',
    [optionalAddrs.keeperGateway]: '0x608060405203',
    [optionalAddrs.leasePolicy]: '0x608060405204',
    [optionalAddrs.crossKernelAnchor]: '0x608060405205',
    [optionalAddrs.crossKernelEvidencePolicy]: '0x608060405206',
  };
  const hashes = {
    hierarchicalDelegation: `0x${keccak256(bytecodes[optionalAddrs.hierarchicalDelegation]!).slice(2).toUpperCase()}` as Hex,
    livenessGuard: keccak256(bytecodes[optionalAddrs.livenessGuard]!),
    keeperGateway: keccak256(bytecodes[optionalAddrs.keeperGateway]!),
    leasePolicy: keccak256(bytecodes[optionalAddrs.leasePolicy]!),
    crossKernelAnchor: keccak256(bytecodes[optionalAddrs.crossKernelAnchor]!),
    crossKernelEvidencePolicy: keccak256(bytecodes[optionalAddrs.crossKernelEvidencePolicy]!),
  };
  const getCodeCounts = new Map<Address, number>();
  const rpc = mockRpc(makeEntries(), bytecodes, {
    expectedBlock: fixedPoint,
    onCall: (target, op) => {
      if (op === 'eth_getCode') getCodeCounts.set(target, (getCodeCounts.get(target) ?? 0) + 1);
    },
  });
  await verifyOptionalExtensions(deployment, rpc, optionalAddrs, {
    point: fixedPoint,
    extensions: { delegation: v1DelegationAddr, ruleGovernance: ruleGovernanceAddr },
    expectedCodeHashes: hashes,
  });
  // Reuse the code already fetched to check its hash.
  for (const extAddr of Object.values(optionalAddrs)) {
    assert.equal(getCodeCounts.get(extAddr), 1);
  }

  // Explicit undefined key in expectedCodeHashes is allowed
  await verifyOptionalExtensions(deployment, mockRpc(makeEntries(), bytecodes), {
    crossKernelAnchor: optionalAddrs.crossKernelAnchor,
  }, {
    point: fixedPoint,
    expectedCodeHashes: { crossKernelAnchor: undefined },
  });

  // A contract with matching getters still fails when the bytecode hash differs.
  for (const key of Object.keys(optionalAddrs) as (keyof AvaOptionalExtensionAddresses)[]) {
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(makeEntries(), bytecodes), { [key]: optionalAddrs[key] }, {
        point: fixedPoint,
        expectedCodeHashes: { [key]: word(0xdead) },
      }),
      new RegExp(`AVA ${key} codeHash mismatch`),
    );
    await assert.rejects(
      verifyOptionalExtensions(deployment, mockRpc(makeEntries(), bytecodes), { [key]: optionalAddrs[key] }, {
        point: 42n,
        expectedCodeHashes: { [key]: word(0xdead) },
      }),
      new RegExp(`AVA ${key} codeHash mismatch`),
    );
  }

  // Verify expected hashes for linked guards and anchors even when their addresses come from on-chain getters.
  await verifyOptionalExtensions(deployment, mockRpc(makeEntries(), bytecodes), {
    keeperGateway: optionalAddrs.keeperGateway,
    crossKernelEvidencePolicy: optionalAddrs.crossKernelEvidencePolicy,
  }, {
    point: fixedPoint,
    expectedCodeHashes: {
      livenessGuard: hashes.livenessGuard,
      crossKernelAnchor: hashes.crossKernelAnchor,
    },
  });
  await assert.rejects(
    verifyOptionalExtensions(deployment, mockRpc(makeEntries(), bytecodes), {
      keeperGateway: optionalAddrs.keeperGateway,
    }, {
      point: fixedPoint,
      expectedCodeHashes: { livenessGuard: word(0xbeef) },
    }),
    /AVA livenessGuard codeHash mismatch/,
  );
  await assert.rejects(
    verifyOptionalExtensions(deployment, mockRpc(makeEntries(), bytecodes), {
      crossKernelEvidencePolicy: optionalAddrs.crossKernelEvidencePolicy,
    }, {
      point: fixedPoint,
      expectedCodeHashes: { crossKernelAnchor: word(0xbeef) },
    }),
    /AVA crossKernelAnchor codeHash mismatch/,
  );
});

test('verifyCore requires Core metadata and reports Core errors first during parallel reads', async () => {
  const entries = makeEntries();
  const client = mockRpc(entries);

  // Plain AvaDeployment rejected when verifyCore: true
  await assert.rejects(
    verifyOptionalExtensions(deployment, client, { crossKernelAnchor: optionalAddrs.crossKernelAnchor }, {
      verifyCore: true,
      point: fixedPoint,
    }),
    /verifyCore/,
  );

  // Report Core verification errors first even when a concurrent extension check fails.
  const observed: string[] = [];
  let releaseCore!: () => void;
  const coreGate = new Promise<void>(r => { releaseCore = r; });
  const customTarget = {
    deployment,
    async verify() {
      await coreGate;
      throw new Error('Core verification failed first');
    },
  };
  const overlapClient = mockRpc(
    entries,
    { [optionalAddrs.crossKernelAnchor]: '0x' },
    {
      expectedBlock: fixedPoint,
      onCall: (target, op) => {
        observed.push(`${target}:${op}`);
        if (target === optionalAddrs.crossKernelAnchor && op === 'eth_getCode') releaseCore();
      },
    },
  );
  await assert.rejects(
    verifyOptionalExtensions(customTarget, overlapClient, { crossKernelAnchor: optionalAddrs.crossKernelAnchor }, {
      verifyCore: true,
      point: fixedPoint,
    }),
    /Core verification failed first/,
  );
  assert.ok(
    observed.includes(`${optionalAddrs.crossKernelAnchor}:eth_getCode`),
    'start extension reads alongside target.verify() at the same block',
  );

  // verifyCore: true with empty addresses still runs Core verify
  let coreRan = false;
  await verifyOptionalExtensions(
    { deployment, async verify() { coreRan = true; } },
    client,
    {},
    { verifyCore: true, point: fixedPoint },
  );
  assert.equal(coreRan, true);
});

test('memoizes linked livenessGuard and crossKernelAnchor at fixed block and pinned bigint blockNumber', async () => {
  // A supplied block hash lets direct and linked checks reuse the same guard and anchor reads.
  const fixedCounts = new Map<string, number>();
  const fixedClient = mockRpc(makeEntries(), {}, {
    expectedBlock: fixedPoint,
    onCall: (target, op) => {
      const k = `${target}:${op}`;
      fixedCounts.set(k, (fixedCounts.get(k) ?? 0) + 1);
    },
  });
  await verifyOptionalExtensions(deployment, fixedClient, {
    livenessGuard: optionalAddrs.livenessGuard,
    keeperGateway: optionalAddrs.keeperGateway,
    crossKernelAnchor: optionalAddrs.crossKernelAnchor,
    crossKernelEvidencePolicy: optionalAddrs.crossKernelEvidencePolicy,
  }, { point: fixedPoint });

  assert.equal(fixedCounts.get(`${optionalAddrs.livenessGuard}:eth_getCode`), 1);
  assert.equal(fixedCounts.get(`${optionalAddrs.livenessGuard}:GOVERNANCE_KERNEL`), 1);
  assert.equal(fixedCounts.get(`${optionalAddrs.crossKernelAnchor}:eth_getCode`), 1);
  assert.equal(fixedCounts.get(`${optionalAddrs.crossKernelAnchor}:GOVERNANCE_KERNEL`), 1);

  // A bigint block number pins to its canonical block hash and reuses memoized checks within that snapshot.
  const bigintCounts = new Map<string, number>();
  const bigintClient = mockRpc(makeEntries(), {}, {
    expectedBlock: fixedPoint,
    onCall: (target, op) => {
      const k = `${target}:${op}`;
      bigintCounts.set(k, (bigintCounts.get(k) ?? 0) + 1);
    },
  });
  await verifyOptionalExtensions(deployment, bigintClient, {
    livenessGuard: optionalAddrs.livenessGuard,
    keeperGateway: optionalAddrs.keeperGateway,
    crossKernelAnchor: optionalAddrs.crossKernelAnchor,
    crossKernelEvidencePolicy: optionalAddrs.crossKernelEvidencePolicy,
  }, { point: 42n });

  assert.equal(bigintCounts.get(`${optionalAddrs.livenessGuard}:eth_getCode`), 1);
  assert.equal(bigintCounts.get(`${optionalAddrs.livenessGuard}:GOVERNANCE_KERNEL`), 1);
  assert.equal(bigintCounts.get(`${optionalAddrs.crossKernelAnchor}:eth_getCode`), 1);
  assert.equal(bigintCounts.get(`${optionalAddrs.crossKernelAnchor}:GOVERNANCE_KERNEL`), 1);
});

test('verifyOptionalExtensions overlaps eth_chainId with resolveReadPoint when point is omitted and verifyCore is false', async () => {
  const entries = makeEntries();
  let chainIdCalls = 0;
  let blockCalls = 0;
  let inFlightBlock = 0;
  let inFlightChain = 0;
  let overlapped = false;
  let releaseBoth!: () => void;
  const gate = new Promise<void>(r => { releaseBoth = r; });

  const overlapClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') {
          chainIdCalls += 1;
          inFlightChain += 1;
          try {
            if (inFlightBlock > 0) {
              overlapped = true;
              releaseBoth();
            } else {
              await Promise.race([gate, new Promise(r => setTimeout(r, 25))]);
            }
            return '0x7a69';
          } finally {
            inFlightChain -= 1;
          }
        }
        if (method === 'eth_getBlockByNumber') {
          blockCalls += 1;
          inFlightBlock += 1;
          try {
            if (inFlightChain > 0) {
              overlapped = true;
              releaseBoth();
            } else {
              await Promise.race([gate, new Promise(r => setTimeout(r, 25))]);
            }
            return { hash: fixedPoint.blockHash, number: '0x2a', transactions: [] };
          } finally {
            inFlightBlock -= 1;
          }
        }
        if (method === 'eth_getCode') return '0x6000';
        assert.equal(method, 'eth_call');
        const [call] = params as [{ to: Address; data: Hex }, unknown];
        const target = call.to.toLowerCase() as Address;
        const entry = entries[target]!;
        const decoded = decodeFunctionData({ abi: entry.abi, data: call.data });
        return encodeFunctionResult({
          abi: entry.abi,
          functionName: decoded.functionName,
          result: entry.values[decoded.functionName],
        });
      },
    }, { retryCount: 0 }),
  });

  await verifyOptionalExtensions(deployment, overlapClient, { crossKernelAnchor: optionalAddrs.crossKernelAnchor });
  assert.equal(chainIdCalls, 1, 'eth_chainId should be called once');
  assert.equal(blockCalls, 1, 'latest block should be resolved once');
  assert.equal(overlapped, true, 'eth_chainId and latest-block lookup should execute in parallel');
});

// Live Anvil fixture for Core, all six optional extensions and their inner modules.

const ROOT_ADMIN = privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80');
const TEST_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(TEST_DIR, '../../..');
const FORGE_OUT = resolve(REPO_ROOT, '.build/out');

interface ForgeArtifact {
  abi: Abi;
  bytecode: Hex;
  linkReferences: Record<string, Record<string, { start: number; length: number }[]>>;
}

async function loadForgeArtifact(solFile: string, contractName: string): Promise<ForgeArtifact> {
  const path = resolve(FORGE_OUT, solFile, `${contractName}.json`);
  assert.ok(existsSync(path), `Missing forge artifact ${path}; run forge build first`);
  const parsed = JSON.parse(await readFile(path, 'utf8')) as {
    abi: Abi;
    bytecode: { object: Hex; linkReferences?: Record<string, Record<string, { start: number; length: number }[]>> };
  };
  return {
    abi: parsed.abi,
    bytecode: parsed.bytecode.object,
    linkReferences: parsed.bytecode.linkReferences ?? {},
  };
}

function linkBytecode(artifact: ForgeArtifact, linked: Record<string, Address>): Hex {
  let hex = artifact.bytecode.startsWith('0x') ? artifact.bytecode.slice(2) : artifact.bytecode;
  for (const [srcPath, libs] of Object.entries(artifact.linkReferences)) {
    for (const [libName, refs] of Object.entries(libs)) {
      const target = linked[`${srcPath}:${libName}`];
      assert.ok(target, `Missing linked library ${srcPath}:${libName}`);
      const clean = target.slice(2).toLowerCase();
      for (const { start, length } of refs) {
        assert.equal(length, 20);
        hex = hex.slice(0, start * 2) + clean + hex.slice(start * 2 + 40);
      }
    }
  }
  assert.equal(hex.includes('__$'), false, 'Unresolved link placeholder');
  return `0x${hex}` as Hex;
}

async function getFreePort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const a = srv.address();
      if (!a || typeof a === 'string') return reject(new Error('Failed to bind ephemeral port'));
      srv.close(err => (err ? reject(err) : resolvePort(a.port)));
    });
  });
}

async function waitForAnvil(rpcUrl: string, expectedChainId: number): Promise<void> {
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
      });
      if (res.ok) {
        const body = (await res.json()) as { result?: Hex };
        if (body.result && Number(BigInt(body.result)) === expectedChainId) return;
      }
    } catch {}
    await new Promise(r => setTimeout(r, 50));
  }
  throw new Error(`Timed out waiting for Anvil at ${rpcUrl}`);
}

test('verifyOptionalExtensions checks all six extensions and their modules on Anvil', async () => {
  const port = await getFreePort();
  const rpcUrl = `http://127.0.0.1:${port}`;
  const anvil = spawn(
    'anvil',
    ['--host', '127.0.0.1', '--port', String(port), '--chain-id', '31337', '--hardfork', 'cancun', '--silent'],
    { stdio: ['ignore', 'ignore', 'pipe'] },
  );
  let stderr = '';
  anvil.stderr.on('data', chunk => { stderr += chunk.toString('utf8'); });

  const stopAnvil = async () => {
    if (anvil.exitCode !== null) return;
    await new Promise<void>(resolveExit => {
      const timer = setTimeout(() => {
        try { anvil.kill('SIGKILL'); } catch {}
        resolveExit();
      }, 3_000);
      anvil.once('exit', () => { clearTimeout(timer); resolveExit(); });
      try { anvil.kill('SIGTERM'); } catch { clearTimeout(timer); resolveExit(); }
    });
  };

  try {
    await waitForAnvil(rpcUrl, 31337);
    const chain: Chain = {
      id: 31337,
      name: 'anvil-optional-extensions',
      nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
      rpcUrls: { default: { http: [rpcUrl] } },
    };
    const publicClient = createPublicClient({ cacheTime: 0, chain, transport: http(rpcUrl) });
    const walletClient = createWalletClient({ account: ROOT_ADMIN, chain, transport: http(rpcUrl) });

    const [
      correctionLibArt,
      objValLibArt,
      reqCompLibArt,
      reqSupportLibArt,
      challengeValLibArt,
      applicationsArt,
      identitiesArt,
      authorityArt,
      packagesArt,
      disclosureArt,
      evidenceArt,
      routerArt,
      kernelArt,
      requestsArt,
      challengesArt,
      defaultCoreBundleArt,
      v1DelegationArt,
      ruleGovArt,
      hierarchicalArt,
      livenessArt,
      keeperArt,
      leaseArt,
      anchorArt,
      crossKernelPolicyArt,
    ] = await Promise.all([
      loadForgeArtifact('AVACorrectionDeployment.sol', 'AVACorrectionDeployment'),
      loadForgeArtifact('AVAGovernedObjectValidation.sol', 'AVAGovernedObjectValidation'),
      loadForgeArtifact('AVARequestAllocation.sol', 'AVARequestCompensation'),
      loadForgeArtifact('AVARequestSupportDeployment.sol', 'AVARequestSupportDeployment'),
      loadForgeArtifact('AVAChallengePolicyValidation.sol', 'AVAChallengePolicyValidation'),
      loadForgeArtifact('AVAApplicationRegistry.sol', 'AVAApplicationRegistry'),
      loadForgeArtifact('AVAIdentityRegistry.sol', 'AVAIdentityRegistry'),
      loadForgeArtifact('AVAAuthorityMatrix.sol', 'AVAAuthorityMatrix'),
      loadForgeArtifact('AVACoreRulePackageRegistry.sol', 'AVACoreRulePackageRegistry'),
      loadForgeArtifact('AVADisclosurePolicyRegistry.sol', 'AVADisclosurePolicyRegistry'),
      loadForgeArtifact('AVAEvidenceRegistry.sol', 'AVAEvidenceRegistry'),
      loadForgeArtifact('AVAWorkflowPolicyRouter.sol', 'AVAWorkflowPolicyRouter'),
      loadForgeArtifact('AVAGovernanceKernel.sol', 'AVAGovernanceKernel'),
      loadForgeArtifact('AVARequestAllocation.sol', 'AVARequestAllocation'),
      loadForgeArtifact('AVAChallengeExtension.sol', 'AVAChallengeExtension'),
      loadForgeArtifact('DefaultAVACoreRuleModules.sol', 'DefaultAVACorePolicyBundle'),
      loadForgeArtifact('AVADelegationRegistry.sol', 'AVADelegationRegistry'),
      loadForgeArtifact('AVARecognisedRuleGovernance.sol', 'AVARecognisedRuleGovernance'),
      loadForgeArtifact('AVAHierarchicalDelegation.sol', 'AVAHierarchicalDelegation'),
      loadForgeArtifact('AVALivenessGuard.sol', 'AVALivenessGuard'),
      loadForgeArtifact('AVAKeeperGateway.sol', 'AVAKeeperGateway'),
      loadForgeArtifact('AVALeasePolicy.sol', 'AVALeasePolicy'),
      loadForgeArtifact('AVACrossKernelAnchor.sol', 'AVACrossKernelAnchor'),
      loadForgeArtifact('AVACrossKernelEvidencePolicy.sol', 'AVACrossKernelEvidencePolicy'),
    ]);

    const deploy = async (artifact: ForgeArtifact, args: readonly unknown[] = [], linked: Record<string, Address> = {}): Promise<Address> => {
      const hash = await walletClient.deployContract({
        abi: artifact.abi,
        bytecode: linkBytecode(artifact, linked),
        args: args as never,
      });
      const receipt = await publicClient.waitForTransactionReceipt({ hash });
      assert.equal(receipt.status, 'success');
      assert.ok(receipt.contractAddress);
      return receipt.contractAddress;
    };

    const linked: Record<string, Address> = {
      'src/core/AVACorrectionDeployment.sol:AVACorrectionDeployment': await deploy(correctionLibArt),
      'src/core/AVAGovernedObjectValidation.sol:AVAGovernedObjectValidation': await deploy(objValLibArt),
      'src/extensions/requests/AVARequestAllocation.sol:AVARequestCompensation': await deploy(reqCompLibArt),
      'src/extensions/requests/AVARequestSupportDeployment.sol:AVARequestSupportDeployment': await deploy(reqSupportLibArt),
      'src/extensions/challenge/AVAChallengePolicyValidation.sol:AVAChallengePolicyValidation': await deploy(challengeValLibArt),
    };

    // Deploy full Core
    const applications = await deploy(applicationsArt, [ROOT_ADMIN.address]);
    const identities = await deploy(identitiesArt, [applications]);
    const authority = await deploy(authorityArt, [applications, identities]);
    const packages = await deploy(packagesArt, [applications, authority]);
    const disclosure = await deploy(disclosureArt, [applications, authority]);
    const evidence = await deploy(evidenceArt, [authority, identities, packages, disclosure]);
    const router = await deploy(routerArt, [packages, evidence, disclosure]);
    const kernel = await deploy(kernelArt, [authority, identities, packages, evidence, disclosure, router], linked);
    const requests = await deploy(requestsArt, [kernel], linked);
    const challenges = await deploy(challengesArt, [kernel, authority, identities, packages, evidence], linked);

    // Deploy shared inner RuleModuleIdentity policy bundle + v1 extensions
    const defaultPolicy = await deploy(defaultCoreBundleArt);
    const v1Delegation = await deploy(v1DelegationArt, [kernel]);
    const ruleGovernance = await deploy(ruleGovArt, [kernel, keccak256(stringToHex('ava.workflow.rule-governance.v1'))]);

    // Deploy all 6 optional extensions with real inner module bindings
    const hierarchicalDelegation = await deploy(hierarchicalArt, [kernel, v1Delegation, ruleGovernance]);
    const livenessGuard = await deploy(livenessArt, [kernel, defaultPolicy, defaultPolicy, zeroAddress, challenges]);
    const keeperGateway = await deploy(keeperArt, [kernel, livenessGuard]);
    const leasePolicy = await deploy(leaseArt, [authority, defaultPolicy, zeroAddress]);
    const crossKernelAnchor = await deploy(anchorArt, [kernel]);
    const crossKernelEvidencePolicy = await deploy(crossKernelPolicyArt, [
      crossKernelAnchor,
      zeroHash,
      false,
      defaultPolicy,
      defaultPolicy,
      zeroAddress,
    ]);

    const liveDeployment: AvaDeployment = {
      chainId: 31337,
      addresses: {
        applications,
        identities,
        authority,
        packages,
        disclosure,
        evidence,
        kernel,
        requests,
        challenges,
      },
    };
    const liveSdk = new AvaSdk(liveDeployment);
    const liveOptional: Required<AvaOptionalExtensionAddresses> = {
      hierarchicalDelegation,
      livenessGuard,
      keeperGateway,
      leasePolicy,
      crossKernelAnchor,
      crossKernelEvidencePolicy,
    };

    // With no block supplied, verify Core and all six extensions at the latest block.
    await verifyOptionalExtensions(liveSdk, publicClient, liveOptional, {
      verifyCore: true,
      extensions: { delegation: v1Delegation, ruleGovernance },
    });

    // An AvaDeployment alone can verify extensions at a supplied block number.
    const latestBlockNumber = await publicClient.getBlockNumber();
    await verifyOptionalExtensions(liveDeployment, publicClient, liveOptional, {
      point: latestBlockNumber,
      extensions: { delegation: v1Delegation, ruleGovernance },
    });

    // Follow the gateway and evidence policy links to their guard and anchor.
    await verifyOptionalExtensions(liveDeployment, publicClient, {
      keeperGateway,
      crossKernelEvidencePolicy,
    });

    // Use the bytecode read from Anvil to compute the expected hashes.
    const liveCodeHashes = Object.fromEntries(
      await Promise.all(
        (Object.entries(liveOptional) as [keyof AvaOptionalExtensionAddresses, Address][]).map(async ([k, a]) => {
          const bytecode = await publicClient.getCode({ address: a });
          assert.ok(bytecode && bytecode !== '0x', `missing live bytecode for ${k}`);
          return [k, keccak256(bytecode)] as const;
        }),
      ),
    ) as Record<keyof AvaOptionalExtensionAddresses, Hex>;

    await verifyOptionalExtensions(liveSdk, publicClient, liveOptional, {
      verifyCore: true,
      extensions: { delegation: v1Delegation, ruleGovernance },
      expectedCodeHashes: liveCodeHashes,
    });
    await verifyOptionalExtensions(liveDeployment, publicClient, {
      keeperGateway,
      crossKernelEvidencePolicy,
    }, {
      expectedCodeHashes: {
        livenessGuard: liveCodeHashes.livenessGuard,
        crossKernelAnchor: liveCodeHashes.crossKernelAnchor,
      },
    });
    await assert.rejects(
      verifyOptionalExtensions(liveDeployment, publicClient, { crossKernelAnchor }, {
        expectedCodeHashes: { crossKernelAnchor: liveCodeHashes.livenessGuard },
      }),
      /AVA crossKernelAnchor codeHash mismatch/,
    );
    await assert.rejects(
      verifyOptionalExtensions(liveDeployment, publicClient, { keeperGateway }, {
        expectedCodeHashes: { livenessGuard: liveCodeHashes.crossKernelAnchor },
      }),
      /AVA livenessGuard codeHash mismatch/,
    );

    // Reject a mismatched delegation or kernel address on the deployed contracts.
    await assert.rejects(
      verifyOptionalExtensions(liveDeployment, publicClient, { hierarchicalDelegation }, {
        extensions: { delegation: ruleGovernance },
      }),
      /hierarchicalDelegation V1_DELEGATION_REGISTRY mismatch/,
    );
    await assert.rejects(
      verifyOptionalExtensions({
        chainId: 31337,
        addresses: { ...liveDeployment.addresses, kernel: requests },
      }, publicClient, { crossKernelAnchor }),
      /crossKernelAnchor GOVERNANCE_KERNEL mismatch/,
    );
    // Non-contract EOA address rejected as No code
    await assert.rejects(
      verifyOptionalExtensions(liveDeployment, publicClient, { leasePolicy: ROOT_ADMIN.address }),
      /No code at leasePolicy/,
    );
  } catch (err) {
    if (stderr) throw new Error(`${err instanceof Error ? err.message : String(err)}\nAnvil stderr: ${stderr}`);
    throw err;
  } finally {
    await stopAnvil();
  }
});
