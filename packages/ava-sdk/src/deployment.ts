import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { decodeEventLog, decodeFunctionData, isAddress, keccak256, toHex, zeroAddress,
  type Abi, type Address, type Hex, type PublicClient } from 'viem';
import { avaAbis, correctionsAbi } from './abi.js';
import { quantity, verifyFoundryBroadcasts } from './deployment-verification.js';
import type { AvaDeployment } from './index.js';
import type { AvaExtensionAddresses } from './extensions.js';
import { OPTIONAL_EXTENSION_CONTRACT_NAMES, type AvaOptionalExtensionAddresses } from './optional-extensions.js';
import { unwrapSettled } from './helper-scope.js';
import { AvaReceiptError } from './receipts.js';

export interface PublicDeploymentApp {
  appId: Hex;
  workflowKey: Hex;
  packageId: string;
  disclosurePolicyId: string;
  modules: { capabilityKey: Hex; module: Address }[];
  requiredSubjects: { account: Address; roleKey: Hex; subjectId: Hex; actionKeys: Hex[] }[];
  correctionOrigins: Address[];
  sourceCorrectionBindings: { requester: Address; guard: Address; hook?: Address }[];
  contracts: Record<string, { address: Address; abi: Abi; artifactSha256: string }>;
}
export interface PublicDeployment {
  schemaVersion: 1;
  deployment: AvaDeployment;
  /** Optional standard AVA extensions discovered unambiguously in the broadcast runs. */
  extensions?: AvaExtensionAddresses;
  /** Optional hierarchical-delegation, liveness/lease/keeper, and cross-kernel extensions discovered unambiguously in the broadcast runs. */
  optionalExtensions?: AvaOptionalExtensionAddresses;
  /** Primary profile for each app; multiple workflows require an explicit primaryWorkflows selection. */
  apps: Record<string, PublicDeploymentApp>;
  /** All profiles by appId then workflowKey, included when any app has multiple workflows. */
  workflows?: Record<Hex, Record<Hex, PublicDeploymentApp>>;
}
interface BroadcastLog { address: string; topics: readonly Hex[]; data: Hex }
interface BroadcastReceipt { transactionHash: string; status: string | number; logs: readonly BroadcastLog[] }
interface CreatedContract { transactionType: string; contractName: string; address: string }
interface BroadcastTransaction {
  hash: string;
  transactionType: string;
  contractName?: string | null;
  contractAddress?: string | null;
  transaction: { to?: string | null; input: Hex; chainId?: string | number;
    from?: string; nonce?: string | number; value?: string | number };
  additionalContracts?: readonly CreatedContract[];
}
export interface FoundryBroadcast {
  chain: number | string;
  pending?: readonly unknown[];
  transactions: readonly BroadcastTransaction[];
  receipts: readonly BroadcastReceipt[];
}
const coreNames = {
  applications: 'AVAApplicationRegistry', identities: 'AVAIdentityRegistry', authority: 'AVAAuthorityMatrix',
  packages: 'AVACoreRulePackageRegistry', disclosure: 'AVADisclosurePolicyRegistry', evidence: 'AVAEvidenceRegistry',
  kernel: 'AVAGovernanceKernel', requests: 'AVARequestAllocation', challenges: 'AVAChallengeExtension',
} as const;
const extensionNames: Readonly<Record<keyof AvaExtensionAddresses, string>> = {
  decisions: 'AVADecisionRegistry',
  procedure: 'AVAProcedureAdjudication',
  ruleGovernance: 'AVARecognisedRuleGovernance',
  privacy: 'AVAPrivacyRegistry',
  governedDisclosure: 'AVAGovernedDisclosure',
  evidenceBindings: 'AVAEvidenceResourceBinding',
  offchainAnchor: 'AVAOffchainAnchorExtension',
  delegation: 'AVADelegationRegistry',
};
const sharedNames = new Set<string>([...Object.values(coreNames), 'AVAWorkflowPolicyRouter',
  'AVACorrectionRegistry', 'AVARecognitionDependencies', 'AVAExecutionLifecycle', 'AVARequestSupport',
  'AVAChallengePolicyValidation', 'AVARequestSupportDeployment', 'AVARequestCompensation',
  'AVAGovernedObjectValidation', 'AVACorrectionDeployment']);
// Policy-owned slots in AVA's default policy bindings; application and allocation are app-specific.
const defaultPolicyCapabilitySets: ReadonlyMap<string, ReadonlySet<Hex>> = /*#__PURE__*/ new Map(
  Object.entries({
    DefaultAVACorePolicyBundle: ['attribution', 'verification', 'transition-rule', 'evidence-policy',
      'disclosure-policy', 'challenge-policy', 'authority-policy', 'standing', 'consequence', 'evidence-lifecycle'],
    DefaultAVAExtensionPolicyModule: ['standing-computation', 'standing-credential', 'reward',
      'administrative-priority', 'penalty', 'restoration', 'value-execution'],
  }).map(([name, capabilities]) => [
    name,
    new Set(capabilities.map(capability => keccak256(toHex(`ava.capability.${capability}.v1`)))),
  ]),
);
const CONTRACT_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

function assertContractName(name: string): void {
  if (!CONTRACT_NAME_RE.test(name) || name === '__proto__' || name === 'constructor' || name === 'prototype') {
    throw new Error('Invalid contract name');
  }
}

function parseChainId(value: unknown): number | undefined {
  const parsed = quantity(value);
  if (parsed === undefined || parsed < 1n || parsed > BigInt(Number.MAX_SAFE_INTEGER)) return undefined;
  return Number(parsed);
}

function publicAddress(value: string): Address {
  if (typeof value !== 'string' || !isAddress(value) || value.toLowerCase() === zeroAddress) {
    throw new Error('Invalid deployment address');
  }
  return value.toLowerCase() as Address;
}

/**
 * Process broadcasts in supplied order. Each disclosure registration must
 * follow its package while that package is the app's only profile awaiting a disclosure policy.
 * Subjects and correction origins describe current app-scoped configuration for every workflow;
 * source correction bindings remain package scoped. Optional verification checks transaction associations
 * and uses canonical RPC receipt logs. Current installation checks remain in verifyInstallation.
 */
export async function exportPublicDeployment({ broadcasts, artifact, authorityContract = coreNames.authority,
  defaultPolicies, primaryWorkflows, allowCoreOnly = false, verification }: {
  broadcasts: FoundryBroadcast | readonly FoundryBroadcast[];
  artifact: (name: string) => Promise<{ abi: Abi }>;
  authorityContract?: string;
  allowCoreOnly?: boolean;
  defaultPolicies?: { corePolicy: Address; extensionPolicy: Address };
  /** Explicit apps[appId] selection; required for every app with multiple workflows. */
  primaryWorkflows?: Record<Hex, Hex>;
  /** Verify the supplied transaction sequence against RPC before deriving the declaration. Default depth is one. */
  verification?: { client: PublicClient; confirmations?: number };
}): Promise<PublicDeployment> {
  const reusedPolicies = new Map<string, Address>();
  if (defaultPolicies !== undefined) {
    if (!defaultPolicies || typeof defaultPolicies !== 'object') throw new Error('Invalid default policies');
    reusedPolicies.set('DefaultAVACorePolicyBundle', publicAddress(defaultPolicies.corePolicy));
    reusedPolicies.set('DefaultAVAExtensionPolicyModule', publicAddress(defaultPolicies.extensionPolicy));
    if (reusedPolicies.get('DefaultAVACorePolicyBundle') === reusedPolicies.get('DefaultAVAExtensionPolicyModule')) {
      throw new Error('Conflicting default policy addresses');
    }
  }
  const configuredCoreNames = { ...coreNames, authority: authorityContract };
  const sharedContractNames = new Set([...sharedNames, authorityContract]);
  const supplied: readonly FoundryBroadcast[] = Array.isArray(broadcasts) ? broadcasts : [broadcasts as FoundryBroadcast];
  if (supplied.length === 0) throw new Error('Deployment broadcasts are required');
  const chainId = parseChainId(supplied[0].chain);
  if (chainId === undefined) throw new Error('Invalid deployment chain');
  const verified = verification !== undefined;
  if (verified && !verification?.client) throw new AvaReceiptError('invalid_request');
  if (primaryWorkflows) primaryWorkflows = { ...primaryWorkflows };
  const snapshotRuns = (): FoundryBroadcast[] => supplied.map(run => {
    if (!run || typeof run !== 'object') return run;
    return {
      ...run,
      ...(Array.isArray(run.pending) ? { pending: [...run.pending] } : {}),
      ...(Array.isArray(run.transactions) ? {
        transactions: run.transactions.map(tx => (!tx || typeof tx !== 'object' ? tx : {
          ...tx,
          ...(Array.isArray(tx.additionalContracts)
            ? { additionalContracts: tx.additionalContracts.map((c: NonNullable<BroadcastTransaction['additionalContracts']>[number]) => (c && typeof c === 'object' ? { ...c } : c)) }
            : {}),
          ...(tx.transaction && typeof tx.transaction === 'object' ? { transaction: { ...tx.transaction } } : {}),
        })),
      } : {}),
      ...(Array.isArray(run.receipts) ? { receipts: run.receipts.map(r => (r && typeof r === 'object' ? { ...r } : r)) } : {}),
    };
  });
  const runs = verification ? await verifyFoundryBroadcasts(snapshotRuns(), chainId, { ...verification }) : supplied;
  const shared = new Map<string, Address>();
  const prepared = runs.map(run => {
    if (parseChainId(run.chain) !== chainId) throw new Error('Conflicting deployment chains');
    if (run.pending?.length) throw new Error('Pending deployment transactions');
    const receipts = new Map<string, BroadcastReceipt>();
    for (const receipt of run.receipts) {
      const txHash = receipt.transactionHash.toLowerCase();
      if (receipts.has(txHash)) throw new Error('Duplicate deployment receipt');
      receipts.set(txHash, receipt);
    }
    const created = new Map<string, Address>();
    const remember = (name: string, value: string) => {
      assertContractName(name);
      const address = publicAddress(value), target = sharedContractNames.has(name) ? shared : created;
      if (reusedPolicies.has(name) && reusedPolicies.get(name) !== address) {
        throw new Error('Conflicting default policy deployment');
      }
      if (target.has(name) && target.get(name) !== address) throw new Error('Conflicting deployment contracts');
      target.set(name, address);
    };
    for (const tx of run.transactions) {
      const receipt = receipts.get(tx.hash.toLowerCase());
      if (!receipt || (receipt.status !== 1 && receipt.status !== '1' && receipt.status !== '0x1')) {
        throw new Error('Missing or failed deployment receipt');
      }
      if (tx.transaction.chainId !== undefined && parseChainId(tx.transaction.chainId) !== chainId) {
        throw new Error('Conflicting transaction chain');
      }
      if (tx.transactionType === 'CREATE' || tx.transactionType === 'CREATE2') {
        if (!tx.contractName || !tx.contractAddress) throw new Error('Missing created contract identity');
        remember(tx.contractName, tx.contractAddress);
        for (const child of tx.additionalContracts ?? []) {
          if (child.transactionType !== 'CREATE' && child.transactionType !== 'CREATE2') continue;
          remember(child.contractName, child.address);
        }
      }
    }
    return { run, receipts, created };
  });
  const addresses = {} as AvaDeployment['addresses'];
  for (const [key, name] of Object.entries(configuredCoreNames)) {
    const address = shared.get(name);
    if (!address) throw new Error(`Missing Core deployment: ${name}`);
    addresses[key as keyof typeof coreNames] = address;
  }
  const abis = new Map<string, Abi>(Object.entries(avaAbis).map(([key, abi]) =>
    [addresses[key as keyof typeof coreNames], abi]));
  const corrections = shared.get('AVACorrectionRegistry');
  if (corrections) abis.set(corrections, correctionsAbi);
  const workflows: NonNullable<PublicDeployment['workflows']> = {};
  const configuredApps = new Set<Hex>();
  const packageIds = new Set<string>();
  const policyIds = new Set<string>();
  const subjects = new Map<Hex, { appId: Hex; account: Address; roleKey: Hex; subjectId: Hex }>();
  const permissions = new Map<string, Set<Hex>>();
  const origins = new Map<Hex, Set<Address>>();
  const disabledOrigins = new Set<string>();
  const sourceBindings = new Map<string, Partial<PublicDeploymentApp['sourceCorrectionBindings'][number]>>();
  const pendingContractAssignments: { localProfiles: Set<PublicDeploymentApp>; created: Map<string, Address> }[] = [];
  const eventArgs = (receipt: BroadcastReceipt, address: Address, abi: Abi, eventName: string) => {
    const matches: Record<string, unknown>[] = [];
    for (const log of receipt.logs) {
      if (log.address.toLowerCase() !== address) continue;
      try {
        const event = decodeEventLog({ abi, topics: log.topics as [Hex, ...Hex[]], data: log.data });
        if (event.eventName === eventName) matches.push(event.args as unknown as Record<string, unknown>);
      } catch { /* Other logs in the same receipt are not registration evidence. */ }
    }
    if (matches.length !== 1) throw new Error('Missing or ambiguous deployment registration event');
    return matches[0];
  };
  for (const { run, receipts, created } of prepared) {
    const localProfiles = new Set<PublicDeploymentApp>();
    for (const tx of run.transactions) {
      if (tx.transactionType !== 'CALL') continue;
      const target = (tx.transaction.to ?? tx.contractAddress ?? '').toLowerCase();
      const abi = abis.get(target);
      if (!abi) continue;
      let decoded;
      try { decoded = decodeFunctionData({ abi, data: tx.transaction.input }); }
      catch { throw new Error('Invalid Core deployment calldata'); }
      const args = decoded.args as readonly unknown[];
      const fn = decoded.functionName;
      if (target === addresses.applications) {
        if (fn === 'registerApplication') configuredApps.add(args[0] as Hex);
      } else if (target === addresses.identities) {
        if (fn === 'assignSubject') {
          const [account, appId, roleKey, subjectId] = args as [string, Hex, Hex, Hex];
          configuredApps.add(appId);
          subjects.set(subjectId, { appId, account: publicAddress(account), roleKey, subjectId });
        } else if (fn === 'deactivateSubject') {
          subjects.delete(args[0] as Hex);
        }
      } else if (target === addresses.authority) {
        if (fn === 'setPermission' || fn === 'setPermissions') {
          const appId = args[0] as Hex;
          configuredApps.add(appId);
          const updates = fn === 'setPermissions'
            ? args[1] as readonly { roleKey: Hex; actionKey: Hex; allowed: boolean }[]
            : [{ roleKey: args[1] as Hex, actionKey: args[2] as Hex, allowed: args[3] as boolean }];
          for (const { roleKey, actionKey, allowed } of updates) {
            const key = `${appId}:${roleKey}`;
            let actions = permissions.get(key);
            if (!actions) permissions.set(key, actions = new Set<Hex>());
            if (allowed) actions.add(actionKey); else actions.delete(actionKey);
          }
        }
      } else if (target === corrections) {
        if (fn === 'bindRequestOrigin' || fn === 'setRequestOriginEnabled') {
          const [appId, value, enabled] = args as [Hex, string, boolean?];
          configuredApps.add(appId);
          const address = publicAddress(value);
          let active = origins.get(appId);
          if (!active) origins.set(appId, active = new Set<Address>());
          const originKey = `${appId}:${address}`;
          if (fn === 'bindRequestOrigin') {
            // A repeated code pin does not clear a prospective intake disable.
            if (!disabledOrigins.has(originKey)) active.add(address);
          } else if (enabled === false) {
            active.delete(address);
            disabledOrigins.add(originKey);
          } else {
            active.add(address);
            disabledOrigins.delete(originKey);
          }
        }
      } else if (target === addresses.kernel) {
        const field = fn === 'bindSourceBoundTransitionRequester' ? 'requester'
          : fn === 'bindTransitionGuard' ? 'guard'
          : fn === 'bindPostTransitionHook' ? 'hook' : undefined;
        if (field) {
          const [packageId, value] = args as [bigint, string];
          const key = packageId.toString();
          let binding = sourceBindings.get(key);
          if (!binding) sourceBindings.set(key, binding = {});
          binding[field] = publicAddress(value);
        }
      } else if (target === addresses.packages) {
        if (fn === 'registerRulePackage') {
          const input = args[0] as { appId: Hex; workflowKey: Hex };
          const bindings = args[1] as { capabilityKey: Hex; module: string }[];
          const event = eventArgs(receipts.get(tx.hash.toLowerCase())!, addresses.packages, abi, 'RulePackageRegistered');
          if (event.appId !== input.appId || event.workflowKey !== input.workflowKey || typeof event.packageId !== 'bigint') {
            throw new Error('Package registration event mismatch');
          }
          const profiles = workflows[input.appId] ??= {};
          if (profiles[input.workflowKey]) throw new Error('Ambiguous application package deployment');
          const packageId = event.packageId.toString();
          if (packageIds.has(packageId)) throw new Error('Duplicate package deployment');
          packageIds.add(packageId);
          const seenCaps = new Set<Hex>();
          const modules: PublicDeploymentApp['modules'] = [];
          for (const binding of bindings) {
            if (seenCaps.has(binding.capabilityKey)) throw new Error('Duplicate capability binding');
            seenCaps.add(binding.capabilityKey);
            modules.push({ capabilityKey: binding.capabilityKey, module: publicAddress(binding.module) });
          }
          const profile = profiles[input.workflowKey] = {
            appId: input.appId,
            workflowKey: input.workflowKey,
            packageId,
            disclosurePolicyId: '',
            modules,
            requiredSubjects: [],
            correctionOrigins: [],
            sourceCorrectionBindings: [],
            contracts: {},
          };
          localProfiles.add(profile);
        }
      } else if (target === addresses.disclosure && fn === 'registerPolicy') {
        const event = eventArgs(receipts.get(tx.hash.toLowerCase())!, addresses.disclosure, abi, 'DisclosurePolicyRegistered');
        if (event.appId !== args[0] || event.policyKey !== args[3] || typeof event.policyId !== 'bigint') {
          throw new Error('Disclosure registration event mismatch');
        }
        // Disclosure registrations are app scoped: only one pending profile can identify their workflow.
        const pending = Object.values(workflows[args[0] as Hex] ?? {}).filter(app => !app.disclosurePolicyId);
        if (pending.length !== 1) throw new Error('Ambiguous application disclosure deployment');
        const policyId = event.policyId.toString();
        if (policyIds.has(policyId)) throw new Error('Duplicate disclosure policy deployment');
        policyIds.add(policyId);
        pending[0].disclosurePolicyId = policyId;
      }
    }
    if (localProfiles.size > 0) {
      pendingContractAssignments.push({ localProfiles, created });
    }
  }
  if (pendingContractAssignments.length > 0) {
    const runEntries = pendingContractAssignments.map(({ localProfiles, created }) => ({
      localProfiles,
      entries: [...new Map([...shared, ...created, ...reusedPolicies]).entries()],
    }));
    const uniqueNames: string[] = [];
    const nameIndex = new Map<string, number>();
    for (const { entries } of runEntries) {
      for (const [name] of entries) {
        if (!nameIndex.has(name)) {
          nameIndex.set(name, uniqueNames.length);
          uniqueNames.push(name);
        }
      }
    }
    const settled = await Promise.allSettled(uniqueNames.map(async name => {
      const source = await artifact(name);
      if (!Array.isArray(source.abi)) throw new Error('Missing contract ABI');
      return {
        abi: source.abi,
        artifactSha256: createHash('sha256').update(JSON.stringify(source)).digest('hex'),
      };
    }));
    for (const { localProfiles, entries } of runEntries) {
      const contracts: PublicDeploymentApp['contracts'] = {};
      for (const [name, address] of entries) {
        const loaded = unwrapSettled(settled[nameIndex.get(name)!]!);
        contracts[name] = { address, abi: loaded.abi, artifactSha256: loaded.artifactSha256 };
      }
      for (const profile of localProfiles) profile.contracts = { ...contracts };
    }
  }
  const profiles = Object.values(workflows).flatMap(app => Object.values(app));
  if ((!allowCoreOnly && profiles.length === 0) || profiles.some(app => !app.disclosurePolicyId)
    || (profiles.length === 0 && (configuredApps.size > 0 || sourceBindings.size > 0))) {
    throw new Error('Incomplete application deployment');
  }
  const subjectsByApp = new Map<Hex, PublicDeploymentApp['requiredSubjects']>();
  for (const { appId, account, roleKey, subjectId } of subjects.values()) {
    let list = subjectsByApp.get(appId);
    if (!list) subjectsByApp.set(appId, list = []);
    list.push({ account, roleKey, subjectId, actionKeys: [...(permissions.get(`${appId}:${roleKey}`) ?? [])] });
  }
  for (const app of profiles) {
    for (const [name, address] of reusedPolicies) {
      const keys = defaultPolicyCapabilitySets.get(name)!;
      // Preserve custom adapters while requiring each declaration to identify a used default.
      if (!app.modules.some(binding => binding.module === address && keys.has(binding.capabilityKey))) {
        throw new Error('Default policy binding mismatch');
      }
    }
    app.requiredSubjects = (subjectsByApp.get(app.appId) ?? []).map(s => ({ ...s, actionKeys: [...s.actionKeys] }));
    app.correctionOrigins = [...(origins.get(app.appId) ?? [])];
    const binding = sourceBindings.get(app.packageId);
    if (binding) {
      if (!binding.requester || !binding.guard) throw new Error('Incomplete source correction binding');
      app.sourceCorrectionBindings = [{ requester: binding.requester, guard: binding.guard,
        hook: binding.hook ?? zeroAddress }];
    }
  }
  const apps: PublicDeployment['apps'] = {};
  for (const [appId, appWorkflows] of Object.entries(workflows)) {
    const available = Object.values(appWorkflows);
    const selected = primaryWorkflows && Object.hasOwn(primaryWorkflows, appId) ? primaryWorkflows[appId as Hex] : undefined;
    if (!selected && available.length > 1) throw new Error('Ambiguous application package deployment: primary workflow required');
    const primary = selected ? (Object.hasOwn(appWorkflows, selected) ? appWorkflows[selected] : undefined) : available[0];
    if (!primary) throw new Error('Invalid primary workflow selection');
    apps[appId] = primary;
  }
  if (Object.keys(primaryWorkflows ?? {}).some(appId => !Object.hasOwn(apps, appId))) {
    throw new Error('Invalid primary workflow selection');
  }
  const discoverNamed = <T extends object>(
    contractNames: Readonly<Record<keyof T & string, string>>,
  ): T | undefined => {
    const discovered: Record<string, Address> = {};
    let foundAny = false;
    for (const [key, contractName] of Object.entries(contractNames) as [string, string][]) {
      let found = shared.get(contractName);
      let ambiguous = false;
      for (const item of prepared) {
        const createdAddr = item.created.get(contractName);
        if (createdAddr) {
          if (found === undefined) found = createdAddr;
          else if (found !== createdAddr) { ambiguous = true; break; }
        }
      }
      if (found && !ambiguous) {
        discovered[key] = found;
        foundAny = true;
      }
    }
    return foundAny ? (discovered as T) : undefined;
  };
  const discoveredExtensions = discoverNamed<AvaExtensionAddresses>(extensionNames);
  const discoveredOptionalExtensions = discoverNamed<AvaOptionalExtensionAddresses>(OPTIONAL_EXTENSION_CONTRACT_NAMES);
  const multipleWorkflows = Object.values(workflows).some(app => Object.keys(app).length > 1);
  return { schemaVersion: 1, deployment: { chainId, addresses },
    ...(discoveredExtensions ? { extensions: discoveredExtensions } : {}),
    ...(discoveredOptionalExtensions ? { optionalExtensions: discoveredOptionalExtensions } : {}),
    apps,
    ...(multipleWorkflows ? { workflows } : {}) };
}

/**
 * Load a named contract from an independent Foundry output directory.
 * Unique positive lookups are cached across calls; misses, ambiguities, and stale moved/deleted files trigger a single rescan.
 */
export function foundryArtifactLoader(artifactDirectory: string): (name: string) => Promise<{ abi: Abi; [key: string]: unknown }> {
  let cachedIndex: Promise<Map<string, string[]>> | undefined;
  const indexDirectory = (forceRefresh = false): Promise<Map<string, string[]>> => {
    if (!forceRefresh && cachedIndex) return cachedIndex;
    const index = new Map<string, string[]>();
    const scan = async (directory: string): Promise<void> => {
      const entries = await readdir(directory, { withFileTypes: true });
      const subdirs: Promise<void>[] = [];
      for (const entry of entries) {
        const path = join(directory, entry.name);
        if (entry.isDirectory()) subdirs.push(scan(path));
        else if (entry.isFile() && entry.name.endsWith('.json')) {
          const list = index.get(entry.name);
          if (list) list.push(path);
          else index.set(entry.name, [path]);
        }
      }
      if (subdirs.length > 0) await Promise.all(subdirs);
    };
    const pending = scan(artifactDirectory).then(() => index);
    cachedIndex = pending;
    pending.catch(() => {
      if (cachedIndex === pending) cachedIndex = undefined;
    });
    return pending;
  };
  const resolveUniquePath = (matches: string[], name: string): string => {
    if (matches.length === 0) throw new Error(`Missing contract artifact: ${name}`);
    if (matches.length > 1) throw new Error(`Ambiguous contract artifact: ${name}`);
    return matches[0]!;
  };
  return async name => {
    assertContractName(name);
    const key = `${name}.json`;
    const wasCached = cachedIndex !== undefined;
    let usedIndex = indexDirectory();
    let rescanned = false;
    const refreshMatches = async (): Promise<string[]> => {
      rescanned = true;
      usedIndex = cachedIndex === usedIndex ? indexDirectory(true) : indexDirectory();
      return (await usedIndex).get(key) ?? [];
    };
    let matches = (await usedIndex).get(key) ?? [];
    if (wasCached && matches.length !== 1) {
      matches = await refreshMatches();
    }
    let artifactPath = resolveUniquePath(matches, name);
    let raw: string;
    try {
      raw = await readFile(artifactPath, 'utf8');
    } catch (error) {
      const code = (error as NodeJS.ErrnoException)?.code;
      if (rescanned || (code !== 'ENOENT' && code !== 'ENOTDIR')) throw error;
      artifactPath = resolveUniquePath(await refreshMatches(), name);
      raw = await readFile(artifactPath, 'utf8');
    }
    const value: unknown = JSON.parse(raw);
    if (!value || typeof value !== 'object' || !Array.isArray((value as { abi?: unknown }).abi)) {
      throw new Error(`Invalid contract artifact: ${name}`);
    }
    return value as { abi: Abi; [key: string]: unknown };
  };
}
