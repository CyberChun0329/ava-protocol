import { BaseError, keccak256, parseAbi, zeroAddress, zeroHash,
  type Abi, type Address, type Hex, type PublicClient } from 'viem';
import { coreErrorsAbi } from './abi.js';
import { readContractsCanonicalSettled, unwrapCanonicalResult, type CanonicalReadCall, type CanonicalSettledReadResult } from './canonical-batch.js';
import type { AvaExtensions } from './extensions.js';
import type { ReadPoint } from './index.js';
import { AvaReadError, readRejection } from './read-errors.js';
import { withResolvedReadPoint } from './read-point.js';
import { ensurePinnedHelperPoint, unwrapSettled } from './helper-scope.js';
import { hasDeployedContractCode, isNonZeroBytes32, MAX_UINT256, readBlockParams } from './validation.js';

const installationViewAbi = /*#__PURE__*/ parseAbi([
  'struct ApplicationRecord { bytes32 appId; bytes32 applicationIdentityHash; bytes32 authorityId; string uri; address registeredBy; }',
  'struct VerifiedPackageContext { uint256 packageId; bytes32 appId; bytes32 workflowKey; uint64 version; bytes32 compatibilityKey; bytes32 authorityId; }',
  'struct GovernanceBinding { address controller; bytes32 identityHash; uint256 bootstrapPackageId; }',
  'struct SubjectContext { bytes32 subjectId; bytes32 appId; bytes32 roleKey; address account; bool active; }',
  'function getApplication(bytes32) view returns (ApplicationRecord)',
  'function ADMIN() view returns (address)',
  'function applicationAdmin(bytes32) view returns (address)',
  'function pendingAdmin() view returns (address)',
  'function pendingApplicationAdmin(bytes32) view returns (address)',
  'function pendingApplicationAdminVersion(bytes32) view returns (uint)',
  'function adminVersion() view returns (uint)',
  'function getActivePackageId(bytes32, bytes32) view returns (uint)',
  'function getVerifiedPackageContext(uint) view returns (VerifiedPackageContext)',
  'function getVerifiedModulesCompact(uint, bytes32[]) view returns (VerifiedPackageContext, address[])',
  'function getGovernanceBinding(bytes32, bytes32) view returns (GovernanceBinding)',
  'function sourceBoundTransitionRequesterByPackage(uint) view returns (address)',
  'function transitionGuardByPackage(uint) view returns (address)',
  'function postTransitionHookByPackage(uint) view returns (address)',
  'function requireStablePackageBindings(uint) view',
  'function getSubjectContext(bytes32) view returns (SubjectContext)',
  'function subjectOf(address, bytes32, bytes32) view returns (bytes32)',
  'function isAuthorised(address, bytes32, bytes32, bytes32) view returns (bool)',
  'function RULE_PACKAGE_REGISTRY() view returns (address)',
  'function GOVERNANCE_KERNEL() view returns (address)',
  'function moduleIdentityHash() view returns (bytes32)',
  'function APP_ID() view returns (bytes32)',
  'function WORKFLOW_KEY() view returns (bytes32)',
  'function requestOriginCodeHash(bytes32, address) view returns (bytes32)',
  'function requestOriginDisabled(bytes32, address) view returns (bool)',
]);
const installationReadAbi: Abi = /*#__PURE__*/ (() => [...installationViewAbi, ...coreErrorsAbi])();
const MISMATCH_RE = /mismatch|do not share the configured Core/;
const instCall = (address: Address, functionName: string, args?: readonly unknown[]): CanonicalReadCall =>
  args ? { address, abi: installationReadAbi, functionName, args } : { address, abi: installationReadAbi, functionName };

export interface InstallationExpectations {
  appId: Hex;
  workflowKey: Hex;
  /** Expected active package and default for module and source correction checks. */
  activePackageId: bigint;
  /** Verify these packages in the same app/workflow without requiring them to be active. */
  historicalPackageIds?: readonly bigint[];
  modules?: readonly { packageId?: bigint; capabilityKey: Hex; module: Address }[];
  requiredSubjects?: readonly { account: Address; roleKey: Hex; subjectId: Hex; actionKeys: readonly Hex[] }[];
  /** Check that these accounts lack the listed permissions under the specified roles. */
  forbiddenPermissions?: readonly { account: Address; roleKey: Hex; actionKey: Hex }[];
  /** Check only the fields supplied. Use `zeroAddress` to require no delegate or no actionable nomination. */
  administration?: { root?: Address; application?: Address; pendingRoot?: Address; pendingApplication?: Address };
  correctionOrigins?: readonly Address[];
  /** Omit the hook to skip the check. Use `zeroAddress` to check that no hook is configured. */
  sourceCorrectionBindings?: readonly { packageId?: bigint; requester: Address; guard: Address; hook?: Address }[];
  governanceController?: Address;
}
export interface InstallationFinding {
  check: string;
  status: 'missing' | 'mismatch' | 'unavailable';
  detail: string;
}
export interface InstallationReadiness {
  ready: boolean;
  point: ReadPoint;
  appId: Hex;
  workflowKey: Hex;
  activePackageId: bigint;
  findings: InstallationFinding[];
}

type PackageContext = { packageId: bigint; appId: Hex; workflowKey: Hex };
type CompactModules = readonly [PackageContext, readonly Address[]];

interface PackageRead {
  id: bigint;
  capabilityKeys: Hex[];
  callIndex: number;
  compact?: CompactModules;
  packageFallbackIndex: number;
}

function packageContext(context: PackageContext, id: bigint): PackageContext {
  if (context.packageId !== id) throw new AvaReadError();
  return context;
}

function readCompactModules(result: CanonicalSettledReadResult, id: bigint, count: number): CompactModules {
  const compact = unwrapCanonicalResult<CompactModules>(result);
  packageContext(compact[0], id);
  if (compact[1].length !== count) throw new AvaReadError();
  return compact;
}

// Keep request order for findings while sending one compact call per package.
function planPackageReads(requirements: InstallationExpectations) {
  const packages = new Map<bigint, PackageRead>();
  function include(id = requirements.activePackageId): PackageRead {
    let entry = packages.get(id);
    if (!entry) {
      entry = { id, capabilityKeys: [], callIndex: -1, packageFallbackIndex: -1 };
      packages.set(id, entry);
    }
    return entry;
  }
  include();
  for (const id of requirements.historicalPackageIds ?? []) include(id);
  const modules = (requirements.modules ?? []).map(binding => {
    const group = include(binding.packageId);
    const position = group.capabilityKeys.push(binding.capabilityKey) - 1;
    return { group, binding, position, moduleFallbackIndex: -1 };
  });
  for (const binding of requirements.sourceCorrectionBindings ?? []) include(binding.packageId);
  return { groups: [...packages.values()], modules };
}

function snapshotInstallationExpectations(expected: InstallationExpectations): InstallationExpectations {
  return {
    ...expected,
    historicalPackageIds: expected.historicalPackageIds?.slice(),
    modules: expected.modules?.map(binding => ({ ...binding })),
    requiredSubjects: expected.requiredSubjects?.map(subject => ({ ...subject, actionKeys: [...subject.actionKeys] })),
    forbiddenPermissions: expected.forbiddenPermissions?.map(permission => ({ ...permission })),
    administration: expected.administration && { ...expected.administration },
    correctionOrigins: expected.correctionOrigins?.slice(),
    sourceCorrectionBindings: expected.sourceCorrectionBindings?.map(binding => ({ ...binding })),
  };
}

function classifyInstallationReadFailure(error: unknown): Pick<InstallationFinding, 'status' | 'detail'> {
  const rejected = readRejection(error);
  const detail = error instanceof Error ? error.message : String(error);
  if (rejected) return { status: 'missing', detail: rejected.errorName ?? rejected.reason };
  if (error instanceof BaseError) return { status: 'unavailable', detail: 'read_unavailable' };
  if (detail.startsWith('No code at ')) return { status: 'missing', detail: 'missing_code' };
  if (MISMATCH_RE.test(detail)) return { status: 'mismatch', detail: 'deployment_mismatch' };
  return { status: 'unavailable', detail: 'read_unavailable' };
}

/** Read-only check of the caller's declared installation requirements. */
export async function verifyInstallation(extensions: AvaExtensions, client: PublicClient,
    expected: InstallationExpectations, point?: ReadPoint): Promise<InstallationReadiness> {
  const requirements = snapshotInstallationExpectations(expected);
  if (!isNonZeroBytes32(requirements.appId) || !isNonZeroBytes32(requirements.workflowKey)
    || typeof requirements.activePackageId !== 'bigint' || requirements.activePackageId < 1n
    || requirements.activePackageId > MAX_UINT256) {
    throw new Error('Explicit nonzero application, workflow and active package are required');
  }
  return withResolvedReadPoint(client, point, async readPoint => {
  const scopedPoint = ensurePinnedHelperPoint(readPoint);
  const at = readBlockParams(readPoint);
  const sdk = extensions.sdk;
  const addresses = sdk.deployment.addresses;
  const compareInto = (target: InstallationFinding[], check: string, actual: string | bigint, wanted: string | bigint) => {
    const same = typeof actual === 'string' && typeof wanted === 'string'
      ? actual.toLowerCase() === wanted.toLowerCase() : actual === wanted;
    if (!same) target.push({
      check,
      status: actual === zeroAddress || actual === zeroHash || actual === 0n ? 'missing' : 'mismatch',
      detail: `Expected ${wanted}; found ${actual}`,
    });
  };
  const recordFindingFailure = (target: InstallationFinding[], check: string, error: unknown) => {
    const failure = classifyInstallationReadFailure(error);
    target.push({ check, status: failure.status, detail: failure.detail });
  };
  const inspectSection = async (check: string, read: (target: InstallationFinding[]) => Promise<void>): Promise<InstallationFinding[]> => {
    const local: InstallationFinding[] = [];
    try { await read(local); }
    catch (error) { recordFindingFailure(local, check, error); }
    return local;
  };
  const inspectResult = (check: string, read: (target: InstallationFinding[]) => void): InstallationFinding[] => {
    const local: InstallationFinding[] = [];
    try { read(local); }
    catch (error) { recordFindingFailure(local, check, error); }
    return local;
  };

  const topCalls: CanonicalReadCall[] = [];
  const pushCall = (address: Address, functionName: string, args?: readonly unknown[]): number =>
    topCalls.push(instCall(address, functionName, args)) - 1;

  const appIdx = pushCall(addresses.applications, 'getApplication', [requirements.appId]);

  const admin = requirements.administration;
  const adminRootIdx = admin?.root !== undefined ? pushCall(addresses.applications, 'ADMIN') : -1;
  const adminAppIdx = admin?.application !== undefined ? pushCall(addresses.applications, 'applicationAdmin', [requirements.appId]) : -1;
  const adminPendingRootIdx = admin?.pendingRoot !== undefined ? pushCall(addresses.applications, 'pendingAdmin') : -1;
  const adminPendingAppIdx = admin?.pendingApplication !== undefined ? pushCall(addresses.applications, 'pendingApplicationAdmin', [requirements.appId]) : -1;
  const adminPendingAppVersionIdx = admin?.pendingApplication !== undefined ? pushCall(addresses.applications, 'pendingApplicationAdminVersion', [requirements.appId]) : -1;
  const adminVersionIdx = admin?.pendingApplication !== undefined ? pushCall(addresses.applications, 'adminVersion') : -1;

  const activePackageIdx = pushCall(addresses.packages, 'getActivePackageId', [requirements.appId, requirements.workflowKey]);

  const { groups, modules } = planPackageReads(requirements);
  for (const group of groups) {
    group.callIndex = group.capabilityKeys.length
      ? pushCall(addresses.packages, 'getVerifiedModulesCompact', [group.id, group.capabilityKeys])
      : pushCall(addresses.packages, 'getVerifiedPackageContext', [group.id]);
  }

  const sourceCorrectionBindings = requirements.sourceCorrectionBindings ?? [];
  const sourceCorrectionMeta = sourceCorrectionBindings.map(binding => {
    const id = binding.packageId ?? requirements.activePackageId;
    const base = pushCall(addresses.kernel, 'sourceBoundTransitionRequesterByPackage', [id]);
    pushCall(addresses.kernel, 'transitionGuardByPackage', [id]);
    const hookIdx = binding.hook !== undefined ? pushCall(addresses.kernel, 'postTransitionHookByPackage', [id]) : -1;
    const stableIdx = pushCall(addresses.kernel, 'requireStablePackageBindings', [id]);
    return { binding, id, base, hookIdx, stableIdx };
  });

  const requiredSubjects = requirements.requiredSubjects ?? [];
  const requiredSubjectsMeta = requiredSubjects.map(subject => {
    const base = pushCall(addresses.identities, 'getSubjectContext', [subject.subjectId]);
    pushCall(addresses.identities, 'subjectOf', [subject.account, requirements.appId, subject.roleKey]);
    const permStart = topCalls.length;
    for (const action of subject.actionKeys) {
      pushCall(addresses.authority, 'isAuthorised', [subject.account, requirements.appId, subject.roleKey, action]);
    }
    return { subject, base, permStart };
  });

  const forbiddenPermissions = requirements.forbiddenPermissions ?? [];
  const forbiddenStartIdx = topCalls.length;
  for (const { account, roleKey, actionKey } of forbiddenPermissions) {
    pushCall(addresses.authority, 'isAuthorised', [account, requirements.appId, roleKey, actionKey]);
  }

  const govCtrlAddress = requirements.governanceController;
  const govCtrlBaseIdx = govCtrlAddress ? topCalls.length : -1;
  if (govCtrlAddress) {
    pushCall(addresses.packages, 'getGovernanceBinding', [requirements.appId, requirements.workflowKey]);
    pushCall(govCtrlAddress, 'RULE_PACKAGE_REGISTRY');
    pushCall(govCtrlAddress, 'GOVERNANCE_KERNEL');
    pushCall(govCtrlAddress, 'moduleIdentityHash');
  }

  const disclosureAddress = extensions.addresses.governedDisclosure;
  const disclosureBaseIdx = disclosureAddress ? topCalls.length : -1;
  if (disclosureAddress) {
    pushCall(disclosureAddress, 'APP_ID');
    pushCall(disclosureAddress, 'WORKFLOW_KEY');
  }

  // Start independent checks together. Findings are assembled below in a fixed order.
  const deploymentTask = inspectSection('deployment', async () => {
    await extensions.verify(client, scopedPoint);
  });
  const topResultsTask = readContractsCanonicalSettled(client, topCalls, readPoint, sdk.batchOptions);
  const govCtrlCodeTask: Promise<PromiseSettledResult<Hex | undefined> | undefined> = govCtrlAddress
    ? Promise.resolve().then(() => client.getCode({ address: govCtrlAddress, ...at })).then(
        value => ({ status: 'fulfilled' as const, value }),
        reason => ({ status: 'rejected' as const, reason }),
      )
    : Promise.resolve(undefined);

  const inspectOriginBatch = async (
    registryAddress: Address,
    batchOrigins: readonly Address[],
  ): Promise<InstallationFinding[]> => {
    const originCalls: CanonicalReadCall[] = [];
    for (const origin of batchOrigins) {
      originCalls.push(
        instCall(registryAddress, 'requestOriginCodeHash', [requirements.appId, origin]),
        instCall(registryAddress, 'requestOriginDisabled', [requirements.appId, origin]),
        instCall(origin, 'GOVERNANCE_KERNEL'),
      );
    }
    const [contractResults, codeResults] = await Promise.all([
      readContractsCanonicalSettled(client, originCalls, readPoint, sdk.batchOptions),
      Promise.allSettled(batchOrigins.map(async origin => client.getCode({ address: origin, ...at }))),
    ]);
    return batchOrigins.flatMap((origin, idx) => {
      const check = `correctionOrigin:${origin}`;
      const base = idx * 3;
      return inspectResult(check, local => {
        const pin = unwrapCanonicalResult<Hex>(contractResults[base]!);
        const disabled = unwrapCanonicalResult<boolean>(contractResults[base + 1]!);
        const rawCode = unwrapSettled(codeResults[idx]!);
        const code = hasDeployedContractCode(rawCode) ? rawCode : undefined;
        if (!code) local.push({ check: `${check}:code`, status: 'missing', detail: 'No code at the required correction origin' });
        compareInto(local, `${check}:codePin`, pin, code ? keccak256(code) : zeroHash);
        if (pin === zeroHash && !code) local.push({ check: `${check}:codePin`, status: 'missing', detail: 'Required origin has no code pin' });
        if (disabled) local.push({ check: `${check}:enabled`, status: 'missing', detail: 'Required correction origin is prospectively disabled' });
        if (code) compareInto(local, `${check}:kernel`, unwrapCanonicalResult<Address>(contractResults[base + 2]!), addresses.kernel);
      });
    });
  };

  const correctionOriginsTask = (async (): Promise<InstallationFinding[]> => {
    const origins = requirements.correctionOrigins ?? [];
    if (origins.length === 0) return [];
    // Reuse in-flight Core CORRECTIONS discovery on scopedPoint; if an earlier discovery fails, later origins retry.
    const prefixFindings: InstallationFinding[] = [];
    for (let i = 0; i < origins.length; i++) {
      let registry: Awaited<ReturnType<typeof sdk.corrections>>;
      try {
        registry = await sdk.corrections(client, scopedPoint);
      } catch (error) {
        if (i === 0 && (await deploymentTask).length) {
          try {
            registry = await sdk.corrections(client, scopedPoint);
            return [...prefixFindings, ...await inspectOriginBatch(registry.address, origins.slice(i))];
          } catch (retryError) {
            error = retryError;
          }
        }
        recordFindingFailure(prefixFindings, `correctionOrigin:${origins[i]}`, error);
        continue;
      }
      return [...prefixFindings, ...await inspectOriginBatch(registry.address, origins.slice(i))];
    }
    return prefixFindings;
  })();

  const [deploymentFindings, topResults, govCtrlCodeRes, correctionOriginsFindings] = await Promise.all([
    deploymentTask,
    topResultsTask,
    govCtrlCodeTask,
    correctionOriginsTask,
  ]);

  const applicationFindings = inspectResult('application', local => {
    compareInto(local, 'application', unwrapCanonicalResult<{ appId: Hex }>(topResults[appIdx]!).appId, requirements.appId);
  });

  const administrationFindings: InstallationFinding[] = [];
  if (admin) {
    for (const [label, idx, wanted] of [
      ['administration:root', adminRootIdx, admin.root],
      ['administration:application', adminAppIdx, admin.application],
      ['administration:pendingRoot', adminPendingRootIdx, admin.pendingRoot],
    ] as const) {
      if (idx !== -1) {
        administrationFindings.push(...inspectResult(label, local => {
          compareInto(local, label, unwrapCanonicalResult<Address>(topResults[idx]!), wanted!);
        }));
      }
    }
    if (adminPendingAppIdx !== -1) {
      administrationFindings.push(...inspectResult('administration:pendingApplication', local => {
        let nominee = unwrapCanonicalResult<Address>(topResults[adminPendingAppIdx]!);
        if (nominee !== zeroAddress) {
          // Root succession invalidates outstanding application nominations from its previous term.
          if (unwrapCanonicalResult<bigint>(topResults[adminPendingAppVersionIdx]!)
            !== unwrapCanonicalResult<bigint>(topResults[adminVersionIdx]!)) {
            nominee = zeroAddress;
          }
        }
        compareInto(local, 'administration:pendingApplication', nominee, admin.pendingApplication!);
      }));
    }
  }

  const activePackageFindings = inspectResult('activePackage', local => {
    compareInto(local, 'activePackage', unwrapCanonicalResult<bigint>(topResults[activePackageIdx]!), requirements.activePackageId);
  });

  const fallbackCalls: CanonicalReadCall[] = [];
  for (const group of groups) {
    if (!group.capabilityKeys.length) continue;
    try {
      group.compact = readCompactModules(topResults[group.callIndex]!, group.id, group.capabilityKeys.length);
    } catch {
      // Report package identity separately if the module call failed.
      group.packageFallbackIndex = fallbackCalls.push(instCall(addresses.packages, 'getVerifiedPackageContext', [group.id])) - 1;
    }
  }
  for (const item of modules) {
    const { group, binding } = item;
    if (group.compact || group.capabilityKeys.length === 1) continue;
    item.moduleFallbackIndex = fallbackCalls.push(instCall(addresses.packages, 'getVerifiedModulesCompact',
      [group.id, [binding.capabilityKey]])) - 1;
  }
  const fallbackResults = fallbackCalls.length
    ? await readContractsCanonicalSettled(client, fallbackCalls, readPoint, sdk.batchOptions)
    : [];

  const compareScope = (local: InstallationFinding[], check: string, context: PackageContext) => {
    compareInto(local, `${check}:app`, context.appId, requirements.appId);
    compareInto(local, `${check}:workflow`, context.workflowKey, requirements.workflowKey);
  };
  const packagesFindings = groups.flatMap(({ id, callIndex, compact, packageFallbackIndex }) =>
    inspectResult(`package:${id}`, local => {
      const result = packageFallbackIndex === -1 ? topResults[callIndex]! : fallbackResults[packageFallbackIndex]!;
      const context = compact?.[0] ?? packageContext(unwrapCanonicalResult<PackageContext>(result), id);
      compareScope(local, `package:${id}`, context);
    }));
  const modulesFindings = modules.flatMap(({ group, binding, position, moduleFallbackIndex }) => {
    const check = `module:${group.id}:${binding.capabilityKey}`;
    return inspectResult(check, local => {
      if (group.compact) {
        compareInto(local, check, group.compact[1][position]!, binding.module);
        return;
      }
      const result = moduleFallbackIndex === -1 ? topResults[group.callIndex]! : fallbackResults[moduleFallbackIndex]!;
      const [context, instances] = readCompactModules(result, group.id, 1);
      compareScope(local, check, context);
      compareInto(local, check, instances[0]!, binding.module);
    });
  });

  const sourceCorrectionFindings = sourceCorrectionMeta.flatMap(({ binding, id, base, hookIdx, stableIdx }) => {
    const check = `sourceCorrection:${id}`;
    const prefix: InstallationFinding[] = [];
    if (binding.requester === zeroAddress || binding.guard === zeroAddress) {
      prefix.push({ check, status: 'missing', detail: 'Required source correction requester and guard must be nonzero' });
    }
    const bindingFindings = inspectResult(check, local => {
      compareInto(local, `${check}:requester`, unwrapCanonicalResult<Address>(topResults[base]!), binding.requester);
      compareInto(local, `${check}:guard`, unwrapCanonicalResult<Address>(topResults[base + 1]!), binding.guard);
      if (hookIdx !== -1) {
        compareInto(local, `${check}:hook`, unwrapCanonicalResult<Address>(topResults[hookIdx]!), binding.hook!);
      }
    });
    const stableFindings = inspectResult(`${check}:stable`, () => {
      unwrapCanonicalResult<void>(topResults[stableIdx]!);
    });
    return [...prefix, ...bindingFindings, ...stableFindings];
  });

  const requiredSubjectsFindings = requiredSubjectsMeta.flatMap(({ subject, base, permStart }) => {
    const check = `subject:${subject.subjectId}`;
    const subjectFindings = inspectResult(check, local => {
      const record = unwrapCanonicalResult<{ appId: Hex; account: Address; roleKey: Hex; active: boolean }>(topResults[base]!);
      compareInto(local, `${check}:app`, record.appId, requirements.appId);
      compareInto(local, `${check}:account`, record.account, subject.account);
      compareInto(local, `${check}:role`, record.roleKey, subject.roleKey);
      if (!record.active) local.push({ check: `${check}:active`, status: 'missing', detail: 'Required subject is inactive' });
      compareInto(local, `${check}:canonical`, unwrapCanonicalResult<Hex>(topResults[base + 1]!), subject.subjectId);
    });
    const permissionFindings = subject.actionKeys.flatMap((action, idx) =>
      inspectResult(`permission:${subject.subjectId}:${action}`, local => {
        if (!unwrapCanonicalResult<boolean>(topResults[permStart + idx]!)) {
          local.push({
            check: `permission:${subject.subjectId}:${action}`,
            status: 'missing',
            detail: 'Required action is not currently authorised',
          });
        }
      }));
    return [...subjectFindings, ...permissionFindings];
  });

  const forbiddenPermissionsFindings = forbiddenPermissions.flatMap(({ account, roleKey, actionKey }, idx) => {
    const check = `permission:forbidden:${account}:${roleKey}:${actionKey}`;
    return inspectResult(check, local => {
      if (unwrapCanonicalResult<boolean>(topResults[forbiddenStartIdx + idx]!)) {
        local.push({ check, status: 'mismatch', detail: 'Forbidden action is currently authorised' });
      }
    });
  });

  const governanceControllerFindings = govCtrlAddress
    ? inspectResult('governanceController', local => {
      const binding = unwrapCanonicalResult<{ controller: Address; identityHash: Hex }>(topResults[govCtrlBaseIdx]!);
      compareInto(local, 'governanceController', binding.controller, govCtrlAddress);
      const controllerCode = unwrapSettled(govCtrlCodeRes!);
      if (!hasDeployedContractCode(controllerCode)) {
        local.push({ check: 'governanceController:code', status: 'missing', detail: 'No code at required governance controller' });
      } else {
        compareInto(local, 'governanceController:registry', unwrapCanonicalResult<Address>(topResults[govCtrlBaseIdx + 1]!), addresses.packages);
        compareInto(local, 'governanceController:kernel', unwrapCanonicalResult<Address>(topResults[govCtrlBaseIdx + 2]!), addresses.kernel);
        const controllerIdentity = unwrapCanonicalResult<Hex>(topResults[govCtrlBaseIdx + 3]!);
        if (controllerIdentity === zeroHash || binding.identityHash === zeroHash) {
          local.push({ check: 'governanceController:identity', status: 'missing', detail: 'Nonzero governance controller identity is required' });
        } else {
          compareInto(local, 'governanceController:identity', controllerIdentity, binding.identityHash);
        }
      }
    })
    : [];

  const governedDisclosureFindings = disclosureAddress
    ? inspectResult('governedDisclosure:scope', local => {
      compareInto(local, 'governedDisclosure:app', unwrapCanonicalResult<Hex>(topResults[disclosureBaseIdx]!), requirements.appId);
      compareInto(local, 'governedDisclosure:workflow', unwrapCanonicalResult<Hex>(topResults[disclosureBaseIdx + 1]!), requirements.workflowKey);
    })
    : [];

  const findings = [
    ...deploymentFindings,
    ...applicationFindings,
    ...administrationFindings,
    ...activePackageFindings,
    ...packagesFindings,
    ...modulesFindings,
    ...sourceCorrectionFindings,
    ...requiredSubjectsFindings,
    ...forbiddenPermissionsFindings,
    ...correctionOriginsFindings,
    ...governanceControllerFindings,
    ...governedDisclosureFindings,
  ];

  return { ready: findings.length === 0, point: readPoint, appId: requirements.appId, workflowKey: requirements.workflowKey,
    activePackageId: requirements.activePackageId, findings };
  });
}
