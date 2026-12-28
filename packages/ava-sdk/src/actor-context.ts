import { isAddress, zeroHash, type Address, type Hex, type PublicClient } from 'viem';
import { authorityAbi, identitiesAbi, kernelAbi } from './abi.js';
import { readContractsCanonical, type CanonicalReadCall } from './canonical-batch.js';
import type { Authority, AvaSdk, ReadPoint } from './index.js';
import { AvaReadError } from './read-errors.js';
import { CanonicalSnapshotChanged, runPinnedRead } from './read-point.js';
import { isBytes32Hex, isRecord, MAX_UINT64 } from './validation.js';

// Narrow inline ABIs so standalone `readPermissionState` tree-shakes full Core ABIs.
const kernelAuthorityLinkAbi = [
  { type: 'function', name: 'AUTHORITY_MATRIX', inputs: [], outputs: [{ name: '', type: 'address' }], stateMutability: 'view' },
] as const;

const authorityPermissionStateAbi = [
  {
    type: 'function',
    name: 'permissionState',
    inputs: [{ name: 'appId', type: 'bytes32' }, { name: 'roleKey', type: 'bytes32' }, { name: 'actionKey', type: 'bytes32' }],
    outputs: [{ name: 'allowed', type: 'bool' }, { name: 'revocationEpoch', type: 'uint64' }],
    stateMutability: 'view',
  },
] as const;

export interface ActorContextQuery {
  account: Address;
  appId: Hex;
  roleKey: Hex;
  actionKeys?: readonly Hex[];
}

export interface ActorContext {
  account: Address;
  appId: Hex;
  roleKey: Hex;
  subjectId: Hex | null;
  authority: Authority | null;
  permissions: readonly { actionKey: Hex; allowed: boolean }[];
  point: ReadPoint;
}

export async function readActorContext(sdk: AvaSdk, client: PublicClient,
  query: ActorContextQuery, point?: ReadPoint): Promise<ActorContext> {
  try {
    if (!isRecord(query)) throw new AvaReadError();
    const { account, appId, roleKey } = query;
    if (!isAddress(account) || !isBytes32Hex(appId) || !isBytes32Hex(roleKey)) {
      throw new AvaReadError();
    }
    if (query.actionKeys !== undefined && !Array.isArray(query.actionKeys)) {
      throw new AvaReadError();
    }
    const actionKeys = query.actionKeys ? [...query.actionKeys] : [];
    if (!actionKeys.every(isBytes32Hex)) throw new AvaReadError();
    const chainId = sdk.deployment.chainId;
    const { kernel, identities, authority } = sdk.deployment.addresses;
    return await runPinnedRead(client, chainId, point, async resolvedPoint => {
      const [identityLink, authorityLink, subjectId] = (await readContractsCanonical(client, [
        { address: kernel, abi: kernelAbi, functionName: 'IDENTITY_REGISTRY' },
        { address: kernel, abi: kernelAbi, functionName: 'AUTHORITY_MATRIX' },
        { address: identities, abi: identitiesAbi, functionName: 'subjectOf', args: [account, appId, roleKey] },
      ], resolvedPoint, sdk.batchOptions)) as [Address, Address, Hex];
      if (identityLink.toLowerCase() !== identities.toLowerCase()
        || authorityLink.toLowerCase() !== authority.toLowerCase()) throw new AvaReadError();
      if (subjectId === zeroHash) return { account, appId, roleKey, subjectId: null, authority: null,
        permissions: actionKeys.map(actionKey => ({ actionKey, allowed: false })), point: resolvedPoint };
      const positions = new Map<string, number>();
      const uniqueActions: Hex[] = [];
      for (const key of actionKeys) {
        const lower = key.toLowerCase();
        if (!positions.has(lower)) {
          positions.set(lower, uniqueActions.length);
          uniqueActions.push(key);
        }
      }
      const wave2Calls: CanonicalReadCall[] = [
        { address: identities, abi: identitiesAbi, functionName: 'getSubjectContext', args: [subjectId] },
        ...uniqueActions.map(actionKey => ({
          address: authority,
          abi: authorityAbi,
          functionName: 'isAuthorised',
          args: [account, appId, roleKey, actionKey],
        })),
      ];
      const [contextRaw, ...allowed] = await readContractsCanonical(client, wave2Calls, resolvedPoint, sdk.batchOptions);
      const context = contextRaw as { subjectId: Hex; account: Address; appId: Hex; roleKey: Hex; active: boolean };
      if (!context.active || context.subjectId.toLowerCase() !== subjectId.toLowerCase()
        || context.account.toLowerCase() !== account.toLowerCase()
        || context.appId.toLowerCase() !== appId.toLowerCase()
        || context.roleKey.toLowerCase() !== roleKey.toLowerCase()) throw new AvaReadError();
      const permissions = actionKeys.map(actionKey => ({
        actionKey, allowed: allowed[positions.get(actionKey.toLowerCase())!] === true,
      }));
      return { account, appId, roleKey, subjectId, authority: { roleKey, authorityId: subjectId },
        permissions, point: resolvedPoint };
    });
  } catch (error) {
    if (error instanceof CanonicalSnapshotChanged) throw error;
    throw new AvaReadError();
  }
}

export interface PermissionStateQuery {
  appId: Hex;
  roleKey: Hex;
  actionKey: Hex;
}

export interface PermissionState {
  appId: Hex;
  roleKey: Hex;
  actionKey: Hex;
  allowed: boolean;
  revocationEpoch: bigint;
  point: ReadPoint;
}

export async function readPermissionState(
  sdk: AvaSdk,
  client: PublicClient,
  query: PermissionStateQuery,
  point?: ReadPoint,
): Promise<PermissionState> {
  try {
    const { appId, roleKey, actionKey } = query;
    if (!isBytes32Hex(appId) || !isBytes32Hex(roleKey) || !isBytes32Hex(actionKey)) {
      throw new AvaReadError();
    }
    const chainId = sdk.deployment.chainId;
    const { kernel, authority } = sdk.deployment.addresses;
    return await runPinnedRead(client, chainId, point, async resolvedPoint => {
      const [authorityLink, state] = (await readContractsCanonical(client, [
        { address: kernel, abi: kernelAuthorityLinkAbi, functionName: 'AUTHORITY_MATRIX' },
        { address: authority, abi: authorityPermissionStateAbi, functionName: 'permissionState', args: [appId, roleKey, actionKey] },
      ], resolvedPoint, sdk.batchOptions)) as [Address, readonly [boolean, bigint]];
      if (authorityLink.toLowerCase() !== authority.toLowerCase()) throw new AvaReadError();
      if (!Array.isArray(state) || state.length !== 2) throw new AvaReadError();
      const [allowed, revocationEpoch] = state;
      if (typeof allowed !== 'boolean' || typeof revocationEpoch !== 'bigint'
        || revocationEpoch < 0n || revocationEpoch > MAX_UINT64) {
        throw new AvaReadError();
      }
      return { appId, roleKey, actionKey, allowed, revocationEpoch, point: resolvedPoint };
    });
  } catch (error) {
    if (error instanceof CanonicalSnapshotChanged) throw error;
    throw new AvaReadError();
  }
}
