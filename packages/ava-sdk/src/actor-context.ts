import { zeroHash, type Address, type Hex, type PublicClient } from 'viem';
import { authorityAbi, kernelAbi } from './abi.js';
import { readContractsCanonical } from './canonical-batch.js';
import type { Authority, AvaSdk, ReadPoint } from './index.js';
import { AvaReadError } from './read-errors.js';
import { resolveReadPoint, toReadBlockParams } from './read-point.js';
import { inheritPinnedHelperScope, readPair } from './helper-scope.js';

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
    const { account, appId, roleKey } = query;
    const actionKeys = query.actionKeys ? [...query.actionKeys] : [];
    const chainId = sdk.deployment.chainId;
    const contracts = sdk.contracts(client);
    const explicitPoint = point === undefined || typeof point === 'bigint'
      ? point
      : inheritPinnedHelperScope(point, { ...point });
    const [rpcChainId, resolvedPoint] = await readPair(client.getChainId(), resolveReadPoint(client, explicitPoint));
    if (rpcChainId !== chainId) throw new AvaReadError();
    const at = toReadBlockParams(resolvedPoint);
    const [identityLink, authorityLink] = (await readContractsCanonical(client, [
      { address: contracts.kernel.address, abi: kernelAbi, functionName: 'IDENTITY_REGISTRY' },
      { address: contracts.kernel.address, abi: kernelAbi, functionName: 'AUTHORITY_MATRIX' },
    ], resolvedPoint, sdk.batchOptions)) as [Address, Address];
    if (identityLink.toLowerCase() !== contracts.identities.address.toLowerCase()
      || authorityLink.toLowerCase() !== contracts.authority.address.toLowerCase()) throw new AvaReadError();
    const subjectId = await contracts.identities.read.subjectOf([account, appId, roleKey], at);
    if (subjectId === zeroHash) return { account, appId, roleKey, subjectId: null, authority: null,
      permissions: actionKeys.map(actionKey => ({ actionKey, allowed: false })), point: resolvedPoint };
    const context = await contracts.identities.read.getSubjectContext([subjectId], at);
    if (!context.active || context.subjectId.toLowerCase() !== subjectId.toLowerCase()
      || context.account.toLowerCase() !== account.toLowerCase()
      || context.appId.toLowerCase() !== appId.toLowerCase()
      || context.roleKey.toLowerCase() !== roleKey.toLowerCase()) throw new AvaReadError();
    const positions = new Map<Hex, number>();
    for (const key of actionKeys) {
      if (!positions.has(key)) positions.set(key, positions.size);
    }
    const allowed = await readContractsCanonical(client, Array.from(positions.keys(), actionKey => ({
      address: contracts.authority.address,
      abi: authorityAbi,
      functionName: 'isAuthorised',
      args: [account, appId, roleKey, actionKey],
    })), resolvedPoint, sdk.batchOptions);
    const permissions = actionKeys.map(actionKey => ({
      actionKey, allowed: allowed[positions.get(actionKey)!] === true,
    }));
    return { account, appId, roleKey, subjectId, authority: { roleKey, authorityId: subjectId },
      permissions, point: resolvedPoint };
  } catch { throw new AvaReadError(); }
}
