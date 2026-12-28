import { decodeFunctionData, encodeFunctionResult, keccak256, toHex, zeroHash, type Address, type Hex } from 'viem';
import { DecisionKind, decisionsAbi } from '@ava-protocol/sdk';

type DecisionRequestResult = NonNullable<Parameters<typeof encodeFunctionResult<typeof decisionsAbi, 'getRequest'>>[0]['result']>;
type DecisionOptionsResult = NonNullable<Parameters<typeof encodeFunctionResult<typeof decisionsAbi, 'getAdmissibleDecisions'>>[0]['result']>;

const DEFAULT_EXECUTOR = '0x0000000000000000000000000000000000000050' as Address;
const DEFAULT_CREATOR = '0x0000000000000000000000000000000000000040' as Address;

export function makeDecisionRequest(
  overrides: {
    readonly appId?: Hex;
    readonly workflowKey?: Hex;
    readonly requestHash?: Hex;
    readonly executor?: Address;
    readonly responseClass?: Hex;
    readonly burdenHash?: Hex;
    readonly creator?: Address;
    readonly creatorRoleKey?: Hex;
    readonly creatorAuthorityId?: Hex;
  } = {},
): DecisionRequestResult {
  return {
    id: 1n,
    input: {
      appId: overrides.appId ?? keccak256(toHex('app')),
      workflowKey: overrides.workflowKey ?? keccak256(toHex('wf')),
      packageId: 1n,
      requestHash: overrides.requestHash ?? keccak256(toHex('req')),
      executor: overrides.executor ?? DEFAULT_EXECUTOR,
      responseClass: overrides.responseClass ?? keccak256(toHex('rc')),
      burdenHash: overrides.burdenHash ?? keccak256(toHex('bh')),
      validUntil: 999999n,
    },
    creator: overrides.creator ?? DEFAULT_CREATOR,
    creatorRoleKey: overrides.creatorRoleKey ?? keccak256(toHex('cr')),
    creatorAuthorityId: overrides.creatorAuthorityId ?? keccak256(toHex('ca')),
    createdAt: 1n,
    supportRevision: 1n,
    lastDecisionId: 0n,
    allocationDecisionId: 0n,
    paused: false,
    closed: false,
  };
}

export function makeDecisionOption(
  key: Hex,
  kind: number = DecisionKind.Substantive,
  fill: Hex = zeroHash,
): DecisionOptionsResult[number] {
  return {
    key,
    kind,
    actionKey: fill,
    parametersHash: fill,
    notBefore: 0n,
    conditionsHash: fill,
  };
}

export function encodeDecisionsCall(
  data: Hex,
  request: DecisionRequestResult,
  options: DecisionOptionsResult,
): Hex {
  const decoded = decodeFunctionData({ abi: decisionsAbi, data });
  if (decoded.functionName === 'getRequest') {
    return encodeFunctionResult({ abi: decisionsAbi, functionName: 'getRequest', result: request });
  }
  if (decoded.functionName === 'getAdmissibleDecisions') {
    return encodeFunctionResult({ abi: decisionsAbi, functionName: 'getAdmissibleDecisions', result: options });
  }
  throw new Error(`Unexpected decisionsAbi call: ${decoded.functionName}`);
}
