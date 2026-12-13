import assert from 'node:assert/strict';
import { AvaExtensions, type AvaSdk } from '@ava-protocol/sdk';
import type { Address } from 'viem';
import { deployArtifact, type LocalChain } from './local-chain.js';

export async function deployDecisionContract(chain: LocalChain, name: string, args: unknown[], witnessValidation?: Address) {
  let linkedLibs: Map<string, Address> | undefined;
  if (name === 'AVADecisionRegistry') {
    assert(witnessValidation, 'Decision witness validation link missing');
    linkedLibs = new Map([['AVADecisionWitnessValidation', witnessValidation]]);
  }
  return deployArtifact(chain, name, args, { linkedLibs });
}

export async function deployDecisionHost(chain: LocalChain, sdk: AvaSdk): Promise<{
  extensions: AvaExtensions; bridge: Address; deploymentTransactions: number;
}> {
  const witnessValidation = await deployDecisionContract(chain, 'AVADecisionWitnessValidation', []);
  const decisions = await deployDecisionContract(chain, 'AVADecisionRegistry',
    [sdk.deployment.addresses.kernel, sdk.deployment.addresses.requests], witnessValidation);
  const bridge = await deployDecisionContract(chain, 'AVAResolvedDecisionPolicy', [decisions]);
  return { extensions: new AvaExtensions(sdk, { decisions }), bridge, deploymentTransactions: 3 };
}

