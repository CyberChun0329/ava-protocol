import { parseAbi } from 'viem';

export const recognitionDependenciesAbi = /*#__PURE__*/ parseAbi([
  'struct SourceOccurrence { uint256 recognisedStateId; uint256 transitionId; }',
  'function GOVERNANCE_KERNEL() view returns (address)',
  'function getDependencies(uint256 objectId) view returns (SourceOccurrence[])',
  'function dependenciesCurrentBatch(uint256[] objectIds) view returns (bool[])',
]);
