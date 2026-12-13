import { readFile, writeFile, mkdir } from 'node:fs/promises';

if (process.argv.slice(2).some(argument => argument !== '--check')) throw new Error('Usage: generate_sdk_abi.mjs [--check]');

const contracts = {
  applications: 'AVAApplicationRegistry', identities: 'AVAIdentityRegistry',
  authority: 'AVAAuthorityMatrix', packages: 'AVACoreRulePackageRegistry',
  disclosure: 'AVADisclosurePolicyRegistry', evidence: 'AVAEvidenceRegistry',
  kernel: 'AVAGovernanceKernel', requests: 'AVARequestAllocation', challenges: 'AVAChallengeExtension',
};
let source = '// Generated from this project\'s Forge artifacts. Run npm run abi after forge build.\n';
const fixedHelpers = {
  corrections: 'AVACorrectionRegistry', execution: 'AVAExecutionLifecycle',
  delegatedAccount: 'AVADelegatedAccount',
};
const extensions = {
  decisions: 'AVADecisionRegistry', procedure: 'AVAProcedureAdjudication',
  ruleGovernance: 'AVARecognisedRuleGovernance', privacy: 'AVAPrivacyRegistry',
  governedDisclosure: 'AVAGovernedDisclosure', evidenceBindings: 'AVAEvidenceResourceBinding',
  offchainAnchor: 'AVAOffchainAnchorExtension', delegation: 'AVADelegationRegistry',
};
const extraErrorSources = [
  'AVACoreTypes.sol/AVACoreTypes',
  'DefaultAVACoreRuleModules.sol/DefaultCoreExactRequestPolicy',
  'AVARecognisedDecisionPolicy.sol/AVARecognisedDecisionPolicy',
];
const seenErrors = new Set();
const allCoreErrors = [];
const allContracts = Object.entries({ ...contracts, ...fixedHelpers, ...extensions });
const [contractArtifacts, extraArtifacts] = await Promise.all([
  Promise.all(allContracts.map(async ([name, contract]) => [
    name,
    JSON.parse(await readFile(`.build/out/${contract}.sol/${contract}.json`, 'utf8')),
  ])),
  Promise.all(extraErrorSources.map(async ref => JSON.parse(await readFile(`.build/out/${ref}.json`, 'utf8')))),
]);
function stripAbiInternalTypes(node, isParam = false) {
  if (Array.isArray(node)) return node.map(item => stripAbiInternalTypes(item, isParam));
  if (!node || typeof node !== 'object') return node;
  const out = {};
  for (const [key, value] of Object.entries(node)) {
    if (isParam && key === 'internalType') continue;
    const recurse = isParam ? key === 'components' : key === 'inputs' || key === 'outputs';
    out[key] = recurse && Array.isArray(value) ? stripAbiInternalTypes(value, true) : value;
  }
  return out;
}

for (const [name, artifact] of contractArtifacts) {
  const abi = stripAbiInternalTypes(artifact.abi);
  for (const item of abi) {
    if (item.type === 'error' && !seenErrors.has(item.name)) {
      seenErrors.add(item.name);
      allCoreErrors.push(item);
    }
  }
  source += `export const ${name}Abi = ${JSON.stringify(abi)} as const;\n`;
}
const extraCoreErrors = [];
for (const artifact of extraArtifacts) {
  const abi = stripAbiInternalTypes(artifact.abi);
  for (const item of abi) {
    if (item.type === 'error' && !seenErrors.has(item.name)) {
      seenErrors.add(item.name);
      extraCoreErrors.push(item);
      allCoreErrors.push(item);
    }
  }
}
source += `export const extraCoreErrorsAbi = ${JSON.stringify(extraCoreErrors)} as const;\n`;
source += `export const coreErrorsAbi = ${JSON.stringify(allCoreErrors)} as const;\n`;
source += `export const avaAbis = {${Object.keys(contracts).map(name => `${name}: ${name}Abi`).join(',')}} as const;\n`;
source += `export const avaExtensionAbis = {${Object.keys(extensions).map(name => `${name}: ${name}Abi`).join(',')}} as const;\n`;
if (process.argv.includes('--check')) {
  if (await readFile('packages/ava-sdk/src/abi.ts', 'utf8') !== source) {
    throw new Error('SDK ABI differs from current Forge artifacts; run npm run abi and review the source change');
  }
  console.log('SDK ABI matches current Forge artifacts.');
} else {
  await mkdir('packages/ava-sdk/src', { recursive: true });
  await writeFile('packages/ava-sdk/src/abi.ts', source);
  console.log(`Generated ${Object.keys(contracts).length + Object.keys(fixedHelpers).length + Object.keys(extensions).length} AVA contract ABIs (${Object.keys(contracts).length} configured Core components, ${Object.keys(extensions).length} optional extensions).`);
}
