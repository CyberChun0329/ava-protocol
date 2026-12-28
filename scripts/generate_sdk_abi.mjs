import { existsSync } from 'node:fs';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const cwd = process.cwd();
const root = existsSync(resolve(cwd, '.build/out'))
  ? cwd
  : fileURLToPath(new URL('..', import.meta.url));
const buildOutDir = resolve(root, '.build/out');
const sdkSrcDir = resolve(root, 'packages/ava-sdk/src');
const coreAbiPath = resolve(sdkSrcDir, 'abi.ts');
const portableAbiPath = resolve(sdkSrcDir, 'portable-rules-abi.ts');
const portableSpecPath = resolve(sdkSrcDir, 'portable-rules-spec.ts');
const portableSpecJsonPath = resolve(root, 'packages/ava-sdk/spec/portable-rule-v1.json');
const portableSourcePath = resolve(sdkSrcDir, 'portable-rules.ts');

if (process.argv.slice(2).some(argument => argument !== '--check')) throw new Error('Usage: generate_sdk_abi.mjs [--check]');

const contracts = {
  applications: 'AVAApplicationRegistry', identities: 'AVAIdentityRegistry',
  authority: 'AVAAuthorityMatrix', packages: 'AVACoreRulePackageRegistry',
  disclosure: 'AVADisclosurePolicyRegistry', evidence: 'AVAEvidenceRegistry',
  kernel: 'AVAGovernanceKernel', requests: 'AVARequestAllocation', challenges: 'AVAChallengeExtension',
};
let source = '// Generated from this project\'s Forge artifacts. Run npm run abi after forge build.\nimport { decodeAbi } from \'./abi-codec.js\';\n';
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
const commitmentExtensions = {
  noticeObligationExtension: 'AVANoticeObligationExtension',
  dispatchTrackGuard: 'AVADispatchTrackGuard',
  batchCommitmentExtension: 'AVABatchCommitmentExtension',
};
const commitmentExtensionMap = {
  noticeObligation: 'noticeObligationExtensionAbi',
  dispatchTrackGuard: 'dispatchTrackGuardAbi',
  batchCommitment: 'batchCommitmentExtensionAbi',
};
const seenErrors = new Set();
const allCoreErrors = [];
const allContracts = Object.entries({ ...contracts, ...fixedHelpers, ...extensions });
const commitmentEntries = Object.entries(commitmentExtensions);
const commitmentPaths = commitmentEntries.map(([, contract]) => resolve(buildOutDir, `${contract}.sol`, `${contract}.json`));
const existingCommitmentCount = commitmentPaths.filter(path => existsSync(path)).length;
const hasPortableAbiFile = existsSync(portableAbiPath);
const hasPortableSourceFile = existsSync(portableSourcePath);
const includeCommitmentExtensions = existingCommitmentCount > 0 || hasPortableAbiFile || hasPortableSourceFile;
const [contractArtifacts, extraArtifacts, commitmentArtifacts] = await Promise.all([
  Promise.all(allContracts.map(async ([name, contract]) => [
    name,
    JSON.parse(await readFile(resolve(buildOutDir, `${contract}.sol`, `${contract}.json`), 'utf8')),
  ])),
  Promise.all(extraErrorSources.map(async ref => JSON.parse(await readFile(resolve(buildOutDir, `${ref}.json`), 'utf8')))),
  includeCommitmentExtensions
    ? Promise.all(commitmentEntries.map(async ([name, contract]) => [
        name,
        JSON.parse(await readFile(resolve(buildOutDir, `${contract}.sol`, `${contract}.json`), 'utf8')),
      ]))
    : Promise.resolve([]),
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

function formatAbiParamType(param) {
  if (!param.type.startsWith('tuple')) return param.type;
  const suffix = param.type.slice('tuple'.length);
  const inner = (param.components ?? []).map(formatAbiParamType).join(',');
  return `(${inner})${suffix}`;
}

function abiErrorSignature(item) {
  return `${item.name}(${(item.inputs ?? []).map(formatAbiParamType).join(',')})`;
}

const ABI_MUTABILITIES = ['view', 'nonpayable', 'pure', 'payable'];
const compareLex = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function collectAbiParamTypes(node, counts, isParam = false) {
  if (Array.isArray(node)) {
    for (const item of node) collectAbiParamTypes(item, counts, isParam);
    return;
  }
  if (!node || typeof node !== 'object') return;
  if (isParam) {
    if (typeof node.type === 'string') {
      counts.set(node.type, (counts.get(node.type) ?? 0) + 1);
    }
    if (Array.isArray(node.components)) collectAbiParamTypes(node.components, counts, true);
    return;
  }
  if (Array.isArray(node.inputs)) collectAbiParamTypes(node.inputs, counts, true);
  if (Array.isArray(node.outputs)) collectAbiParamTypes(node.outputs, counts, true);
}

function buildTypeTable(abis) {
  const typeCounts = new Map();
  for (const abi of abis) collectAbiParamTypes(abi, typeCounts);
  const typeTable = [...typeCounts.entries()]
    .sort((a, b) => b[1] - a[1] || compareLex(a[0], b[0]))
    .map(([type]) => type);
  return { typeTable, typeIndex: new Map(typeTable.map((type, idx) => [type, idx])) };
}

function encodeCompactParams(params, isEvent, typeIndex) {
  if (!Array.isArray(params) || params.length === 0) return '';
  let allStrings = true;
  const encoded = params.map(param => {
    const keys = Object.keys(param);
    const hasComponents = Array.isArray(param.components);
    const expectedKeyCount = 2 + (isEvent ? 1 : 0) + (hasComponents ? 1 : 0);
    const simpleName = typeof param.name === 'string' && !/[:,*\s]/.test(param.name);
    const tIdx = typeIndex.get(param.type);
    if (!hasComponents && simpleName && tIdx !== undefined && keys.length === expectedKeyCount && (!isEvent || typeof param.indexed === 'boolean')) {
      return `${param.name}:${tIdx}${isEvent && param.indexed ? '*' : ''}`;
    }
    allStrings = false;
    if (hasComponents && tIdx !== undefined && keys.length === expectedKeyCount && (!isEvent || typeof param.indexed === 'boolean')) {
      const comps = encodeCompactParams(param.components, false, typeIndex);
      return isEvent && param.indexed ? [param.name, tIdx, comps, 1] : [param.name, tIdx, comps];
    }
    return param;
  });
  return allStrings ? encoded.join(',') : encoded;
}

function encodeCompactAbi(abi, typeIndex) {
  return abi.map(item => {
    const keys = Object.keys(item);
    if (item.type === 'function' && keys.length === 5) {
      const mut = ABI_MUTABILITIES.indexOf(item.stateMutability);
      if (mut !== -1) {
        const inp = encodeCompactParams(item.inputs, false, typeIndex);
        const out = encodeCompactParams(item.outputs, false, typeIndex);
        if (out !== '') return [mut, item.name, inp, out];
        if (inp !== '') return [mut, item.name, inp];
        return [mut, item.name];
      }
    }
    if (item.type === 'event' && keys.length === 4 && typeof item.anonymous === 'boolean') {
      const k = item.anonymous ? 5 : 4;
      const inp = encodeCompactParams(item.inputs, true, typeIndex);
      return inp !== '' ? [k, item.name, inp] : [k, item.name];
    }
    if (item.type === 'error' && keys.length === 3) {
      const inp = encodeCompactParams(item.inputs, false, typeIndex);
      return inp !== '' ? [6, item.name, inp] : [6, item.name];
    }
    if (item.type === 'constructor' && keys.length === 3 && (item.stateMutability === 'nonpayable' || item.stateMutability === 'payable')) {
      const k = item.stateMutability === 'payable' ? 8 : 7;
      const inp = encodeCompactParams(item.inputs, false, typeIndex);
      return inp !== '' ? [k, inp] : [k];
    }
    return item;
  });
}

function toReadonlyAbiType(node) {
  if (Array.isArray(node)) return `readonly [${node.map(toReadonlyAbiType).join(', ')}]`;
  if (node && typeof node === 'object') {
    return `{ ${Object.entries(node).map(([k, v]) => `readonly ${k}: ${toReadonlyAbiType(v)}`).join('; ')} }`;
  }
  return JSON.stringify(node);
}

function collectUniqueErrors(abi, out) {
  for (const item of abi) {
    if (item.type !== 'error') continue;
    const signature = abiErrorSignature(item);
    if (!seenErrors.has(signature)) {
      seenErrors.add(signature);
      out?.push(item);
      allCoreErrors.push(item);
    }
  }
}

const strippedContracts = contractArtifacts.map(([name, artifact]) => {
  const abi = stripAbiInternalTypes(artifact.abi);
  collectUniqueErrors(abi);
  return [name, abi];
});
const extraCoreErrors = [];
for (const artifact of extraArtifacts) {
  collectUniqueErrors(stripAbiInternalTypes(artifact.abi), extraCoreErrors);
}
function internTables(encodedAbis) {
  const structCounts = new Map();
  const walkStructs = spec => {
    if (!Array.isArray(spec)) return;
    for (const p of spec) {
      if (Array.isArray(p)) {
        walkStructs(p[2]);
        const key = JSON.stringify(p[2]);
        structCounts.set(key, (structCounts.get(key) ?? 0) + 1);
      }
    }
  };
  const walkAbiSpecs = (rows, fn) => {
    for (const row of rows) {
      if (!Array.isArray(row)) continue;
      const k = row[0];
      if (k < 4) { fn(row[2]); fn(row[3]); }
      else if (k < 7) { fn(row[2]); }
      else { fn(row[1]); }
    }
  };
  for (const rows of encodedAbis) walkAbiSpecs(rows, walkStructs);
  const repeatedStructs = [...structCounts.entries()]
    .filter(([key, count]) => count >= 2 && key.length > 6)
    .sort((a, b) => (b[1] - 1) * b[0].length - (a[1] - 1) * a[0].length || compareLex(a[0], b[0]));
  const structTable = repeatedStructs.map(([key]) => JSON.parse(key));
  const structIndex = new Map(repeatedStructs.map(([key], idx) => [key, idx]));
  const rewriteStructs = spec => {
    if (!Array.isArray(spec)) return spec;
    return spec.map(p => {
      if (!Array.isArray(p)) return p;
      const rawKey = JSON.stringify(p[2]);
      const idx = structIndex.get(rawKey);
      const nextComps = idx !== undefined ? idx : rewriteStructs(p[2]);
      return p.length === 4 ? [p[0], p[1], nextComps, p[3]] : [p[0], p[1], nextComps];
    });
  };
  const mapAbiSpecs = (rows, fn) => rows.map(row => {
    if (!Array.isArray(row)) return row;
    const k = row[0];
    if (k < 4) {
      const next = [k, row[1]];
      if (row.length > 2) next.push(fn(row[2]));
      if (row.length > 3) next.push(fn(row[3]));
      return next;
    }
    if (k < 7) return row.length > 2 ? [k, row[1], fn(row[2])] : row;
    return row.length > 1 ? [k, fn(row[1])] : row;
  });
  let structs = structTable.map(rewriteStructs);
  let abis = encodedAbis.map(rows => mapAbiSpecs(rows, rewriteStructs));

  // Intern repeated simple param tokens ("name:typeIdx") into a compact space-separated table.
  const tokenCounts = new Map();
  const countToken = tok => {
    if (typeof tok !== 'string') return;
    const base = tok.endsWith('*') ? tok.slice(0, -1) : tok;
    if (base.includes(':') && base.length >= 4) {
      tokenCounts.set(base, (tokenCounts.get(base) ?? 0) + 1);
    }
  };
  const walkTokens = spec => {
    if (typeof spec === 'string') {
      if (spec) for (const tok of spec.split(',')) countToken(tok);
      return;
    }
    if (!Array.isArray(spec)) return;
    for (const p of spec) {
      if (typeof p === 'string') countToken(p);
      else if (Array.isArray(p)) walkTokens(p[2]);
    }
  };
  for (const s of structs) walkTokens(s);
  for (const rows of abis) walkAbiSpecs(rows, walkTokens);
  const repeatedTokens = [...tokenCounts.entries()]
    .filter(([tok, count]) => (count - 1) * (tok.length - 2) > 4)
    .sort((a, b) => (b[1] - 1) * b[0].length - (a[1] - 1) * a[0].length || compareLex(a[0], b[0]));
  const paramTable = repeatedTokens.map(([tok]) => tok);
  const paramIndex = new Map(repeatedTokens.map(([tok], idx) => [tok, idx]));
  if (paramTable.length > 0) {
    const rewriteTok = tok => {
      const starred = tok.endsWith('*');
      const base = starred ? tok.slice(0, -1) : tok;
      const idx = paramIndex.get(base);
      return idx !== undefined ? `${idx}${starred ? '*' : ''}` : tok;
    };
    const rewriteTokens = spec => {
      if (typeof spec === 'string') {
        return spec ? spec.split(',').map(rewriteTok).join(',') : spec;
      }
      if (!Array.isArray(spec)) return spec;
      return spec.map(p => {
        if (typeof p === 'string') return rewriteTok(p);
        if (Array.isArray(p)) {
          const nextComps = rewriteTokens(p[2]);
          return p.length === 4 ? [p[0], p[1], nextComps, p[3]] : [p[0], p[1], nextComps];
        }
        return p;
      });
    };
    structs = structs.map(rewriteTokens);
    abis = abis.map(rows => mapAbiSpecs(rows, rewriteTokens));
  }
  return { structTable: structs, paramTable, encodedAbis: abis };
}

// Keep Core+helper tables separate from optional extensions so AvaSdk tree-shakes unused extension tables.
const coreCount = Object.keys(contracts).length + Object.keys(fixedHelpers).length;
const coreGroupEntries = strippedContracts.slice(0, coreCount);
const extGroupEntries = strippedContracts.slice(coreCount);

const { typeTable: coreTypes, typeIndex: coreTypeIndex } = buildTypeTable([
  ...coreGroupEntries.map(([, abi]) => abi),
  extraCoreErrors,
  allCoreErrors,
]);
const coreTables = internTables([
  ...coreGroupEntries.map(([, abi]) => encodeCompactAbi(abi, coreTypeIndex)),
  encodeCompactAbi(extraCoreErrors, coreTypeIndex),
  encodeCompactAbi(allCoreErrors, coreTypeIndex),
]);

const { typeTable: extTypes, typeIndex: extTypeIndex } = buildTypeTable(
  extGroupEntries.map(([, abi]) => abi),
);
const extTables = internTables(
  extGroupEntries.map(([, abi]) => encodeCompactAbi(abi, extTypeIndex)),
);

const assertValidParamTable = (label, paramTable) => {
  for (const token of paramTable) {
    if (typeof token !== 'string' || token.length === 0 || /\s/.test(token)) {
      throw new Error(`Invalid interned ABI param token for ${label}: ${JSON.stringify(token)}`);
    }
  }
};

const emitGroupTables = (suffix, types, tables) => {
  assertValidParamTable(`table ${suffix || 'default'}`, tables.paramTable);
  const structTable = tables.structTable.length > 0 ? tables.structTable : undefined;
  const joinedParams = tables.paramTable.length > 0 ? tables.paramTable.join(' ') : null;
  const paramTable = joinedParams !== null ? joinedParams.split(' ') : undefined;
  let out = `const T${suffix} = ${JSON.stringify(types)};\n`;
  if (structTable) out += `const S${suffix} = ${JSON.stringify(structTable)};\n`;
  if (joinedParams !== null) out += `const P${suffix} = /* @__PURE__ */ ${JSON.stringify(joinedParams)}.split(' ');\n`;
  const args = paramTable
    ? `T${suffix}, ${structTable ? `S${suffix}` : 'undefined'}, P${suffix}`
    : structTable
      ? `T${suffix}, S${suffix}`
      : `T${suffix}`;
  return { out, args, structTable, paramTable };
};

function decodeCompactParamForCheck(p, ev, types, structs, params) {
  if (typeof p === 'string') {
    const idx = ev && p.endsWith('*');
    const raw = idx ? p.slice(0, -1) : p;
    const s = raw.includes(':') ? raw : params[Number(raw)];
    const c = s.lastIndexOf(':');
    const name = s.slice(0, c);
    const type = types[Number(s.slice(c + 1))];
    return ev ? { name, type, indexed: idx } : { name, type };
  }
  if (!Array.isArray(p)) return p;
  const [name, t, comps, idx] = p;
  const out = { name, type: types[t], components: decodeCompactParamsForCheck(comps, false, types, structs, params) };
  if (ev) out.indexed = !!idx;
  return out;
}

function decodeCompactParamsForCheck(spec, ev, types, structs, params) {
  if (spec === '' || spec === undefined || spec === null) return [];
  const resolved = typeof spec === 'number' ? structs[spec] : spec;
  if (!resolved) return [];
  const list = typeof resolved === 'string' ? resolved.split(',') : resolved;
  return list.map(p => decodeCompactParamForCheck(p, ev, types, structs, params));
}

function assertCompactAbiRoundTrip(label, expected, rows, types, groupTables) {
  const { structTable, paramTable } = groupTables;
  const decoded = rows.map(row => {
    if (!Array.isArray(row)) return row;
    const [k, a, b, c] = row;
    if (k < 4) return { type: 'function', name: a, inputs: decodeCompactParamsForCheck(b, false, types, structTable, paramTable), outputs: decodeCompactParamsForCheck(c, false, types, structTable, paramTable), stateMutability: ABI_MUTABILITIES[k] };
    if (k < 6) return { type: 'event', name: a, inputs: decodeCompactParamsForCheck(b, true, types, structTable, paramTable), anonymous: k === 5 };
    if (k === 6) return { type: 'error', name: a, inputs: decodeCompactParamsForCheck(b, false, types, structTable, paramTable) };
    return { type: 'constructor', inputs: decodeCompactParamsForCheck(a, false, types, structTable, paramTable), stateMutability: k === 8 ? 'payable' : 'nonpayable' };
  });
  const normalize = value => Array.isArray(value)
    ? value.map(normalize)
    : value && typeof value === 'object'
      ? Object.fromEntries(Object.keys(value).sort().map(k => [k, normalize(value[k])]))
      : value;
  if (JSON.stringify(normalize(decoded)) !== JSON.stringify(normalize(expected))) {
    throw new Error(`Compact ABI round-trip mismatch for ${label}`);
  }
}

const coreGroup = emitGroupTables('C', coreTypes, coreTables);
const extGroup = emitGroupTables('E', extTypes, extTables);
source += coreGroup.out + extGroup.out;
coreGroupEntries.forEach(([name, abi], i) => {
  assertCompactAbiRoundTrip(name, abi, coreTables.encodedAbis[i], coreTypes, coreGroup);
  source += `export const ${name}Abi = /* @__PURE__ */ decodeAbi<${toReadonlyAbiType(abi)}>(${JSON.stringify(coreTables.encodedAbis[i])}, ${coreGroup.args});\n`;
});
extGroupEntries.forEach(([name, abi], i) => {
  assertCompactAbiRoundTrip(name, abi, extTables.encodedAbis[i], extTypes, extGroup);
  source += `export const ${name}Abi = /* @__PURE__ */ decodeAbi<${toReadonlyAbiType(abi)}>(${JSON.stringify(extTables.encodedAbis[i])}, ${extGroup.args});\n`;
});
assertCompactAbiRoundTrip('extraCoreErrors', extraCoreErrors, coreTables.encodedAbis[coreGroupEntries.length], coreTypes, coreGroup);
assertCompactAbiRoundTrip('coreErrors', allCoreErrors, coreTables.encodedAbis[coreGroupEntries.length + 1], coreTypes, coreGroup);
source += `export const extraCoreErrorsAbi = /* @__PURE__ */ decodeAbi<${toReadonlyAbiType(extraCoreErrors)}>(${JSON.stringify(coreTables.encodedAbis[coreGroupEntries.length])}, ${coreGroup.args});\n`;
source += `export const coreErrorsAbi = /* @__PURE__ */ decodeAbi<${toReadonlyAbiType(allCoreErrors)}>(${JSON.stringify(coreTables.encodedAbis[coreGroupEntries.length + 1])}, ${coreGroup.args});\n`;
source += `export const avaAbis = {${Object.keys(contracts).map(name => `${name}: ${name}Abi`).join(',')}} as const;\n`;
source += `export const avaExtensionAbis = {${Object.keys(extensions).map(name => `${name}: ${name}Abi`).join(',')}} as const;\n`;

let portableSource = null;
if (includeCommitmentExtensions) {
  const strippedCommitments = commitmentArtifacts.map(([name, artifact]) => [name, stripAbiInternalTypes(artifact.abi)]);
  const { typeTable, typeIndex } = buildTypeTable(strippedCommitments.map(([, abi]) => abi));
  const portableTables = internTables(strippedCommitments.map(([, abi]) => encodeCompactAbi(abi, typeIndex)));
  const portableGroup = emitGroupTables('', typeTable, portableTables);

  portableSource =
    '// Generated from Forge artifacts in .build/out for optional commitment extensions.\n' +
    'import { decodeAbi } from \'./abi-codec.js\';\n' +
    'import { deepFreeze } from \'./validation.js\';\n' +
    portableGroup.out;
  strippedCommitments.forEach(([name, abi], i) => {
    assertCompactAbiRoundTrip(name, abi, portableTables.encodedAbis[i], typeTable, portableGroup);
    portableSource += `export const ${name}Abi = /* @__PURE__ */ decodeAbi<${toReadonlyAbiType(abi)}>(${JSON.stringify(portableTables.encodedAbis[i])}, ${portableGroup.args});\n`;
  });
  portableSource += `export const commitmentExtensionAbis = /* @__PURE__ */ deepFreeze({${Object.entries(commitmentExtensionMap).map(([key, ref]) => `${key}: ${ref}`).join(', ')}} as const);\n`;
}

let portableSpecSource = null;
if (!existsSync(portableSpecJsonPath) && (hasPortableSourceFile || existsSync(portableSpecPath))) {
  throw new Error('SDK portable-rules spec JSON is missing at packages/ava-sdk/spec/portable-rule-v1.json');
}
function assertExactKeys(obj, expectedKeys, label) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new Error(`Expected object for ${label}`);
  }
  const actual = Object.keys(obj);
  const expected = new Set(expectedKeys);
  const unknown = actual.filter(k => !expected.has(k));
  const missing = expectedKeys.filter(k => !Object.hasOwn(obj, k));
  if (unknown.length > 0 || missing.length > 0) {
    throw new Error(`Unexpected spec keys in ${label}: unknown=[${unknown.join(', ')}], missing=[${missing.join(', ')}]`);
  }
}

if (existsSync(portableSpecJsonPath)) {
  const rawSpec = JSON.parse(await readFile(portableSpecJsonPath, 'utf8'));
  const { hostBindingMatrix: _hbm, referenceVectors: _rv, ...runtimeSpec } = rawSpec;
  const noticeSpec = { ...runtimeSpec.noticeLifecycle };
  delete noticeSpec.derivationStatusCodes;
  delete noticeSpec.stateOnInsufficientInfo;
  delete noticeSpec.windowHistoryOrdering;
  delete noticeSpec.automaticNoticeScope;
  delete noticeSpec.atTickSemanticsNote;
  delete noticeSpec.epistemicFailClosedNote;
  const timeSpec = { ...runtimeSpec.timeDomain };
  delete timeSpec.zeroDeadlineRefusalNote;
  const dualSpec = { ...runtimeSpec.dualTrackOwnership };
  delete dualSpec.enforcementScopeNote;
  const compactSpec = {
    ...runtimeSpec,
    timeDomain: timeSpec,
    dualTrackOwnership: dualSpec,
    noticeLifecycle: noticeSpec,
  };
  assertExactKeys(compactSpec, [
    'schema', 'familyId', 'version', 'description', 'commitmentExtensions', 'ruleSpace',
    'factModel', 'timeDomain', 'batchInvariants', 'dualTrackOwnership', 'amendmentPolicySubset',
    'serviceGuaranteeScope', 'ruleUpdatePolicies', 'conformanceTiers', 'decisionTable', 'noticeLifecycle',
  ], 'portable-rule-v1.json');
  assertExactKeys(compactSpec.ruleSpace, [
    'syntacticConfigCount', 'effectiveCurrentClassCount', 'keccakDomain', 'poseidonDomainAscii',
    'poseidonDomainHex', 'approvalRules', 'assessmentRules', 'effectiveCurrentClasses', 'updateLaws', 'configs',
  ], 'portable-rule-v1.json#ruleSpace');
  assertExactKeys(compactSpec.decisionTable, [
    'priorityOrder', 'defaultCode', 'defaultName', 'omittedFactPolicy', 'omittedFactRules', 'entries',
  ], 'portable-rule-v1.json#decisionTable');

  const configs = compactSpec.ruleSpace.configs;
  if (!Array.isArray(configs) || configs.length !== 12) {
    throw new Error('Expected exactly 12 ruleSpace.configs entries in portable-rule-v1.json');
  }
  const approvalNames = ['S', 'L', 'U'];
  const assessmentNames = ['at_selection', 'at_execution'];
  const configHashes = configs.map((cfg, i) => {
    if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) {
      throw new Error(`Rule config #${i} in portable-rule-v1.json must be an object`);
    }
    if (typeof cfg.keccak256Hash !== 'string' || !/^0x[0-9a-f]{64}$/.test(cfg.keccak256Hash)) {
      throw new Error(`Rule config #${i} in portable-rule-v1.json has invalid keccak256Hash`);
    }
    if (typeof cfg.poseidonHash !== 'string' || !/^\d+$/.test(cfg.poseidonHash)) {
      throw new Error(`Rule config #${i} in portable-rule-v1.json has invalid poseidonHash`);
    }
    const approvalCode = i >> 2;
    const assessmentCode = (i >> 1) & 1;
    const requireActiveSubjectOnS = (i & 1) === 1;
    const approvalRule = approvalNames[approvalCode];
    const assessmentRule = assessmentNames[assessmentCode];
    const expected = {
      id: `${approvalRule}_${assessmentRule}_${requireActiveSubjectOnS ? 'strict_subj' : 'default'}`,
      approvalRule,
      approvalCode,
      assessmentRule,
      assessmentCode,
      requireActiveSubjectOnS,
      effectiveCurrentClass: `${approvalCode ? approvalRule : `S${i & 1}`}_${assessmentRule}`,
      keccak256Hash: cfg.keccak256Hash,
      poseidonHash: cfg.poseidonHash,
    };
    if (JSON.stringify(cfg) !== JSON.stringify(expected)) {
      throw new Error(`Rule config #${i} in portable-rule-v1.json diverged from canonical synthesis layout`);
    }
    return [cfg.keccak256Hash, cfg.poseidonHash];
  });
  const configsType = toReadonlyAbiType(configs);

  portableSpecSource =
    '// Generated from packages/ava-sdk/spec/portable-rule-v1.json. Run npm run abi after editing the spec.\n' +
    'import type { Hex } from \'viem\';\n' +
    'import { deepFreeze } from \'./validation.js\';\n' +
    '\n' +
    'export const CONFORMANCE_TIERS = /* @__PURE__ */ deepFreeze(' +
    `${JSON.stringify(compactSpec.conformanceTiers, null, 2)} as const);\n` +
    '\n' +
    `export const RULE_CONFIGS: ${configsType} = /* @__PURE__ */ (() => deepFreeze((${JSON.stringify(configHashes)} as const).map(([keccak256Hash, poseidonHash], i) => {\n` +
    '  const approvalCode = i >> 2;\n' +
    '  const assessmentCode = (i >> 1) & 1;\n' +
    '  const requireActiveSubjectOnS = (i & 1) === 1;\n' +
    '  const approvalRule = approvalCode === 0 ? \'S\' : approvalCode === 1 ? \'L\' : \'U\';\n' +
    '  const assessmentRule = assessmentCode ? \'at_execution\' : \'at_selection\';\n' +
    '  return {\n' +
    '    id: `${approvalRule}_${assessmentRule}_${requireActiveSubjectOnS ? \'strict_subj\' : \'default\'}`,\n' +
    '    approvalRule,\n' +
    '    approvalCode,\n' +
    '    assessmentRule,\n' +
    '    assessmentCode,\n' +
    '    requireActiveSubjectOnS,\n' +
    '    effectiveCurrentClass: `${approvalCode ? approvalRule : `S${i & 1}`}_${assessmentRule}`,\n' +
    '    keccak256Hash,\n' +
    '    poseidonHash,\n' +
    '  };\n' +
    `})))() as unknown as ${configsType};\n` +
    '\n' +
    'export const DECISION_TABLE_ENTRIES = /* @__PURE__ */ deepFreeze(' +
    `${JSON.stringify(compactSpec.decisionTable.entries, null, 2)} as const);\n` +
    '\n' +
    'export const PORTABLE_COMMITMENT_RULE_V1 = /* @__PURE__ */ deepFreeze({\n' +
    `  schema: ${JSON.stringify(compactSpec.schema)},\n` +
    `  familyId: ${JSON.stringify(compactSpec.familyId)},\n` +
    `  version: ${JSON.stringify(compactSpec.version)},\n` +
    `  description: ${JSON.stringify(compactSpec.description)},\n` +
    `  commitmentExtensions: ${JSON.stringify(compactSpec.commitmentExtensions)},\n` +
    `  ruleSpace: {\n` +
    `    syntacticConfigCount: ${JSON.stringify(compactSpec.ruleSpace.syntacticConfigCount)},\n` +
    `    effectiveCurrentClassCount: ${JSON.stringify(compactSpec.ruleSpace.effectiveCurrentClassCount)},\n` +
    `    keccakDomain: ${JSON.stringify(compactSpec.ruleSpace.keccakDomain)},\n` +
    `    poseidonDomainAscii: ${JSON.stringify(compactSpec.ruleSpace.poseidonDomainAscii)},\n` +
    `    poseidonDomainHex: ${JSON.stringify(compactSpec.ruleSpace.poseidonDomainHex)},\n` +
    `    approvalRules: ${JSON.stringify(compactSpec.ruleSpace.approvalRules)},\n` +
    `    assessmentRules: ${JSON.stringify(compactSpec.ruleSpace.assessmentRules)},\n` +
    `    effectiveCurrentClasses: ${JSON.stringify(compactSpec.ruleSpace.effectiveCurrentClasses)},\n` +
    `    updateLaws: ${JSON.stringify(compactSpec.ruleSpace.updateLaws)},\n` +
    `    configs: RULE_CONFIGS,\n` +
    `  },\n` +
    `  factModel: ${JSON.stringify(compactSpec.factModel)},\n` +
    `  timeDomain: ${JSON.stringify(compactSpec.timeDomain)},\n` +
    `  batchInvariants: ${JSON.stringify(compactSpec.batchInvariants)},\n` +
    `  dualTrackOwnership: ${JSON.stringify(compactSpec.dualTrackOwnership)},\n` +
    `  amendmentPolicySubset: ${JSON.stringify(compactSpec.amendmentPolicySubset)},\n` +
    `  serviceGuaranteeScope: ${JSON.stringify(compactSpec.serviceGuaranteeScope)},\n` +
    `  ruleUpdatePolicies: ${JSON.stringify(compactSpec.ruleUpdatePolicies)},\n` +
    `  conformanceTiers: CONFORMANCE_TIERS,\n` +
    `  decisionTable: {\n` +
    `    priorityOrder: ${JSON.stringify(compactSpec.decisionTable.priorityOrder)},\n` +
    `    defaultCode: ${JSON.stringify(compactSpec.decisionTable.defaultCode)},\n` +
    `    defaultName: ${JSON.stringify(compactSpec.decisionTable.defaultName)},\n` +
    `    omittedFactPolicy: ${JSON.stringify(compactSpec.decisionTable.omittedFactPolicy)},\n` +
    `    omittedFactRules: ${JSON.stringify(compactSpec.decisionTable.omittedFactRules)},\n` +
    `    entries: DECISION_TABLE_ENTRIES,\n` +
    `  },\n` +
    `  noticeLifecycle: ${JSON.stringify(compactSpec.noticeLifecycle)},\n` +
    '} as const);\n' +
    '\n' +
    'export type GeneratedRuleConfigEntry = (typeof RULE_CONFIGS)[number] & { readonly keccak256Hash: Hex };\n';
}

const outputs = [
  {
    label: 'SDK ABI',
    path: coreAbiPath,
    content: source,
    missingMessage: 'SDK ABI file is missing; run npm run abi and review the generated source',
    mismatchMessage: 'SDK ABI differs from current Forge artifacts; run npm run abi and review the source change',
  },
  ...(portableSource !== null ? [{
    label: 'portable-rules ABI',
    path: portableAbiPath,
    content: portableSource,
    missingMessage: 'SDK portable-rules ABI file is missing; run npm run abi and review the generated source',
    mismatchMessage: 'SDK portable-rules ABI differs from current Forge artifacts; run npm run abi and review the source change',
  }] : []),
  ...(portableSpecSource !== null ? [{
    label: 'portable-rules spec',
    path: portableSpecPath,
    content: portableSpecSource,
    missingMessage: 'SDK portable-rules spec module is missing; run npm run abi and review the generated source',
    mismatchMessage: 'SDK portable-rules spec module differs from packages/ava-sdk/spec/portable-rule-v1.json; run npm run abi and review the source change',
  }] : []),
];

const readOptionalUtf8 = async (path) => {
  try {
    return await readFile(path, 'utf8');
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
};

if (process.argv.includes('--check')) {
  const existing = await Promise.all(outputs.map(item => readOptionalUtf8(item.path)));
  for (let i = 0; i < outputs.length; i += 1) {
    if (existing[i] === null) throw new Error(outputs[i].missingMessage);
    if (existing[i] !== outputs[i].content) throw new Error(outputs[i].mismatchMessage);
  }
  console.log(`${outputs.map(item => item.label).join(', ')} match current artifacts.`);
} else {
  await mkdir(sdkSrcDir, { recursive: true });
  await Promise.all(outputs.map(async item => {
    if (await readOptionalUtf8(item.path) !== item.content) {
      await writeFile(item.path, item.content);
    }
  }));
  console.log(
    portableSource !== null
      ? `Generated ${Object.keys(contracts).length + Object.keys(fixedHelpers).length + Object.keys(extensions).length} AVA contract ABIs (${Object.keys(contracts).length} configured Core components, ${Object.keys(extensions).length} optional extensions) and ${commitmentEntries.length} portable-rules commitment extension ABIs.`
      : `Generated ${Object.keys(contracts).length + Object.keys(fixedHelpers).length + Object.keys(extensions).length} AVA contract ABIs (${Object.keys(contracts).length} configured Core components, ${Object.keys(extensions).length} optional extensions).`,
  );
}
