import {
  keccak256,
  parseAbi,
  zeroAddress,
  zeroHash,
  type Abi,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import {
  readContractsCanonicalSettled,
  unwrapCanonicalResult,
  type CanonicalBatchOptions,
  type CanonicalReadCall,
  type CanonicalSettledReadResult,
} from './canonical-batch.js';
import { unwrapSettled } from './helper-scope.js';
import { runPinnedRead } from './read-point.js';
import { assertValidReadPoint, hasDeployedContractCode, isIntInRange, isNonZeroAddress, isNonZeroBytes32, isRecord } from './validation.js';
import type { AvaExtensionAddresses } from './extensions.js';
import type { AvaDeployment, ReadPoint } from './index.js';

export interface AvaOptionalExtensionAddresses {
  hierarchicalDelegation?: Address;
  livenessGuard?: Address;
  keeperGateway?: Address;
  leasePolicy?: Address;
  crossKernelAnchor?: Address;
  crossKernelEvidencePolicy?: Address;
}

type OptionalKey = keyof AvaOptionalExtensionAddresses;

const KEYS = /*#__PURE__*/ 'hierarchicalDelegation livenessGuard keeperGateway leasePolicy crossKernelAnchor crossKernelEvidencePolicy'.split(' ') as readonly OptionalKey[];

export const OPTIONAL_EXTENSION_CONTRACT_NAMES: Readonly<Record<OptionalKey, string>> = /*#__PURE__*/ Object.freeze({
  hierarchicalDelegation: 'AVAHierarchicalDelegation',
  livenessGuard: 'AVALivenessGuard',
  keeperGateway: 'AVAKeeperGateway',
  leasePolicy: 'AVALeasePolicy',
  crossKernelAnchor: 'AVACrossKernelAnchor',
  crossKernelEvidencePolicy: 'AVACrossKernelEvidencePolicy',
});

export type VerifyOptionalExtensionsTarget =
  | AvaDeployment
  | {
    readonly deployment: AvaDeployment;
    readonly batchOptions?: CanonicalBatchOptions;
    verify(client: PublicClient, point?: ReadPoint): Promise<void>;
  };

export interface VerifyOptionalExtensionsOptions {
  /** Expected single-hop delegation or rule governance addresses in `AVAHierarchicalDelegation`, when supplied. */
  extensions?: AvaExtensionAddresses;
  /** Expected `keccak256` hashes of deployed bytecode, including linked guards and anchors. */
  expectedCodeHashes?: Partial<Record<keyof AvaOptionalExtensionAddresses, Hex>>;
  point?: ReadPoint;
  batchOptions?: CanonicalBatchOptions;
  verifyCore?: boolean;
}

type VerifiedCoreKey = 'kernel' | 'applications' | 'identities' | 'authority' | 'evidence' | 'packages' | 'disclosure';

interface ExtensionSpec {
  readonly core: readonly VerifiedCoreKey[];
  readonly link?: readonly [getter: string, target: OptionalKey];
  readonly inner?: readonly string[];
  readonly deps?: readonly string[];
}

const MOD_ID = 'moduleIdentityHash';
const ID_SUFFIX = '_IDENTITY';

const CORE_GETTERS: Readonly<Record<VerifiedCoreKey, string>> = {
  kernel: 'GOVERNANCE_KERNEL',
  applications: 'APPLICATION_REGISTRY',
  identities: 'IDENTITY_REGISTRY',
  authority: 'AUTHORITY_MATRIX',
  evidence: 'EVIDENCE_REGISTRY',
  packages: 'RULE_PACKAGE_REGISTRY',
  disclosure: 'DISCLOSURE_REGISTRY',
};

const EXTENSION_SPECS: Readonly<Record<OptionalKey, ExtensionSpec>> = {
  hierarchicalDelegation: {
    core: ['kernel', 'applications', 'identities', 'authority', 'evidence', 'packages', 'disclosure'],
    deps: ['V1_DELEGATION_REGISTRY', 'RULE_GOVERNANCE'],
  },
  livenessGuard: {
    core: ['kernel', 'applications'],
    inner: ['TRANSITION_GUARD', 'TRANSITION_RULE'],
    deps: ['POINT_FEED', 'CHALLENGE_EXTENSION'],
  },
  keeperGateway: {
    core: ['kernel', 'applications', 'authority', 'packages'],
    link: ['LIVENESS_GUARD', 'livenessGuard'],
  },
  leasePolicy: {
    core: ['authority', 'applications', 'identities'],
    inner: ['AUTHORITY_POLICY', 'DELEGATION_POLICY'],
  },
  crossKernelAnchor: {
    core: ['kernel', 'applications'],
  },
  crossKernelEvidencePolicy: {
    core: ['kernel', 'evidence'],
    link: ['CROSS_KERNEL_ANCHOR', 'crossKernelAnchor'],
    inner: ['EVIDENCE_POLICY', 'VERIFICATION_MODULE', 'REQUEST_POLICY'],
  },
};

const gettersFor = (spec: ExtensionSpec): readonly string[] => [
  ...spec.core.map(c => CORE_GETTERS[c]),
  ...(spec.link ? [spec.link[0]] : []),
  ...(spec.inner ? spec.inner.flatMap(g => [`INNER_${g}`, `INNER_${g}${ID_SUFFIX}`]) : []),
  ...(spec.deps ?? []),
];

const EXTENSION_GETTERS: Readonly<Record<OptionalKey, readonly string[]>> = /*#__PURE__*/ (() => ({
  hierarchicalDelegation: gettersFor(EXTENSION_SPECS.hierarchicalDelegation),
  livenessGuard: gettersFor(EXTENSION_SPECS.livenessGuard),
  keeperGateway: gettersFor(EXTENSION_SPECS.keeperGateway),
  leasePolicy: gettersFor(EXTENSION_SPECS.leasePolicy),
  crossKernelAnchor: gettersFor(EXTENSION_SPECS.crossKernelAnchor),
  crossKernelEvidencePolicy: gettersFor(EXTENSION_SPECS.crossKernelEvidencePolicy),
}))();

const OPTIONAL_EXTENSION_ABI: Abi = /*#__PURE__*/ (() => parseAbi(
  [...new Set([MOD_ID, ...KEYS.flatMap(k => EXTENSION_GETTERS[k])])].map(g =>
    `function ${g}() view returns (${g === MOD_ID || g.endsWith(ID_SUFFIX) ? 'bytes32' : 'address'})`),
))();

const low = (s: string) => s.toLowerCase();
const fail = (msg: string): never => { throw new Error(msg); };
const invalid: (what: string) => never = what => fail(`Invalid ${what}`);
const mismatch = (label: string): never => fail(`AVA ${label} mismatch`);
const isZero = (a: string) => low(a) === zeroAddress;
const checkAddr = (v: unknown, name: string, suf = ' address'): Address =>
  (isNonZeroAddress(v) ? v : invalid(name + suf));
const same = (a: string, b: string, label: string) => { if (low(a) !== low(b)) mismatch(label); };
const awaitAll = async (p: readonly (Promise<unknown> | unknown)[]) => {
  for (const r of await Promise.allSettled(p)) unwrapSettled(r);
};

const collectByKey = <T>(
  input: unknown,
  name: string,
  suffix: string,
  validate: (value: unknown, key: string) => T,
): (T | undefined)[] => {
  if (!isRecord(input)) invalid(name);
  const out: (T | undefined)[] = [];
  for (const [k, v] of Object.entries(input)) {
    const i = KEYS.indexOf(k as OptionalKey);
    if (i < 0) invalid(`${k} ${suffix}`);
    if (v !== undefined) out[i] = validate(v, k);
  }
  return out;
};

/**
 * Verify configured extensions on the expected chain. Each must have deployed contract code
 * and report the expected Core and extension addresses. Check runtime bytecode hashes when supplied.
 * For deployment receipts, use `exportPublicDeployment` with `verification`. Check runtime hashes separately.
 */
export async function verifyOptionalExtensions(
  target: VerifyOptionalExtensionsTarget,
  client: PublicClient,
  addresses: AvaOptionalExtensionAddresses,
  options: VerifyOptionalExtensionsOptions = {},
): Promise<void> {
  if (!isRecord(options)) invalid('options');
  const { point: rawPoint, batchOptions: optBatch, extensions: ext, expectedCodeHashes: hashes, verifyCore } = options;
  if (rawPoint !== undefined) {
    if (typeof rawPoint === 'bigint' && rawPoint < 0n) invalid('read point');
    assertValidReadPoint(rawPoint as ReadPoint);
  }

  const wrap = isRecord(target) && target.deployment !== undefined ? target : undefined;
  const deployment = (wrap?.deployment ?? target) as AvaDeployment;
  const verifier = typeof wrap?.verify === 'function' ? wrap as { verify(c: PublicClient, p?: ReadPoint): Promise<void> } : undefined;
  const batchOpts = optBatch !== undefined ? optBatch : (wrap?.batchOptions as CanonicalBatchOptions | undefined);
  const vc = verifyCore === true;

  if (batchOpts !== undefined) {
    if (!isRecord(batchOpts)) invalid('batchOptions');
    if (batchOpts.multicallAddress !== undefined) checkAddr(batchOpts.multicallAddress, 'multicallAddress', '');
  }
  if (vc && !verifier) invalid('verifyCore target');
  if (!isRecord(deployment?.addresses)) invalid('deployment');
  const cid = deployment.chainId;
  if (!isIntInRange(cid, 1)) invalid('chain ID');

  const configured = collectByKey(addresses, 'addresses', 'address', (v, k) => checkAddr(v, k));

  const expectedExt = ext === undefined
    ? []
    : isRecord(ext)
      ? (['delegation', 'ruleGovernance'] as const).map(k => (ext[k] !== undefined ? checkAddr(ext[k], k) : undefined))
      : invalid('extensions');

  const expectedHashes: (Hex | undefined)[] = hashes !== undefined
    ? collectByKey(hashes, 'expectedCodeHashes', 'codeHash', (v, k) => (isNonZeroBytes32(v) ? v : invalid(`${k} codeHash`)))
    : [];

  const a = deployment.addresses;
  const active: [OptionalKey, Address][] = [];
  for (let i = 0; i < KEYS.length; i++) {
    const key = KEYS[i]!;
    const addr = configured[i];
    if (!addr) continue;
    const spec = EXTENSION_SPECS[key];
    active.push([key, addr]);
    const requiredCore = spec.link ? [...spec.core, ...EXTENSION_SPECS[spec.link[1]].core] : spec.core;
    for (const coreKey of requiredCore) checkAddr(a[coreKey], coreKey);
  }
  if (!active.length && !vc) return;

  const indexOfKey = (key: OptionalKey) => KEYS.indexOf(key);

  await runPinnedRead(client, vc ? undefined : cid, rawPoint as ReadPoint | undefined, async point => {
    const batch = (calls: readonly CanonicalReadCall[]) => readContractsCanonicalSettled(client, calls, point, batchOpts);
    const callsFor = (key: OptionalKey, address: Address) =>
      EXTENSION_GETTERS[key].map(functionName => ({ address, abi: OPTIONAL_EXTENSION_ABI, functionName }));
    const code = async (address: Address, label: string, expectedHash?: Hex) => {
      const d = await client.getCode({ ...point, address });
      if (!hasDeployedContractCode(d)) return fail(`No code at ${label}`);
      if (expectedHash) same(keccak256(d), expectedHash, `${label} codeHash`);
    };

    const [preRes, w1Res] = await Promise.allSettled([
      vc && verifier!.verify(client, point),
      active.length && Promise.all([
        Promise.allSettled(active.map(([key, addr]) => code(addr, key, expectedHashes[indexOfKey(key)]))),
        batch(active.flatMap(([key, addr]) => callsFor(key, addr))),
      ]),
    ]);
    unwrapSettled(preRes);
    const wave1 = unwrapSettled(w1Res);

    const prefetched = new Map<string, [PromiseSettledResult<void>, readonly CanonicalSettledReadResult[]]>();
    if (wave1) {
      let off = 0;
      active.forEach(([key, addr], j) => prefetched.set(`${key}:${low(addr)}`, [wave1[0][j]!, wave1[1].slice(off, off += EXTENSION_GETTERS[key].length)]));
    }

    const memo = new Map<string, Promise<void>>();
    const verifyOne = (key: OptionalKey, address: Address): Promise<void> => {
      const cacheKey = `${key}:${low(address)}`;
      const existing = memo.get(cacheKey);
      if (existing) return existing;
      const pending = (async () => {
        const label = key;
        const spec = EXTENSION_SPECS[key];
        const hit = prefetched.get(cacheKey);
        const res: readonly CanonicalSettledReadResult[] = hit
          ? (unwrapSettled(hit[0]), hit[1])
          : await Promise.allSettled([code(address, label, expectedHashes[indexOfKey(key)]), batch(callsFor(key, address))])
            .then(([c, b]) => (unwrapSettled(c), unwrapSettled(b)));

        let idx = 0;
        const next = <T>() => unwrapCanonicalResult<T>(res[idx++]!);
        for (const coreKey of spec.core) same(next<Address>(), a[coreKey], `${label} ${CORE_GETTERS[coreKey]}`);

        let linkTask: Promise<void> | undefined;
        if (spec.link) {
          const [linkGetter, linkTarget] = spec.link;
          const linked = next<Address>(), ll = `${label} ${linkGetter}`;
          if (isZero(linked)) mismatch(ll);
          const expectedLinked = configured[indexOfKey(linkTarget)];
          if (expectedLinked) same(linked, expectedLinked, ll);
          linkTask = verifyOne(linkTarget, linked);
        }

        const runDeps = async () => {
          const items: [Address, string, Hex?, number?][] = [];
          const idCalls: CanonicalReadCall[] = [];
          for (const g of spec.inner ?? []) {
            const m = next<Address>(), id = next<Hex>(), dl = `${label} INNER_${g}`;
            if (isZero(m)) {
              if (low(id) !== zeroHash) mismatch(dl + ID_SUFFIX);
            } else {
              items.push([m, dl, id, idCalls.length]);
              idCalls.push({ address: m, abi: OPTIONAL_EXTENSION_ABI, functionName: MOD_ID });
            }
          }
          spec.deps?.forEach((g, di) => {
            const d = next<Address>(), dl = `${label} ${g}`;
            if (key === 'hierarchicalDelegation' && expectedExt[di]) same(d, expectedExt[di]!, dl);
            if (!isZero(d)) items.push([d, dl]);
          });
          if (!items.length) return;
          const [codes, ids] = await Promise.all([Promise.allSettled(items.map(x => code(x[0], x[1]))), batch(idCalls)]);
          items.forEach(([, dl, expId, idIdx], i) => {
            unwrapSettled(codes[i]!);
            if (expId !== undefined) {
              const il = dl + ID_SUFFIX;
              if (low(expId) === zeroHash) mismatch(il);
              same(unwrapCanonicalResult<Hex>(ids[idIdx!]!), expId, il);
            }
          });
        };

        await awaitAll([linkTask, runDeps()]);
      })().catch(e => { memo.delete(cacheKey); throw e; });
      memo.set(cacheKey, pending);
      return pending;
    };

    await awaitAll(active.map(([key, addr]) => verifyOne(key, addr)));
  }, () => mismatch('chain'), true);
}
