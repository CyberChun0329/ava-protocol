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
import type { AvaDeployment, CoreAddresses, ReadPoint } from './index.js';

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

export const OPTIONAL_EXTENSION_CONTRACT_NAMES: Readonly<Record<OptionalKey, string>> = /*#__PURE__*/ (() =>
  Object.freeze(
    Object.fromEntries(KEYS.map(k => [k, `AVA${k[0]!.toUpperCase()}${k.slice(1)}`])) as Record<OptionalKey, string>,
  )
)();

export type VerifyOptionalExtensionsTarget =
  | AvaDeployment
  | {
    readonly deployment: AvaDeployment;
    readonly batchOptions?: CanonicalBatchOptions;
    verify(client: PublicClient, point?: ReadPoint): Promise<void>;
  };

export interface VerifyOptionalExtensionsOptions {
  /** Expected v1 delegation or rule governance addresses in `AVAHierarchicalDelegation`, when supplied. */
  extensions?: AvaExtensionAddresses;
  /** Expected `keccak256` hashes of deployed bytecode, including linked guards and anchors. */
  expectedCodeHashes?: Partial<Record<keyof AvaOptionalExtensionAddresses, Hex>>;
  point?: ReadPoint;
  batchOptions?: CanonicalBatchOptions;
  verifyCore?: boolean;
}

type ExtensionSpec = readonly [
  core: readonly number[],
  link?: readonly [getter: string, target: number],
  inner?: readonly string[],
  deps?: readonly string[],
];

const MOD_ID = 'moduleIdentityHash';
const ID_SUFFIX = '_IDENTITY';

const META = /*#__PURE__*/ ((): readonly [
  readonly (keyof CoreAddresses)[],
  readonly string[],
  readonly ExtensionSpec[],
  readonly (readonly string[])[],
  Abi,
] => {
  const R = '_REGISTRY', P = '_POLICY', G = 'GOVERNANCE_', T = 'TRANSITION_';
  const coreKeys = 'kernel applications identities authority evidence packages disclosure'.split(' ') as (keyof CoreAddresses)[];
  const coreGetters = [`${G}KERNEL`, `APPLICATION${R}`, `IDENTITY${R}`, 'AUTHORITY_MATRIX', `EVIDENCE${R}`, `RULE_PACKAGE${R}`, `DISCLOSURE${R}`];
  const k01 = [0, 1], u = undefined;
  // Parallel to KEYS: hierarchicalDelegation, livenessGuard, keeperGateway, leasePolicy, crossKernelAnchor, crossKernelEvidencePolicy
  const specs: readonly ExtensionSpec[] = [
    [[0, 1, 2, 3, 4, 5, 6], u, u, [`V1_DELEGATION${R}`, `RULE_${G.slice(0, -1)}`]],
    [k01, u, [`${T}GUARD`, `${T}RULE`], ['POINT_FEED', 'CHALLENGE_EXTENSION']],
    [[0, 1, 3, 5], ['LIVENESS_GUARD', 1]],
    [[3, 1, 2], u, [`AUTHORITY${P}`, `DELEGATION${P}`]],
    [k01],
    [[0, 4], ['CROSS_KERNEL_ANCHOR', 4], [`EVIDENCE${P}`, 'VERIFICATION_MODULE', `REQUEST${P}`]],
  ];
  const getters = specs.map(([core, link, inner, deps]) => [
    ...core.map(c => coreGetters[c]!),
    ...(link ? [link[0]] : []),
    ...(inner ? inner.flatMap(g => [`INNER_${g}`, `INNER_${g}${ID_SUFFIX}`]) : []),
    ...(deps ?? []),
  ]);
  const abi: Abi = parseAbi(
    [...new Set([MOD_ID, ...getters.flat()])].map(g =>
      `function ${g}() view returns (${g === MOD_ID || g.endsWith(ID_SUFFIX) ? 'bytes32' : 'address'})`),
  );
  return [coreKeys, coreGetters, specs, getters, abi];
})();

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

  const [coreKeys, coreGetters, specs, getters, abi] = META;
  const a = deployment.addresses;
  const active: [number, Address][] = [];
  for (let i = 0; i < KEYS.length; i++) {
    const addr = configured[i];
    if (!addr) continue;
    const [core, link] = specs[i]!;
    active.push([i, addr]);
    for (const ci of link ? [...core, ...specs[link[1]]![0]] : core) checkAddr(a[coreKeys[ci]!], coreKeys[ci]!);
  }
  if (!active.length && !vc) return;

  await runPinnedRead(client, vc ? undefined : cid, rawPoint as ReadPoint | undefined, async point => {
    const batch = (calls: readonly CanonicalReadCall[]) => readContractsCanonicalSettled(client, calls, point, batchOpts);
    const callsFor = (i: number, address: Address) => getters[i]!.map(functionName => ({ address, abi, functionName }));
    const code = async (address: Address, label: string, expectedHash?: Hex) => {
      const d = await client.getCode({ ...point, address });
      if (!hasDeployedContractCode(d)) return fail(`No code at ${label}`);
      if (expectedHash) same(keccak256(d), expectedHash, `${label} codeHash`);
    };

    const [preRes, w1Res] = await Promise.allSettled([
      vc && verifier!.verify(client, point),
      active.length && Promise.all([
        Promise.allSettled(active.map(([i, addr]) => code(addr, KEYS[i]!, expectedHashes[i]))),
        batch(active.flatMap(([i, addr]) => callsFor(i, addr))),
      ]),
    ]);
    unwrapSettled(preRes);
    const wave1 = unwrapSettled(w1Res);

    const prefetched = new Map<string, [PromiseSettledResult<void>, readonly CanonicalSettledReadResult[]]>();
    if (wave1) {
      let off = 0;
      active.forEach(([i, addr], j) => prefetched.set(`${i}:${low(addr)}`, [wave1[0][j]!, wave1[1].slice(off, off += getters[i]!.length)]));
    }

    const memo = new Map<string, Promise<void>>();
    const verifyOne = (specIdx: number, address: Address): Promise<void> => {
      const cacheKey = `${specIdx}:${low(address)}`;
      const existing = memo.get(cacheKey);
      if (existing) return existing;
      const pending = (async () => {
        const label = KEYS[specIdx]!;
        const [core, link, inner, deps] = specs[specIdx]!;
        const hit = prefetched.get(cacheKey);
        const res: readonly CanonicalSettledReadResult[] = hit
          ? (unwrapSettled(hit[0]), hit[1])
          : await Promise.allSettled([code(address, label, expectedHashes[specIdx]), batch(callsFor(specIdx, address))])
            .then(([c, b]) => (unwrapSettled(c), unwrapSettled(b)));

        let idx = 0;
        const next = <T>() => unwrapCanonicalResult<T>(res[idx++]!);
        for (const ci of core) same(next<Address>(), a[coreKeys[ci]!], `${label} ${coreGetters[ci]!}`);

        let linkTask: Promise<void> | undefined;
        if (link) {
          const linked = next<Address>(), ll = `${label} ${link[0]}`;
          if (isZero(linked)) mismatch(ll);
          if (configured[link[1]]) same(linked, configured[link[1]]!, ll);
          linkTask = verifyOne(link[1], linked);
        }

        const runDeps = async () => {
          const items: [Address, string, Hex?, number?][] = [];
          const idCalls: CanonicalReadCall[] = [];
          for (const g of inner ?? []) {
            const m = next<Address>(), id = next<Hex>(), dl = `${label} INNER_${g}`;
            if (isZero(m)) {
              if (low(id) !== zeroHash) mismatch(dl + ID_SUFFIX);
            } else {
              items.push([m, dl, id, idCalls.length]);
              idCalls.push({ address: m, abi, functionName: MOD_ID });
            }
          }
          deps?.forEach((g, di) => {
            const d = next<Address>(), dl = `${label} ${g}`;
            if (!specIdx && expectedExt[di]) same(d, expectedExt[di]!, dl);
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

    await awaitAll(active.map(([i, addr]) => verifyOne(i, addr)));
  }, () => mismatch('chain'), true);
}
