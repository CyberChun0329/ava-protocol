import {
  isAddress,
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
import { inheritPinnedHelperScope, memoizeInFlight, unwrapSettled } from './helper-scope.js';
import { assertValidReadPoint, resolveReadPoint } from './read-point.js';
import { hasDeployedContractCode, isNonZeroBytes32 } from './validation.js';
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

const KEYS: readonly OptionalKey[] = [
  'hierarchicalDelegation',
  'livenessGuard',
  'keeperGateway',
  'leasePolicy',
  'crossKernelAnchor',
  'crossKernelEvidencePolicy',
];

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

// Parallel to KEYS: [coreIndices, link?: [getter, targetIndex], innerSuffixes?, deps?]
type SpecTuple = readonly [
  readonly number[],
  (readonly [string, number])?,
  (readonly string[])?,
  (readonly string[])?,
];

const MOD_ID = 'moduleIdentityHash';
const ID = '_IDENTITY';

const META = /*#__PURE__*/ ((): readonly [
  readonly (readonly [string, keyof CoreAddresses])[],
  readonly SpecTuple[],
  readonly (readonly string[])[],
  Abi,
] => {
  const R = '_REGISTRY', P = '_POLICY';
  const core: readonly (readonly [string, keyof CoreAddresses])[] = [
    ['GOVERNANCE_KERNEL', 'kernel'],
    [`APPLICATION${R}`, 'applications'],
    [`IDENTITY${R}`, 'identities'],
    ['AUTHORITY_MATRIX', 'authority'],
    [`EVIDENCE${R}`, 'evidence'],
    [`RULE_PACKAGE${R}`, 'packages'],
    [`DISCLOSURE${R}`, 'disclosure'],
  ];
  const specs: readonly SpecTuple[] = [
    [[0, 1, 2, 3, 4, 5, 6], , , [`V1_DELEGATION${R}`, 'RULE_GOVERNANCE']],
    [[0, 1], , ['TRANSITION_GUARD', 'TRANSITION_RULE'], ['POINT_FEED', 'CHALLENGE_EXTENSION']],
    [[0, 1, 3, 5], ['LIVENESS_GUARD', 1]],
    [[3, 1, 2], , [`AUTHORITY${P}`, `DELEGATION${P}`]],
    [[0, 1]],
    [[0, 4], ['CROSS_KERNEL_ANCHOR', 4], [`EVIDENCE${P}`, 'VERIFICATION_MODULE', `REQUEST${P}`]],
  ];
  const getters = specs.map(([coreIdx, link, inner, deps]) => [
    ...coreIdx.map(i => core[i]![0]),
    ...(link ? [link[0]] : []),
    ...(inner ? inner.flatMap(g => [`INNER_${g}`, `INNER_${g}${ID}`]) : []),
    ...(deps ?? []),
  ]);
  const abi: Abi = parseAbi(
    [...new Set([MOD_ID, ...getters.flat()])].map(g =>
      `function ${g}() view returns (${g[0]! > 'Z' || g.endsWith(ID) ? 'bytes32' : 'address'})`),
  );
  return [core, specs, getters, abi];
})();

const low = (s: string) => s.toLowerCase();
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const fail = (msg: string): never => { throw new Error(msg); };
const invalid = (what: string): never => fail(`Invalid ${what}`);
const mismatch = (label: string): never => fail(`AVA ${label} mismatch`);
const isZero = (a: string) => low(a) === zeroAddress;
const checkAddr = (v: unknown, name: string, suf = ' address'): Address =>
  (typeof v === 'string' && isAddress(v) && !isZero(v) ? v : invalid(name + suf));
const same = (a: string, b: string, label: string) => { if (low(a) !== low(b)) mismatch(label); };
const settled: typeof Promise.allSettled = ((p: Iterable<unknown>) => Promise.allSettled(p)) as typeof Promise.allSettled;
const awaitAll = async (p: readonly (Promise<unknown> | unknown)[]) => { for (const r of await settled(p)) unwrapSettled(r); };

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
  if (!isObj(options)) invalid('options');
  const { point: rawPoint, batchOptions: optBatch, extensions: ext, expectedCodeHashes: hashes, verifyCore } = options;
  let cleanPoint: ReadPoint | undefined;
  if (rawPoint !== undefined) {
    if (typeof rawPoint === 'bigint') {
      if (rawPoint < 0n) invalid('read point');
      cleanPoint = rawPoint;
    } else {
      if (!isObj(rawPoint)) invalid('read point');
      assertValidReadPoint(rawPoint as unknown as ReadPoint);
      cleanPoint = inheritPinnedHelperScope(rawPoint, { blockHash: rawPoint.blockHash as Hex, requireCanonical: true as const });
    }
  }

  const wrap = isObj(target) && target.deployment !== undefined ? target : undefined;
  const deployment = (wrap?.deployment ?? target) as AvaDeployment;
  const verifier = typeof wrap?.verify === 'function' ? wrap as { verify(c: PublicClient, p?: ReadPoint): Promise<void> } : undefined;
  const batchOpts = optBatch !== undefined ? optBatch : (wrap?.batchOptions as CanonicalBatchOptions | undefined);
  const vc = verifyCore === true;

  if (batchOpts !== undefined) {
    if (!isObj(batchOpts)) invalid('batchOptions');
    if (batchOpts.multicallAddress !== undefined) checkAddr(batchOpts.multicallAddress, 'multicallAddress', '');
  }
  if (vc && !verifier) invalid('verifyCore target');
  if (!isObj(deployment?.addresses)) invalid('deployment');
  const cid = deployment.chainId;
  if (!Number.isSafeInteger(cid) || cid < 1) invalid('chain ID');
  if (!isObj(addresses)) invalid('addresses');

  const configured: (Address | undefined)[] = new Array(KEYS.length);
  for (const [k, v] of Object.entries(addresses)) {
    const i = KEYS.indexOf(k as OptionalKey);
    if (i < 0) invalid(`${k} address`);
    if (v !== undefined) configured[i] = checkAddr(v, k);
  }

  const expectedExt: (Address | undefined)[] = [];
  if (ext !== undefined) {
    if (!isObj(ext)) invalid('extensions');
    (['delegation', 'ruleGovernance'] as const).forEach((k, i) => {
      if (ext[k] !== undefined) expectedExt[i] = checkAddr(ext[k], k);
    });
  }

  const expectedHashes: (Hex | undefined)[] = new Array(KEYS.length);
  if (hashes !== undefined) {
    if (!isObj(hashes)) invalid('expectedCodeHashes');
    for (const [k, v] of Object.entries(hashes)) {
      const i = KEYS.indexOf(k as OptionalKey);
      if (i < 0) invalid(`${k} codeHash`);
      if (v !== undefined) {
        if (!isNonZeroBytes32(v)) invalid(`${k} codeHash`);
        expectedHashes[i] = v;
      }
    }
  }

  const [core, specs, getters, abi] = META;
  const a = deployment.addresses;
  const active: [number, Address][] = [];
  for (let i = 0; i < KEYS.length; i++) {
    const addr = configured[i];
    if (!addr) continue;
    const [coreIdx, link] = specs[i]!;
    active.push([i, addr]);
    for (const ci of link ? [...coreIdx, ...specs[link[1]]![0]] : coreIdx) checkAddr(a[core[ci]![1]], core[ci]![1]);
  }
  if (!active.length && !vc) return;

  const point = cleanPoint ?? await resolveReadPoint(client);
  const fixed = typeof point !== 'bigint';
  const batch = (calls: readonly CanonicalReadCall[]) => readContractsCanonicalSettled(client, calls, point, batchOpts);
  const call = (address: Address, functionName: string): CanonicalReadCall => ({ address, abi, functionName });
  const callsFor = (i: number, address: Address) => getters[i]!.map(f => call(address, f));
  const code = async (address: Address, label: string, expectedHash?: Hex) => {
    const d = await client.getCode({ ...(fixed ? point : { blockNumber: point }), address });
    if (!hasDeployedContractCode(d)) return fail(`No code at ${label}`);
    if (expectedHash) same(keccak256(d), expectedHash, `${label} codeHash`);
  };

  const [preRes, w1Res] = await settled([
    vc
      ? verifier!.verify(client, point)
      : client.getChainId().then(id => { if (id !== cid) fail('AVA chain mismatch'); }),
    fixed && active.length
      ? Promise.all([settled(active.map(([i, addr]) => code(addr, KEYS[i]!, expectedHashes[i]))), batch(active.flatMap(([i, addr]) => callsFor(i, addr)))])
      : undefined,
  ] as const);
  unwrapSettled(preRes);
  const wave1 = unwrapSettled(w1Res);

  const prefetched = new Map<string, [PromiseSettledResult<void>, readonly CanonicalSettledReadResult[]]>();
  if (wave1) {
    let off = 0;
    active.forEach(([i, addr], j) => prefetched.set(`${i}:${low(addr)}`, [wave1[0][j]!, wave1[1].slice(off, off += getters[i]!.length)]));
  }

  const memo = new Map<string, Promise<void>>();
  const verifyOne = (specIdx: number, address: Address): Promise<void> => {
    const key = `${specIdx}:${low(address)}`;
    return memoizeInFlight(memo, key, fixed, async () => {
      const label = KEYS[specIdx]!;
      const [coreIdx, link, inner, deps] = specs[specIdx]!;
      const hit = prefetched.get(key);
      const res: readonly CanonicalSettledReadResult[] = hit
        ? (unwrapSettled(hit[0]), hit[1])
        : await settled([code(address, label, expectedHashes[specIdx]), batch(callsFor(specIdx, address))] as const).then(([c, b]) => (unwrapSettled(c), unwrapSettled(b)));

      let idx = 0;
      const next = <T>() => unwrapCanonicalResult<T>(res[idx++]!);
      for (const ci of coreIdx) same(next<Address>(), a[core[ci]![1]], `${label} ${core[ci]![0]}`);

      let linkTask: Promise<void> | undefined;
      if (link) {
        const linked = next<Address>(), linkLabel = `${label} ${link[0]}`;
        if (isZero(linked)) mismatch(linkLabel);
        if (configured[link[1]]) same(linked, configured[link[1]]!, linkLabel);
        linkTask = verifyOne(link[1], linked);
      }

      const tailStart = idx;
      const runDeps = async () => {
        const items: [Address, string, Hex?, number?][] = [];
        const idCalls: CanonicalReadCall[] = [];
        inner?.forEach(g => {
          const m = next<Address>(), id = next<Hex>(), dl = `${label} INNER_${g}`;
          if (isZero(m)) {
            if (low(id) !== zeroHash) mismatch(dl + ID);
          } else {
            items.push([m, dl, id, idCalls.length]);
            idCalls.push(call(m, MOD_ID));
          }
        });
        deps?.forEach((g, di) => {
          const d = next<Address>(), dl = `${label} ${g}`;
          if (!specIdx && expectedExt[di]) same(d, expectedExt[di]!, dl);
          if (!isZero(d)) items.push([d, dl]);
        });
        if (!items.length) return;
        const [codes, ids] = await Promise.all([settled(items.map(x => code(x[0], x[1]))), batch(idCalls)]);
        items.forEach(([, dl, expId, idIdx], i) => {
          unwrapSettled(codes[i]!);
          if (expId !== undefined) {
            const idLabel = dl + ID;
            if (low(expId) === zeroHash) mismatch(idLabel);
            same(unwrapCanonicalResult<Hex>(ids[idIdx!]!), expId, idLabel);
          }
        });
      };

      if (linkTask && res.slice(tailStart).every(r => r.status === 'success')) {
        await awaitAll([linkTask, runDeps()]);
      } else {
        if (linkTask) await linkTask;
        await runDeps();
      }
    });
  };

  if (fixed) await awaitAll(active.map(([i, addr]) => verifyOne(i, addr)));
  else for (const [i, addr] of active) await verifyOne(i, addr);
}
