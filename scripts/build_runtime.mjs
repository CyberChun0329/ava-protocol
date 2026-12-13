import { createHash } from 'node:crypto';
import { existsSync, realpathSync } from 'node:fs';
import { chmod, copyFile, mkdir, readdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { delimiter, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { once } from 'node:events';

const packages = ['ava-sdk', 'ava-agent-sdk', 'ava-service'];
const rustCustodyDir = 'rust/ava-custody';
const rustCustodyLock = `${rustCustodyDir}/Cargo.lock`;
const rustCustodyBinName = 'ava-custody';
export const rustCustodyManifest = `${rustCustodyDir}/Cargo.toml`;
export const custodyBinaryOutput = 'packages/ava-service/dist/bin/ava-custody';

const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');

async function filesUnder(root, directory) {
  const files = [];
  const seenDirs = new Set();
  async function visit(dir) {
    let entries;
    try {
      const info = await stat(join(root, dir));
      const key = `${info.dev}:${info.ino}`;
      if (seenDirs.has(key)) return;
      seenDirs.add(key);
      entries = await readdir(join(root, dir), { withFileTypes: true });
    } catch (error) { if (error.code === 'ENOENT') return; throw error; }
    await Promise.all(entries.map(async (entry) => {
      const path = join(dir, entry.name);
      if (entry.isDirectory() || (entry.isSymbolicLink() && (await stat(join(root, path))).isDirectory())) {
        await visit(path);
      } else {
        files.push(path);
      }
    }));
  }
  await visit(directory);
  return files.sort();
}

const equalStringLists = (a, b) => Array.isArray(b) && a.length === b.length && a.every((v, i) => v === b[i]);
const equalTuples = (a, b) => Array.isArray(b) && a.length === b.length && a.every((row, i) => equalStringLists(row, b[i]));
const formatStat = (key, info) => [key, String(info.size), String(info.mtimeNs), String(info.ctimeNs), String(info.ino), String(info.mode)];

async function statRecords(root, filePaths) {
  return Promise.all(filePaths.map(async (path) => formatStat(path, await stat(join(root, path), { bigint: true }))));
}

async function statOptional(absPath) {
  try {
    return formatStat(absPath, await stat(absPath, { bigint: true }));
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR') return [absPath, 'missing'];
    throw error;
  }
}

async function resolveExecutable(name) {
  const pathEnv = process.env.PATH ?? '';
  for (const dir of pathEnv.split(delimiter)) {
    if (!dir) continue;
    const candidate = join(dir, name);
    try {
      const info = await stat(candidate);
      if (info.isFile() && (info.mode & 0o111) !== 0) return candidate;
    } catch (error) {
      if (error.code === 'ENOENT' || error.code === 'ENOTDIR' || error.code === 'EACCES') continue;
      throw error;
    }
  }
  return name;
}

async function runTool(command, args, { capture = false, signal, ...options } = {}) {
  const child = spawn(command, args, capture ? { ...options, stdio: ['ignore', 'pipe', 'pipe'] } : options);
  const stdout = [];
  const stderr = [];
  if (capture) {
    child.stdout.on('data', (chunk) => stdout.push(chunk));
    child.stderr.on('data', (chunk) => stderr.push(chunk));
  }
  const onAbort = () => { try { child.kill('SIGTERM'); } catch {} };
  signal?.addEventListener('abort', onAbort, { once: true });
  let status;
  let exitSignal;
  try {
    [status, exitSignal] = await once(child, 'close');
  } catch (error) {
    throw new Error(`Runtime build failed (${command}: ${error.message})`, { cause: error });
  } finally {
    signal?.removeEventListener('abort', onAbort);
  }
  if (status !== 0) {
    const reason = exitSignal ? `signal ${exitSignal}` : `exit ${status}`;
    const detail = capture ? Buffer.concat(stderr).toString('utf8').trim() : '';
    throw new Error(`Runtime build failed (${capture ? `${command}: ${reason}${detail ? `: ${detail}` : ''}` : reason})`);
  }
  return capture ? Buffer.concat(stdout).toString('utf8').trim() : undefined;
}

async function rustCompilerIdentity(root, cachedRust) {
  const rustcEnv = process.env.RUSTC?.trim() || '';
  const rustcPath = rustcEnv
    ? (rustcEnv.includes('/') || rustcEnv.includes('\\') ? resolve(root, rustcEnv) : await resolveExecutable(rustcEnv))
    : await resolveExecutable('rustc');
  const rustupHome = process.env.RUSTUP_HOME?.trim() || join(homedir(), '.rustup');
  const rustupSettings = join(rustupHome, 'settings.toml');
  const toolchainFiles = [
    join(root, 'rust-toolchain.toml'),
    join(root, 'rust-toolchain'),
    join(root, rustCustodyDir, 'rust-toolchain.toml'),
    join(root, rustCustodyDir, 'rust-toolchain'),
  ];
  const flags = [process.env.RUSTFLAGS ?? '', process.env.CARGO_ENCODED_RUSTFLAGS ?? ''];
  const env = [rustcEnv, process.env.RUSTUP_TOOLCHAIN ?? '', rustupHome, ...flags];
  const basePaths = [rustcPath, rustupSettings, ...toolchainFiles];
  const cachedSysroot = typeof cachedRust?.sysrootRustc === 'string' && cachedRust.sysrootRustc ? cachedRust.sysrootRustc : null;
  const probePaths = cachedSysroot ? [...basePaths, cachedSysroot] : basePaths;
  const probeStats = await Promise.all(probePaths.map(statOptional));
  if (
    cachedRust
    && typeof cachedRust.version === 'string'
    && cachedRust.rustcPath === rustcPath
    && equalStringLists(env, cachedRust.env)
    && equalTuples(probeStats, cachedRust.stats)
  ) {
    return {
      version: cachedRust.version,
      rustcPath,
      sysrootRustc: cachedSysroot,
      env,
      flags,
      stats: probeStats,
    };
  }
  const [version, sysroot] = await Promise.all([
    runTool(rustcPath, ['--version'], { cwd: root, capture: true }),
    runTool(rustcPath, ['--print', 'sysroot'], { cwd: root, capture: true }).catch(() => ''),
  ]);
  const sysrootRustc = sysroot ? join(sysroot, 'bin', 'rustc') : null;
  const baseStats = probeStats.slice(0, basePaths.length);
  const stats = sysrootRustc
    ? [...baseStats, sysrootRustc === cachedSysroot ? probeStats[basePaths.length] : await statOptional(sysrootRustc)]
    : baseStats;
  return { version, rustcPath, sysrootRustc, env, flags, stats };
}

async function inputs(root, cachedCompiler, cachedRust) {
  const [tsSourcesNested, rustSrcFiles, compilerFilesNested] = await Promise.all([
    Promise.all(packages.map((name) => filesUnder(root, `packages/${name}/src`))),
    filesUnder(root, `${rustCustodyDir}/src`),
    Promise.all(['bin', 'lib'].map((directory) => filesUnder(root, `node_modules/typescript/${directory}`))),
  ]);
  const sources = tsSourcesNested.flat().filter((p) => p.endsWith('.ts')).sort();
  const rustSources = rustSrcFiles.filter((p) => p.endsWith('.rs')).sort();
  const compilerFiles = compilerFilesNested.flat().sort();
  const tsPkgPath = 'node_modules/typescript/package.json';
  const paths = [
    'package.json',
    'package-lock.json',
    'tsconfig.json',
    tsPkgPath,
    rustCustodyManifest,
    rustCustodyLock,
    ...rustSources,
    ...packages.flatMap((name) => [`packages/${name}/package.json`, `packages/${name}/tsconfig.build.json`]),
    ...sources,
  ].sort();
  let tsPkgBytes;
  const [records, compilerStats, rust, builderBytes] = await Promise.all([
    Promise.all(paths.map(async (path) => {
      const bytes = await readFile(join(root, path));
      if (path === tsPkgPath) tsPkgBytes = bytes;
      return [path, hash(bytes)];
    })),
    statRecords(root, compilerFiles),
    rustCompilerIdentity(root, cachedRust),
    readFile(fileURLToPath(import.meta.url)),
  ]);
  const version = JSON.parse(tsPkgBytes.toString('utf8')).version;
  let compilerHash;
  if (cachedCompiler && cachedCompiler.version === version && typeof cachedCompiler.hash === 'string'
    && equalTuples(compilerStats, cachedCompiler.stats)) {
    compilerHash = cachedCompiler.hash;
  } else {
    const compilerRecords = await Promise.all(compilerFiles.map(async (path) => [path, hash(await readFile(join(root, path)))]));
    compilerHash = hash(JSON.stringify(compilerRecords));
  }
  const builder = hash(builderBytes);
  return {
    sources,
    compiler: { version, hash: compilerHash, stats: compilerStats },
    rust,
    inputHash: hash(JSON.stringify({
      schema: 3,
      builder,
      node: process.version,
      typescript: version,
      compilerHash,
      rust: rust.version,
      rustFlags: rust.flags,
      records,
    })),
  };
}

async function outputIdentity(root, sources, cachedOutputs, cachedOutputStats) {
  const expected = sources.filter((p) => !p.endsWith('.d.ts')).flatMap((p) => {
    const stem = p.replace('/src/', '/dist/').slice(0, -3);
    return [`${stem}.js`, `${stem}.d.ts`];
  }).concat(custodyBinaryOutput).sort();
  const actual = (await Promise.all(packages.map((name) => filesUnder(root, `packages/${name}/dist`)))).flat().sort();
  if (!equalStringLists(expected, actual)) return null;
  const stats = await statRecords(root, actual);
  const binIndex = actual.indexOf(custodyBinaryOutput);
  const binMode = binIndex >= 0 ? BigInt(stats[binIndex][5]) : 0n;
  if ((binMode & 0o111n) === 0n) return null;
  if (
    Array.isArray(cachedOutputs)
    && cachedOutputs.length === actual.length
    && cachedOutputs.every((item, i) => Array.isArray(item) && item.length === 2 && item[0] === actual[i] && typeof item[1] === 'string')
    && cachedOutputStats
    && equalTuples(stats, cachedOutputStats)
  ) {
    return { outputs: cachedOutputs, outputStats: stats };
  }
  const outputs = await Promise.all(actual.map(async (path) => [path, hash(await readFile(join(root, path)))]));
  return { outputs, outputStats: stats };
}

export async function buildRuntime(root, { force = false } = {}) {
  root = resolve(root);
  const stamp = join(root, '.build/runtime-build.json');
  let cached;
  if (!force) {
    try { cached = JSON.parse(await readFile(stamp, 'utf8')); } catch (error) { if (error.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error; }
  }
  const before = await inputs(root, cached?.compiler, cached?.rust);
  if (!force && cached?.inputHash === before.inputHash) {
    const identity = await outputIdentity(root, before.sources, cached.outputs, cached.outputStats);
    if (identity && equalTuples(identity.outputs, cached.outputs)) {
      return { status: 'cached', inputHash: before.inputHash };
    }
  }
  await Promise.all([
    rm(stamp, { force: true }),
    ...packages.map((name) => rm(join(root, 'packages', name, 'dist'), { recursive: true, force: true })),
  ]);
  const compiler = join(root, 'node_modules/typescript/bin/tsc');
  const rustTargetDir = join(root, '.build/rust-target');
  const controller = new AbortController();
  let firstError;
  const runStep = (command, args, options) => runTool(command, args, { ...options, signal: controller.signal })
    .catch((err) => { firstError ??= err; controller.abort(); throw err; });
  await Promise.allSettled([
    runStep(
      process.execPath,
      [compiler, '-b', ...packages.map((name) => `packages/${name}/tsconfig.build.json`), '--force'],
      { cwd: root, stdio: 'inherit' },
    ),
    runStep(
      'cargo',
      ['build', '--manifest-path', join(root, rustCustodyManifest), '--release', '--locked', '--bin', rustCustodyBinName],
      { cwd: root, stdio: 'inherit', env: { ...process.env, CARGO_TARGET_DIR: rustTargetDir } },
    ),
  ]);
  if (firstError) throw firstError;
  const stagedBinary = join(root, custodyBinaryOutput);
  await mkdir(dirname(stagedBinary), { recursive: true });
  await copyFile(join(rustTargetDir, 'release', rustCustodyBinName), stagedBinary);
  await chmod(stagedBinary, 0o755);
  const [after, identity] = await Promise.all([
    inputs(root, before.compiler, before.rust),
    outputIdentity(root, before.sources),
  ]);
  if (before.inputHash !== after.inputHash) throw new Error('Runtime build inputs changed during compilation');
  if (!identity) throw new Error('Runtime build produced unexpected outputs');
  await mkdir(join(root, '.build'), { recursive: true });
  const temporary = `${stamp}.${process.pid}.tmp`;
  try {
    await writeFile(temporary, JSON.stringify({
      inputHash: after.inputHash,
      outputs: identity.outputs,
      outputStats: identity.outputStats,
      compiler: after.compiler,
      rust: after.rust,
    }) + '\n');
    await rename(temporary, stamp);
  } finally { await rm(temporary, { force: true }); }
  return { status: 'built', inputHash: after.inputHash };
}

if (process.argv[1] && existsSync(process.argv[1]) && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.slice(2).some((arg) => arg !== '--force')) throw new Error('Usage: build_runtime.mjs [--force]');
  const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
  const result = await buildRuntime(root, { force: process.argv.includes('--force') });
  console.log(`Runtime ${result.status}: ${result.inputHash}`);
}
