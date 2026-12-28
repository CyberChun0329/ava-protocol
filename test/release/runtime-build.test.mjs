import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { chmod, mkdir, readFile, rm, stat, symlink, utimes, writeFile } from 'node:fs/promises';
import { availableParallelism } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import {
  buildRuntime,
  buildRuntimeUnlocked,
  custodyBinaryOutput,
  publishBinaryAtomic,
  withBuildLock,
} from '../../scripts/build_runtime.mjs';
import {
  createTempDir,
  execCommand,
  fixture,
  getRustToolchainInfo,
  installFixtureScripts,
  patchStatRow,
  repo,
} from './helpers/runtime-build-helpers.mjs';

describe('runtime build', { concurrency: Math.min(4, availableParallelism()) }, () => {
  test('builds once and reuses verified outputs', async (t) => {
    const root = await fixture(t);
    await writeFile(join(root, 'packages/ava-sdk/src/types.d.ts'), 'export type Example = string;\n');
    const start = performance.now();
    const first = await buildRuntime(root);
    const builtMs = performance.now() - start;
    assert.equal(first.status, 'built');
    const cachedStart = performance.now();
    assert.equal((await buildRuntime(root)).status, 'cached');
    t.diagnostic(`fixture built ${builtMs.toFixed(1)} ms; cache hit ${(performance.now() - cachedStart).toFixed(1)} ms`);
    assert.match(await readFile(join(root, 'packages/ava-sdk/dist/index.js'), 'utf8'), /value = 1/);
  });

  test('rebuilds after input changes and repairs missing, altered, or retired outputs', async (t) => {
    const root = await fixture(t);
    const source = join(root, 'packages/ava-sdk/src/index.ts');
    const output = join(root, 'packages/ava-sdk/dist/index.js');
    await buildRuntime(root);
    await writeFile(source, 'export const value: number = 2;\n');
    assert.equal((await buildRuntime(root)).status, 'built');
    assert.match(await readFile(output, 'utf8'), /value = 2/);
    await writeFile(join(root, 'packages/ava-sdk/tsconfig.build.json'), (await readFile(join(root, 'packages/ava-sdk/tsconfig.build.json'), 'utf8')) + '\n');
    assert.equal((await buildRuntime(root)).status, 'built');
    await rm(output);
    assert.equal((await buildRuntime(root)).status, 'built');
    await writeFile(output, 'tampered');
    assert.equal((await buildRuntime(root)).status, 'built');
    assert.match(await readFile(output, 'utf8'), /value = 2/);
    await writeFile(join(root, 'packages/ava-sdk/src/retired.ts'), 'export const retired = true;\n');
    await buildRuntime(root);
    await rm(join(root, 'packages/ava-sdk/src/retired.ts'));
    assert.equal((await buildRuntime(root)).status, 'built');
    await assert.rejects(readFile(join(root, 'packages/ava-sdk/dist/retired.js')), { code: 'ENOENT' });
    await writeFile(join(root, 'packages/ava-sdk/dist/extra.js'), 'extra');
    assert.equal((await buildRuntime(root)).status, 'built');
    await assert.rejects(readFile(join(root, 'packages/ava-sdk/dist/extra.js')), { code: 'ENOENT' });
  });

  test('failed compilation is not cached and valid source can be rebuilt', async (t) => {
    const root = await fixture(t);
    const source = join(root, 'packages/ava-sdk/src/index.ts');
    await buildRuntime(root);
    await writeFile(source, 'export const value: number = "bad";\n');
    await assert.rejects(buildRuntime(root), /Runtime build failed/);
    await assert.rejects(readFile(join(root, '.build/runtime-build.json')), { code: 'ENOENT' });
    await writeFile(source, 'export const value: number = 1;\n');
    assert.equal((await buildRuntime(root)).status, 'built');
    assert.equal((await buildRuntime(root)).status, 'cached');
  });

  test('CLI uses its own root and supports force', async (t) => {
    const root = await fixture(t);
    const script = await installFixtureScripts(root);
    const run = (...args) => execCommand(process.execPath, [script, ...args]);
    const first = await run();
    assert.equal(first.status, 0, first.stderr);
    assert.match(first.stdout, /Runtime built:/);
    assert.match((await run()).stdout, /Runtime cached:/);
    const forced = await run('--force');
    assert.equal(forced.status, 0);
    assert.match(forced.stdout, /Runtime built:/);
    await writeFile(script, (await readFile(script, 'utf8')) + '\n// changed build tool\n');
    assert.match((await run()).stdout, /Runtime built:/);
    const imported = await execCommand(process.execPath, ['--input-type=module', '-'], {
      input: `import { buildRuntime, rustCustodyManifest, custodyBinaryOutput } from ${JSON.stringify(new URL('../../scripts/build_runtime.mjs', import.meta.url).href)}; console.log(typeof buildRuntime, rustCustodyManifest, custodyBinaryOutput);`,
      cwd: repo,
    });
    assert.equal(imported.status, 0, imported.stderr);
    assert.match(imported.stdout, /function rust\/ava-custody\/Cargo\.toml packages\/ava-service\/dist\/bin\/ava-custody/);
  });

  test('same-version compiler changes invalidate the cache and missing compiler recovery rebuilds', async (t) => {
    const root = await fixture(t, true);
    await buildRuntime(root);
    const entry = join(root, 'node_modules/typescript/bin/tsc');
    await writeFile(entry, (await readFile(entry, 'utf8')) + '\n// same-version compiler change\n');
    assert.equal((await buildRuntime(root)).status, 'built');
    const compiler = join(root, 'node_modules/typescript/lib/_tsc.js');
    const original = await readFile(compiler);
    await rm(compiler);
    await assert.rejects(buildRuntime(root), /Runtime build failed/);
    await assert.rejects(readFile(join(root, '.build/runtime-build.json')), { code: 'ENOENT' });
    await writeFile(compiler, original);
    assert.equal((await buildRuntime(root)).status, 'built');
    assert.equal((await buildRuntime(root)).status, 'cached');
  });

  test('Rust custody crate sources invalidate cache and missing, tampered, or non-executable binary outputs are repaired', async (t) => {
    const root = await fixture(t);
    const rustSource = join(root, 'rust/ava-custody/src/bin/ava-custody.rs');
    const binaryPath = join(root, custodyBinaryOutput);

    await buildRuntime(root);
    const initialRun = await execCommand(binaryPath, []);
    assert.equal(initialRun.status, 0, initialRun.stderr);
    assert.equal(initialRun.stdout.trim(), 'ok');
    assert.equal((await stat(binaryPath)).mode & 0o777, 0o755);

    await writeFile(rustSource, 'fn main() {\n    println!("updated");\n}\n');
    assert.equal((await buildRuntime(root)).status, 'built');
    const updatedRun = await execCommand(binaryPath, []);
    assert.equal(updatedRun.status, 0, updatedRun.stderr);
    assert.equal(updatedRun.stdout.trim(), 'updated');

    await writeFile(binaryPath, 'tampered');
    assert.equal((await buildRuntime(root)).status, 'built');
    const repairedRun = await execCommand(binaryPath, []);
    assert.equal(repairedRun.status, 0, repairedRun.stderr);
    assert.equal(repairedRun.stdout.trim(), 'updated');

    await chmod(binaryPath, 0o644);
    assert.equal((await buildRuntime(root)).status, 'built');
    assert.equal((await stat(binaryPath)).mode & 0o777, 0o755);

    await rm(binaryPath);
    assert.equal((await buildRuntime(root)).status, 'built');
    assert.equal((await execCommand(binaryPath, [])).stdout.trim(), 'updated');
    assert.equal((await buildRuntime(root)).status, 'cached');
  });

  test('TS-only and Rust-only edits rebuild only their own domain and broken symlinks or concurrent builds recover cleanly', async (t) => {
    const root = await fixture(t);
    const tsSource = join(root, 'packages/ava-sdk/src/index.ts');
    const tsOutput = join(root, 'packages/ava-sdk/dist/index.js');
    const rustSource = join(root, 'rust/ava-custody/src/bin/ava-custody.rs');
    const binaryPath = join(root, custodyBinaryOutput);

    // Concurrent cold builds serialize via lockfile without corrupting dist/.
    const [r1, r2] = await Promise.all([buildRuntime(root), buildRuntime(root)]);
    assert.deepEqual([r1.status, r2.status].sort(), ['built', 'cached']);
    assert.equal(r1.inputHash, r2.inputHash);

    // TS-only edit preserves the compiled Rust binary inode & mtime.
    const binBeforeTs = await stat(binaryPath, { bigint: true });
    await writeFile(tsSource, 'export const value: number = 42;\n');
    assert.equal((await buildRuntime(root)).status, 'built');
    const binAfterTs = await stat(binaryPath, { bigint: true });
    assert.equal(binAfterTs.ino, binBeforeTs.ino);
    assert.equal(binAfterTs.mtimeNs, binBeforeTs.mtimeNs);
    assert.match(await readFile(tsOutput, 'utf8'), /value = 42/);

    // Rust-only edit preserves TS dist outputs without wiping or invoking tsc.
    const tsBeforeRust = await stat(tsOutput, { bigint: true });
    await writeFile(rustSource, 'fn main() {\n    println!("rust-only");\n}\n');
    assert.equal((await buildRuntime(root)).status, 'built');
    const tsAfterRust = await stat(tsOutput, { bigint: true });
    assert.equal(tsAfterRust.ino, tsBeforeRust.ino);
    assert.equal(tsAfterRust.mtimeNs, tsBeforeRust.mtimeNs);
    assert.equal((await execCommand(binaryPath, [])).stdout.trim(), 'rust-only');

    // Broken symlinks in src (non-TS) and dist do not crash buildRuntime and dist is repaired.
    await symlink(join(root, 'does-not-exist'), join(root, 'packages/ava-sdk/src/dangling.txt'));
    await symlink(join(root, 'does-not-exist'), join(root, 'packages/ava-sdk/dist/dangling.js'));
    assert.equal((await buildRuntime(root)).status, 'built');
    await assert.rejects(stat(join(root, 'packages/ava-sdk/dist/dangling.js')), { code: 'ENOENT' });
    assert.equal((await buildRuntime(root)).status, 'cached');
  });

  test('withBuildLock recovers stale locks and verifies (dev, ino) ownership before unlinking', async (t) => {
    const root = await createTempDir(t, 'ava-lock-test-');
    const lockPath = join(root, '.build/runtime-build.lock');
    await mkdir(join(root, '.build'), { recursive: true });

    // Stale lock with a non-existent PID is cleared and replaced cleanly.
    await writeFile(lockPath, JSON.stringify({ pid: 999_999_999, startedAt: 0 }) + '\n');
    await withBuildLock(root, async () => {
      const content = JSON.parse(await readFile(lockPath, 'utf8'));
      assert.equal(content.pid, process.pid);
    });
    await assert.rejects(stat(lockPath), { code: 'ENOENT' });

    const failure = new Error('build failed');
    await assert.rejects(withBuildLock(root, async () => { throw failure; }), error => error === failure);
    await assert.rejects(stat(lockPath), { code: 'ENOENT' });

    // A replacement must have its own inode and survive the original owner's cleanup.
    let replacementIno;
    await withBuildLock(root, async () => {
      const original = await stat(lockPath);
      await rm(lockPath);
      await writeFile(lockPath, JSON.stringify({ pid: process.pid, startedAt: Date.now(), foreign: true }) + '\n');
      replacementIno = (await stat(lockPath)).ino;
      assert.notEqual(replacementIno, original.ino);
    });
    assert.equal((await stat(lockPath)).ino, replacementIno);
    assert.equal(JSON.parse(await readFile(lockPath, 'utf8')).foreign, true);
  });

  test('buildRuntimeUnlocked works under withBuildLock and Rust env/cargo config changes invalidate only Rust', async (t) => {
    const root = await fixture(t);
    const script = await installFixtureScripts(root);
    const tsOutput = join(root, 'packages/ava-sdk/dist/index.js');
    const wrapper = join(root, 'rustc-wrapper.sh');
    await writeFile(wrapper, '#!/bin/sh\nexec "$@"\n');
    await chmod(wrapper, 0o755);

    const first = await withBuildLock(root, () => buildRuntimeUnlocked(root));
    assert.equal(first.status, 'built');
    const tsStatBefore = await stat(tsOutput, { bigint: true });

    const runWithEnv = async (extraEnv) => {
      const res = await execCommand(process.execPath, [script], { env: { ...process.env, ...extraEnv } });
      assert.equal(res.status, 0, res.stderr);
      return res.stdout;
    };

    assert.match(await runWithEnv({ CARGO_BUILD_RUSTFLAGS: '-C debuginfo=0' }), /Runtime built:/);
    assert.equal((await stat(tsOutput, { bigint: true })).ino, tsStatBefore.ino);

    assert.match(await runWithEnv({ CARGO_BUILD_RUSTFLAGS: '-C debuginfo=0', RUSTC_WRAPPER: wrapper }), /Runtime built:/);
    assert.equal((await stat(tsOutput, { bigint: true })).ino, tsStatBefore.ino);

    assert.match(
      await runWithEnv({ CARGO_BUILD_RUSTFLAGS: '-C debuginfo=0', RUSTC_WRAPPER: wrapper, RUSTC_WORKSPACE_WRAPPER: wrapper }),
      /Runtime built:/,
    );
    assert.equal((await stat(tsOutput, { bigint: true })).ino, tsStatBefore.ino);

    await mkdir(join(root, '.cargo'), { recursive: true });
    await writeFile(join(root, '.cargo/config.toml'), '[term]\nquiet = true\n');
    assert.match(
      await runWithEnv({ CARGO_BUILD_RUSTFLAGS: '-C debuginfo=0', RUSTC_WRAPPER: wrapper, RUSTC_WORKSPACE_WRAPPER: wrapper }),
      /Runtime built:/,
    );
    assert.equal((await stat(tsOutput, { bigint: true })).ino, tsStatBefore.ino);
    assert.match(
      await runWithEnv({ CARGO_BUILD_RUSTFLAGS: '-C debuginfo=0', RUSTC_WRAPPER: wrapper, RUSTC_WORKSPACE_WRAPPER: wrapper }),
      /Runtime cached:/,
    );
  });

  test('resolveExecutable skips ELOOP rustc symlinks on PATH', async (t) => {
    const root = await fixture(t);
    const script = await installFixtureScripts(root);
    const eloopDir = join(root, 'eloop-bin');
    await mkdir(eloopDir, { recursive: true });
    const badRustc = join(eloopDir, 'rustc');
    await symlink(badRustc, badRustc);
    const res = await execCommand(process.execPath, [script], {
      env: { ...process.env, PATH: `${eloopDir}${delimiter}${process.env.PATH ?? ''}` },
    });
    assert.equal(res.status, 0, res.stderr);
    assert.match(res.stdout, /Runtime built:/);
  });

  test('root package.json hashes only runtime/build-relevant fields', async (t) => {
    const root = await fixture(t);
    const pkgPath = join(root, 'package.json');
    const binaryPath = join(root, custodyBinaryOutput);
    assert.equal((await buildRuntime(root)).status, 'built');
    const binBefore = await stat(binaryPath, { bigint: true });

    const pkg = JSON.parse(await readFile(pkgPath, 'utf8'));
    pkg.scripts = { ...(pkg.scripts ?? {}), unrelated: 'echo hi' };
    await writeFile(pkgPath, JSON.stringify(pkg, null, 2) + '\n');
    assert.equal((await buildRuntime(root)).status, 'cached');

    pkg.engines = { ...(pkg.engines ?? {}), node: '>=24.0.1' };
    await writeFile(pkgPath, JSON.stringify(pkg, null, 2) + '\n');
    assert.equal((await buildRuntime(root)).status, 'built');
    const binAfter = await stat(binaryPath, { bigint: true });
    assert.equal(binAfter.ino, binBefore.ino);
    assert.equal(binAfter.mtimeNs, binBefore.mtimeNs);
  });

  test('CLI SIGTERM restores preserved custody binary and removes build lock', async (t) => {
    const root = await fixture(t, true);
    const script = await installFixtureScripts(root);

    assert.equal((await buildRuntime(root)).status, 'built');
    const binaryPath = join(root, custodyBinaryOutput);
    const lockPath = join(root, '.build/runtime-build.lock');
    const readyPath = join(root, '.build/tsc-ready.txt');

    // Trigger a TS-only rebuild (so Rust binary is renamed to .build/ava-custody.keep.<pid>).
    await writeFile(
      join(root, 'node_modules/typescript/bin/tsc'),
      `#!/usr/bin/env node\nconst fs = require('node:fs');\nprocess.on('SIGTERM', () => process.exit(143));\nfs.writeFileSync(${JSON.stringify(readyPath)}, String(process.pid));\nsetInterval(() => {}, 1000);\n`,
    );
    await writeFile(join(root, 'packages/ava-sdk/src/index.ts'), 'export const value: number = 9;\n');

    const child = spawn(process.execPath, [script], { cwd: root, stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '';
    child.stdout.on('data', (c) => { output += c; });
    child.stderr.on('data', (c) => { output += c; });
    let started = false;
    for (let i = 0; i < 200; i += 1) {
      if (await stat(readyPath).then(() => true, () => false)) {
        started = true;
        break;
      }
      if (child.exitCode !== null) throw new Error(`build_runtime exited early: ${output}`);
      await new Promise((r) => setTimeout(r, 15));
    }
    assert.equal(started, true, 'stub tsc must start before SIGTERM');
    const keepPath = join(root, `.build/ava-custody.keep.${child.pid}`);
    assert.equal(await stat(keepPath).then(() => true, () => false), true, 'custody binary must be preserved during TS rebuild');

    const exited = once(child, 'exit');
    child.kill('SIGTERM');
    const [code] = await exited;
    assert.equal(code, 143, output);
    await assert.rejects(stat(lockPath), { code: 'ENOENT' });
    await assert.rejects(stat(keepPath), { code: 'ENOENT' });
    assert.equal((await stat(binaryPath)).isFile(), true);
  });

  test('buildRuntime restores preserved custody binary if dist cleanup fails right after moving it', async (t) => {
    if (process.getuid?.() === 0) return;
    const root = await fixture(t);
    const binaryPath = join(root, custodyBinaryOutput);
    const sdkDist = join(root, 'packages/ava-sdk/dist');
    assert.equal((await buildRuntime(root)).status, 'built');
    const binBefore = await stat(binaryPath, { bigint: true });

    // Trigger a TS-only rebuild so ava-custody is moved to .build/ava-custody.keep.<pid> before dist/ removal.
    await writeFile(join(root, 'packages/ava-sdk/src/index.ts'), 'export const value: number = 7;\n');
    await chmod(sdkDist, 0o555);
    try {
      await assert.rejects(buildRuntime(root), (error) => error?.code === 'EACCES' || error?.code === 'EPERM');
    } finally {
      await chmod(sdkDist, 0o755);
    }

    const keepPath = join(root, `.build/ava-custody.keep.${process.pid}`);
    await assert.rejects(stat(keepPath), { code: 'ENOENT' });
    const binAfter = await stat(binaryPath, { bigint: true });
    assert.equal(binAfter.ino, binBefore.ino);
    assert.equal(binAfter.mtimeNs, binBefore.mtimeNs);
    assert.equal((await buildRuntime(root)).status, 'built');
  });

  test('warm stat-only fast path persists input stats, stays backwards-compatible, and keeps Cargo env stripped', async (t) => {
    const root = await fixture(t);
    const stampPath = join(root, '.build/runtime-build.json');
    assert.equal((await buildRuntime(root)).status, 'built');
    const stamp = JSON.parse(await readFile(stampPath, 'utf8'));
    assert.equal(stamp.node, process.version);
    assert.equal(typeof stamp.tsSchema, 'number');
    assert.equal(typeof stamp.builder, 'string');
    assert.equal(typeof stamp.wrapperHash, 'string');
    assert.equal(typeof stamp.rustMetaHash, 'string');
    assert.ok(Array.isArray(stamp.tsStats) && stamp.tsStats.length > 0);
    assert.ok(Array.isArray(stamp.rustStats) && stamp.rustStats.length > 0);
    assert.ok(Array.isArray(stamp.builderStat) && stamp.builderStat.length === 2);
    assert.equal(stamp.rust.cargoBuildEnv, undefined);
    assert.equal(stamp.rust.buildConfig, undefined);

    // Warm hit reuses the persisted stat-only metadata without rebuilding.
    assert.equal((await buildRuntime(root)).status, 'cached');

    // Removing the new stat-only fields simulates an older stamp and still resolves to a cache hit.
    const legacyStamp = { ...stamp };
    delete legacyStamp.tsStats;
    delete legacyStamp.rustStats;
    delete legacyStamp.builderStat;
    delete legacyStamp.builder;
    delete legacyStamp.wrapperHash;
    delete legacyStamp.rustMetaHash;
    delete legacyStamp.tsSchema;
    delete legacyStamp.node;
    await writeFile(stampPath, JSON.stringify(legacyStamp) + '\n');
    assert.equal((await buildRuntime(root)).status, 'cached');

    // Racy-clean guard: if a same-size in-place edit lands inside the stamp's timestamp tick
    // (mtimeNs/ctimeNs >= stamp's mtimeNs/ctimeNs), buildRuntime must fall back to content hashing
    // and rebuild rather than trusting equal stat tuples.
    const tsSource = join(root, 'packages/ava-sdk/src/index.ts');
    const tsDist = join(root, 'packages/ava-sdk/dist/index.js');
    const rustSource = join(root, 'rust/ava-custody/src/bin/ava-custody.rs');
    const rustBin = join(root, custodyBinaryOutput);

    // 1. Same-size TS in-place edit with matching stat tuple at racy timestamp.
    await writeFile(tsSource, 'export const value: number = 2;\n');
    const tsEditedStat = await stat(tsSource, { bigint: true });
    await writeFile(
      stampPath,
      JSON.stringify({ ...stamp, tsStats: patchStatRow(stamp.tsStats, 'packages/ava-sdk/src/index.ts', tsEditedStat) }) + '\n',
    );
    const tsSec = Number(tsEditedStat.mtimeNs / 1_000_000_000n);
    await utimes(stampPath, tsSec, tsSec);
    assert.equal((await buildRuntime(root)).status, 'built');
    assert.match(await readFile(tsDist, 'utf8'), /value = 2/);

    // 2. Metadata guard invalidation (tsSchema, node, rustMetaHash) bypasses stat-only reuse even with matching tuples.
    const afterTsStamp = JSON.parse(await readFile(stampPath, 'utf8'));
    for (const [label, patch, edit] of [
      ['tsSchema', { tsSchema: afterTsStamp.tsSchema + 1 }, async () => {
        await writeFile(tsSource, 'export const value: number = 3;\n');
        const info = await stat(tsSource, { bigint: true });
        return { tsStats: patchStatRow(afterTsStamp.tsStats, 'packages/ava-sdk/src/index.ts', info) };
      }],
      ['node', { node: 'v0.0.0' }, async () => {
        await writeFile(tsSource, 'export const value: number = 4;\n');
        const cur = JSON.parse(await readFile(stampPath, 'utf8'));
        const info = await stat(tsSource, { bigint: true });
        return { tsStats: patchStatRow(cur.tsStats, 'packages/ava-sdk/src/index.ts', info) };
      }],
      ['rustMetaHash', { rustMetaHash: '0'.repeat(64) }, async () => {
        await writeFile(rustSource, 'fn main() {\n    println!("r2");\n}\n');
        const cur = JSON.parse(await readFile(stampPath, 'utf8'));
        const info = await stat(rustSource, { bigint: true });
        return { rustStats: patchStatRow(cur.rustStats, 'rust/ava-custody/src/bin/ava-custody.rs', info) };
      }],
    ]) {
      const curStamp = JSON.parse(await readFile(stampPath, 'utf8'));
      const statPatch = await edit();
      await writeFile(stampPath, JSON.stringify({ ...curStamp, ...patch, ...statPatch }) + '\n');
      assert.equal((await buildRuntime(root)).status, 'built', `${label} mismatch must bypass stat-only cache`);
    }
    assert.match(await readFile(tsDist, 'utf8'), /value = 4/);
    assert.equal((await execCommand(rustBin, [])).stdout.trim(), 'r2');
  });

  test('tsOnly builds without cargo/rustc, preserves existing ava-custody, and skips tsc on subsequent full build', async (t) => {
    const root = await fixture(t);
    const script = await installFixtureScripts(root);

    const tsSource = join(root, 'packages/ava-sdk/src/index.ts');
    const tsDist = join(root, 'packages/ava-sdk/dist/index.js');
    const rustBin = join(root, custodyBinaryOutput);

    // 1. Cold --ts-only CLI succeeds with empty PATH (no cargo/rustc available) and caches cleanly.
    const coldTs = await execCommand(process.execPath, [script, '--ts-only'], { env: { ...process.env, PATH: '' } });
    assert.equal(coldTs.status, 0, coldTs.stderr);
    assert.match(coldTs.stdout, /Runtime built:/);
    await assert.rejects(stat(rustBin), { code: 'ENOENT' });

    const cachedTs = await execCommand(process.execPath, [script, '--ts-only'], { env: { ...process.env, PATH: '' } });
    assert.equal(cachedTs.status, 0, cachedTs.stderr);
    assert.match(cachedTs.stdout, /Runtime cached:/);

    // 2. Subsequent full build compiles Rust only and keeps TS dist inode/mtime intact.
    const tsStatBeforeFull = await stat(tsDist, { bigint: true });
    assert.equal((await buildRuntime(root)).status, 'built');
    const tsStatAfterFull = await stat(tsDist, { bigint: true });
    assert.equal(tsStatAfterFull.ino, tsStatBeforeFull.ino);
    assert.equal(tsStatAfterFull.mtimeNs, tsStatBeforeFull.mtimeNs);
    assert.equal((await execCommand(rustBin, [])).status, 0);

    // 3. TS edit rebuilt with --ts-only preserves ava-custody and keeps the next full build cached.
    const binBeforeTsOnly = await stat(rustBin, { bigint: true });
    await writeFile(tsSource, 'export const value: number = 99;\n');
    const rebuildTsOnly = await execCommand(process.execPath, [script, '--ts-only'], { env: { ...process.env, PATH: '' } });
    assert.equal(rebuildTsOnly.status, 0, rebuildTsOnly.stderr);
    assert.match(rebuildTsOnly.stdout, /Runtime built:/);
    const binAfterTsOnly = await stat(rustBin, { bigint: true });
    assert.equal(binAfterTsOnly.ino, binBeforeTsOnly.ino);
    assert.equal(binAfterTsOnly.mtimeNs, binBeforeTsOnly.mtimeNs);
    assert.match(await readFile(tsDist, 'utf8'), /value = 99/);
    assert.equal((await buildRuntime(root)).status, 'cached');
  });

  test('Rust wrapper-state prep failure rejects before spawning detached tsc', async (t) => {
    const root = await fixture(t, true);
    const wrapperStatePath = join(root, '.build/rust-target/.ava-wrapper-state.json');
    const tscMarker = join(root, '.build/tsc-spawned.txt');
    await mkdir(wrapperStatePath, { recursive: true });
    await writeFile(
      join(root, 'node_modules/typescript/bin/tsc'),
      `#!/usr/bin/env node\nrequire('node:fs').writeFileSync(${JSON.stringify(tscMarker)}, 'spawned');\n`,
    );

    await assert.rejects(buildRuntime(root), (error) => error?.code === 'EISDIR');
    await assert.rejects(stat(tscMarker), { code: 'ENOENT' });
  });

  test('CARGO_PROFILE_RELEASE_*, CARGO_TARGET_*_LINKER, RUSTC_BOOTSTRAP, CARGO_BUILD_TARGET, and ancestor rust-toolchain* invalidate only Rust', async (t) => {
    const root = await fixture(t, false, { nested: true });
    const script = await installFixtureScripts(root);

    const tsOutput = join(root, 'packages/ava-sdk/dist/index.js');
    const binaryPath = join(root, custodyBinaryOutput);
    const stampPath = join(root, '.build/runtime-build.json');
    const { hostTriple, sysrootDir } = await getRustToolchainInfo();

    const cleanEnv = (extraEnv = {}) => {
      const env = { ...process.env };
      for (const key of Object.keys(env)) {
        if (
          /^CARGO_PROFILE_RELEASE_/.test(key)
          || /^CARGO_TARGET_.*_LINKER$/.test(key)
          || key === 'CARGO_BUILD_TARGET'
          || key === 'RUSTC_BOOTSTRAP'
        ) {
          delete env[key];
        }
      }
      return { ...env, ...extraEnv };
    };
    const runWithEnv = async (extraEnv = {}) => {
      const res = await execCommand(process.execPath, [script], { env: cleanEnv(extraEnv) });
      assert.equal(res.status, 0, res.stderr);
      return res.stdout;
    };

    assert.match(await runWithEnv(), /Runtime built:/);
    const tsBefore = await stat(tsOutput, { bigint: true });
    const initialStamp = JSON.parse(await readFile(stampPath, 'utf8'));
    const parentToolchainToml = join(dirname(root), 'rust-toolchain.toml');
    const parentToolchainLegacy = join(dirname(root), 'rust-toolchain');
    assert.ok(
      initialStamp.rust.stats.some(([p]) => p === parentToolchainToml),
      'ancestor rust-toolchain.toml must be tracked in rust.stats',
    );
    assert.ok(
      initialStamp.rust.stats.some(([p]) => p === parentToolchainLegacy),
      'ancestor rust-toolchain must be tracked in rust.stats',
    );

    assert.match(await runWithEnv({ CARGO_PROFILE_RELEASE_DEBUG: 'true' }), /Runtime built:/);
    assert.equal((await stat(tsOutput, { bigint: true })).ino, tsBefore.ino);
    assert.match(await runWithEnv({ CARGO_PROFILE_RELEASE_DEBUG: 'true' }), /Runtime cached:/);

    assert.match(await runWithEnv({ CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_LINKER: '/usr/bin/false' }), /Runtime built:/);
    assert.equal((await stat(tsOutput, { bigint: true })).ino, tsBefore.ino);

    assert.match(await runWithEnv({ RUSTC_BOOTSTRAP: '1' }), /Runtime built:/);
    assert.equal((await stat(tsOutput, { bigint: true })).ino, tsBefore.ino);
    assert.match(await runWithEnv({ RUSTC_BOOTSTRAP: '1' }), /Runtime cached:/);

    assert.match(await runWithEnv({ CARGO_BUILD_TARGET: hostTriple }), /Runtime built:/);
    assert.equal((await stat(tsOutput, { bigint: true })).ino, tsBefore.ino);
    assert.equal((await execCommand(binaryPath, [])).stdout.trim(), 'ok');
    const targetBinPath = join(root, '.build/rust-target', hostTriple, 'release/ava-custody');
    const targetBinBefore = await stat(targetBinPath, { bigint: true });
    assert.equal(targetBinBefore.isFile(), true);
    assert.match(await runWithEnv({ CARGO_BUILD_TARGET: hostTriple }), /Runtime cached:/);

    const stampBeforeBadTarget = await readFile(stampPath, 'utf8');
    const binaryBeforeBadTarget = await stat(binaryPath, { bigint: true });
    for (const badTarget of ['../escape', './custom.json', 'custom.json']) {
      const badTargetRes = await execCommand(process.execPath, [script], { env: cleanEnv({ CARGO_BUILD_TARGET: badTarget }) });
      assert.notEqual(badTargetRes.status, 0, `CARGO_BUILD_TARGET=${badTarget} must fail closed`);
      assert.match(badTargetRes.stderr, /Unsupported CARGO_BUILD_TARGET/);
    }
    assert.equal(await readFile(stampPath, 'utf8'), stampBeforeBadTarget);
    assert.equal((await stat(binaryPath, { bigint: true })).ino, binaryBeforeBadTarget.ino);

    // Verify rust-toolchain.toml overrides in both rust/ava-custody and ancestor directories
    // are probed from rust/ava-custody's cwd (matching Cargo) and invalidate only Rust.
    const realCargo = join(sysrootDir, 'bin', 'cargo');
    const realRustc = join(sysrootDir, 'bin', 'rustc');
    if (await stat(realCargo).then((s) => s.isFile(), () => false)) {
      const directBinDir = join(root, 'direct-rust-bin');
      const crateToolchainToml = join(root, 'rust/ava-custody/rust-toolchain.toml');
      await mkdir(directBinDir, { recursive: true });
      await symlink(realCargo, join(directBinDir, 'cargo'));
      const toolchainProbeRustc = join(directBinDir, 'rustc');
      await writeFile(
        toolchainProbeRustc,
        `#!/bin/sh
if [ "\${1:-}" = "--version" ]; then
  dir="$(pwd)"
  while :; do
    if [ -f "$dir/rust-toolchain.toml" ]; then
      channel="$(tr -d '\\n' < "$dir/rust-toolchain.toml")"
      echo "rustc 1.99.0-$channel"
      exit 0
    fi
    parent="$(dirname "$dir")"
    [ "$parent" = "$dir" ] && break
    dir="$parent"
  done
fi
exec ${JSON.stringify(realRustc)} "$@"
`,
      );
      await chmod(toolchainProbeRustc, 0o755);
      const directPathEnv = { PATH: `${directBinDir}${delimiter}${process.env.PATH ?? ''}`, RUSTC: toolchainProbeRustc };
      assert.match(await runWithEnv(directPathEnv), /Runtime built:/);
      assert.match(await runWithEnv(directPathEnv), /Runtime cached:/);

      await writeFile(crateToolchainToml, 'crate-v1\n');
      assert.match(await runWithEnv(directPathEnv), /Runtime built:/);
      assert.equal((await stat(tsOutput, { bigint: true })).ino, tsBefore.ino);
      assert.match(await runWithEnv(directPathEnv), /Runtime cached:/);

      await writeFile(crateToolchainToml, 'crate-v2\n');
      assert.match(await runWithEnv(directPathEnv), /Runtime built:/);
      assert.equal((await stat(tsOutput, { bigint: true })).ino, tsBefore.ino);
      await rm(crateToolchainToml, { force: true });

      await writeFile(parentToolchainToml, 'ancestor-v1\n');
      assert.match(await runWithEnv(directPathEnv), /Runtime built:/);
      assert.equal((await stat(tsOutput, { bigint: true })).ino, tsBefore.ino);
      await rm(parentToolchainToml, { force: true });
      await rm(directBinDir, { recursive: true, force: true });
    }

    // Switching targets after a wrapper change must still invalidate the other target's stale release dir.
    const wrapperPath = join(root, 'scripts/rustc_remap_wrapper.sh');
    const wrapperStatePath = join(root, '.build/rust-target/.ava-wrapper-state.json');
    const targetOutputKey = `${hostTriple}/release`;
    await writeFile(wrapperPath, `${await readFile(wrapperPath, 'utf8')}\n# cross-target-wrapper-bump\n`);
    assert.match(await runWithEnv(), /Runtime built:/);
    const midWrapperState = JSON.parse(await readFile(wrapperStatePath, 'utf8'));
    assert.equal(midWrapperState.wrapperFingerprint, midWrapperState.byOutputDir.release);
    assert.notEqual(midWrapperState.byOutputDir[targetOutputKey], midWrapperState.byOutputDir.release);
    assert.match(await runWithEnv({ CARGO_BUILD_TARGET: hostTriple }), /Runtime built:/);
    const targetBinAfter = await stat(targetBinPath, { bigint: true });
    assert.notEqual(targetBinAfter.ino, targetBinBefore.ino);
    const finalWrapperState = JSON.parse(await readFile(wrapperStatePath, 'utf8'));
    assert.equal(finalWrapperState.byOutputDir[targetOutputKey], finalWrapperState.byOutputDir.release);
  });

  test('--ts-only omits racy rustStats carryover so same-tick Rust edits are not masked', async (t) => {
    const root = await fixture(t);
    const stampPath = join(root, '.build/runtime-build.json');
    const tsSource = join(root, 'packages/ava-sdk/src/index.ts');
    const rustSource = join(root, 'rust/ava-custody/src/bin/ava-custody.rs');
    const binaryPath = join(root, custodyBinaryOutput);

    assert.equal((await buildRuntime(root)).status, 'built');
    const stamp = JSON.parse(await readFile(stampPath, 'utf8'));

    // Same-size Rust edit matching the stamp's stat tuple at a racy timestamp (mtimeNs >= stamp.mtimeNs).
    await writeFile(rustSource, 'fn main() {\n    println!("no");\n}\n');
    const rustEditedStat = await stat(rustSource, { bigint: true });
    await writeFile(
      stampPath,
      JSON.stringify({ ...stamp, rustStats: patchStatRow(stamp.rustStats, 'rust/ava-custody/src/bin/ava-custody.rs', rustEditedStat) }) + '\n',
    );
    const sec = Number(rustEditedStat.mtimeNs / 1_000_000_000n);
    await utimes(stampPath, sec, sec);

    await writeFile(tsSource, 'export const value: number = 55;\n');
    assert.equal((await buildRuntime(root, { tsOnly: true })).status, 'built');
    const afterTsOnlyStamp = JSON.parse(await readFile(stampPath, 'utf8'));
    assert.equal(afterTsOnlyStamp.rustStats, undefined, '--ts-only must omit rustStats that were not racy-clean against the prior stamp');

    assert.equal((await buildRuntime(root)).status, 'built');
    assert.equal((await execCommand(binaryPath, [])).stdout.trim(), 'no');
  });

  test('failing rustc --print sysroot marks Rust identity cacheable: false and disables cache reuse', async (t) => {
    const root = await fixture(t);
    const script = await installFixtureScripts(root);
    const { realHostRustc } = await getRustToolchainInfo();
    const badSysrootRustc = join(root, 'no-sysroot-rustc.sh');
    await writeFile(
      badSysrootRustc,
      `#!/bin/sh
if [ -z "\${AVA_RUST_REMAP_ARGS:-}" ] && [ "\${1:-}" = "--print" ] && [ "\${2:-}" = "sysroot" ]; then
  exit 1
fi
exec ${JSON.stringify(realHostRustc)} "$@"
`,
    );
    await chmod(badSysrootRustc, 0o755);

    const run = async () => {
      const res = await execCommand(process.execPath, [script], { env: { ...process.env, RUSTC: badSysrootRustc } });
      assert.equal(res.status, 0, res.stderr);
      return res.stdout;
    };
    assert.match(await run(), /Runtime built:/);
    const stamp = JSON.parse(await readFile(join(root, '.build/runtime-build.json'), 'utf8'));
    assert.equal(stamp.rust.sysrootRustc, null);
    assert.equal(stamp.rust.cacheable, false);
    assert.match(await run(), /Runtime built:/);
  });

  test('publishBinaryAtomic stages via unique pid+nonce temp file, chmods before rename, and cleans up on error', async (t) => {
    const root = await createTempDir(t, 'ava-publish-atomic-');
    const src = join(root, 'src-bin');
    const dest = join(root, 'bin/ava-custody');
    const escapedDest = dest.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const tmpRe = new RegExp(`^${escapedDest}\\.${process.pid}\\.[0-9a-f]{12}\\.tmp$`);
    await mkdir(dirname(dest), { recursive: true });
    await writeFile(src, 'new-binary');
    await writeFile(dest, 'old-binary');
    const before = await stat(dest, { bigint: true });

    const ops = [];
    await publishBinaryAtomic(src, dest, {
      copyFileFn: async (from, to) => {
        ops.push(['copy', from, to]);
        await writeFile(to, await readFile(from));
      },
      chmodFn: async (path, mode) => {
        ops.push(['chmod', path, mode]);
        await chmod(path, mode);
      },
      renameFn: async (from, to) => {
        ops.push(['rename', from, to]);
        const { rename } = await import('node:fs/promises');
        await rename(from, to);
      },
      rmFn: async (path, options) => {
        ops.push(['rm', path]);
        await rm(path, options);
      },
    });
    const usedTmp = ops[0]?.[2];
    assert.match(usedTmp, tmpRe);
    assert.deepEqual(ops, [
      ['copy', src, usedTmp],
      ['chmod', usedTmp, 0o755],
      ['rename', usedTmp, dest],
      ['rm', usedTmp],
    ]);
    assert.equal(await readFile(dest, 'utf8'), 'new-binary');
    const after = await stat(dest, { bigint: true });
    assert.notEqual(after.ino, before.ino);
    assert.equal(Number(after.mode) & 0o777, 0o755);
    await assert.rejects(stat(usedTmp), { code: 'ENOENT' });

    await writeFile(dest, 'keep-old');
    const preserved = await stat(dest, { bigint: true });
    let failedTmp = null;
    await assert.rejects(
      () => publishBinaryAtomic(src, dest, {
        copyFileFn: async (from, to) => {
          failedTmp = to;
          await writeFile(to, await readFile(from));
        },
        chmodFn: async () => { throw new Error('chmod boom'); },
      }),
      /chmod boom/,
    );
    assert.match(failedTmp, tmpRe);
    assert.notEqual(failedTmp, usedTmp);
    assert.equal(await readFile(dest, 'utf8'), 'keep-old');
    assert.equal((await stat(dest, { bigint: true })).ino, preserved.ino);
    await assert.rejects(stat(failedTmp), { code: 'ENOENT' });
  });
});
