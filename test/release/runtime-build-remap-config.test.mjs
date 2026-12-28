import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { chmod, mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { availableParallelism, homedir, tmpdir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { rustCustodyManifest } from '../../scripts/build_runtime.mjs';
import {
  createPathRemapFixture,
  execCommand,
  makeFakeRustcScript,
  stripRustEnv,
} from './helpers/runtime-build-helpers.mjs';

describe('runtime build path remapping and Cargo config', { concurrency: Math.min(4, availableParallelism()) }, () => {
  test('default remap, [build].rustflags, [build].rustc-wrapper in-place edits, quoted keys, and ambiguous multiline config', async (t) => {
    const fx = await createPathRemapFixture(t);
    const {
      root,
      cargoConfigPath,
      directEnv,
      cfgWrapLog,
      cfgWrapper,
      oldWrapperText,
      editedWrapperText,
      runBuild,
      assertBinaryClean,
    } = fx;

    // 1. Default build remaps workspace/home paths; warm-cache rebuild stays cached and clean.
    assert.match(await runBuild(), /Runtime built:/);
    await assertBinaryClean('plain:nocfg:nowrap');
    assert.match(await runBuild(), /Runtime cached:/);
    await assertBinaryClean('plain:nocfg:nowrap');

    // 2. Cargo config [build].rustflags, [target.<host>].rustflags, and [build].rustc-wrapper are preserved and invalidate cache.
    await writeFile(cargoConfigPath, '[build]\nrustflags = ["--cfg", "project_cfg_flag"]\n');
    assert.match(await runBuild(), /Runtime built:/);
    await assertBinaryClean('plain:cfg:nowrap');
    assert.match(await runBuild(), /Runtime cached:/);

    // Adding only [build].rustc-wrapper in .cargo/config.toml invalidates the warm cache, runs the wrapper,
    // keeps the binary clean, and reuses the cache on an unchanged warm rebuild.
    await writeFile(cfgWrapper, oldWrapperText);
    await chmod(cfgWrapper, 0o755);
    await writeFile(
      cargoConfigPath,
      `[build]\nrustflags = ["--cfg", "project_cfg_flag"]\nrustc-wrapper = ${JSON.stringify(cfgWrapper)}\n`,
    );
    assert.match(await runBuild(), /Runtime built:/);
    await assertBinaryClean('plain:cfg:wrapped');
    assert.match(await readFile(cfgWrapLog, 'utf8'), /cfg_wrapped/);
    await rm(cfgWrapLog, { force: true });
    assert.match(await runBuild(), /Runtime cached:/);
    await assertBinaryClean('plain:cfg:wrapped');
    await assert.rejects(stat(cfgWrapLog), { code: 'ENOENT' });

    // Editing the configured wrapper script in place (same path, same byte length, unchanged TOML/env/Rust)
    // must invalidate both outer and inner caches and match fresh Cargo; an unchanged rerun hits cache.
    await writeFile(cfgWrapper, editedWrapperText);
    const directRes = await execCommand(
      'cargo',
      ['run', '--locked', '--offline', '--quiet', '--manifest-path', join(root, rustCustodyManifest)],
      { cwd: root, env: directEnv },
    );
    assert.equal(directRes.status, 0, directRes.stderr);
    assert.equal(directRes.stdout.trim().split(':').slice(0, 3).join(':'), 'plain:cfg:nowrap');
    const warmAfterEditOut = await runBuild();
    assert.match(warmAfterEditOut, /Runtime built:/, 'in-place wrapper edit must invalidate outer runtime cache');
    await assertBinaryClean('plain:cfg:nowrap');
    assert.match(await runBuild(), /Runtime cached:/, 'unchanged build after in-place wrapper edit must hit cache');
    await assertBinaryClean('plain:cfg:nowrap');

    // Removing only the outer runtime stamp while keeping .build/rust-target warm and editing the wrapper
    // back in place must also invalidate Cargo release outputs via the inner wrapper fingerprint.
    await rm(join(root, '.build/runtime-build.json'), { force: true });
    await writeFile(cfgWrapper, oldWrapperText);
    assert.match(await runBuild(), /Runtime built:/);
    await assertBinaryClean('plain:cfg:wrapped');
    assert.match(await runBuild(), /Runtime cached:/);

    // Same in-place edit invalidation must work when [build] or rustc-wrapper uses quoted TOML keys.
    await writeFile(
      cargoConfigPath,
      `["build"]\nrustflags = ["--cfg", "project_cfg_flag"]\n"rustc-wrapper" = ${JSON.stringify(cfgWrapper)}\n`,
    );
    assert.match(await runBuild(), /Runtime built:/);
    await assertBinaryClean('plain:cfg:wrapped');
    await writeFile(cfgWrapper, editedWrapperText);
    assert.match(await runBuild(), /Runtime built:/, 'in-place edit of quoted-key configured wrapper must rebuild');
    await assertBinaryClean('plain:cfg:nowrap');

    // Ambiguous multiline wrapper config fails closed (never reports a stale cache hit).
    await writeFile(
      cargoConfigPath,
      `[build]\nrustflags = ["--cfg", "project_cfg_flag"]\nrustc-wrapper = """${cfgWrapper}"""\n`,
    );
    assert.match(await runBuild(), /Runtime built:/);
    assert.match(await runBuild(), /Runtime built:/, 'ambiguous wrapper config must not reuse outer cache');
  });

  test('env RUSTC_WRAPPER, custom env RUSTC, and parent .cargo/config.toml relative wrapper invalidation', async (t) => {
    const fx = await createPathRemapFixture(t);
    const {
      root,
      cargoConfigPath,
      cfgWrapper,
      oldWrapperText,
      editedWrapperText,
      runBuild,
      assertBinaryClean,
    } = fx;

    // Editing an env-selected RUSTC_WRAPPER in place also invalidates both cache layers.
    await writeFile(cargoConfigPath, '[build]\nrustflags = ["--cfg", "project_cfg_flag"]\n');
    await writeFile(cfgWrapper, oldWrapperText);
    await chmod(cfgWrapper, 0o755);
    assert.match(await runBuild({ RUSTC_WRAPPER: cfgWrapper }), /Runtime built:/);
    await assertBinaryClean('plain:cfg:wrapped');
    assert.match(await runBuild({ RUSTC_WRAPPER: cfgWrapper }), /Runtime cached:/);
    await writeFile(cfgWrapper, editedWrapperText);
    assert.match(await runBuild({ RUSTC_WRAPPER: cfgWrapper }), /Runtime built:/, 'in-place edit of env RUSTC_WRAPPER must rebuild');
    await assertBinaryClean('plain:cfg:nowrap');

    // Editing a custom env RUSTC script in place also invalidates both cache layers even when --version is unchanged.
    const customRustcScript = join(root, 'custom-rustc-inline.sh');
    const customRustcV1 = makeFakeRustcScript('wrapper_cfg_flag');
    const customRustcV2 = makeFakeRustcScript('wrapper_changed_flag');
    await writeFile(customRustcScript, customRustcV1);
    await chmod(customRustcScript, 0o755);
    assert.match(await runBuild({ RUSTC: customRustcScript }), /Runtime built:/);
    await assertBinaryClean('plain:cfg:wrapped');
    assert.match(await runBuild({ RUSTC: customRustcScript }), /Runtime cached:/);
    await writeFile(customRustcScript, customRustcV2);
    assert.match(await runBuild({ RUSTC: customRustcScript }), /Runtime built:/, 'in-place edit of custom RUSTC must rebuild');
    await assertBinaryClean('plain:cfg:nowrap');

    // Relative rustc-wrapper in a parent .cargo/config.toml resolves relative to the parent directory (not root),
    // even when a decoy file with the same relative path exists inside root.
    const parentRoot = dirname(root);
    const ancestorCargoDir = join(parentRoot, '.cargo');
    const ancestorWrapName = 'ancestor-wrap.sh';
    const ancestorWrap = join(parentRoot, ancestorWrapName);
    const decoyWrap = join(root, ancestorWrapName);
    await rm(cargoConfigPath, { force: true });
    await mkdir(ancestorCargoDir, { recursive: true });
    await writeFile(ancestorWrap, oldWrapperText);
    await chmod(ancestorWrap, 0o755);
    await writeFile(decoyWrap, '#!/bin/sh\nexit 99\n');
    await chmod(decoyWrap, 0o755);
    await writeFile(
      join(ancestorCargoDir, 'config.toml'),
      `[build]\nrustflags = ["--cfg", "project_cfg_flag"]\nrustc-wrapper = "./${ancestorWrapName}"\n`,
    );
    assert.match(await runBuild(), /Runtime built:/);
    await assertBinaryClean('plain:cfg:wrapped');
    assert.match(await runBuild(), /Runtime cached:/);
    await writeFile(ancestorWrap, editedWrapperText);
    assert.match(await runBuild(), /Runtime built:/, 'in-place edit of parent-config relative wrapper must rebuild');
    await assertBinaryClean('plain:cfg:nowrap');
    await rm(ancestorCargoDir, { recursive: true, force: true });
    await rm(ancestorWrap, { force: true });
    await rm(decoyWrap, { force: true });
  });

  test('legacy .cargo/config takes precedence over .cargo/config.toml across outer and inner caches', async (t) => {
    const fx = await createPathRemapFixture(t);
    const {
      root,
      cargoConfigPath,
      cfgWrapper,
      oldWrapperText,
      editedWrapperText,
      runBuild,
      assertBinaryClean,
    } = fx;

    const legacyConfigPath = join(root, '.cargo/config');
    await writeFile(cfgWrapper, oldWrapperText);
    await chmod(cfgWrapper, 0o755);
    await writeFile(cargoConfigPath, '[term]\nquiet = true\n');
    await writeFile(
      legacyConfigPath,
      `[build]\nrustflags = ["--cfg", "project_cfg_flag"]\nrustc-wrapper = ${JSON.stringify(cfgWrapper)}\n`,
    );
    assert.match(await runBuild(), /Runtime built:/);
    await assertBinaryClean('plain:cfg:wrapped');
    assert.match(await runBuild(), /Runtime cached:/);
    await writeFile(cfgWrapper, editedWrapperText);
    assert.match(await runBuild(), /Runtime built:/, 'in-place edit of legacy .cargo/config wrapper must invalidate outer cache');
    await assertBinaryClean('plain:cfg:nowrap');
    assert.match(await runBuild(), /Runtime cached:/, 'unchanged legacy .cargo/config rerun hits cache');
    await rm(join(root, '.build/runtime-build.json'), { force: true });
    await writeFile(cfgWrapper, oldWrapperText);
    assert.match(await runBuild(), /Runtime built:/);
    await assertBinaryClean('plain:cfg:wrapped');
    await rm(legacyConfigPath, { force: true });
  });

  test('custom CARGO_HOME relative wrapper resolution and synthetic rustc proxy sysroot/bin/rustc invalidation', async (t) => {
    const fx = await createPathRemapFixture(t);
    const {
      root,
      cargoConfigPath,
      realHostRustc,
      oldWrapperText,
      editedWrapperText,
      runBuild,
      assertBinaryClean,
    } = fx;

    // Custom CARGO_HOME outside root and $HOME with relative rustc-wrapper resolves relative to
    // dirname(CARGO_HOME), not CARGO_HOME itself and not root, exercising build-cargo-home remap.
    const customHomeBase = await mkdtemp(join(tmpdir(), 'ava-cargo-home-base-'));
    t.after(() => rm(customHomeBase, { recursive: true, force: true }));
    const customCargoHome = join(customHomeBase, 'custom-cargo-home');
    const customHomeWrapper = join(customHomeBase, 'home-wrapper.sh');
    const decoyHomeWrapper = join(customCargoHome, 'home-wrapper.sh');
    const decoyRootWrapper = join(root, 'home-wrapper.sh');
    await mkdir(customCargoHome, { recursive: true });
    await writeFile(cargoConfigPath, '[build]\nrustflags = ["--cfg", "project_cfg_flag"]\n');
    await writeFile(customHomeWrapper, oldWrapperText);
    await chmod(customHomeWrapper, 0o755);
    await writeFile(decoyHomeWrapper, '#!/bin/sh\nexit 99\n');
    await chmod(decoyHomeWrapper, 0o755);
    await writeFile(decoyRootWrapper, '#!/bin/sh\nexit 98\n');
    await chmod(decoyRootWrapper, 0o755);
    await writeFile(join(customCargoHome, 'config.toml'), '[build]\nrustc-wrapper = "./home-wrapper.sh"\n');
    assert.match(await runBuild({ CARGO_HOME: customCargoHome }), /Runtime built:/);
    await assertBinaryClean('plain:cfg:wrapped');
    assert.match(await runBuild({ CARGO_HOME: customCargoHome }), /Runtime cached:/);
    await writeFile(customHomeWrapper, editedWrapperText);
    assert.match(await runBuild({ CARGO_HOME: customCargoHome }), /Runtime built:/, 'editing Cargo-selected wrapper under custom CARGO_HOME must invalidate outer cache');
    await assertBinaryClean('plain:cfg:nowrap');
    assert.match(await runBuild({ CARGO_HOME: customCargoHome }), /Runtime cached:/);
    await rm(join(root, '.build/runtime-build.json'), { force: true });
    await writeFile(customHomeWrapper, oldWrapperText);
    assert.match(await runBuild({ CARGO_HOME: customCargoHome }), /Runtime built:/);
    await assertBinaryClean('plain:cfg:wrapped');
    await rm(decoyRootWrapper, { force: true });

    // Synthetic rustc proxy with fixed --version and sysroot path where sysroot/bin/rustc changes in place.
    const simSysroot = join(root, 'selected-toolchain');
    const simProxyDir = join(root, 'proxies');
    await mkdir(join(simSysroot, 'bin'), { recursive: true });
    await mkdir(simProxyDir, { recursive: true });
    const simTool = join(simSysroot, 'bin/rustc');
    const simProxy = join(simProxyDir, 'rustc');
    await writeFile(simTool, makeFakeRustcScript('wrapper_cfg_flag', realHostRustc));
    await chmod(simTool, 0o755);
    await writeFile(
      simProxy,
      `#!/bin/sh\nif [ "$1" = --print ] && [ "$2" = sysroot ]; then echo ${JSON.stringify(simSysroot)}; exit 0; fi\nexec ${JSON.stringify(simTool)} "$@"\n`,
    );
    await chmod(simProxy, 0o755);
    const proxyPathEnv = `${simProxyDir}${delimiter}${process.env.PATH ?? ''}`;
    assert.match(await runBuild({ PATH: proxyPathEnv }), /Runtime built:/);
    await assertBinaryClean('plain:cfg:wrapped');
    assert.match(await runBuild({ PATH: proxyPathEnv }), /Runtime cached:/);
    await writeFile(simTool, makeFakeRustcScript('wrapper_changed_flag', realHostRustc));
    assert.match(await runBuild({ PATH: proxyPathEnv }), /Runtime built:/, 'replacing sysroot/bin/rustc behind stable proxy must invalidate outer cache');
    await assertBinaryClean('plain:cfg:nowrap');
    assert.match(await runBuild({ PATH: proxyPathEnv }), /Runtime cached:/);
    await rm(join(root, '.build/runtime-build.json'), { force: true });
    await writeFile(simTool, makeFakeRustcScript('wrapper_cfg_flag', realHostRustc));
    assert.match(await runBuild({ PATH: proxyPathEnv }), /Runtime built:/);
    await assertBinaryClean('plain:cfg:wrapped');
  });

  test('[target.<host>] and env RUSTFLAGS, CARGO_ENCODED_RUSTFLAGS, and CARGO_BUILD_RUSTFLAGS precedence', async (t) => {
    const fx = await createPathRemapFixture(t);
    const { cargoConfigPath, hostTriple, hostRustflagsEnv, runBuild, assertBinaryClean } = fx;

    await writeFile(cargoConfigPath, `[target.${hostTriple}]\nrustflags = ["--cfg", "project_cfg_flag"]\n`);
    assert.match(await runBuild(), /Runtime built:/);
    await assertBinaryClean('plain:cfg:nowrap');

    // Environment RUSTFLAGS overrides config rustflags cleanly, matching plain Cargo.
    assert.match(await runBuild({ RUSTFLAGS: '--cfg ava_keep_flag' }), /Runtime built:/);
    await assertBinaryClean('flagged:nocfg:nowrap');
    assert.match(await runBuild({ RUSTFLAGS: '--cfg ava_keep_flag' }), /Runtime cached:/);

    // Explicit empty CARGO_ENCODED_RUSTFLAGS overrides RUSTFLAGS and config rustflags, matching plain Cargo.
    assert.match(await runBuild({ CARGO_ENCODED_RUSTFLAGS: '', RUSTFLAGS: '--cfg ava_keep_flag' }), /Runtime built:/);
    await assertBinaryClean('plain:nocfg:nowrap');

    // CARGO_BUILD_RUSTFLAGS yields to [target.<host>].rustflags (config wins), matching plain Cargo.
    assert.match(await runBuild({ CARGO_BUILD_RUSTFLAGS: '--cfg ava_keep_flag' }), /Runtime built:/);
    await assertBinaryClean('plain:cfg:nowrap');

    // Removing [target.<host>] leaves CARGO_BUILD_RUSTFLAGS active.
    await rm(cargoConfigPath, { force: true });
    assert.match(await runBuild({ CARGO_BUILD_RUSTFLAGS: '--cfg ava_keep_flag -C debuginfo=0' }), /Runtime built:/);
    await assertBinaryClean('flagged:nocfg:nowrap');

    assert.match(await runBuild({ CARGO_ENCODED_RUSTFLAGS: '--cfg\x1fava_keep_flag' }), /Runtime built:/);
    await assertBinaryClean('flagged:nocfg:nowrap');

    assert.match(await runBuild({ [hostRustflagsEnv]: '--cfg ava_keep_flag' }), /Runtime built:/);
    await assertBinaryClean('flagged:nocfg:nowrap');

    // Clearing flags invalidates cache and returns to plain remapped binary.
    assert.match(await runBuild(), /Runtime built:/);
    await assertBinaryClean('plain:nocfg:nowrap');
  });

  test('warm RUSTC_WRAPPER chaining, edited rustc_remap_wrapper.sh, and --force HOME remap recompile', async (t) => {
    const fx = await createPathRemapFixture(t);
    const { root, script, binaryPath, hostRustflagsEnv, runBuild, assertBinaryClean } = fx;

    // Warm .build/rust-target/release first.
    assert.match(await runBuild(), /Runtime built:/);
    await assertBinaryClean('plain:nocfg:nowrap');

    // Changing RUSTC_WRAPPER on a warm .build/rust-target/release MUST actually invoke the new chained wrapper,
    // and --force or post-failure rebuild with a changed HOME MUST recompile instead of reusing stale objects.
    const chainLog = join(root, 'warm-chain.log');
    const warmChainWrapper = join(root, 'warm-chain-wrapper.sh');
    await writeFile(warmChainWrapper, `#!/bin/sh\necho invoked >> ${JSON.stringify(chainLog)}\nexec "$@"\n`);
    await chmod(warmChainWrapper, 0o755);
    assert.match(await runBuild({ RUSTC_WRAPPER: warmChainWrapper }), /Runtime built:/);
    assert.match(await readFile(chainLog, 'utf8'), /invoked/, 'warm target dir must recompile through newly requested RUSTC_WRAPPER');

    // Editing the wrapper script itself on a warm target dir must also trigger a real Cargo recompile.
    const wrapperCopy = join(root, 'scripts/rustc_remap_wrapper.sh');
    const wrapperOrig = await readFile(wrapperCopy, 'utf8');
    const markerLog = join(root, 'wrapper-edited.log');
    await writeFile(wrapperCopy, wrapperOrig.replace('set -eu', `set -eu\necho edited >> ${JSON.stringify(markerLog)}`));
    await chmod(wrapperCopy, 0o755);
    assert.match(await runBuild(), /Runtime built:/);
    assert.match(await readFile(markerLog, 'utf8'), /edited/, 'edited wrapper script must trigger a real Cargo recompile');
    await writeFile(wrapperCopy, wrapperOrig);
    await chmod(wrapperCopy, 0o755);

    // --force with a changed HOME remaps a dependency under that HOME (instead of silently reusing old target objects).
    const altHome = join(root, 'alt-home');
    const altDep = join(altHome, 'ext-dep');
    await mkdir(join(altDep, 'src'), { recursive: true });
    await writeFile(join(altDep, 'Cargo.toml'), '[package]\nname = "ava-path-dep"\nversion = "0.1.0"\nedition = "2021"\n');
    await writeFile(join(altDep, 'src/lib.rs'), 'pub fn loc() -> &\'static str { file!() }\n');
    await writeFile(
      join(root, rustCustodyManifest),
      `[package]\nname = "ava-custody"\nversion = "0.1.0"\nedition = "2021"\n\n[[bin]]\nname = "ava-custody"\npath = "src/bin/ava-custody.rs"\n\n[dependencies]\nava-path-dep = { path = ${JSON.stringify(altDep)} }\n`,
    );
    // First build with default HOME -> altDep is inside root, so remapped to ava-protocol/alt-home/ext-dep/src/lib.rs.
    assert.match(await runBuild(), /Runtime built:/);
    const outAlt = await execCommand(binaryPath, []);
    assert.equal(outAlt.stdout.trim(), 'plain:nocfg:nowrap:ava-protocol/alt-home/ext-dep/src/lib.rs');
    // Now run with --force and HOME=altHome and a different chain wrapper -> must recompile cleanly under new HOME.
    const forceLog = join(root, 'force-chain.log');
    const forceWrapper = join(root, 'force-chain.sh');
    await writeFile(forceWrapper, `#!/bin/sh\necho forced >> ${JSON.stringify(forceLog)}\nexec "$@"\n`);
    await chmod(forceWrapper, 0o755);
    const forceEnv = {
      ...stripRustEnv(process.env, hostRustflagsEnv),
      HOME: altHome,
      RUSTUP_HOME: process.env.RUSTUP_HOME || join(homedir(), '.rustup'),
      CARGO_HOME: process.env.CARGO_HOME || join(homedir(), '.cargo'),
      RUSTC_WRAPPER: forceWrapper,
    };
    const forceRes = await execCommand(process.execPath, [script, '--force'], { env: forceEnv });
    assert.equal(forceRes.status, 0, forceRes.stderr);
    assert.match(forceRes.stdout, /Runtime built:/);
    assert.match(await readFile(forceLog, 'utf8'), /forced/, '--force with changed HOME/wrapper must recompile through Cargo');
  });
});
