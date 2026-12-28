import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { chmod, mkdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { availableParallelism } from 'node:os';
import { delimiter, join } from 'node:path';
import { buildRustCargoEnv, rustCustodyManifest } from '../../scripts/build_runtime.mjs';
import {
  createPathRemapFixture,
  execCommand,
  stripRustEnv,
} from './helpers/runtime-build-helpers.mjs';

async function runArrayIncludeCase(t, label, configText) {
  const fx = await createPathRemapFixture(t);
  const {
    root,
    cargoConfigPath,
    directEnv,
    realHostRustc,
    cfgWrapper,
    oldWrapperText,
    editedWrapperText,
    runBuild,
    assertBinaryClean,
  } = fx;
  const sharedIncPath = join(root, '.cargo/shared.toml');
  const arrayEmptyHome = join(root, 'array-empty-home');
  await mkdir(arrayEmptyHome, { recursive: true });
  await writeFile(cfgWrapper, oldWrapperText);
  await chmod(cfgWrapper, 0o755);
  await writeFile(cargoConfigPath, configText);
  await writeFile(sharedIncPath, '[build]\nrustc-wrapper = "./cfg-wrapper.sh"\n');
  const arrayRunEnv = { RUSTC: realHostRustc, CARGO_HOME: arrayEmptyHome };
  assert.match(await runBuild(arrayRunEnv), /Runtime built:/, `${label}: initial build`);
  await assertBinaryClean('plain:cfg:wrapped');
  assert.match(await runBuild(arrayRunEnv), /Runtime cached:/, `${label}: unchanged warm hit`);
  await writeFile(cfgWrapper, editedWrapperText);
  const directArrRes = await execCommand(
    'cargo',
    ['run', '--locked', '--offline', '--quiet', '--manifest-path', join(root, rustCustodyManifest)],
    { cwd: root, env: { ...directEnv, CARGO_HOME: arrayEmptyHome, CARGO_TARGET_DIR: join(root, `.build/direct-${label}`) } },
  );
  assert.equal(directArrRes.status, 0, directArrRes.stderr);
  assert.equal(directArrRes.stdout.trim().split(':').slice(0, 3).join(':'), 'plain:cfg:nowrap', `${label}: direct Cargo control`);
  // Both caches warm
  assert.match(await runBuild(arrayRunEnv), /Runtime built:/, `${label}: warm build must rebuild after wrapper edit`);
  await assertBinaryClean('plain:cfg:nowrap');
  assert.match(await runBuild(arrayRunEnv), /Runtime cached:/, `${label}: unchanged post-edit warm hit`);
  // Only Cargo target warm (re-warm with old wrapper, remove outer stamp, edit wrapper in place)
  await writeFile(cfgWrapper, oldWrapperText);
  assert.match(await runBuild(arrayRunEnv), /Runtime built:/);
  await assertBinaryClean('plain:cfg:wrapped');
  await rm(join(root, '.build/runtime-build.json'), { force: true });
  await writeFile(cfgWrapper, editedWrapperText);
  assert.match(await runBuild(arrayRunEnv), /Runtime built:/);
  await assertBinaryClean('plain:cfg:nowrap');
  // Both caches cold
  await rm(join(root, '.build/runtime-build.json'), { force: true });
  await rm(join(root, '.build/rust-target'), { recursive: true, force: true });
  assert.match(await runBuild(arrayRunEnv), /Runtime built:/);
  await assertBinaryClean('plain:cfg:nowrap');
}

describe('runtime build Cargo include and version guards', { concurrency: Math.min(4, availableParallelism()) }, () => {
  test('Cargo include tracks wrapper and flag edits, override precedence, optional creation, and fail-closed errors', async (t) => {
    const fx = await createPathRemapFixture(t);
    const {
      root,
      cargoConfigPath,
      directEnv,
      cfgWrapper,
      oldWrapperText,
      editedWrapperText,
      runBuild,
      assertBinaryClean,
    } = fx;

    const sharedIncPath = join(root, '.cargo/shared.toml');
    const optionalIncPath = join(root, '.cargo/optional-extra.toml');
    const earlierWrapper = join(root, 'earlier-wrapper.sh');
    await writeFile(earlierWrapper, '#!/bin/sh\nexit 97\n');
    await chmod(earlierWrapper, 0o755);
    await writeFile(cfgWrapper, oldWrapperText);
    await chmod(cfgWrapper, 0o755);
    await writeFile(cargoConfigPath, 'include = [{ path = "optional-extra.toml", optional = true }, "shared.toml"]\n');
    await writeFile(
      sharedIncPath,
      `[build]\nrustflags = ["--cfg", "project_cfg_flag"]\nrustc-wrapper = ${JSON.stringify(cfgWrapper)}\n`,
    );
    assert.match(await runBuild(), /Runtime built:/);
    await assertBinaryClean('plain:cfg:wrapped');
    assert.match(await runBuild(), /Runtime cached:/);
    await writeFile(cfgWrapper, editedWrapperText);
    assert.match(await runBuild(), /Runtime built:/, 'in-place edit of included wrapper must invalidate outer cache');
    await assertBinaryClean('plain:cfg:nowrap');
    assert.match(await runBuild(), /Runtime cached:/, 'unchanged included-wrapper rerun hits cache');
    await rm(join(root, '.build/runtime-build.json'), { force: true });
    await writeFile(cfgWrapper, oldWrapperText);
    assert.match(await runBuild(), /Runtime built:/);
    await assertBinaryClean('plain:cfg:wrapped');
    await writeFile(
      sharedIncPath,
      `[build]\nrustflags = ["--cfg", "changed_cfg_flag"]\nrustc-wrapper = ${JSON.stringify(cfgWrapper)}\n`,
    );
    assert.match(await runBuild(), /Runtime built:/, 'editing rustflags in included file must invalidate outer cache');
    await assertBinaryClean('plain:nocfg:wrapped');
    // Later `include` entry (`shared.toml`) overrides earlier entry (`optional-extra.toml`) for scalar
    // `rustc-wrapper`, while Cargo merges array `rustflags` across both and creating the optional include
    // invalidates the outer cache.
    await writeFile(
      optionalIncPath,
      `[build]\nrustflags = ["--cfg", "project_cfg_flag"]\nrustc-wrapper = ${JSON.stringify(earlierWrapper)}\n`,
    );
    assert.match(await runBuild(), /Runtime built:/, 'creating a previously missing optional include must invalidate outer cache');
    await assertBinaryClean('plain:cfg:wrapped');
    await writeFile(cfgWrapper, editedWrapperText);
    assert.match(await runBuild(), /Runtime built:/, 'editing the later-include winning wrapper must invalidate outer cache');
    await assertBinaryClean('plain:cfg:nowrap');
    await writeFile(cfgWrapper, oldWrapperText);
    await rm(optionalIncPath, { force: true });
    await rm(earlierWrapper, { force: true });
    // Unparsed multiline include, TOML `[[include]]` array-of-tables syntax, missing required include,
    // and cyclic include all fail closed: reject without env RUSTC, and skip cache when env RUSTC is explicit.
    const emptyHomeEnv = { ...directEnv, CARGO_HOME: join(root, 'empty-cargo-home') };
    await writeFile(cargoConfigPath, 'include = [\n  "shared.toml",\n]\n');
    assert.throws(
      () => buildRustCargoEnv(root, emptyHomeEnv),
      /include/i,
      'multiline include without env RUSTC must fail explicitly before building',
    );
    assert.match(await runBuild({ RUSTC: 'rustc' }), /Runtime built:/);
    assert.match(await runBuild({ RUSTC: 'rustc' }), /Runtime built:/, 'multiline include must not reuse outer cache');
    await writeFile(cargoConfigPath, '[[include]]\npath = "shared.toml"\n');
    assert.throws(
      () => buildRustCargoEnv(root, emptyHomeEnv),
      /include/i,
      'array-of-tables [[include]] without env RUSTC must fail explicitly before building',
    );
    assert.match(await runBuild({ RUSTC: 'rustc' }), /Runtime built:/);
    assert.match(await runBuild({ RUSTC: 'rustc' }), /Runtime built:/, '[[include]] must not reuse outer cache');
    await writeFile(cargoConfigPath, 'include = ["missing-required.toml"]\n');
    assert.throws(
      () => buildRustCargoEnv(root, emptyHomeEnv),
      /include/i,
      'missing required include without env RUSTC must fail explicitly before building',
    );
    await writeFile(cargoConfigPath, 'include = ["shared.toml"]\n');
    await writeFile(sharedIncPath, 'include = ["config.toml"]\n');
    assert.throws(
      () => buildRustCargoEnv(root, emptyHomeEnv),
      /include/i,
      'cyclic include without env RUSTC must fail explicitly before building',
    );
  });

  test('Cargo version tracking and >=1.93.0 guard across active include, CARGO_HOME include, and shadowed config', async (t) => {
    const fx = await createPathRemapFixture(t);
    const {
      root,
      cargoConfigPath,
      directEnv,
      realHostRustc,
      realHostCargo,
      cfgWrapper,
      oldWrapperText,
      runBuild,
      runBuildRaw,
      assertBinaryClean,
    } = fx;

    const sharedIncPath = join(root, '.cargo/shared.toml');
    const legacyConfigPath = join(root, '.cargo/config');
    const fakeCargoDir = join(root, 'fake-cargo-bin');
    await mkdir(fakeCargoDir, { recursive: true });
    const fakeCargo = join(fakeCargoDir, 'cargo');
    await writeFile(
      fakeCargo,
      `#!/bin/sh
set -eu
if [ "\${1:-}" = "--version" ] || [ "\${1:-}" = "-V" ]; then
  printf '%s\\n' "\${FAKE_CARGO_VERSION:?}"
  exit 0
fi
exec ${JSON.stringify(realHostCargo)} "$@"
`,
    );
    await chmod(fakeCargo, 0o755);
    const fakeCargoPathEnv = `${fakeCargoDir}${delimiter}${process.env.PATH ?? ''}`;
    const verWrapLog = join(root, 'cargo-ver-wrap.log');
    const verWrapper = join(root, 'cargo-ver-wrap.sh');
    await writeFile(
      verWrapper,
      `#!/bin/sh
set -eu
rustc="$1"
shift
has_crate=0
is_probe=0
for a in "$@"; do
  case "$a" in
    -vV|--version|--print|--print=*) is_probe=1 ;;
    --crate-name) has_crate=1 ;;
  esac
done
if [ "$has_crate" -eq 1 ] && [ "$is_probe" -eq 0 ]; then
  echo compiled >> ${JSON.stringify(verWrapLog)}
fi
exec "$rustc" "$@"
`,
    );
    await chmod(verWrapper, 0o755);

    // Ordinary config (without `include`) works on Cargo 1.89.0 and caches normally; switching only
    // Cargo version with fixed rustc invalidates only Rust (not TypeScript) on both cache layers.
    await writeFile(cargoConfigPath, '[build]\nrustflags = ["--cfg", "project_cfg_flag"]\n');
    const oldCargoEnv = {
      PATH: fakeCargoPathEnv,
      RUSTC: realHostRustc,
      RUSTC_WRAPPER: verWrapper,
      FAKE_CARGO_VERSION: 'cargo 1.89.0 (c24e10642 2025-06-23)',
    };
    const newCargoEnv = {
      ...oldCargoEnv,
      FAKE_CARGO_VERSION: 'cargo 1.94.1 (29ea6fb6a 2026-03-24)',
    };
    assert.match(await runBuild(oldCargoEnv), /Runtime built:/);
    await assertBinaryClean('plain:cfg:nowrap');
    assert.match(await runBuild(oldCargoEnv), /Runtime cached:/);
    const stampBeforeVerSwitch = JSON.parse(await readFile(join(root, '.build/runtime-build.json'), 'utf8'));
    const sdkDistBeforeVerSwitch = await stat(join(root, 'packages/ava-sdk/dist/index.js'), { bigint: true });
    const innerBeforeVerSwitch = JSON.parse(await readFile(join(root, '.build/rust-target/.ava-wrapper-state.json'), 'utf8'));

    assert.match(await runBuild(newCargoEnv), /Runtime built:/, 'switching Cargo version with fixed rustc must invalidate outer Rust cache');
    await assertBinaryClean('plain:cfg:nowrap');
    const stampAfterVerSwitch = JSON.parse(await readFile(join(root, '.build/runtime-build.json'), 'utf8'));
    const sdkDistAfterVerSwitch = await stat(join(root, 'packages/ava-sdk/dist/index.js'), { bigint: true });
    const innerAfterVerSwitch = JSON.parse(await readFile(join(root, '.build/rust-target/.ava-wrapper-state.json'), 'utf8'));
    assert.equal(stampAfterVerSwitch.tsInputHash, stampBeforeVerSwitch.tsInputHash, 'Cargo version must stay out of TypeScript input hash');
    assert.equal(sdkDistAfterVerSwitch.mtimeNs, sdkDistBeforeVerSwitch.mtimeNs, 'Cargo version switch must not rebuild TypeScript');
    assert.equal(sdkDistAfterVerSwitch.ino, sdkDistBeforeVerSwitch.ino, 'Cargo version switch must not replace TypeScript outputs');
    assert.notEqual(stampAfterVerSwitch.rustInputHash, stampBeforeVerSwitch.rustInputHash, 'Cargo version switch must change Rust input hash');
    assert.notEqual(innerAfterVerSwitch.wrapperFingerprint, innerBeforeVerSwitch.wrapperFingerprint, 'Cargo version switch must change inner Cargo release fingerprint');
    assert.match(await runBuild(newCargoEnv), /Runtime cached:/);

    // Removing only the outer runtime stamp while keeping .build/rust-target warm:
    // same Cargo version preserves inner target without recompiling crates, while changing only Cargo version
    // wipes .build/rust-target/release and triggers a real crate recompile.
    await rm(verWrapLog, { force: true });
    await rm(join(root, '.build/runtime-build.json'), { force: true });
    assert.match(await runBuild(newCargoEnv), /Runtime built:/);
    await assert.rejects(stat(verWrapLog), { code: 'ENOENT' }, 'same Cargo version with target retained must not recompile crates');
    await rm(join(root, '.build/runtime-build.json'), { force: true });
    assert.match(await runBuild(oldCargoEnv), /Runtime built:/);
    assert.match(await readFile(verWrapLog, 'utf8'), /compiled/, 'Cargo version change with outer stamp removed must recompile crates');

    // Active `include` requires Cargo >= 1.93.0: supported Cargo matches direct Cargo and keeps warm hits,
    // while older or unidentifiable Cargo fails explicitly on both cache paths (even with explicit RUSTC).
    await writeFile(cfgWrapper, oldWrapperText);
    await chmod(cfgWrapper, 0o755);
    await writeFile(cargoConfigPath, 'include = ["shared.toml"]\n');
    await writeFile(
      sharedIncPath,
      `[build]\nrustflags = ["--cfg", "project_cfg_flag"]\nrustc-wrapper = ${JSON.stringify(cfgWrapper)}\n`,
    );
    const directIncRes = await execCommand(
      'cargo',
      ['run', '--locked', '--offline', '--quiet', '--manifest-path', join(root, rustCustodyManifest)],
      { cwd: root, env: { ...directEnv, CARGO_TARGET_DIR: join(root, '.build/reference-inc') } },
    );
    assert.equal(directIncRes.status, 0, directIncRes.stderr);
    assert.equal(directIncRes.stdout.trim().split(':').slice(0, 3).join(':'), 'plain:cfg:wrapped');
    const minSupportedCargoEnv = {
      PATH: fakeCargoPathEnv,
      RUSTC: realHostRustc,
      FAKE_CARGO_VERSION: 'cargo 1.93.0 (abc1234 2026-01-22)',
    };
    assert.match(await runBuild(minSupportedCargoEnv), /Runtime built:/);
    await assertBinaryClean('plain:cfg:wrapped');
    assert.match(await runBuild(minSupportedCargoEnv), /Runtime cached:/);

    for (const [label, badEnv] of [
      ['1.89.0 with explicit RUSTC and warm stamp', { PATH: fakeCargoPathEnv, RUSTC: realHostRustc, FAKE_CARGO_VERSION: 'cargo 1.89.0 (c24e10642 2025-06-23)' }],
      ['1.89.0 without RUSTC and warm stamp', { PATH: fakeCargoPathEnv, FAKE_CARGO_VERSION: 'cargo 1.89.0 (c24e10642 2025-06-23)' }],
      ['1.93.0-nightly prerelease with warm stamp', { PATH: fakeCargoPathEnv, RUSTC: realHostRustc, FAKE_CARGO_VERSION: 'cargo 1.93.0-nightly (abc1234 2025-11-01)' }],
      ['unidentifiable Cargo version with warm stamp', { PATH: fakeCargoPathEnv, RUSTC: realHostRustc, FAKE_CARGO_VERSION: 'cargo custom-build' }],
    ]) {
      const badRes = await runBuildRaw(badEnv);
      assert.notEqual(badRes.status, 0, `${label} must fail when active config uses include`);
      assert.match(badRes.stderr, /Cargo 1\.93\.0/, `${label} must report Cargo >= 1.93.0 requirement`);
    }
    // Same rejection must hold on the inner target path when only the outer runtime stamp is removed.
    await rm(join(root, '.build/runtime-build.json'), { force: true });
    const badInnerRes = await runBuildRaw({
      PATH: fakeCargoPathEnv,
      RUSTC: realHostRustc,
      FAKE_CARGO_VERSION: 'cargo 1.89.0 (c24e10642 2025-06-23)',
    });
    assert.notEqual(badInnerRes.status, 0, 'old Cargo + include with outer stamp removed must fail');
    assert.match(badInnerRes.stderr, /Cargo 1\.93\.0/);

    // Same rejection must hold when `include` is declared inside custom CARGO_HOME/config.toml.
    const incHomeDir = join(root, 'inc-cargo-home');
    await mkdir(incHomeDir, { recursive: true });
    await writeFile(cargoConfigPath, '[build]\nrustflags = ["--cfg", "project_cfg_flag"]\n');
    await writeFile(join(incHomeDir, 'config.toml'), 'include = ["home-shared.toml"]\n');
    await writeFile(join(incHomeDir, 'home-shared.toml'), '[build]\nrustc-wrapper = "./cfg-wrapper.sh"\n');
    const badHomeIncRes = await runBuildRaw({
      PATH: fakeCargoPathEnv,
      RUSTC: realHostRustc,
      CARGO_HOME: incHomeDir,
      FAKE_CARGO_VERSION: 'cargo 1.89.0 (c24e10642 2025-06-23)',
    });
    assert.notEqual(badHomeIncRes.status, 0, 'old Cargo + CARGO_HOME include must fail');
    assert.match(badHomeIncRes.stderr, /Cargo 1\.93\.0/);
    await rm(incHomeDir, { recursive: true, force: true });

    // Inactive `include` in a shadowed `.cargo/config.toml` must NOT trigger the guard on Cargo 1.89.0.
    await writeFile(cargoConfigPath, 'include = ["shared.toml"]\n');
    await writeFile(legacyConfigPath, '[build]\nrustflags = ["--cfg", "project_cfg_flag"]\n');
    assert.match(
      await runBuild({ PATH: fakeCargoPathEnv, RUSTC: realHostRustc, FAKE_CARGO_VERSION: 'cargo 1.89.0 (c24e10642 2025-06-23)' }),
      /Runtime built:/,
      'inactive shadowed config.toml include must not block Cargo 1.89.0',
    );
    await assertBinaryClean('plain:cfg:nowrap');
    await rm(legacyConfigPath, { force: true });
  });

  test('environment-selected CARGO_TARGET_DIR Cargo launcher keeps version probe accurate and stamp clean', async (t) => {
    const fx = await createPathRemapFixture(t);
    const {
      root,
      script,
      cargoConfigPath,
      hostRustflagsEnv,
      realHostRustc,
      realHostCargo,
      cfgWrapper,
      oldWrapperText,
      assertBinaryClean,
    } = fx;

    const sharedIncPath = join(root, '.cargo/shared.toml');
    const envCargoDir = join(root, 'env-cargo-bin');
    const envCargoHome = join(root, 'env-cargo-home');
    const envSelectLog = join(root, 'env-cargo-select.log');
    await mkdir(envCargoDir, { recursive: true });
    await mkdir(envCargoHome, { recursive: true });
    await writeFile(
      join(envCargoDir, 'cargo'),
      `#!/bin/sh
set -eu
if [ "\${1:-}" = "--version" ] || [ "\${1:-}" = "-V" ]; then
  if [ "\${FAKE_CARGO_SELECT_ON_TARGET:-0}" = "1" ] && [ -n "\${CARGO_TARGET_DIR:-}" ]; then
    ver="cargo 1.89.0 (c24e10642 2025-06-23)"
  else
    ver="cargo 1.94.1 (29ea6fb6a 2026-03-24)"
  fi
  echo "probe:\${CARGO_TARGET_DIR:-unset}:$ver" >> ${JSON.stringify(envSelectLog)}
  printf '%s\\n' "$ver"
  exit 0
fi
exec ${JSON.stringify(realHostCargo)} "$@"
`,
    );
    await chmod(join(envCargoDir, 'cargo'), 0o755);
    await writeFile(cfgWrapper, oldWrapperText);
    await chmod(cfgWrapper, 0o755);
    await writeFile(join(envCargoHome, 'cfg-wrapper.sh'), '#!/bin/sh\nexec "$@"\n');
    await chmod(join(envCargoHome, 'cfg-wrapper.sh'), 0o755);
    await writeFile(
      cargoConfigPath,
      'include = ["shared.toml"]\n[build]\nrustflags = ["--cfg", "project_cfg_flag"]\n',
    );
    await writeFile(join(envCargoHome, 'config.toml'), '[build]\nrustc-wrapper = "./cfg-wrapper.sh"\n');
    await writeFile(sharedIncPath, '[build]\nrustc-wrapper = "./env-cargo-home/cfg-wrapper.sh"\n');
    const envCargoPath = `${envCargoDir}${delimiter}${process.env.PATH ?? ''}`;
    const runEnvSelectRaw = async (selectOld) => {
      const env = stripRustEnv(process.env, hostRustflagsEnv);
      delete env.CARGO_TARGET_DIR;
      env.PATH = envCargoPath;
      env.RUSTC = realHostRustc;
      env.CARGO_HOME = envCargoHome;
      env.FAKE_CARGO_SELECT_ON_TARGET = selectOld ? '1' : '0';
      return execCommand(process.execPath, [script], { env });
    };
    // Cold state: probe sees CARGO_TARGET_DIR -> selects 1.89.0 -> rejects active include before building.
    await rm(join(root, '.build/runtime-build.json'), { force: true });
    await rm(join(root, '.build/rust-target'), { recursive: true, force: true });
    const envColdReject = await runEnvSelectRaw(true);
    assert.notEqual(envColdReject.status, 0, 'cold env-selected 1.89.0 must reject active include');
    assert.match(envColdReject.stderr, /Cargo 1\.93\.0/);
    assert.match(await readFile(envSelectLog, 'utf8'), new RegExp(`probe:${join(root, '.build/rust-target').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}:cargo 1\\.89\\.0`));
    // Supported-version warm stamp present: warm with 1.94.1, verify env values stay out of persisted stamp, then reject on 1.89.0.
    const envOk1 = await runEnvSelectRaw(false);
    assert.equal(envOk1.status, 0, envOk1.stderr);
    assert.match(envOk1.stdout, /Runtime built:/);
    await assertBinaryClean('plain:cfg:nowrap');
    const envOk2 = await runEnvSelectRaw(false);
    assert.equal(envOk2.status, 0, envOk2.stderr);
    assert.match(envOk2.stdout, /Runtime cached:/);
    const persistedStamp = JSON.parse(await readFile(join(root, '.build/runtime-build.json'), 'utf8'));
    assert.equal(persistedStamp.rust.cargoBuildEnv, undefined, 'persisted stamp must not store Cargo build environment');
    assert.equal(persistedStamp.rust.buildConfig, undefined, 'persisted stamp must not store parsed buildConfig');
    const envWarmReject = await runEnvSelectRaw(true);
    assert.notEqual(envWarmReject.status, 0, 'env-selected 1.89.0 with warm 1.94.1 stamp must reject before cache reuse');
    assert.match(envWarmReject.stderr, /Cargo 1\.93\.0/);
    // Target-only state (outer stamp removed, .build/rust-target retained): must also reject 1.89.0.
    await rm(join(root, '.build/runtime-build.json'), { force: true });
    const envTargetOnlyReject = await runEnvSelectRaw(true);
    assert.notEqual(envTargetOnlyReject.status, 0, 'env-selected 1.89.0 with target-only state must reject');
    assert.match(envTargetOnlyReject.stderr, /Cargo 1\.93\.0/);
    // Switching back to 1.94.1 recovers and retains ordinary warm cache hits.
    const envRecover1 = await runEnvSelectRaw(false);
    assert.equal(envRecover1.status, 0, envRecover1.stderr);
    assert.match(envRecover1.stdout, /Runtime built:/);
    await assertBinaryClean('plain:cfg:nowrap');
    const envRecover2 = await runEnvSelectRaw(false);
    assert.equal(envRecover2.status, 0, envRecover2.stderr);
    assert.match(envRecover2.stdout, /Runtime cached:/);
  });

  test('nested multiline array before top-level include does not hijack sectionPath', async (t) => {
    await runArrayIncludeCase(
      t,
      'nested-array-before-include',
      'custom = [\n  [1, 2]\n]\ninclude = ["shared.toml"]\n[build]\nrustflags = ["--cfg", "project_cfg_flag"]\n',
    );
  });

  test('control include config without preceding multiline array', async (t) => {
    await runArrayIncludeCase(
      t,
      'control-without-array',
      'include = ["shared.toml"]\n[build]\nrustflags = ["--cfg", "project_cfg_flag"]\n',
    );
  });
});
