import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { chmod, copyFile, mkdir, mkdtemp, rm, stat, writeFile } from 'node:fs/promises';
import { availableParallelism, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { buildRustCargoEnv } from '../../scripts/build_runtime.mjs';
import {
  execCommand,
  getRustToolchainInfo,
  makeCfgWrapperText,
  makeFakeRustcScript,
  stripRustEnv,
  tempRoot,
} from './helpers/runtime-build-helpers.mjs';

const CFG_PARITY_TOML = '[package]\nname = "cfg-parity"\nversion = "0.1.0"\nedition = "2021"\n';
const CFG_PARITY_MAIN = '#![allow(unexpected_cfgs)]\nfn main() { println!("config={} env={} wrapped={}", cfg!(project_cfg_flag), cfg!(env_cfg_flag), cfg!(wrapper_cfg_flag)); }\n';
const RUSTC_PARITY_TOML = '[package]\nname = "rustc-parity"\nversion = "0.1.0"\nedition = "2021"\n';
const RUSTC_PARITY_MAIN = '#![allow(unexpected_cfgs)]\nfn main() { println!("selected_custom={}", cfg!(custom_selected)); }\n';

describe('buildRustCargoEnv Cargo parity', { concurrency: Math.min(4, availableParallelism()) }, () => {
  let sharedDir;
  let cfgLockPath;
  let rustcLockPath;
  let hostTriple;
  let hostRustflagsEnv;
  let cleanBase;

  before(async () => {
    const toolchain = await getRustToolchainInfo();
    hostTriple = toolchain.hostTriple;
    hostRustflagsEnv = toolchain.hostRustflagsEnv;
    cleanBase = stripRustEnv(process.env, hostRustflagsEnv);

    const base = tempRoot();
    await mkdir(base, { recursive: true });
    sharedDir = await mkdtemp(join(base, 'ava-cargo-parity-locks-'));
    const cfgTemplate = join(sharedDir, 'cfg-parity');
    const rustcTemplate = join(sharedDir, 'rustc-parity');
    await Promise.all([
      mkdir(join(cfgTemplate, 'src'), { recursive: true }),
      mkdir(join(rustcTemplate, 'src'), { recursive: true }),
    ]);
    await Promise.all([
      writeFile(join(cfgTemplate, 'Cargo.toml'), CFG_PARITY_TOML),
      writeFile(join(cfgTemplate, 'src/main.rs'), CFG_PARITY_MAIN),
      writeFile(join(rustcTemplate, 'Cargo.toml'), RUSTC_PARITY_TOML),
      writeFile(join(rustcTemplate, 'src/main.rs'), RUSTC_PARITY_MAIN),
    ]);
    const [cfgLockRes, rustcLockRes] = await Promise.all([
      execCommand('cargo', ['generate-lockfile', '--offline'], { cwd: cfgTemplate }),
      execCommand('cargo', ['generate-lockfile', '--offline'], { cwd: rustcTemplate }),
    ]);
    assert.equal(cfgLockRes.status, 0, cfgLockRes.stderr);
    assert.equal(rustcLockRes.status, 0, rustcLockRes.stderr);
    cfgLockPath = join(cfgTemplate, 'Cargo.lock');
    rustcLockPath = join(rustcTemplate, 'Cargo.lock');
  });

  after(async () => {
    if (sharedDir) await rm(sharedDir, { recursive: true, force: true });
  });

  async function initFlagVariant(dir) {
    await Promise.all([
      mkdir(join(dir, 'src'), { recursive: true }),
      mkdir(join(dir, '.cargo'), { recursive: true }),
    ]);
    const wrapLog = join(dir, 'cfg-wrapper.log');
    const cfgWrapper = join(dir, 'cfg-wrapper.sh');
    const wsLog = join(dir, 'ws-wrapper.log');
    const wsWrapper = join(dir, 'ws-wrapper.sh');
    await Promise.all([
      writeFile(join(dir, 'Cargo.toml'), CFG_PARITY_TOML),
      writeFile(join(dir, 'src/main.rs'), CFG_PARITY_MAIN),
      copyFile(cfgLockPath, join(dir, 'Cargo.lock')),
      writeFile(cfgWrapper, makeCfgWrapperText(wrapLog)).then(() => chmod(cfgWrapper, 0o755)),
      writeFile(wsWrapper, `#!/bin/sh\nset -eu\necho ws_called >> ${JSON.stringify(wsLog)}\nexec "$@"\n`).then(() => chmod(wsWrapper, 0o755)),
    ]);
    return { dir, wrapLog, cfgWrapper, wsLog, wsWrapper };
  }

  const flagCaseSpecs = [
    ['build_config', () => ['[build]\nrustflags = ["--cfg", "project_cfg_flag"]\n', {}]],
    ['target_triple', ({ triple }) => [`[target.${triple}]\nrustflags = ["--cfg", "project_cfg_flag"]\n`, {}]],
    ['target_cfg', () => ["[target.'cfg(unix)']\nrustflags = [\"--cfg\", \"project_cfg_flag\"]\n", {}]],
    ['env_RUSTFLAGS_over_target', ({ triple }) => [`[target.${triple}]\nrustflags = ["--cfg", "project_cfg_flag"]\n`, { RUSTFLAGS: '--cfg env_cfg_flag' }]],
    ['env_encoded_empty', () => ['[build]\nrustflags = ["--cfg", "project_cfg_flag"]\n', { CARGO_ENCODED_RUSTFLAGS: '', RUSTFLAGS: '--cfg env_cfg_flag' }]],
    ['env_encoded_nonempty', () => ['[build]\nrustflags = ["--cfg", "project_cfg_flag"]\n', { CARGO_ENCODED_RUSTFLAGS: '--cfg\x1fenv_cfg_flag' }]],
    ['env_build_vs_target', ({ triple }) => [`[target.${triple}]\nrustflags = ["--cfg", "project_cfg_flag"]\n`, { CARGO_BUILD_RUSTFLAGS: '--cfg env_cfg_flag' }]],
    ['env_target_over_build', ({ flagsEnv }) => ['[build]\nrustflags = ["--cfg", "project_cfg_flag"]\n', { [flagsEnv]: '--cfg env_cfg_flag' }]],
    ['config_rustc_wrapper', ({ cfgWrapper }) => [`[build]\nrustflags = ["--cfg", "project_cfg_flag"]\nrustc-wrapper = ${JSON.stringify(cfgWrapper)}\n`, {}]],
    ['env_rustc_wrapper', ({ cfgWrapper }) => ['[build]\nrustflags = ["--cfg", "project_cfg_flag"]\n', { RUSTC_WRAPPER: cfgWrapper }]],
    ['env_empty_disables_config_wrapper', ({ cfgWrapper }) => [`[build]\nrustflags = ["--cfg", "project_cfg_flag"]\nrustc-wrapper = ${JSON.stringify(cfgWrapper)}\n`, { RUSTC_WRAPPER: '' }]],
    ['env_build_wrapper_over_config', ({ cfgWrapper }) => [`[build]\nrustflags = ["--cfg", "project_cfg_flag"]\nrustc-wrapper = ${JSON.stringify(cfgWrapper)}\n`, { CARGO_BUILD_RUSTC_WRAPPER: '' }]],
    ['config_wrapper_with_workspace_wrapper', ({ cfgWrapper, wsWrapper }) => [`[build]\nrustflags = ["--cfg", "project_cfg_flag"]\nrustc-wrapper = ${JSON.stringify(cfgWrapper)}\n`, { RUSTC_WORKSPACE_WRAPPER: wsWrapper }]],
  ];

  for (const [name, buildSpec] of flagCaseSpecs) {
    test(`flag parity: ${name}`, async (t) => {
      const caseDir = await mkdtemp(join(tmpdir(), 'ava cargo cfg parity '));
      t.after(() => rm(caseDir, { recursive: true, force: true }));
      const [plainFx, helperFx] = await Promise.all([
        initFlagVariant(join(caseDir, 'plain')),
        initFlagVariant(join(caseDir, 'helper')),
      ]);
      const [plainToml, plainExtra] = buildSpec({ triple: hostTriple, flagsEnv: hostRustflagsEnv, ...plainFx });
      const [helperToml, helperExtra] = buildSpec({ triple: hostTriple, flagsEnv: hostRustflagsEnv, ...helperFx });
      await Promise.all([
        writeFile(join(plainFx.dir, '.cargo/config.toml'), plainToml),
        writeFile(join(helperFx.dir, '.cargo/config.toml'), helperToml),
      ]);
      const envPlain = { ...cleanBase, ...plainExtra, CARGO_TARGET_DIR: join(caseDir, `target-plain-${name}`) };
      const envHelper = { ...buildRustCargoEnv(helperFx.dir, { ...cleanBase, ...helperExtra }).env, CARGO_TARGET_DIR: join(caseDir, `target-helper-${name}`) };
      const [plain, helper] = await Promise.all([
        execCommand('cargo', ['run', '--locked', '--offline', '-q'], { cwd: plainFx.dir, env: envPlain }),
        execCommand('cargo', ['run', '--locked', '--offline', '-q'], { cwd: helperFx.dir, env: envHelper }),
      ]);
      assert.equal(plain.status, 0, `${name} plain failed: ${plain.stderr}`);
      assert.equal(helper.status, 0, `${name} helper failed: ${helper.stderr}`);
      const [plainCalled, plainWsCalled, helperCalled, helperWsCalled] = await Promise.all([
        stat(plainFx.wrapLog).then(() => true, () => false),
        stat(plainFx.wsLog).then(() => true, () => false),
        stat(helperFx.wrapLog).then(() => true, () => false),
        stat(helperFx.wsLog).then(() => true, () => false),
      ]);
      assert.equal(helper.stdout.trim(), plain.stdout.trim(), `${name} helper diverged from plain Cargo`);
      assert.equal(helperCalled, plainCalled, `${name} wrapper invocation diverged from plain Cargo`);
      assert.equal(helperWsCalled, plainWsCalled, `${name} workspace wrapper invocation diverged from plain Cargo`);
    });
  }

  // Unsupported [build].rustc in .cargo/config.toml (bare, quoted key, quoted table, dotted, inline table)
  // without an env RUSTC override fails consistently before building, while child crate .cargo/config.toml
  // ignored by root-invoked Cargo is also ignored by AVA.
  const rustcCaseSpecs = [
    ['simple', ({ nestedWorkspace, customRustc }) => [[[join(nestedWorkspace, '.cargo/config.toml'), `[build]\nrustc = ${JSON.stringify(customRustc)}\n`]], {}, true, true]],
    ['quoted', ({ nestedWorkspace, customRustc }) => [[[join(nestedWorkspace, '.cargo/config.toml'), `[build]\n"rustc" = ${JSON.stringify(customRustc)}\n`]], {}, true, true]],
    ['quoted-table', ({ nestedWorkspace, customRustc }) => [[[join(nestedWorkspace, '.cargo/config.toml'), `["build"]\nrustc = ${JSON.stringify(customRustc)}\n`]], {}, true, true]],
    ['single-quoted', ({ nestedWorkspace, customRustc }) => [[[join(nestedWorkspace, '.cargo/config.toml'), `['build']\n'rustc' = '${customRustc}'\n`]], {}, true, true]],
    ['dotted-quoted', ({ nestedWorkspace, customRustc }) => [[[join(nestedWorkspace, '.cargo/config.toml'), `"build"."rustc" = ${JSON.stringify(customRustc)}\n`]], {}, true, true]],
    ['inline-quoted', ({ nestedWorkspace, customRustc }) => [[[join(nestedWorkspace, '.cargo/config.toml'), `build = { "rustc" = ${JSON.stringify(customRustc)} }\n`]], {}, true, true]],
    ['inline-after-triple-quote', ({ nestedWorkspace, customRustc }) => [[[join(nestedWorkspace, '.cargo/config.toml'), `build = { rustdoc = """rustdoc""", rustc = ${JSON.stringify(customRustc)} }\n`]], {}, true, true]],
    ['inline-after-4quote', ({ nestedWorkspace, customRustc }) => [[[join(nestedWorkspace, '.cargo/config.toml'), `build = { rustdoc = """x"""" , rustc = ${JSON.stringify(customRustc)} }\n`]], {}, true, true]],
    ['parent', ({ nestedParent, customRustc }) => [[[join(nestedParent, '.cargo/config.toml'), `[build]\nrustc = ${JSON.stringify(customRustc)}\n`]], {}, true, true]],
    ['cargo-home', ({ customCargoHome, customRustc }) => [[[join(customCargoHome, 'config.toml'), `[build]\nrustc = ${JSON.stringify(customRustc)}\n`]], { CARGO_HOME: customCargoHome }, true, true]],
    ['legacy-active', ({ nestedWorkspace, customRustc }) => [[
      [join(nestedWorkspace, '.cargo/config'), `[build]\nrustc = ${JSON.stringify(customRustc)}\n`],
      [join(nestedWorkspace, '.cargo/config.toml'), '[term]\nquiet = true\n'],
    ], {}, true, true]],
    ['toml-ignored', ({ nestedWorkspace, customRustc }) => [[
      [join(nestedWorkspace, '.cargo/config'), '[term]\nquiet = true\n'],
      [join(nestedWorkspace, '.cargo/config.toml'), `[build]\nrustc = ${JSON.stringify(customRustc)}\n`],
    ], {}, false, false]],
    ['include-rustc', ({ nestedWorkspace, customRustc }) => [[
      [join(nestedWorkspace, '.cargo/config.toml'), 'include = ["shared.toml"]\n'],
      [join(nestedWorkspace, '.cargo/shared.toml'), `[build]\nrustc = ${JSON.stringify(customRustc)}\n`],
    ], {}, true, true]],
    ['include-aot-rustc', ({ nestedWorkspace, customRustc }) => [[
      [join(nestedWorkspace, '.cargo/config.toml'), '[[include]]\npath = "shared.toml"\n'],
      [join(nestedWorkspace, '.cargo/shared.toml'), `[build]\nrustc = ${JSON.stringify(customRustc)}\n`],
    ], {}, true, true]],
    ['child', ({ childCrate, customRustc }) => [[[join(childCrate, '.cargo/config.toml'), `[build]\nrustc = ${JSON.stringify(customRustc)}\n`]], {}, false, false]],
  ];

  for (const [name, buildCase] of rustcCaseSpecs) {
    test(`rustc parity: ${name}`, async (t) => {
      const nestedParent = await mkdtemp(join(tmpdir(), 'ava-cargo-rustc-parity-'));
      t.after(() => rm(nestedParent, { recursive: true, force: true }));
      const nestedWorkspace = join(nestedParent, 'workspace');
      const childCrate = join(nestedWorkspace, 'rust/ava-custody');
      const customCargoHome = join(nestedParent, 'custom-cargo-home');
      const customRustc = join(nestedWorkspace, 'custom-rustc.sh');
      await Promise.all([
        mkdir(join(childCrate, 'src'), { recursive: true }),
        mkdir(customCargoHome, { recursive: true }),
      ]);
      await Promise.all([
        writeFile(join(childCrate, 'Cargo.toml'), RUSTC_PARITY_TOML),
        writeFile(join(childCrate, 'src/main.rs'), RUSTC_PARITY_MAIN),
        copyFile(rustcLockPath, join(childCrate, 'Cargo.lock')),
        writeFile(customRustc, makeFakeRustcScript('custom_selected')).then(() => chmod(customRustc, 0o755)),
      ]);
      const [filesToWrite, extraEnv, plainCustom, expectReject] = buildCase({
        nestedParent,
        nestedWorkspace,
        childCrate,
        customCargoHome,
        customRustc,
      });
      for (const [cfgFile, toml] of filesToWrite) {
        await mkdir(dirname(cfgFile), { recursive: true });
        await writeFile(cfgFile, toml);
      }

      const caseBase = { ...cleanBase, ...extraEnv };
      const plainEnv = { ...caseBase, CARGO_TARGET_DIR: join(nestedWorkspace, `.build/plain-${name}`) };
      if (expectReject) {
        const plainRes = await execCommand(
          'cargo',
          ['run', '--locked', '--offline', '-q', '--manifest-path', join(childCrate, 'Cargo.toml')],
          { cwd: nestedWorkspace, env: plainEnv },
        );
        assert.equal(plainRes.status, 0, `${name} plain failed: ${plainRes.stderr}`);
        assert.equal(plainRes.stdout.trim(), `selected_custom=${plainCustom}`, `${name} plain Cargo selection`);
        assert.throws(
          () => buildRustCargoEnv(nestedWorkspace, caseBase),
          /\[build\]\.rustc/,
          `${name} must consistently reject unsupported [build].rustc`,
        );
      } else {
        const helperEnv = {
          ...buildRustCargoEnv(nestedWorkspace, caseBase).env,
          CARGO_TARGET_DIR: join(nestedWorkspace, `.build/helper-${name}`),
        };
        const [plainRes, helperRes] = await Promise.all([
          execCommand(
            'cargo',
            ['run', '--locked', '--offline', '-q', '--manifest-path', join(childCrate, 'Cargo.toml')],
            { cwd: nestedWorkspace, env: plainEnv },
          ),
          execCommand(
            'cargo',
            ['run', '--locked', '--offline', '-q', '--manifest-path', join(childCrate, 'Cargo.toml')],
            { cwd: nestedWorkspace, env: helperEnv },
          ),
        ]);
        assert.equal(plainRes.status, 0, `${name} plain failed: ${plainRes.stderr}`);
        assert.equal(plainRes.stdout.trim(), `selected_custom=${plainCustom}`, `${name} plain Cargo selection`);
        assert.equal(helperRes.status, 0, `${name} helper failed: ${helperRes.stderr}`);
        assert.equal(helperRes.stdout.trim(), plainRes.stdout.trim(), `${name} helper must match root-invoked plain Cargo`);
      }
    });
  }

  test('env RUSTC relative path resolution and wrapper self-recursion guard', async (t) => {
    const crateDir = await mkdtemp(join(tmpdir(), 'ava cargo cfg parity '));
    t.after(() => rm(crateDir, { recursive: true, force: true }));
    await mkdir(join(crateDir, '.cargo'), { recursive: true });
    await writeFile(join(crateDir, '.cargo/config.toml'), '[build]\nrustc = "custom-rustc"\n');
    const relRustc = buildRustCargoEnv(crateDir, { ...cleanBase, RUSTC: './tools/custom-rustc.sh' });
    assert.equal(relRustc.env.AVA_REAL_RUSTC, resolve(crateDir, 'tools/custom-rustc.sh'));
    assert.equal(relRustc.env.CARGO_BUILD_RUSTC, undefined);
    // Guard against wrapper self-recursion if RUSTC already points at the remap wrapper.
    const selfWrapped = buildRustCargoEnv(
      crateDir,
      { ...cleanBase, RUSTC: relRustc.env.RUSTC },
      { realRustc: relRustc.env.RUSTC },
    );
    assert.notEqual(selfWrapped.env.AVA_REAL_RUSTC, relRustc.env.RUSTC);
  });
});
