import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { runParallelFailFast } from '../../scripts/script-helpers.mjs';
import {
  buildKernelAuditProgram,
  buildLeanPathEnv,
  checkAllModuleConstantsKernel,
  checkNoForbiddenDeclarations,
  checkStandardAxiomsOnly,
  collectTargetLeanFiles,
  findForbiddenLeanDeclarations,
  runLean,
  stripLeanCommentsAndStrings,
} from '../../scripts/verify_lean_axioms.mjs';

test('findForbiddenLeanDeclarations catches sorry, sorryAx, admit, and modified or attributed axioms', () => {
  const cases = [
    ['sorry', 'theorem t : True := by sorry'],
    ['sorryAx', 'theorem t : True := sorryAx'],
    ['admit', 'theorem t : True := by admit'],
    ['plain axiom', 'axiom bad : Nat'],
    ['private axiom', 'private axiom bad : Nat'],
    ['protected axiom', 'protected axiom bad : Nat'],
    ['noncomputable axiom', 'noncomputable axiom bad : Nat'],
    ['unsafe axiom', 'unsafe axiom bad : Nat'],
    ['local axiom', 'local axiom bad : Nat'],
    ['scoped axiom', 'scoped axiom bad : Nat'],
    ['partial axiom', 'partial axiom bad : Nat'],
    ['attribute axiom', '@[extern] axiom bad : Nat'],
    ['attribute string axiom', '@[extern "c_fn"] axiom bad : Nat'],
    ['multiline attribute unsafe axiom', '@[extern "c_fn"]\nunsafe axiom bad : Nat'],
    ['attribute without space', '@[extern]axiom bad : Nat'],
    ['unsafe def', 'unsafe def bad : Nat := 0'],
    ['unsafe inductive', 'unsafe inductive Bad where | mk : Bad'],
    ['opaque def', 'opaque bad : Nat := 0'],
    ['partial def', 'partial def loop (n : Nat) : Nat := loop n'],
    ['extern def', '@[extern "c_fn"] def bad (x : Nat) : Nat := x'],
    ['extern opaque', '@[extern] opaque bad : Nat'],
    ['implemented_by', '@[implemented_by badImpl] def bad : Nat := 0'],
    ['interleaved modifiers', 'private @[simp] noncomputable unsafe axiom bad : Nat'],
    ['doc comment then axiom', '/-- doc mentioning sorry -/ axiom bad : Nat'],
    ['nested block comment then axiom', '/- outer /- inner -/ still comment -/ unsafe axiom bad : Nat'],
    ['doc comment slash opener before axiom', '/--/ " -/\ndef ok : Nat := 1\naxiom bad : False'],
    ['module doc comment slash opener before axiom', '/-!/ " -/\ndef ok : Nat := 1\naxiom bad : False'],
    ['semicolon axiom', 'theorem ok : True := trivial; unsafe axiom bad : Nat'],
    ['set_option in axiom', 'set_option linter.unusedVariables false in axiom bad : False'],
    ['open in axiom', 'open Classical in axiom bad : False'],
    ['variable in axiom', 'variable (x : Nat) in axiom bad : False'],
    ['mutual axiom', 'mutual axiom bad : False end'],
    ['nested attribute brackets axiom', '@[a [b]] axiom bad : False'],
    ['char quote literal before sorry', 'def quoteChar : Char := \'"\'\ntheorem bad : False := by sorry'],
    ['primed identifier before sorry', 'theorem bad (st\' : Nat) : False := by sorry'],
    ['raw string before sorry', 'def s := r#"hello " world"#\ntheorem bad : False := by sorry'],
    ['zero-hash raw string backslash before axiom', 'def s := r"\\"\naxiom bad : False'],
    ['dotted .r projection with escaped quote before sorry', 'def a (s : S) : String := s.r"\\""\nexample : False := by sorry\ndef b : String := "ok"'],
    ['panic! bare brace before sorry', 'def a : String := panic! "{"\nexample : False := by sorry\ndef b : String := "}"'],
    ['interpolated string sorry', 'def s : String := s!"{(by sorry : Nat)}"'],
    ['whitespace interpolated string sorry', 'def s : String := s! "{(by sorry : Nat)}"'],
    ['comment-separated interpolated string sorry', 'def s : String := s! /- c -/ "{(by sorry : Nat)}"'],
    ['println! interpolated string sorry', 'def io : IO Unit := println! "{(by sorry : Nat)}"'],
    ['dbg_trace interpolated string admit', 'def x : Nat := dbg_trace "{(by admit : Nat)}"; 0'],
    ['throwError interpolated string sorry', 'def e := throwError "{(by sorry : Nat)}"'],
    ['throwErrorAt ref interpolated string sorry', 'example : Lean.CoreM Unit := Lean.throwErrorAt .missing "x {(by sorry : Nat)}"'],
    ['throwErrorAt nested-paren ref interpolated string sorry', 'example : Lean.CoreM Unit := Lean.throwErrorAt (f (g x)) "x {(by sorry : Nat)}"'],
    ['throwErrorAt no-space paren ref interpolated string sorry', 'example : Lean.CoreM Unit := Lean.throwErrorAt(f x) "{(by sorry : Nat)}"'],
    ['throwErrorAt postfix-projected paren ref interpolated string sorry', 'example : Lean.CoreM Unit := Lean.throwErrorAt (← getRef).raw "{(by sorry : Nat)}"'],
    ['throwErrorAt indexed expr ref interpolated string sorry', 'example : Lean.CoreM Unit := Lean.throwErrorAt stx[0 + 1] "{(by sorry : Nat)}"'],
    ['throwErrorAt structure literal ref interpolated string sorry', 'example : Lean.CoreM Unit := Lean.throwErrorAt { a := 1 } "{(by sorry : Nat)}"'],
    ['throwErrorAt universe-instantiated ref interpolated string sorry', 'example : Lean.CoreM Unit := Lean.throwErrorAt Foo.{u} "{(by sorry : Nat)}"'],
    ['logNamedError 1-arg interpolated string sorry', 'example : Lean.CoreM Unit := logNamedError lean.synthInstanceFailed "{(by sorry : Nat)}"'],
    ['logNamedError no-space paren interpolated string admit', 'example : Lean.CoreM Unit := logNamedError(lean.err) "{(by admit : Nat)}"'],
    ['throwNamedError 1-arg interpolated string sorry', 'example : Lean.CoreM Unit := Lean.throwNamedError lean.synthInstanceFailed "{(by sorry : Nat)}"'],
    ['logNamedWarningAt 2-arg interpolated string sorry', 'example : Lean.CoreM Unit := Lean.logNamedWarningAt .missing lean.unusedVar "{(by sorry : Nat)}"'],
    ['throwNamedErrorAt 2-arg nested-paren ref interpolated string admit', 'example : Lean.CoreM Unit := Lean.throwNamedErrorAt (f (g x)) lean.err "{(by admit : Nat)}"'],
    ['throwNamedErrorAt 2-arg postfix-projected ref interpolated string sorry', 'example : Lean.CoreM Unit := Lean.throwNamedErrorAt (f x).1 lean.err "{(by sorry : Nat)}"'],
    ['throwNamedErrorAt 2-arg no-space paren ref interpolated string sorry', 'example : Lean.CoreM Unit := Lean.throwNamedErrorAt(f x) lean.err "{(by sorry : Nat)}"'],
    ['throwNamedErrorAt 2-arg adjacent parens interpolated string admit', 'example : Lean.CoreM Unit := Lean.throwNamedErrorAt(f x)(lean.err) "{(by admit : Nat)}"'],
    ['logNamedInfo 1-arg interpolated string admit', 'example : Lean.CoreM Unit := logNamedInfo lean.info "{(by admit : Nat)}"'],
    ['trace[cls] interpolated string sorry', 'example : Lean.CoreM Unit := Lean.trace[Meta.debug] "x {(by sorry : Nat)}"'],
    ['interpolated string char quote before axiom', 'def s : String := s!"{\'"\'}"\naxiom bad : False'],
    ['nested interpolated string admit', 'def s : String := s!"nested {s!"{(by admit : Nat)}"}"'],
    ['interpolated string nested record braces sorry', 'def s : String := s!"{ { x := (by sorry : Nat) }.x }"'],
    ['unicode subscript primed ident before char quote', 'def f (x₀\' : Char → Unit) := x₀\' \'"\'\naxiom bad : False'],
    ['astral unicode primed ident before char quote', 'def f (𝑥\' : Char → Unit) := 𝑥\' \'"\'\naxiom bad : False'],
    ['guillemet quote ident before axiom', 'def «"» : Nat := 1\naxiom bad : False'],
    ['guillemet sorryAx', 'def bad : False := «sorryAx»'],
  ];

  for (const [label, src] of cases) {
    const hits = findForbiddenLeanDeclarations(src);
    assert.ok(hits.length >= 1, `Expected "${label}" to be rejected`);
  }

  const multilineHits = findForbiddenLeanDeclarations('@[inline]\naxiom bad : Nat');
  assert.equal(multilineHits.length, 1);
  assert.equal(multilineHits[0].line, 2);

  const externUnsafeHits = findForbiddenLeanDeclarations('@[extern "c_fn"]\nunsafe axiom bad : Nat');
  assert.deepEqual(externUnsafeHits.map((h) => h.line), [1, 2]);
});

test('findForbiddenLeanDeclarations ignores benign comments, strings, char literals, and valid Lean identifiers', () => {
  const benign = [
    '-- sorry sorryAx admit unsafe axiom foo : Nat',
    '/- block comment with sorry, sorryAx, admit, @[extern] axiom bad : Nat -/',
    '/- outer /- nested sorryAx -/ still comment: local axiom bad : Nat -/',
    '/--/ " -/\ndef afterSlashDoc : String := "sorry"',
    'def note : String := "sorry sorryAx admit unsafe axiom foo : Nat"',
    'def openBrace : String := "{"\ndef noteAfterBrace : String := "sorry"',
    'def panicBrace : String := panic! "{"\ndef noteAfterPanic : String := "no sorry allowed"',
    'def alphaThrowBrace : String := αthrowError "{"\ndef noteAfterAlphaThrow : String := "no sorry allowed"',
    'def alphaThrowAtParenBrace : String := αthrowErrorAt(x) "{"\ndef noteAfterAlphaThrowAtParen : String := "no sorry allowed"',
    'def alphaThrowAtBraceLit : String := αthrowErrorAt{ a := 1 } "{"\ndef noteAfterAlphaThrowAtBrace : String := "no sorry allowed"',
    'def alphaLogNamedBrace : String := αlogNamedError lean.err "{"\ndef noteAfterAlphaLog : String := "no sorry allowed"',
    'def alphaLogNamedAtBrace : String := αlogNamedErrorAt ref lean.err "{"\ndef noteAfterAlphaLogAt : String := "no sorry allowed"',
    'def alphaTraceBrace : String := αtrace[Meta.debug] "{"\ndef noteAfterAlphaTrace : String := "no sorry allowed"',
    'def customBangBrace : String := foo! "{"\ndef noteAfterBang : String := "no sorry allowed"',
    'def dottedRawLookalike (s : S) : String := s.r"\\""\ndef noteAfterDottedR : String := "no sorry"',
    'def zeroHashRaw : String := r"\\"\ndef noteAfterRaw : String := "sorry"',
    'def rawNote : String := r#"sorry " sorryAx admit axiom bad"#',
    'def interpNote : String := s!"escaped \\{sorry\\} {1 + 2} literal axiom {"}"}"',
    'def quoteChar : Char := \'"\'',
    'def escQuoteChar : Char := \'\\"\'',
    'def emojiChar : Char := \'😀\'',
    'def escaped : String := "quote \\" sorryAx /- not a comment"',
    'def afterEscaped : Nat := 1',
    'theorem my_axiom_lemma (st\' x₀\' : Nat) : True := trivial',
    'theorem axiom\' : True := trivial',
    'def admit? : Bool := true',
    'def axiom₀ : Nat := 0',
    '-- unsafe opaque partial implemented_by extern',
    'def noteExtra : String := "unsafe opaque partial implemented_by extern"',
    'def unsafe_name : Nat := 0',
    'def opaque_helper : Nat := 0',
    'def partial_sum : Nat := 0',
    'def extern_id : Nat := 0',
    'def my_implemented_by : Nat := 0',
    '#print axioms my_axiom_lemma',
  ].join('\n');

  assert.deepEqual(findForbiddenLeanDeclarations(benign), []);

  const stripped = stripLeanCommentsAndStrings('line1 -- sorry\n/- a /- b -/ c -/\nline3 := "axiom"\n');
  assert.equal(stripped.split('\n').length, 4);
  assert.equal(stripped.includes('sorry'), false);
  assert.equal(stripped.includes('axiom'), false);
});

test('collectTargetLeanFiles rejects symbolic links fail-closed', () => {
  const tmpFile = mkdtempSync(join(tmpdir(), 'ava-lean-symlink-file-'));
  const tmpRoot = mkdtempSync(join(tmpdir(), 'ava-lean-symlink-root-'));
  const tmpDir = mkdtempSync(join(tmpdir(), 'ava-lean-symlink-dir-'));
  try {
    mkdirSync(join(tmpFile, 'AVAFormal'));
    writeFileSync(join(tmpFile, 'AVAFormal.lean'), 'import AVAFormal.Ok\n');
    writeFileSync(join(tmpFile, 'AVAFormal', 'Ok.lean'), 'theorem ok : True := trivial\n');
    writeFileSync(join(tmpFile, 'Outside.lean'), 'axiom bad : False\n');
    assert.equal(collectTargetLeanFiles(tmpFile).length, 2);

    symlinkSync(join(tmpFile, 'Outside.lean'), join(tmpFile, 'AVAFormal', 'Linked.lean'));
    assert.throws(
      () => collectTargetLeanFiles(tmpFile),
      /Symbolic links are not allowed under formal\/lean/
    );

    mkdirSync(join(tmpRoot, 'AVAFormal'));
    writeFileSync(join(tmpRoot, 'AVAFormal', 'Ok.lean'), 'theorem ok : True := trivial\n');
    writeFileSync(join(tmpRoot, 'OutsideRoot.lean'), 'import AVAFormal.Ok\n');
    symlinkSync(join(tmpRoot, 'OutsideRoot.lean'), join(tmpRoot, 'AVAFormal.lean'));
    assert.throws(
      () => collectTargetLeanFiles(tmpRoot),
      /Symbolic links are not allowed under formal\/lean: AVAFormal\.lean/
    );

    mkdirSync(join(tmpDir, 'AVAFormal'));
    mkdirSync(join(tmpDir, 'OutsideDir'));
    writeFileSync(join(tmpDir, 'AVAFormal.lean'), 'import AVAFormal.Ok\n');
    writeFileSync(join(tmpDir, 'AVAFormal', 'Ok.lean'), 'theorem ok : True := trivial\n');
    writeFileSync(join(tmpDir, 'OutsideDir', 'Bad.lean'), 'axiom bad : False\n');
    symlinkSync(join(tmpDir, 'OutsideDir'), join(tmpDir, 'AVAFormal', 'LinkedDir'));
    assert.throws(
      () => collectTargetLeanFiles(tmpDir),
      /Symbolic links are not allowed under formal\/lean: AVAFormal[\\/]LinkedDir/
    );
  } finally {
    rmSync(tmpFile, { recursive: true, force: true });
    rmSync(tmpRoot, { recursive: true, force: true });
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('buildKernelAuditProgram isolates elaboration and checks strict module path segments', () => {
  const leanRoot = '/virtual/formal/lean';
  const files = [
    join(leanRoot, 'AVAFormal.lean'),
    join(leanRoot, 'AVAFormal', 'Axiom4Dependencies.lean'),
  ];
  const { modules, program } = buildKernelAuditProgram(files, leanRoot);
  assert.deepEqual(modules, ['AVAFormal', 'AVAFormal.Axiom4Dependencies']);
  assert.equal(/^import AVAFormal/m.test(program), false);
  assert.match(program, /importModules #\[\{ module := `AVAFormal, importAll := true \}\] \{\} \(loadExts := false\)/);
  assert.match(program, /env\.header\.moduleData\[idx\]!\.constants/);
  assert.match(program, /\.axiomInfo _/);
  assert.match(program, /\.opaqueInfo _/);
  assert.match(program, /cinfo\.isUnsafe/);
  assert.match(program, /\.str \(\.str indName "ctorIdx"\) "_impl"/);
  assert.match(program, /env\.find\? indName/);
  assert.match(program, /some \(\.inductInfo ind\) => !ind\.isUnsafe/);
  assert.match(program, /`AVAFormal\.Axiom4Dependencies/);

  assert.throws(
    () => buildKernelAuditProgram([join(leanRoot, 'AVAFormal', 'Bad..Name.lean')], leanRoot),
    /Invalid Lean module path/
  );
  assert.throws(
    () => buildKernelAuditProgram([join(leanRoot, 'AVAFormal', 'Foo.Bar.lean')], leanRoot),
    /Invalid Lean module path/
  );
});

test('audit helpers throw errors instead of calling process.exit', async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), 'ava-lean-helpers-'));
  try {
    const cleanFile = join(tmpDir, 'Clean.lean');
    const badFile = join(tmpDir, 'Bad.lean');
    const auditFile = join(tmpDir, 'AxiomAudit.lean');
    writeFileSync(cleanFile, 'theorem ok : True := trivial\n');
    writeFileSync(badFile, 'axiom bad : False\n');
    writeFileSync(auditFile, '#print axioms AVAFormal.Ok.ok\n');

    assert.doesNotThrow(() => checkNoForbiddenDeclarations([cleanFile], tmpDir));
    assert.throws(
      () => checkNoForbiddenDeclarations([badFile], tmpDir),
      /Bad\.lean:1:axiom bad : False\nForbidden sorry\/admit\/axiom\/unsafe\/opaque\/partial\/implemented_by\/extern found in formal\/lean/,
    );
    for (const [label, src] of [
      ['Unsafe.lean', 'unsafe def bad : Nat := 0\n'],
      ['Opaque.lean', 'opaque bad : Nat := 0\n'],
      ['Partial.lean', 'partial def loop (n : Nat) : Nat := loop n\n'],
      ['Extern.lean', '@[extern "c_fn"] def bad (x : Nat) : Nat := x\n'],
      ['ImplBy.lean', '@[implemented_by badImpl] def bad : Nat := 0\n'],
    ]) {
      const f = join(tmpDir, label);
      writeFileSync(f, src);
      assert.throws(
        () => checkNoForbiddenDeclarations([f], tmpDir),
        /Forbidden sorry\/admit\/axiom\/unsafe\/opaque\/partial\/implemented_by\/extern found in formal\/lean/,
        `Expected ${label} to fail checkNoForbiddenDeclarations`,
      );
    }

    const okAudit = await checkStandardAxiomsOnly('', {
      auditFile,
      run: async () => ({
        stdout: "'AVAFormal.Ok.ok' depends on axioms: [propext, Classical.choice, Quot.sound]\n",
        stderr: '',
      }),
    });
    assert.equal(okAudit.count, 1);
    assert.equal(okAudit.expectedCount, 1);

    await assert.rejects(
      () => checkStandardAxiomsOnly('', {
        auditFile,
        run: async () => ({
          stdout: "'AVAFormal.Ok.ok' depends on axioms: [sorryAx]\n",
          stderr: 'warn',
        }),
      }),
      (err) => {
        assert.match(err.message, /Disallowed axiom "sorryAx" on AVAFormal\.Ok\.ok/);
        assert.equal(err.stderr, 'warn');
        return true;
      },
    );

    await assert.rejects(
      () => checkStandardAxiomsOnly('', {
        auditFile,
        run: async () => ({ stdout: '', stderr: '' }),
      }),
      /Expected 1 audited theorems, parsed 0/,
    );

    const leanRoot = '/virtual/formal/lean';
    const files = [join(leanRoot, 'AVAFormal.lean'), join(leanRoot, 'AVAFormal', 'Ok.lean')];
    const okKernel = await checkAllModuleConstantsKernel(files, '', {
      leanRoot,
      run: async () => ({ stdout: 'AVA_KERNEL_AUDIT_OK:2:42\n', stderr: '' }),
    });
    assert.equal(okKernel.checkedMods, 2);
    assert.equal(okKernel.checkedConsts, 42);

    await assert.rejects(
      () => checkAllModuleConstantsKernel(files, '', {
        leanRoot,
        run: async () => ({ stdout: 'AVA_KERNEL_AUDIT_OK:1:42\n', stderr: 'err' }),
      }),
      (err) => {
        assert.match(err.message, /Unexpected Lean kernel audit output \(expected 2 modules\)/);
        assert.equal(err.stderr, 'err');
        return true;
      },
    );

    await assert.rejects(
      () => checkAllModuleConstantsKernel(files, '', {
        leanRoot,
        run: async () => ({ stdout: 'AVA_KERNEL_AUDIT_OK:2:0\n', stderr: '' }),
      }),
      /Unexpected Lean kernel audit output \(expected 2 modules\)/,
    );

    for (const kernelErrMsg of [
      'Disallowed opaque declaration: AVAFormal.Ok.badOpaque in AVAFormal.Ok',
      'Disallowed unsafe declaration: AVAFormal.Ok.badUnsafe in AVAFormal.Ok',
    ]) {
      await assert.rejects(
        () => checkAllModuleConstantsKernel(files, '', {
          leanRoot,
          run: async () => {
            const err = new Error('Lean kernel module audit failed with exit code 1');
            err.stderr = kernelErrMsg;
            throw err;
          },
        }),
        (err) => {
          assert.match(err.stderr, new RegExp(kernelErrMsg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
          return true;
        },
      );
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

async function waitForPidExit(pid, timeoutMs = 1_500) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      process.kill(pid, 0);
    } catch (err) {
      if (err.code === 'ESRCH') return;
      throw err;
    }
    await new Promise((r) => setTimeout(r, 20));
  }
  assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' });
}

test('runLean terminates grandchild process group on maxBuffer overflow and parallel abort', async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), 'ava-lean-proc-'));
  const pidFiles = [];
  try {
    const preAborted = new AbortController();
    preAborted.abort(new Error('already aborted'));
    await assert.rejects(
      () => runLean(['--version'], tmpDir, { label: 'pre-abort', signal: preAborted.signal }),
      /already aborted/,
    );

    const fakeLake = join(tmpDir, 'lake');
    writeFileSync(
      fakeLake,
      `#!/bin/sh
mode="$3"
pidfile="$4"
sleep 60 &
gpid=$!
printf '%s\\n' "$gpid" > "$pidfile.tmp"
mv "$pidfile.tmp" "$pidfile"
if [ "$mode" = "overflow" ]; then
  yes 0123456789abcdef | head -c 4096
  wait "$gpid"
elif [ "$mode" = "hang" ]; then
  wait "$gpid"
fi
`,
    );
    chmodSync(fakeLake, 0o755);
    const pathEnv = `${tmpDir}${delimiter}${process.env.PATH ?? ''}`;

    const overflowPidFile = join(tmpDir, 'overflow.pid');
    pidFiles.push(overflowPidFile);
    await assert.rejects(
      () => runLean(['overflow', overflowPidFile], pathEnv, { label: 'overflow-test', maxBuffer: 128 }),
      /overflow-test output exceeded maxBuffer \(128 bytes\)/,
    );
    const overflowGrandchild = Number(readFileSync(overflowPidFile, 'utf8').trim());
    assert.ok(Number.isInteger(overflowGrandchild) && overflowGrandchild > 0);
    await waitForPidExit(overflowGrandchild);

    const hangPidFile = join(tmpDir, 'hang.pid');
    pidFiles.push(hangPidFile);
    const failingErr = new Error('primary sibling failed');
    failingErr.stdout = 'primary-stdout';
    failingErr.stderr = 'primary-stderr';

    await assert.rejects(
      () => runParallelFailFast([
        (signal) => runLean(['hang', hangPidFile], pathEnv, { label: 'hang-test', signal }),
        async () => {
          const deadline = Date.now() + 5_000;
          while (!existsSync(hangPidFile) && Date.now() < deadline) {
            await new Promise((r) => setTimeout(r, 20));
          }
          assert.ok(existsSync(hangPidFile), 'fake lake must publish grandchild pid before sibling fails');
          throw failingErr;
        },
      ]),
      (err) => {
        assert.equal(err, failingErr);
        assert.equal(err.stdout, 'primary-stdout');
        assert.equal(err.stderr, 'primary-stderr');
        return true;
      },
    );
    const hangGrandchild = Number(readFileSync(hangPidFile, 'utf8').trim());
    assert.ok(Number.isInteger(hangGrandchild) && hangGrandchild > 0);
    await waitForPidExit(hangGrandchild);
  } finally {
    for (const pf of pidFiles) {
      if (existsSync(pf)) {
        const pid = Number(readFileSync(pf, 'utf8').trim());
        if (Number.isInteger(pid) && pid > 0) {
          try { process.kill(pid, 'SIGKILL'); } catch {}
        }
      }
    }
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('verify_lean_axioms CLI terminates detached lake process groups on SIGTERM and exits 143', async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), 'ava-lean-sigterm-'));
  const elanBin = join(tmpDir, '.elan', 'bin');
  const pidDir = join(tmpDir, 'pids');
  mkdirSync(elanBin, { recursive: true });
  mkdirSync(pidDir, { recursive: true });
  const fakeLake = join(elanBin, 'lake');
  writeFileSync(
    fakeLake,
    `#!/bin/sh
sleep 60 &
gpid=$!
printf '%s\\n' "$gpid" > "$AVA_TEST_PID_DIR/p-$$.tmp"
mv "$AVA_TEST_PID_DIR/p-$$.tmp" "$AVA_TEST_PID_DIR/p-$$.pid"
wait "$gpid"
`,
  );
  chmodSync(fakeLake, 0o755);

  const scriptPath = resolve(fileURLToPath(new URL('../../scripts/verify_lean_axioms.mjs', import.meta.url)));
  const proc = spawn(process.execPath, [scriptPath], {
    env: { ...process.env, HOME: tmpDir, AVA_TEST_PID_DIR: pidDir },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  proc.stderr.on('data', (chunk) => { stderr += chunk.toString('utf8'); });
  const recordedPids = [];
  try {
    const deadline = Date.now() + 5_000;
    while (Date.now() < deadline) {
      const files = readdirSync(pidDir).filter((f) => f.endsWith('.pid'));
      if (files.length >= 2) {
        for (const f of files) {
          const pid = Number(readFileSync(join(pidDir, f), 'utf8').trim());
          if (Number.isInteger(pid) && pid > 0) recordedPids.push(pid);
        }
        break;
      }
      if (proc.exitCode !== null || proc.signalCode !== null) {
        throw new Error(`CLI exited early (${proc.signalCode || proc.exitCode}): ${stderr}`);
      }
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.equal(recordedPids.length, 2, `expected both parallel lake workers to spawn grandchildren; stderr=${stderr}`);

    const closed = once(proc, 'close');
    proc.kill('SIGTERM');
    const [code, sig] = await closed;
    assert.equal(sig, null, `expected clean exit(143), got signal ${sig}; stderr=${stderr}`);
    assert.equal(code, 143, `expected exit code 143, got ${code}; stderr=${stderr}`);
    for (const pid of recordedPids) {
      await waitForPidExit(pid);
    }
  } finally {
    if (proc.exitCode === null && proc.signalCode === null) {
      try { proc.kill('SIGKILL'); } catch {}
    }
    for (const pid of recordedPids) {
      try { process.kill(pid, 'SIGKILL'); } catch {}
    }
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('buildLeanPathEnv honors ELAN_HOME and falls back to ~/.elan/bin', () => {
  const customHome = join(tmpdir(), 'custom-elan-home');
  assert.equal(buildLeanPathEnv({ ELAN_HOME: customHome, PATH: '/usr/bin' }), `${join(customHome, 'bin')}${delimiter}/usr/bin`);
  assert.equal(buildLeanPathEnv({ ELAN_HOME: customHome }), join(customHome, 'bin'));
  const fallback = buildLeanPathEnv({ PATH: '/usr/bin' });
  assert.ok(fallback.endsWith(`${delimiter}/usr/bin`));
  assert.ok(fallback.includes(join('.elan', 'bin')));
});
