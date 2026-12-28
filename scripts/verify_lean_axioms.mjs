#!/usr/bin/env node
/**
 * Verifies Lean 4 formal proof hygiene:
 * 1. Zero `sorry`, `sorryAx`, `admit`, `axiom`, `unsafe`, `opaque`, `partial`, `implemented_by`,
 *    or `extern` declarations in `formal/lean/AVAFormal.lean` and `formal/lean/AVAFormal/**`
 *    (rejecting symlinks fail-closed).
 * 2. Every `#print axioms` theorem in `formal/lean/AVAFormal/AxiomAudit.lean` depends only
 *    on standard Lean 4 axioms (`propext`, `Classical.choice`, `Quot.sound`).
 * 3. Every compiled constant (public and private, including Lean 4 `module` `.olean.private`)
 *    across all `AVAFormal` modules is verified via isolated `Lean.importModules`
 *    (`importAll := true`, `loadExts := false`) to declare zero custom axioms, opaque constants,
 *    or unsafe declarations (except compiler-generated safe inductive `ctorIdx._impl`), and depend
 *    only on standard axioms, with no unimported orphan `.lean` modules.
 */
import { spawn } from 'node:child_process';
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { delimiter, dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  installSignalAbort,
  isMainModule,
  isPathWithin,
  runParallelFailFast,
  signalProcessGroup,
  stopProcessGroupWithEscalation,
  throwIfAborted,
} from './script-helpers.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const LEAN_ROOT = resolve(REPO_ROOT, 'formal/lean');
const AUDIT_FILE = resolve(LEAN_ROOT, 'AVAFormal/AxiomAudit.lean');
const ALLOWED_AXIOMS = new Set(['propext', 'Classical.choice', 'Quot.sound']);
const FORBIDDEN_RE = /(?:sorryAx|sorry|admit|axiom|unsafe|opaque|partial|implemented_by|extern)/g;
const LEAN_IDENT_CHAR_CLASS = "\\p{L}\\p{N}_?!'\\u2070-\\u209F";
const LEAN_IDENT_CHAR_RE = new RegExp(`[${LEAN_IDENT_CHAR_CLASS}]`, 'u');
const LEAN_SEGMENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const INTERP_DIRECT_PREFIX_RE = new RegExp(
  `(?:(?:^|[^.${LEAN_IDENT_CHAR_CLASS}])(?:s|m|f|(?:IO\\.)?(?:println|eprintln))!|(?<![${LEAN_IDENT_CHAR_CLASS}])(?:dbg_trace|throwError|logInfo|logWarning|logError))$`,
  'u',
);
const INTERP_ONE_ARG_PREFIX_RE = new RegExp(
  `(?<![${LEAN_IDENT_CHAR_CLASS}])(?:throwErrorAt|logInfoAt|logWarningAt|logErrorAt|logNamedInfo|logNamedWarning|logNamedError|throwNamedError)\\s*$`,
  'u',
);
const INTERP_TWO_ARG_PREFIX_RE = new RegExp(
  `(?<![${LEAN_IDENT_CHAR_CLASS}])(?:logNamedInfoAt|logNamedWarningAt|logNamedErrorAt|throwNamedErrorAt)\\s*$`,
  'u',
);
const INTERP_TRACE_PREFIX_RE = new RegExp(
  `(?<![${LEAN_IDENT_CHAR_CLASS}])trace\\s*$`,
  'u',
);
const PRINT_AXIOM_RE = /^#print axioms\s+/gm;
const AXIOM_OUTPUT_RE = /'(AVAFormal\.[^']+)'\s+(?:does not depend on any axioms|depends on axioms:\s*\[([^\]]*)\])/g;
const KERNEL_AUDIT_OK_RE = /^AVA_KERNEL_AUDIT_OK:(?<mods>\d+):(?<consts>\d+)$/m;

function isIdentCharBefore(source, i) {
  if (i <= 0) return false;
  const code = source.charCodeAt(i - 1);
  const cp = code >= 0xdc00 && code <= 0xdfff && i >= 2
    ? source.codePointAt(i - 2)
    : code;
  return LEAN_IDENT_CHAR_RE.test(String.fromCodePoint(cp));
}

function isIdentCharAt(source, i) {
  if (i < 0 || i >= source.length) return false;
  const cp = source.codePointAt(i);
  return cp !== undefined && LEAN_IDENT_CHAR_RE.test(String.fromCodePoint(cp));
}

function findMatchingOpen(str, openCh, closeCh) {
  let depth = 0;
  for (let idx = str.length - 1; idx >= 0; idx -= 1) {
    if (str[idx] === closeCh) depth += 1;
    else if (str[idx] === openCh) {
      depth -= 1;
      if (depth === 0) return idx;
    }
  }
  return -1;
}

function findTrailingArgStart(str) {
  const trimmed = str.trimEnd();
  if (!trimmed) return -1;
  let idx = trimmed.length;
  while (idx > 0 && !/\s/.test(trimmed[idx - 1])) {
    const ch = trimmed[idx - 1];
    if (ch === ')') {
      idx = findMatchingOpen(trimmed.slice(0, idx), '(', ')');
      if (idx < 0) return -1;
      break;
    }
    if (ch === '}') {
      idx = findMatchingOpen(trimmed.slice(0, idx), '{', '}');
      if (idx < 0) return -1;
      if (idx > 0 && trimmed[idx - 1] === '.') continue;
      break;
    }
    if (ch === ']') {
      idx = findMatchingOpen(trimmed.slice(0, idx), '[', ']');
      if (idx < 0) return -1;
      continue;
    }
    idx -= 1;
  }
  return idx;
}

/**
 * Checks whether comment/string-stripped prefix `strippedPrefix` immediately before `"` is a
 * Lean 4 interpolated-string head (`s!`, `m!`, `f!`, `println!`, `eprintln!`, `dbg_trace`,
 * `throwError`, `log{Info,Warning,Error}`, `trace[...]`, 1-arg `throwErrorAt`/`log*At <ref>`
 * or `throwNamedError`/`logNamed* <name>`, or 2-arg `throwNamedErrorAt`/`logNamed*At <ref> <name>`),
 * excluding plain-string heads like `panic!`.
 */
function isInterpolatedStringPrefix(strippedPrefix) {
  const trimmed = strippedPrefix.trimEnd();
  if (INTERP_DIRECT_PREFIX_RE.test(trimmed)) return true;
  if (trimmed.endsWith(']')) {
    const open = findMatchingOpen(trimmed, '[', ']');
    if (open > 0 && INTERP_TRACE_PREFIX_RE.test(trimmed.slice(0, open))) return true;
  }
  const arg1Start = findTrailingArgStart(trimmed);
  if (arg1Start <= 0) return false;
  const beforeArg1 = trimmed.slice(0, arg1Start);
  if (INTERP_ONE_ARG_PREFIX_RE.test(beforeArg1)) return true;
  const arg2Start = findTrailingArgStart(beforeArg1);
  return arg2Start > 0 && INTERP_TWO_ARG_PREFIX_RE.test(beforeArg1.slice(0, arg2Start));
}

/**
 * Strips Lean 4 `--` line comments, nested `/- ... -/` (and `/--`, `/-!`) block comments,
 * char literals, standard strings, raw strings (`r"..."`, `r#"..."#`), and interpolated
 * string text (preserving live `{...}` expressions) while keeping newlines so line numbers
 * stay accurate.
 */
export function stripLeanCommentsAndStrings(source) {
  let out = '';
  let i = 0;
  /** @type {{ kind: 'code' } | { kind: 'block', depth: number } | { kind: 'raw', hashes: number } | { kind: 'string', interp: boolean }} */
  let state = { kind: 'code' };
  const interpBraceDepths = [];
  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];
    if (state.kind === 'block') {
      if (ch === '/' && next === '-') {
        state.depth += 1;
        out += '  ';
        i += 2;
      } else if (ch === '-' && next === '/') {
        state.depth -= 1;
        if (state.depth === 0) state = { kind: 'code' };
        out += '  ';
        i += 2;
      } else {
        out += ch === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }
    if (state.kind === 'raw') {
      if (ch === '"') {
        let hashes = 0;
        while (hashes < state.hashes && source[i + 1 + hashes] === '#') hashes += 1;
        if (hashes === state.hashes) {
          out += '"' + '#'.repeat(hashes);
          i += 1 + hashes;
          state = { kind: 'code' };
          continue;
        }
      }
      out += ch === '\n' ? '\n' : ' ';
      i += 1;
      continue;
    }
    if (state.kind === 'string') {
      if (ch === '\\' && i + 1 < source.length) {
        out += next === '\n' ? ' \n' : '  ';
        i += 2;
      } else if (state.interp && ch === '{') {
        interpBraceDepths.push(0);
        state = { kind: 'code' };
        out += '{';
        i += 1;
      } else if (ch === '"') {
        state = { kind: 'code' };
        out += '"';
        i += 1;
      } else {
        out += ch === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }
    // Lean 4 guillemet-escaped identifier `«...»`: consume atomically so inner quotes/slashes
    // cannot open strings or comments, while preserving text for forbidden-keyword matching.
    if (ch === '«') {
      const start = i;
      i += 1;
      while (i < source.length && source[i] !== '»') i += 1;
      if (i < source.length) i += 1;
      out += source.slice(start, i);
      continue;
    }
    if (interpBraceDepths.length > 0) {
      if (ch === '{') {
        interpBraceDepths[interpBraceDepths.length - 1] += 1;
        out += '{';
        i += 1;
        continue;
      }
      if (ch === '}') {
        if (interpBraceDepths[interpBraceDepths.length - 1] === 0) {
          interpBraceDepths.pop();
          state = { kind: 'string', interp: true };
        } else {
          interpBraceDepths[interpBraceDepths.length - 1] -= 1;
        }
        out += '}';
        i += 1;
        continue;
      }
    }
    // Lean 4 raw string literal: r"...", r#"..."#, etc. (not part of an identifier or `.r` field)
    if (
      ch === 'r'
      && (next === '#' || next === '"')
      && !isIdentCharBefore(source, i)
      && source[i - 1] !== '.'
    ) {
      let j = i + 1;
      while (j < source.length && source[j] === '#') j += 1;
      if (source[j] === '"') {
        const hashes = j - (i + 1);
        state = { kind: 'raw', hashes };
        out += 'r' + '#'.repeat(hashes) + '"';
        i = j + 1;
        continue;
      }
    }
    // Lean 4 Char literal: 'c', '\n', '\"', '\xHH', '\uHHHH' (not a prime suffix like st' or x₀')
    if (ch === '\'' && !isIdentCharBefore(source, i)) {
      let end = -1;
      if (next === '\\' && i + 2 < source.length) {
        const esc = source[i + 2];
        if (esc === 'x' && i + 5 < source.length && source[i + 5] === '\'') {
          end = i + 5;
        } else if (esc === 'u' && i + 7 < source.length && source[i + 7] === '\'') {
          end = i + 7;
        } else if (i + 3 < source.length && source[i + 3] === '\'') {
          end = i + 3;
        }
      } else if (next !== undefined && next !== '\'' && next !== '\n') {
        const cp = source.codePointAt(i + 1);
        const charLen = cp !== undefined && cp > 0xffff ? 2 : 1;
        if (source[i + 1 + charLen] === '\'') end = i + 1 + charLen;
      }
      if (end !== -1) {
        out += '\'' + ' '.repeat(end - i - 1) + '\'';
        i = end + 1;
        continue;
      }
    }
    if (ch === '"') {
      state = { kind: 'string', interp: isInterpolatedStringPrefix(out) };
      out += '"';
      i += 1;
    } else if (ch === '/' && next === '-') {
      state = { kind: 'block', depth: 1 };
      // `/--` and `/-!` are 3-char openers in Lean 4, so `/--/ ... -/` must not close at index 2.
      if (source[i + 2] === '-' || source[i + 2] === '!') {
        out += '   ';
        i += 3;
      } else {
        out += '  ';
        i += 2;
      }
    } else if (ch === '-' && next === '-') {
      out += '  ';
      i += 2;
      while (i < source.length && source[i] !== '\n') {
        out += ' ';
        i += 1;
      }
    } else {
      out += ch;
      i += 1;
    }
  }
  return out;
}

/**
 * Returns 1-based `{ line, text }` hits for forbidden `sorry`, `sorryAx`, `admit`, `axiom`,
 * `unsafe`, `opaque`, `partial`, `implemented_by`, or `extern` keywords after stripping
 * comments, char literals, and string literals.
 */
export function findForbiddenLeanDeclarations(source) {
  const cleaned = stripLeanCommentsAndStrings(source);
  const originalLines = source.split(/\r?\n/);
  const hits = [];
  const seenLines = new Set();
  FORBIDDEN_RE.lastIndex = 0;
  for (const match of cleaned.matchAll(FORBIDDEN_RE)) {
    const start = match.index;
    const end = start + match[0].length;
    if (isIdentCharBefore(cleaned, start) || isIdentCharAt(cleaned, end)) continue;
    let line = 1;
    for (let i = 0; i < start; i += 1) {
      if (cleaned.charCodeAt(i) === 10) line += 1;
    }
    if (seenLines.has(line)) continue;
    seenLines.add(line);
    hits.push({ line, text: originalLines[line - 1] ?? '' });
  }
  return hits;
}

function assertNotSymlink(isLink, label) {
  if (isLink) {
    throw new Error(`Symbolic links are not allowed under formal/lean: ${label}`);
  }
}

function collectLeanFiles(dir, leanRoot, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    assertNotSymlink(entry.isSymbolicLink(), relative(leanRoot, full));
    if (entry.isDirectory()) {
      collectLeanFiles(full, leanRoot, out);
    } else if (entry.isFile() && entry.name.endsWith('.lean')) {
      out.push(full);
    }
  }
  return out;
}

export function collectTargetLeanFiles(leanRoot = LEAN_ROOT) {
  const rootFile = resolve(leanRoot, 'AVAFormal.lean');
  const rootDir = resolve(leanRoot, 'AVAFormal');
  assertNotSymlink(lstatSync(rootFile).isSymbolicLink(), 'AVAFormal.lean');
  assertNotSymlink(lstatSync(rootDir).isSymbolicLink(), 'AVAFormal');
  return [rootFile, ...collectLeanFiles(rootDir, leanRoot)].sort();
}

function leanModuleNameForFile(file, leanRoot = LEAN_ROOT) {
  const rel = relative(leanRoot, file);
  if (!rel.endsWith('.lean')) {
    throw new Error(`Invalid Lean module path under formal/lean: ${file}`);
  }
  const segments = rel.slice(0, -'.lean'.length).split(/[\\/]/);
  if (segments.length === 0 || segments.some(seg => !LEAN_SEGMENT_RE.test(seg))) {
    throw new Error(`Invalid Lean module path under formal/lean: ${file}`);
  }
  return segments.join('.');
}

export function buildKernelAuditProgram(files, leanRoot = LEAN_ROOT) {
  const modules = files.map(file => leanModuleNameForFile(file, leanRoot));
  const allowedList = [...ALLOWED_AXIOMS].map(a => `\`${a}`).join(', ');
  const targetList = modules.map(m => `\`${m}`).join(', ');
  const program = `import Lean

open Lean

#eval show IO Unit from do
  initSearchPath (← findSysroot)
  let env ← importModules #[{ module := \`AVAFormal, importAll := true }] {} (loadExts := false)
  let allowed : List Name := [${allowedList}]
  let targets : List Name := [${targetList}]
  let isAllowedCompilerUnsafe (cinfo : ConstantInfo) : Bool :=
    match cinfo with
    | .defnInfo _ =>
      match cinfo.name with
      | .str (.str indName "ctorIdx") "_impl" =>
        env.contains (.str indName "ctorIdx") &&
        match env.find? indName with
        | some (.inductInfo ind) => !ind.isUnsafe
        | _ => false
      | _ => false
    | _ => false
  let ((checkedMods, checkedConsts), _) ← (show CoreM (Nat × Nat) from do
    let mut checkedMods := 0
    let mut checkedConsts := 0
    for idx in [:env.header.moduleNames.size] do
      let modName := env.header.moduleNames[idx]!
      if targets.contains modName then
        checkedMods := checkedMods + 1
        for cinfo in env.header.moduleData[idx]!.constants do
          match cinfo with
          | .axiomInfo _ =>
            throwError "Disallowed custom axiom declaration: {cinfo.name} in {modName}"
          | .opaqueInfo _ =>
            throwError "Disallowed opaque declaration: {cinfo.name} in {modName}"
          | _ => pure ()
          if cinfo.isUnsafe && !isAllowedCompilerUnsafe cinfo then
            throwError "Disallowed unsafe declaration: {cinfo.name} in {modName}"
        for c in env.header.moduleData[idx]!.constNames do
          checkedConsts := checkedConsts + 1
          match env.find? c with
          | some (.axiomInfo _) =>
            throwError "Disallowed custom axiom declaration: {c} in {modName}"
          | some (.opaqueInfo _) =>
            throwError "Disallowed opaque declaration: {c} in {modName}"
          | some cinfo =>
            if cinfo.isUnsafe && !isAllowedCompilerUnsafe cinfo then
              throwError "Disallowed unsafe declaration: {c} in {modName}"
          | none =>
            throwError "Missing constant {c} in environment for {modName}"
          let axioms ← collectAxioms c
          for ax in axioms do
            if !allowed.contains ax then
              throwError "Disallowed axiom {ax} on {c} in {modName}"
    if checkedMods != targets.length then
      throwError "Expected {targets.length} AVAFormal modules, checked {checkedMods}"
    return (checkedMods, checkedConsts)
  ).toIO { fileName := "<audit>", fileMap := default } { env }
  IO.println s!"AVA_KERNEL_AUDIT_OK:{checkedMods}:{checkedConsts}"
`;
  return { modules, program };
}

export function buildLeanPathEnv(env = process.env) {
  const elanBin = join(env.ELAN_HOME || join(homedir(), '.elan'), 'bin');
  return env.PATH ? `${elanBin}${delimiter}${env.PATH}` : elanBin;
}

const MAX_OUTPUT_BYTES = 16 * 1024 * 1024;

function attachOutput(err, stdout, stderr) {
  err.stdout = stdout;
  err.stderr = stderr;
  return err;
}

export function runLean(
  args,
  pathEnv,
  { input, label = 'lake env lean', signal, maxBuffer = MAX_OUTPUT_BYTES, activeChildren } = {},
) {
  try {
    throwIfAborted(signal, `${label} aborted`);
  } catch (err) {
    return Promise.reject(err);
  }
  return new Promise((resolvePromise, rejectPromise) => {
    let settled = false;
    let failErr = null;
    let cancelEscalation = null;
    const stdoutChunks = [];
    const stderrChunks = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;

    const child = spawn('lake', ['env', 'lean', ...args], {
      cwd: LEAN_ROOT,
      env: { ...process.env, PATH: pathEnv },
      stdio: [input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'],
      detached: true,
    });
    activeChildren?.add(child);

    const cleanup = () => {
      signal?.removeEventListener('abort', onAbort);
      cancelEscalation?.();
      cancelEscalation = null;
      activeChildren?.delete(child);
    };
    const finishError = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      rejectPromise(err);
    };
    const finishOk = (value) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolvePromise(value);
    };
    const getOutput = () => ({
      stdout: Buffer.concat(stdoutChunks).toString('utf8'),
      stderr: Buffer.concat(stderrChunks).toString('utf8'),
    });

    const terminateGroup = (sig = 'SIGTERM') => {
      if (!cancelEscalation) {
        cancelEscalation = stopProcessGroupWithEscalation(child, sig, 3_000);
      }
    };

    const onAbort = () => {
      if (!failErr) {
        failErr = new Error(`${label} aborted`, { cause: signal.reason });
      }
      terminateGroup(signal.reason?.signal === 'SIGINT' ? 'SIGINT' : 'SIGTERM');
    };
    signal?.addEventListener('abort', onAbort, { once: true });

    const recordChunk = (chunks, chunk, currentBytes) => {
      if (currentBytes + chunk.length > maxBuffer) {
        const remaining = maxBuffer - currentBytes;
        if (remaining > 0) chunks.push(chunk.subarray(0, remaining));
        if (!failErr) {
          failErr = new Error(`${label} output exceeded maxBuffer (${maxBuffer} bytes)`);
          terminateGroup();
        }
        return maxBuffer;
      }
      chunks.push(chunk);
      return currentBytes + chunk.length;
    };

    child.stdout.on('data', (chunk) => {
      stdoutBytes = recordChunk(stdoutChunks, chunk, stdoutBytes);
    });
    child.stderr.on('data', (chunk) => {
      stderrBytes = recordChunk(stderrChunks, chunk, stderrBytes);
    });
    child.on('error', (err) => {
      const { stdout, stderr } = getOutput();
      finishError(attachOutput(new Error(`Failed to execute ${label}: ${err.message}`), stdout, stderr));
    });
    child.on('close', (code, sig) => {
      if (settled) return;
      const { stdout, stderr } = getOutput();
      if (failErr) {
        finishError(attachOutput(failErr, stdout, stderr));
        return;
      }
      if (code !== 0) {
        const reason = sig ? `signal ${sig}` : `exit code ${code}`;
        finishError(attachOutput(new Error(`${label} failed with ${reason}`), stdout, stderr));
        return;
      }
      finishOk({ stdout, stderr });
    });

    if (input !== undefined) {
      child.stdin.on('error', () => {});
      child.stdin.end(input, 'utf8');
    }
  });
}

export function checkNoForbiddenDeclarations(files, repoRoot = REPO_ROOT) {
  const hits = [];
  for (const file of files) {
    const source = readFileSync(file, 'utf8');
    for (const hit of findForbiddenLeanDeclarations(source)) {
      hits.push(`${relative(repoRoot, file)}:${hit.line}:${hit.text}`);
    }
  }
  if (hits.length > 0) {
    throw new Error(`${hits.join('\n')}\nForbidden sorry/admit/axiom/unsafe/opaque/partial/implemented_by/extern found in formal/lean`);
  }
}

export async function checkStandardAxiomsOnly(
  pathEnv,
  { auditFile = AUDIT_FILE, run = runLean, signal, activeChildren } = {},
) {
  const auditSrc = readFileSync(auditFile, 'utf8');
  const expectedCount = (auditSrc.match(PRINT_AXIOM_RE) ?? []).length;
  const auditArg = isPathWithin(LEAN_ROOT, auditFile) ? relative(LEAN_ROOT, auditFile) : auditFile;
  const { stdout, stderr } = await run([auditArg], pathEnv, {
    label: `lake env lean ${auditArg}`,
    signal,
    activeChildren,
  });

  let count = 0;
  for (const match of stdout.matchAll(AXIOM_OUTPUT_RE)) {
    count += 1;
    if (match[2] !== undefined) {
      for (const ax of match[2].split(',').map(s => s.trim()).filter(Boolean)) {
        if (!ALLOWED_AXIOMS.has(ax)) {
          throw attachOutput(new Error(`Disallowed axiom "${ax}" on ${match[1]}`), stdout, stderr);
        }
      }
    }
  }
  if (expectedCount === 0 || count !== expectedCount) {
    throw attachOutput(
      new Error(`Expected ${expectedCount} audited theorems, parsed ${count}`),
      stdout,
      stderr,
    );
  }
  return { count, expectedCount, stdout, stderr };
}

export async function checkAllModuleConstantsKernel(
  files,
  pathEnv,
  { leanRoot = LEAN_ROOT, run = runLean, signal, activeChildren } = {},
) {
  const { modules, program } = buildKernelAuditProgram(files, leanRoot);
  const { stdout, stderr } = await run(['--stdin'], pathEnv, {
    input: program,
    label: 'Lean kernel module audit',
    signal,
    activeChildren,
  });
  const okMatch = stdout.match(KERNEL_AUDIT_OK_RE);
  const checkedMods = Number(okMatch?.groups?.mods ?? 0);
  const checkedConsts = Number(okMatch?.groups?.consts ?? 0);
  if (checkedMods !== modules.length || checkedConsts === 0) {
    throw attachOutput(
      new Error(`Unexpected Lean kernel audit output (expected ${modules.length} modules)`),
      stdout,
      stderr,
    );
  }
  return { checkedMods, checkedConsts, expectedMods: modules.length, stdout, stderr };
}

async function main() {
  const files = collectTargetLeanFiles();
  const pathEnv = buildLeanPathEnv();
  checkNoForbiddenDeclarations(files);

  const abortController = new AbortController();
  const activeChildren = new Set();
  const signals = installSignalAbort(abortController, (sig, isFirst) => {
    if (!isFirst) {
      for (const child of activeChildren) {
        signalProcessGroup(child, 'SIGKILL');
      }
    }
  });
  try {
    const [auditResult, kernelResult] = await runParallelFailFast(
      [
        (signal) => checkStandardAxiomsOnly(pathEnv, { signal, activeChildren }),
        (signal) => checkAllModuleConstantsKernel(files, pathEnv, { signal, activeChildren }),
      ],
      { signal: abortController.signal },
    );

    if (auditResult.stdout) process.stdout.write(auditResult.stdout);
    if (auditResult.stderr) process.stderr.write(auditResult.stderr);
    console.log(
      `Verified ${auditResult.count}/${auditResult.expectedCount} theorems depend only on standard Lean 4 axioms.`
    );
    if (kernelResult.stderr) process.stderr.write(kernelResult.stderr);
    console.log(
      `Kernel-verified ${kernelResult.checkedConsts} constants across ${kernelResult.checkedMods}/${kernelResult.expectedMods} AVAFormal modules (zero custom axioms or sorryAx).`
    );
  } catch (err) {
    if (signals.signal) {
      process.exitCode = signals.signal === 'SIGINT' ? 130 : 143;
      return;
    }
    throw err;
  } finally {
    signals.dispose();
  }
}

if (isMainModule(import.meta.url)) {
  try {
    await main();
  } catch (err) {
    if (err?.stdout) process.stdout.write(err.stdout);
    if (err?.stderr) process.stderr.write(err.stderr);
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  }
}
