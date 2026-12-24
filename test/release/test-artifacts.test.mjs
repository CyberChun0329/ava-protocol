import assert from 'node:assert/strict';
import {test} from 'node:test';
import {mkdtemp, mkdir, readFile, readdir, rm, stat, symlink, writeFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {resolve} from 'node:path';
import {gunzipSync} from 'node:zlib';

test('overlapping local runs keep separate files and clean up only their own directory', async () => {
  const { withTempScope } = await import('../../scripts/local-core-harness.mjs');
  const parent = await mkdtemp(resolve('.tmp/harness-'));
  const prefix = resolve(parent, 'bench');
  try {
    await mkdir(prefix);
    await writeFile(resolve(prefix, 'keep'), 'pre-existing');
    await withTempScope(prefix, async (_, first) => {
      await writeFile(resolve(first, 'progress'), 'running');
      await withTempScope(prefix, async (_, second) => {
        assert.notEqual(first, second);
      });
      assert.equal(await readFile(resolve(first, 'progress'), 'utf8'), 'running');
    });
    assert.deepEqual(await readdir(parent), ['bench']);
    assert.equal(await readFile(resolve(prefix, 'keep'), 'utf8'), 'pre-existing');
  } finally {
    await rm(parent, { recursive: true, force: true });
  }
});

test('successful retained tests archive exact state and remove only consumer dependencies',async()=>{
 const {finishTestArtifacts}=await import('../../scripts/test-artifacts.mjs');
 const directory=await mkdtemp(resolve('.tmp/artifact-retention-'));
 const statePath=resolve(directory,'chain-state.json'),consumer=resolve(directory,'consumer');
 const bytes=Buffer.from('{"saved":"exact bytes"}\n'),hash=createHash('sha256').update(bytes).digest('hex');
 const checkpoint=JSON.stringify({status:'saved',sha256:hash});
 try{
  await mkdir(resolve(consumer,'node_modules'),{recursive:true});
  await writeFile(resolve(consumer,'readback.json'),'retained evidence');
  await writeFile(statePath,bytes);await writeFile(`${statePath}.checkpoint.json`,checkpoint);
  let closed=false;
  await finishTestArtifacts({passed:true,close:async()=>{closed=true;},statePath,consumer});
  assert(closed);
  assert.deepEqual(gunzipSync(await readFile(`${statePath}.gz`)),bytes);
  assert.equal(await readFile(`${statePath}.checkpoint.json`,'utf8'),checkpoint);
  assert.equal(await readFile(resolve(consumer,'readback.json'),'utf8'),'retained evidence');
  await assert.rejects(stat(statePath),{code:'ENOENT'});
  await assert.rejects(stat(resolve(consumer,'node_modules')),{code:'ENOENT'});
 }finally{await rm(directory,{recursive:true,force:true});}
});

test('failed tests, failed shutdown and mismatched checkpoints retain original state and diagnostics',async()=>{
 const {finishTestArtifacts}=await import('../../scripts/test-artifacts.mjs');
 for(const mode of ['test-failed','shutdown-failed','hash-mismatch','archive-exists']){
  const directory=await mkdtemp(resolve('.tmp/artifact-retention-'));
  const statePath=resolve(directory,'chain-state.json'),consumer=resolve(directory,'consumer');
  try{
   await mkdir(resolve(consumer,'node_modules'),{recursive:true});await writeFile(statePath,'original');
   await writeFile(`${statePath}.checkpoint.json`,JSON.stringify({status:'saved',sha256:mode==='hash-mismatch'?'0'.repeat(64):createHash('sha256').update('original').digest('hex')}));
   if(mode==='archive-exists')await writeFile(`${statePath}.gz`,'existing archive');
   const run=()=>finishTestArtifacts({passed:mode!=='test-failed',statePath,consumer,
    close:async()=>{if(mode==='shutdown-failed')throw new Error('shutdown failed');}});
   if(mode==='test-failed')await run();else await assert.rejects(run());
   assert.equal(await readFile(statePath,'utf8'),'original');
   assert((await stat(resolve(consumer,'node_modules'))).isDirectory());
   assert(!(await readdir(directory)).some(name=>name.endsWith('.tmp')));
   if(mode==='archive-exists')assert.equal(await readFile(`${statePath}.gz`,'utf8'),'existing archive');
  }finally{await rm(directory,{recursive:true,force:true});}
 }
});

test('successful consumer cleanup unlinks dependencies without removing their shared target',async()=>{
 const {finishTestArtifacts}=await import('../../scripts/test-artifacts.mjs');
 const directory=await mkdtemp(resolve('.tmp/artifact-retention-'));
 const consumer=resolve(directory,'consumer'),shared=resolve(directory,'shared-dependencies');
 try{
  await mkdir(consumer);await mkdir(shared);await writeFile(resolve(shared,'keep.txt'),'shared dependency');
  await symlink(shared,resolve(consumer,'node_modules'),'dir');
  await finishTestArtifacts({passed:true,consumer,close:async()=>{}});
  assert.equal(await readFile(resolve(shared,'keep.txt'),'utf8'),'shared dependency');
  await assert.rejects(stat(resolve(consumer,'node_modules')),{code:'ENOENT'});
 }finally{await rm(directory,{recursive:true,force:true});}
});

test('withTempScope aborts its signal and drains concurrent spawned additions during cleanup', async () => {
  const { spawn } = await import('node:child_process');
  const { startEphemeralAnvil, withTempScope } = await import('../../scripts/local-core-harness.mjs');
  const parent = await mkdtemp(resolve('.tmp/harness-drain-'));
  const prefix = resolve(parent, 'drain');
  let capturedSignal;
  let secondChild;
  try {
    await withTempScope(prefix, async (spawned, runDir, signal) => {
      capturedSignal = signal;
      assert.equal(signal.aborted, false);
      const firstChild = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
      secondChild = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
      // Simulate a concurrent startEphemeralAnvil pushing a second child once cleanup begins.
      const originalKill = firstChild.kill.bind(firstChild);
      let pushedLate = false;
      firstChild.kill = (...args) => {
        if (!pushedLate) {
          pushedLate = true;
          spawned.push({ child: secondChild });
        }
        return originalKill(...args);
      };
      spawned.push({ child: firstChild });
      const aborted = new AbortController();
      aborted.abort(new Error('already aborted'));
      await assert.rejects(
        startEphemeralAnvil(31337, runDir, spawned, 'anvil', { signal: aborted.signal }),
        /already aborted/,
      );
      assert.equal(spawned.length, 1);
    });
    assert.equal(capturedSignal.aborted, true);
    assert.ok(secondChild.exitCode !== null || secondChild.signalCode !== null, 'late spawned child must be stopped');
  } finally {
    if (secondChild && secondChild.exitCode === null && secondChild.signalCode === null) {
      try { secondChild.kill('SIGKILL'); } catch {}
    }
    await rm(parent, { recursive: true, force: true });
  }
});

test('withTempScope stops children pushed asynchronously during rm and re-removes runDir', async () => {
  const { spawn } = await import('node:child_process');
  const { existsSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { withTempScope } = await import('../../scripts/local-core-harness.mjs');
  const parent = await mkdtemp(resolve(tmpdir(), 'ava-harness-rm-race-'));
  const prefix = resolve(parent, 'rm-race');
  let capturedSpawned;
  let capturedRunDir;
  let capturedSignal;
  let lateChild;
  let removeCalls = 0;
  try {
    await withTempScope(
      prefix,
      async (spawned, runDir, signal) => {
        capturedSpawned = spawned;
        capturedRunDir = runDir;
        capturedSignal = signal;
        assert.equal(signal.aborted, false);
        await writeFile(resolve(runDir, 'initial.txt'), 'ok');
      },
      {
        removeDir: async (dir, opts) => {
          removeCalls += 1;
          await rm(dir, opts);
          if (removeCalls === 1) {
            // Simulate an in-flight spawn recreating a subdir and pushing a child while rm awaits.
            await new Promise(done => setTimeout(done, 15));
            await mkdir(resolve(dir, 'late-child-dir'), { recursive: true });
            await writeFile(resolve(dir, 'late-child-dir', 'marker.txt'), 'late');
            lateChild = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
            capturedSpawned.push({ child: lateChild });
          }
        },
      },
    );
    assert.equal(removeCalls, 2, 'cleanup must re-remove runDir after stopping late children');
    assert.equal(capturedSignal.aborted, true, 'scope signal must abort before cleanup resolves');
    assert.equal(capturedSpawned.length, 0, 'spawned array must be fully drained');
    assert.ok(lateChild.exitCode !== null || lateChild.signalCode !== null, 'child pushed during rm must be stopped');
    assert.throws(() => process.kill(lateChild.pid, 0), { code: 'ESRCH' });
    assert.equal(existsSync(capturedRunDir), false, 'recreated runDir must be removed before cleanup resolves');
  } finally {
    if (lateChild && lateChild.exitCode === null && lateChild.signalCode === null) {
      try { lateChild.kill('SIGKILL'); } catch {}
    }
    await rm(parent, { recursive: true, force: true });
  }
});

test('withTempScope SIGTERM aborts signal, stops late children, removes runDir, and exits 143', async () => {
  const { spawn } = await import('node:child_process');
  const { once } = await import('node:events');
  const { existsSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const parent = await mkdtemp(resolve(tmpdir(), 'ava-harness-sigterm-'));
  const prefix = resolve(parent, 'sigterm');
  const harnessUrl = new URL('../../scripts/local-core-harness.mjs', import.meta.url).href;
  const workerScript = `
    import { spawn } from 'node:child_process';
    import { rm } from 'node:fs/promises';
    import { withTempScope } from ${JSON.stringify(harnessUrl)};
    let spawnedRef;
    let firstRm = true;
    await withTempScope(
      ${JSON.stringify(prefix)},
      async (spawned, runDir, signal) => {
        spawnedRef = spawned;
        const first = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
        spawned.push({ child: first });
        signal.addEventListener('abort', () => {
          process.stdout.write(JSON.stringify({ event: 'aborted' }) + '\\n');
        }, { once: true });
        process.stdout.write(JSON.stringify({ event: 'ready', runDir, firstPid: first.pid }) + '\\n');
        await new Promise(() => {});
      },
      {
        removeDir: async (dir, opts) => {
          await rm(dir, opts);
          if (firstRm) {
            firstRm = false;
            const late = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
            spawnedRef.push({ child: late });
            process.stdout.write(JSON.stringify({ event: 'late', latePid: late.pid }) + '\\n');
          }
        },
      },
    );
  `;
  const proc = spawn(process.execPath, ['--input-type=module', '-e', workerScript], {
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let firstPid = null;
  let latePid = null;
  let runDir = null;
  let sawAbort = false;
  let stdoutBuf = '';
  let stderrBuf = '';
  proc.stderr.on('data', chunk => { stderrBuf += chunk.toString('utf8'); });
  try {
    await new Promise((resolveReady, rejectReady) => {
      const timer = setTimeout(() => rejectReady(new Error(`Timed out waiting for ready. stderr=${stderrBuf}`)), 10_000);
      proc.stdout.on('data', chunk => {
        stdoutBuf += chunk.toString('utf8');
        for (const line of stdoutBuf.split('\n').slice(0, -1)) {
          if (!line.trim()) continue;
          const msg = JSON.parse(line);
          if (msg.event === 'ready') {
            runDir = msg.runDir;
            firstPid = msg.firstPid;
            clearTimeout(timer);
            resolveReady();
          } else if (msg.event === 'aborted') {
            sawAbort = true;
          } else if (msg.event === 'late') {
            latePid = msg.latePid;
          }
        }
        stdoutBuf = stdoutBuf.slice(stdoutBuf.lastIndexOf('\n') + 1);
      });
      proc.once('exit', (code, sig) => {
        clearTimeout(timer);
        rejectReady(new Error(`Process exited early (${sig || code}). stderr=${stderrBuf}`));
      });
    });
    const closed = once(proc, 'close');
    proc.kill('SIGTERM');
    const [code, sig] = await closed;
    for (const line of stdoutBuf.split('\n')) {
      if (!line.trim()) continue;
      const msg = JSON.parse(line);
      if (msg.event === 'aborted') sawAbort = true;
      if (msg.event === 'late') latePid = msg.latePid;
    }
    assert.equal(sig, null, `expected clean process.exit(143), got signal ${sig}. stderr=${stderrBuf}`);
    assert.equal(code, 143, `expected exit code 143, got ${code}. stderr=${stderrBuf}`);
    assert.equal(sawAbort, true, 'SIGTERM must abort scope signal');
    assert.ok(Number.isInteger(firstPid) && firstPid > 0);
    assert.ok(Number.isInteger(latePid) && latePid > 0);
    assert.throws(() => process.kill(firstPid, 0), { code: 'ESRCH' });
    assert.throws(() => process.kill(latePid, 0), { code: 'ESRCH' });
    assert.equal(existsSync(runDir), false, 'runDir must be removed before SIGTERM exit');
  } finally {
    for (const pid of [firstPid, latePid]) {
      if (pid) {
        try { process.kill(pid, 'SIGKILL'); } catch {}
      }
    }
    if (proc.exitCode === null && proc.signalCode === null) {
      try { proc.kill('SIGKILL'); } catch {}
    }
    await rm(parent, { recursive: true, force: true });
  }
});

test('stopChild returns immediately on already signal-killed children', async () => {
  const { spawn } = await import('node:child_process');
  const { once } = await import('node:events');
  const { stopChild } = await import('../../scripts/local-core-harness.mjs');
  const child = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
  const closed = once(child, 'exit');
  child.kill('SIGKILL');
  await closed;
  assert.equal(child.exitCode, null);
  assert.equal(child.signalCode, 'SIGKILL');
  const t0 = performance.now();
  await stopChild(child);
  assert.ok(performance.now() - t0 < 500, 'stopChild must not re-arm wait or stall on signal-killed child');
});

test('assertIndependentSdkImports skips ignored dirs, checks CJS require, and handles ..-prefixed filenames', async () => {
  const { assertIndependentSdkImports } = await import('../../scripts/consumer-imports.ts');
  const dir = await mkdtemp(resolve('.tmp/consumer-imports-test-'));
  try {
    await mkdir(resolve(dir, 'node_modules/bad'), { recursive: true });
    await writeFile(resolve(dir, 'node_modules/bad/index.js'), 'import "forbidden-pkg";\n');
    await writeFile(resolve(dir, '..local-helper.ts'), 'export const ok = 1;\n');
    await writeFile(resolve(dir, 'app.ts'), 'import { ok } from "./..local-helper.ts";\nexport const x = ok;\n');
    await writeFile(resolve(dir, 'ok.cjs'), 'const fs = require("node:fs"); module.exports = fs;\n');
    await assertIndependentSdkImports(dir);

    await writeFile(resolve(dir, 'bad.cjs'), 'const bad = require("forbidden-cjs"); module.exports = bad;\n');
    await assert.rejects(() => assertIndependentSdkImports(dir), /Unsupported consumer import/);
    await rm(resolve(dir, 'bad.cjs'));

    await writeFile(resolve(dir, 'escape.ts'), 'import "../outside.ts";\n');
    await assert.rejects(() => assertIndependentSdkImports(dir), /escapes its project/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('withTempScope bounds cleanup passes when children respawn during stopChild or removeDir', async () => {
  const { EventEmitter } = await import('node:events');
  const { tmpdir } = await import('node:os');
  const { withTempScope } = await import('../../scripts/local-core-harness.mjs');

  const makeFakeChild = (onKill) => {
    const emitter = new EventEmitter();
    emitter.pid = 999999;
    emitter.exitCode = null;
    emitter.signalCode = null;
    emitter.kill = (sig) => {
      queueMicrotask(() => {
        emitter.signalCode = sig;
        onKill?.();
        emitter.emit('exit', null, sig);
      });
      return true;
    };
    return emitter;
  };

  // 1. Respawning inside stopChild must hit the 16-pass cap instead of looping indefinitely.
  const parent1 = await mkdtemp(resolve(tmpdir(), 'ava-harness-cap-stop-'));
  let stopKills = 0;
  try {
    await assert.rejects(
      () => withTempScope(resolve(parent1, 'scope'), async (spawned) => {
        const pushRespawning = () => {
          spawned.push({
            child: makeFakeChild(() => {
              stopKills += 1;
              pushRespawning();
            }),
          });
        };
        pushRespawning();
      }),
      /did not settle after 16 passes/,
    );
    assert.equal(stopKills, 16);
  } finally {
    await rm(parent1, { recursive: true, force: true });
  }

  // 2. Respawning inside removeDir must also hit the 16-pass cap.
  const parent2 = await mkdtemp(resolve(tmpdir(), 'ava-harness-cap-rm-'));
  let rmCalls = 0;
  try {
    let spawnedRef;
    await assert.rejects(
      () => withTempScope(
        resolve(parent2, 'scope'),
        async (spawned) => {
          spawnedRef = spawned;
        },
        {
          removeDir: async (dir, opts) => {
            rmCalls += 1;
            await rm(dir, opts);
            spawnedRef.push({ child: makeFakeChild() });
          },
        },
      ),
      /did not settle after 16 passes/,
    );
    assert.equal(rmCalls, 16);
  } finally {
    await rm(parent2, { recursive: true, force: true });
  }
});
