import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { availableParallelism } from 'node:os';
import { describe, test } from 'node:test';
import {mkdtemp, mkdir, readFile, readdir, rm, stat, symlink, writeFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {resolve} from 'node:path';
import {gunzipSync} from 'node:zlib';

function makeFakeChild(pid = 1_000_000_000, { signals = [], kill = (sig) => { signals.push(sig); return true; } } = {}) {
  return Object.assign(new EventEmitter(), {
    pid,
    exitCode: null,
    signalCode: null,
    kill,
  });
}

describe('test artifacts and process helpers', { concurrency: Math.min(4, availableParallelism()) }, () => {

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
  const { tmpdir } = await import('node:os');
  const { withTempScope } = await import('../../scripts/local-core-harness.mjs');

  const makeRespawningChild = (onKill) => {
    const emitter = makeFakeChild(1_000_000_000, {
      kill: (sig) => {
        queueMicrotask(() => {
          emitter.signalCode = sig;
          onKill?.();
          emitter.emit('exit', null, sig);
          emitter.emit('close', null, sig);
        });
        return true;
      },
    });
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
            child: makeRespawningChild(() => {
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
            spawnedRef.push({ child: makeRespawningChild() });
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

test('withTempScope second signal SIGKILLs detached child groups when fn honors signal abort', async () => {
  const { spawn } = await import('node:child_process');
  const { once } = await import('node:events');
  const { tmpdir } = await import('node:os');
  const { createInterface } = await import('node:readline');
  const harnessUrl = new URL('../../scripts/local-core-harness.mjs', import.meta.url).href;

  const runDoubleSignalCase = async ({ firstSig, secondSig, expectedCode }) => {
    const parent = await mkdtemp(resolve(tmpdir(), 'ava-harness-double-signal-'));
    const prefix = resolve(parent, 'double-signal');
    const workerScript = `
      import { spawn } from 'node:child_process';
      import { createInterface } from 'node:readline';
      import { withTempScope } from ${JSON.stringify(harnessUrl)};
      const grandchildCode = [
        'process.on("SIGTERM", () => {});',
        'process.on("SIGINT", () => {});',
        'process.stdout.write("grandchild-ready:" + process.pid + "\\\\n");',
        'setInterval(() => {}, 1000);',
      ].join(' ');
      const childCode = [
        'const { spawn } = require("node:child_process");',
        'process.on("SIGTERM", () => process.stdout.write("sigterm\\\\n"));',
        'process.on("SIGINT", () => process.stdout.write("sigint\\\\n"));',
        'const gc = spawn(process.execPath, ["-e", process.env.GC_CODE], { stdio: ["ignore", "inherit", "inherit"] });',
        'setInterval(() => {}, 1000);',
      ].join(' ');
      try {
        await withTempScope(${JSON.stringify(prefix)}, async (spawned, _runDir, signal) => {
          const child = spawn(process.execPath, ['-e', childCode], {
            env: { ...process.env, GC_CODE: grandchildCode },
            stdio: ['ignore', 'pipe', 'pipe'],
            detached: true,
          });
          child.stderr.on('data', chunk => process.stderr.write(chunk));
          spawned.push({ child });
          const rl = createInterface({ input: child.stdout });
          rl.on('line', line => {
            if (line.startsWith('grandchild-ready:')) {
              process.stdout.write(JSON.stringify({
                event: 'ready',
                childPid: child.pid,
                grandchildPid: Number(line.slice('grandchild-ready:'.length)),
              }) + '\\n');
            } else if (line === 'sigterm' || line === 'sigint') {
              process.stdout.write(JSON.stringify({ event: 'child-signaled' }) + '\\n');
            }
          });
          await new Promise((_, reject) => {
            signal.addEventListener('abort', () => reject(signal.reason ?? new Error('aborted')), { once: true });
          });
        });
      } catch {}
    `;
    const proc = spawn(process.execPath, ['--input-type=module', '-e', workerScript], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let childPid = null;
    let grandchildPid = null;
    let stderrBuf = '';
    proc.stderr.on('data', chunk => { stderrBuf += chunk.toString('utf8'); });
    const rl = createInterface({ input: proc.stdout });
    const queued = [];
    const waiters = [];
    rl.on('line', line => {
      if (!line.trim()) return;
      const msg = JSON.parse(line);
      const idx = waiters.findIndex(w => w.eventName === msg.event);
      if (idx >= 0) {
        const waiter = waiters.splice(idx, 1)[0];
        waiter.resolve(msg);
      } else {
        queued.push(msg);
      }
    });
    const waitForEvent = (eventName) => {
      const idx = queued.findIndex(m => m.event === eventName);
      if (idx >= 0) return Promise.resolve(queued.splice(idx, 1)[0]);
      return new Promise((resolveEvent, rejectEvent) => {
        const entry = {
          eventName,
          resolve: (msg) => {
            clearTimeout(timer);
            proc.off('exit', onExit);
            resolveEvent(msg);
          },
        };
        const cleanupWaiter = () => {
          const i = waiters.indexOf(entry);
          if (i >= 0) waiters.splice(i, 1);
          proc.off('exit', onExit);
        };
        const timer = setTimeout(() => {
          cleanupWaiter();
          rejectEvent(new Error(`Timed out waiting for ${eventName}. stderr=${stderrBuf}`));
        }, 10_000);
        const onExit = (code, sig) => {
          clearTimeout(timer);
          cleanupWaiter();
          rejectEvent(new Error(`Process exited early (${sig || code}) before ${eventName}. stderr=${stderrBuf}`));
        };
        waiters.push(entry);
        proc.once('exit', onExit);
      });
    };
    const assertDead = async (pid, label) => {
      assert.ok(Number.isInteger(pid) && pid > 0, `invalid ${label} pid: ${pid}`);
      const deadline = Date.now() + 1_000;
      while (Date.now() < deadline) {
        try {
          process.kill(pid, 0);
          await new Promise(done => setTimeout(done, 15));
        } catch (err) {
          if (err?.code === 'ESRCH') return;
          throw err;
        }
      }
      assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' }, `${label} must be SIGKILLed on second signal`);
    };
    try {
      const ready = await waitForEvent('ready');
      childPid = ready.childPid;
      grandchildPid = ready.grandchildPid;
      const signaled = waitForEvent('child-signaled');
      proc.kill(firstSig);
      await signaled;

      const closed = once(proc, 'close');
      const t0 = performance.now();
      proc.kill(secondSig);
      const [code, sig] = await closed;
      const elapsedMs = performance.now() - t0;

      assert.equal(sig, null, `expected clean process.exit(${expectedCode}), got signal ${sig}. stderr=${stderrBuf}`);
      assert.equal(code, expectedCode, `expected exit code ${expectedCode}, got ${code}. stderr=${stderrBuf}`);
      assert.ok(elapsedMs < 1_500, `expected immediate exit on second signal, took ${elapsedMs}ms`);
      await assertDead(childPid, 'detached child');
      await assertDead(grandchildPid, 'detached grandchild');
    } finally {
      rl.close();
      for (const pid of [grandchildPid, childPid]) {
        if (pid) {
          try { process.kill(-pid, 'SIGKILL'); } catch {}
          try { process.kill(pid, 'SIGKILL'); } catch {}
        }
      }
      if (proc.exitCode === null && proc.signalCode === null) {
        try { proc.kill('SIGKILL'); } catch {}
      }
      await rm(parent, { recursive: true, force: true });
    }
  };

  await runDoubleSignalCase({ firstSig: 'SIGTERM', secondSig: 'SIGINT', expectedCode: 130 });
  await runDoubleSignalCase({ firstSig: 'SIGINT', secondSig: 'SIGTERM', expectedCode: 143 });
});

test('CLI entrypoint guard fails closed under --preserve-symlinks-main through a symlinked path', async () => {
  const { spawn } = await import('node:child_process');
  const { once } = await import('node:events');
  const { tmpdir } = await import('node:os');
  const linkParent = await mkdtemp(resolve(tmpdir(), 'ava-symlink-main-'));
  try {
    const repoLink = resolve(linkParent, 'repo-link');
    await symlink(resolve('.'), repoLink, 'dir');
    const scriptViaSymlink = resolve(repoLink, 'scripts/test-artifacts.mjs');
    const proc = spawn(process.execPath, ['--preserve-symlinks-main', scriptViaSymlink, '--invalid-flag'], {
      stdio: ['ignore', 'ignore', 'pipe'],
    });
    let stderr = '';
    proc.stderr.on('data', chunk => { stderr += chunk.toString('utf8'); });
    const [code] = await once(proc, 'close');
    assert.notEqual(code, 0, 'symlinked --preserve-symlinks-main CLI must not silently exit 0');
    assert.match(stderr, /Usage: node scripts\/test-artifacts\.mjs --check-capacity/);
  } finally {
    await rm(linkParent, { recursive: true, force: true });
  }
});

test('stopChild terminates detached process groups and waits for close when grandchild holds stdio', async () => {
  const { spawn } = await import('node:child_process');
  const { tmpdir } = await import('node:os');
  const { stopChild } = await import('../../scripts/local-core-harness.mjs');
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-stopchild-group-'));
  let childPid = null;
  let grandchildPid = null;
  try {
    const grandchildCode = [
      'process.stdout.write("gc:" + process.pid + "\\n");',
      'setInterval(() => {}, 1000);',
    ].join(' ');
    const childCode = [
      'const { spawn } = require("node:child_process");',
      'const gc = spawn(process.execPath, ["-e", process.env.GC_CODE], { stdio: ["ignore", "inherit", "inherit"] });',
      'setTimeout(() => process.exit(0), 50);',
    ].join(' ');
    const child = spawn(process.execPath, ['-e', childCode], {
      cwd: dir,
      env: { ...process.env, GC_CODE: grandchildCode },
      stdio: ['ignore', 'pipe', 'ignore'],
      detached: true,
    });
    childPid = child.pid;
    let out = '';
    await new Promise((resolveReady, rejectReady) => {
      const timer = setTimeout(() => rejectReady(new Error('Timed out waiting for grandchild')), 5_000);
      child.stdout.on('data', chunk => {
        out += chunk.toString('utf8');
        const match = out.match(/gc:(\d+)\n/);
        if (match) {
          grandchildPid = Number(match[1]);
          clearTimeout(timer);
          resolveReady();
        }
      });
    });
    // Wait until the leader exits while the detached grandchild keeps stdout open.
    await new Promise(resolveExit => {
      if (child.exitCode !== null || child.signalCode !== null) resolveExit();
      else child.once('exit', resolveExit);
    });
    let closed = false;
    child.once('close', () => { closed = true; });
    await stopChild(child);
    assert.equal(closed, true, 'stopChild must wait for close after killing remaining process group');
    const deadline = Date.now() + 1_000;
    while (Date.now() < deadline) {
      try {
        process.kill(grandchildPid, 0);
        await new Promise(done => setTimeout(done, 15));
      } catch (err) {
        if (err?.code === 'ESRCH') {
          grandchildPid = null;
          break;
        }
        throw err;
      }
    }
    if (grandchildPid !== null) {
      assert.throws(() => process.kill(grandchildPid, 0), { code: 'ESRCH' }, 'detached grandchild must be terminated');
    } else if (closed) {
      childPid = null;
    }
  } finally {
    for (const pid of [grandchildPid, childPid]) {
      if (pid) {
        try { process.kill(-pid, 'SIGKILL'); } catch {}
        try { process.kill(pid, 'SIGKILL'); } catch {}
      }
    }
    await rm(dir, { recursive: true, force: true });
  }
});

test('signalProcessGroup returns boolean for live, missing-pid, and non-killable children', async () => {
  const { signalProcessGroup } = await import('../../scripts/script-helpers.mjs');
  assert.equal(signalProcessGroup({ pid: undefined }, 'SIGTERM'), false);

  const signals = [];
  const fakeChild = makeFakeChild(1_000_000_001, { signals });
  assert.equal(signalProcessGroup(fakeChild, 'SIGTERM'), true);
  assert.deepEqual(signals, ['SIGTERM']);

  const deadChild = makeFakeChild(1_000_000_002, { kill: () => false });
  assert.equal(signalProcessGroup(deadChild, 'SIGTERM'), false);
});

test('stopProcessGroupWithEscalation deduplicates competing calls and ref-counts subscribers', async () => {
  const { stopProcessGroupWithEscalation } = await import('../../scripts/script-helpers.mjs');
  const signals = [];
  const fakeChild = makeFakeChild(1_000_000_001, { signals });
  let escalatedA = 0;
  let escalatedB = 0;
  const cancelA = stopProcessGroupWithEscalation(fakeChild, 'SIGTERM', 40, { onEscalate: () => { escalatedA += 1; } });
  const cancelB = stopProcessGroupWithEscalation(fakeChild, 'SIGTERM', 40, { onEscalate: () => { escalatedB += 1; } });
  assert.deepEqual(signals, ['SIGTERM'], 'concurrent escalation on the same child must not double-signal SIGTERM');
  await new Promise(done => setTimeout(done, 100));
  assert.deepEqual(signals, ['SIGTERM', 'SIGKILL'], 'shared escalation timer must send SIGKILL exactly once');
  assert.equal(escalatedA, 1);
  assert.equal(escalatedB, 1);
  cancelA();
  cancelB();

  // Canceling A while B remains active still escalates.
  const refSignals = [];
  const refChild = makeFakeChild(1_000_000_005, { signals: refSignals });
  let refEscA = 0;
  let refEscB = 0;
  const refCancelA = stopProcessGroupWithEscalation(refChild, 'SIGTERM', 40, { onEscalate: () => { refEscA += 1; } });
  const refCancelB = stopProcessGroupWithEscalation(refChild, 'SIGTERM', 40, { onEscalate: () => { refEscB += 1; } });
  refCancelA();
  await new Promise(done => setTimeout(done, 80));
  assert.deepEqual(refSignals, ['SIGTERM', 'SIGKILL'], 'remaining subscriber B must keep escalation timer alive');
  assert.equal(refEscA, 0);
  assert.equal(refEscB, 1);
  refCancelB();

  // Canceling all subscribers before timeout suppresses SIGKILL.
  const cancelBothSignals = [];
  const cancelBothChild = makeFakeChild(1_000_000_006, { signals: cancelBothSignals });
  const bothA = stopProcessGroupWithEscalation(cancelBothChild, 'SIGTERM', 40);
  const bothB = stopProcessGroupWithEscalation(cancelBothChild, 'SIGTERM', 40);
  bothA();
  bothB();
  await new Promise(done => setTimeout(done, 80));
  assert.deepEqual(cancelBothSignals, ['SIGTERM'], 'canceling all subscribers before timeout must suppress SIGKILL');
});

test('stopProcessGroupWithEscalation invokes onNoTarget when deduplicated call hits closed child', async () => {
  const { stopProcessGroupWithEscalation } = await import('../../scripts/script-helpers.mjs');
  const closedChild = makeFakeChild(1_000_000_007);
  const keepOpen = stopProcessGroupWithEscalation(closedChild, 'SIGTERM', 200);
  closedChild.exitCode = 0;
  let noTargetCalled = 0;
  stopProcessGroupWithEscalation(closedChild, 'SIGTERM', 200, { onNoTarget: () => { noTargetCalled += 1; } });
  assert.equal(noTargetCalled, 1, 'deduplicated call on closed child must invoke onNoTarget');
  keepOpen();
});

test('stopProcessGroupWithEscalation honors shorter positive join and ignores longer join', async () => {
  const { stopProcessGroupWithEscalation } = await import('../../scripts/script-helpers.mjs');
  const shortenSignals = [];
  const shortenChild = makeFakeChild(1_000_000_009, { signals: shortenSignals });
  let shortEscA = 0;
  let shortEscB = 0;
  let shortEscC = 0;
  const tShort = performance.now();
  const shortCancelA = stopProcessGroupWithEscalation(shortenChild, 'SIGTERM', 5_000, { onEscalate: () => { shortEscA += 1; } });
  const shortCancelB = stopProcessGroupWithEscalation(shortenChild, 'SIGTERM', 40, { onEscalate: () => { shortEscB += 1; } });
  const shortCancelC = stopProcessGroupWithEscalation(shortenChild, 'SIGTERM', 5_000, { onEscalate: () => { shortEscC += 1; } });
  await new Promise(done => setTimeout(done, 120));
  const shortElapsed = performance.now() - tShort;
  assert.ok(shortElapsed < 1_000, `shorter join must fire promptly, took ${shortElapsed}ms`);
  assert.deepEqual(shortenSignals, ['SIGTERM', 'SIGKILL']);
  assert.equal(shortEscA, 1);
  assert.equal(shortEscB, 1);
  assert.equal(shortEscC, 1);
  shortCancelA();
  shortCancelB();
  shortCancelC();
});

test('stopProcessGroupWithEscalation escalates immediately on zero and finite negative escalationMs', async () => {
  const { stopProcessGroupWithEscalation } = await import('../../scripts/script-helpers.mjs');
  for (const [idx, delayMs] of [0, -50].entries()) {
    const immJoinSignals = [];
    const immJoinChild = makeFakeChild(1_000_000_010 + idx * 2, { signals: immJoinSignals });
    const events = [];
    const immCancelA = stopProcessGroupWithEscalation(immJoinChild, 'SIGTERM', 5_000, { onEscalate: () => { events.push('A'); } });
    const immCancelB = stopProcessGroupWithEscalation(immJoinChild, 'SIGTERM', delayMs, { onEscalate: () => { events.push('B'); } });
    assert.deepEqual(immJoinSignals, ['SIGTERM', 'SIGKILL'], `dedup join with ${delayMs}ms must SIGKILL immediately`);
    assert.deepEqual(events, ['A', 'B'], `existing listener runs before extra join callback for ${delayMs}ms`);
    assert.equal(immJoinChild.listenerCount('close'), 0);
    immCancelA();
    immCancelB();

    const immInitSignals = [];
    const immInitChild = makeFakeChild(1_000_000_011 + idx * 2, { signals: immInitSignals });
    let immInitEsc = 0;
    const immInitCancel = stopProcessGroupWithEscalation(immInitChild, 'SIGTERM', delayMs, { onEscalate: () => { immInitEsc += 1; } });
    assert.deepEqual(immInitSignals, ['SIGTERM', 'SIGKILL'], `initial ${delayMs}ms must SIGKILL immediately`);
    assert.equal(immInitEsc, 1);
    assert.equal(immInitChild.listenerCount('close'), 0);
    immInitCancel();
  }
});

test('stopProcessGroupWithEscalation uses 3000ms default when escalationMs is undefined', async () => {
  const { stopProcessGroupWithEscalation } = await import('../../scripts/script-helpers.mjs');
  const signals = [];
  const child = makeFakeChild(1_000_000_030, { signals });
  let escalated = 0;
  const cancel = stopProcessGroupWithEscalation(child, 'SIGTERM', undefined, {
    onEscalate: () => { escalated += 1; },
  });
  assert.deepEqual(signals, ['SIGTERM']);
  assert.equal(escalated, 0);
  assert.equal(child.listenerCount('close'), 1, 'undefined escalationMs must arm default 3_000ms timer');
  await new Promise(done => setTimeout(done, 50));
  assert.deepEqual(signals, ['SIGTERM']);
  assert.equal(escalated, 0);
  cancel();
  assert.equal(child.listenerCount('close'), 0);

  // Deduplicated join with undefined keeps the entry alive via the default 3_000ms deadline after peer cancels.
  const dedupSignals = [];
  const dedupChild = makeFakeChild(1_000_000_031, { signals: dedupSignals });
  let dedupEscA = 0;
  let dedupEscB = 0;
  const cancelA = stopProcessGroupWithEscalation(dedupChild, 'SIGTERM', 40, { onEscalate: () => { dedupEscA += 1; } });
  const cancelB = stopProcessGroupWithEscalation(dedupChild, 'SIGTERM', undefined, { onEscalate: () => { dedupEscB += 1; } });
  cancelA();
  await new Promise(done => setTimeout(done, 80));
  assert.deepEqual(dedupSignals, ['SIGTERM'], 'undefined join must relax deadline to default 3_000ms');
  assert.equal(dedupEscA, 0);
  assert.equal(dedupEscB, 0);
  assert.equal(dedupChild.listenerCount('close'), 1);
  cancelB();
  assert.equal(dedupChild.listenerCount('close'), 0);
});

test('stopChild concurrent 5000ms and 0ms calls settle promptly with single SIGKILL and no listener leak', async () => {
  const { stopChild } = await import('../../scripts/local-core-harness.mjs');
  const raceSignals = [];
  const raceChild = makeFakeChild(1_000_000_012, { signals: raceSignals });
  const tRace = performance.now();
  await Promise.all([
    stopChild(raceChild, { escalationMs: 5_000, reapTimeoutMs: 40 }),
    stopChild(raceChild, { escalationMs: 0, reapTimeoutMs: 40 }),
  ]);
  const raceElapsed = performance.now() - tRace;
  assert.ok(raceElapsed < 1_000, `concurrent stopChild(5000) + stopChild(0) must settle promptly, took ${raceElapsed}ms`);
  assert.deepEqual(raceSignals, ['SIGTERM', 'SIGKILL']);
  assert.equal(raceChild.listenerCount('close'), 0);
});

test('stopProcessGroupWithEscalation ignores non-finite and null delays without immediate SIGKILL or zombie timers', async () => {
  const { stopProcessGroupWithEscalation } = await import('../../scripts/script-helpers.mjs');
  for (const [idx, badDelay] of [null, Infinity, NaN, -Infinity].entries()) {
    const initBadSignals = [];
    const initBadChild = makeFakeChild(1_000_000_013 + idx * 2, { signals: initBadSignals });
    let initBadEsc = 0;
    const initBadCancel = stopProcessGroupWithEscalation(initBadChild, 'SIGTERM', badDelay, {
      onEscalate: () => { initBadEsc += 1; },
    });
    assert.deepEqual(initBadSignals, ['SIGTERM']);
    assert.equal(initBadEsc, 0);
    assert.equal(initBadChild.listenerCount('close'), 0);
    initBadCancel();

    const dedupBadSignals = [];
    const dedupBadChild = makeFakeChild(1_000_000_014 + idx * 2, { signals: dedupBadSignals });
    let dedupBadEscA = 0;
    let dedupBadEscB = 0;
    const dedupCancelA = stopProcessGroupWithEscalation(dedupBadChild, 'SIGTERM', 40, {
      onEscalate: () => { dedupBadEscA += 1; },
    });
    const dedupCancelB = stopProcessGroupWithEscalation(dedupBadChild, 'SIGTERM', badDelay, {
      onEscalate: () => { dedupBadEscB += 1; },
    });
    dedupCancelA();
    await new Promise(done => setTimeout(done, 80));
    assert.deepEqual(dedupBadSignals, ['SIGTERM'], `non-escalating ${String(badDelay)} join must not keep timer alive`);
    assert.equal(dedupBadEscA, 0);
    assert.equal(dedupBadEscB, 0);
    assert.equal(dedupBadChild.listenerCount('close'), 0);
    dedupCancelB();
  }
});

test('stopProcessGroupWithEscalation relaxes deadline when shorter subscriber cancels before expiry', async () => {
  const { stopProcessGroupWithEscalation } = await import('../../scripts/script-helpers.mjs');
  const relaxSignals = [];
  const relaxChild = makeFakeChild(1_000_000_025, { signals: relaxSignals });
  let relaxEscLong = 0;
  let relaxEscShort = 0;
  const relaxCancelLong = stopProcessGroupWithEscalation(relaxChild, 'SIGTERM', 120, {
    onEscalate: () => { relaxEscLong += 1; },
  });
  const relaxCancelShort = stopProcessGroupWithEscalation(relaxChild, 'SIGTERM', 40, {
    onEscalate: () => { relaxEscShort += 1; },
  });
  relaxCancelShort();
  await new Promise(done => setTimeout(done, 75));
  assert.deepEqual(relaxSignals, ['SIGTERM'], 'canceling shorter subscriber must not prematurely SIGKILL');
  assert.equal(relaxEscLong, 0);
  assert.equal(relaxEscShort, 0);
  await new Promise(done => setTimeout(done, 100));
  assert.deepEqual(relaxSignals, ['SIGTERM', 'SIGKILL'], 're-armed longer deadline must still fire');
  assert.equal(relaxEscLong, 1);
  assert.equal(relaxEscShort, 0);
  relaxCancelLong();
  assert.equal(relaxChild.listenerCount('close'), 0);
});

test('stopProcessGroupWithEscalation handles re-entrant cancel inside onEscalate and partial cancel after close', async () => {
  const { stopProcessGroupWithEscalation } = await import('../../scripts/script-helpers.mjs');
  // Re-entrant cancelA() inside onEscalate during immediate join must not duplicate SIGKILL or onEscalate.
  const reentImmSignals = [];
  const reentImmChild = makeFakeChild(1_000_000_026, { signals: reentImmSignals });
  let reentImmCancelA;
  let reentImmEscA = 0;
  let reentImmEscB = 0;
  reentImmCancelA = stopProcessGroupWithEscalation(reentImmChild, 'SIGTERM', 5_000, {
    onEscalate: () => {
      reentImmEscA += 1;
      reentImmCancelA?.();
    },
  });
  const reentImmCancelB = stopProcessGroupWithEscalation(reentImmChild, 'SIGTERM', 0, {
    onEscalate: () => { reentImmEscB += 1; },
  });
  assert.deepEqual(reentImmSignals, ['SIGTERM', 'SIGKILL']);
  assert.equal(reentImmEscA, 1);
  assert.equal(reentImmEscB, 1);
  assert.equal(reentImmChild.listenerCount('close'), 0);
  reentImmCancelB();

  // Re-entrant cancelA() inside onEscalate with a longer peer subscriber must not leave a zombie timer.
  const reentPeerSignals = [];
  const reentPeerChild = makeFakeChild(1_000_000_027, { signals: reentPeerSignals });
  let reentPeerCancelA;
  let reentPeerEscA = 0;
  let reentPeerEscB = 0;
  reentPeerCancelA = stopProcessGroupWithEscalation(reentPeerChild, 'SIGTERM', 40, {
    onEscalate: () => {
      reentPeerEscA += 1;
      reentPeerCancelA?.();
    },
  });
  const reentPeerCancelB = stopProcessGroupWithEscalation(reentPeerChild, 'SIGTERM', 120, {
    onEscalate: () => { reentPeerEscB += 1; },
  });
  await new Promise(done => setTimeout(done, 180));
  assert.deepEqual(reentPeerSignals, ['SIGTERM', 'SIGKILL']);
  assert.equal(reentPeerEscA, 1);
  assert.equal(reentPeerEscB, 1);
  assert.equal(reentPeerChild.listenerCount('close'), 0);
  reentPeerCancelB();

  // Partial cancelA() after child emits 'close' must not re-arm a zombie timer.
  const postCloseSignals = [];
  const postCloseChild = makeFakeChild(1_000_000_028, { signals: postCloseSignals });
  let postCloseEscA = 0;
  let postCloseEscB = 0;
  const postCloseCancelA = stopProcessGroupWithEscalation(postCloseChild, 'SIGTERM', 40, {
    onEscalate: () => { postCloseEscA += 1; },
  });
  const postCloseCancelB = stopProcessGroupWithEscalation(postCloseChild, 'SIGTERM', 40, {
    onEscalate: () => { postCloseEscB += 1; },
  });
  postCloseChild.emit('close', 0, null);
  postCloseCancelA();
  await new Promise(done => setTimeout(done, 100));
  assert.deepEqual(postCloseSignals, ['SIGTERM']);
  assert.equal(postCloseEscA, 0);
  assert.equal(postCloseEscB, 0);
  assert.equal(postCloseChild.listenerCount('close'), 0);
  postCloseCancelB();
});

test('stopChild waits for close after SIGKILL escalation instead of resolving synchronously', async () => {
  const { stopChild } = await import('../../scripts/local-core-harness.mjs');
  const signals = [];
  let closed = false;
  const slowReapChild = makeFakeChild(1_000_000_003, {
    kill: (sig) => {
      signals.push(sig);
      if (sig === 'SIGKILL') {
        setTimeout(() => {
          slowReapChild.signalCode = 'SIGKILL';
          closed = true;
          slowReapChild.emit('close', null, 'SIGKILL');
        }, 50);
      }
      return true;
    },
  });
  await stopChild(slowReapChild, { escalationMs: 30, reapTimeoutMs: 500 });
  assert.deepEqual(signals, ['SIGTERM', 'SIGKILL']);
  assert.equal(closed, true, 'stopChild must await close after sending SIGKILL');

  // A child that never emits close after SIGKILL must still unblock after reapTimeoutMs.
  const hungChild = makeFakeChild(1_000_000_004, { kill: () => true });
  const t0 = performance.now();
  await stopChild(hungChild, { escalationMs: 25, reapTimeoutMs: 60 });
  const elapsed = performance.now() - t0;
  assert.ok(elapsed >= 70 && elapsed < 1_000, `expected bounded post-SIGKILL wait, got ${elapsed}ms`);

  // escalationMs <= 0 must send SIGKILL immediately and remain bounded by reapTimeoutMs.
  for (const [idx, delayMs] of [0, -50].entries()) {
    const immediateSignals = [];
    const immediateChild = makeFakeChild(1_000_000_008 + idx, { signals: immediateSignals });
    const t1 = performance.now();
    await stopChild(immediateChild, { escalationMs: delayMs, reapTimeoutMs: 50 });
    const immediateElapsed = performance.now() - t1;
    assert.deepEqual(immediateSignals, ['SIGKILL'], `escalationMs ${delayMs} must send SIGKILL immediately`);
    assert.ok(immediateElapsed >= 40 && immediateElapsed < 500, `expected bounded immediate SIGKILL reap wait for ${delayMs}, got ${immediateElapsed}ms`);
  }
});

test('stopChild sends SIGTERM without immediate SIGKILL and bounds wait by reapTimeoutMs for non-finite escalationMs', async () => {
  const { stopChild } = await import('../../scripts/local-core-harness.mjs');
  for (const [idx, badDelay] of [NaN, null, Infinity, -Infinity].entries()) {
    const signals = [];
    const child = makeFakeChild(1_000_000_040 + idx, { signals });
    let guardTimer;
    const t0 = performance.now();
    try {
      await Promise.race([
        stopChild(child, { escalationMs: badDelay, reapTimeoutMs: 40 }),
        new Promise((_, reject) => {
          guardTimer = setTimeout(
            () => reject(new Error(`stopChild hung without reapTimeoutMs for ${String(badDelay)}`)),
            500,
          );
          guardTimer.unref?.();
        }),
      ]);
      const elapsed = performance.now() - t0;
      assert.deepEqual(signals, ['SIGTERM'], `stopChild must send SIGTERM without SIGKILL for ${String(badDelay)}`);
      assert.ok(elapsed >= 30 && elapsed < 450, `expected bounded reap wait for ${String(badDelay)}, got ${elapsed}ms`);
      assert.equal(child.listenerCount('close'), 0, `stopChild must remove close listener for ${String(badDelay)}`);
    } finally {
      clearTimeout(guardTimer);
      child.emit('close', null, 'SIGTERM');
    }
  }
});

test('withTempScope keeps still-running stdio-ignore child tracked for repeat signal forceKillAll', async () => {
  const { spawn } = await import('node:child_process');
  const { once } = await import('node:events');
  const { tmpdir } = await import('node:os');
  const parent = await mkdtemp(resolve(tmpdir(), 'ava-harness-stdio-ignore-'));
  const prefix = resolve(parent, 'stdio-ignore');
  const harnessUrl = new URL('../../scripts/local-core-harness.mjs', import.meta.url).href;
  const workerScript = `
    import { EventEmitter } from 'node:events';
    import { writeSync } from 'node:fs';
    import { rm } from 'node:fs/promises';
    import { withTempScope } from ${JSON.stringify(harnessUrl)};
    const signals = [];
    const realExit = process.exit.bind(process);
    process.kill = () => {
      const err = new Error('ESRCH');
      err.code = 'ESRCH';
      throw err;
    };
    process.exit = (code) => {
      writeSync(1, JSON.stringify({ signals, exitCode: code }) + '\\n');
      realExit(code);
    };
    const fakeChild = Object.assign(new EventEmitter(), {
      pid: 1_000_000_050,
      exitCode: null,
      signalCode: null,
      kill(sig) {
        signals.push(sig);
        return sig === 'SIGKILL';
      },
    });
    await withTempScope(
      ${JSON.stringify(prefix)},
      async (spawned) => {
        spawned.push({ child: fakeChild });
        process.emit('SIGTERM');
        await new Promise(done => setTimeout(done, 50));
      },
      {
        removeDir: async (dir, opts) => {
          await rm(dir, opts);
          process.emit('SIGTERM');
        },
      },
    );
  `;
  try {
    const proc = spawn(process.execPath, ['--input-type=module', '-e', workerScript], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    proc.stdout.on('data', chunk => { stdout += chunk.toString('utf8'); });
    proc.stderr.on('data', chunk => { stderr += chunk.toString('utf8'); });
    const [code] = await once(proc, 'close');
    assert.equal(code, 143, stderr);
    const result = JSON.parse(stdout.trim());
    assert.deepEqual(result.signals, ['SIGTERM', 'SIGKILL']);
    assert.equal(result.exitCode, 143);
  } finally {
    await rm(parent, { recursive: true, force: true });
  }
});

});

test('stopProcessGroupWithEscalation clamps delays above MAX_TIMEOUT_MS on initial, join, and relax without TimeoutOverflowWarning', async () => {
  const { stopProcessGroupWithEscalation } = await import('../../scripts/script-helpers.mjs');
  const OVER_MAX_MS = 2_147_483_648;
  const warnings = [];
  const onWarning = (w) => warnings.push(w);
  process.on('warning', onWarning);
  try {
    // 1. Initial > MAX_TIMEOUT_MS clamps cleanly without overflow.
    const overMaxSignals = [];
    const overMaxChild = makeFakeChild(1_000_000_021, { signals: overMaxSignals });
    let overMaxEsc = 0;
    const overMaxCancel = stopProcessGroupWithEscalation(overMaxChild, 'SIGTERM', OVER_MAX_MS, {
      onEscalate: () => { overMaxEsc += 1; },
    });
    await new Promise(done => setTimeout(done, 50));
    assert.deepEqual(overMaxSignals, ['SIGTERM']);
    assert.equal(overMaxEsc, 0);
    overMaxCancel();
    assert.equal(overMaxChild.listenerCount('close'), 0);

    // 2. Deduplicated > MAX_TIMEOUT_MS join + shorter-subscriber cancel re-arms clamped timer cleanly.
    const relaxSignals = [];
    const relaxChild = makeFakeChild(1_000_000_022, { signals: relaxSignals });
    let relaxEscLongA = 0;
    let relaxEscLongB = 0;
    let relaxEscShort = 0;
    const cancelLongA = stopProcessGroupWithEscalation(relaxChild, 'SIGTERM', OVER_MAX_MS, {
      onEscalate: () => { relaxEscLongA += 1; },
    });
    const cancelLongB = stopProcessGroupWithEscalation(relaxChild, 'SIGTERM', OVER_MAX_MS, {
      onEscalate: () => { relaxEscLongB += 1; },
    });
    const cancelShort = stopProcessGroupWithEscalation(relaxChild, 'SIGTERM', 40, {
      onEscalate: () => { relaxEscShort += 1; },
    });
    cancelShort();
    await new Promise(done => setTimeout(done, 80));
    assert.deepEqual(relaxSignals, ['SIGTERM'], 'relaxing back to > MAX_TIMEOUT_MS must not overflow or prematurely SIGKILL');
    assert.equal(relaxEscLongA, 0);
    assert.equal(relaxEscLongB, 0);
    assert.equal(relaxEscShort, 0);
    assert.equal(relaxChild.listenerCount('close'), 1);
    cancelLongA();
    cancelLongB();
    assert.equal(relaxChild.listenerCount('close'), 0);

    // 3. Shorter positive join on initial > MAX_TIMEOUT_MS fires promptly without overflow.
    const shortenSignals = [];
    const shortenChild = makeFakeChild(1_000_000_023, { signals: shortenSignals });
    let shortenEscLong = 0;
    let shortenEscShort = 0;
    const t0 = performance.now();
    const cancelInitialLong = stopProcessGroupWithEscalation(shortenChild, 'SIGTERM', OVER_MAX_MS, {
      onEscalate: () => { shortenEscLong += 1; },
    });
    const cancelJoinShort = stopProcessGroupWithEscalation(shortenChild, 'SIGTERM', 40, {
      onEscalate: () => { shortenEscShort += 1; },
    });
    await new Promise(done => setTimeout(done, 120));
    assert.ok(performance.now() - t0 < 1_000, 'shorter join on > MAX_TIMEOUT_MS must fire promptly');
    assert.deepEqual(shortenSignals, ['SIGTERM', 'SIGKILL']);
    assert.equal(shortenEscLong, 1);
    assert.equal(shortenEscShort, 1);
    assert.equal(shortenChild.listenerCount('close'), 0);
    cancelInitialLong();
    cancelJoinShort();

    assert.equal(warnings.some(w => w.name === 'TimeoutOverflowWarning'), false);
  } finally {
    process.off('warning', onWarning);
  }
});

test('processGroup: false never signals -pid for direct, escalated, or runCommandCapture interactive children', async () => {
  const { signalProcessGroup, stopProcessGroupWithEscalation } = await import('../../scripts/script-helpers.mjs');
  const { runCommandCapture } = await import('../../deploy/trust-tiers/trust-tier-helpers.mjs');
  const killedPids = [];
  const origKill = process.kill;
  process.kill = (pid, sig) => {
    killedPids.push([pid, sig]);
    if (pid < 0) return true;
    return origKill.call(process, pid, sig);
  };
  try {
    const directSignals = [];
    const directChild = makeFakeChild(1_000_000_060, { signals: directSignals });
    assert.equal(signalProcessGroup(directChild, 'SIGTERM', { processGroup: false }), true);
    assert.deepEqual(directSignals, ['SIGTERM']);
    assert.deepEqual(killedPids, []);

    const escSignals = [];
    const escChild = makeFakeChild(1_000_000_061, { signals: escSignals });
    const cancelA = stopProcessGroupWithEscalation(escChild, 'SIGTERM', 35, { processGroup: false });
    const cancelB = stopProcessGroupWithEscalation(escChild, 'SIGTERM', 35);
    await new Promise(done => setTimeout(done, 90));
    assert.deepEqual(escSignals, ['SIGTERM', 'SIGKILL']);
    assert.deepEqual(killedPids, []);
    cancelA();
    cancelB();

    const ac = new AbortController();
    const spawned = [];
    const promise = runCommandCapture(
      process.execPath,
      ['-e', 'setInterval(() => {}, 1000)'],
      { interactiveStdin: true, signal: ac.signal, spawned },
    );
    assert.equal(spawned.length, 1);
    assert.equal(spawned[0].processGroup, false);
    ac.abort(new Error('abort interactive'));
    await assert.rejects(promise, /abort interactive/);
    assert.equal(killedPids.some(([pid]) => pid < 0), false, 'interactive child abort must never signal -pid');
  } finally {
    process.kill = origKill;
  }
});
