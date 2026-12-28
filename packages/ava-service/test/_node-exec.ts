import { spawn } from 'node:child_process';
import { once } from 'node:events';

// Bound total concurrent Node/tsx child processes per test file to avoid oversubscription
// when `run_tests.mjs` runs multiple suites in parallel.
const MAX_CONCURRENT_CLI_PROCS = 4;
let activeCliProcs = 0;
const cliWaiters: (() => void)[] = [];

export async function withCliSlot<T>(fn: () => Promise<T>): Promise<T> {
  if (activeCliProcs < MAX_CONCURRENT_CLI_PROCS) {
    activeCliProcs += 1;
  } else {
    await new Promise<void>(resolveSlot => cliWaiters.push(resolveSlot));
  }
  try {
    return await fn();
  } finally {
    const next = cliWaiters.shift();
    if (next) next();
    else activeCliProcs -= 1;
  }
}

export async function execNode(
  args: readonly string[],
  { cwd, timeoutMs = 15_000 }: { cwd: string; timeoutMs?: number },
): Promise<{ status: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }> {
  return withCliSlot(async () => {
    const child = spawn(process.execPath, [...args], { cwd, stdio: ['ignore', 'pipe', 'pipe'] });
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => { stderr += chunk; });
    const closed = once(child, 'close') as Promise<[number | null, NodeJS.Signals | null]>;
    const timer = setTimeout(() => {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    }, timeoutMs);
    timer.unref();
    try {
      const [status, signal] = await closed;
      return { status, signal, stdout, stderr };
    } finally {
      clearTimeout(timer);
      if (child.exitCode === null && child.signalCode === null) {
        child.kill('SIGKILL');
        await closed.catch(() => {});
      }
    }
  });
}
