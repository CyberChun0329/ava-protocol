import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { spawn, spawnSync } from 'node:child_process';
import { execNode, withCliSlot } from './_node-exec.ts';
import { once } from 'node:events';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdtemp, mkdir, realpath, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { decodeFunctionData, encodeFunctionResult, keccak256, toHex, zeroHash, type Abi, type Address, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { avaAbis, correctionsAbi, executionAbi, type CoreAddresses } from '@ava-protocol/sdk';

const cli = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const custodyOperator = fileURLToPath(new URL('../src/custody-operator.ts', import.meta.url));
const projectPath = fileURLToPath(new URL('../src/project-path.ts', import.meta.url));
const tsxImport = import.meta.resolve('tsx');

async function withCliService<T>(
  configFile: string,
  { cwd, startupTimeoutMs = 10_000 }: { cwd: string; startupTimeoutMs?: number },
  fn: (ctx: {
    child: ReturnType<typeof spawn>;
    origin: string;
    getStdout: () => string;
    getStderr: () => string;
  }) => Promise<T>,
): Promise<T> {
  return withCliSlot(async () => {
    const child = spawn(process.execPath, ['--import', tsxImport, cli, configFile], {
      cwd,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const closed = once(child, 'close').catch(() => {});
    let stdout = '';
    let stderr = '';
    child.stdout?.on('data', chunk => { stdout += chunk.toString('utf8'); });
    child.stderr?.on('data', chunk => { stderr += chunk.toString('utf8'); });
    try {
      const origin = await new Promise<string>((resolveReady, rejectReady) => {
        const timer = setTimeout(() => rejectReady(new Error(`CLI startup timed out: ${stderr}`)), startupTimeoutMs);
        const onData = () => {
          const match = stdout.match(/AVA service (http:\/\/127\.0\.0\.1:\d+);/);
          if (match) {
            clearTimeout(timer);
            child.stdout?.off('data', onData);
            resolveReady(match[1]!);
          }
        };
        child.stdout?.on('data', onData);
        child.once('exit', code => {
          clearTimeout(timer);
          rejectReady(new Error(`CLI exited early (${String(code)}): ${stderr}`));
        });
      });
      return await fn({
        child,
        origin,
        getStdout: () => stdout,
        getStderr: () => stderr,
      });
    } finally {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill('SIGKILL');
        await closed;
      }
    }
  });
}

async function startMockCoreRpc(
  t: { after: (fn: () => Promise<void> | void) => void },
  {
    blockNumberHex = '0x0',
    onMethod,
  }: {
    blockNumberHex?: Hex;
    onMethod?: (method: string, params: unknown[] | undefined) => { handled: boolean; result?: unknown };
  } = {},
): Promise<{ addresses: CoreAddresses; rpcUrl: string }> {
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, index) => [name, toHex(BigInt(index + 1), { size: 20 })]),
  ) as CoreAddresses;
  const correctionAddress = toHex(10n, { size: 20 });
  const executionAddress = toHex(11n, { size: 20 });
  const abis = new Map<string, Abi>(Object.entries(avaAbis).map(([name, abi]) =>
    [addresses[name as keyof CoreAddresses].toLowerCase(), abi]));
  abis.set(correctionAddress, correctionsAbi);
  abis.set(executionAddress, executionAbi);
  const links: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications,
    IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority,
    RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence,
    DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel,
    REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: correctionAddress,
    EXECUTION: executionAddress,
  };
  const genesis = `0x${'33'.repeat(32)}` as Hex;
  const block1 = `0x${'22'.repeat(32)}` as Hex;

  const rpcServer = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
      id: number; method: string; params?: unknown[];
    };
    const customReply = onMethod?.(body.method, body.params);
    let result: unknown = null;
    if (customReply?.handled) result = customReply.result;
    else if (body.method === 'eth_chainId') result = '0x7a69';
    else if (body.method === 'eth_getCode') result = '0x6000';
    else if (body.method === 'eth_blockNumber') result = blockNumberHex;
    else if (body.method === 'eth_getLogs') result = [];
    else if (body.method === 'eth_getBlockByNumber') {
      const isGenesis = (body.params?.[0] as string) === '0x0';
      result = {
        number: isGenesis ? '0x0' : '0x1',
        hash: isGenesis ? genesis : block1,
        parentHash: isGenesis ? zeroHash : genesis,
        transactions: [],
      };
    } else if (body.method === 'eth_call') {
      const call = body.params?.[0] as { to: Address; data: Hex };
      const abi = abis.get(call.to.toLowerCase())!;
      const decoded = decodeFunctionData({ abi, data: call.data });
      result = encodeFunctionResult({ abi, functionName: decoded.functionName, result: links[decoded.functionName]! });
    }
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }));
  });
  rpcServer.listen(0, '127.0.0.1');
  await once(rpcServer, 'listening');
  t.after(() => new Promise<void>(resolveClose => rpcServer.close(() => resolveClose())));
  return { addresses, rpcUrl: `http://127.0.0.1:${(rpcServer.address() as AddressInfo).port}` };
}

async function runSettled<T, R>(items: readonly T[], worker: (item: T) => Promise<R>): Promise<R[]> {
  const outcomes = await Promise.allSettled(items.map(worker));
  const results = new Array<R>(outcomes.length);
  for (let i = 0; i < outcomes.length; i += 1) {
    const outcome = outcomes[i]!;
    if (outcome.status === 'rejected') throw outcome.reason;
    results[i] = outcome.value;
  }
  return results;
}

describe('CLI', { concurrency: 3 }, () => {
test('CLI distinguishes parent path components from a contained dot-prefixed configuration', async t => {
  const directory = await mkdtemp(resolve(tmpdir(), 'ava-cli-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const cwd = resolve(directory, 'consumer');
  await mkdir(resolve(cwd, '..config'), { recursive: true });
  const outside = resolve(directory, 'deployment.json');
  const inside = resolve(cwd, '..config/deployment.json');
  // Stop at the next public configuration check, before any token or RPC access.
  for (const path of [outside, inside]) await writeFile(path, JSON.stringify({ startBlock: -1 }));
  const invoke = (file: string) => execNode(['--import', tsxImport, cli, file], { cwd });
  const escapedLink = resolve(cwd, 'escaped.json');
  await symlink(outside, escapedLink);
  const danglingLink = resolve(cwd, 'dangling-escaped.json');
  await symlink(resolve(directory, 'missing-outside.json'), danglingLink);
  await symlink(directory, resolve(cwd, 'outside-dir'));
  await symlink('outside-dir/missing.json', resolve(cwd, 'via-escaping-dir.json'));
  await symlink('outside-dir/../missing.json', resolve(cwd, 'bounce.json'));
  await symlink('outside-dir/..', resolve(cwd, 'bounce-dir'));
  await mkdir(resolve(cwd, 'sub'), { recursive: true });
  await symlink('..', resolve(cwd, 'sub/up'));
  await symlink('../missing-outside.json', resolve(cwd, 'rel-dangling.json'));
  await symlink('sub/up/../../missing-outside.json', resolve(cwd, 'rel-bounce.json'));
  const realCwd = await realpath(cwd);
  await symlink(`${realCwd}/outside-dir/../missing.json`, resolve(cwd, 'abs-bounce.json'));
  await symlink('loop-b.json', resolve(cwd, 'loop-a.json'));
  await symlink('loop-a.json', resolve(cwd, 'loop-b.json'));

  const escapingCandidates = [
    outside, 'escaped.json', 'dangling-escaped.json', 'via-escaping-dir.json',
    'bounce.json', 'bounce-dir/missing.json', 'outside-dir/../missing.json',
    'sub/up/rel-dangling.json', 'rel-bounce.json', 'abs-bounce.json', 'loop-a.json',
  ];
  const missingCandidates = ['missing-inside.json', resolve(realCwd, 'missing-inside.json')];

  const [denied, accepted, deniedSymlink, deniedBounce, missingCli, probe] = await runSettled([
    () => invoke(outside),
    () => invoke('..config/deployment.json'),
    () => invoke('escaped.json'),
    () => invoke('bounce.json'),
    () => invoke('missing-inside.json'),
    () => execNode(
      [
        '--import', tsxImport,
        '--input-type=module',
        '-e',
        `import assert from 'node:assert/strict';
         import { resolveContainedProjectPath } from ${JSON.stringify(projectPath)};
         import { custodyOperatorMain } from ${JSON.stringify(custodyOperator)};
         for (const candidate of ${JSON.stringify(escapingCandidates)}) {
           await assert.rejects(
             resolveContainedProjectPath(candidate, 'Configuration must be inside this project'),
             err => err instanceof Error && err.message === 'Configuration must be inside this project',
             candidate,
           );
           await assert.rejects(
             custodyOperatorMain(['inspect', candidate]),
             err => err instanceof Error && err.message === 'E_CUSTODY',
             candidate,
           );
         }
         const missingOutside = ${JSON.stringify(resolve(directory, 'missing-outside.json'))};
         for (const missing of ${JSON.stringify(missingCandidates)}) {
           await assert.rejects(
             resolveContainedProjectPath(missing, 'Configuration must be inside this project'),
             err => (err)?.code === 'ENOENT',
             missing,
           );
           await assert.rejects(
             custodyOperatorMain(['inspect', missing]),
             err => err instanceof Error
               && err.message === 'E_CUSTODY'
               && !('code' in err)
               && err.cause === undefined,
             missing,
           );
         }
         await assert.rejects(
           custodyOperatorMain(['inspect', missingOutside]),
           err => err instanceof Error
             && err.message === 'E_CUSTODY'
             && !('code' in err)
             && err.cause === undefined,
           missingOutside,
         );
         const contained = await resolveContainedProjectPath('..config/deployment.json', 'Configuration must be inside this project');
         assert.equal(contained.target.endsWith('/..config/deployment.json'), true);`,
      ],
      { cwd },
    ),
  ], fn => fn());
  assert.notEqual(denied.status, 0);
  assert.match(denied.stderr, /Configuration must be inside this project/);
  assert.notEqual(accepted.status, 0);
  assert.match(accepted.stderr, /startBlock must be a nonnegative decimal string/);
  assert.doesNotMatch(accepted.stderr, /Configuration must be inside this project/);
  assert.notEqual(deniedSymlink.status, 0);
  assert.match(deniedSymlink.stderr, /Configuration must be inside this project/);
  assert.notEqual(deniedBounce.status, 0);
  assert.match(deniedBounce.stderr, /Configuration must be inside this project/);
  assert.notEqual(missingCli.status, 0);
  assert.match(missingCli.stderr, /ENOENT/);
  assert.doesNotMatch(missingCli.stderr, /Configuration must be inside this project/);
  assert.equal(probe.status, 0, probe.stderr);
});

test('CLI enforces remote HTTPS opt-in for non-local chainPolicy configurations', async t => {
  const directory = await mkdtemp(resolve(tmpdir(), 'ava-cli-chain-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const tokenPath = resolve(directory, 'relay.token');
  await writeFile(tokenPath, 'cli-multichain-token-at-least-32-characters-long\n');
  const address = (n: number) => `0x${n.toString(16).padStart(40, '0')}`;
  const deployment = {
    chainId: 84532,
    addresses: {
      applications: address(1), identities: address(2), authority: address(3), packages: address(4),
      disclosure: address(5), evidence: address(6), kernel: address(7), requests: address(8), challenges: address(9),
    },
  };
  const cfgPath = resolve(directory, 'sepolia.json');
  await writeFile(cfgPath, JSON.stringify({
    rpcUrl: 'https://sepolia.base.org',
    tokenPath,
    databasePath: resolve(directory, 'service.sqlite'),
    deployment,
    chainPolicy: { chainId: 84532, expectedGenesisHash: `0x${'84'.repeat(32)}` },
  }));
  const denied = await execNode(['--import', tsxImport, cli, 'sepolia.json'], { cwd: directory });
  assert.notEqual(denied.status, 0);
  assert.match(denied.stderr, /allowRemoteHttps/);
});

test('after repeated shutdown signals the service exits cleanly and leaves no SQLite write-ahead log data', async t => {
  const directory = await mkdtemp(resolve(tmpdir(), 'ava-cli-shutdown-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const tokenPath = resolve(directory, 'relay.token');
  await writeFile(tokenPath, 'cli-shutdown-token-at-least-32-characters-long\n');
  const { addresses, rpcUrl } = await startMockCoreRpc(t, { blockNumberHex: '0x1' });

  const dbPath = resolve(directory, 'service.sqlite');
  const cfgPath = resolve(directory, 'local.json');
  await writeFile(cfgPath, JSON.stringify({
    rpcUrl,
    tokenPath,
    databasePath: dbPath,
    port: 0,
    deployment: { chainId: 31337, addresses },
  }));

  await withCliService('local.json', { cwd: directory }, async ({ child, getStderr }) => {
    // Repeated signals should still leave the SQLite write-ahead log empty or absent.
    child.kill('SIGINT');
    child.kill('SIGTERM');
    child.kill('SIGINT');

    const [exitCode, exitSignal] = await once(child, 'close') as [number | null, NodeJS.Signals | null];
    const stderr = getStderr();
    assert.equal(exitCode, 0, `expected clean exit code 0, got ${String(exitCode)} (stderr: ${stderr})`);
    assert.equal(exitSignal, null);
    assert.doesNotMatch(stderr, /ava_service_shutdown_error|ava_service_startup_error|Unhandled|ERR_/i,
      `unexpected error on clean shutdown stderr: ${stderr}`);
  });

  let walSize = 0;
  try {
    walSize = (await stat(`${dbPath}-wal`)).size;
  } catch (error) {
    assert.equal((error as NodeJS.ErrnoException).code, 'ENOENT');
  }
  assert.equal(walSize, 0, 'SQLite WAL file must be absent or truncated to 0 bytes after CLI shutdown');
});

test('CLI forwards minReplacementBumpPercent from JSON config to buildAvaService end-to-end', async t => {
  const directory = await mkdtemp(resolve(tmpdir(), 'ava-cli-bump-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const token = 'cli-bump-token-at-least-32-characters-long';
  const tokenPath = resolve(directory, 'relay.token');
  await writeFile(tokenPath, `${token}\n`);
  const signer = privateKeyToAccount(generatePrivateKey());
  const { addresses, rpcUrl } = await startMockCoreRpc(t, {
    blockNumberHex: '0x1',
    onMethod: (method, params) => {
      if (method === 'eth_sendRawTransaction') return { handled: true, result: keccak256(params?.[0] as Hex) };
      if (method === 'eth_getTransactionReceipt') return { handled: true, result: null };
      if (method === 'eth_getTransactionByHash') return { handled: true, result: { hash: params?.[0] as Hex } };
      return { handled: false };
    },
  });

  const cfgPath = resolve(directory, 'bump.json');
  await writeFile(cfgPath, JSON.stringify({
    rpcUrl,
    tokenPath,
    databasePath: resolve(directory, 'service.sqlite'),
    port: 0,
    minReplacementBumpPercent: 25,
    deployment: { chainId: 31337, addresses },
  }));

  await withCliService('bump.json', { cwd: directory }, async ({ child, origin }) => {
    const signEip1559 = (maxFeePerGas: bigint, maxPriorityFeePerGas: bigint) =>
      signer.signTransaction({
        chainId: 31337, to: addresses.applications, nonce: 0, gas: 21_000n,
        maxFeePerGas, maxPriorityFeePerGas, type: 'eip1559',
      });
    const baseRaw = await signEip1559(100n, 20n);
    const bump15Raw = await signEip1559(115n, 23n);
    const bump25Raw = await signEip1559(125n, 25n);
    const headers = { 'content-type': 'application/json', authorization: `Bearer ${token}` };

    const submitted = await fetch(`${origin}/v1/transactions`, {
      method: 'POST', headers, body: JSON.stringify({ key: 'cli-bump', serializedTransaction: baseRaw }),
    });
    assert.equal(submitted.status, 200);

    // A 15% bump passes the default 10% threshold. A 400 response confirms the configured 25% threshold is in effect.
    const rejected15 = await fetch(`${origin}/v1/transactions/cli-bump/replace`, {
      method: 'POST', headers, body: JSON.stringify({ serializedTransaction: bump15Raw }),
    });
    assert.equal(rejected15.status, 400);
    assert.deepEqual(await rejected15.json(), { error: 'invalid_transaction' });

    // +25% meets the configured threshold and succeeds.
    const accepted25 = await fetch(`${origin}/v1/transactions/cli-bump/replace`, {
      method: 'POST', headers, body: JSON.stringify({ serializedTransaction: bump25Raw }),
    });
    assert.equal(accepted25.status, 200);
    const replaced = await accepted25.json() as { hash: string };
    assert.equal(replaced.hash, keccak256(bump25Raw));

    child.kill('SIGTERM');
    const [exitCode] = await once(child, 'close') as [number | null];
    assert.equal(exitCode, 0);
  });
});

test('CLI emits redacted startup error JSON for malformed or non-object config files', async t => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-cli-bad-cfg-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const invoke = (name: string) => execNode(['--import', tsxImport, cli, name], { cwd: dir });
  const lastJsonLine = (stderr: string) => JSON.parse(stderr.trim().split('\n').at(-1)!);

  const tokenPath = resolve(dir, 'short.token');
  const validTokenPath = resolve(dir, 'valid.token');
  const address = (n: number) => `0x${n.toString(16).padStart(40, '0')}`;
  const deployment = (chainId: number) => ({
    chainId,
    addresses: {
      applications: address(1), identities: address(2), authority: address(3), packages: address(4),
      disclosure: address(5), evidence: address(6), kernel: address(7), requests: address(8), challenges: address(9),
    },
  });

  // An unreachable RPC endpoint whose error includes a secret URL/path must NOT leak into startup diagnostics.
  const secretPath = 'SECRET_RPC_API_KEY_987654';
  const server = createServer((_req, res) => {
    res.writeHead(500, { 'content-type': 'text/plain' });
    res.end(`boom https://rpc.example/${secretPath}`);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise<void>(resolveClose => server.close(() => resolveClose())));
  const port = (server.address() as AddressInfo).port;

  await Promise.all([
    writeFile(resolve(dir, 'malformed.json'), '{"secret":"sk-SECRET-SNIPPET"'),
    writeFile(resolve(dir, 'array.json'), '[]'),
    writeFile(resolve(dir, 'bad-policy.json'), JSON.stringify({ chainPolicy: 'invalid' })),
    writeFile(tokenPath, 'too-short\n'),
    writeFile(validTokenPath, 'valid-cli-test-bearer-token-32-chars-min\n'),
    writeFile(resolve(dir, 'short-token.json'), JSON.stringify({
      rpcUrl: 'http://127.0.0.1:8545',
      tokenPath,
      databasePath: resolve(dir, 'svc-short-token.sqlite'),
      deployment: deployment(31337),
    })),
    writeFile(resolve(dir, 'missing-genesis.json'), JSON.stringify({
      rpcUrl: 'https://sepolia.base.org',
      allowRemoteHttps: true,
      tokenPath: validTokenPath,
      databasePath: resolve(dir, 'svc-missing-genesis.sqlite'),
      deployment: deployment(84532),
      chainPolicy: { chainId: 84532 },
    })),
    writeFile(resolve(dir, 'mainnet-relay.json'), JSON.stringify({
      rpcUrl: 'https://mainnet.example',
      allowRemoteHttps: true,
      tokenPath: validTokenPath,
      databasePath: resolve(dir, 'svc-mainnet-relay.sqlite'),
      deployment: deployment(1),
      chainPolicy: { chainId: 1, expectedGenesisHash: `0x${'11'.repeat(32)}`, mode: 'relay' },
    })),
    writeFile(resolve(dir, 'rpc-leak.json'), JSON.stringify({
      rpcUrl: `http://127.0.0.1:${port}/${secretPath}`,
      tokenPath: validTokenPath,
      databasePath: resolve(dir, 'svc-rpc-leak.sqlite'),
      deployment: deployment(31337),
    })),
  ]);

  const [malformed, nonObj, badPolicy, shortTokenRes, missingGenesisRes, mainnetRelayRes, rpcFailRes] = await runSettled(
    ['malformed.json', 'array.json', 'bad-policy.json', 'short-token.json', 'missing-genesis.json', 'mainnet-relay.json', 'rpc-leak.json'],
    invoke,
  );

  assert.equal(malformed!.status, 1);
  assert.doesNotMatch(malformed!.stderr, /sk-SECRET-SNIPPET/);
  const parsedMalformed = lastJsonLine(malformed!.stderr) as { event: string; name: string };
  assert.equal(parsedMalformed.event, 'ava_service_startup_error');
  assert.equal(parsedMalformed.name, 'SyntaxError');

  assert.equal(nonObj!.status, 1);
  assert.deepEqual(lastJsonLine(nonObj!.stderr), {
    event: 'ava_service_startup_error',
    name: 'Error',
    message: 'Configuration must be a JSON object',
  });

  assert.equal(badPolicy!.status, 1);
  assert.deepEqual(lastJsonLine(badPolicy!.stderr), {
    event: 'ava_service_startup_error',
    name: 'Error',
    message: 'chainPolicy must be a JSON object',
  });

  assert.equal(shortTokenRes!.status, 1);
  assert.equal(lastJsonLine(shortTokenRes!.stderr).message, 'A random local bearer token is required');

  assert.equal(missingGenesisRes!.status, 1);
  assert.equal(lastJsonLine(missingGenesisRes!.stderr).message, 'Non-local chain requires explicit expectedGenesisHash pinning');

  assert.equal(mainnetRelayRes!.status, 1);
  assert.equal(
    lastJsonLine(mainnetRelayRes!.stderr).message,
    'Relay outside the built-in chain allowlist requires allowMainnetRelay: true',
  );

  assert.equal(rpcFailRes!.status, 1);
  assert.doesNotMatch(rpcFailRes!.stderr, new RegExp(secretPath));
  assert.equal(lastJsonLine(rpcFailRes!.stderr).message, undefined);
});

test('CLI and readBoundedRegularFile reject FIFOs, symlinks (when noFollow), non-string/oversized tokenPath, while allowing external absolute tokenPath', async t => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-cli-bounded-file-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const projectDir = resolve(dir, 'project');
  await mkdir(projectDir, { recursive: true });
  const lastJsonLine = (stderr: string) => JSON.parse(stderr.trim().split('\n').at(-1)!);
  const invoke = (name: string) => execNode(['--import', tsxImport, cli, name], { cwd: projectDir, timeoutMs: 6_000 });

  const bigTokenPath = resolve(dir, 'big.token');
  const tokenFifo = resolve(dir, 'token.fifo');
  const cfgFifo = resolve(projectDir, 'config.fifo');
  const mk1 = spawnSync('mkfifo', [tokenFifo]);
  const mk2 = spawnSync('mkfifo', [cfgFifo]);
  assert.equal(mk1.status, 0);
  assert.equal(mk2.status, 0);

  const extTokenPath = resolve(dir, 'outside-valid.token');
  const address = (n: number) => `0x${n.toString(16).padStart(40, '0')}`;
  const regularFile = resolve(projectDir, 'regular.txt');
  const linkFile = resolve(projectDir, 'link.txt');
  await Promise.all([
    writeFile(resolve(projectDir, 'non-string-token.json'), JSON.stringify({ tokenPath: 12345 })),
    writeFile(bigTokenPath, 'a'.repeat(5 * 1024)),
    writeFile(resolve(projectDir, 'big-token.json'), JSON.stringify({ tokenPath: bigTokenPath })),
    writeFile(resolve(projectDir, 'fifo-token.json'), JSON.stringify({ tokenPath: tokenFifo })),
    writeFile(extTokenPath, 'external-token-at-least-32-characters-long-ok\n'),
    writeFile(resolve(projectDir, 'ext-token.json'), JSON.stringify({
      rpcUrl: 'https://sepolia.base.org',
      tokenPath: extTokenPath,
      databasePath: resolve(dir, 'svc.sqlite'),
      deployment: {
        chainId: 84532,
        addresses: {
          applications: address(1), identities: address(2), authority: address(3), packages: address(4),
          disclosure: address(5), evidence: address(6), kernel: address(7), requests: address(8), challenges: address(9),
        },
      },
      chainPolicy: { chainId: 84532, expectedGenesisHash: `0x${'84'.repeat(32)}` },
    })),
    writeFile(regularFile, 'hello-world'),
  ]);
  await symlink(regularFile, linkFile);

  const [nonStrRes, bigRes, fifoTokenRes, fifoCfgRes, extTokenRes, probe] = await runSettled(
    [
      () => invoke('non-string-token.json'),
      () => invoke('big-token.json'),
      () => invoke('fifo-token.json'),
      () => invoke('config.fifo'),
      () => invoke('ext-token.json'),
      () => execNode(
        [
          '--import', tsxImport,
          '--input-type=module',
          '-e',
          `import assert from 'node:assert/strict';
           import { BoundedFileReadError, readBoundedRegularFile } from ${JSON.stringify(projectPath)};
           assert.equal(await readBoundedRegularFile(${JSON.stringify(regularFile)}, 64, { noFollow: true }), 'hello-world');
           assert.equal(await readBoundedRegularFile(${JSON.stringify(linkFile)}, 64, { noFollow: false }), 'hello-world');
           await assert.rejects(
             readBoundedRegularFile(${JSON.stringify(linkFile)}, 64, { noFollow: true }),
             BoundedFileReadError,
           );
           await assert.rejects(
             readBoundedRegularFile(${JSON.stringify(regularFile)}, 5, { noFollow: true }),
             BoundedFileReadError,
           );
           await assert.rejects(
             readBoundedRegularFile(${JSON.stringify(tokenFifo)}, 64, { noFollow: false }),
             BoundedFileReadError,
           );
           await assert.rejects(
             readBoundedRegularFile(${JSON.stringify(projectDir)}, 64, { noFollow: true }),
             BoundedFileReadError,
           );`,
        ],
        { cwd: projectDir, timeoutMs: 6_000 },
      ),
    ],
    fn => fn(),
  );

  assert.equal(nonStrRes!.status, 1);
  assert.equal(lastJsonLine(nonStrRes!.stderr).message, 'tokenPath must be a non-empty string');

  assert.equal(bigRes!.status, 1);
  assert.equal(lastJsonLine(bigRes!.stderr).message, 'Token file must be a regular file within size limit');

  assert.equal(fifoTokenRes!.signal, null, 'FIFO tokenPath must fail immediately without hanging');
  assert.equal(fifoTokenRes!.status, 1);
  assert.equal(lastJsonLine(fifoTokenRes!.stderr).message, 'Token file must be a regular file within size limit');

  assert.equal(fifoCfgRes!.signal, null, 'FIFO config must fail immediately without hanging');
  assert.equal(fifoCfgRes!.status, 1);
  assert.equal(lastJsonLine(fifoCfgRes!.stderr).message, 'Configuration must be a regular file within size limit');

  assert.equal(extTokenRes!.status, 1);
  assert.match(extTokenRes!.stderr, /allowRemoteHttps/, 'valid external absolute tokenPath must be read cleanly');

  assert.equal(probe!.status, 0, probe!.stderr);
});

test('CLI surfaces safe config errors for core, extension, and indexedArgs validation while redacting unknown keys', async t => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-cli-safe-errors-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const tokenPath = resolve(dir, 'valid.token');
  await writeFile(tokenPath, 'valid-cli-safe-error-test-token-32-chars\n');
  const { addresses, rpcUrl } = await startMockCoreRpc(t, { blockNumberHex: '0x0' });
  const invoke = (name: string) => execNode(['--import', tsxImport, cli, name], { cwd: dir });
  const lastJsonLine = (stderr: string) => JSON.parse(stderr.trim().split('\n').at(-1)!);

  const secretKey = 'SECRET_EXT_KEY_42';
  const validCfgBase = {
    rpcUrl,
    port: 0,
    tokenPath,
    deployment: { chainId: 31337, addresses },
    chainPolicy: { chainId: 31337, mode: 'read-only' },
  };
  const cases: readonly { file: string; config: unknown; expected?: string; secret?: string }[] = [
    {
      file: 'bad-ext.json',
      config: {
        rpcUrl, tokenPath, databasePath: resolve(dir, 'ext.sqlite'),
        deployment: { chainId: 31337, addresses },
        extensions: { offchainAnchor: '0x0000000000000000000000000000000000000000' },
      },
      expected: 'Invalid offchainAnchor address',
    },
    {
      file: 'bad-delegation.json',
      config: {
        rpcUrl, tokenPath, databasePath: resolve(dir, 'del.sqlite'),
        deployment: { chainId: 31337, addresses },
        extensions: { delegation: 'not-an-address' },
      },
      expected: 'Invalid delegation address',
    },
    {
      file: 'bad-unknown-ext.json',
      config: {
        rpcUrl, tokenPath, databasePath: resolve(dir, 'unk.sqlite'),
        deployment: { chainId: 31337, addresses },
        extensions: { [secretKey]: 'not-an-address' },
      },
      secret: secretKey,
    },
    {
      file: 'bad-indexed-arg.json',
      config: {
        rpcUrl, tokenPath, databasePath: resolve(dir, 'idx.sqlite'),
        deployment: { chainId: 31337, addresses },
        additionalSources: {
          customEvents: {
            address: toHex(99n, { size: 20 }),
            abi: [{ type: 'event', name: 'Ping', inputs: [{ name: 'id', type: 'uint256', indexed: true }], anonymous: false }],
            indexedArgs: ['missingField'],
          },
        },
      },
      expected: 'unknown or ambiguous scalar event argument',
    },
    {
      file: 'bad-core.json',
      config: {
        rpcUrl, tokenPath, databasePath: resolve(dir, 'core.sqlite'),
        deployment: { chainId: 31337, addresses: { ...addresses, kernel: '0x0000000000000000000000000000000000000000' } },
      },
      expected: 'Invalid kernel address',
    },
    {
      file: 'bad-source-addr.json',
      config: {
        rpcUrl, port: 0, tokenPath, databasePath: resolve(dir, 'src-addr.sqlite'),
        deployment: { chainId: 31337, addresses },
        chainPolicy: { chainId: 31337, mode: 'read-only' },
        additionalSources: {
          customEvents: {
            address: '0x0000000000000000000000000000000000000000',
            abi: [{ type: 'event', name: 'Ping', inputs: [{ name: 'id', type: 'uint256', indexed: true }], anonymous: false }],
          },
        },
      },
      expected: 'sources require nonzero contract addresses',
    },
    ...([
      ['bad-deployment', { deployment: [] }, 'deployment must be a JSON object'],
      ['bad-deployment-addrs', { deployment: { chainId: 31337, addresses: [] } }, 'deployment.addresses must be a JSON object'],
      ['bad-rpc-url-empty', { rpcUrl: '   ' }, 'rpcUrl must be a non-empty string'],
      ['bad-rpc-url-nul', { rpcUrl: 'http://127.0.0.1:8545\0' }, 'rpcUrl must be a non-empty string'],
      ['bad-db-path-empty', { databasePath: '   ' }, 'databasePath must be a non-empty string without null bytes'],
      ['bad-db-path-nul', { databasePath: 'a\0b.sqlite' }, 'databasePath must be a non-empty string without null bytes'],
      ['bad-port-neg', { port: -1 }, 'port must be an integer between 0 and 65535'],
      ['bad-port-high', { port: 65536 }, 'port must be an integer between 0 and 65535'],
      ['bad-port-float', { port: 80.5 }, 'port must be an integer between 0 and 65535'],
      ['bad-port-str', { port: '8787' }, 'port must be an integer between 0 and 65535'],
      ['bad-add-src-type', { additionalSources: [] }, 'additionalSources must be a plain object'],
      ['bad-add-src-entry', { additionalSources: { x: null } }, 'additionalSources entries must be plain objects'],
      ['bad-add-src-proto', { additionalSources: { constructor: { address: toHex(99n, { size: 20 }), abi: [] } } }, 'Additional source cannot use a reserved property name'],
      ['bad-add-src-name', { additionalSources: { 'bad\0name': { address: toHex(99n, { size: 20 }), abi: [] } } }, 'sources require valid names'],
      ['bad-add-src-abi', { additionalSources: { x: { address: toHex(99n, { size: 20 }), abi: [{ type: 'event' }] } } }, 'sources require valid abi arrays'],
      ['bad-add-src-idx', { additionalSources: { x: { address: toHex(99n, { size: 20 }), abi: [], indexedArgs: [1] } } }, 'sources require valid indexedArgs arrays'],
    ] as const).map(([label, patch, expected]) => ({
      file: `${label}.json`,
      config: { ...validCfgBase, databasePath: resolve(dir, `${label}.sqlite`), ...patch },
      expected,
    })),
  ];

  await Promise.all(cases.map(c => writeFile(resolve(dir, c.file), JSON.stringify(c.config))));
  const results = await runSettled(cases, async c => ({ c, res: await invoke(c.file) }));
  for (const { c, res } of results) {
    assert.equal(res.status, 1, c.file);
    if (c.secret) {
      assert.doesNotMatch(res.stderr, new RegExp(c.secret), c.file);
      assert.equal(lastJsonLine(res.stderr).message, undefined, c.file);
    } else {
      assert.equal(lastJsonLine(res.stderr).message, c.expected, c.file);
    }
  }
});
});
