import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdtemp, mkdir, realpath, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { decodeFunctionData, encodeFunctionResult, keccak256, toHex, zeroHash, type Abi, type Address, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { avaAbis, correctionsAbi, executionAbi, type CoreAddresses } from '@ava-protocol/sdk';

const cli = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const custodyOperator = fileURLToPath(new URL('../src/custody-operator.ts', import.meta.url));
const projectPath = fileURLToPath(new URL('../src/project-path.ts', import.meta.url));
test('CLI distinguishes parent path components from a contained dot-prefixed configuration', async t => {
  const directory = await mkdtemp(resolve(tmpdir(), 'ava-cli-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const cwd = resolve(directory, 'consumer');
  await mkdir(resolve(cwd, '..config'), { recursive: true });
  const outside = resolve(directory, 'deployment.json');
  const inside = resolve(cwd, '..config/deployment.json');
  // Stop at the next public configuration check, before any token or RPC access.
  for (const path of [outside, inside]) await writeFile(path, JSON.stringify({ startBlock: -1 }));
  const invoke = (file: string) => spawnSync(process.execPath,
    ['--import', import.meta.resolve('tsx'), cli, file], { cwd, encoding: 'utf8' });
  const denied = invoke(outside);
  assert.notEqual(denied.status, 0);
  assert.match(denied.stderr, /Configuration must be inside this project/);
  const accepted = invoke('..config/deployment.json');
  assert.notEqual(accepted.status, 0);
  assert.match(accepted.stderr, /startBlock must be a nonnegative decimal string/);
  assert.doesNotMatch(accepted.stderr, /Configuration must be inside this project/);
  const escapedLink = resolve(cwd, 'escaped.json');
  await symlink(outside, escapedLink);
  const deniedSymlink = invoke('escaped.json');
  assert.notEqual(deniedSymlink.status, 0);
  assert.match(deniedSymlink.stderr, /Configuration must be inside this project/);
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

  // Check CLI errors for symlinks that escape the project and for a missing file inside it.
  const deniedBounce = invoke('bounce.json');
  assert.notEqual(deniedBounce.status, 0);
  assert.match(deniedBounce.stderr, /Configuration must be inside this project/);
  const missingCli = invoke('missing-inside.json');
  assert.notEqual(missingCli.status, 0);
  assert.match(missingCli.stderr, /ENOENT/);
  assert.doesNotMatch(missingCli.stderr, /Configuration must be inside this project/);

  // Verify every containment edge case directly against resolveContainedProjectPath and custodyOperatorMain.
  const probe = spawnSync(
    process.execPath,
    [
      '--import', import.meta.resolve('tsx'),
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
       for (const missing of ${JSON.stringify(missingCandidates)}) {
         await assert.rejects(
           resolveContainedProjectPath(missing, 'Configuration must be inside this project'),
           err => (err)?.code === 'ENOENT',
           missing,
         );
         await assert.rejects(
           custodyOperatorMain(['inspect', missing]),
           err => (err)?.code === 'ENOENT',
           missing,
         );
       }
       const contained = await resolveContainedProjectPath('..config/deployment.json', 'Configuration must be inside this project');
       assert.equal(contained.target.endsWith('/..config/deployment.json'), true);`,
    ],
    { cwd, encoding: 'utf8' },
  );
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
  const denied = spawnSync(process.execPath,
    ['--import', import.meta.resolve('tsx'), cli, 'sepolia.json'], { cwd: directory, encoding: 'utf8' });
  assert.notEqual(denied.status, 0);
  assert.match(denied.stderr, /allowRemoteHttps/);
});

test('after repeated shutdown signals the service exits cleanly and leaves no SQLite write-ahead log data', async t => {
  const directory = await mkdtemp(resolve(tmpdir(), 'ava-cli-shutdown-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const tokenPath = resolve(directory, 'relay.token');
  await writeFile(tokenPath, 'cli-shutdown-token-at-least-32-characters-long\n');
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
    let result: unknown;
    if (body.method === 'eth_chainId') result = '0x7a69';
    else if (body.method === 'eth_getCode') result = '0x6000';
    else if (body.method === 'eth_blockNumber') result = '0x1';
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

  const dbPath = resolve(directory, 'service.sqlite');
  const cfgPath = resolve(directory, 'local.json');
  await writeFile(cfgPath, JSON.stringify({
    rpcUrl: `http://127.0.0.1:${(rpcServer.address() as AddressInfo).port}`,
    tokenPath,
    databasePath: dbPath,
    port: 0,
    deployment: { chainId: 31337, addresses },
  }));

  const child = spawn(process.execPath, ['--import', import.meta.resolve('tsx'), cli, 'local.json'], {
    cwd: directory,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', chunk => { stdout += chunk.toString('utf8'); });
  child.stderr.on('data', chunk => { stderr += chunk.toString('utf8'); });

  await new Promise<void>((resolveReady, rejectReady) => {
    const timer = setTimeout(() => rejectReady(new Error(`CLI startup timed out: ${stderr}`)), 10_000);
    const onData = () => {
      if (stdout.includes('AVA service http://127.0.0.1:')) {
        clearTimeout(timer);
        child.stdout.off('data', onData);
        resolveReady();
      }
    };
    child.stdout.on('data', onData);
    child.once('exit', code => {
      clearTimeout(timer);
      rejectReady(new Error(`CLI exited early (${String(code)}): ${stderr}`));
    });
  });

  // Repeated signals should still leave the SQLite write-ahead log empty or absent.
  child.kill('SIGINT');
  child.kill('SIGTERM');
  child.kill('SIGINT');

  const [exitCode, exitSignal] = await once(child, 'exit') as [number | null, NodeJS.Signals | null];
  assert.equal(exitCode, 0, `expected clean exit code 0, got ${String(exitCode)} (stderr: ${stderr})`);
  assert.equal(exitSignal, null);
  assert.doesNotMatch(stderr, /ava_service_shutdown_error|ava_service_startup_error|Unhandled|ERR_/i,
    `unexpected error on clean shutdown stderr: ${stderr}`);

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
  const signer = privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80');

  const rpcServer = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
      id: number; method: string; params?: unknown[];
    };
    let result: unknown = null;
    if (body.method === 'eth_chainId') result = '0x7a69';
    else if (body.method === 'eth_getCode') result = '0x6000';
    else if (body.method === 'eth_blockNumber') result = '0x1';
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
    } else if (body.method === 'eth_sendRawTransaction') {
      result = keccak256(body.params?.[0] as Hex);
    } else if (body.method === 'eth_getTransactionReceipt') {
      result = null;
    } else if (body.method === 'eth_getTransactionByHash') {
      result = { hash: body.params?.[0] as Hex };
    }
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }));
  });
  rpcServer.listen(0, '127.0.0.1');
  await once(rpcServer, 'listening');
  t.after(() => new Promise<void>(resolveClose => rpcServer.close(() => resolveClose())));

  const cfgPath = resolve(directory, 'bump.json');
  await writeFile(cfgPath, JSON.stringify({
    rpcUrl: `http://127.0.0.1:${(rpcServer.address() as AddressInfo).port}`,
    tokenPath,
    databasePath: resolve(directory, 'service.sqlite'),
    port: 0,
    minReplacementBumpPercent: 25,
    deployment: { chainId: 31337, addresses },
  }));

  const child = spawn(process.execPath, ['--import', import.meta.resolve('tsx'), cli, 'bump.json'], {
    cwd: directory,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  t.after(() => { if (child.exitCode === null) child.kill('SIGKILL'); });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', chunk => { stdout += chunk.toString('utf8'); });
  child.stderr.on('data', chunk => { stderr += chunk.toString('utf8'); });

  const origin = await new Promise<string>((resolveReady, rejectReady) => {
    const timer = setTimeout(() => rejectReady(new Error(`CLI startup timed out: ${stderr}`)), 10_000);
    const onData = () => {
      const match = stdout.match(/AVA service (http:\/\/127\.0\.0\.1:\d+);/);
      if (match) {
        clearTimeout(timer);
        child.stdout.off('data', onData);
        resolveReady(match[1]!);
      }
    };
    child.stdout.on('data', onData);
    child.once('exit', code => {
      clearTimeout(timer);
      rejectReady(new Error(`CLI exited early (${String(code)}): ${stderr}`));
    });
  });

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
  const [exitCode] = await once(child, 'exit') as [number | null];
  assert.equal(exitCode, 0);
});

test('CLI emits redacted startup error JSON for malformed or non-object config files', async t => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-cli-bad-cfg-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const invoke = (name: string) => spawnSync(
    process.execPath,
    ['--import', import.meta.resolve('tsx'), cli, name],
    { cwd: dir, encoding: 'utf8' },
  );

  const lastJsonLine = (stderr: string) => JSON.parse(stderr.trim().split('\n').at(-1)!);

  await writeFile(resolve(dir, 'malformed.json'), '{"secret":"sk-SECRET-SNIPPET"');
  const malformed = invoke('malformed.json');
  assert.equal(malformed.status, 1);
  assert.doesNotMatch(malformed.stderr, /sk-SECRET-SNIPPET/);
  const parsedMalformed = lastJsonLine(malformed.stderr) as { event: string; name: string };
  assert.equal(parsedMalformed.event, 'ava_service_startup_error');
  assert.equal(parsedMalformed.name, 'SyntaxError');

  await writeFile(resolve(dir, 'array.json'), '[]');
  const nonObj = invoke('array.json');
  assert.equal(nonObj.status, 1);
  assert.deepEqual(lastJsonLine(nonObj.stderr), {
    event: 'ava_service_startup_error',
    name: 'Error',
    message: 'Configuration must be a JSON object',
  });

  await writeFile(resolve(dir, 'bad-policy.json'), JSON.stringify({ chainPolicy: 'invalid' }));
  const badPolicy = invoke('bad-policy.json');
  assert.equal(badPolicy.status, 1);
  assert.deepEqual(lastJsonLine(badPolicy.stderr), {
    event: 'ava_service_startup_error',
    name: 'Error',
    message: 'chainPolicy must be a JSON object',
  });
});
