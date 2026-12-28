import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createPublicClient,
  createWalletClient,
  http,
  type Abi,
  type Account,
  type Address,
  type Chain,
  type Hex,
  type PublicClient,
  type Transport,
  type WalletClient,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount, type PrivateKeyAccount } from 'viem/accounts';

const FORGE_OUT = resolve(dirname(fileURLToPath(import.meta.url)), '../../..', '.build/out');
const DEFAULT_BALANCE_HEX = '0x21e19e0c9bab2400000' as Hex; // 10_000 ETH

export interface ForgeArtifact {
  readonly abi: Abi;
  readonly bytecode: Hex;
  readonly linkReferences: Record<string, Record<string, readonly { readonly start: number; readonly length: number }[]>>;
}

function parseForgeArtifact(solFile: string, contractName: string, raw: string): ForgeArtifact {
  const parsed = JSON.parse(raw) as {
    abi: Abi;
    bytecode: { object: Hex; linkReferences?: ForgeArtifact['linkReferences'] };
  };
  return { abi: parsed.abi, bytecode: parsed.bytecode.object, linkReferences: parsed.bytecode.linkReferences ?? {} };
}

function resolveForgeArtifactPath(solFile: string, contractName: string): string {
  const path = resolve(FORGE_OUT, solFile, `${contractName}.json`);
  assert.ok(existsSync(path), `Missing forge artifact ${path}; run forge build first`);
  return path;
}

export async function loadForgeArtifact(solFile: string, contractName: string): Promise<ForgeArtifact> {
  return parseForgeArtifact(solFile, contractName, await readFile(resolveForgeArtifactPath(solFile, contractName), 'utf8'));
}

export function loadForgeArtifactSync(solFile: string, contractName: string): ForgeArtifact {
  return parseForgeArtifact(solFile, contractName, readFileSync(resolveForgeArtifactPath(solFile, contractName), 'utf8'));
}

export function linkBytecode(artifact: ForgeArtifact, linked: Record<string, Address>): Hex {
  let hex = artifact.bytecode.startsWith('0x') ? artifact.bytecode.slice(2) : artifact.bytecode;
  for (const [srcPath, libs] of Object.entries(artifact.linkReferences)) {
    for (const [libName, refs] of Object.entries(libs)) {
      const target = linked[`${srcPath}:${libName}`];
      assert.ok(target, `Missing linked library ${srcPath}:${libName}`);
      const clean = target.replace(/^0x/, '').toLowerCase();
      assert.equal(clean.length, 40);
      for (const { start, length } of refs) {
        assert.equal(length, 20);
        hex = hex.slice(0, start * 2) + clean + hex.slice(start * 2 + 40);
      }
    }
  }
  assert.equal(hex.includes('__$'), false, 'Unresolved link placeholder');
  return `0x${hex}` as Hex;
}

export function createEphemeralAccount(): PrivateKeyAccount {
  return privateKeyToAccount(generatePrivateKey());
}

async function getFreePort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('Failed to bind ephemeral port')));
        return;
      }
      srv.close(err => (err ? reject(err) : resolvePort(addr.port)));
    });
  });
}

async function waitForAnvil(
  rpcUrl: string,
  expectedChainId: number,
  anvil: ReturnType<typeof spawn>,
  getStderr: () => string,
): Promise<void> {
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    if (anvil.exitCode !== null || anvil.signalCode !== null) {
      throw new Error(`Anvil exited early (code=${anvil.exitCode}, signal=${anvil.signalCode}): ${getStderr()}`);
    }
    try {
      const res = await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
      });
      if (res.ok) {
        const body = (await res.json()) as { result?: Hex };
        if (body.result && Number(BigInt(body.result)) === expectedChainId) return;
      }
    } catch {}
    await new Promise(r => setTimeout(r, 25));
  }
  throw new Error(`Timed out waiting for Anvil at ${rpcUrl}`);
}

export interface AnvilHarness {
  readonly rpcUrl: string;
  readonly chain: Chain;
  readonly rootAccount: PrivateKeyAccount;
  readonly publicClient: PublicClient<Transport, Chain>;
  readonly walletClient: WalletClient<Transport, Chain, Account>;
  createWallet(account: Account): WalletClient<Transport, Chain, Account>;
  rpcCall(method: string, params?: unknown[]): Promise<unknown>;
  fundAccount(account: Address | { readonly address: Address }, balanceHex?: Hex): Promise<void>;
  deploy(
    artifact: ForgeArtifact,
    args?: readonly unknown[],
    linked?: Record<string, Address>,
    wallet?: WalletClient<Transport, Chain, Account>,
  ): Promise<Address>;
  getStderr(): string;
  stop(): Promise<void>;
}

export async function startAnvil(options: {
  readonly chainId?: number;
  readonly name?: string;
  readonly timestamp?: number;
  readonly rootAccount?: PrivateKeyAccount;
  readonly fundAccounts?: readonly (Address | { readonly address: Address })[];
} = {}): Promise<AnvilHarness> {
  const chainId = options.chainId ?? 31337;
  const rootAccount = options.rootAccount ?? createEphemeralAccount();
  const port = await getFreePort();
  const rpcUrl = `http://127.0.0.1:${port}`;
  const args = [
    '--host', '127.0.0.1',
    '--port', String(port),
    '--chain-id', String(chainId),
    '--hardfork', 'cancun',
    ...(options.timestamp !== undefined ? ['--timestamp', String(options.timestamp)] : []),
    '--silent',
  ];
  const anvil = spawn('anvil', args, { stdio: ['ignore', 'ignore', 'pipe'] });
  let stderr = '';
  anvil.stderr.on('data', chunk => { stderr += chunk.toString('utf8'); });

  const stop = async () => {
    if (anvil.exitCode !== null || anvil.signalCode !== null) return;
    await new Promise<void>(resolveExit => {
      const timer = setTimeout(() => {
        try { anvil.kill('SIGKILL'); } catch {}
        resolveExit();
      }, 3_000);
      timer.unref?.();
      anvil.once('exit', () => { clearTimeout(timer); resolveExit(); });
      try { anvil.kill('SIGTERM'); } catch { clearTimeout(timer); resolveExit(); }
    });
  };

  try {
    await waitForAnvil(rpcUrl, chainId, anvil, () => stderr);
    const rpcCall = async (method: string, params: unknown[] = []): Promise<unknown> => {
      const res = await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      });
      const body = (await res.json()) as { result?: unknown; error?: { message: string } };
      if (body.error) throw new Error(`${method} failed: ${body.error.message}`);
      return body.result;
    };

    const fundAccount = async (account: Address | { readonly address: Address }, balanceHex: Hex = DEFAULT_BALANCE_HEX) => {
      const address = typeof account === 'string' ? account : account.address;
      await rpcCall('anvil_setBalance', [address, balanceHex]);
    };

    const toFund = [rootAccount, ...(options.fundAccounts ?? [])];
    await Promise.all(toFund.map(acc => fundAccount(acc)));

    const chain: Chain = {
      id: chainId,
      name: options.name ?? 'anvil-test',
      nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
      rpcUrls: { default: { http: [rpcUrl] } },
    };
    const publicClient = createPublicClient({ cacheTime: 0, pollingInterval: 25, chain, transport: http(rpcUrl) });
    const createWallet = (account: Account) => createWalletClient({ account, pollingInterval: 25, chain, transport: http(rpcUrl) });
    const walletClient = createWallet(rootAccount);

    const deploy = async (
      artifact: ForgeArtifact,
      args: readonly unknown[] = [],
      linked: Record<string, Address> = {},
      wallet: WalletClient<Transport, Chain, Account> = walletClient,
    ): Promise<Address> => {
      const hash = await wallet.deployContract({
        abi: artifact.abi,
        bytecode: linkBytecode(artifact, linked),
        args: args as never,
      });
      const receipt = await publicClient.waitForTransactionReceipt({ hash });
      assert.equal(receipt.status, 'success');
      assert.ok(receipt.contractAddress);
      return receipt.contractAddress;
    };

    return {
      rpcUrl,
      chain,
      rootAccount,
      publicClient,
      walletClient,
      createWallet,
      rpcCall,
      fundAccount,
      deploy,
      getStderr: () => stderr,
      stop,
    };
  } catch (err) {
    await stop();
    throw err;
  }
}
