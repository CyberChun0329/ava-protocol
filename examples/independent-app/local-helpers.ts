import assert from 'node:assert/strict';
import { createWalletClient, http, type Abi } from 'viem';
import { mnemonicToAccount } from 'viem/accounts';
import { foundry } from 'viem/chains';
import { AvaSdk, AvaServiceClient, AvaSigningError, localClient, type AvaCall } from '@ava-protocol/sdk';

// Public Anvil test mnemonic. Anyone can derive these accounts.
export const LOCAL_MNEMONIC = 'test test test test test test test test test test test junk';
export type LocalClient = ReturnType<typeof localClient>;

export const formatJson = (value: unknown): string =>
  JSON.stringify(value, (_, item) => typeof item === 'bigint' ? item.toString() : item, 2) + '\n';

export const createLocalWallet = (rpcUrl: string, addressIndex: number) => createWalletClient({
  account: mnemonicToAccount(LOCAL_MNEMONIC, { addressIndex }),
  chain: foundry,
  transport: http(rpcUrl, { retryCount: 0 }),
});
export type LocalWallet = ReturnType<typeof createLocalWallet>;

export async function assertSimulationReverted(
  sdk: AvaSdk, client: LocalClient, wallet: LocalWallet, call: AvaCall, abi: Abi = [], expectedError?: string,
): Promise<void> {
  await assert.rejects(() => sdk.sign(client, wallet, call, abi), (error: unknown) => {
    assert(error instanceof AvaSigningError);
    assert.equal(error.stage, 'simulation');
    assert.equal(error.code, 'contract_reverted');
    if (expectedError) assert.equal(error.errorName, expectedError);
    return true;
  });
}

export async function submitAndConfirm(
  sdk: AvaSdk, client: LocalClient, remote: AvaServiceClient, wallet: LocalWallet, txKey: string, call: AvaCall, abi: Abi = [],
) {
  const signed = await sdk.sign(client, wallet, call, abi);
  const submitted = await remote.submit(txKey, signed.serializedTransaction);
  assert.equal(submitted.hash, signed.hash);
  const observed = await remote.observeTransaction({ key: txKey, hash: signed.hash }, { pollIntervalMs: 10 });
  assert.equal(observed.status, 'confirmed');
  return { ...signed, observed };
}
