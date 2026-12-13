import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AvaServiceClient } from '@ava-protocol/sdk';
import { buildAvaService } from '@ava-protocol/local-service';
import { bootstrapLocalApp, localChain, type LocalAppBootstrapConfig, type LocalChain, type LocalCoreDeployment } from '@ava-protocol/local-service/testing';
import { DEMO_APP_ID, DEMO_WORKFLOW_KEY } from './consumer/workflow.ts';

export type LocalRuntimeContext = { readonly chain: LocalChain; readonly dir: string };
export type LocalServiceHandle = { readonly service: Awaited<ReturnType<typeof buildAvaService>>; readonly httpClient: AvaServiceClient };

/** Run a demo with a disposable Anvil chain and temporary directory, and clean up on completion or failure. */
export async function withLocalAnvil<T>(tempPrefix: string, run: (ctx: LocalRuntimeContext) => Promise<T>): Promise<T> {
  let chain: LocalChain | undefined;
  let dir: string | undefined;
  try {
    dir = await mkdtemp(join(tmpdir(), tempPrefix));
    chain = await localChain(6);
    return await run({ chain, dir });
  } finally {
    try {
      await chain?.close();
    } finally {
      if (dir) await rm(dir, { recursive: true, force: true });
    }
  }
}

/** Register the demo application with its shared application and workflow IDs and default URIs. */
export const bootstrapDemoApp = (
  chain: LocalChain,
  core: LocalCoreDeployment,
  config: Omit<LocalAppBootstrapConfig, 'appId' | 'workflowKey' | 'disclosureUri' | 'packageUri'>,
) => bootstrapLocalApp(chain, core, {
  appId: DEMO_APP_ID, workflowKey: DEMO_WORKFLOW_KEY,
  disclosureUri: 'ava://example/policy/1', packageUri: 'ava://example/pkg/1',
  ...config,
});

/** Start `@ava-protocol/local-service` with off-chain receipts enabled on an ephemeral loopback port. */
export async function withLocalService<T>(
  ctx: LocalRuntimeContext,
  core: LocalCoreDeployment,
  options: { readonly token: string; readonly confirmations?: number },
  run: (handle: LocalServiceHandle) => Promise<T>,
): Promise<T> {
  const service = await buildAvaService({
    client: ctx.chain.client, sdk: core.sdk, extensions: core.extensions,
    databasePath: join(ctx.dir, 'service.sqlite'), token: options.token,
    ...(options.confirmations !== undefined ? { confirmations: options.confirmations } : {}),
    enableOffchainReceipts: true,
  });
  try {
    await service.app.listen({ host: '127.0.0.1', port: 0 });
    return await run({ service, httpClient: new AvaServiceClient(service.app.listeningOrigin, options.token) });
  } finally {
    await service.app.close();
  }
}
