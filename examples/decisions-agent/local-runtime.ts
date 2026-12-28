import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AvaServiceClient } from '@ava-protocol/sdk';
import { buildAvaService } from '@ava-protocol/local-service';
import { bootstrapLocalApp, localChain, type LocalAppBootstrapConfig, type LocalChain, type LocalCoreDeployment } from '@ava-protocol/local-service/testing';
import { DEMO_APP_ID, DEMO_WORKFLOW_KEY } from './consumer/workflow.ts';

export type LocalRuntimeContext = { readonly chain: LocalChain; readonly dir: string };
export type LocalServiceHandle = { readonly service: Awaited<ReturnType<typeof buildAvaService>>; readonly httpClient: AvaServiceClient };

const activeServiceCleanups = new WeakMap<LocalRuntimeContext, Set<() => Promise<unknown>>>();

/** Run a demo with a disposable Anvil chain and temporary directory, and clean up on completion, failure, or termination signal. */
export async function withLocalAnvil<T>(tempPrefix: string, run: (ctx: LocalRuntimeContext) => Promise<T>): Promise<T> {
  let dirPromise: Promise<string> | undefined;
  let dir: string | undefined;
  let chainPromise: Promise<LocalChain> | undefined;
  let chain: LocalChain | undefined;
  const serviceCleanups = new Set<() => Promise<unknown>>();
  let cleanupPromise: Promise<void> | undefined;
  let hasPrimaryError = false;
  let cleanupError: unknown;
  let hasCleanupError = false;
  const recordCleanupError = (error: unknown) => {
    if (!hasCleanupError) {
      cleanupError = error;
      hasCleanupError = true;
    }
  };
  const cleanup = () => {
    cleanupPromise ??= (async () => {
      const active = [...serviceCleanups];
      serviceCleanups.clear();
      for (const result of await Promise.allSettled(active.map(close => close()))) {
        if (result.status === 'rejected') recordCleanupError(result.reason);
      }
      const activeChain = chain ?? (chainPromise ? await chainPromise.catch(() => undefined) : undefined);
      try {
        await activeChain?.close();
      } catch (error) {
        recordCleanupError(error);
      }
      const activeDir = dir ?? (dirPromise ? await dirPromise.catch(() => undefined) : undefined);
      if (activeDir) {
        try {
          await rm(activeDir, { recursive: true, force: true });
        } catch (error) {
          recordCleanupError(error);
        }
      }
    })();
    return cleanupPromise;
  };
  let exiting = false;
  const onSignal = (exitCode: number) => {
    if (exiting) return;
    exiting = true;
    cleanup().then(() => process.exit(exitCode), () => process.exit(exitCode));
  };
  const onSigint = () => onSignal(130);
  const onSigterm = () => onSignal(143);
  process.on('SIGINT', onSigint);
  process.on('SIGTERM', onSigterm);
  try {
    if (exiting) return await new Promise<never>(() => {});
    dirPromise = mkdtemp(join(tmpdir(), tempPrefix));
    dir = await dirPromise;
    if (exiting) return await new Promise<never>(() => {});
    chainPromise = localChain(6);
    chain = await chainPromise;
    if (exiting) return await new Promise<never>(() => {});
    const ctx: LocalRuntimeContext = { chain, dir };
    activeServiceCleanups.set(ctx, serviceCleanups);
    return await run(ctx);
  } catch (error) {
    hasPrimaryError = true;
    throw error;
  } finally {
    process.off('SIGINT', onSigint);
    process.off('SIGTERM', onSigterm);
    await cleanup();
    if (!hasPrimaryError && hasCleanupError) throw cleanupError;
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
  const servicePromise = buildAvaService({
    client: ctx.chain.client, sdk: core.sdk, extensions: core.extensions,
    databasePath: join(ctx.dir, 'service.sqlite'), token: options.token,
    ...(options.confirmations !== undefined ? { confirmations: options.confirmations } : {}),
    enableOffchainReceipts: true,
  });
  let closePromise: Promise<unknown> | undefined;
  const closeService = () => (closePromise ??= servicePromise.then(
    service => service.app.close(),
    () => undefined,
  ));
  const cleanups = activeServiceCleanups.get(ctx);
  cleanups?.add(closeService);
  let hasPrimaryError = false;
  try {
    const service = await servicePromise;
    if (closePromise) return await new Promise<never>(() => {});
    await service.app.listen({ host: '127.0.0.1', port: 0 });
    return await run({ service, httpClient: new AvaServiceClient(service.app.listeningOrigin, options.token) });
  } catch (error) {
    hasPrimaryError = true;
    throw error;
  } finally {
    let closeError: unknown;
    let hasCloseError = false;
    try {
      await closeService();
    } catch (error) {
      closeError = error;
      hasCloseError = true;
    } finally {
      cleanups?.delete(closeService);
    }
    if (!hasPrimaryError && hasCloseError) throw closeError;
  }
}
