import { open, readFile } from 'node:fs/promises';
import { AvaSdk, AvaExtensions, localClient, rpcClient } from '@ava-protocol/sdk';
import { parseUint256Decimal } from './chain-policy.ts';
import { resolveContainedProjectPath } from './project-path.ts';
import { buildAvaService } from './server.ts';

const MAX_CONFIG_BYTES = 4 * 1024 * 1024;
const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const file = process.argv[2];
if (!file) throw new Error('Usage: node packages/ava-service/dist/cli.js <path-to-service-config.json>');
function parseOptionalBigInt(value: unknown, field: string): bigint | undefined {
  if (value === undefined) return undefined;
  const parsed = parseUint256Decimal(value);
  if (parsed === undefined) {
    throw new Error(`${field} must be a nonnegative decimal string`);
  }
  return parsed;
}
function safeErrorSummary(error: unknown): { name: string; code?: string } {
  if (error && typeof error === 'object') {
    const rec = error as { name?: unknown; code?: unknown };
    const name = typeof rec.name === 'string' && rec.name ? rec.name : 'Error';
    const code = typeof rec.code === 'string' || typeof rec.code === 'number' ? String(rec.code) : undefined;
    return code === undefined ? { name } : { name, code };
  }
  return { name: 'UnknownError' };
}

const SAFE_RPC_CONFIG_MESSAGES = new Set([
  'Configuration must be inside this project',
  'Configuration must be a regular file within size limit',
  'Configuration must be a JSON object',
  'chainPolicy must be a JSON object',
  'extensions must be a JSON object',
  'startBlock must be a nonnegative decimal string',
  'chainPolicy.chainAnchorBlock must be a nonnegative decimal string',
  'enableOffchainReceipts requires offchainAnchorAddress or extensions.offchainAnchor',
  'Remote HTTPS RPC requires explicit allowRemoteHttps opt-in',
  'RPC URL credentials are not permitted',
  'HTTPS required for remote RPC',
  'HTTP or HTTPS RPC required',
  'Local HTTP RPC required',
]);

let service: Awaited<ReturnType<typeof buildAvaService>> | undefined;
let config: Record<string, unknown>;
try {
  const { target: path } = await resolveContainedProjectPath(file, 'Configuration must be inside this project');
  const handle = await open(path, 'r');
  let rawText: string;
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.size > MAX_CONFIG_BYTES) {
      throw new Error('Configuration must be a regular file within size limit');
    }
    rawText = await handle.readFile('utf8');
  } finally {
    await handle.close();
  }
  const parsedConfig: unknown = JSON.parse(rawText);
  if (!isPlainObject(parsedConfig)) {
    throw new Error('Configuration must be a JSON object');
  }
  config = parsedConfig;
  if (config.chainPolicy !== undefined && !isPlainObject(config.chainPolicy)) {
    throw new Error('chainPolicy must be a JSON object');
  }
  if (config.extensions !== undefined && !isPlainObject(config.extensions)) {
    throw new Error('extensions must be a JSON object');
  }
  const startBlock = parseOptionalBigInt(config.startBlock, 'startBlock');
  const rawChainPolicy = config.chainPolicy as Record<string, unknown> | undefined;
  const chainPolicy = rawChainPolicy
    ? {
        ...rawChainPolicy,
        chainAnchorBlock: parseOptionalBigInt(rawChainPolicy.chainAnchorBlock, 'chainPolicy.chainAnchorBlock'),
      }
    : undefined;
  if (config.enableOffchainReceipts === true
    && !config.offchainAnchorAddress && !(config.extensions as Record<string, unknown> | undefined)?.offchainAnchor) {
    throw new Error('enableOffchainReceipts requires offchainAnchorAddress or extensions.offchainAnchor');
  }
  const token = (await readFile(config.tokenPath as string, 'utf8')).trim();
  const sdk = new AvaSdk(config.deployment as ConstructorParameters<typeof AvaSdk>[0]);
  const client = rawChainPolicy && rawChainPolicy.chainId !== 31337
    ? rpcClient(config.rpcUrl as string, { allowRemoteHttps: config.allowRemoteHttps === true })
    : localClient(config.rpcUrl as string);
  service = await buildAvaService({ client, sdk,
    extensions: config.extensions ? new AvaExtensions(sdk, config.extensions as ConstructorParameters<typeof AvaExtensions>[1]) : undefined,
    databasePath: config.databasePath as string, token, confirmations: config.confirmations as number | undefined,
    startBlock,
    syncBatchSize: config.syncBatchSize as number | undefined, logFetchMode: config.logFetchMode as 'per-block' | 'range' | undefined,
    allowSourceExpansion: config.allowSourceExpansion as boolean | undefined,
    chainPolicy: chainPolicy as Parameters<typeof buildAvaService>[0]['chainPolicy'],
    rpcMaxRetries: config.rpcMaxRetries as number | undefined, rpcRetryBaseDelayMs: config.rpcRetryBaseDelayMs as number | undefined,
    projectionConcurrency: config.projectionConcurrency as number | undefined,
    queryConcurrency: config.queryConcurrency as number | undefined, queryQueueLimit: config.queryQueueLimit as number | undefined,
    recordQueryConcurrency: config.recordQueryConcurrency as number | undefined, recordQueryQueueLimit: config.recordQueryQueueLimit as number | undefined,
    transactionConcurrency: config.transactionConcurrency as number | undefined, transactionQueueLimit: config.transactionQueueLimit as number | undefined,
    minReplacementBumpPercent: config.minReplacementBumpPercent as number | undefined,
    additionalSources: config.additionalSources as Parameters<typeof buildAvaService>[0]['additionalSources'],
    readFreshness: config.readFreshness as Parameters<typeof buildAvaService>[0]['readFreshness'],
    requireAuthOnReads: config.requireAuthOnReads as boolean | undefined,
    enableMetricsEndpoint: config.enableMetricsEndpoint as boolean | undefined,
    enableOffchainReceipts: config.enableOffchainReceipts as boolean | undefined,
    offchainAnchorAddress: config.offchainAnchorAddress as Parameters<typeof buildAvaService>[0]['offchainAnchorAddress'],
    onError: (error, context) => {
      // Report error metadata because raw RPC errors can include provider URLs or signed bytes.
      console.error(JSON.stringify({ event: 'ava_service_error', method: context.method, url: context.url, ...safeErrorSummary(error) }));
    } });
  await service.app.listen({ host: '127.0.0.1', port: (config.port as number | undefined) ?? 8787 });
} catch (error) {
  await service?.app.close().catch(() => {});
  const safeMessage = error instanceof Error && SAFE_RPC_CONFIG_MESSAGES.has(error.message)
    ? { message: error.message }
    : {};
  // Limit startup diagnostics to metadata because RPC errors can contain credentials.
  console.error(JSON.stringify({ event: 'ava_service_startup_error', ...safeErrorSummary(error), ...safeMessage }));
  process.exit(1);
}
const timer = setInterval(() => {
  service.sync().catch(error => {
    console.error(JSON.stringify({ event: 'ava_service_sync_error', ...safeErrorSummary(error) }));
  });
}, 2000);
let shuttingDown: Promise<void> | undefined;
const shutdown = () => {
  if (shuttingDown) return shuttingDown;
  clearInterval(timer);
  shuttingDown = (async () => {
    try {
      await service.app.close();
      process.exit(0);
    } catch (error) {
      console.error(JSON.stringify({ event: 'ava_service_shutdown_error', ...safeErrorSummary(error) }));
      process.exit(1);
    }
  })();
  return shuttingDown;
};
// Install signal handlers before announcing readiness so a supervisor can request graceful shutdown immediately.
for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => { void shutdown(); });
}
console.log(`AVA service ${service.app.listeningOrigin}; chain ${service.chainId} (${service.mode}); no signer held by service.`);
