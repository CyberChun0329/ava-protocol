import { readFile } from 'node:fs/promises';
import { AvaSdk, AvaExtensions, localClient, rpcClient } from '@ava-protocol/sdk';
import { NON_NEGATIVE_DECIMAL_RE } from './chain-policy.ts';
import { resolveContainedProjectPath } from './project-path.ts';
import { buildAvaService } from './server.ts';

const file = process.argv[2];
if (!file) throw new Error('Usage: node packages/ava-service/dist/cli.js <path-to-service-config.json>');
const { target: path } = await resolveContainedProjectPath(file, 'Configuration must be inside this project');
const config = JSON.parse(await readFile(path, 'utf8'));
function parseOptionalBigInt(value: unknown, field: string): bigint | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || !NON_NEGATIVE_DECIMAL_RE.test(value)) {
    throw new Error(`${field} must be a nonnegative decimal string`);
  }
  return BigInt(value);
}
const startBlock = parseOptionalBigInt(config.startBlock, 'startBlock');
const chainPolicy = config.chainPolicy
  ? {
      ...config.chainPolicy,
      chainAnchorBlock: parseOptionalBigInt(config.chainPolicy.chainAnchorBlock, 'chainPolicy.chainAnchorBlock'),
    }
  : undefined;
function safeErrorSummary(error: unknown): { name: string; code?: string } {
  if (error && typeof error === 'object') {
    const rec = error as { name?: unknown; code?: unknown };
    const name = typeof rec.name === 'string' && rec.name ? rec.name : 'Error';
    const code = typeof rec.code === 'string' || typeof rec.code === 'number' ? String(rec.code) : undefined;
    return code === undefined ? { name } : { name, code };
  }
  return { name: 'UnknownError' };
}

if (config.enableOffchainReceipts === true
  && !config.offchainAnchorAddress && !config.extensions?.offchainAnchor) {
  throw new Error('enableOffchainReceipts requires offchainAnchorAddress or extensions.offchainAnchor');
}
const token = (await readFile(config.tokenPath, 'utf8')).trim();
const sdk = new AvaSdk(config.deployment);
const client = chainPolicy && chainPolicy.chainId !== 31337
  ? rpcClient(config.rpcUrl, { allowRemoteHttps: config.allowRemoteHttps === true })
  : localClient(config.rpcUrl);
let service: Awaited<ReturnType<typeof buildAvaService>>;
try {
  service = await buildAvaService({ client, sdk,
    extensions: config.extensions ? new AvaExtensions(sdk, config.extensions) : undefined,
    databasePath: config.databasePath, token, confirmations: config.confirmations,
    startBlock,
    syncBatchSize: config.syncBatchSize, logFetchMode: config.logFetchMode,
    allowSourceExpansion: config.allowSourceExpansion, chainPolicy,
    rpcMaxRetries: config.rpcMaxRetries, rpcRetryBaseDelayMs: config.rpcRetryBaseDelayMs,
    projectionConcurrency: config.projectionConcurrency,
    queryConcurrency: config.queryConcurrency, queryQueueLimit: config.queryQueueLimit,
    recordQueryConcurrency: config.recordQueryConcurrency, recordQueryQueueLimit: config.recordQueryQueueLimit,
    transactionConcurrency: config.transactionConcurrency, transactionQueueLimit: config.transactionQueueLimit,
    minReplacementBumpPercent: config.minReplacementBumpPercent,
    additionalSources: config.additionalSources,
    readFreshness: config.readFreshness,
    requireAuthOnReads: config.requireAuthOnReads,
    enableMetricsEndpoint: config.enableMetricsEndpoint,
    enableOffchainReceipts: config.enableOffchainReceipts,
    offchainAnchorAddress: config.offchainAnchorAddress,
    onError: (error, context) => {
      // Report error metadata because raw RPC errors can include provider URLs or signed bytes.
      console.error(JSON.stringify({ event: 'ava_service_error', method: context.method, url: context.url, ...safeErrorSummary(error) }));
    } });
  await service.app.listen({ host: '127.0.0.1', port: config.port ?? 8787 });
} catch (error) {
  // Limit startup diagnostics to metadata because RPC errors can contain credentials.
  console.error(JSON.stringify({ event: 'ava_service_startup_error', ...safeErrorSummary(error) }));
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
