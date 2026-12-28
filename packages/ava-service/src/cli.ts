import { AvaSdk, AvaExtensions, avaAbis, avaExtensionAbis, localClient, rpcClient } from '@ava-protocol/sdk';
import { isPlainObject, parseUint256Decimal } from './chain-policy.ts';
import { readBoundedRegularFile, resolveContainedProjectPath } from './project-path.ts';
import { buildAvaService } from './server.ts';
import { assertValidDatabasePath } from './sqlite.ts';

const MAX_CONFIG_BYTES = 4 * 1024 * 1024;
const MAX_TOKEN_BYTES = 4 * 1024;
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

const SAFE_CONFIG_ERROR_MESSAGES = new Set([
  'Configuration must be inside this project',
  'Configuration must be a regular file within size limit',
  'Configuration must be a JSON object',
  'tokenPath must be a non-empty string',
  'Token file must be a regular file within size limit',
  'chainPolicy must be a JSON object',
  'extensions must be a JSON object',
  'deployment must be a JSON object',
  'deployment.addresses must be a JSON object',
  'rpcUrl must be a non-empty string',
  'databasePath must be a non-empty string without null bytes',
  'port must be an integer between 0 and 65535',
  'startBlock must be a nonnegative decimal string',
  'chainPolicy.chainAnchorBlock must be a nonnegative decimal string',
  'enableOffchainReceipts requires offchainAnchorAddress or extensions.offchainAnchor',
  'Remote HTTPS RPC requires explicit allowRemoteHttps opt-in',
  'RPC URL credentials are not permitted',
  'HTTPS required for remote RPC',
  'HTTP or HTTPS RPC required',
  'Local HTTP RPC required',
  // Safe local config validation errors from resolveChainPolicy / normalizeChainPin / buildAvaService / stores.
  'Invalid chain ID',
  'Invalid chainPolicy chainId',
  'chainPolicy mode must be read-only or relay',
  'chainPolicy finalityTag must be latest, safe, or finalized',
  'Invalid expectedGenesisHash',
  'Invalid chainAnchorBlock',
  'Non-zero chainAnchorBlock requires explicit expectedGenesisHash pinning',
  'Non-local chain requires explicit expectedGenesisHash pinning',
  'Relay outside the built-in chain allowlist requires allowMainnetRelay: true',
  'projectionConcurrency must be an integer between 1 and 100',
  'Work concurrency must be positive and pending limit nonnegative integers',
  'A random local bearer token is required',
  'readFreshness must be sync or cached',
  'Local chain 31337 required',
  'Optional extensions must use the service Core',
  'An offchainAnchor address is required when enableOffchainReceipts is true',
  'offchainAnchorAddress does not match extensions.addresses.offchainAnchor',
  'Additional source cannot replace a reserved optional AVA contract',
  'Additional source cannot replace a Core contract',
  'Additional source cannot use a reserved property name',
  'additionalSources must be a plain object',
  'additionalSources entries must be plain objects',
  'invalid expectedChainId',
  'finalityTag must be latest, safe, or finalized',
  'rpcMaxRetries must be an integer between 0 and 5',
  'rpcRetryBaseDelayMs must be an integer between 0 and 5000',
  'logFetchMode must be per-block or range',
  'syncBatchSize must be an integer between 1 and 100',
  'invalid startBlock or confirmations',
  'sources must be a plain object',
  'sources require valid names',
  'sources require valid source objects',
  'sources require valid abi arrays',
  'sources require valid indexedArgs arrays',
  'sources require distinct contract addresses',
  'sources require nonzero contract addresses',
  'chainId must be a positive safe integer',
  'minReplacementBumpPercent must be an integer between 0 and 1000',
  'confirmations must be a positive safe integer',
  'allowedTargets must contain nonzero contract addresses',
  'Invalid chainId for offchain store',
  'Invalid authorityMatrixAddress or anchorAddress',
  'Invalid identityRegistryAddress',
  'Invalid rulePackageRegistryAddress',
  'Invalid multicallAddress',
  'unknown or ambiguous scalar event argument',
  ...Object.keys(avaAbis).map(name => `Invalid ${name} address`),
  ...Object.keys(avaExtensionAbis).map(name => `Invalid ${name} address`),
]);
const SAFE_CONFIG_ERROR_PATTERNS = [
  /^Configured chain [1-9][0-9]* required$/,
];
function isSafeConfigErrorMessage(message: string): boolean {
  return SAFE_CONFIG_ERROR_MESSAGES.has(message)
    || SAFE_CONFIG_ERROR_PATTERNS.some(pattern => pattern.test(message));
}

let service: Awaited<ReturnType<typeof buildAvaService>> | undefined;
let config: Record<string, unknown>;
try {
  const { target: path } = await resolveContainedProjectPath(file, 'Configuration must be inside this project');
  const rawText = await readBoundedRegularFile(path, MAX_CONFIG_BYTES, {
    noFollow: true,
    errorMessage: 'Configuration must be a regular file within size limit',
  });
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
  if (typeof config.tokenPath !== 'string' || config.tokenPath.length === 0) {
    throw new Error('tokenPath must be a non-empty string');
  }
  const token = (await readBoundedRegularFile(config.tokenPath, MAX_TOKEN_BYTES, {
    noFollow: false,
    errorMessage: 'Token file must be a regular file within size limit',
  })).trim();
  if (!isPlainObject(config.deployment)) {
    throw new Error('deployment must be a JSON object');
  }
  if (!isPlainObject(config.deployment.addresses)) {
    throw new Error('deployment.addresses must be a JSON object');
  }
  if (typeof config.rpcUrl !== 'string' || config.rpcUrl.trim().length === 0 || config.rpcUrl.includes('\0')) {
    throw new Error('rpcUrl must be a non-empty string');
  }
  assertValidDatabasePath(config.databasePath);
  if (config.port !== undefined
    && (typeof config.port !== 'number' || !Number.isSafeInteger(config.port) || config.port < 0 || config.port > 65535)) {
    throw new Error('port must be an integer between 0 and 65535');
  }
  const sdk = new AvaSdk(config.deployment as unknown as ConstructorParameters<typeof AvaSdk>[0]);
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
  const safeMessage = error instanceof Error && isSafeConfigErrorMessage(error.message)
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
