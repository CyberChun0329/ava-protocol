import { constants as fsConstants } from 'node:fs';
import { open } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { runCustodyOperator, type CustodyOperatorRequest } from './custody.ts';
import { resolveContainedProjectPath } from './project-path.ts';

const MAX_CONFIG_BYTES = 4 * 1024 * 1024;
const OPEN_NOFOLLOW_FLAGS = fsConstants.O_RDONLY
  | (fsConstants.O_NOFOLLOW ?? 0)
  | (fsConstants.O_NONBLOCK ?? 0);

/** Run one custody maintenance command. Prepare, activate, and install-profile require the --stopped acknowledgement. */
export async function custodyOperatorMain(args: string[]) {
  const [operation, configPath, acknowledgement] = args;
  if (!['prepare', 'activate', 'inspect', 'export-profile', 'install-profile'].includes(operation)
    || !configPath || args.length > 3 || (acknowledgement !== undefined && acknowledgement !== '--stopped')
    || (['prepare', 'activate', 'install-profile'].includes(operation) && acknowledgement !== '--stopped')) {
    throw new Error('Usage: custody-operator <prepare|activate|install-profile> <project-local.json> --stopped\n       custody-operator <inspect|export-profile> <project-local.json> [--stopped]');
  }
  const { rootDirectory, target } = await resolveContainedProjectPath(configPath, 'E_CUSTODY');
  let input: Awaited<ReturnType<typeof open>>;
  try {
    input = await open(target, OPEN_NOFOLLOW_FLAGS);
  } catch {
    throw new Error('E_CUSTODY');
  }
  let value: Record<string, unknown>;
  try {
    try {
      const stat = await input.stat();
      if (!stat.isFile() || stat.size > MAX_CONFIG_BYTES) throw new Error('E_CUSTODY');
      const chunks: Buffer[] = [];
      let total = 0;
      const scratch = Buffer.allocUnsafe(64 * 1024);
      while (true) {
        const { bytesRead } = await input.read(scratch, 0, scratch.length, null);
        if (bytesRead === 0) break;
        total += bytesRead;
        if (total > MAX_CONFIG_BYTES) throw new Error('E_CUSTODY');
        chunks.push(Buffer.from(scratch.subarray(0, bytesRead)));
      }
      value = JSON.parse(Buffer.concat(chunks, total).toString('utf8'));
    } catch {
      throw new Error('E_CUSTODY');
    }
  } finally { await input.close(); }
  if (!value || typeof value !== 'object' || Array.isArray(value) || typeof value.vaultPath !== 'string'
    || (value.custodyBin !== undefined && typeof value.custodyBin !== 'string')) throw new Error('E_CUSTODY');
  const fields: Record<string, string[]> = { prepare: ['masterKeyFile', 'credentialProfileFile', 'newMasterKeyFile', 'expectedReceipts'],
    activate: ['generationId'], inspect: [], 'export-profile': ['credentialProfileFile'],
    'install-profile': ['profile', 'activeKeyFile'] };
  if (Object.keys(value).some(key => !['vaultPath', 'custodyBin', ...fields[operation]].includes(key))) throw new Error('E_CUSTODY');
  const { vaultPath, custodyBin, ...parameters } = value;
  return runCustodyOperator({ rootDirectory, vaultPath, custodyBin: custodyBin as string | undefined },
    { ...parameters, operation } as CustodyOperatorRequest);
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  try { console.log(JSON.stringify(await custodyOperatorMain(process.argv.slice(2)))); }
  catch (error) {
    const usage = error instanceof Error && error.message.startsWith('Usage:');
    console.error(usage ? (error as Error).message : 'E_CUSTODY'); process.exitCode = 1;
  }
}
