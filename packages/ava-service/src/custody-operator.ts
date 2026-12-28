import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { isObjectRecord } from './chain-policy.ts';
import { runCustodyOperator, type CustodyOperatorRequest } from './custody.ts';
import { readBoundedRegularFile, resolveContainedProjectPath } from './project-path.ts';

const MAX_CONFIG_BYTES = 4 * 1024 * 1024;

/** Run one custody maintenance command. Prepare, activate, and install-profile require the --stopped acknowledgement. */
export async function custodyOperatorMain(args: string[]) {
  const [operation, configPath, acknowledgement] = args;
  if (!['prepare', 'activate', 'install-profile', 'inspect', 'export-profile'].includes(operation)
    || !configPath || args.length > 3 || (acknowledgement !== undefined && acknowledgement !== '--stopped')
    || (['prepare', 'activate', 'install-profile'].includes(operation) && acknowledgement !== '--stopped')) {
    throw new Error('Usage: custody-operator <prepare|activate|install-profile> <project-local.json> --stopped\n       custody-operator <inspect|export-profile> <project-local.json> [--stopped]');
  }
  let rootDirectory: string;
  let value: unknown;
  try {
    const resolved = await resolveContainedProjectPath(configPath, 'E_CUSTODY');
    rootDirectory = resolved.rootDirectory;
    const rawText = await readBoundedRegularFile(resolved.target, MAX_CONFIG_BYTES, {
      noFollow: true,
      errorMessage: 'E_CUSTODY',
    });
    value = JSON.parse(rawText);
  } catch {
    throw new Error('E_CUSTODY');
  }
  if (!isObjectRecord(value) || typeof value.vaultPath !== 'string'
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
