import { open } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { runCustodyOperator, type CustodyOperatorRequest } from './custody.ts';
import { resolveContainedProjectPath } from './project-path.ts';

/** Run one custody maintenance command. Prepare, activate, and install-profile require the --stopped acknowledgement. */
export async function custodyOperatorMain(args: string[]) {
  const [operation, configPath, acknowledgement] = args;
  if (!['prepare', 'activate', 'inspect', 'export-profile', 'install-profile'].includes(operation)
    || !configPath || args.length > 3 || (acknowledgement !== undefined && acknowledgement !== '--stopped')
    || (['prepare', 'activate', 'install-profile'].includes(operation) && acknowledgement !== '--stopped')) {
    throw new Error('Usage: custody-operator <prepare|activate|install-profile> <project-local.json> --stopped\n       custody-operator <inspect|export-profile> <project-local.json> [--stopped]');
  }
  const { rootDirectory, target } = await resolveContainedProjectPath(configPath, 'E_CUSTODY');
  const input = await open(target, 'r');
  let value: Record<string, unknown>;
  try {
    const stat = await input.stat();
    if (!stat.isFile() || stat.size > 4 * 1024 * 1024) throw new Error('E_CUSTODY');
    value = JSON.parse(await input.readFile('utf8'));
  } finally { await input.close(); }
  if (!value || typeof value !== 'object' || Array.isArray(value) || typeof value.vaultPath !== 'string'
    || (value.custodyBin !== undefined && typeof value.custodyBin !== 'string')
    || (value.pythonPath !== undefined && typeof value.pythonPath !== 'string')) throw new Error('E_CUSTODY');
  const fields: Record<string, string[]> = { prepare: ['masterKeyFile', 'credentialProfileFile', 'newMasterKeyFile', 'expectedReceipts'],
    activate: ['generationId'], inspect: [], 'export-profile': ['masterKeyFile', 'credentialProfileFile'],
    'install-profile': ['profile', 'activeKeyFile'] };
  if (Object.keys(value).some(key => !['vaultPath', 'custodyBin', 'pythonPath', ...fields[operation]].includes(key))) throw new Error('E_CUSTODY');
  const { vaultPath, custodyBin, pythonPath: _ignoredPythonPath, ...parameters } = value;
  void _ignoredPythonPath;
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
