import { artifactLimitBytes, assertArtifactCapacity } from '../packages/ava-service/src/test-artifacts.ts';
export { artifactLimitBytes, assertArtifactCapacity, beginTestArtifacts, finishTestArtifacts } from '../packages/ava-service/src/test-artifacts.ts';
import { existsSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

if (process.argv[1] && existsSync(process.argv[1]) && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 3 || process.argv[2] !== '--check-capacity') {
    throw new Error('Usage: node scripts/test-artifacts.mjs --check-capacity');
  }
  const bytes = await assertArtifactCapacity(fileURLToPath(new URL('..', import.meta.url)));
  console.log(`.local and .tmp use ${bytes} bytes. The capacity limit is ${artifactLimitBytes} bytes.`);
}
