import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import test from 'node:test';
import {mkdir,mkdtemp,rm,writeFile} from 'node:fs/promises';
import {resolve} from 'node:path';
import {assertIndependentSdkImports} from '../../../scripts/consumer-imports.ts';

test('consumer source checking follows local subdirectories and refuses a nested repository import',async()=>{
 const directory=await mkdtemp(resolve('.tmp/sdk-imports-'));
 try{
  await mkdir(resolve(directory,'sub'));
  await writeFile(resolve(directory,'check.ts'),"import './sub/helper.js'; const route='/external-app/import';");
  await writeFile(resolve(directory,'sub/helper.ts'),"import {localApplication} from '../../../examples/independent-app/local-runtime.js';");
  await assert.rejects(assertIndependentSdkImports(directory),/relative import escapes/);
 }finally{await rm(directory,{recursive:true,force:true});}
});

test('consumer source checking accepts public modules and route strings in nested local files',async()=>{
 const directory=await mkdtemp(resolve('.tmp/sdk-imports-'));
 try{
  await mkdir(resolve(directory,'sub'));
  await writeFile(resolve(directory,'check.ts'),"import './sub/helper.js'; import type {Hex} from 'viem'; const route='/external-app/import';");
  await writeFile(resolve(directory,'sub/helper.ts'),"export {AvaClient} from '@ava-protocol/sdk'; import {jevChoices} from '@ava-protocol/agent-sdk'; import assert from 'node:assert/strict'; import {privateKeyToAccount} from 'viem/accounts';");
  await assertIndependentSdkImports(directory);
 }finally{await rm(directory,{recursive:true,force:true});}
});

test('consumer source checking refuses unsupported module forms and computed imports',async t=>{
 for(const source of ["import value from '@private/internal';","export * from '@private/internal';",
  "import value = require('@private/internal');","const value=import('@private/internal');",
  "type Value=import('@private/internal').Value;","const name='@private/internal'; const value=import(name);"]){
  await t.test(source,async()=>{
   const directory=await mkdtemp(resolve('.tmp/sdk-imports-'));
   try{
    await writeFile(resolve(directory,'check.ts'),source);
    await assert.rejects(assertIndependentSdkImports(directory),/Unsupported consumer import|explicit modules/);
   }finally{await rm(directory,{recursive:true,force:true});}
  });
 }
});

test('runtime packages support CommonJS require(esm) on synchronous exports and expose package.json metadata', () => {
  const req = createRequire(import.meta.url);
  const sdk = req('@ava-protocol/sdk') as Record<string, unknown>;
  const agentSdk = req('@ava-protocol/agent-sdk') as Record<string, unknown>;
  const service = req('@ava-protocol/local-service') as Record<string, unknown>;
  const query = req('@ava-protocol/local-service/query') as Record<string, unknown>;

  assert.equal(typeof sdk.AvaSdk, 'function');
  assert.equal(typeof sdk.AvaServiceClient, 'function');
  assert.equal(typeof agentSdk.AvaDecisionAgent, 'function');
  assert.equal(typeof agentSdk.openAICompatibleDecisions, 'function');
  assert.equal(typeof service.buildAvaService, 'function');
  assert.equal(typeof query.AvaQuery, 'function');

  for (const specifier of [
    '@ava-protocol/sdk/package.json',
    '@ava-protocol/agent-sdk/package.json',
    '@ava-protocol/local-service/package.json',
  ]) {
    const pkgPath = req.resolve(specifier);
    assert.ok(pkgPath.endsWith('package.json'), `expected ${specifier} to resolve package.json`);
  }

  for (const asyncEntry of [
    '@ava-protocol/local-service/cli',
    '@ava-protocol/local-service/custody-operator',
  ]) {
    assert.throws(() => req(asyncEntry), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
  }
});
