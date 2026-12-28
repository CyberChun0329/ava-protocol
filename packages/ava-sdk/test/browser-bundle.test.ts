import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { test } from 'node:test';
import { gzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const sdkRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const sdkEntry = resolve(sdkRoot, 'src/index.ts');
const sdkPackageJson = JSON.parse(readFileSync(resolve(sdkRoot, 'package.json'), 'utf8')) as {
  sideEffects?: boolean;
  exports?: Record<string, unknown>;
};

async function bundleBrowser(contents: string, options: { externalViem?: boolean; minify?: boolean } = {}) {
  const result = await build({
    stdin: {
      contents,
      resolveDir: sdkRoot,
      sourcefile: 'browser-entry.ts',
      loader: 'ts',
    },
    bundle: true,
    write: false,
    platform: 'browser',
    format: 'esm',
    target: 'es2022',
    treeShaking: true,
    minify: options.minify ?? true,
    external: options.externalViem ? ['viem', 'viem/*'] : [],
  });
  assert.equal(result.errors.length, 0, 'browser bundle must have zero errors');
  assert.equal(result.outputFiles.length, 1);
  return result.outputFiles[0]!.text;
}

test('the default SDK import bundles for browsers without Node built-ins', async () => {
  assert.equal(sdkPackageJson.sideEffects, false, 'package.json must keep sideEffects: false');
  assert.ok(sdkPackageJson.exports?.['.'], 'default export must exist');
  assert.ok(sdkPackageJson.exports?.['./deployment'], 'Node-only ./deployment subpath must stay separated');

  const agentSdkEntry = resolve(sdkRoot, '../ava-agent-sdk/src/index.ts');
  const [fullBrowserCode, agentBrowserCode] = await Promise.all([
    bundleBrowser(
      `import {
         AvaSdk, AvaExtensions, AvaTransactionFlow, AvaServiceClient,
         compareEventPoints, compareRecordedCut, compareCanonicalEventOrder,
         verifyHistoricalMessageSignature, readHistoricalCheckpoint,
         rpcClient, localClient, verifySignedIntent, verifyInstallation,
         withCanonicalSnapshot, readRuntimeContext,
       } from ${JSON.stringify(sdkEntry)};
       console.log(
         AvaSdk, AvaExtensions, AvaTransactionFlow, AvaServiceClient,
         compareEventPoints, compareRecordedCut, compareCanonicalEventOrder,
         verifyHistoricalMessageSignature, readHistoricalCheckpoint,
         rpcClient, localClient, verifySignedIntent, verifyInstallation,
         withCanonicalSnapshot, readRuntimeContext,
       );`,
      { externalViem: false, minify: true },
    ),
    bundleBrowser(
      `import {
         AvaDecisionAgent, AvaDecisionEvaluator, openAIDecisions, openAIDecisionsProvider,
         anthropicDecisions, geminiDecisionsProvider, jevDecisions, ollamaChoices, ollamaDecisions,
         openAICompatibleDecisions, localDecisionEngine, tieredDecisionProvider, committeeDecisionProvider,
         prepareDecisionOffchainReceipt, unresolvedQuestions, linkAssessment, linkAdvice,
       } from ${JSON.stringify(agentSdkEntry)};
       console.log(
         AvaDecisionAgent, AvaDecisionEvaluator, openAIDecisions, openAIDecisionsProvider,
         anthropicDecisions, geminiDecisionsProvider, jevDecisions, ollamaChoices, ollamaDecisions,
         openAICompatibleDecisions, localDecisionEngine, tieredDecisionProvider, committeeDecisionProvider,
         prepareDecisionOffchainReceipt, unresolvedQuestions, linkAssessment, linkAdvice,
       );`,
      { externalViem: true, minify: true },
    ),
  ]);

  assert.ok(fullBrowserCode.length > 50_000, 'full bundle should contain SDK and viem code');
  assert.doesNotMatch(fullBrowserCode, /\bnode:(fs|crypto|path|sqlite|http|https|child_process)\b/);
  assert.ok(agentBrowserCode.length > 1_000);
  assert.doesNotMatch(agentBrowserCode, /\bnode:(fs|crypto|path|sqlite|http|https|child_process)\b/);
});

test('narrow browser imports tree-shake unused contract ABIs under strict size budgets', async () => {
  const [
    fullSdkOnly,
    serviceClientOnly,
    txFlowOnly,
    eventTimeOnly,
    historicalSigOnly,
    offchainPrimitivesOnly,
    workflowRuntimeOnly,
    delegationHelpersOnly,
    hierarchicalDelegationOnly,
    externalEffectsOnly,
    crossKernelOnly,
    optionalExtensionsOnly,
    optionalExtensionNamesOnly,
    explainOnly,
    permissionStateOnly,
  ] = await Promise.all([
    bundleBrowser(
      `import { AvaSdk } from ${JSON.stringify(sdkEntry)};
       console.log(AvaSdk);`,
      { externalViem: true, minify: true },
    ),
    bundleBrowser(
      `import { AvaServiceClient } from ${JSON.stringify(sdkEntry)};
       console.log(AvaServiceClient);`,
      { externalViem: true, minify: true },
    ),
    bundleBrowser(
      `import { AvaTransactionFlow } from ${JSON.stringify(sdkEntry)};
       console.log(AvaTransactionFlow);`,
      { externalViem: true, minify: true },
    ),
    bundleBrowser(
      `import { compareEventPoints, compareRecordedCut } from ${JSON.stringify(sdkEntry)};
       console.log(compareEventPoints, compareRecordedCut);`,
      { externalViem: true, minify: true },
    ),
    bundleBrowser(
      `import { verifyHistoricalMessageSignature, readHistoricalCheckpoint } from ${JSON.stringify(sdkEntry)};
       console.log(verifyHistoricalMessageSignature, readHistoricalCheckpoint);`,
      { externalViem: true, minify: true },
    ),
    bundleBrowser(
      `import {
         buildReceiptMerkleBatch, verifyReceiptMerkleProof,
         offchainReceiptHash, signOffchainReceipt, parseSignedOffchainReceipt,
         signedEvidenceDigest, resolveActionSubstrate, validateWorkflowSubstratePolicy,
       } from ${JSON.stringify(sdkEntry)};
       console.log(
         buildReceiptMerkleBatch, verifyReceiptMerkleProof,
         offchainReceiptHash, signOffchainReceipt, parseSignedOffchainReceipt,
         signedEvidenceDigest, resolveActionSubstrate, validateWorkflowSubstratePolicy,
       );`,
      { externalViem: true, minify: true },
    ),
    bundleBrowser(
      `import {
         validateWorkflowGraph, createWorkflowSpace, recordWorkflowNodeCompletion,
         deriveNodeParentReceiptHash, evaluateWorkflowSpace, serializeWorkflowSpace, parseWorkflowSpace,
       } from ${JSON.stringify(sdkEntry)};
       console.log(
         validateWorkflowGraph, createWorkflowSpace, recordWorkflowNodeCompletion,
         deriveNodeParentReceiptHash, evaluateWorkflowSpace, serializeWorkflowSpace, parseWorkflowSpace,
       );`,
      { externalViem: true, minify: true },
    ),
    bundleBrowser(
      `import {
         DELEGATION_SELECTORS, DELEGATED_L1_SIGNATURE_MAGIC,
         decisionRequestScopeHash, signDelegatedOffchainReceipt,
         signDelegatedExecution, decodeDelegatedL1Signature,
       } from ${JSON.stringify(sdkEntry)};
       console.log(
         DELEGATION_SELECTORS, DELEGATED_L1_SIGNATURE_MAGIC,
         decisionRequestScopeHash, signDelegatedOffchainReceipt,
         signDelegatedExecution, decodeDelegatedL1Signature,
       );`,
      { externalViem: true, minify: true },
    ),
    bundleBrowser(
      `import {
         HIERARCHICAL_DELEGATION_EIP712_NAME, HIERARCHICAL_DELEGATION_EIP712_VERSION,
         HIERARCHICAL_DELEGATED_L1_SIGNATURE_MAGIC, MAX_HIERARCHICAL_DELEGATION_DEPTH,
         hierarchicalDelegationDomain, hierarchicalL1SignatureDigest, signHierarchicalL1Signature,
         encodeHierarchicalL1SignatureEnvelope, decodeHierarchicalL1SignatureEnvelope,
         hierarchicalExecutionDigest, signHierarchicalExecution,
       } from ${JSON.stringify(sdkEntry)};
       console.log(
         HIERARCHICAL_DELEGATION_EIP712_NAME, HIERARCHICAL_DELEGATION_EIP712_VERSION,
         HIERARCHICAL_DELEGATED_L1_SIGNATURE_MAGIC, MAX_HIERARCHICAL_DELEGATION_DEPTH,
         hierarchicalDelegationDomain, hierarchicalL1SignatureDigest, signHierarchicalL1Signature,
         encodeHierarchicalL1SignatureEnvelope, decodeHierarchicalL1SignatureEnvelope,
         hierarchicalExecutionDigest, signHierarchicalExecution,
       );`,
      { externalViem: true, minify: true },
    ),
    bundleBrowser(
      `import {
         SplitReportKind, deriveEffectIdempotencyKey, classifyExternalEffectOutcome,
         FencedExecutionAdapter, runFencedExternalEffect,
       } from ${JSON.stringify(sdkEntry)};
       console.log(
         SplitReportKind, deriveEffectIdempotencyKey, classifyExternalEffectOutcome,
         FencedExecutionAdapter, runFencedExternalEffect,
       );`,
      { externalViem: true, minify: true },
    ),
    bundleBrowser(
      `import {
         CROSS_KERNEL_ANCHOR_EIP712_NAME, CROSS_KERNEL_ANCHOR_EIP712_VERSION,
         CROSS_KERNEL_STATE_ANCHOR_TYPEHASH, CROSS_KERNEL_UPSTREAM_REVOCATION_TYPEHASH,
         crossKernelAnchorDomain, crossKernelAnchorDomainSeparator,
         crossKernelStateAnchorDigest, signCrossKernelStateAnchor,
         crossKernelUpstreamRevocationDigest, signCrossKernelUpstreamRevocation,
         computeCrossKernelSourceKey, computeForeignRecognitionLeafHash,
         computeForeignRecognitionMerkleLeafNode, computeForeignEvidenceCommitment,
         buildCrossKernelStateTree, verifyCrossKernelMerkleProof,
       } from ${JSON.stringify(sdkEntry)};
       console.log(
         CROSS_KERNEL_ANCHOR_EIP712_NAME, CROSS_KERNEL_ANCHOR_EIP712_VERSION,
         CROSS_KERNEL_STATE_ANCHOR_TYPEHASH, CROSS_KERNEL_UPSTREAM_REVOCATION_TYPEHASH,
         crossKernelAnchorDomain, crossKernelAnchorDomainSeparator,
         crossKernelStateAnchorDigest, signCrossKernelStateAnchor,
         crossKernelUpstreamRevocationDigest, signCrossKernelUpstreamRevocation,
         computeCrossKernelSourceKey, computeForeignRecognitionLeafHash,
         computeForeignRecognitionMerkleLeafNode, computeForeignEvidenceCommitment,
         buildCrossKernelStateTree, verifyCrossKernelMerkleProof,
       );`,
      { externalViem: true, minify: true },
    ),
    bundleBrowser(
      `import {
         verifyOptionalExtensions, OPTIONAL_EXTENSION_CONTRACT_NAMES,
       } from ${JSON.stringify(sdkEntry)};
       console.log(verifyOptionalExtensions, OPTIONAL_EXTENSION_CONTRACT_NAMES);`,
      { externalViem: true, minify: true },
    ),
    bundleBrowser(
      `import {
         OPTIONAL_EXTENSION_CONTRACT_NAMES,
       } from ${JSON.stringify(sdkEntry)};
       console.log(OPTIONAL_EXTENSION_CONTRACT_NAMES);`,
      { externalViem: true, minify: true },
    ),
    bundleBrowser(
      `import {
         explainRequestOnChain, explainEffectOnChain,
       } from ${JSON.stringify(sdkEntry)};
       console.log(explainRequestOnChain, explainEffectOnChain);`,
      { externalViem: true, minify: true },
    ),
    bundleBrowser(
      `import { readPermissionState } from ${JSON.stringify(sdkEntry)};
       console.log(readPermissionState);`,
      { externalViem: true, minify: true },
    ),
  ]);

  const gzLen = (code: string) => gzipSync(Buffer.from(code, 'utf8')).length;

  // Full SDK includes compact Core ABIs and deduplicated coreErrorsAbi, dropping unused full extension ABIs.
  assert.ok(fullSdkOnly.length > 35_000 && fullSdkOnly.length < 65_000, `expected compact AvaSdk between 35 KiB and 65 KiB, got ${fullSdkOnly.length}`);
  assert.doesNotMatch(fullSdkOnly, /publishPolicy/, 'AvaSdk should not bundle full unused privacy extension ABI');
  assert.ok(serviceClientOnly.length < 18_000 && gzLen(serviceClientOnly) < 7_600, `AvaServiceClient browser bundle bloated: ${serviceClientOnly.length} B (${gzLen(serviceClientOnly)} B gzip)`);
  assert.ok(txFlowOnly.length < 12_500 && gzLen(txFlowOnly) < 4_900, `AvaTransactionFlow browser bundle bloated: ${txFlowOnly.length} B (${gzLen(txFlowOnly)} B gzip)`);
  assert.ok(eventTimeOnly.length < 4_000, `event-time browser bundle bloated: ${eventTimeOnly.length} B`);
  assert.ok(historicalSigOnly.length < 6_000, `historical-signature browser bundle bloated: ${historicalSigOnly.length} B`);
  assert.ok(offchainPrimitivesOnly.length < 12_000, `offchain-substrate browser bundle bloated: ${offchainPrimitivesOnly.length} B`);
  assert.ok(workflowRuntimeOnly.length < 16_000, `workflow-runtime browser bundle bloated: ${workflowRuntimeOnly.length} B`);
  assert.ok(delegationHelpersOnly.length < 12_000, `delegation-helpers browser bundle bloated: ${delegationHelpersOnly.length} B`);
  assert.ok(hierarchicalDelegationOnly.length < 8_000, `hierarchical-delegation browser bundle bloated: ${hierarchicalDelegationOnly.length} B`);
  assert.ok(externalEffectsOnly.length < 12_000 && gzLen(externalEffectsOnly) < 4_900, `external-effects browser bundle bloated: ${externalEffectsOnly.length} B (${gzLen(externalEffectsOnly)} B gzip)`);
  assert.ok(crossKernelOnly.length < 6_000, `cross-kernel browser bundle bloated: ${crossKernelOnly.length} B`);
  assert.ok(optionalExtensionsOnly.length < 10_000 && gzLen(optionalExtensionsOnly) < 4_700, `optional-extensions browser bundle bloated: ${optionalExtensionsOnly.length} B (${gzLen(optionalExtensionsOnly)} B gzip)`);
  assert.ok(optionalExtensionNamesOnly.length < 500, `optional-extension-names browser bundle bloated: ${optionalExtensionNamesOnly.length} B`);
  assert.doesNotMatch(optionalExtensionNamesOnly, /moduleIdentityHash|GOVERNANCE_KERNEL/, 'OPTIONAL_EXTENSION_CONTRACT_NAMES-only import unexpectedly retained verifier probe metadata');
  assert.ok(explainOnly.length > 1_000, `explain browser bundle unexpectedly empty: ${explainOnly.length} B`);
  assert.ok(permissionStateOnly.length < 6_000, `readPermissionState browser bundle bloated: ${permissionStateOnly.length} B`);

  for (const [name, code] of [
    ['AvaServiceClient', serviceClientOnly],
    ['AvaTransactionFlow', txFlowOnly],
    ['event-time', eventTimeOnly],
    ['historical-signature', historicalSigOnly],
    ['offchain-substrate', offchainPrimitivesOnly],
    ['workflow-runtime', workflowRuntimeOnly],
    ['delegation-helpers', delegationHelpersOnly],
    ['hierarchical-delegation', hierarchicalDelegationOnly],
    ['external-effects', externalEffectsOnly],
    ['cross-kernel', crossKernelOnly],
    ['optional-extensions', optionalExtensionsOnly],
    ['optional-extension-names', optionalExtensionNamesOnly],
    ['explain', explainOnly],
    ['readPermissionState', permissionStateOnly],
  ] as const) {
    assert.doesNotMatch(code, /RecognisedStateFormed/, `${name} unexpectedly retained kernel ABI`);
    assert.doesNotMatch(code, /\bnode:/, `${name} unexpectedly retained a node:* import`);
  }

  // Narrow @ava-protocol/sdk/portable-rules imports must tree-shake RULE_CONFIGS and DECISION_TABLE_ENTRIES.
  const portableRulesEntry = resolve(sdkRoot, 'src/portable-rules.ts');
  const noticeOnly = await bundleBrowser(
    `import { evaluateNoticeLifecycle } from ${JSON.stringify(portableRulesEntry)};
     console.log(evaluateNoticeLifecycle);`,
    { externalViem: true, minify: true },
  );
  assert.ok(noticeOnly.length < 5_000 && gzLen(noticeOnly) < 2_200, `evaluateNoticeLifecycle bundle bloated: ${noticeOnly.length} B (${gzLen(noticeOnly)} B gzip)`);
  assert.doesNotMatch(noticeOnly, /S_at_selection_default|DECISION_TABLE_ENTRIES|noticeObligationExtension/, 'narrow portable-rules import retained unused RULE_CONFIGS or ABI');
  assert.doesNotMatch(noticeOnly, /\bnode:/);
});
