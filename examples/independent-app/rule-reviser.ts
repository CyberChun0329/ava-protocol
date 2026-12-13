import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { decodeEventLog, type Address } from 'viem';
import { AvaExtensions, AvaSdk, AvaServiceClient, avaExtensionAbis, localClient,
  type Authority, type AvaCall, type AvaDeployment, type RuleModuleBindings, type RulePackageInput } from '@ava-protocol/sdk';
import { assertSimulationReverted, createLocalWallet, formatJson, submitAndConfirm } from './local-helpers.js';

interface Handoff {
  deployment: AvaDeployment;
  governor: Address;
  authority: Authority;
  proposalId: string;
  competingId: string;
  competingUri: string;
  proposed: Omit<RulePackageInput, 'version'> & { version: string };
  bindings: RuleModuleBindings;
  originalPackageId: string;
}

const [handoffFile, resultFile] = process.argv.slice(2);
assert(handoffFile && resultFile, 'Expected handoff and result paths');
const { AVA_RULE_RPC_URL: rpcUrl, AVA_RULE_SERVICE_URL: serviceUrl, AVA_RULE_SERVICE_TOKEN: token } = process.env;
assert(rpcUrl && serviceUrl && token, 'Expected local RPC and service configuration');
for (const endpoint of [rpcUrl, serviceUrl]) {
  const url = new URL(endpoint);
  assert(url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname), 'Local HTTP endpoints required');
}

const handoff = JSON.parse(await readFile(handoffFile, 'utf8')) as Handoff;
const proposed: RulePackageInput = { ...handoff.proposed, version: BigInt(handoff.proposed.version) };
const { bindings, authority } = handoff;
const proposalId = BigInt(handoff.proposalId), competingId = BigInt(handoff.competingId);
const originalPackageId = BigInt(handoff.originalPackageId);
assert(bindings.length >= 2, 'Module-order check requires at least two bindings');
assert.notDeepEqual(bindings, [...bindings].reverse(), 'Module-order check requires distinct bindings');

const sdk = new AvaSdk(handoff.deployment);
const extensions = new AvaExtensions(sdk, { ruleGovernance: handoff.governor });
const client = localClient(rpcUrl);
assert.equal(handoff.deployment.chainId, 31337);
assert.equal(await client.getChainId(), 31337);
await extensions.verify(client);

const wallet = createLocalWallet(rpcUrl, 3);
const actor = wallet.account.address.toLowerCase();
const service = new AvaServiceClient(serviceUrl, token);
const packages = sdk.contracts(client).packages;
const refused = (call: AvaCall) => assertSimulationReverted(sdk, client, wallet, call);

const [previous, activeBefore, before, competingBefore] = await Promise.all([
  packages.read.getRulePackageById([originalPackageId]),
  packages.read.getActivePackageId([proposed.appId, proposed.workflowKey]),
  extensions.ruleProposal(client, proposalId),
  extensions.ruleProposal(client, competingId),
]);
assert.equal(activeBefore, originalPackageId);
assert.deepEqual(
  [before.record.expectedTargetPackageId, competingBefore.record.expectedTargetPackageId,
    before.record.activationId, competingBefore.record.activationId],
  [originalPackageId, originalPackageId, 0n, 0n],
);

const competingTerms = { ...proposed, uri: handoff.competingUri };
const changed = { ...proposed, uri: `${proposed.uri}#altered` };
const reordered = [...bindings].reverse();
const [terms, competingTermsCheck, alteredUriCheck, alteredOrderCheck] = await Promise.all([
  extensions.verifyRuleProposalTerms(client, proposalId, proposed, bindings),
  extensions.verifyRuleProposalTerms(client, competingId, competingTerms, bindings),
  extensions.verifyRuleProposalTerms(client, proposalId, changed, bindings),
  extensions.verifyRuleProposalTerms(client, proposalId, proposed, reordered),
]);
assert.equal(terms.matches, true);
assert.equal(terms.previousPackageId, originalPackageId);
assert.equal(competingTermsCheck.matches, true);
assert.equal(alteredUriCheck.matches, false);
assert.equal(alteredOrderCheck.matches, false);

// Simulation rejects altered terms. The competing proposal remains executable until activation.
await Promise.all([
  refused(extensions.executeRuleProposal(proposalId, changed, bindings, authority)),
  refused(extensions.executeRuleProposal(proposalId, proposed, reordered, authority)),
  sdk.sign(client, wallet, extensions.executeRuleProposal(competingId, competingTerms, bindings, authority)),
]);

const executed = await submitAndConfirm(
  sdk, client, service, wallet, `rule-revision:${proposalId}`,
  extensions.executeRuleProposal(proposalId, proposed, bindings, authority),
);
const [activated, ratified, receipt] = await Promise.all([
  extensions.createdId(client, executed.hash, { source: 'ruleGovernance', eventName: 'RuleRevisionActivated', idField: 'activationId' }),
  extensions.createdId(client, executed.hash, { source: 'ruleGovernance', eventName: 'RuleRevisionRatified', idField: 'ratificationId' }),
  client.getTransactionReceipt({ hash: executed.hash }),
]);
const { id: activationId } = activated, { id: ratificationId } = ratified;
assert.equal(receipt.blockHash, activated.blockHash);
assert.equal(receipt.blockHash, ratified.blockHash);

const receiptLog = (index: number) => {
  const log = receipt.logs.find(entry => entry.logIndex === index && entry.address.toLowerCase() === handoff.governor.toLowerCase());
  assert(log, `Missing rule-governance receipt log ${index}`);
  return { abi: avaExtensionAbis.ruleGovernance, data: log.data, topics: log.topics };
};
const activationEvent = decodeEventLog({ ...receiptLog(activated.logIndex), eventName: 'RuleRevisionActivated' });
const ratificationEvent = decodeEventLog({ ...receiptLog(ratified.logIndex), eventName: 'RuleRevisionRatified' });
assert.equal(activationEvent.args.proposalId, proposalId);
assert.equal(ratificationEvent.args.proposalId, proposalId);
assert.equal(ratificationEvent.args.actor.toLowerCase(), actor);

const after = await extensions.ruleProposal(client, proposalId, { blockHash: receipt.blockHash, requireCanonical: true });
assert(after.activation && after.ratification);
assert.deepEqual([after.record.activationId, after.record.ratificationId], [activationId, ratificationId]);
const expectedBase = { proposalId, previousPackageId: originalPackageId, actor, revisionCommitment: before.record.revisionCommitment };
assert.deepEqual(
  { id: after.activation.id, proposalId: after.activation.proposalId, ratificationId: after.activation.ratificationId,
    previousPackageId: after.activation.previousPackageId, actor: after.activation.actor.toLowerCase(),
    revisionCommitment: after.activation.revisionCommitment },
  { id: activationId, ratificationId, ...expectedBase },
);
assert.deepEqual(
  { id: after.ratification.id, proposalId: after.ratification.proposalId,
    previousPackageId: after.ratification.previousPackageId, actor: after.ratification.actor.toLowerCase(),
    revisionCommitment: after.ratification.revisionCommitment },
  { id: ratificationId, ...expectedBase },
);

const replacementPackageId = after.activation.replacementPackageId;
assert.equal(activationEvent.args.replacementPackageId, replacementPackageId);
assert.notEqual(replacementPackageId, originalPackageId);

const [activeAfter, retainedPrevious, replacement, boundModules, , , competingAfter] = await Promise.all([
  packages.read.getActivePackageId([proposed.appId, proposed.workflowKey]),
  packages.read.getRulePackageById([originalPackageId]),
  packages.read.getRulePackageById([replacementPackageId]),
  Promise.all(bindings.map(binding => packages.read.getModule([replacementPackageId, binding.capabilityKey]))),
  refused(extensions.executeRuleProposal(competingId, competingTerms, bindings, authority)),
  refused(extensions.executeRuleProposal(proposalId, proposed, bindings, authority)),
  extensions.ruleProposal(client, competingId),
]);
assert.equal(activeAfter, replacementPackageId);
assert.deepEqual(retainedPrevious, previous);
assert.deepEqual([replacement.version, replacement.uri, replacement.authorityId], [proposed.version, proposed.uri, proposed.authorityId]);
bindings.forEach((binding, i) => assert.equal(boundModules[i].toLowerCase(), binding.module.toLowerCase()));
assert.deepEqual(
  [competingAfter.record.activationId, competingAfter.record.ratificationId, competingAfter.activation, competingAfter.ratification],
  [0n, 0n, null, null],
);

await writeFile(resultFile, formatJson({
  activationId, ratificationId, replacementPackageId, hash: executed.hash,
  receipt: { blockHash: receipt.blockHash, blockNumber: receipt.blockNumber,
    activationLogIndex: activated.logIndex, ratificationLogIndex: ratified.logIndex },
  checks: { localChain: true, exactTerms: true, alteredUriMismatch: true, alteredOrderMismatch: true,
    alteredUriRejected: true, alteredOrderRejected: true, confirmed: true, recordsLinked: true,
    previousRetained: true, activePointer: true, competingExecutableBeforeActivation: true,
    staleRejected: true, replayRejected: true, staleUnactivated: true },
}));
