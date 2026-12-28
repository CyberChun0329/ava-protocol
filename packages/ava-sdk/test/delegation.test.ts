import assert from 'node:assert/strict';
import test from 'node:test';
import {
  concatHex,
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionResult,
  keccak256,
  toFunctionSelector,
  toHex,
  zeroAddress,
  zeroHash,
  type AbiFunction,
  type Address,
  type Hex,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  AvaExtensions,
  AvaSdk,
  DELEGATED_L1_SIGNATURE_MAGIC,
  DELEGATION_SELECTORS,
  DelegatedL1PreimageKind,
  buildBumpPrincipalEpochCall,
  buildDelegatedAccountExecuteCall,
  buildDelegatedExecutionCall,
  buildGrantMandateCall,
  buildRelayedDelegatedExecutionCall,
  buildRenounceMandateCall,
  buildRevokeMandateCall,
  decisionRequestScopeHash,
  decodeDelegatedL1Signature,
  delegatedAccountAbi,
  delegatedExecutionDigest,
  delegatedL1SignatureDigest,
  delegationAbi,
  decisionsAbi,
  encodeDelegatedL1Signature,
  evidenceAbi,
  kernelAbi,
  offchainAnchorAbi,
  offchainReceiptHash,
  OffchainReceiptKind,
  parseSignedOffchainReceipt,
  prepareOffchainReceipt,
  requestsAbi,
  serializeSignedOffchainReceipt,
  signDelegatedExecution,
  signDelegatedOffchainReceipt,
  signDelegatedSignedEvidence,
  signedEvidenceDigest,
  type CoreAddresses,
  type DelegationDomain,
  type MandateInput,
  type OffchainReceiptDomain,
  type SignedEvidenceRegistration,
} from '../src/index.ts';

const AGENT_ACCOUNT = privateKeyToAccount(generatePrivateKey());
const PRINCIPAL_ACCOUNT = '0x0000000000000000000000000000000000007701' as Address;
const DELEGATION_ADDR = '0x000000000000000000000000000000000000d001' as Address;
const ANCHOR_ADDR = '0x000000000000000000000000000000000000a001' as Address;
const EVIDENCE_ADDR = '0x000000000000000000000000000000000000e001' as Address;

const CORE_ADDRESSES: CoreAddresses = {
  applications: '0x0000000000000000000000000000000000000001',
  identities: '0x0000000000000000000000000000000000000002',
  authority: '0x0000000000000000000000000000000000000003',
  packages: '0x0000000000000000000000000000000000000004',
  disclosure: '0x0000000000000000000000000000000000000005',
  evidence: EVIDENCE_ADDR,
  kernel: '0x0000000000000000000000000000000000000007',
  requests: '0x0000000000000000000000000000000000000008',
  challenges: '0x0000000000000000000000000000000000000009',
};

const APP_ID = keccak256(toHex('ava.sdk.delegation.test.app'));
const WORKFLOW_KEY = keccak256(toHex('ava.sdk.delegation.test.workflow'));
const ROLE_KEY = keccak256(toHex('ava.sdk.delegation.role'));
const ACTION_ATTEST = keccak256(toHex('ava.sdk.delegation.attest'));
const SUBJECT_ID = keccak256(toHex('ava.sdk.delegation.subject'));
const QUESTIONS_HASH = keccak256(toHex('ava.sdk.delegation.questions'));

test('delegation selectors and scope hash helpers match exact canonical encodings', () => {
  const selectorFromAbi = (abi: readonly { readonly type: string; readonly name?: string }[], name: string): Hex => {
    const fn = abi.find((item): item is AbiFunction => item.type === 'function' && item.name === name);
    assert.ok(fn, `missing ABI function ${name}`);
    return toFunctionSelector(fn);
  };
  assert.equal(DELEGATION_SELECTORS.offchainReceipt, selectorFromAbi(offchainAnchorAbi, 'materializeAnchoredReceipt'));
  assert.equal(DELEGATION_SELECTORS.signedEvidence, selectorFromAbi(evidenceAbi, 'registerSignedEvidence'));
  assert.equal(DELEGATION_SELECTORS.registerEvidence, selectorFromAbi(evidenceAbi, 'registerEvidence'));
  assert.equal(DELEGATION_SELECTORS.registerGovernedObject, selectorFromAbi(kernelAbi, 'registerGovernedObject'));
  assert.equal(DELEGATION_SELECTORS.decisionChoose, selectorFromAbi(decisionsAbi, 'choose'));
  assert.equal(DELEGATION_SELECTORS.createRequest, selectorFromAbi(requestsAbi, 'createRequest'));
  assert.equal(DELEGATION_SELECTORS.createSupportedRequest, selectorFromAbi(requestsAbi, 'createSupportedRequest'));
  for (const selector of Object.values(DELEGATION_SELECTORS)) {
    assert.match(selector, /^0x[0-9a-f]{8}$/);
  }
  assert.equal(
    DELEGATED_L1_SIGNATURE_MAGIC,
    keccak256(toHex('ava.delegated-l1-signature.v1')).slice(0, 18),
  );
  const h1 = decisionRequestScopeHash(1n);
  const h2 = decisionRequestScopeHash(2n);
  assert.match(h1, /^0x[0-9a-f]{64}$/);
  assert.notEqual(h1, h2);
  assert.throws(() => decisionRequestScopeHash(0n), /Invalid requestId/);
});

test('signDelegatedOffchainReceipt produces ERC-1271 envelope compatible with parse/serialize and decoder', async () => {
  const delegationDomain: DelegationDomain = { chainId: 31337, verifyingContract: DELEGATION_ADDR };
  const receiptDomain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: ANCHOR_ADDR };
  const receipt = prepareOffchainReceipt({
    kind: OffchainReceiptKind.Attestation,
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: ROLE_KEY,
    actionKey: ACTION_ATTEST,
    authorityId: SUBJECT_ID,
    signer: PRINCIPAL_ACCOUNT,
    subjectId: SUBJECT_ID,
    commitment: keccak256(toHex('ai.assessment.1')),
    scopeHash: QUESTIONS_HASH,
    issuedAt: 1_700_000_000n,
    expiresAt: 1_700_003_600n,
    uri: 'ava://assessment/1',
  });

  const signed = await signDelegatedOffchainReceipt(AGENT_ACCOUNT, delegationDomain, receiptDomain, 7n, receipt);
  assert.equal(signed.digest, offchainReceiptHash(receiptDomain, receipt));
  assert.ok(signed.signature.startsWith(DELEGATED_L1_SIGNATURE_MAGIC));

  const decoded = decodeDelegatedL1Signature(signed.signature);
  assert.ok(decoded !== null);
  assert.equal(decoded.mandateId, 7n);
  assert.equal(decoded.verifyingContract.toLowerCase(), ANCHOR_ADDR.toLowerCase());
  assert.equal(decoded.kind, DelegatedL1PreimageKind.OffchainReceipt);
  assert.equal(decoded.delegateSignature.length, 132);

  // Round-trips cleanly through standard L1 receipt serialization.
  const roundTrip = parseSignedOffchainReceipt(serializeSignedOffchainReceipt(signed));
  assert.equal(roundTrip.digest, signed.digest);
  assert.equal(roundTrip.signature, signed.signature);

  // Ordinary 65-byte EOA signatures return null from decodeDelegatedL1Signature.
  assert.equal(decodeDelegatedL1Signature(`0x${'ab'.repeat(65)}` as Hex), null);

  // Reject a signature from another chain.
  await assert.rejects(
    () => signDelegatedOffchainReceipt(AGENT_ACCOUNT, { ...delegationDomain, chainId: 1 }, receiptDomain, 7n, receipt),
    /chainId/,
  );
});

test('signDelegatedSignedEvidence wraps SignedEvidenceRegistration preimage and validates inputs', async () => {
  const delegationDomain: DelegationDomain = { chainId: 31337, verifyingContract: DELEGATION_ADDR };
  const evidenceDomain: OffchainReceiptDomain = { chainId: 31337, verifyingContract: EVIDENCE_ADDR };
  const registration: SignedEvidenceRegistration = {
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: ROLE_KEY,
    subjectId: SUBJECT_ID,
    commitment: keccak256(toHex('signed.ev.1')),
    evidenceTypeHash: keccak256(toHex('evidence.type.1')),
    disclosurePolicyId: 1n,
    authorityId: SUBJECT_ID,
    uri: 'ava://signed-ev/1',
    signer: PRINCIPAL_ACCOUNT,
    deadline: 1_700_003_600n,
    nonce: keccak256(toHex('signed.ev.nonce.1')),
  };

  const result = await signDelegatedSignedEvidence(AGENT_ACCOUNT, delegationDomain, evidenceDomain, 9n, registration);
  assert.equal(result.digest, signedEvidenceDigest(evidenceDomain, registration));
  const decoded = decodeDelegatedL1Signature(result.signature);
  assert.ok(decoded !== null);
  assert.equal(decoded.mandateId, 9n);
  assert.equal(decoded.kind, DelegatedL1PreimageKind.SignedEvidenceRegistration);
  assert.equal(decoded.verifyingContract.toLowerCase(), EVIDENCE_ADDR.toLowerCase());

  const l1Digest = delegatedL1SignatureDigest(delegationDomain, {
    principalAccount: PRINCIPAL_ACCOUNT,
    mandateId: 9n,
    targetDigest: result.digest,
  });
  assert.match(l1Digest, /^0x[0-9a-f]{64}$/);

  assert.throws(
    () => encodeDelegatedL1Signature({
      mandateId: 0n,
      verifyingContract: EVIDENCE_ADDR,
      kind: DelegatedL1PreimageKind.OffchainReceipt,
      encodedPreimage: '0x1234',
      delegateSignature: '0x5678',
    }),
    /Invalid mandateId/,
  );
});

test('delegated L2 calls and signed relays use the configured delegation extension', async () => {
  const sdk = new AvaSdk({ chainId: 31337, addresses: CORE_ADDRESSES });
  const extensions = new AvaExtensions(sdk, { delegation: DELEGATION_ADDR });
  const delegationDomain: DelegationDomain = { chainId: 31337, verifyingContract: DELEGATION_ADDR };

  const cfgCall = extensions.configureDelegatableAction({
    appId: APP_ID,
    roleKey: ROLE_KEY,
    actionKey: ACTION_ATTEST,
    target: ANCHOR_ADDR,
    selector: DELEGATION_SELECTORS.offchainReceipt,
    allowL1: true,
    allowL2: false,
    maxDuration: 3600n,
    maxUsesCap: 0,
    enabled: true,
  });
  assert.equal(cfgCall.to, DELEGATION_ADDR);
  assert.equal(decodeFunctionData({ abi: delegationAbi, data: cfgCall.data }).functionName, 'configureDelegatableAction');

  const freezeCall = extensions.freezeMandate(4n, keccak256(toHex('incident')));
  assert.equal(decodeFunctionData({ abi: delegationAbi, data: freezeCall.data }).functionName, 'freezeMandate');

  const mandateInput: MandateInput = {
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    roleKey: ROLE_KEY,
    actionKey: ACTION_ATTEST,
    principalSubjectId: SUBJECT_ID,
    delegate: AGENT_ACCOUNT.address,
    target: EVIDENCE_ADDR,
    selector: DELEGATION_SELECTORS.registerEvidence,
    scopeHash: zeroHash,
    exactCallHash: zeroHash,
    policyModule: zeroAddress,
    validAfter: 1_700_000_000n,
    validUntil: 1_700_003_600n,
    maxUses: 3,
    allowOffchainReceipts: false,
  };
  const grantCall = buildGrantMandateCall(PRINCIPAL_ACCOUNT, mandateInput);
  assert.equal(grantCall.to, PRINCIPAL_ACCOUNT);
  assert.equal(decodeFunctionData({ abi: delegatedAccountAbi, data: grantCall.data }).functionName, 'grantMandate');

  const revokeCall = buildRevokeMandateCall(PRINCIPAL_ACCOUNT, 4n, keccak256(toHex('done')));
  assert.equal(decodeFunctionData({ abi: delegatedAccountAbi, data: revokeCall.data }).functionName, 'revokeMandate');

  const bumpCall = buildBumpPrincipalEpochCall(PRINCIPAL_ACCOUNT);
  assert.equal(decodeFunctionData({ abi: delegatedAccountAbi, data: bumpCall.data }).functionName, 'bumpPrincipalEpoch');

  const renounceCall = buildRenounceMandateCall(DELEGATION_ADDR, 4n, keccak256(toHex('self-stop')));
  assert.equal(decodeFunctionData({ abi: delegationAbi, data: renounceCall.data }).functionName, 'renounceMandate');

  const innerCall = sdk.registerEvidence({
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: ROLE_KEY,
    subjectId: SUBJECT_ID,
    commitment: keccak256(toHex('ev.commit')),
    evidenceTypeHash: keccak256(toHex('ev.type')),
    disclosurePolicyId: 1n,
    authorityId: SUBJECT_ID,
    uri: 'ava://ev',
  });
  const ownerExec = buildDelegatedAccountExecuteCall(PRINCIPAL_ACCOUNT, innerCall);
  assert.equal(decodeFunctionData({ abi: delegatedAccountAbi, data: ownerExec.data }).functionName, 'execute');
  assert.throws(
    () => buildDelegatedAccountExecuteCall(PRINCIPAL_ACCOUNT, { ...innerCall, value: 1n }),
    /non-payable/,
  );
  assert.throws(
    () => buildDelegatedAccountExecuteCall(PRINCIPAL_ACCOUNT, { to: innerCall.to, data: '0xzz' as Hex }),
    /Invalid call data hex/,
  );

  const directExec = buildDelegatedExecutionCall(PRINCIPAL_ACCOUNT, 4n, innerCall);
  assert.equal(decodeFunctionData({ abi: delegatedAccountAbi, data: directExec.data }).functionName, 'executeDelegated');

  assert.throws(
    () => buildDelegatedExecutionCall(PRINCIPAL_ACCOUNT, 4n, { ...innerCall, value: 1n }),
    /non-payable/,
  );
  assert.throws(
    () => buildDelegatedExecutionCall(PRINCIPAL_ACCOUNT, 4n, { to: innerCall.to, data: '0x1234' }),
    /4-byte selector/,
  );
  assert.throws(
    () => buildGrantMandateCall(PRINCIPAL_ACCOUNT, { ...mandateInput, validUntil: mandateInput.validAfter }),
    /validUntil must exceed validAfter/,
  );
  assert.throws(
    () => buildGrantMandateCall(PRINCIPAL_ACCOUNT, { ...mandateInput, maxUses: 0 }),
    /positive maxUses/,
  );
  for (const badFlag of [undefined, null, 1, 'true'] as const) {
    assert.throws(
      () => buildGrantMandateCall(PRINCIPAL_ACCOUNT, { ...mandateInput, allowOffchainReceipts: badFlag as never }),
      /Invalid allowOffchainReceipts/,
    );
  }

  const signedExec = await signDelegatedExecution(AGENT_ACCOUNT, delegationDomain, {
    principalAccount: PRINCIPAL_ACCOUNT,
    mandateId: 4n,
    call: innerCall,
    deadline: 1_700_003_600n,
  });
  assert.equal(
    signedExec.digest,
    delegatedExecutionDigest(delegationDomain, {
      principalAccount: PRINCIPAL_ACCOUNT,
      mandateId: 4n,
      target: innerCall.to,
      callHash: keccak256(innerCall.data),
      deadline: 1_700_003_600n,
      nonce: signedExec.nonce,
    }),
  );
  const relayedCall = buildRelayedDelegatedExecutionCall(signedExec);
  const decodedRelayed = decodeFunctionData({ abi: delegatedAccountAbi, data: relayedCall.data });
  assert.equal(decodedRelayed.functionName, 'executeDelegatedWithSignature');
  assert.equal(decodedRelayed.args?.[0], 4n);
  assert.throws(
    () => buildRelayedDelegatedExecutionCall({ ...signedExec, callHash: keccak256(toHex('tampered')) }),
    /callHash mismatch/,
  );
  assert.throws(
    () => buildRelayedDelegatedExecutionCall({ ...signedExec, nonce: zeroHash }),
    /Invalid nonce/,
  );
  assert.throws(
    () => buildRelayedDelegatedExecutionCall({ ...signedExec, signature: '0x' }),
    /Invalid delegated execution signature/,
  );

  // Verify extensions.isMandateActive / principalEpoch read routing.
  const client = createPublicClient({
    transport: custom({
      request: async ({ method, params }) => {
        assert.equal(method, 'eth_call');
        const [call] = params as [{ to: Address; data: Hex }];
        assert.equal(call.to.toLowerCase(), DELEGATION_ADDR.toLowerCase());
        const decoded = decodeFunctionData({ abi: delegationAbi, data: call.data });
        if (decoded.functionName === 'isMandateActive') {
          return encodeFunctionResult({ abi: delegationAbi, functionName: 'isMandateActive', result: true });
        }
        if (decoded.functionName === 'principalEpoch') {
          return encodeFunctionResult({ abi: delegationAbi, functionName: 'principalEpoch', result: 2n });
        }
        throw new Error(`Unexpected call ${decoded.functionName}`);
      },
    }, { retryCount: 0 }),
  });
  assert.equal(await extensions.isMandateActive(client, 4n, 10n), true);
  assert.equal(await extensions.principalEpoch(client, PRINCIPAL_ACCOUNT, 10n), 2n);
});

test('decodeDelegatedL1Signature returns null for invalid envelope fields and malformed magic-prefixed payloads', () => {
  const envelopeParams = [
    { type: 'uint256' },
    { type: 'address' },
    { type: 'uint8' },
    { type: 'bytes' },
    { type: 'bytes' },
  ] as const;
  const wrap = (
    mandateId: bigint,
    verifyingContract: Address,
    kind: number,
    encodedPreimage: Hex,
    delegateSignature: Hex,
  ): Hex => concatHex([
    DELEGATED_L1_SIGNATURE_MAGIC,
    encodeAbiParameters(envelopeParams, [mandateId, verifyingContract, kind, encodedPreimage, delegateSignature]),
  ]);
  const validPreimage = `0x${'11'.repeat(32)}` as Hex;
  const validSig = `0x${'22'.repeat(65)}` as Hex;

  assert.ok(decodeDelegatedL1Signature(wrap(1n, ANCHOR_ADDR, DelegatedL1PreimageKind.OffchainReceipt, validPreimage, validSig)) !== null);
  assert.equal(decodeDelegatedL1Signature(wrap(0n, ANCHOR_ADDR, DelegatedL1PreimageKind.OffchainReceipt, validPreimage, validSig)), null);
  assert.equal(decodeDelegatedL1Signature(wrap(1n, zeroAddress, DelegatedL1PreimageKind.OffchainReceipt, validPreimage, validSig)), null);
  assert.equal(decodeDelegatedL1Signature(wrap(1n, ANCHOR_ADDR, DelegatedL1PreimageKind.OffchainReceipt, '0x', validSig)), null);
  assert.equal(decodeDelegatedL1Signature(wrap(1n, ANCHOR_ADDR, DelegatedL1PreimageKind.OffchainReceipt, validPreimage, '0x')), null);
  assert.equal(decodeDelegatedL1Signature(wrap(1n, ANCHOR_ADDR, DelegatedL1PreimageKind.None, validPreimage, validSig)), null);
  assert.equal(decodeDelegatedL1Signature(wrap(1n, ANCHOR_ADDR, 3, validPreimage, validSig)), null);
  assert.equal(decodeDelegatedL1Signature(concatHex([DELEGATED_L1_SIGNATURE_MAGIC, `0x${'00'.repeat(80)}`])), null);
  assert.equal(decodeDelegatedL1Signature(`${DELEGATED_L1_SIGNATURE_MAGIC}${'ff'.repeat(70)}` as Hex), null);
  assert.equal(decodeDelegatedL1Signature(`${DELEGATED_L1_SIGNATURE_MAGIC}${'zz'.repeat(70)}` as Hex), null);
});
