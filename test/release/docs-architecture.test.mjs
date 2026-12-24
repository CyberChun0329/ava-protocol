import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import test from 'node:test';
import { dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

const LOCAL_DOC_PATH_RE = /\bfile:\/\/|(?:^|[\s(`"'<])\/(?:Users|home)\/[^/\s]+\/|\b[A-Za-z]:[\\/]Users[\\/]/i;

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function splitFileLines(content) {
  if (content.length === 0) return [];
  const normalized = content.endsWith('\n') ? content.slice(0, -1) : content;
  return normalized.split('\n');
}

function parseLineAnchor(fragment) {
  if (!fragment) return null;
  const match = fragment.match(/^L(\d+)(?:-L(\d+))?$/);
  if (match) {
    const start = Number(match[1]);
    const end = match[2] !== undefined ? Number(match[2]) : start;
    return { start, end };
  }
  if (/^L\d+-[\dLl-]*$/.test(fragment)) {
    return { malformed: true };
  }
  return null;
}

async function assertValidLineAnchor(sourceRel, target, resolvedPath, fragment, lineCache) {
  const parsed = parseLineAnchor(fragment);
  if (!parsed) return null;
  assert.equal(
    Boolean(parsed.malformed),
    false,
    `Malformed line anchor in ${sourceRel}: ${target}#${fragment} (expected #L<start> or #L<start>-L<end>)`,
  );
  let lines = lineCache.get(resolvedPath);
  if (!lines) {
    const content = await readFile(resolvedPath, 'utf8');
    lines = splitFileLines(content);
    lineCache.set(resolvedPath, lines);
  }
  const lineCount = lines.length;
  assert.ok(
    parsed.start >= 1 && parsed.start <= parsed.end && parsed.end <= lineCount,
    `Out-of-range or inverted line anchor in ${sourceRel}: ${target}#${fragment} (target has ${lineCount} lines)`,
  );
  return { ...parsed, lines };
}

function hasExactIdentifier(content, symbol) {
  const exactRe = new RegExp(`(?<![A-Za-z0-9_])${escapeRegExp(symbol)}(?![A-Za-z0-9_])`);
  if (exactRe.test(content)) return true;
  const parenIdx = symbol.indexOf('(');
  if (parenIdx > 0) {
    const base = symbol.slice(0, parenIdx).trim();
    if (base.length > 0) {
      return new RegExp(`(?<![A-Za-z0-9_])${escapeRegExp(base)}(?![A-Za-z0-9_])`).test(content);
    }
  }
  return false;
}

function stripLeanComments(source) {
  let out = '';
  let i = 0;
  let blockDepth = 0;
  let inString = false;
  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];
    if (blockDepth > 0) {
      if (ch === '/' && next === '-') {
        blockDepth += 1;
        i += 2;
      } else if (ch === '-' && next === '/') {
        blockDepth -= 1;
        i += 2;
      } else {
        if (ch === '\n') out += '\n';
        i += 1;
      }
      continue;
    }
    if (inString) {
      out += ch;
      if (ch === '\\' && i + 1 < source.length) {
        out += next;
        i += 2;
      } else {
        if (ch === '"') inString = false;
        i += 1;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
    } else if (ch === '/' && next === '-') {
      blockDepth = 1;
      i += 2;
    } else if (ch === '-' && next === '-') {
      i += 2;
      while (i < source.length && source[i] !== '\n') i += 1;
    } else {
      out += ch;
      i += 1;
    }
  }
  return out;
}

function parsePublicLeanTheorems(source) {
  const cleaned = stripLeanComments(source);
  const nsStack = [];
  const shortNames = new Set();
  const qualifiedNames = [];

  for (const line of cleaned.split('\n')) {
    const nsMatch = line.match(/^[ \t]*namespace[ \t]+([A-Za-z_][A-Za-z0-9_.']*)[ \t]*$/);
    if (nsMatch) {
      nsStack.push(nsMatch[1]);
      continue;
    }
    const endMatch = line.match(/^[ \t]*end(?:[ \t]+([A-Za-z_][A-Za-z0-9_.']*))?[ \t]*$/);
    if (endMatch) {
      const endName = endMatch[1];
      if (!endName) {
        if (nsStack.length > 0) nsStack.pop();
      } else if (nsStack.length > 0 && nsStack[nsStack.length - 1] === endName) {
        nsStack.pop();
      }
      continue;
    }
    const thmMatch = line.match(
      /^[ \t]*(?:@\[[^\]]+\][ \t]*)*(?:(private|protected)[ \t]+)?(?:@\[[^\]]+\][ \t]*)*theorem[ \t]+([A-Za-z_][A-Za-z0-9_']*)\b/,
    );
    if (thmMatch) {
      if (thmMatch[1] === 'private') continue;
      const shortName = thmMatch[2];
      shortNames.add(shortName);
      qualifiedNames.push(nsStack.length > 0 ? `${nsStack.join('.')}.${shortName}` : shortName);
    }
  }

  return { shortNames, qualifiedNames };
}

test('Public documentation and cross-links resolve cleanly without local filesystem paths', async () => {
  const docFiles = [
    'README.md',
    'SECURITY.md',
    'CONTRIBUTING.md',
    'src/vendor/openzeppelin-v4.9.6/README.md',
    'docs/architecture.md',
    'docs/spec/protocol-spec.md',
    'docs/spec/traceability-matrix.md',
    'docs/spec/lean-traceability.md',
    'docs/spec/external-effects.md',
    'formal/lean/README.md',
    'docs/trust-tiers.md',
    'docs/cross-kernel-recognition.md',
    'docs/patterns/README.md',
    'deploy/trust-tiers/README.md',
    'docs/governance.md',
    'docs/commitment-fulfillment.md',
    'docs/offchain-substrate.md',
    'docs/decisions-agents.md',
    'docs/agent-collaboration-architecture.md',
    'docs/transaction-recovery.md',
    'docs/agent-delegation.md',
    'docs/hierarchical-delegation.md',
    'docs/liveness-extensions.md',
    'docs/workflow-runtime.md',
    'docs/getting-started-minimal.md',
    'docs/versioning-and-stability.md',
    'docs/migration-guide.md',
    'docs/audit-readiness.md',
    'docs/performance-benchmarks.md',
    'docs/licensing.md',
    'packages/ava-contracts/README.md',
    'packages/ava-sdk/README.md',
    'packages/ava-agent-sdk/README.md',
    'packages/ava-service/README.md',
    'examples/decisions-agent/README.md',
    'examples/independent-app/README.md',
  ];
  const linkRe = /\[[^\]]+\]\(([^)#\s]+)(?:#([^)\s]*))?\)/g;
  const lineCache = new Map();

  for (const rel of docFiles) {
    const abs = resolve(root, rel);
    assert.equal(existsSync(abs), true, `Expected doc file ${rel} to exist`);
    const text = await readFile(abs, 'utf8');
    assert.equal(
      LOCAL_DOC_PATH_RE.test(text),
      false,
      `Public doc ${rel} must not contain a local filesystem path`,
    );
    for (const match of text.matchAll(linkRe)) {
      const [, target, fragment] = match;
      if (/^(?:https?:|mailto:|#)/.test(target)) continue;
      const resolved = resolve(dirname(abs), target);
      assert.equal(existsSync(resolved), true, `Broken markdown link in ${rel}: ${target}`);
      await assertValidLineAnchor(rel, target, resolved, fragment, lineCache);
    }
  }

  const rootReadme = await readFile(resolve(root, 'README.md'), 'utf8');
  assert.match(rootReadme, /\]\(SECURITY\.md\)/);
  assert.match(rootReadme, /\]\(CONTRIBUTING\.md\)/);
  assert.match(rootReadme, /docs\/architecture\.md/);
  assert.match(rootReadme, /docs\/spec\/protocol-spec\.md/);
  assert.match(rootReadme, /docs\/spec\/traceability-matrix\.md/);
  assert.match(rootReadme, /docs\/spec\/lean-traceability\.md/);
  assert.match(rootReadme, /docs\/spec\/external-effects\.md/);
  assert.match(rootReadme, /formal\/lean\/README\.md/);
  assert.match(rootReadme, /docs\/trust-tiers\.md/);
  assert.match(rootReadme, /docs\/cross-kernel-recognition\.md/);
  assert.match(rootReadme, /docs\/patterns\/README\.md/);
  assert.match(rootReadme, /deploy\/trust-tiers\/README\.md/);
  assert.match(rootReadme, /docs\/agent-delegation\.md/);
  assert.match(rootReadme, /docs\/agent-collaboration-architecture\.md/);
  assert.match(rootReadme, /docs\/hierarchical-delegation\.md/);
  assert.match(rootReadme, /docs\/liveness-extensions\.md/);
  assert.match(rootReadme, /docs\/workflow-runtime\.md/);
  assert.match(rootReadme, /docs\/getting-started-minimal\.md/);
  assert.match(rootReadme, /docs\/versioning-and-stability\.md/);
  assert.match(rootReadme, /docs\/migration-guide\.md/);
  assert.match(rootReadme, /docs\/audit-readiness\.md/);
  assert.match(rootReadme, /docs\/performance-benchmarks\.md/);

  const governanceDoc = await readFile(resolve(root, 'docs/governance.md'), 'utf8');
  assert.match(governanceDoc, /architecture\.md/);

  const architectureDoc = await readFile(resolve(root, 'docs/architecture.md'), 'utf8');
  for (const marker of [
    'Attribution -> Verification -> Allocation',
    'Identity–Authority Decoupling',
    'Tiered Substrate & Bounded-Actor Extension',
    'If Violated',
    'Trust & Failure Model',
    'Live-authority gate vs. historical-checkpoint audit',
    'Canonical-block observation',
    'IAVATransitionGuard.sol',
    'BND-1', 'BND-2', 'BND-3', 'BND-4',
    'Liveness, Timers & SLA Escalation',
    'Multi-Triad Workflow Algebra & Agent Space Runtime',
    'RecognisedStateRecord',
    'FailedNoEffect',
    'AVADelegationRegistry',
    'AVADelegatedAccount',
    'spec/protocol-spec.md',
    'spec/traceability-matrix.md',
    'trust-tiers.md',
    'patterns/README.md',
  ]) {
    assert.ok(architectureDoc.includes(marker), `Expected docs/architecture.md to document ${marker}`);
  }

  const delegationDoc = await readFile(resolve(root, 'docs/agent-delegation.md'), 'utf8');
  for (const marker of [
    'AVADelegationRegistry',
    'AVADelegatedAccount',
    'configureDelegatableAction',
    'executeDelegatedWithSignature',
    'bumpPrincipalEpoch',
    'signDelegatedOffchainReceipt',
    '/v1/delegation/mandates/:id',
    '/v1/delegation/executions',
  ]) {
    assert.ok(delegationDoc.includes(marker), `Expected docs/agent-delegation.md to document ${marker}`);
  }

  const workflowDoc = await readFile(resolve(root, 'docs/workflow-runtime.md'), 'utf8');
  const sdk = await import('@ava-protocol/sdk');
  for (const symbol of [
    'validateWorkflowGraph',
    'createWorkflowSpace',
    'recordWorkflowNodeCompletion',
    'deriveNodeParentReceiptHash',
    'evaluateWorkflowSpace',
    'syncWorkflowSpace',
    'serializeWorkflowSpace',
    'parseWorkflowSpace',
  ]) {
    assert.ok(workflowDoc.includes(symbol), `Expected docs/workflow-runtime.md to document ${symbol}`);
    assert.equal(typeof sdk[symbol], 'function', `Expected @ava-protocol/sdk to export function ${symbol}`);
  }

  // Shipped package READMEs must stay self-contained after installation outside the workspace (no escaping relative links).
  const headingSlug = text => text
    .trim()
    .toLowerCase()
    .replace(/[`*_~]/g, '')
    .replace(/[^\p{L}\p{N}\s-]/gu, '')
    .replace(/\s+/g, '-');
  const anyLinkRe = /\[[^\]]+\]\(([^)\s]+)\)/g;
  for (const pkgDir of ['packages/ava-sdk', 'packages/ava-agent-sdk', 'packages/ava-contracts', 'packages/ava-service']) {
    const pkgRoot = resolve(root, pkgDir);
    const readmePath = resolve(pkgRoot, 'README.md');
    const readmeText = await readFile(readmePath, 'utf8');
    const headings = new Set();
    let inFence = false;
    for (const line of readmeText.split('\n')) {
      if (/^\s*(?:```|~~~)/.test(line)) {
        inFence = !inFence;
        continue;
      }
      if (inFence) continue;
      const heading = line.match(/^#{1,6}\s+(.+)$/)?.[1];
      if (heading) headings.add(headingSlug(heading));
    }
    for (const match of readmeText.matchAll(anyLinkRe)) {
      const rawUrl = match[1];
      if (/^(?:https?:|mailto:)/.test(rawUrl)) continue;
      if (rawUrl.startsWith('#')) {
        assert.ok(headings.has(rawUrl.slice(1)), `Broken local heading anchor in ${pkgDir}/README.md: ${rawUrl}`);
        continue;
      }
      const [target, fragment] = rawUrl.split('#');
      const resolved = resolve(pkgRoot, target);
      const relToPkg = relative(pkgRoot, resolved);
      assert.ok(
        relToPkg !== '' && !relToPkg.startsWith('..') && !relToPkg.startsWith('/'),
        `Package README ${pkgDir}/README.md links outside its package root: ${rawUrl}`,
      );
      assert.equal(existsSync(resolved), true, `Broken package-local link in ${pkgDir}/README.md: ${rawUrl}`);
      if (fragment) {
        await assertValidLineAnchor(`${pkgDir}/README.md`, target, resolved, fragment, lineCache);
      }
    }
  }

  const sdkReadmeText = await readFile(resolve(root, 'packages/ava-sdk/README.md'), 'utf8');
  const specDigest = createHash('sha256')
    .update(await readFile(resolve(root, 'packages/ava-sdk/spec/portable-rule-v1.json')))
    .digest('hex');
  assert.ok(
    sdkReadmeText.includes(specDigest),
    `packages/ava-sdk/README.md must record current spec/portable-rule-v1.json SHA-256 (${specDigest})`,
  );
});

test('Normative protocol spec and traceability matrix stay synchronized and machine-checked', async () => {
  const ALLOWED_ENFORCEMENT_TAGS = new Set([
    'Contract-Enforced',
    'Off-Chain-Enforced',
    'Deployment-Constraint',
    'Design-Convention',
  ]);
  const CLAUSE_ID_RE = /^(?:AX[1-7]\.\d+|SM-[A-Z]+|BND-[1-4]|SIZE-1)$/;
  const linkRe = /\[[^\]]+\]\(([^)#\s]+)(?:#([^)\s]*))?\)/g;
  const lineCache = new Map();

  const specPath = resolve(root, 'docs/spec/protocol-spec.md');
  const matrixPath = resolve(root, 'docs/spec/traceability-matrix.md');
  const specText = await readFile(specPath, 'utf8');
  const matrixText = await readFile(matrixPath, 'utf8');

  assert.equal(LOCAL_DOC_PATH_RE.test(specText), false, 'docs/spec/protocol-spec.md must not contain a local filesystem path');
  assert.equal(LOCAL_DOC_PATH_RE.test(matrixText), false, 'docs/spec/traceability-matrix.md must not contain a local filesystem path');

  for (const requiredMarker of [
    'RFC 2119',
    'Contract-Enforced',
    'Off-Chain-Enforced',
    'Deployment-Constraint',
    'Design-Convention',
    'Axiom Admission Rule',
    'Accountable Root Subject',
    'X25519 + ML-KEM-768',
    'AES-256-GCM',
    'FailedNoEffect',
    'PartialEffect',
    'OutcomeUnknown',
    'ContradictoryEffect',
    '24,576 B',
  ]) {
    assert.ok(specText.includes(requiredMarker), `Expected docs/spec/protocol-spec.md to include ${requiredMarker}`);
  }

  // Extract clause -> enforcement-layer map from docs/spec/protocol-spec.md.
  const specClauses = new Map();
  for (const line of specText.split('\n')) {
    const bulletMatch = line.match(/^\-\s+\*\*`([A-Z0-9.-]+)`\*\*\s+\(`([^`]+)`\):/);
    if (bulletMatch) {
      const [, clauseId, tag] = bulletMatch;
      assert.match(clauseId, CLAUSE_ID_RE, `Unexpected spec bullet clause ID: ${clauseId}`);
      assert.ok(ALLOWED_ENFORCEMENT_TAGS.has(tag), `Disallowed enforcement tag "${tag}" on ${clauseId} in protocol-spec.md`);
      assert.equal(specClauses.has(clauseId), false, `Duplicate clause ID ${clauseId} in protocol-spec.md`);
      specClauses.set(clauseId, tag);
      continue;
    }
    const axiomRowMatch = line.match(/^\|\s*`(AX[1-7]\.\d+)`\s*\|\s*`([^`]+)`\s*\|/);
    if (axiomRowMatch) {
      const [, clauseId, tag] = axiomRowMatch;
      assert.ok(ALLOWED_ENFORCEMENT_TAGS.has(tag), `Disallowed enforcement tag "${tag}" on ${clauseId} in protocol-spec.md`);
      assert.equal(specClauses.has(clauseId), false, `Duplicate clause ID ${clauseId} in protocol-spec.md`);
      specClauses.set(clauseId, tag);
      continue;
    }
    const boundaryRowMatch = line.match(/^\|\s*`(BND-[1-4]|SIZE-1)`\s*\|[^|]+\|[^|]+\|\s*`([^`]+)`\s*\|/);
    if (boundaryRowMatch) {
      const [, clauseId, tag] = boundaryRowMatch;
      assert.ok(ALLOWED_ENFORCEMENT_TAGS.has(tag), `Disallowed enforcement tag "${tag}" on ${clauseId} in protocol-spec.md`);
      assert.equal(specClauses.has(clauseId), false, `Duplicate clause ID ${clauseId} in protocol-spec.md`);
      specClauses.set(clauseId, tag);
    }
  }

  // Extract clause -> enforcement-layer + file links from docs/spec/traceability-matrix.md.
  const matrixClauses = new Map();
  for (const line of matrixText.split('\n')) {
    const rowMatch = line.match(/^\|\s*`([A-Z0-9.-]+)`\s*\|\s*`([^`]+)`\s*\|([^|]+)\|([^|]+)\|$/);
    if (!rowMatch) continue;
    const [, clauseId, tag, sourceCol, testCol] = rowMatch;
    assert.match(clauseId, CLAUSE_ID_RE, `Unexpected traceability clause ID: ${clauseId}`);
    assert.ok(ALLOWED_ENFORCEMENT_TAGS.has(tag), `Disallowed enforcement tag "${tag}" on ${clauseId} in traceability-matrix.md`);
    assert.equal(matrixClauses.has(clauseId), false, `Duplicate clause ID ${clauseId} in traceability-matrix.md`);
    matrixClauses.set(clauseId, tag);

    const sourceLinks = [...sourceCol.matchAll(linkRe)].map(m => [m[1], m[2]]);
    const testLinks = [...testCol.matchAll(linkRe)].map(m => [m[1], m[2]]);
    assert.ok(sourceLinks.length > 0, `Clause ${clauseId} in traceability-matrix.md must link at least one source entry`);
    assert.ok(testLinks.length > 0, `Clause ${clauseId} in traceability-matrix.md must link at least one test entry`);
    for (const [target, fragment] of [...sourceLinks, ...testLinks]) {
      if (/^(?:https?:|mailto:|#)/.test(target)) continue;
      const resolved = resolve(dirname(matrixPath), target);
      assert.equal(existsSync(resolved), true, `Broken traceability link for ${clauseId}: ${target}`);
      await assertValidLineAnchor('docs/spec/traceability-matrix.md', target, resolved, fragment, lineCache);
    }
  }

  // Verify every symbol cited right after a file link in traceability-matrix.md exists with exact identifier boundaries.
  const symbolEntryRe = /\[[^\]]+\]\(([^)#\s]+)(?:#([^)\s]*))?\)\s*\(([^)]+)\)/g;
  for (const match of matrixText.matchAll(symbolEntryRe)) {
    const [, target, fragment, symsRaw] = match;
    if (/^(?:https?:|mailto:|#)/.test(target)) continue;
    const fileAbs = resolve(dirname(matrixPath), target);
    const content = await readFile(fileAbs, 'utf8');
    const anchor = await assertValidLineAnchor('docs/spec/traceability-matrix.md', target, fileAbs, fragment, lineCache);
    const scopedContent = anchor ? anchor.lines.slice(anchor.start - 1, anchor.end).join('\n') : content;
    for (const symMatch of symsRaw.matchAll(/`([^`]+)`/g)) {
      const symbol = symMatch[1];
      assert.ok(
        hasExactIdentifier(scopedContent, symbol),
        anchor
          ? `Symbol "${symbol}" cited in traceability-matrix.md not found in ${target}#${fragment}`
          : `Symbol "${symbol}" cited in traceability-matrix.md not found as exact identifier in ${target}`,
      );
    }
  }

  // Ensure every Axiom AX1..AX7, core state machine, and boundary clause appears in both documents with matching tags.
  for (let i = 1; i <= 7; i += 1) {
    const prefix = `AX${i}.`;
    assert.ok([...specClauses.keys()].some(id => id.startsWith(prefix)), `Missing ${prefix}* clauses in protocol-spec.md`);
    assert.ok([...matrixClauses.keys()].some(id => id.startsWith(prefix)), `Missing ${prefix}* clauses in traceability-matrix.md`);
  }
  for (const requiredId of ['SM-ATTRIB', 'SM-VERIFY', 'SM-ALLOC', 'SM-SPLIT', 'SM-CORR', 'SM-TIME', 'BND-1', 'BND-2', 'BND-3', 'BND-4', 'SIZE-1']) {
    assert.ok(specClauses.has(requiredId), `Missing ${requiredId} in protocol-spec.md`);
    assert.ok(matrixClauses.has(requiredId), `Missing ${requiredId} in traceability-matrix.md`);
  }

  assert.deepEqual(
    [...specClauses.keys()].sort(),
    [...matrixClauses.keys()].sort(),
    'Clause IDs in protocol-spec.md and traceability-matrix.md must match exactly',
  );
  for (const [clauseId, specTag] of specClauses.entries()) {
    assert.equal(
      matrixClauses.get(clauseId),
      specTag,
      `Enforcement-layer tag mismatch for ${clauseId}: spec=${specTag}, matrix=${matrixClauses.get(clauseId)}`,
    );
  }
});

test('Lean traceability manifest and AxiomAudit #guard_msgs stay synchronized with Lean modules', async () => {
  const linkRe = /\[[^\]]+\]\(([^)#\s]+)(?:#([^)\s]*))?\)/g;
  const symbolEntryRe = /\[[^\]]+\]\(([^)#\s]+)(?:#([^)\s]*))?\)\s*\(([^)]+)\)/g;
  const lineCache = new Map();

  const leanTracePath = resolve(root, 'docs/spec/lean-traceability.md');
  const leanTraceText = await readFile(leanTracePath, 'utf8');
  assert.equal(
    LOCAL_DOC_PATH_RE.test(leanTraceText),
    false,
    'docs/spec/lean-traceability.md must not contain a local filesystem path',
  );

  // 1. Every relative markdown link in docs/spec/lean-traceability.md resolves on disk and has valid #L... bounds.
  for (const match of leanTraceText.matchAll(linkRe)) {
    const [, target, fragment] = match;
    if (/^(?:https?:|mailto:|#)/.test(target)) continue;
    const resolved = resolve(dirname(leanTracePath), target);
    assert.equal(existsSync(resolved), true, `Broken markdown link in docs/spec/lean-traceability.md: ${target}`);
    await assertValidLineAnchor('docs/spec/lean-traceability.md', target, resolved, fragment, lineCache);
  }

  // 2. Every Solidity symbol cited in parentheses right after a file link matches via exact identifier-boundary regex
  //    (and within the exact #L<start>-L<end> line range when a line anchor is specified).
  let checkedSolSymbols = 0;
  for (const match of leanTraceText.matchAll(symbolEntryRe)) {
    const [, target, fragment, symsRaw] = match;
    if (/^(?:https?:|mailto:|#)/.test(target) || !target.endsWith('.sol')) continue;
    const fileAbs = resolve(dirname(leanTracePath), target);
    const content = await readFile(fileAbs, 'utf8');
    const anchor = await assertValidLineAnchor('docs/spec/lean-traceability.md', target, fileAbs, fragment, lineCache);
    const scopedContent = anchor ? anchor.lines.slice(anchor.start - 1, anchor.end).join('\n') : content;
    for (const symMatch of symsRaw.matchAll(/`([^`]+)`/g)) {
      const symbol = symMatch[1];
      checkedSolSymbols += 1;
      assert.ok(
        hasExactIdentifier(scopedContent, symbol),
        anchor
          ? `Solidity symbol "${symbol}" cited in lean-traceability.md not found in ${target}#${fragment}`
          : `Solidity symbol "${symbol}" cited in lean-traceability.md not found as exact identifier in ${target}`,
      );
    }
  }
  assert.ok(checkedSolSymbols > 0, 'Expected Solidity symbols to be checked in docs/spec/lean-traceability.md');

  // 3. Every Lean theorem cited in §1.2 / §2.2 / §3.2 (and any companion theorem/lemma tables in those sections)
  //    exists verbatim as a non-private `theorem <name>` in its linked module under formal/lean/AVAFormal/.
  const isTableRow = line => /^\|.*\|[ \t]*$/.test(line.trim());
  const isTableSep = line => /^\|(?:\s*:?-+:?\s*\|)+[ \t]*$/.test(line.trim());

  const sectionChunks = leanTraceText.split(/(?=^## \d+\.)/m).filter(chunk => /^## \d+\./.test(chunk));
  const checkedSections = new Set();
  let totalCitedTheorems = 0;

  for (const chunk of sectionChunks) {
    const secHeader = chunk.match(/^## (\d+)\./);
    if (!secHeader) continue;
    const secNum = secHeader[1];
    const moduleMatch = chunk.match(/\*\*Lean Module\*\*:\s*\[[^\]]+\]\(([^)#\s]+\.lean)\)/);
    if (!moduleMatch) continue;

    checkedSections.add(secNum);
    const moduleRel = moduleMatch[1];
    const moduleAbs = resolve(dirname(leanTracePath), moduleRel);
    assert.equal(existsSync(moduleAbs), true, `Missing Lean module linked from §${secNum}: ${moduleRel}`);
    const moduleSource = await readFile(moduleAbs, 'utf8');
    const { shortNames } = parsePublicLeanTheorems(moduleSource);

    const lines = chunk.split('\n');
    let inTheoremSub = false;
    let sawPrimaryTheoremSub = false;
    let sectionTheoremRows = 0;

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      const subMatch = line.match(/^### (\d+)\.(\d+)\b/);
      if (subMatch) {
        const subIdx = Number(subMatch[2]);
        inTheoremSub = subIdx >= 2;
        if (subIdx === 2) sawPrimaryTheoremSub = true;
        continue;
      }
      if (!inTheoremSub) continue;

      if (isTableRow(line) && i + 1 < lines.length && isTableSep(lines[i + 1])) {
        i += 2;
        while (i < lines.length && isTableRow(lines[i])) {
          const row = lines[i].trim();
          const firstCell = row.split('|')[1] ?? '';
          const cited = [...firstCell.matchAll(/`([^`]+)`/g)].map(m => m[1]);
          assert.ok(cited.length > 0, `Expected at least one theorem name in §${secNum} table row: ${row}`);
          sectionTheoremRows += 1;
          for (const thmName of cited) {
            totalCitedTheorems += 1;
            assert.ok(
              shortNames.has(thmName),
              `Lean theorem "${thmName}" cited in lean-traceability.md §${secNum} not declared as a non-private theorem in ${moduleRel}`,
            );
          }
          i += 1;
        }
        i -= 1;
      }
    }

    assert.equal(sawPrimaryTheoremSub, true, `Expected §${secNum}.2 theorem subsection in docs/spec/lean-traceability.md`);
    assert.ok(sectionTheoremRows > 0, `Expected at least one theorem table row in §${secNum}.2`);
  }

  for (const requiredSec of ['1', '2', '3', '4']) {
    assert.ok(
      checkedSections.has(requiredSec),
      `Expected docs/spec/lean-traceability.md to cover Lean module section §${requiredSec} with a Lean Module link`,
    );
  }
  assert.ok(totalCitedTheorems > 0, 'Expected non-zero Lean theorems cited in docs/spec/lean-traceability.md');

  // 4. Automatic `#guard_msgs` completeness: exact 1-to-1 bijection between ALL non-private `theorem` declarations
  //    across `formal/lean/AVAFormal/*.lean` (excluding `AxiomAudit.lean`), every `#guard_msgs in #print axioms`
  //    lock in `AxiomAudit.lean`, and every bare `^#print axioms` line in `AxiomAudit.lean`.
  const leanDir = resolve(root, 'formal/lean/AVAFormal');
  const leanEntries = (await readdir(leanDir))
    .filter(name => /\.lean$/.test(name) && name !== 'AxiomAudit.lean')
    .sort();
  assert.ok(leanEntries.length >= 4, `Expected at least 4 Lean modules in ${leanDir}`);

  const declaredTheorems = [];
  const declaredSet = new Set();
  for (const fileName of leanEntries) {
    const src = await readFile(resolve(leanDir, fileName), 'utf8');
    const { qualifiedNames } = parsePublicLeanTheorems(src);
    assert.ok(qualifiedNames.length > 0, `Expected at least one public theorem in ${fileName}`);
    for (const fqn of qualifiedNames) {
      assert.equal(declaredSet.has(fqn), false, `Duplicate public theorem declaration: ${fqn}`);
      declaredSet.add(fqn);
      declaredTheorems.push(fqn);
    }
  }

  const auditText = await readFile(resolve(leanDir, 'AxiomAudit.lean'), 'utf8');
  const auditCleaned = stripLeanComments(auditText);

  const guardRe = /#guard_msgs\s+in\s+#print\s+axioms\s+([A-Za-z0-9_.']+)/g;
  const guardTheorems = [];
  const guardSet = new Set();
  for (const match of auditCleaned.matchAll(guardRe)) {
    const fqn = match[1];
    assert.equal(guardSet.has(fqn), false, `Duplicate #guard_msgs lock in AxiomAudit.lean: ${fqn}`);
    guardSet.add(fqn);
    guardTheorems.push(fqn);
  }

  const withoutGuards = auditCleaned.replace(guardRe, '');
  const barePrintTheorems = [];
  const barePrintSet = new Set();
  for (const line of withoutGuards.split('\n')) {
    const bareMatch = line.match(/^[ \t]*#print[ \t]+axioms[ \t]+([A-Za-z0-9_.']+)[ \t]*$/);
    if (!bareMatch) continue;
    const fqn = bareMatch[1];
    assert.equal(barePrintSet.has(fqn), false, `Duplicate bare #print axioms line in AxiomAudit.lean: ${fqn}`);
    barePrintSet.add(fqn);
    barePrintTheorems.push(fqn);
  }

  const sortedDeclared = [...declaredTheorems].sort();
  assert.deepEqual(
    [...guardTheorems].sort(),
    sortedDeclared,
    'AxiomAudit.lean #guard_msgs locks must match all public AVAFormal/*.lean theorems 1-to-1',
  );
  assert.deepEqual(
    [...barePrintTheorems].sort(),
    sortedDeclared,
    'AxiomAudit.lean bare #print axioms lines must match all public AVAFormal/*.lean theorems 1-to-1',
  );
});

test('Markdown #L line anchor validator catches out-of-range, inverted, and malformed anchors without false positives', async () => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-doc-line-anchor-'));
  const sampleFile = resolve(dir, 'sample.sol');
  const lineCache = new Map();
  try {
    await writeFile(sampleFile, 'line1\nline2\nline3\n');

    const single = await assertValidLineAnchor('doc.md', 'sample.sol', sampleFile, 'L1', lineCache);
    assert.deepEqual({ start: single.start, end: single.end }, { start: 1, end: 1 });
    const range = await assertValidLineAnchor('doc.md', 'sample.sol', sampleFile, 'L1-L3', lineCache);
    assert.deepEqual({ start: range.start, end: range.end }, { start: 1, end: 3 });

    // Heading anchors (including ones starting with L2-text) must not trigger false positives.
    assert.equal(await assertValidLineAnchor('doc.md', 'sample.sol', sampleFile, 'overview', lineCache), null);
    assert.equal(await assertValidLineAnchor('doc.md', 'sample.sol', sampleFile, 'L2-execution', lineCache), null);

    for (const bad of ['L0', 'L0-L2', 'L4', 'L2-L4', 'L3-L2']) {
      await assert.rejects(
        assertValidLineAnchor('doc.md', 'sample.sol', sampleFile, bad, lineCache),
        /Out-of-range or inverted line anchor/,
        `Expected #${bad} to fail range check`,
      );
    }
    for (const malformed of ['L1-3', 'L1-L', 'L1-', 'L1-l3']) {
      await assert.rejects(
        assertValidLineAnchor('doc.md', 'sample.sol', sampleFile, malformed, lineCache),
        /Malformed line anchor/,
        `Expected #${malformed} to fail syntax check`,
      );
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
