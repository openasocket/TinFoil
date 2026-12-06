'use strict';
// NeckBeard-compatible Remediation Handoff Emitter & Censored RainMaker Inbox Appender (engine/emit/handoff.js).

const path = require('path');
const { appendNoFollow, resolveContainedPath } = require('../../lib/fs-safe');
const { checkCrewStoreJson, redactEvidence, sanitizeText } = require('../../lib/censor');

const MAX_INBOX_LINE_BYTES = 4096;

function formatHandoffItem(f, num, sarifRel) {
  const loc = f.location || {};
  const locStr = loc.file
    ? `${loc.file}${loc.line ? `:${loc.line}` : ''}`
    : (loc.route ? `${loc.method || 'HTTP'} ${loc.route}` : 'unknown');
  const cweTag = (f.cwe && f.cwe[0]) ? ` · \`${f.cwe[0]}\`` : '';
  const cvssTag = ` · \`CVSS ${(f.cvss && f.cvss.score) ?? 0}\``;
  const bridgeNote = loc.isBridge
    ? ` on an \`${(f.remediation && f.remediation.neckbeardBoundary) || `[ext]->[int:${loc.sink || 'app'}]`}\` bridge`
    : '';
  const safeTitle = redactEvidence(f.title || 'Security finding').text;
  const cleanSummary = sanitizeText(redactEvidence((f.evidence && f.evidence.summary) || safeTitle).text, 280);
  const fixText = sanitizeText(
    redactEvidence(
      (f.remediation && f.remediation.rootFix) ||
        'Apply strict server-side input validation, authorization, and parameterized APIs at the boundary.'
    ).text,
    280
  );
  const testHint = (f.remediation && f.remediation.hostileTestHint)
    ? ` Add hostile unit test: ${sanitizeText(redactEvidence(f.remediation.hostileTestHint).text, 180)}.`
    : '';
  const skipRisk = f.severity === 'critical'
    ? 'Direct high-impact exploitability (arbitrary data access, RCE, or full auth bypass).'
    : (f.severity === 'high'
      ? 'Exploitable security boundary failure under adversarial input.'
      : 'Defense-in-depth weakness that increases blast radius if chained.');
  const toolList = (Array.isArray(f.tools) && f.tools.length ? f.tools : ['scanner']).join(' + ');
  const verVerb = (f.verification === 'dast-confirmed' || f.verification === 'sast-confirmed' || f.verification === 'test-confirmed')
    ? 'Confirmed via'
    : 'Flagged (static-only) via';

  return [
    `${num}. ${sanitizeText(safeTitle, 140)} (\`${f.id}\`${cweTag}${cvssTag} · \`${f.verification || 'static-only'}\`)`,
    `- Location: \`${locStr}\``,
    `- **What this is:** ${sanitizeText(safeTitle, 160)}${bridgeNote}.`,
    `- **Problem:** ${verVerb} ${toolList} (${cleanSummary}; see \`${sarifRel}\`).`,
    `- **Fix:** ${fixText}${testHint}`,
    `- **If we skip it:** ${skipRisk}`,
    '',
  ].join('\n');
}

function emitNeckbeardHandoffMarkdown({
  findings = [],
  gitStamp = {},
  sarifRel = 'security-audit/findings.sarif',
  notChecked = [],
  customConfigs = null,
}) {
  const openFindings = findings.filter((f) => f.status === 'open' || f.status === 'in-remediation');
  const mustFix = openFindings.filter((f) => f.severity === 'critical' || f.severity === 'high');
  const shouldFix = openFindings.filter((f) => f.severity === 'medium' || f.severity === 'low');

  const lines = [
    'Audit mode: complete (TinFoil Formal Security Handoff)',
    `Audit commit: ${gitStamp.gitCommit || '0'.repeat(40)}`,
    `Audit tree: ${gitStamp.gitTree || '0'.repeat(40)}`,
    `Audit dirty: ${gitStamp.gitDirty ? 'yes' : 'no'}`,
    '',
    '## Must fix',
    '',
  ];

  if (mustFix.length === 0) {
    lines.push('_No open critical or high security findings._', '');
  } else {
    mustFix.forEach((f, idx) => lines.push(formatHandoffItem(f, idx + 1, sarifRel)));
  }

  lines.push('## Should fix', '');
  if (shouldFix.length === 0) {
    lines.push('_No open medium or low security findings._', '');
  } else {
    shouldFix.forEach((f, idx) => lines.push(formatHandoffItem(f, idx + 1, sarifRel)));
  }

  lines.push('## Coverage & Verification Loop', '');
  lines.push(`- **Not checked:** ${notChecked.length ? notChecked.join('; ') : 'None'}`);
  const customList = (customConfigs && Array.isArray(customConfigs.configs)) ? customConfigs.configs : [];
  if (customList.length > 0) {
    lines.push(`- **Custom scanner configs & modules (${customList.length}):** Copies saved in \`${customConfigs.outDir || 'security-audit/custom-configs'}\` (see \`${customConfigs.readmeRel || 'security-audit/custom-configs/README.md'}\`): ${customList.slice(0, 8).map((c) => `\`${c.relPath}\``).join(', ')}${customList.length > 8 ? ` (+${customList.length - 8} more)` : ''}`);
  }
  lines.push('- **Close-the-loop:** After applying minimal root fixes + hostile tests, run `/neckbeard-rerun security-audit/remediation-handoff.md` followed by `/tinfoil-reverify` to mark findings `verified-fixed`.');
  lines.push('');

  return lines.join('\n');
}

// Appends strictly censored, <4096B, LF-only proposals matching Crew's crates/crew-core/src/inbox.rs InboxItem schema.
function appendRainmakerSecurityProposals(repoRoot, findings = [], { persona = 'pete' } = {}) {
  const criticalOrHigh = findings.filter(
    (f) => (f.status === 'open' || f.status === 'in-remediation') && (f.severity === 'critical' || f.severity === 'high')
  );
  if (criticalOrHigh.length === 0) return { appended: 0 };

  const target = resolveContainedPath(repoRoot, '.rainmaker-inbox.jsonl', 'RainMaker inbox');
  const personaName = persona === 'petra' ? 'Paranoid Petra' : 'Paranoid Pete';
  let appended = 0;

  for (const f of criticalOrHigh.slice(0, 20)) {
    const isCritical = f.severity === 'critical';
    const isVerified = f.verification === 'dast-confirmed' || f.verification === 'test-confirmed';
    const idSlug = sanitizeText(f.id || 'TF-000', 32).toLowerCase().replace(/[^a-z0-9-]/g, '-');
    const fpShort = String(f.fingerprint || '').slice(0, 8) || '00000000';
    const boundaryTag = sanitizeText(
      (f.remediation && f.remediation.neckbeardBoundary) ||
        (f.location && f.location.isBridge ? `[ext]->[int:${f.location.sink || 'app'}]` : (f.location && f.location.sink) || 'security-boundary'),
      120
    );
    const fileNote = f.location && f.location.file ? ` (${f.location.file})` : '';
    const cweNote = Array.isArray(f.cwe) && f.cwe[0] ? `[${f.cwe[0]}] ` : '';

    const record = {
      id: `tinfoil-${idSlug}-${fpShort}`,
      timestampIso: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      from: 'tinfoil',
      persona: personaName,
      kind: isCritical || isVerified ? 'safe-gate-breach' : 'security-gate',
      boundary: boundaryTag,
      userImpact: isCritical ? 10 : 8,
      urgency: isCritical || isVerified ? 10 : 8,
      effortHours: 2,
      newBoundaryBridges: f.location && f.location.isBridge ? 1 : 0,
      safeGateBreach: true,
      summary: sanitizeText(redactEvidence(`${cweNote}${f.title}${fileNote} [${f.verification}]`).text, 180),
      status: 'pending',
    };

    const violation = checkCrewStoreJson(record);
    if (violation) {
      throw new Error(`Refusing uncensored .rainmaker-inbox.jsonl proposal: ${violation}`);
    }
    const line = JSON.stringify(record).replace(/\r/g, '') + '\n';
    if (Buffer.byteLength(line, 'utf8') >= MAX_INBOX_LINE_BYTES) {
      throw new Error(`RainMaker inbox line exceeds < ${MAX_INBOX_LINE_BYTES}B limit`);
    }
    appendNoFollow(target.absPath, line, 'RainMaker inbox', 0o644, target.root);
    appended += 1;
  }

  return { appended, inboxPath: target.absPath };
}

module.exports = {
  MAX_INBOX_LINE_BYTES,
  emitNeckbeardHandoffMarkdown,
  appendRainmakerSecurityProposals,
};
