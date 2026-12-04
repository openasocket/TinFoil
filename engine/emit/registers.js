'use strict';
// Canonical findings.json, CSV-injection-hardened findings.csv, and strictly censored root .tinfoil.json builder.

const {
  checkCrewStoreJson,
  escapeCsvCell,
  normalizeRepoRelPath,
  redactEvidence,
  sanitizeText,
} = require('../../lib/censor');
const { summarizeCounts } = require('../correlate');

const CSV_HEADERS = [
  'ID',
  'Severity',
  'CVSS',
  'Status',
  'Verification',
  'CWE',
  'OWASP',
  'Title',
  'File',
  'Line',
  'Route',
  'Sink',
  'Bridge',
  'Tools',
  'RootFix',
];

function redactCsvText(val) {
  return String(val ?? '')
    .split(/\r?\n/)
    .map((line) => redactEvidence(line).text)
    .join(' ');
}

function emitFindingsCsv(findings = []) {
  const rows = [CSV_HEADERS.join(',')];
  for (const f of findings) {
    const loc = f.location || {};
    const cells = [
      f.id,
      f.severity,
      (f.cvss && f.cvss.score) ?? 0,
      f.status,
      f.verification,
      (f.cwe || []).join('; '),
      (f.owasp || []).join('; '),
      redactCsvText(f.title || ''),
      loc.file || '',
      loc.line || '',
      redactCsvText(loc.route || ''),
      loc.sink || '',
      loc.isBridge ? 'yes' : 'no',
      (f.tools || []).join('; '),
      redactCsvText((f.remediation && f.remediation.rootFix) || ''),
    ].map(escapeCsvCell);
    rows.push(cells.join(','));
  }
  return rows.join('\n') + '\n';
}

function emitFindingsJson({ findings = [], gitStamp = {}, scannersRun = [], notChecked = [], persona = 'pete' }) {
  const { counts, posture } = summarizeCounts(findings);
  return {
    schemaVersion: 1,
    persona: persona === 'petra' ? 'petra' : 'pete',
    auditCommit: gitStamp.gitCommit || '0'.repeat(40),
    auditTree: gitStamp.gitTree || '0'.repeat(40),
    auditDirty: Boolean(gitStamp.gitDirty),
    posture,
    scannersRun: [...new Set(scannersRun.map((s) => sanitizeText(s, 48).toLowerCase()).filter(Boolean))].sort(),
    notChecked: notChecked.map((s) => sanitizeText(s, 160)).filter(Boolean),
    counts,
    findings,
  };
}

// Builds strictly censored Tier 1 `.tinfoil.json` matching NeckBeard/hooks/surface.js & audit-plan.js contract.
function buildCensoredTinfoilStore({
  findings = [],
  gitStamp = {},
  scannersRun = [],
  persona = 'pete',
  outDirRel = 'security-audit',
  hasDastAttestation = false,
  hasAttackSurface = false,
  shared = true,
}) {
  const { counts, posture } = summarizeCounts(findings);
  const safeOut = normalizeRepoRelPath(outDirRel) || 'security-audit';

  const artifacts = {
    sarif: `${safeOut}/findings.sarif`,
    json: `${safeOut}/findings.json`,
    csv: `${safeOut}/findings.csv`,
    threatModel: `${safeOut}/threat-model.md`,
    reportHtml: `${safeOut}/security-report.html`,
    reportPdf: `${safeOut}/security-report.pdf`,
    neckbeardHandoff: `${safeOut}/remediation-handoff.md`,
  };
  if (hasAttackSurface) {
    artifacts.attackSurface = `${safeOut}/attack-surface.json`;
    artifacts.attackGraph = `${safeOut}/attack-graph.mmd`;
  }
  if (hasDastAttestation) {
    artifacts.dastAttestation = `${safeOut}/dast-authorization-attestation.json`;
  }

  const indexFindings = findings.slice(0, 5000).map((f) => {
    const loc = f.location || {};
    const relFile = normalizeRepoRelPath(loc.file || '');
    return {
      id: sanitizeText(f.id, 40),
      cwe: Array.isArray(f.cwe) ? f.cwe.slice(0, 8).map((c) => sanitizeText(c, 32)).filter(Boolean) : [],
      owasp: Array.isArray(f.owasp) ? f.owasp.slice(0, 4).map((o) => sanitizeText(o, 80)).filter(Boolean) : [],
      cvss: Number((f.cvss && f.cvss.score) || 0),
      severity: !f.severity || f.severity === 'info' ? 'low' : f.severity,
      status: f.status || 'open',
      verification: f.verification || 'static-only',
      ...(relFile ? { file: relFile } : {}),
      ...(loc.line > 0 ? { line: Number(loc.line) } : {}),
      sink: sanitizeText(loc.sink || 'app', 40),
      bridge: Boolean(loc.isBridge),
      tools: Array.isArray(f.tools) ? f.tools.slice(0, 8).map((t) => sanitizeText(t, 48).toLowerCase()).filter(Boolean) : [],
      artifactRef: artifacts.sarif,
    };
  });

  const store = {
    schemaVersion: 1,
    shared: Boolean(shared),
    persona: persona === 'petra' ? 'petra' : 'pete',
    auditCommit: gitStamp.gitCommit || '0'.repeat(40),
    auditTree: gitStamp.gitTree || '0'.repeat(40),
    auditDirty: Boolean(gitStamp.gitDirty),
    posture,
    scannersRun: [...new Set(scannersRun.map((s) => sanitizeText(s, 48).toLowerCase()).filter(Boolean))].sort(),
    counts: {
      critical: counts.critical,
      high: counts.high,
      medium: counts.medium,
      low: counts.low,
      dastVerified: counts.dastVerified,
      sastVerified: counts.sastVerified,
      staticOnly: counts.staticOnly,
      waived: counts.waived,
    },
    artifacts,
    findings: indexFindings,
  };

  const violation = checkCrewStoreJson(store);
  if (violation) {
    throw new Error(`Refusing to emit uncensored .tinfoil.json: ${violation}`);
  }
  return store;
}

module.exports = {
  CSV_HEADERS,
  emitFindingsCsv,
  emitFindingsJson,
  buildCensoredTinfoilStore,
};
