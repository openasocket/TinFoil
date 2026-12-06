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
  'Priority',
  'EPSS',
  'KEV',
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

const VALID_VEX_STATUSES = new Set(['affected', 'under_investigation', 'not_affected']);
const VALID_PRIORITY_BASES = new Set(['epss-kev-reachability', 'cvss-reachability-fallback']);

function normalizeExploitPriority(finding) {
  const ep = finding && finding.exploitPriority && typeof finding.exploitPriority === 'object'
    ? finding.exploitPriority
    : null;
  const rawCvss = finding && finding.cvss && typeof finding.cvss.score === 'number' && Number.isFinite(finding.cvss.score)
    ? Math.max(0, Math.min(10, finding.cvss.score))
    : 0;
  const reachFactor = (ep && typeof ep.reachabilityFactor === 'number' && Number.isFinite(ep.reachabilityFactor))
    ? Math.max(0, Math.min(1, Math.round(ep.reachabilityFactor * 100) / 100))
    : (finding && finding.reachability && typeof finding.reachability.reachabilityFactor === 'number' && Number.isFinite(finding.reachability.reachabilityFactor)
      ? Math.max(0, Math.min(1, Math.round(finding.reachability.reachabilityFactor * 100) / 100))
      : 0.5);
  const score = (ep && typeof ep.score === 'number' && Number.isFinite(ep.score))
    ? Math.max(0, Math.min(100, Math.round(ep.score * 10) / 10))
    : Math.max(0, Math.min(100, Math.round((rawCvss * 10 * reachFactor) * 10) / 10));
  const epss = (ep && typeof ep.epss === 'number' && Number.isFinite(ep.epss))
    ? Math.max(0, Math.min(1, Math.round(ep.epss * 100000) / 100000))
    : null;
  const kev = Boolean(ep && ep.kev);
  const vexRaw = ep && typeof ep.vexStatus === 'string' ? ep.vexStatus.trim() : '';
  const vexStatus = VALID_VEX_STATUSES.has(vexRaw)
    ? vexRaw
    : (finding && finding.reachability && typeof finding.reachability.vexStatus === 'string' && VALID_VEX_STATUSES.has(finding.reachability.vexStatus.trim())
      ? finding.reachability.vexStatus.trim()
      : 'under_investigation');
  const basisRaw = ep && typeof ep.basis === 'string' ? ep.basis.trim() : '';
  const basis = VALID_PRIORITY_BASES.has(basisRaw)
    ? basisRaw
    : ((kev || epss !== null) ? 'epss-kev-reachability' : 'cvss-reachability-fallback');
  const kevDueDate = ep && typeof ep.kevDueDate === 'string' ? sanitizeText(ep.kevDueDate, 32) : '';
  const capec = (ep && Array.isArray(ep.capec))
    ? [...new Set(ep.capec.map((c) => sanitizeText(c, 32)).filter(Boolean))].sort()
    : [];
  const osvMatched = Boolean(ep && ep.osvMatched);

  return {
    score,
    epss,
    kev,
    ...(kevDueDate ? { kevDueDate } : {}),
    reachabilityFactor: reachFactor,
    ...(capec.length > 0 ? { capec } : {}),
    ...(osvMatched ? { osvMatched: true } : {}),
    vexStatus,
    basis,
  };
}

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
    const ep = normalizeExploitPriority(f);
    const cells = [
      f.id,
      f.severity,
      (f.cvss && f.cvss.score) ?? 0,
      ep.score,
      ep.epss !== null ? ep.epss : '',
      ep.kev ? 'yes' : 'no',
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

function emitFindingsJson({ findings = [], gitStamp = {}, scannersRun = [], notChecked = [], persona = 'pete', customConfigs = null }) {
  const { counts, posture } = summarizeCounts(findings);
  const customList = (customConfigs && Array.isArray(customConfigs.configs))
    ? customConfigs.configs.map((c) => ({
      toolId: sanitizeText(c.toolId, 48),
      kind: sanitizeText(c.kind, 32),
      relPath: normalizeRepoRelPath(c.relPath || ''),
      sha256: sanitizeText(c.sha256, 64),
      rationale: sanitizeText(redactEvidence(c.rationale || '').text, 240),
    }))
    : [];
  const normalizedFindings = findings.map((f) => ({
    ...f,
    exploitPriority: normalizeExploitPriority(f),
  }));
  return {
    schemaVersion: 1,
    persona: persona === 'petra' ? 'petra' : 'pete',
    auditCommit: gitStamp.gitCommit || '0'.repeat(40),
    auditTree: gitStamp.gitTree || '0'.repeat(40),
    auditDirty: Boolean(gitStamp.gitDirty),
    posture,
    scannersRun: [...new Set(scannersRun.map((s) => sanitizeText(s, 48).toLowerCase()).filter(Boolean))].sort(),
    notChecked: notChecked.map((s) => sanitizeText(s, 160)).filter(Boolean),
    ...(customList.length > 0 ? { customConfigs: customList } : {}),
    counts,
    findings: normalizedFindings,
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
  hasCustomConfigs = false,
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
  if (hasCustomConfigs) {
    artifacts.customConfigs = `${safeOut}/custom-configs/manifest.json`;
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
  normalizeExploitPriority,
  emitFindingsCsv,
  emitFindingsJson,
  buildCensoredTinfoilStore,
};
