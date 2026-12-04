'use strict';
// Layer 1: Hardened Universal SARIF 2.1.0 Core Ingester (engine/ingest/sarif.js).
// Supports Semgrep, CodeQL, Trivy, Grype, OSV-Scanner, Gitleaks, Bandit, gosec,
// Checkov, tfsec, Hadolint, KICS, Nuclei SARIF, OWASP ZAP SARIF, ESLint SARIF, etc.

const {
  MAX_FINDINGS,
  buildCanonicalFinding,
  normalizeCweList,
  parseBoundedJson,
  readBoundedIngestText,
} = require('./common');
const { sanitizeText } = require('../../lib/censor');

const DAST_TOOL_HINTS = /\b(zap|nuclei|burp|schemathesis|dalfox|sqlmap|wapiti|nikto|dast)\b/i;

function extractCwesFromBag(bag) {
  if (!bag || typeof bag !== 'object') return [];
  const raw = [];
  if (bag.cwe) raw.push(...(Array.isArray(bag.cwe) ? bag.cwe : [bag.cwe]));
  if (bag.cweid) raw.push(bag.cweid);
  if (Array.isArray(bag.tags)) {
    for (const tag of bag.tags) {
      if (/cwe[-_:\s]?\d+/i.test(String(tag))) raw.push(String(tag));
    }
  }
  return normalizeCweList(raw);
}

function extractCvssScore(bag) {
  if (!bag || typeof bag !== 'object') return null;
  const candidates = [bag['security-severity'], bag.cvssScore, bag.cvss, bag.score];
  for (const c of candidates) {
    if (c === undefined || c === null || String(c).trim() === '') continue;
    const n = Number(c);
    if (Number.isFinite(n) && n >= 0 && n <= 10) return n;
  }
  return null;
}

function normalizeSarifUri(rawUri) {
  let s = String(rawUri || '').trim();
  if (!s) return { file: '', route: '' };
  if (/^https?:\/\//i.test(s)) return { file: '', route: s };
  if (s.startsWith('file://')) {
    // Strip file:// URI only if relative; never preserve absolute local paths
    return { file: '', route: '' };
  }
  return { file: s.replace(/^\.\//, ''), route: '' };
}

function ingestSarifText(rawText, options = {}) {
  const doc = parseBoundedJson(rawText, 'SARIF 2.1.0 report');
  if (!doc || typeof doc !== 'object' || !Array.isArray(doc.runs)) {
    throw new Error('Invalid SARIF 2.1.0 document: missing runs[] array');
  }

  const findings = [];
  const toolsSeen = new Set();

  for (const run of doc.runs) {
    if (!run || typeof run !== 'object') continue;
    const driver = (run.tool && run.tool.driver) || {};
    const toolName = sanitizeText(driver.name || options.toolName || 'sarif', 48).toLowerCase() || 'sarif';
    toolsSeen.add(toolName);

    const rulesById = new Map();
    if (Array.isArray(driver.rules)) {
      for (const r of driver.rules) {
        if (r && r.id) rulesById.set(String(r.id), r);
      }
    }

    const results = Array.isArray(run.results) ? run.results : [];
    for (const res of results) {
      if (findings.length >= MAX_FINDINGS) break;
      if (!res || typeof res !== 'object') continue;

      const ruleId = String(res.ruleId || '');
      const rule = rulesById.get(ruleId) ||
        (Number.isInteger(res.ruleIndex) && Array.isArray(driver.rules) ? driver.rules[res.ruleIndex] : null) ||
        {};
      const ruleProps = (rule.properties && typeof rule.properties === 'object') ? rule.properties : {};
      const resProps = (res.properties && typeof res.properties === 'object') ? res.properties : {};

      const cwe = normalizeCweList([
        ...extractCwesFromBag(resProps),
        ...extractCwesFromBag(ruleProps),
        ruleId,
      ]);

      const cvssScore = extractCvssScore(resProps) ?? extractCvssScore(ruleProps);
      const explicitLevel = resProps.severity || ruleProps.severity || res.level || (rule.defaultConfiguration && rule.defaultConfiguration.level) || '';
      const rawLevel = explicitLevel || (cvssScore !== null ? '' : 'warning');

      const loc0 = Array.isArray(res.locations) && res.locations[0] ? res.locations[0] : {};
      const phys = loc0.physicalLocation || {};
      const artLoc = phys.artifactLocation || {};
      const region = phys.region || {};
      const uriInfo = normalizeSarifUri(artLoc.uri || '');

      const isDastTool = DAST_TOOL_HINTS.test(toolName) || Boolean(uriInfo.route);
      const explicitVer = resProps.verification || (isDastTool ? 'dast-confirmed' : 'static-only');

      const title =
        (rule.shortDescription && rule.shortDescription.text) ||
        (res.message && res.message.text) ||
        ruleId ||
        `${toolName} finding`;

      const summary =
        (res.message && res.message.text) ||
        (rule.fullDescription && rule.fullDescription.text) ||
        title;

      findings.push(buildCanonicalFinding({
        title,
        cwe,
        cvssScore,
        severity: rawLevel,
        verification: explicitVer,
        location: {
          file: uriInfo.file,
          line: Number(region.startLine) || 0,
          endLine: Number(region.endLine) || Number(region.startLine) || 0,
          route: uriInfo.route || resProps.route || '',
          method: resProps.method || '',
          param: resProps.param || '',
          sink: resProps.sink || '',
        },
        tools: [toolName],
        evidence: {
          summary,
          rawRef: options.rawRef || '',
        },
        remediation: {
          rootFix: (rule.help && rule.help.text) || resProps.remediation || '',
        },
      }));
    }
  }

  return {
    format: 'sarif',
    tools: [...toolsSeen],
    findings,
  };
}

function ingestSarifFile(filePath, options = {}) {
  const raw = readBoundedIngestText(filePath, 'SARIF 2.1.0 report', options.stopDir || null);
  return ingestSarifText(raw, options);
}

module.exports = {
  ingestSarifText,
  ingestSarifFile,
};
