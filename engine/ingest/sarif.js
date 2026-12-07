'use strict';
// Layer 1: Hardened Universal SARIF 2.1.0 Core Ingester (engine/ingest/sarif.js).
// Supports Semgrep, CodeQL, Trivy, Grype, OSV-Scanner, Gitleaks, Bandit, gosec,
// Checkov, tfsec, Hadolint, KICS, Nuclei SARIF, OWASP ZAP SARIF, ESLint SARIF, etc.

const {
  MAX_FINDINGS,
  buildCanonicalFinding,
  normalizeAdvisoryIds,
  normalizeCweList,
  normalizeIngestFilePath,
  normalizePackageName,
  parseBoundedJson,
  parsePurlPackageName,
  readBoundedIngestText,
} = require('./common');
const { sanitizeText } = require('../../lib/censor');

const DAST_TOOL_HINTS = /\b(zap|nuclei|burp|schemathesis|dalfox|sqlmap|wapiti|nikto|dast)\b/i;
const SARIF_PURL_RE = /\bpkg:[a-z0-9+.-]+\/[^\s"'<>)]+/i;
const SARIF_PKG_LABEL_RE = /(?:^|[\s(,;])(?:affected\s+|vulnerable\s+)?(?:package|dependency|crate)\s*[:=]\s*["'`]?([A-Za-z0-9@][A-Za-z0-9@._/:+-]{0,119})["'`]?/i;
const SARIF_PKG_QUOTED_RE = /\b(?:package|dependency|crate)\s+["'`]([A-Za-z0-9@][A-Za-z0-9@._/:+-]{0,119})["'`]/i;
const SARIF_PKG_AT_VER_RE = /\b(?:package|dependency|crate)\s+([A-Za-z0-9@][A-Za-z0-9@._/:+-]{0,119}@v?\d[A-Za-z0-9._+-]*)/i;

function extractAdvisoriesFromBag(bag) {
  if (!bag || typeof bag !== 'object') return [];
  const raw = [];
  for (const key of ['advisories', 'aliases', 'cve', 'cves', 'vulnerabilityId', 'id', 'tags', 'references', 'urls']) {
    if (bag[key] !== undefined && bag[key] !== null) raw.push(bag[key]);
  }
  return normalizeAdvisoryIds(raw);
}

function extractPackageNameFromBag(bag) {
  if (!bag || typeof bag !== 'object') return '';
  for (const key of ['packageName', 'pkgName', 'PkgName', 'package', 'dependency', 'component', 'artifactName', 'crate', 'module', 'purl', 'packageUrl', 'PURL']) {
    const val = bag[key];
    if (typeof val === 'string') {
      const norm = normalizePackageName(val);
      if (norm) return norm;
    } else if (val && typeof val === 'object') {
      const nested = normalizePackageName(val.name || val.purl || val.packageName || '');
      if (nested) return nested;
    }
  }
  if (Array.isArray(bag.tags)) {
    for (const tag of bag.tags) {
      if (typeof tag !== 'string') continue;
      const trimmed = tag.trim();
      if (/^pkg:[a-z0-9+.-]+\//i.test(trimmed)) {
        const fromPurl = parsePurlPackageName(trimmed);
        if (fromPurl) return fromPurl;
      }
      const m = trimmed.match(/^(?:package|pkg|dependency|crate|module)\s*[:=]\s*(.+)$/i);
      if (m) {
        const norm = normalizePackageName(m[1]);
        if (norm) return norm;
      }
    }
  }
  return '';
}

function extractPackageNameFromLocations(locations) {
  if (!Array.isArray(locations)) return '';
  for (const loc of locations) {
    if (!loc || typeof loc !== 'object') continue;
    const logicals = Array.isArray(loc.logicalLocations) ? loc.logicalLocations : [];
    for (const ll of logicals) {
      if (!ll || typeof ll !== 'object') continue;
      const kind = String(ll.kind || '').trim().toLowerCase();
      const fqn = typeof ll.fullyQualifiedName === 'string' ? ll.fullyQualifiedName.trim() : '';
      const name = typeof ll.name === 'string' ? ll.name.trim() : '';
      if (/^pkg:[a-z0-9+.-]+\//i.test(fqn)) {
        const norm = parsePurlPackageName(fqn);
        if (norm) return norm;
      }
      if (/^pkg:[a-z0-9+.-]+\//i.test(name)) {
        const norm = parsePurlPackageName(name);
        if (norm) return norm;
      }
      if (kind === 'package' || kind === 'dependency' || kind === 'library' || kind === 'component' || kind === 'crate') {
        const norm = normalizePackageName(name || fqn);
        if (norm) return norm;
      }
    }
  }
  return '';
}

function extractPackageNameFromText(...texts) {
  for (const raw of texts) {
    if (typeof raw !== 'string' || !raw) continue;
    const purlMatch = raw.match(SARIF_PURL_RE);
    if (purlMatch) {
      const norm = parsePurlPackageName(purlMatch[0]);
      if (norm) return norm;
    }
    for (const re of [SARIF_PKG_LABEL_RE, SARIF_PKG_QUOTED_RE, SARIF_PKG_AT_VER_RE]) {
      const m = raw.match(re);
      if (m && m[1]) {
        const norm = normalizePackageName(m[1].replace(/(?<![.,;:])[.,;:]+$/, ''));
        if (norm) return norm;
      }
    }
  }
  return '';
}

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

function normalizeSarifUri(rawUri, repoRoot = null, originalUriBaseIds = null, uriBaseId = '') {
  let s = String(rawUri || '').trim();
  if (!s) return { file: '', route: '' };
  if (/^https?:\/\//i.test(s)) return { file: '', route: s };
  // Try normalizing directly (handles relative paths, file:// URIs, and absolute paths contained in repoRoot)
  const direct = normalizeIngestFilePath(s, repoRoot);
  if (direct) return { file: direct, route: '' };
  // If SARIF specifies a uriBaseId (e.g. %SRCROOT%) and rawUri was relative/unrecognized, resolve against base URI
  if (uriBaseId && originalUriBaseIds && typeof originalUriBaseIds === 'object') {
    const baseEntry = originalUriBaseIds[uriBaseId];
    const baseUri = baseEntry && typeof baseEntry.uri === 'string' ? baseEntry.uri.trim() : '';
    if (baseUri && !/^https?:\/\//i.test(baseUri)) {
      const joined = `${baseUri.replace(/(?<!\/)\/+$/, '')}/${s.replace(/^\/+/, '')}`;
      const fromBase = normalizeIngestFilePath(joined, repoRoot);
      if (fromBase) return { file: fromBase, route: '' };
    }
  }
  return { file: '', route: '' };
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
      const uriInfo = normalizeSarifUri(
        artLoc.uri || '',
        options.repoRoot || null,
        run.originalUriBaseIds || null,
        artLoc.uriBaseId || ''
      );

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

      const advisories = normalizeAdvisoryIds([
        ruleId,
        rule.id,
        rule.name,
        extractAdvisoriesFromBag(resProps),
        extractAdvisoriesFromBag(ruleProps),
        res.message && res.message.text,
        res.message && res.message.markdown,
        rule.shortDescription && rule.shortDescription.text,
        rule.fullDescription && rule.fullDescription.text,
        rule.help && rule.help.text,
        rule.helpUri,
      ]);

      const packageName =
        extractPackageNameFromBag(resProps) ||
        extractPackageNameFromBag(ruleProps) ||
        extractPackageNameFromLocations(res.locations) ||
        extractPackageNameFromText(
          res.message && res.message.text,
          res.message && res.message.markdown,
          rule.shortDescription && rule.shortDescription.text,
          rule.fullDescription && rule.fullDescription.text,
          rule.help && rule.help.text
        );

      findings.push(buildCanonicalFinding({
        title,
        cwe,
        advisories,
        packageName,
        repoRoot: options.repoRoot || null,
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
