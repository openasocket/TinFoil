'use strict';
// Canonical Finding Schema builder, bounded ingestion guards, and XXE-safe XML utilities.

const crypto = require('crypto');
const { assertJsonDepth, readRegularFileBounded } = require('../../lib/fs-safe');
const { normalizeRepoRelPath, redactEvidence, sanitizeText } = require('../../lib/censor');

const MAX_INGEST_BYTES = 32 * 1024 * 1024; // 32 MiB
const MAX_FINDINGS = 5000;
const MAX_JSON_DEPTH = 32;

const SEVERITY_ORDER = Object.freeze({
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
});

const VERIFICATION_ORDER = Object.freeze({
  'dast-confirmed': 5,
  'test-confirmed': 4,
  'sast-confirmed': 3,
  'static-only': 2,
  unconfirmed: 1,
});

const VALID_STATUSES = new Set([
  'open',
  'in-remediation',
  'verified-fixed',
  'waived',
  'false-positive',
]);

const CWE_RE = /^CWE-(\d{1,5})$/i;

function normalizeSeverity(raw, cvssScore = null) {
  const s = String(raw || '').trim().toLowerCase();
  if (s === 'critical' || s === 'crit' || s === '4') return 'critical';
  // SARIF uses coarse level="error" for both Critical and High; let CVSS >= 9.0 promote it to critical.
  if (s === 'error' && typeof cvssScore === 'number' && Number.isFinite(cvssScore) && cvssScore >= 9.0) {
    return 'critical';
  }
  if (s === 'high' || s === 'error' || s === '3') return 'high';
  if (s === 'medium' || s === 'moderate' || s === 'warning' || s === 'warn' || s === '2') {
    if (s === 'warning' && typeof cvssScore === 'number' && Number.isFinite(cvssScore) && cvssScore >= 7.0) {
      return cvssScore >= 9.0 ? 'critical' : 'high';
    }
    return 'medium';
  }
  if (s === 'low' || s === '1') return 'low';
  if (s === 'info' || s === 'informational' || s === 'note' || s === 'none' || s === '0') return 'info';
  if (typeof cvssScore === 'number' && Number.isFinite(cvssScore)) {
    if (cvssScore >= 9.0) return 'critical';
    if (cvssScore >= 7.0) return 'high';
    if (cvssScore >= 4.0) return 'medium';
    if (cvssScore > 0) return 'low';
  }
  return 'medium';
}

function defaultCvssForSeverity(sev) {
  switch (sev) {
    case 'critical': return 9.1;
    case 'high': return 7.5;
    case 'medium': return 5.3;
    case 'low': return 3.1;
    default: return 0.0;
  }
}

function normalizeCweList(rawList) {
  const arr = Array.isArray(rawList) ? rawList : (rawList ? [rawList] : []);
  const out = [];
  const seen = new Set();
  for (const item of arr) {
    const s = String(item || '').trim().toUpperCase();
    let norm = '';
    const m = s.match(/CWE[-_:\s]?(\d{1,5})/);
    if (m) norm = `CWE-${Number(m[1])}`;
    else if (/^\d{1,5}$/.test(s) && Number(s) > 0) norm = `CWE-${Number(s)}`;
    if (norm && CWE_RE.test(norm) && !seen.has(norm)) {
      seen.add(norm);
      out.push(norm);
    }
  }
  return out;
}

function inferOwaspFromCwe(cweList = []) {
  const map = {
    'CWE-89': 'A03:2021-Injection',
    'CWE-78': 'A03:2021-Injection',
    'CWE-79': 'A03:2021-Injection',
    'CWE-94': 'A03:2021-Injection',
    'CWE-22': 'A01:2021-Broken-Access-Control',
    'CWE-639': 'A01:2021-Broken-Access-Control',
    'CWE-862': 'A01:2021-Broken-Access-Control',
    'CWE-863': 'A01:2021-Broken-Access-Control',
    'CWE-287': 'A07:2021-Identification-and-Authentication-Failures',
    'CWE-798': 'A07:2021-Identification-and-Authentication-Failures',
    'CWE-327': 'A02:2021-Cryptographic-Failures',
    'CWE-328': 'A02:2021-Cryptographic-Failures',
    'CWE-918': 'A10:2021-Server-Side-Request-Forgery',
    'CWE-502': 'A08:2021-Software-and-Data-Integrity-Failures',
    'CWE-611': 'A05:2021-Security-Misconfiguration',
    'CWE-16': 'A05:2021-Security-Misconfiguration',
    'CWE-1104': 'A06:2021-Vulnerable-and-Outdated-Components',
  };
  const out = [];
  for (const c of cweList) {
    const tag = map[c];
    if (tag && !out.includes(tag)) out.push(tag);
  }
  return out;
}

function inferSinkFromCwe(cweList = [], fallback = '') {
  if (fallback) return sanitizeText(fallback, 40).toLowerCase();
  const c = cweList[0] || '';
  if (c === 'CWE-89') return 'sql';
  if (c === 'CWE-78' || c === 'CWE-94') return 'proc';
  if (c === 'CWE-22') return 'fs';
  if (c === 'CWE-502') return 'serde';
  if (c === 'CWE-918') return 'http-out';
  if (c === 'CWE-79') return 'dom';
  if (c === 'CWE-287' || c === 'CWE-639' || c === 'CWE-862' || c === 'CWE-863') return 'auth';
  if (c === 'CWE-327' || c === 'CWE-328') return 'crypto';
  if (c === 'CWE-798') return 'env';
  return 'app';
}

function normalizeRoutePath(rawUrlOrPath) {
  const s = String(rawUrlOrPath || '').trim();
  if (!s) return '';
  try {
    if (/^https?:\/\//i.test(s)) {
      const u = new URL(s);
      return sanitizeText(u.pathname || '/', 200);
    }
  } catch { /* fall through */ }
  const clean = sanitizeText(s, 200);
  return clean.startsWith('/') ? clean : '';
}

function computeFindingFingerprint({ file, route, cwe, sink, param, title }) {
  const target = file || route || sanitizeText(title, 80).toLowerCase();
  const cweFamily = (Array.isArray(cwe) && cwe[0]) ? cwe[0] : 'CWE-0';
  const sinkOrParam = sanitizeText(sink || param || 'general', 64).toLowerCase();
  return crypto
    .createHash('sha256')
    .update(`${target}|${cweFamily}|${sinkOrParam}`, 'utf8')
    .digest('hex');
}

function buildCanonicalFinding(raw = {}) {
  const cwe = normalizeCweList(raw.cwe);
  const owaspRaw = Array.isArray(raw.owasp) ? raw.owasp.map((x) => sanitizeText(x, 80)).filter(Boolean) : [];
  const owasp = owaspRaw.length ? owaspRaw : inferOwaspFromCwe(cwe);

  const scoreRaw = raw.cvss && typeof raw.cvss === 'object' ? Number(raw.cvss.score) : Number(raw.cvssScore);
  const severity = normalizeSeverity(raw.severity, Number.isFinite(scoreRaw) ? scoreRaw : null);
  const score = Number.isFinite(scoreRaw) && scoreRaw >= 0 && scoreRaw <= 10
    ? Math.round(scoreRaw * 10) / 10
    : defaultCvssForSeverity(severity);

  const loc = raw.location && typeof raw.location === 'object' ? raw.location : {};
  const file = normalizeRepoRelPath(loc.file || raw.file || '');
  const line = Math.max(0, Math.floor(Number(loc.line ?? raw.line) || 0));
  const endLine = Math.max(line, Math.floor(Number(loc.endLine ?? raw.endLine) || line));
  const route = normalizeRoutePath(loc.route || raw.route || raw.url || '');
  const method = sanitizeText(loc.method || raw.method || '', 16).toUpperCase();
  const param = sanitizeText(loc.param || raw.param || '', 80);
  const sink = inferSinkFromCwe(cwe, loc.sink || raw.sink || '');
  const isBridge = Boolean(loc.isBridge || raw.bridge);

  const title = sanitizeText(raw.title || raw.ruleId || 'Security finding', 160) || 'Security finding';
  const toolsArr = Array.isArray(raw.tools) ? raw.tools : (raw.tool ? [raw.tool] : ['unknown']);
  const tools = [...new Set(toolsArr.map((t) => sanitizeText(t, 48).toLowerCase()).filter(Boolean))].sort();

  const verRaw = String(raw.verification || 'static-only').trim().toLowerCase();
  const verification = Object.prototype.hasOwnProperty.call(VERIFICATION_ORDER, verRaw) ? verRaw : 'static-only';

  const statusRaw = String(raw.status || 'open').trim().toLowerCase();
  const status = VALID_STATUSES.has(statusRaw) ? statusRaw : 'open';

  const rawSummary = (raw.evidence && raw.evidence.summary) || raw.summary || raw.message || '';
  const redacted = redactEvidence(rawSummary);
  const rawRef = normalizeRepoRelPath((raw.evidence && raw.evidence.rawRef) || raw.rawRef || '');

  const fingerprint = raw.fingerprint && /^[0-9a-f]{64}$/.test(raw.fingerprint)
    ? raw.fingerprint
    : computeFindingFingerprint({ file, route, cwe, sink, param, title });

  const finding = {
    id: sanitizeText(raw.id || '', 40) || `TF-${fingerprint.slice(0, 8).toUpperCase()}`,
    fingerprint,
    title,
    cwe,
    owasp,
    cvss: {
      version: (raw.cvss && raw.cvss.version === '4.0') ? '4.0' : '3.1',
      score,
      vector: sanitizeText((raw.cvss && raw.cvss.vector) || '', 96),
    },
    severity,
    status,
    verification,
    location: {
      file,
      line,
      endLine,
      route,
      method,
      param,
      sink,
      isBridge,
    },
    tools,
    evidence: {
      summary: sanitizeText(redacted.text, 600),
      rawRef,
      redactionApplied: true,
    },
    remediation: {
      rootFix: sanitizeText((raw.remediation && raw.remediation.rootFix) || raw.rootFix || '', 400),
      hostileTestHint: sanitizeText((raw.remediation && raw.remediation.hostileTestHint) || raw.hostileTestHint || '', 300),
      neckbeardBoundary: sanitizeText((raw.remediation && raw.remediation.neckbeardBoundary) || '', 120),
    },
  };

  if (raw.waiver && typeof raw.waiver === 'object') {
    finding.waiver = {
      reason: sanitizeText(raw.waiver.reason, 240),
      approvedBy: sanitizeText(raw.waiver.approvedBy, 120),
      expiresAtUtc: sanitizeText(raw.waiver.expiresAtUtc, 40),
    };
  }

  return finding;
}

// Fail-closed XML safety check: rejects DTDs, XXE entities, and entity-expansion bombs BEFORE parsing.
const FORBIDDEN_XML_DECL_RE = /<!\s*(?:DOCTYPE|ENTITY)\b/i;

function assertSafeXml(xmlText, label = 'XML scanner output') {
  if (typeof xmlText !== 'string') {
    throw new Error(`Invalid ${label}: expected UTF-8 string`);
  }
  if (Buffer.byteLength(xmlText, 'utf8') > MAX_INGEST_BYTES) {
    throw new Error(`${label} exceeds maximum size (${MAX_INGEST_BYTES} bytes)`);
  }
  if (xmlText.includes('\0')) {
    throw new Error(`${label} contains forbidden NUL bytes`);
  }
  if (FORBIDDEN_XML_DECL_RE.test(xmlText)) {
    throw new Error(`Refusing unsafe XML in ${label}: <!DOCTYPE / <!ENTITY (XXE/DTD) declarations are strictly prohibited`);
  }
  return xmlText;
}

function decodeXmlEntities(text) {
  return String(text || '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_m, d) => {
      const cp = Number(d);
      return cp >= 0x20 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    })
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, h) => {
      const cp = parseInt(h, 16);
      return cp >= 0x20 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    })
    .replace(/&amp;/g, '&');
}

function extractXmlBlocks(xml, tagName) {
  const re = new RegExp(`<${tagName}\\b([^>]*?)(?:\\/>|>([\\s\\S]*?)<\\/${tagName}>)`, 'gi');
  const blocks = [];
  let m;
  while ((m = re.exec(xml)) !== null) {
    if (blocks.length >= MAX_FINDINGS) break;
    blocks.push({ attrs: parseXmlAttrs(m[1]), inner: m[2] || '' });
  }
  return blocks;
}

function extractXmlTagText(xml, tagName) {
  const re = new RegExp(`<${tagName}\\b[^>]*>([\\s\\S]*?)<\\/${tagName}>`, 'i');
  const m = xml.match(re);
  if (!m) return '';
  let val = m[1].trim();
  const cdata = val.match(/^<!\[CDATA\[([\s\S]*?)\]\]>$/);
  if (cdata) return cdata[1];
  return decodeXmlEntities(val);
}

function parseXmlAttrs(attrStr) {
  const attrs = {};
  const re = /([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(String(attrStr || ''))) !== null) {
    attrs[m[1]] = decodeXmlEntities(m[2] !== undefined ? m[2] : m[3]);
  }
  return attrs;
}

function readBoundedIngestText(filePath, label = 'scanner report', stopDir = null) {
  return readRegularFileBounded(filePath, MAX_INGEST_BYTES, label, stopDir);
}

function parseBoundedJson(rawText, label = 'JSON scanner output') {
  if (Buffer.byteLength(String(rawText || ''), 'utf8') > MAX_INGEST_BYTES) {
    throw new Error(`${label} exceeds maximum size (${MAX_INGEST_BYTES} bytes)`);
  }
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new Error(`Invalid JSON in ${label}: ${err.message}`);
  }
  assertJsonDepth(parsed, MAX_JSON_DEPTH);
  return parsed;
}

module.exports = {
  MAX_INGEST_BYTES,
  MAX_FINDINGS,
  MAX_JSON_DEPTH,
  SEVERITY_ORDER,
  VERIFICATION_ORDER,
  VALID_STATUSES,
  normalizeSeverity,
  defaultCvssForSeverity,
  normalizeCweList,
  inferOwaspFromCwe,
  inferSinkFromCwe,
  normalizeRoutePath,
  computeFindingFingerprint,
  buildCanonicalFinding,
  assertSafeXml,
  decodeXmlEntities,
  extractXmlBlocks,
  extractXmlTagText,
  parseXmlAttrs,
  readBoundedIngestText,
  parseBoundedJson,
};
