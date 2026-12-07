'use strict';
// Canonical Finding Schema builder, bounded ingestion guards, and XXE-safe XML utilities.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const url = require('url');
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
const ADVISORY_SCAN_RE = /(?<![A-Za-z0-9])(CVE-\d{4}-\d{4,}|GHSA-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}|RUSTSEC-\d{4}-\d{4,}|OSV-[A-Za-z0-9][A-Za-z0-9-]{0,62})(?![A-Za-z0-9])/gi;
const MAX_ADVISORIES_PER_FINDING = 64;

function normalizeSeverity(raw, cvssScore = null) {
  const s = String(raw || '').trim().toLowerCase();
  const hasCvss = typeof cvssScore === 'number' && Number.isFinite(cvssScore);
  if (s === 'critical' || s === 'crit' || s === '4') return 'critical';
  // SARIF uses coarse level="error" for both Critical and High; let CVSS >= 9.0 promote it to critical.
  if (s === 'error' && hasCvss && cvssScore >= 9.0) {
    return 'critical';
  }
  if (s === 'high' || s === 'error' || s === '3') return 'high';
  if (s === 'medium' || s === 'moderate' || s === 'warning' || s === 'warn' || s === '2') {
    if (s === 'warning' && hasCvss) {
      if (cvssScore >= 9.0) return 'critical';
      if (cvssScore >= 7.0) return 'high';
      if (cvssScore >= 4.0) return 'medium';
      if (cvssScore > 0) return 'low';
      return 'info';
    }
    return 'medium';
  }
  if (s === 'low' || s === '1') return 'low';
  if (s === 'info' || s === 'informational' || s === 'information' || s === 'note' || s === 'none' || s === '0') {
    if (s === 'note' && hasCvss && cvssScore > 0) {
      if (cvssScore >= 9.0) return 'critical';
      if (cvssScore >= 7.0) return 'high';
      if (cvssScore >= 4.0) return 'medium';
      return 'low';
    }
    return 'info';
  }
  if (hasCvss) {
    if (cvssScore >= 9.0) return 'critical';
    if (cvssScore >= 7.0) return 'high';
    if (cvssScore >= 4.0) return 'medium';
    if (cvssScore > 0) return 'low';
    return 'info';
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
    if (m && Number(m[1]) > 0) norm = `CWE-${Number(m[1])}`;
    else if (/^\d{1,5}$/.test(s) && Number(s) > 0) norm = `CWE-${Number(s)}`;
    if (norm && CWE_RE.test(norm) && !seen.has(norm)) {
      seen.add(norm);
      out.push(norm);
    }
  }
  return out;
}

function normalizeAdvisoryIds(rawListOrText) {
  const out = [];
  const seen = new Set();

  const scanString = (str) => {
    if (typeof str !== 'string' || !str || out.length >= MAX_ADVISORIES_PER_FINDING) return;
    ADVISORY_SCAN_RE.lastIndex = 0;
    let m;
    while ((m = ADVISORY_SCAN_RE.exec(str)) !== null) {
      let token = m[1].toUpperCase();
      if (token.startsWith('OSV-')) {
        token = token.replace(/(?<!-)-+$/, '');
        const suffix = token.slice(4);
        if (!suffix || !/\d/.test(suffix) || /^OSV-SCANNER(?:[-]|$)/.test(token)) {
          continue;
        }
      }
      if (!seen.has(token)) {
        seen.add(token);
        out.push(token);
        if (out.length >= MAX_ADVISORIES_PER_FINDING) break;
      }
    }
  };

  const walk = (val, depth = 0) => {
    if (val === null || val === undefined || depth > 4 || out.length >= MAX_ADVISORIES_PER_FINDING) return;
    if (typeof val === 'string') {
      scanString(val);
    } else if (Array.isArray(val)) {
      for (const item of val) {
        walk(item, depth + 1);
        if (out.length >= MAX_ADVISORIES_PER_FINDING) break;
      }
    }
  };

  walk(rawListOrText, 0);
  return out;
}

function parsePurlPackageName(rawPurl) {
  const s = sanitizeText(rawPurl, 240);
  if (!/^pkg:[a-z0-9+.-]+\//i.test(s)) return '';
  let body = s.replace(/^pkg:[a-z0-9+.-]+\//i, '');
  if (!body || /^pkg:/i.test(body)) return '';
  const hashIdx = body.indexOf('#');
  if (hashIdx >= 0) body = body.slice(0, hashIdx);
  const queryIdx = body.indexOf('?');
  if (queryIdx >= 0) body = body.slice(0, queryIdx);
  try {
    body = decodeURIComponent(body);
  } catch {
    body = body.replace(/%40/gi, '@').replace(/%2F/gi, '/');
  }
  const atIdx = body.lastIndexOf('@');
  const slashIdx = body.lastIndexOf('/');
  if (atIdx > slashIdx && atIdx > 0) {
    body = body.slice(0, atIdx);
  }
  if (/^pkg:/i.test(body)) return '';
  return normalizePackageName(body);
}

function normalizePackageName(rawPkg) {
  if (rawPkg === null || rawPkg === undefined || typeof rawPkg !== 'string') return '';
  if (!rawPkg.trim()) return '';
  const redacted = redactEvidence(rawPkg);
  if (redacted.hadSecrets) return '';
  let s = sanitizeText(redacted.text, 240);
  if (!s) return '';
  if (/^pkg:[a-z0-9+.-]+\//i.test(s)) {
    return parsePurlPackageName(s);
  }
  const atIdx = s.lastIndexOf('@');
  const slashIdx = s.lastIndexOf('/');
  if (atIdx > slashIdx && atIdx > 0 && /^v?\d/i.test(s.slice(atIdx + 1))) {
    s = s.slice(0, atIdx);
  }
  if (!s || s.length > 120) return '';
  if (s.includes('://') || s.includes('..') || s.includes('\\') || s.startsWith('/')) return '';
  if (s.indexOf('@', 1) !== -1) return '';
  if (s.startsWith('@') && !/^@[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(s)) return '';
  if (!/^[A-Za-z0-9@][A-Za-z0-9@._/:+-]{0,119}$/.test(s)) return '';
  return s;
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

function computeFindingFingerprint({ file, route, cwe, sink, param, title, packageName = '', advisories = [] }) {
  const target = file || route || sanitizeText(title, 80).toLowerCase();
  const cweFamily = (Array.isArray(cwe) && cwe[0]) ? cwe[0] : 'CWE-0';
  const sinkOrParam = sanitizeText(sink || param || 'general', 64).toLowerCase();
  const pkgKey = normalizePackageName(packageName).toLowerCase();
  const isSupply = sinkOrParam === 'supply' || Boolean(pkgKey);
  if (isSupply) {
    const advList = normalizeAdvisoryIds(advisories);
    const primaryAdv = advList.find((id) => /^CVE-/i.test(id)) || advList[0] || '';
    const supplyKey = (pkgKey || primaryAdv)
      ? `${pkgKey}|${primaryAdv}`
      : sanitizeText(title, 80).toLowerCase();
    return crypto
      .createHash('sha256')
      .update(`${target}|${cweFamily}|${sinkOrParam}|${supplyKey}`, 'utf8')
      .digest('hex');
  }
  return crypto
    .createHash('sha256')
    .update(`${target}|${cweFamily}|${sinkOrParam}`, 'utf8')
    .digest('hex');
}

function normalizeIngestFilePath(rawPathOrUri, repoRoot = null) {
  let s = String(rawPathOrUri || '').trim();
  if (!s || s === '-') return '';
  if (/^https?:\/\//i.test(s)) return '';

  if (/^file:\/\//i.test(s)) {
    try {
      s = url.fileURLToPath(s);
    } catch {
      const stripped = s.replace(/^file:\/\/(?:localhost)?/i, '');
      try { s = decodeURIComponent(stripped); } catch { s = stripped; }
    }
  } else if (/%[0-9a-fA-F]{2}/.test(s)) {
    try { s = decodeURIComponent(s); } catch { /* keep raw */ }
  }

  if (!s.startsWith('\\\\')) {
    const direct = normalizeRepoRelPath(s.replace(/\\/g, '/'));
    if (direct) return direct;
  }

  const isAbs = path.isAbsolute(s) || /^[A-Za-z]:[\\/]/.test(s);
  if (!isAbs || !repoRoot || typeof repoRoot !== 'string' || !repoRoot.trim()) {
    return '';
  }

  const rootCandidates = [path.resolve(repoRoot)];
  try {
    if (fs.existsSync(repoRoot)) {
      const realRoot = fs.realpathSync(repoRoot);
      if (!rootCandidates.includes(realRoot)) rootCandidates.push(realRoot);
    }
  } catch { /* ignore */ }

  const targetCandidates = [path.resolve(s)];
  try {
    if (fs.existsSync(s)) {
      const realTarget = fs.realpathSync(s);
      if (!targetCandidates.includes(realTarget)) targetCandidates.push(realTarget);
    }
  } catch { /* ignore */ }

  for (const rootBase of rootCandidates) {
    for (const targetAbs of targetCandidates) {
      const rel = path.relative(rootBase, targetAbs);
      if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) continue;
      const norm = normalizeRepoRelPath(rel.split(path.sep).join('/'));
      if (norm) return norm;
    }
  }
  return '';
}

function buildCanonicalFinding(raw = {}) {
  const cwe = normalizeCweList(raw.cwe);
  const owaspRaw = Array.isArray(raw.owasp) ? raw.owasp.map((x) => sanitizeText(x, 80)).filter(Boolean) : [];
  const owasp = owaspRaw.length ? owaspRaw : inferOwaspFromCwe(cwe);

  const rawScoreCandidate = (raw.cvss && typeof raw.cvss === 'object') ? raw.cvss.score : raw.cvssScore;
  const hasScore = rawScoreCandidate !== undefined && rawScoreCandidate !== null && String(rawScoreCandidate).trim() !== '';
  const scoreRaw = hasScore ? Number(rawScoreCandidate) : NaN;
  const severity = normalizeSeverity(raw.severity, Number.isFinite(scoreRaw) ? scoreRaw : null);
  const score = Number.isFinite(scoreRaw) && scoreRaw >= 0 && scoreRaw <= 10
    ? Math.round(scoreRaw * 10) / 10
    : defaultCvssForSeverity(severity);

  const loc = raw.location && typeof raw.location === 'object' ? raw.location : {};
  const file = normalizeIngestFilePath(loc.file || raw.file || '', raw.repoRoot || null);
  const line = Math.max(0, Math.floor(Number(loc.line ?? raw.line) || 0));
  const endLine = Math.max(line, Math.floor(Number(loc.endLine ?? raw.endLine) || line));
  const route = sanitizeText(redactEvidence(normalizeRoutePath(loc.route || raw.route || raw.url || '')).text, 200);
  const method = sanitizeText(loc.method || raw.method || '', 16).toUpperCase();
  const param = sanitizeText(redactEvidence(loc.param || raw.param || '').text, 80);
  const sink = inferSinkFromCwe(cwe, loc.sink || raw.sink || '');
  const isBridge = Boolean(loc.isBridge || raw.bridge);

  const title = sanitizeText(redactEvidence(raw.title || raw.ruleId || 'Security finding').text, 160) || 'Security finding';
  const toolsArr = Array.isArray(raw.tools) ? raw.tools : (raw.tool ? [raw.tool] : ['unknown']);
  const tools = [...new Set(toolsArr.map((t) => sanitizeText(t, 48).toLowerCase()).filter(Boolean))].sort();

  const verRaw = String(raw.verification || 'static-only').trim().toLowerCase();
  const verification = Object.prototype.hasOwnProperty.call(VERIFICATION_ORDER, verRaw) ? verRaw : 'static-only';

  const statusRaw = String(raw.status || 'open').trim().toLowerCase();
  const status = VALID_STATUSES.has(statusRaw) ? statusRaw : 'open';

  const rawSummary = (raw.evidence && raw.evidence.summary) || raw.summary || raw.message || '';
  const redacted = redactEvidence(rawSummary);
  const rawRef = normalizeRepoRelPath((raw.evidence && raw.evidence.rawRef) || raw.rawRef || '');

  const advisories = normalizeAdvisoryIds([
    raw.advisories,
    raw.cve,
    raw.ruleId,
    title,
    redacted.text,
  ]);
  const packageName = normalizePackageName(raw.packageName || (loc && loc.packageName) || '');

  const fingerprint = raw.fingerprint && /^[0-9a-f]{64}$/.test(raw.fingerprint)
    ? raw.fingerprint
    : computeFindingFingerprint({ file, route, cwe, sink, param, title, packageName, advisories });

  const finding = {
    id: sanitizeText(raw.id || '', 40) || `TF-${fingerprint.slice(0, 8).toUpperCase()}`,
    fingerprint,
    title,
    cwe,
    owasp,
    advisories,
    packageName,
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
      rootFix: sanitizeText(redactEvidence((raw.remediation && raw.remediation.rootFix) || raw.rootFix || '').text, 400),
      hostileTestHint: sanitizeText(redactEvidence((raw.remediation && raw.remediation.hostileTestHint) || raw.hostileTestHint || '').text, 300),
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

function assertBoundedText(rawText, label = 'scanner output') {
  if (typeof rawText !== 'string') {
    throw new Error(`Invalid ${label}: expected UTF-8 string`);
  }
  if (Buffer.byteLength(rawText, 'utf8') > MAX_INGEST_BYTES) {
    throw new Error(`${label} exceeds maximum size (${MAX_INGEST_BYTES} bytes)`);
  }
  if (rawText.includes('\0')) {
    throw new Error(`${label} contains forbidden NUL bytes`);
  }
  return rawText;
}

function assertSafeXml(xmlText, label = 'XML scanner output') {
  assertBoundedText(xmlText, label);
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

// Linear O(N) XML comment stripper (avoids quadratic backtracking on unclosed `<!--`).
function stripXmlComments(text) {
  const s = String(text || '');
  if (!s.includes('<!--')) return s;
  const parts = [];
  let pos = 0;
  while (pos < s.length) {
    const start = s.indexOf('<!--', pos);
    if (start === -1) {
      parts.push(s.slice(pos));
      break;
    }
    const end = s.indexOf('-->', start + 4);
    if (end === -1) {
      parts.push(s.slice(pos));
      break;
    }
    if (start > pos) parts.push(s.slice(pos, start));
    pos = end + 3;
  }
  return parts.join('');
}

// Linear O(N) CDATA + entity decoder (avoids quadratic backtracking on unclosed `<![CDATA[`).
function decodeXmlText(rawInner) {
  const val = String(rawInner || '').trim();
  if (!val) return '';
  if (!val.includes('<![CDATA[')) return decodeXmlEntities(stripXmlComments(val));
  const parts = [];
  let pos = 0;
  while (pos < val.length) {
    const start = val.indexOf('<![CDATA[', pos);
    if (start === -1) {
      parts.push(decodeXmlEntities(stripXmlComments(val.slice(pos))));
      break;
    }
    const end = val.indexOf(']]>', start + 9);
    if (end === -1) {
      parts.push(decodeXmlEntities(stripXmlComments(val.slice(pos))));
      break;
    }
    if (start > pos) {
      parts.push(decodeXmlEntities(stripXmlComments(val.slice(pos, start))));
    }
    parts.push(val.slice(start + 9, end));
    pos = end + 3;
  }
  return parts.join('');
}

function isXmlTagBoundary(ch) {
  return !ch || ch === '>' || ch === '/' || ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n';
}

// Linear O(N) tag-header terminator: per XML 1.0 §2.3, raw '<' is illegal anywhere inside a tag header
// (even inside quoted attribute values), so bailing on '<' guarantees scanXmlBlocks never re-scans bytes.
function findXmlTagClose(xml, startIdx) {
  let quote = '';
  for (let i = startIdx; i < xml.length; i += 1) {
    const ch = xml[i];
    if (ch === '<') return { gt: -1, nextPos: i };
    if (quote) {
      if (ch === quote) quote = '';
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '>') {
      return { gt: i, nextPos: i + 1 };
    }
  }
  return { gt: -1, nextPos: xml.length };
}

// Linear O(N) single-pass XML block scanner: skips comments, CDATA, PIs, handles quoted '>' in attributes,
// and tracks same-name nesting depth without quadratic backtracking (RT-11).
function scanXmlBlocks(xml, tagName, { maxBlocks = MAX_FINDINGS, skipSelfClosing = false } = {}) {
  const src = String(xml || '');
  const target = String(tagName || '').toLowerCase();
  const tLen = target.length;
  if (!src || !tLen) return [];

  const blocks = [];
  const stack = [];
  let pos = 0;
  const len = src.length;

  while (pos < len && blocks.length < maxBlocks) {
    const lt = src.indexOf('<', pos);
    if (lt === -1) break;

    if (src.startsWith('<!--', lt)) {
      const end = src.indexOf('-->', lt + 4);
      if (end === -1) break;
      pos = end + 3;
      continue;
    }
    if (src.startsWith('<![CDATA[', lt)) {
      const end = src.indexOf(']]>', lt + 9);
      if (end === -1) break;
      pos = end + 3;
      continue;
    }
    if (src.startsWith('<?', lt)) {
      const end = src.indexOf('?>', lt + 2);
      if (end === -1) break;
      pos = end + 2;
      continue;
    }

    // Closing tag </tagName>
    if (src[lt + 1] === '/') {
      const nameStart = lt + 2;
      if (
        src.slice(nameStart, nameStart + tLen).toLowerCase() === target &&
        isXmlTagBoundary(src[nameStart + tLen])
      ) {
        const gt = src.indexOf('>', nameStart + tLen);
        if (gt === -1) break;
        const trailing = src.slice(nameStart + tLen, gt).trim();
        if (trailing === '' && stack.length > 0) {
          const frame = stack.pop();
          if (stack.length === 0) {
            blocks.push({
              attrs: parseXmlAttrs(frame.attrStr),
              inner: src.slice(frame.innerStart, lt),
            });
          }
        }
        pos = gt + 1;
        continue;
      }
      pos = lt + 2;
      continue;
    }

    // Opening tag <tagName ...> or <tagName .../>
    const nameStart = lt + 1;
    if (
      src.slice(nameStart, nameStart + tLen).toLowerCase() === target &&
      isXmlTagBoundary(src[nameStart + tLen])
    ) {
      const { gt, nextPos } = findXmlTagClose(src, nameStart + tLen);
      if (gt === -1) {
        pos = nextPos;
        continue;
      }

      let k = gt - 1;
      while (k >= nameStart + tLen && (src[k] === ' ' || src[k] === '\t' || src[k] === '\r' || src[k] === '\n')) {
        k -= 1;
      }
      const isSelfClosing = src[k] === '/';
      const attrEnd = isSelfClosing ? k : gt;
      const attrStr = src.slice(nameStart + tLen, attrEnd);

      if (isSelfClosing) {
        if (stack.length === 0 && !skipSelfClosing) {
          blocks.push({ attrs: parseXmlAttrs(attrStr), inner: '' });
        }
      } else {
        stack.push({ attrStr, innerStart: gt + 1 });
      }
      pos = nextPos;
      continue;
    }

    // Skip over unrelated tags safely (respecting quoted '>' inside attributes without rescanning)
    const { nextPos } = findXmlTagClose(src, lt + 1);
    pos = nextPos;
  }

  return blocks;
}

function extractXmlBlocks(xml, tagName) {
  return scanXmlBlocks(xml, tagName, { maxBlocks: MAX_FINDINGS, skipSelfClosing: false });
}

function extractXmlTagText(xml, tagName) {
  const blocks = scanXmlBlocks(xml, tagName, { maxBlocks: 1, skipSelfClosing: true });
  if (blocks.length === 0) return '';
  return decodeXmlText(blocks[0].inner);
}

function parseXmlAttrs(attrStr) {
  const attrs = Object.create(null);
  const re = /(?<![A-Za-z0-9_:.-])([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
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
  if (typeof rawText !== 'string') {
    throw new Error(`Invalid JSON in ${label}: expected UTF-8 string`);
  }
  if (Buffer.byteLength(rawText, 'utf8') > MAX_INGEST_BYTES) {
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
  normalizeAdvisoryIds,
  normalizePackageName,
  parsePurlPackageName,
  inferOwaspFromCwe,
  inferSinkFromCwe,
  normalizeRoutePath,
  normalizeIngestFilePath,
  computeFindingFingerprint,
  buildCanonicalFinding,
  assertBoundedText,
  assertSafeXml,
  decodeXmlEntities,
  decodeXmlText,
  extractXmlBlocks,
  extractXmlTagText,
  parseXmlAttrs,
  readBoundedIngestText,
  parseBoundedJson,
};
