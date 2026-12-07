'use strict';
// Compact, Censored Crew Handoff Brief Emitter (engine/emit/crew-handoff.js).
// Produces <= 8 KiB deterministic JSON briefs tailored for EdgeLord (live reproducer targets)
// and NeckBeard (minimal root-fix patch targets) with strict RT-GATE-01 censorship parity.

const {
  checkCrewStoreJson,
  findSensitiveMatch,
  normalizeRepoRelPath,
  redactEvidence,
  sanitizeText,
  stripControlAndBidi,
} = require('../../lib/censor');
const {
  SEVERITY_ORDER,
  VERIFICATION_ORDER,
  normalizeAdvisoryIds,
  normalizeCweList,
  normalizePackageName,
} = require('../ingest/common');
const { BUILTIN_CWE_CAPEC_CORE } = require('../datasets');

const MAX_HANDOFF_BYTES = 8192; // 8 KiB hard context budget
const MAX_CALL_CHAIN_HOPS = 6;
const MAX_ARRAY_ITEMS = 4;
const VALID_HANDOFF_TARGETS = Object.freeze(['all', 'edgelord', 'neckbeard']);
const VALID_TARGET_SET = new Set(VALID_HANDOFF_TARGETS);

const CLOSED_STATUSES = new Set([
  'verified-fixed',
  'waived',
  'false-positive',
  'closed',
  'resolved',
]);

const ALLOWED_METHODS = new Set([
  'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS',
  'ALL', 'HTTP', 'WS', 'GRPC', 'IPC', 'CLI', 'GRAPHQL', 'WEBHOOK',
]);

const ALLOWED_VERIFICATIONS = new Set([
  'dast-confirmed',
  'test-confirmed',
  'sast-confirmed',
  'static-only',
  'unconfirmed',
]);

const SHA40_RE = /^[0-9a-f]{40}$/i;
const CAPEC_RE = /^CAPEC-(\d{1,5})$/i;

// Additional scrubbing patterns covering SENSITIVE_PATTERNS in lib/censor.js that
// redactEvidence() alone does not replace (URLs, IPs, emails, internal hosts, local paths, auth headers).
const EXTRA_SCRUB_PATTERNS = Object.freeze([
  { re: /(?:https?|ftps?|ssh|wss?|file|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?):\/\/[^\s"'<>]+/gi, rep: '[redacted-url]' },
  { re: /\blocalhost:\d{2,5}\b/gi, rep: '[redacted-host]' },
  { re: /\b(?:Authorization|Cookie|Set-Cookie|X-API-Key|X-Auth-Token)\s*:\s*\S+/gi, rep: '[redacted-header]' },
  { re: /\b[\w.+-]+@[\w-]+\.[\w.-]+\b/g, rep: '[redacted-email]' },
  { re: /\b[\w-]+\.(?:internal|corp|local|lan|intranet|amazonaws\.com|rds\.amazonaws\.com|svc\.cluster\.local)\b/gi, rep: '[redacted-host]' },
  { re: /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g, rep: '[redacted-ip]' },
  { re: /\b(?:0x[0-9a-f]{8}|0[0-7]{1,3}\.(?:[0-9]{1,3}\.){2}[0-9]{1,3}|[0-9]{1,3}\.0[0-7]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|[0-9]{1,3}\.[0-9]{1,3}\.0[0-7]{1,3}\.[0-9]{1,3}|[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.0[0-7]{1,3})\b/gi, rep: '[redacted-ip]' },
  { re: /(?<![A-Za-z0-9_.-])(?:\/{1,}(?:Users|home|private|var|tmp|Volumes|etc|root|opt|srv|mnt|proc|Library|Applications)\/\S+|~\/[^\s"'<>]+)/g, rep: '[redacted-path]' },
  { re: /(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s"'<>]+/g, rep: '[redacted-path]' },
  { re: /\\\\[A-Za-z0-9_.-]+\\[A-Za-z0-9_.$ -]+/g, rep: '[redacted-path]' },
]);

function sanitizeCensoredText(raw, maxLen = 140) {
  let text = redactEvidence(String(raw ?? '')).text;
  for (const { re, rep } of EXTRA_SCRUB_PATTERNS) {
    text = text.replace(re, rep);
  }
  text = sanitizeText(text, maxLen);
  if (!text) return '';
  if (findSensitiveMatch(text)) {
    return '[redacted]';
  }
  return text;
}

function sanitizeSha40(raw) {
  const s = String(raw || '').trim();
  return SHA40_RE.test(s) ? s.toLowerCase() : '0'.repeat(40);
}

function sanitizeArtifactRel(raw, fallback) {
  if (raw === null || raw === undefined || raw === '') return fallback;
  const norm = normalizeRepoRelPath(raw);
  if (!norm || findSensitiveMatch(norm)) return fallback;
  return norm;
}

function sanitizeRoute(rawRoute) {
  let s = stripControlAndBidi(String(rawRoute || '')).trim();
  if (!s) return '';

  // Strip scheme + authority from absolute URLs; keep only pathname
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    try {
      const parsed = new URL(s);
      s = parsed.pathname || '/';
    } catch {
      const m = s.match(/^[a-z][a-z0-9+.-]*:\/\/[^/?#\s]+(\/[^?#\s]*)?/i);
      s = (m && m[1]) ? m[1] : '';
    }
  } else if (/^(?:localhost|127\.0\.0\.1|\[::1\]|[a-z0-9.-]+:\d{2,5})\//i.test(s)) {
    const slashIdx = s.indexOf('/');
    s = slashIdx >= 0 ? s.slice(slashIdx) : '';
  }

  // Strip query strings, fragments, and whitespace-separated exploit payloads
  s = (s.split(/[?#\s]/)[0] || '').trim();
  if (!s) return '';

  s = redactEvidence(s).text;
  s = sanitizeText(s, 96);
  if (!s) return '';

  // If route contains sensitive path segments (e.g. embedded email/IP/token), scrub segment-by-segment
  if (findSensitiveMatch(s)) {
    const segs = s.split('/').map((seg) => {
      if (!seg) return '';
      return findSensitiveMatch(seg) ? ':redacted' : seg;
    });
    const rebuilt = segs.join('/');
    if (!rebuilt || findSensitiveMatch(rebuilt)) {
      return '';
    }
    return rebuilt;
  }

  return s;
}

function sanitizeMethod(rawMethod) {
  const s = sanitizeText(rawMethod, 16).toUpperCase();
  return ALLOWED_METHODS.has(s) ? s : '';
}

function sanitizeParam(rawParam) {
  const s = sanitizeCensoredText(rawParam, 48);
  if (!s || s === '[redacted]') return '';
  return s;
}

function sanitizeSink(rawSink) {
  const s = sanitizeCensoredText(rawSink || 'app', 32).toLowerCase();
  if (!s || s === '[redacted]') return 'app';
  return s;
}

function sanitizeVerification(rawVer) {
  const s = sanitizeText(rawVer, 32).toLowerCase();
  return ALLOWED_VERIFICATIONS.has(s) ? s : 'static-only';
}

function sanitizeCapecList(rawCapec, cweList) {
  const out = [];
  const seen = new Set();
  const pushCap = (val) => {
    const s = String(val || '').trim().toUpperCase();
    const m = s.match(CAPEC_RE);
    if (!m || Number(m[1]) <= 0) return;
    const norm = `CAPEC-${Number(m[1])}`;
    if (!seen.has(norm)) {
      seen.add(norm);
      out.push(norm);
    }
  };

  if (Array.isArray(rawCapec)) {
    for (const item of rawCapec) pushCap(item);
  }
  if (out.length === 0 && Array.isArray(cweList)) {
    for (const cwe of cweList) {
      const fallback = BUILTIN_CWE_CAPEC_CORE[cwe];
      if (Array.isArray(fallback)) {
        for (const item of fallback) pushCap(item);
      }
    }
  }
  return out.sort().slice(0, MAX_ARRAY_ITEMS);
}

function sanitizeCallChainHop(rawHop) {
  const raw = stripControlAndBidi(String(rawHop || '')).trim();
  if (!raw) return '';

  const sepIdx = raw.indexOf('::');
  if (sepIdx >= 0) {
    const filePart = raw.slice(0, sepIdx).trim();
    const symPart = raw.slice(sepIdx + 2).trim();
    const safeFile = normalizeRepoRelPath(filePart);
    const safeSym = sanitizeCensoredText(symPart, 48);
    let combined = '';
    if (safeFile && !findSensitiveMatch(safeFile)) {
      combined = safeSym && safeSym !== '[redacted]' ? `${safeFile}::${safeSym}` : safeFile;
    } else if (safeSym && safeSym !== '[redacted]') {
      combined = safeSym;
    }
    const clean = sanitizeText(combined, 96);
    return clean && !findSensitiveMatch(clean) ? clean : '';
  }

  const rel = normalizeRepoRelPath(raw);
  if (rel && !findSensitiveMatch(rel)) {
    return sanitizeText(rel, 96);
  }
  const clean = sanitizeCensoredText(raw, 96);
  if (!clean || clean === '[redacted]' || findSensitiveMatch(clean)) return '';
  return clean;
}

function sanitizeCallChain(rawChain) {
  if (!Array.isArray(rawChain) || rawChain.length === 0) return [];
  const out = [];
  for (const hop of rawChain) {
    if (out.length >= MAX_CALL_CHAIN_HOPS) break;
    const clean = sanitizeCallChainHop(hop);
    if (clean) out.push(clean);
  }
  return out;
}

function isOpenFinding(finding) {
  if (!finding || typeof finding !== 'object') return false;
  const st = String(finding.status || 'open').trim().toLowerCase();
  return !CLOSED_STATUSES.has(st);
}

function resolvePriorityFields(finding) {
  const ep = finding && finding.exploitPriority && typeof finding.exploitPriority === 'object'
    ? finding.exploitPriority
    : null;

  let priority = 0;
  if (ep && typeof ep.score === 'number' && Number.isFinite(ep.score)) {
    priority = Math.max(0, Math.min(100, Math.round(ep.score * 10) / 10));
  } else {
    const cvss = finding && finding.cvss && typeof finding.cvss.score === 'number' && Number.isFinite(finding.cvss.score)
      ? finding.cvss.score
      : 0;
    priority = Math.max(0, Math.min(100, Math.round((Math.max(0, Math.min(10, cvss)) * 5) * 10) / 10));
  }

  const epss = (ep && typeof ep.epss === 'number' && Number.isFinite(ep.epss))
    ? Math.max(0, Math.min(1, Math.round(ep.epss * 100000) / 100000))
    : null;

  const kev = Boolean(ep && ep.kev);

  return { priority, epss, kev, ep };
}

function buildSurfaceLookups(attackSurface) {
  const byFile = Object.create(null);
  const byRoute = new Map();

  if (!attackSurface || typeof attackSurface !== 'object') {
    return { byFile, byRoute };
  }

  if (attackSurface.reachableByFile && typeof attackSurface.reachableByFile === 'object') {
    for (const [rawFile, entry] of Object.entries(attackSurface.reachableByFile)) {
      const rel = normalizeRepoRelPath(rawFile);
      if (rel && entry && typeof entry === 'object') {
        byFile[rel] = entry;
      }
    }
  }

  if (Array.isArray(attackSurface.attackPaths)) {
    for (const p of attackSurface.attackPaths) {
      if (!p || typeof p !== 'object') continue;
      const route = sanitizeRoute(p.entryRoute);
      if (!route) continue;
      const prev = byRoute.get(route);
      const risk = Number(p.riskScore) || 0;
      const prevRisk = prev ? (Number(prev.riskScore) || 0) : -1;
      if (!prev || risk > prevRisk || (p.unguarded && !prev.unguarded)) {
        byRoute.set(route, p);
      }
    }
  }

  return { byFile, byRoute };
}

function compareRankedEntries(a, b) {
  const p0Diff = (b.p0Kev ? 1 : 0) - (a.p0Kev ? 1 : 0);
  if (p0Diff !== 0) return p0Diff;
  if (b.priority !== a.priority) return b.priority - a.priority;
  const kevDiff = (b.kev ? 1 : 0) - (a.kev ? 1 : 0);
  if (kevDiff !== 0) return kevDiff;
  const sevDiff = b.sevRank - a.sevRank;
  if (sevDiff !== 0) return sevDiff;
  const epssDiff = (b.epss !== null ? b.epss : -1) - (a.epss !== null ? a.epss : -1);
  if (epssDiff !== 0) return epssDiff;
  const verDiff = b.verRank - a.verRank;
  if (verDiff !== 0) return verDiff;
  if (a.id !== b.id) return a.id < b.id ? -1 : 1;
  if (a.fingerprint !== b.fingerprint) return a.fingerprint < b.fingerprint ? -1 : 1;
  return 0;
}

function buildTargetPair(finding, idx, surfaceLookups) {
  const loc = (finding && finding.location && typeof finding.location === 'object') ? finding.location : {};
  const rem = (finding && finding.remediation && typeof finding.remediation === 'object') ? finding.remediation : {};
  const reach = (finding && finding.reachability && typeof finding.reachability === 'object') ? finding.reachability : null;

  const fallbackId = `TF-${String(idx + 1).padStart(3, '0')}`;
  const rawId = sanitizeCensoredText(finding.id || fallbackId, 40);
  const id = (rawId && rawId !== '[redacted]') ? rawId : fallbackId;

  const cwe = normalizeCweList(finding.cwe).slice(0, MAX_ARRAY_ITEMS);
  const { priority, epss, kev, ep } = resolvePriorityFields(finding);
  const capec = sanitizeCapecList(ep && ep.capec, cwe);
  const advisories = normalizeAdvisoryIds(finding.advisories).slice(0, MAX_ARRAY_ITEMS);
  const rawPkg = normalizePackageName(finding.packageName);
  const packageName = (rawPkg && !findSensitiveMatch(rawPkg)) ? rawPkg : '';

  const rawFile = normalizeRepoRelPath(loc.file || '');
  const file = (rawFile && !findSensitiveMatch(rawFile)) ? rawFile : '';
  const line = (Number.isInteger(Number(loc.line)) && Number(loc.line) > 0) ? Number(loc.line) : 0;

  const surfaceByFile = file && Object.prototype.hasOwnProperty.call(surfaceLookups.byFile, file)
    ? surfaceLookups.byFile[file]
    : null;
  const initialRoute = sanitizeRoute(loc.route || (reach && reach.entryRoute) || (surfaceByFile && surfaceByFile.entryRoute) || '');
  const surfaceByRoute = (!surfaceByFile && initialRoute && surfaceLookups.byRoute.has(initialRoute))
    ? surfaceLookups.byRoute.get(initialRoute)
    : null;
  const surfaceReach = surfaceByFile || surfaceByRoute || null;

  const route = initialRoute || sanitizeRoute(surfaceReach && surfaceReach.entryRoute);
  const method = sanitizeMethod(
    loc.method ||
    (reach && reach.entryMethod) ||
    (surfaceReach && surfaceReach.entryMethod) ||
    ''
  );
  const param = sanitizeParam(loc.param || '');
  const sink = sanitizeSink(loc.sink || (surfaceReach && surfaceReach.sink) || 'app');
  const unguarded = Boolean(
    (reach && reach.unguardedPath) ||
    (surfaceReach && (surfaceReach.unguardedPath || surfaceReach.unguarded))
  );

  const rawChain = (reach && Array.isArray(reach.callChain) && reach.callChain.length > 0)
    ? reach.callChain
    : (surfaceReach && Array.isArray(surfaceReach.callChain) && surfaceReach.callChain.length > 0)
      ? surfaceReach.callChain
      : (surfaceReach && Array.isArray(surfaceReach.chain) ? surfaceReach.chain : []);
  const callChain = sanitizeCallChain(rawChain);

  const verification = sanitizeVerification(finding.verification);
  const sevKey = String(finding.severity || 'medium').trim().toLowerCase();
  const sevRank = SEVERITY_ORDER[sevKey] || 0;
  const verRank = VERIFICATION_ORDER[verification] || 0;
  const fingerprint = sanitizeText(finding.fingerprint || '', 64);

  const isBridge = Boolean(loc.isBridge);
  const rawBoundary = rem.neckbeardBoundary || (isBridge ? `[ext]->[int:${sink}]` : '');
  const boundary = sanitizeCensoredText(rawBoundary, 80);
  const rootFix = sanitizeCensoredText(
    rem.rootFix || 'Enforce server-side validation, authz, and safe APIs at the boundary.',
    140
  );
  const hostileTestHint = sanitizeCensoredText(rem.hostileTestHint || '', 100);

  const reachFactor = (ep && typeof ep.reachabilityFactor === 'number' && Number.isFinite(ep.reachabilityFactor))
    ? ep.reachabilityFactor
    : (reach && typeof reach.reachabilityFactor === 'number' && Number.isFinite(reach.reachabilityFactor)
      ? reach.reachabilityFactor
      : (reach && reach.unreachableStatic ? 0.25 : 0.75));
  const p0Kev = Boolean(kev && reachFactor >= 0.75);

  return {
    id,
    priority,
    epss,
    kev,
    p0Kev,
    sevRank,
    verRank,
    fingerprint,
    edgelord: {
      id,
      cwe,
      capec,
      advisories,
      priority,
      epss,
      kev,
      route,
      method,
      param,
      sink,
      unguarded,
      callChain,
      verification,
    },
    neckbeard: {
      id,
      cwe,
      advisories,
      packageName,
      priority,
      file,
      line,
      isBridge,
      boundary: boundary === '[redacted]' ? '' : boundary,
      rootFix: rootFix === '[redacted]' ? 'Enforce server-side validation and authorization at the boundary.' : rootFix,
      hostileTestHint: hostileTestHint === '[redacted]' ? '' : hostileTestHint,
      verification,
    },
  };
}

function byteLengthJson(obj) {
  return Buffer.byteLength(JSON.stringify(obj), 'utf8');
}

function emitCrewHandoffBrief({
  findings = [],
  attackSurface = null,
  gitStamp = {},
  sarifRel = 'security-audit/findings.sarif',
  reportHtmlRel = 'security-audit/security-report.html',
  target = 'all',
  maxBytes = MAX_HANDOFF_BYTES,
} = {}) {
  const normTarget = String(target || 'all').trim().toLowerCase();
  if (!VALID_TARGET_SET.has(normTarget)) {
    throw new Error(`Invalid handoff target "${sanitizeText(target, 32)}". Expected one of: ${VALID_HANDOFF_TARGETS.join(', ')}`);
  }

  const parsedMax = Number(maxBytes);
  const cap = Number.isFinite(parsedMax) && parsedMax > 0
    ? Math.min(Math.floor(parsedMax), MAX_HANDOFF_BYTES)
    : MAX_HANDOFF_BYTES;

  const auditCommit = sanitizeSha40(gitStamp && (gitStamp.gitCommit || gitStamp.auditCommit));
  const auditTree = sanitizeSha40(gitStamp && (gitStamp.gitTree || gitStamp.auditTree));
  const auditDirty = Boolean(gitStamp && (gitStamp.gitDirty || gitStamp.auditDirty));

  const artifacts = {
    sarif: sanitizeArtifactRel(sarifRel, 'security-audit/findings.sarif'),
    reportHtml: sanitizeArtifactRel(reportHtmlRel, 'security-audit/security-report.html'),
  };

  const openList = Array.isArray(findings) ? findings.filter(isOpenFinding) : [];
  const surfaceLookups = buildSurfaceLookups(attackSurface);

  const ranked = openList
    .map((f, idx) => buildTargetPair(f, idx, surfaceLookups))
    .sort(compareRankedEntries);

  const totalOpen = ranked.length;
  const includeEdgelord = normTarget === 'all' || normTarget === 'edgelord';
  const includeNeckbeard = normTarget === 'all' || normTarget === 'neckbeard';

  const makeDoc = (count) => {
    const slice = ranked.slice(0, count);
    const truncatedCount = Math.max(0, totalOpen - count);
    return {
      schemaVersion: 1,
      target: normTarget,
      auditCommit,
      auditTree,
      auditDirty,
      totalOpen,
      includedCount: count,
      truncatedCount,
      truncated: truncatedCount > 0,
      artifacts,
      edgelordTargets: includeEdgelord ? slice.map((r) => r.edgelord) : [],
      neckbeardTargets: includeNeckbeard ? slice.map((r) => r.neckbeard) : [],
    };
  };

  let doc = makeDoc(totalOpen);
  if (byteLengthJson(doc) > cap) {
    // Binary search largest prefix k in [0, totalOpen] fitting within cap UTF-8 bytes
    let lo = 0;
    let hi = totalOpen;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      if (byteLengthJson(makeDoc(mid)) <= cap) {
        lo = mid;
      } else {
        hi = mid - 1;
      }
    }
    let bestCount = lo;
    doc = makeDoc(bestCount);
    while (bestCount > 0 && byteLengthJson(doc) > cap) {
      bestCount -= 1;
      doc = makeDoc(bestCount);
    }
  }

  const finalBytes = byteLengthJson(doc);
  if (finalBytes > cap) {
    throw new Error(`Crew handoff brief metadata (${finalBytes}B) exceeds maxBytes cap (${cap}B)`);
  }

  const violation = checkCrewStoreJson(doc);
  if (violation) {
    throw new Error(`Refusing to emit uncensored crew handoff brief: ${violation}`);
  }

  return doc;
}

module.exports = {
  MAX_HANDOFF_BYTES,
  MAX_CALL_CHAIN_HOPS,
  VALID_HANDOFF_TARGETS,
  emitCrewHandoffBrief,
};
