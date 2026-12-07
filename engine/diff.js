'use strict';
// Deterministic SARIF 2.1.0 / findings.json Baseline Regression Diff Gate (engine/diff.js).
// Compares canonical SHA-256 fingerprints across two snapshots (findings.json or findings.sarif),
// detects new, resolved, unchanged, KEV, and bridge regressions, evaluates --fail-on gates
// (critical|high|medium|kev -> exit code 3), and emits a strictly censored <= 8 KiB JSON diff.

const {
  checkCrewStoreJson,
  findSensitiveMatch,
  normalizeRepoRelPath,
  redactEvidence,
  sanitizeText,
  stripControlAndBidi,
} = require('../lib/censor');
const { isPlainObject } = require('../lib/fs-safe');
const {
  MAX_FINDINGS,
  SEVERITY_ORDER,
  VERIFICATION_ORDER,
  buildCanonicalFinding,
  computeFindingFingerprint,
  normalizeAdvisoryIds,
  normalizeCweList,
  normalizeSeverity,
  parseBoundedJson,
  readBoundedIngestText,
} = require('./ingest/common');
const { ingestSarifText } = require('./ingest/sarif');

const MAX_DIFF_BYTES = 8192; // 8 KiB hard context budget
const GATE_FAIL_EXIT_CODE = 3;
const VALID_FAIL_ON = Object.freeze(['critical', 'high', 'medium', 'kev']);
const VALID_FAIL_ON_SET = new Set(VALID_FAIL_ON);

const SHA256_RE = /^[0-9a-f]{64}$/i;
const CLOSED_STATUSES = new Set([
  'verified-fixed',
  'waived',
  'false-positive',
  'closed',
  'resolved',
]);

const ALLOWED_VERIFICATIONS = new Set([
  'dast-confirmed',
  'test-confirmed',
  'sast-confirmed',
  'static-only',
  'unconfirmed',
]);

// Extra RT-GATE-01 scrub patterns matching crew-handoff.js for URLs, IPs, emails, internal hosts, paths, auth headers.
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

function compareAscii(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function sanitizeCensoredText(raw, maxLen = 100) {
  let text = redactEvidence(String(raw ?? '')).text;
  for (const { re, rep } of EXTRA_SCRUB_PATTERNS) {
    text = text.replace(re, rep);
  }
  text = sanitizeText(text, maxLen);
  if (!text) return '';
  if (findSensitiveMatch(text)) return '[redacted]';
  return text;
}

function sanitizeRoute(rawRoute) {
  let s = stripControlAndBidi(String(rawRoute || '')).trim();
  if (!s) return '';
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    try {
      s = new URL(s).pathname || '/';
    } catch {
      const m = s.match(/^[a-z][a-z0-9+.-]*:\/\/[^/?#\s]+(\/[^?#\s]*)?/i);
      s = (m && m[1]) ? m[1] : '';
    }
  } else if (/^(?:localhost|127\.0\.0\.1|\[::1\]|[a-z0-9.-]+:\d{2,5})\//i.test(s)) {
    const slashIdx = s.indexOf('/');
    s = slashIdx >= 0 ? s.slice(slashIdx) : '';
  }
  s = (s.split(/[?#\s]/)[0] || '').trim();
  if (!s) return '';
  s = sanitizeText(redactEvidence(s).text, 80);
  if (!s) return '';
  if (findSensitiveMatch(s)) {
    const rebuilt = s.split('/').map((seg) => (!seg ? '' : (findSensitiveMatch(seg) ? ':redacted' : seg))).join('/');
    return (rebuilt && !findSensitiveMatch(rebuilt)) ? rebuilt : '';
  }
  return s;
}

function normalizeFailOn(failOn) {
  if (failOn === null || failOn === undefined || String(failOn).trim() === '') {
    return null;
  }
  const norm = String(failOn).trim().toLowerCase();
  if (!VALID_FAIL_ON_SET.has(norm)) {
    throw new Error(`Invalid --fail-on value "${sanitizeText(failOn, 32)}". Expected one of: ${VALID_FAIL_ON.join(', ')}`);
  }
  return norm;
}

function isActiveStatus(status) {
  const s = String(status || 'open').trim().toLowerCase();
  return !CLOSED_STATUSES.has(s);
}

function extractSarifEndpointLocation(locations) {
  if (!Array.isArray(locations)) return { route: '', method: '' };
  for (const loc of locations) {
    if (!loc || typeof loc !== 'object') continue;
    const logicals = Array.isArray(loc.logicalLocations) ? loc.logicalLocations : [];
    for (const ll of logicals) {
      if (!ll || typeof ll !== 'object') continue;
      if (String(ll.kind || '').toLowerCase() === 'endpoint' && typeof ll.name === 'string') {
        const trimmed = ll.name.trim();
        const m = trimmed.match(/^([A-Z]{2,12})\s+(\S+)$/);
        if (m) return { method: m[1], route: m[2] };
        if (trimmed.startsWith('/')) return { method: '', route: trimmed };
      }
    }
  }
  return { route: '', method: '' };
}

function extractFindingsFromSarifDoc(doc) {
  // First parse via TinFoil's hardened SARIF 2.1.0 ingester for generic scanner parity
  const baseIngested = ingestSarifText(JSON.stringify(doc)).findings;

  // Preserve TinFoil-emitted SARIF partialFingerprints, tinfoilId, status, bridge, and exploitPriority metadata
  const rawResults = [];
  for (const run of (Array.isArray(doc.runs) ? doc.runs : [])) {
    if (!run || typeof run !== 'object') continue;
    const results = Array.isArray(run.results) ? run.results : [];
    for (const res of results) {
      if (rawResults.length >= MAX_FINDINGS) break;
      if (!res || typeof res !== 'object') continue;
      rawResults.push(res);
    }
  }

  return baseIngested.map((finding, idx) => {
    const res = rawResults[idx];
    if (!res) return finding;

    const props = isPlainObject(res.properties) ? res.properties : {};
    const partialFp = (isPlainObject(res.partialFingerprints) && res.partialFingerprints.primaryLocationLineHash) ||
      (isPlainObject(res.fingerprints) && res.fingerprints.primaryLocationLineHash) ||
      props.fingerprint ||
      '';
    const fp = (typeof partialFp === 'string' && SHA256_RE.test(partialFp.trim()))
      ? partialFp.trim().toLowerCase()
      : finding.fingerprint;

    const epRaw = isPlainObject(props.exploitPriority) ? props.exploitPriority : null;
    const kevFlag = Boolean((epRaw && epRaw.kev) || props.kev);
    const epssRaw = (epRaw && typeof epRaw.epss === 'number') ? epRaw.epss : (typeof props.epss === 'number' ? props.epss : null);
    const scoreRaw = (epRaw && typeof epRaw.score === 'number') ? epRaw.score : (typeof props.priority === 'number' ? props.priority : null);

    const endpointLoc = extractSarifEndpointLocation(res.locations);
    const nextFinding = {
      ...finding,
      id: (typeof props.tinfoilId === 'string' && props.tinfoilId.trim()) ? sanitizeText(props.tinfoilId, 40) : finding.id,
      fingerprint: fp,
      severity: props.severity ? normalizeSeverity(props.severity, finding.cvss && finding.cvss.score) : finding.severity,
      status: (typeof props.status === 'string' && props.status.trim()) ? props.status.trim().toLowerCase() : finding.status,
      verification: (typeof props.verification === 'string' && ALLOWED_VERIFICATIONS.has(props.verification.trim().toLowerCase()))
        ? props.verification.trim().toLowerCase()
        : finding.verification,
      advisories: normalizeAdvisoryIds([finding.advisories, props.advisories, props.cve]),
      location: {
        ...finding.location,
        route: finding.location.route || endpointLoc.route,
        method: finding.location.method || endpointLoc.method,
        isBridge: Boolean((finding.location && finding.location.isBridge) || props.bridge || props.isBridge),
      },
    };

    if (epRaw || kevFlag || epssRaw !== null || scoreRaw !== null) {
      nextFinding.exploitPriority = {
        ...(epRaw || {}),
        ...(scoreRaw !== null && Number.isFinite(scoreRaw) ? { score: scoreRaw } : {}),
        ...(epssRaw !== null && Number.isFinite(epssRaw) ? { epss: epssRaw } : {}),
        kev: kevFlag,
      };
    }

    return nextFinding;
  });
}

function normalizeSnapshotInput(input, label = 'snapshot') {
  if (input === null || input === undefined) return [];

  let data = input;
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (!trimmed) return [];
    data = parseBoundedJson(trimmed, label);
  }

  if (Array.isArray(data)) {
    return data.slice(0, MAX_FINDINGS);
  }

  if (isPlainObject(data)) {
    if (Array.isArray(data.runs)) {
      return extractFindingsFromSarifDoc(data);
    }
    if (Array.isArray(data.findings)) {
      return data.findings.slice(0, MAX_FINDINGS);
    }
  }

  throw new Error(`Invalid ${label}: expected findings array, findings.json object, or SARIF 2.1.0 document`);
}

function resolveFindingEntry(raw, idx) {
  if (!raw || typeof raw !== 'object') return null;

  // Ensure canonical structure without losing exploitPriority or status
  const canonical = (raw.fingerprint && SHA256_RE.test(String(raw.fingerprint).trim()) && raw.location && typeof raw.location === 'object')
    ? raw
    : buildCanonicalFinding(raw);

  const loc = isPlainObject(raw.location) ? raw.location : (isPlainObject(canonical.location) ? canonical.location : {});
  const cwe = normalizeCweList(raw.cwe || canonical.cwe).slice(0, 4);
  const advisories = normalizeAdvisoryIds([raw.advisories, raw.cve, canonical.advisories]).slice(0, 4);

  const rawFile = normalizeRepoRelPath(loc.file || raw.file || '');
  const file = (rawFile && !findSensitiveMatch(rawFile)) ? rawFile : '';
  const line = (Number.isInteger(Number(loc.line ?? raw.line)) && Number(loc.line ?? raw.line) > 0)
    ? Number(loc.line ?? raw.line)
    : 0;
  const route = sanitizeRoute(loc.route || raw.route || '');
  const sink = sanitizeCensoredText(loc.sink || raw.sink || 'app', 32).toLowerCase() || 'app';
  const param = sanitizeCensoredText(loc.param || raw.param || '', 48);
  const titleRaw = sanitizeCensoredText(raw.title || canonical.title || 'Security finding', 96);
  const title = (titleRaw && titleRaw !== '[redacted]') ? titleRaw : 'Security finding';

  const rawFp = String(raw.fingerprint || canonical.fingerprint || '').trim().toLowerCase();
  const fingerprint = SHA256_RE.test(rawFp)
    ? rawFp
    : computeFindingFingerprint({
      file,
      route,
      cwe,
      sink,
      param,
      title,
      packageName: raw.packageName || canonical.packageName || '',
      advisories,
    });

  const fallbackId = `TF-${fingerprint.slice(0, 8).toUpperCase()}`;
  const rawId = sanitizeCensoredText(raw.id || canonical.id || fallbackId, 40);
  const id = (rawId && rawId !== '[redacted]') ? rawId : fallbackId;

  const cvssScore = (raw.cvss && typeof raw.cvss.score === 'number' && Number.isFinite(raw.cvss.score))
    ? raw.cvss.score
    : ((canonical.cvss && typeof canonical.cvss.score === 'number' && Number.isFinite(canonical.cvss.score)) ? canonical.cvss.score : null);
  const severity = normalizeSeverity(raw.severity || canonical.severity, cvssScore);
  const status = String(raw.status || canonical.status || 'open').trim().toLowerCase();
  const verRaw = String(raw.verification || canonical.verification || 'static-only').trim().toLowerCase();
  const verification = ALLOWED_VERIFICATIONS.has(verRaw) ? verRaw : 'static-only';

  const ep = isPlainObject(raw.exploitPriority) ? raw.exploitPriority : null;
  let priority = 0;
  if (ep && typeof ep.score === 'number' && Number.isFinite(ep.score)) {
    priority = Math.max(0, Math.min(100, Math.round(ep.score * 10) / 10));
  } else if (cvssScore !== null) {
    priority = Math.max(0, Math.min(100, Math.round((Math.max(0, Math.min(10, cvssScore)) * 5) * 10) / 10));
  }
  const epss = (ep && typeof ep.epss === 'number' && Number.isFinite(ep.epss))
    ? Math.max(0, Math.min(1, Math.round(ep.epss * 100000) / 100000))
    : null;
  const kev = Boolean((ep && ep.kev) || raw.kev);
  const reachFactor = (ep && typeof ep.reachabilityFactor === 'number' && Number.isFinite(ep.reachabilityFactor))
    ? ep.reachabilityFactor
    : (raw.reachability && typeof raw.reachability.reachabilityFactor === 'number' && Number.isFinite(raw.reachability.reachabilityFactor)
      ? raw.reachability.reachabilityFactor
      : (raw.reachability && raw.reachability.unreachableStatic ? 0.25 : 0.75));
  const p0Kev = Boolean(kev && reachFactor >= 0.75);
  const isBridge = Boolean(loc.isBridge || raw.bridge || raw.isBridge);

  return {
    fingerprint,
    active: isActiveStatus(status),
    sevRank: SEVERITY_ORDER[severity] || 0,
    verRank: VERIFICATION_ORDER[verification] || 0,
    priority,
    epss,
    kev,
    p0Kev,
    isBridge,
    id,
    idx,
    summary: {
      id,
      fingerprint,
      title,
      severity,
      cwe,
      advisories,
      priority,
      epss,
      kev,
      isBridge,
      file,
      line,
      route,
      sink: sink === '[redacted]' ? 'app' : sink,
      verification,
    },
    kevCompact: {
      id,
      fingerprint,
      severity,
      priority,
      epss,
      advisories,
      file,
      route,
    },
    bridgeCompact: {
      id,
      fingerprint,
      severity,
      priority,
      file,
      line,
      route,
      sink: sink === '[redacted]' ? 'app' : sink,
    },
  };
}

function mergeDuplicateEntries(a, b) {
  const bestSev = b.sevRank > a.sevRank ? b : a;
  const bestVer = b.verRank > a.verRank ? b : a;
  const kev = Boolean(a.kev || b.kev);
  const p0Kev = Boolean(a.p0Kev || b.p0Kev);
  const isBridge = Boolean(a.isBridge || b.isBridge);
  const priority = Math.max(a.priority, b.priority);
  const epss = (a.epss !== null && b.epss !== null) ? Math.max(a.epss, b.epss) : (a.epss ?? b.epss);
  const advisories = [...new Set([...a.summary.advisories, ...b.summary.advisories])].sort(compareAscii).slice(0, 4);
  const cwe = [...new Set([...a.summary.cwe, ...b.summary.cwe])].sort(compareAscii).slice(0, 4);

  const mergedSummary = {
    ...a.summary,
    severity: bestSev.summary.severity,
    verification: bestVer.summary.verification,
    priority,
    epss,
    kev,
    isBridge,
    cwe,
    advisories,
    file: a.summary.file || b.summary.file,
    line: a.summary.line || b.summary.line,
    route: a.summary.route || b.summary.route,
  };

  return {
    ...a,
    active: a.active || b.active,
    sevRank: Math.max(a.sevRank, b.sevRank),
    verRank: Math.max(a.verRank, b.verRank),
    priority,
    epss,
    kev,
    p0Kev,
    isBridge,
    summary: mergedSummary,
    kevCompact: {
      id: mergedSummary.id,
      fingerprint: mergedSummary.fingerprint,
      severity: mergedSummary.severity,
      priority,
      epss,
      advisories,
      file: mergedSummary.file,
      route: mergedSummary.route,
    },
    bridgeCompact: {
      id: mergedSummary.id,
      fingerprint: mergedSummary.fingerprint,
      severity: mergedSummary.severity,
      priority,
      file: mergedSummary.file,
      line: mergedSummary.line,
      route: mergedSummary.route,
      sink: mergedSummary.sink,
    },
  };
}

function indexActiveByFingerprint(rawFindings) {
  const activeMap = new Map();
  for (let i = 0; i < rawFindings.length; i += 1) {
    const entry = resolveFindingEntry(rawFindings[i], i);
    if (!entry || !entry.active) continue;
    const existing = activeMap.get(entry.fingerprint);
    activeMap.set(entry.fingerprint, existing ? mergeDuplicateEntries(existing, entry) : entry);
  }
  return activeMap;
}

function compareDiffEntries(a, b) {
  const p0Diff = (b.p0Kev ? 1 : 0) - (a.p0Kev ? 1 : 0);
  if (p0Diff !== 0) return p0Diff;
  if (b.priority !== a.priority) return b.priority - a.priority;
  const kevDiff = (b.kev ? 1 : 0) - (a.kev ? 1 : 0);
  if (kevDiff !== 0) return kevDiff;
  const sevDiff = b.sevRank - a.sevRank;
  if (sevDiff !== 0) return sevDiff;
  const bridgeDiff = (b.isBridge ? 1 : 0) - (a.isBridge ? 1 : 0);
  if (bridgeDiff !== 0) return bridgeDiff;
  const idCmp = compareAscii(a.id, b.id);
  if (idCmp !== 0) return idCmp;
  return compareAscii(a.fingerprint, b.fingerprint);
}

function evaluateDiffGate(failOn, newEntries, kevEntries, newBySeverity) {
  if (!failOn) {
    return { gateVerdict: 'pass', exitCode: 0, gateReason: null };
  }
  if (failOn === 'kev') {
    if (kevEntries.length > 0) {
      return {
        gateVerdict: 'fail',
        exitCode: GATE_FAIL_EXIT_CODE,
        gateReason: `${kevEntries.length} new CISA KEV regression(s) detected`,
      };
    }
    return { gateVerdict: 'pass', exitCode: 0, gateReason: null };
  }
  if (failOn === 'critical') {
    if (newBySeverity.critical > 0) {
      return {
        gateVerdict: 'fail',
        exitCode: GATE_FAIL_EXIT_CODE,
        gateReason: `${newBySeverity.critical} new critical finding(s) detected`,
      };
    }
    return { gateVerdict: 'pass', exitCode: 0, gateReason: null };
  }
  if (failOn === 'high') {
    const count = newBySeverity.critical + newBySeverity.high;
    if (count > 0) {
      return {
        gateVerdict: 'fail',
        exitCode: GATE_FAIL_EXIT_CODE,
        gateReason: `${count} new critical/high finding(s) detected`,
      };
    }
    return { gateVerdict: 'pass', exitCode: 0, gateReason: null };
  }
  if (failOn === 'medium') {
    const count = newBySeverity.critical + newBySeverity.high + newBySeverity.medium;
    if (count > 0) {
      return {
        gateVerdict: 'fail',
        exitCode: GATE_FAIL_EXIT_CODE,
        gateReason: `${count} new critical/high/medium finding(s) detected`,
      };
    }
    return { gateVerdict: 'pass', exitCode: 0, gateReason: null };
  }
  return { gateVerdict: 'pass', exitCode: 0, gateReason: null };
}

function byteLengthJson(obj) {
  return Buffer.byteLength(JSON.stringify(obj), 'utf8');
}

function diffAuditSnapshots({
  baseFindings = [],
  headFindings = [],
  failOn = null,
  maxBytes = MAX_DIFF_BYTES,
} = {}) {
  const normFailOn = normalizeFailOn(failOn);
  const parsedMax = Number(maxBytes);
  const cap = Number.isFinite(parsedMax) && parsedMax > 0
    ? Math.min(Math.floor(parsedMax), MAX_DIFF_BYTES)
    : MAX_DIFF_BYTES;

  const baseList = normalizeSnapshotInput(baseFindings, 'base snapshot');
  const headList = normalizeSnapshotInput(headFindings, 'head snapshot');

  const baseActive = indexActiveByFingerprint(baseList);
  const headActive = indexActiveByFingerprint(headList);

  const newEntries = [];
  const resolvedEntries = [];
  let unchangedCount = 0;

  for (const [fp, entry] of headActive.entries()) {
    if (baseActive.has(fp)) {
      unchangedCount += 1;
    } else {
      newEntries.push(entry);
    }
  }

  for (const [fp, entry] of baseActive.entries()) {
    if (!headActive.has(fp)) {
      resolvedEntries.push(entry);
    }
  }

  newEntries.sort(compareDiffEntries);
  resolvedEntries.sort(compareDiffEntries);

  const kevEntries = newEntries.filter((e) => e.kev);
  const bridgeEntries = newEntries.filter((e) => e.isBridge);

  const newBySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const e of newEntries) {
    const sev = e.summary.severity;
    if (Object.prototype.hasOwnProperty.call(newBySeverity, sev)) {
      newBySeverity[sev] += 1;
    } else {
      newBySeverity.info += 1;
    }
  }

  const { gateVerdict, exitCode, gateReason } = evaluateDiffGate(normFailOn, newEntries, kevEntries, newBySeverity);

  const allNewSummaries = newEntries.map((e) => e.summary);
  const allResolvedSummaries = resolvedEntries.map((e) => e.summary);
  const allKevCompacts = kevEntries.map((e) => e.kevCompact);
  const allBridgeCompacts = bridgeEntries.map((e) => e.bridgeCompact);

  const counts = {
    new: allNewSummaries.length,
    resolved: allResolvedSummaries.length,
    unchanged: unchangedCount,
    kevRegressions: allKevCompacts.length,
    bridgeRegressions: allBridgeCompacts.length,
    newBySeverity,
  };

  let newCount = allNewSummaries.length;
  let resCount = allResolvedSummaries.length;
  let kevCount = allKevCompacts.length;
  let bridgeCount = allBridgeCompacts.length;

  const makeDoc = (nc, rc, kc, bc) => {
    const truncatedCount = (allNewSummaries.length - nc) + (allResolvedSummaries.length - rc);
    const truncated = truncatedCount > 0 || kc < allKevCompacts.length || bc < allBridgeCompacts.length;
    return {
      schemaVersion: 1,
      failOn: normFailOn,
      gateVerdict,
      exitCode,
      gateReason,
      unchangedCount,
      counts,
      includedCounts: {
        new: nc,
        resolved: rc,
        kevRegressions: kc,
        bridgeRegressions: bc,
      },
      truncatedCount,
      truncated,
      newFindings: allNewSummaries.slice(0, nc),
      resolvedFindings: allResolvedSummaries.slice(0, rc),
      kevRegressions: allKevCompacts.slice(0, kc),
      bridgeRegressions: allBridgeCompacts.slice(0, bc),
    };
  };

  // Deterministically shrink arrays to stay strictly <= cap UTF-8 bytes:
  // trim resolvedFindings first, then bridgeRegressions, then lower-priority newFindings, then kevRegressions.
  const shrinkCount = (current, builder) => {
    let lo = 0;
    let hi = current;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      if (byteLengthJson(builder(mid)) <= cap) {
        lo = mid;
      } else {
        hi = mid - 1;
      }
    }
    let best = lo;
    while (best > 0 && byteLengthJson(builder(best)) > cap) {
      best -= 1;
    }
    return best;
  };

  let doc = makeDoc(newCount, resCount, kevCount, bridgeCount);
  if (byteLengthJson(doc) > cap) {
    if (resCount > 0) {
      resCount = shrinkCount(resCount, (r) => makeDoc(newCount, r, kevCount, bridgeCount));
      doc = makeDoc(newCount, resCount, kevCount, bridgeCount);
    }
    if (byteLengthJson(doc) > cap && bridgeCount > 0) {
      bridgeCount = shrinkCount(bridgeCount, (b) => makeDoc(newCount, resCount, kevCount, b));
      doc = makeDoc(newCount, resCount, kevCount, bridgeCount);
    }
    if (byteLengthJson(doc) > cap && newCount > 0) {
      newCount = shrinkCount(newCount, (n) => makeDoc(n, resCount, kevCount, bridgeCount));
      doc = makeDoc(newCount, resCount, kevCount, bridgeCount);
    }
    if (byteLengthJson(doc) > cap && kevCount > 0) {
      kevCount = shrinkCount(kevCount, (k) => makeDoc(newCount, resCount, k, bridgeCount));
      doc = makeDoc(newCount, resCount, kevCount, bridgeCount);
    }
  }

  const finalBytes = byteLengthJson(doc);
  if (finalBytes > cap) {
    throw new Error(`Diff report metadata (${finalBytes}B) exceeds maxBytes cap (${cap}B)`);
  }

  const violation = checkCrewStoreJson(doc);
  if (violation) {
    throw new Error(`Refusing to emit uncensored diff report: ${violation}`);
  }

  return doc;
}

function loadSnapshotFindingsFile(filePath, { label = 'audit snapshot', stopDir = null } = {}) {
  const raw = readBoundedIngestText(filePath, label, stopDir);
  return normalizeSnapshotInput(raw, label);
}

function diffAuditSnapshotFiles({
  basePath,
  headPath,
  failOn = null,
  maxBytes = MAX_DIFF_BYTES,
  stopDir = null,
} = {}) {
  const baseFindings = loadSnapshotFindingsFile(basePath, { label: 'base audit snapshot', stopDir });
  const headFindings = loadSnapshotFindingsFile(headPath, { label: 'head audit snapshot', stopDir });
  return diffAuditSnapshots({ baseFindings, headFindings, failOn, maxBytes });
}

module.exports = {
  MAX_DIFF_BYTES,
  GATE_FAIL_EXIT_CODE,
  VALID_FAIL_ON,
  normalizeSnapshotInput,
  loadSnapshotFindingsFile,
  diffAuditSnapshots,
  diffAuditSnapshotFiles,
};
