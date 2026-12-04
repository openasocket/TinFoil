'use strict';
// Cross-Tool Correlation, Crew Peer Enrichment, Confidence Upgrade & Re-Verification Engine (engine/correlate.js).

const {
  MAX_FINDINGS,
  SEVERITY_ORDER,
  VERIFICATION_ORDER,
  buildCanonicalFinding,
  computeFindingFingerprint,
} = require('./ingest/common');
const { normalizeRepoRelPath, sanitizeText } = require('../lib/censor');

function collectBoundarySets(neckbeardStore) {
  const extFiles = new Set();
  const intFiles = new Set();
  const bridges = new Set();
  const fileBoundaries = new Map();

  if (!neckbeardStore || typeof neckbeardStore !== 'object') {
    return { extFiles, intFiles, bridges, fileBoundaries };
  }

  const addEntry = (targetSet, rawFile, tag) => {
    const f = normalizeRepoRelPath(rawFile);
    if (!f) return;
    targetSet.add(f);
    if (!fileBoundaries.has(f)) fileBoundaries.set(f, new Set());
    if (tag) fileBoundaries.get(f).add(tag);
  };

  const b = neckbeardStore.boundaries;
  if (b && typeof b === 'object') {
    const ext = b.external;
    if (ext && typeof ext === 'object') {
      for (const [group, val] of Object.entries(ext)) {
        if (Array.isArray(val)) {
          for (const item of val) {
            addEntry(extFiles, typeof item === 'string' ? item : (item && (item.file || item.path)), `ext:${group}`);
          }
        } else if (val && typeof val === 'object') {
          for (const [sub, arr] of Object.entries(val)) {
            if (Array.isArray(arr)) {
              for (const item of arr) {
                addEntry(extFiles, typeof item === 'string' ? item : (item && (item.file || item.path)), `ext:${sub}`);
              }
            }
          }
        }
      }
    }
    const internal = b.internal;
    if (internal && typeof internal === 'object') {
      for (const [group, val] of Object.entries(internal)) {
        if (Array.isArray(val)) {
          for (const item of val) {
            addEntry(intFiles, typeof item === 'string' ? item : (item && (item.file || item.path)), `int:${group}`);
          }
        } else if (val && typeof val === 'object') {
          for (const [sub, arr] of Object.entries(val)) {
            if (Array.isArray(arr)) {
              for (const item of arr) {
                addEntry(intFiles, typeof item === 'string' ? item : (item && (item.file || item.path)), `int:${sub}`);
              }
            }
          }
        }
      }
    }
  }

  for (const f of extFiles) {
    if (intFiles.has(f)) bridges.add(f);
  }
  return { extFiles, intFiles, bridges, fileBoundaries };
}

function mapRouteToSourceFile(route, extFiles) {
  if (!route || !extFiles || extFiles.size === 0) return '';
  const segs = route
    .toLowerCase()
    .split('/')
    .map((s) => s.replace(/[^a-z0-9_-]/g, ''))
    .filter((s) => s && s !== 'api' && s !== 'v1' && s !== 'v2' && !/^\d+$/.test(s));
  if (segs.length === 0) return '';

  let best = '';
  let bestScore = 0;
  for (const file of extFiles) {
    const lower = file.toLowerCase();
    let score = 0;
    for (const seg of segs) {
      if (lower.includes(seg)) score += seg.length;
    }
    if (score > bestScore) {
      bestScore = score;
      best = file;
    }
  }
  return bestScore >= 3 ? best : '';
}

function importEdgelordBreaches(edgelordStore) {
  if (!edgelordStore || typeof edgelordStore !== 'object') return [];
  const rawList = Array.isArray(edgelordStore.breaches)
    ? edgelordStore.breaches
    : (Array.isArray(edgelordStore.faults) ? edgelordStore.faults : []);
  const findings = [];
  for (const item of rawList) {
    if (!item || typeof item !== 'object') continue;
    const st = String(item.status || 'open').toLowerCase();
    if (st === 'closed' || st === 'resolved' || st === 'fixed') continue;
    findings.push(buildCanonicalFinding({
      title: item.title || item.name || 'EdgeLord confirmed breach',
      cwe: item.cwe || [],
      severity: item.severity || 'high',
      status: 'open',
      verification: 'dast-confirmed',
      location: {
        file: item.file || '',
        line: Number(item.line) || 0,
        route: item.route || '',
        sink: item.sink || '',
      },
      tools: ['edgelord'],
      evidence: { summary: item.summary || item.proof || 'Imported open breach from .edgelord.json' },
      remediation: { rootFix: item.fix || item.remediation || '' },
    }));
  }
  return findings;
}

function pickBetterReachability(ra, rb) {
  if (!ra) return rb || undefined;
  if (!rb) return ra;
  const score = (r) => (r.reachableFromEntry ? 2 : 0) + (r.unguardedPath ? 1 : 0);
  return score(rb) > score(ra) ? rb : ra;
}

function mergeTwoFindings(a, b) {
  const sev = SEVERITY_ORDER[b.severity] > SEVERITY_ORDER[a.severity] ? b.severity : a.severity;
  const ver = VERIFICATION_ORDER[b.verification] > VERIFICATION_ORDER[a.verification] ? b.verification : a.verification;
  const score = Math.max(a.cvss.score || 0, b.cvss.score || 0);
  const cwe = [...new Set([...(a.cwe || []), ...(b.cwe || [])])];
  const owasp = [...new Set([...(a.owasp || []), ...(b.owasp || [])])];
  const tools = [...new Set([...(a.tools || []), ...(b.tools || [])])].sort();
  const prismMax = Math.max(Number(a.prismRiskScore) || 0, Number(b.prismRiskScore) || 0);
  const bestReach = pickBetterReachability(a.reachability, b.reachability);

  const merged = {
    ...a,
    cwe,
    owasp,
    severity: sev,
    verification: ver,
    cvss: {
      version: a.cvss.version || b.cvss.version || '3.1',
      score,
      vector: a.cvss.vector || b.cvss.vector || '',
    },
    location: {
      file: a.location.file || b.location.file || '',
      line: a.location.line || b.location.line || 0,
      endLine: Math.max(a.location.endLine || 0, b.location.endLine || 0),
      route: a.location.route || b.location.route || '',
      method: a.location.method || b.location.method || '',
      param: a.location.param || b.location.param || '',
      sink: a.location.sink || b.location.sink || 'app',
      isBridge: Boolean(a.location.isBridge || b.location.isBridge),
    },
    tools,
    evidence: {
      summary: a.evidence.summary.length >= b.evidence.summary.length ? a.evidence.summary : b.evidence.summary,
      rawRef: a.evidence.rawRef || b.evidence.rawRef || '',
      redactionApplied: true,
    },
    remediation: {
      rootFix: a.remediation.rootFix || b.remediation.rootFix || '',
      hostileTestHint: a.remediation.hostileTestHint || b.remediation.hostileTestHint || '',
      neckbeardBoundary: a.remediation.neckbeardBoundary || b.remediation.neckbeardBoundary || '',
    },
  };

  if (prismMax >= 0.6) {
    merged.prismRiskScore = Math.round(prismMax * 100) / 100;
  }
  if (bestReach) {
    merged.reachability = bestReach;
  }
  if (a.waiverExpired || b.waiverExpired) {
    merged.waiverExpired = true;
    merged.status = 'open';
  }

  // Corroboration upgrade: 2+ distinct static tools agreeing on the same fingerprint upgrades static-only -> sast-confirmed
  if (merged.verification === 'static-only' && merged.tools.length >= 2) {
    merged.verification = 'sast-confirmed';
  }
  return merged;
}

function isWaiverValid(waiver, nowMs) {
  if (!waiver || typeof waiver !== 'object' || typeof waiver.expiresAtUtc !== 'string' || !waiver.expiresAtUtc.trim()) {
    return false;
  }
  const expMs = Date.parse(waiver.expiresAtUtc);
  return Number.isFinite(expMs) && nowMs < expMs;
}

function correlateFindings(rawFindings = [], context = {}) {
  const {
    neckbeard = null,
    edgelord = null,
    vibesRiskByFile = new Map(),
    attackSurface = null,
    nowMs = Date.now(),
  } = context;

  const reachableByFile = (attackSurface && attackSurface.reachableByFile && typeof attackSurface.reachableByFile === 'object')
    ? attackSurface.reachableByFile
    : null;

  const { extFiles, bridges, fileBoundaries } = collectBoundarySets(neckbeard);
  const edgelordFindings = importEdgelordBreaches(edgelord);
  const combined = [...rawFindings, ...edgelordFindings].slice(0, MAX_FINDINGS);

  const byFingerprint = new Map();
  const expiredWaivers = [];

  for (const item of combined) {
    const f = buildCanonicalFinding(item);

    // Map DAST route hits back to source files via .neckbeard.json ingress map
    if (!f.location.file && f.location.route) {
      const mapped = mapRouteToSourceFile(f.location.route, extFiles);
      if (mapped) f.location.file = mapped;
    }

    // Enrich trust-boundary bridge metadata
    if (f.location.file) {
      if (bridges.has(f.location.file)) {
        f.location.isBridge = true;
      }
      const tags = fileBoundaries.get(f.location.file);
      if (tags && tags.size > 0 && !f.remediation.neckbeardBoundary) {
        f.remediation.neckbeardBoundary = [...tags].sort().join(' -> ');
      }
    }

    // Check PRISM high-risk hotspot signal from VIBES (.ai-audit/annotations.jsonl)
    const prismScore = f.location.file && vibesRiskByFile instanceof Map
      ? Number(vibesRiskByFile.get(f.location.file) || 0)
      : 0;
    if (prismScore >= 0.6) {
      f.prismRiskScore = Math.round(prismScore * 100) / 100;
    }

    // Enrich with code-flow / attack-surface reachability (entry -> call chain -> sink)
    if (reachableByFile && f.location.file) {
      const reach = Object.prototype.hasOwnProperty.call(reachableByFile, f.location.file)
        ? reachableByFile[f.location.file]
        : null;
      if (reach) {
        f.reachability = {
          reachableFromEntry: true,
          unguardedPath: Boolean(reach.unguardedPath),
          entryMethod: reach.entryMethod || '',
          entryRoute: reach.entryRoute || '',
          pathId: reach.pathId || '',
          callChain: Array.isArray(reach.callChain) ? reach.callChain.slice(0, 12) : [],
          guardsOnPath: Array.isArray(reach.guardsOnPath) ? reach.guardsOnPath : [],
        };
        if (!f.location.route && reach.entryRoute) f.location.route = reach.entryRoute;
        if (!f.location.method && reach.entryMethod) f.location.method = reach.entryMethod;
      } else if (f.verification === 'static-only') {
        f.reachability = {
          reachableFromEntry: false,
          unguardedPath: false,
          unreachableStatic: true,
        };
      }
    }

    // Recompute canonical fingerprint after route-to-file mapping so SAST + DAST merge cleanly
    f.fingerprint = computeFindingFingerprint({
      file: f.location.file,
      route: f.location.route,
      cwe: f.cwe,
      sink: f.location.sink,
      param: f.location.param,
      title: f.title,
    });

    // Enforce waiver expiry fail-closed (expired or missing-expiry waivers cannot suppress open findings)
    if (f.status === 'waived' && !isWaiverValid(f.waiver, nowMs)) {
      f.status = 'open';
      f.waiverExpired = true;
      expiredWaivers.push({
        fingerprint: f.fingerprint,
        title: f.title,
        expiredAt: (f.waiver && f.waiver.expiresAtUtc) || 'missing-expiry',
      });
    }

    const prev = byFingerprint.get(f.fingerprint);
    if (!prev) {
      byFingerprint.set(f.fingerprint, f);
    } else {
      byFingerprint.set(f.fingerprint, mergeTwoFindings(prev, f));
    }
  }

  // Deterministic sort: open before closed, severity DESC, verification DESC, bridge DESC, file ASC, line ASC
  const sorted = [...byFingerprint.values()].sort((a, b) => {
    const aOpen = a.status === 'open' || a.status === 'in-remediation' ? 1 : 0;
    const bOpen = b.status === 'open' || b.status === 'in-remediation' ? 1 : 0;
    if (bOpen !== aOpen) return bOpen - aOpen;
    const sevDiff = (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0);
    if (sevDiff !== 0) return sevDiff;
    const verDiff = (VERIFICATION_ORDER[b.verification] || 0) - (VERIFICATION_ORDER[a.verification] || 0);
    if (verDiff !== 0) return verDiff;
    const bridgeDiff = (b.location.isBridge ? 1 : 0) - (a.location.isBridge ? 1 : 0);
    if (bridgeDiff !== 0) return bridgeDiff;
    const unguardedDiff = (b.reachability && b.reachability.unguardedPath ? 1 : 0) - (a.reachability && a.reachability.unguardedPath ? 1 : 0);
    if (unguardedDiff !== 0) return unguardedDiff;
    const reachDiff = (b.reachability && b.reachability.reachableFromEntry ? 1 : 0) - (a.reachability && a.reachability.reachableFromEntry ? 1 : 0);
    if (reachDiff !== 0) return reachDiff;
    const unreachDiff = (a.reachability && a.reachability.unreachableStatic ? 1 : 0) - (b.reachability && b.reachability.unreachableStatic ? 1 : 0);
    if (unreachDiff !== 0) return unreachDiff;
    const prismDiff = (Number(b.prismRiskScore) || 0) - (Number(a.prismRiskScore) || 0);
    if (prismDiff !== 0) return prismDiff;
    const fileCmp = (a.location.file || a.location.route).localeCompare(b.location.file || b.location.route);
    if (fileCmp !== 0) return fileCmp;
    return (a.location.line || 0) - (b.location.line || 0);
  });

  // Assign deterministic sequential TF-001..TF-N IDs (preserving explicit IDs only if unique)
  const assigned = sorted.map((f, idx) => ({
    ...f,
    id: `TF-${String(idx + 1).padStart(3, '0')}`,
  }));

  return {
    findings: assigned,
    expiredWaivers,
    summary: summarizeCounts(assigned),
  };
}

function summarizeCounts(findings = []) {
  const counts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    dastVerified: 0,
    sastVerified: 0,
    testVerified: 0,
    staticOnly: 0,
    waived: 0,
    verifiedFixed: 0,
    openTotal: 0,
  };

  for (const f of findings) {
    if (f.status === 'waived') {
      counts.waived += 1;
      continue;
    }
    if (f.status === 'verified-fixed') {
      counts.verifiedFixed += 1;
      continue;
    }
    if (f.status === 'false-positive') continue;

    counts.openTotal += 1;
    if (Object.prototype.hasOwnProperty.call(counts, f.severity)) {
      counts[f.severity] += 1;
    }
    if (f.verification === 'dast-confirmed') counts.dastVerified += 1;
    else if (f.verification === 'sast-confirmed') counts.sastVerified += 1;
    else if (f.verification === 'test-confirmed') counts.testVerified += 1;
    else if (f.verification === 'static-only') counts.staticOnly += 1;
  }

  const posture = (counts.critical > 0 || (counts.high > 0 && (counts.dastVerified > 0 || counts.sastVerified > 0 || counts.testVerified > 0)))
    ? 'fail'
    : (counts.high > 0 || counts.medium > 0 ? 'warn' : 'pass');

  return { counts, posture };
}

// Targeted post-fix re-verification: updates prior findings using new targeted scan/test results.
function reverifyFindings(
  priorFindings = [],
  { freshFindings = [], verifiedFixedIds = [], touchedFiles = [], hasEvidence = undefined, nowMs = Date.now() } = {}
) {
  const freshByFingerprint = new Map();
  for (const ff of freshFindings) {
    if (ff && ff.fingerprint) freshByFingerprint.set(ff.fingerprint, ff);
  }
  const fixedIdSet = new Set(verifiedFixedIds.map((id) => sanitizeText(id, 40)));
  const touchedSet = new Set(touchedFiles.map((f) => normalizeRepoRelPath(f)).filter(Boolean));
  const evidenceSupplied = typeof hasEvidence === 'boolean'
    ? hasEvidence
    : (freshFindings.length > 0 || verifiedFixedIds.length > 0);

  const updated = [];
  const transitions = [];
  let maxPriorNum = 0;

  for (const prior of priorFindings) {
    const idMatch = String(prior.id || '').match(/^TF-(\d+)$/);
    if (idMatch) maxPriorNum = Math.max(maxPriorNum, Number(idMatch[1]));

    const clone = { ...prior, location: { ...prior.location } };
    const isTouched = touchedSet.size === 0 || (clone.location.file && touchedSet.has(clone.location.file));
    const freshHit = freshByFingerprint.get(clone.fingerprint);

    if (clone.status === 'open' || clone.status === 'in-remediation') {
      if (fixedIdSet.has(clone.id) && !freshHit) {
        clone.status = 'verified-fixed';
        delete clone.reopened;
        transitions.push({ id: clone.id, from: prior.status, to: 'verified-fixed', transition: 'verified-fixed', reason: 'reproducer-passed' });
      } else if (evidenceSupplied && isTouched && touchedSet.size > 0 && !freshHit) {
        clone.status = 'verified-fixed';
        delete clone.reopened;
        transitions.push({ id: clone.id, from: prior.status, to: 'verified-fixed', transition: 'verified-fixed', reason: 'clean-targeted-rescan' });
      } else if (freshHit) {
        const merged = mergeTwoFindings(clone, freshHit);
        Object.assign(clone, merged, { id: clone.id, status: prior.status });
        transitions.push({
          id: clone.id,
          from: prior.status,
          to: clone.status,
          transition: 'still-open',
          reason: fixedIdSet.has(clone.id) ? 'reproducer-still-failing' : 'persisted-in-rescan',
        });
      }
    } else if (clone.status === 'verified-fixed') {
      if (freshHit) {
        const merged = mergeTwoFindings(clone, freshHit);
        Object.assign(clone, merged, { id: clone.id, status: 'open', reopened: true });
        transitions.push({
          id: clone.id,
          from: 'verified-fixed',
          to: 'open',
          transition: 'reopened',
          reason: 'reintroduced-in-rescan',
        });
      }
    } else if (clone.status === 'waived') {
      if (!isWaiverValid(clone.waiver, nowMs)) {
        if (freshHit) {
          const merged = mergeTwoFindings(clone, freshHit);
          Object.assign(clone, merged, { id: clone.id });
        }
        clone.status = 'open';
        clone.waiverExpired = true;
        clone.reopened = true;
        transitions.push({
          id: clone.id,
          from: 'waived',
          to: 'open',
          transition: 'reopened',
          reason: 'waiver-expired',
        });
      }
      // Active valid waiver stays 'waived' (suppressed even if freshHit is present)
    }

    updated.push(clone);
  }

  // Append any newly introduced regressions
  const priorFps = new Set(priorFindings.map((f) => f.fingerprint));
  const seenFreshFps = new Set();
  let nextNum = Math.max(updated.length, maxPriorNum) + 1;
  for (const fresh of freshFindings) {
    if (!fresh || !fresh.fingerprint || priorFps.has(fresh.fingerprint) || seenFreshFps.has(fresh.fingerprint)) {
      continue;
    }
    seenFreshFps.add(fresh.fingerprint);
    const reg = { ...fresh, id: `TF-${String(nextNum++).padStart(3, '0')}` };
    updated.push(reg);
    transitions.push({ id: reg.id, from: 'none', to: 'open', transition: 'regression', reason: 'regression-detected' });
  }

  return {
    findings: updated,
    transitions,
    summary: summarizeCounts(updated),
  };
}

module.exports = {
  collectBoundarySets,
  mapRouteToSourceFile,
  importEdgelordBreaches,
  correlateFindings,
  summarizeCounts,
  reverifyFindings,
};
