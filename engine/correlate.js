'use strict';
// Cross-Tool Correlation, Crew Peer Enrichment, Confidence Upgrade & Re-Verification Engine (engine/correlate.js).

const {
  MAX_FINDINGS,
  SEVERITY_ORDER,
  VERIFICATION_ORDER,
  buildCanonicalFinding,
  computeFindingFingerprint,
  normalizeAdvisoryIds,
  normalizePackageName,
} = require('./ingest/common');
const { normalizeRepoRelPath, sanitizeText } = require('../lib/censor');
const { REACHABILITY_FACTORS, computeReachabilityFactor } = require('./attack-graph');
const { resolvePackageReachability } = require('./sbom-reach');
const { BUILTIN_CWE_CAPEC_CORE } = require('./datasets');

const VEX_PRIORITY = Object.freeze({
  affected: 3,
  under_investigation: 2,
  not_affected: 1,
});

function getMapOrObj(collection, key) {
  if (!collection || !key) return null;
  if (collection instanceof Map) {
    return collection.has(key) ? collection.get(key) : null;
  }
  if (typeof collection === 'object' && Object.prototype.hasOwnProperty.call(collection, key)) {
    return collection[key];
  }
  return null;
}

function lookupExploitIntelForFinding(finding, datasetIntel) {
  const intel = datasetIntel && typeof datasetIntel === 'object' ? datasetIntel : null;
  const seedAdvisories = normalizeAdvisoryIds([
    finding && finding.advisories,
    finding && finding.title,
  ]);
  const visited = new Set();
  const queue = [...seedAdvisories];

  let kev = false;
  let kevDueDate = '';
  let epss = null;
  let osvMatched = false;
  const extraCwes = new Set();

  const recordKev = (entry) => {
    if (!entry) return;
    kev = true;
    const due = typeof entry === 'string'
      ? sanitizeText(entry, 32)
      : sanitizeText((entry.dueDate || entry.kevDueDate || ''), 32);
    if (due && (!kevDueDate || due < kevDueDate)) {
      kevDueDate = due;
    }
    if (entry && Array.isArray(entry.cwes)) {
      for (const c of entry.cwes) {
        if (typeof c === 'string' && c.trim()) extraCwes.add(c.trim().toUpperCase());
      }
    }
  };

  const recordEpss = (rawVal) => {
    const num = typeof rawVal === 'number'
      ? rawVal
      : (rawVal && typeof rawVal === 'object' ? Number(rawVal.epss) : NaN);
    if (!Number.isFinite(num)) return;
    const clamped = Math.max(0, Math.min(1, Math.round(num * 100000) / 100000));
    if (epss === null || clamped > epss) epss = clamped;
  };

  const recordOsv = (entry) => {
    if (!entry || typeof entry !== 'object') return;
    osvMatched = true;
    if (Array.isArray(entry.cwes)) {
      for (const c of entry.cwes) {
        if (typeof c === 'string' && c.trim()) extraCwes.add(c.trim().toUpperCase());
      }
    }
    const aliases = normalizeAdvisoryIds([entry.id, entry.aliases]);
    for (const al of aliases) {
      if (!visited.has(al)) queue.push(al);
    }
  };

  if (intel) {
    // Check package-level OSV matches first so GHSA/CVE aliases can feed KEV/EPSS lookups
    const normPkg = normalizePackageName(finding && finding.packageName);
    if (normPkg && intel.osvByPackage) {
      const pkgEntries = getMapOrObj(intel.osvByPackage, normPkg.toLowerCase()) ||
        getMapOrObj(intel.osvByPackage, normPkg);
      if (Array.isArray(pkgEntries) && pkgEntries.length > 0) {
        if (seedAdvisories.length === 0) {
          for (const rec of pkgEntries) recordOsv(rec);
        } else {
          const seedSet = new Set(seedAdvisories);
          for (const rec of pkgEntries) {
            const recIds = normalizeAdvisoryIds([rec && rec.id, rec && rec.aliases]);
            if (recIds.some((id) => seedSet.has(id))) {
              recordOsv(rec);
            }
          }
        }
      }
    }

    while (queue.length > 0 && visited.size < 64) {
      const adv = queue.shift();
      if (!adv || visited.has(adv)) continue;
      visited.add(adv);

      const isCve = /^CVE-\d{4}-\d{4,}$/i.test(adv);
      if (isCve) {
        if (typeof intel.lookupCve === 'function') {
          const hit = intel.lookupCve(adv);
          if (hit) {
            if (hit.kev) recordKev(hit.kevEntry || { dueDate: hit.kevDueDate || '' });
            if (hit.epss !== null && hit.epss !== undefined) recordEpss(hit.epss);
            if (hit.osv) recordOsv(hit.osv);
          }
        } else {
          const kevHit = getMapOrObj(intel.kevByCve, adv);
          if (kevHit) recordKev(kevHit);
          const epssHit = getMapOrObj(intel.epssByCve, adv);
          if (epssHit !== null && epssHit !== undefined) recordEpss(epssHit);
        }
      }

      if (typeof intel.lookupAdvisory === 'function') {
        const osvHit = intel.lookupAdvisory(adv);
        if (osvHit) recordOsv(osvHit);
      } else {
        const osvHit = getMapOrObj(intel.osvById, adv);
        if (osvHit) recordOsv(osvHit);
      }
    }
  }

  // Resolve CWE -> CAPEC mappings (synced bundle or built-in OWASP core fallback)
  const allCwes = [...new Set([...(Array.isArray(finding && finding.cwe) ? finding.cwe : []), ...extraCwes])];
  let capec = [];
  if (intel && typeof intel.lookupCapecForCwes === 'function') {
    capec = intel.lookupCapecForCwes(allCwes);
  } else {
    const capSet = new Set();
    for (const cwe of allCwes) {
      const fromIntel = intel && intel.cweToCapec ? getMapOrObj(intel.cweToCapec, cwe) : null;
      const list = Array.isArray(fromIntel) ? fromIntel : BUILTIN_CWE_CAPEC_CORE[cwe];
      if (Array.isArray(list)) {
        for (const cap of list) {
          if (typeof cap === 'string' && cap.trim()) capSet.add(cap.trim().toUpperCase());
        }
      }
    }
    capec = [...capSet].sort();
  }

  return { kev, kevDueDate, epss, osvMatched, capec };
}

function resolveEffectiveReachabilityFactor(finding, { hasAttackGraph = false } = {}) {
  const ver = finding && finding.verification;
  const reach = finding && finding.reachability;
  if (reach && typeof reach === 'object') {
    if (reach.unreachableStatic && (ver === 'dast-confirmed' || ver === 'test-confirmed')) {
      return REACHABILITY_FACTORS.unguardedEntry;
    }
    if (typeof reach.reachabilityFactor === 'number' && Number.isFinite(reach.reachabilityFactor)) {
      return Math.max(0, Math.min(1, Math.round(reach.reachabilityFactor * 100) / 100));
    }
    if (reach.reachableFromEntry) {
      return reach.unguardedPath
        ? REACHABILITY_FACTORS.unguardedEntry
        : REACHABILITY_FACTORS.guardedEntry;
    }
    if (reach.unreachableStatic) {
      return REACHABILITY_FACTORS.unreachableStatic;
    }
  }
  if (ver === 'dast-confirmed' || ver === 'test-confirmed') {
    return REACHABILITY_FACTORS.unguardedEntry;
  }
  if (hasAttackGraph && finding && finding.location && finding.location.file && finding.location.sink !== 'supply') {
    return ver === 'static-only'
      ? REACHABILITY_FACTORS.unreachableStatic
      : REACHABILITY_FACTORS.guardedEntry;
  }
  return REACHABILITY_FACTORS.graphAbsent;
}

function resolveVexStatus(finding, reachabilityFactor) {
  if (finding && finding.status === 'false-positive') return 'not_affected';
  const reach = finding && finding.reachability;
  if (reach && typeof reach.vexStatus === 'string' && VEX_PRIORITY[reach.vexStatus]) {
    return reach.vexStatus;
  }
  if (reach && reach.reachableFromEntry) return 'affected';
  const ver = finding && finding.verification;
  if (ver === 'dast-confirmed' || ver === 'test-confirmed') return 'affected';
  const isSupply = Boolean((finding && finding.location && finding.location.sink === 'supply') || (finding && finding.packageName));
  if (isSupply && reachabilityFactor <= REACHABILITY_FACTORS.unreachableStatic) {
    return 'not_affected';
  }
  return 'under_investigation';
}

function computeExploitPriority(finding, { datasetIntel = null, hasAttackGraph = false } = {}) {
  const intel = lookupExploitIntelForFinding(finding, datasetIntel);
  const reachabilityFactor = resolveEffectiveReachabilityFactor(finding, { hasAttackGraph });
  const vexStatus = resolveVexStatus(finding, reachabilityFactor);

  const rawCvss = finding && finding.cvss && typeof finding.cvss.score === 'number' && Number.isFinite(finding.cvss.score)
    ? finding.cvss.score
    : 0;
  const cvssNorm = Math.max(0, Math.min(10, rawCvss)) / 10;

  const hasEpssOrKev = Boolean(intel.kev || intel.epss !== null);
  const basis = hasEpssOrKev ? 'epss-kev-reachability' : 'cvss-reachability-fallback';

  let rawScore = 0;
  if (basis === 'epss-kev-reachability') {
    if (intel.kev) {
      const effEpss = intel.epss !== null ? intel.epss : 0.75;
      rawScore = (70 + (20 * effEpss) + (10 * cvssNorm)) * reachabilityFactor;
    } else {
      rawScore = ((intel.epss * 65) + (cvssNorm * 35)) * reachabilityFactor;
    }
  } else {
    rawScore = (cvssNorm * 100) * reachabilityFactor;
  }

  const score = Math.max(0, Math.min(100, Math.round(rawScore * 10) / 10));

  return {
    score,
    epss: intel.epss,
    kev: intel.kev,
    kevDueDate: intel.kevDueDate,
    reachabilityFactor,
    capec: intel.capec,
    osvMatched: intel.osvMatched,
    vexStatus,
    basis,
  };
}

function mergeExploitPriority(pa, pb) {
  if (!pa && !pb) return undefined;
  if (!pa) return { ...pb, capec: Array.isArray(pb.capec) ? [...pb.capec] : [] };
  if (!pb) return { ...pa, capec: Array.isArray(pa.capec) ? [...pa.capec] : [] };

  const kev = Boolean(pa.kev || pb.kev);
  const dueDates = [pa.kevDueDate, pb.kevDueDate].filter((d) => typeof d === 'string' && d.trim()).sort();
  const kevDueDate = dueDates[0] || '';
  const epssCandidates = [pa.epss, pb.epss].filter((v) => typeof v === 'number' && Number.isFinite(v));
  const epss = epssCandidates.length > 0 ? Math.max(...epssCandidates) : null;
  const reachabilityFactor = Math.max(
    Number.isFinite(pa.reachabilityFactor) ? pa.reachabilityFactor : 0,
    Number.isFinite(pb.reachabilityFactor) ? pb.reachabilityFactor : 0
  );
  const capec = [...new Set([...(pa.capec || []), ...(pb.capec || [])])].sort();
  const osvMatched = Boolean(pa.osvMatched || pb.osvMatched);
  const vexStatus = (VEX_PRIORITY[pb.vexStatus] || 0) > (VEX_PRIORITY[pa.vexStatus] || 0)
    ? pb.vexStatus
    : (pa.vexStatus || pb.vexStatus || 'under_investigation');
  const basis = (pa.basis === 'epss-kev-reachability' || pb.basis === 'epss-kev-reachability')
    ? 'epss-kev-reachability'
    : 'cvss-reachability-fallback';
  const score = Math.max(
    0,
    Math.min(100, Math.max(Number(pa.score) || 0, Number(pb.score) || 0))
  );

  return {
    score,
    epss,
    kev,
    kevDueDate,
    reachabilityFactor,
    capec,
    osvMatched,
    vexStatus,
    basis,
  };
}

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
  const factor = (r) => (typeof r.reachabilityFactor === 'number' && Number.isFinite(r.reachabilityFactor))
    ? r.reachabilityFactor
    : (r.reachableFromEntry ? (r.unguardedPath ? 1.0 : 0.75) : 0.25);
  const score = (r) => (factor(r) * 10) + (r.reachableFromEntry ? 2 : 0) + (r.unguardedPath ? 1 : 0);
  const winner = score(rb) > score(ra) ? rb : ra;
  const mergedFiles = (Array.isArray(ra.importedByFiles) || Array.isArray(rb.importedByFiles))
    ? [...new Set([...(ra.importedByFiles || []), ...(rb.importedByFiles || [])])].sort().slice(0, 12)
    : null;
  return mergedFiles ? { ...winner, importedByFiles: mergedFiles } : winner;
}

function mergeTwoFindings(a, b) {
  const sev = SEVERITY_ORDER[b.severity] > SEVERITY_ORDER[a.severity] ? b.severity : a.severity;
  const ver = VERIFICATION_ORDER[b.verification] > VERIFICATION_ORDER[a.verification] ? b.verification : a.verification;
  const score = Math.max(a.cvss.score || 0, b.cvss.score || 0);
  const cwe = [...new Set([...(a.cwe || []), ...(b.cwe || [])])];
  const owasp = [...new Set([...(a.owasp || []), ...(b.owasp || [])])];
  const advisories = normalizeAdvisoryIds([...(a.advisories || []), ...(b.advisories || [])]);
  const packageName = a.packageName || b.packageName || '';
  const tools = [...new Set([...(a.tools || []), ...(b.tools || [])])].sort();
  const prismMax = Math.max(Number(a.prismRiskScore) || 0, Number(b.prismRiskScore) || 0);
  const bestReach = pickBetterReachability(a.reachability, b.reachability);
  const mergedPriority = mergeExploitPriority(a.exploitPriority, b.exploitPriority);

  const merged = {
    ...a,
    cwe,
    owasp,
    advisories,
    packageName,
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
    if (bestReach.unreachableStatic && (ver === 'dast-confirmed' || ver === 'test-confirmed')) {
      const upgraded = { ...bestReach, reachableFromEntry: true, reachabilityFactor: REACHABILITY_FACTORS.unguardedEntry };
      delete upgraded.unreachableStatic;
      merged.reachability = upgraded;
    } else {
      merged.reachability = bestReach;
    }
  }
  if (mergedPriority) {
    merged.exploitPriority = mergedPriority;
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
    datasetIntel = null,
    packageReachability = null,
    nowMs = Date.now(),
  } = context;

  const reachableByFile = (attackSurface && attackSurface.reachableByFile && typeof attackSurface.reachableByFile === 'object')
    ? attackSurface.reachableByFile
    : null;
  const hasAttackGraph = Boolean(reachableByFile);

  const { extFiles, bridges, fileBoundaries } = collectBoundarySets(neckbeard);
  const edgelordFindings = importEdgelordBreaches(edgelord);
  const combined = [...rawFindings, ...edgelordFindings].slice(0, MAX_FINDINGS);

  const byFingerprint = new Map();
  const expiredWaivers = [];

  for (const item of combined) {
    const f = buildCanonicalFinding(item);
    const originalRoute = f.location.route;
    const isSupplyFinding = f.location.sink === 'supply' || Boolean(f.packageName);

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

    // Enrich with package-level SBOM reachability (for SCA/supply findings) or file-level attack-surface reachability
    let resolvedViaPackage = false;
    if (isSupplyFinding && packageReachability) {
      const pkgReach = f.packageName
        ? resolvePackageReachability(packageReachability, f.packageName)
        : null;
      if (pkgReach) {
        resolvedViaPackage = true;
        const importedFiles = Array.isArray(pkgReach.importedByFiles) ? pkgReach.importedByFiles.slice(0, 12) : [];
        const pkgFactor = computeReachabilityFactor(pkgReach, { hasAttackGraph: true });
        f.reachability = {
          reachableFromEntry: Boolean(pkgReach.reachableFromEntry),
          unguardedPath: Boolean(pkgReach.unguardedPath),
          reachabilityFactor: pkgFactor,
          vexStatus: pkgReach.vexStatus || (pkgReach.reachableFromEntry ? 'affected' : 'not_affected'),
          importedByFiles: importedFiles,
          entryMethod: pkgReach.entryMethod || '',
          entryRoute: pkgReach.entryRoute || '',
          pathId: pkgReach.pathId || '',
          ...(!pkgReach.reachableFromEntry && importedFiles.length === 0 ? { unreachableStatic: true } : {}),
        };
        if (pkgReach.reachableFromEntry) {
          if (!f.location.route && pkgReach.entryRoute) f.location.route = pkgReach.entryRoute;
          if (!f.location.method && pkgReach.entryMethod) f.location.method = pkgReach.entryMethod;
        }
      }
    }

    if (!resolvedViaPackage && reachableByFile && f.location.file) {
      const reach = Object.prototype.hasOwnProperty.call(reachableByFile, f.location.file)
        ? reachableByFile[f.location.file]
        : null;
      if (reach) {
        const reachabilityFactor = computeReachabilityFactor(reach, { hasAttackGraph: true });
        f.reachability = {
          reachableFromEntry: true,
          unguardedPath: Boolean(reach.unguardedPath),
          reachabilityFactor,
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
          reachabilityFactor: REACHABILITY_FACTORS.unreachableStatic,
          unreachableStatic: true,
        };
      }
    }

    // Recompute canonical fingerprint after route-to-file mapping so SAST + DAST merge cleanly.
    // For fileless SCA/SBOM findings promoted onto an entryRoute, preserve the original route
    // in the fingerprint so two distinct vulnerable packages imported by the same route stay distinct.
    const routeForFingerprint = (isSupplyFinding && !f.location.file && !originalRoute)
      ? originalRoute
      : f.location.route;
    f.fingerprint = computeFindingFingerprint({
      file: f.location.file,
      route: routeForFingerprint,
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

    f.exploitPriority = computeExploitPriority(f, { datasetIntel, hasAttackGraph });

    const prev = byFingerprint.get(f.fingerprint);
    if (!prev) {
      byFingerprint.set(f.fingerprint, f);
    } else {
      const merged = mergeTwoFindings(prev, f);
      merged.exploitPriority = computeExploitPriority(merged, { datasetIntel, hasAttackGraph });
      byFingerprint.set(f.fingerprint, merged);
    }
  }

  // Deterministic sort: open before closed, KEV-listed reachable first, EPSS x KEV x Reachability score DESC,
  // severity DESC, verification DESC, bridge DESC, reachability DESC, PRISM DESC, file ASC, line ASC
  const sorted = [...byFingerprint.values()].sort((a, b) => {
    const aOpen = a.status === 'open' || a.status === 'in-remediation' ? 1 : 0;
    const bOpen = b.status === 'open' || b.status === 'in-remediation' ? 1 : 0;
    if (bOpen !== aOpen) return bOpen - aOpen;
    const aKevReach = (a.exploitPriority && a.exploitPriority.kev && a.exploitPriority.reachabilityFactor >= REACHABILITY_FACTORS.guardedEntry) ? 1 : 0;
    const bKevReach = (b.exploitPriority && b.exploitPriority.kev && b.exploitPriority.reachabilityFactor >= REACHABILITY_FACTORS.guardedEntry) ? 1 : 0;
    if (bKevReach !== aKevReach) return bKevReach - aKevReach;
    const prioDiff = (Number(b.exploitPriority && b.exploitPriority.score) || 0) - (Number(a.exploitPriority && a.exploitPriority.score) || 0);
    if (prioDiff !== 0) return prioDiff;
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
    const fileCmp = (a.location.file || a.location.route || a.packageName || '').localeCompare(
      b.location.file || b.location.route || b.packageName || ''
    );
    if (fileCmp !== 0) return fileCmp;
    const lineDiff = (a.location.line || 0) - (b.location.line || 0);
    if (lineDiff !== 0) return lineDiff;
    return String(a.fingerprint || '').localeCompare(String(b.fingerprint || ''));
  });

  // Assign deterministic sequential TF-001..TF-N IDs (preserving explicit IDs only if unique)
  const assigned = sorted.map((f, idx) => ({
    ...f,
    id: `TF-${String(idx + 1).padStart(3, '0')}`,
  }));

  const result = {
    findings: assigned,
    expiredWaivers,
    summary: summarizeCounts(assigned),
  };
  if (datasetIntel && typeof datasetIntel === 'object') {
    if (Array.isArray(datasetIntel.missingDatasets)) {
      result.missingDatasets = [...datasetIntel.missingDatasets];
    }
    if (Array.isArray(datasetIntel.notChecked)) {
      result.notChecked = [...datasetIntel.notChecked];
    }
  }
  return result;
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
  computeExploitPriority,
  mergeTwoFindings,
  correlateFindings,
  summarizeCounts,
  reverifyFindings,
};
