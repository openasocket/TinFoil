'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const net = require('net');
const os = require('os');
const path = require('path');
const tls = require('tls');
const { performance } = require('perf_hooks');

const { buildAttackSurfaceGraph } = require('../engine/attack-graph');
const {
  REACHABILITY_FACTORS,
  VEX_STATUS,
  buildPackageReachabilityIndex,
} = require('../engine/sbom-reach');
const {
  MAX_SUMMARY_BYTES,
  loadExploitIntel,
  queryDatasetSummary,
} = require('../engine/datasets');
const { ingestText } = require('../engine/ingest');
const { correlateFindings } = require('../engine/correlate');
const { emitFindingsJson } = require('../engine/emit/registers');
const { emitSarifDocument } = require('../engine/emit/sarif');
const {
  MAX_HANDOFF_BYTES,
  VALID_HANDOFF_TARGETS,
  emitCrewHandoffBrief,
} = require('../engine/emit/crew-handoff');
const {
  MAX_DIFF_BYTES,
  GATE_FAIL_EXIT_CODE,
  diffAuditSnapshots,
} = require('../engine/diff');
const { checkCrewStoreJson } = require('../lib/censor');

// ---------------------------------------------------------------------------
// Hermetic Benchmark Helpers
// ---------------------------------------------------------------------------

function mkTempDir(t, prefix = 'tinfoil-tier3-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  if (t && typeof t.after === 'function') {
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  }
  return dir;
}

function sha256Hex(content) {
  return crypto.createHash('sha256').update(content).digest('hex');
}

function writeFiles(root, files) {
  for (const [rel, body] of Object.entries(files)) {
    const full = path.join(root, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, body, 'utf8');
  }
}

function writeDatasetBundle(configDir, datasetId, fileMap, version = '2026-12-07') {
  const datasetDir = path.join(configDir, 'datasets', datasetId);
  fs.mkdirSync(datasetDir, { recursive: true });

  const files = [];
  for (const [relPath, spec] of Object.entries(fileMap)) {
    const content = typeof spec === 'string' || Buffer.isBuffer(spec) ? spec : spec.content;
    const role = (spec && typeof spec === 'object' && !Buffer.isBuffer(spec) && spec.role) || undefined;
    const fullPath = path.join(datasetDir, relPath);
    fs.mkdirSync(path.dirname(fullPath), { recursive: true });
    fs.writeFileSync(fullPath, content);
    files.push({
      path: relPath,
      sha256: sha256Hex(content),
      ...(role ? { role } : {}),
    });
  }

  const pointer = {
    schemaVersion: 1,
    dataset: datasetId,
    version,
    updatedAt: '2026-12-07T00:00:00Z',
    files,
  };
  fs.writeFileSync(path.join(datasetDir, 'current.json'), JSON.stringify(pointer, null, 2) + '\n', 'utf8');
}

function withNetworkBlocked(fn) {
  const originals = {
    httpRequest: http.request,
    httpGet: http.get,
    httpsRequest: https.request,
    httpsGet: https.get,
    netConnect: net.connect,
    netCreateConnection: net.createConnection,
    tlsConnect: tls.connect,
    fetch: globalThis.fetch,
  };
  const fail = (api) => () => {
    throw new Error(`Unexpected outbound network call via ${api} during offline benchmark`);
  };
  http.request = fail('http.request');
  http.get = fail('http.get');
  https.request = fail('https.request');
  https.get = fail('https.get');
  net.connect = fail('net.connect');
  net.createConnection = fail('net.createConnection');
  tls.connect = fail('tls.connect');
  globalThis.fetch = fail('globalThis.fetch');
  try {
    return fn();
  } finally {
    http.request = originals.httpRequest;
    http.get = originals.httpGet;
    https.request = originals.httpsRequest;
    https.get = originals.httpsGet;
    net.connect = originals.netConnect;
    net.createConnection = originals.netCreateConnection;
    tls.connect = originals.tlsConnect;
    globalThis.fetch = originals.fetch;
  }
}

function computeCanonicalIntelHash(intel) {
  const hash = crypto.createHash('sha256');
  const kevKeys = [...intel.kevByCve.keys()].sort();
  for (const k of kevKeys) {
    const v = intel.kevByCve.get(k);
    hash.update(`KEV|${k}|${v.dueDate}|${v.ransomware}|${v.cwes.join(',')}\n`, 'utf8');
  }
  const epssKeys = [...intel.epssByCve.keys()].sort();
  for (const k of epssKeys) {
    const v = intel.epssByCve.get(k);
    hash.update(`EPSS|${k}|${v.epss}|${v.percentile}\n`, 'utf8');
  }
  return hash.digest('hex');
}

// ---------------------------------------------------------------------------
// Benchmark 1: 100-CVE SBOM Reachability (>= 80% Demotion, 100% Reachable KEVs in Top 10)
// ---------------------------------------------------------------------------

test('Tier 3 benchmark: 100-CVE SBOM achieves >= 80% unreachable CVE demotion while keeping 100% of reachable KEVs in Top 10', (t) => {
  const repo = mkTempDir(t, 'tinfoil-bench-100cve-');
  const cfgDir = mkTempDir(t, 'tinfoil-bench-100cfg-');

  // 100 packages total:
  //   - 6 reachable KEVs (4 unguarded entry @ 1.0, 2 guarded entry @ 0.75, moderate CVSS 6.5-7.8)
  //   - 6 reachable non-KEVs (3 unguarded @ 1.0, 3 guarded @ 0.75)
  //   - 88 unreachable / dev-only packages (including 4 unreachable critical KEVs + 84 CVSS 9.1-9.8 criticals!)
  const reachableKevPkgs = Array.from({ length: 6 }, (_, i) => `reach-kev-pkg-${String(i + 1).padStart(2, '0')}`);
  const reachableNonKevPkgs = Array.from({ length: 6 }, (_, i) => `reach-nonkev-pkg-${String(i + 1).padStart(2, '0')}`);
  const unusedPkgs = Array.from({ length: 88 }, (_, i) => `unused-dep-pkg-${String(i + 1).padStart(2, '0')}`);

  const dependencies = {};
  const devDependencies = {};
  for (const p of [...reachableKevPkgs, ...reachableNonKevPkgs]) dependencies[p] = '1.0.0';
  for (let i = 0; i < unusedPkgs.length; i += 1) {
    if (i < 44) dependencies[unusedPkgs[i]] = '1.0.0';
    else devDependencies[unusedPkgs[i]] = '1.0.0';
  }

  writeFiles(repo, {
    'package.json': JSON.stringify({ name: 'bench-100-cve', dependencies, devDependencies }, null, 2),
    'src/routes/public.js': [
      ...reachableKevPkgs.slice(0, 4).map((p, i) => `const rk${i} = require('${p}');`),
      ...reachableNonKevPkgs.slice(0, 3).map((p, i) => `const rn${i} = require('${p}');`),
      "app.post('/api/public/ingest', (req, res) => {",
      '  return res.json([rk0, rk1, rk2, rk3, rn0, rn1, rn2].map((m) => m.run(req.body)));',
      '});',
    ].join('\n'),
    'src/routes/admin.js': [
      ...reachableKevPkgs.slice(4, 6).map((p, i) => `const grk${i} = require('${p}');`),
      ...reachableNonKevPkgs.slice(3, 6).map((p, i) => `const grn${i} = require('${p}');`),
      "app.post('/api/admin/sync', requireAuth, (req, res) => {",
      '  return res.json([grk0, grk1, grn0, grn1, grn2].map((m) => m.sync(req.body)));',
      '});',
    ].join('\n'),
    // Test-only imports MUST NOT make unused/dev-only packages reachable
    'test/fixtures.test.js': [
      ...unusedPkgs.slice(0, 10).map((p, i) => `const dev${i} = require('${p}');`),
      'console.log(dev0);',
    ].join('\n'),
  });

  const components = [];
  const vulnerabilities = [];
  const kevVulns = [];
  const epssRows = ['cve,epss,percentile'];
  const reachableKevCves = [];

  // Put unused critical CVEs FIRST in the SBOM to ensure sorting (not input order) promotes reachable KEVs!
  for (let i = 0; i < unusedPkgs.length; i += 1) {
    const pkg = unusedPkgs[i];
    const cve = `CVE-2026-${String(20001 + i)}`;
    const ref = `ref-unused-${i + 1}`;
    components.push({ 'bom-ref': ref, name: pkg, version: '1.0.0', purl: `pkg:npm/${pkg}@1.0.0` });
    // Intentionally reuse CWE-1104 / CWE-1321 / CWE-79 across many CVEs to verify zero fingerprint collapse
    const cweCode = [1104, 1321, 79][i % 3];
    vulnerabilities.push({
      id: cve,
      description: `Critical unused dependency vulnerability in ${pkg}`,
      cwes: [cweCode],
      ratings: [{ severity: 'critical', score: 9.8 }],
      affects: [{ ref }],
    });
    if (i < 4) {
      // 4 unreachable KEVs to confirm they stay demoted below reachable KEVs
      kevVulns.push({
        cveID: cve,
        vendorProject: 'UnusedCorp',
        product: pkg,
        vulnerabilityName: `Unused KEV ${i + 1}`,
        dueDate: '2026-12-30',
        cwes: [`CWE-${cweCode}`],
      });
      epssRows.push(`${cve},0.95000,0.99800`);
    } else {
      epssRows.push(`${cve},${(0.15 + ((i % 70) / 100)).toFixed(5)},0.85000`);
    }
  }

  for (let i = 0; i < reachableNonKevPkgs.length; i += 1) {
    const pkg = reachableNonKevPkgs[i];
    const cve = `CVE-2026-${String(30001 + i)}`;
    const ref = `ref-rnk-${i + 1}`;
    components.push({ 'bom-ref': ref, name: pkg, version: '1.0.0', purl: `pkg:npm/${pkg}@1.0.0` });
    vulnerabilities.push({
      id: cve,
      description: `Reachable non-KEV vulnerability in ${pkg}`,
      cwes: [1104],
      ratings: [{ severity: 'high', score: 8.2 }],
      affects: [{ ref }],
    });
    epssRows.push(`${cve},0.62000,0.92000`);
  }

  // Place reachable KEVs LAST in the SBOM with moderate CVSS (6.5 - 7.8)
  for (let i = 0; i < reachableKevPkgs.length; i += 1) {
    const pkg = reachableKevPkgs[i];
    const cve = `CVE-2026-${String(10001 + i)}`;
    const ref = `ref-rkev-${i + 1}`;
    reachableKevCves.push(cve);
    components.push({ 'bom-ref': ref, name: pkg, version: '1.0.0', purl: `pkg:npm/${pkg}@1.0.0` });
    vulnerabilities.push({
      id: cve,
      description: `Reachable actively exploited vulnerability in ${pkg}`,
      cwes: [1104],
      ratings: [{ severity: 'high', score: Number((6.5 + (i * 0.25)).toFixed(1)) }],
      affects: [{ ref }],
    });
    kevVulns.push({
      cveID: cve,
      vendorProject: 'ActiveCorp',
      product: pkg,
      vulnerabilityName: `Active Reachable KEV ${i + 1}`,
      dueDate: `2026-12-${String(15 + i).padStart(2, '0')}`,
      knownRansomwareCampaignUse: 'Known',
      cwes: ['CWE-1104'],
    });
    epssRows.push(`${cve},${(0.74 + (i * 0.03)).toFixed(5)},0.99000`);
  }

  writeDatasetBundle(cfgDir, 'cisa-kev-epss', {
    'kev.json': { content: JSON.stringify({ vulnerabilities: kevVulns }), role: 'kev' },
    'epss.csv': { content: epssRows.join('\n') + '\n', role: 'epss' },
  });

  const sbomJson = JSON.stringify({ bomFormat: 'CycloneDX', components, vulnerabilities });
  const sbomIngested = ingestText(sbomJson, { format: 'sbom' });
  assert.equal(sbomIngested.findings.length, 100, 'SBOM adapter must emit all 100 CVEs');

  // Also include a duplicate Trivy report for the first reachable KEV to verify cross-tool SCA dedup
  const dupTrivy = ingestText(JSON.stringify({
    Results: [{
      Target: 'package-lock.json',
      Vulnerabilities: [{
        VulnerabilityID: reachableKevCves[0],
        PkgName: reachableKevPkgs[0],
        InstalledVersion: '1.0.0',
        Severity: 'HIGH',
        CweIDs: ['CWE-1104'],
        Title: 'Duplicate Trivy hit for reachable KEV 1',
      }],
    }],
  }), { format: 'sbom' });

  const attackSurface = buildAttackSurfaceGraph(repo);
  const pkgIndex = buildPackageReachabilityIndex(repo, attackSurface);
  const datasetIntel = withNetworkBlocked(() => loadExploitIntel({ CREW_CONFIG_DIR: cfgDir, CREW_ENCLAVE: '1' }));

  const correlated = correlateFindings([...sbomIngested.findings, ...dupTrivy.findings], {
    attackSurface,
    packageReachability: pkgIndex,
    datasetIntel,
  });

  // 100 distinct CVEs preserved, duplicate Trivy hit deduplicated cleanly
  assert.equal(correlated.findings.length, 100, 'all 100 distinct SBOM CVEs must survive correlation without collapsing');

  // Assert >= 80% unreachable CVE demotion
  const demoted = correlated.findings.filter(
    (f) => f.exploitPriority.reachabilityFactor === REACHABILITY_FACTORS.unusedOrDevOnly
      && f.exploitPriority.vexStatus === VEX_STATUS.notAffected
      && Boolean(f.reachability && f.reachability.unreachableStatic)
  );
  const demotionRatio = demoted.length / correlated.findings.length;
  assert.equal(demoted.length, 88, 'all 88 unused/dev-only CVEs must be demoted to 0.25 / not_affected');
  assert.ok(
    demotionRatio >= 0.80,
    `expected >= 80% unreachable CVE demotion, got ${(demotionRatio * 100).toFixed(1)}%`
  );

  // Assert 100% of reachable KEVs appear in the Top 10
  const top10 = correlated.findings.slice(0, 10);
  const top10Cves = new Set(top10.flatMap((f) => f.advisories));
  const reachableKevsInTop10 = reachableKevCves.filter((cve) => top10Cves.has(cve));
  assert.equal(
    reachableKevsInTop10.length,
    reachableKevCves.length,
    `expected 100% (${reachableKevCves.length}) of reachable KEVs in Top 10, found ${reachableKevsInTop10.length}`
  );

  // Every reachable KEV must strictly outrank every demoted CVSS 9.8 unused CVE
  const lowestReachableKevScore = Math.min(
    ...correlated.findings
      .filter((f) => f.advisories.some((id) => reachableKevCves.includes(id)))
      .map((f) => f.exploitPriority.score)
  );
  const highestDemotedScore = Math.max(...demoted.map((f) => f.exploitPriority.score));
  assert.ok(
    lowestReachableKevScore > highestDemotedScore,
    `expected lowest reachable KEV (${lowestReachableKevScore}) > highest demoted CVSS 9.8 (${highestDemotedScore})`
  );
});

// ---------------------------------------------------------------------------
// Benchmark 2: 1.5k KEV + 50k EPSS Dataset Load Time (< 500 ms) & Deterministic Hashes
// ---------------------------------------------------------------------------

test('Tier 3 benchmark: 1.5k KEV + 50k EPSS dataset loads offline in < 500 ms with deterministic content hashes', (t) => {
  const cfgDir = mkTempDir(t, 'tinfoil-bench-50k-');

  const kevCount = 1500;
  const epssCount = 50000;
  const vulns = new Array(kevCount);
  for (let i = 0; i < kevCount; i += 1) {
    const idNum = 10000 + i;
    vulns[i] = {
      cveID: `CVE-2025-${idNum}`,
      vendorProject: `Vendor${i % 200}`,
      product: `Product${i % 400}`,
      vulnerabilityName: `Actively Exploited Flaw #${i + 1}`,
      dateAdded: '2025-06-01',
      dueDate: '2025-06-22',
      knownRansomwareCampaignUse: i % 4 === 0 ? 'Known' : 'Unknown',
      cwes: [i % 2 === 0 ? 'CWE-89' : 'CWE-78'],
    };
  }
  const kevText = JSON.stringify({ catalogVersion: '2026.12.07', vulnerabilities: vulns });

  const epssLines = new Array(epssCount + 2);
  epssLines[0] = '#model_version:v2025.03.14,score_date:2026-12-07T00:00:00+0000';
  epssLines[1] = 'cve,epss,percentile';
  for (let i = 0; i < epssCount; i += 1) {
    const year = 2020 + (i % 6);
    const seq = 10000 + i;
    const score = ((i * 7919) % 100000) / 100000;
    const pct = ((i * 104729) % 100000) / 100000;
    epssLines[i + 2] = `CVE-${year}-${seq},${score.toFixed(5)},${pct.toFixed(5)}`;
  }
  const epssText = epssLines.join('\n') + '\n';

  writeDatasetBundle(cfgDir, 'cisa-kev-epss', {
    'kev.json': { content: kevText, role: 'kev' },
    'epss.csv': { content: epssText, role: 'epss' },
  });

  const env = { CREW_CONFIG_DIR: cfgDir, CREW_ENCLAVE: '1' };

  const run1 = withNetworkBlocked(() => {
    const t0 = performance.now();
    const intel = loadExploitIntel(env);
    const loadMs = performance.now() - t0;
    return { intel, loadMs };
  });

  const run2 = withNetworkBlocked(() => {
    const t0 = performance.now();
    const intel = loadExploitIntel(env);
    const loadMs = performance.now() - t0;
    return { intel, loadMs };
  });

  assert.equal(run1.intel.counts.kev, kevCount);
  assert.equal(run1.intel.counts.epss, epssCount);
  assert.equal(run2.intel.counts.kev, kevCount);
  assert.equal(run2.intel.counts.epss, epssCount);

  assert.ok(
    run1.loadMs < 500,
    `expected cold 1.5k KEV + 50k EPSS load < 500 ms, got ${run1.loadMs.toFixed(1)} ms`
  );
  assert.ok(
    run2.loadMs < 500,
    `expected warm 1.5k KEV + 50k EPSS load < 500 ms, got ${run2.loadMs.toFixed(1)} ms`
  );

  // Deterministic provenance & canonical loaded content hashes across repeated loads
  const hash1 = computeCanonicalIntelHash(run1.intel);
  const hash2 = computeCanonicalIntelHash(run2.intel);
  assert.match(hash1, /^[a-f0-9]{64}$/);
  assert.equal(hash1, hash2, 'repeated loads must yield deterministic content SHA-256 hashes');
  assert.equal(
    run1.intel.provenance['cisa-kev-epss'].manifestSha256,
    run2.intel.provenance['cisa-kev-epss'].manifestSha256
  );
  assert.deepEqual(
    run1.intel.provenance['cisa-kev-epss'].files,
    run2.intel.provenance['cisa-kev-epss'].files
  );

  // Summary query on 50k-entry dataset still obeys <= 8192 UTF-8 byte context ceiling
  const summary = withNetworkBlocked(() => queryDatasetSummary({ dataset: 'cisa-kev-epss', limit: 50, env }));
  assert.equal(summary.ok, true);
  assert.equal(summary.counts.kev, kevCount);
  assert.equal(summary.counts.epss, epssCount);
  assert.ok(Buffer.byteLength(JSON.stringify(summary), 'utf8') <= MAX_SUMMARY_BYTES);
});

// ---------------------------------------------------------------------------
// Benchmark 3: >= 98% Handoff & Diff Context-Byte Compression with 0 Dropped P0 KEVs
// ---------------------------------------------------------------------------

test('Tier 3 benchmark: handoff and diff achieve >= 98% context-byte compression with 0 dropped P0 KEVs', () => {
  const gitStamp = { gitCommit: 'a'.repeat(40), gitTree: 'b'.repeat(40), gitDirty: false };

  const makeRichFinding = (idx, overrides = {}) => {
    const id = overrides.id || `TF-${String(idx + 1).padStart(4, '0')}`;
    const fp = overrides.fingerprint || sha256Hex(`tier3-compress-${id}`);
    const base = {
      id,
      fingerprint: fp,
      title: `Finding ${id}: untrusted input reaches privileged sink in module_${idx % 45}`,
      cwe: ['CWE-89'],
      owasp: ['A03:2021-Injection'],
      advisories: [`CVE-2025-${String(30000 + idx)}`],
      packageName: `service-lib-${idx % 40}`,
      cvss: { version: '3.1', score: 7.5, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N' },
      severity: 'high',
      status: 'open',
      verification: idx % 2 === 0 ? 'sast-confirmed' : 'static-only',
      exploitPriority: {
        score: Number((30 + (idx % 50)).toFixed(1)),
        epss: Number((((idx % 60) + 5) / 100).toFixed(4)),
        kev: false,
        reachabilityFactor: 0.75,
        vexStatus: 'affected',
        basis: 'epss-kev-reachability',
        capec: ['CAPEC-66', 'CAPEC-7'],
      },
      location: {
        file: `src/services/module_${idx % 45}/handler_${idx % 12}.js`,
        line: 20 + (idx % 180),
        endLine: 25 + (idx % 180),
        route: `/api/v1/resources/${idx % 60}/items`,
        method: 'POST',
        param: `filter_param_${idx % 15}`,
        sink: 'sql',
        isBridge: idx % 5 === 0,
      },
      reachability: {
        reachableFromEntry: true,
        unguardedPath: idx % 3 === 0,
        reachabilityFactor: 0.75,
        entryMethod: 'POST',
        entryRoute: `/api/v1/resources/${idx % 60}/items`,
        callChain: [
          'src/server.js::dispatch',
          `src/services/module_${idx % 45}/router.js::routeReq`,
          `src/services/module_${idx % 45}/handler_${idx % 12}.js::handle`,
          'src/db/executor.js::executeRawQuery',
        ],
      },
      tools: ['semgrep', 'codeql'],
      evidence: {
        summary: `Detailed static dataflow trace #${idx + 1} showing unsanitized user parameter propagating through middleware into raw SQL query execution without parameterization or allow-list validation.`,
        rawRef: `.security-audit/raw/semgrep-${idx}.sarif`,
        redactionApplied: true,
      },
      remediation: {
        rootFix: 'Replace concatenated SQL strings with bound parameterized queries and enforce strict schema validation at the HTTP ingress boundary.',
        hostileTestHint: 'Replay crafted SQL metacharacter payload against the endpoint and assert HTTP 400 with zero query syntax error.',
        neckbeardBoundary: '[ext:http-in]->[int:sql]',
      },
    };

    return {
      ...base,
      ...overrides,
      cvss: { ...base.cvss, ...(overrides.cvss || {}) },
      exploitPriority: { ...base.exploitPriority, ...(overrides.exploitPriority || {}) },
      location: { ...base.location, ...(overrides.location || {}) },
      reachability: { ...base.reachability, ...(overrides.reachability || {}) },
      evidence: { ...base.evidence, ...(overrides.evidence || {}) },
      remediation: { ...base.remediation, ...(overrides.remediation || {}) },
    };
  };

  // Build 150 base findings (100 unchanged + 50 resolved) and 500 head findings (100 unchanged + 400 new)
  const unchangedFindings = Array.from({ length: 100 }, (_, i) => makeRichFinding(i, { id: `TF-BASE-${String(i + 1).padStart(3, '0')}` }));
  const resolvedFindings = Array.from({ length: 50 }, (_, i) => makeRichFinding(1000 + i, { id: `TF-RES-${String(i + 1).padStart(3, '0')}` }));

  // 400 new head findings, including 50 high-CVSS non-KEVs (score 92..97.5) AND 5 P0 reachable KEVs buried deep in the array!
  const newHeadFindings = Array.from({ length: 400 }, (_, i) => {
    const highNoise = i < 50;
    return makeRichFinding(2000 + i, {
      id: `TF-NEW-${String(i + 1).padStart(4, '0')}`,
      severity: highNoise ? 'critical' : 'high',
      cvss: { score: highNoise ? 9.8 : 7.5 },
      exploitPriority: {
        score: highNoise ? Number((92.0 + ((i % 10) * 0.5)).toFixed(1)) : Number((35 + (i % 45)).toFixed(1)),
        epss: highNoise ? 0.91 : 0.22,
        kev: false,
        reachabilityFactor: 1.0,
      },
    });
  });

  // Bury 5 P0 reachable KEVs deep in the 400 new findings — including one guarded P0 KEV with moderate score (71.5)
  // that MUST NOT be evicted by the 50 high-CVSS (92..97.5) non-KEV findings!
  const p0KevSpecs = [
    { pos: 95, id: 'TF-P0-KEV-1', cve: 'CVE-2026-9001', score: 98.4, epss: 0.97, reach: 1.0, route: '/api/v1/auth/sso' },
    { pos: 185, id: 'TF-P0-KEV-2', cve: 'CVE-2026-9002', score: 95.1, epss: 0.93, reach: 1.0, route: '/api/v1/orders/pay' },
    { pos: 265, id: 'TF-P0-KEV-3', cve: 'CVE-2026-9003', score: 89.2, epss: 0.86, reach: 1.0, route: '/api/v1/files/export' },
    { pos: 340, id: 'TF-P0-KEV-4', cve: 'CVE-2026-9004', score: 78.0, epss: 0.78, reach: 0.75, route: '/api/v1/admin/import' },
    { pos: 398, id: 'TF-P0-KEV-5', cve: 'CVE-2026-9005', score: 71.5, epss: 0.71, reach: 0.75, route: '/api/v1/admin/webhook' },
  ];
  const expectedP0KevIds = p0KevSpecs.map((s) => s.id);

  for (const spec of p0KevSpecs) {
    newHeadFindings[spec.pos] = makeRichFinding(9000 + spec.pos, {
      id: spec.id,
      severity: 'critical',
      verification: 'sast-confirmed',
      advisories: [spec.cve],
      exploitPriority: {
        score: spec.score,
        epss: spec.epss,
        kev: true,
        kevDueDate: '2026-12-20',
        reachabilityFactor: spec.reach,
        vexStatus: 'affected',
      },
      location: {
        file: `src/routes/${spec.id.toLowerCase()}.js`,
        line: 42,
        route: spec.route,
        method: 'POST',
        param: 'payload',
        sink: 'sql',
        isBridge: true,
      },
      reachability: {
        reachableFromEntry: true,
        unguardedPath: spec.reach >= 1.0,
        reachabilityFactor: spec.reach,
        entryMethod: 'POST',
        entryRoute: spec.route,
      },
    });
  }

  const baseFindings = [...unchangedFindings, ...resolvedFindings];
  const headFindings = [...unchangedFindings, ...newHeadFindings];

  const baseJsonDoc = emitFindingsJson({ findings: baseFindings, gitStamp, scannersRun: ['semgrep', 'codeql'] });
  const headJsonDoc = emitFindingsJson({ findings: headFindings, gitStamp, scannersRun: ['semgrep', 'codeql'] });
  const headSarifDoc = emitSarifDocument({ findings: headFindings, gitStamp, scannersRun: ['semgrep', 'codeql'] });

  const fullHeadJsonBytes = Buffer.byteLength(JSON.stringify(headJsonDoc, null, 2), 'utf8');
  const fullHeadSarifBytes = Buffer.byteLength(JSON.stringify(headSarifDoc, null, 2), 'utf8');
  const fullAuditContextBytes = fullHeadJsonBytes + fullHeadSarifBytes;
  const fullDiffInputBytes = Buffer.byteLength(JSON.stringify(baseJsonDoc, null, 2), 'utf8') + fullHeadJsonBytes;

  assert.ok(fullHeadJsonBytes >= 500000, `expected realistic full findings.json >= 500 KiB, got ${fullHeadJsonBytes} B`);

  // 1. Validate Crew Handoff compression (>= 98%) & 0 dropped P0 KEVs across all targets
  for (const target of VALID_HANDOFF_TARGETS) {
    const brief = emitCrewHandoffBrief({
      findings: headFindings,
      gitStamp,
      target,
      maxBytes: MAX_HANDOFF_BYTES,
    });
    const briefBytes = Buffer.byteLength(JSON.stringify(brief), 'utf8');
    const jsonCompression = 1 - (briefBytes / fullHeadJsonBytes);
    const totalCompression = 1 - (briefBytes / fullAuditContextBytes);

    assert.ok(briefBytes <= MAX_HANDOFF_BYTES, `handoff(${target}) exceeded 8192 B: ${briefBytes} B`);
    assert.ok(
      jsonCompression >= 0.98,
      `handoff(${target}) compression vs findings.json was ${(jsonCompression * 100).toFixed(2)}% (< 98%)`
    );
    assert.ok(
      totalCompression >= 0.98,
      `handoff(${target}) compression vs full audit context was ${(totalCompression * 100).toFixed(2)}% (< 98%)`
    );
    assert.equal(checkCrewStoreJson(brief), null, `handoff(${target}) must pass RT-GATE-01 censorship`);

    if (target === 'all' || target === 'edgelord') {
      const ids = new Set(brief.edgelordTargets.map((x) => x.id));
      for (const kevId of expectedP0KevIds) {
        assert.ok(ids.has(kevId), `handoff(${target}) dropped P0 KEV ${kevId} from edgelordTargets`);
      }
    }
    if (target === 'all' || target === 'neckbeard') {
      const ids = new Set(brief.neckbeardTargets.map((x) => x.id));
      for (const kevId of expectedP0KevIds) {
        assert.ok(ids.has(kevId), `handoff(${target}) dropped P0 KEV ${kevId} from neckbeardTargets`);
      }
    }
  }

  // 2. Validate Baseline Diff compression (>= 98%) & 0 dropped P0 KEVs
  const diffDoc = diffAuditSnapshots({
    baseFindings: baseJsonDoc,
    headFindings: headJsonDoc,
    failOn: 'kev',
    maxBytes: MAX_DIFF_BYTES,
  });
  const diffBytes = Buffer.byteLength(JSON.stringify(diffDoc), 'utf8');
  const diffCompression = 1 - (diffBytes / fullDiffInputBytes);

  assert.ok(diffBytes <= MAX_DIFF_BYTES, `diff exceeded 8192 B: ${diffBytes} B`);
  assert.ok(
    diffCompression >= 0.98,
    `diff compression vs base+head snapshots was ${(diffCompression * 100).toFixed(2)}% (< 98%)`
  );
  assert.equal(diffDoc.gateVerdict, 'fail');
  assert.equal(diffDoc.exitCode, GATE_FAIL_EXIT_CODE);
  assert.equal(diffDoc.counts.new, 400);
  assert.equal(diffDoc.counts.resolved, 50);
  assert.equal(diffDoc.counts.unchanged, 100);
  assert.equal(diffDoc.counts.kevRegressions, expectedP0KevIds.length);
  assert.equal(diffDoc.includedCounts.kevRegressions, expectedP0KevIds.length, '0 P0 KEVs may be dropped from kevRegressions');

  const diffKevIds = new Set(diffDoc.kevRegressions.map((x) => x.id));
  const diffNewIds = new Set(diffDoc.newFindings.map((x) => x.id));
  for (const kevId of expectedP0KevIds) {
    assert.ok(diffKevIds.has(kevId), `diff dropped P0 KEV ${kevId} from kevRegressions`);
    assert.ok(diffNewIds.has(kevId), `diff dropped P0 KEV ${kevId} from newFindings`);
  }
  assert.equal(checkCrewStoreJson(diffDoc), null, 'diff output must pass RT-GATE-01 censorship');
});
