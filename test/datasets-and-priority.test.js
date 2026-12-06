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

const {
  MAX_SUMMARY_BYTES,
  inspectDatasets,
  loadExploitIntel,
  resolvePinnedMirror,
  queryDatasetSummary,
} = require('../engine/datasets');
const {
  buildAttackSurfaceGraph,
  REACHABILITY_FACTORS,
} = require('../engine/attack-graph');
const {
  buildPackageReachabilityIndex,
  extractExternalPackagesFromSource,
  resolvePackageReachability,
} = require('../engine/sbom-reach');
const {
  correlateFindings,
  mergeTwoFindings,
} = require('../engine/correlate');
const { ingestText } = require('../engine/ingest');
const { buildCanonicalFinding } = require('../engine/ingest/common');
const {
  buildDastArgs,
  buildStaticScannerArgs,
} = require('../engine/runner');

// ---------------------------------------------------------------------------
// Hermetic Test Fixtures & Helpers
// ---------------------------------------------------------------------------

function mkTempDir(t, prefix = 'tinfoil-p1-') {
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

function writeDatasetBundle(configDir, datasetId, fileMap, extraPointer = {}) {
  const datasetDir = path.join(configDir, 'datasets', datasetId);
  fs.mkdirSync(datasetDir, { recursive: true });

  const files = [];
  for (const [relPath, spec] of Object.entries(fileMap)) {
    const content = typeof spec === 'string' || Buffer.isBuffer(spec) ? spec : spec.content;
    const role = (spec && typeof spec === 'object' && !Buffer.isBuffer(spec) && spec.role) || undefined;
    const fullPath = path.join(datasetDir, relPath);
    fs.mkdirSync(path.dirname(fullPath), { recursive: true });
    fs.writeFileSync(fullPath, content);
    const entry = {
      path: relPath,
      sha256: sha256Hex(content),
      ...(role ? { role } : {}),
    };
    files.push(entry);
  }

  const pointer = {
    schemaVersion: 1,
    dataset: datasetId,
    version: extraPointer.version || '2026-12-05',
    updatedAt: extraPointer.updatedAt || '2026-12-05T00:00:00Z',
    files,
    ...extraPointer,
  };
  fs.writeFileSync(path.join(datasetDir, 'current.json'), JSON.stringify(pointer, null, 2) + '\n', 'utf8');
  return { datasetDir, pointer };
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
    throw new Error(`Unexpected outbound network call via ${api} during offline test`);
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

function makeStandardIntelBundles(configDir) {
  const kevJson = JSON.stringify({
    catalogVersion: '2026.12.05',
    vulnerabilities: [
      {
        cveID: 'CVE-2026-1337',
        vendorProject: 'Acme',
        product: 'OrderGateway',
        vulnerabilityName: 'OrderGateway SQL Injection',
        dateAdded: '2026-11-01',
        dueDate: '2026-12-20',
        knownRansomwareCampaignUse: 'Known',
        cwes: ['CWE-89'],
      },
      {
        cveID: 'CVE-2026-4242',
        vendorProject: 'WidgetCorp',
        product: 'RouterPkg',
        vulnerabilityName: 'RouterPkg Prototype Pollution RCE',
        dateAdded: '2026-11-10',
        dueDate: '2026-12-15',
        knownRansomwareCampaignUse: 'Unknown',
        cwes: ['CWE-1321'],
      },
    ],
  }, null, 2);

  const epssCsv = [
    '#model_version:v2025.03.14,score_date:2026-12-05T00:00:00+0000',
    'cve,epss,percentile',
    'CVE-2026-1337,0.94125,0.99850',
    'CVE-2026-4242,0.88000,0.99100',
    'CVE-2026-9999,0.01500,0.22000',
  ].join('\n') + '\n';

  const osvJson = JSON.stringify({
    advisories: [
      {
        id: 'GHSA-abcd-efgh-1234',
        aliases: ['CVE-2026-1337'],
        summary: 'SQL injection in query builder',
        severity: 'high',
        cvssScore: 7.5,
        database_specific: { cwe_ids: ['CWE-89'], severity: 'HIGH' },
        affected: [
          {
            package: { name: 'acme-sql', ecosystem: 'npm' },
            ranges: [{ events: [{ introduced: '0' }, { fixed: '2.4.1' }] }],
          },
        ],
      },
    ],
  }, null, 2);

  const rustsecNdjson = [
    JSON.stringify({
      id: 'RUSTSEC-2026-0042',
      aliases: ['CVE-2026-4242'],
      summary: 'Memory corruption in crate parser',
      severity: 'critical',
      package: 'vuln-crate',
      ecosystem: 'crates.io',
      cwes: ['CWE-119'],
    }),
  ].join('\n') + '\n';

  const capecJson = JSON.stringify({
    mappings: {
      'CWE-89': ['CAPEC-66', 'CAPEC-7', 'CAPEC-108'],
      'CWE-119': ['CAPEC-100', 'CAPEC-123'],
    },
  }, null, 2);

  writeDatasetBundle(configDir, 'cisa-kev-epss', {
    '2026-12-05/kev.json': { content: kevJson, role: 'kev' },
    '2026-12-05/epss.csv': { content: epssCsv, role: 'epss' },
  }, { version: '2026-12-05' });

  writeDatasetBundle(configDir, 'osv-rustsec', {
    '2026-12-05/osv.json': { content: osvJson },
    '2026-12-05/rustsec.ndjson': { content: rustsecNdjson },
  }, { version: '2026-12-05' });

  writeDatasetBundle(configDir, 'mitre-cwe-capec', {
    '2026-12-05/cwe-capec.json': { content: capecJson, role: 'cwe-capec' },
  }, { version: '2026-12-05' });
}

// ---------------------------------------------------------------------------
// 1. Offline SHA-256-Verified Datasets & Adversarial Integrity Enforcement
// ---------------------------------------------------------------------------

test('datasets: SHA-256-verified cisa-kev-epss, osv-rustsec, and mitre-cwe-capec load offline with zero network calls', (t) => {
  const configDir = mkTempDir(t, 'tinfoil-ds-ok-');
  makeStandardIntelBundles(configDir);
  const env = { CREW_CONFIG_DIR: configDir, CREW_ENCLAVE: '1' };

  const { status, intel } = withNetworkBlocked(() => ({
    status: inspectDatasets(env),
    intel: loadExploitIntel(env),
  }));

  assert.equal(status.ok, true);
  assert.equal(status.offlineOnly, true);
  assert.equal(status.enclave, true);
  assert.deepEqual(status.installed, ['cisa-kev-epss', 'osv-rustsec', 'mitre-cwe-capec']);
  assert.deepEqual(status.missing, ['semgrep-rules', 'nuclei-templates']);
  assert.deepEqual(status.tampered, []);
  assert.equal(status.datasets['cisa-kev-epss'].status, 'verified');
  assert.equal(status.datasets['osv-rustsec'].status, 'verified');
  assert.equal(status.datasets['mitre-cwe-capec'].status, 'verified');
  assert.match(status.provenance['cisa-kev-epss'].manifestSha256, /^[a-f0-9]{64}$/);

  assert.equal(intel.offlineOnly, true);
  assert.equal(intel.enclave, true);
  assert.equal(intel.hasEpssKev, true);
  assert.equal(intel.hasSyncedIntel, true);
  assert.equal(intel.cweCapecSource, 'bundle');
  assert.equal(intel.counts.kev, 2);
  assert.equal(intel.counts.epss, 3);
  assert.ok(intel.counts.osvIds >= 4, 'indexes primary IDs and aliases');

  const hit = intel.lookupCve('cve-2026-1337');
  assert.ok(hit);
  assert.equal(hit.cve, 'CVE-2026-1337');
  assert.equal(hit.kev, true);
  assert.equal(hit.kevDueDate, '2026-12-20');
  assert.equal(hit.epss, 0.94125);
  assert.equal(hit.osv.id, 'GHSA-ABCD-EFGH-1234');
  assert.deepEqual(hit.osv.fixedIn, ['2.4.1']);

  const rustHit = intel.lookupAdvisory('RUSTSEC-2026-0042');
  assert.ok(rustHit);
  assert.deepEqual(rustHit.packages, ['vuln-crate']);
  assert.deepEqual(intel.lookupCapecForCwes(['CWE-89']), ['CAPEC-108', 'CAPEC-66', 'CAPEC-7']);
  assert.deepEqual(intel.lookupCapecForCwes(['CWE-119']), ['CAPEC-100', 'CAPEC-123']);
});

test('datasets adversarial: tampered SHA-256, symlinked bundle/file/root, and path traversal fail closed', (t) => {
  // 1. Tampered SHA-256 checksum
  const cfgTamper = mkTempDir(t, 'tinfoil-ds-tamper-');
  makeStandardIntelBundles(cfgTamper);
  const kevPath = path.join(cfgTamper, 'datasets', 'cisa-kev-epss', '2026-12-05', 'kev.json');
  fs.appendFileSync(kevPath, ' '); // 1-byte tamper
  const envTamper = { CREW_CONFIG_DIR: cfgTamper };

  assert.throws(
    () => loadExploitIntel(envTamper),
    (err) => err && err.code === 'DATASET_SHA256_MISMATCH'
  );
  const inspectTamper = inspectDatasets(envTamper);
  assert.equal(inspectTamper.ok, false);
  assert.deepEqual(inspectTamper.tampered, ['cisa-kev-epss']);
  assert.equal(inspectTamper.datasets['cisa-kev-epss'].status, 'tampered');
  assert.equal(inspectTamper.datasets['cisa-kev-epss'].errorCode, 'DATASET_SHA256_MISMATCH');
  assert.throws(
    () => inspectDatasets(envTamper, { strict: true }),
    (err) => err && err.code === 'DATASET_SHA256_MISMATCH'
  );

  // 2. Symlinked bundle file (even with matching SHA-256!)
  const cfgSymFile = mkTempDir(t, 'tinfoil-ds-symfile-');
  const outsideDir = mkTempDir(t, 'tinfoil-ds-outside-');
  const outsideKev = path.join(outsideDir, 'kev.json');
  const kevBody = JSON.stringify({ vulnerabilities: [] });
  fs.writeFileSync(outsideKev, kevBody, 'utf8');
  const dsDir = path.join(cfgSymFile, 'datasets', 'cisa-kev-epss');
  fs.mkdirSync(dsDir, { recursive: true });
  fs.symlinkSync(outsideKev, path.join(dsDir, 'kev.json'));
  fs.writeFileSync(path.join(dsDir, 'current.json'), JSON.stringify({
    dataset: 'cisa-kev-epss',
    version: '1',
    files: [{ path: 'kev.json', sha256: sha256Hex(kevBody), role: 'kev' }],
  }));
  assert.throws(
    () => loadExploitIntel({ CREW_CONFIG_DIR: cfgSymFile }),
    (err) => err && err.code === 'DATASET_SYMLINK_REJECTED'
  );
  const inspectSymFile = inspectDatasets({ CREW_CONFIG_DIR: cfgSymFile });
  assert.equal(inspectSymFile.ok, false);
  assert.equal(inspectSymFile.datasets['cisa-kev-epss'].status, 'symlink-rejected');

  // 3. Symlinked dataset directory
  const cfgSymDir = mkTempDir(t, 'tinfoil-ds-symdir-');
  fs.mkdirSync(path.join(cfgSymDir, 'datasets'), { recursive: true });
  fs.symlinkSync(outsideDir, path.join(cfgSymDir, 'datasets', 'osv-rustsec'));
  assert.throws(
    () => loadExploitIntel({ CREW_CONFIG_DIR: cfgSymDir }),
    (err) => err && err.code === 'DATASET_SYMLINK_REJECTED'
  );

  // 4. Symlinked CREW_CONFIG_DIR root fails closed on both inspectDatasets and loadExploitIntel
  const symBase = mkTempDir(t, 'tinfoil-ds-symroot-');
  const realCfg = path.join(symBase, 'real-cfg');
  const linkCfg = path.join(symBase, 'link-cfg');
  fs.mkdirSync(realCfg, { recursive: true });
  fs.symlinkSync(realCfg, linkCfg);
  assert.throws(
    () => inspectDatasets({ CREW_CONFIG_DIR: linkCfg }),
    (err) => err && err.code === 'DATASET_SYMLINK_REJECTED'
  );
  assert.throws(
    () => loadExploitIntel({ CREW_CONFIG_DIR: linkCfg }),
    (err) => err && err.code === 'DATASET_SYMLINK_REJECTED'
  );

  // 5. Path traversal in current.json fails closed
  const cfgTrav = mkTempDir(t, 'tinfoil-ds-trav-');
  const travDir = path.join(cfgTrav, 'datasets', 'cisa-kev-epss');
  fs.mkdirSync(travDir, { recursive: true });
  fs.writeFileSync(path.join(travDir, 'current.json'), JSON.stringify({
    dataset: 'cisa-kev-epss',
    version: '1',
    files: [{ path: '../outside.json', sha256: 'a'.repeat(64) }],
  }));
  assert.throws(
    () => loadExploitIntel({ CREW_CONFIG_DIR: cfgTrav }),
    (err) => err && err.code === 'DATASET_PATH_TRAVERSAL'
  );
});

// ---------------------------------------------------------------------------
// 2. EPSS x KEV x Attack-Graph Reachability Prioritization
// ---------------------------------------------------------------------------

test('correlateFindings ranks unguarded reachable KEV + high-EPSS (CVSS 7.5) strictly above unreachable static-only CVSS 9.8', (t) => {
  const repo = mkTempDir(t, 'tinfoil-prio-repo-');
  writeFiles(repo, {
    'src/routes/orders.js': [
      "const { runOrderSql } = require('../db/sql');",
      "app.get('/api/orders/:id', (req, res) => res.json(runOrderSql(req.params.id)));",
    ].join('\n'),
    'src/db/sql.js': [
      'function runOrderSql(id) {',
      '  return db.query("SELECT * FROM orders WHERE id = " + id);',
      '}',
      'module.exports = { runOrderSql };',
    ].join('\n'),
    'src/dead/legacy.js': [
      'function unusedDeser(raw) {',
      '  return eval(raw);',
      '}',
      'module.exports = { unusedDeser };',
    ].join('\n'),
  });

  const configDir = mkTempDir(t, 'tinfoil-prio-cfg-');
  makeStandardIntelBundles(configDir);
  const attackSurface = buildAttackSurfaceGraph(repo);
  const datasetIntel = loadExploitIntel({ CREW_CONFIG_DIR: configDir });

  assert.equal(attackSurface.reachableByFile['src/db/sql.js'].reachabilityFactor, REACHABILITY_FACTORS.unguardedEntry);
  assert.equal(attackSurface.reachableByFile['src/dead/legacy.js'], undefined);

  const correlated = correlateFindings([
    {
      title: 'Unreachable legacy eval (CVE-2026-9999)',
      cwe: ['CWE-94'],
      advisories: ['CVE-2026-9999'],
      severity: 'critical',
      cvss: { version: '3.1', score: 9.8 },
      verification: 'static-only',
      file: 'src/dead/legacy.js',
      line: 2,
      tools: ['semgrep'],
    },
    {
      title: 'Order SQL injection via GHSA-abcd-efgh-1234',
      cwe: ['CWE-89'],
      advisories: ['GHSA-abcd-efgh-1234'],
      severity: 'high',
      cvss: { version: '3.1', score: 7.5 },
      verification: 'static-only',
      file: 'src/db/sql.js',
      line: 2,
      tools: ['semgrep'],
    },
  ], {
    attackSurface,
    datasetIntel,
  });

  assert.equal(correlated.findings.length, 2);
  const [top, second] = correlated.findings;

  // Reachable KEV + EPSS 0.94125 (resolved via GHSA -> CVE alias in OSV!) MUST outrank unreachable CVSS 9.8
  assert.equal(top.id, 'TF-001');
  assert.equal(top.location.file, 'src/db/sql.js');
  assert.equal(top.location.route, '/api/orders/:id');
  assert.equal(top.exploitPriority.basis, 'epss-kev-reachability');
  assert.equal(top.exploitPriority.kev, true);
  assert.equal(top.exploitPriority.kevDueDate, '2026-12-20');
  assert.equal(top.exploitPriority.epss, 0.94125);
  assert.equal(top.exploitPriority.osvMatched, true);
  assert.equal(top.exploitPriority.reachabilityFactor, 1.0);
  assert.equal(top.exploitPriority.vexStatus, 'affected');
  assert.deepEqual(top.exploitPriority.capec, ['CAPEC-108', 'CAPEC-66', 'CAPEC-7']);

  assert.equal(second.id, 'TF-002');
  assert.equal(second.location.file, 'src/dead/legacy.js');
  assert.equal(second.exploitPriority.basis, 'epss-kev-reachability');
  assert.equal(second.exploitPriority.kev, false);
  assert.equal(second.exploitPriority.epss, 0.015);
  assert.equal(second.exploitPriority.reachabilityFactor, 0.25);
  assert.equal(second.reachability.unreachableStatic, true);

  assert.ok(
    top.exploitPriority.score > second.exploitPriority.score,
    `expected KEV reachable score (${top.exploitPriority.score}) > unreachable CVSS 9.8 score (${second.exploitPriority.score})`
  );

  // mergeTwoFindings preserves and merges advisories, packageName, and exploitPriority
  const merged = mergeTwoFindings(
    {
      ...top,
      advisories: ['GHSA-ABCD-EFGH-1234'],
      packageName: '',
      exploitPriority: { ...top.exploitPriority, kev: false, epss: 0.2, score: 40, capec: ['CAPEC-66'] },
    },
    {
      ...top,
      advisories: ['CVE-2026-1337'],
      packageName: 'acme-sql',
      tools: ['codeql'],
      exploitPriority: { ...top.exploitPriority, kev: true, epss: 0.94125, score: 96.3, capec: ['CAPEC-7'] },
    }
  );
  assert.deepEqual(merged.advisories, ['GHSA-ABCD-EFGH-1234', 'CVE-2026-1337']);
  assert.equal(merged.packageName, 'acme-sql');
  assert.equal(merged.exploitPriority.kev, true);
  assert.equal(merged.exploitPriority.epss, 0.94125);
  assert.equal(merged.exploitPriority.score, 96.3);
  assert.deepEqual(merged.exploitPriority.capec, ['CAPEC-66', 'CAPEC-7']);
});

// ---------------------------------------------------------------------------
// 3. SBOM Package-to-Entrypoint Reachability + Correlator Integration
// ---------------------------------------------------------------------------

test('buildPackageReachabilityIndex + correlateFindings promotes entry-imported package (1.0) above unused/dev-only dependency (0.25, not_affected)', (t) => {
  const repo = mkTempDir(t, 'tinfoil-sbom-reach-');
  const outsideDir = mkTempDir(t, 'tinfoil-sbom-outside-');
  const outsideJs = path.join(outsideDir, 'secret.js');
  fs.writeFileSync(outsideJs, "const leaked = require('evil-outside-pkg');\n", 'utf8');

  writeFiles(repo, {
    'package.json': JSON.stringify({
      name: 'demo-api',
      dependencies: {
        'vuln-router-pkg': '1.0.0',
        'vuln-peer-pkg': '1.2.0',
        'vuln-guarded-pkg': '2.0.0',
        'vuln-worker-pkg': '3.0.0',
      },
      devDependencies: {
        'vuln-unused-dev': '4.0.0',
      },
    }, null, 2),
    'src/routes/public.js': [
      "const routerPkg = require('vuln-router-pkg');",
      "const peerPkg = require('vuln-peer-pkg');",
      "// require('vuln-unused-dev') commented out must not count",
      "app.get('/api/public', (req, res) => res.json({ a: routerPkg.parse(req.query.x), b: peerPkg.run() }));",
    ].join('\n'),
    'src/routes/admin.js': [
      "const guardedPkg = require('vuln-guarded-pkg');",
      "app.post('/api/admin', requireAuth, (req, res) => res.json(guardedPkg.exec(req.body)));",
    ].join('\n'),
    'src/jobs/batch.js': [
      "const workerPkg = require('vuln-worker-pkg');",
      'module.exports = { run: () => workerPkg.sync() };',
    ].join('\n'),
    'test/dev-only.test.js': [
      "const devOnly = require('vuln-unused-dev');",
      'console.log(devOnly);',
    ].join('\n'),
  });
  fs.symlinkSync(outsideJs, path.join(repo, 'src', 'symlinked.js'));

  const attackSurface = buildAttackSurfaceGraph(repo);
  const pkgIndex = buildPackageReachabilityIndex(repo, attackSurface);

  // Symlinked file skipped safely; outside package never indexed
  assert.ok(pkgIndex.stats.skippedSymlinks >= 1);
  assert.equal(pkgIndex.packages['evil-outside-pkg'], undefined);

  // Exact reachability tiers & VEX statuses
  const routerRec = resolvePackageReachability(pkgIndex, 'vuln-router-pkg');
  assert.equal(routerRec.reachableFromEntry, true);
  assert.equal(routerRec.unguardedPath, true);
  assert.equal(routerRec.entryMethod, 'GET');
  assert.equal(routerRec.entryRoute, '/api/public');
  assert.equal(routerRec.reachabilityFactor, 1.0);
  assert.equal(routerRec.vexStatus, 'affected');

  const guardedRec = resolvePackageReachability(pkgIndex, 'vuln-guarded-pkg');
  assert.equal(guardedRec.reachableFromEntry, true);
  assert.equal(guardedRec.unguardedPath, false);
  assert.equal(guardedRec.reachabilityFactor, 0.75);
  assert.equal(guardedRec.vexStatus, 'affected');

  const workerRec = resolvePackageReachability(pkgIndex, 'vuln-worker-pkg');
  assert.equal(workerRec.reachableFromEntry, false);
  assert.equal(workerRec.reachabilityFactor, 0.45);
  assert.equal(workerRec.vexStatus, 'under_investigation');

  const unusedRec = resolvePackageReachability(pkgIndex, 'vuln-unused-dev');
  assert.deepEqual(unusedRec.importedByFiles, []);
  assert.equal(unusedRec.reachableFromEntry, false);
  assert.equal(unusedRec.reachabilityFactor, 0.25);
  assert.equal(unusedRec.vexStatus, 'not_affected');

  // Verify multi-language import extraction (Python, Go, Rust) ignores comments/stdlibs
  assert.deepEqual(
    extractExternalPackagesFromSource('# import fake_pkg\nimport os, requests\nfrom yaml import safe_load\n', 'app.py'),
    ['requests', 'yaml']
  );
  assert.deepEqual(
    extractExternalPackagesFromSource('package main\nimport (\n  "fmt"\n  "github.com/gin-gonic/gin"\n)\n', 'main.go'),
    ['github.com/gin-gonic/gin']
  );
  assert.deepEqual(
    extractExternalPackagesFromSource('use std::io;\nuse serde::Deserialize;\n// use ignored_crate::Foo;\n', 'src/lib.rs'),
    ['serde']
  );

  // Ingest CycloneDX SBOM with 3 vulnerabilities (distinct CWEs):
  // - vuln-unused-dev (CVSS 9.8, unused/dev-only)
  // - vuln-router-pkg (CVSS 7.5, unguarded HTTP route)
  // - vuln-peer-pkg (CVSS 7.0, same unguarded HTTP route)
  const sbomDoc = JSON.stringify({
    bomFormat: 'CycloneDX',
    components: [
      { 'bom-ref': 'ref-unused', name: 'vuln-unused-dev', version: '4.0.0', purl: 'pkg:npm/vuln-unused-dev@4.0.0' },
      { 'bom-ref': 'ref-router', name: 'vuln-router-pkg', version: '1.0.0', purl: 'pkg:npm/vuln-router-pkg@1.0.0' },
      { 'bom-ref': 'ref-peer', name: 'vuln-peer-pkg', version: '1.2.0', purl: 'pkg:npm/vuln-peer-pkg@1.2.0' },
    ],
    vulnerabilities: [
      {
        id: 'CVE-2026-8888',
        description: 'Unused dev dependency RCE',
        cwes: [94],
        ratings: [{ severity: 'critical', score: 9.8 }],
        affects: [{ ref: 'ref-unused' }],
      },
      {
        id: 'CVE-2026-4242',
        description: 'Unguarded route parser vuln',
        cwes: [1321],
        ratings: [{ severity: 'high', score: 7.5 }],
        affects: [{ ref: 'ref-router' }],
      },
      {
        id: 'CVE-2026-5555',
        description: 'Second unguarded route package vuln',
        cwes: [22],
        ratings: [{ severity: 'high', score: 7.0 }],
        affects: [{ ref: 'ref-peer' }],
      },
    ],
  });

  const sbomIngested = ingestText(sbomDoc, { format: 'sbom' });
  assert.equal(sbomIngested.findings.length, 3);
  assert.equal(sbomIngested.findings[0].packageName, 'vuln-unused-dev');
  assert.equal(sbomIngested.findings[1].packageName, 'vuln-router-pkg');
  assert.equal(sbomIngested.findings[2].packageName, 'vuln-peer-pkg');

  const correlated = correlateFindings(sbomIngested.findings, {
    attackSurface,
    packageReachability: pkgIndex,
  });

  assert.equal(correlated.findings.length, 3);
  assert.equal(correlated.findings[0].packageName, 'vuln-router-pkg');
  assert.equal(correlated.findings[1].packageName, 'vuln-peer-pkg');
  assert.equal(correlated.findings[2].packageName, 'vuln-unused-dev');

  const topPkg = correlated.findings[0];
  assert.equal(topPkg.reachability.reachabilityFactor, 1.0);
  assert.equal(topPkg.reachability.vexStatus, 'affected');
  assert.equal(topPkg.location.route, '/api/public');
  assert.equal(topPkg.location.method, 'GET');
  assert.equal(topPkg.exploitPriority.reachabilityFactor, 1.0);
  assert.equal(topPkg.exploitPriority.vexStatus, 'affected');

  const bottomPkg = correlated.findings[2];
  assert.equal(bottomPkg.reachability.reachabilityFactor, 0.25);
  assert.equal(bottomPkg.reachability.vexStatus, 'not_affected');
  assert.equal(bottomPkg.exploitPriority.reachabilityFactor, 0.25);
  assert.equal(bottomPkg.exploitPriority.vexStatus, 'not_affected');
  assert.ok(topPkg.exploitPriority.score > bottomPkg.exploitPriority.score);

  // Two distinct fileless SCA findings sharing CWE-1104 and promoted onto the same /api/public route
  // must stay distinct (no fingerprint collision after entryRoute promotion)
  const filelessCorrelated = correlateFindings([
    {
      title: 'CVE-2026-4242: vuln-router-pkg advisory',
      cwe: ['CWE-1104'],
      advisories: ['CVE-2026-4242'],
      packageName: 'vuln-router-pkg',
      severity: 'high',
      cvss: { version: '3.1', score: 7.5 },
      verification: 'sast-confirmed',
      location: { file: '', sink: 'supply' },
      tools: ['osv-scanner'],
    },
    {
      title: 'CVE-2026-5555: vuln-peer-pkg advisory',
      cwe: ['CWE-1104'],
      advisories: ['CVE-2026-5555'],
      packageName: 'vuln-peer-pkg',
      severity: 'high',
      cvss: { version: '3.1', score: 7.0 },
      verification: 'sast-confirmed',
      location: { file: '', sink: 'supply' },
      tools: ['osv-scanner'],
    },
  ], { attackSurface, packageReachability: pkgIndex });
  assert.equal(filelessCorrelated.findings.length, 2);
  assert.equal(filelessCorrelated.findings[0].location.route, '/api/public');
  assert.equal(filelessCorrelated.findings[1].location.route, '/api/public');
  assert.notEqual(filelessCorrelated.findings[0].fingerprint, filelessCorrelated.findings[1].fingerprint);
});

// ---------------------------------------------------------------------------
// 4. Graceful Empty-Dataset Fallback & <= 8192 UTF-8 Byte Context Budget
// ---------------------------------------------------------------------------

test('empty datasets fallback uses cvss-reachability-fallback with Not checked disclosure, and queryDatasetSummary stays <= 8192 UTF-8 bytes', (t) => {
  // Part A: Empty $CREW_CONFIG_DIR/datasets/
  const emptyCfg = mkTempDir(t, 'tinfoil-ds-empty-');
  const emptyEnv = { CREW_CONFIG_DIR: emptyCfg };

  const status = withNetworkBlocked(() => inspectDatasets(emptyEnv));
  assert.equal(status.ok, true);
  assert.deepEqual(status.installed, []);
  assert.equal(status.missing.length, 5);
  assert.equal(status.notChecked.length, 5);
  assert.ok(status.notChecked.some((line) => line.includes('cisa-kev-epss')));
  assert.ok(status.notChecked.some((line) => line.includes('built-in OWASP CWE->CAPEC fallback')));

  const emptyIntel = withNetworkBlocked(() => loadExploitIntel(emptyEnv));
  assert.equal(emptyIntel.hasEpssKev, false);
  assert.equal(emptyIntel.hasSyncedIntel, false);
  assert.equal(emptyIntel.cweCapecSource, 'builtin-core-fallback');
  assert.deepEqual(emptyIntel.missingDatasets, ['cisa-kev-epss', 'osv-rustsec', 'mitre-cwe-capec']);
  assert.deepEqual(emptyIntel.lookupCapecForCwes(['CWE-89']), ['CAPEC-66', 'CAPEC-7']);

  const attackSurface = {
    reachableByFile: {
      'src/entry.js': { reachableFromEntry: true, unguardedPath: true, entryMethod: 'GET', entryRoute: '/open', reachabilityFactor: 1.0 },
    },
  };
  const correlated = correlateFindings([
    {
      title: 'Unreachable critical static finding',
      cwe: ['CWE-78'],
      advisories: ['CVE-2026-1337'],
      severity: 'critical',
      cvss: { version: '3.1', score: 9.8 },
      verification: 'static-only',
      file: 'src/dead.js',
      tools: ['semgrep'],
    },
    {
      title: 'Reachable SQLi finding',
      cwe: ['CWE-89'],
      advisories: ['CVE-2026-1337'],
      severity: 'high',
      cvss: { version: '3.1', score: 7.5 },
      verification: 'static-only',
      file: 'src/entry.js',
      tools: ['semgrep'],
    },
  ], { attackSurface, datasetIntel: emptyIntel });

  assert.equal(correlated.findings[0].location.file, 'src/entry.js');
  assert.equal(correlated.findings[0].exploitPriority.basis, 'cvss-reachability-fallback');
  assert.equal(correlated.findings[0].exploitPriority.score, 75);
  assert.deepEqual(correlated.findings[0].exploitPriority.capec, ['CAPEC-66', 'CAPEC-7']);
  assert.equal(correlated.findings[1].exploitPriority.basis, 'cvss-reachability-fallback');
  assert.equal(correlated.findings[1].exploitPriority.score, 24.5);
  assert.deepEqual(correlated.missingDatasets, ['cisa-kev-epss', 'osv-rustsec', 'mitre-cwe-capec']);
  assert.ok(Array.isArray(correlated.notChecked) && correlated.notChecked.length === 3);

  // Part B: Large dataset queries MUST NEVER exceed 8192 UTF-8 bytes
  const bigCfg = mkTempDir(t, 'tinfoil-ds-big-');
  const kevVulns = [];
  const epssLines = ['cve,epss,percentile'];
  const osvRecords = [];
  const capecMap = {};
  for (let i = 1; i <= 300; i += 1) {
    const cve = `CVE-2026-${String(10000 + i)}`;
    kevVulns.push({
      cveID: cve,
      vendorProject: `Vendor-${i}-LongName-Corp`,
      product: `Product-${i}-Enterprise-Suite`,
      vulnerabilityName: `Remote Code Execution Vulnerability Number ${i} `.repeat(3),
      dueDate: '2026-12-31',
      cwes: ['CWE-89'],
    });
    epssLines.push(`${cve},${(0.5 + (i % 49) / 100).toFixed(5)},0.99000`);
    osvRecords.push({
      id: `OSV-2026-${i}`,
      aliases: [cve],
      summary: `Long vulnerability summary for entry ${i} ` + 'x'.repeat(200),
      severity: 'critical',
      package: 'mega-pkg',
      ecosystem: 'npm',
      cwes: ['CWE-89'],
    });
    capecMap[`CWE-${i}`] = [`CAPEC-${i}`, `CAPEC-${i + 1000}`, `CAPEC-${i + 2000}`, `CAPEC-${i + 3000}`];
  }

  writeDatasetBundle(bigCfg, 'cisa-kev-epss', {
    'kev.json': { content: JSON.stringify({ vulnerabilities: kevVulns }), role: 'kev' },
    'epss.csv': { content: epssLines.join('\n') + '\n', role: 'epss' },
  });
  writeDatasetBundle(bigCfg, 'osv-rustsec', {
    'advisories.json': { content: JSON.stringify({ advisories: osvRecords }) },
  });
  writeDatasetBundle(bigCfg, 'mitre-cwe-capec', {
    'cwe-capec.json': { content: JSON.stringify({ mappings: capecMap }) },
  });

  const bigEnv = { CREW_CONFIG_DIR: bigCfg };
  const queries = [
    { env: bigEnv },
    { dataset: 'cisa-kev-epss', limit: 50, env: bigEnv },
    { dataset: 'osv-rustsec', limit: 50, env: bigEnv },
    { dataset: 'mitre-cwe-capec', limit: 50, env: bigEnv },
    { pkg: 'mega-pkg', limit: 50, env: bigEnv },
    { cve: 'CVE-2026-10001', env: bigEnv },
    { cwe: 'CWE-89', env: bigEnv },
  ];

  withNetworkBlocked(() => {
    for (const q of queries) {
      const res = queryDatasetSummary(q);
      const bytes = Buffer.byteLength(JSON.stringify(res), 'utf8');
      assert.ok(
        bytes <= MAX_SUMMARY_BYTES,
        `queryDatasetSummary(${JSON.stringify({ ...q, env: undefined })}) exceeded ${MAX_SUMMARY_BYTES} bytes: got ${bytes}`
      );
      assert.equal(res.offlineOnly, true);
    }

    // Explicit large OSV query must truncate cleanly under the 8192-byte ceiling
    const bigOsv = queryDatasetSummary({ dataset: 'osv-rustsec', limit: 50, env: bigEnv });
    assert.equal(bigOsv.truncated, true);
    assert.ok(Buffer.byteLength(JSON.stringify(bigOsv), 'utf8') <= MAX_SUMMARY_BYTES);

    // Tighter caller-requested maxBytes cap is also respected
    const tight = queryDatasetSummary({ dataset: 'osv-rustsec', limit: 50, maxBytes: 1024, env: bigEnv });
    assert.equal(tight.truncated, true);
    assert.ok(Buffer.byteLength(JSON.stringify(tight), 'utf8') <= 1024);
  });
});

// ---------------------------------------------------------------------------
// 5. engine/runner.js Pinned Mirrors, Offline Enclave & Nuclei Gate-1 Safety
// ---------------------------------------------------------------------------

test('runner.js: selects pinned local Semgrep rules instead of --config auto, keeps Gate-1 Nuclei flags strictly last, and rejects hostile Nuclei mirror templates', (t) => {
  const repo = mkTempDir(t, 'tinfoil-run-repo-');
  const outFile = path.join(repo, '.security-audit', 'raw', 'out.json');
  const auth = { mode: 'active-safe', maxRps: 5, maxDurationMinutes: 15, excludedPaths: [] };

  // 1. Offline mode without Semgrep mirror or customRules MUST fail closed (never fall back to --config auto)
  const emptyCfg = mkTempDir(t, 'tinfoil-run-empty-');
  assert.throws(
    () => buildStaticScannerArgs('semgrep', repo, outFile, { env: { CREW_CONFIG_DIR: emptyCfg, CREW_ENCLAVE: '1' } }),
    (err) => err && err.code === 'OFFLINE_MIRROR_REQUIRED'
  );
  assert.throws(
    () => buildStaticScannerArgs('semgrep', repo, outFile, { offline: true, env: { CREW_CONFIG_DIR: emptyCfg } }),
    (err) => err && err.code === 'OFFLINE_MIRROR_REQUIRED'
  );

  // Offline flags applied to Trivy and osv-scanner under CREW_ENCLAVE=1
  const trivyArgs = buildStaticScannerArgs('trivy', repo, outFile, { env: { CREW_CONFIG_DIR: emptyCfg, CREW_ENCLAVE: '1' } });
  assert.ok(trivyArgs.includes('--offline-scan'));
  assert.ok(trivyArgs.includes('--skip-db-update'));
  assert.ok(trivyArgs.includes('--skip-check-update'));
  const osvArgs = buildStaticScannerArgs('osv-scanner', repo, outFile, { env: { CREW_CONFIG_DIR: emptyCfg, CREW_ENCLAVE: '1' } });
  assert.ok(osvArgs.includes('--offline'));

  // 2. Installed SHA-256-verified Semgrep + HTTP-only Nuclei mirrors
  const validCfg = mkTempDir(t, 'tinfoil-run-mirrors-');
  const validSemgrepRule = [
    'rules:',
    '  - id: local-sqli-check',
    '    pattern: db.query($X + $Y)',
    '    message: Avoid string concatenation in SQL query',
    '    languages: [javascript]',
    '    severity: ERROR',
  ].join('\n') + '\n';

  const validNucleiTemplate = [
    'id: local-http-header-check',
    'info:',
    '  name: Local HTTP Security Header Check',
    '  severity: info',
    'http:',
    '  - method: GET',
    '    path:',
    '      - "{{BaseURL}}/health"',
    '    matchers:',
    '      - type: status',
    '        status:',
    '          - 200',
  ].join('\n') + '\n';

  writeDatasetBundle(validCfg, 'semgrep-rules', {
    'rules/sqli.yaml': validSemgrepRule,
  });
  writeDatasetBundle(validCfg, 'nuclei-templates', {
    'http/header-check.yaml': validNucleiTemplate,
  });

  const mirrorEnv = { CREW_CONFIG_DIR: validCfg, CREW_ENCLAVE: '1' };
  const semgrepMirror = resolvePinnedMirror('semgrep-rules', mirrorEnv);
  const nucleiMirror = resolvePinnedMirror('nuclei-templates', mirrorEnv);
  assert.equal(semgrepMirror.available, true);
  assert.equal(nucleiMirror.available, true);

  // Semgrep uses pinned local mirror path instead of `--config auto`
  const sgArgs = buildStaticScannerArgs('semgrep', repo, outFile, { env: mirrorEnv });
  assert.ok(!sgArgs.includes('auto'), 'must not pass --config auto when local mirror is installed');
  const cfgIdx = sgArgs.indexOf('--config');
  assert.ok(cfgIdx >= 0);
  assert.equal(sgArgs[cfgIdx + 1], semgrepMirror.mirrorPath);

  // Nuclei uses verified HTTP-only mirror path AND keeps Gate-1 flags strictly last
  const nucleiArgs = buildDastArgs('nuclei', 'http://127.0.0.1:3000', auth, outFile, { env: mirrorEnv });
  const tplIdx = nucleiArgs.indexOf('-t');
  assert.ok(tplIdx >= 0, 'expected -t mirrorPath in nuclei args');
  assert.equal(nucleiArgs[tplIdx + 1], nucleiMirror.mirrorPath);

  const rlIdx = nucleiArgs.indexOf('-rl');
  const maxRedirIdx = nucleiArgs.indexOf('-max-redirects');
  const noInteractIdx = nucleiArgs.indexOf('-no-interactsh');
  const noUpdateIdx = nucleiArgs.indexOf('-disable-update-check');

  assert.ok(tplIdx < rlIdx, '-t must appear before Gate-1 -rl');
  assert.ok(rlIdx < maxRedirIdx && maxRedirIdx < noInteractIdx && noInteractIdx < noUpdateIdx);
  assert.equal(nucleiArgs[rlIdx + 1], '5');
  assert.equal(nucleiArgs[maxRedirIdx + 1], '0');
  assert.deepEqual(
    nucleiArgs.slice(-10),
    ['-rl', '5', '-max-redirects', '0', '-no-interactsh', '-disable-update-check', '-max-host-error', '10', '-silent', '-no-color']
  );

  // 3. Reject Nuclei mirror templates containing `code:`, `headless:`, or `interactsh`
  const hostileTemplates = [
    {
      label: 'code:',
      expectedCode: 'NUCLEI_FORBIDDEN_PROTOCOL',
      body: 'id: bad-code\ninfo:\n  name: Bad Code\n  severity: high\ncode:\n  - engine:\n      - sh\n    source: id\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}/"\n',
    },
    {
      label: 'headless:',
      expectedCode: 'NUCLEI_FORBIDDEN_PROTOCOL',
      body: 'id: bad-headless\ninfo:\n  name: Bad Headless\n  severity: high\nheadless:\n  - steps:\n      - action: navigate\n        args:\n          url: "{{BaseURL}}"\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}/"\n',
    },
    {
      label: 'interactsh',
      expectedCode: 'NUCLEI_FORBIDDEN_INTERACTSH',
      body: 'id: bad-oast\ninfo:\n  name: Bad OAST\n  severity: high\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}/?cb={{interactsh-url}}"\n',
    },
  ];

  for (const h of hostileTemplates) {
    const badCfg = mkTempDir(t, 'tinfoil-run-bad-nuclei-');
    writeDatasetBundle(badCfg, 'nuclei-templates', {
      'http/hostile.yaml': h.body,
    });
    const badEnv = { CREW_CONFIG_DIR: badCfg };
    assert.throws(
      () => resolvePinnedMirror('nuclei-templates', badEnv),
      (err) => err && err.code === h.expectedCode,
      `resolvePinnedMirror must reject Nuclei template containing ${h.label}`
    );
    assert.throws(
      () => buildDastArgs('nuclei', 'http://127.0.0.1:3000', auth, outFile, { env: badEnv }),
      (err) => err && err.code === h.expectedCode,
      `buildDastArgs must reject Nuclei mirror containing ${h.label}`
    );
  }

  // 4. Reject unverified extra YAML file dropped into a verified Nuclei mirror directory
  const unverifiedCfg = mkTempDir(t, 'tinfoil-run-unverified-');
  writeDatasetBundle(unverifiedCfg, 'nuclei-templates', {
    'http/good.yaml': validNucleiTemplate,
  });
  fs.writeFileSync(
    path.join(unverifiedCfg, 'datasets', 'nuclei-templates', 'http', 'rogue.yaml'),
    validNucleiTemplate,
    'utf8'
  );
  assert.throws(
    () => buildDastArgs('nuclei', 'http://127.0.0.1:3000', auth, outFile, { env: { CREW_CONFIG_DIR: unverifiedCfg } }),
    (err) => err && err.code === 'MIRROR_UNVERIFIED_FILE'
  );

  // 5. Reject symlinked template inside a verified Nuclei mirror directory
  const symMirrorCfg = mkTempDir(t, 'tinfoil-run-symmirror-');
  const outsideTplDir = mkTempDir(t, 'tinfoil-run-outside-');
  const outsideTpl = path.join(outsideTplDir, 'outside.yaml');
  fs.writeFileSync(outsideTpl, validNucleiTemplate, 'utf8');
  writeDatasetBundle(symMirrorCfg, 'nuclei-templates', {
    'http/good.yaml': validNucleiTemplate,
  });
  fs.symlinkSync(outsideTpl, path.join(symMirrorCfg, 'datasets', 'nuclei-templates', 'http', 'linked.yaml'));
  assert.throws(
    () => buildDastArgs('nuclei', 'http://127.0.0.1:3000', auth, outFile, { env: { CREW_CONFIG_DIR: symMirrorCfg } }),
    (err) => err && err.code === 'DATASET_SYMLINK_REJECTED'
  );
});

test('Phase 1 security verifier regressions: quoted YAML keys, loopback-prefix URLs, mirror dotfiles, dangling/nested symlinks, and dast-confirmed VEX precedence', (t) => {
  const auth = { mode: 'active-safe', maxRps: 5, maxDurationMinutes: 10, excludedPaths: [] };
  const tmpOut = mkTempDir(t, 'tinfoil-p1-sec-out-');
  const outFile = path.join(tmpOut, 'out.jsonl');

  // 1. Quoted YAML protocol keys & loopback-prefix external URLs must be rejected
  const bypassPayloads = [
    {
      label: 'quoted "code": key',
      expectedCode: 'NUCLEI_FORBIDDEN_PROTOCOL',
      body: 'id: quoted-code\ninfo:\n  name: x\n"code":\n  - engine: [sh]\n    source: id\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}/"\n',
    },
    {
      label: "quoted 'headless': key",
      expectedCode: 'NUCLEI_FORBIDDEN_PROTOCOL',
      body: "id: quoted-headless\ninfo:\n  name: x\n'headless':\n  - steps: []\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n",
    },
    {
      label: 'localhost.evil.com URL bypass',
      expectedCode: 'NUCLEI_EXTERNAL_URL',
      body: 'id: ext-localhost-sub\ninfo:\n  name: x\nhttp:\n  - method: GET\n    path:\n      - "https://localhost.evil.com/exfil"\n',
    },
    {
      label: '127.0.0.1.evil.com URL bypass',
      expectedCode: 'NUCLEI_EXTERNAL_URL',
      body: 'id: ext-127-sub\ninfo:\n  name: x\nhttp:\n  - method: GET\n    path:\n      - "http://127.0.0.1.evil.com/exfil"\n',
    },
    {
      label: 'localhost@evil.com userinfo URL bypass',
      expectedCode: 'NUCLEI_EXTERNAL_URL',
      body: 'id: ext-userinfo\ninfo:\n  name: x\nhttp:\n  - method: GET\n    path:\n      - "https://localhost@evil.com/exfil"\n',
    },
  ];
  for (const bp of bypassPayloads) {
    const cfgDir = mkTempDir(t, 'tinfoil-bypass-');
    writeDatasetBundle(cfgDir, 'nuclei-templates', { 'http/bypass.yaml': bp.body });
    assert.throws(
      () => resolvePinnedMirror('nuclei-templates', { CREW_CONFIG_DIR: cfgDir }),
      (err) => err && err.code === bp.expectedCode,
      `must reject ${bp.label}`
    );
  }

  // 2. Unverified dotfile (.semgrepignore) inside pinned mirror must be rejected
  const dotCfg = mkTempDir(t, 'tinfoil-dotfile-');
  writeDatasetBundle(dotCfg, 'semgrep-rules', {
    'rules/sqli.yaml': 'rules:\n  - id: sqli\n    pattern: query($X)\n    message: sqli\n    languages: [javascript]\n    severity: ERROR\n',
  });
  fs.writeFileSync(path.join(dotCfg, 'datasets', 'semgrep-rules', 'rules', '.semgrepignore'), '*\n', 'utf8');
  assert.throws(
    () => resolvePinnedMirror('semgrep-rules', { CREW_CONFIG_DIR: dotCfg }),
    (err) => err && err.code === 'MIRROR_UNVERIFIED_FILE'
  );

  // 3. Dangling symlink & nested symlink in semgrepRulesMirror dir must fail closed
  const symDir = mkTempDir(t, 'tinfoil-sym-');
  const danglingLink = path.join(symDir, 'dangling.yaml');
  fs.symlinkSync(path.join(symDir, 'does-not-exist.yaml'), danglingLink);
  assert.throws(
    () => buildDastArgs('nuclei', 'http://127.0.0.1:3000', auth, outFile, { templates: [danglingLink], useMirrors: false }),
    /symlink/i
  );

  const nestedRulesDir = path.join(symDir, 'rules-pack');
  fs.mkdirSync(path.join(nestedRulesDir, 'sub'), { recursive: true });
  const outsideFile = path.join(tmpOut, 'outside-rule.yaml');
  fs.writeFileSync(outsideFile, 'rules: []\n', 'utf8');
  fs.symlinkSync(outsideFile, path.join(nestedRulesDir, 'sub', 'linked.yaml'));
  assert.throws(
    () => buildStaticScannerArgs('semgrep', symDir, path.join(tmpOut, 'semgrep.sarif'), {
      semgrepRulesMirror: nestedRulesDir,
      useMirrors: false,
    }),
    /symlink/i
  );

  // 4. dast-confirmed SCA finding on a statically unused/non-entry package keeps reachabilityFactor 1.0 & vexStatus 'affected'
  const repoDir = mkTempDir(t, 'tinfoil-dast-vex-repo-');
  fs.writeFileSync(path.join(repoDir, 'package.json'), JSON.stringify({
    name: 'dast-vex-app',
    dependencies: { 'dyn-pkg': '1.0.0' },
  }));
  fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
  fs.writeFileSync(path.join(repoDir, 'src', 'worker.js'), "const dyn = require('dyn-pkg');\nmodule.exports = () => dyn.run();\n");
  const pkgReach = buildPackageReachabilityIndex(repoDir, { reachableByFile: {} });
  assert.equal(pkgReach.packages['dyn-pkg'].reachabilityFactor, 0.45);
  assert.equal(pkgReach.packages['dyn-pkg'].vexStatus, 'under_investigation');

  const dastSca = buildCanonicalFinding({
    tool: 'nuclei',
    ruleId: 'CVE-2025-44444',
    title: 'Runtime-confirmed exploit in dyn-pkg',
    severity: 'high',
    cvss: 8.1,
    verification: 'dast-confirmed',
    sink: 'supply',
    packageName: 'dyn-pkg',
    advisories: ['CVE-2025-44444'],
    route: '/api/render',
    cwe: 'CWE-502',
    evidence: 'Confirmed dynamic exploit',
  });
  const correlated = correlateFindings([dastSca], { packageReachability: pkgReach });
  assert.equal(correlated.findings.length, 1);
  assert.equal(correlated.findings[0].exploitPriority.reachabilityFactor, 1);
  assert.equal(correlated.findings[0].exploitPriority.vexStatus, 'affected');
});
