'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const { emitAllArtifacts } = require('../engine/emit');
const { emitSarifDocument } = require('../engine/emit/sarif');
const {
  MANIFEST_FILENAME,
  MANIFEST_KIND,
  MAX_VERIFY_REPORT_BYTES,
  buildAuditManifest,
  verifyAuditManifest,
} = require('../engine/emit/manifest');
const {
  MAX_DIFF_BYTES,
  GATE_FAIL_EXIT_CODE,
  diffAuditSnapshots,
} = require('../engine/diff');
const { checkCrewStoreJson } = require('../lib/censor');

const CLI_PATH = path.resolve(__dirname, '..', 'engine', 'cli.js');

function mkTempDir(t, prefix = 'tinfoil-p2-mvd-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  if (t && typeof t.after === 'function') {
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  }
  return dir;
}

function sha256Hex(content) {
  return crypto.createHash('sha256').update(content).digest('hex');
}

function makeFinding(id, overrides = {}) {
  const fp = overrides.fingerprint || sha256Hex(`mvd-finding-${id}`);
  const base = {
    id,
    fingerprint: fp,
    title: `Security finding ${id}`,
    ruleId: `rule.${id.toLowerCase()}`,
    cwe: ['CWE-89'],
    owasp: ['A03:2021-Injection'],
    advisories: [],
    cvss: { version: '3.1', score: 7.5, vector: '' },
    severity: 'high',
    status: 'open',
    verification: 'sast-confirmed',
    exploitPriority: {
      score: 65.0,
      epss: 0.25,
      kev: false,
      reachabilityFactor: 1.0,
      vexStatus: 'affected',
      basis: 'test',
    },
    location: {
      file: `src/${id.toLowerCase()}.js`,
      line: 24,
      route: `/api/${id.toLowerCase()}`,
      method: 'POST',
      param: 'id',
      sink: 'sql',
      isBridge: false,
    },
    tools: ['semgrep'],
    evidence: {
      summary: `Evidence summary for ${id}`,
      snippet: 'db.query(userInput)',
      redactionApplied: true,
    },
    remediation: {
      rootFix: 'Use parameterized queries.',
      hostileTestHint: 'Assert 400 on hostile input.',
      neckbeardBoundary: '[ext:http-in]->[int:sql]',
    },
  };

  return {
    ...base,
    ...overrides,
    exploitPriority: {
      ...base.exploitPriority,
      ...(overrides.exploitPriority || {}),
    },
    location: {
      ...base.location,
      ...(overrides.location || {}),
    },
    evidence: {
      ...base.evidence,
      ...(overrides.evidence || {}),
    },
    remediation: {
      ...base.remediation,
      ...(overrides.remediation || {}),
    },
  };
}

function runCliSubprocess(args, { cwd, env = {} } = {}) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    env: { ...process.env, ...env },
    encoding: 'utf8',
    timeout: 30000,
  });
}

// ---------------------------------------------------------------------------
// 1. Audit Manifest Emission & Tamper-Evident Verification (tinfoil verify)
// ---------------------------------------------------------------------------

test('manifest & CLI verify: emitAllArtifacts writes valid audit-manifest.json and verify exits 0 on clean bundle, fails closed (exit 2) on 1-byte tamper, deletion, or symlink swap', (t) => {
  const repoRoot = mkTempDir(t, 'tinfoil-p2-verify-');
  const sampleFinding = makeFinding('TF-001', {
    severity: 'critical',
    advisories: ['CVE-2026-1111'],
    exploitPriority: { score: 94.5, epss: 0.91, kev: true },
    location: { file: 'src/orders.js', line: 42, route: '/api/orders', method: 'POST', param: 'orderId', sink: 'sql', isBridge: true },
  });

  const emitted = emitAllArtifacts({
    repoRoot,
    outDir: 'security-audit',
    findings: [sampleFinding],
    scannersRun: ['semgrep'],
    notChecked: ['nuclei (not installed)'],
    datasetProvenance: {
      'cisa-kev-epss': {
        version: '2026-12-05',
        manifestSha256: 'e'.repeat(64),
        files: [{ relPath: 'kev.json', sha256: 'f'.repeat(64), bytes: 128 }],
      },
    },
  });

  assert.equal(emitted.written.auditManifest, `security-audit/${MANIFEST_FILENAME}`);
  assert.equal(emitted.auditManifest.kind, MANIFEST_KIND);
  assert.equal(emitted.auditManifest.schemaVersion, 1);
  assert.match(emitted.auditManifest.manifestSha256, /^[0-9a-f]{64}$/);
  assert.equal(emitted.auditManifest.datasetProvenance['cisa-kev-epss'].version, '2026-12-05');
  assert.equal(checkCrewStoreJson(emitted.auditManifest), null);

  const manifestAbs = path.join(repoRoot, 'security-audit', MANIFEST_FILENAME);
  assert.ok(fs.existsSync(manifestAbs));
  const sarifAbs = path.join(repoRoot, 'security-audit', 'findings.sarif');
  const originalSarif = fs.readFileSync(sarifAbs);

  // 1a. Clean bundle -> CLI verify exits 0
  const cleanRes = runCliSubprocess(['verify', '--repo', repoRoot, '--json'], { cwd: repoRoot });
  assert.equal(cleanRes.status, 0, `verify failed on clean bundle: ${cleanRes.stderr}\n${cleanRes.stdout}`);
  assert.ok(Buffer.byteLength(cleanRes.stdout, 'utf8') <= MAX_VERIFY_REPORT_BYTES);
  const cleanReport = JSON.parse(cleanRes.stdout);
  assert.equal(cleanReport.ok, true);
  assert.equal(cleanReport.exitCode, 0);
  assert.ok(cleanReport.totalArtifacts >= 9);
  assert.equal(cleanReport.verifiedCount, cleanReport.totalArtifacts);
  assert.deepEqual(cleanReport.mismatches, []);
  assert.deepEqual(cleanReport.missing, []);
  assert.deepEqual(cleanReport.symlinkViolations, []);
  assert.equal(checkCrewStoreJson(cleanReport), null);

  // 1b. Modify findings.sarif by exactly 1 byte -> CLI verify fails closed with exit 2
  const tamperedBuf = Buffer.from(originalSarif);
  const lastIdx = tamperedBuf.length - 1;
  tamperedBuf[lastIdx] = tamperedBuf[lastIdx] === 0x0a ? 0x20 : 0x0a;
  fs.writeFileSync(sarifAbs, tamperedBuf);

  const tamperRes = runCliSubprocess(['verify', '--repo', repoRoot, '--json'], { cwd: repoRoot });
  assert.equal(tamperRes.status, 2, `Expected exit 2 on 1-byte tamper, got ${tamperRes.status}`);
  assert.ok(Buffer.byteLength(tamperRes.stdout, 'utf8') <= MAX_VERIFY_REPORT_BYTES);
  const tamperReport = JSON.parse(tamperRes.stdout);
  assert.equal(tamperReport.ok, false);
  assert.equal(tamperReport.exitCode, 2);
  assert.ok(
    tamperReport.mismatches.some((m) => m.relPath === 'security-audit/findings.sarif' && m.reason === 'digest-mismatch'),
    `Expected digest-mismatch for findings.sarif, got: ${JSON.stringify(tamperReport.mismatches)}`
  );

  // 1c. Delete findings.sarif -> CLI verify fails closed with exit 2
  fs.unlinkSync(sarifAbs);
  const missingRes = runCliSubprocess(['verify', '--repo', repoRoot, '--json'], { cwd: repoRoot });
  assert.equal(missingRes.status, 2, `Expected exit 2 on deleted artifact, got ${missingRes.status}`);
  const missingReport = JSON.parse(missingRes.stdout);
  assert.equal(missingReport.ok, false);
  assert.ok(missingReport.missing.includes('security-audit/findings.sarif'));

  // 1d. Replace findings.sarif with a symlink pointing to an identical byte-for-byte file -> MUST fail closed (exit 2)
  const decoyDir = mkTempDir(t, 'tinfoil-p2-decoy-');
  const decoySarif = path.join(decoyDir, 'identical-findings.sarif');
  fs.writeFileSync(decoySarif, originalSarif);
  fs.symlinkSync(decoySarif, sarifAbs);

  const symRes = runCliSubprocess(['verify', '--repo', repoRoot, '--json'], { cwd: repoRoot });
  assert.equal(symRes.status, 2, `Expected exit 2 on symlink swap, got ${symRes.status}`);
  assert.ok(Buffer.byteLength(symRes.stdout, 'utf8') <= MAX_VERIFY_REPORT_BYTES);
  const symReport = JSON.parse(symRes.stdout);
  assert.equal(symReport.ok, false);
  assert.ok(
    symReport.symlinkViolations.includes('security-audit/findings.sarif'),
    `Expected symlinkViolations to include security-audit/findings.sarif, got: ${JSON.stringify(symReport)}`
  );
  assert.equal(checkCrewStoreJson(symReport), null);
});

test('manifest & verify red-team: detects tampered audit-manifest.json self-digest, symlinked manifest, out-of-root paths, and supports --local-reports', (t) => {
  const repoRoot = mkTempDir(t, 'tinfoil-p2-manifest-rt-');
  const finding = makeFinding('TF-010');

  // Emit into .local/security-audit via outDir
  emitAllArtifacts({
    repoRoot,
    outDir: '.local/security-audit',
    findings: [finding],
    scannersRun: ['semgrep'],
  });

  // Verify with --local-reports succeeds cleanly
  const localOk = runCliSubprocess(['verify', '--repo', repoRoot, '--local-reports', '--json'], { cwd: repoRoot });
  assert.equal(localOk.status, 0, `verify --local-reports failed: ${localOk.stderr}`);
  assert.equal(JSON.parse(localOk.stdout).ok, true);

  // Tamper audit-manifest.json field without updating manifestSha256
  const manifestPath = path.join(repoRoot, '.local', 'security-audit', MANIFEST_FILENAME);
  const parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const backupManifest = fs.readFileSync(manifestPath);
  parsed.auditDirty = !parsed.auditDirty;
  fs.writeFileSync(manifestPath, JSON.stringify(parsed, null, 2) + '\n', 'utf8');

  const badSelfHash = verifyAuditManifest({ repoRoot, outDir: '.local/security-audit' });
  assert.equal(badSelfHash.ok, false);
  assert.equal(badSelfHash.exitCode, 2);
  assert.ok(badSelfHash.mismatches.some((m) => m.reason === 'manifest-digest-mismatch'));

  // Replace audit-manifest.json itself with a symlink
  const decoyDir = mkTempDir(t, 'tinfoil-p2-mdecoy-');
  const decoyManifest = path.join(decoyDir, MANIFEST_FILENAME);
  fs.writeFileSync(decoyManifest, backupManifest);
  fs.unlinkSync(manifestPath);
  fs.symlinkSync(decoyManifest, manifestPath);

  const symManifest = verifyAuditManifest({ repoRoot, outDir: '.local/security-audit' });
  assert.equal(symManifest.ok, false);
  assert.ok(symManifest.symlinkViolations.includes('.local/security-audit/audit-manifest.json'));

  // Relocating a valid manifest into a different outDir fails closed (manifest-outdir-mismatch)
  const relocatedDir = path.join(repoRoot, 'security-audit');
  fs.mkdirSync(relocatedDir, { recursive: true });
  fs.writeFileSync(path.join(relocatedDir, MANIFEST_FILENAME), backupManifest);
  const relocatedReport = verifyAuditManifest({ repoRoot, outDir: 'security-audit' });
  assert.equal(relocatedReport.ok, false);
  assert.equal(relocatedReport.exitCode, 2);
  assert.ok(relocatedReport.mismatches.some((m) => m.reason === 'manifest-outdir-mismatch'));

  // Out-of-root traversal in --out fails closed
  const escapeReport = verifyAuditManifest({ repoRoot, outDir: '../../etc' });
  assert.equal(escapeReport.ok, false);
  assert.equal(escapeReport.exitCode, 2);
  assert.equal(checkCrewStoreJson(escapeReport), null);

  // buildAuditManifest rejects invalid attestationSha256
  assert.throws(
    () => buildAuditManifest({ repoRoot, outDirRel: '.local/security-audit', artifactRelPaths: [], attestationSha256: 'not-a-sha256' }),
    /Invalid attestationSha256/i
  );
});

// ---------------------------------------------------------------------------
// 2. SARIF / JSON Baseline Regression Diff Gate (tinfoil diff)
// ---------------------------------------------------------------------------

test('CLI diff: isolates new, resolved, unchanged, KEV, and bridge regressions; exits 3 on new KEV regression and exits 0 when only legacy findings remain', (t) => {
  const tmpDir = mkTempDir(t, 'tinfoil-p2-diff-');

  const legacyKev = makeFinding('TF-LEG-KEV', {
    severity: 'critical',
    advisories: ['CVE-2023-0001'],
    exploitPriority: { score: 97.0, epss: 0.94, kev: true },
    location: { file: 'src/legacy-auth.js', line: 10, route: '/api/legacy', sink: 'auth', isBridge: true },
  });
  const legacyFixed = makeFinding('TF-LEG-FIX', {
    severity: 'high',
    exploitPriority: { score: 70.0, epss: 0.3, kev: false },
    location: { file: 'src/old-search.js', line: 33, route: '/api/search', sink: 'sql', isBridge: false },
  });
  const newKevBridge = makeFinding('TF-NEW-KEV', {
    severity: 'critical',
    advisories: ['CVE-2026-9999'],
    exploitPriority: { score: 99.1, epss: 0.98, kev: true },
    location: { file: 'src/payments.js', line: 88, route: '/api/pay', method: 'POST', sink: 'sql', isBridge: true },
  });
  const newLow = makeFinding('TF-NEW-LOW', {
    severity: 'low',
    exploitPriority: { score: 15.0, epss: 0.02, kev: false },
    location: { file: 'src/health.js', line: 5, route: '/health', method: 'GET', sink: 'app', isBridge: false },
  });

  const basePath = path.join(tmpDir, 'base-findings.json');
  const headRegressionPath = path.join(tmpDir, 'head-regression.json');
  const headLegacyOnlyPath = path.join(tmpDir, 'head-legacy-only.json');

  fs.writeFileSync(basePath, JSON.stringify({ findings: [legacyKev, legacyFixed] }, null, 2), 'utf8');
  fs.writeFileSync(headRegressionPath, JSON.stringify({ findings: [legacyKev, newKevBridge, newLow] }, null, 2), 'utf8');
  fs.writeFileSync(headLegacyOnlyPath, JSON.stringify({ findings: [legacyKev] }, null, 2), 'utf8');

  // 2a. New KEV regression -> exits 3 with gateVerdict='fail'
  const failRes = runCliSubprocess(
    ['diff', '--base', basePath, '--head', headRegressionPath, '--fail-on', 'kev', '--json'],
    { cwd: tmpDir }
  );
  assert.equal(failRes.status, GATE_FAIL_EXIT_CODE, `Expected exit 3 on new KEV regression, got ${failRes.status}: ${failRes.stderr}`);
  assert.ok(Buffer.byteLength(failRes.stdout, 'utf8') <= MAX_DIFF_BYTES);

  const failDoc = JSON.parse(failRes.stdout);
  assert.equal(failDoc.gateVerdict, 'fail');
  assert.equal(failDoc.exitCode, 3);
  assert.equal(failDoc.failOn, 'kev');
  assert.equal(failDoc.unchangedCount, 1);
  assert.equal(failDoc.counts.new, 2);
  assert.equal(failDoc.counts.resolved, 1);
  assert.equal(failDoc.counts.unchanged, 1);
  assert.equal(failDoc.counts.kevRegressions, 1);
  assert.equal(failDoc.counts.bridgeRegressions, 1);
  assert.deepEqual(failDoc.newFindings.map((f) => f.id), ['TF-NEW-KEV', 'TF-NEW-LOW']);
  assert.deepEqual(failDoc.resolvedFindings.map((f) => f.id), ['TF-LEG-FIX']);
  assert.deepEqual(failDoc.kevRegressions.map((f) => f.id), ['TF-NEW-KEV']);
  assert.deepEqual(failDoc.bridgeRegressions.map((f) => f.id), ['TF-NEW-KEV']);
  assert.equal(checkCrewStoreJson(failDoc), null);

  // 2b. Only legacy findings remain (even though legacyKev is still KEV!) -> exits 0 with gateVerdict='pass'
  const passRes = runCliSubprocess(
    ['diff', '--base', basePath, '--head', headLegacyOnlyPath, '--fail-on', 'kev', '--json'],
    { cwd: tmpDir }
  );
  assert.equal(passRes.status, 0, `Expected exit 0 when only legacy findings remain, got ${passRes.status}: ${passRes.stderr}`);
  assert.ok(Buffer.byteLength(passRes.stdout, 'utf8') <= MAX_DIFF_BYTES);

  const passDoc = JSON.parse(passRes.stdout);
  assert.equal(passDoc.gateVerdict, 'pass');
  assert.equal(passDoc.exitCode, 0);
  assert.equal(passDoc.unchangedCount, 1);
  assert.equal(passDoc.counts.new, 0);
  assert.equal(passDoc.counts.resolved, 1);
  assert.equal(passDoc.counts.kevRegressions, 0);
  assert.deepEqual(passDoc.resolvedFindings.map((f) => f.id), ['TF-LEG-FIX']);
  assert.equal(checkCrewStoreJson(passDoc), null);
});

test('CLI diff: supports SARIF 2.1.0 inputs across --fail-on critical|high|medium|kev and fails cleanly on invalid arguments', (t) => {
  const tmpDir = mkTempDir(t, 'tinfoil-p2-diff-sarif-');
  const baseFinding = makeFinding('TF-SARIF-BASE', { severity: 'medium', location: { file: 'src/a.js', line: 12, isBridge: false } });
  const newHighBridge = makeFinding('TF-SARIF-NEW', { severity: 'high', location: { file: 'src/b.js', line: 44, isBridge: true } });

  const baseSarif = emitSarifDocument({ findings: [baseFinding] });
  const headSarif = emitSarifDocument({ findings: [baseFinding, newHighBridge] });
  // Attach exploitPriority.kev on the new SARIF result to verify SARIF KEV metadata extraction
  headSarif.runs[0].results[1].properties.exploitPriority = { score: 92.5, epss: 0.89, kev: true };

  const baseSarifPath = path.join(tmpDir, 'base.sarif');
  const headSarifPath = path.join(tmpDir, 'head.sarif');
  fs.writeFileSync(baseSarifPath, JSON.stringify(baseSarif, null, 2), 'utf8');
  fs.writeFileSync(headSarifPath, JSON.stringify(headSarif, null, 2), 'utf8');

  // --fail-on critical passes because new finding is high (not critical)
  const critRes = runCliSubprocess(['diff', '--base', baseSarifPath, '--head', headSarifPath, '--fail-on', 'critical', '--json'], { cwd: tmpDir });
  assert.equal(critRes.status, 0);
  assert.equal(JSON.parse(critRes.stdout).gateVerdict, 'pass');

  // --fail-on high fails with exit 3 and detects bridge regression
  const highRes = runCliSubprocess(['diff', '--base', baseSarifPath, '--head', headSarifPath, '--fail-on', 'high', '--json'], { cwd: tmpDir });
  assert.equal(highRes.status, GATE_FAIL_EXIT_CODE);
  const highDoc = JSON.parse(highRes.stdout);
  assert.equal(highDoc.gateVerdict, 'fail');
  assert.equal(highDoc.unchangedCount, 1);
  assert.equal(highDoc.counts.new, 1);
  assert.equal(highDoc.counts.bridgeRegressions, 1);

  // --fail-on kev fails with exit 3 on the SARIF KEV regression
  const kevRes = runCliSubprocess(['diff', '--base', baseSarifPath, '--head', headSarifPath, '--fail-on', 'kev', '--json'], { cwd: tmpDir });
  assert.equal(kevRes.status, GATE_FAIL_EXIT_CODE);
  assert.equal(JSON.parse(kevRes.stdout).counts.kevRegressions, 1);

  // Invalid --fail-on and missing --base/--head exit 2
  const badFailOn = runCliSubprocess(['diff', '--base', baseSarifPath, '--head', headSarifPath, '--fail-on', 'bogus', '--json'], { cwd: tmpDir });
  assert.equal(badFailOn.status, 2);
  const missingArgs = runCliSubprocess(['diff', '--base', baseSarifPath, '--json'], { cwd: tmpDir });
  assert.equal(missingArgs.status, 2);
});

test('diff red-team: 400 new + 200 resolved hostile findings stay strictly <= 8192 UTF-8 bytes, preserve top KEV regressions, and scrub all RT-GATE-01 sensitive patterns', () => {
  const ghPat = ['ghp', '1234567890abcdefghijklmnopqrstuvwxyzABCD'].join('_');
  const baseFindings = [];
  const headFindings = [];

  for (let i = 0; i < 200; i += 1) {
    baseFindings.push(makeFinding(`TF-RES-${i}`, {
      title: `Resolved bug ${i} at https://internal.corp.local/api with admin@corp.example`,
      severity: 'medium',
      exploitPriority: { score: 30, epss: 0.1, kev: false },
    }));
  }

  for (let i = 0; i < 400; i += 1) {
    headFindings.push(makeFinding(`TF-NEW-${i}`, {
      title: `New bug ${i} on 10.0.0.42 /Users/alice/app.js ${ghPat}`,
      severity: i === 350 ? 'critical' : 'high',
      advisories: i === 350 ? ['CVE-2026-8888'] : [],
      exploitPriority: {
        score: i === 350 ? 99.9 : (i % 70) + 1,
        epss: i === 350 ? 0.99 : 0.2,
        kev: i === 350,
      },
      location: {
        file: `src/mod_${i}.js`,
        line: i + 1,
        route: `https://evil.example/api/item/${i}?token=${ghPat}`,
        sink: 'sql',
        isBridge: i % 5 === 0,
      },
    }));
  }

  const diff = diffAuditSnapshots({
    baseFindings,
    headFindings,
    failOn: 'kev',
    maxBytes: MAX_DIFF_BYTES,
  });

  const serialized = JSON.stringify(diff);
  const bytes = Buffer.byteLength(serialized, 'utf8');
  assert.ok(bytes <= MAX_DIFF_BYTES, `Diff output exceeded 8192B: ${bytes}B`);
  assert.equal(diff.gateVerdict, 'fail');
  assert.equal(diff.exitCode, GATE_FAIL_EXIT_CODE);
  assert.equal(diff.truncated, true);
  assert.ok(diff.truncatedCount > 0);
  assert.equal(diff.counts.new, 400);
  assert.equal(diff.counts.resolved, 200);
  assert.equal(diff.counts.kevRegressions, 1);
  assert.equal(diff.kevRegressions[0].id, 'TF-NEW-350');
  assert.equal(diff.newFindings[0].id, 'TF-NEW-350');

  // RT-GATE-01 strict censorship check
  assert.equal(checkCrewStoreJson(diff), null);
  assert.doesNotMatch(serialized, /https?:\/\//i);
  assert.doesNotMatch(serialized, /10\.0\.0\.42/);
  assert.doesNotMatch(serialized, /admin@corp\.example/);
  assert.doesNotMatch(serialized, /\/Users\/alice/);
  assert.doesNotMatch(serialized, new RegExp(ghPat));
});
