'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { runCli } = require('../engine/cli');
const { checkCrewStoreJson } = require('../lib/censor');

const ROOT = path.resolve(__dirname, '..');

test('E2E closed loop: .neckbeard.json -> TinFoil audit -> .tinfoil.json + handoff -> NeckBeard boost -> /tinfoil-reverify -> verified-fixed', async () => {
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-e2e-'));
  fs.mkdirSync(path.join(ws, 'src', 'z-billing'), { recursive: true });
  fs.mkdirSync(path.join(ws, 'src', 'a-util'), { recursive: true });
  fs.mkdirSync(path.join(ws, '.security-audit', 'raw'), { recursive: true });

  fs.writeFileSync(path.join(ws, 'src', 'z-billing', 'orders.js'), 'export function getOrder(id) { return db.query("SELECT * FROM orders WHERE id=" + id); }\n');
  fs.writeFileSync(path.join(ws, 'src', 'a-util', 'fmt.js'), 'export const fmt = (x) => String(x);\n');

  // 1. Seed .neckbeard.json with boundaries & architecture flows
  fs.writeFileSync(path.join(ws, '.neckbeard.json'), JSON.stringify({
    schemaVersion: 1,
    load: '100 req/s',
    boundaries: {
      external: { ingress: ['src/z-billing/orders.js'] },
      internal: { data: ['src/z-billing/orders.js'] },
    },
    architecture: {
      modules: ['src/z-billing', 'src/a-util'],
      flows: ['HTTP Ingress -> src/z-billing/orders.js -> PostgreSQL'],
    },
  }, null, 2));

  // 2. Write raw Semgrep SARIF + ZAP JSON into Tier 2 .security-audit/raw/
  const semgrepFile = path.join(ws, '.security-audit', 'raw', 'semgrep.sarif');
  fs.writeFileSync(semgrepFile, JSON.stringify({
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'semgrep', rules: [{ id: 'sql-i', shortDescription: { text: 'SQL injection in order lookup' }, properties: { tags: ['CWE-89'], 'security-severity': '9.1' } }] } },
      results: [{
        ruleId: 'sql-i',
        level: 'error',
        message: { text: 'Unsanitized orderId concatenated into SQL query' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/z-billing/orders.js' }, region: { startLine: 1 } } }],
      }],
    }],
  }));

  const zapFile = path.join(ws, '.security-audit', 'raw', 'zap.json');
  fs.writeFileSync(zapFile, JSON.stringify({
    '@programName': 'ZAP',
    site: [{
      '@name': 'http://127.0.0.1:3000',
      alerts: [{
        name: 'SQL Injection',
        riskcode: '3',
        confidence: '3',
        cweid: '89',
        instances: [{ uri: 'http://127.0.0.1:3000/api/orders', method: 'GET', param: 'orderId', evidence: 'SQL error' }],
      }],
    }],
  }));

  // 3. Run TinFoil ingest/correlate/emit CLI
  const auditRes = await runCli([
    'ingest',
    '--repo', ws,
    '--in', semgrepFile,
    '--in', zapFile,
    '--out', 'security-audit',
    '--rainmaker',
  ]);
  assert.equal(auditRes.exitCode, 0);
  assert.equal(auditRes.data.posture, 'fail');
  assert.equal(auditRes.data.counts.critical, 1);
  assert.equal(auditRes.data.counts.dastVerified, 1);

  // Verify every required deliverable artifact exists
  for (const rel of [
    'security-audit/findings.sarif',
    'security-audit/findings.json',
    'security-audit/findings.csv',
    'security-audit/threat-model.md',
    'security-audit/security-report.html',
    'security-audit/security-report.pdf',
    'security-audit/remediation-handoff.md',
    '.tinfoil.json',
    '.rainmaker-inbox.jsonl',
  ]) {
    assert.ok(fs.existsSync(path.join(ws, rel)), `missing emitted artifact: ${rel}`);
  }

  // Verify PDF header, strict .tinfoil.json censorship, and Crew inbox.rs InboxItem schema
  assert.ok(fs.readFileSync(path.join(ws, 'security-audit', 'security-report.pdf')).toString('utf8', 0, 8).startsWith('%PDF-1.4'));
  const tinfoilRaw = fs.readFileSync(path.join(ws, '.tinfoil.json'), 'utf8');
  assert.equal(checkCrewStoreJson(tinfoilRaw), null);

  const inboxRaw = fs.readFileSync(path.join(ws, '.rainmaker-inbox.jsonl'), 'utf8').trim();
  const inboxItem = JSON.parse(inboxRaw);
  assert.ok(typeof inboxItem.id === 'string' && inboxItem.id.startsWith('tinfoil-tf-001'));
  assert.equal(inboxItem.from, 'tinfoil');
  assert.equal(inboxItem.kind, 'safe-gate-breach');
  assert.equal(inboxItem.status, 'pending');
  assert.equal(inboxItem.safeGateBreach, true);
  assert.ok(typeof inboxItem.timestampIso === 'string' && inboxItem.timestampIso.endsWith('Z'));
  assert.equal('tsIso' in inboxItem, false);
  assert.equal('findingId' in inboxItem, false);

  // Verify schemathesis & sqlmap DAST runner arg builders exist
  const { buildDastArgs } = require('../engine/runner');
  assert.ok(buildDastArgs('schemathesis', 'http://127.0.0.1:3000/openapi.json', { mode: 'passive', maxRps: 5 }, '/tmp/out.xml').includes('--junit-xml'));
  assert.ok(buildDastArgs('sqlmap', 'http://127.0.0.1:3000/api?id=1', { mode: 'active-safe', maxRps: 5 }, '/tmp/sqlmap.json').includes('--batch'));

  // Verify NeckBeard remediation-handoff.md format
  const handoff = fs.readFileSync(path.join(ws, 'security-audit', 'remediation-handoff.md'), 'utf8');
  assert.match(handoff, /^Audit mode: complete/m);
  assert.match(handoff, /^Audit commit: [0-9a-f]{40}/m);
  assert.match(handoff, /## Must fix/);
  assert.match(handoff, /src\/z-billing\/orders\.js:1/);

  // 4. Live interop check with sibling NeckBeard repo (if present on disk)!
  const nbDir = path.resolve(ROOT, '..', 'NeckBeard');
  const nbSurfacePath = path.join(nbDir, 'hooks', 'surface.js');
  const nbAuditPlanPath = path.join(nbDir, 'hooks', 'audit-plan.js');
  if (fs.existsSync(nbSurfacePath) && fs.existsSync(nbAuditPlanPath)) {
    const nbSurface = require(nbSurfacePath);
    const ctx = nbSurface.formatCrewContext(ws, { ...process.env, CREW_CONFIG_DIR: path.join(ws, '.empty-crew') });
    assert.match(ctx, /TinFoil\(Pete\): 1 critical \(1 DAST-verified\)/);

    const peerMap = nbSurface.extractPeerSecurityFindingFiles(ws, { ...process.env, CREW_CONFIG_DIR: path.join(ws, '.empty-crew') });
    assert.ok(peerMap.has('src/z-billing/orders.js'), 'NeckBeard extracted TinFoil critical finding file');
    assert.equal(peerMap.get('src/z-billing/orders.js').verification, 'dast-confirmed');
  }

  // 5. Targeted post-fix re-verification with passing JUnit reproducer receipt -> verified-fixed!
  const passJunit = path.join(ws, '.security-audit', 'raw', 'reverify-junit.xml');
  fs.writeFileSync(passJunit, '<testsuite><testcase name="TF-001 CWE-89 parameterized orders query"/></testsuite>');
  const revRes = await runCli([
    'reverify',
    '--repo', ws,
    '--in', passJunit,
    '--touched', 'src/z-billing/orders.js',
    '--out', 'security-audit',
  ]);
  assert.equal(revRes.exitCode, 0);
  assert.equal(revRes.data.posture, 'pass');
  assert.equal(revRes.data.counts.openTotal, 0);
  assert.equal(revRes.data.counts.verifiedFixed, 1);
  assert.equal(revRes.data.transitions[0].to, 'verified-fixed');

  const updatedStore = JSON.parse(fs.readFileSync(path.join(ws, '.tinfoil.json'), 'utf8'));
  assert.equal(updatedStore.posture, 'pass');
  assert.equal(updatedStore.findings[0].status, 'verified-fixed');
});
