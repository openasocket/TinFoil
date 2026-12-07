'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const { emitAllArtifacts } = require('../engine/emit');
const { emitSecurityReportHtml, emitSecurityReportPdfBuffer, loadSealSvgSafe, loadPersonaSealSvg, severityColor } = require('../engine/emit/report');
const { CSV_HEADERS, emitFindingsCsv, emitFindingsJson, buildCensoredTinfoilStore } = require('../engine/emit/registers');
const { emitSarifDocument, severityToSarifLevel } = require('../engine/emit/sarif');
const { emitNeckbeardHandoffMarkdown, appendRainmakerSecurityProposals, MAX_INBOX_LINE_BYTES } = require('../engine/emit/handoff');
const { emitThreatModelMarkdown } = require('../engine/emit/threat-model');
const {
  SCANNER_CATALOG,
  findBinary,
  detectInstalledScanners,
  formatNotChecked,
  buildDastArgs,
  buildStaticScannerArgs,
  runCommand,
  writeRawCapture,
  runScanner,
} = require('../engine/runner');
const { parseArgs, runCli, usage, loadExistingDastAttestation, hasReverifyEvidence } = require('../engine/cli');
const {
  MAX_CLOCK_SKEW_MS,
  isLoopbackHost,
  classifyIpAddress,
  validateOriginUrl,
  validateScopeConfigObject,
  loadAndValidateScopeConfig,
  computeAttestationSha256,
  createAttestation,
  verifyAttestation,
  verifyDnsRebindingGuard,
  isExcludedPath,
  validateRedirectTarget,
  assertDastAuthorized,
  getGitStamp,
} = require('../engine/dast-gate');
const { checkCrewStoreJson } = require('../lib/censor');

const REPO_ROOT = path.resolve(__dirname, '..');

function mkTempDir(prefix = 'tinfoil-erc-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function futureIso(days = 2) {
  return new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function makeFinding(overrides = {}) {
  return {
    id: 'TF-001',
    fingerprint: 'a'.repeat(64),
    title: 'SQL injection in orders endpoint',
    ruleId: 'js.sql-injection',
    cwe: ['CWE-89'],
    owasp: ['A03:2021-Injection'],
    cvss: { version: '3.1', score: 9.1, vector: '' },
    severity: 'critical',
    status: 'open',
    verification: 'dast-confirmed',
    location: {
      file: 'src/orders.js',
      line: 42,
      endLine: 45,
      column: 12,
      route: '/api/orders',
      method: 'POST',
      param: 'orderId',
      sink: 'sql',
      isBridge: true,
    },
    tools: ['semgrep', 'zap'],
    evidence: {
      summary: 'Error-based SQLi verified on orderId parameter',
      snippet: 'db.query("SELECT * FROM orders WHERE id=" + req.body.orderId)',
      rawRef: '.security-audit/raw/zap.json',
      redactionApplied: true,
    },
    remediation: {
      rootFix: 'Use parameterized SQL queries and enforce owner_id check.',
      hostileTestHint: 'Submit 1 OR 1=1 to /api/orders and assert 400',
      neckbeardBoundary: '[ext:http-in]->[int:sql]',
    },
    ...overrides,
  };
}

function writeScopeFile(repo, overrides = {}, relPath = '.security-audit/dast-scope.local.json') {
  const full = path.isAbsolute(relPath) ? relPath : path.join(repo, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  const scope = {
    schemaVersion: 1,
    allowedOrigins: ['https://staging.example.test'],
    mode: 'active-safe',
    maxRps: 5,
    maxDurationMinutes: 30,
    excludedPaths: ['/logout', '/admin/delete'],
    owner: 'sec-lead',
    ticketRef: 'SEC-2026-999',
    expiresAtUtc: futureIso(2),
    ...overrides,
  };
  fs.writeFileSync(full, JSON.stringify(scope, null, 2) + '\n', 'utf8');
  return { file: full, scope };
}

// ---------------------------------------------------------------------------
// 1. engine/emit/report.js
// ---------------------------------------------------------------------------

test('report.js: escapes hostile XSS across titles, evidence, snippets, paths, ruleIds, attestation & redacts secrets', () => {
  const xss = '<script>alert("xss")</script>" onclick="evil()&\'<img>';
  const secretJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc1234567890_def';
  const hostile = makeFinding({
    id: 'TF-<script>1</script>',
    ruleId: 'rule-" onclick=alert(1)',
    title: `Hostile ${xss} Authorization: Bearer supersecret123`,
    severity: 'high',
    verification: 'static-only',
    location: {
      file: `src/${xss}.js`,
      line: 7,
      isBridge: false,
    },
    cwe: ['CWE-79"><script>'],
    tools: ['dalfox<img onerror=1>'],
    evidence: {
      summary: `Reflected ${xss} ${secretJwt}`,
      snippet: `<div onclick="pwn()">${xss}</div>`,
    },
  });

  const att = {
    approvedBy: 'alice<script>x</script>',
    ticketRef: 'SEC-"&1',
    mode: 'active-safe',
    expiresAtUtc: '2026-12-31T00:00:00Z',
    attestationSha256: 'f'.repeat(64),
  };

  const html = emitSecurityReportHtml({
    findings: [hostile],
    gitStamp: { gitCommit: '1'.repeat(40), gitTree: '2'.repeat(40), gitDirty: true },
    scannersRun: ['semgrep<script>'],
    notChecked: ['nuclei <b>missing</b>'],
    dastAttestation: att,
    persona: 'petra',
  });

  // Zero unescaped script/event-handler tags in output
  assert.doesNotMatch(html, /<script>/i);
  assert.doesNotMatch(html, /onclick="evil\(\)/i);
  assert.doesNotMatch(html, /<img onerror=1>/i);
  assert.doesNotMatch(html, /supersecret123/);
  assert.doesNotMatch(html, new RegExp(secretJwt));

  // Escaped entities and redaction markers are present
  assert.match(html, /&lt;script&gt;alert\(&quot;xss&quot;\)&lt;\/script&gt;/);
  assert.match(html, /\[REDACTED_AUTH\]/);
  assert.match(html, /\[REDACTED_JWT\]/);
  assert.match(html, /Paranoid Petra/);
  assert.match(html, /DAST Authorization Attestation/);
  assert.match(html, /Rule: <code>rule-&quot; onclick=alert\(1\)<\/code>/);
  assert.match(html, /<pre class="snippet"><code>&lt;div onclick=&quot;pwn\(\)&quot;&gt;/);
  assert.match(html, /Static-Only/);

  // PDF also redacts secrets and stays valid PDF 1.4
  const pdfBuf = emitSecurityReportPdfBuffer({
    findings: [hostile],
    gitStamp: { gitCommit: '1'.repeat(40), gitTree: '2'.repeat(40), gitDirty: true },
    scannersRun: ['semgrep'],
    notChecked: ['nuclei (not installed on PATH)'],
    dastAttestation: att,
    persona: 'petra',
  });
  const pdfText = pdfBuf.toString('utf8');
  assert.ok(pdfText.startsWith('%PDF-1.4\n'));
  assert.ok(pdfText.includes('xref\n'));
  assert.ok(pdfText.includes('startxref\n'));
  assert.ok(pdfText.endsWith('%%EOF\n'));
  assert.doesNotMatch(pdfText, /supersecret123/);
  assert.match(pdfText, /Built-in deterministic PDF 1\.4 writer/);
});

test('report.js: handles empty findings, mixed severities/verifications, missing fields, >42 PDF findings, and loadSealSvgSafe', () => {
  const emptyHtml = emitSecurityReportHtml({});
  assert.match(emptyHtml, /No findings recorded\./);
  assert.match(emptyHtml, /Posture: <strong style="color:#22c55e">PASS<\/strong>/);
  assert.match(emptyHtml, /Loopback-only \/ No remote DAST attestation required/);

  const emptyPdf = emitSecurityReportPdfBuffer({}).toString('utf8');
  assert.match(emptyPdf, /No findings recorded\./);
  assert.match(emptyPdf, /Loopback-only \/ none/);

  // Mixed severities including missing severity, route-only location, no-location, and partial attestation
  const mixed = [
    makeFinding({ id: 'TF-1', severity: 'critical', verification: 'dast-confirmed', status: 'open' }),
    makeFinding({ id: 'TF-2', severity: 'high', verification: 'sast-confirmed', status: 'open', location: { route: '/health', method: 'GET' } }),
    makeFinding({ id: 'TF-3', severity: 'medium', verification: 'static-only', status: 'open', location: {} }),
    makeFinding({ id: 'TF-4', severity: 'low', verification: 'test-confirmed', status: 'verified-fixed', location: { file: 'a.js' } }),
    { id: 'TF-5', title: 'Minimal finding (paren \\ test) \u2603', status: 'open' }, // missing severity, cvss, location, tools
  ];
  const mixedHtml = emitSecurityReportHtml({ findings: mixed });
  assert.match(mixedHtml, /BRIDGE/);
  assert.match(mixedHtml, /GET \/health/);
  assert.match(mixedHtml, />INFO<\/span>/);

  // Severity color branches
  assert.equal(severityColor('critical'), '#ef4444');
  assert.equal(severityColor('high'), '#f97316');
  assert.equal(severityColor('medium'), '#f59e0b');
  assert.equal(severityColor('low'), '#22d3ee');
  assert.equal(severityColor('info'), '#94a3b8');

  // > 42 findings triggers PDF truncation disclosure + partial attestation does not crash
  const many = Array.from({ length: 46 }, (_, i) => makeFinding({
    id: `TF-${String(i + 1).padStart(3, '0')}`,
    severity: i === 0 ? undefined : 'medium',
    title: `Finding (${i + 1}) \\ backslash \u00e9`,
    location: i % 2 === 0 ? { file: 'src/app.js', line: i + 1 } : { route: '/r' },
  }));
  const manyPdf = emitSecurityReportPdfBuffer({
    findings: many,
    dastAttestation: { ticketRef: 'SEC-1' }, // missing mode & attestationSha256
  }).toString('utf8');
  assert.match(manyPdf, /\.\.\. plus 4 additional finding\\\(s\\\)/);
  assert.match(manyPdf, /Finding \\\(1\\\) \\\\ backslash \?/);

  // loadSealSvgSafe rejects missing and hostile SVGs
  const tmp = mkTempDir('tinfoil-svg-');
  assert.equal(loadSealSvgSafe(path.join(tmp, 'nope.svg')), '');
  const badScript = path.join(tmp, 'script.svg');
  fs.writeFileSync(badScript, '<svg><script>alert(1)</script></svg>');
  assert.equal(loadSealSvgSafe(badScript), '');
  const badOnload = path.join(tmp, 'onload.svg');
  fs.writeFileSync(badOnload, '<svg onload="alert(1)"></svg>');
  assert.equal(loadSealSvgSafe(badOnload), '');
  const badJsUri = path.join(tmp, 'js.svg');
  fs.writeFileSync(badJsUri, '<svg><a href="javascript:alert(1)"></a></svg>');
  assert.equal(loadSealSvgSafe(badJsUri), '');
  const badForeign = path.join(tmp, 'foreign.svg');
  fs.writeFileSync(badForeign, '<svg><foreignObject><div>xss</div></foreignObject></svg>');
  assert.equal(loadSealSvgSafe(badForeign), '');
  const goodSvg = path.join(tmp, 'ok.svg');
  fs.writeFileSync(goodSvg, '<svg viewBox="0 0 10 10"><circle r="5"/></svg>');
  assert.equal(loadSealSvgSafe(goodSvg), '<svg viewBox="0 0 10 10"><circle r="5"/></svg>');

  // Persona-aware 512x512 serrated tax-stamp verification seals (Pete & Petra, Dark default) embed cleanly
  const peteSeal = loadPersonaSealSvg('pete');
  const petraSeal = loadPersonaSealSvg('petra');
  assert.ok(
    peteSeal.includes('viewBox="0 0 512 512"') &&
      peteSeal.includes('3-Gate Verified') &&
      peteSeal.includes('data:image/png;base64,'),
    'Pete seal must be a 512x512 medallion SVG embedding the lossless PNG and 3-Gate Verified title'
  );
  assert.ok(
    petraSeal.includes('viewBox="0 0 512 512"') &&
      petraSeal.includes('3-Gate Verified') &&
      petraSeal.includes('data:image/png;base64,'),
    'Petra seal must be a 512x512 medallion SVG embedding the lossless PNG and 3-Gate Verified title'
  );
  assert.notEqual(peteSeal, petraSeal, 'Pete and Petra seals should render distinct portraits');
  assert.ok(emitSecurityReportHtml({ persona: 'pete' }).includes('Paranoid Pete Security Attestation Seal'));
  assert.ok(emitSecurityReportHtml({ persona: 'petra' }).includes('Paranoid Petra Security Attestation Seal'));
});

// ---------------------------------------------------------------------------
// 2. engine/emit/registers.js
// ---------------------------------------------------------------------------

test('registers.js: CSV RFC-4180 escaping, formula injection neutralization (=,+,-,@,\\t,\\r), and secret redaction', () => {
  const formulaFindings = [
    makeFinding({ id: 'TF-EQ', title: '=CMD|\' /C calc\'!A0', remediation: { rootFix: '=HYPERLINK("http://evil.test","click")' } }),
    makeFinding({ id: 'TF-PL', title: '+2+3*cmd', location: { file: 'a.js', route: '/a, "quoted"\nline2', sink: 'sql' } }),
    makeFinding({ id: 'TF-MN', title: '-1+1', remediation: { rootFix: 'Authorization: Bearer secret_token_xyz\nKeep safe follow-up line' } }),
    makeFinding({ id: 'TF-AT', title: '@SUM(1+1)*cmd' }),
    makeFinding({ id: 'TF-TAB', title: '\t=1+1' }),
    makeFinding({ id: 'TF-CR', title: '\r+1+1' }),
    makeFinding({ id: 'TF-BIDI', title: '\u202e=2+2' }),
  ];

  const csv = emitFindingsCsv(formulaFindings);
  const lines = csv.trimEnd().split('\n');
  assert.equal(lines[0], CSV_HEADERS.join(','));
  assert.equal(lines.length, formulaFindings.length + 1);

  // Every formula payload is neutralized with leading apostrophe
  assert.ok(lines[1].includes("'=CMD|' /C calc'!A0"));
  assert.ok(lines[1].includes('"\'=HYPERLINK(""http://evil.test"",""click"")"'));
  assert.ok(lines[2].includes("'+2+3*cmd"));
  // RFC-4180: comma + double-quote escaped inside quotes, newline collapsed safely
  assert.ok(lines[2].includes('"/a, ""quoted"" line2"'));
  assert.ok(lines[3].includes("'-1+1"));
  assert.doesNotMatch(lines[3], /secret_token_xyz/);
  assert.ok(lines[3].includes('[REDACTED_AUTH]'));
  assert.ok(lines[3].includes('Keep safe follow-up line'), 'per-line redaction must not eat subsequent lines');
  assert.ok(lines[4].includes("'@SUM(1+1)*cmd"));
  assert.ok(lines[5].includes("'=1+1"));
  assert.ok(lines[6].includes("'+1+1"));
  assert.ok(lines[7].includes("'=2+2"));
});

test('registers.js: emitFindingsJson and buildCensoredTinfoilStore enforce git stamps and fail-closed censorship', () => {
  const stamp = { gitCommit: 'a'.repeat(40), gitTree: 'b'.repeat(40), gitDirty: true };
  const f1 = makeFinding({ severity: 'info', verification: 'static-only', location: { file: 'src/info.js', line: 0, sink: 'app' } });
  const f2 = makeFinding({ id: 'TF-002', severity: 'high', verification: 'sast-confirmed', location: { file: '/Users/alice/leak.js', line: 5, sink: 'fs' } });

  const jsonDoc = emitFindingsJson({
    findings: [f1, f2],
    gitStamp: stamp,
    scannersRun: ['Semgrep', 'semgrep', 'Trivy'],
    notChecked: ['nuclei (not installed on PATH)'],
    persona: 'petra',
  });
  assert.equal(jsonDoc.persona, 'petra');
  assert.equal(jsonDoc.auditCommit, stamp.gitCommit);
  assert.equal(jsonDoc.auditTree, stamp.gitTree);
  assert.equal(jsonDoc.auditDirty, true);
  assert.deepEqual(jsonDoc.scannersRun, ['semgrep', 'trivy']);

  const store = buildCensoredTinfoilStore({
    findings: [f1, f2],
    gitStamp: stamp,
    scannersRun: ['semgrep'],
    persona: 'petra',
    outDirRel: 'security-audit',
    hasDastAttestation: true,
    hasAttackSurface: true,
    shared: false,
  });
  assert.equal(store.shared, false);
  assert.equal(store.persona, 'petra');
  assert.equal(store.auditCommit, stamp.gitCommit);
  assert.equal(store.auditTree, stamp.gitTree);
  assert.equal(store.auditDirty, true);
  assert.equal(store.artifacts.dastAttestation, 'security-audit/dast-authorization-attestation.json');
  assert.equal(store.artifacts.attackSurface, 'security-audit/attack-surface.json');
  assert.equal(store.findings[0].severity, 'low'); // info mapped to low
  assert.equal('file' in store.findings[1], false); // absolute local path dropped by normalizeRepoRelPath
  assert.equal(checkCrewStoreJson(store), null);

  // Empty and minimal default branches for registers.js
  assert.equal(emitFindingsCsv(), CSV_HEADERS.join(',') + '\n');
  const minimalCsv = emitFindingsCsv([{ id: 'TF-MIN' }]);
  assert.match(minimalCsv, /^ID,Severity/);
  const defaultJson = emitFindingsJson({});
  assert.equal(defaultJson.persona, 'pete');
  assert.equal(defaultJson.auditCommit, '0'.repeat(40));
  const defaultStore = buildCensoredTinfoilStore({
    findings: [{ id: 'TF-MIN' }],
    outDirRel: '../invalid-reset',
  });
  assert.equal(defaultStore.persona, 'pete');
  assert.equal(defaultStore.artifacts.sarif, 'security-audit/findings.sarif');
  assert.equal(defaultStore.findings[0].severity, 'low');
  assert.equal(defaultStore.findings[0].status, 'open');
  assert.equal(defaultStore.findings[0].verification, 'static-only');

  // Hostile sensitive data in non-path field MUST trigger fail-closed refusal
  assert.throws(
    () => buildCensoredTinfoilStore({
      findings: [makeFinding({ id: 'https://evil.internal/leak' })],
      gitStamp: stamp,
    }),
    /Refusing to emit uncensored \.tinfoil\.json/
  );
});

// ---------------------------------------------------------------------------
// 3. engine/emit/sarif.js
// ---------------------------------------------------------------------------

test('sarif.js: SARIF 2.1.0 schema compliance across severities, locations, rule dedup, partialFingerprints, security-severity', () => {
  assert.equal(severityToSarifLevel('critical'), 'error');
  assert.equal(severityToSarifLevel('high'), 'error');
  assert.equal(severityToSarifLevel('medium'), 'warning');
  assert.equal(severityToSarifLevel('low'), 'note');
  assert.equal(severityToSarifLevel('info'), 'note');

  const findings = [
    // Two findings sharing CWE-89 -> rule deduplicated and upgraded to highest CVSS & level
    makeFinding({
      id: 'TF-001',
      severity: 'medium',
      cvss: { score: 5.5 },
      cwe: ['CWE-89'],
      owasp: ['A03:2021-Injection'],
      location: { file: 'src/a.js', line: 10, endLine: 12, column: 4 },
    }),
    makeFinding({
      id: 'TF-002',
      severity: 'critical',
      cvss: { score: 9.8 },
      cwe: ['CWE-89'],
      owasp: ['A01:2021-Broken-Access-Control'],
      title: 'Critical SQLi Authorization: Bearer leaked_token_123',
      fingerprint: '', // tests deterministic SHA-256 fallback
      location: { file: 'src/b.js', line: 0 }, // missing/zero line -> startLine 1
    }),
    // Route-only logicalLocation
    makeFinding({
      id: 'TF-003',
      severity: 'low',
      cvss: { score: 3.1 },
      cwe: [],
      location: { route: '/api/login', method: 'POST' },
    }),
    // Missing file and route -> empty locations array; info severity
    {
      id: 'TF-004',
      title: 'Informational banner',
      severity: 'info',
      status: 'open',
      verification: 'static-only',
      cwe: [],
      tools: ['nikto'],
    },
  ];

  const att = {
    kind: 'tinfoil-dast-authorization-attestation',
    approvedBy: 'sec-lead',
    approvedAtUtc: '2026-12-04T00:00:00Z',
    expiresAtUtc: '2026-12-06T00:00:00Z',
    ticketRef: 'SEC-42',
    mode: 'passive',
    scopeConfigSha256: 'c'.repeat(64),
    attestationSha256: 'd'.repeat(64),
  };

  const doc = emitSarifDocument({
    findings,
    toolVersion: '0.1.0',
    gitStamp: { gitCommit: '1'.repeat(40), gitTree: '2'.repeat(40), gitDirty: false },
    dastAttestation: att,
    notChecked: ['zap (not installed on PATH)'],
    scannersRun: ['semgrep'],
  });

  assert.equal(doc.$schema, 'https://json.schemastore.org/sarif-2.1.0.json');
  assert.equal(doc.version, '2.1.0');
  const run = doc.runs[0];
  assert.equal(run.tool.driver.name, 'TinFoil');
  // 4 findings -> 3 deduplicated rules (TINFOIL-CWE-89, TINFOIL-TF-003, TINFOIL-TF-004)
  assert.equal(run.tool.driver.rules.length, 3);
  const sqliRule = run.tool.driver.rules.find((r) => r.id === 'TINFOIL-CWE-89');
  assert.equal(sqliRule.defaultConfiguration.level, 'error'); // upgraded from warning
  assert.equal(sqliRule.properties['security-severity'], '9.8'); // upgraded from 5.5
  assert.ok(sqliRule.properties.tags.includes('A01:2021-Broken-Access-Control'));

  // Result 0: physicalLocation with startLine, startColumn, endLine
  assert.equal(run.results[0].level, 'warning');
  assert.deepEqual(run.results[0].locations[0].physicalLocation.region, {
    startLine: 10,
    startColumn: 4,
    endLine: 12,
  });

  // Result 1: startLine defaults to 1, fallback SHA-256 fingerprint, secret redacted
  assert.equal(run.results[1].locations[0].physicalLocation.region.startLine, 1);
  assert.match(run.results[1].partialFingerprints.primaryLocationLineHash, /^[0-9a-f]{64}$/);
  assert.doesNotMatch(run.results[1].message.text, /leaked_token_123/);

  // Result 2: logicalLocations for route-only finding
  assert.equal(run.results[2].level, 'note');
  assert.equal(run.results[2].locations[0].logicalLocations[0].name, 'POST /api/login');
  assert.equal(run.results[2].locations[0].logicalLocations[0].kind, 'endpoint');

  // Result 3: no file/route -> empty locations array
  assert.equal(run.results[3].level, 'note');
  assert.deepEqual(run.results[3].locations, []);

  // Invocation carries DAST attestation
  assert.equal(run.invocations[0].properties.dastAuthorizationAttestation.ticketRef, 'SEC-42');
});

// ---------------------------------------------------------------------------
// 4. engine/emit/handoff.js, engine/emit/threat-model.js, engine/emit/index.js
// ---------------------------------------------------------------------------

test('handoff.js: empty handoff, grouped severities, bridge annotations, and RainMaker inbox breach vs clean', () => {
  const emptyMd = emitNeckbeardHandoffMarkdown({ findings: [], notChecked: [] });
  assert.match(emptyMd, /_No open critical or high security findings\._/);
  assert.match(emptyMd, /_No open medium or low security findings\._/);
  assert.match(emptyMd, /\*\*Not checked:\*\* None/);

  const findings = [
    makeFinding({
      id: 'TF-001',
      severity: 'critical',
      verification: 'dast-confirmed',
      status: 'open',
      remediation: {
        rootFix: 'Use parameterized SQL queries and enforce owner_id check.',
        hostileTestHint: 'Replay Authorization: Bearer secret_hint_999 against /api/orders',
        neckbeardBoundary: '[ext:http-in]->[int:sql]',
      },
    }),
    makeFinding({
      id: 'TF-002',
      severity: 'high',
      verification: 'static-only',
      status: 'in-remediation',
      tools: [],
      location: { route: '/api/upload', method: 'PUT', isBridge: true, sink: 'fs' },
      remediation: {},
    }),
    makeFinding({
      id: 'TF-003',
      severity: 'medium',
      verification: 'sast-confirmed',
      status: 'open',
      location: {},
      remediation: { rootFix: 'Add strict CORS allow-list.' },
    }),
    makeFinding({ id: 'TF-004', severity: 'critical', status: 'verified-fixed' }), // excluded from handoff & inbox
  ];

  const md = emitNeckbeardHandoffMarkdown({
    findings,
    gitStamp: { gitCommit: 'a'.repeat(40), gitTree: 'b'.repeat(40), gitDirty: true },
    notChecked: ['trivy (not installed on PATH)'],
  });
  assert.match(md, /Audit dirty: yes/);
  assert.match(md, /## Must fix/);
  assert.match(md, /## Should fix/);
  assert.match(md, /Confirmed via semgrep \+ zap/);
  assert.match(md, /Flagged \(static-only\) via scanner/);
  assert.match(md, /\[ext:http-in\]->\[int:sql\]/);
  assert.match(md, /\[ext\]->\[int:fs\]/);
  assert.match(md, /Add hostile unit test:.*\[REDACTED_AUTH\]/);
  assert.doesNotMatch(md, /secret_hint_999/);
  assert.match(md, /Location: `unknown`/);
  assert.doesNotMatch(md, /TF-004/);

  // Clean non-breach (only medium/verified-fixed) writes nothing to .rainmaker-inbox.jsonl
  const wsClean = mkTempDir('tinfoil-rm-clean-');
  const cleanRes = appendRainmakerSecurityProposals(wsClean, [findings[2], findings[3]]);
  assert.equal(cleanRes.appended, 0);
  assert.equal(fs.existsSync(path.join(wsClean, '.rainmaker-inbox.jsonl')), false);

  // Breach appends < 4096B LF-only strictly censored JSONL lines
  const wsBreach = mkTempDir('tinfoil-rm-breach-');
  const breachRes = appendRainmakerSecurityProposals(wsBreach, findings, { persona: 'petra' });
  assert.equal(breachRes.appended, 2);
  const raw = fs.readFileSync(breachRes.inboxPath, 'utf8');
  assert.equal(raw.includes('\r'), false);
  const rows = raw.trimEnd().split('\n');
  assert.equal(rows.length, 2);
  for (const row of rows) {
    assert.ok(Buffer.byteLength(row + '\n', 'utf8') < MAX_INBOX_LINE_BYTES);
    assert.equal(checkCrewStoreJson(row), null);
  }
  const item1 = JSON.parse(rows[0]);
  const item2 = JSON.parse(rows[1]);
  assert.equal(item1.persona, 'Paranoid Petra');
  assert.equal(item1.kind, 'safe-gate-breach');
  assert.equal(item2.kind, 'security-gate');

  // Uncensored sensitive proposal is rejected fail-closed
  assert.throws(
    () => appendRainmakerSecurityProposals(wsBreach, [
      makeFinding({ title: 'Leak at https://secret.corp.internal/admin', severity: 'critical' }),
    ]),
    /Refusing uncensored \.rainmaker-inbox\.jsonl proposal/
  );
});

test('threat-model.js: covers WITH and WITHOUT attackSurface, flows/modules/fallback, Mermaid escaping, and STRIDE ranking', () => {
  // 1. WITHOUT attackSurface, WITH .neckbeard.json object flows + hostile Mermaid chars + bridges
  const hostileNbFlows = {
    architecture: {
      flows: [
        { from: 'API "Ingress" (v1) [ext] {x};| %% ```<script>', to: 'DB `Orders` (pg)' },
        'Queue -> Worker -> Vault',
      ],
    },
  };
  const unorderedFindings = [
    makeFinding({ id: 'TF-LOW', cwe: ['CWE-89'], verification: 'static-only', location: { file: 'src/a"b`c.js', isBridge: true } }),
    makeFinding({ id: 'TF-HIGH', cwe: ['CWE-89'], verification: 'dast-confirmed', remediation: { rootFix: 'Use | safe `queries`' } }),
  ];
  const mdFlows = emitThreatModelMarkdown({
    findings: unorderedFindings,
    neckbeard: hostileNbFlows,
    gitStamp: { gitCommit: 'c'.repeat(40), gitTree: 'd'.repeat(40), gitDirty: false },
    notChecked: ['nikto (not installed)'],
  });
  assert.match(mdFlows, /```mermaid/);
  assert.doesNotMatch(mdFlows, /<script>/);
  assert.doesNotMatch(mdFlows, /%%/);
  assert.doesNotMatch(mdFlows, /\[ext\]/);
  assert.doesNotMatch(mdFlows, /\{x\};\|/);
  // No broken mermaid fence inside node label
  assert.equal((mdFlows.match(/```/g) || []).length, 2);
  assert.match(mdFlows, /subgraph BRIDGES\["High-Risk Trust Bridges"\]/);
  // Highest verification across CWE-89 findings must pick dast-confirmed even though static-only came first!
  assert.match(mdFlows, /\*\*T — Tampering\*\* \| `TF-LOW`, `TF-HIGH` \| `dast-confirmed`/);
  // Pipe escaped in Markdown table cell
  assert.doesNotMatch(mdFlows, /\| Use \| safe/);

  // 2. WITHOUT attackSurface, invalid flows -> falls back to modules (string + object)
  const mdMods = emitThreatModelMarkdown({
    findings: [],
    neckbeard: {
      architecture: {
        flows: ['not-a-flow-edge'],
        modules: ['src/auth', { name: 'src/payments' }, { dir: 'src/jobs' }, {}],
      },
    },
  });
  assert.match(mdMods, /EXT --> N_src_auth_1/);
  assert.match(mdMods, /N_src_payments_2\["src\/payments"\]/);

  // 3. WITHOUT attackSurface AND WITHOUT neckbeard -> default fallback DFD
  const mdFallback = emitThreatModelMarkdown({ findings: [] });
  assert.match(mdFallback, /ING\["HTTP \/ CLI Ingress"\]/);
  assert.match(mdFallback, /APP --> SINK/);
  assert.match(mdFallback, /All configured SAST\/DAST adapters executed\./);

  // 4. WITH attackSurface (attackPaths + gapsFilled + dataSourcesUsed)
  const attackSurface = {
    dataSourcesUsed: ['rustygraphify-out/graph.json', '.neckbeard.json'],
    gapsFilled: ['route-regex-fallback'],
    attackPaths: [
      {
        id: 'AP-001',
        entryMethod: 'POST',
        entryRoute: '/api/orders|admin',
        entryFile: 'src/routes/orders.js',
        sink: 'sql',
        cwe: 'CWE-89',
        sinkFile: 'src/db/orders.js',
        sinkLine: 18,
        hops: 2,
        unguarded: true,
        guardsOnPath: [],
        riskScore: 95,
        chain: [
          { id: 'n1', label: 'POST /api/orders', kind: 'entry' },
          { id: 'n2', label: 'db.query', kind: 'sink' },
        ],
      },
      {
        id: 'AP-002',
        entryMethod: 'GET',
        entryRoute: '/api/profile',
        entryFile: 'src/routes/profile.js',
        sink: 'fs',
        cwe: 'CWE-22',
        sinkFile: 'src/files.js',
        sinkLine: 44,
        hops: 3,
        unguarded: false,
        guardsOnPath: ['requireAuth', 'resolveContainedPath'],
        riskScore: 42,
        chain: [
          { id: 'n3', label: 'GET /api/profile', kind: 'entry' },
          { id: 'n4', label: 'fs.readFile', kind: 'sink' },
        ],
      },
    ],
  };
  const mdSurface = emitThreatModelMarkdown({
    findings: unorderedFindings,
    attackSurface,
  });
  assert.match(mdSurface, /## 1b\. Prioritized Entry-to-Sink Attack Chains/);
  assert.match(mdSurface, /\*\*NONE \(unguarded\)\*\*/);
  assert.match(mdSurface, /requireAuth, resolveContainedPath/);
  assert.match(mdSurface, /Graph Gaps Auto-Filled:.*route-regex-fallback/);
  assert.match(mdSurface, /\/api\/orders\\\|admin/);
});

test('emit/index.js: emitAllArtifacts respects writeIndex: false and rejects outDir traversal', () => {
  const ws = mkTempDir('tinfoil-emit-');
  const res = emitAllArtifacts({
    repoRoot: ws,
    outDir: 'security-audit',
    findings: [makeFinding()],
    scannersRun: ['semgrep'],
    notChecked: ['zap (not installed on PATH)'],
    writeIndex: false,
    appendRainmaker: false,
  });
  assert.equal(res.tinfoilStore, null);
  assert.equal(fs.existsSync(path.join(ws, '.tinfoil.json')), false);
  assert.equal(fs.existsSync(path.join(ws, 'security-audit', 'findings.sarif')), true);

  assert.throws(
    () => emitAllArtifacts({ repoRoot: ws, outDir: '../escape-dir', findings: [] }),
    /Refusing out-of-root/
  );
});

// ---------------------------------------------------------------------------
// 5. engine/runner.js
// ---------------------------------------------------------------------------

test('runner.js: runCommand enforces shell: false, arg validation, non-zero exit, timeout, and output truncation', () => {
  // Argument validation
  assert.throws(() => runCommand('', []), /Invalid command binary/);
  assert.throws(() => runCommand('node\0bad', []), /Invalid command binary/);
  assert.throws(() => runCommand('node', 'not-an-array'), /expected an argument array/);
  assert.throws(() => runCommand('node', [123]), /Invalid command argument/);
  assert.throws(() => runCommand('node', ['a\0b']), /Invalid command argument/);

  // Real shell: false check — shell metacharacters are NOT interpreted
  const tmp = mkTempDir('tinfoil-run-');
  const marker = path.join(tmp, 'pwned');
  const injectionArg = `hello; touch "${marker}" $(touch "${marker}")`;
  const echoRes = runCommand(process.execPath, ['-e', 'process.stdout.write(process.argv[1])', injectionArg], { cwd: tmp });
  assert.equal(echoRes.ok, true);
  assert.equal(echoRes.status, 0);
  assert.equal(echoRes.stdout, injectionArg);
  assert.equal(fs.existsSync(marker), false, 'shell metacharacters must never execute');

  // Non-zero exit code
  const failRes = runCommand(process.execPath, ['-e', 'process.stderr.write("boom"); process.exit(7)'], { cwd: tmp });
  assert.equal(failRes.ok, false);
  assert.equal(failRes.status, 7);
  assert.equal(failRes.timedOut, false);
  assert.equal(failRes.stderr, 'boom');

  // Timeout handling
  const toRes = runCommand(process.execPath, ['-e', 'setTimeout(() => {}, 5000)'], { cwd: tmp, timeoutMs: 80 });
  assert.equal(toRes.ok, false);
  assert.equal(toRes.timedOut, true);
  assert.ok(toRes.error);

  // Output truncation
  const bigRes = runCommand(
    process.execPath,
    ['-e', 'process.stdout.write("A".repeat(2000)); process.stderr.write("B".repeat(2000));'],
    { cwd: tmp, maxOutputBytes: 128 }
  );
  assert.equal(bigRes.ok, true);
  assert.equal(bigRes.stdoutTruncated, true);
  assert.equal(bigRes.stderrTruncated, true);
  assert.ok(bigRes.stdout.endsWith('...[truncated]'));
  assert.ok(bigRes.stderr.endsWith('...[truncated]'));
});

test('runner.js: writeRawCapture enforces 0o600 permissions, containment, symlink refusal, and size cap', () => {
  const ws = mkTempDir('tinfoil-raw-');
  const saved = writeRawCapture(ws, 'nuclei.jsonl', '{"template-id":"test"}\n');
  assert.equal(saved.relPosix, '.security-audit/raw/nuclei.jsonl');
  assert.equal(fs.readFileSync(saved.absPath, 'utf8'), '{"template-id":"test"}\n');
  if (process.platform !== 'win32') {
    const mode = fs.statSync(saved.absPath).mode & 0o777;
    assert.equal(mode, 0o600);
  }

  // Traversal rejected
  assert.throws(() => writeRawCapture(ws, '../escape.txt', 'x'), /Refusing out-of-root/);
  // Invalid inputs rejected
  assert.throws(() => writeRawCapture(ws, '', 'x'), /Invalid raw capture fileName/);
  assert.throws(() => writeRawCapture(ws, 'ok.txt', { bad: true }), /Invalid raw capture content/);

  // Symlink target rejected
  const outside = path.join(os.tmpdir(), `raw-outside-${Date.now()}.txt`);
  fs.writeFileSync(outside, 'outside');
  const linkPath = path.join(ws, '.security-audit', 'raw', 'link.txt');
  fs.symlinkSync(outside, linkPath);
  assert.throws(() => writeRawCapture(ws, 'link.txt', 'overwrite'), /symlink/i);
});

test('runner.js: binary detection, Not checked disclosure, arg builders, and runScanner orchestration', async () => {
  const tmp = mkTempDir('tinfoil-bin-');
  const binDir = path.join(tmp, 'bin');
  fs.mkdirSync(binDir, { recursive: true });

  // Create fake executable semgrep & nuclei, plus non-executable trivy, plus `st` (must NOT match schemathesis!)
  for (const name of ['semgrep', 'nuclei', 'gitleaks', 'st']) {
    const p = path.join(binDir, name);
    fs.writeFileSync(p, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  }
  const nonExec = path.join(binDir, 'trivy');
  fs.writeFileSync(nonExec, '#!/bin/sh\nexit 0\n', { mode: 0o644 });
  fs.mkdirSync(path.join(binDir, 'bandit')); // directory with binary name should be ignored

  const env = { PATH: binDir, HOME: tmp };
  assert.equal(findBinary('../sh', env, { includeDefaultDirs: false }), null);
  assert.equal(findBinary('semgrep', env, { includeDefaultDirs: false }), path.join(binDir, 'semgrep'));
  if (process.platform !== 'win32') {
    assert.equal(findBinary('trivy', env, { includeDefaultDirs: false }), null);
  }
  assert.equal(findBinary('bandit', env, { includeDefaultDirs: false }), null);

  const inv = detectInstalledScanners(env, { includeDefaultDirs: false });
  assert.ok(inv.available.semgrep);
  assert.ok(inv.available.nuclei);
  assert.equal(inv.available.schemathesis, undefined, 'SlopTimize st must not be confused with schemathesis');
  assert.ok(inv.missing.some((m) => m.id === 'zap'));
  const notChecked = formatNotChecked(inv.missing);
  assert.ok(notChecked.includes('zap (not installed on PATH)'));

  // All DAST arg builders: passive mode MUST hard-block active-only scanners (RT-09)
  const activeOnlyDast = ['sqlmap', 'dalfox', 'ffuf'];
  for (const t of activeOnlyDast) {
    assert.throws(
      () => buildDastArgs(t, 'http://127.0.0.1:3000/', { mode: 'passive', maxRps: 5, maxDurationMinutes: 10 }, '/tmp/out.json'),
      (err) => err.code === 'PASSIVE_MODE_FORBIDS_ACTIVE_SCANNER' && err.exitCode === 2
    );
  }
  const passiveCapableDast = ['nuclei', 'zap', 'nikto', 'wapiti', 'schemathesis'];
  for (const t of passiveCapableDast) {
    const passiveArgs = buildDastArgs(
      t,
      'http://127.0.0.1:3000/',
      { mode: 'passive', maxRps: 0, maxDurationMinutes: 0, excludedPaths: ['/logout'] },
      '/tmp/out.json'
    );
    assert.ok(Array.isArray(passiveArgs) && passiveArgs.length >= 2, `${t} passive args`);
    assert.equal(passiveArgs.includes('NaN'), false);
    assert.equal(passiveArgs.includes('Infinity'), false);
  }
  const allDastTools = ['nuclei', 'ffuf', 'dalfox', 'zap', 'nikto', 'wapiti', 'schemathesis', 'sqlmap'];
  for (const t of allDastTools) {
    const activeArgs = buildDastArgs(
      t,
      'http://127.0.0.1:3000/',
      { mode: 'active-full', maxRps: 10, maxDurationMinutes: 15, excludedPaths: ['/logout'] },
      '/tmp/out.json'
    );
    assert.ok(Array.isArray(activeArgs) && activeArgs.length >= 2, `${t} active args`);
  }
  assert.ok(buildDastArgs('nuclei', 'http://127.0.0.1:3000/', { mode: 'active-safe', maxRps: 5 }, '/tmp/o').includes('-max-redirects'));
  assert.ok(buildDastArgs('sqlmap', 'http://127.0.0.1:3000/', { mode: 'active-safe', maxRps: 5 }, '/tmp/o').includes('--ignore-redirects'));
  assert.ok(buildDastArgs('schemathesis', 'http://127.0.0.1:3000/', { mode: 'passive', maxRps: 5, excludedPaths: ['/logout'] }, '/tmp/o').includes('--exclude-path'));
  assert.ok(buildDastArgs('wapiti', 'http://127.0.0.1:3000/', { mode: 'active-safe', maxRps: 5, excludedPaths: ['/logout'] }, '/tmp/o').includes('-x'));
  assert.throws(() => buildDastArgs('unknown-dast', 'http://127.0.0.1', {}, '/tmp/x'), /Unsupported DAST scanner/);

  // All 11 static arg builders from SCANNER_CATALOG (RT-09)
  const staticTools = ['semgrep', 'codeql', 'trivy', 'grype', 'gitleaks', 'trufflehog', 'osv-scanner', 'bandit', 'gosec', 'checkov', 'hadolint'];
  for (const t of staticTools) {
    const args = buildStaticScannerArgs(t, tmp, '/tmp/out.sarif');
    assert.ok(Array.isArray(args) && args.length >= 2, `${t} static args`);
  }
  assert.throws(() => buildStaticScannerArgs('unknown-static', tmp, '/tmp/x'), /Unsupported static scanner/);

  // runScanner error & gate enforcement paths
  await assert.rejects(() => runScanner({ toolId: 'nope', repoRoot: tmp }), /Unknown scanner tool/);
  await assert.rejects(() => runScanner({ toolId: 'nuclei', repoRoot: tmp }), /requires an explicit targetUrl/);
  await assert.rejects(
    () => runScanner({ toolId: 'nuclei', repoRoot: tmp, targetUrl: 'https://remote.example.test', env, includeDefaultDirs: false }),
    /Remote DAST scope config not found/
  );

  // Missing binary returns skipped: true without spawning
  let spawned = false;
  const skipped = await runScanner({
    toolId: 'zap',
    repoRoot: tmp,
    targetUrl: 'http://127.0.0.1:3000',
    outFile: path.join(tmp, 'zap.json'),
    env,
    includeDefaultDirs: false,
    spawnFn: () => { spawned = true; return { status: 0 }; },
  });
  assert.equal(skipped.skipped, true);
  assert.equal(skipped.ok, false);
  assert.equal(spawned, false);

  // Installed static scanner (gitleaks exit 1 = findings found -> ok: true) and shell: false verified
  let capturedOpts = null;
  const glRes = await runScanner({
    toolId: 'gitleaks',
    repoRoot: tmp,
    outFile: path.join(tmp, 'gl.sarif'),
    env,
    includeDefaultDirs: false,
    spawnFn: (_bin, _args, opts) => {
      capturedOpts = opts;
      return { status: 1, stdout: 'found', stderr: '' };
    },
  });
  assert.equal(glRes.ok, true);
  assert.equal(glRes.skipped, false);
  assert.equal(capturedOpts.shell, false);

  // Installed DAST scanner against loopback succeeds via mocked spawnFn
  const nucRes = await runScanner({
    toolId: 'nuclei',
    repoRoot: tmp,
    targetUrl: 'http://127.0.0.1:3000',
    outFile: path.join(tmp, 'nuc.jsonl'),
    env,
    includeDefaultDirs: false,
    spawnFn: () => ({ status: 0, stdout: 'ok', stderr: '' }),
  });
  assert.equal(nucRes.ok, true);
  assert.equal(nucRes.auth.tier, 'loopback');
  assert.ok(Array.isArray(nucRes.args) && nucRes.args.includes('-no-interactsh'));
});

// ---------------------------------------------------------------------------
// 6. engine/cli.js
// ---------------------------------------------------------------------------

test('cli.js: parseArgs clamping and all runCli subcommands (tools/doctor, dast-check/scope-check, dast-attest/attest, graph/surface, ingest/report, reverify, help, unknown)', async () => {
  const parsed = parseArgs([
    'ingest', '--repo', REPO_ROOT, '--out', 'out', '--in', 'a.sarif', '--format', 'sarif',
    '--target', 'http://127.0.0.1:3000', '--scope', 's.json', '--attestation', 'att.json',
    '--persona', 'PETRA', '--approved-by', 'alice', '--touched', 'a.js,b.js',
    '--max-depth', '999', '--max-paths', '-5', '--no-graph', '--skip-rustygraphify',
    '--human-confirmed', '--rainmaker', '--json',
  ]);
  assert.equal(parsed.maxDepth, 32);
  assert.equal(parsed.maxPaths, 1);
  assert.equal(parsed.persona, 'petra');
  assert.deepEqual(parsed.touched, ['a.js', 'b.js']);
  assert.equal(parsed.noGraph, true);
  assert.equal(parsed.skipRustyGraphify, true);
  assert.equal(parsed.humanConfirmed, true);
  assert.equal(parsed.rainmaker, true);
  assert.equal(parsed.json, true);

  // help / usage / unknown
  const h = await runCli(['--help']);
  assert.equal(h.exitCode, 0);
  assert.equal(h.output, usage());
  const unk = await runCli(['totally-unknown']);
  assert.equal(unk.exitCode, 1);
  assert.match(unk.error, /Unknown command/);

  // tools / doctor / inventory
  for (const cmd of ['tools', 'doctor', 'inventory']) {
    const tRes = await runCli([cmd]);
    assert.equal(tRes.exitCode, 0);
    assert.ok(Array.isArray(tRes.data.missing));
    assert.ok(Array.isArray(tRes.data.notChecked));
  }

  // Workspace setup for surface, dast-check, dast-attest, report, reverify
  const ws = mkTempDir('tinfoil-cli-');
  fs.mkdirSync(path.join(ws, 'src'), { recursive: true });
  fs.writeFileSync(path.join(ws, 'src', 'app.js'), 'app.get("/items", (req, res) => db.query("SELECT " + req.query.id));\n');

  // surface with --skip-rustygraphify
  const surf = await runCli(['surface', '--repo', ws, '--out', 'security-audit', '--skip-rustygraphify', '--max-depth', '4', '--max-paths', '50']);
  assert.equal(surf.exitCode, 0);
  assert.equal(surf.data.written.attackSurface, 'security-audit/attack-surface.json');

  // dast-check / scope-check: loopback ok, remote blocked
  const loopRes = await runCli(['scope-check', '--repo', ws, '--target', 'http://127.0.0.1:4000/items']);
  assert.equal(loopRes.exitCode, 0);
  assert.equal(loopRes.data.tier, 'loopback');

  writeScopeFile(ws);
  const blockedRes = await runCli(['dast-check', '--repo', ws, '--target', 'https://staging.example.test/items']);
  assert.equal(blockedRes.exitCode, 2);
  assert.match(blockedRes.approvalPrompt, /\[TINFOIL REMOTE DAST APPROVAL REQUIRED\]/);

  // dast-attest / attest: fails without --human-confirmed, succeeds with it
  const noConfirm = await runCli(['attest', '--repo', ws, '--out', 'security-audit']);
  assert.equal(noConfirm.exitCode, 2);
  assert.match(noConfirm.error, /human confirmation/i);

  const okAtt = await runCli(['dast-attest', '--repo', ws, '--out', 'security-audit', '--approved-by', 'sec-lead', '--human-confirmed']);
  assert.equal(okAtt.exitCode, 0);
  assert.ok(okAtt.data.attestation.attestationSha256);

  // loadExistingDastAttestation accepts valid attestation and rejects forged/expired/scope-mismatched attestation (RT-02)
  assert.ok(loadExistingDastAttestation(ws, 'security-audit'));
  const forgedPath = path.join(ws, 'security-audit', 'forged-att.json');
  fs.writeFileSync(forgedPath, JSON.stringify({
    ...okAtt.data.attestation,
    mode: 'active-full', // tampered without recomputing sha256
  }));
  assert.equal(loadExistingDastAttestation(ws, 'security-audit', 'security-audit/forged-att.json'), null);

  // Scope mutation invalidates loadExistingDastAttestation (RT-02)
  const mismatchWs = mkTempDir('tinfoil-att-mm-');
  writeScopeFile(mismatchWs, { maxRps: 5 });
  createAttestation({ repoRoot: mismatchWs, humanConfirmed: true });
  assert.ok(loadExistingDastAttestation(mismatchWs, 'security-audit'));
  writeScopeFile(mismatchWs, { maxRps: 20 });
  assert.equal(loadExistingDastAttestation(mismatchWs, 'security-audit'), null);

  // report with --no-graph embeds valid attestation & runs cleanly on empty input
  const repRes = await runCli(['report', '--repo', ws, '--out', 'security-audit', '--no-graph', '--persona', 'petra']);
  assert.equal(repRes.exitCode, 0);
  assert.equal(repRes.data.posture, 'pass');
  const html = fs.readFileSync(path.join(ws, 'security-audit', 'security-report.html'), 'utf8');
  assert.match(html, /DAST Authorization Attestation/);
  assert.match(html, /Paranoid Petra/);

  // RT-10: reverify MUST fail closed (exit 2) when called with zero --in receipts
  const emptyRev = await runCli(['reverify', '--repo', ws, '--touched', 'src/app.js', '--out', 'security-audit']);
  assert.equal(emptyRev.exitCode, 2);
  assert.match(emptyRev.error, /at least one fresh scan or test receipt/i);

  // RT-10: hasReverifyEvidence & empty-runs SARIF / skipped-only test receipts cannot falsely close findings
  assert.equal(hasReverifyEvidence([]), false);
  assert.equal(hasReverifyEvidence([{ format: 'junit-xml', tools: ['test-reproducer'], findings: [], verifiedFixedIds: [], executedTests: 0 }]), false);
  assert.equal(hasReverifyEvidence([{ format: 'junit-xml', tools: ['test-reproducer'], findings: [], verifiedFixedIds: [], executedTests: 1 }]), true);
  assert.equal(hasReverifyEvidence([{ format: 'junit-xml', tools: ['test-reproducer'], findings: [], verifiedFixedIds: [] }]), false);
  assert.equal(hasReverifyEvidence([{ format: 'junit-xml', tools: ['test-reproducer'], findings: [], verifiedFixedIds: ['TF-001'] }]), true);
  assert.equal(hasReverifyEvidence([{ format: 'sarif', tools: [], findings: [] }]), false);
  assert.equal(hasReverifyEvidence([{ format: 'sarif', tools: ['semgrep'], findings: [] }]), true);

  // Seed an open critical finding on src/app.js, then run reverify with empty-runs SARIF -> MUST stay open!
  const seedSarif = path.join(ws, '.security-audit', 'raw', 'seed.sarif');
  fs.mkdirSync(path.dirname(seedSarif), { recursive: true });
  fs.writeFileSync(seedSarif, JSON.stringify({
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'semgrep', rules: [{ id: 'sql-i', properties: { tags: ['CWE-89'], 'security-severity': '9.1' } }] } },
      results: [{
        ruleId: 'sql-i',
        level: 'error',
        message: { text: 'SQLi in src/app.js' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/app.js' }, region: { startLine: 1 } } }],
      }],
    }],
  }));
  const seedRes = await runCli(['ingest', '--repo', ws, '--in', seedSarif, '--out', 'security-audit']);
  assert.equal(seedRes.exitCode, 0);
  assert.equal(seedRes.data.counts.openTotal, 1);

  const emptyRunsSarif = path.join(ws, '.security-audit', 'raw', 'empty-runs.sarif');
  fs.writeFileSync(emptyRunsSarif, JSON.stringify({ version: '2.1.0', runs: [] }));
  const fakeRev = await runCli(['reverify', '--repo', ws, '--in', emptyRunsSarif, '--touched', 'src/app.js', '--out', 'security-audit']);
  assert.equal(fakeRev.exitCode, 0);
  assert.equal(fakeRev.data.counts.openTotal, 1, 'empty-runs SARIF must NOT falsely close open critical finding');
  assert.equal(fakeRev.data.counts.verifiedFixed, 0);
  assert.equal(fakeRev.data.transitions.length, 0);

  // Clean SARIF with a real executed scanner run CAN close the touched finding and preserves attackSurface (RT-17)
  const cleanSemgrepSarif = path.join(ws, '.security-audit', 'raw', 'clean-semgrep.sarif');
  fs.writeFileSync(cleanSemgrepSarif, JSON.stringify({
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'semgrep', rules: [] } }, results: [] }],
  }));
  const revWithGraph = await runCli(['reverify', '--repo', ws, '--in', cleanSemgrepSarif, '--touched', 'src/app.js', '--out', 'security-audit']);
  assert.equal(revWithGraph.exitCode, 0);
  assert.equal(revWithGraph.data.counts.openTotal, 0);
  assert.equal(revWithGraph.data.counts.verifiedFixed, 1);
  const storeAfterRev = JSON.parse(fs.readFileSync(path.join(ws, '.tinfoil.json'), 'utf8'));
  assert.equal(storeAfterRev.artifacts.attackSurface, 'security-audit/attack-surface.json');
  assert.equal(storeAfterRev.artifacts.attackGraph, 'security-audit/attack-graph.mmd');

  // Subprocess CLI execution test (verifies require.main === module path)
  const cliPath = path.join(REPO_ROOT, 'engine', 'cli.js');
  const subHelp = spawnSync(process.execPath, [cliPath, 'help'], { encoding: 'utf8', shell: false });
  assert.equal(subHelp.status, 0);
  assert.match(subHelp.stdout, /Usage: node engine\/cli\.js/);

  const subUnknown = spawnSync(process.execPath, [cliPath, 'no-such-cmd'], { encoding: 'utf8', shell: false });
  assert.equal(subUnknown.status, 1);
  assert.match(subUnknown.stderr, /Unknown command/);

  const subDastFail = spawnSync(process.execPath, [cliPath, 'dast-check', '--repo', ws, '--target', 'https://other.example.test'], { encoding: 'utf8', shell: false });
  assert.equal(subDastFail.status, 2);
  assert.match(subDastFail.stderr, /NOT in allowedOrigins/);
});

// ---------------------------------------------------------------------------
// 7. engine/dast-gate.js edge cases
// ---------------------------------------------------------------------------

test('dast-gate.js: IPv6 loopback vs IPv4-mapped IPv6 SSRF/metadata/RFC1918/NAT64/trailing-dot edge cases', async () => {
  // Loopback forms (including IPv4-mapped IPv6 in dotted and WHATWG hex forms)
  for (const lb of ['127.0.0.1', '127.0.1.5', 'localhost', 'localhost.', '::1', '[::1]', '0:0:0:0:0:0:0:1', '::ffff:127.0.0.1', '::ffff:7f00:1']) {
    assert.equal(isLoopbackHost(lb), true, `expected loopback: ${lb}`);
  }
  assert.equal(isLoopbackHost('127.999.0.1'), false);
  assert.equal(isLoopbackHost('::ffff:169.254.169.254'), false);
  assert.equal(isLoopbackHost('::ffff:a9fe:a9fe'), false);

  // Classification checks across all IPv6 & IPv4 ranges
  assert.equal(classifyIpAddress('').blocked, true);
  assert.equal(classifyIpAddress('::ffff:169.254.169.254').blocked, true);
  assert.equal(classifyIpAddress('::ffff:a9fe:a9fe').blocked, true);
  assert.equal(classifyIpAddress('0:0:0:0:0:ffff:169.254.169.254').blocked, true);
  assert.equal(classifyIpAddress('0:0:0:0:0:ffff:a9fe:a9fe').blocked, true);
  assert.equal(classifyIpAddress('::ffff:0:169.254.169.254').blocked, true); // IPv4-translated ::ffff:0:0:0/96
  assert.equal(classifyIpAddress('64:ff9b::169.254.169.254').blocked, true);
  assert.equal(classifyIpAddress('64:ff9b:1::169.254.169.254').blocked, true); // NAT64 local-use
  assert.equal(classifyIpAddress('64:ff9b:1::93.184.216.34').privateNetwork, true);
  assert.equal(classifyIpAddress('::169.254.169.254').blocked, true);
  assert.equal(classifyIpAddress('::ffff:0.0.0.0').blocked, true);
  assert.equal(classifyIpAddress('::ffff:0:0').blocked, true);
  assert.equal(classifyIpAddress('::').blocked, true);
  assert.equal(classifyIpAddress('fd00:0ec2::254').blocked, true);
  assert.equal(classifyIpAddress('fe80::1').blocked, true);
  assert.equal(classifyIpAddress('fe81::1').blocked, true); // fe80::/10 (RT-01)
  assert.equal(classifyIpAddress('febf::1').blocked, true);
  assert.equal(classifyIpAddress('ff02::1').blocked, true);
  assert.equal(classifyIpAddress('224.0.0.1').blocked, true);
  assert.equal(classifyIpAddress('100.64.0.1').privateNetwork, true);
  assert.equal(classifyIpAddress('::ffff:10.0.0.1').privateNetwork, true);
  assert.equal(classifyIpAddress('::ffff:a00:1').privateNetwork, true);
  assert.equal(classifyIpAddress('fd12:3456:789a::1').privateNetwork, true);
  assert.equal(classifyIpAddress('2001:4860:4860::8888').kind, 'public-ipv6');

  // validateOriginUrl & assertDastAuthorized reject IPv4-mapped IPv6 cloud metadata & trailing-dot metadata!
  const repo = mkTempDir('tinfoil-v6-');
  for (const ssrfUrl of [
    'http://[::ffff:169.254.169.254]',
    'http://[::ffff:a9fe:a9fe]',
    'http://[64:ff9b::169.254.169.254]',
    'http://[fd00:0ec2::254]',
    'http://[fe80::1]',
    'http://metadata.google.internal.',
    'http://[::ffff:0.0.0.0]',
  ]) {
    assert.throws(() => validateOriginUrl(ssrfUrl, false), `validateOriginUrl should reject ${ssrfUrl}`);
    await assert.rejects(() => assertDastAuthorized(ssrfUrl, { repoRoot: repo }), /blocked/i);
  }

  // IPv4-mapped IPv6 loopback IS permitted as loopback
  const mappedLoop = await assertDastAuthorized('http://[::ffff:127.0.0.1]:8080/api', { repoRoot: repo });
  assert.equal(mappedLoop.authorized, true);
  assert.equal(mappedLoop.tier, 'loopback');

  // Loopback excludedPaths enforcement & URL-encoded / double-slash bypass blocking
  await assert.rejects(
    () => assertDastAuthorized('http://127.0.0.1:8080/admin/%64elete/1', { repoRoot: repo, excludedPaths: ['/admin/delete'] }),
    /excludedPaths/
  );
  assert.equal(isExcludedPath('//admin/delete/42', ['/admin/delete']), true);
  assert.equal(isExcludedPath('/admin/%64elete', ['/admin/delete']), true);
  assert.equal(isExcludedPath('/admin/deleted', ['/admin/delete']), false);
});

test('dast-gate.js: port/path scoping, redirect target validation, clock skew, invalid JSON attestation, and DNS edge cases', async () => {
  const repo = mkTempDir('tinfoil-gate-edge-');
  const publicDns = async () => [{ address: '93.184.216.34', family: 4 }];
  writeScopeFile(repo, {
    allowedOrigins: ['https://staging.example.test:8443'],
    excludedPaths: ['/logout', '/admin/delete'],
  });
  const created = createAttestation({ repoRoot: repo, humanConfirmed: true });

  // Port mismatch is rejected (443 vs 8443)
  await assert.rejects(
    () => assertDastAuthorized('https://staging.example.test/api', { repoRoot: repo, dnsLookup: publicDns }),
    /NOT in allowedOrigins/
  );

  // Exact port succeeds
  const auth = await assertDastAuthorized('https://staging.example.test:8443/api/v1', { repoRoot: repo, dnsLookup: publicDns });
  assert.equal(auth.authorized, true);

  // Redirect target validation: same-origin relative & absolute allowed
  assert.equal(validateRedirectTarget(auth, '/api/v2'), 'https://staging.example.test:8443/api/v2');
  assert.equal(validateRedirectTarget(auth, 'https://staging.example.test:8443/ok'), 'https://staging.example.test:8443/ok');

  // Redirect target validation: rejects out-of-scope origin, port change, scheme downgrade, metadata IP, excluded path, creds
  for (const badRedirect of [
    '',
    'https://evil.example.test/steal',
    'https://staging.example.test/wrong-port',
    'http://staging.example.test:8443/downgrade',
    'file:///etc/passwd',
    'https://user:pass@staging.example.test:8443/api',
    'http://169.254.169.254/latest/meta-data/',
    'http://[::ffff:169.254.169.254]/latest/meta-data/',
    'http://metadata.google.internal./computeMetadata/v1/',
    '/logout',
    '/admin/%64elete/5',
  ]) {
    assert.throws(
      () => validateRedirectTarget(auth, badRedirect),
      (err) => err.code === 'OUT_OF_SCOPE_REDIRECT' && err.exitCode === 2,
      `should reject redirect: ${badRedirect}`
    );
  }
  assert.throws(() => validateRedirectTarget(null, '/x'), /OUT_OF_SCOPE_REDIRECT|authorization context/);

  // Loopback redirect cannot escape to remote
  const lbAuth = await assertDastAuthorized('http://127.0.0.1:3000/start', { repoRoot: repo });
  assert.equal(validateRedirectTarget(lbAuth, '/next'), 'http://127.0.0.1:3000/next');
  assert.throws(() => validateRedirectTarget(lbAuth, 'http://127.0.0.1:9999/other-port'), /Out-of-scope redirect/);
  assert.throws(() => validateRedirectTarget(lbAuth, 'https://staging.example.test:8443/'), /Out-of-scope redirect/);

  // Clock skew: attestation approvedAtUtc > MAX_CLOCK_SKEW_MS in the future is rejected
  const skewRepo = mkTempDir('tinfoil-skew-');
  writeScopeFile(skewRepo);
  const { scope, scopeConfigSha256 } = loadAndValidateScopeConfig(skewRepo);
  const futureNow = Date.now() + MAX_CLOCK_SKEW_MS + 120_000;
  createAttestation({ repoRoot: skewRepo, humanConfirmed: true, nowMs: futureNow });
  assert.throws(
    () => verifyAttestation({ repoRoot: skewRepo, scope, scopeConfigSha256, nowMs: Date.now() }),
    /clock skew/i
  );

  // Invalid JSON attestation is rejected fail-closed
  const badAttPath = path.join(skewRepo, 'security-audit', 'dast-authorization-attestation.json');
  fs.writeFileSync(badAttPath, '{not valid json', 'utf8');
  assert.throws(
    () => verifyAttestation({ repoRoot: skewRepo, scope, scopeConfigSha256 }),
    /Invalid JSON/
  );

  // Forged attestation with wrong schema/kind or bad sha format or mismatched excludedPaths
  fs.writeFileSync(badAttPath, JSON.stringify({ schemaVersion: 2, kind: 'wrong' }), 'utf8');
  assert.throws(() => verifyAttestation({ repoRoot: skewRepo, scope, scopeConfigSha256 }), /Invalid DAST authorization attestation/);

  const validBody = { ...created.attestation };
  delete validBody.attestationSha256;
  validBody.scopeConfigSha256 = scopeConfigSha256;
  validBody.allowedOrigins = scope.allowedOrigins;
  validBody.excludedPaths = ['/different'];
  validBody.expiresAtUtc = scope.expiresAtUtc;
  fs.writeFileSync(badAttPath, JSON.stringify({ ...validBody, attestationSha256: computeAttestationSha256(validBody) }), 'utf8');
  assert.throws(() => verifyAttestation({ repoRoot: skewRepo, scope, scopeConfigSha256 }), /excludedPaths/);

  // Scope config validation branches
  assert.throws(() => validateScopeConfigObject('nope'), /must be a JSON object/);
  assert.throws(() => validateScopeConfigObject({ schemaVersion: 99 }), /schemaVersion/);
  assert.throws(() => validateScopeConfigObject({ schemaVersion: 1, allowedOrigins: [] }), /1\.\.32 allowedOrigins/);
  assert.throws(() => validateOriginUrl('', false), /non-empty/);
  assert.throws(() => validateOriginUrl('not a url', false), /Whitespace|Invalid/i);
  assert.throws(() => validateOriginUrl('ftp://staging.example.test', false), /protocol/);
  assert.throws(() => validateOriginUrl('https://staging.example.test?a=1', false), /query string/);
  assert.throws(() => validateOriginUrl('https://staging.example.test/subpath', false), /must not include a path/);
  assert.throws(
    () => validateScopeConfigObject({ schemaVersion: 1, allowedOrigins: ['https://a.test'], mode: 'evil' }),
    /Invalid DAST mode/
  );
  assert.throws(
    () => validateScopeConfigObject({ schemaVersion: 1, allowedOrigins: ['https://a.test'], mode: 'passive', maxRps: 999 }),
    /Invalid maxRps/
  );
  assert.throws(
    () => validateScopeConfigObject({ schemaVersion: 1, allowedOrigins: ['https://a.test'], mode: 'passive', maxDurationMinutes: 0 }),
    /Invalid maxDurationMinutes/
  );
  assert.throws(
    () => validateScopeConfigObject({ schemaVersion: 1, allowedOrigins: ['https://a.test'], mode: 'passive', excludedPaths: ['../bad'] }),
    /Invalid excludedPath/
  );

  // Scope loaded from $CREW_CONFIG_DIR/dast-scopes/<file>.json
  const crewDir = mkTempDir('tinfoil-crewcfg-');
  const crewScope = path.join(crewDir, 'dast-scopes', 'repo.json');
  writeScopeFile(repo, {}, crewScope);
  const loadedFromCrew = loadAndValidateScopeConfig(repo, crewScope, { env: { CREW_CONFIG_DIR: crewDir } });
  assert.equal(loadedFromCrew.scopePath, crewScope);

  // DNS guard edge cases
  await assert.rejects(() => verifyDnsRebindingGuard('metadata.google.internal.', false), /Blocked cloud metadata/);
  await assert.rejects(() => verifyDnsRebindingGuard('a.test', false, async () => []), /no IP addresses/);
  await assert.rejects(() => verifyDnsRebindingGuard('a.test', false, async () => [{ address: '::ffff:127.0.0.1' }]), /loopback/);
  await assert.rejects(() => verifyDnsRebindingGuard('a.test', false, async () => [{ address: '10.0.0.5' }]), /RFC1918/);
  assert.deepEqual(await verifyDnsRebindingGuard('10.0.0.5', true), ['10.0.0.5']);

  // Non-git temp dir returns zeroed gitStamp safely
  const nonGitStamp = getGitStamp(repo);
  assert.equal(nonGitStamp.gitCommit, '0'.repeat(40));
  assert.equal(nonGitStamp.gitDirty, false);
});

test('beta-fix #5 & #6: checkov unlinks leftover 0644 results_sarif.sarif and trivy/grype surface DB cache uninitialized note on timeout', async () => {
  const tmp = mkTempDir('tinfoil-beta56-');
  const binDir = path.join(tmp, 'bin');
  const rawDir = path.join(tmp, '.security-audit', 'raw');
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(rawDir, { recursive: true });

  for (const name of ['checkov', 'trivy', 'grype']) {
    const p = path.join(binDir, name);
    fs.writeFileSync(p, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  }
  const env = {
    PATH: binDir,
    HOME: tmp,
    TRIVY_CACHE_DIR: path.join(tmp, 'empty-trivy-cache'),
    GRYPE_DB_CACHE_DIR: path.join(tmp, 'empty-grype-cache'),
  };

  // Bug #5: Checkov writes 0644 results_sarif.sarif -> runner copies atomically to 0600 outFile AND unlinks results_sarif.sarif
  const checkovOut = path.join(rawDir, 'checkov-test.sarif');
  const leftoverPath = path.join(rawDir, 'results_sarif.sarif');
  const ckRes = await runScanner({
    toolId: 'checkov',
    repoRoot: tmp,
    outFile: checkovOut,
    env,
    includeDefaultDirs: false,
    spawnFn: () => {
      fs.writeFileSync(leftoverPath, JSON.stringify({ version: '2.1.0', runs: [] }), { mode: 0o644 });
      return { status: 0, stdout: '', stderr: '' };
    },
  });
  assert.equal(ckRes.ok, true);
  assert.equal(ckRes.outFileExists, true);
  assert.equal(fs.existsSync(leftoverPath), false, 'leftover 0644 results_sarif.sarif must be unlinked after atomic capture');
  if (process.platform !== 'win32') {
    assert.equal(fs.statSync(checkovOut).mode & 0o777, 0o600);
  }

  // Bug #6: Trivy & Grype ETIMEDOUT with uninitialized DB cache surface actionable DB cache diagnostic instead of bare ETIMEDOUT
  for (const toolId of ['trivy', 'grype']) {
    const err = new Error(`spawnSync ${toolId} ETIMEDOUT`);
    err.code = 'ETIMEDOUT';
    const res = await runScanner({
      toolId,
      repoRoot: tmp,
      outFile: path.join(rawDir, `${toolId}-timeout.sarif`),
      env,
      includeDefaultDirs: false,
      spawnFn: () => ({ status: null, error: err, stdout: '', stderr: 'downloading vulnerability database...' }),
    });
    assert.equal(res.ok, false);
    assert.equal(res.timedOut, true);
    assert.equal(res.dbCacheUninitialized, true);
    assert.match(res.reason, /DB cache uninitialized/i);
    assert.match(res.reason, /--datasets --warm-db/);
    assert.match(res.error, /DB cache uninitialized/i);
  }
});
