'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { execFileSync, spawn } = require('child_process');

const { runCli } = require('../engine/cli');
const {
  buildDastArgs,
  buildStaticScannerArgs,
  findBinary,
  runScanner,
} = require('../engine/runner');
const { detectFormat, ingestText } = require('../engine/ingest');
const { checkCrewStoreJson } = require('../lib/censor');
const { syncAllHarnesses } = require('../scripts/install-all');

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function initGitRepo(dir) {
  execFileSync('git', ['init', '-q'], { cwd: dir });
  execFileSync('git', ['config', 'user.email', 'tinfoil-test@example.com'], { cwd: dir });
  execFileSync('git', ['config', 'user.name', 'TinFoil Test'], { cwd: dir });
  execFileSync('git', ['config', 'commit.gpgsign', 'false'], { cwd: dir });
  execFileSync('git', ['config', 'tag.gpgsign', 'false'], { cwd: dir });
  execFileSync('git', ['add', '-A'], { cwd: dir });
  execFileSync('git', ['-c', 'commit.gpgsign=false', 'commit', '--no-gpg-sign', '-q', '-m', 'init vulnerable test app'], { cwd: dir });
}

test('new ingest adapters: TruffleHog JSONL/array and Bandit native JSON parse and redact secrets', () => {
  const thJsonl = [
    JSON.stringify({ level: 'info-0', msg: 'running source' }),
    JSON.stringify({
      DetectorName: 'AWS',
      Verified: true,
      Raw: 'AKIAIOSFODNN7EXAMPLE',
      Redacted: 'AKIA****MPLE',
      SourceMetadata: { Data: { Filesystem: { file: 'config/aws.env', line: 4 } } },
    }),
    JSON.stringify({
      DetectorName: 'GenericApiKey',
      Verified: false,
      Raw: 'sk-ant-api03-1234567890abcdefghijklmnop',
      SourceMetadata: { Data: { Git: { file: 'src/client.js', line: 12 } } },
    }),
  ].join('\n');

  assert.equal(detectFormat(thJsonl), 'trufflehog');
  const thParsed = ingestText(thJsonl);
  assert.equal(thParsed.format, 'trufflehog-jsonl');
  assert.equal(thParsed.findings.length, 2);
  assert.equal(thParsed.findings[0].severity, 'critical');
  assert.equal(thParsed.findings[0].verification, 'sast-confirmed');
  assert.equal(thParsed.findings[0].location.file, 'config/aws.env');
  assert.equal(thParsed.findings[0].location.line, 4);
  assert.equal(thParsed.findings[1].verification, 'static-only');
  assert.ok(!JSON.stringify(thParsed).includes('AKIAIOSFODNN7EXAMPLE'));
  assert.ok(!JSON.stringify(thParsed).includes('sk-ant-api03-1234567890abcdefghijklmnop'));

  const banditJson = JSON.stringify({
    generated_at: '2026-01-01T00:00:00Z',
    metrics: {},
    results: [
      {
        test_id: 'B602',
        test_name: 'subprocess_popen_with_shell_equals_true',
        issue_text: 'subprocess call with shell=True identified, security issue.',
        issue_severity: 'HIGH',
        issue_confidence: 'HIGH',
        issue_cwe: { id: 78 },
        filename: 'app/runner.py',
        line_number: 27,
      },
    ],
  });

  assert.equal(detectFormat(banditJson), 'bandit');
  const bParsed = ingestText(banditJson);
  assert.equal(bParsed.format, 'bandit-json');
  assert.equal(bParsed.findings.length, 1);
  assert.match(bParsed.findings[0].title, /subprocess_popen_with_shell_equals_true/);
  assert.deepEqual(bParsed.findings[0].tools, ['bandit']);
  assert.equal(bParsed.findings[0].severity, 'high');
  assert.deepEqual(bParsed.findings[0].cwe, ['CWE-78']);
  assert.equal(bParsed.findings[0].location.file, 'app/runner.py');
});

test('runner.js third-party CLI fixes: syft, zap.sh vs zap-baseline.py, ffuf wordlist, dalfox, bandit, stdout/dir capture', async (t) => {
  const tmp = mkTmp('tinfoil-runner-3p-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  // 1. Flag verification
  const syftArgs = buildStaticScannerArgs('syft', tmp, path.join(tmp, 'sbom.json'));
  assert.deepEqual(syftArgs, ['scan', `dir:${tmp}`, '-o', `cyclonedx-json=${path.join(tmp, 'sbom.json')}`]);

  const banditArgs = buildStaticScannerArgs('bandit', tmp, path.join(tmp, 'bandit.json'));
  assert.ok(banditArgs.includes('json') && !banditArgs.includes('sarif'));

  const dalfoxArgs = buildDastArgs('dalfox', 'http://127.0.0.1:8080/search?q=1', { mode: 'active-safe', maxRps: 5 }, '/tmp/d.json');
  assert.ok(!dalfoxArgs.includes('--follow-redirects=false'));

  const ffufArgs = buildDastArgs('ffuf', 'http://127.0.0.1:8080', { mode: 'active-safe', maxRps: 5 }, '/tmp/f.json', { wordlist: '/tmp/wl.txt' });
  assert.ok(ffufArgs.includes('-w') && ffufArgs.includes('/tmp/wl.txt'));

  const zapShArgs = buildDastArgs('zap', 'http://127.0.0.1:8080', { mode: 'active-safe', maxRps: 5 }, '/tmp/z.xml', { binaryName: 'zap.sh' });
  assert.deepEqual(zapShArgs, ['-cmd', '-quickurl', 'http://127.0.0.1:8080', '-quickout', '/tmp/z.xml']);

  const zapBaseArgs = buildDastArgs('zap', 'http://127.0.0.1:8080', { mode: 'active-safe', maxRps: 5, maxDurationMinutes: 5 }, '/tmp/z.json', { binaryName: 'zap-baseline.py' });
  assert.deepEqual(zapBaseArgs, ['-t', 'http://127.0.0.1:8080', '-J', '/tmp/z.json', '-m', '5']);

  const nucleiTplArgs = buildDastArgs('nuclei', 'http://127.0.0.1:8080', { mode: 'active-safe', maxRps: 5 }, '/tmp/n.jsonl', { templates: ['/tmp/t1.yaml'], timeoutSeconds: 5 });
  assert.ok(nucleiTplArgs.includes('-t') && nucleiTplArgs.includes('/tmp/t1.yaml') && nucleiTplArgs.includes('-timeout'));

  // 2. Stdout capture (trufflehog) and directory capture (checkov, sqlmap) with 0o600 permissions
  const binDir = path.join(tmp, 'bin');
  fs.mkdirSync(binDir, { recursive: true });
  for (const name of ['trufflehog', 'checkov', 'sqlmap']) {
    const p = path.join(binDir, name);
    fs.writeFileSync(p, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  }
  const env = { ...process.env, PATH: binDir };

  const thOut = path.join(tmp, 'raw', 'th.jsonl');
  const thRes = await runScanner({
    toolId: 'trufflehog',
    repoRoot: tmp,
    outFile: thOut,
    env,
    includeDefaultDirs: false,
    spawnFn: () => ({
      status: 183,
      stdout: JSON.stringify({ DetectorName: 'Stripe', Verified: true, SourceMetadata: { Data: { Filesystem: { file: 'a.js', line: 1 } } } }) + '\n',
      stderr: '',
    }),
  });
  assert.equal(thRes.ok, true);
  assert.equal(thRes.outFileExists, true);
  assert.equal(fs.statSync(thOut).mode & 0o777, 0o600);

  const checkovOut = path.join(tmp, 'raw2', 'checkov.sarif');
  const checkovRes = await runScanner({
    toolId: 'checkov',
    repoRoot: tmp,
    outFile: checkovOut,
    env,
    includeDefaultDirs: false,
    spawnFn: () => {
      fs.writeFileSync(path.join(path.dirname(checkovOut), 'results_sarif.sarif'), '{"version":"2.1.0","runs":[]}');
      return { status: 1, stdout: '', stderr: '' };
    },
  });
  assert.equal(checkovRes.ok, true);
  assert.equal(checkovRes.outFileExists, true);

  const sqlmapOut = path.join(tmp, 'raw3', 'sqlmap.log');
  const sqlmapRes = await runScanner({
    toolId: 'sqlmap',
    repoRoot: tmp,
    targetUrl: 'http://127.0.0.1:8080/item?id=1',
    outFile: sqlmapOut,
    env,
    includeDefaultDirs: false,
    spawnFn: () => {
      const hostDir = path.join(path.dirname(sqlmapOut), '127.0.0.1');
      fs.mkdirSync(hostDir, { recursive: true });
      fs.writeFileSync(path.join(hostDir, 'log'), 'Parameter: id (GET)\nType: boolean-based blind\n');
      return { status: 0, stdout: '', stderr: '' };
    },
  });
  assert.equal(sqlmapRes.ok, true);
  assert.equal(sqlmapRes.outFileExists, true);
  assert.match(fs.readFileSync(sqlmapOut, 'utf8'), /Parameter: id/);
});

test('CLI memory, waive, and global ~/.local/bin/tinfoil installer shim work end-to-end with RT-GATE-01', async (t) => {
  const tmp = mkTmp('tinfoil-cli-new-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const origCrewDir = process.env.CREW_CONFIG_DIR;
  process.env.CREW_CONFIG_DIR = path.join(tmp, 'crew-cfg');
  t.after(() => {
    if (origCrewDir === undefined) delete process.env.CREW_CONFIG_DIR;
    else process.env.CREW_CONFIG_DIR = origCrewDir;
  });

  // 1. Memory CRUD + RT-GATE-01 rejection
  const r0 = await runCli(['memory', 'inspect']);
  assert.equal(r0.exitCode, 0);
  assert.equal(r0.data.count, 0);

  const rPin = await runCli(['memory', 'pin', '--key', 'compliance', '--value', 'SOC 2 Type II']);
  assert.equal(rPin.exitCode, 0);
  assert.equal(rPin.data.count, 1);

  const rLeak = await runCli(['memory', 'pin', '--key', 'bad', '--value', 'https://staging.internal.example.com/api']);
  assert.equal(rLeak.exitCode, 2);
  assert.match(rLeak.error, /RT-GATE-01/);

  const rEdit = await runCli(['memory', 'edit', '--key', 'compliance', '--value', 'SOC 2 + HIPAA']);
  assert.equal(rEdit.exitCode, 0);
  assert.equal(rEdit.data.entry.value, 'SOC 2 + HIPAA');

  const rResetNoConfirm = await runCli(['memory', 'reset']);
  assert.equal(rResetNoConfirm.exitCode, 2);

  const rForget = await runCli(['memory', 'forget', '--key', 'compliance']);
  assert.equal(rForget.exitCode, 0);
  assert.equal(rForget.data.existed, true);

  const rReset = await runCli(['memory', 'reset', '--confirm']);
  assert.equal(rReset.exitCode, 0);
  assert.equal(rReset.data.count, 0);

  // 2. Waive command on a real findings.json
  const repoDir = path.join(tmp, 'repo');
  fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
  fs.writeFileSync(path.join(repoDir, 'src/app.js'), 'exports.ok = 1;\n');
  initGitRepo(repoDir);

  const sarifPath = path.join(tmp, 'scan.sarif');
  fs.writeFileSync(sarifPath, JSON.stringify({
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'semgrep', rules: [{ id: 'js.xss', shortDescription: { text: 'XSS risk' } }] } },
      results: [{
        ruleId: 'js.xss',
        level: 'warning',
        message: { text: 'Reflected XSS' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/app.js' }, region: { startLine: 1 } } }],
      }],
    }],
  }));

  const ing = await runCli(['ingest', '--repo', repoDir, '--in', sarifPath, '--out', 'security-audit']);
  assert.equal(ing.exitCode, 0);

  const badWaive = await runCli([
    'waive', '--repo', repoDir, '--out', 'security-audit',
    '--id', 'TF-001', '--reason', 'See https://evil.example.com', '--expires', '2099-01-01T00:00:00Z',
  ]);
  assert.equal(badWaive.exitCode, 2);
  assert.match(badWaive.error, /RT-GATE-01/);

  const goodWaive = await runCli([
    'waive', '--repo', repoDir, '--out', 'security-audit',
    '--id', 'TF-001', '--reason', 'Accepted risk on internal admin utility pending Q3 refactor',
    '--expires', '2099-01-01T00:00:00Z', '--approved-by', 'security-lead',
  ]);
  assert.equal(goodWaive.exitCode, 0);
  assert.equal(goodWaive.data.waived, 'TF-001');
  const updatedStore = JSON.parse(fs.readFileSync(path.join(repoDir, '.tinfoil.json'), 'utf8'));
  assert.equal(checkCrewStoreJson(updatedStore), null);
  assert.equal(updatedStore.counts.waived, 1);

  // 3. Installer installs ~/.local/bin/tinfoil shim in isolated HOME
  const fakeHome = path.join(tmp, 'home');
  fs.mkdirSync(fakeHome, { recursive: true });
  const installRes = syncAllHarnesses({
    env: { ...process.env, HOME: fakeHome, PATH: '', CREW_CONFIG_DIR: path.join(fakeHome, '.config', 'crew') },
    dryRun: false,
  });
  const shimPath = installRes.cliShim.targetPath;
  assert.ok(fs.existsSync(shimPath));
  assert.match(fs.readFileSync(shimPath, 'utf8'), /engine\/cli\.js/);
  assert.ok((fs.statSync(shimPath).mode & 0o111) !== 0);
});

const hasNuclei = Boolean(findBinary('nuclei'));
test('LIVE E2E: real nuclei scans vulnerable 127.0.0.1 web app -> ingest -> redact -> fix -> reverify verified-fixed', { skip: !hasNuclei }, async (t) => {
  const tmp = mkTmp('tinfoil-live-nuclei-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  // 1. Create a small intentionally vulnerable Node web app repo
  const appRepo = path.join(tmp, 'vuln-app');
  fs.mkdirSync(path.join(appRepo, 'src'), { recursive: true });
  fs.writeFileSync(path.join(appRepo, 'src', 'server.js'), [
    'const express = require("express");',
    'const { exec } = require("child_process");',
    'const app = express();',
    'app.get("/search", (req, res) => {',
    '  const q = req.query.q || "";',
    '  res.send("<h1>Results for " + q + "</h1>");',
    '});',
    'app.get("/api/ping", (req, res) => {',
    '  exec("ping -c 1 " + req.query.host, (e, out) => res.send(out));',
    '});',
    'module.exports = app;',
    '',
  ].join('\n'));
  initGitRepo(appRepo);

  // 2. Spawn a real ephemeral HTTP server in a child process on 127.0.0.1:0
  //    (separate process so synchronous scanner execution never blocks the target app!)
  const patchFlag = path.join(tmp, 'patched.flag');
  const serverScript = path.join(tmp, 'target-server.js');
  fs.writeFileSync(serverScript, `
    const http = require('http');
    const fs = require('fs');
    const patchFlag = ${JSON.stringify(patchFlag)};
    const srv = http.createServer((req, res) => {
      const patched = fs.existsSync(patchFlag);
      const u = new URL(req.url, 'http://127.0.0.1');
      if (u.pathname === '/.env') {
        if (patched) {
          res.writeHead(404, { 'Content-Type': 'text/plain', 'X-Content-Type-Options': 'nosniff' });
          res.end('Not Found');
          return;
        }
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end([
          'APP_ENV=production',
          'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE',
          'ANTHROPIC_API_KEY=sk-ant-api03-1234567890abcdefghijklmnop',
        ].join('\\n'));
        return;
      }
      if (u.pathname === '/search') {
        const q = u.searchParams.get('q') || '';
        res.writeHead(200, { 'Content-Type': 'text/html' });
        if (patched) {
          const safe = q.replace(/[<>"'&]/g, '');
          res.end('<h1>Results for ' + safe + '</h1>');
        } else {
          res.end('<h1>Results for ' + q + '</h1>');
        }
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('ok');
    });
    srv.listen(0, '127.0.0.1', () => {
      process.stdout.write('PORT=' + srv.address().port + '\\n');
    });
  `);

  const child = spawn(process.execPath, [serverScript], { stdio: ['ignore', 'pipe', 'pipe'] });
  t.after(() => { try { child.kill('SIGKILL'); } catch { /* ignore */ } });
  const port = await new Promise((resolve, reject) => {
    let buf = '';
    const timer = setTimeout(() => reject(new Error('Target test server startup timed out')), 5000);
    child.stdout.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const m = buf.match(/PORT=(\d+)/);
      if (m) {
        clearTimeout(timer);
        resolve(Number(m[1]));
      }
    });
    child.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Target test server exited early with code ${code}`));
    });
  });
  const targetUrl = `http://127.0.0.1:${port}`;

  // 3. Write deterministic offline Nuclei v3 YAML templates targeting these exact vulnerabilities
  const tplDir = path.join(tmp, 'nuclei-templates');
  fs.mkdirSync(tplDir, { recursive: true });
  fs.writeFileSync(path.join(tplDir, 'dotenv-exposure.yaml'), [
    'id: tinfoil-live-dotenv-exposure',
    'info:',
    '  name: Exposed Production .env File With Cloud Secrets',
    '  author: tinfoil-test',
    '  severity: critical',
    '  description: Publicly readable /.env file leaks production credentials.',
    '  classification:',
    '    cwe-id: CWE-200',
    '    cvss-score: 9.4',
    'http:',
    '  - method: GET',
    '    path:',
    '      - "{{BaseURL}}/.env"',
    '    matchers-condition: and',
    '    matchers:',
    '      - type: status',
    '        status: [200]',
    '      - type: word',
    '        words:',
    '          - "AWS_ACCESS_KEY_ID="',
    '          - "ANTHROPIC_API_KEY="',
    '        condition: and',
    '',
  ].join('\n'));

  fs.writeFileSync(path.join(tplDir, 'reflected-xss.yaml'), [
    'id: tinfoil-live-reflected-xss',
    'info:',
    '  name: Reflected Cross-Site Scripting on /search',
    '  author: tinfoil-test',
    '  severity: high',
    '  description: Unescaped query parameter q reflected directly into HTML response.',
    '  classification:',
    '    cwe-id: CWE-79',
    '    cvss-score: 7.5',
    'http:',
    '  - method: GET',
    '    path:',
    '      - "{{BaseURL}}/search?q=%3Csvg/onload=alert(1337)%3E"',
    '    matchers-condition: and',
    '    matchers:',
    '      - type: status',
    '        status: [200]',
    '      - type: word',
    '        words:',
    '          - "<svg/onload=alert(1337)>"',
    '',
  ].join('\n'));

  // 4. Run LIVE `tinfoil scan --scanner nuclei --target http://127.0.0.1:<port> --templates <dir> --ingest`
  const scanRes = await runCli([
    'scan',
    '--repo', appRepo,
    '--scanner', 'nuclei',
    '--target', targetUrl,
    '--templates', tplDir,
    '--out', 'security-audit',
    '--ingest',
    '--rainmaker',
  ]);

  assert.equal(scanRes.exitCode, 0, `scan failed: ${scanRes.error}`);
  assert.equal(scanRes.data.runs.length, 1);
  assert.equal(scanRes.data.runs[0].ok, true);
  assert.equal(scanRes.data.runs[0].skipped, false);
  assert.ok(scanRes.data.runs[0].outFileRel, 'real nuclei JSONL output file should be captured');

  // Verify raw capture file is 0o600 under .security-audit/raw/
  const rawAbs = path.join(appRepo, scanRes.data.runs[0].outFileRel);
  assert.equal(fs.statSync(rawAbs).mode & 0o777, 0o600);

  // Verify real Nuclei findings were ingested as dast-confirmed
  const findingsDoc = JSON.parse(fs.readFileSync(path.join(appRepo, 'security-audit/findings.json'), 'utf8'));
  assert.equal(findingsDoc.findings.length, 2, `expected 2 live nuclei findings, got ${findingsDoc.findings.length}`);
  const titles = findingsDoc.findings.map((f) => f.title).join(' | ');
  assert.match(titles, /Exposed Production \.env File With Cloud Secrets/);
  assert.match(titles, /Reflected Cross-Site Scripting on \/search/);
  assert.ok(findingsDoc.findings.every((f) => f.verification === 'dast-confirmed'));
  assert.ok(findingsDoc.findings.every((f) => f.tools.includes('nuclei')));

  // Verify all deliverables exist & RT-GATE-01 holds (ZERO leaked secrets or loopback URLs in .tinfoil.json!)
  for (const rel of [
    'security-audit/findings.sarif',
    'security-audit/findings.json',
    'security-audit/findings.csv',
    'security-audit/threat-model.md',
    'security-audit/security-report.html',
    'security-audit/security-report.pdf',
    'security-audit/remediation-handoff.md',
    'security-audit/attack-surface.json',
    'security-audit/attack-graph.mmd',
    '.tinfoil.json',
    '.rainmaker-inbox.jsonl',
  ]) {
    assert.ok(fs.existsSync(path.join(appRepo, rel)), `missing deliverable: ${rel}`);
  }

  const store = JSON.parse(fs.readFileSync(path.join(appRepo, '.tinfoil.json'), 'utf8'));
  assert.equal(checkCrewStoreJson(store), null, 'Tier 1 .tinfoil.json must pass RT-GATE-01 censorship');
  assert.equal(store.counts.dastVerified, 2);

  // Verify attack-surface graph traced src/server.js unguarded routes
  const surface = JSON.parse(fs.readFileSync(path.join(appRepo, 'security-audit/attack-surface.json'), 'utf8'));
  assert.ok(surface.stats.attackPaths >= 1);

  // Verify zero secret leakage into deliverables
  for (const rel of ['security-audit/findings.json', 'security-audit/findings.sarif', 'security-audit/findings.csv', 'security-audit/security-report.html', '.tinfoil.json']) {
    const body = fs.readFileSync(path.join(appRepo, rel), 'utf8');
    assert.ok(!body.includes('AKIAIOSFODNN7EXAMPLE'), `AWS key leaked into ${rel}`);
    assert.ok(!body.includes('sk-ant-api03-1234567890abcdefghijklmnop'), `API key leaked into ${rel}`);
  }

  // 5. Patch the live 127.0.0.1 server, re-run real Nuclei, and reverify!
  fs.writeFileSync(patchFlag, 'patched\n');
  const cleanRes = await runCli([
    'scan',
    '--repo', appRepo,
    '--scanner', 'nuclei',
    '--target', targetUrl,
    '--templates', tplDir,
    '--out', 'security-audit',
  ]);
  assert.equal(cleanRes.exitCode, 0);
  assert.equal(cleanRes.data.runs[0].ok, true);
  assert.ok(cleanRes.data.runs[0].outFileRel, 'clean nuclei run must materialize empty 0o600 receipt');
  const cleanAbs = path.join(appRepo, cleanRes.data.runs[0].outFileRel);
  assert.equal(fs.statSync(cleanAbs).mode & 0o777, 0o600);
  assert.equal(fs.readFileSync(cleanAbs, 'utf8').trim(), '', 'patched server should produce zero nuclei hits');

  // Re-verify using a passing reproducer receipt for both live findings + clean nuclei JSONL
  const reproPath = path.join(tmp, 'repro-junit.xml');
  const ids = findingsDoc.findings.map((f) => f.id);
  fs.writeFileSync(reproPath, [
    '<testsuite name="live-reverify" tests="2" failures="0">',
    `  <testcase name="${ids[0]} dotenv closed 404"/>`,
    `  <testcase name="${ids[1]} xss escaped"/>`,
    '</testsuite>',
  ].join('\n'));
  const revRes = await runCli([
    'reverify',
    '--repo', appRepo,
    '--in', reproPath,
    '--out', 'security-audit',
  ]);
  assert.equal(revRes.exitCode, 0);
  const revDoc = JSON.parse(fs.readFileSync(path.join(appRepo, 'security-audit/findings.json'), 'utf8'));
  assert.ok(revDoc.findings.every((f) => f.status === 'verified-fixed'), 'patched findings must transition to verified-fixed');
  const revStore = JSON.parse(fs.readFileSync(path.join(appRepo, '.tinfoil.json'), 'utf8'));
  assert.equal(checkCrewStoreJson(revStore), null);
  assert.equal(revStore.posture, 'pass');
});

const hasSyft = Boolean(findBinary('syft'));
test('LIVE E2E: real syft scans fixture repo -> CycloneDX SBOM -> ingest', { skip: !hasSyft }, async (t) => {
  const tmp = mkTmp('tinfoil-live-syft-');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const repo = path.join(tmp, 'sbom-app');
  fs.mkdirSync(repo, { recursive: true });
  fs.writeFileSync(path.join(repo, 'package.json'), JSON.stringify({
    name: 'demo-sbom-app',
    version: '1.0.0',
    dependencies: { lodash: '4.17.20' },
  }, null, 2));
  fs.writeFileSync(path.join(repo, 'package-lock.json'), JSON.stringify({
    name: 'demo-sbom-app',
    version: '1.0.0',
    lockfileVersion: 3,
    packages: {
      '': { name: 'demo-sbom-app', version: '1.0.0', dependencies: { lodash: '4.17.20' } },
      'node_modules/lodash': { version: '4.17.20' },
    },
  }, null, 2));
  initGitRepo(repo);

  const scanRes = await runCli([
    'scan',
    '--repo', repo,
    '--scanner', 'syft',
    '--out', 'security-audit',
    '--ingest',
  ]);
  assert.equal(scanRes.exitCode, 0, `syft scan failed: ${scanRes.error}`);
  assert.equal(scanRes.data.runs[0].ok, true);
  assert.equal(scanRes.data.runs[0].skipped, false);
  assert.ok(scanRes.data.runs[0].outFileRel, 'syft must emit CycloneDX JSON SBOM file');

  const rawAbs = path.join(repo, scanRes.data.runs[0].outFileRel);
  assert.equal(fs.statSync(rawAbs).mode & 0o777, 0o600);
  const sbomDoc = JSON.parse(fs.readFileSync(rawAbs, 'utf8'));
  assert.equal(sbomDoc.bomFormat, 'CycloneDX');
  assert.ok(Array.isArray(sbomDoc.components) && sbomDoc.components.some((c) => c.name === 'lodash'));

  const store = JSON.parse(fs.readFileSync(path.join(repo, '.tinfoil.json'), 'utf8'));
  assert.equal(checkCrewStoreJson(store), null);
});
