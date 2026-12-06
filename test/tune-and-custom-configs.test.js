'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { execFileSync } = require('child_process');
const {
  analyzeRepoForTuning,
  buildGitleaksToml,
  buildSemgrepCustomRulesYaml,
  detectAvailablePinnedMirrors,
  formatSemgrepPatternScalar,
  generateCustomConfigs,
  loadExistingCustomConfigs,
  selectApplicableScanners,
} = require('../engine/tune');
const {
  REQUIRED_HEADLESS_CHROME_FLAGS,
  assertSafeHeadlessChromeArgs,
  validatePinnedMirrorDir,
} = require('../engine/config-validator');
const { buildDastArgs, buildStaticScannerArgs, SCANNER_CATALOG } = require('../engine/runner');
const { runCli } = require('../engine/cli');
const { checkCrewStoreJson } = require('../lib/censor');

function mkRepoFixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-tune-'));
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'pyapp'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'goapp'), { recursive: true });
  fs.mkdirSync(path.join(dir, '.github', 'workflows'), { recursive: true });

  fs.writeFileSync(path.join(dir, 'src', 'server.js'), [
    'const express = require("express");',
    'const { exec } = require("child_process");',
    'const app = express();',
    'const token = process.env.ACME_BILLING_API_KEY;',
    'app.get("/api/orders", (req, res) => {',
    '  const orderId = req.query.orderId;',
    '  db.query("SELECT * FROM orders WHERE id = " + orderId);',
    '  res.send("<h1>" + req.query.banner + "</h1>");',
    '});',
    'app.post("/api/ping", (req, res) => {',
    '  exec("ping -c 1 " + req.body.host, (e, out) => res.send(out));',
    '});',
    'module.exports = app;',
    '',
  ].join('\n'));

  fs.writeFileSync(path.join(dir, 'pyapp', 'main.py'), [
    'from fastapi import FastAPI',
    'import subprocess',
    'app = FastAPI()',
    '@app.get("/py/run")',
    'def run_cmd(cmd: str):',
    '    return subprocess.check_output(cmd, shell=True)',
    '',
  ].join('\n'));

  fs.writeFileSync(path.join(dir, 'goapp', 'main.go'), [
    'package main',
    'import ("net/http"; "os/exec")',
    'func handler(w http.ResponseWriter, r *http.Request) { exec.Command("sh", "-c", r.URL.Query().Get("arg")).Run() }',
    'func main() { http.HandleFunc("/go/exec", handler) }',
    '',
  ].join('\n'));

  fs.writeFileSync(path.join(dir, 'Dockerfile'), 'FROM node:20-alpine\nCOPY . /app\nCMD ["node", "src/server.js"]\n');
  fs.writeFileSync(path.join(dir, 'main.tf'), 'resource "aws_s3_bucket" "b" { bucket = "demo" }\n');
  fs.writeFileSync(path.join(dir, 'openapi.yaml'), 'openapi: 3.0.3\ninfo:\n  title: Demo\n  version: 1.0.0\npaths: {}\n');
  fs.writeFileSync(path.join(dir, 'package-lock.json'), '{"name":"demo","lockfileVersion":3,"packages":{}}\n');
  fs.writeFileSync(path.join(dir, '.github', 'workflows', 'ci.yml'), 'name: ci\non: push\njobs: {}\n');
  // Intentionally include a realistic-looking dummy value to verify values NEVER leak into custom configs!
  fs.writeFileSync(path.join(dir, '.env.example'), 'ACME_PAYMENT_SECRET=AKIAIOSFODNN7EXAMPLE\nNORMAL_PORT=3000\n');

  return dir;
}

test('tune.js analyzes multi-language source repo and generates tailored configs/modules for all 20 scanners without leaking secrets', (t) => {
  const repo = mkRepoFixture();
  t.after(() => fs.rmSync(repo, { recursive: true, force: true }));

  const profile = analyzeRepoForTuning(repo, { skipRustyGraphify: true });
  assert.ok(profile.languages.includes('javascript'));
  assert.ok(profile.languages.includes('python'));
  assert.ok(profile.languages.includes('go'));
  assert.ok(profile.frameworks.includes('express'));
  assert.ok(profile.frameworks.includes('fastapi'));
  assert.ok(profile.iacFrameworks.includes('dockerfile'));
  assert.ok(profile.iacFrameworks.includes('terraform'));
  assert.ok(profile.iacFrameworks.includes('github_actions'));
  assert.ok(profile.openapiSpecs.includes('openapi.yaml'));
  assert.ok(profile.customSecretEnvKeys.includes('ACME_BILLING_API_KEY'));
  assert.ok(profile.customSecretEnvKeys.includes('ACME_PAYMENT_SECRET'));
  assert.ok(profile.extractedParams.includes('orderId'));
  assert.ok(profile.extractedParams.includes('banner'));
  assert.ok(profile.extractedParams.includes('host'));
  assert.ok(profile.routes.includes('/api/orders'));
  assert.ok(profile.routes.includes('/api/ping'));

  const res = generateCustomConfigs({
    repoRoot: repo,
    outDir: 'security-audit',
    tools: Object.keys(SCANNER_CATALOG),
    skipRustyGraphify: true,
  });

  // Verify every one of the 20 scanners received at least one generated config/module/template/wordlist copy
  const coveredTools = new Set(res.manifest.configs.map((c) => c.toolId));
  for (const id of Object.keys(SCANNER_CATALOG)) {
    assert.ok(coveredTools.has(id), `expected custom config/module copy for scanner ${id}`);
  }

  // Verify manifest.json and README.md exist on disk and loadExistingCustomConfigs reads them safely
  assert.ok(fs.existsSync(path.join(repo, res.manifestRel)));
  assert.ok(fs.existsSync(path.join(repo, res.readmeRel)));
  const loaded = loadExistingCustomConfigs(repo, 'security-audit');
  assert.equal(loaded.configs.length, res.manifest.configs.length);

  // Verify generated Semgrep custom rules target JS + Python + Go
  const semgrepCopy = fs.readFileSync(path.join(repo, 'security-audit/custom-configs/semgrep-custom-rules.yaml'), 'utf8');
  assert.match(semgrepCopy, /tinfoil\.js\.route-command-injection/);
  assert.match(semgrepCopy, /tinfoil\.python\.subprocess-shell-true/);
  assert.match(semgrepCopy, /tinfoil\.go\.shell-exec-command/);

  // Verify Gitleaks custom rules include discovered env key names but ZERO secret values
  const gitleaksCopy = fs.readFileSync(path.join(repo, 'security-audit/custom-configs/gitleaks.toml'), 'utf8');
  assert.match(gitleaksCopy, /ACME_BILLING_API_KEY/);
  assert.match(gitleaksCopy, /ACME_PAYMENT_SECRET/);
  assert.doesNotMatch(gitleaksCopy, /AKIAIOSFODNN7EXAMPLE/);

  // Verify Nuclei templates use {{BaseURL}} only (never hardcoded remote hosts) and reference discovered routes
  const nucleiHeaders = fs.readFileSync(path.join(repo, 'security-audit/custom-configs/nuclei-templates/tinfoil-custom-security-headers.yaml'), 'utf8');
  assert.match(nucleiHeaders, /\{\{BaseURL\}\}\/api\/orders/);
  const ffufWl = fs.readFileSync(path.join(repo, 'security-audit/custom-configs/ffuf-routes-wordlist.txt'), 'utf8');
  assert.match(ffufWl, /api\/orders/);
  assert.match(ffufWl, /api\/ping/);

  // Verify Checkov targeted detected IaC frameworks
  const checkovCfg = fs.readFileSync(path.join(repo, 'security-audit/custom-configs/checkov.yaml'), 'utf8');
  assert.match(checkovCfg, /terraform/);
  assert.match(checkovCfg, /dockerfile/);
  assert.match(checkovCfg, /github_actions/);
});

test('runner.js wires custom config paths and tuning options safely into static and DAST argument arrays', () => {
  const semgrepArgs = buildStaticScannerArgs('semgrep', '/repo', '/out.sarif', { customRules: '/cfg/semgrep.yaml' });
  assert.deepEqual(semgrepArgs.slice(0, 5), ['scan', '--config', 'auto', '--config', '/cfg/semgrep.yaml']);

  const trivyArgs = buildStaticScannerArgs('trivy', '/repo', '/out.sarif', { configPath: '/cfg/trivy.yaml' });
  assert.ok(trivyArgs.includes('--config') && trivyArgs.includes('/cfg/trivy.yaml'));

  const gitleaksArgs = buildStaticScannerArgs('gitleaks', '/repo', '/out.sarif', { configPath: '/cfg/gitleaks.toml' });
  assert.ok(gitleaksArgs.includes('-c') && gitleaksArgs.includes('/cfg/gitleaks.toml'));

  const thArgs = buildStaticScannerArgs('trufflehog', '/repo', '/out.jsonl', { excludePaths: '/cfg/ex.txt' });
  assert.ok(thArgs.includes('--exclude-paths') && thArgs.includes('/cfg/ex.txt'));

  const checkovArgs = buildStaticScannerArgs('checkov', '/repo', '/out.sarif', { configPath: '/cfg/checkov.yaml' });
  assert.ok(checkovArgs.includes('--config-file') && checkovArgs.includes('/cfg/checkov.yaml'));

  const hadolintArgs = buildStaticScannerArgs('hadolint', '/repo', '/out.sarif', { configPath: '/cfg/hadolint.yaml', dockerfile: '/repo/Dockerfile' });
  assert.deepEqual(hadolintArgs, ['-f', 'sarif', '--config', '/cfg/hadolint.yaml', '/repo/Dockerfile']);

  const auth = { mode: 'active-safe', maxRps: 5, maxDurationMinutes: 10, excludedPaths: [] };
  const niktoArgs = buildDastArgs('nikto', 'http://127.0.0.1:3000', auth, '/out.json', { tuning: '12349b' });
  assert.ok(niktoArgs.includes('-Tuning') && niktoArgs.includes('12349b'));

  const wapitiArgs = buildDastArgs('wapiti', 'http://127.0.0.1:3000', auth, '/out.json', { modules: ['sql', 'xss', 'csp'] });
  assert.ok(wapitiArgs.includes('-m') && wapitiArgs.includes('sql,xss,csp'));

  const dalfoxArgs = buildDastArgs('dalfox', 'http://127.0.0.1:3000', auth, '/out.json', { param: 'orderId' });
  assert.ok(dalfoxArgs.includes('-p') && dalfoxArgs.includes('orderId'));

  const sqlmapArgs = buildDastArgs('sqlmap', 'http://127.0.0.1:3000', auth, '/out.json', { configPath: '/cfg/sqlmap-safe.conf' });
  assert.ok(sqlmapArgs.includes('-c') && sqlmapArgs.includes('/cfg/sqlmap-safe.conf'));

  const zapArgs = buildDastArgs('zap', 'http://127.0.0.1:3000', auth, '/out.json', { binaryName: 'zap-baseline.py', configPath: '/cfg/zap-rules.tsv' });
  assert.ok(zapArgs.includes('-c') && zapArgs.includes('/cfg/zap-rules.tsv'));

  // Hostile/invalid tuning or param values are ignored safely (never injected)
  const badNikto = buildDastArgs('nikto', 'http://127.0.0.1:3000', auth, '/out.json', { tuning: '1;rm -rf /' });
  assert.equal(badNikto.includes('-Tuning'), false);
  const badDalfox = buildDastArgs('dalfox', 'http://127.0.0.1:3000', auth, '/out.json', { param: 'q;id' });
  assert.equal(badDalfox.includes('-p'), false);
});

test('CLI `tune` and `ingest --tune` highlight custom configs & copies across HTML, PDF, JSON, SARIF, threat model, handoff, and .tinfoil.json', async (t) => {
  const repo = mkRepoFixture();
  t.after(() => fs.rmSync(repo, { recursive: true, force: true }));

  // 1. Standalone `tinfoil tune`
  const tuneRes = await runCli(['tune', '--repo', repo, '--out', 'security-audit', '--skip-rustygraphify']);
  assert.equal(tuneRes.exitCode, 0);
  assert.ok(tuneRes.data.configsCount >= 15);
  assert.equal(tuneRes.data.written.manifest, 'security-audit/custom-configs/manifest.json');
  assert.equal(tuneRes.data.written.readme, 'security-audit/custom-configs/README.md');

  // 2. Run `tinfoil ingest` — automatically picks up security-audit/custom-configs/manifest.json and highlights in ALL reports
  const sarifIn = path.join(repo, 'sample.sarif');
  fs.writeFileSync(sarifIn, JSON.stringify({
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'Semgrep', rules: [{ id: 'tinfoil.js.route-command-injection', properties: { tags: ['CWE-78'], 'security-severity': '9.1' } }] } },
      results: [{
        ruleId: 'tinfoil.js.route-command-injection',
        level: 'error',
        message: { text: 'Command injection via req.body.host' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/server.js' }, region: { startLine: 11 } } }],
      }],
    }],
  }));

  const auditRes = await runCli(['ingest', '--repo', repo, '--in', sarifIn, '--out', 'security-audit', '--skip-rustygraphify']);
  assert.equal(auditRes.exitCode, 0);
  assert.equal(auditRes.data.written.customConfigsManifest, 'security-audit/custom-configs/manifest.json');

  const html = fs.readFileSync(path.join(repo, 'security-audit/security-report.html'), 'utf8');
  assert.match(html, /Custom Scan Configurations &amp; Defensive Modules/);
  assert.match(html, /semgrep-custom-rules\.yaml/);
  assert.match(html, /custom-configs\/README\.md/);

  const pdf = fs.readFileSync(path.join(repo, 'security-audit/security-report.pdf'), 'utf8');
  assert.match(pdf, /Custom Scan Configs & Modules/);
  assert.match(pdf, /semgrep-custom-rules\.yaml/);

  const findingsJson = JSON.parse(fs.readFileSync(path.join(repo, 'security-audit/findings.json'), 'utf8'));
  assert.ok(Array.isArray(findingsJson.customConfigs) && findingsJson.customConfigs.length >= 15);

  const sarifOut = JSON.parse(fs.readFileSync(path.join(repo, 'security-audit/findings.sarif'), 'utf8'));
  assert.ok(Array.isArray(sarifOut.runs[0].invocations[0].properties.customConfigs));

  const threatMd = fs.readFileSync(path.join(repo, 'security-audit/threat-model.md'), 'utf8');
  assert.match(threatMd, /### Custom Scanner Configurations & Defensive Modules Applied/);
  assert.match(threatMd, /semgrep-custom-rules\.yaml/);

  const handoffMd = fs.readFileSync(path.join(repo, 'security-audit/remediation-handoff.md'), 'utf8');
  assert.match(handoffMd, /Custom scanner configs & modules/);

  const store = JSON.parse(fs.readFileSync(path.join(repo, '.tinfoil.json'), 'utf8'));
  assert.equal(checkCrewStoreJson(store), null, '.tinfoil.json with customConfigs pointer must pass RT-GATE-01');
  assert.equal(store.artifacts.customConfigs, 'security-audit/custom-configs/manifest.json');
});

test('selectApplicableScanners smart-filters tools accurately across JS CLI, Python SQL API, and Go Docker repos', (t) => {
  // 1. Pure Node.js CLI repo (no Python, Go, Dockerfile, IaC, HTTP routes, or SQL)
  const jsCli = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-smart-js-'));
  t.after(() => fs.rmSync(jsCli, { recursive: true, force: true }));
  fs.writeFileSync(path.join(jsCli, 'package.json'), '{"name":"cli-tool","version":"1.0.0"}\n');
  fs.writeFileSync(path.join(jsCli, 'index.js'), 'console.log(process.argv.slice(2));\n');

  const jsProfile = analyzeRepoForTuning(jsCli, { skipRustyGraphify: true });
  const jsSel = selectApplicableScanners(jsProfile, { includeDast: false });
  assert.ok(jsSel.applicableIds.includes('semgrep'));
  assert.ok(jsSel.applicableIds.includes('trivy'));
  assert.ok(jsSel.applicableIds.includes('grype'));
  assert.ok(jsSel.applicableIds.includes('syft'));
  assert.ok(jsSel.applicableIds.includes('gitleaks'));
  assert.ok(!jsSel.applicableIds.includes('bandit'), 'bandit must be skipped on JS-only repo');
  assert.ok(!jsSel.applicableIds.includes('gosec'), 'gosec must be skipped on JS-only repo');
  assert.ok(!jsSel.applicableIds.includes('hadolint'), 'hadolint must be skipped without Dockerfile');
  assert.ok(!jsSel.applicableIds.includes('checkov'), 'checkov must be skipped without IaC');
  assert.ok(!jsSel.applicableIds.includes('codeql'), 'codeql must be skipped without --codeql-db');
  assert.ok(jsSel.notApplicableDisclosures.some((d) => d.includes('bandit (not applicable: no Python')));
  assert.ok(jsSel.notApplicableDisclosures.some((d) => d.includes('hadolint (not applicable: no Dockerfile')));

  // 2. Python FastAPI + SQL + OpenAPI app with live DAST target
  const pyApi = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-smart-py-'));
  t.after(() => fs.rmSync(pyApi, { recursive: true, force: true }));
  fs.writeFileSync(path.join(pyApi, 'app.py'), [
    'from fastapi import FastAPI',
    'app = FastAPI()',
    '@app.get("/users")',
    'def users(q: str):',
    '    cursor.execute("SELECT * FROM users WHERE name = " + q)',
    '',
  ].join('\n'));
  fs.writeFileSync(path.join(pyApi, 'openapi.json'), '{"openapi":"3.0.3","paths":{}}\n');

  const pyProfile = analyzeRepoForTuning(pyApi, { skipRustyGraphify: true });
  const pySel = selectApplicableScanners(pyProfile, { targetUrl: 'http://127.0.0.1:8000', includeDast: true });
  assert.ok(pySel.applicableIds.includes('bandit'));
  assert.ok(pySel.applicableIds.includes('schemathesis'));
  assert.ok(pySel.applicableIds.includes('sqlmap'), 'sqlmap should apply when SQL sink + DAST target exist');
  assert.ok(pySel.applicableIds.includes('nuclei'));
  assert.ok(!pySel.applicableIds.includes('gosec'));
  assert.ok(!pySel.applicableIds.includes('hadolint'));
  assert.ok(!pySel.applicableIds.includes('grype'), 'grype skipped when zero package manifests/lockfiles');

  // 3. Stateless Go HTTP service with Dockerfile (no SQL sinks)
  const goSvc = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-smart-go-'));
  t.after(() => fs.rmSync(goSvc, { recursive: true, force: true }));
  fs.writeFileSync(path.join(goSvc, 'go.mod'), 'module example.com/svc\n\ngo 1.22\n');
  fs.writeFileSync(path.join(goSvc, 'main.go'), 'package main\nimport "net/http"\nfunc main() { http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {}) }\n');
  fs.writeFileSync(path.join(goSvc, 'Dockerfile'), 'FROM scratch\nCOPY svc /svc\n');

  const goProfile = analyzeRepoForTuning(goSvc, { skipRustyGraphify: true });
  const goSel = selectApplicableScanners(goProfile, { targetUrl: 'http://127.0.0.1:8080', includeDast: true });
  assert.ok(goSel.applicableIds.includes('gosec'));
  assert.ok(goSel.applicableIds.includes('hadolint'));
  assert.ok(goSel.applicableIds.includes('checkov'));
  assert.ok(goSel.applicableIds.includes('nuclei'));
  assert.ok(!goSel.applicableIds.includes('bandit'));
  assert.ok(!goSel.applicableIds.includes('sqlmap'), 'sqlmap must be skipped when no SQL sinks exist');
});

test('CLI `tools` and `tune` apply smart selection by default and allow --all-scanners opt-out', async (t) => {
  const jsCli = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-cli-smart-'));
  t.after(() => fs.rmSync(jsCli, { recursive: true, force: true }));
  fs.writeFileSync(path.join(jsCli, 'package.json'), '{"name":"pure-js-cli","version":"1.0.0"}\n');
  fs.writeFileSync(path.join(jsCli, 'cli.js'), 'console.log("hello");\n');

  // `tinfoil tools --repo <dir>` reports smart applicability
  const toolsRes = await runCli(['tools', '--repo', jsCli, '--skip-rustygraphify']);
  assert.equal(toolsRes.exitCode, 0);
  assert.equal(toolsRes.data.smartSelectionDefault, true);
  assert.ok(toolsRes.data.applicableScanners.some((a) => a.id === 'semgrep'));
  assert.ok(toolsRes.data.skippedNotApplicable.some((s) => s.id === 'bandit'));
  assert.ok(toolsRes.data.skippedNotApplicable.some((s) => s.id === 'gosec'));
  assert.ok(toolsRes.data.skippedNotApplicable.some((s) => s.id === 'hadolint'));

  // `tinfoil tune` (default) only generates configs for applicable scanners
  const smartTune = await runCli(['tune', '--repo', jsCli, '--out', 'security-audit-smart', '--skip-rustygraphify']);
  assert.equal(smartTune.exitCode, 0);
  assert.equal(smartTune.data.smartSelection, true);
  const smartToolIds = new Set(smartTune.data.configs.map((c) => c.toolId));
  assert.ok(smartToolIds.has('semgrep'));
  assert.ok(smartToolIds.has('trivy'));
  assert.ok(!smartToolIds.has('bandit'), 'default tune skips non-applicable bandit');
  assert.ok(!smartToolIds.has('gosec'), 'default tune skips non-applicable gosec');
  assert.ok(!smartToolIds.has('hadolint'), 'default tune skips non-applicable hadolint');
  assert.ok(!smartToolIds.has('sqlmap'), 'default tune skips non-applicable sqlmap');

  // `tinfoil tune --all-scanners` overrides smart filtering and generates all 20
  const allTune = await runCli(['tune', '--repo', jsCli, '--out', 'security-audit-all', '--all-scanners', '--skip-rustygraphify']);
  assert.equal(allTune.exitCode, 0);
  assert.equal(allTune.data.smartSelection, false);
  const allToolIds = new Set(allTune.data.configs.map((c) => c.toolId));
  assert.ok(allToolIds.has('bandit'));
  assert.ok(allToolIds.has('gosec'));
  assert.ok(allToolIds.has('hadolint'));
  assert.ok(allToolIds.has('sqlmap'));
});

test('validatePinnedMirrorDir() accepts valid HTTP-only pinned Nuclei/Semgrep mirrors and rejects symlinks, non-HTTP protocols, remote URLs, and out-of-root paths', (t) => {
  const tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-pinned-mirror-')));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const configDir = path.join(tmp, 'crew-config');
  const datasetsRoot = path.join(configDir, 'datasets');
  const env = { CREW_CONFIG_DIR: configDir };

  // 1. Valid pinned HTTP-only Nuclei template mirror passes (both absolute and relative to datasets/)
  const nucleiDir = path.join(datasetsRoot, 'nuclei-templates', 'http');
  fs.mkdirSync(nucleiDir, { recursive: true });
  const validNucleiTpl = [
    'id: pinned-http-headers',
    'info:',
    '  name: Pinned HTTP Security Headers Check',
    '  severity: info',
    'http:',
    '  - method: GET',
    '    path:',
    '      - "{{BaseURL}}/health"',
    '',
  ].join('\n');
  fs.writeFileSync(path.join(nucleiDir, 'headers.yaml'), validNucleiTpl, 'utf8');

  const okAbs = validatePinnedMirrorDir('nuclei', path.join(datasetsRoot, 'nuclei-templates'), env);
  assert.equal(okAbs.ok, true);
  assert.equal(okAbs.toolId, 'nuclei');
  assert.equal(okAbs.readOnly, true);
  assert.equal(okAbs.validatedRuleFiles, 1);

  const okAliasRel = validatePinnedMirrorDir('nuclei-templates', 'nuclei-templates', env);
  assert.equal(okAliasRel.ok, true);
  assert.equal(okAliasRel.relUnderDatasets, 'nuclei-templates');

  // 2. Valid pinned Semgrep mirror passes and is surfaced read-only in tune.js manifest.json
  const semgrepDir = path.join(datasetsRoot, 'semgrep-rules', 'rules');
  fs.mkdirSync(semgrepDir, { recursive: true });
  const semgrepRule = 'rules:\n  - id: pinned.js.eval\n    message: avoid eval\n    severity: ERROR\n    languages: [javascript]\n    pattern: eval(...)\n';
  const semgrepRulePath = path.join(semgrepDir, 'eval.yaml');
  fs.writeFileSync(semgrepRulePath, semgrepRule, 'utf8');
  fs.writeFileSync(
    path.join(datasetsRoot, 'semgrep-rules', 'current.json'),
    JSON.stringify({
      schemaVersion: 1,
      dataset: 'semgrep-rules',
      version: '2026.12.05',
      root: 'rules',
      files: [{
        path: 'rules/eval.yaml',
        sha256: crypto.createHash('sha256').update(semgrepRule, 'utf8').digest('hex'),
      }],
    }, null, 2),
    'utf8'
  );
  assert.equal(validatePinnedMirrorDir('semgrep-rules', 'semgrep-rules', env).ok, true);

  const availableMirrors = detectAvailablePinnedMirrors(env);
  assert.ok(availableMirrors['semgrep-rules']);
  assert.equal(availableMirrors['semgrep-rules'].status, 'verified');
  assert.equal(availableMirrors['semgrep-rules'].readOnly, true);
  assert.equal(availableMirrors['semgrep-rules'].locationRef, '$CREW_CONFIG_DIR/datasets/semgrep-rules');

  const repo = mkRepoFixture();
  t.after(() => fs.rmSync(repo, { recursive: true, force: true }));
  const tuned = generateCustomConfigs({
    repoRoot: repo,
    outDir: 'security-audit',
    tools: ['semgrep'],
    skipRustyGraphify: true,
    env,
  });
  assert.ok(tuned.manifest.pinnedMirrors && tuned.manifest.pinnedMirrors['semgrep-rules']);
  assert.equal(fs.readFileSync(semgrepRulePath, 'utf8'), semgrepRule, 'tune.js must never mutate pinned mirror files');

  // 3. Symlinked template file inside mirror is hard-rejected
  const outsideFile = path.join(tmp, 'outside.yaml');
  fs.writeFileSync(outsideFile, validNucleiTpl, 'utf8');
  const symMirrorDir = path.join(datasetsRoot, 'nuclei-symlink-file');
  fs.mkdirSync(symMirrorDir, { recursive: true });
  fs.symlinkSync(outsideFile, path.join(symMirrorDir, 'linked.yaml'));
  assert.throws(
    () => validatePinnedMirrorDir('nuclei', symMirrorDir, env),
    (err) => err && err.code === 'MIRROR_SYMLINK_REJECTED'
  );

  // 4. Symlinked mirror directory itself is hard-rejected
  const symDirLink = path.join(datasetsRoot, 'nuclei-symlink-dir');
  fs.symlinkSync(nucleiDir, symDirLink);
  assert.throws(
    () => validatePinnedMirrorDir('nuclei', symDirLink, env),
    (err) => err && err.code === 'MIRROR_SYMLINK_REJECTED'
  );

  // 5. Forbidden Nuclei non-HTTP protocols (`code:`, `headless:`, `javascript:`, `file:`, `websocket:`, `dns:`, `network:`, `whois:`, `interactsh`) rejected
  const hostileTemplates = [
    ['code', 'id: bad-code\ninfo:\n  name: bad\ncode:\n  - engine: [sh]\n    source: id\n', 'NUCLEI_FORBIDDEN_PROTOCOL'],
    ['headless', 'id: bad-headless\ninfo:\n  name: bad\nheadless:\n  - steps:\n      - action: navigate\n', 'NUCLEI_FORBIDDEN_PROTOCOL'],
    ['javascript', 'id: bad-js\ninfo:\n  name: bad\njavascript:\n  - code: "1+1"\n', 'NUCLEI_FORBIDDEN_PROTOCOL'],
    ['file', 'id: bad-file\ninfo:\n  name: bad\nfile:\n  - extensions: [all]\n', 'NUCLEI_FORBIDDEN_PROTOCOL'],
    ['websocket', 'id: bad-ws\ninfo:\n  name: bad\nwebsocket:\n  - address: "{{BaseURL}}"\n', 'NUCLEI_FORBIDDEN_PROTOCOL'],
    ['dns', 'id: bad-dns\ninfo:\n  name: bad\ndns:\n  - name: "{{FQDN}}"\n', 'NUCLEI_FORBIDDEN_PROTOCOL'],
    ['network', 'id: bad-net\ninfo:\n  name: bad\nnetwork:\n  - host: ["{{Hostname}}"]\n', 'NUCLEI_FORBIDDEN_PROTOCOL'],
    ['whois', 'id: bad-whois\ninfo:\n  name: bad\nwhois:\n  - query: "{{Host}}"\n', 'NUCLEI_FORBIDDEN_PROTOCOL'],
    ['tcp', 'id: bad-tcp\ninfo:\n  name: bad\ntcp:\n  - host: ["{{Hostname}}"]\n', 'NUCLEI_FORBIDDEN_PROTOCOL'],
    ['flow-code', '{id: bad-flow, info: {name: bad}, http: [{method: GET, path: ["{{BaseURL}}"]}], code: [{engine: [sh], source: "id"}]}\n', 'NUCLEI_FORBIDDEN_PROTOCOL'],
    ['explicit-key', 'id: bad-explicit\ninfo:\n  name: bad\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}"\n? code\n: [{engine: [sh], source: id}]\n', 'NUCLEI_FORBIDDEN_PROTOCOL'],
    ['escaped-key', 'id: bad-escaped\ninfo:\n  name: bad\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}"\n"\\x63ode":\n  - engine: [sh]\n    source: id\n', 'NUCLEI_FORBIDDEN_PROTOCOL'],
    ['interactsh', 'id: bad-oast\ninfo:\n  name: bad\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}/?cb={{interactsh-url}}"\n', 'NUCLEI_FORBIDDEN_INTERACTSH'],
    ['interactsh-proto', 'id: bad-oast-proto\ninfo:\n  name: bad\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}"\n    matchers:\n      - type: word\n        part: interactsh_protocol\n        words: [dns]\n', 'NUCLEI_FORBIDDEN_INTERACTSH'],
    ['flow-external-url', 'id: bad-flow-url\ninfo:\n  name: bad\nhttp:\n  - method: GET\n    path: ["https://169.254.169.254/latest/meta-data/"]\n', 'NUCLEI_EXTERNAL_URL'],
  ];
  for (const [label, body, expectedCode] of hostileTemplates) {
    const badDir = path.join(datasetsRoot, `nuclei-bad-${label}`);
    fs.mkdirSync(badDir, { recursive: true });
    fs.writeFileSync(path.join(badDir, `${label}.yaml`), body, 'utf8');
    assert.throws(
      () => validatePinnedMirrorDir('nuclei', badDir, env),
      (err) => err && err.code === expectedCode,
      `expected ${expectedCode} for hostile Nuclei template "${label}"`
    );
  }

  // 6. Remote URLs, path traversal, and directories outside $CREW_CONFIG_DIR/datasets/ are rejected
  assert.throws(
    () => validatePinnedMirrorDir('nuclei', 'https://evil.example.com/templates', env),
    (err) => err && err.code === 'REMOTE_CONFIG_URL_BLOCKED'
  );
  assert.throws(
    () => validatePinnedMirrorDir('nuclei', '../outside', env),
    (err) => err && err.code === 'CONFIG_PATH_TRAVERSAL'
  );
  const outsideDir = path.join(tmp, 'outside-mirror');
  fs.mkdirSync(outsideDir, { recursive: true });
  fs.writeFileSync(path.join(outsideDir, 'ok.yaml'), validNucleiTpl, 'utf8');
  assert.throws(
    () => validatePinnedMirrorDir('nuclei', outsideDir, env),
    (err) => err && err.code === 'MIRROR_OUTSIDE_DATASETS_ROOT'
  );
  // Prefix-sibling directory (`datasets-evil`) must not bypass root containment
  const siblingEvilDir = path.join(configDir, 'datasets-evil', 'nuclei');
  fs.mkdirSync(siblingEvilDir, { recursive: true });
  fs.writeFileSync(path.join(siblingEvilDir, 'ok.yaml'), validNucleiTpl, 'utf8');
  assert.throws(
    () => validatePinnedMirrorDir('nuclei', siblingEvilDir, env),
    (err) => err && err.code === 'MIRROR_OUTSIDE_DATASETS_ROOT'
  );
});

test('assertSafeHeadlessChromeArgs() enforces --use-mock-keychain, --password-store=basic, and loopback CDP bind', () => {
  // Accepts when both required flags are present (with loopback CDP bind)
  const validArgs = [
    '--headless=new',
    '--disable-gpu',
    '--use-mock-keychain',
    '--password-store=basic',
    '--remote-debugging-address=127.0.0.1',
    '--remote-debugging-port=9222',
  ];
  const res = assertSafeHeadlessChromeArgs(validArgs);
  assert.equal(res.ok, true);
  assert.deepEqual(res.args, validArgs);
  assert.deepEqual(res.requiredFlags, [...REQUIRED_HEADLESS_CHROME_FLAGS]);

  // Rejects missing --use-mock-keychain
  assert.throws(
    () => assertSafeHeadlessChromeArgs(['--headless=new', '--password-store=basic']),
    (err) => err && err.code === 'CHROME_UNSAFE_HEADLESS_ARGS' && Array.isArray(err.missingFlags) && err.missingFlags.includes('--use-mock-keychain')
  );

  // Rejects missing --password-store=basic
  assert.throws(
    () => assertSafeHeadlessChromeArgs(['--headless=new', '--use-mock-keychain']),
    (err) => err && err.code === 'CHROME_UNSAFE_HEADLESS_ARGS' && Array.isArray(err.missingFlags) && err.missingFlags.includes('--password-store=basic')
  );

  // Rejects missing both flags
  assert.throws(
    () => assertSafeHeadlessChromeArgs(['--headless=new']),
    (err) => err && err.code === 'CHROME_UNSAFE_HEADLESS_ARGS' && err.missingFlags.length === 2
  );

  // Rejects conflicting --password-store override and non-loopback CDP bind address
  assert.throws(
    () => assertSafeHeadlessChromeArgs(['--use-mock-keychain', '--password-store=basic', '--password-store=gnome']),
    (err) => err && err.code === 'CHROME_UNSAFE_HEADLESS_ARGS'
  );
  assert.throws(
    () => assertSafeHeadlessChromeArgs(['--use-mock-keychain', '--password-store=basic', '--remote-debugging-address=0.0.0.0']),
    (err) => err && err.code === 'CHROME_UNSAFE_CDP_BIND'
  );
  // Rejects B1 bypasses: --use-mock-keychain=false, --no-use-mock-keychain, whitespace-padded flags, single-dash overrides, and flags after `--`
  assert.throws(
    () => assertSafeHeadlessChromeArgs(['--use-mock-keychain', '--password-store=basic', '--use-mock-keychain=false']),
    (err) => err && err.code === 'CHROME_UNSAFE_HEADLESS_ARGS'
  );
  assert.throws(
    () => assertSafeHeadlessChromeArgs(['--use-mock-keychain', '--password-store=basic', '--no-use-mock-keychain']),
    (err) => err && err.code === 'CHROME_UNSAFE_HEADLESS_ARGS'
  );
  assert.throws(
    () => assertSafeHeadlessChromeArgs([' --use-mock-keychain ', ' --password-store=basic ']),
    (err) => err && err.code === 'CHROME_UNSAFE_HEADLESS_ARGS'
  );
  assert.throws(
    () => assertSafeHeadlessChromeArgs(['--use-mock-keychain', '--password-store=basic', '-password-store=gnome']),
    (err) => err && err.code === 'CHROME_UNSAFE_HEADLESS_ARGS'
  );
  assert.throws(
    () => assertSafeHeadlessChromeArgs(['--use-mock-keychain', '--password-store=basic', '-remote-debugging-address=0.0.0.0']),
    (err) => err && err.code === 'CHROME_UNSAFE_CDP_BIND'
  );
  assert.throws(
    () => assertSafeHeadlessChromeArgs(['--', '--use-mock-keychain', '--password-store=basic']),
    (err) => err && err.code === 'CHROME_UNSAFE_HEADLESS_ARGS'
  );
  assert.throws(
    () => assertSafeHeadlessChromeArgs('not-an-array'),
    (err) => err && err.code === 'CHROME_INVALID_ARGS'
  );
});

test('beta-fix #1: buildSemgrepCustomRulesYaml quotes patterns with ": " or "{/}" for valid PyYAML/Semgrep parsing', (t) => {
  assert.equal(
    formatSemgrepPatternScalar('spawn($BIN, $ARGS, { ..., shell: true, ... })'),
    "'spawn($BIN, $ARGS, { ..., shell: true, ... })'"
  );
  const yaml = buildSemgrepCustomRulesYaml({
    languages: ['javascript', 'typescript', 'python', 'go', 'rust', 'java', 'php'],
    sinks: ['proc', 'sql', 'xss', 'ssrf'],
  });
  // Verify the shell: true pattern is single-quoted and no unquoted pattern line contains `: ` or `{`
  assert.match(yaml, /- pattern: 'spawn\(\$BIN, \$ARGS, \{ \.\.\., shell: true, \.\.\. \}\)'/);
  for (const line of yaml.split(/\r?\n/)) {
    const m = line.match(/^\s*(?:-\s*)?pattern:\s+(.+)$/);
    if (!m) continue;
    const val = m[1].trim();
    if (/:\s|[{}]/.test(val)) {
      assert.ok(
        (val.startsWith("'") && val.endsWith("'")) || (val.startsWith('"') && val.endsWith('"')),
        `Semgrep pattern scalar containing YAML mapping/flow tokens must be quoted: ${line}`
      );
    }
  }
  // If python3 + PyYAML is available, parse the generated YAML directly
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-semgrep-yaml-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const ruleFile = path.join(tmp, 'semgrep-custom-rules.yaml');
  fs.writeFileSync(ruleFile, yaml, 'utf8');
  try {
    execFileSync('python3', ['-c', 'import sys, yaml; doc = yaml.safe_load(open(sys.argv[1])); assert isinstance(doc.get("rules"), list) and len(doc["rules"]) >= 5', ruleFile], {
      stdio: 'pipe',
    });
  } catch (err) {
    // Only skip PyYAML check if python3 or yaml module is unavailable; fail on actual YAML SyntaxError/ScannerError
    const stderr = String((err && err.stderr) || '');
    if (/yaml\.|ParserError|ScannerError|AssertionError/i.test(stderr)) {
      assert.fail(`Generated Semgrep YAML failed PyYAML validation:\n${stderr}`);
    }
  }
});

test('beta-fix #3: analyzeRepoForTuning prefers git ls-files, skips untracked sources/ & excludeDirs, and detects Rust+TS monorepo accurately', (t) => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-monorepo-'));
  t.after(() => fs.rmSync(repo, { recursive: true, force: true }));

  // Create tracked Rust + TS monorepo files and root/control Dockerfiles
  fs.mkdirSync(path.join(repo, 'control', 'crates', 'api', 'src'), { recursive: true });
  fs.mkdirSync(path.join(repo, 'ui', 'src'), { recursive: true });
  fs.writeFileSync(path.join(repo, 'Cargo.toml'), '[workspace]\nmembers = ["control/crates/api"]\n');
  fs.writeFileSync(path.join(repo, 'control', 'crates', 'api', 'Cargo.toml'), '[package]\nname = "api"\nversion = "0.1.0"\n');
  fs.writeFileSync(path.join(repo, 'control', 'crates', 'api', 'src', 'main.rs'), 'use axum::Router;\nfn main() {}\n');
  fs.writeFileSync(path.join(repo, 'ui', 'src', 'app.ts'), 'export const app = "ok";\n');
  fs.writeFileSync(path.join(repo, 'Dockerfile'), 'FROM rust:1.80-slim\nCOPY . /app\n');
  fs.writeFileSync(path.join(repo, 'control', 'Dockerfile.api'), 'FROM debian:bookworm-slim\n');

  execFileSync('git', ['init', '-q'], { cwd: repo });
  execFileSync('git', ['config', 'user.email', 'test@example.invalid'], { cwd: repo });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: repo });
  execFileSync('git', ['add', '.'], { cwd: repo });
  execFileSync('git', ['-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'init'], { cwd: repo });

  // Populate untracked sources/ with >650 Python/Go/Dockerfile reference files that previously exhausted the 600-file cap
  const refDir = path.join(repo, 'sources', 'zerosecurity');
  fs.mkdirSync(refDir, { recursive: true });
  fs.writeFileSync(path.join(refDir, 'Dockerfile'), 'FROM python:3.11\n');
  fs.writeFileSync(path.join(refDir, 'go.mod'), 'module example.com/ref\n');
  for (let i = 0; i < 650; i += 1) {
    fs.writeFileSync(path.join(refDir, `ref_${i}.py`), 'import os\n');
  }

  const profile = analyzeRepoForTuning(repo, { skipRustyGraphify: true });
  assert.ok(profile.languages.includes('rust'), 'must detect rust from Cargo.toml / *.rs');
  assert.ok(profile.languages.includes('typescript'), 'must detect typescript');
  assert.ok(!profile.languages.includes('python'), 'untracked sources/*.py must not pollute languages');
  assert.ok(!profile.languages.includes('go'), 'untracked sources/go.mod must not pollute languages');
  assert.deepEqual(profile.dockerfiles, ['Dockerfile', 'control/Dockerfile.api']);

  const sel = selectApplicableScanners(profile, { includeDast: false });
  assert.ok(!sel.applicableIds.includes('bandit'), 'bandit must not trigger on Rust+TS repo');
  assert.ok(!sel.applicableIds.includes('gosec'), 'gosec must not trigger on Rust+TS repo');
  assert.ok(sel.applicableIds.includes('hadolint'));

  // Non-git directory honors explicit excludeDirs and built-in SKIP_DIRS (sources/, eval-fixtures/)
  const nonGit = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-nongit-'));
  t.after(() => fs.rmSync(nonGit, { recursive: true, force: true }));
  fs.mkdirSync(path.join(nonGit, 'custom-vendor'), { recursive: true });
  fs.mkdirSync(path.join(nonGit, 'eval-fixtures'), { recursive: true });
  fs.writeFileSync(path.join(nonGit, 'Cargo.toml'), '[package]\nname = "demo"\n');
  fs.writeFileSync(path.join(nonGit, 'custom-vendor', 'ignored.py'), 'import subprocess\n');
  fs.writeFileSync(path.join(nonGit, 'eval-fixtures', 'ignored.go'), 'package main\n');
  const nonGitProfile = analyzeRepoForTuning(nonGit, { skipRustyGraphify: true, excludeDirs: ['custom-vendor/'] });
  assert.deepEqual(nonGitProfile.languages, ['rust']);
});

test('beta-fix #4b: gitleaks.toml excludes **/tests/** and **/test/** while respecting anti-hiding protectedFiles', () => {
  const toml = buildGitleaksToml({ customSecretEnvKeys: [], protectedFiles: [] });
  assert.match(toml, /\(\^\|\/\)tests\//);
  assert.match(toml, /\(\^\|\/\)test\//);
  assert.match(toml, /\(\^\|\/\)sources\//);
  assert.match(toml, /\(\^\|\/\)eval-fixtures\//);

  // If a protected bridge/hotspot lives under tests/, anti-hiding must omit tests/ from allowlist
  const protectedToml = buildGitleaksToml({
    customSecretEnvKeys: [],
    protectedFiles: ['control/crates/api/tests/bridge.rs'],
  });
  assert.doesNotMatch(protectedToml, /\(\^\|\/\)tests\//);
});
