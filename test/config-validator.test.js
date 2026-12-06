'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const {
  collectProtectedFiles,
  validateConfigFileBeforeRun,
  validateExclusionsAgainstProtectedPaths,
  validateGeneratedConfig,
} = require('../engine/config-validator');
const {
  analyzeRepoForTuning,
  buildNucleiExcludeTags,
  buildSafeExclusionDirs,
  generateCustomConfigs,
} = require('../engine/tune');
const { buildDastArgs, buildStaticScannerArgs } = require('../engine/runner');

test('config-validator.js hard-rejects Nuclei code/headless/javascript/file/dns/interactsh/external-URL templates and sqlmap OS-exec directives', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-cfgval-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const hostileNuclei = [
    'id: bad-code\ninfo:\n  name: x\ncode:\n  - engine: [sh]\n    source: id\n',
    'id: bad-headless\ninfo:\n  name: x\nheadless:\n  - steps: []\n',
    'id: bad-js\ninfo:\n  name: x\njavascript:\n  - code: "1+1"\n',
    'id: bad-file\ninfo:\n  name: x\nfile:\n  - extensions: [all]\n',
    'id: bad-dns\ninfo:\n  name: x\ndns:\n  - name: "{{FQDN}}"\n',
    'id: bad-oast\ninfo:\n  name: x\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}/?cb={{interactsh-url}}"\n',
    'id: bad-ext-url\ninfo:\n  name: x\nhttp:\n  - method: GET\n    path:\n      - "https://evil.example.com/exfil"\n',
    'id: missing-http\ninfo:\n  name: x\n',
  ];
  for (const tpl of hostileNuclei) {
    assert.throws(() => validateGeneratedConfig('nuclei', tpl), Error, `must reject hostile Nuclei template: ${tpl.slice(0, 40)}`);
  }

  // Safe HTTP-only Nuclei template passes
  assert.equal(
    validateGeneratedConfig('nuclei', 'id: ok\ninfo:\n  name: ok\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}/health"\n').ok,
    true
  );

  // Hostile sqlmap directives rejected
  for (const bad of ['[OS]\nos-shell = True\n', 'os-cmd = whoami\n', 'sql-shell = True\n', 'file-write = /tmp/x\n']) {
    assert.throws(() => validateGeneratedConfig('sqlmap', bad), /SQLMAP_FORBIDDEN_DIRECTIVE|forbidden/i);
  }

  // Remote config URL, path traversal, and symlinks rejected in validateConfigFileBeforeRun & runner.js
  assert.throws(() => validateConfigFileBeforeRun('semgrep', 'https://evil.example.com/rules.yaml'), /Remote config URL/);
  assert.throws(() => validateConfigFileBeforeRun('trivy', '/tmp/../etc/trivy.yaml'), /Path traversal/);

  const realFile = path.join(tmp, 'real.yaml');
  const symFile = path.join(tmp, 'link.yaml');
  fs.writeFileSync(realFile, 'id: ok\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}/"\n');
  fs.symlinkSync(realFile, symFile);
  assert.throws(() => validateConfigFileBeforeRun('nuclei', symFile), /symlink/i);

  // Runner refuses hostile Nuclei template file on disk before spawning
  const badTplFile = path.join(tmp, 'evil-nuclei.yaml');
  fs.writeFileSync(badTplFile, 'id: rce\ncode:\n  - engine: [bash]\n    source: id\n');
  const auth = { mode: 'active-safe', maxRps: 5, maxDurationMinutes: 10, excludedPaths: [] };
  assert.throws(
    () => buildDastArgs('nuclei', 'http://127.0.0.1:3000', auth, '/tmp/out.jsonl', { templates: [badTplFile] }),
    /forbidden non-HTTP/i
  );
});

test('config-validator.js anti-hiding guardrail protects .neckbeard.json [ext]->[int] bridges and VIBES PRISM >= 0.60 hotspots', (t) => {
  const protectedFiles = collectProtectedFiles({
    neckbeard: {
      boundaries: {
        external: [{ file: 'src/routes/proxy.js' }],
        internal: [{ file: 'src/routes/proxy.js' }],
      },
    },
    vibesRiskByFile: {
      'sources/hot-handler.js': 0.85,
      'sources/safe-helper.js': 0.2,
    },
  });
  assert.deepEqual(protectedFiles, ['sources/hot-handler.js', 'src/routes/proxy.js']);

  // Attempting to exclude `sources` when `sources/hot-handler.js` is a PRISM >= 0.60 hotspot MUST fail closed!
  assert.throws(
    () => validateExclusionsAgainstProtectedPaths(['sources', 'node_modules'], protectedFiles),
    /Anti-hiding guardrail blocked config/
  );

  // buildSafeExclusionDirs automatically omits `sources` when it holds a protected hotspot while still excluding `target` & `node_modules`
  const safeDirs = buildSafeExclusionDirs({ protectedFiles });
  assert.equal(safeDirs.includes('sources'), false, 'must NOT exclude directory containing PRISM >= 0.60 hotspot');
  assert.ok(safeDirs.includes('target'));
  assert.ok(safeDirs.includes('node_modules'));
  assert.ok(safeDirs.includes('vendor'));
});

test('multi-Dockerfile hadolint, build-dir exclusions, Nuclei -etags, Gate-1 CLI flag precedence, and closed-loop regression templates work end-to-end', (t) => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-hardened-tune-'));
  t.after(() => fs.rmSync(repo, { recursive: true, force: true }));

  fs.mkdirSync(path.join(repo, 'ui'), { recursive: true });
  fs.mkdirSync(path.join(repo, 'control'), { recursive: true });
  fs.mkdirSync(path.join(repo, 'security-audit'), { recursive: true });

  fs.writeFileSync(path.join(repo, 'package-lock.json'), '{"name":"ui","lockfileVersion":3}\n');
  fs.writeFileSync(path.join(repo, 'ui', 'server.mjs'), 'import express from "express";\nconst app = express();\napp.get("/api/health", (req, res) => res.send("ok"));\n');
  fs.writeFileSync(path.join(repo, 'Dockerfile'), 'FROM node:20-alpine\n');
  fs.writeFileSync(path.join(repo, 'ui', 'Dockerfile'), 'FROM node:20-alpine\n');
  fs.writeFileSync(path.join(repo, 'control', 'Dockerfile.prod'), 'FROM rust:1.80\n');

  // Seed prior open finding TF-001 on /api/metrics to test closed-loop regression template synthesis
  fs.writeFileSync(path.join(repo, 'security-audit', 'findings.json'), JSON.stringify({
    findings: [
      { id: 'TF-001', status: 'open', location: { route: '/api/metrics' } },
      { id: 'TF-002', status: 'verified-fixed', location: { route: '/api/already-fixed' } },
    ],
  }));

  const res = generateCustomConfigs({
    repoRoot: repo,
    outDir: 'security-audit',
    tools: ['syft', 'trivy', 'grype', 'hadolint', 'nuclei', 'sqlmap'],
    skipRustyGraphify: true,
  });

  // 1. Syft & Trivy exclude target/vendor/node_modules/sources to prevent ETIMEDOUT
  const syftCfg = fs.readFileSync(path.join(repo, 'security-audit/custom-configs/syft.yaml'), 'utf8');
  assert.match(syftCfg, /\*\*\/target\/\*\*/);
  assert.match(syftCfg, /\*\*\/node_modules\/\*\*/);
  assert.match(syftCfg, /\*\*\/vendor\/\*\*/);
  assert.match(syftCfg, /\*\*\/sources\/\*\*/);

  // 2. Multi-Dockerfile hadolint passes ALL 3 Dockerfiles
  assert.equal(res.runnerOptionsByTool.hadolint.dockerfiles.length, 3);
  const hadoArgs = buildStaticScannerArgs('hadolint', repo, '/tmp/out.sarif', res.runnerOptionsByTool.hadolint);
  assert.ok(hadoArgs.some((a) => a.endsWith('ui/Dockerfile')));
  assert.ok(hadoArgs.some((a) => a.endsWith('control/Dockerfile.prod')));

  // 3. Closed-loop regression template generated for open TF-001 (/api/metrics) but NOT verified-fixed TF-002
  const regPath = path.join(repo, 'security-audit/custom-configs/nuclei-templates/tinfoil-open-findings-regression.yaml');
  assert.ok(fs.existsSync(regPath), 'regression template for open TF-001 must be generated');
  const regText = fs.readFileSync(regPath, 'utf8');
  assert.match(regText, /\{\{BaseURL\}\}\/api\/metrics/);
  assert.doesNotMatch(regText, /already-fixed/);
  assert.equal(validateGeneratedConfig('nuclei', regText).ok, true);

  // 4. Nuclei stack-filtered -etags drops irrelevant PHP/WordPress/Java/IIS tags on JS repo
  const etags = buildNucleiExcludeTags(analyzeRepoForTuning(repo, { skipRustyGraphify: true }));
  assert.ok(etags.includes('wordpress') && etags.includes('php') && etags.includes('iis'));

  // 5. Gate-1 CLI flags ALWAYS appear AFTER config/template flags in buildDastArgs
  const auth = { mode: 'active-safe', maxRps: 5, maxDurationMinutes: 10, excludedPaths: ['/logout'] };
  const nucNoTpl = buildDastArgs('nuclei', 'http://127.0.0.1:3000', auth, '/tmp/n.jsonl', { excludeTags: ['wordpress', 'php'] });
  assert.ok(nucNoTpl.includes('-etags'));
  assert.ok(nucNoTpl.indexOf('-rl') > nucNoTpl.indexOf('-etags'), 'Gate-1 -rl must follow -etags');
  assert.ok(nucNoTpl.indexOf('-max-redirects') > nucNoTpl.indexOf('-etags'));
  assert.ok(nucNoTpl.indexOf('-no-interactsh') > nucNoTpl.indexOf('-etags'));

  const sqlArgs = buildDastArgs('sqlmap', 'http://127.0.0.1:3000', auth, '/tmp/s.json', { configPath: path.join(repo, 'security-audit/custom-configs/sqlmap-safe.conf') });
  assert.ok(sqlArgs.indexOf('--ignore-redirects') > sqlArgs.indexOf('-c'), 'Gate-1 --ignore-redirects must follow -c');
  assert.ok(sqlArgs.indexOf('--delay') > sqlArgs.indexOf('-c'), 'Gate-1 --delay must follow -c');
});
