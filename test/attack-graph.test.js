'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const {
  buildAttackSurfaceGraph,
  renderAttackGraphMermaid,
} = require('../engine/attack-graph');
const { correlateFindings } = require('../engine/correlate');
const { emitThreatModelMarkdown } = require('../engine/emit/threat-model');
const { runCli } = require('../engine/cli');
const { handlePromptEvent } = require('../hooks/prompt');
const { checkCrewStoreJson } = require('../lib/censor');

function mkSampleApp() {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-graph-'));
  fs.mkdirSync(path.join(repo, 'src', 'routes'), { recursive: true });
  fs.mkdirSync(path.join(repo, 'src', 'services'), { recursive: true });
  fs.mkdirSync(path.join(repo, 'src', 'db'), { recursive: true });
  fs.mkdirSync(path.join(repo, 'src', 'dead'), { recursive: true });

  // Unguarded multi-hop HTTP -> service -> SQL sink chain
  fs.writeFileSync(path.join(repo, 'src', 'routes', 'orders.js'), `
const { fetchOrder } = require('../services/orders');
app.get('/api/orders/:id', async function handleGetOrder(req, res) {
  return res.json(await fetchOrder(req.params.id));
});
`);
  fs.writeFileSync(path.join(repo, 'src', 'services', 'orders.js'), `
const { runOrderSql } = require('../db/sql');
async function fetchOrder(id) {
  return runOrderSql(id);
}
module.exports = { fetchOrder };
`);
  fs.writeFileSync(path.join(repo, 'src', 'db', 'sql.js'), `
function runOrderSql(id) {
  return db.query("SELECT * FROM orders WHERE id = " + id);
}
module.exports = { runOrderSql };
`);

  // Guarded HTTP -> auth + validate -> fs sink chain
  fs.writeFileSync(path.join(repo, 'src', 'routes', 'export.js'), `
const { readSafeFile } = require('../services/files');
app.post('/api/export', requireAuth, async function handleExport(req, res) {
  const safe = validateSchema(req.body);
  return res.send(readSafeFile(safe.name));
});
`);
  fs.writeFileSync(path.join(repo, 'src', 'services', 'files.js'), `
const fs = require('fs');
function readSafeFile(name) {
  const canon = fs.realpathSync(name);
  return fs.readFileSync(canon, 'utf8');
}
module.exports = { readSafeFile };
`);

  // Unreachable internal helper with a static-only crypto smell (zero entry point reaches it)
  fs.writeFileSync(path.join(repo, 'src', 'dead', 'legacy.js'), `
const crypto = require('crypto');
function legacyChecksum(buf) {
  return crypto.createHash('md5').update(buf).digest('hex');
}
module.exports = { legacyChecksum };
`);

  return repo;
}

test('zero external tools installed: fallback analyzer traces multi-hop unguarded vs guarded chains and seeds DAST targets', () => {
  const repo = mkSampleApp();
  const surface = buildAttackSurfaceGraph(repo);

  assert.equal(surface.dataSourcesUsed.length, 0);
  assert.ok(surface.gapsFilled.some((g) => g.includes('rustygraphify-out/graph.json absent')));
  assert.ok(surface.gapsFilled.some((g) => g.includes('.neckbeard.json absent')));
  assert.ok(surface.stats.attackPaths >= 2, `expected >= 2 paths, got ${surface.stats.attackPaths}`);

  // Unguarded multi-hop SQLi path: routes/orders.js -> services/orders.js -> db/sql.js
  const sqliPath = surface.attackPaths.find((p) => p.sink === 'sql' && p.entryRoute === '/api/orders/:id');
  assert.ok(sqliPath, 'should trace multi-hop /api/orders/:id -> SQL sink');
  assert.equal(sqliPath.unguarded, true);
  assert.equal(sqliPath.sinkFile, 'src/db/sql.js');
  assert.ok(sqliPath.hops >= 2, `expected multi-hop chain, got hops=${sqliPath.hops}`);

  // Guarded export path: routes/export.js -> services/files.js (has auth + validate + path-guard)
  const fsPath = surface.attackPaths.find((p) => p.sink === 'fs' && p.entryRoute === '/api/export');
  assert.ok(fsPath, 'should trace guarded /api/export -> fs sink');
  assert.equal(fsPath.unguarded, false);
  assert.ok(fsPath.guardsOnPath.includes('auth'));
  assert.ok(fsPath.guardsOnPath.includes('path-guard'));

  // Unguarded SQL path must outrank guarded fs path
  assert.ok(sqliPath.riskScore > fsPath.riskScore);

  // Prioritized DAST targets populated cleanly
  assert.ok(surface.dastTargets.some((t) => t.route === '/api/orders/:id' && t.unguarded === true));

  // Unreachable dead helper is NOT in reachableByFile
  assert.equal(surface.reachableByFile['src/dead/legacy.js'], undefined);
  assert.ok(surface.reachableByFile['src/db/sql.js']?.reachableFromEntry);

  // Mermaid output is clean and zero local paths leak
  const mmd = renderAttackGraphMermaid(surface);
  assert.match(mmd, /^flowchart LR/m);
  assert.match(mmd, /UNGUARDED/);
  assert.ok(!mmd.includes(os.tmpdir()), 'no local temp path in Mermaid output');
});

test('fuses rustygraphify-out/graph.json + .neckbeard.json + VIBES PRISM while stripping absolute source_file paths (RT-GATE-01)', () => {
  const repo = mkSampleApp();
  fs.mkdirSync(path.join(repo, 'rustygraphify-out'), { recursive: true });
  fs.mkdirSync(path.join(repo, '.ai-audit'), { recursive: true });

  // Simulate RustyGraphify graph.json containing absolute local source_file paths & cross-file call edges
  fs.writeFileSync(path.join(repo, 'rustygraphify-out', 'graph.json'), JSON.stringify({
    identity_version: 2,
    nodes: [
      { id: 'v2:src/routes/orders.js', label: 'orders.js', source_file: path.join(repo, 'src/routes/orders.js') },
      { id: 'v2:src/routes/orders.js::function_declaration:handleGetOrder', label: 'handleGetOrder', source_file: path.join(repo, 'src/routes/orders.js') },
      { id: 'v2:src/services/orders.js::function_declaration:fetchOrder', label: 'fetchOrder', source_file: path.join(repo, 'src/services/orders.js') },
      { id: 'v2:src/db/sql.js::function_declaration:runOrderSql', label: 'runOrderSql', source_file: path.join(repo, 'src/db/sql.js') },
    ],
    edges: [
      { source: 'v2:src/routes/orders.js', target: 'v2:src/routes/orders.js::function_declaration:handleGetOrder', relation: 'contains' },
      { source: 'v2:src/routes/orders.js::function_declaration:handleGetOrder', target: 'v2:src/services/orders.js::function_declaration:fetchOrder', relation: 'calls' },
      { source: 'v2:src/services/orders.js::function_declaration:fetchOrder', target: 'v2:src/db/sql.js::function_declaration:runOrderSql', relation: 'calls' },
    ],
  }));

  fs.writeFileSync(path.join(repo, '.neckbeard.json'), JSON.stringify({
    schemaVersion: 1,
    boundaries: {
      external: { ingress: ['src/routes/orders.js'] },
      internal: { data: ['src/routes/orders.js', 'src/db/sql.js'] },
    },
  }));

  fs.writeFileSync(path.join(repo, '.ai-audit', 'annotations.jsonl'), JSON.stringify({
    file: 'src/db/sql.js',
    risk_score: 0.91,
  }) + '\n');

  const surface = buildAttackSurfaceGraph(repo);
  assert.ok(surface.dataSourcesUsed.some((s) => s.includes('rustygraphify-out/graph.json')));
  assert.ok(surface.dataSourcesUsed.some((s) => s.includes('.neckbeard.json')));
  assert.ok(surface.dataSourcesUsed.some((s) => s.includes('.ai-audit/annotations.jsonl')));

  const serialized = JSON.stringify(surface);
  assert.ok(!serialized.includes(repo), 'absolute repo root path stripped from RustyGraphify nodes');
  assert.equal(checkCrewStoreJson(surface), null, 'attack-surface.json must contain zero local paths, URLs, or secrets');

  const sqliPath = surface.attackPaths.find((p) => p.sinkFile === 'src/db/sql.js');
  assert.ok(sqliPath);
  assert.equal(sqliPath.crossesBridge, true);
  assert.equal(sqliPath.prismRisk, 0.91);
});

test('correlator attaches reachability, boosts unguarded findings, flags unreachable static-only, and CLI graph emits artifacts + threat model', async () => {
  const repo = mkSampleApp();
  const cliRes = await runCli(['graph', '--repo', repo, '--out', 'security-audit']);
  assert.equal(cliRes.exitCode, 0);
  assert.ok(fs.existsSync(path.join(repo, 'security-audit', 'attack-surface.json')));
  assert.ok(fs.existsSync(path.join(repo, 'security-audit', 'attack-graph.mmd')));

  const surface = JSON.parse(fs.readFileSync(path.join(repo, 'security-audit', 'attack-surface.json'), 'utf8'));

  const correlated = correlateFindings([
    { title: 'Weak MD5 hash', cwe: ['CWE-327'], severity: 'high', verification: 'static-only', file: 'src/dead/legacy.js', line: 3, tools: ['semgrep'] },
    { title: 'SQL injection', cwe: ['CWE-89'], severity: 'high', verification: 'static-only', file: 'src/db/sql.js', line: 3, tools: ['semgrep'] },
  ], { attackSurface: surface });

  // Both are severity=high, static-only — reachable unguarded SQLi MUST sort ahead of unreachable legacy MD5!
  assert.equal(correlated.findings[0].location.file, 'src/db/sql.js');
  assert.equal(correlated.findings[0].reachability.reachableFromEntry, true);
  assert.equal(correlated.findings[0].reachability.unguardedPath, true);
  assert.equal(correlated.findings[0].location.route, '/api/orders/:id');

  assert.equal(correlated.findings[1].location.file, 'src/dead/legacy.js');
  assert.equal(correlated.findings[1].reachability.reachableFromEntry, false);
  assert.equal(correlated.findings[1].reachability.unreachableStatic, true);

  // Threat model embeds real function-level attack chains table + Mermaid graph
  const tm = emitThreatModelMarkdown({ findings: correlated.findings, attackSurface: surface });
  assert.match(tm, /## 1b\. Prioritized Entry-to-Sink Attack Chains/);
  assert.match(tm, /\/api\/orders\/:id/);
  assert.match(tm, /UNGUARDED/);

  // Prompt router handles /tinfoil-surface, $tinfoil-surface, @tinfoil-surface
  const env = { ...process.env, CREW_CONFIG_DIR: path.join(repo, '.crew-test') };
  const routed = handlePromptEvent({ session_id: 's-surf', cwd: repo, prompt: '/tinfoil-surface' }, env);
  assert.match(routed, /skills\/tinfoil-surface\/SKILL\.md/);
});
