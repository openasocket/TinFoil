'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const {
  CREW_GRAPH_REL_PATH,
  LEGACY_RUSTYGRAPHIFY_REL_PATH,
  MAX_GRAPH_JSON_BYTES,
  PROPELLER_GRAPH_REL_PATH,
  buildAttackSurfaceGraph,
  loadCodeGraph,
  loadRustyGraphify,
  renderAttackGraphMermaid,
  toRepoRelPath,
} = require('../engine/attack-graph');
const {
  collectBoundarySets,
  correlateFindings,
  importEdgelordBreaches,
  mapRouteToSourceFile,
  reverifyFindings,
  summarizeCounts,
} = require('../engine/correlate');
const { emitThreatModelMarkdown } = require('../engine/emit/threat-model');
const { runCli } = require('../engine/cli');
const { handlePromptEvent } = require('../hooks/prompt');
const {
  canonicalJsonStringify,
  checkCrewStoreJson,
  containsUuid,
  escapeCsvCell,
  escapeHtml,
  findSensitiveMatch,
  normalizeRepoRelPath,
  redactEvidence,
  sanitizeText,
} = require('../lib/censor');
const {
  appendNoFollow,
  assertJsonDepth,
  assertNoSymlinksInTree,
  assertSafeWindowsCmdArg,
  copyTreeSafe,
  filterWindowsPathext,
  formatWindowsCmdShim,
  getHomeDir,
  readJsonObjectBounded,
  readRegularFileBounded,
  resolveContainedPath,
  resolveCrewConfigDir,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');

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
  assert.ok(surface.gapsFilled.some((g) => g.includes('.crew/graph.json absent')));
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

test('prioritizes .crew/graph.json (crew.code-graph.v1 with nodes[].file & edges[].from/to) over .propellerhead-graph/graph.json and rustygraphify-out/graph.json', (t) => {
  const repo = mkSampleApp();
  t.after(() => fs.rmSync(repo, { recursive: true, force: true }));

  // Seed all three graph paths so we verify strict precedence:
  // .crew/graph.json -> .propellerhead-graph/graph.json -> rustygraphify-out/graph.json
  fs.mkdirSync(path.join(repo, '.crew'), { recursive: true });
  fs.mkdirSync(path.join(repo, '.propellerhead-graph'), { recursive: true });
  fs.mkdirSync(path.join(repo, 'rustygraphify-out'), { recursive: true });

  fs.writeFileSync(path.join(repo, 'rustygraphify-out', 'graph.json'), JSON.stringify({
    nodes: [{ id: 'v2:src/dead/legacy.js', source_file: 'src/dead/legacy.js' }],
    edges: [],
  }));
  fs.writeFileSync(path.join(repo, '.propellerhead-graph', 'graph.json'), JSON.stringify({
    schema: 'propellerhead.code-graph.v1',
    nodes: [
      { id: 'src/routes/export.js', file: 'src/routes/export.js', language: 'javascript' },
      { id: 'src/services/files.js', file: 'src/services/files.js', language: 'javascript' },
    ],
    edges: [
      { from: 'src/routes/export.js', to: 'src/services/files.js', relation: 'imports', weight: 1 },
    ],
  }));
  fs.writeFileSync(path.join(repo, '.crew', 'graph.json'), JSON.stringify({
    schema: 'crew.code-graph.v1',
    owner: 'crew-flashmob',
    nodes: [
      { id: 'src/routes/orders.js', file: path.join(repo, 'src/routes/orders.js'), language: 'javascript' },
      { id: 'src/services/orders.js', file: path.join(repo, 'src/services/orders.js'), language: 'javascript' },
      { id: 'src/db/sql.js', file: path.join(repo, 'src/db/sql.js'), language: 'javascript' },
    ],
    edges: [
      { from: 'src/routes/orders.js', to: 'src/services/orders.js', relation: 'imports', weight: 1 },
      { from: 'src/services/orders.js', to: 'src/db/sql.js', relation: 'imports', weight: 1 },
    ],
    symbols: {
      runOrderSql: {
        definitions: [{ file: path.join(repo, 'src/db/sql.js'), kind: 'function', line: 2, exported: true }],
        referencedIn: [path.join(repo, 'src/services/orders.js')],
      },
    },
  }));

  // 1. .crew/graph.json wins first
  const loadedCrew = loadCodeGraph(repo);
  assert.ok(loadedCrew);
  assert.equal(loadedCrew.relPath, CREW_GRAPH_REL_PATH);
  assert.equal(loadedCrew.sourceKind, 'crew-graph');
  assert.equal(loadedCrew.schema, 'crew.code-graph.v1');
  assert.equal(loadedCrew.owner, 'crew-flashmob');
  assert.ok(loadedCrew.edges.some((e) => e.from === 'src/routes/orders.js' && e.to === 'src/services/orders.js' && e.relation === 'imports'));
  assert.ok(loadedCrew.edges.some((e) => e.from === 'src/services/orders.js' && e.to === 'src/db/sql.js::runOrderSql' && e.relation === 'references'));

  const surfaceCrew = buildAttackSurfaceGraph(repo);
  assert.ok(surfaceCrew.dataSourcesUsed.some((s) => s.includes('.crew/graph.json (crew-graph:')));
  assert.ok(!JSON.stringify(surfaceCrew).includes(repo), 'RT-GATE-01: absolute paths stripped from crew-graph nodes');
  assert.equal(checkCrewStoreJson(surfaceCrew), null);

  // 2. Removing .crew/graph.json falls back to .propellerhead-graph/graph.json (read-only legacy)
  fs.unlinkSync(path.join(repo, '.crew', 'graph.json'));
  const loadedProp = loadCodeGraph(repo);
  assert.ok(loadedProp);
  assert.equal(loadedProp.relPath, PROPELLER_GRAPH_REL_PATH);
  assert.equal(loadedProp.sourceKind, 'propeller-graph');
  assert.ok(loadedProp.edges.some((e) => e.from === 'src/routes/export.js' && e.to === 'src/services/files.js'));

  // 3. Removing .propellerhead-graph/graph.json falls back to rustygraphify-out/graph.json (read-only legacy)
  fs.unlinkSync(path.join(repo, '.propellerhead-graph', 'graph.json'));
  const loadedLegacy = loadCodeGraph(repo);
  assert.ok(loadedLegacy);
  assert.equal(loadedLegacy.relPath, LEGACY_RUSTYGRAPHIFY_REL_PATH);
  assert.equal(loadedLegacy.sourceKind, 'rustygraphify');

  // 4. Symlinked .crew/graph.json fails closed instead of silently falling through to legacy graph
  const outside = path.join(mkTmpRepo(t, 'tinfoil-crew-sym-out-'), 'evil.json');
  fs.writeFileSync(outside, JSON.stringify({ nodes: [], edges: [] }));
  fs.symlinkSync(outside, path.join(repo, '.crew', 'graph.json'));
  assert.equal(loadCodeGraph(repo), null);
  const symSurface = buildAttackSurfaceGraph(repo);
  assert.ok(symSurface.gapsFilled.some((g) => g.includes('.crew/graph.json rejected (symlink rejected)')));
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

function mkTmpRepo(t, prefix = 'tinfoil-test-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  if (t && typeof t.after === 'function') {
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  }
  return dir;
}

function writeFiles(root, files) {
  for (const [rel, body] of Object.entries(files)) {
    const full = path.join(root, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, body, 'utf8');
  }
}

// ---------------------------------------------------------------------------
// 1. Multi-Language Fallback Analyzer Fixtures
// ---------------------------------------------------------------------------

test('multi-language fallback: Python FastAPI/Flask routes trace cross-file relative imports to SQL and subprocess sinks', (t) => {
  const repo = mkTmpRepo(t, 'tinfoil-py-');
  writeFiles(repo, {
    'app/routes/orders.py': [
      'from ..services.db import run_order_query',
      'from . import runner',
      '@app.get("/py/health")',
      'def health_check():',
      '    return {"ok": True}',
      '@app.post("/py/orders")',
      'async def create_order(item_id: str):',
      '    return run_order_query(item_id)',
      '@bp.route("/py/exec")',
      'def run_diag(cmd):',
      '    return runner.exec_shell(cmd)',
    ].join('\n'),
    'app/routes/runner.py': [
      'import subprocess',
      'def exec_shell(cmd):',
      '    return subprocess.run(cmd, shell=True)',
    ].join('\n'),
    'app/services/db.py': [
      'def run_order_query(item_id):',
      '    return cursor.execute("SELECT * FROM orders WHERE id = " + item_id)',
    ].join('\n'),
  });

  const surface = buildAttackSurfaceGraph(repo);
  assert.equal(checkCrewStoreJson(surface), null, 'RT-GATE-01 clean');

  const sqlPath = surface.attackPaths.find((p) => p.entryRoute === '/py/orders' && p.sink === 'sql');
  assert.ok(sqlPath, 'traces FastAPI @app.post -> ..services.db -> cursor.execute');
  assert.equal(sqlPath.entryMethod, 'POST');
  assert.equal(sqlPath.sinkFile, 'app/services/db.py');
  assert.equal(sqlPath.cwe, 'CWE-89');
  assert.equal(sqlPath.unguarded, true);
  assert.ok(sqlPath.hops >= 1);

  const procPath = surface.attackPaths.find((p) => p.entryRoute === '/py/exec' && p.sink === 'proc');
  assert.ok(procPath, 'traces Flask @bp.route -> subprocess.run');
  assert.equal(procPath.sinkFile, 'app/routes/runner.py');
  assert.equal(procPath.cwe, 'CWE-78');

  // Consecutive decorator isolation: health_check function must NOT be linked to /py/orders SQL sink
  const leakedHealth = surface.attackPaths.find((p) => p.entrySymbol === 'health_check');
  assert.equal(leakedHealth, undefined, 'previous handler function must not inherit next function decorator');
});

test('multi-language fallback: Go net/http and Gin routes trace to exec.Command and db.Query sinks', (t) => {
  const repo = mkTmpRepo(t, 'tinfoil-go-');
  writeFiles(repo, {
    'cmd/server.go': [
      'package main',
      'import ("net/http"; "os/exec")',
      'func registerRoutes(router *gin.Engine) {',
      '    http.HandleFunc("/go/ping", handlePing)',
      '    router.POST("/go/users", handleUsers)',
      '}',
      'func handlePing(w http.ResponseWriter, r *http.Request) {',
      '    runPingCmd(r.URL.Query().Get("host"))',
      '}',
      'func runPingCmd(host string) {',
      '    exec.Command("sh", "-c", host).Run()',
      '}',
      'func handleUsers(c *gin.Context) {',
      '    queryUserRow(c.Param("id"))',
      '}',
      'func queryUserRow(id string) {',
      '    db.Query("SELECT * FROM users WHERE id = " + id)',
      '}',
    ].join('\n'),
  });

  const surface = buildAttackSurfaceGraph(repo);
  assert.equal(checkCrewStoreJson(surface), null);

  const procPath = surface.attackPaths.find((p) => p.entryRoute === '/go/ping' && p.sink === 'proc');
  assert.ok(procPath, 'traces http.HandleFunc -> exec.Command');
  assert.equal(procPath.cwe, 'CWE-78');

  const sqlPath = surface.attackPaths.find((p) => p.entryRoute === '/go/users' && p.sink === 'sql');
  assert.ok(sqlPath, 'traces Gin router.POST -> db.Query');
  assert.equal(sqlPath.entryMethod, 'POST');
  assert.equal(sqlPath.cwe, 'CWE-89');
});

test('multi-language fallback: Rust Actix-web and Axum handlers trace to Command::new and sqlx::query', (t) => {
  const repo = mkTmpRepo(t, 'tinfoil-rs-');
  writeFiles(repo, {
    'src/actix_routes.rs': [
      '#[actix_web::get("/rs/actix-exec")]',
      'pub async fn actix_exec(cmd: String) {',
      '    run_shell(cmd);',
      '}',
      'fn run_shell(cmd: String) {',
      '    let _ = Command::new("sh").arg(cmd).output();',
      '}',
    ].join('\n'),
    'src/axum_routes.rs': [
      'pub fn app() -> Router {',
      '    Router::new().route("/rs/axum-query", post(axum_query))',
      '}',
      'pub async fn axum_query(id: String) {',
      '    let _ = sqlx::query(&id);',
      '}',
    ].join('\n'),
  });

  const surface = buildAttackSurfaceGraph(repo);
  assert.equal(checkCrewStoreJson(surface), null);

  const actixPath = surface.attackPaths.find((p) => p.entryRoute === '/rs/actix-exec' && p.sink === 'proc');
  assert.ok(actixPath, 'traces Actix #[actix_web::get] -> Command::new');
  assert.equal(actixPath.entryMethod, 'GET');
  assert.equal(actixPath.cwe, 'CWE-78');

  const axumPath = surface.attackPaths.find((p) => p.entryRoute === '/rs/axum-query' && p.sink === 'sql');
  assert.ok(axumPath, 'traces Axum .route(..., post(axum_query)) -> sqlx::query');
  assert.equal(axumPath.entryMethod, 'POST');
  assert.equal(axumPath.cwe, 'CWE-89');
});

test('multi-language fallback: Java and Kotlin Spring @GetMapping/@PostMapping trace to Runtime.exec and JDBC SQL', (t) => {
  const repo = mkTmpRepo(t, 'tinfoil-jvm-');
  writeFiles(repo, {
    'src/OrderController.java': [
      'public class OrderController {',
      '    @GetMapping("/java/exec")',
      '    public static String runTool(String arg) throws Exception {',
      '        return invokeRuntime(arg);',
      '    }',
      '    private static String invokeRuntime(String arg) throws Exception {',
      '        Runtime.getRuntime().exec(arg);',
      '        return "ok";',
      '    }',
      '    @PostMapping(path = "/java/sql")',
      '    public ResponseEntity<String> searchOrders(String q) {',
      '        stmt.executeQuery("SELECT * FROM orders WHERE q = " + q);',
      '        return null;',
      '    }',
      '}',
    ].join('\n'),
    'src/AdminController.kt': [
      'class AdminController {',
      '    @GetMapping("/kt/proc")',
      '    suspend fun runAudit(cmd: String) {',
      '        ProcessBuilder(cmd).start()',
      '    }',
      '}',
    ].join('\n'),
  });

  const surface = buildAttackSurfaceGraph(repo);
  assert.equal(checkCrewStoreJson(surface), null);

  const javaExec = surface.attackPaths.find((p) => p.entryRoute === '/java/exec' && p.sink === 'proc');
  assert.ok(javaExec, 'traces Java @GetMapping + multi-modifier static method -> Runtime.exec');
  assert.equal(javaExec.entryMethod, 'GET');
  assert.equal(javaExec.cwe, 'CWE-78');

  const javaSql = surface.attackPaths.find((p) => p.entryRoute === '/java/sql' && p.sink === 'sql');
  assert.ok(javaSql, 'traces Java @PostMapping(path=...) -> executeQuery');
  assert.equal(javaSql.entryMethod, 'POST');
  assert.equal(javaSql.cwe, 'CWE-89');

  const ktProc = surface.attackPaths.find((p) => p.entryRoute === '/kt/proc' && p.sink === 'proc');
  assert.ok(ktProc, 'traces Kotlin @GetMapping + suspend fun -> ProcessBuilder');
  assert.equal(ktProc.cwe, 'CWE-78');
});

test('multi-language fallback: Ruby Rails/Sinatra, PHP, and C# routes trace to proc and SQL sinks', (t) => {
  const repo = mkTmpRepo(t, 'tinfoil-poly-');
  writeFiles(repo, {
    // Ruby Sinatra + Rails
    'ruby/sinatra_app.rb': [
      'require_relative "shell_helper"',
      "get '/rb/exec' do",
      '  run_sys(params[:cmd])',
      'end',
    ].join('\n'),
    'ruby/shell_helper.rb': [
      'def run_sys(cmd)',
      '  system("sh -c " + cmd)',
      'end',
    ].join('\n'),
    'ruby/orders_controller.rb': [
      'class OrdersController < ApplicationController',
      '  def show',
      '    Order.find_by_sql("SELECT * FROM orders WHERE id = #{params[:id]}")',
      '  end',
      'end',
    ].join('\n'),
    // PHP superglobal + Laravel route
    'php/index.php': [
      '<?php',
      'require_once __DIR__ . "/db.php";',
      'function handleExec() {',
      '  $cmd = $_GET["cmd"];',
      '  return exec($cmd);',
      '}',
      'Route::post("/php/search", function($req) {',
      '  return runMysqlSearch($req);',
      '});',
    ].join('\n'),
    'php/db.php': [
      '<?php',
      'function runMysqlSearch($q) {',
      '  return mysqli_query($conn, "SELECT * FROM items WHERE q = " . $q);',
      '}',
    ].join('\n'),
    // C# ASP.NET Core attributes
    'csharp/OrdersController.cs': [
      'public class OrdersController {',
      '  [HttpGet("/cs/orders/{id}")]',
      '  public async Task<IActionResult> GetOrder(string id) {',
      '    return QueryDb(id);',
      '  }',
      '  private IActionResult QueryDb(string id) {',
      '    var cmd = new SqlCommand("SELECT * FROM Orders WHERE Id=" + id);',
      '    return cmd.ExecuteReader();',
      '  }',
      '  [HttpPost("cs/exec")]',
      '  public string RunTool(string arg) {',
      '    Process.Start("cmd.exe", arg);',
      '    return "done";',
      '  }',
      '}',
    ].join('\n'),
  });

  const surface = buildAttackSurfaceGraph(repo);
  assert.equal(checkCrewStoreJson(surface), null);

  assert.ok(surface.attackPaths.find((p) => p.entryRoute === '/rb/exec' && p.sink === 'proc'), 'Ruby Sinatra -> system()');
  assert.ok(surface.attackPaths.find((p) => p.entryFile === 'ruby/orders_controller.rb' && p.sink === 'sql'), 'Ruby Rails controller -> find_by_sql');
  assert.ok(surface.attackPaths.find((p) => p.entryFile === 'php/index.php' && p.sink === 'proc'), 'PHP $_GET -> exec()');
  assert.ok(surface.attackPaths.find((p) => p.entryRoute === '/php/search' && p.sink === 'sql'), 'PHP Route::post -> mysqli_query()');
  assert.ok(surface.attackPaths.find((p) => p.entryRoute === '/cs/orders/{id}' && p.sink === 'sql'), 'C# [HttpGet] -> SqlCommand/ExecuteReader');
  assert.ok(surface.attackPaths.find((p) => p.entryRoute === '/cs/exec' && p.sink === 'proc'), 'C# [HttpPost] -> Process.Start');
});

// ---------------------------------------------------------------------------
// 2. Graph Traversal Edge Cases & Adversarial Inputs
// ---------------------------------------------------------------------------

test('cyclic call graphs (a -> b -> a -> sink) and sinkless cycles terminate cleanly without duplicates', (t) => {
  const repo = mkTmpRepo(t, 'tinfoil-cycle-');
  writeFiles(repo, {
    'src/cycle.js': [
      'app.get("/cycle", function a(req, res) {',
      '  b(req.query.x);',
      '  sink(req.query.x);',
      '});',
      'function b(x) {',
      '  a(x);',
      '  sink(x);',
      '}',
      'function sink(x) {',
      '  return exec(x);',
      '}',
      'app.get("/loop-only", function loop1(req, res) { loop2(); });',
      'function loop2() { loop3(); }',
      'function loop3() { loop1(); }',
    ].join('\n'),
  });

  const surface = buildAttackSurfaceGraph(repo);
  assert.equal(checkCrewStoreJson(surface), null);
  const cyclePaths = surface.attackPaths.filter((p) => p.entryRoute === '/cycle' && p.sink === 'proc');
  assert.ok(cyclePaths.length >= 1, 'should reach sink through cyclic graph');

  // Verify zero duplicate (start => sinkNode : sink) paths and zero repeated nodes in any chain
  const keys = new Set();
  for (const p of surface.attackPaths) {
    assert.equal(new Set(p.chain).size, p.chain.length, `chain must be cycle-free: ${p.chain.join(' -> ')}`);
    const k = `${p.chain[0]}=>${p.chain[p.chain.length - 1]}:${p.sink}`;
    assert.equal(keys.has(k), false, `duplicate attack path key: ${k}`);
    keys.add(k);
  }
});

test('maxDepth and maxPaths truncation caps work deterministically', (t) => {
  const repo = mkTmpRepo(t, 'tinfoil-caps-');
  writeFiles(repo, {
    'src/h0.js': 'const { h1 } = require("./h1");\napp.get("/deep", h0);\nfunction h0(req, res) { h1(req.query.x); }\n',
    'src/h1.js': 'const { h2 } = require("./h2");\nfunction h1(x) { h2(x); }\nmodule.exports = { h1 };\n',
    'src/h2.js': 'const { h3 } = require("./h3");\nfunction h2(x) { h3(x); }\nmodule.exports = { h2 };\n',
    'src/h3.js': 'function h3(x) { db.query("SELECT * FROM t WHERE id=" + x); }\nmodule.exports = { h3 };\n',
    'src/many.js': [
      'app.get("/p1", function e1(req, res) { exec(req.query.a); });',
      'app.get("/p2", function e2(req, res) { exec(req.query.b); });',
      'app.get("/p3", function e3(req, res) { exec(req.query.c); });',
      'app.get("/p4", function e4(req, res) { exec(req.query.d); });',
    ].join('\n'),
  });

  // maxDepth=1 cannot reach h0 -> h1 -> h2 -> h3 (3 hops across files)
  const shallow = buildAttackSurfaceGraph(repo, { maxDepth: 1 });
  assert.equal(shallow.attackPaths.find((p) => p.entryRoute === '/deep' && p.sinkFile === 'src/h3.js'), undefined);

  // maxDepth=4 reaches h0 -> h1 -> h2 -> h3
  const deep = buildAttackSurfaceGraph(repo, { maxDepth: 4 });
  const reached = deep.attackPaths.find((p) => p.entryRoute === '/deep' && p.sinkSymbol === 'h3');
  assert.ok(reached, 'maxDepth=4 should reach 3-hop sink');
  assert.equal(reached.hops, 3);

  // maxPaths=2 truncates deterministically across repeated runs
  const capA = buildAttackSurfaceGraph(repo, { maxPaths: 2 });
  const capB = buildAttackSurfaceGraph(repo, { maxPaths: 2 });
  assert.equal(capA.attackPaths.length, 2);
  assert.deepEqual(capA.attackPaths, capB.attackPaths);
});

test('rejects symlinked, oversized (>24 MiB), corrupt, overly deep, and invalid-schema rustygraphify graph.json with gapsFilled disclosure', (t) => {
  // 1. Symlinked graph.json
  const repoSym = mkTmpRepo(t, 'tinfoil-rg-sym-');
  writeFiles(repoSym, { 'src/app.js': 'app.get("/x", (req, res) => exec(req.query.c));\n' });
  const outside = path.join(mkTmpRepo(t, 'tinfoil-outside-'), 'evil.json');
  fs.writeFileSync(outside, JSON.stringify({ nodes: [], edges: [] }));
  fs.mkdirSync(path.join(repoSym, 'rustygraphify-out'), { recursive: true });
  fs.symlinkSync(outside, path.join(repoSym, 'rustygraphify-out', 'graph.json'));

  assert.equal(loadRustyGraphify(repoSym), null);
  const sSym = buildAttackSurfaceGraph(repoSym);
  assert.ok(sSym.gapsFilled.some((g) => g.includes('rejected (symlink rejected)')));
  assert.equal(checkCrewStoreJson(sSym), null);
  assert.ok(sSym.stats.attackPaths >= 1, 'falls back to built-in analyzer');

  // 2. Oversized (> 24 MiB) sparse graph.json
  const repoBig = mkTmpRepo(t, 'tinfoil-rg-big-');
  writeFiles(repoBig, { 'src/app.js': 'app.get("/x", (req, res) => exec(req.query.c));\n' });
  const bigPath = path.join(repoBig, 'rustygraphify-out', 'graph.json');
  fs.mkdirSync(path.dirname(bigPath), { recursive: true });
  const fd = fs.openSync(bigPath, 'w');
  fs.ftruncateSync(fd, MAX_GRAPH_JSON_BYTES + 1024);
  fs.closeSync(fd);

  const sBig = buildAttackSurfaceGraph(repoBig);
  assert.ok(sBig.gapsFilled.some((g) => g.includes('rejected (exceeds 24 MiB limit)')));
  assert.equal(checkCrewStoreJson(sBig), null);

  // 3. Corrupt JSON
  const repoBad = mkTmpRepo(t, 'tinfoil-rg-bad-');
  writeFiles(repoBad, {
    'src/app.js': 'app.get("/x", (req, res) => exec(req.query.c));\n',
    'rustygraphify-out/graph.json': '{not valid json',
  });
  const sBad = buildAttackSurfaceGraph(repoBad);
  assert.ok(sBad.gapsFilled.some((g) => g.includes('rejected (corrupt or overly deep JSON)')));
  assert.equal(checkCrewStoreJson(sBad), null);

  // 4. Invalid schema (missing nodes array)
  const repoSchema = mkTmpRepo(t, 'tinfoil-rg-schema-');
  writeFiles(repoSchema, {
    'src/app.js': 'app.get("/x", (req, res) => exec(req.query.c));\n',
    'rustygraphify-out/graph.json': JSON.stringify({ edges: [] }),
  });
  const sSchema = buildAttackSurfaceGraph(repoSchema);
  assert.ok(sSchema.gapsFilled.some((g) => g.includes('rejected (invalid schema)')));
  assert.equal(checkCrewStoreJson(sSchema), null);
});

test('.edgelord.json open breaches boost matching attack paths in attack-graph.js while ignoring closed breaches', (t) => {
  const repo = mkTmpRepo(t, 'tinfoil-el-graph-');
  writeFiles(repo, {
    'src/breached.js': 'app.get("/breached", requireAuth, function h1(req, res) { return fs.readFileSync(req.query.f); });\n',
    'src/clean.js': 'app.get("/clean", requireAuth, function h2(req, res) { return fs.readFileSync(req.query.f); });\n',
    '.edgelord.json': JSON.stringify({
      breaches: [
        { title: 'Open path traversal', file: 'src/breached.js', status: 'open', severity: 'high' },
        { title: 'Closed old issue', file: 'src/clean.js', status: 'fixed', severity: 'critical' },
      ],
    }),
  });

  const surface = buildAttackSurfaceGraph(repo);
  assert.ok(surface.dataSourcesUsed.some((s) => s.includes('.edgelord.json')));
  assert.equal(checkCrewStoreJson(surface), null);

  const breachedPath = surface.attackPaths.find((p) => p.entryFile === 'src/breached.js');
  const cleanPath = surface.attackPaths.find((p) => p.entryFile === 'src/clean.js');
  assert.ok(breachedPath && cleanPath);
  assert.equal(breachedPath.edgelordBreach, true);
  assert.equal(cleanPath.edgelordBreach, false);
  assert.ok(breachedPath.riskScore > cleanPath.riskScore, 'open breach must boost path riskScore');
});

test('empty repository returns valid empty attack-surface structure passing checkCrewStoreJson and safe Mermaid output', (t) => {
  const emptyRepo = mkTmpRepo(t, 'tinfoil-empty-');
  const surface = buildAttackSurfaceGraph(emptyRepo);
  assert.equal(surface.stats.filesAnalyzed, 0);
  assert.equal(surface.stats.totalNodes, 0);
  assert.equal(surface.stats.attackPaths, 0);
  assert.deepEqual(surface.attackPaths, []);
  assert.deepEqual(surface.dastTargets, []);
  assert.deepEqual({ ...surface.reachableByFile }, {});
  assert.equal(Object.getPrototypeOf(surface.reachableByFile), null, 'RT-14: null-prototype map');
  assert.equal(surface.reachableByFile.toString, undefined, 'RT-14: no prototype collision');
  assert.equal(checkCrewStoreJson(surface), null);

  const mmd = renderAttackGraphMermaid(surface);
  assert.match(mmd, /No entry-to-sink invocation chains detected/);

  // toRepoRelPath edge cases
  assert.equal(toRepoRelPath('', emptyRepo), '');
  assert.equal(toRepoRelPath(null, emptyRepo), '');
  assert.equal(toRepoRelPath('/etc/passwd', emptyRepo), '');
  assert.equal(toRepoRelPath('src\\a\\b.js', emptyRepo), 'src/a/b.js');
});

test('Mermaid renderer sanitizes quotes, backticks, brackets, pipes, HTML, semicolons, and newlines in node & edge labels', () => {
  const adversarialSurface = {
    attackPaths: [
      {
        entryMethod: 'GET',
        entryRoute: '/api/[id]?q="evil"\nclick X "javascript:alert(1)";<svg>#1`',
        entryFile: 'src/a.js',
        sinkFile: 'src/b.js',
        sink: 'sql',
        cwe: 'CWE-89',
        unguarded: false,
        guardsOnPath: ['auth|inject', 'val[0]'],
        chain: ['src/a.js::fn["bad"]\n{x}', 'src/b.js::sink<tag>'],
      },
    ],
  };

  const mmd = renderAttackGraphMermaid(adversarialSurface);
  const lines = mmd.trim().split('\n');
  assert.equal(lines[0], 'flowchart LR');
  // Every declaration/edge line must stay on a single line with zero injected click directives or raw quotes/brackets inside labels
  for (const line of lines.slice(1)) {
    assert.ok(!line.includes('<svg>'), `HTML tag not stripped: ${line}`);
    assert.ok(!line.includes('`'), `backtick not stripped: ${line}`);
    assert.ok(!line.includes(';'), `semicolon not stripped: ${line}`);
    assert.ok(!line.includes('#'), `hash not stripped: ${line}`);
    if (line.includes('-->|')) {
      const edgePart = line.split('-->|')[1];
      assert.equal(edgePart.split('|').length, 2, `pipe inside edge label must be neutralized: ${line}`);
    }
  }
});

// ---------------------------------------------------------------------------
// 3. engine/correlate.js Coverage & State Machine Tests
// ---------------------------------------------------------------------------

test('correlateFindings: EdgeLord enrichment, VIBES PRISM boost, nested boundaries, cross-tool dedup, and reachability ranking', () => {
  const neckbeard = {
    boundaries: {
      external: {
        http: { routes: [{ file: 'src/routes/orders.js' }, 'src/routes/admin.js'] },
      },
      internal: {
        stores: { sql: [{ path: 'src/routes/orders.js' }, 'src/db/repo.js'] },
      },
    },
  };
  const bsets = collectBoundarySets(neckbeard);
  assert.ok(bsets.bridges.has('src/routes/orders.js'), 'nested external+internal bridge detected');
  assert.equal(mapRouteToSourceFile('', bsets.extFiles), '');
  assert.equal(mapRouteToSourceFile('/api/v1/123', bsets.extFiles), '');
  assert.equal(mapRouteToSourceFile('/api/v1/orders/42', bsets.extFiles), 'src/routes/orders.js');

  const edgelord = {
    faults: [
      { title: 'SQLi breach', cwe: ['CWE-89'], severity: 'critical', file: 'src/routes/orders.js', sink: 'sql', status: 'open', proof: 'UNION SELECT dump' },
      { title: 'Resolved breach', cwe: ['CWE-79'], severity: 'high', file: 'src/routes/admin.js', status: 'resolved' },
    ],
  };
  assert.equal(importEdgelordBreaches(edgelord).length, 1);
  assert.equal(importEdgelordBreaches(null).length, 0);

  const vibesRiskByFile = new Map([
    ['src/prism-hot.js', 0.92],
    ['src/prism-low.js', 0.3],
  ]);

  const attackSurface = {
    reachableByFile: {
      'src/reach-unguarded.js': { reachableFromEntry: true, unguardedPath: true, entryMethod: 'GET', entryRoute: '/open', pathId: 'AP-001', callChain: ['src/reach-unguarded.js'], guardsOnPath: [] },
      'src/reach-guarded.js': { reachableFromEntry: true, unguardedPath: false, entryMethod: 'POST', entryRoute: '/guarded', pathId: 'AP-002', callChain: ['src/reach-guarded.js'], guardsOnPath: ['auth'] },
    },
  };

  const correlated = correlateFindings([
    // Two static tools on same file/CWE -> deduplicated + upgraded to sast-confirmed
    { title: 'Cmd injection', cwe: ['CWE-78'], severity: 'high', verification: 'static-only', file: 'src/cmd.js', tools: ['semgrep'] },
    { title: 'Cmd injection', cwe: ['CWE-78'], severity: 'high', verification: 'static-only', file: 'src/cmd.js', tools: ['codeql'] },
    // Static hit on bridge file -> merges with EdgeLord fault & upgrades to dast-confirmed + critical
    { title: 'SQLi static', cwe: ['CWE-89'], severity: 'medium', verification: 'static-only', file: 'src/routes/orders.js', sink: 'sql', tools: ['semgrep'] },
    // Equal-severity static findings testing reachability boost vs PRISM boost vs unreachableStatic downgrade
    { title: 'Unreachable low', cwe: ['CWE-327'], severity: 'medium', verification: 'static-only', file: 'src/prism-low.js', tools: ['semgrep'] },
    { title: 'Unreachable PRISM hot', cwe: ['CWE-327'], severity: 'medium', verification: 'static-only', file: 'src/prism-hot.js', tools: ['semgrep'] },
    { title: 'Guarded reachable', cwe: ['CWE-22'], severity: 'medium', verification: 'static-only', file: 'src/reach-guarded.js', tools: ['semgrep'] },
    { title: 'Unguarded reachable', cwe: ['CWE-22'], severity: 'medium', verification: 'static-only', file: 'src/reach-unguarded.js', tools: ['semgrep'] },
    // Waived without expiry -> fail-closed reopened!
    { title: 'No-expiry waiver', cwe: ['CWE-79'], severity: 'low', status: 'waived', file: 'src/noexp.js', tools: ['semgrep'] },
    // Active valid waiver -> remains waived
    { title: 'Valid waiver', cwe: ['CWE-79'], severity: 'low', status: 'waived', file: 'src/validw.js', tools: ['semgrep'], waiver: { reason: 'accepted', approvedBy: 'sec', expiresAtUtc: '2099-01-01T00:00:00Z' } },
  ], {
    neckbeard,
    edgelord,
    vibesRiskByFile,
    attackSurface,
    nowMs: Date.parse('2026-06-01T00:00:00Z'),
  });

  // Top finding: Critical + dast-confirmed (EdgeLord + Semgrep merged on bridge file)
  assert.equal(correlated.findings[0].location.file, 'src/routes/orders.js');
  assert.equal(correlated.findings[0].severity, 'critical');
  assert.equal(correlated.findings[0].verification, 'dast-confirmed');
  assert.equal(correlated.findings[0].location.isBridge, true);
  assert.deepEqual(correlated.findings[0].tools, ['edgelord', 'semgrep']);

  // Corroborated 2-tool static finding upgraded to sast-confirmed
  const cmd = correlated.findings.find((f) => f.location.file === 'src/cmd.js');
  assert.equal(cmd.verification, 'sast-confirmed');
  assert.deepEqual(cmd.tools, ['codeql', 'semgrep']);

  // Medium findings order: unguarded reachable > guarded reachable > PRISM hot (0.92) > non-PRISM unreachable
  const mediums = correlated.findings.filter((f) => f.severity === 'medium').map((f) => f.location.file);
  assert.deepEqual(mediums, [
    'src/reach-unguarded.js',
    'src/reach-guarded.js',
    'src/prism-hot.js',
    'src/prism-low.js',
  ]);
  const prismHot = correlated.findings.find((f) => f.location.file === 'src/prism-hot.js');
  assert.equal(prismHot.prismRiskScore, 0.92);
  assert.equal(prismHot.reachability.unreachableStatic, true);

  // Fail-closed waiver without expiry reopened; valid waiver stayed waived
  assert.equal(correlated.expiredWaivers.length, 1);
  assert.equal(correlated.findings.find((f) => f.location.file === 'src/noexp.js').status, 'open');
  assert.equal(correlated.findings.find((f) => f.location.file === 'src/validw.js').status, 'waived');
});

test('reverifyFindings state machine: verified-fixed, still-open, reopened (reintroduced & expired waiver), active waiver suppression, regressions', () => {
  const base = correlateFindings([
    { title: 'Fixed via reproducer', cwe: ['CWE-89'], severity: 'critical', verification: 'dast-confirmed', file: 'src/a.js', tools: ['zap'] },
    { title: 'Fixed via clean rescan', cwe: ['CWE-78'], severity: 'high', verification: 'sast-confirmed', file: 'src/b.js', tools: ['semgrep'] },
    { title: 'Still open finding', cwe: ['CWE-22'], severity: 'high', verification: 'static-only', file: 'src/c.js', tools: ['semgrep'] },
    { title: 'Previously fixed', cwe: ['CWE-79'], severity: 'medium', status: 'verified-fixed', verification: 'sast-confirmed', file: 'src/d.js', tools: ['semgrep'] },
    { title: 'Waiver about to expire', cwe: ['CWE-327'], severity: 'low', status: 'waived', file: 'src/e.js', tools: ['semgrep'], waiver: { reason: 'temp', approvedBy: 'lead', expiresAtUtc: '2026-05-01T00:00:00Z' } },
    { title: 'Active valid waiver', cwe: ['CWE-327'], severity: 'low', status: 'waived', file: 'src/f.js', tools: ['semgrep'], waiver: { reason: 'accepted', approvedBy: 'lead', expiresAtUtc: '2099-01-01T00:00:00Z' } },
  ], { nowMs: Date.parse('2026-04-01T00:00:00Z') }).findings;

  const byFile = (f) => base.find((x) => x.location.file === f);
  const fA = byFile('src/a.js');
  const fC = byFile('src/c.js');
  const fD = byFile('src/d.js');
  const fF = byFile('src/f.js');

  const fresh = correlateFindings([
    // src/c.js persists and is now dast-confirmed
    { title: 'Still open finding', cwe: ['CWE-22'], severity: 'high', verification: 'dast-confirmed', file: 'src/c.js', tools: ['zap'] },
    // src/d.js was verified-fixed, now re-introduced!
    { title: 'Previously fixed', cwe: ['CWE-79'], severity: 'medium', verification: 'sast-confirmed', file: 'src/d.js', tools: ['semgrep'] },
    // src/f.js matches active valid waiver -> must stay suppressed as 'waived'
    { title: 'Active valid waiver', cwe: ['CWE-327'], severity: 'low', verification: 'static-only', file: 'src/f.js', tools: ['semgrep'] },
    // Brand new regression
    { title: 'New SSRF regression', cwe: ['CWE-918'], severity: 'high', verification: 'test-confirmed', file: 'src/new.js', tools: ['junit'] },
  ]).findings;

  const rev = reverifyFindings(base, {
    freshFindings: fresh,
    verifiedFixedIds: [fA.id, fC.id],
    touchedFiles: ['src/b.js'],
    nowMs: Date.parse('2026-06-01T00:00:00Z'), // past src/e.js waiver expiry, before src/f.js expiry
  });

  const revByFile = (file) => rev.findings.find((x) => x.location.file === file);
  assert.equal(revByFile('src/a.js').status, 'verified-fixed');
  assert.equal(revByFile('src/b.js').status, 'verified-fixed');

  // src/c.js stayed open even though in verifiedFixedIds because fresh scan still found it!
  assert.equal(revByFile('src/c.js').status, 'open');
  assert.equal(revByFile('src/c.js').verification, 'dast-confirmed');
  assert.ok(rev.transitions.some((tr) => tr.id === fC.id && tr.transition === 'still-open' && tr.reason === 'reproducer-still-failing'));

  // src/d.js reopened from verified-fixed
  assert.equal(revByFile('src/d.js').status, 'open');
  assert.equal(revByFile('src/d.js').reopened, true);
  assert.ok(rev.transitions.some((tr) => tr.id === fD.id && tr.transition === 'reopened' && tr.reason === 'reintroduced-in-rescan'));

  // src/e.js reopened due to expired waiver
  assert.equal(revByFile('src/e.js').status, 'open');
  assert.equal(revByFile('src/e.js').waiverExpired, true);
  assert.equal(revByFile('src/e.js').reopened, true);
  assert.ok(rev.transitions.some((tr) => tr.transition === 'reopened' && tr.reason === 'waiver-expired'));

  // src/f.js remains suppressed under active valid waiver
  assert.equal(revByFile('src/f.js').status, 'waived');
  assert.equal(rev.transitions.some((tr) => tr.id === fF.id), false);

  // Regression appended with unique ID
  const reg = revByFile('src/new.js');
  assert.ok(reg && reg.status === 'open');
  assert.equal(new Set(rev.findings.map((x) => x.id)).size, rev.findings.length, 'all IDs unique');

  // summarizeCounts posture coverage (fail / warn / pass + false-positive)
  const warnSum = summarizeCounts([
    { status: 'open', severity: 'medium', verification: 'static-only' },
    { status: 'false-positive', severity: 'critical', verification: 'dast-confirmed' },
  ]);
  assert.equal(warnSum.posture, 'warn');
  assert.equal(warnSum.counts.openTotal, 1);

  const passSum = summarizeCounts([
    { status: 'open', severity: 'info', verification: 'test-confirmed' },
    { status: 'verified-fixed', severity: 'critical', verification: 'dast-confirmed' },
  ]);
  assert.equal(passSum.posture, 'pass');
  assert.equal(passSum.counts.testVerified, 1);
  assert.equal(passSum.counts.verifiedFixed, 1);
});

// ---------------------------------------------------------------------------
// 4. lib/censor.js & lib/fs-safe.js Edge Cases & Coverage
// ---------------------------------------------------------------------------

test('lib/censor.js: deep JSON, base64-encoded secrets/URLs, IPv6/IPv4/email/paths, redaction, CSV/HTML/canonical JSON', () => {
  // Deeply nested JSON (depth 20) with buried base64-encoded URL caught
  let deep = { leak: Buffer.from('https://evil.example.com/secret').toString('base64') };
  for (let i = 0; i < 20; i += 1) deep = { nested: deep };
  assert.match(checkCrewStoreJson(deep), /contains sensitive url \(base64/);

  // Nested base64(URL-encoded) bypass caught
  const b64UrlEncoded = Buffer.from('https%3A%2F%2Fsecret.corp.local%2Fapi').toString('base64');
  assert.match(checkCrewStoreJson({ payload: b64UrlEncoded }), /contains sensitive url \(base64/);

  // Depth > 32 fails closed
  let tooDeep = { ok: 'clean' };
  for (let i = 0; i < 35; i += 1) tooDeep = { d: tooDeep };
  assert.match(checkCrewStoreJson(tooDeep), /nesting depth exceeds maximum/);

  // Circular object, array root, invalid JSON, NUL byte fail closed
  const circ = {};
  circ.self = circ;
  assert.equal(checkCrewStoreJson(circ), 'non-serializable JSON object');
  assert.equal(checkCrewStoreJson([1, 2, 3]), 'root must be a JSON object');
  assert.equal(checkCrewStoreJson('[]'), 'root must be a JSON object');
  assert.equal(checkCrewStoreJson('{bad'), 'invalid JSON');
  assert.equal(checkCrewStoreJson('{"a":"\0"}'), 'contains NUL byte');

  // IPv6 (full, compressed, link-local, loopback bracket, mapped) + IPv4 + email + local/win/UNC paths
  assert.equal(findSensitiveMatch('2001:0db8:85a3:0000:0000:8a2e:0370:7334')?.kind, 'ipv6');
  assert.equal(findSensitiveMatch('host 2001:db8::1 ready')?.kind, 'ipv6');
  assert.equal(findSensitiveMatch('fe80::1')?.kind, 'ipv6');
  assert.equal(findSensitiveMatch('fe80::1ff:fe23:4567:890a')?.kind, 'ipv6');
  assert.equal(findSensitiveMatch('addr [::1]')?.kind, 'ipv6');
  assert.equal(findSensitiveMatch('::ffff:a9fe:a9fe')?.kind, 'ipv6');
  assert.equal(findSensitiveMatch('fd00:ec2::254')?.kind, 'ipv6');
  assert.ok(['ipv4', 'ipv6'].includes(findSensitiveMatch('::ffff:192.0.2.1')?.kind));
  assert.equal(findSensitiveMatch('10.20.30.40')?.kind, 'ipv4');
  assert.equal(findSensitiveMatch('0x7f000001')?.kind, 'ipv4-obfuscated');
  assert.equal(findSensitiveMatch('alice@example.org')?.kind, 'email');
  assert.equal(findSensitiveMatch('/Users/alice/repo/a.js')?.kind, 'local-path');
  assert.equal(findSensitiveMatch('C:\\Users\\alice\\app.js')?.kind, 'win-path');
  assert.equal(findSensitiveMatch('\\\\fileserver\\share')?.kind, 'unc-path');
  assert.equal(findSensitiveMatch('http\u200B://evil.test')?.kind, 'url');
  assert.equal(findSensitiveMatch('https://\u0435xample.com/a')?.kind, 'url');

  // Must NOT false-positive on code symbols, hex SHA-256, or ISO timestamps
  assert.equal(checkCrewStoreJson({
    id: 'src/db/sql.js::runOrderSql',
    sha: 'a3f1c8d9e2b4567890abcdef1234567890abcdef1234567890abcdef12345678',
    ts: '2026-04-12T10:00:00Z',
  }), null);

  // redactEvidence covers all secret families and is idempotent
  const secretBlob = [
    '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----',
    'Authorization: Bearer superSecretToken12345',
    'Set-Cookie: session=abc123; HttpOnly',
    'X-API-Key: topsecretkey999',
    'jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk123456',
    'aws=AKIAIOSFODNN7REALKEY',
    'gh=ghp_1234567890abcdefghij1234567890abcdef',
    'ai=sk-ant-1234567890abcdefghij1234567890',
    'slack=xoxb-1234567890-abcdefghij',
    'npm=npm_1234567890abcdefghij1234567890',
    'gcp=AIzaSyA1234567890abcdefghij1234567890ab',
    'stripe=sk_live_1234567890abcdefghij123456',
    'password=mySuperPassword99',
    '{"secret": "jsonSecretVal99"}',
  ].join('\n');
  const red1 = redactEvidence(secretBlob);
  assert.equal(red1.hadSecrets, true);
  assert.ok(red1.text.includes('[REDACTED_PRIVATE_KEY]'));
  assert.ok(red1.text.includes('[REDACTED_AUTH]'));
  assert.ok(red1.text.includes('[REDACTED_COOKIE]'));
  assert.ok(red1.text.includes('[REDACTED_API_KEY]'));
  assert.ok(red1.text.includes('[REDACTED_JWT]'));
  assert.ok(red1.text.includes('[REDACTED_AWS_KEY]'));
  assert.ok(red1.text.includes('[REDACTED_GH_TOKEN]'));
  assert.ok(red1.text.includes('[REDACTED_SLACK_TOKEN]'));
  assert.ok(red1.text.includes('[REDACTED_NPM_TOKEN]'));
  assert.ok(red1.text.includes('[REDACTED_GOOGLE_KEY]'));
  assert.ok(red1.text.includes('[REDACTED_STRIPE_KEY]'));
  assert.ok(!red1.text.includes('mySuperPassword99'));
  assert.ok(!red1.text.includes('jsonSecretVal99'));
  const red2 = redactEvidence(red1.text);
  assert.equal(red2.text, red1.text, 'redaction must be idempotent');
  assert.equal(redactEvidence('plain safe message').hadSecrets, false);

  // Helpers: containsUuid, normalizeRepoRelPath, canonicalJsonStringify, escapeCsvCell, escapeHtml, sanitizeText
  assert.equal(containsUuid('id_550e8400-e29b-41d4-a716-446655440000'), true);
  assert.equal(containsUuid('no-uuid-here'), false);
  assert.equal(normalizeRepoRelPath('./src/a.js'), 'src/a.js');
  assert.equal(normalizeRepoRelPath('../escape.js'), '');
  assert.equal(normalizeRepoRelPath('file:///etc/passwd'), '');
  assert.equal(normalizeRepoRelPath('C:/win/path.js'), '');
  assert.equal(canonicalJsonStringify({ b: 1, a: [2, { d: 4, c: 3, u: undefined }] }), '{"a":[2,{"c":3,"d":4}],"b":1}');
  assert.equal(escapeCsvCell('=CMD("calc")'), '"\'=CMD(""calc"")"');
  assert.equal(escapeCsvCell('a,b'), '"a,b"');
  assert.equal(escapeHtml('<img src="x" onerror=\'1&2\'>'), '&lt;img src=&quot;x&quot; onerror=&#39;1&amp;2&#39;&gt;');
  assert.equal(sanitizeText('a\r\n\tb  c', 4), 'a b');
});

test('lib/fs-safe.js: atomic writes, 0o600 mode, symlink escapes, size caps, JSON depth, copyTreeSafe, and Windows helpers', (t) => {
  const root = mkTmpRepo(t, 'tinfoil-fs-');
  const outside = mkTmpRepo(t, 'tinfoil-fs-out-');
  fs.writeFileSync(path.join(outside, 'secret.txt'), 'outside-secret');

  // Atomic write + 0o600 enforcement + overwrite + Buffer content
  const privFile = path.join(root, 'sub', 'secret.json');
  writeAtomicNoFollow(privFile, JSON.stringify({ ok: true }), 'secret.json', 0o600, root);
  assert.equal(fs.statSync(privFile).mode & 0o777, 0o600, '0o600 mode enforced');
  writeAtomicNoFollow(privFile, Buffer.from('{"ok":true}\n'), 'secret.json', 0o600, root);
  assert.throws(() => writeAtomicNoFollow(privFile, 123, 'bad'), /Invalid content/);
  assert.throws(() => writeAtomicNoFollow('', 'x', 'empty'), /Invalid empty/);

  // appendNoFollow
  const logFile = path.join(root, 'logs', 'inbox.jsonl');
  appendNoFollow(logFile, '{"a":1}\n', 'inbox', 0o600, root);
  appendNoFollow(logFile, Buffer.from('{"b":2}\n'), 'inbox', 0o600, root);
  assert.equal(fs.readFileSync(logFile, 'utf8'), '{"a":1}\n{"b":2}\n');
  assert.throws(() => appendNoFollow(logFile, null, 'inbox'), /Invalid content/);

  // Symlink escape rejection across resolveContainedPath, writeAtomicNoFollow, appendNoFollow, readRegularFileBounded
  const symDir = path.join(root, 'symdir');
  fs.symlinkSync(outside, symDir);
  const symFile = path.join(root, 'symfile.txt');
  fs.symlinkSync(path.join(outside, 'secret.txt'), symFile);

  assert.throws(() => resolveContainedPath(root, '../escape.txt'), /Refusing out-of-root/);
  assert.throws(() => resolveContainedPath(root, path.join(outside, 'secret.txt')), /Refusing out-of-root/);
  assert.throws(() => resolveContainedPath(root, 'symdir/secret.txt'), /Refusing symlink/);
  assert.throws(() => writeAtomicNoFollow(symFile, 'x', 'sym', 0o600, root), /Refusing symlink/);
  assert.throws(() => appendNoFollow(symFile, 'x', 'sym', 0o600, root), /Refusing symlink/);
  assert.throws(() => readRegularFileBounded(symFile, 1024, 'sym', root), /Refusing symlink/);

  // Absolute path inside root (including macOS /var -> /private/var symlink alias) resolves cleanly
  const absInside = resolveContainedPath(root, privFile, 'privFile');
  assert.equal(absInside.relPosix, 'sub/secret.json');
  const rootItself = resolveContainedPath(root, root, 'root');
  assert.equal(rootItself.relPosix, '');

  // readRegularFileBounded size caps & non-regular rejection
  const exactFile = path.join(root, 'exact.txt');
  fs.writeFileSync(exactFile, '12345');
  assert.equal(readRegularFileBounded(exactFile, 5, 'exact', root), '12345');
  assert.throws(() => readRegularFileBounded(exactFile, 4, 'exact', root), /exceeds max size/);
  assert.throws(() => readRegularFileBounded(exactFile, -1, 'exact', root), /Invalid maxBytes/);
  assert.throws(() => readRegularFileBounded(path.join(root, 'sub'), 100, 'dir', root), /non-regular file/);

  // readJsonObjectBounded & assertJsonDepth
  assert.deepEqual(readJsonObjectBounded(privFile, 1024, 'secret.json', root), { ok: true });
  const arrJson = path.join(root, 'arr.json');
  fs.writeFileSync(arrJson, '[1,2,3]');
  assert.throws(() => readJsonObjectBounded(arrJson, 1024, 'arr', root), /Expected JSON object.*array/);
  const badJson = path.join(root, 'bad.json');
  fs.writeFileSync(badJson, '{bad');
  assert.throws(() => readJsonObjectBounded(badJson, 1024, 'bad', root), /Invalid JSON/);
  assert.throws(() => assertJsonDepth({ a: { b: { c: 1 } } }, 2), /JSON nesting depth exceeds maximum/);

  // assertNoSymlinksInTree & copyTreeSafe (full, items, filter, overwrite, and symlink/overlap rejections)
  const srcTree = path.join(root, 'src-tree');
  writeFiles(srcTree, { 'a.txt': 'hello', 'sub/b.txt': 'world', 'skip.tmp': 'ignored' });
  assert.ok(assertNoSymlinksInTree(srcTree));
  assert.equal(assertNoSymlinksInTree(path.join(root, 'missing-tree')), null);

  const dstTree = path.join(root, 'dst-tree');
  copyTreeSafe(srcTree, dstTree, { filter: (s) => !s.endsWith('.tmp'), stopDir: root });
  assert.equal(fs.readFileSync(path.join(dstTree, 'sub', 'b.txt'), 'utf8'), 'world');
  assert.equal(fs.existsSync(path.join(dstTree, 'skip.tmp')), false);

  // Overwrite existing dstTree with specific items
  copyTreeSafe(srcTree, dstTree, { items: ['a.txt'], stopDir: root });
  assert.equal(fs.readFileSync(path.join(dstTree, 'a.txt'), 'utf8'), 'hello');
  assert.equal(fs.existsSync(path.join(dstTree, 'sub')), false);

  // copyTreeSafe rejections: overlapping dest, out-of-root item, non-dir overwrite, symlink in source
  assert.throws(() => copyTreeSafe(srcTree, path.join(srcTree, 'nested')), /Refusing overlapping destination/);
  assert.throws(() => copyTreeSafe(srcTree, dstTree, { items: ['../secret.txt'] }), /Refusing out-of-root copy item/);
  assert.throws(() => copyTreeSafe(srcTree, exactFile), /Refusing to overwrite non-directory/);
  fs.symlinkSync(path.join(outside, 'secret.txt'), path.join(srcTree, 'badlink'));
  assert.throws(() => copyTreeSafe(srcTree, path.join(root, 'dst2')), /Refusing symlink/);

  // Windows & env helpers
  assert.deepEqual(filterWindowsPathext('.EXE;.JS;.BAT;.exe;.CMD'), ['.exe', '.bat', '.cmd']);
  assert.deepEqual(filterWindowsPathext('.VBS;.JS'), ['.exe', '.cmd', '.bat', '.com']);
  assert.deepEqual(filterWindowsPathext(''), ['.exe', '.cmd', '.bat', '.com']);
  assert.equal(assertSafeWindowsCmdArg('C:\\Program Files\\tool.js'), 'C:\\Program Files\\tool.js');
  assert.throws(() => assertSafeWindowsCmdArg('bad&calc'), /Unsafe Windows cmd\.exe/);
  assert.throws(() => assertSafeWindowsCmdArg('trailing\\'), /Unsafe Windows cmd\.exe/);
  assert.throws(() => assertSafeWindowsCmdArg(42), /expected string/);
  assert.match(formatWindowsCmdShim('C:\\app\\cli.js'), /node "C:\\app\\cli\.js" %\*/);
  assert.throws(() => formatWindowsCmdShim(' C:\\app\\cli.js'), /leading or trailing whitespace/);
  assert.throws(() => formatWindowsCmdShim('C:\\app\\`evil.js'), /control or shell-expansion/);
  assert.equal(getHomeDir({ HOME: '/custom/home' }), '/custom/home');
  assert.equal(getHomeDir({ USERPROFILE: 'C:\\Users\\demo' }), 'C:\\Users\\demo');
  assert.equal(resolveCrewConfigDir({ CREW_CONFIG_DIR: path.join(root, 'crew-cfg') }), path.join(root, 'crew-cfg'));
  assert.equal(resolveCrewConfigDir({ HOME: '/custom/home' }), path.join('/custom/home', '.config', 'crew'));
});

// ---------------------------------------------------------------------------
// 5. EdgeLord Red-Team Hardening Regression Tests (RT-06, RT-07, RT-10, RT-12, RT-13, RT-14)
// ---------------------------------------------------------------------------

test('RT-06: fault-tolerant URL decode, Unicode tag/variation/slash stripping, octal IP, extended paths, and >12 base64 tokens', () => {
  // Fault-tolerant safeUrlDecode: lone '%' must NOT abort decoding subsequent %XX runs
  assert.equal(findSensitiveMatch('100% safe http%3A%2F%2F169.254.169.254%2Flatest')?.kind, 'url');
  assert.equal(findSensitiveMatch('50% off %2FUsers%2Fbob%2Fsecret')?.kind, 'local-path');

  // Variation selectors, line/para sep, Hangul filler, Braille blank, Unicode Tags block, and fraction/division slashes
  assert.equal(findSensitiveMatch('http:\uFE0F\u2044\u2215evil.example.com')?.kind, 'url');
  assert.equal(findSensitiveMatch('https:\u3164\u2800//evil.example.com')?.kind, 'url');
  assert.equal(findSensitiveMatch('http\u{E0001}://evil.example.com')?.kind, 'url');
  assert.equal(findSensitiveMatch('alice\u2028@example.org')?.kind, 'email');

  // Compressed IPv6 (net.isIPv6) while preserving non-IP code tokens like a::b
  assert.equal(findSensitiveMatch('fd00:ec2::254')?.kind, 'ipv6');
  assert.equal(findSensitiveMatch('::ffff:a9fe:a9fe')?.kind, 'ipv6');
  assert.equal(findSensitiveMatch('a::b'), null, 'non-IP code token a::b must not false-positive');
  assert.equal(findSensitiveMatch('dead::beef'), null, 'non-IP alpha hex token must not false-positive');

  // 2-4 digit octal IP octets & extended local paths (/opt, /srv, /var, /mnt, /proc, /Library, /Applications)
  assert.equal(findSensitiveMatch('012.0.0.1')?.kind, 'ipv4-obfuscated');
  assert.equal(findSensitiveMatch('0177.0.0.1')?.kind, 'ipv4-obfuscated');
  assert.equal(findSensitiveMatch('/opt/app/config.yml')?.kind, 'local-path');
  assert.equal(findSensitiveMatch('/srv/data/db.sqlite')?.kind, 'local-path');
  assert.equal(findSensitiveMatch('/var/log/auth.log')?.kind, 'local-path');
  assert.equal(findSensitiveMatch('/mnt/backup/keys')?.kind, 'local-path');
  assert.equal(findSensitiveMatch('/proc/self/environ')?.kind, 'local-path');
  assert.equal(findSensitiveMatch('/Library/Keychains/login.keychain')?.kind, 'local-path');
  assert.equal(findSensitiveMatch('/Applications/Secret.app')?.kind, 'local-path');

  // > 12 benign base64 tokens before a 13th secret base64 URL must NOT hide the 13th token!
  const benign = Array.from({ length: 15 }, (_, i) => Buffer.from(`benign-placeholder-text-${i}`).toString('base64')).join(' ');
  const hiddenUrl = Buffer.from('https://169.254.169.254/latest/meta-data/').toString('base64');
  assert.match(checkCrewStoreJson({ blob: `${benign} ${hiddenUrl}` }), /contains sensitive url \(base64/);
});

test('RT-07: hardcoded secrets inside route strings are redacted before entering attack-surface.json', (t) => {
  const repo = mkTmpRepo(t, 'tinfoil-rt07-');
  writeFiles(repo, {
    'src/webhook.js': [
      'app.post("/hook/sk_live_1234567890abcdefghij123456/run", function handleHook(req, res) {',
      '  return exec(req.body.cmd);',
      '});',
    ].join('\n'),
  });

  const surface = buildAttackSurfaceGraph(repo);
  const serialized = JSON.stringify(surface);
  assert.ok(!serialized.includes('sk_live_1234567890abcdefghij123456'), 'raw Stripe key must not leak in attack-surface.json');
  assert.ok(serialized.includes('[REDACTED_STRIPE_KEY]'), 'route secret must be redacted');
  assert.equal(checkCrewStoreJson(surface), null, 'attack-surface.json must pass RT-GATE-01 check');
});

test('RT-10: reverifyFindings refuses to close open findings on empty run with zero scan/test evidence', () => {
  const prior = correlateFindings([
    { title: 'SQLi open', cwe: ['CWE-89'], severity: 'critical', verification: 'dast-confirmed', file: 'src/orders.js', tools: ['zap'] },
  ]).findings;

  // Empty run: touchedFiles provided, but NO freshFindings, NO verifiedFixedIds, NO hasEvidence:true -> MUST stay open!
  const emptyRun = reverifyFindings(prior, {
    freshFindings: [],
    verifiedFixedIds: [],
    touchedFiles: ['src/orders.js'],
  });
  assert.equal(emptyRun.findings[0].status, 'open', 'empty run without evidence must NOT falsely mark verified-fixed');
  assert.equal(emptyRun.transitions.length, 0);

  // Explicit clean rescan receipt (hasEvidence: true) DOES close the touched file
  const cleanReceipt = reverifyFindings(prior, {
    freshFindings: [],
    verifiedFixedIds: [],
    touchedFiles: ['src/orders.js'],
    hasEvidence: true,
  });
  assert.equal(cleanReceipt.findings[0].status, 'verified-fixed');
  assert.equal(cleanReceipt.transitions[0].reason, 'clean-targeted-rescan');
});

test('RT-12: dense mutually-calling sinkless clique terminates quickly under BFS expansion & state caps', (t) => {
  const repo = mkTmpRepo(t, 'tinfoil-rt12-');
  const names = Array.from({ length: 12 }, (_, i) => `fn_${i}`);
  const lines = [`app.get("/dense", function entry_fn(req, res) { ${names.map((n) => `${n}();`).join(' ')} });`];
  for (const n of names) {
    const calls = names.filter((o) => o !== n).map((o) => `${o}();`).join(' ');
    lines.push(`function ${n}() { ${calls} }`);
  }
  writeFiles(repo, { 'src/clique.js': lines.join('\n') });

  const t0 = Date.now();
  const surface = buildAttackSurfaceGraph(repo, { maxDepth: 12 });
  const elapsedMs = Date.now() - t0;
  assert.equal(surface.stats.attackPaths, 0);
  assert.ok(elapsedMs < 2000, `dense sinkless clique must finish fast, took ${elapsedMs}ms`);
});

test('RT-13 & RT-14: Mermaid strips %% directives and reachableByFile prevents Object.prototype collisions', () => {
  // RT-13: Mermaid %% directive / fence breakout neutralization
  const mmd = renderAttackGraphMermaid({
    attackPaths: [
      {
        entryMethod: 'GET',
        entryRoute: '/x %%{init:{"theme":"dark"}}%% ```end',
        entryFile: 'src/a.js',
        sinkFile: 'src/b.js',
        sink: 'proc',
        cwe: 'CWE-78',
        unguarded: true,
        guardsOnPath: [],
        chain: ['src/a.js::%%break'],
      },
    ],
  });
  assert.ok(!mmd.includes('%%'), 'Mermaid %% directives must be stripped');
  assert.ok(!mmd.includes('```'), 'Markdown code fences must be stripped');

  // RT-14: finding with file="toString" or "constructor" against plain {} reachableByFile must NOT collide with Object.prototype
  const correlated = correlateFindings([
    { title: 'Proto collision test', cwe: ['CWE-79'], severity: 'medium', verification: 'static-only', file: 'toString', tools: ['semgrep'] },
    { title: 'Constructor collision test', cwe: ['CWE-79'], severity: 'medium', verification: 'static-only', file: 'constructor', tools: ['semgrep'] },
  ], {
    attackSurface: { reachableByFile: {} },
  });
  for (const f of correlated.findings) {
    assert.equal(f.reachability.reachableFromEntry, false, `${f.location.file} must not match Object.prototype`);
    assert.equal(f.reachability.unreachableStatic, true);
  }
});
