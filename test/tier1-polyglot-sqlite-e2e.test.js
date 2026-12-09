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
const { spawnSync } = require('child_process');

const {
  PYTHON_IMPORT_TO_PYPI,
  REACHABILITY_FACTORS,
  VEX_STATUS,
  buildPackageReachabilityIndex,
  resolvePackageReachability,
} = require('../engine/sbom-reach');
const { buildAttackSurfaceGraph } = require('../engine/attack-graph');
const {
  MAX_SUMMARY_BYTES,
  inspectDatasets,
  loadExploitIntel,
  queryDatasetSummary,
} = require('../engine/datasets');
const { correlateFindings } = require('../engine/correlate');
const { MAX_VERIFY_REPORT_BYTES } = require('../engine/emit/manifest');
const { MAX_DIFF_BYTES, GATE_FAIL_EXIT_CODE } = require('../engine/diff');
const { MAX_HANDOFF_BYTES } = require('../engine/emit/crew-handoff');
const { checkCrewStoreJson } = require('../lib/censor');

const CLI_PATH = path.resolve(__dirname, '..', 'engine', 'cli.js');
const HAS_NODE_SQLITE = (() => {
  try {
    const mod = require('node:sqlite');
    return Boolean(mod && typeof mod.DatabaseSync === 'function');
  } catch {
    return false;
  }
})();

// ---------------------------------------------------------------------------
// Hermetic Test Helpers
// ---------------------------------------------------------------------------

function mkTempDir(t, prefix = 'tinfoil-tier1-') {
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
    fs.writeFileSync(full, body, typeof body === 'string' ? 'utf8' : undefined);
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
    files.push({
      path: relPath,
      sha256: sha256Hex(content),
      ...(role ? { role } : {}),
    });
  }

  const pointer = {
    schemaVersion: 1,
    dataset: datasetId,
    version: extraPointer.version || '2026-12-07',
    updatedAt: extraPointer.updatedAt || '2026-12-07T00:00:00Z',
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

function createOsvSqliteBuffer(tempDir, rows) {
  const { DatabaseSync } = require('node:sqlite');
  const dbPath = path.join(tempDir, `osv-build-${crypto.randomBytes(4).toString('hex')}.sqlite`);
  const db = new DatabaseSync(dbPath);
  try {
    db.exec(`
      CREATE TABLE advisories (
        id TEXT PRIMARY KEY,
        aliases TEXT,
        summary TEXT,
        severity TEXT,
        package TEXT,
        ecosystem TEXT,
        cwes TEXT,
        cvss_score REAL,
        fixed_in TEXT
      );
    `);
    const insert = db.prepare(`
      INSERT INTO advisories (id, aliases, summary, severity, package, ecosystem, cwes, cvss_score, fixed_in)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const r of rows) {
      insert.run(
        r.id,
        r.aliases ?? '',
        r.summary ?? '',
        r.severity ?? '',
        r.package ?? '',
        r.ecosystem ?? '',
        r.cwes ?? '',
        r.cvss_score ?? null,
        r.fixed_in ?? ''
      );
    }
  } finally {
    db.close();
  }
  return fs.readFileSync(dbPath);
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
// 1. Tier 1: Polyglot & Monorepo SBOM Reachability (Go, Rust, Python, JS/TS)
// ---------------------------------------------------------------------------

test('Tier 1 sbom-reach: polyglot monorepo resolves go.mod/go.work, Cargo.toml workspaces, transitive local imports, and workspace sub-manifests', (t) => {
  const repo = mkTempDir(t, 'tinfoil-polyglot-mono-');
  const outsideDir = mkTempDir(t, 'tinfoil-polyglot-outside-');
  const outsideManifest = path.join(outsideDir, 'package.json');
  fs.writeFileSync(outsideManifest, JSON.stringify({ dependencies: { 'leaked-outside-dep': '1.0.0' } }), 'utf8');

  writeFiles(repo, {
    // --- JS/TS Workspace ---
    'package.json': JSON.stringify({
      name: 'polyglot-monorepo',
      private: true,
      workspaces: ['packages/*'],
      devDependencies: {
        'root-unused-dev': '1.0.0',
      },
    }, null, 2),
    'packages/api/package.json': JSON.stringify({
      name: '@acme/api',
      dependencies: {
        '@acme/shared': 'workspace:*',
        'express-guarded-lib': '2.0.0',
      },
    }, null, 2),
    'packages/shared/package.json': JSON.stringify({
      name: '@acme/shared',
      main: 'src/index.js',
      dependencies: {
        'transitive-js-vuln': '1.2.3',
        'unused-workspace-js': '0.1.0',
      },
    }, null, 2),
    'packages/api/src/routes.js': [
      "const shared = require('@acme/shared');",
      "const { formatOrder } = require('./helpers/format');",
      "app.post('/api/v1/checkout', (req, res) => res.json(formatOrder(shared.parseBody(req.body))));",
    ].join('\n'),
    'packages/api/src/helpers/format.js': [
      'function formatOrder(v) { return { ok: true, v }; }',
      'module.exports = { formatOrder };',
    ].join('\n'),
    'packages/api/src/admin.js': [
      "const guardedLib = require('express-guarded-lib');",
      "app.delete('/api/v1/admin/users', requireAuth, (req, res) => res.json(guardedLib.drop(req.params.id)));",
    ].join('\n'),
    'packages/shared/src/index.js': [
      "const { deepParse } = require('./deep');",
      'module.exports = { parseBody: (b) => deepParse(b) };',
    ].join('\n'),
    'packages/shared/src/deep.js': [
      "const vulnJs = require('transitive-js-vuln');",
      'module.exports = { deepParse: (raw) => vulnJs.deserialize(raw) };',
    ].join('\n'),

    // --- Go Workspace (go.work + 2 sub-module go.mod manifests) ---
    'go.work': [
      'go 1.23',
      'use (',
      '  ./services/go-api',
      '  ./services/go-shared',
      ')',
    ].join('\n'),
    'services/go-api/go.mod': [
      'module example.com/acme/go-api',
      'go 1.23',
      'require (',
      '  example.com/acme/go-shared v0.0.0',
      '  github.com/gin-gonic/gin v1.9.1',
      '  golang.org/x/crypto v0.17.0',
      '  github.com/unused/go-legacy v1.0.0',
      ')',
      'replace example.com/acme/go-shared => ../go-shared',
    ].join('\n'),
    'services/go-shared/go.mod': [
      'module example.com/acme/go-shared',
      'go 1.23',
      'require (',
      '  gopkg.in/yaml.v3 v3.0.1',
      '  github.com/aws/aws-sdk-go v1.50.0',
      ')',
    ].join('\n'),
    'services/go-api/main.go': [
      'package main',
      'import (',
      '  "github.com/gin-gonic/gin"',
      '  "example.com/acme/go-api/internal/handler"',
      ')',
      'func main() {',
      '  r := gin.Default()',
      '  r.GET("/api/go/orders", handler.GetOrders)',
      '}',
    ].join('\n'),
    'services/go-api/internal/handler/orders.go': [
      'package handler',
      'import (',
      '  "example.com/acme/go-shared/parser"',
      ')',
      'func GetOrders(ctx any) any { return parser.DecodeYAML(ctx) }',
    ].join('\n'),
    'services/go-api/internal/admin/admin.go': [
      'package admin',
      'import (',
      '  "net/http"',
      '  "golang.org/x/crypto/bcrypt"',
      ')',
      'func Register(mux *http.ServeMux) {',
      '  mux.HandleFunc("/api/go/admin", func(w http.ResponseWriter, r *http.Request) {',
      '    requireAuth(r)',
      '    bcrypt.GenerateFromPassword(nil, 10)',
      '  })',
      '}',
    ].join('\n'),
    'services/go-shared/parser/parse.go': [
      'package parser',
      'import "gopkg.in/yaml.v3"',
      'func DecodeYAML(in any) any { return yaml.Unmarshal(nil, in) }',
    ].join('\n'),
    'services/go-shared/worker/sync.go': [
      'package worker',
      'import "github.com/aws/aws-sdk-go/aws"',
      'func Sync() any { return aws.String("ok") }',
    ].join('\n'),

    // --- Rust Cargo Workspace (root Cargo.toml + member crates + renamed dep) ---
    'Cargo.toml': [
      '[workspace]',
      'members = ["crates/rust-api", "crates/rust-shared"]',
      '[workspace.dependencies]',
      'unused-workspace-crate = "0.4"',
    ].join('\n'),
    'crates/rust-api/Cargo.toml': [
      '[package]',
      'name = "rust-api"',
      'version = "0.1.0"',
      '[dependencies]',
      'actix-web = "4.5"',
      'sqlx = "0.7"',
      'rust-shared = { path = "../rust-shared" }',
      'unused-rust-dep = "0.1"',
    ].join('\n'),
    'crates/rust-shared/Cargo.toml': [
      '[package]',
      'name = "rust-shared"',
      'version = "0.1.0"',
      '[dependencies]',
      'my_yaml = { package = "serde-yaml", version = "0.9" }',
    ].join('\n'),
    'crates/rust-api/src/main.rs': [
      'mod handlers;',
      'use actix_web::get;',
      '#[get("/api/rust/items")]',
      'async fn list_items() { handlers::decode_item(); }',
    ].join('\n'),
    'crates/rust-api/src/handlers.rs': [
      'use rust_shared::decode;',
      'pub fn decode_item() { decode(); }',
    ].join('\n'),
    'crates/rust-api/src/admin.rs': [
      'use sqlx::query;',
      '#[post("/api/rust/admin")]',
      'async fn admin_run() { verifyJwt(); query("SELECT 1"); }',
    ].join('\n'),
    'crates/rust-shared/src/lib.rs': [
      'use my_yaml::from_str;',
      'pub fn decode() { let _ = from_str::<()>("a: 1"); }',
    ].join('\n'),

    // --- Python Workspace Sub-Manifests (requirements.txt + pyproject.toml + transitive imports) ---
    'services/py-api/requirements.txt': [
      'PyYAML==6.0.1',
      'Pillow==10.2.0',
      'unused-py-dep==0.9.0',
    ].join('\n'),
    'services/py-ml/pyproject.toml': [
      '[project]',
      'name = "py-ml"',
      'dependencies = [',
      '  "scikit_learn>=1.4",',
      '  "python_dotenv>=1.0",',
      ']',
    ].join('\n'),
    'services/py-api/app/routes.py': [
      'import helpers',
      '@app.post("/api/py/upload")',
      'def upload(body):',
      '    return helpers.process_upload(body)',
    ].join('\n'),
    'services/py-api/app/helpers.py': [
      'from .deep_parser import parse_doc',
      'def process_upload(body):',
      '    return parse_doc(body)',
    ].join('\n'),
    'services/py-api/app/deep_parser.py': [
      'import yaml',
      'from PIL import Image',
      'def parse_doc(body):',
      '    return yaml.safe_load(body), Image',
    ].join('\n'),
    'services/py-ml/src/infer.py': [
      'from sklearn.linear_model import LogisticRegression',
      'from dotenv import load_dotenv',
      'def run_model():',
      '    load_dotenv()',
      '    return LogisticRegression()',
    ].join('\n'),
  });

  // Add a symlinked sub-manifest pointing outside repo; must be safely skipped
  fs.mkdirSync(path.join(repo, 'packages', 'evil-link'), { recursive: true });
  fs.symlinkSync(outsideManifest, path.join(repo, 'packages', 'evil-link', 'package.json'));

  const attackSurface = buildAttackSurfaceGraph(repo);
  const pkgIndex = buildPackageReachabilityIndex(repo, attackSurface);

  // Symlinked workspace manifest rejected cleanly
  assert.ok(pkgIndex.stats.skippedSymlinks >= 1, 'symlinked workspace manifest must be skipped');
  assert.equal(pkgIndex.packages['leaked-outside-dep'], undefined);

  // All root and workspace sub-manifests were parsed
  for (const expectedManifest of [
    'package.json',
    'packages/api/package.json',
    'packages/shared/package.json',
    'go.work',
    'services/go-api/go.mod',
    'services/go-shared/go.mod',
    'Cargo.toml',
    'crates/rust-api/Cargo.toml',
    'crates/rust-shared/Cargo.toml',
    'services/py-api/requirements.txt',
    'services/py-ml/pyproject.toml',
  ]) {
    assert.ok(
      pkgIndex.stats.manifestsParsed.includes(expectedManifest),
      `expected manifestsParsed to include ${expectedManifest}, got: ${JSON.stringify(pkgIndex.stats.manifestsParsed)}`
    );
  }

  // --- JS/TS workspace assertions ---
  const jsTransitive = resolvePackageReachability(pkgIndex, 'transitive-js-vuln');
  assert.equal(jsTransitive.reachableFromEntry, true);
  assert.equal(jsTransitive.unguardedPath, true);
  assert.equal(jsTransitive.reachabilityFactor, REACHABILITY_FACTORS.unguardedEntry);
  assert.equal(jsTransitive.vexStatus, VEX_STATUS.affected);
  assert.equal(jsTransitive.entryRoute, '/api/v1/checkout');

  const jsGuarded = resolvePackageReachability(pkgIndex, 'express-guarded-lib');
  assert.equal(jsGuarded.reachableFromEntry, true);
  assert.equal(jsGuarded.unguardedPath, false);
  assert.equal(jsGuarded.reachabilityFactor, REACHABILITY_FACTORS.guardedEntry);
  assert.equal(jsGuarded.vexStatus, VEX_STATUS.affected);

  const jsUnusedWs = resolvePackageReachability(pkgIndex, 'unused-workspace-js');
  assert.equal(jsUnusedWs.reachabilityFactor, REACHABILITY_FACTORS.unusedOrDevOnly);
  assert.equal(jsUnusedWs.vexStatus, VEX_STATUS.notAffected);
  assert.equal(pkgIndex.packages['@acme/shared'], undefined, 'internal JS workspace package must not be classified as external');

  // --- Go workspace assertions ---
  const goGin = resolvePackageReachability(pkgIndex, 'github.com/gin-gonic/gin');
  assert.equal(goGin.reachableFromEntry, true);
  assert.equal(goGin.reachabilityFactor, REACHABILITY_FACTORS.unguardedEntry);
  assert.equal(goGin.entryRoute, '/api/go/orders');

  // Transitive Go import: services/go-api/main.go -> internal/handler/orders.go -> services/go-shared/parser/parse.go -> gopkg.in/yaml.v3
  const goYaml = resolvePackageReachability(pkgIndex, 'gopkg.in/yaml.v3');
  assert.equal(goYaml.reachableFromEntry, true);
  assert.equal(goYaml.unguardedPath, true);
  assert.equal(goYaml.reachabilityFactor, REACHABILITY_FACTORS.unguardedEntry);
  assert.equal(goYaml.vexStatus, VEX_STATUS.affected);
  assert.equal(goYaml.entryRoute, '/api/go/orders');

  const goCrypto = resolvePackageReachability(pkgIndex, 'golang.org/x/crypto');
  assert.equal(goCrypto.reachableFromEntry, true);
  assert.equal(goCrypto.unguardedPath, false);
  assert.equal(goCrypto.reachabilityFactor, REACHABILITY_FACTORS.guardedEntry);

  const goWorker = resolvePackageReachability(pkgIndex, 'github.com/aws/aws-sdk-go');
  assert.equal(goWorker.reachableFromEntry, false);
  assert.equal(goWorker.reachabilityFactor, REACHABILITY_FACTORS.nonEntryImport);
  assert.equal(goWorker.vexStatus, VEX_STATUS.underInvestigation);

  const goUnused = resolvePackageReachability(pkgIndex, 'github.com/unused/go-legacy');
  assert.equal(goUnused.reachabilityFactor, REACHABILITY_FACTORS.unusedOrDevOnly);
  assert.equal(goUnused.vexStatus, VEX_STATUS.notAffected);
  assert.equal(pkgIndex.packages['example.com/acme/go-shared'], undefined, 'internal Go workspace module must not be external');

  // --- Rust Cargo workspace assertions ---
  const rustActix = resolvePackageReachability(pkgIndex, 'actix-web');
  assert.equal(rustActix.reachableFromEntry, true);
  assert.equal(rustActix.unguardedPath, true);
  assert.equal(rustActix.reachabilityFactor, REACHABILITY_FACTORS.unguardedEntry);
  assert.equal(rustActix.entryRoute, '/api/rust/items');

  // Transitive Rust workspace + renamed dep: main.rs -> mod handlers -> use rust_shared -> my_yaml (= serde-yaml)
  const rustSerdeYaml = resolvePackageReachability(pkgIndex, 'serde-yaml');
  assert.equal(rustSerdeYaml.reachableFromEntry, true);
  assert.equal(rustSerdeYaml.unguardedPath, true);
  assert.equal(rustSerdeYaml.reachabilityFactor, REACHABILITY_FACTORS.unguardedEntry);
  assert.equal(rustSerdeYaml.vexStatus, VEX_STATUS.affected);
  assert.equal(rustSerdeYaml.entryRoute, '/api/rust/items');

  const rustSqlx = resolvePackageReachability(pkgIndex, 'sqlx');
  assert.equal(rustSqlx.reachableFromEntry, true);
  assert.equal(rustSqlx.unguardedPath, false);
  assert.equal(rustSqlx.reachabilityFactor, REACHABILITY_FACTORS.guardedEntry);

  const rustUnused = resolvePackageReachability(pkgIndex, 'unused-rust-dep');
  assert.equal(rustUnused.reachabilityFactor, REACHABILITY_FACTORS.unusedOrDevOnly);
  assert.equal(rustUnused.vexStatus, VEX_STATUS.notAffected);
  assert.equal(resolvePackageReachability(pkgIndex, 'unused-workspace-crate').reachabilityFactor, REACHABILITY_FACTORS.unusedOrDevOnly);
  assert.equal(pkgIndex.packages['rust-shared'], undefined, 'internal Rust workspace crate must not be external');
  assert.equal(pkgIndex.packages['rust_shared'], undefined, 'internal Rust workspace crate ident must not be external');

  // --- Python workspace & transitive local import assertions ---
  const pyYaml = resolvePackageReachability(pkgIndex, 'PyYAML');
  assert.equal(pyYaml.reachableFromEntry, true);
  assert.equal(pyYaml.unguardedPath, true);
  assert.equal(pyYaml.reachabilityFactor, REACHABILITY_FACTORS.unguardedEntry);
  assert.equal(pyYaml.entryRoute, '/api/py/upload');

  const pyPillow = resolvePackageReachability(pkgIndex, 'pillow');
  assert.equal(pyPillow.reachableFromEntry, true);
  assert.equal(pyPillow.reachabilityFactor, REACHABILITY_FACTORS.unguardedEntry);

  // Hyphen/underscore folded pyproject.toml deps resolved via Python import aliases
  const pySklearn = resolvePackageReachability(pkgIndex, 'scikit-learn');
  assert.equal(pySklearn.reachabilityFactor, REACHABILITY_FACTORS.nonEntryImport);
  assert.equal(resolvePackageReachability(pkgIndex, 'sklearn').reachabilityFactor, REACHABILITY_FACTORS.nonEntryImport);

  const pyDotenv = resolvePackageReachability(pkgIndex, 'python-dotenv');
  assert.equal(pyDotenv.reachabilityFactor, REACHABILITY_FACTORS.nonEntryImport);
  assert.equal(resolvePackageReachability(pkgIndex, 'dotenv').reachabilityFactor, REACHABILITY_FACTORS.nonEntryImport);

  const pyUnused = resolvePackageReachability(pkgIndex, 'unused-py-dep');
  assert.equal(pyUnused.reachabilityFactor, REACHABILITY_FACTORS.unusedOrDevOnly);
  assert.equal(pyUnused.vexStatus, VEX_STATUS.notAffected);
  assert.equal(pkgIndex.packages.helpers, undefined, 'local Python helper module must not be misclassified as external');
});

test('Tier 1 sbom-reach: every PYTHON_IMPORT_TO_PYPI alias resolves bidirectionally for both declared and SBOM-only packages', (t) => {
  const repo = mkTempDir(t, 'tinfoil-py-aliases-');
  const entries = Object.entries(PYTHON_IMPORT_TO_PYPI);
  assert.ok(entries.length >= 11, 'expected complete PYTHON_IMPORT_TO_PYPI mapping table');

  // Declare first half in requirements.txt (with mixed case & underscores), leave second half undeclared (SBOM-only)
  const splitIdx = Math.ceil(entries.length / 2);
  const reqLines = entries.slice(0, splitIdx).map(([, dist], i) =>
    i % 2 === 0 ? `${dist.replace(/-/g, '_')}==1.0.0` : `${dist.toUpperCase()}>=2.0`
  );
  const importLines = entries.map(([imp], i) =>
    i % 2 === 0 ? `import ${imp}` : `from ${imp} import something`
  );

  writeFiles(repo, {
    'requirements.txt': reqLines.join('\n') + '\n',
    'app/main.py': [
      ...importLines,
      '@app.get("/api/py/all")',
      'def handler():',
      '    return {"ok": True}',
    ].join('\n'),
  });

  const attackSurface = buildAttackSurfaceGraph(repo);
  const pkgIndex = buildPackageReachabilityIndex(repo, attackSurface);

  for (const [impName, pypiDist] of entries) {
    const byDist = resolvePackageReachability(pkgIndex, pypiDist);
    const byDistUnderscore = resolvePackageReachability(pkgIndex, pypiDist.replace(/-/g, '_'));
    const byImport = resolvePackageReachability(pkgIndex, impName);
    const byUpperImport = resolvePackageReachability(pkgIndex, impName.toUpperCase());

    assert.equal(byDist.reachableFromEntry, true, `PyPI dist ${pypiDist} must resolve reachable`);
    assert.equal(byDist.reachabilityFactor, REACHABILITY_FACTORS.unguardedEntry, `PyPI dist ${pypiDist} factor`);
    assert.equal(byDist.vexStatus, VEX_STATUS.affected, `PyPI dist ${pypiDist} VEX`);
    assert.equal(byDistUnderscore.reachabilityFactor, REACHABILITY_FACTORS.unguardedEntry, `underscore ${pypiDist} factor`);
    assert.equal(byImport.reachabilityFactor, REACHABILITY_FACTORS.unguardedEntry, `import ${impName} factor`);
    assert.equal(byUpperImport.reachabilityFactor, REACHABILITY_FACTORS.unguardedEntry, `upper import ${impName} factor`);
  }
});

// ---------------------------------------------------------------------------
// 2. Tier 1: Real osv-rustsec SQLite Query Path & Fail-Closed Corrupt Fallback
// ---------------------------------------------------------------------------

test('Tier 1 datasets: real osv-rustsec SQLite query path indexes advisories/aliases/packages offline and enriches correlateFindings', { skip: !HAS_NODE_SQLITE && 'node:sqlite requires Node >= 22.5' }, (t) => {
  const workDir = mkTempDir(t, 'tinfoil-sqlite-work-');
  const configDir = mkTempDir(t, 'tinfoil-sqlite-cfg-');

  const sqliteBuf = createOsvSqliteBuffer(workDir, [
    {
      id: 'GHSA-1111-2222-3333',
      aliases: 'CVE-2026-7101',
      summary: 'SQL injection via unsanitized query builder',
      severity: 'high',
      package: 'acme-orm',
      ecosystem: 'npm',
      cwes: 'CWE-89',
      cvss_score: 8.1,
      fixed_in: '3.2.1',
    },
    {
      id: 'RUSTSEC-2026-0777',
      aliases: '["CVE-2026-7202"]',
      summary: 'Heap overflow in frame decoder',
      severity: 'critical',
      package: 'frame-codec',
      ecosystem: 'crates.io',
      cwes: '["CWE-119","CWE-787"]',
      cvss_score: 9.4,
      fixed_in: '["1.8.4"]',
    },
    {
      id: 'PYSEC-2026-9001',
      aliases: 'CVE-2026-7303',
      summary: 'Unsafe YAML deserialization',
      severity: 'high',
      package: 'pyyaml',
      ecosystem: 'PyPI',
      cwes: 'CWE-502',
      cvss_score: 7.8,
      fixed_in: '6.0.2',
    },
  ]);

  const kevJson = JSON.stringify({
    vulnerabilities: [
      {
        cveID: 'CVE-2026-7202',
        vendorProject: 'FrameCorp',
        product: 'frame-codec',
        vulnerabilityName: 'FrameCodec Heap Overflow',
        dueDate: '2026-12-30',
        knownRansomwareCampaignUse: 'Known',
        cwes: ['CWE-119'],
      },
    ],
  });
  const epssCsv = [
    'cve,epss,percentile',
    'CVE-2026-7202,0.93500,0.99700',
    'CVE-2026-7101,0.42000,0.88000',
  ].join('\n') + '\n';

  writeDatasetBundle(configDir, 'cisa-kev-epss', {
    'kev.json': { content: kevJson, role: 'kev' },
    'epss.csv': { content: epssCsv, role: 'epss' },
  });
  writeDatasetBundle(configDir, 'osv-rustsec', {
    'osv-index.sqlite': { content: sqliteBuf },
  });

  const env = { CREW_CONFIG_DIR: configDir, CREW_ENCLAVE: '1' };

  const { status, intel, summary, pkgSummary, advSummary } = withNetworkBlocked(() => ({
    status: inspectDatasets(env),
    intel: loadExploitIntel(env),
    summary: queryDatasetSummary({ dataset: 'osv-rustsec', limit: 10, env }),
    pkgSummary: queryDatasetSummary({ pkg: 'frame-codec', env }),
    advSummary: queryDatasetSummary({ advisory: 'RUSTSEC-2026-0777', env }),
  }));

  assert.equal(status.ok, true);
  assert.equal(status.datasets['osv-rustsec'].status, 'verified');
  assert.equal(intel.sqliteIndexVerified, true);
  assert.equal(intel.counts.osvPackages, 3);
  assert.ok(intel.counts.osvIds >= 6, 'indexes primary IDs and CVE aliases from SQLite');

  const npmHit = intel.lookupCve('CVE-2026-7101');
  assert.ok(npmHit && npmHit.osv);
  assert.equal(npmHit.osv.id, 'GHSA-1111-2222-3333');
  assert.deepEqual(npmHit.osv.packages, ['acme-orm']);
  assert.deepEqual(npmHit.osv.fixedIn, ['3.2.1']);
  assert.equal(npmHit.osv.cvssScore, 8.1);

  const rustHit = intel.lookupAdvisory('RUSTSEC-2026-0777');
  assert.ok(rustHit);
  assert.deepEqual(rustHit.aliases, ['CVE-2026-7202']);
  assert.deepEqual(rustHit.cwes, ['CWE-119', 'CWE-787']);
  assert.deepEqual(rustHit.fixedIn, ['1.8.4']);
  assert.equal(rustHit.cvssScore, 9.4);

  assert.equal(summary.ok, true);
  assert.equal(summary.sqliteIndexVerified, true);
  assert.equal(summary.counts.advisories, 3);
  assert.ok(Buffer.byteLength(JSON.stringify(summary), 'utf8') <= MAX_SUMMARY_BYTES);
  assert.equal(pkgSummary.totalMatches, 1);
  assert.equal(pkgSummary.results[0].id, 'RUSTSEC-2026-0777');
  assert.equal(advSummary.totalMatches, 1);

  // Correlator resolves RUSTSEC-2026-0777 via SQLite -> CVE-2026-7202 -> KEV + EPSS!
  const correlated = correlateFindings([
    {
      title: 'RUSTSEC-2026-0777 in frame-codec',
      advisories: ['RUSTSEC-2026-0777'],
      packageName: 'frame-codec',
      cwe: ['CWE-119'],
      severity: 'critical',
      cvss: { version: '3.1', score: 9.4 },
      verification: 'sast-confirmed',
      location: { file: 'Cargo.lock', sink: 'supply' },
      tools: ['cargo-audit'],
    },
  ], { datasetIntel: intel });

  assert.equal(correlated.findings.length, 1);
  const f = correlated.findings[0];
  assert.equal(f.exploitPriority.osvMatched, true);
  assert.equal(f.exploitPriority.kev, true);
  assert.equal(f.exploitPriority.kevDueDate, '2026-12-30');
  assert.equal(f.exploitPriority.epss, 0.935);
});

test('Tier 1 datasets: invalid SQLite magic header, truncated header, and corrupt SQLite body all fail closed with DATASET_PARSE_ERROR', (t) => {
  // Case 1: Invalid SQLite magic header (matching SHA-256 in current.json)
  const cfgBadMagic = mkTempDir(t, 'tinfoil-sqlite-badmagic-');
  writeDatasetBundle(cfgBadMagic, 'osv-rustsec', {
    'corrupt.sqlite': { content: Buffer.from('NOT A SQLITE DATABASE AT ALL '.repeat(10), 'utf8') },
  });
  assert.throws(
    () => loadExploitIntel({ CREW_CONFIG_DIR: cfgBadMagic }),
    (err) => err && err.code === 'DATASET_PARSE_ERROR' && /Invalid SQLite header/i.test(err.message)
  );
  assert.throws(
    () => queryDatasetSummary({ dataset: 'osv-rustsec', env: { CREW_CONFIG_DIR: cfgBadMagic } }),
    (err) => err && err.code === 'DATASET_PARSE_ERROR'
  );

  // Case 2: Valid 16-byte magic prefix but truncated (< 100-byte SQLite header)
  const cfgTrunc = mkTempDir(t, 'tinfoil-sqlite-trunc-');
  writeDatasetBundle(cfgTrunc, 'osv-rustsec', {
    'truncated.sqlite3': { content: Buffer.from('SQLite format 3\0short', 'ascii') },
  });
  assert.throws(
    () => loadExploitIntel({ CREW_CONFIG_DIR: cfgTrunc }),
    (err) => err && err.code === 'DATASET_PARSE_ERROR'
  );

  // Case 3: Valid 100-byte SQLite header with valid page size, followed by corrupt/garbage B-tree bytes
  const cfgCorruptBody = mkTempDir(t, 'tinfoil-sqlite-corrupt-');
  const fakeDb = Buffer.alloc(4096, 0xff);
  Buffer.from('SQLite format 3\0', 'ascii').copy(fakeDb, 0);
  fakeDb.writeUInt16BE(4096, 16); // valid page size
  fakeDb[18] = 1; // legacy write version
  fakeDb[19] = 1; // legacy read version
  fakeDb[20] = 0; // reserved bytes
  fakeDb[21] = 64;
  fakeDb[22] = 32;
  fakeDb[23] = 32;
  writeDatasetBundle(cfgCorruptBody, 'osv-rustsec', {
    'malformed.db': { content: fakeDb },
  });
  if (HAS_NODE_SQLITE) {
    assert.throws(
      () => loadExploitIntel({ CREW_CONFIG_DIR: cfgCorruptBody }),
      (err) => err && err.code === 'DATASET_PARSE_ERROR' && /Corrupt or invalid SQLite/i.test(err.message)
    );
  } else {
    // Node < 22.5 lacks built-in node:sqlite, so parseOsvFile falls back to SQLite header verification only
    const fallbackIntel = loadExploitIntel({ CREW_CONFIG_DIR: cfgCorruptBody });
    assert.equal(fallbackIntel.sqliteIndexVerified, true);
  }
});

// ---------------------------------------------------------------------------
// 3. Tier 1: Full End-to-End Workflow (audit -> emit -> verify -> diff -> handoff)
// ---------------------------------------------------------------------------

test('Tier 1 E2E workflow: audit -> emit -> verify -> diff (JSON & SARIF) -> handoff succeeds end-to-end with strict censorship & manifest integrity', (t) => {
  const repo = mkTempDir(t, 'tinfoil-e2e-repo-');
  const cfgDir = mkTempDir(t, 'tinfoil-e2e-cfg-');
  const workDir = mkTempDir(t, 'tinfoil-e2e-work-');

  // Initialize a real git repo so auditCommit / auditTree stamps are real 40-char SHAs
  writeFiles(repo, {
    'package.json': JSON.stringify({
      name: 'e2e-shop-api',
      dependencies: {
        'acme-sql-driver': '1.0.0',
        'unused-dev-helper': '2.0.0',
      },
    }, null, 2),
    'src/routes/orders.js': [
      "const driver = require('acme-sql-driver');",
      "const { runOrderQuery } = require('../db/orders');",
      "app.post('/api/orders', (req, res) => res.json(runOrderQuery(driver.format(req.body.id))));",
    ].join('\n'),
    'src/db/orders.js': [
      'function runOrderQuery(id) {',
      '  return db.query("SELECT * FROM orders WHERE id = " + id);',
      '}',
      'module.exports = { runOrderQuery };',
    ].join('\n'),
    'src/routes/payments.js': [
      "const { execSync } = require('child_process');",
      "app.post('/api/payments/export', (req, res) => res.send(execSync('export ' + req.body.fmt)));",
    ].join('\n'),
    '.neckbeard.json': JSON.stringify({
      boundaries: {
        external: { http: ['src/routes/orders.js', 'src/routes/payments.js'] },
        internal: { sql: ['src/routes/orders.js', 'src/db/orders.js'], proc: ['src/routes/payments.js'] },
      },
    }, null, 2),
  });

  spawnSync('git', ['init', '-q'], { cwd: repo });
  spawnSync('git', ['config', 'user.email', 'test@example.invalid'], { cwd: repo });
  spawnSync('git', ['config', 'user.name', 'TinFoil Test'], { cwd: repo });
  spawnSync('git', ['add', '.'], { cwd: repo });
  spawnSync('git', ['commit', '-q', '-m', 'init e2e fixture'], { cwd: repo });

  // Offline verified datasets (KEV + EPSS + OSV SQLite on Node >= 22.5, NDJSON fallback on Node 18/20)
  const osvBundleFiles = HAS_NODE_SQLITE
    ? {
      'osv.sqlite': {
        content: createOsvSqliteBuffer(workDir, [
          {
            id: 'GHSA-e2e1-e2e2-e2e3',
            aliases: 'CVE-2026-5001',
            summary: 'SQL driver injection',
            severity: 'high',
            package: 'acme-sql-driver',
            ecosystem: 'npm',
            cwes: 'CWE-89',
            cvss_score: 7.9,
            fixed_in: '1.0.5',
          },
        ]),
      },
    }
    : {
      'osv.ndjson': {
        content: JSON.stringify({
          id: 'GHSA-e2e1-e2e2-e2e3',
          aliases: ['CVE-2026-5001'],
          summary: 'SQL driver injection',
          severity: 'high',
          package: 'acme-sql-driver',
          ecosystem: 'npm',
          cwes: ['CWE-89'],
          cvssScore: 7.9,
          affected: [{
            package: { name: 'acme-sql-driver', ecosystem: 'npm' },
            ranges: [{ events: [{ fixed: '1.0.5' }] }],
          }],
        }) + '\n',
      },
    };
  writeDatasetBundle(cfgDir, 'cisa-kev-epss', {
    'kev.json': {
      content: JSON.stringify({
        vulnerabilities: [
          {
            cveID: 'CVE-2026-5001',
            vendorProject: 'Acme',
            product: 'acme-sql-driver',
            vulnerabilityName: 'Acme SQL Driver Injection',
            dueDate: '2026-12-25',
            cwes: ['CWE-89'],
          },
          {
            cveID: 'CVE-2026-5002',
            vendorProject: 'Acme',
            product: 'PaymentExporter',
            vulnerabilityName: 'Payment Exporter Command Injection',
            dueDate: '2026-12-18',
            knownRansomwareCampaignUse: 'Known',
            cwes: ['CWE-78'],
          },
        ],
      }),
      role: 'kev',
    },
    'epss.csv': {
      content: [
        'cve,epss,percentile',
        'CVE-2026-5001,0.86000,0.98500',
        'CVE-2026-5002,0.96200,0.99900',
        'CVE-2026-5099,0.01200,0.18000',
      ].join('\n') + '\n',
      role: 'epss',
    },
  });
  writeDatasetBundle(cfgDir, 'osv-rustsec', osvBundleFiles);

  // Base scanner inputs (1 SQLi finding + 1 unused SBOM CVE)
  const baseSarifInput = path.join(workDir, 'base-semgrep.sarif');
  fs.writeFileSync(baseSarifInput, JSON.stringify({
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'semgrep',
          rules: [{ id: 'js.sqli', properties: { tags: ['CWE-89'], 'security-severity': '7.5' } }],
        },
      },
      results: [{
        ruleId: 'js.sqli',
        level: 'error',
        message: { text: 'SQL injection in runOrderQuery (CVE-2026-5001)' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/db/orders.js' }, region: { startLine: 2 } } }],
      }],
    }],
  }, null, 2));

  const baseSbomInput = path.join(workDir, 'base-sbom.json');
  fs.writeFileSync(baseSbomInput, JSON.stringify({
    bomFormat: 'CycloneDX',
    components: [
      { 'bom-ref': 'ref-unused', name: 'unused-dev-helper', version: '2.0.0', purl: 'pkg:npm/unused-dev-helper@2.0.0' },
    ],
    vulnerabilities: [
      {
        id: 'CVE-2026-5099',
        description: 'Unused dev helper prototype issue',
        cwes: [1321],
        ratings: [{ severity: 'high', score: 8.8 }],
        affects: [{ ref: 'ref-unused' }],
      },
    ],
  }, null, 2));

  // Head scanner inputs: resolves unused SBOM CVE, keeps orders SQLi, introduces NEW P0 KEV bridge command injection!
  const headSarifInput = path.join(workDir, 'head-semgrep.sarif');
  fs.writeFileSync(headSarifInput, JSON.stringify({
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'semgrep',
          rules: [
            { id: 'js.sqli', properties: { tags: ['CWE-89'], 'security-severity': '7.5' } },
            { id: 'js.cmdi', properties: { tags: ['CWE-78'], 'security-severity': '9.8' } },
          ],
        },
      },
      results: [
        {
          ruleId: 'js.sqli',
          level: 'error',
          message: { text: 'SQL injection in runOrderQuery (CVE-2026-5001)' },
          locations: [{ physicalLocation: { artifactLocation: { uri: 'src/db/orders.js' }, region: { startLine: 2 } } }],
        },
        {
          ruleId: 'js.cmdi',
          level: 'error',
          message: { text: 'Command injection in payment export bridge (CVE-2026-5002)' },
          locations: [{ physicalLocation: { artifactLocation: { uri: 'src/routes/payments.js' }, region: { startLine: 2 } } }],
        },
      ],
    }],
  }, null, 2));

  const env = { CREW_CONFIG_DIR: cfgDir, CREW_ENCLAVE: '1' };

  // STEP 1: Base audit -> emit
  const baseAudit = runCliSubprocess([
    'audit', '--repo', repo,
    '--in', baseSarifInput,
    '--in', baseSbomInput,
    '--out', 'security-audit-base',
    '--enclave', '--skip-rustygraphify', '--json',
  ], { cwd: repo, env });
  assert.equal(baseAudit.status, 0, `base audit failed: ${baseAudit.stderr}\n${baseAudit.stdout}`);
  const baseAuditDoc = JSON.parse(baseAudit.stdout);
  assert.equal(baseAuditDoc.enclave, true);
  assert.match(baseAuditDoc.manifestSha256, /^[a-f0-9]{64}$/);
  assert.ok(fs.existsSync(path.join(repo, 'security-audit-base', 'findings.sarif')));
  assert.ok(fs.existsSync(path.join(repo, 'security-audit-base', 'findings.json')));
  assert.ok(fs.existsSync(path.join(repo, 'security-audit-base', 'crew-handoff.json')));
  assert.ok(fs.existsSync(path.join(repo, 'security-audit-base', 'audit-manifest.json')));

  // STEP 2: Verify base bundle cleanly, then check 1-byte tamper detection & restore
  const baseVerify = runCliSubprocess(['verify', '--repo', repo, '--out', 'security-audit-base', '--json'], { cwd: repo, env });
  assert.equal(baseVerify.status, 0, `base verify failed: ${baseVerify.stderr}\n${baseVerify.stdout}`);
  assert.ok(Buffer.byteLength(baseVerify.stdout, 'utf8') <= MAX_VERIFY_REPORT_BYTES);
  const baseVerifyDoc = JSON.parse(baseVerify.stdout);
  assert.equal(baseVerifyDoc.ok, true);
  assert.equal(baseVerifyDoc.verifiedCount, baseVerifyDoc.totalArtifacts);
  assert.equal(checkCrewStoreJson(baseVerifyDoc), null);

  const baseManifest = JSON.parse(fs.readFileSync(path.join(repo, 'security-audit-base', 'audit-manifest.json'), 'utf8'));
  assert.ok(baseManifest.datasetProvenance['cisa-kev-epss'], 'audit-manifest records cisa-kev-epss provenance');
  assert.ok(baseManifest.datasetProvenance['osv-rustsec'], 'audit-manifest records osv-rustsec SQLite provenance');

  // 1-byte tamper on base findings.sarif must fail verify closed (exit 2), then restore cleanly
  const baseSarifAbs = path.join(repo, 'security-audit-base', 'findings.sarif');
  const origBaseSarif = fs.readFileSync(baseSarifAbs);
  const tamperedBaseSarif = Buffer.from(origBaseSarif);
  tamperedBaseSarif[tamperedBaseSarif.length - 1] = tamperedBaseSarif[tamperedBaseSarif.length - 1] === 0x0a ? 0x20 : 0x0a;
  fs.writeFileSync(baseSarifAbs, tamperedBaseSarif);
  const baseTamperVerify = runCliSubprocess(['verify', '--repo', repo, '--out', 'security-audit-base', '--json'], { cwd: repo, env });
  assert.equal(baseTamperVerify.status, 2, 'tampered base bundle must fail verify with exit 2');
  assert.equal(JSON.parse(baseTamperVerify.stdout).ok, false);
  fs.writeFileSync(baseSarifAbs, origBaseSarif);

  // STEP 3: Head audit -> emit -> verify
  const headAudit = runCliSubprocess([
    'audit', '--repo', repo,
    '--in', headSarifInput,
    '--out', 'security-audit-head',
    '--enclave', '--skip-rustygraphify', '--json',
  ], { cwd: repo, env });
  assert.equal(headAudit.status, 0, `head audit failed: ${headAudit.stderr}\n${headAudit.stdout}`);

  const headVerify = runCliSubprocess(['verify', '--repo', repo, '--out', 'security-audit-head', '--json'], { cwd: repo, env });
  assert.equal(headVerify.status, 0, `head verify failed: ${headVerify.stderr}\n${headVerify.stdout}`);
  assert.equal(JSON.parse(headVerify.stdout).ok, true);

  // STEP 4a: Diff JSON snapshots (--fail-on kev -> exit 3)
  const diffJsonRes = runCliSubprocess([
    'diff', '--repo', repo,
    '--base', 'security-audit-base/findings.json',
    '--head', 'security-audit-head/findings.json',
    '--fail-on', 'kev', '--json',
  ], { cwd: repo, env });
  assert.equal(diffJsonRes.status, GATE_FAIL_EXIT_CODE, `diff JSON expected exit 3, got ${diffJsonRes.status}: ${diffJsonRes.stderr}`);
  assert.ok(Buffer.byteLength(diffJsonRes.stdout, 'utf8') <= MAX_DIFF_BYTES);
  const diffJsonDoc = JSON.parse(diffJsonRes.stdout);
  assert.equal(diffJsonDoc.gateVerdict, 'fail');
  assert.equal(diffJsonDoc.counts.new, 1);
  assert.equal(diffJsonDoc.counts.resolved, 1);
  assert.equal(diffJsonDoc.counts.unchanged, 1);
  assert.equal(diffJsonDoc.counts.kevRegressions, 1);
  assert.equal(diffJsonDoc.counts.bridgeRegressions, 1);
  assert.equal(diffJsonDoc.kevRegressions[0].file, 'src/routes/payments.js');
  assert.equal(checkCrewStoreJson(diffJsonDoc), null);

  // STEP 4b: Diff emitted SARIF 2.1.0 snapshots (--fail-on kev -> exit 3, lossless KEV + bridge parity!)
  const diffSarifRes = runCliSubprocess([
    'diff', '--repo', repo,
    '--base', 'security-audit-base/findings.sarif',
    '--head', 'security-audit-head/findings.sarif',
    '--fail-on', 'kev', '--json',
  ], { cwd: repo, env });
  assert.equal(diffSarifRes.status, GATE_FAIL_EXIT_CODE, `diff SARIF expected exit 3, got ${diffSarifRes.status}: ${diffSarifRes.stderr}`);
  assert.ok(Buffer.byteLength(diffSarifRes.stdout, 'utf8') <= MAX_DIFF_BYTES);
  const diffSarifDoc = JSON.parse(diffSarifRes.stdout);
  assert.equal(diffSarifDoc.gateVerdict, 'fail');
  assert.equal(diffSarifDoc.counts.new, 1);
  assert.equal(diffSarifDoc.counts.resolved, 1);
  assert.equal(diffSarifDoc.counts.unchanged, 1);
  assert.equal(diffSarifDoc.counts.kevRegressions, 1);
  assert.equal(diffSarifDoc.counts.bridgeRegressions, 1);
  assert.equal(checkCrewStoreJson(diffSarifDoc), null);

  // STEP 5: Handoff briefs from BOTH findings.json and emitted findings.sarif
  const handoffAll = runCliSubprocess([
    'handoff', '--repo', repo,
    '--out', 'security-audit-head',
    '--target', 'all', '--json',
  ], { cwd: repo, env });
  assert.equal(handoffAll.status, 0, `handoff all failed: ${handoffAll.stderr}`);
  assert.ok(Buffer.byteLength(handoffAll.stdout, 'utf8') <= MAX_HANDOFF_BYTES);
  const handoffAllDoc = JSON.parse(handoffAll.stdout);
  assert.equal(handoffAllDoc.totalOpen, 2);
  assert.equal(handoffAllDoc.edgelordTargets[0].kev, true);
  assert.equal(handoffAllDoc.edgelordTargets[0].route, '/api/payments/export');
  assert.equal(handoffAllDoc.neckbeardTargets[0].file, 'src/routes/payments.js');
  assert.equal(handoffAllDoc.neckbeardTargets[0].isBridge, true);
  assert.equal(checkCrewStoreJson(handoffAllDoc), null);

  const handoffFromSarif = runCliSubprocess([
    'handoff', '--repo', repo,
    '--in', 'security-audit-head/findings.sarif',
    '--target', 'edgelord', '--json',
  ], { cwd: repo, env });
  assert.equal(handoffFromSarif.status, 0, `handoff from SARIF failed: ${handoffFromSarif.stderr}`);
  assert.ok(Buffer.byteLength(handoffFromSarif.stdout, 'utf8') <= MAX_HANDOFF_BYTES);
  const handoffSarifDoc = JSON.parse(handoffFromSarif.stdout);
  assert.equal(handoffSarifDoc.edgelordTargets[0].kev, true);
  assert.equal(handoffSarifDoc.neckbeardTargets.length, 0);
  assert.equal(checkCrewStoreJson(handoffSarifDoc), null);
});
