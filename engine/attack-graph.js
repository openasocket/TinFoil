'use strict';
// Multi-Source Code-Flow & Attack-Surface Execution Graph Engine (engine/attack-graph.js).
//
// Opportunistically fuses EVERY available data source in the workspace:
//   1. rustygraphify-out/graph.json  (20-language tree-sitter AST/call graph, read-only)
//   2. .neckbeard.json               (external/internal boundaries, bridges, architecture flows)
//   3. .ai-audit/annotations.jsonl   (VIBES PRISM risk_score >= 0.60 file hotspots)
//   4. .edgelord.json                (open red-team breaches)
//   5. Built-in zero-dep multi-language code-flow fallback analyzer (JS/TS, Python, Go, Rust,
//      Java/Kotlin, Ruby, PHP, C#) that fills ALL gaps when some or none of the above exist!
//
// Security invariants:
//   - Strictly read-only on source code; symlink-rejected bounded reads inside canonical repo root.
//   - RT-GATE-01 path hygiene: strips absolute source_file prefixes from RustyGraphify graphs via
//     normalizeRepoRelPath() so zero local paths ever leak into security-audit/ or .tinfoil.json.
//   - Hard caps on files scanned, file size, BFS depth, and emitted paths (zero OOM / cycle hang).

const fs = require('fs');
const path = require('path');
const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  isPlainObject,
  readRegularFileBounded,
  resolveContainedPath,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const { normalizeRepoRelPath, sanitizeText } = require('../lib/censor');
const { readPeerContext } = require('../hooks/peer-bridge');

const MAX_GRAPH_JSON_BYTES = 24 * 1024 * 1024; // 24 MiB
const MAX_SOURCE_FILE_BYTES = 512 * 1024;      // 512 KiB per source file
const MAX_FILES_SCANNED = 600;
const MAX_DEPTH = 8;
const MAX_PATHS = 500;
const MAX_NODES = 8000;

const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'target', 'dist', 'build', 'out', 'coverage', '.next', '.nuxt',
  '.venv', 'venv', '__pycache__', 'vendor', '.security-audit', 'security-audit',
  'rustygraphify-out', '.maestro', '.sloptimize', '.ai-audit', '.cache',
]);

const CODE_EXTS = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.mts', '.cts',
  '.py', '.go', '.rs', '.java', '.kt', '.rb', '.php', '.cs',
]);

const TEST_FILE_RE = /(?:^|\/)(?:__tests__|tests?|spec|fixtures|mocks)\/|\.(?:test|spec)\.[a-z0-9]+$/i;

// ---------------------------------------------------------------------------
// Security Role Pattern Library (Entry Points, Guards, Privileged Sinks)
// ---------------------------------------------------------------------------

const ENTRY_PATTERNS = Object.freeze([
  // Express / Fastify / Hono / Koa / Sinatra HTTP routes
  { kind: 'http-in', re: /\b(?:app|router|server|fastify|hono|api)\s*\.\s*(get|post|put|patch|delete|all|use)\s*\(\s*['"`]([^'"`\r\n]{1,120})['"`]/gi },
  // Next.js / Web Standard route handlers
  { kind: 'http-in', re: /\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*\(/g },
  // Python FastAPI / Flask decorators
  { kind: 'http-in', re: /@(?:app|router|bp|blueprint)\s*\.\s*(get|post|put|patch|delete|route)\s*\(\s*['"]([^'"\r\n]{1,120})['"]/gi },
  // Go net/http / Gin / Echo / Fiber
  { kind: 'http-in', re: /\b(?:http\.HandleFunc|mux\.HandleFunc|r\.(?:GET|POST|PUT|PATCH|DELETE)|e\.(?:GET|POST|PUT|PATCH|DELETE))\s*\(\s*["`]([^"`\r\n]{1,120})["`]/g },
  // Rust Axum / Actix / Tauri commands
  { kind: 'http-in', re: /#\[\s*(?:get|post|put|patch|delete)\s*\(\s*"([^"\r\n]{1,120})"\s*\)\s*\]/gi },
  { kind: 'ipc-in', re: /#\[\s*tauri::command(?:\([^)]*\))?\s*\]/g },
  // Java Spring / JAX-RS
  { kind: 'http-in', re: /@(?:GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping|RequestMapping)\s*\(\s*(?:value\s*=\s*)?"([^"\r\n]{1,120})"/g },
  // Webhooks / CLI / GraphQL
  { kind: 'webhook-in', re: /\b(?:webhook|stripe-signature|x-hub-signature|svix-signature)\b/i },
  { kind: 'cli-in', re: /\b(?:process\.argv|argparse\.ArgumentParser|click\.command|clap::Parser|flag\.Parse)\b/ },
  { kind: 'graphql-in', re: /\b(?:Mutation|Query)\s*:\s*\{|\bresolve\s*\(\s*(?:parent|root|_)\s*,\s*args\b/ },
]);

const GUARD_PATTERNS = Object.freeze([
  { kind: 'auth', re: /\b(?:requireAuth|authenticate|verifyJwt|verifyToken|jwt\.verify|isAuthenticated|getSession|currentUser|authMiddleware|@login_required|Depends\([^)]*auth)\b/i },
  { kind: 'authz', re: /\b(?:authorize|checkPermission|hasRole|assertOwner|owner_id\s*=|user_id\s*=|tenant_id\s*=|canAccess|enforcePolicy|rbac)\b/i },
  { kind: 'validate', re: /\b(?:zod|z\.object|joi\.|yup\.|ajv|validateSchema|parseInt|Number\.isInteger|pydantic|BaseModel|validator\.|assertSafe|sanitize)\b/i },
  { kind: 'path-guard', re: /\b(?:realpathSync|realpath|resolveContainedPath|assertNoAncestorSymlinks|O_NOFOLLOW|lstatSync|isSymbolicLink)\b/ },
  { kind: 'rate-csrf', re: /\b(?:rateLimit|rateLimiter|csrf|csurf|helmet|cors\()\b/i },
]);

const SINK_PATTERNS = Object.freeze([
  { sink: 'sql', cwe: 'CWE-89', weight: 95, re: /\b(?:db\.query|pool\.query|client\.query|sequelize\.query|knex\.raw|\$queryRaw|execute\s*\([^)]*(?:SELECT|INSERT|UPDATE|DELETE)|cursor\.execute|prepare\s*\([^)]*\+|SELECT\s+.+\s+FROM\s+[^\n]*[\+${])/i },
  { sink: 'proc', cwe: 'CWE-78', weight: 95, re: /\b(?:child_process|exec\s*\(|execSync\s*\(|spawn\s*\(|spawnSync\s*\(|os\.system|subprocess\.(?:Popen|run|call)|Runtime\.getRuntime\(\)\.exec|Command::new|eval\s*\(|new\s+Function\s*\()/ },
  { sink: 'fs', cwe: 'CWE-22', weight: 80, re: /\b(?:fs\.(?:readFile|writeFile|appendFile|unlink|rm|rename|createReadStream|createWriteStream|open)(?:Sync)?|os\.Open|os\.ReadFile|os\.WriteFile|std::fs::(?:read|write|remove)|open\s*\([^)]*['"][rwa])/ },
  { sink: 'http-out', cwe: 'CWE-918', weight: 85, re: /\b(?:fetch\s*\(|axios(?:\.[a-z]+)?\s*\(|http\.request|https\.request|got\s*\(|requests\.(?:get|post|put|delete|request)|urllib\.request|reqwest::|http\.Get\s*\()/ },
  { sink: 'serde', cwe: 'CWE-502', weight: 85, re: /\b(?:pickle\.loads?|yaml\.load\s*\(|unserialize\s*\(|ObjectInputStream|Marshal\.load|DOMParser|xml2js|parseFromString)\b/ },
  { sink: 'dom', cwe: 'CWE-79', weight: 78, re: /(?:\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML|v-html|res\.send\s*\([^)]*<)/ },
  { sink: 'crypto', cwe: 'CWE-327', weight: 65, re: /\b(?:createHash\s*\(\s*['"](?:md5|sha1)['"]|createCipher\s*\(|Math\.random\s*\(|DES|RC4|ECB)\b/i },
  { sink: 'ai', cwe: 'CWE-94', weight: 75, re: /\b(?:openai\.|anthropic\.|chat\.completions\.create|messages\.create|generateContent|systemPrompt|promptTemplate)\b/ },
  { sink: 'env', cwe: 'CWE-798', weight: 60, re: /\b(?:process\.env\.[A-Z0-9_]*(?:SECRET|KEY|TOKEN|PASS)|os\.environ\[)/ },
]);

const RESERVED_CALL_NAMES = new Set([
  'if', 'for', 'while', 'switch', 'catch', 'return', 'new', 'typeof', 'delete', 'await',
  'throw', 'function', 'class', 'import', 'export', 'super', 'this', 'console', 'log',
  'error', 'warn', 'info', 'push', 'pop', 'map', 'filter', 'forEach', 'reduce', 'join',
  'split', 'trim', 'slice', 'replace', 'match', 'test', 'toString', 'valueOf', 'hasOwnProperty',
  'keys', 'values', 'entries', 'from', 'isArray', 'stringify', 'parse', 'resolve', 'reject',
  'len', 'str', 'int', 'float', 'bool', 'list', 'dict', 'set', 'range', 'print', 'append',
]);

// ---------------------------------------------------------------------------
// Path Normalization & Safe File Discovery
// ---------------------------------------------------------------------------

function toRepoRelPath(rawPath, canonRoot) {
  if (!rawPath || typeof rawPath !== 'string') return '';
  const trimmed = rawPath.trim();
  if (!trimmed) return '';
  if (path.isAbsolute(trimmed)) {
    const rel = path.relative(canonRoot, path.resolve(trimmed)).split(path.sep).join('/');
    if (rel.startsWith('..') || path.isAbsolute(rel)) return '';
    return normalizeRepoRelPath(rel);
  }
  return normalizeRepoRelPath(trimmed.replace(/\\/g, '/'));
}

function walkRepoSourceFiles(canonRoot, maxFiles = MAX_FILES_SCANNED) {
  const files = [];
  const stack = [canonRoot];

  while (stack.length > 0 && files.length < maxFiles) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1));
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (files.length >= maxFiles) break;
      const full = path.join(dir, ent.name);
      try {
        const st = fs.lstatSync(full);
        if (st.isSymbolicLink()) continue;
        if (st.isDirectory()) {
          if (SKIP_DIRS.has(ent.name)) continue;
          stack.push(full);
        } else if (st.isFile()) {
          const ext = path.extname(ent.name).toLowerCase();
          if (!CODE_EXTS.has(ext)) continue;
          const rel = toRepoRelPath(full, canonRoot);
          if (!rel || TEST_FILE_RE.test(rel)) continue;
          files.push(rel);
        }
      } catch { /* skip unreadable */ }
    }
  }
  return files;
}

// ---------------------------------------------------------------------------
// Lightweight Multi-Language Symbol, Import, Call, Entry, Guard & Sink Parser
// ---------------------------------------------------------------------------

function extractFunctions(content, ext) {
  const fns = [];
  const lines = content.split(/\r?\n/);
  const seen = new Set();

  const patterns = [];
  if (['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.mts', '.cts'].includes(ext)) {
    patterns.push(
      /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(/,
      /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>/,
      /^\s*(?:public|private|protected|static|async|\s)*([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*(?::\s*[^\{]+)?\{/
    );
  } else if (ext === '.py') {
    patterns.push(/^\s*(?:async\s+)?def\s+([A-Za-z_][\w]*)\s*\(/);
  } else if (ext === '.go') {
    patterns.push(/^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][\w]*)\s*\(/);
  } else if (ext === '.rs') {
    patterns.push(/^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][\w]*)\s*[<(]/);
  } else {
    patterns.push(/^\s*(?:public|private|protected|static|async|def|func|function)\s+(?:[A-Za-z0-9_<>\[\]]+\s+)?([A-Za-z_][\w]*)\s*\(/);
  }

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    for (const re of patterns) {
      const m = line.match(re);
      if (m && m[1] && !RESERVED_CALL_NAMES.has(m[1])) {
        const name = m[1];
        const key = `${name}:${i + 1}`;
        if (!seen.has(key)) {
          seen.add(key);
          fns.push({ name, line: i + 1 });
        }
        break;
      }
    }
  }
  return fns;
}

function resolveImportToRepoFile(rawSpec, fromRelFile, allFilesSet) {
  if (!rawSpec || !rawSpec.startsWith('.')) return '';
  const baseDir = path.posix.dirname(fromRelFile);
  const joined = path.posix.normalize(path.posix.join(baseDir, rawSpec));
  if (allFilesSet.has(joined)) return joined;
  for (const ext of ['.js', '.ts', '.mjs', '.cjs', '.jsx', '.tsx', '.py', '.go', '.rs']) {
    if (allFilesSet.has(joined + ext)) return joined + ext;
    if (allFilesSet.has(`${joined}/index${ext}`)) return `${joined}/index${ext}`;
  }
  return '';
}

function extractImports(content, relFile, allFilesSet) {
  const targets = new Set();
  const patterns = [
    /\brequire\s*\(\s*['"]([^'"\r\n]+)['"]\s*\)/g,
    /\bimport\s+(?:[^'"]+\s+from\s+)?['"]([^'"\r\n]+)['"]/g,
    /\bexport\s+[^'"]+\s+from\s+['"]([^'"\r\n]+)['"]/g,
    /^\s*from\s+(\.+[A-Za-z0-9_.]*)\s+import\b/gm,
  ];
  for (const re of patterns) {
    let m;
    while ((m = re.exec(content)) !== null) {
      let spec = m[1];
      if (spec.startsWith('.') && !spec.includes('/')) {
        // Python relative dotted import like `from .orders import ...`
        spec = './' + spec.replace(/^\.+/, '').replace(/\./g, '/');
      }
      const resolved = resolveImportToRepoFile(spec, relFile, allFilesSet);
      if (resolved && resolved !== relFile) targets.add(resolved);
    }
  }
  return [...targets];
}

function extractCallsFromSnippet(snippet) {
  const calls = new Set();
  const re = /\b([A-Za-z_$][\w$]{2,48})\s*\(/g;
  let m;
  while ((m = re.exec(snippet)) !== null) {
    const name = m[1];
    if (!RESERVED_CALL_NAMES.has(name)) calls.add(name);
  }
  return [...calls];
}

function analyzeFileSecuritySignals(content, relFile) {
  const entries = [];
  const guards = new Set();
  const sinks = [];
  const sinkSeen = new Set();

  for (const ep of ENTRY_PATTERNS) {
    const flags = ep.re.flags.includes('g') ? ep.re.flags : `${ep.re.flags}g`;
    const re = new RegExp(ep.re.source, flags);
    let m;
    while ((m = re.exec(content)) !== null) {
      const lineNum = content.slice(0, m.index).split(/\r?\n/).length;
      if (ep.kind === 'http-in') {
        const hasMethodAndRoute = m[2] !== undefined;
        const method = hasMethodAndRoute ? String(m[1]).toUpperCase() : (['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].includes(String(m[1]).toUpperCase()) ? String(m[1]).toUpperCase() : 'HTTP');
        const route = hasMethodAndRoute ? m[2] : (m[1] && m[1].startsWith('/') ? m[1] : `/${path.posix.basename(relFile, path.posix.extname(relFile))}`);
        entries.push({ kind: ep.kind, method, route: sanitizeText(route, 120), line: lineNum });
      } else {
        entries.push({ kind: ep.kind, method: ep.kind.toUpperCase(), route: `/${relFile}`, line: lineNum });
        break;
      }
    }
  }

  for (const gp of GUARD_PATTERNS) {
    if (gp.re.test(content)) guards.add(gp.kind);
  }

  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    for (const sp of SINK_PATTERNS) {
      if (sp.re.test(line)) {
        const key = `${sp.sink}:${i + 1}`;
        if (!sinkSeen.has(key)) {
          sinkSeen.add(key);
          sinks.push({ sink: sp.sink, cwe: sp.cwe, weight: sp.weight, line: i + 1 });
        }
      }
    }
  }

  return { entries, guards: [...guards].sort(), sinks };
}

// ---------------------------------------------------------------------------
// Data Source 1: RustyGraphify Optional Ingestion (read-only, RT-GATE-01 safe)
// ---------------------------------------------------------------------------

function loadRustyGraphify(canonRoot) {
  try {
    const info = resolveContainedPath(canonRoot, 'rustygraphify-out/graph.json', 'rustygraphify-out/graph.json');
    const st = assertNotSymlinkIfExists(info.absPath, 'rustygraphify-out/graph.json');
    if (!st || !st.isFile()) return null;
    const raw = readRegularFileBounded(info.absPath, MAX_GRAPH_JSON_BYTES, 'rustygraphify-out/graph.json', canonRoot);
    const doc = JSON.parse(raw);
    if (!isPlainObject(doc) || !Array.isArray(doc.nodes)) return null;

    const rawEdges = Array.isArray(doc.edges) ? doc.edges : (Array.isArray(doc.links) ? doc.links : []);
    const nodeByRawId = new Map();
    const nodes = [];

    for (const n of doc.nodes.slice(0, MAX_NODES)) {
      if (!isPlainObject(n) || typeof n.id !== 'string') continue;
      const relFile = toRepoRelPath(n.source_file || '', canonRoot) ||
        toRepoRelPath(n.id.replace(/^v\d+:/, '').split('::')[0], canonRoot);
      if (!relFile || TEST_FILE_RE.test(relFile)) continue;

      const isSymbol = n.id.includes('::');
      const symbolName = isSymbol
        ? sanitizeText(n.label || n.id.split('::').pop().split(':').pop(), 80)
        : '';
      const cleanId = isSymbol ? `${relFile}::${symbolName}` : relFile;
      const node = {
        id: cleanId,
        file: relFile,
        symbol: symbolName,
        kind: isSymbol ? 'function' : 'file',
        line: Number(n.line) || 0,
        source: 'rustygraphify',
      };
      nodeByRawId.set(n.id, node);
      nodes.push(node);
    }

    const edges = [];
    for (const e of rawEdges) {
      if (!isPlainObject(e)) continue;
      const src = nodeByRawId.get(e.source);
      const dst = nodeByRawId.get(e.target);
      if (!src || !dst || src.id === dst.id) continue;
      const rel = String(e.relation || 'calls').toLowerCase();
      if (!['calls', 'imports', 'contains', 'inherits', 'references', 'uses'].includes(rel)) continue;
      edges.push({ from: src.id, to: dst.id, relation: rel, source: 'rustygraphify' });
    }

    return { nodes, edges, nodeCount: nodes.length, edgeCount: edges.length };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Unified Multi-Source Attack-Surface Graph Builder
// ---------------------------------------------------------------------------

function buildAttackSurfaceGraph(repoRoot = process.cwd(), options = {}) {
  const canonRoot = fs.existsSync(repoRoot) ? fs.realpathSync(repoRoot) : path.resolve(repoRoot);
  const maxDepth = Math.min(Math.max(1, Number(options.maxDepth) || MAX_DEPTH), 16);
  const maxPaths = Math.min(Math.max(1, Number(options.maxPaths) || MAX_PATHS), 2000);

  const peer = readPeerContext(canonRoot);
  const rusty = options.skipRustyGraphify ? null : loadRustyGraphify(canonRoot);

  const dataSourcesUsed = [];
  const gapsFilled = [];
  if (rusty) dataSourcesUsed.push(`rustygraphify-out/graph.json (${rusty.nodeCount} nodes, ${rusty.edgeCount} edges)`);
  else gapsFilled.push('rustygraphify-out/graph.json absent -> built call/import graph via zero-dep multi-language fallback analyzer');

  if (peer.neckbeard) dataSourcesUsed.push('.neckbeard.json (boundaries & architecture flows)');
  else gapsFilled.push('.neckbeard.json absent -> inferred external ingress & internal sinks directly from source');

  if (peer.vibesRiskByFile && peer.vibesRiskByFile.size > 0) {
    dataSourcesUsed.push(`.ai-audit/annotations.jsonl (${peer.vibesRiskByFile.size} PRISM high-risk files)`);
  }
  if (peer.edgelord) dataSourcesUsed.push('.edgelord.json (open red-team breaches)');

  // Collect repo files (union of RustyGraphify files + workspace walk so gaps are always filled)
  const walkedFiles = walkRepoSourceFiles(canonRoot, options.maxFiles || MAX_FILES_SCANNED);
  const allFilesSet = new Set(walkedFiles);
  if (rusty) {
    for (const n of rusty.nodes) {
      if (n.file) allFilesSet.add(n.file);
    }
  }
  const allFiles = [...allFilesSet].sort();

  // Build unified node map & adjacency list
  const nodeMap = new Map();
  const adj = new Map(); // id -> Map<toId, relation>
  const symbolToNodeIds = new Map(); // symbolName -> Set<nodeId>

  const ensureNode = (id, props = {}) => {
    if (!nodeMap.has(id)) {
      nodeMap.set(id, {
        id,
        file: props.file || id.split('::')[0],
        symbol: props.symbol || '',
        kind: props.kind || (id.includes('::') ? 'function' : 'file'),
        line: props.line || 0,
        roles: new Set(),
        entries: [],
        guards: new Set(),
        sinks: [],
        prismRisk: 0,
        neckbeardBridge: false,
      });
    }
    const n = nodeMap.get(id);
    if (props.line && !n.line) n.line = props.line;
    if (n.symbol) {
      if (!symbolToNodeIds.has(n.symbol)) symbolToNodeIds.set(n.symbol, new Set());
      symbolToNodeIds.get(n.symbol).add(n.id);
    }
    return n;
  };

  const addEdge = (fromId, toId, relation = 'calls') => {
    if (!fromId || !toId || fromId === toId) return;
    if (!adj.has(fromId)) adj.set(fromId, new Map());
    if (!adj.get(fromId).has(toId)) {
      adj.get(fromId).set(toId, relation);
    }
  };

  // 1. Seed from RustyGraphify if available
  if (rusty) {
    for (const n of rusty.nodes) ensureNode(n.id, n);
    for (const e of rusty.edges) addEdge(e.from, e.to, e.relation);
  }

  // 2. Scan source files to fill missing nodes/edges AND enrich EVERY node with entry/guard/sink security semantics
  const fileContents = new Map();
  for (const relFile of allFiles) {
    let content = '';
    try {
      const info = resolveContainedPath(canonRoot, relFile, relFile);
      content = readRegularFileBounded(info.absPath, MAX_SOURCE_FILE_BYTES, relFile, canonRoot);
    } catch {
      continue;
    }
    fileContents.set(relFile, content);

    const fileNode = ensureNode(relFile, { file: relFile, kind: 'file' });
    const ext = path.extname(relFile).toLowerCase();
    const signals = analyzeFileSecuritySignals(content, relFile);

    for (const ep of signals.entries) {
      fileNode.entries.push(ep);
      fileNode.roles.add('ENTRY');
    }
    for (const g of signals.guards) {
      fileNode.guards.add(g);
      fileNode.roles.add('GUARD');
    }
    for (const sk of signals.sinks) {
      fileNode.sinks.push(sk);
      fileNode.roles.add('SINK');
    }

    // Extract functions and link file -> function (and map entry/guard/sink lines to enclosing function!)
    const fns = extractFunctions(content, ext);
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < fns.length; i += 1) {
      const fn = fns[i];
      const nextLine = i + 1 < fns.length ? fns[i + 1].line - 1 : lines.length;
      const fnBody = lines.slice(Math.max(0, fn.line - 1), nextLine).join('\n');
      const fnId = `${relFile}::${fn.name}`;
      const fnNode = ensureNode(fnId, { file: relFile, symbol: fn.name, kind: 'function', line: fn.line });
      addEdge(relFile, fnId, 'contains');

      // Tag function-level guards & sinks
      for (const gp of GUARD_PATTERNS) {
        if (gp.re.test(fnBody)) {
          fnNode.guards.add(gp.kind);
          fnNode.roles.add('GUARD');
        }
      }
      for (const sp of SINK_PATTERNS) {
        if (sp.re.test(fnBody)) {
          fnNode.sinks.push({ sink: sp.sink, cwe: sp.cwe, weight: sp.weight, line: fn.line });
          fnNode.roles.add('SINK');
        }
      }
      // Associate any route handler referencing this function name or declared right above it
      for (const ep of signals.entries) {
        if ((ep.line >= fn.line - 3 && ep.line <= nextLine) || new RegExp(`\\b${fn.name}\\b`).test(lines[ep.line - 1] || '')) {
          fnNode.entries.push(ep);
          fnNode.roles.add('ENTRY');
        }
      }
      fnNode._body = fnBody;
    }

    // Extract file-level import edges
    const imports = extractImports(content, relFile, allFilesSet);
    for (const impFile of imports) {
      ensureNode(impFile, { file: impFile, kind: 'file' });
      addEdge(relFile, impFile, 'imports');
    }
  }

  // 3. Connect function-to-function call edges (intra-file + across imported files)
  for (const node of nodeMap.values()) {
    if (node.kind !== 'function' || !node._body) continue;
    const importedFiles = new Set([node.file]);
    const fileAdj = adj.get(node.file);
    if (fileAdj) {
      for (const [toId, rel] of fileAdj.entries()) {
        if (rel === 'imports') importedFiles.add(toId);
      }
    }
    const calls = extractCallsFromSnippet(node._body);
    for (const callee of calls) {
      const candidates = symbolToNodeIds.get(callee);
      if (!candidates) continue;
      for (const targetId of candidates) {
        if (targetId === node.id) continue;
        const targetNode = nodeMap.get(targetId);
        // Prefer same file or explicitly imported file; allow unique repo-wide symbol fallback if <= 2 matches
        if (targetNode && (importedFiles.has(targetNode.file) || candidates.size <= 2)) {
          addEdge(node.id, targetId, 'calls');
        }
      }
    }
    delete node._body;
  }

  // 4. Overlay .neckbeard.json boundaries & bridges + VIBES PRISM scores
  const nbExtFiles = new Set();
  const nbIntFiles = new Set();
  if (peer.neckbeard && isPlainObject(peer.neckbeard.boundaries)) {
    const b = peer.neckbeard.boundaries;
    const collect = (obj, target) => {
      if (!obj || typeof obj !== 'object') return;
      for (const val of Object.values(obj)) {
        if (Array.isArray(val)) {
          for (const item of val) {
            const f = normalizeRepoRelPath(typeof item === 'string' ? item : (item && (item.file || item.path)));
            if (f) target.add(f);
          }
        } else if (isPlainObject(val)) {
          collect(val, target);
        }
      }
    };
    collect(b.external, nbExtFiles);
    collect(b.internal, nbIntFiles);
  }

  for (const node of nodeMap.values()) {
    if (nbExtFiles.has(node.file)) {
      node.roles.add('ENTRY');
      if (node.entries.length === 0 && node.kind === 'file') {
        node.entries.push({ kind: 'neckbeard-ext', method: 'EXT', route: `/${node.file}`, line: 1 });
      }
    }
    if (nbExtFiles.has(node.file) && nbIntFiles.has(node.file)) {
      node.neckbeardBridge = true;
    }
    if (peer.vibesRiskByFile instanceof Map && peer.vibesRiskByFile.has(node.file)) {
      node.prismRisk = peer.vibesRiskByFile.get(node.file);
    }
  }

  // 5. Bounded BFS/DFS from every ENTRY node to every reachable SINK node
  const entryNodes = [...nodeMap.values()].filter((n) => n.roles.has('ENTRY'));
  const paths = [];
  const pathDedup = new Set();

  for (const start of entryNodes) {
    if (paths.length >= maxPaths) break;

    const queue = [{
      nodeId: start.id,
      chain: [start.id],
      guards: new Set(start.guards),
    }];

    while (queue.length > 0 && paths.length < maxPaths) {
      const cur = queue.shift();
      const curNode = nodeMap.get(cur.nodeId);
      if (!curNode) continue;

      // Record attack path whenever current node hits a privileged sink
      if (curNode.sinks.length > 0) {
        for (const sk of curNode.sinks) {
          const dedupKey = `${start.id}=>${curNode.id}:${sk.sink}`;
          if (pathDedup.has(dedupKey)) continue;
          pathDedup.add(dedupKey);

          const guardsArr = [...cur.guards].sort();
          const hasAuthOrValidate = guardsArr.some((g) => g === 'auth' || g === 'authz' || g === 'validate' || g === 'path-guard');
          const unguarded = !hasAuthOrValidate;
          const entryInfo = start.entries[0] || { kind: 'ingress', method: 'HTTP', route: `/${start.file}`, line: start.line || 1 };
          const maxPrism = Math.max(...cur.chain.map((id) => (nodeMap.get(id) && nodeMap.get(id).prismRisk) || 0));
          const crossesBridge = cur.chain.some((id) => nodeMap.get(id) && nodeMap.get(id).neckbeardBridge);

          const riskScore = Math.min(
            100,
            Math.round(
              sk.weight * 0.65 +
              (unguarded ? 20 : 0) +
              (crossesBridge ? 10 : 0) +
              (maxPrism >= 0.6 ? 10 : 0)
            )
          );

          paths.push({
            id: `AP-${String(paths.length + 1).padStart(3, '0')}`,
            entryFile: start.file,
            entrySymbol: start.symbol || path.posix.basename(start.file),
            entryKind: entryInfo.kind,
            entryMethod: entryInfo.method,
            entryRoute: entryInfo.route,
            sinkFile: curNode.file,
            sinkSymbol: curNode.symbol || path.posix.basename(curNode.file),
            sink: sk.sink,
            cwe: sk.cwe,
            sinkLine: sk.line,
            hops: cur.chain.length - 1,
            chain: [...cur.chain],
            guardsOnPath: guardsArr,
            unguarded,
            crossesBridge,
            prismRisk: Math.round(maxPrism * 100) / 100,
            riskScore,
          });
          if (paths.length >= maxPaths) break;
        }
      }

      if (cur.chain.length > maxDepth) continue;
      const neighbors = adj.get(cur.nodeId);
      if (!neighbors) continue;
      for (const nextId of neighbors.keys()) {
        if (cur.chain.includes(nextId)) continue; // cycle-safe
        const nextNode = nodeMap.get(nextId);
        if (!nextNode) continue;
        const nextGuards = new Set(cur.guards);
        for (const g of nextNode.guards) nextGuards.add(g);
        queue.push({
          nodeId: nextId,
          chain: [...cur.chain, nextId],
          guards: nextGuards,
        });
      }
    }
  }

  // Deterministic sort: highest riskScore DESC, unguarded DESC, shortest hops ASC, id ASC
  paths.sort((a, b) => {
    if (b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
    if ((b.unguarded ? 1 : 0) !== (a.unguarded ? 1 : 0)) return (b.unguarded ? 1 : 0) - (a.unguarded ? 1 : 0);
    if (a.hops !== b.hops) return a.hops - b.hops;
    return a.entryFile < b.entryFile ? -1 : (a.entryFile > b.entryFile ? 1 : 0);
  });
  paths.forEach((p, idx) => { p.id = `AP-${String(idx + 1).padStart(3, '0')}`; });

  // Build prioritized DAST targets (grouped by entryRoute + entryMethod)
  const dastMap = new Map();
  for (const p of paths) {
    if (p.entryKind !== 'http-in' && p.entryKind !== 'webhook-in' && p.entryKind !== 'graphql-in') continue;
    const key = `${p.entryMethod} ${p.entryRoute}`;
    if (!dastMap.has(key)) {
      dastMap.set(key, {
        method: p.entryMethod,
        route: p.entryRoute,
        entryFile: p.entryFile,
        maxRiskScore: p.riskScore,
        unguarded: p.unguarded,
        sinks: [p.sink],
        cwes: [p.cwe],
        pathIds: [p.id],
      });
    } else {
      const d = dastMap.get(key);
      if (p.riskScore > d.maxRiskScore) d.maxRiskScore = p.riskScore;
      if (p.unguarded) d.unguarded = true;
      if (!d.sinks.includes(p.sink)) d.sinks.push(p.sink);
      if (!d.cwes.includes(p.cwe)) d.cwes.push(p.cwe);
      if (d.pathIds.length < 10) d.pathIds.push(p.id);
    }
  }
  const dastTargets = [...dastMap.values()].sort((a, b) => b.maxRiskScore - a.maxRiskScore);

  // Build quick file-level reachability index for engine/correlate.js
  const reachableByFile = {};
  for (const p of paths) {
    for (const nodeId of p.chain) {
      const f = nodeId.split('::')[0];
      const prev = reachableByFile[f];
      if (!prev || p.riskScore > prev.riskScore || (p.unguarded && !prev.unguarded)) {
        reachableByFile[f] = {
          reachableFromEntry: true,
          unguardedPath: p.unguarded,
          entryRoute: p.entryRoute,
          entryMethod: p.entryMethod,
          sink: p.sink,
          riskScore: p.riskScore,
          pathId: p.id,
          callChain: p.chain,
          guardsOnPath: p.guardsOnPath,
        };
      }
    }
  }

  return {
    schemaVersion: 1,
    dataSourcesUsed,
    gapsFilled,
    stats: {
      filesAnalyzed: fileContents.size,
      totalNodes: nodeMap.size,
      entryNodes: entryNodes.length,
      sinkNodes: [...nodeMap.values()].filter((n) => n.sinks.length > 0).length,
      guardNodes: [...nodeMap.values()].filter((n) => n.guards.size > 0).length,
      attackPaths: paths.length,
      unguardedPaths: paths.filter((p) => p.unguarded).length,
      dastTargets: dastTargets.length,
    },
    dastTargets,
    attackPaths: paths,
    reachableByFile,
  };
}

// ---------------------------------------------------------------------------
// Mermaid Attack-Graph Emitter & Disk Writer
// ---------------------------------------------------------------------------

function mermaidNodeId(raw, idxMap) {
  if (!idxMap.has(raw)) {
    const clean = String(raw).replace(/[^A-Za-z0-9_]/g, '_').replace(/^_+|_+$/g, '').slice(0, 24);
    idxMap.set(raw, `G_${idxMap.size + 1}_${clean || 'N'}`);
  }
  return idxMap.get(raw);
}

function renderAttackGraphMermaid(attackSurface, maxRenderedPaths = 15) {
  const paths = (attackSurface && Array.isArray(attackSurface.attackPaths))
    ? attackSurface.attackPaths.slice(0, maxRenderedPaths)
    : [];
  const lines = ['flowchart LR'];
  const idxMap = new Map();
  const declared = new Set();
  const edgeSet = new Set();

  if (paths.length === 0) {
    lines.push('  NONE["No entry-to-sink invocation chains detected"]');
    return lines.join('\n') + '\n';
  }

  const declare = (key, label, shape = 'rect') => {
    const id = mermaidNodeId(key, idxMap);
    if (declared.has(id)) return id;
    declared.add(id);
    const safe = sanitizeText(label, 52).replace(/"/g, "'");
    if (shape === 'entry') lines.push(`  ${id}(["ENTRY: ${safe}"])`);
    else if (shape === 'sink') lines.push(`  ${id}[["SINK: ${safe}"]]`);
    else lines.push(`  ${id}["${safe}"]`);
    return id;
  };

  for (const p of paths) {
    const chain = Array.isArray(p.chain) && p.chain.length > 0 ? p.chain : [p.entryFile, p.sinkFile];
    const entryNode = declare(`E:${p.entryMethod}:${p.entryRoute}`, `${p.entryMethod} ${p.entryRoute}`, 'entry');
    let prevId = entryNode;
    for (let i = 0; i < chain.length; i += 1) {
      const hop = chain[i];
      const isLast = i === chain.length - 1;
      const curId = declare(
        isLast ? `S:${hop}:${p.sink}` : `H:${hop}`,
        isLast ? `${hop} (${p.sink}/${p.cwe})` : hop,
        isLast ? 'sink' : 'rect'
      );
      const label = isLast ? (p.unguarded ? 'UNGUARDED' : `guarded:${p.guardsOnPath.join(',')}`) : 'calls';
      const edgeKey = `${prevId}->${curId}:${label}`;
      if (!edgeSet.has(edgeKey)) {
        edgeSet.add(edgeKey);
        lines.push(`  ${prevId} -->|${sanitizeText(label, 32)}| ${curId}`);
      }
      prevId = curId;
    }
  }

  return lines.join('\n') + '\n';
}

function writeAttackSurfaceArtifacts(repoRoot = process.cwd(), outDir = 'security-audit', options = {}) {
  const surface = buildAttackSurfaceGraph(repoRoot, options);
  const outInfo = resolveContainedPath(repoRoot, outDir, 'artifact output directory');
  const outRel = outInfo.relPosix || 'security-audit';

  const jsonTarget = resolveContainedPath(repoRoot, path.join(outRel, 'attack-surface.json'), 'attack-surface.json');
  const mmdTarget = resolveContainedPath(repoRoot, path.join(outRel, 'attack-graph.mmd'), 'attack-graph.mmd');

  writeAtomicNoFollow(jsonTarget.absPath, JSON.stringify(surface, null, 2) + '\n', 'attack-surface.json', 0o644, jsonTarget.root);
  writeAtomicNoFollow(mmdTarget.absPath, renderAttackGraphMermaid(surface), 'attack-graph.mmd', 0o644, mmdTarget.root);

  return {
    surface,
    jsonRel: jsonTarget.relPosix,
    mmdRel: mmdTarget.relPosix,
    jsonPath: jsonTarget.absPath,
    mmdPath: mmdTarget.absPath,
  };
}

module.exports = {
  MAX_GRAPH_JSON_BYTES,
  MAX_SOURCE_FILE_BYTES,
  MAX_FILES_SCANNED,
  MAX_DEPTH,
  MAX_PATHS,
  toRepoRelPath,
  loadRustyGraphify,
  analyzeFileSecuritySignals,
  buildAttackSurfaceGraph,
  renderAttackGraphMermaid,
  writeAttackSurfaceArtifacts,
};
