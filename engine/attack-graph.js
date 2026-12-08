'use strict';
// Multi-Source Code-Flow & Attack-Surface Execution Graph Engine (engine/attack-graph.js).
//
// Opportunistically fuses EVERY available data source in the workspace:
//   1. .crew/graph.json              (crew-graph 25-language code graph, read-only;
//      with read-only legacy fallbacks .propellerhead-graph/graph.json -> rustygraphify-out/graph.json)
//   2. .neckbeard.json               (external/internal boundaries, bridges, architecture flows)
//   3. .ai-audit/annotations.jsonl   (VIBES PRISM risk_score >= 0.60 file hotspots)
//   4. .edgelord.json                (open red-team breaches)
//   5. Built-in zero-dep multi-language code-flow fallback analyzer (JS/TS, Python, Go, Rust,
//      Java/Kotlin, Ruby, PHP, C#) that fills ALL gaps when some or none of the above exist!
//
// Security invariants:
//   - Strictly read-only on source code; symlink-rejected bounded reads inside canonical repo root.
//   - RT-GATE-01 path hygiene: strips absolute file/source_file prefixes from code-graph files via
//     normalizeRepoRelPath() so zero local paths ever leak into security-audit/ or .tinfoil.json.
//   - Hard caps on files scanned, file size, BFS depth, and emitted paths (zero OOM / cycle hang).

const fs = require('fs');
const path = require('path');
const {
  assertJsonDepth,
  assertNotSymlinkIfExists,
  dirIdentityKey,
  isPlainObject,
  readRegularFileBounded,
  resolveContainedPath,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const { normalizeRepoRelPath, redactEvidence, sanitizeText } = require('../lib/censor');
const { readPeerContext } = require('../hooks/peer-bridge');

const MAX_GRAPH_JSON_BYTES = 24 * 1024 * 1024; // 24 MiB
const MAX_SOURCE_FILE_BYTES = 512 * 1024;      // 512 KiB per source file
const MAX_TOTAL_SOURCE_BYTES = 32 * 1024 * 1024; // 32 MiB total scanned source budget
const MAX_FILES_SCANNED = 600;
const MAX_WALK_DEPTH = 32;
const MAX_LINE_LENGTH = 4096;
const DEFAULT_DEADLINE_MS = 30000;
const MAX_DEPTH = 8;
const MAX_PATHS = 500;
const MAX_NODES = 8000;
const MAX_BFS_EXPANSIONS = 4000;
const MINIFIED_FILE_RE = /\.(?:min|bundle)\.(?:js|mjs|cjs|ts|css)$/i;
const LOCKFILE_NAMES = new Set([
  'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'Cargo.lock', 'go.sum',
  'poetry.lock', 'Pipfile.lock', 'uv.lock', 'Gemfile.lock', 'composer.lock', 'packages.lock.json',
]);

const REACHABILITY_FACTORS = Object.freeze({
  unguardedEntry: 1.0,
  guardedEntry: 0.75,
  graphAbsent: 0.5,
  unreachableStatic: 0.25,
});

function computeReachabilityFactor(reachability, { hasAttackGraph = true } = {}) {
  if (reachability && typeof reachability === 'object') {
    if (typeof reachability.reachabilityFactor === 'number' && Number.isFinite(reachability.reachabilityFactor)) {
      return Math.max(0, Math.min(1, Math.round(reachability.reachabilityFactor * 100) / 100));
    }
    if (reachability.reachableFromEntry) {
      return reachability.unguardedPath
        ? REACHABILITY_FACTORS.unguardedEntry
        : REACHABILITY_FACTORS.guardedEntry;
    }
    if (reachability.unreachableStatic) {
      return REACHABILITY_FACTORS.unreachableStatic;
    }
  }
  return hasAttackGraph
    ? REACHABILITY_FACTORS.unreachableStatic
    : REACHABILITY_FACTORS.graphAbsent;
}

const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'target', 'dist', 'build', 'out', 'coverage', '.next', '.nuxt',
  '.venv', 'venv', '__pycache__', 'vendor', 'sources', 'eval-fixtures', '.local',
  '.security-audit', 'security-audit',
  '.crew', '.propellerhead-graph', 'rustygraphify-out', '.maestro', '.sloptimize', '.ai-audit', '.cache',
]);

const CREW_GRAPH_REL_PATH = '.crew/graph.json';
const PROPELLER_GRAPH_REL_PATH = '.propellerhead-graph/graph.json';
const LEGACY_RUSTYGRAPHIFY_REL_PATH = 'rustygraphify-out/graph.json';
const CODE_GRAPH_CANDIDATES = Object.freeze([
  CREW_GRAPH_REL_PATH,
  PROPELLER_GRAPH_REL_PATH,
  LEGACY_RUSTYGRAPHIFY_REL_PATH,
]);
const ALLOWED_GRAPH_RELATIONS = Object.freeze(new Set([
  'calls', 'imports', 'contains', 'inherits', 'references', 'uses', 'depends', 'reexports',
]));

const CODE_EXTS = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.mts', '.cts',
  '.py', '.go', '.rs', '.java', '.kt', '.rb', '.php', '.cs',
]);

const TEST_FILE_RE = /(?:^|\/)(?:__tests__|tests?|spec|fixtures|mocks)\/|\.(?:test|spec)\.[a-z0-9]+$/i;

// ---------------------------------------------------------------------------
// Security Role Pattern Library (Entry Points, Guards, Privileged Sinks)
// ---------------------------------------------------------------------------

const ENTRY_PATTERNS = Object.freeze([
  // Express / Fastify / Hono / Koa HTTP routes
  { kind: 'http-in', re: /\b(?:app|router|server|fastify|hono|api)\s*\.\s*(get|post|put|patch|delete|all|use)\s*\(\s*['"`]([^'"`\r\n]{1,120})['"`]/gi },
  // Next.js / Web Standard route handlers
  { kind: 'http-in', re: /\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*\(/g },
  // Python FastAPI / Flask decorators
  { kind: 'http-in', exts: ['.py'], re: /@(?:app|router|bp|blueprint)\s*\.\s*(get|post|put|patch|delete|route)\s*\(\s*['"]([^'"\r\n]{1,120})['"]/gi },
  // Go net/http
  { kind: 'http-in', exts: ['.go'], re: /\b(?:http|mux)\.(?:HandleFunc|Handle)\s*\(\s*["`]([^"`\r\n]{1,120})["`]/g },
  // Go Gin / Echo / Fiber
  { kind: 'http-in', exts: ['.go'], re: /\b[A-Za-z_][\w]*\.(GET|POST|PUT|PATCH|DELETE|Any|Handle)\s*\(\s*["`]([^"`\r\n]{1,120})["`]/g },
  // Rust Actix-web attribute macros
  { kind: 'http-in', exts: ['.rs'], re: /#\[\s*(?:[A-Za-z_]\w*::)?(get|post|put|patch|delete)\s*\(\s*"([^"\r\n]{1,120})"\s*\)\s*\]/gi },
  // Rust Axum Router::route("/path", get(handler))
  { kind: 'http-in', exts: ['.rs'], methodGroup: 2, routeGroup: 1, re: /\.\s*route\s*\(\s*"([^"\r\n]{1,120})"\s*,\s*(?:[A-Za-z_]\w*::)?(get|post|put|patch|delete|any)\s*\(/gi },
  // Rust Tauri IPC commands
  { kind: 'ipc-in', exts: ['.rs'], re: /#\[[ \t]*tauri::command(?:\([^()\r\n]{0,120}\))?[ \t]*\]/g },
  // Java / Kotlin Spring MVC & JAX-RS
  { kind: 'http-in', exts: ['.java', '.kt'], re: /@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:(?:value|path)\s*=\s*)?"([^"\r\n]{1,120})"/g },
  { kind: 'http-in', exts: ['.java', '.kt'], re: /@Path\s*\(\s*"([^"\r\n]{1,120})"\s*\)/g },
  // Ruby Sinatra / Rails routes & Rails controllers
  { kind: 'http-in', exts: ['.rb'], re: /^[ \t]*(get|post|put|patch|delete)[ \t]*(?:\([ \t]*|[ \t]+)['"]([^'"\r\n]{1,120})['"]/gim },
  { kind: 'http-in', exts: ['.rb'], isControllerClass: true, re: /^[ \t]*class[ \t]+([A-Za-z_]\w*Controller)[ \t]*<[ \t]*(?:ApplicationController|ActionController::\w+)/gm },
  // PHP Laravel/Symfony routes & HTTP superglobals
  { kind: 'http-in', exts: ['.php'], re: /\bRoute::(get|post|put|patch|delete|any)\s*\(\s*['"]([^'"\r\n]{1,120})['"]/gi },
  { kind: 'http-in', exts: ['.php'], re: /\$_(GET|POST|REQUEST|COOKIE|FILES)\s*\[/g },
  // C# ASP.NET Core attributes & Minimal APIs
  { kind: 'http-in', exts: ['.cs'], re: /\[\s*Http(Get|Post|Put|Patch|Delete)(?:\s*\(\s*"([^"\r\n]{0,120})"\s*\))?\s*\]/gi },
  { kind: 'http-in', exts: ['.cs'], re: /\b(?:app|group|routes)\s*\.\s*Map(Get|Post|Put|Patch|Delete)\s*\(\s*"([^"\r\n]{1,120})"/gi },
  // Webhooks / CLI / GraphQL
  { kind: 'webhook-in', re: /\b(?:webhook|stripe-signature|x-hub-signature|svix-signature)\b/i },
  { kind: 'cli-in', re: /\b(?:process\.argv|argparse\.ArgumentParser|click\.command|clap::Parser|flag\.Parse)\b/ },
  { kind: 'graphql-in', re: /\b(?:Mutation|Query)\s*:\s*\{|\bresolve\s*\(\s*(?:parent|root|_)\s*,\s*args\b/ },
]);

const GUARD_PATTERNS = Object.freeze([
  { kind: 'auth', re: /\b(?:requireAuth|authenticate|verifyJwt|verifyToken|jwt\.verify|isAuthenticated|getSession|currentUser|authMiddleware|@login_required|Depends\([^()\r\n]{0,200}auth)\b/i },
  { kind: 'authz', re: /\b(?:authorize|checkPermission|hasRole|assertOwner|owner_id\s*=|user_id\s*=|tenant_id\s*=|canAccess|enforcePolicy|rbac)\b/i },
  { kind: 'validate', re: /\b(?:zod|z\.object|joi\.|yup\.|ajv|validateSchema|parseInt|Number\.isInteger|pydantic|BaseModel|validator\.|assertSafe|sanitize)\b/i },
  { kind: 'path-guard', re: /\b(?:realpathSync|realpath|resolveContainedPath|assertNoAncestorSymlinks|O_NOFOLLOW|lstatSync|isSymbolicLink)\b/ },
  { kind: 'rate-csrf', re: /\b(?:rateLimit|rateLimiter|csrf|csurf|helmet|cors\()\b/i },
]);

const SINK_PATTERNS = Object.freeze([
  { sink: 'sql', cwe: 'CWE-89', weight: 95, re: /\b(?:db\.query|tx\.query|db\.exec\s*\(|tx\.exec\s*\(|pool\.query|client\.query|sequelize\.query|knex\.raw|\$queryRaw|execute\s*\([^()\r\n]{0,256}(?:SELECT|INSERT|UPDATE|DELETE)|executeQuery\s*\(|executeUpdate\s*\(|prepareStatement\s*\(|jdbcTemplate\.(?:query|execute|update)\s*\(|cursor\.execute|find_by_sql|connection\.execute|mysqli_query|mysql_query|pg_query|SqlCommand|ExecuteReader|ExecuteNonQuery|ExecuteScalar|FromSqlRaw|ExecuteSqlRaw|sqlx::query|prepare\s*\([^()\r\n]{0,256}\+|SELECT[ \t]+[^\r\n]{1,200}[ \t]+FROM[ \t]+[^\r\n]{1,200}[\+\$#])|->query\s*\(/i },
  { sink: 'proc', cwe: 'CWE-78', weight: 95, re: /\b(?:child_process|exec\s*\(|execSync\s*\(|spawn\s*\(|spawnSync\s*\(|os\.system|subprocess\.(?:Popen|run|call)|exec\.Command(?:Context)?\s*\(|Runtime(?:\.getRuntime\(\))?\.exec\s*\(|ProcessBuilder\s*\(|Process\.Start\s*\(|Command::new|IO\.popen\s*\(|shell_exec\s*\(|passthru\s*\(|proc_open\s*\(|eval\s*\(|new\s+Function\s*\()|(?:^|[^.\w])system\s*(?:\(|["'`])/ },
  { sink: 'fs', cwe: 'CWE-22', weight: 80, re: /\b(?:fs\.(?:readFile|writeFile|appendFile|unlink|rm|rename|createReadStream|createWriteStream|open)(?:Sync)?|os\.Open|os\.ReadFile|os\.WriteFile|std::fs::(?:read|write|remove)|open\s*\([^()\r\n]{0,200}['"][rwa])/ },
  { sink: 'http-out', cwe: 'CWE-918', weight: 85, re: /\b(?:fetch\s*\(|axios(?:\.[a-z]+)?\s*\(|http\.request|https\.request|got\s*\(|requests\.(?:get|post|put|delete|request)|urllib\.request|reqwest::|http\.Get\s*\()/ },
  { sink: 'serde', cwe: 'CWE-502', weight: 85, re: /\b(?:pickle\.loads?|yaml\.load\s*\(|unserialize\s*\(|ObjectInputStream|Marshal\.load|DOMParser|xml2js|parseFromString)\b/ },
  { sink: 'dom', cwe: 'CWE-79', weight: 78, re: /(?:\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML|v-html|res\.send\s*\([^()\r\n]{0,200}<)/ },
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

function isBinaryOrMinifiedSource(content, relFile = '') {
  if (MINIFIED_FILE_RE.test(relFile)) return true;
  if (typeof content !== 'string' || content.length === 0) return false;
  const probeLen = Math.min(content.length, 4096);
  if (content.indexOf('\0') >= 0 && content.indexOf('\0') < probeLen) return true;
  if (content.length > 16384) {
    let newlines = 0;
    for (let i = 0; i < content.length; i += 1) {
      if (content.charCodeAt(i) === 10) newlines += 1;
    }
    if (content.length / (newlines + 1) > 500) return true;
  }
  return false;
}

function walkRepoSourceFiles(canonRoot, maxFiles = MAX_FILES_SCANNED, options = {}) {
  const files = [];
  const maxDepth = Math.min(Math.max(1, Number(options.maxDepth) || MAX_WALK_DEPTH), 64);
  const deadline = typeof options.deadline === 'number' ? options.deadline : Infinity;
  const visitedDirs = new Set();
  try {
    const rootId = dirIdentityKey(fs.lstatSync(canonRoot));
    if (rootId) visitedDirs.add(rootId);
  } catch { /* ignore */ }

  const stack = [{ dir: canonRoot, depth: 0 }];

  while (stack.length > 0 && files.length < maxFiles) {
    if (Date.now() > deadline) break;
    const { dir, depth } = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1));
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (files.length >= maxFiles || Date.now() > deadline) break;
      const full = path.join(dir, ent.name);
      try {
        const st = fs.lstatSync(full);
        if (st.isSymbolicLink()) continue;
        if (st.isDirectory()) {
          if (SKIP_DIRS.has(ent.name) || depth >= maxDepth) continue;
          const id = dirIdentityKey(st);
          if (id && visitedDirs.has(id)) continue;
          if (id) visitedDirs.add(id);
          stack.push({ dir: full, depth: depth + 1 });
        } else if (st.isFile()) {
          if (LOCKFILE_NAMES.has(ent.name) || MINIFIED_FILE_RE.test(ent.name)) continue;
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
      /^[ \t]*(?:export[ \t]+)?(?:default[ \t]+)?(?:async[ \t]+)?function[ \t]+([A-Za-z_$][\w$]*)[ \t]*\(/,
      /^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+([A-Za-z_$][\w$]*)[ \t]*=[ \t]*(?:async[ \t]+)?(?:\([^()\r\n]{0,256}\)|[A-Za-z_$][\w$]*)[ \t]*=>/,
      /^[ \t]*(?:(?:public|private|protected|static|async)[ \t]+)*([A-Za-z_$][\w$]*)[ \t]*\([^()\r\n]{0,256}\)[ \t]*(?::[ \t]*[^\{\r\n]{1,128})?\{/
    );
  } else if (ext === '.py') {
    patterns.push(/^[ \t]*(?:async[ \t]+)?def[ \t]+([A-Za-z_][\w]*)[ \t]*\(/);
  } else if (ext === '.go') {
    patterns.push(/^[ \t]*func[ \t]+(?:\([^()\r\n]{0,128}\)[ \t]*)?([A-Za-z_][\w]*)[ \t]*\(/);
  } else if (ext === '.rs') {
    patterns.push(/^[ \t]*(?:pub(?:\([^()\r\n]{0,64}\))?[ \t]+)?(?:async[ \t]+)?fn[ \t]+([A-Za-z_][\w]*)[ \t]*[<(]/);
  } else if (ext === '.java') {
    patterns.push(/^[ \t]*(?:(?:public|private|protected|static|final|synchronized|abstract|native|default)[ \t]+)+(?:<[^>\r\n]{1,64}>[ \t]+)?[A-Za-z_][\w.<>\[\]?]{0,64}(?:<[^<>\r\n]{1,64}>)?[ \t]+([A-Za-z_][\w]*)[ \t]*\(/);
  } else if (ext === '.kt') {
    patterns.push(/^[ \t]*(?:(?:public|private|protected|internal|override|open|final|suspend|inline|tailrec)[ \t]+)*fun[ \t]+(?:<[^>\r\n]{1,64}>[ \t]+)?(?:[A-Za-z_][\w.<>?]{0,64}\.)?([A-Za-z_][\w]*)[ \t]*\(/);
  } else if (ext === '.rb') {
    patterns.push(/^[ \t]*def[ \t]+(?:self\.)?([A-Za-z_][\w?!]*)\b/);
  } else if (ext === '.php') {
    patterns.push(/^[ \t]*(?:(?:public|private|protected|static|final|abstract)[ \t]+)*function[ \t]+&?[ \t]*([A-Za-z_][\w]*)[ \t]*\(/);
  } else if (ext === '.cs') {
    patterns.push(/^[ \t]*(?:(?:public|private|protected|internal|static|virtual|override|async|sealed|extern|new|partial)[ \t]+)+[A-Za-z_][\w.<>\[\]?]{0,64}(?:<[^<>\r\n]{1,64}>)?[ \t]+([A-Za-z_][\w]*)[ \t]*(?:<[^<>\r\n]{1,64}>)?[ \t]*\(/);
  } else {
    patterns.push(/^[ \t]*(?:public|private|protected|static|async|def|func|function)[ \t]+(?:[A-Za-z0-9_<>\[\]]{1,64}[ \t]+)?([A-Za-z_][\w]*)[ \t]*\(/);
  }

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    if (!rawLine || rawLine.length > MAX_LINE_LENGTH) continue;
    const line = rawLine;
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

const IMPORT_RESOLVE_EXTS = ['.js', '.ts', '.mjs', '.cjs', '.jsx', '.tsx', '.py', '.go', '.rs', '.rb', '.php', '.java', '.kt', '.cs'];

function resolveImportToRepoFile(rawSpec, fromRelFile, allFilesSet) {
  if (!rawSpec || typeof rawSpec !== 'string') return '';
  const candidates = [];
  if (rawSpec.startsWith('.')) {
    const baseDir = path.posix.dirname(fromRelFile);
    candidates.push(path.posix.normalize(path.posix.join(baseDir, rawSpec)));
  } else if (!rawSpec.startsWith('/')) {
    const clean = path.posix.normalize(rawSpec.replace(/\\/g, '/'));
    if (!clean.startsWith('..')) {
      candidates.push(clean);
      const topDir = fromRelFile.split('/')[0];
      if (topDir && topDir !== fromRelFile) {
        candidates.push(path.posix.normalize(path.posix.join(topDir, clean)));
      }
    }
  }
  for (const joined of candidates) {
    if (allFilesSet.has(joined)) return joined;
    for (const ext of IMPORT_RESOLVE_EXTS) {
      if (allFilesSet.has(joined + ext)) return joined + ext;
      if (allFilesSet.has(`${joined}/index${ext}`)) return `${joined}/index${ext}`;
    }
  }
  return '';
}

function extractImports(content, relFile, allFilesSet) {
  const targets = new Set();
  const tryAdd = (spec) => {
    const resolved = resolveImportToRepoFile(spec, relFile, allFilesSet);
    if (resolved && resolved !== relFile) targets.add(resolved);
  };

  const patterns = [
    /\brequire\s*\(\s*['"]([^'"\r\n]{1,240})['"]\s*\)/g,
    /\bimport[ \t]+(?:[^'"\r\n;]{1,200}[ \t]+from[ \t]+)?['"]([^'"\r\n]{1,240})['"]/g,
    /\bexport[ \t]+[^'"\r\n;]{1,200}[ \t]+from[ \t]+['"]([^'"\r\n]{1,240})['"]/g,
    /\brequire_relative[ \t]*\(?[ \t]*['"]([^'"\r\n]{1,240})['"]/g,
    /\b(?:require|require_once|include|include_once)[ \t]*(?:\([ \t]*)?(?:__DIR__[ \t]*\.[ \t]*)?['"]\/?([^'"\r\n]{1,240})['"]/g,
  ];
  for (const re of patterns) {
    let m;
    while ((m = re.exec(content)) !== null) {
      let spec = m[1];
      if (re.source.includes('require_relative') || re.source.includes('include_once')) {
        if (!spec.startsWith('.')) spec = `./${spec}`;
      }
      tryAdd(spec);
    }
  }

  // Python `from <module> import <names>` (handles `.mod`, `..pkg.mod`, `from . import mod`, and `from pkg.mod import fn`)
  const pyFromRe = /^[ \t]*from[ \t]+(\.{1,16}[A-Za-z0-9_.]*|[A-Za-z_][A-Za-z0-9_.]*)[ \t]+import[ \t]+([A-Za-z0-9_, \t*]+)/gm;
  let pm;
  while ((pm = pyFromRe.exec(content)) !== null) {
    const rawMod = pm[1];
    const importedNames = pm[2];
    const dotMatch = rawMod.match(/^(\.+)(.*)$/);
    if (dotMatch) {
      const dots = dotMatch[1].length;
      const prefix = dots === 1 ? './' : '../'.repeat(dots - 1);
      const rest = dotMatch[2].replace(/\./g, '/');
      if (rest) {
        tryAdd(prefix + rest);
      } else {
        for (const name of importedNames.split(',').map((s) => s.trim().split(/\s+/)[0]).filter(Boolean)) {
          if (name !== '*') tryAdd(prefix + name);
        }
      }
    } else if (rawMod) {
      tryAdd(rawMod.replace(/\./g, '/'));
    }
  }

  return [...targets];
}

function extractCallsFromSnippet(snippet) {
  const calls = new Set();
  const re = /\b([A-Za-z_$][\w$]{0,48})\s*\(/g;
  let m;
  while ((m = re.exec(snippet)) !== null) {
    const name = m[1];
    if (!RESERVED_CALL_NAMES.has(name)) calls.add(name);
  }
  return [...calls];
}

function escapeRegexLiteral(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function normalizeHttpMethod(raw) {
  const up = String(raw || '').trim().toUpperCase();
  if (['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'ALL', 'USE', 'ANY'].includes(up)) {
    return up;
  }
  return 'HTTP';
}

function buildLineStartOffsets(content) {
  const starts = [0];
  for (let i = 0; i < content.length; i += 1) {
    if (content.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function offsetToLineNumber(lineStarts, index) {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (lineStarts[mid] <= index) lo = mid;
    else hi = mid - 1;
  }
  return lo + 1;
}

function analyzeFileSecuritySignals(content, relFile) {
  const entries = [];
  const entrySeen = new Set();
  const guards = new Set();
  const sinks = [];
  const sinkSeen = new Set();
  const ext = path.posix.extname(relFile).toLowerCase();
  const lineStarts = buildLineStartOffsets(content);

  for (const ep of ENTRY_PATTERNS) {
    if (ep.exts && !ep.exts.includes(ext)) continue;
    const flags = ep.re.flags.includes('g') ? ep.re.flags : `${ep.re.flags}g`;
    const re = new RegExp(ep.re.source, flags);
    let m;
    while ((m = re.exec(content)) !== null) {
      const lineNum = offsetToLineNumber(lineStarts, m.index);
      if (ep.kind === 'http-in') {
        let rawMethod = '';
        let rawRoute = '';
        if (ep.methodGroup || ep.routeGroup) {
          rawMethod = ep.methodGroup ? m[ep.methodGroup] : '';
          rawRoute = ep.routeGroup ? m[ep.routeGroup] : '';
        } else if (m[2] !== undefined) {
          rawMethod = m[1];
          rawRoute = m[2];
        } else {
          const g1 = String(m[1] || '');
          const up = g1.toUpperCase();
          if (['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'REQUEST', 'COOKIE', 'FILES'].includes(up)) {
            rawMethod = up;
          } else if (g1.startsWith('/')) {
            rawRoute = g1;
          }
        }
        const method = normalizeHttpMethod(rawMethod);
        let route = rawRoute ? String(rawRoute).trim() : '';
        if (route && !route.startsWith('/')) route = `/${route}`;
        if (!route) route = `/${path.posix.basename(relFile, path.posix.extname(relFile))}`;
        const cleanRoute = sanitizeText(redactEvidence(route).text, 120);
        const dedupKey = `${ep.kind}:${method}:${cleanRoute}:${lineNum}`;
        if (!entrySeen.has(dedupKey)) {
          entrySeen.add(dedupKey);
          entries.push({
            kind: ep.kind,
            method,
            route: cleanRoute,
            line: lineNum,
            isControllerClass: Boolean(ep.isControllerClass),
          });
        }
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
    const rawLine = lines[i];
    if (!rawLine) continue;
    const line = rawLine.length > MAX_LINE_LENGTH ? rawLine.slice(0, MAX_LINE_LENGTH) : rawLine;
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
// Data Source 1: Code-Graph Optional Ingestion (read-only, RT-GATE-01 safe)
// Priority: .crew/graph.json -> .propellerhead-graph/graph.json -> rustygraphify-out/graph.json
// ---------------------------------------------------------------------------

function loadCodeGraphFileWithReason(canonRoot, relPath) {
  let info;
  try {
    info = resolveContainedPath(canonRoot, relPath, relPath);
  } catch (err) {
    const msg = String(err && err.message || '');
    if (/symlink/i.test(msg)) return { graph: null, relPath, reason: 'symlink rejected' };
    return { graph: null, relPath, reason: 'path rejected' };
  }

  let st;
  try {
    st = assertNotSymlinkIfExists(info.absPath, relPath);
  } catch {
    return { graph: null, relPath, reason: 'symlink rejected' };
  }
  if (!st) return { graph: null, relPath, reason: 'absent' };
  if (!st.isFile()) return { graph: null, relPath, reason: 'non-regular file rejected' };

  let raw;
  try {
    raw = readRegularFileBounded(info.absPath, MAX_GRAPH_JSON_BYTES, relPath, canonRoot);
  } catch (err) {
    const msg = String(err && err.message || '');
    if (/exceeds max size/i.test(msg)) return { graph: null, relPath, reason: 'exceeds 24 MiB limit' };
    if (/symlink/i.test(msg)) return { graph: null, relPath, reason: 'symlink rejected' };
    return { graph: null, relPath, reason: 'unreadable' };
  }

  let doc;
  try {
    doc = JSON.parse(raw);
    assertJsonDepth(doc, 32);
  } catch {
    return { graph: null, relPath, reason: 'corrupt or overly deep JSON' };
  }
  if (!isPlainObject(doc) || !Array.isArray(doc.nodes)) {
    return { graph: null, relPath, reason: 'invalid schema' };
  }

  const schema = typeof doc.schema === 'string' ? doc.schema : null;
  const isCrewGraph = Boolean(
    (schema && schema.startsWith('crew.')) ||
    relPath === CREW_GRAPH_REL_PATH
  );
  const isPropellerGraph = Boolean(
    !isCrewGraph &&
    ((schema && schema.startsWith('propellerhead.')) ||
      relPath === PROPELLER_GRAPH_REL_PATH)
  );
  const sourceKind = isCrewGraph
    ? 'crew-graph'
    : (isPropellerGraph ? 'propeller-graph' : 'rustygraphify');
  const owner = typeof doc.owner === 'string' && /^[a-z0-9][a-z0-9._-]{0,63}$/.test(doc.owner.trim())
    ? doc.owner.trim()
    : null;

  const rawEdges = Array.isArray(doc.edges) ? doc.edges : (Array.isArray(doc.links) ? doc.links : []);
  const nodeByRawId = new Map();
  const nodeByCleanId = new Map();
  const nodes = [];

  for (const n of doc.nodes.slice(0, MAX_NODES)) {
    if (!isPlainObject(n)) continue;
    const rawId = typeof n.id === 'string' && n.id.trim()
      ? n.id.trim()
      : (typeof n.file === 'string' ? n.file.trim() : '');
    if (!rawId) continue;

    const relFile = toRepoRelPath(n.file || '', canonRoot) ||
      toRepoRelPath(n.source_file || '', canonRoot) ||
      toRepoRelPath(rawId.replace(/^v\d+:/, '').split('::')[0], canonRoot);
    if (!relFile || TEST_FILE_RE.test(relFile)) continue;

    const isSymbol = rawId.includes('::');
    const symbolName = isSymbol
      ? sanitizeText(n.label || rawId.split('::').pop().split(':').pop(), 80)
      : '';
    const cleanId = isSymbol ? `${relFile}::${symbolName}` : relFile;
    let node = nodeByCleanId.get(cleanId);
    if (!node) {
      node = {
        id: cleanId,
        file: relFile,
        symbol: symbolName,
        kind: isSymbol ? 'function' : 'file',
        line: Number(n.line) || 0,
        source: sourceKind,
      };
      nodeByCleanId.set(cleanId, node);
      nodes.push(node);
    }
    nodeByRawId.set(rawId, node);
    if (!isSymbol) {
      nodeByRawId.set(relFile, node);
    }
  }

  const edges = [];
  const edgeSeen = new Set();
  const pushEdge = (fromId, toId, relation) => {
    if (!fromId || !toId || fromId === toId) return;
    const key = `${fromId}\0${toId}\0${relation}`;
    if (edgeSeen.has(key)) return;
    edgeSeen.add(key);
    edges.push({ from: fromId, to: toId, relation, source: sourceKind });
  };

  for (const e of rawEdges) {
    if (!isPlainObject(e)) continue;
    const rawSrc = typeof e.from === 'string' && e.from.trim()
      ? e.from.trim()
      : (typeof e.source === 'string' ? e.source.trim() : '');
    const rawDst = typeof e.to === 'string' && e.to.trim()
      ? e.to.trim()
      : (typeof e.target === 'string' ? e.target.trim() : '');
    if (!rawSrc || !rawDst) continue;

    const src = nodeByRawId.get(rawSrc) || nodeByRawId.get(toRepoRelPath(rawSrc, canonRoot));
    const dst = nodeByRawId.get(rawDst) || nodeByRawId.get(toRepoRelPath(rawDst, canonRoot));
    if (!src || !dst || src.id === dst.id) continue;
    const rel = String(e.relation || (isCrewGraph || isPropellerGraph ? 'imports' : 'calls')).toLowerCase();
    if (!ALLOWED_GRAPH_RELATIONS.has(rel)) continue;
    pushEdge(src.id, dst.id, rel);
  }

  // Optional `symbols` index from crew.code-graph.v1 / propellerhead.code-graph.v1
  if (isPlainObject(doc.symbols) && nodes.length < MAX_NODES) {
    for (const [rawSymName, entry] of Object.entries(doc.symbols)) {
      if (nodes.length >= MAX_NODES) break;
      if (!isPlainObject(entry)) continue;
      const symName = sanitizeText(rawSymName, 80);
      if (!symName) continue;
      const defs = Array.isArray(entry.definitions) ? entry.definitions : [];
      const refs = Array.isArray(entry.referencedIn)
        ? entry.referencedIn
        : (Array.isArray(entry.referenced_in) ? entry.referenced_in : []);
      const symNodeIds = [];
      for (const def of defs) {
        if (nodes.length >= MAX_NODES) break;
        if (!isPlainObject(def)) continue;
        const relFile = toRepoRelPath(def.file || '', canonRoot);
        if (!relFile || TEST_FILE_RE.test(relFile)) continue;
        const cleanId = `${relFile}::${symName}`;
        if (!nodeByCleanId.has(cleanId)) {
          const symNode = {
            id: cleanId,
            file: relFile,
            symbol: symName,
            kind: 'function',
            line: Number(def.line) || 0,
            source: sourceKind,
          };
          nodeByCleanId.set(cleanId, symNode);
          nodes.push(symNode);
        }
        symNodeIds.push(cleanId);
        if (nodeByCleanId.has(relFile)) {
          pushEdge(relFile, cleanId, 'contains');
        }
      }
      if (symNodeIds.length > 0 && refs.length > 0) {
        for (const rawRef of refs) {
          const refFile = toRepoRelPath(rawRef, canonRoot);
          if (!refFile || TEST_FILE_RE.test(refFile) || !nodeByCleanId.has(refFile)) continue;
          for (const targetSymId of symNodeIds) {
            if (targetSymId.startsWith(`${refFile}::`)) continue;
            pushEdge(refFile, targetSymId, 'references');
          }
        }
      }
    }
  }

  return {
    graph: {
      relPath,
      sourceKind,
      schema,
      owner,
      nodes,
      edges,
      nodeCount: nodes.length,
      edgeCount: edges.length,
    },
    relPath,
    reason: null,
  };
}

function loadCodeGraphWithReason(canonRoot) {
  for (const relPath of CODE_GRAPH_CANDIDATES) {
    const res = loadCodeGraphFileWithReason(canonRoot, relPath);
    if (res.graph) return res;
    if (res.reason !== 'absent') return res; // fail-closed on symlink/oversized/corrupt/invalid-schema
  }
  return { graph: null, relPath: CREW_GRAPH_REL_PATH, reason: 'absent' };
}

function loadCodeGraph(canonRoot) {
  return loadCodeGraphWithReason(canonRoot).graph;
}

// Backward-compatible alias
function loadRustyGraphify(canonRoot) {
  return loadCodeGraph(canonRoot);
}

// ---------------------------------------------------------------------------
// Unified Multi-Source Attack-Surface Graph Builder
// ---------------------------------------------------------------------------

function buildAttackSurfaceGraph(repoRoot = process.cwd(), options = {}) {
  const canonRoot = fs.existsSync(repoRoot) ? fs.realpathSync(repoRoot) : path.resolve(repoRoot);
  const maxDepth = Math.min(Math.max(1, Number(options.maxDepth) || MAX_DEPTH), 16);
  const maxPaths = Math.min(Math.max(1, Number(options.maxPaths) || MAX_PATHS), 2000);
  const maxTotalBytes = Math.min(
    Math.max(MAX_SOURCE_FILE_BYTES, Number(options.maxTotalBytes) || MAX_TOTAL_SOURCE_BYTES),
    MAX_TOTAL_SOURCE_BYTES
  );
  const timeoutMs = Math.max(100, Number(options.timeoutMs) || DEFAULT_DEADLINE_MS);
  const deadline = Date.now() + timeoutMs;

  const peer = readPeerContext(canonRoot);
  const skipCodeGraph = Boolean(options.skipCodeGraph || options.skipRustyGraphify);
  const graphLoad = skipCodeGraph
    ? { graph: null, relPath: CREW_GRAPH_REL_PATH, reason: 'skipped' }
    : loadCodeGraphWithReason(canonRoot);
  const codeGraph = graphLoad.graph;

  const dataSourcesUsed = [];
  const gapsFilled = [];
  if (codeGraph) {
    dataSourcesUsed.push(`${codeGraph.relPath} (${codeGraph.sourceKind}: ${codeGraph.nodeCount} nodes, ${codeGraph.edgeCount} edges)`);
  } else if (graphLoad.reason === 'absent' || graphLoad.reason === 'skipped') {
    gapsFilled.push(`${CREW_GRAPH_REL_PATH} absent -> built call/import graph via zero-dep multi-language fallback analyzer`);
  } else {
    gapsFilled.push(`${graphLoad.relPath} rejected (${graphLoad.reason}) -> built call/import graph via zero-dep multi-language fallback analyzer`);
  }

  if (peer.neckbeard) dataSourcesUsed.push('.neckbeard.json (boundaries & architecture flows)');
  else gapsFilled.push('.neckbeard.json absent -> inferred external ingress & internal sinks directly from source');

  if (peer.vibesRiskByFile && peer.vibesRiskByFile.size > 0) {
    dataSourcesUsed.push(`.ai-audit/annotations.jsonl (${peer.vibesRiskByFile.size} PRISM high-risk files)`);
  }
  if (peer.edgelord) dataSourcesUsed.push('.edgelord.json (open red-team breaches)');

  // Collect repo files (union of code-graph files + workspace walk so gaps are always filled)
  const walkedFiles = walkRepoSourceFiles(canonRoot, options.maxFiles || MAX_FILES_SCANNED, {
    maxDepth: options.maxWalkDepth || MAX_WALK_DEPTH,
    deadline,
  });
  const allFilesSet = new Set(walkedFiles);
  if (codeGraph) {
    for (const n of codeGraph.nodes) {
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
        edgelordBreach: false,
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

  // 1. Seed from code-graph (.crew/graph.json or legacy fallback) if available
  if (codeGraph) {
    for (const n of codeGraph.nodes) ensureNode(n.id, n);
    for (const e of codeGraph.edges) addEdge(e.from, e.to, e.relation);
  }

  // 2. Scan source files to fill missing nodes/edges AND enrich EVERY node with entry/guard/sink security semantics
  const fileContents = new Map();
  let totalBytesRead = 0;
  for (const relFile of allFiles) {
    if (Date.now() > deadline || totalBytesRead >= maxTotalBytes) break;
    let content = '';
    try {
      const info = resolveContainedPath(canonRoot, relFile, relFile);
      content = readRegularFileBounded(info.absPath, MAX_SOURCE_FILE_BYTES, relFile, canonRoot);
    } catch {
      continue;
    }
    totalBytesRead += Buffer.byteLength(content, 'utf8');
    if (isBinaryOrMinifiedSource(content, relFile)) continue;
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
      const fnNameRe = new RegExp(`\\b${escapeRegexLiteral(fn.name)}\\b`);
      const nextFnLine = i + 1 < fns.length ? fns[i + 1].line : Infinity;
      const prevFnLine = i > 0 ? fns[i - 1].line : 0;
      for (const ep of signals.entries) {
        const epText = lines[ep.line - 1] || '';
        const isDecoratorLine = /^\s*(?:@|#\[|\[Http)/.test(epText);
        const isDecoratorAboveNext = i + 1 < fns.length &&
          ep.line < nextFnLine &&
          ep.line >= nextFnLine - 3 &&
          isDecoratorLine;
        const isDecoratorAboveThis = ep.line < fn.line &&
          ep.line >= fn.line - 3 &&
          ep.line > prevFnLine &&
          isDecoratorLine;
        const isInsideThisBody = ep.line >= fn.line && ep.line <= nextLine && !isDecoratorAboveNext;
        const isRailsControllerAction = Boolean(ep.isControllerClass) && ep.line < fn.line;
        if (isDecoratorAboveThis || isInsideThisBody || isRailsControllerAction || fnNameRe.test(epText)) {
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
    const collect = (obj, target, depth = 0, seen = new WeakSet(), budget = { count: 0 }) => {
      if (!obj || typeof obj !== 'object' || depth > 16 || budget.count >= 10000 || seen.has(obj)) return;
      seen.add(obj);
      budget.count += 1;
      for (const val of Object.values(obj)) {
        if (budget.count >= 10000) break;
        if (Array.isArray(val)) {
          for (const item of val) {
            const f = normalizeRepoRelPath(typeof item === 'string' ? item : (item && (item.file || item.path)));
            if (f) target.add(f);
          }
        } else if (isPlainObject(val)) {
          collect(val, target, depth + 1, seen, budget);
        }
      }
      seen.delete(obj);
    };
    collect(b.external, nbExtFiles);
    collect(b.internal, nbIntFiles);
  }

  // 4b. Collect open .edgelord.json breach files & routes for risk boosting
  const edgelordBreachFiles = new Set();
  const edgelordBreachRoutes = new Set();
  if (peer.edgelord && isPlainObject(peer.edgelord)) {
    const rawBreaches = Array.isArray(peer.edgelord.breaches)
      ? peer.edgelord.breaches
      : (Array.isArray(peer.edgelord.faults) ? peer.edgelord.faults : []);
    for (const bItem of rawBreaches) {
      if (!isPlainObject(bItem)) continue;
      const st = String(bItem.status || 'open').toLowerCase();
      if (st === 'closed' || st === 'resolved' || st === 'fixed') continue;
      const bf = normalizeRepoRelPath(bItem.file || bItem.path || '');
      if (bf) edgelordBreachFiles.add(bf);
      if (typeof bItem.route === 'string' && bItem.route.trim().startsWith('/')) {
        edgelordBreachRoutes.add(sanitizeText(bItem.route, 120));
      }
    }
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
    if (edgelordBreachFiles.has(node.file)) {
      node.edgelordBreach = true;
    }
  }

  // 5. Bounded BFS/DFS from every ENTRY node to every reachable SINK node
  const entryNodes = [...nodeMap.values()]
    .filter((n) => n.roles.has('ENTRY'))
    .sort((a, b) => (a.id < b.id ? -1 : (a.id > b.id ? 1 : 0)));
  const paths = [];
  const pathDedup = new Set();

  for (const start of entryNodes) {
    if (paths.length >= maxPaths) break;

    const startGuardsKey = [...start.guards].sort().join(',');
    const seenStates = new Set([`${start.id}|${startGuardsKey}`]);
    let expansions = 0;

    const queue = [{
      nodeId: start.id,
      chain: [start.id],
      guards: new Set(start.guards),
    }];

    while (queue.length > 0 && paths.length < maxPaths && expansions < MAX_BFS_EXPANSIONS) {
      const cur = queue.shift();
      expansions += 1;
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
          const edgelordBreach = cur.chain.some((id) => nodeMap.get(id) && nodeMap.get(id).edgelordBreach) ||
            edgelordBreachRoutes.has(entryInfo.route);

          const riskScore = Math.min(
            100,
            Math.round(
              sk.weight * 0.65 +
              (unguarded ? 20 : 0) +
              (crossesBridge ? 10 : 0) +
              (maxPrism >= 0.6 ? 10 : 0) +
              (edgelordBreach ? 15 : 0)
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
            edgelordBreach,
            prismRisk: Math.round(maxPrism * 100) / 100,
            riskScore,
          });
          if (paths.length >= maxPaths) break;
        }
      }

      if (cur.chain.length > maxDepth) continue;
      const neighbors = adj.get(cur.nodeId);
      if (!neighbors) continue;
      const sortedNeighbors = [...neighbors.keys()].sort();
      for (const nextId of sortedNeighbors) {
        if (cur.chain.includes(nextId)) continue; // cycle-safe
        const nextNode = nodeMap.get(nextId);
        if (!nextNode) continue;
        const nextGuards = new Set(cur.guards);
        for (const g of nextNode.guards) nextGuards.add(g);
        const stateKey = `${nextId}|${[...nextGuards].sort().join(',')}`;
        if (seenStates.has(stateKey)) continue;
        seenStates.add(stateKey);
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

  // Build quick file-level reachability index for engine/correlate.js (null-prototype to prevent prototype collisions)
  const reachableByFile = Object.create(null);
  for (const p of paths) {
    const reachabilityFactor = p.unguarded
      ? REACHABILITY_FACTORS.unguardedEntry
      : REACHABILITY_FACTORS.guardedEntry;
    for (const nodeId of p.chain) {
      const f = nodeId.split('::')[0];
      const prev = reachableByFile[f];
      if (!prev || p.riskScore > prev.riskScore || (p.unguarded && !prev.unguardedPath)) {
        reachableByFile[f] = {
          reachableFromEntry: true,
          unguardedPath: p.unguarded,
          reachabilityFactor,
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
    const clean = String(raw).replace(/[^A-Za-z0-9_]/g, '_').replace(/^_+/, '').replace(/(?<!_)_+$/, '').slice(0, 24);
    idxMap.set(raw, `G_${idxMap.size + 1}_${clean || 'N'}`);
  }
  return idxMap.get(raw);
}

function sanitizeMermaidLabel(input, maxLen = 52) {
  const cleaned = sanitizeText(input, maxLen * 2)
    .replace(/["`]/g, "'")
    .replace(/%{2,}/g, ' ')
    .replace(/[\[\]{}|<>#;]/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim();
  if (!cleaned) return 'node';
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen).trimEnd() : cleaned;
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
    const safe = sanitizeMermaidLabel(label, 52);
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
      const label = isLast ? (p.unguarded ? 'UNGUARDED' : `guarded:${(p.guardsOnPath || []).join(',')}`) : 'calls';
      const safeEdgeLabel = sanitizeMermaidLabel(label, 32);
      const edgeKey = `${prevId}->${curId}:${safeEdgeLabel}`;
      if (!edgeSet.has(edgeKey)) {
        edgeSet.add(edgeKey);
        lines.push(`  ${prevId} -->|${safeEdgeLabel}| ${curId}`);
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
  CREW_GRAPH_REL_PATH,
  PROPELLER_GRAPH_REL_PATH,
  LEGACY_RUSTYGRAPHIFY_REL_PATH,
  CODE_GRAPH_CANDIDATES,
  REACHABILITY_FACTORS,
  computeReachabilityFactor,
  toRepoRelPath,
  loadCodeGraph,
  loadCodeGraphWithReason,
  loadRustyGraphify,
  analyzeFileSecuritySignals,
  buildAttackSurfaceGraph,
  renderAttackGraphMermaid,
  writeAttackSurfaceArtifacts,
};
