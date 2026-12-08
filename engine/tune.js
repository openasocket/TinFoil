'use strict';
// Source-Aware Custom Scanner Configuration & Defensive Module Synthesizer (engine/tune.js).
//
// Analyzes repository source code, tech stack, IaC/API specs, .neckbeard.json boundaries,
// and the multi-source attack-surface graph to generate tailored scanner configurations,
// custom defensive SAST/secret rule modules, route wordlists, and scope-safe DAST check
// templates for all 20 integrated scanners under `<outDir>/custom-configs/`.
//
// Security & safety invariants:
//   - Strictly read-only on product source code; writes ONLY inside `<outDir>/custom-configs/`.
//   - Symlink-safe bounded reads and atomic writes via `lib/fs-safe.js`.
//   - Never embeds real secret values, local absolute paths, or remote URLs (`{{BaseURL}}` only).
//   - Defensive/diagnostic rules and verification checks only — never weaponized exploit payloads.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { buildAttackSurfaceGraph } = require('./attack-graph');
const { SCANNER_CATALOG } = require('./runner');
const {
  collectProtectedFiles,
  exclusionPatternMatchesFile,
  validateGeneratedConfig,
  validatePinnedMirrorDir,
} = require('./config-validator');
const { resolvePinnedMirror } = require('./datasets');
const { readPeerContext } = require('../hooks/peer-bridge');
const {
  normalizeRepoRelPath,
  redactEvidence,
  sanitizeText,
} = require('../lib/censor');
const {
  assertNotSymlinkIfExists,
  dirIdentityKey,
  readRegularFileBounded,
  resolveContainedPath,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');

const MAX_SCAN_FILES = 600;
const MAX_READ_BYTES = 256 * 1024;
const MAX_WALK_DEPTH = 32;
const DEFAULT_WALK_DEADLINE_MS = 30000;
const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'target', 'dist', 'build', 'out', 'coverage', '.next', '.nuxt',
  '.venv', 'venv', '__pycache__', 'vendor', 'sources', 'eval-fixtures', '.local',
  '.security-audit', 'security-audit',
  '.crew', '.propellerhead-graph', 'rustygraphify-out', '.maestro', '.sloptimize', '.ai-audit', '.cache',
]);

const EXT_TO_LANG = Object.freeze({
  '.js': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript', '.jsx': 'javascript',
  '.ts': 'typescript', '.tsx': 'typescript', '.mts': 'typescript', '.cts': 'typescript',
  '.py': 'python',
  '.go': 'go',
  '.rs': 'rust',
  '.java': 'java',
  '.kt': 'kotlin',
  '.rb': 'ruby',
  '.php': 'php',
  '.cs': 'csharp',
});

const LOCKFILE_NAMES = new Set([
  'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'Cargo.lock', 'go.sum',
  'requirements.txt', 'poetry.lock', 'Pipfile.lock', 'uv.lock',
  'Gemfile.lock', 'composer.lock', 'pom.xml', 'build.gradle', 'packages.lock.json',
]);

const PACKAGE_MANIFEST_NAMES = new Set([
  'package.json', 'Cargo.toml', 'go.mod', 'pyproject.toml', 'setup.py', 'setup.cfg',
  'Gemfile', 'composer.json', 'pom.xml', 'build.gradle', 'build.gradle.kts',
]);

const CODEQL_LANGS = new Set(['javascript', 'typescript', 'python', 'go', 'java', 'kotlin', 'ruby', 'csharp']);

const SAFE_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_-]{0,47}$/;
const SAFE_ENV_KEY_RE = /^([A-Z][A-Z0-9_]{2,48})\s*=/gm;
const SECRET_KEY_HINT_RE = /(?:SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|PASSWORD|PASSWD|AUTH|SIGNING|CREDENTIAL|ACCESS_KEY)/i;
const TEST_FILE_RE = /(?:^|\/)(?:__tests__|tests?|spec|fixtures|mocks)\/|\.(?:test|spec)\.[a-z0-9]+$/i;

function sha256Hex(content) {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

function yamlScalar(str) {
  return JSON.stringify(sanitizeText(String(str || ''), 240));
}

function formatSemgrepPatternScalar(pattern) {
  const s = String(pattern || '');
  const needsQuoting = /:\s|[{}[\]#"'`]|^[!&*?\->|%@]|\s$/.test(s);
  if (!needsQuoting) return s;
  return `'${s.replace(/'/g, "''")}'`;
}

function buildExcludedDirMatchers(extraExcludeDirs = []) {
  const names = new Set(SKIP_DIRS);
  const prefixes = [];
  if (Array.isArray(extraExcludeDirs)) {
    for (const raw of extraExcludeDirs) {
      if (typeof raw !== 'string') continue;
      const clean = raw.trim().replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '').replace(/(?<!\/)\/+$/, '');
      if (!clean || clean === '.' || clean === '..') continue;
      if (clean.includes('/')) {
        prefixes.push(clean);
      } else {
        names.add(clean);
      }
    }
  }
  return { names, prefixes };
}

function isRelPathExcluded(relPosix, matchers) {
  if (!relPosix) return true;
  const parts = relPosix.split('/');
  for (let i = 0; i < parts.length - 1; i += 1) {
    if (matchers.names.has(parts[i])) return true;
  }
  for (const pref of matchers.prefixes) {
    if (relPosix === pref || relPosix.startsWith(`${pref}/`)) return true;
  }
  return false;
}

function isDirExcluded(relDirPosix, dirName, matchers) {
  if (matchers.names.has(dirName)) return true;
  for (const pref of matchers.prefixes) {
    if (relDirPosix === pref || relDirPosix.startsWith(`${pref}/`)) return true;
  }
  return false;
}

function listGitTrackedRepoFiles(canonicalRoot, matchers, limit) {
  let res;
  try {
    res = spawnSync('git', ['ls-files', '-z'], {
      cwd: canonicalRoot,
      encoding: 'utf8',
      shell: false,
      timeout: 10000,
      maxBuffer: 16 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    return null;
  }
  if (!res || res.error || res.status !== 0 || typeof res.stdout !== 'string' || !res.stdout) {
    return null;
  }

  const rawEntries = res.stdout.split('\0').filter(Boolean);
  if (rawEntries.length === 0) return null;

  const candidates = [];
  for (const rawRel of rawEntries) {
    const rel = normalizeRepoRelPath(rawRel.replace(/\\/g, '/'));
    if (!rel || isRelPathExcluded(rel, matchers)) continue;
    const abs = path.join(canonicalRoot, ...rel.split('/'));
    let st;
    try {
      st = fs.lstatSync(abs);
    } catch {
      continue;
    }
    if (st.isSymbolicLink() || !st.isFile()) continue;
    const name = path.posix.basename(rel);
    candidates.push({
      abs,
      rel,
      name,
      ext: path.posix.extname(name).toLowerCase(),
      depth: rel.split('/').length - 1,
    });
  }
  if (candidates.length === 0) return null;

  // Shallowest files first (root manifests/Dockerfiles before deep trees), then lexicographic
  candidates.sort((a, b) => (a.depth !== b.depth ? a.depth - b.depth : (a.rel < b.rel ? -1 : (a.rel > b.rel ? 1 : 0))));
  return candidates.slice(0, limit).map(({ abs, rel, name, ext }) => ({ abs, rel, name, ext }));
}

function walkRepoFiles(repoRoot, limitOrOptions = MAX_SCAN_FILES) {
  const opts = typeof limitOrOptions === 'object' && limitOrOptions !== null
    ? limitOrOptions
    : { limit: limitOrOptions };
  const limit = Math.max(1, Number(opts.limit) || MAX_SCAN_FILES);
  const useGitTracked = opts.useGitTracked !== false;
  const matchers = buildExcludedDirMatchers(opts.excludeDirs);

  const canonicalRoot = fs.realpathSync(repoRoot);
  if (useGitTracked) {
    const tracked = listGitTrackedRepoFiles(canonicalRoot, matchers, limit);
    if (tracked && tracked.length > 0) {
      return { canonicalRoot, files: tracked, discoverySource: 'git-ls-files' };
    }
  }

  // Breadth-first traversal so root manifests/Dockerfiles and top-level dirs are discovered before deep trees
  const files = [];
  const maxDepth = Math.min(Math.max(1, Number(opts.maxDepth) || MAX_WALK_DEPTH), 64);
  const deadline = Date.now() + Math.max(100, Number(opts.timeoutMs) || DEFAULT_WALK_DEADLINE_MS);
  const visitedDirs = new Set();
  try {
    const rootId = dirIdentityKey(fs.lstatSync(canonicalRoot));
    if (rootId) visitedDirs.add(rootId);
  } catch { /* ignore */ }
  const queue = [{ dir: canonicalRoot, depth: 0 }];
  let qIdx = 0;
  while (qIdx < queue.length && files.length < limit) {
    if (Date.now() > deadline) break;
    const { dir, depth } = queue[qIdx++];
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : (a.name > b.name ? 1 : 0)));
    const subdirs = [];
    for (const ent of entries) {
      if (files.length >= limit || Date.now() > deadline) break;
      const abs = path.join(dir, ent.name);
      let st;
      try {
        st = fs.lstatSync(abs);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        if (depth >= maxDepth) continue;
        const relDir = normalizeRepoRelPath(path.relative(canonicalRoot, abs).replace(/\\/g, '/'));
        if (isDirExcluded(relDir, ent.name, matchers)) continue;
        const id = dirIdentityKey(st);
        if (id && visitedDirs.has(id)) continue;
        if (id) visitedDirs.add(id);
        subdirs.push({ dir: abs, depth: depth + 1 });
      } else if (st.isFile()) {
        const rel = normalizeRepoRelPath(path.relative(canonicalRoot, abs).replace(/\\/g, '/'));
        if (rel && !isRelPathExcluded(rel, matchers)) {
          files.push({ abs, rel, name: ent.name, ext: path.extname(ent.name).toLowerCase() });
        }
      }
    }
    for (const sub of subdirs) {
      queue.push(sub);
    }
  }
  return { canonicalRoot, files, discoverySource: 'fs-walk' };
}

function extractRoutesFromSource(text) {
  const routes = new Set();
  const patterns = [
    /\b(?:app|router|server|fastify|hono|api)\s*\.\s*(?:get|post|put|patch|delete|all|use)\s*\(\s*['"`](\/[^'"`\s\r\n]{0,119})['"`]/gi,
    /@(?:app|router|bp|blueprint)\s*\.\s*(?:get|post|put|patch|delete|route)\s*\(\s*['"](\/[^'"\s\r\n]{0,119})['"]/gi,
    /\b(?:http|mux)\.(?:HandleFunc|Handle)\s*\(\s*["`](\/[^"`\s\r\n]{0,119})["`]/g,
    /\b[A-Za-z_][\w]*\.(?:GET|POST|PUT|PATCH|DELETE|Any|Handle)\s*\(\s*["`](\/[^"`\s\r\n]{0,119})["`]/g,
    /@(?:Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:(?:value|path)\s*=\s*)?"(\/[^"\s\r\n]{0,119})"/g,
    /\bRoute::(?:get|post|put|patch|delete|any)\s*\(\s*['"](\/[^'"\s\r\n]{0,119})['"]/gi,
    /\.\s*route\s*\(\s*"(\/[^"\s\r\n]{0,119})"\s*,/g,
  ];
  for (const re of patterns) {
    let m;
    while ((m = re.exec(text)) !== null) {
      if (m[1] && m[1].startsWith('/')) routes.add(m[1]);
      if (routes.size >= 80) break;
    }
  }
  return [...routes];
}

function extractQueryAndBodyParams(text) {
  const params = new Set();
  const patterns = [
    /\breq\.(?:query|body|params)\.([A-Za-z_][A-Za-z0-9_]{0,32})\b/g,
    /\breq\.(?:query|body|params)\[['"]([A-Za-z_][A-Za-z0-9_-]{0,32})['"]\]/g,
    /\brequest\.(?:args|form|values)\.get\(\s*['"]([A-Za-z_][A-Za-z0-9_-]{0,32})['"]/g,
    /\bc\.(?:Query|Param|PostForm)\(\s*["']([A-Za-z_][A-Za-z0-9_-]{0,32})["']/g,
    /\$_(?:GET|POST|REQUEST)\[['"]([A-Za-z_][A-Za-z0-9_-]{0,32})['"]\]/g,
    /\bsearchParams\.get\(\s*['"]([A-Za-z_][A-Za-z0-9_-]{0,32})['"]/g,
  ];
  for (const re of patterns) {
    let m;
    while ((m = re.exec(text)) !== null) {
      if (SAFE_IDENT_RE.test(m[1])) params.add(m[1]);
      if (params.size >= 40) break;
    }
  }
  return [...params];
}

function detectFrameworksInSource(text, lang) {
  const found = [];
  if (lang === 'javascript' || lang === 'typescript') {
    if (/\bexpress\b/.test(text)) found.push('express');
    if (/\bfastify\b/.test(text)) found.push('fastify');
    if (/\bhono\b/.test(text)) found.push('hono');
    if (/\bnext\//.test(text)) found.push('nextjs');
    if (/\bgraphql\b/i.test(text)) found.push('graphql');
  } else if (lang === 'python') {
    if (/\bfastapi\b/i.test(text)) found.push('fastapi');
    if (/\bflask\b/i.test(text)) found.push('flask');
    if (/\bdjango\b/i.test(text)) found.push('django');
  } else if (lang === 'go') {
    if (/\bgin-gonic\/gin\b/.test(text)) found.push('gin');
    if (/\blabstack\/echo\b/.test(text)) found.push('echo');
    if (/\bnet\/http\b/.test(text)) found.push('net/http');
  } else if (lang === 'rust') {
    if (/\bactix_web\b/.test(text)) found.push('actix-web');
    if (/\baxum\b/.test(text)) found.push('axum');
    if (/\btauri::command\b/.test(text)) found.push('tauri');
  } else if (lang === 'java' || lang === 'kotlin') {
    if (/org\.springframework/.test(text)) found.push('spring');
  } else if (lang === 'ruby') {
    if (/\bActionController\b|\bRails\b/.test(text)) found.push('rails');
    if (/\bsinatra\b/i.test(text)) found.push('sinatra');
  } else if (lang === 'php') {
    if (/\bIlluminate\\|Route::/.test(text)) found.push('laravel');
  } else if (lang === 'csharp') {
    if (/Microsoft\.AspNetCore/.test(text)) found.push('aspnet');
  }
  return found;
}

function loadOpenHttpFindingRoutes(repoRoot, outDir = 'security-audit', peer = null) {
  const routes = new Map();
  // 1. Existing open findings in <outDir>/findings.json
  try {
    const target = resolveContainedPath(repoRoot, path.join(outDir || 'security-audit', 'findings.json'), 'prior findings.json');
    if (fs.existsSync(target.absPath)) {
      assertNotSymlinkIfExists(target.absPath, 'prior findings.json');
      const doc = JSON.parse(readRegularFileBounded(target.absPath, 16 * 1024 * 1024, 'prior findings.json', target.root));
      for (const f of (doc && Array.isArray(doc.findings) ? doc.findings : [])) {
        if (!f || (f.status && f.status !== 'open' && f.status !== 'in-remediation')) continue;
        const route = f.location && typeof f.location.route === 'string' ? f.location.route.trim() : '';
        if (route && route.startsWith('/') && route.length <= 120 && !/\s/.test(route)) {
          if (!routes.has(route)) routes.set(route, f.id || 'TF-OPEN');
        }
      }
    }
  } catch { /* absent or unreadable */ }
  // 2. Open breaches in .edgelord.json
  if (peer && peer.edgelord && Array.isArray(peer.edgelord.breaches)) {
    for (const b of peer.edgelord.breaches) {
      if (!b || (b.status && String(b.status).toLowerCase() === 'closed')) continue;
      const route = typeof b.route === 'string' ? b.route.trim() : (typeof b.endpoint === 'string' ? b.endpoint.trim() : '');
      if (route && route.startsWith('/') && route.length <= 120 && !/\s/.test(route)) {
        if (!routes.has(route)) routes.set(route, b.id || 'EL-OPEN');
      }
    }
  }
  return [...routes.entries()].slice(0, 12).map(([route, id]) => ({ route, id }));
}

function buildSafeExclusionDirs(profile) {
  const candidates = [
    'security-audit',
    '.security-audit',
    'node_modules',
    'target',
    'vendor',
    'sources',
    'dist',
    'build',
    '.venv',
    'venv',
    '__pycache__',
    'eval-fixtures',
    'test/fixtures',
  ];
  const protectedFiles = Array.isArray(profile.protectedFiles) ? profile.protectedFiles : [];
  return candidates.filter((dir) => !protectedFiles.some((pf) => exclusionPatternMatchesFile(dir, pf)));
}

function buildNucleiExcludeTags(profile) {
  const langs = new Set(profile.languages || []);
  const frameworks = new Set(profile.frameworks || []);
  const etags = new Set(['coldfusion', 'adobe', 'sap', 'oracle', 'citrix', 'fortinet', 'cisco', 'paloalto', 'vmware', 'dos', 'fuzz']);
  if (!langs.has('php')) {
    for (const t of ['php', 'wordpress', 'wp-plugin', 'drupal', 'joomla', 'magento', 'laravel', 'symfony']) etags.add(t);
  }
  if (!langs.has('java') && !langs.has('kotlin')) {
    for (const t of ['java', 'spring', 'struts', 'jenkins', 'tomcat', 'jboss', 'weblogic']) etags.add(t);
  }
  if (!langs.has('csharp')) {
    for (const t of ['iis', 'aspnet', 'sharepoint', 'exchange']) etags.add(t);
  }
  if (!langs.has('ruby') && !frameworks.has('rails')) {
    etags.add('rails');
  }
  return [...etags].sort();
}

function analyzeRepoForTuning(repoRoot, options = {}) {
  const { canonicalRoot, files } = walkRepoFiles(repoRoot, {
    limit: options.maxFiles || MAX_SCAN_FILES,
    excludeDirs: options.excludeDirs,
    useGitTracked: options.useGitTracked,
  });
  const peer = options.peer || readPeerContext(canonicalRoot);
  const attackSurface = options.attackSurface !== undefined
    ? options.attackSurface
    : buildAttackSurfaceGraph(canonicalRoot, { skipCodeGraph: Boolean(options.skipCodeGraph || options.skipRustyGraphify) });

  const languages = new Set();
  const frameworks = new Set();
  const iacFrameworks = new Set();
  const dockerfiles = [];
  const openapiSpecs = [];
  const lockfiles = [];
  const packageManifests = [];
  const customSecretEnvKeys = new Set();
  const extractedParams = new Set();
  const extractedRoutes = new Set();
  const sourceDirs = new Set();

  for (const f of files) {
    const lang = EXT_TO_LANG[f.ext];
    if (lang) {
      languages.add(lang);
      const topDir = f.rel.includes('/') ? f.rel.split('/')[0] : '.';
      if (topDir !== '.' && !/^(?:tests?|__tests__|spec|fixtures|mocks)$/i.test(topDir)) {
        sourceDirs.add(topDir);
      }
      try {
        const text = readRegularFileBounded(f.abs, MAX_READ_BYTES, f.rel, canonicalRoot);
        if (!TEST_FILE_RE.test(f.rel)) {
          for (const fw of detectFrameworksInSource(text, lang)) frameworks.add(fw);
          for (const p of extractQueryAndBodyParams(text)) extractedParams.add(p);
          for (const r of extractRoutesFromSource(text)) extractedRoutes.add(r);
        }
        // Detect env key names referenced in code (key names only, NEVER values)
        const envRefRe = /(?:process\.env\.|os\.environ(?:\.get)?\[?['"]|os\.Getenv\(['"]|std::env::var\(['"])([A-Z][A-Z0-9_]{3,48})/g;
        let m;
        while ((m = envRefRe.exec(text)) !== null) {
          if (SECRET_KEY_HINT_RE.test(m[1]) && customSecretEnvKeys.size < 24) {
            customSecretEnvKeys.add(m[1]);
          }
        }
      } catch { /* skip unreadable/oversized */ }
    }

    if (/^dockerfile(?:\..+)?$/i.test(f.name) || f.ext === '.dockerfile') {
      dockerfiles.push(f.rel);
      iacFrameworks.add('dockerfile');
    }
    if (f.ext === '.tf' || f.ext === '.tfvars') iacFrameworks.add('terraform');
    if (f.rel.startsWith('.github/workflows/') && (f.ext === '.yml' || f.ext === '.yaml')) {
      iacFrameworks.add('github_actions');
    }
    if (/^(?:openapi|swagger)\.(?:ya?ml|json)$/i.test(f.name) || /(?:^|\/)(?:openapi|swagger)\.(?:ya?ml|json)$/i.test(f.rel)) {
      openapiSpecs.push(f.rel);
    }
    if (f.name === 'Chart.yaml') iacFrameworks.add('helm');
    if ((f.ext === '.yml' || f.ext === '.yaml') && /(?:k8s|kube|deploy|manifest)/i.test(f.rel)) {
      iacFrameworks.add('kubernetes');
    }
    if (LOCKFILE_NAMES.has(f.name)) lockfiles.push(f.rel);
    if (PACKAGE_MANIFEST_NAMES.has(f.name) || f.ext === '.csproj') packageManifests.push(f.rel);
    if (f.name === 'Cargo.toml') languages.add('rust');
    if (/^\.env\.(?:example|sample|template)$/i.test(f.name)) {
      try {
        const envText = readRegularFileBounded(f.abs, 64 * 1024, f.rel, canonicalRoot);
        let m;
        while ((m = SAFE_ENV_KEY_RE.exec(envText)) !== null) {
          if (SECRET_KEY_HINT_RE.test(m[1]) && customSecretEnvKeys.size < 24) {
            customSecretEnvKeys.add(m[1]);
          }
        }
      } catch { /* ignore */ }
    }
  }

  const attackPaths = (attackSurface && Array.isArray(attackSurface.attackPaths)) ? attackSurface.attackPaths : [];
  const dastTargets = (attackSurface && Array.isArray(attackSurface.dastTargets)) ? attackSurface.dastTargets : [];
  const sinks = new Set();
  const unguardedSinks = new Set();
  const routes = new Set(extractedRoutes);
  const unguardedRoutes = new Set();
  const sinkFiles = new Set();

  for (const p of attackPaths) {
    if (p.sink) sinks.add(p.sink);
    if (p.unguarded && p.sink) unguardedSinks.add(p.sink);
    if (p.entryRoute && p.entryRoute.startsWith('/')) {
      routes.add(p.entryRoute);
      if (p.unguarded) unguardedRoutes.add(p.entryRoute);
    }
    if (p.sinkFile) sinkFiles.add(p.sinkFile);
  }
  for (const t of dastTargets) {
    if (t.route && t.route.startsWith('/')) {
      routes.add(t.route);
      if (t.unguarded) unguardedRoutes.add(t.route);
    }
    for (const s of t.sinks || []) sinks.add(s);
  }

  const protectedFiles = collectProtectedFiles({
    neckbeard: peer && peer.neckbeard,
    vibesRiskByFile: peer && peer.vibesRiskByFile,
  });
  const openFindingRoutes = loadOpenHttpFindingRoutes(canonicalRoot, options.outDir || 'security-audit', peer);

  return {
    repoRoot: canonicalRoot,
    filesScanned: files.length,
    languages: [...languages].sort(),
    frameworks: [...frameworks].sort(),
    iacFrameworks: [...iacFrameworks].sort(),
    dockerfiles: dockerfiles.sort(),
    openapiSpecs: openapiSpecs.sort(),
    lockfiles: lockfiles.sort(),
    packageManifests: packageManifests.sort(),
    sourceDirs: [...sourceDirs].sort(),
    customSecretEnvKeys: [...customSecretEnvKeys].sort(),
    extractedParams: [...extractedParams].sort(),
    sinks: [...sinks].sort(),
    unguardedSinks: [...unguardedSinks].sort(),
    routes: [...routes].sort(),
    unguardedRoutes: [...unguardedRoutes].sort(),
    sinkFiles: [...sinkFiles].sort(),
    protectedFiles,
    openFindingRoutes,
    attackPathCount: attackPaths.length,
    unguardedPathCount: attackPaths.filter((p) => p.unguarded).length,
    hasNeckbeardContext: Boolean(peer && peer.neckbeard),
    hasEdgelordContext: Boolean(peer && peer.edgelord),
  };
}

// ---------------------------------------------------------------------------
// Per-Scanner Custom Config & Defensive Module Builders (All 20 Scanners)
// ---------------------------------------------------------------------------

function buildSemgrepCustomRulesYaml(profile) {
  const rules = [];
  const hasJs = profile.languages.includes('javascript') || profile.languages.includes('typescript');
  const hasPy = profile.languages.includes('python');
  const hasGo = profile.languages.includes('go');
  const hasRust = profile.languages.includes('rust');
  const hasJava = profile.languages.includes('java') || profile.languages.includes('kotlin');
  const hasPhp = profile.languages.includes('php');

  const p = (expr) => formatSemgrepPatternScalar(expr);

  if (hasJs) {
    rules.push(`  - id: tinfoil.js.route-command-injection
    languages: [javascript, typescript]
    severity: ERROR
    message: "Untrusted HTTP input reaches child_process shell execution (CWE-78). Use execFile with static argument arrays."
    metadata:
      cwe: ["CWE-78"]
      owasp: ["A03:2021"]
      category: security
      tinfoil_tuned: true
    pattern-either:
      - pattern: ${p('exec($CMD + $REQ.query.$P, ...)')}
      - pattern: ${p('exec(`...${$REQ.query.$P}...`, ...)')}
      - pattern: ${p('exec($CMD + $REQ.body.$P, ...)')}
      - pattern: ${p('execSync($CMD + $REQ.query.$P, ...)')}
      - pattern: ${p('spawn($BIN, $ARGS, { ..., shell: true, ... })')}`);

    rules.push(`  - id: tinfoil.js.route-sql-concat
    languages: [javascript, typescript]
    severity: ERROR
    message: "Dynamic SQL query string concatenation or interpolation detected (CWE-89). Use parameterized placeholders."
    metadata:
      cwe: ["CWE-89"]
      owasp: ["A03:2021"]
      category: security
      tinfoil_tuned: true
    pattern-either:
      - pattern: ${p('$DB.query(`...${$X}...`, ...)')}
      - pattern: ${p('$DB.query($SQL + $X, ...)')}
      - pattern: ${p('$DB.execute(`...${$X}...`, ...)')}`);

    rules.push(`  - id: tinfoil.js.reflected-html-response
    languages: [javascript, typescript]
    severity: WARNING
    message: "Direct HTML concatenation in HTTP response without output encoding (CWE-79)."
    metadata:
      cwe: ["CWE-79"]
      owasp: ["A03:2021"]
      category: security
      tinfoil_tuned: true
    pattern-either:
      - pattern: ${p('res.send("..." + $X + "...")')}
      - pattern: ${p('res.send(`...${$REQ.query.$P}...`)')}`);

    rules.push(`  - id: tinfoil.js.ssrf-user-controlled-url
    languages: [javascript, typescript]
    severity: ERROR
    message: "Outbound HTTP request appears to accept user-controlled URL input (CWE-918). Enforce strict origin allow-list."
    metadata:
      cwe: ["CWE-918"]
      owasp: ["A10:2021"]
      category: security
      tinfoil_tuned: true
    pattern-either:
      - pattern: ${p('fetch($REQ.query.$P, ...)')}
      - pattern: ${p('fetch($REQ.body.$P, ...)')}
      - pattern: ${p('axios.get($REQ.query.$P, ...)')}`);
  }

  if (hasPy) {
    rules.push(`  - id: tinfoil.python.subprocess-shell-true
    languages: [python]
    severity: ERROR
    message: "subprocess invoked with shell=True (CWE-78). Pass argument list with shell=False."
    metadata:
      cwe: ["CWE-78"]
      owasp: ["A03:2021"]
      category: security
      tinfoil_tuned: true
    pattern-either:
      - pattern: ${p('subprocess.Popen(..., shell=True, ...)')}
      - pattern: ${p('subprocess.run(..., shell=True, ...)')}
      - pattern: ${p('subprocess.call(..., shell=True, ...)')}
      - pattern: ${p('os.system(...)')}`);

    rules.push(`  - id: tinfoil.python.sql-string-format
    languages: [python]
    severity: ERROR
    message: "Formatted SQL query passed to execute() (CWE-89). Use bind parameters."
    metadata:
      cwe: ["CWE-89"]
      owasp: ["A03:2021"]
      category: security
      tinfoil_tuned: true
    pattern-either:
      - pattern: ${p('$CUR.execute(f"...", ...)')}
      - pattern: ${p('$CUR.execute($Q % $X, ...)')}
      - pattern: ${p('$CUR.execute($Q.format(...), ...)')}`);
  }

  if (hasGo) {
    rules.push(`  - id: tinfoil.go.shell-exec-command
    languages: [go]
    severity: ERROR
    message: "Shell interpreter invoked via exec.Command (CWE-78). Invoke target binary directly with argument slice."
    metadata:
      cwe: ["CWE-78"]
      owasp: ["A03:2021"]
      category: security
      tinfoil_tuned: true
    pattern-either:
      - pattern: ${p('exec.Command("sh", "-c", $X)')}
      - pattern: ${p('exec.Command("bash", "-c", $X)')}`);
  }

  if (hasRust) {
    rules.push(`  - id: tinfoil.rust.shell-command-new
    languages: [rust]
    severity: ERROR
    message: "Shell command spawned via std::process::Command (CWE-78). Pass binary and args without sh -c."
    metadata:
      cwe: ["CWE-78"]
      owasp: ["A03:2021"]
      category: security
      tinfoil_tuned: true
    pattern-either:
      - pattern: ${p('Command::new("sh").arg("-c").arg($X)')}
      - pattern: ${p('Command::new("bash").arg("-c").arg($X)')}`);
  }

  if (hasJava) {
    rules.push(`  - id: tinfoil.java.runtime-exec
    languages: [java]
    severity: ERROR
    message: "Runtime.getRuntime().exec() detected (CWE-78). Prefer ProcessBuilder with validated argument array."
    metadata:
      cwe: ["CWE-78"]
      owasp: ["A03:2021"]
      category: security
      tinfoil_tuned: true
    pattern: ${p('Runtime.getRuntime().exec(...)')}`);
  }

  if (hasPhp) {
    rules.push(`  - id: tinfoil.php.superglobal-shell-exec
    languages: [php]
    severity: ERROR
    message: "PHP superglobal passed to OS command execution (CWE-78)."
    metadata:
      cwe: ["CWE-78"]
      owasp: ["A03:2021"]
      category: security
      tinfoil_tuned: true
    pattern-either:
      - pattern: ${p('shell_exec($_GET[$K])')}
      - pattern: ${p('system($_POST[$K])')}`);
  }

  if (rules.length === 0) {
    rules.push(`  - id: tinfoil.generic.hardcoded-private-key-header
    languages: [generic]
    severity: ERROR
    message: "Embedded PEM private key header detected in repository file (CWE-798)."
    metadata:
      cwe: ["CWE-798"]
      owasp: ["A02:2021"]
      category: security
      tinfoil_tuned: true
    pattern: ${p('-----BEGIN PRIVATE KEY-----')}`);
  }

  return [
    '# TinFoil Source-Aware Custom Semgrep Rule Module (auto-generated, read-only)',
    `# Detected languages: ${profile.languages.join(', ') || 'generic'} | Sinks: ${profile.sinks.join(', ') || 'baseline'}`,
    'rules:',
    ...rules,
    '',
  ].join('\n');
}

function buildGitleaksSafePathDirs(profile) {
  const candidates = [
    'security-audit',
    '.security-audit',
    '.local',
    'tests',
    'test',
    '__tests__',
    'fixtures',
    'mocks',
    'sources',
    'eval-fixtures',
  ];
  const protectedFiles = Array.isArray(profile && profile.protectedFiles) ? profile.protectedFiles : [];
  return candidates.filter((dir) => !protectedFiles.some((pf) => exclusionPatternMatchesFile(dir, pf)));
}

function buildGitleaksToml(profile) {
  const allowDirs = buildGitleaksSafePathDirs(profile);
  const pathPatterns = allowDirs.map((dir) => `  '''(^|/)${dir.replace(/\./g, '\\.')}/''',`);
  const lines = [
    '# TinFoil Source-Aware Gitleaks Configuration',
    'title = "TinFoil Source-Tuned Secret Scan"',
    '',
    '[extend]',
    'useDefault = true',
    '',
    '[allowlist]',
    'description = "Exclude TinFoil audit output, synthetic tests, fixtures, and vendored reference trees from secret-noise false positives"',
    'paths = [',
    ...pathPatterns,
    ']',
  ];

  for (const key of profile.customSecretEnvKeys.slice(0, 12)) {
    const safeId = `tinfoil-env-${key.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
    lines.push(
      '',
      '[[rules]]',
      `id = ${JSON.stringify(safeId)}`,
      `description = ${JSON.stringify(`Hardcoded assignment for repository secret key ${key}`)}`,
      `regex = '''(?i)\\b${key}\\b\\s*[:=]\\s*['"]?[A-Za-z0-9_\\-./+=]{16,}['"]?'''`,
      `keywords = [${JSON.stringify(key.toLowerCase())}]`
    );
  }
  lines.push('');
  return lines.join('\n');
}

function buildNucleiDefensiveTemplates(profile) {
  const templates = [];
  const sampleRoutes = profile.routes.length > 0
    ? profile.routes.slice(0, 12).map((r) => r.replace(/:([A-Za-z0-9_]+)/g, '1').replace(/\{[^}]+\}/g, '1'))
    : ['/'];

  // 1. Defensive Security Headers Audit on actual discovered routes
  const headerPaths = sampleRoutes.slice(0, 6).map((r) => `      - "{{BaseURL}}${r.startsWith('/') ? r : `/${r}`}"`).join('\n');
  templates.push({
    fileName: 'tinfoil-custom-security-headers.yaml',
    rationale: `Verifies defensive HTTP security headers (CSP, X-Content-Type-Options, X-Frame-Options) on ${Math.min(6, sampleRoutes.length)} source-discovered route(s).`,
    content: [
      'id: tinfoil-custom-missing-security-headers',
      'info:',
      '  name: Missing Defensive HTTP Security Headers on Application Route',
      '  author: tinfoil-tuner',
      '  severity: low',
      '  description: Defensive check generated from source attack-surface routes verifying baseline browser security headers.',
      '  tags: headers,misconfig,tinfoil-custom',
      '  classification:',
      '    cwe-id: CWE-693',
      '    cvss-score: 3.7',
      'http:',
      '  - method: GET',
      '    path:',
      headerPaths,
      '    stop-at-first-match: true',
      '    matchers-condition: and',
      '    matchers:',
      '      - type: status',
      '        status: [200]',
      '      - type: dsl',
      '        dsl:',
      '          - "!contains(tolower(all_headers), \'x-content-type-options\') && !contains(tolower(all_headers), \'content-security-policy\')"',
      '',
    ].join('\n'),
  });

  // 2. Stack-aware sensitive metadata / config exposure check (strictly read-only GET)
  const exposurePaths = ['/.env', '/.git/config'];
  if (profile.frameworks.includes('spring')) exposurePaths.push('/actuator/env', '/actuator/heapdump');
  if (profile.frameworks.includes('fastapi') || profile.openapiSpecs.length > 0) exposurePaths.push('/openapi.json', '/docs');
  if (profile.frameworks.includes('graphql')) exposurePaths.push('/graphql?query=%7B__schema%7Btypes%7Bname%7D%7D%7D');
  if (profile.languages.includes('go')) exposurePaths.push('/debug/pprof/');
  if (profile.languages.includes('javascript') || profile.languages.includes('typescript')) exposurePaths.push('/package.json');

  templates.push({
    fileName: 'tinfoil-custom-sensitive-exposure.yaml',
    rationale: `Checks ${exposurePaths.length} framework-matched sensitive configuration/debug endpoints (${profile.frameworks.join(', ') || profile.languages.join(', ') || 'web baseline'}).`,
    content: [
      'id: tinfoil-custom-sensitive-config-exposure',
      'info:',
      '  name: Sensitive Environment or Debug Endpoint Exposed',
      '  author: tinfoil-tuner',
      '  severity: high',
      '  description: Read-only diagnostic check for stack-specific configuration, source, or debug endpoints.',
      '  tags: exposure,misconfig,tinfoil-custom',
      '  classification:',
      '    cwe-id: CWE-200',
      '    cvss-score: 7.5',
      'http:',
      '  - method: GET',
      '    path:',
      ...exposurePaths.map((p) => `      - "{{BaseURL}}${p}"`),
      '    matchers-condition: and',
      '    matchers:',
      '      - type: status',
      '        status: [200]',
      '      - type: word',
      '        condition: or',
      '        words:',
      '          - "APP_ENV="',
      '          - "[core]"',
      '          - "\\"__schema\\""',
      '          - "propertySources"',
      '          - "pprof"',
      '',
    ].join('\n'),
  });

  // 3. Unguarded routes CORS credential reflection check (strictly passive header inspection)
  if (profile.unguardedRoutes.length > 0) {
    const unguardedSample = profile.unguardedRoutes
      .slice(0, 8)
      .map((r) => r.replace(/:([A-Za-z0-9_]+)/g, '1').replace(/\{[^}]+\}/g, '1'));
    templates.push({
      fileName: 'tinfoil-custom-unguarded-cors.yaml',
      rationale: `Inspects ${unguardedSample.length} unguarded attack-surface route(s) for permissive credentialed CORS misconfiguration (CWE-942).`,
      content: [
        'id: tinfoil-custom-unguarded-cors-misconfig',
        'info:',
        '  name: Permissive Credentialed CORS on Unguarded Application Route',
        '  author: tinfoil-tuner',
        '  severity: medium',
        '  description: Passive Origin-header check across unguarded routes detected in the TinFoil attack-surface graph.',
        '  tags: cors,misconfig,tinfoil-custom',
        '  classification:',
        '    cwe-id: CWE-942',
        '    cvss-score: 6.5',
        'http:',
        '  - method: GET',
        '    path:',
        ...unguardedSample.map((r) => `      - "{{BaseURL}}${r.startsWith('/') ? r : `/${r}`}"`),
        '    headers:',
        '      Origin: "https://untrusted.example.invalid"',
        '    matchers-condition: and',
        '    matchers:',
        '      - type: word',
        '        part: header',
        '        words:',
        '          - "Access-Control-Allow-Origin: https://untrusted.example.invalid"',
        '          - "Access-Control-Allow-Credentials: true"',
        '        condition: and',
        '',
      ].join('\n'),
    });
  }

  // 4. Closed-loop regression check for open HTTP findings from prior findings.json / .edgelord.json
  const openRoutes = Array.isArray(profile.openFindingRoutes) ? profile.openFindingRoutes : [];
  if (openRoutes.length > 0) {
    const ids = openRoutes.map((r) => r.id).slice(0, 6).join(', ');
    templates.push({
      fileName: 'tinfoil-open-findings-regression.yaml',
      rationale: `Closed-loop HTTP regression check for ${openRoutes.length} previously open route finding(s) (${ids}) so /tinfoil-reverify proves routes stay protected.`,
      content: [
        'id: tinfoil-open-findings-regression',
        'info:',
        '  name: Previously Flagged Sensitive Route Still Exposed Unauthenticated',
        '  author: tinfoil-tuner',
        '  severity: high',
        '  description: Closed-loop regression verification synthesized from open findings and breaches.',
        '  tags: regression,exposure,tinfoil-custom',
        '  classification:',
        '    cwe-id: CWE-284',
        '    cvss-score: 7.5',
        'http:',
        '  - method: GET',
        '    path:',
        ...openRoutes.map((r) => `      - "{{BaseURL}}${r.route}"`),
        '    matchers:',
        '      - type: status',
        '        status: [200]',
        '',
      ].join('\n'),
    });
  }

  return templates;
}

function buildFfufWordlist(profile) {
  const words = new Set([
    '.env',
    'health',
    'healthz',
    'metrics',
    'status',
    'api',
    'api/v1',
    'admin',
    'debug',
    'openapi.json',
    'swagger.json',
    'graphql',
  ]);
  for (const r of profile.routes) {
    const clean = r.replace(/^\/+/, '').replace(/:([A-Za-z0-9_]+)/g, '1').replace(/\{[^}]+\}/g, '1');
    if (clean && clean.length <= 80 && !/\s/.test(clean)) {
      words.add(clean);
      const segs = clean.split('/').filter(Boolean);
      for (const seg of segs) {
        if (seg.length <= 40) words.add(seg);
      }
    }
  }
  if (profile.frameworks.includes('spring')) {
    words.add('actuator');
    words.add('actuator/health');
    words.add('actuator/env');
  }
  if (profile.languages.includes('go')) words.add('debug/pprof');
  if (profile.frameworks.includes('fastapi')) words.add('docs');
  return [...words].sort().join('\n') + '\n';
}

function buildWapitiModules(profile) {
  const mods = new Set(['http_headers', 'csp', 'cookieflags', 'backup', 'methods']);
  if (profile.sinks.includes('sql')) mods.add('sql');
  if (profile.sinks.includes('proc')) mods.add('exec');
  if (profile.sinks.includes('fs')) mods.add('file');
  if (profile.sinks.includes('ssrf')) mods.add('ssrf');
  if (profile.sinks.includes('xss') || profile.routes.length > 0) mods.add('xss');
  return [...mods].sort();
}

function buildNiktoTuning(profile) {
  // Nikto tuning codes: 1=Interesting File, 2=Misconfiguration, 3=Info Disclosure, 4=Injection(XSS), 9=SQLi, b=Software ID
  const codes = new Set(['1', '2', '3', 'b']);
  if (profile.sinks.includes('xss') || profile.routes.length > 0) codes.add('4');
  if (profile.sinks.includes('sql')) codes.add('9');
  return [...codes].sort().join('');
}

function buildCustomConfigsForProfile(profile, options = {}) {
  const requestedTools = Array.isArray(options.tools) && options.tools.length > 0
    ? new Set(options.tools)
    : null;
  const includeTool = (id) => !requestedTools || requestedTools.has(id);

  const artifacts = [];
  const runnerConfigByTool = {};

  const safeExclusions = buildSafeExclusionDirs(profile);
  const register = ({ toolId, kind, fileName, content, rationale, appliedFlag, runnerOptions = {}, signals = [], exclusions = [] }) => {
    const cleanContent = redactEvidence(String(content || '')).text;
    validateGeneratedConfig(toolId, cleanContent, {
      exclusions,
      protectedFiles: profile.protectedFiles || [],
    });
    const sha = sha256Hex(cleanContent);
    artifacts.push({
      toolId,
      category: SCANNER_CATALOG[toolId] ? SCANNER_CATALOG[toolId].category : 'sast',
      kind,
      fileName,
      content: cleanContent,
      bytes: Buffer.byteLength(cleanContent, 'utf8'),
      sha256: sha,
      rationale: sanitizeText(rationale, 240),
      appliedFlag: sanitizeText(appliedFlag, 140),
      signals: signals.slice(0, 12).map((s) => sanitizeText(s, 80)),
      exclusions,
      runnerOptions,
    });
    if (!runnerConfigByTool[toolId]) runnerConfigByTool[toolId] = {};
    Object.assign(runnerConfigByTool[toolId], runnerOptions);
  };

  // 1. Semgrep custom rules module
  if (includeTool('semgrep')) {
    const yaml = buildSemgrepCustomRulesYaml(profile);
    register({
      toolId: 'semgrep',
      kind: 'custom-rule-module',
      fileName: 'semgrep-custom-rules.yaml',
      content: yaml,
      rationale: `Synthesized targeted Semgrep SAST rules for detected language(s) (${profile.languages.join(', ') || 'generic'}) and sinks (${profile.sinks.join(', ') || 'baseline'}).`,
      appliedFlag: '--config <custom-configs/semgrep-custom-rules.yaml>',
      signals: [...profile.languages, ...profile.sinks],
      runnerOptions: { customRulesFile: 'semgrep-custom-rules.yaml' },
    });
  }

  // 2. CodeQL config
  if (includeTool('codeql')) {
    const qlYaml = [
      '# TinFoil Source-Aware CodeQL Analysis Configuration',
      'name: "TinFoil Source-Tuned CodeQL"',
      'queries:',
      '  - uses: security-extended',
      '  - uses: security-and-quality',
      'paths-ignore:',
      '  - "**/node_modules/**"',
      '  - "**/test/**"',
      '  - "**/__tests__/**"',
      '  - "**/fixtures/**"',
      '  - "security-audit/**"',
      ...(profile.sourceDirs.length > 0 ? ['paths:', ...profile.sourceDirs.map((d) => `  - ${yamlScalar(`${d}/**`)}`)] : []),
      '',
    ].join('\n');
    register({
      toolId: 'codeql',
      kind: 'config',
      fileName: 'codeql-config.yml',
      content: qlYaml,
      rationale: `Scoped CodeQL security-extended queries to source director(ies) (${profile.sourceDirs.join(', ') || 'repo root'}) excluding test/fixture noise.`,
      appliedFlag: 'codeql-config.yml (database create --codescanning-config)',
      signals: [...profile.languages, ...profile.sourceDirs],
      runnerOptions: { configFile: 'codeql-config.yml' },
    });
  }

  // 3. Bandit (Python)
  if (includeTool('bandit') && (profile.languages.includes('python') || requestedTools)) {
    const banditYaml = [
      '# TinFoil Source-Aware Bandit Configuration',
      'exclude_dirs:',
      '  - .git',
      '  - .venv',
      '  - venv',
      '  - __pycache__',
      '  - tests',
      '  - security-audit',
      'skips: []',
      '',
    ].join('\n');
    register({
      toolId: 'bandit',
      kind: 'config',
      fileName: 'bandit.yaml',
      content: banditYaml,
      rationale: 'Configured Bandit to scan full Python source tree with zero skipped security checks while excluding virtualenv and test directories.',
      appliedFlag: '-c <custom-configs/bandit.yaml>',
      signals: ['python', ...profile.sinks],
      runnerOptions: { configFile: 'bandit.yaml' },
    });
  }

  // 4. Gosec (Go)
  if (includeTool('gosec') && (profile.languages.includes('go') || requestedTools)) {
    const gosecCfg = JSON.stringify({
      global: {
        nosec: 'false',
        'show-ignored': true,
        audit: true,
      },
      G104: { errors: ['all'] },
    }, null, 2) + '\n';
    register({
      toolId: 'gosec',
      kind: 'config',
      fileName: 'gosec-config.json',
      content: gosecCfg,
      rationale: 'Enabled strict gosec audit mode with #nosec visibility to prevent suppressed Go command/SQL/path findings.',
      appliedFlag: '-conf <custom-configs/gosec-config.json>',
      signals: ['go', ...profile.sinks],
      runnerOptions: { configFile: 'gosec-config.json' },
    });
  }

  // 5. Trivy
  if (includeTool('trivy')) {
    const scanners = ['vuln', 'secret'];
    if (profile.iacFrameworks.length > 0 || profile.dockerfiles.length > 0) scanners.push('misconfig');
    const trivySkips = [...safeExclusions, '.git'];
    const trivyYaml = [
      '# TinFoil Source-Aware Trivy Configuration',
      'scan:',
      '  scanners:',
      ...scanners.map((s) => `    - ${s}`),
      '  skip-dirs:',
      ...trivySkips.map((d) => `    - ${d}`),
      'severity:',
      '  - CRITICAL',
      '  - HIGH',
      '  - MEDIUM',
      '  - LOW',
      '',
    ].join('\n');
    register({
      toolId: 'trivy',
      kind: 'config',
      fileName: 'trivy.yaml',
      content: trivyYaml,
      rationale: `Enabled Trivy scanners (${scanners.join(', ')}) aligned to detected lockfiles (${profile.lockfiles.length}) while skipping build/vendor dirs to prevent timeouts.`,
      appliedFlag: '--config <custom-configs/trivy.yaml>',
      signals: [...profile.lockfiles.slice(0, 4), ...profile.iacFrameworks],
      exclusions: safeExclusions,
      runnerOptions: { configFile: 'trivy.yaml' },
    });
  }

  // 6. Grype
  if (includeTool('grype')) {
    const grypeExcludes = safeExclusions.map((d) => `**/${d}/**`);
    const grypeYaml = [
      '# TinFoil Source-Aware Grype Configuration',
      'by-cve: true',
      'only-fixed: false',
      'exclude:',
      ...grypeExcludes.map((e) => `  - "${e}"`),
      '',
    ].join('\n');
    register({
      toolId: 'grype',
      kind: 'config',
      fileName: 'grype.yaml',
      content: grypeYaml,
      rationale: 'Configured Grype with CVE-grouped reporting (including unfixed CVEs) and excluded build/vendor/fixture directories.',
      appliedFlag: '-c <custom-configs/grype.yaml>',
      signals: profile.lockfiles.slice(0, 6),
      exclusions: safeExclusions,
      runnerOptions: { configFile: 'grype.yaml' },
    });
  }

  // 7. Syft
  if (includeTool('syft')) {
    const syftExcludes = safeExclusions.map((d) => `**/${d}/**`);
    const syftYaml = [
      '# TinFoil Source-Aware Syft SBOM Configuration',
      'exclude:',
      ...syftExcludes.map((e) => `  - "${e}"`),
      'package:',
      '  search-unindexed-archives: false',
      '  search-indexed-archives: false',
      '',
    ].join('\n');
    register({
      toolId: 'syft',
      kind: 'config',
      fileName: 'syft.yaml',
      content: syftYaml,
      rationale: `Scoped Syft CycloneDX SBOM generation for ${profile.lockfiles.length || 'detected'} dependency manifest(s), excluding target/vendor/node_modules/sources to prevent ETIMEDOUT.`,
      appliedFlag: '-c <custom-configs/syft.yaml>',
      signals: profile.lockfiles.slice(0, 6),
      exclusions: safeExclusions,
      runnerOptions: { configFile: 'syft.yaml' },
    });
  }

  // 8. OSV-Scanner
  if (includeTool('osv-scanner')) {
    const osvToml = [
      '# TinFoil Source-Aware OSV-Scanner Configuration',
      `# Detected lockfiles: ${profile.lockfiles.join(', ') || 'none'}`,
      'IgnoredVulns = []',
      '',
    ].join('\n');
    register({
      toolId: 'osv-scanner',
      kind: 'config',
      fileName: 'osv-scanner.toml',
      content: osvToml,
      rationale: 'Configured OSV-Scanner with zero pre-suppressed advisories so all transitive lockfile vulnerabilities are audited.',
      appliedFlag: '--config <custom-configs/osv-scanner.toml>',
      signals: profile.lockfiles.slice(0, 6),
      runnerOptions: { configFile: 'osv-scanner.toml' },
    });
  }

  // 9. Gitleaks (custom rules + default extension)
  if (includeTool('gitleaks')) {
    const glToml = buildGitleaksToml(profile);
    const glExclusions = buildGitleaksSafePathDirs(profile);
    register({
      toolId: 'gitleaks',
      kind: profile.customSecretEnvKeys.length > 0 ? 'custom-rule-module' : 'config',
      fileName: 'gitleaks.toml',
      content: glToml,
      rationale: profile.customSecretEnvKeys.length > 0
        ? `Extended Gitleaks default rules with ${Math.min(12, profile.customSecretEnvKeys.length)} custom secret detector(s) derived from repository env key names.`
        : 'Extended Gitleaks default ruleset with allow-list exclusions for TinFoil audit output, tests, and fixtures.',
      appliedFlag: '-c <custom-configs/gitleaks.toml>',
      signals: profile.customSecretEnvKeys.slice(0, 8),
      exclusions: glExclusions,
      runnerOptions: { configFile: 'gitleaks.toml' },
    });
  }

  // 10. TruffleHog
  if (includeTool('trufflehog')) {
    const excludeTxt = [
      ...safeExclusions.map((d) => `(^|/)${d.replace(/\./g, '\\.')}/`),
      '',
    ].join('\n');
    register({
      toolId: 'trufflehog',
      kind: 'config',
      fileName: 'trufflehog-exclude-paths.txt',
      content: excludeTxt,
      rationale: 'Configured TruffleHog path exclusions for build/vendor directories, audit artifacts, and synthetic test fixtures.',
      appliedFlag: '--exclude-paths <custom-configs/trufflehog-exclude-paths.txt>',
      signals: profile.customSecretEnvKeys.slice(0, 6),
      exclusions: safeExclusions,
      runnerOptions: { excludePathsFile: 'trufflehog-exclude-paths.txt' },
    });
  }

  // 11. Checkov
  if (includeTool('checkov') && (profile.iacFrameworks.length > 0 || requestedTools)) {
    const fws = profile.iacFrameworks.length > 0 ? profile.iacFrameworks : ['dockerfile', 'github_actions'];
    const checkovYaml = [
      '# TinFoil Source-Aware Checkov IaC Configuration',
      'framework:',
      ...fws.map((fw) => `  - ${fw}`),
      'skip-path:',
      ...safeExclusions.map((d) => `  - ${d}`),
      'compact: true',
      'quiet: true',
      '',
    ].join('\n');
    register({
      toolId: 'checkov',
      kind: 'config',
      fileName: 'checkov.yaml',
      content: checkovYaml,
      rationale: `Targeted Checkov exclusively to detected IaC frameworks (${fws.join(', ')}) while excluding build/vendor dirs.`,
      appliedFlag: '--config-file <custom-configs/checkov.yaml>',
      signals: fws,
      exclusions: safeExclusions,
      runnerOptions: { configFile: 'checkov.yaml' },
    });
  }

  // 12. Hadolint (supports ALL discovered Dockerfiles in a single invocation!)
  if (includeTool('hadolint') && (profile.dockerfiles.length > 0 || requestedTools)) {
    const hadolintYaml = [
      '# TinFoil Source-Aware Hadolint Dockerfile Policy',
      'failure-threshold: warning',
      'override:',
      '  error:',
      '    - DL3002', // Last USER should not be root
      '    - DL3004', // Do not use sudo
      '    - DL3020', // Use COPY instead of ADD
      '',
    ].join('\n');
    const dfSummary = profile.dockerfiles.length > 0
      ? `${profile.dockerfiles.length} Dockerfile(s) (${profile.dockerfiles.slice(0, 4).join(', ')}${profile.dockerfiles.length > 4 ? ', ...' : ''})`
      : 'Dockerfile';
    register({
      toolId: 'hadolint',
      kind: 'config',
      fileName: 'hadolint.yaml',
      content: hadolintYaml,
      rationale: `Enforced elevated Dockerfile hardening rules (DL3002/DL3004/DL3020) across ${dfSummary}.`,
      appliedFlag: '--config <custom-configs/hadolint.yaml> <all-discovered-Dockerfiles>',
      signals: profile.dockerfiles.slice(0, 8),
      runnerOptions: {
        configFile: 'hadolint.yaml',
        ...(profile.dockerfiles.length > 0 ? { dockerfile: profile.dockerfiles[0], dockerfiles: profile.dockerfiles } : {}),
      },
    });
  }

  // 13. Nuclei custom defensive check templates + stack-filtered -etags
  if (includeTool('nuclei')) {
    const excludeTags = buildNucleiExcludeTags(profile);
    const tpls = buildNucleiDefensiveTemplates(profile);
    for (const tpl of tpls) {
      register({
        toolId: 'nuclei',
        kind: 'check-template',
        fileName: path.posix.join('nuclei-templates', tpl.fileName),
        content: tpl.content,
        rationale: tpl.rationale,
        appliedFlag: `-t <custom-configs/nuclei-templates/${tpl.fileName}> -etags ${excludeTags.slice(0, 6).join(',')}...`,
        signals: [...profile.frameworks, ...profile.unguardedRoutes.slice(0, 4)],
        runnerOptions: { templatesDir: 'nuclei-templates', excludeTags },
      });
    }
  }

  // 14. ffuf route wordlist
  if (includeTool('ffuf')) {
    const wl = buildFfufWordlist(profile);
    register({
      toolId: 'ffuf',
      kind: 'wordlist',
      fileName: 'ffuf-routes-wordlist.txt',
      content: wl,
      rationale: `Generated source-seeded endpoint discovery wordlist combining ${profile.routes.length} extracted route(s) and stack-specific sensitive paths.`,
      appliedFlag: '-w <custom-configs/ffuf-routes-wordlist.txt>',
      signals: profile.routes.slice(0, 8),
      runnerOptions: { wordlistFile: 'ffuf-routes-wordlist.txt' },
    });
  }

  // 15. OWASP ZAP baseline rules + automation metadata
  if (includeTool('zap')) {
    const zapRules = [
      '# TinFoil Source-Aware OWASP ZAP Baseline Rule Tuning (TAB-separated: ruleId\\tACTION\\tdescription)',
      '10038\tWARN\tContent Security Policy (CSP) Header Not Set',
      '10021\tWARN\tX-Content-Type-Options Header Missing',
      '10020\tWARN\tAnti-clickjacking Header',
      '10098\tWARN\tCross-Domain Misconfiguration',
      '10055\tWARN\tCSP Wildcard / Unsafe Directives',
      '40012\tFAIL\tCross Site Scripting (Reflected)',
      '40018\tFAIL\tSQL Injection',
      '90020\tFAIL\tRemote OS Command Injection',
      '',
    ].join('\n');
    register({
      toolId: 'zap',
      kind: 'config',
      fileName: 'zap-rules.tsv',
      content: zapRules,
      rationale: 'Configured OWASP ZAP baseline rule severities prioritizing reflected XSS, SQLi, OS command injection, and defensive header checks.',
      appliedFlag: '-c <custom-configs/zap-rules.tsv>',
      signals: [...profile.sinks, ...profile.frameworks],
      runnerOptions: { configFile: 'zap-rules.tsv' },
    });
  }

  // 16. Schemathesis plan
  if (includeTool('schemathesis')) {
    const stPlan = JSON.stringify({
      openapiSpec: profile.openapiSpecs[0] || null,
      discoveredRoutes: profile.routes.slice(0, 40),
      checks: [
        'not_a_server_error',
        'status_code_conformance',
        'content_type_conformance',
        'response_schema_conformance',
      ],
    }, null, 2) + '\n';
    register({
      toolId: 'schemathesis',
      kind: 'config',
      fileName: 'schemathesis-plan.json',
      content: stPlan,
      rationale: profile.openapiSpecs[0]
        ? `Linked discovered OpenAPI schema (${profile.openapiSpecs[0]}) with conformance checks across ${profile.routes.length} route(s).`
        : `Captured ${profile.routes.length} source-discovered route(s) and strict API conformance checks for Schemathesis.`,
      appliedFlag: '--checks not_a_server_error,status_code_conformance,content_type_conformance,response_schema_conformance',
      signals: [...profile.openapiSpecs, ...profile.routes.slice(0, 6)],
      runnerOptions: {
        checks: 'not_a_server_error,status_code_conformance,content_type_conformance,response_schema_conformance',
        openapiSpec: profile.openapiSpecs[0] || null,
      },
    });
  }

  // 17. Dalfox parameter list
  if (includeTool('dalfox')) {
    const params = profile.extractedParams.length > 0
      ? profile.extractedParams.slice(0, 20)
      : ['q', 'search', 'redirect', 'next', 'callback'];
    register({
      toolId: 'dalfox',
      kind: 'wordlist',
      fileName: 'dalfox-params.txt',
      content: params.join('\n') + '\n',
      rationale: `Extracted ${params.length} HTTP parameter name(s) from source routes for targeted reflected-output verification.`,
      appliedFlag: `-p ${params[0]} (full list in custom-configs/dalfox-params.txt)`,
      signals: params.slice(0, 8),
      runnerOptions: { param: params[0], paramsFile: 'dalfox-params.txt' },
    });
  }

  // 18. sqlmap diagnostic config (scope-safe defaults, Gate 1 enforced)
  if (includeTool('sqlmap') && (profile.sinks.includes('sql') || requestedTools)) {
    const sqlParams = profile.extractedParams.slice(0, 6).join(',');
    const ini = [
      '# TinFoil Source-Aware sqlmap Diagnostic Config (Gate 1 Scoped & Attested required)',
      '[Request]',
      'randomAgent = False',
      '',
      '[Detection]',
      'level = 1',
      'risk = 1',
      'smart = True',
      ...(sqlParams ? [`# Source-extracted parameter candidates: ${sqlParams}`] : []),
      '',
      '[General]',
      'batch = True',
      'disableColoring = True',
      'ignoreRedirects = True',
      '',
    ].join('\n');
    register({
      toolId: 'sqlmap',
      kind: 'config',
      fileName: 'sqlmap-safe.conf',
      content: ini,
      rationale: 'Generated Gate-1-compliant sqlmap diagnostic config (smart=True, level=1, risk=1, ignoreRedirects=True) focused on detected SQL sinks.',
      appliedFlag: '-c <custom-configs/sqlmap-safe.conf>',
      signals: ['sql', ...profile.extractedParams.slice(0, 5)],
      runnerOptions: { configFile: 'sqlmap-safe.conf' },
    });
  }

  // 19. Nikto tuning profile
  if (includeTool('nikto')) {
    const tuning = buildNiktoTuning(profile);
    const niktoJson = JSON.stringify({
      tuning,
      rationale: 'Stack-tailored Nikto tuning codes focusing on exposure, misconfiguration, software ID, and detected sinks.',
      detectedSinks: profile.sinks,
      detectedFrameworks: profile.frameworks,
    }, null, 2) + '\n';
    register({
      toolId: 'nikto',
      kind: 'config',
      fileName: 'nikto-tuning.json',
      content: niktoJson,
      rationale: `Derived focused Nikto -Tuning ${tuning} profile from detected web stack and sink categories.`,
      appliedFlag: `-Tuning ${tuning}`,
      signals: [...profile.frameworks, ...profile.sinks],
      runnerOptions: { tuning },
    });
  }

  // 20. Wapiti module selection
  if (includeTool('wapiti')) {
    const modules = buildWapitiModules(profile);
    const wapitiJson = JSON.stringify({
      modules,
      detectedSinks: profile.sinks,
      discoveredRoutes: profile.routes.slice(0, 30),
    }, null, 2) + '\n';
    register({
      toolId: 'wapiti',
      kind: 'config',
      fileName: 'wapiti-modules.json',
      content: wapitiJson,
      rationale: `Selected ${modules.length} targeted Wapiti module(s) (${modules.join(', ')}) aligned to detected sinks and HTTP routes.`,
      appliedFlag: `-m ${modules.join(',')}`,
      signals: modules,
      runnerOptions: { modules },
    });
  }

  return { artifacts, runnerConfigByTool };
}

const PINNED_MIRROR_IDS = Object.freeze(['semgrep-rules', 'nuclei-templates']);

function detectAvailablePinnedMirrors(env = process.env) {
  const safeEnv = env || process.env;
  const available = {};
  for (const id of PINNED_MIRROR_IDS) {
    try {
      const mirror = resolvePinnedMirror(id, safeEnv);
      if (!mirror || !mirror.available || mirror.status !== 'verified' || !mirror.mirrorPath) {
        continue;
      }
      const st = assertNotSymlinkIfExists(mirror.mirrorPath, `${id} mirror path`);
      if (!st) continue;
      const dirToValidate = st.isDirectory() ? mirror.mirrorPath : path.dirname(mirror.mirrorPath);
      const validation = validatePinnedMirrorDir(mirror.toolId, dirToValidate, safeEnv);
      if (!validation || !validation.ok) continue;
      available[id] = {
        id: mirror.id,
        toolId: mirror.toolId,
        status: 'verified',
        readOnly: true,
        version: sanitizeText(String(mirror.version || 'unversioned'), 64),
        updatedAt: mirror.updatedAt ? sanitizeText(String(mirror.updatedAt), 64) : null,
        manifestSha256: mirror.manifestSha256 || null,
        verifiedFilesCount: Number(mirror.verifiedFilesCount) || 0,
        locationRef: `$CREW_CONFIG_DIR/datasets/${mirror.id}`,
      };
    } catch {
      // Fail closed: missing, symlinked, tampered, out-of-root, or non-HTTP mirrors are never advertised.
    }
  }
  return available;
}

function renderCustomConfigsReadme(profile, manifestItems, outRel, pinnedMirrors = {}) {
  const mirrorEntries = Object.values(pinnedMirrors || {});
  const lines = [
    '# TinFoil Custom Scanner Configurations & Defensive Modules',
    '',
    'These scanner configurations, rule modules, wordlists, and defensive check templates were automatically synthesized from TinFoil\'s read-only analysis of this repository\'s source code, attack-surface graph, and infrastructure manifests.',
    '',
    '## Source Analysis Summary',
    '',
    `- **Files Analyzed:** ${profile.filesScanned}`,
    `- **Languages:** ${profile.languages.join(', ') || 'none detected'}`,
    `- **Frameworks:** ${profile.frameworks.join(', ') || 'none detected'}`,
    `- **IaC Surfaces:** ${profile.iacFrameworks.join(', ') || 'none detected'}`,
    `- **Discovered Routes / Unguarded Routes:** ${profile.routes.length} / ${profile.unguardedRoutes.length}`,
    `- **Privileged Sinks:** ${profile.sinks.join(', ') || 'none detected'}`,
    ...(mirrorEntries.length > 0
      ? [
        `- **Verified Pinned Local Mirrors (read-only):** ${mirrorEntries.map((m) => `\`${m.id}\` (${m.version}, ${m.verifiedFilesCount} verified file(s), \`${m.locationRef}\`)`).join(', ')}`,
      ]
      : []),
    '',
    '## Generated Copies',
    '',
    '| Tool | Kind | Copy Path | Applied Flag | Rationale |',
    '|---|---|---|---|---|',
  ];
  for (const item of manifestItems) {
    lines.push(`| \`${item.toolId}\` | \`${item.kind}\` | \`${item.relPath}\` | \`${item.appliedFlag}\` | ${item.rationale} |`);
  }
  lines.push(
    '',
    `All copies live under \`${outRel}/custom-configs/\` and are SHA-256 stamped in \`${outRel}/custom-configs/manifest.json\`. Application source code was never modified.`,
    ''
  );
  return lines.join('\n');
}

function evaluateScannerApplicability(toolId, profile, options = {}) {
  const targetUrl = typeof options.targetUrl === 'string' && options.targetUrl.trim() ? options.targetUrl.trim() : null;
  const codeqlDb = typeof options.codeqlDb === 'string' && options.codeqlDb.trim() ? options.codeqlDb.trim() : null;
  const dockerfileOverride = typeof options.dockerfile === 'string' && options.dockerfile.trim() ? options.dockerfile.trim() : null;
  const langs = Array.isArray(profile.languages) ? profile.languages : [];
  const frameworks = Array.isArray(profile.frameworks) ? profile.frameworks : [];
  const iac = Array.isArray(profile.iacFrameworks) ? profile.iacFrameworks : [];
  const dockerfiles = Array.isArray(profile.dockerfiles) ? profile.dockerfiles : [];
  const lockfiles = Array.isArray(profile.lockfiles) ? profile.lockfiles : [];
  const manifests = Array.isArray(profile.packageManifests) ? profile.packageManifests : [];
  const openapiSpecs = Array.isArray(profile.openapiSpecs) ? profile.openapiSpecs : [];
  const routes = Array.isArray(profile.routes) ? profile.routes : [];
  const sinks = Array.isArray(profile.sinks) ? profile.sinks : [];
  const params = Array.isArray(profile.extractedParams) ? profile.extractedParams : [];
  const hasDeps = lockfiles.length > 0 || manifests.length > 0;
  const hasCode = langs.length > 0;
  const hasAnyFiles = (profile.filesScanned || 0) > 0;
  const hasWebSurface = Boolean(targetUrl) || routes.length > 0 || frameworks.length > 0 || openapiSpecs.length > 0;

  switch (toolId) {
    case 'semgrep':
      return hasCode
        ? { applicable: true, reason: `detected source languages: ${langs.join(', ')}`, signals: langs }
        : { applicable: false, reason: 'no supported source code files detected', signals: [] };
    case 'codeql': {
      const hasQlLang = langs.some((l) => CODEQL_LANGS.has(l));
      if (!hasQlLang) {
        return { applicable: false, reason: 'no CodeQL-supported source languages detected', signals: [] };
      }
      if (!codeqlDb) {
        return { applicable: false, reason: 'requires pre-built --codeql-db (not provided)', signals: langs };
      }
      return { applicable: true, reason: `CodeQL DB provided for ${langs.filter((l) => CODEQL_LANGS.has(l)).join(', ')}`, signals: langs };
    }
    case 'bandit':
      return langs.includes('python')
        ? { applicable: true, reason: 'Python source files detected', signals: ['python'] }
        : { applicable: false, reason: 'no Python source files detected', signals: [] };
    case 'gosec':
      return langs.includes('go') || manifests.some((m) => path.posix.basename(m) === 'go.mod')
        ? { applicable: true, reason: 'Go source files or go.mod detected', signals: ['go'] }
        : { applicable: false, reason: 'no Go source files or go.mod detected', signals: [] };
    case 'trivy':
      return (hasDeps || iac.length > 0 || dockerfiles.length > 0 || hasCode)
        ? { applicable: true, reason: 'dependency, IaC, or source files detected', signals: [...lockfiles.slice(0, 3), ...iac] }
        : { applicable: false, reason: 'no scannable manifests, IaC, or source files detected', signals: [] };
    case 'grype':
      return hasDeps
        ? { applicable: true, reason: `dependency manifests detected (${lockfiles.length} lockfile(s), ${manifests.length} manifest(s))`, signals: [...lockfiles, ...manifests].slice(0, 4) }
        : { applicable: false, reason: 'no dependency manifests or lockfiles detected', signals: [] };
    case 'syft':
      return hasDeps
        ? { applicable: true, reason: `package manifests detected for SBOM (${lockfiles.length} lockfile(s), ${manifests.length} manifest(s))`, signals: [...lockfiles, ...manifests].slice(0, 4) }
        : { applicable: false, reason: 'no package manifests or lockfiles detected for SBOM', signals: [] };
    case 'osv-scanner':
      return hasDeps
        ? { applicable: true, reason: `lockfiles/manifests detected (${lockfiles.length} lockfile(s), ${manifests.length} manifest(s))`, signals: [...lockfiles, ...manifests].slice(0, 4) }
        : { applicable: false, reason: 'no lockfiles or dependency manifests detected', signals: [] };
    case 'gitleaks':
      return hasAnyFiles
        ? { applicable: true, reason: 'repository files present for secret scanning', signals: [] }
        : { applicable: false, reason: 'empty repository (zero files)', signals: [] };
    case 'trufflehog':
      return hasAnyFiles
        ? { applicable: true, reason: 'repository files present for secret scanning', signals: [] }
        : { applicable: false, reason: 'empty repository (zero files)', signals: [] };
    case 'checkov':
      return iac.length > 0
        ? { applicable: true, reason: `IaC surfaces detected: ${iac.join(', ')}`, signals: iac }
        : { applicable: false, reason: 'no IaC files (Dockerfile, Terraform, Kubernetes, Helm, GitHub Actions) detected', signals: [] };
    case 'hadolint':
      return (dockerfiles.length > 0 || Boolean(dockerfileOverride))
        ? { applicable: true, reason: `Dockerfile detected (${dockerfileOverride || dockerfiles[0]})`, signals: dockerfiles.length > 0 ? dockerfiles : [dockerfileOverride] }
        : { applicable: false, reason: 'no Dockerfile detected', signals: [] };
    case 'nuclei':
      return hasWebSurface
        ? { applicable: true, reason: targetUrl ? 'live HTTP target supplied for scoped DAST' : 'HTTP/web surface detected', signals: routes.slice(0, 4) }
        : { applicable: false, reason: 'no HTTP target or web routes detected', signals: [] };
    case 'zap':
      return hasWebSurface
        ? { applicable: true, reason: targetUrl ? 'live HTTP target supplied for baseline web scan' : 'HTTP/web surface detected', signals: routes.slice(0, 4) }
        : { applicable: false, reason: 'no HTTP target or web routes detected', signals: [] };
    case 'nikto':
      return hasWebSurface
        ? { applicable: true, reason: targetUrl ? 'live HTTP target supplied for web server check' : 'HTTP/web surface detected', signals: frameworks }
        : { applicable: false, reason: 'no HTTP target or web routes detected', signals: [] };
    case 'wapiti':
      return hasWebSurface
        ? { applicable: true, reason: targetUrl ? 'live HTTP target supplied for web vulnerability scan' : 'HTTP/web surface detected', signals: sinks }
        : { applicable: false, reason: 'no HTTP target or web routes detected', signals: [] };
    case 'ffuf':
      return hasWebSurface
        ? { applicable: true, reason: routes.length > 0 ? `HTTP routes detected (${routes.length})` : 'live HTTP target supplied for endpoint discovery', signals: routes.slice(0, 4) }
        : { applicable: false, reason: 'no HTTP target or web routes detected', signals: [] };
    case 'schemathesis': {
      const targetLooksLikeSpec = Boolean(targetUrl && /\.(?:json|ya?ml)(?:\?|$)/i.test(targetUrl));
      const hasApiSurface = openapiSpecs.length > 0 || targetLooksLikeSpec || frameworks.some((f) => ['fastapi', 'express', 'fastify', 'hono', 'spring', 'gin', 'echo', 'aspnet'].includes(f));
      if (!hasWebSurface) return { applicable: false, reason: 'no HTTP target or API surface detected', signals: [] };
      return hasApiSurface
        ? { applicable: true, reason: openapiSpecs.length > 0 ? `OpenAPI spec detected (${openapiSpecs[0]})` : 'API framework/schema surface detected', signals: openapiSpecs.length > 0 ? openapiSpecs : frameworks }
        : { applicable: false, reason: 'no OpenAPI/Swagger spec or REST API framework detected', signals: [] };
    }
    case 'dalfox': {
      if (!hasWebSurface) return { applicable: false, reason: 'no HTTP target or web surface detected', signals: [] };
      const hasXssOrParams = sinks.includes('xss') || params.length > 0 || routes.length > 0 || frameworks.length > 0;
      return hasXssOrParams
        ? { applicable: true, reason: params.length > 0 ? `HTTP parameters/routes detected (${params.slice(0, 4).join(', ')})` : 'web route surface detected', signals: params.slice(0, 4) }
        : { applicable: false, reason: 'no web routes or reflected parameter surface detected', signals: [] };
    }
    case 'sqlmap':
      if (!hasWebSurface) return { applicable: false, reason: 'no HTTP target or web surface detected', signals: [] };
      return sinks.includes('sql')
        ? { applicable: true, reason: 'SQL sink detected in source code', signals: ['sql'] }
        : { applicable: false, reason: 'no SQL sinks detected in source code', signals: [] };
    default:
      return { applicable: false, reason: `unknown scanner "${toolId}"`, signals: [] };
  }
}

function selectApplicableScanners(profile, options = {}) {
  const candidates = Array.isArray(options.candidates) && options.candidates.length > 0
    ? options.candidates
    : Object.keys(SCANNER_CATALOG);
  const includeDast = options.includeDast !== undefined
    ? Boolean(options.includeDast)
    : Boolean(options.targetUrl);

  const applicable = [];
  const skippedNotApplicable = [];

  for (const id of candidates) {
    const spec = SCANNER_CATALOG[id];
    if (!spec) continue;
    if (spec.requiresDastGate && !includeDast) {
      skippedNotApplicable.push({
        id,
        category: spec.category,
        reason: 'active DAST scanner skipped (no --target URL supplied)',
        signals: [],
      });
      continue;
    }
    const verdict = evaluateScannerApplicability(id, profile, options);
    if (verdict.applicable) {
      applicable.push({ id, category: spec.category, reason: verdict.reason, signals: verdict.signals });
    } else {
      skippedNotApplicable.push({ id, category: spec.category, reason: verdict.reason, signals: verdict.signals });
    }
  }

  return {
    applicable,
    applicableIds: applicable.map((a) => a.id),
    skippedNotApplicable,
    notApplicableDisclosures: skippedNotApplicable.map((s) => `${s.id} (not applicable: ${s.reason})`),
  };
}

function generateCustomConfigs({
  repoRoot = process.cwd(),
  outDir = 'security-audit',
  attackSurface = null,
  tools = [],
  allScanners = false,
  targetUrl = null,
  codeqlDb = null,
  dockerfile = null,
  excludeDirs = undefined,
  skipCodeGraph = false,
  skipRustyGraphify = false,
  env = process.env,
} = {}) {
  const effectiveSkipCodeGraph = Boolean(skipCodeGraph || skipRustyGraphify);
  const profile = analyzeRepoForTuning(repoRoot, {
    attackSurface: attackSurface || undefined,
    outDir,
    excludeDirs,
    skipCodeGraph: effectiveSkipCodeGraph,
    skipRustyGraphify: effectiveSkipCodeGraph,
  });

  // Smart applicability selection is the DEFAULT unless explicit tools or allScanners=true are provided
  let selectedTools = Array.isArray(tools) && tools.length > 0 ? tools : [];
  let applicability = null;
  if (selectedTools.length === 0 && allScanners) {
    selectedTools = Object.keys(SCANNER_CATALOG);
  } else if (selectedTools.length === 0 && !allScanners) {
    const hasWebOrTarget = Boolean(targetUrl) || profile.routes.length > 0 || profile.frameworks.length > 0 || profile.openapiSpecs.length > 0;
    applicability = selectApplicableScanners(profile, {
      targetUrl,
      codeqlDb,
      dockerfile,
      includeDast: hasWebOrTarget,
    });
    selectedTools = applicability.applicableIds;
  }

  const { artifacts } = buildCustomConfigsForProfile(profile, { tools: selectedTools });

  const outInfo = resolveContainedPath(profile.repoRoot, outDir, 'artifact output directory');
  const outRel = outInfo.relPosix || 'security-audit';
  const customRoot = resolveContainedPath(profile.repoRoot, path.join(outRel, 'custom-configs'), 'custom-configs directory');

  const manifestItems = [];
  const runnerOptionsByTool = {};

  for (const art of artifacts) {
    const relUnderCustom = normalizeRepoRelPath(art.fileName);
    const target = resolveContainedPath(customRoot.absPath, relUnderCustom, `custom config ${relUnderCustom}`);
    writeAtomicNoFollow(target.absPath, art.content, `custom config ${relUnderCustom}`, 0o644, customRoot.root);
    const fullRel = path.posix.join(outRel, 'custom-configs', relUnderCustom);

    // Resolve concrete paths for engine/runner.js
    const resolvedOpts = {};
    if (art.runnerOptions.configFile) resolvedOpts.configPath = target.absPath;
    if (art.runnerOptions.customRulesFile) resolvedOpts.customRules = target.absPath;
    if (art.runnerOptions.excludePathsFile) resolvedOpts.excludePaths = target.absPath;
    if (art.runnerOptions.wordlistFile) resolvedOpts.wordlist = target.absPath;
    if (art.runnerOptions.templatesDir) {
      const tplDirTarget = resolveContainedPath(customRoot.absPath, art.runnerOptions.templatesDir, 'nuclei custom templates dir');
      resolvedOpts.templates = [tplDirTarget.absPath];
    }
    if (art.runnerOptions.dockerfile) {
      resolvedOpts.dockerfile = resolveContainedPath(profile.repoRoot, art.runnerOptions.dockerfile, 'Dockerfile').absPath;
    }
    if (Array.isArray(art.runnerOptions.dockerfiles) && art.runnerOptions.dockerfiles.length > 0) {
      resolvedOpts.dockerfiles = art.runnerOptions.dockerfiles.map((df) =>
        resolveContainedPath(profile.repoRoot, df, `Dockerfile ${df}`).absPath
      );
    }
    if (Array.isArray(art.runnerOptions.excludeTags) && art.runnerOptions.excludeTags.length > 0) {
      resolvedOpts.excludeTags = art.runnerOptions.excludeTags;
    }
    if (art.runnerOptions.tuning) resolvedOpts.tuning = art.runnerOptions.tuning;
    if (art.runnerOptions.modules) resolvedOpts.modules = art.runnerOptions.modules;
    if (art.runnerOptions.checks) resolvedOpts.checks = art.runnerOptions.checks;
    if (art.runnerOptions.param) resolvedOpts.param = art.runnerOptions.param;

    if (!runnerOptionsByTool[art.toolId]) runnerOptionsByTool[art.toolId] = {};
    Object.assign(runnerOptionsByTool[art.toolId], resolvedOpts);

    manifestItems.push({
      toolId: art.toolId,
      category: art.category,
      kind: art.kind,
      relPath: fullRel,
      bytes: art.bytes,
      sha256: art.sha256,
      rationale: art.rationale,
      appliedFlag: art.appliedFlag,
      signals: art.signals,
    });
  }

  const pinnedMirrors = detectAvailablePinnedMirrors(env);
  const hasPinnedMirrors = Object.keys(pinnedMirrors).length > 0;

  const readmeText = renderCustomConfigsReadme(profile, manifestItems, outRel, pinnedMirrors);
  const readmeTarget = resolveContainedPath(customRoot.absPath, 'README.md', 'custom-configs README.md');
  writeAtomicNoFollow(readmeTarget.absPath, readmeText, 'custom-configs README.md', 0o644, customRoot.root);

  const manifestDoc = {
    schemaVersion: 1,
    generatedAtUtc: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    outDir: `${outRel}/custom-configs`,
    readmeRel: `${outRel}/custom-configs/README.md`,
    profile: {
      filesScanned: profile.filesScanned,
      languages: profile.languages,
      frameworks: profile.frameworks,
      iacFrameworks: profile.iacFrameworks,
      routesCount: profile.routes.length,
      unguardedRoutesCount: profile.unguardedRoutes.length,
      sinks: profile.sinks,
      unguardedSinks: profile.unguardedSinks,
      lockfilesCount: profile.lockfiles.length,
      customSecretEnvKeysCount: profile.customSecretEnvKeys.length,
      protectedPathsVerified: (profile.protectedFiles || []).length,
      openRegressionRoutesCount: (profile.openFindingRoutes || []).length,
    },
    exclusionsApplied: buildSafeExclusionDirs(profile),
    ...(hasPinnedMirrors ? { pinnedMirrors } : {}),
    configs: manifestItems,
  };

  const manifestTarget = resolveContainedPath(customRoot.absPath, 'manifest.json', 'custom-configs manifest.json');
  writeAtomicNoFollow(manifestTarget.absPath, JSON.stringify(manifestDoc, null, 2) + '\n', 'custom-configs manifest.json', 0o644, customRoot.root);

  return {
    manifestRel: `${outRel}/custom-configs/manifest.json`,
    readmeRel: `${outRel}/custom-configs/README.md`,
    manifest: manifestDoc,
    profile,
    applicability,
    runnerOptionsByTool,
  };
}

function loadExistingCustomConfigs(repoRoot, outDir = 'security-audit') {
  try {
    const outInfo = resolveContainedPath(repoRoot, outDir, 'artifact output directory');
    const outRel = outInfo.relPosix || 'security-audit';
    const target = resolveContainedPath(repoRoot, path.join(outRel, 'custom-configs', 'manifest.json'), 'custom-configs manifest.json');
    if (!fs.existsSync(target.absPath)) return null;
    assertNotSymlinkIfExists(target.absPath, 'custom-configs manifest.json');
    const raw = readRegularFileBounded(target.absPath, 2 * 1024 * 1024, 'custom-configs manifest.json', target.root);
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.configs)) return null;
    return parsed;
  } catch {
    return null;
  }
}

module.exports = {
  analyzeRepoForTuning,
  detectAvailablePinnedMirrors,
  evaluateScannerApplicability,
  selectApplicableScanners,
  buildCustomConfigsForProfile,
  generateCustomConfigs,
  loadExistingCustomConfigs,
  buildSemgrepCustomRulesYaml,
  formatSemgrepPatternScalar,
  buildGitleaksToml,
  buildNucleiDefensiveTemplates,
  buildNucleiExcludeTags,
  buildSafeExclusionDirs,
  buildFfufWordlist,
  buildWapitiModules,
  buildNiktoTuning,
};
