'use strict';
// Zero-Dependency Package-to-Entrypoint SBOM Reachability Resolver (engine/sbom-reach.js).
//
// Scans non-test repository source files (JS/TS, Python, Go, Rust) under strict read-only,
// symlink-safe, and bounded constraints (<= 600 files, <= 512 KiB per file), extracts
// third-party package imports, and joins them onto `attackSurface.reachableByFile` so every
// dependency resolves to a deterministic reachability + VEX record:
//   - 1.00 (`affected`)            : imported by an unguarded entry-reachable file
//   - 0.75 (`affected`)            : imported by a guarded entry-reachable file
//   - 0.45 (`under_investigation`) : imported in non-entry production source
//   - 0.25 (`not_affected`)        : unused or dev-only dependency
//
// Security invariants:
//   - Strictly read-only on application source code; zero network I/O (`--enclave` safe).
//   - Symlink-safe bounded reads via lib/fs-safe.js (`resolveContainedPath`,
//     `assertNotSymlinkIfExists`, `readRegularFileBounded`) and O_NOFOLLOW.
//   - RT-GATE-01 path hygiene via lib/censor.js (`normalizeRepoRelPath`, `sanitizeText`).
//   - Null-prototype lookup tables prevent prototype-key collisions on package names.

const fs = require('fs');
const Module = require('module');
const path = require('path');

const {
  assertJsonDepth,
  assertNotSymlinkIfExists,
  isPlainObject,
  readRegularFileBounded,
  resolveContainedPath,
} = require('../lib/fs-safe');
const { normalizeRepoRelPath, sanitizeText } = require('../lib/censor');
const { normalizePackageName } = require('./ingest/common');
const { analyzeFileSecuritySignals, toRepoRelPath } = require('./attack-graph');

const MAX_FILES_SCANNED = 600;
const MAX_SOURCE_FILE_BYTES = 512 * 1024; // 512 KiB per source file
const MAX_MANIFEST_BYTES = 512 * 1024;    // 512 KiB per root manifest
const MAX_LOCAL_IMPORT_DEPTH = 8;

const REACHABILITY_FACTORS = Object.freeze({
  unguardedEntry: 1.0,
  guardedEntry: 0.75,
  nonEntryImport: 0.45,
  unusedOrDevOnly: 0.25,
});

const VEX_STATUS = Object.freeze({
  affected: 'affected',
  underInvestigation: 'under_investigation',
  notAffected: 'not_affected',
});

const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'target', 'dist', 'build', 'out', 'coverage', '.next', '.nuxt',
  '.venv', 'venv', '__pycache__', 'vendor', 'sources', 'eval-fixtures', '.local',
  '.security-audit', 'security-audit',
  'rustygraphify-out', '.maestro', '.sloptimize', '.ai-audit', '.cache',
]);

const JS_TS_EXTS = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.mts', '.cts']);
const CODE_EXTS = new Set([...JS_TS_EXTS, '.py', '.go', '.rs']);
const LOCAL_RESOLVE_EXTS = Object.freeze(['.js', '.ts', '.mjs', '.cjs', '.jsx', '.tsx', '.py', '.go', '.rs']);

const TEST_FILE_RE = /(?:^|\/)(?:__tests__|tests?|spec|fixtures|mocks)\/|\.(?:test|spec)\.[a-z0-9]+$|(?:^|\/)test_[^/]+\.py$|_test\.(?:go|py)$/i;

const NODE_BUILTINS = new Set(
  (Array.isArray(Module.builtinModules) ? Module.builtinModules : [])
    .flatMap((m) => {
      const clean = String(m || '').replace(/^node:/, '');
      return clean ? [clean, clean.split('/')[0]] : [];
    })
);

const PYTHON_STDLIB = new Set([
  '__future__', 'abc', 'aifc', 'argparse', 'array', 'ast', 'asynchat', 'asyncio', 'asyncore',
  'atexit', 'audioop', 'base64', 'bdb', 'binascii', 'binhex', 'bisect', 'builtins', 'bz2',
  'calendar', 'cgi', 'cgitb', 'chunk', 'cmath', 'cmd', 'code', 'codecs', 'codeop', 'collections',
  'colorsys', 'compileall', 'concurrent', 'configparser', 'contextlib', 'contextvars', 'copy',
  'copyreg', 'cprofile', 'crypt', 'csv', 'ctypes', 'curses', 'dataclasses', 'datetime', 'dbm',
  'decimal', 'difflib', 'dis', 'distutils', 'doctest', 'email', 'encodings', 'enum', 'errno',
  'faulthandler', 'fcntl', 'filecmp', 'fileinput', 'fnmatch', 'formatter', 'fractions', 'ftplib',
  'functools', 'gc', 'getopt', 'getpass', 'gettext', 'glob', 'graphlib', 'grp', 'gzip', 'hashlib',
  'heapq', 'hmac', 'html', 'http', 'idlelib', 'imaplib', 'imghdr', 'imp', 'importlib', 'inspect',
  'io', 'ipaddress', 'itertools', 'json', 'keyword', 'lib2to3', 'linecache', 'locale', 'logging',
  'lzma', 'mailbox', 'mailcap', 'marshal', 'math', 'mimetypes', 'mmap', 'modulefinder', 'msilib',
  'msvcrt', 'multiprocessing', 'netrc', 'nis', 'nntplib', 'numbers', 'operator', 'optparse', 'os',
  'ossaudiodev', 'parser', 'pathlib', 'pdb', 'pickle', 'pickletools', 'pipes', 'pkgutil',
  'platform', 'plistlib', 'poplib', 'posix', 'posixpath', 'pprint', 'profile', 'pstats', 'pty',
  'pwd', 'py_compile', 'pyclbr', 'pydoc', 'queue', 'quopri', 'random', 're', 'readline', 'reprlib',
  'resource', 'rlcompleter', 'runpy', 'sched', 'secrets', 'select', 'selectors', 'shelve', 'shlex',
  'shutil', 'signal', 'site', 'smtpd', 'smtplib', 'sndhdr', 'socket', 'socketserver', 'spwd',
  'sqlite3', 'ssl', 'stat', 'statistics', 'string', 'stringprep', 'struct', 'subprocess', 'sunau',
  'symtable', 'sys', 'sysconfig', 'syslog', 'tabnanny', 'tarfile', 'telnetlib', 'tempfile',
  'termios', 'test', 'textwrap', 'threading', 'time', 'timeit', 'tkinter', 'token', 'tokenize',
  'tomllib', 'trace', 'traceback', 'tracemalloc', 'tty', 'turtle', 'turtledemo', 'types', 'typing',
  'unicodedata', 'unittest', 'urllib', 'uu', 'uuid', 'venv', 'warnings', 'wave', 'weakref',
  'webbrowser', 'winreg', 'winsound', 'wsgiref', 'xdrlib', 'xml', 'xmlrpc', 'zipapp', 'zipfile',
  'zipimport', 'zlib', 'zoneinfo',
]);

// Common Python import-module -> canonical PyPI distribution name aliases.
const PYTHON_IMPORT_TO_PYPI = Object.freeze({
  bs4: 'beautifulsoup4',
  crypto: 'pycryptodome',
  cv2: 'opencv-python',
  dateutil: 'python-dateutil',
  dotenv: 'python-dotenv',
  jwt: 'pyjwt',
  mysqldb: 'mysqlclient',
  openssl: 'pyopenssl',
  pil: 'pillow',
  sklearn: 'scikit-learn',
  yaml: 'pyyaml',
});

const PYPI_TO_PYTHON_IMPORT = Object.freeze(
  Object.fromEntries(Object.entries(PYTHON_IMPORT_TO_PYPI).map(([imp, dist]) => [dist, imp]))
);

const RUST_BUILTINS = new Set([
  'crate', 'self', 'super', 'std', 'core', 'alloc', 'proc_macro', 'test',
]);

// ---------------------------------------------------------------------------
// Comment Stripping (Linear O(N), String-Aware, Zero Regex Backtracking)
// ---------------------------------------------------------------------------

function stripCStyleComments(source, { isRust = false, isGo = false } = {}) {
  const src = String(source || '');
  const len = src.length;
  let out = '';
  let i = 0;

  while (i < len) {
    const ch = src[i];
    const next = i + 1 < len ? src[i + 1] : '';

    // Double-quoted strings (all C-style languages)
    if (ch === '"') {
      out += ch;
      i += 1;
      while (i < len) {
        const c = src[i];
        out += c;
        i += 1;
        if (c === '\\' && i < len) {
          out += src[i];
          i += 1;
        } else if (c === '"') {
          break;
        }
      }
      continue;
    }

    // Single-quoted strings (JS/TS only; in Rust single quotes are lifetimes/chars, in Go runes)
    if (ch === '\'' && !isRust && !isGo) {
      out += ch;
      i += 1;
      while (i < len) {
        const c = src[i];
        out += c;
        i += 1;
        if (c === '\\' && i < len) {
          out += src[i];
          i += 1;
        } else if (c === '\'') {
          break;
        }
      }
      continue;
    }

    // Backtick strings (JS/TS template literals & Go raw strings)
    if (ch === '`' && !isRust) {
      out += ch;
      i += 1;
      while (i < len) {
        const c = src[i];
        out += c;
        i += 1;
        if (!isGo && c === '\\' && i < len) {
          out += src[i];
          i += 1;
        } else if (c === '`') {
          break;
        }
      }
      continue;
    }

    // Single-line comment //
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < len && src[i] !== '\n') i += 1;
      continue;
    }

    // Block comment /* ... */ (supports Rust nested block comments)
    if (ch === '/' && next === '*') {
      let depth = 1;
      i += 2;
      while (i < len && depth > 0) {
        if (src[i] === '\n') {
          out += '\n';
          i += 1;
        } else if (isRust && src[i] === '/' && src[i + 1] === '*') {
          depth += 1;
          i += 2;
        } else if (src[i] === '*' && src[i + 1] === '/') {
          depth -= 1;
          i += 2;
        } else {
          i += 1;
        }
      }
      out += ' ';
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

function stripPythonCommentsAndDocstrings(source) {
  const src = String(source || '');
  const len = src.length;
  let out = '';
  let i = 0;

  while (i < len) {
    const ch = src[i];

    // Triple-quoted strings / docstrings (replace interior with spaces, keeping newlines)
    if ((ch === '"' || ch === '\'') && src[i + 1] === ch && src[i + 2] === ch) {
      const q = ch;
      out += q + q + q;
      i += 3;
      while (i < len) {
        const c = src[i];
        if (c === '\\' && i + 1 < len) {
          if (src[i + 1] === '\n') out += '\n';
          i += 2;
        } else if (c === q && src[i + 1] === q && src[i + 2] === q) {
          out += q + q + q;
          i += 3;
          break;
        } else {
          out += c === '\n' ? '\n' : ' ';
          i += 1;
        }
      }
      continue;
    }

    // Single-line string literal
    if (ch === '"' || ch === '\'') {
      const q = ch;
      out += ch;
      i += 1;
      while (i < len) {
        const c = src[i];
        out += c;
        i += 1;
        if (c === '\\' && i < len) {
          out += src[i];
          i += 1;
        } else if (c === q || c === '\n') {
          break;
        }
      }
      continue;
    }

    // Line comment #
    if (ch === '#') {
      i += 1;
      while (i < len && src[i] !== '\n') i += 1;
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

// ---------------------------------------------------------------------------
// Safe Repo File Walking & Root Manifest Readers (Strictly Read-Only)
// ---------------------------------------------------------------------------

function walkRepoSourceFiles(canonRoot, maxFiles = MAX_FILES_SCANNED) {
  const files = [];
  let skippedSymlinks = 0;
  const stack = [canonRoot];

  while (stack.length > 0 && files.length < maxFiles) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true })
        .sort((a, b) => (a.name < b.name ? -1 : (a.name > b.name ? 1 : 0)));
    } catch {
      continue;
    }
    const subdirs = [];
    for (const ent of entries) {
      if (files.length >= maxFiles) break;
      const full = path.join(dir, ent.name);
      let st;
      try {
        st = assertNotSymlinkIfExists(full, ent.name);
      } catch {
        skippedSymlinks += 1;
        continue;
      }
      if (!st) continue;
      if (st.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) continue;
        subdirs.push(full);
      } else if (st.isFile()) {
        const ext = path.extname(ent.name).toLowerCase();
        if (!CODE_EXTS.has(ext)) continue;
        const rel = toRepoRelPath(full, canonRoot);
        if (!rel || TEST_FILE_RE.test(rel)) continue;
        files.push(rel);
      }
    }
    // Push in reverse so stack.pop() visits subdirectories in ascending lexicographical order
    for (let i = subdirs.length - 1; i >= 0; i -= 1) {
      stack.push(subdirs[i]);
    }
  }

  files.sort();
  return { files, skippedSymlinks };
}

function tryReadRootManifest(canonRoot, relName, counter) {
  try {
    const info = resolveContainedPath(canonRoot, relName, relName);
    const st = assertNotSymlinkIfExists(info.absPath, relName);
    if (!st || !st.isFile()) return null;
    const text = readRegularFileBounded(info.absPath, MAX_MANIFEST_BYTES, relName, canonRoot);
    return { relPath: info.relPosix, text };
  } catch (err) {
    const msg = String(err && err.message || '');
    if (counter && /symlink/i.test(msg)) counter.skippedSymlinks += 1;
    return null;
  }
}

function parseRootManifests(canonRoot, extraDeclared = []) {
  const declared = new Set();
  const manifestsParsed = [];
  const manifestCounter = { skippedSymlinks: 0 };
  let goModulePath = '';
  const goModRequires = new Set();
  let cargoPackageName = '';
  const cargoDeps = new Map(); // underscore_ident -> canonical Cargo dep name

  const addDeclared = (raw) => {
    const norm = normalizePackageName(raw);
    if (norm) declared.add(norm);
    return norm;
  };

  if (Array.isArray(extraDeclared)) {
    for (const item of extraDeclared) {
      if (typeof item === 'string') addDeclared(item);
      else if (item && typeof item === 'object' && typeof item.name === 'string') {
        addDeclared(item.name);
      }
    }
  }

  // 1. package.json (Node / JS / TS)
  const pkgJson = tryReadRootManifest(canonRoot, 'package.json', manifestCounter);
  if (pkgJson) {
    try {
      const parsed = JSON.parse(pkgJson.text);
      assertJsonDepth(parsed, 16);
      if (isPlainObject(parsed)) {
        manifestsParsed.push(pkgJson.relPath);
        for (const section of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
          if (isPlainObject(parsed[section])) {
            for (const depName of Object.keys(parsed[section])) {
              addDeclared(depName);
            }
          }
        }
      }
    } catch { /* ignore malformed package.json */ }
  }

  // 2. requirements.txt / requirements-dev.txt (Python)
  for (const reqFile of ['requirements.txt', 'requirements-dev.txt']) {
    const req = tryReadRootManifest(canonRoot, reqFile, manifestCounter);
    if (!req) continue;
    manifestsParsed.push(req.relPath);
    for (const rawLine of req.text.split(/\r?\n/)) {
      const line = rawLine.replace(/#.*$/, '').trim();
      if (!line || line.startsWith('-') || line.includes('://')) continue;
      const m = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]{0,100})/);
      if (m) addDeclared(m[1]);
    }
  }

  // 3. pyproject.toml (Python PEP 621 & Poetry)
  const pyproj = tryReadRootManifest(canonRoot, 'pyproject.toml', manifestCounter);
  if (pyproj) {
    manifestsParsed.push(pyproj.relPath);
    const lines = pyproj.text.split(/\r?\n/);
    let section = '';
    let inDepsArray = false;
    for (const rawLine of lines) {
      const line = rawLine.replace(/#.*$/, '').trim();
      if (!line) continue;
      const secMatch = line.match(/^\[([^\]]+)\]$/);
      if (secMatch) {
        section = secMatch[1].trim().toLowerCase();
        inDepsArray = false;
        continue;
      }
      if (section === 'project' && /^dependencies\s*=\s*\[/.test(line)) {
        inDepsArray = !line.includes(']');
        for (const sm of line.matchAll(/['"]([A-Za-z0-9][A-Za-z0-9._-]{0,100})/g)) {
          addDeclared(sm[1]);
        }
        continue;
      }
      if (inDepsArray) {
        for (const sm of line.matchAll(/['"]([A-Za-z0-9][A-Za-z0-9._-]{0,100})/g)) {
          addDeclared(sm[1]);
        }
        if (line.includes(']')) inDepsArray = false;
        continue;
      }
      if (section.startsWith('project.optional-dependencies')) {
        for (const sm of line.matchAll(/['"]([A-Za-z0-9][A-Za-z0-9._-]{0,100})/g)) {
          addDeclared(sm[1]);
        }
        continue;
      }
      if (/^tool\.poetry\.(?:dev-)?dependencies$|^tool\.poetry\.group\.[^.]+\.dependencies$/.test(section)) {
        const kv = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]{0,100})\s*=/);
        if (kv && kv[1].toLowerCase() !== 'python') addDeclared(kv[1]);
      }
    }
  }

  // 4. go.mod (Go)
  const goMod = tryReadRootManifest(canonRoot, 'go.mod', manifestCounter);
  if (goMod) {
    manifestsParsed.push(goMod.relPath);
    const lines = goMod.text.split(/\r?\n/);
    let inRequireBlock = false;
    for (const rawLine of lines) {
      const line = rawLine.replace(/\/\/.*$/, '').trim();
      if (!line) continue;
      const modMatch = line.match(/^module\s+(\S+)/);
      if (modMatch) {
        goModulePath = modMatch[1].replace(/^["`]|["`]$/g, '');
        continue;
      }
      if (/^require\s*\($/.test(line)) {
        inRequireBlock = true;
        continue;
      }
      if (inRequireBlock && line === ')') {
        inRequireBlock = false;
        continue;
      }
      const reqMatch = inRequireBlock
        ? line.match(/^([A-Za-z0-9._-]+\.[A-Za-z0-9._/-]+)\s+\S+/)
        : line.match(/^require\s+([A-Za-z0-9._-]+\.[A-Za-z0-9._/-]+)\s+\S+/);
      if (reqMatch) {
        const norm = addDeclared(reqMatch[1]);
        if (norm) goModRequires.add(norm);
      }
    }
  }

  // 5. Cargo.toml (Rust)
  const cargoToml = tryReadRootManifest(canonRoot, 'Cargo.toml', manifestCounter);
  if (cargoToml) {
    manifestsParsed.push(cargoToml.relPath);
    const lines = cargoToml.text.split(/\r?\n/);
    let section = '';
    for (const rawLine of lines) {
      const line = rawLine.replace(/#.*$/, '').trim();
      if (!line) continue;
      const secMatch = line.match(/^\[([^\]]+)\]$/);
      if (secMatch) {
        section = secMatch[1].trim();
        const subDep = section.match(/^(?:(?:dev-|build-|workspace\.)?dependencies)\.([A-Za-z0-9_-]+)$/);
        if (subDep) {
          const norm = addDeclared(subDep[1]);
          if (norm) cargoDeps.set(norm.replace(/-/g, '_'), norm);
        }
        continue;
      }
      if (section === 'package') {
        const nameMatch = line.match(/^name\s*=\s*["']([A-Za-z0-9_-]+)["']/);
        if (nameMatch) cargoPackageName = nameMatch[1];
        continue;
      }
      if (/^(?:dev-|build-|workspace\.)?dependencies$/.test(section)) {
        const kv = line.match(/^([A-Za-z0-9_-]+)\s*=/);
        if (kv) {
          const norm = addDeclared(kv[1]);
          if (norm) cargoDeps.set(norm.replace(/-/g, '_'), norm);
        }
      }
    }
  }

  manifestsParsed.sort();
  return {
    declared: [...declared].sort(),
    manifestsParsed,
    skippedSymlinks: manifestCounter.skippedSymlinks,
    goModulePath,
    goModRequires: [...goModRequires].sort((a, b) => b.length - a.length || (a < b ? -1 : 1)),
    cargoPackageName,
    cargoDeps,
  };
}

// ---------------------------------------------------------------------------
// Language-Specific Third-Party Package Extraction
// ---------------------------------------------------------------------------

function normalizeJsPackageSpecifier(rawSpec) {
  let spec = String(rawSpec || '').trim();
  if (!spec) return '';
  if (spec.startsWith('npm:')) {
    spec = spec.slice(4);
  }
  if (
    spec.startsWith('.') ||
    spec.startsWith('/') ||
    spec.startsWith('#') ||
    spec.startsWith('~/') ||
    spec.startsWith('@/') ||
    spec.includes('://')
  ) {
    return '';
  }
  if (spec.startsWith('node:')) return '';
  // Reject other non-npm schemes like bun:, deno:, data:, file:
  if (/^[a-z][a-z0-9+.-]*:/i.test(spec)) return '';

  // Strip query/hash fragments (e.g. bundler hints like `pkg/file?raw`)
  const qIdx = spec.search(/[?#]/);
  if (qIdx >= 0) spec = spec.slice(0, qIdx);
  if (!spec) return '';

  let rootPkg = '';
  if (spec.startsWith('@')) {
    const parts = spec.split('/');
    if (parts.length < 2 || parts[0].length < 2 || !parts[1]) return '';
    rootPkg = `${parts[0]}/${parts[1]}`;
  } else {
    rootPkg = spec.split('/')[0];
  }

  // Strip optional version suffix on `npm:pkg@1.2.3`
  rootPkg = normalizePackageName(rootPkg);
  if (!rootPkg) return '';
  if (NODE_BUILTINS.has(rootPkg)) return '';
  return rootPkg;
}

function extractJsTsExternalPackages(content) {
  const cleaned = stripCStyleComments(content);
  const pkgs = new Set();

  const patterns = [
    /\brequire(?:\.resolve)?\s*\(\s*(['"`])([^'"`\r\n${}]{1,200})\1\s*\)/g,
    /\b(?:import|export)\s+(?:type\s+)?(?:[^;'"]{1,500}?)\s+from\s*(['"])([^'"\r\n]{1,200})\1/g,
    /(?:^|[;\n])\s*import\s*(['"])([^'"\r\n]{1,200})\1/gm,
    /\bimport\s*\(\s*(['"`])([^'"`\r\n${}]{1,200})\1\s*\)/g,
  ];

  for (const re of patterns) {
    let m;
    while ((m = re.exec(cleaned)) !== null) {
      const spec = m[2] !== undefined ? m[2] : m[1];
      const pkg = normalizeJsPackageSpecifier(spec);
      if (pkg) pkgs.add(pkg);
    }
  }

  return [...pkgs].sort();
}

function extractPythonExternalPackages(content, internalPyModules = new Set()) {
  const cleaned = stripPythonCommentsAndDocstrings(content);
  const pkgs = new Set();

  const recordMod = (rawMod) => {
    const top = String(rawMod || '').trim().split('.')[0];
    if (!top || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(top)) return;
    const lower = top.toLowerCase();
    if (PYTHON_STDLIB.has(lower) || internalPyModules.has(top) || internalPyModules.has(lower)) return;
    const norm = normalizePackageName(top);
    if (norm) pkgs.add(norm);
  };

  // `from pkg.sub import name` (relative imports starting with `.` do not match `[A-Za-z_]`)
  const fromRe = /^\s*from\s+([A-Za-z_][A-Za-z0-9_.]*)\s+import\b/gm;
  let m;
  while ((m = fromRe.exec(cleaned)) !== null) {
    recordMod(m[1]);
  }

  // `import pkg1, pkg2 as alias`
  const importRe = /^\s*import\s+([A-Za-z0-9_.,\s]+?)(?:$|;)/gm;
  while ((m = importRe.exec(cleaned)) !== null) {
    const clause = m[1];
    for (const part of clause.split(',')) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const modToken = trimmed.split(/\s+/)[0];
      recordMod(modToken);
    }
  }

  return [...pkgs].sort();
}

function normalizeGoModulePath(rawImport, goModulePath = '', goModRequires = []) {
  const imp = String(rawImport || '').trim();
  if (!imp || imp.startsWith('.') || imp.startsWith('/')) return '';
  const segs = imp.split('/').filter(Boolean);
  if (segs.length === 0) return '';
  // Go third-party modules always carry a domain dot in the first path segment; stdlib never does.
  if (!segs[0].includes('.')) return '';
  if (goModulePath && (imp === goModulePath || imp.startsWith(`${goModulePath}/`))) return '';

  for (const mod of goModRequires) {
    if (imp === mod || imp.startsWith(`${mod}/`)) return mod;
  }

  const host = segs[0].toLowerCase();
  let candidate = imp;
  if ((host === 'github.com' || host === 'gitlab.com' || host === 'bitbucket.org' || host === 'codeberg.org') && segs.length >= 3) {
    candidate = (segs.length >= 4 && /^v\d+$/.test(segs[3]))
      ? segs.slice(0, 4).join('/')
      : segs.slice(0, 3).join('/');
  } else if (host === 'golang.org' && segs[1] === 'x' && segs.length >= 3) {
    candidate = segs.slice(0, 3).join('/');
  } else if (host === 'gopkg.in' && segs.length >= 2) {
    candidate = /\.v\d+/.test(segs[1])
      ? segs.slice(0, 2).join('/')
      : segs.slice(0, Math.min(3, segs.length)).join('/');
  } else if ((host === 'k8s.io' || host === 'sigs.k8s.io' || host === 'go.uber.org' || host === 'google.golang.org') && segs.length >= 2) {
    candidate = segs.slice(0, 2).join('/');
  }

  return normalizePackageName(candidate);
}

function extractGoExternalPackages(content, goModulePath = '', goModRequires = []) {
  const cleaned = stripCStyleComments(content, { isGo: true });
  const pkgs = new Set();

  const singleRe = /^\s*import\s+(?:(?:[A-Za-z_]\w*|\.|_)\s+)?["`]([^"`\r\n]{1,240})["`]/gm;
  let m;
  while ((m = singleRe.exec(cleaned)) !== null) {
    const pkg = normalizeGoModulePath(m[1], goModulePath, goModRequires);
    if (pkg) pkgs.add(pkg);
  }

  const blockRe = /^\s*import\s*\(([\s\S]{0,16384}?)\)/gm;
  while ((m = blockRe.exec(cleaned)) !== null) {
    const inner = m[1];
    const lineRe = /^\s*(?:(?:[A-Za-z_]\w*|\.|_)\s+)?["`]([^"`\r\n]{1,240})["`]/gm;
    let lm;
    while ((lm = lineRe.exec(inner)) !== null) {
      const pkg = normalizeGoModulePath(lm[1], goModulePath, goModRequires);
      if (pkg) pkgs.add(pkg);
    }
  }

  return [...pkgs].sort();
}

function extractRustExternalPackages(content, internalRustModules = new Set(), cargoDeps = new Map()) {
  const cleaned = stripCStyleComments(content, { isRust: true });
  const localMods = new Set(internalRustModules);

  // Exclude modules declared directly inside this file (`mod foo;` or `mod foo {`)
  const modDeclRe = /\b(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\b/g;
  let mm;
  while ((mm = modDeclRe.exec(cleaned)) !== null) {
    localMods.add(mm[1]);
  }

  const pkgs = new Set();
  const recordCrate = (ident) => {
    if (!ident || RUST_BUILTINS.has(ident) || localMods.has(ident)) return;
    const mapped = cargoDeps.get(ident) || ident;
    const norm = normalizePackageName(mapped);
    if (norm) pkgs.add(norm);
  };

  // `use crate_name::...;` / `pub use ::crate_name::...;`
  const useRe = /\b(?:pub(?:\s*\([^)]*\))?\s+)?use\s+(?:::)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:::|;|\s+as\b)/g;
  let m;
  while ((m = useRe.exec(cleaned)) !== null) {
    recordCrate(m[1]);
  }

  // Grouped root `use {serde::Deserialize, tokio::runtime};`
  const groupUseRe = /\b(?:pub(?:\s*\([^)]*\))?\s+)?use\s+(?:::)?\{([^{}]{1,1000})\}/g;
  while ((m = groupUseRe.exec(cleaned)) !== null) {
    for (const part of m[1].split(',')) {
      const pm = part.trim().match(/^(?:::)?([A-Za-z_][A-Za-z0-9_]*)(?:::|\s+as\b|$)/);
      if (pm) recordCrate(pm[1]);
    }
  }

  // `extern crate foo;`
  const externRe = /\bextern\s+crate\s+([A-Za-z_][A-Za-z0-9_]*)\b/g;
  while ((m = externRe.exec(cleaned)) !== null) {
    recordCrate(m[1]);
  }

  return [...pkgs].sort();
}

function extractExternalPackagesFromSource(content, relFile, context = {}) {
  const ext = path.posix.extname(String(relFile || '')).toLowerCase();
  if (JS_TS_EXTS.has(ext)) {
    return extractJsTsExternalPackages(content);
  }
  if (ext === '.py') {
    return extractPythonExternalPackages(content, context.internalPyModules);
  }
  if (ext === '.go') {
    return extractGoExternalPackages(content, context.goModulePath, context.goModRequires);
  }
  if (ext === '.rs') {
    return extractRustExternalPackages(content, context.internalRustModules, context.cargoDeps);
  }
  return [];
}

// ---------------------------------------------------------------------------
// Local Intra-Repo Import Extraction (for Entry -> Helper -> Package Propagation)
// ---------------------------------------------------------------------------

function resolveLocalImport(rawSpec, fromRelFile, allFilesSet) {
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
    for (const ext of LOCAL_RESOLVE_EXTS) {
      if (allFilesSet.has(joined + ext)) return joined + ext;
      if (allFilesSet.has(`${joined}/index${ext}`)) return `${joined}/index${ext}`;
      if (ext === '.py' && allFilesSet.has(`${joined}/__init__.py`)) return `${joined}/__init__.py`;
      if (ext === '.rs' && allFilesSet.has(`${joined}/mod.rs`)) return `${joined}/mod.rs`;
    }
  }
  return '';
}

function extractLocalFileImports(content, relFile, allFilesSet, goModulePath = '') {
  const ext = path.posix.extname(relFile).toLowerCase();
  const targets = new Set();
  const tryAdd = (spec) => {
    const resolved = resolveLocalImport(spec, relFile, allFilesSet);
    if (resolved && resolved !== relFile) targets.add(resolved);
  };

  if (JS_TS_EXTS.has(ext)) {
    const cleaned = stripCStyleComments(content);
    const patterns = [
      /\brequire\s*\(\s*(['"`])(\.[^'"`\r\n${}]{0,200})\1\s*\)/g,
      /\b(?:import|export)\s+(?:type\s+)?(?:[^;'"]{1,500}?)\s+from\s*(['"])(\.[^'"\r\n]{0,200})\1/g,
      /(?:^|[;\n])\s*import\s*(['"])(\.[^'"\r\n]{0,200})\1/gm,
      /\bimport\s*\(\s*(['"`])(\.[^'"`\r\n${}]{0,200})\1\s*\)/g,
    ];
    for (const re of patterns) {
      let m;
      while ((m = re.exec(cleaned)) !== null) {
        tryAdd(m[2]);
      }
    }
  } else if (ext === '.py') {
    const cleaned = stripPythonCommentsAndDocstrings(content);
    const pyFromRe = /^\s*from\s+(\.*[A-Za-z0-9_.]*)\s+import\s+([A-Za-z0-9_,\s*]+)/gm;
    let m;
    while ((m = pyFromRe.exec(cleaned)) !== null) {
      const rawMod = m[1];
      const dotMatch = rawMod.match(/^(\.+)(.*)$/);
      if (dotMatch) {
        const dots = dotMatch[1].length;
        const prefix = dots === 1 ? './' : '../'.repeat(dots - 1);
        const rest = dotMatch[2].replace(/\./g, '/');
        if (rest) tryAdd(prefix + rest);
        else {
          for (const name of m[2].split(',').map((s) => s.trim().split(/\s+/)[0]).filter(Boolean)) {
            if (name !== '*') tryAdd(prefix + name);
          }
        }
      } else if (rawMod) {
        tryAdd(rawMod.replace(/\./g, '/'));
      }
    }
  } else if (ext === '.go' && goModulePath) {
    const cleaned = stripCStyleComments(content, { isGo: true });
    const goStrRe = /["`]([^"`\r\n]{1,240})["`]/g;
    let m;
    while ((m = goStrRe.exec(cleaned)) !== null) {
      const imp = m[1];
      if (imp.startsWith(`${goModulePath}/`)) {
        const subDir = imp.slice(goModulePath.length + 1);
        for (const f of allFilesSet) {
          if (f.endsWith('.go') && path.posix.dirname(f) === subDir && f !== relFile) {
            targets.add(f);
          }
        }
      }
    }
  } else if (ext === '.rs') {
    const cleaned = stripCStyleComments(content, { isRust: true });
    const rustUseRe = /\buse\s+(?:crate|self|super)::([A-Za-z_][A-Za-z0-9_]*)/g;
    let m;
    while ((m = rustUseRe.exec(cleaned)) !== null) {
      tryAdd(`./${m[1]}`);
      tryAdd(`src/${m[1]}`);
    }
  }

  return [...targets].sort();
}

// ---------------------------------------------------------------------------
// Internal Module Inference & Reachability Ranking
// ---------------------------------------------------------------------------

function collectInternalModuleSets(allFiles, cargoPackageName = '') {
  const internalPyModules = new Set();
  const internalRustModules = new Set();

  if (cargoPackageName) {
    internalRustModules.add(cargoPackageName);
    internalRustModules.add(cargoPackageName.replace(/-/g, '_'));
  }

  for (const relFile of allFiles) {
    const ext = path.posix.extname(relFile).toLowerCase();
    const parts = relFile.split('/');
    if (ext === '.py') {
      const stem = path.posix.basename(relFile, '.py');
      if (parts.length === 1 && stem !== '__init__') {
        internalPyModules.add(stem);
      } else if (parts.length >= 2) {
        internalPyModules.add(parts[0]);
        if ((parts[0] === 'src' || parts[0] === 'lib' || parts[0] === 'app') && parts.length >= 2) {
          const second = parts.length === 2 ? stem : parts[1];
          if (second && second !== '__init__') internalPyModules.add(second);
        }
      }
    } else if (ext === '.rs') {
      const stem = path.posix.basename(relFile, '.rs');
      if (stem && stem !== 'main' && stem !== 'lib' && stem !== 'mod') {
        internalRustModules.add(stem);
      }
      if (parts.length >= 2 && parts[0] === 'src' && parts.length >= 3) {
        internalRustModules.add(parts[1]);
      }
    }
  }

  return { internalPyModules, internalRustModules };
}

function normalizeReachabilityKey(name) {
  return String(name || '').trim().toLowerCase().replace(/[_-]+/g, '-');
}

function buildEffectiveFileReachability(allFiles, fileContents, localImportsByFile, attackSurface, options = {}) {
  const effective = Object.create(null);
  const rawReachByFile = (attackSurface && isPlainObject(attackSurface.reachableByFile))
    ? attackSurface.reachableByFile
    : null;
  const useAttackSurfaceOnly = Boolean(options.useAttackSurfaceOnly);

  // 1. Seed directly from attackSurface.reachableByFile (always authoritative when present).
  if (rawReachByFile) {
    for (const rawFile of Object.keys(rawReachByFile).sort()) {
      const rel = normalizeRepoRelPath(rawFile);
      const r = rawReachByFile[rawFile];
      if (!rel || !isPlainObject(r)) continue;
      if (r.reachableFromEntry === false) {
        effective[rel] = {
          reachableFromEntry: false,
          unguardedPath: false,
          entryMethod: '',
          entryRoute: '',
          pathId: '',
          riskScore: 0,
          explicit: true,
        };
        continue;
      }
      effective[rel] = {
        reachableFromEntry: Boolean(r.reachableFromEntry),
        unguardedPath: Boolean(r.unguardedPath),
        entryMethod: sanitizeText(r.entryMethod || '', 16).toUpperCase(),
        entryRoute: sanitizeText(r.entryRoute || '', 120),
        pathId: sanitizeText(r.pathId || '', 40),
        riskScore: Number(r.riskScore) || 0,
        explicit: true,
      };
    }
  }

  // 2. Also inspect direct HTTP/ingress entry points in scanned source files not yet in reachableByFile
  //    (e.g., an Express/FastAPI/Gin/Actix route importing a vulnerable package without a built-in sink).
  const fileGuards = new Map();
  for (const relFile of allFiles) {
    const content = fileContents.get(relFile);
    if (typeof content !== 'string') continue;
    const signals = analyzeFileSecuritySignals(content, relFile);
    const hasGuard = signals.guards.some((g) => g === 'auth' || g === 'authz' || g === 'validate' || g === 'path-guard');
    fileGuards.set(relFile, hasGuard);

    if (!useAttackSurfaceOnly && !Object.prototype.hasOwnProperty.call(effective, relFile) && signals.entries.length > 0) {
      const ep = signals.entries[0];
      effective[relFile] = {
        reachableFromEntry: true,
        unguardedPath: !hasGuard,
        entryMethod: sanitizeText(ep.method || '', 16).toUpperCase(),
        entryRoute: sanitizeText(ep.route || '', 120),
        pathId: '',
        riskScore: !hasGuard ? 60 : 40,
        explicit: false,
      };
    }
  }

  // 3. Propagate entry reachability downstream along local repo import edges (bounded, cycle-safe).
  if (options.propagateLocalImports !== false) {
    const queue = [];
    for (const relFile of Object.keys(effective).sort()) {
      const rec = effective[relFile];
      if (rec && rec.reachableFromEntry) {
        queue.push({ file: relFile, depth: 0, rec });
      }
    }

    while (queue.length > 0) {
      const { file, depth, rec } = queue.shift();
      if (depth >= MAX_LOCAL_IMPORT_DEPTH) continue;
      const neighbors = localImportsByFile.get(file);
      if (!neighbors || neighbors.length === 0) continue;

      for (const nextFile of neighbors) {
        const existing = effective[nextFile];
        if (existing && existing.explicit) continue;
        const nextGuarded = !rec.unguardedPath || Boolean(fileGuards.get(nextFile));
        const candidate = {
          reachableFromEntry: true,
          unguardedPath: !nextGuarded,
          entryMethod: rec.entryMethod,
          entryRoute: rec.entryRoute,
          pathId: rec.pathId,
          riskScore: Math.max(0, (rec.riskScore || 0) - 1),
          explicit: false,
        };
        if (
          !existing ||
          (candidate.unguardedPath && !existing.unguardedPath) ||
          (candidate.unguardedPath === existing.unguardedPath && candidate.riskScore > existing.riskScore)
        ) {
          effective[nextFile] = candidate;
          queue.push({ file: nextFile, depth: depth + 1, rec: candidate });
        }
      }
    }
  }

  return effective;
}

function makeUnusedRecord() {
  return {
    importedByFiles: [],
    reachableFromEntry: false,
    unguardedPath: false,
    entryMethod: '',
    entryRoute: '',
    pathId: '',
    reachabilityFactor: REACHABILITY_FACTORS.unusedOrDevOnly,
    vexStatus: VEX_STATUS.notAffected,
  };
}

function scoreFileReachCandidate(fileReach) {
  if (!fileReach || !fileReach.reachableFromEntry) {
    return {
      reachabilityFactor: REACHABILITY_FACTORS.nonEntryImport,
      vexStatus: VEX_STATUS.underInvestigation,
      riskScore: 0,
      hasPathId: 0,
    };
  }
  const unguarded = Boolean(fileReach.unguardedPath);
  return {
    reachabilityFactor: unguarded
      ? REACHABILITY_FACTORS.unguardedEntry
      : REACHABILITY_FACTORS.guardedEntry,
    vexStatus: VEX_STATUS.affected,
    riskScore: Number(fileReach.riskScore) || 0,
    hasPathId: fileReach.pathId ? 1 : 0,
  };
}

function isBetterReachCandidate(cand, candMeta, best, bestMeta) {
  if (!best) return true;
  if (candMeta.reachabilityFactor !== bestMeta.reachabilityFactor) {
    return candMeta.reachabilityFactor > bestMeta.reachabilityFactor;
  }
  if (candMeta.hasPathId !== bestMeta.hasPathId) {
    return candMeta.hasPathId > bestMeta.hasPathId;
  }
  if (candMeta.riskScore !== bestMeta.riskScore) {
    return candMeta.riskScore > bestMeta.riskScore;
  }
  const candKey = `${cand.pathId || ''}|${cand.entryRoute || ''}|${cand.file || ''}`;
  const bestKey = `${best.pathId || ''}|${best.entryRoute || ''}|${best.file || ''}`;
  return candKey < bestKey;
}

// ---------------------------------------------------------------------------
// Public API: buildPackageReachabilityIndex & resolvePackageReachability
// ---------------------------------------------------------------------------

function buildPackageReachabilityIndex(repoRoot = process.cwd(), attackSurface = null, options = {}) {
  const safeOptions = isPlainObject(options) ? options : {};
  const maxFiles = Math.min(Math.max(1, Math.floor(Number(safeOptions.maxFiles) || MAX_FILES_SCANNED)), MAX_FILES_SCANNED);
  const maxFileBytes = Math.min(
    Math.max(1, Math.floor(Number(safeOptions.maxFileBytes) || MAX_SOURCE_FILE_BYTES)),
    MAX_SOURCE_FILE_BYTES
  );

  const canonRoot = fs.existsSync(repoRoot) ? fs.realpathSync(repoRoot) : path.resolve(repoRoot);
  const manifestInfo = parseRootManifests(canonRoot, safeOptions.declaredPackages);
  const { files: walkedFiles, skippedSymlinks: walkSkippedSymlinks } = walkRepoSourceFiles(canonRoot, maxFiles);
  const allFilesSet = new Set(walkedFiles);

  const { internalPyModules, internalRustModules } = collectInternalModuleSets(
    walkedFiles,
    manifestInfo.cargoPackageName
  );

  // Build declared package canonicalization map (lowercase + underscore/hyphen folding + Python aliases)
  const declaredByExact = new Set(manifestInfo.declared);
  const declaredByLower = Object.create(null);
  const declaredByFolded = Object.create(null);
  for (const dep of manifestInfo.declared) {
    const lower = dep.toLowerCase();
    if (!Object.prototype.hasOwnProperty.call(declaredByLower, lower)) declaredByLower[lower] = dep;
    const folded = normalizeReachabilityKey(dep);
    if (!Object.prototype.hasOwnProperty.call(declaredByFolded, folded)) declaredByFolded[folded] = dep;
  }

  const canonicalizeImportedPkg = (rawPkg, ext) => {
    if (!rawPkg) return '';
    if (declaredByExact.has(rawPkg)) return rawPkg;
    const lower = rawPkg.toLowerCase();
    if (Object.prototype.hasOwnProperty.call(declaredByLower, lower)) return declaredByLower[lower];
    const folded = normalizeReachabilityKey(rawPkg);
    if (Object.prototype.hasOwnProperty.call(declaredByFolded, folded)) return declaredByFolded[folded];
    if (ext === '.py' && Object.prototype.hasOwnProperty.call(PYTHON_IMPORT_TO_PYPI, lower)) {
      const dist = PYTHON_IMPORT_TO_PYPI[lower];
      if (Object.prototype.hasOwnProperty.call(declaredByLower, dist)) return declaredByLower[dist];
      if (Object.prototype.hasOwnProperty.call(declaredByFolded, normalizeReachabilityKey(dist))) {
        return declaredByFolded[normalizeReachabilityKey(dist)];
      }
    }
    return rawPkg;
  };

  let skippedSymlinks = walkSkippedSymlinks + (manifestInfo.skippedSymlinks || 0);
  let skippedOversize = 0;
  let filesScanned = 0;
  const fileContents = new Map();
  const localImportsByFile = new Map();
  const byFileRaw = new Map();
  const filesByPackage = new Map();

  for (const relFile of walkedFiles) {
    let content = '';
    try {
      const info = resolveContainedPath(canonRoot, relFile, relFile);
      assertNotSymlinkIfExists(info.absPath, relFile);
      content = readRegularFileBounded(info.absPath, maxFileBytes, relFile, canonRoot);
    } catch (err) {
      const msg = String(err && err.message || '');
      if (/symlink/i.test(msg)) skippedSymlinks += 1;
      else if (/exceeds max size/i.test(msg)) skippedOversize += 1;
      continue;
    }

    filesScanned += 1;
    fileContents.set(relFile, content);

    const ext = path.posix.extname(relFile).toLowerCase();
    const rawImported = extractExternalPackagesFromSource(content, relFile, {
      internalPyModules,
      internalRustModules,
      goModulePath: manifestInfo.goModulePath,
      goModRequires: manifestInfo.goModRequires,
      cargoDeps: manifestInfo.cargoDeps,
    });

    const canonicalPkgs = [...new Set(rawImported.map((p) => canonicalizeImportedPkg(p, ext)).filter(Boolean))].sort();
    byFileRaw.set(relFile, canonicalPkgs);
    for (const pkg of canonicalPkgs) {
      if (!filesByPackage.has(pkg)) filesByPackage.set(pkg, new Set());
      filesByPackage.get(pkg).add(relFile);
    }

    const localImports = extractLocalFileImports(content, relFile, allFilesSet, manifestInfo.goModulePath);
    if (localImports.length > 0) {
      localImportsByFile.set(relFile, localImports);
    }
  }

  const effectiveFileReach = buildEffectiveFileReachability(
    walkedFiles,
    fileContents,
    localImportsByFile,
    attackSurface,
    safeOptions
  );

  // Union of all imported packages and all manifest-declared packages, sorted deterministically
  const allPackageNames = [...new Set([...filesByPackage.keys(), ...manifestInfo.declared])].sort();
  const packages = Object.create(null);
  const aliases = Object.create(null);

  let importedPackages = 0;
  let reachablePackages = 0;
  let unguardedPackages = 0;
  let unusedPackages = 0;

  const registerAliases = (canonicalName) => {
    const lower = canonicalName.toLowerCase();
    const folded = normalizeReachabilityKey(canonicalName);
    if (!Object.prototype.hasOwnProperty.call(aliases, lower)) aliases[lower] = canonicalName;
    if (!Object.prototype.hasOwnProperty.call(aliases, folded)) aliases[folded] = canonicalName;
    if (Object.prototype.hasOwnProperty.call(PYTHON_IMPORT_TO_PYPI, lower)) {
      const dist = PYTHON_IMPORT_TO_PYPI[lower];
      if (!Object.prototype.hasOwnProperty.call(aliases, dist)) aliases[dist] = canonicalName;
    }
    if (Object.prototype.hasOwnProperty.call(PYPI_TO_PYTHON_IMPORT, lower)) {
      const imp = PYPI_TO_PYTHON_IMPORT[lower];
      if (!Object.prototype.hasOwnProperty.call(aliases, imp)) aliases[imp] = canonicalName;
    }
  };

  for (const pkgName of allPackageNames) {
    const fileSet = filesByPackage.get(pkgName);
    const importedByFiles = fileSet ? [...fileSet].sort() : [];
    registerAliases(pkgName);

    if (importedByFiles.length === 0) {
      packages[pkgName] = makeUnusedRecord();
      unusedPackages += 1;
      continue;
    }

    importedPackages += 1;
    let best = null;
    let bestMeta = null;

    for (const relFile of importedByFiles) {
      const fileReach = Object.prototype.hasOwnProperty.call(effectiveFileReach, relFile)
        ? effectiveFileReach[relFile]
        : null;
      const cand = {
        file: relFile,
        reachableFromEntry: Boolean(fileReach && fileReach.reachableFromEntry),
        unguardedPath: Boolean(fileReach && fileReach.reachableFromEntry && fileReach.unguardedPath),
        entryMethod: (fileReach && fileReach.reachableFromEntry && fileReach.entryMethod) || '',
        entryRoute: (fileReach && fileReach.reachableFromEntry && fileReach.entryRoute) || '',
        pathId: (fileReach && fileReach.reachableFromEntry && fileReach.pathId) || '',
      };
      const meta = scoreFileReachCandidate(fileReach);
      if (isBetterReachCandidate(cand, meta, best, bestMeta)) {
        best = cand;
        bestMeta = meta;
      }
    }

    const record = {
      importedByFiles,
      reachableFromEntry: Boolean(best && best.reachableFromEntry),
      unguardedPath: Boolean(best && best.unguardedPath),
      entryMethod: (best && best.entryMethod) || '',
      entryRoute: (best && best.entryRoute) || '',
      pathId: (best && best.pathId) || '',
      reachabilityFactor: bestMeta ? bestMeta.reachabilityFactor : REACHABILITY_FACTORS.nonEntryImport,
      vexStatus: bestMeta ? bestMeta.vexStatus : VEX_STATUS.underInvestigation,
    };

    if (record.reachableFromEntry) reachablePackages += 1;
    if (record.unguardedPath) unguardedPackages += 1;
    packages[pkgName] = record;
  }

  const byFile = Object.create(null);
  for (const relFile of [...byFileRaw.keys()].sort()) {
    byFile[relFile] = byFileRaw.get(relFile);
  }

  return {
    schemaVersion: 1,
    stats: {
      filesScanned,
      skippedSymlinks,
      skippedOversize,
      manifestsParsed: manifestInfo.manifestsParsed,
      declaredPackages: manifestInfo.declared.length,
      importedPackages,
      reachablePackages,
      unguardedPackages,
      unusedPackages,
    },
    packages,
    byFile,
    aliases,
  };
}

function resolvePackageReachability(index, rawPackageName) {
  if (!index || typeof index !== 'object') return null;
  const norm = normalizePackageName(rawPackageName);
  if (!norm) return null;

  const pkgMap = (index.packages && typeof index.packages === 'object') ? index.packages : index;
  const aliasMap = (index.aliases && typeof index.aliases === 'object') ? index.aliases : null;

  if (Object.prototype.hasOwnProperty.call(pkgMap, norm)) {
    return pkgMap[norm];
  }

  const lower = norm.toLowerCase();
  const folded = normalizeReachabilityKey(norm);

  if (aliasMap) {
    if (Object.prototype.hasOwnProperty.call(aliasMap, lower)) {
      const target = aliasMap[lower];
      if (Object.prototype.hasOwnProperty.call(pkgMap, target)) return pkgMap[target];
    }
    if (Object.prototype.hasOwnProperty.call(aliasMap, folded)) {
      const target = aliasMap[folded];
      if (Object.prototype.hasOwnProperty.call(pkgMap, target)) return pkgMap[target];
    }
  }

  // Check Python import <-> PyPI aliases even if index was constructed without aliases map
  const altPy = PYTHON_IMPORT_TO_PYPI[lower] || PYPI_TO_PYTHON_IMPORT[lower] || '';
  if (altPy && Object.prototype.hasOwnProperty.call(pkgMap, altPy)) {
    return pkgMap[altPy];
  }

  // Fallback scan for case/hyphen/underscore or Go module prefix match
  const keys = Object.keys(pkgMap).sort();
  for (const k of keys) {
    const kl = k.toLowerCase();
    if (kl === lower || normalizeReachabilityKey(k) === folded) {
      return pkgMap[k];
    }
  }
  for (const k of keys) {
    if (k.startsWith(`${norm}/`) || norm.startsWith(`${k}/`)) {
      return pkgMap[k];
    }
  }

  // Package was not imported in any scanned non-test source file -> unused/dev-only
  const hasScannedRepo = Boolean(
    (index.stats && Number(index.stats.filesScanned) > 0) ||
    Object.keys(pkgMap).length > 0
  );
  return hasScannedRepo ? makeUnusedRecord() : null;
}

module.exports = {
  MAX_FILES_SCANNED,
  MAX_SOURCE_FILE_BYTES,
  MAX_MANIFEST_BYTES,
  REACHABILITY_FACTORS,
  VEX_STATUS,
  stripCStyleComments,
  stripPythonCommentsAndDocstrings,
  extractExternalPackagesFromSource,
  buildPackageReachabilityIndex,
  resolvePackageReachability,
};
