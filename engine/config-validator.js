'use strict';
// Fail-Closed Scanner Configuration & Custom Template Validator (engine/config-validator.js).
//
// Enforces hard security guardrails BEFORE engine/runner.js passes ANY generated or custom
// scanner config/rule/template to a scanner binary:
//   1. Strict symlink refusal, size cap (<= 512 KiB), and zero remote http(s):// config URLs.
//   2. Nuclei templates: strictly HTTP-only (`http:`); hard-rejects `code:`, `headless:`,
//      `javascript:`, `file:`, `websocket:`, `dns:`, `network:`, `whois:`, `{{interactsh-url}}`,
//      and hardcoded external target URLs in request paths.
//   3. General tool configs (Semgrep, Gitleaks, Trivy, Syft, Grype, Checkov, sqlmap, ZAP, etc.):
//      hard-rejects arbitrary command/script execution directives (`code:`, `post-command`,
//      `os-shell`, `os-cmd`, `os-pwn`, `sql-shell`, `shell: true`).
//   4. Anti-Hiding Invariant: rejects any auto-generated exclusion/allowlist pattern that would
//      suppress a `.neckbeard.json` `[ext]->[int]` bridge file or `.ai-audit/` PRISM >= 0.60 hotspot.

//   5. Pinned Local Mirror Guardrail (`validatePinnedMirrorDir`): strictly confines read-only
//      local mirrors under `resolveCrewConfigDir(env)/datasets/` with symlink refusal, bounded
//      reads, zero remote URLs, and HTTP-only Nuclei template enforcement.
//   6. Headless Chrome / CDP Guardrail (`assertSafeHeadlessChromeArgs`): requires both
//      `--use-mock-keychain` and `--password-store=basic` (plus loopback-only CDP bind) to
//      prevent macOS Keychain / Linux secret-store popups or credential leakage during DAST.

const fs = require('fs');
const path = require('path');
const {
  assertNoAncestorSymlinks,
  assertNoSymlinksInTree,
  assertNotSymlinkIfExists,
  dirIdentityKey,
  readRegularFileBounded,
  resolveContainedPath,
  resolveCrewConfigDir,
} = require('../lib/fs-safe');
const { normalizeRepoRelPath } = require('../lib/censor');

const MAX_CONFIG_BYTES = 512 * 1024;
const MAX_MIRROR_FILES = 10000;
const MAX_WALK_DEPTH = 32;
const REMOTE_URL_RE = /^https?:\/\//i;
const ANY_URL_SCHEME_RE = /^[a-z][a-z0-9+.-]*:\/\//i;
const MIRROR_TOOL_ALIASES = Object.freeze({
  semgrep: 'semgrep',
  'semgrep-rules': 'semgrep',
  nuclei: 'nuclei',
  'nuclei-templates': 'nuclei',
});
const REQUIRED_HEADLESS_CHROME_FLAGS = Object.freeze([
  '--use-mock-keychain',
  '--password-store=basic',
]);
const LOOPBACK_CDP_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

// Forbidden Nuclei template protocol/execution blocks (block keys, flow-mapping keys, explicit `?` keys, quoted/escaped keys)
const NUCLEI_FORBIDDEN_PROTOCOL_RE = /(?:^|[{\[,])[ \t]*(?:-[ \t]*|\?[ \t]*)?['"]?(?:code|headless|javascript|file|websocket|dns|network|tcp|whois|ssl|workflows)['"]?[ \t]*:/im;
const NUCLEI_FORBIDDEN_EXPLICIT_OR_ESCAPED_KEY_RE = /(?:^[ \t]*\?[ \t]+|(?:^|[{\[,])[ \t]*(?:-[ \t]*|\?[ \t]*)?"[^"\r\n]{0,512}\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})[^"\r\n]{0,512}"[ \t]*:)/im;
const NUCLEI_FORBIDDEN_INTERACTSH_RE = /\{\{[ \t]*interactsh-url[ \t]*\}\}|interactsh|\boast\.(?:pro|live|site|online|fun|me)\b/i;
// Hardcoded non-{{BaseURL}} URL in a Nuclei path/raw line (block items, flow arrays, raw request lines; strict host termination)
const NUCLEI_EXTERNAL_URL_TAIL = 'https?:\\/\\/(?!127\\.0\\.0\\.1(?::\\d+)?(?:\\/|$|[\'"\\s,\\]\\}])|localhost(?::\\d+)?(?:\\/|$|[\'"\\s,\\]\\}])|\\[::1\\](?::\\d+)?(?:\\/|$|[\'"\\s,\\]\\}]))';
const NUCLEI_PATH_EXTERNAL_URL_RE = new RegExp(
  `(?:^[ \\t]*-[ \\t]*['"]?${NUCLEI_EXTERNAL_URL_TAIL}|(?:^|[{\\[,])[ \\t]*['"]?path['"]?[ \\t]*:[^\\r\\n]{0,1024}${NUCLEI_EXTERNAL_URL_TAIL}|^[ \\t]*['"]${NUCLEI_EXTERNAL_URL_TAIL}|^[ \\t]*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)[ \\t]+${NUCLEI_EXTERNAL_URL_TAIL})`,
  'im'
);

// Forbidden command/script execution directives in generated configs
const GENERAL_EXEC_DIRECTIVE_RE = /^[ \t]*(?:-[ \t]*)?['"]?(?:post[-_]?command|pre[-_]?command|exec[-_]?command|on[-_]?match[-_]?exec|shell[-_]?command|script[-_]?hook)['"]?[ \t]*[:=]/im;
const SQLMAP_FORBIDDEN_DIRECTIVE_RE = /^[ \t]*(?:os[-_]?cmd|os[-_]?shell|os[-_]?pwn|os[-_]?smbrelay|os[-_]?bof|sql[-_]?shell|file[-_]?write|file[-_]?dest|priv[-_]?esc|reg[-_]?add|reg[-_]?del)[ \t]*=/im;
const REMOTE_INCLUDE_RE = /^[ \t]*(?:-[ \t]*)?['"]?(?:extends?|include|config[-_]?url|remote[-_]?rules?)['"]?[ \t]*[:=][ \t]*['"]?https?:\/\//im;

function collectProtectedFiles({ neckbeard = null, vibesRiskByFile = null } = {}) {
  const protectedSet = new Set();
  if (neckbeard && neckbeard.boundaries) {
    const ext = neckbeard.boundaries.external;
    const intl = neckbeard.boundaries.internal;
    const extractFiles = (node, target, depth = 0, seen = new WeakSet(), budget = { count: 0 }) => {
      if (!node || depth > 16 || budget.count >= 10000) return;
      budget.count += 1;
      if (typeof node === 'string') {
        const rel = normalizeRepoRelPath(node);
        if (rel) target.add(rel);
      } else if (typeof node === 'object') {
        if (seen.has(node)) return;
        seen.add(node);
        if (Array.isArray(node)) {
          for (const item of node) {
            if (budget.count >= 10000) break;
            extractFiles(item, target, depth + 1, seen, budget);
          }
        } else {
          if (typeof node.file === 'string') {
            const rel = normalizeRepoRelPath(node.file);
            if (rel) target.add(rel);
          }
          for (const v of Object.values(node)) {
            if (budget.count >= 10000) break;
            extractFiles(v, target, depth + 1, seen, budget);
          }
        }
        seen.delete(node);
      }
    };
    const extFiles = new Set();
    const intFiles = new Set();
    extractFiles(ext, extFiles);
    extractFiles(intl, intFiles);
    for (const f of extFiles) {
      if (intFiles.has(f)) protectedSet.add(f);
    }
    if (Array.isArray(neckbeard.boundaries.bridges)) {
      for (const b of neckbeard.boundaries.bridges) {
        const f = typeof b === 'string' ? b : (b && b.file);
        const rel = normalizeRepoRelPath(f || '');
        if (rel) protectedSet.add(rel);
      }
    }
  }
  if (vibesRiskByFile && typeof vibesRiskByFile === 'object') {
    for (const [file, risk] of Object.entries(vibesRiskByFile)) {
      const score = typeof risk === 'number' ? risk : Number(risk && risk.risk_score);
      if (Number.isFinite(score) && score >= 0.6) {
        const rel = normalizeRepoRelPath(file);
        if (rel) protectedSet.add(rel);
      }
    }
  }
  return [...protectedSet].sort();
}

function exclusionPatternMatchesFile(pattern, relFile) {
  const p = String(pattern || '').trim().replace(/^['"]|['"]$/g, '');
  const f = normalizeRepoRelPath(relFile || '');
  if (!p || !f) return false;
  // Normalize glob-style or dir-style exclusions (e.g. "**/target/**", "./security-audit/**", "src/routes", "^src/")
  const cleaned = p
    .replace(/^\.\//, '')
    .replace(/^\*\*\//, '')
    .replace(/\/\*\*$/, '')
    .replace(/\/\*$/, '')
    .replace(/^\^/, '')
    .replace(/^\(\^\|\/\)/, '')
    .replace(/\/$/, '');
  if (!cleaned || cleaned === '*' || cleaned === '**') return true;
  if (f === cleaned || f.startsWith(`${cleaned}/`) || f.includes(`/${cleaned}/`) || f.endsWith(`/${cleaned}`)) {
    return true;
  }
  return false;
}

function validateExclusionsAgainstProtectedPaths(exclusions = [], protectedFiles = []) {
  const violations = [];
  for (const pat of exclusions) {
    for (const pf of protectedFiles) {
      if (exclusionPatternMatchesFile(pat, pf)) {
        violations.push(`Exclusion "${pat}" would suppress protected bridge/hotspot file "${pf}"`);
      }
    }
  }
  if (violations.length > 0) {
    const err = new Error(`Anti-hiding guardrail blocked config: ${violations.join('; ')}`);
    err.code = 'CONFIG_HIDES_PROTECTED_PATH';
    err.violations = violations;
    throw err;
  }
  return { ok: true, checkedProtectedCount: protectedFiles.length };
}

function validateGeneratedConfig(toolId, content, options = {}) {
  const tool = String(toolId || '').toLowerCase();
  const text = String(content || '');
  if (Buffer.byteLength(text, 'utf8') > MAX_CONFIG_BYTES) {
    const err = new Error(`Refusing oversized config for ${tool} (> ${MAX_CONFIG_BYTES} bytes)`);
    err.code = 'CONFIG_TOO_LARGE';
    throw err;
  }

  if (tool === 'nuclei') {
    if (NUCLEI_FORBIDDEN_PROTOCOL_RE.test(text) || NUCLEI_FORBIDDEN_EXPLICIT_OR_ESCAPED_KEY_RE.test(text)) {
      const m = text.match(NUCLEI_FORBIDDEN_PROTOCOL_RE) || text.match(NUCLEI_FORBIDDEN_EXPLICIT_OR_ESCAPED_KEY_RE);
      const err = new Error(`Nuclei template blocked: forbidden non-HTTP protocol/execution directive "${m[0].trim()}"`);
      err.code = 'NUCLEI_FORBIDDEN_PROTOCOL';
      throw err;
    }
    if (NUCLEI_FORBIDDEN_INTERACTSH_RE.test(text)) {
      const err = new Error('Nuclei template blocked: external interactsh/OAST callback reference is forbidden');
      err.code = 'NUCLEI_FORBIDDEN_INTERACTSH';
      throw err;
    }
    if (NUCLEI_PATH_EXTERNAL_URL_RE.test(text)) {
      const err = new Error('Nuclei template blocked: hardcoded external URL in path; use {{BaseURL}} only');
      err.code = 'NUCLEI_EXTERNAL_URL';
      throw err;
    }
    if (!/^[ \t]*http[ \t]*:/m.test(text)) {
      const err = new Error('Nuclei template blocked: custom templates must define an explicit `http:` block');
      err.code = 'NUCLEI_MISSING_HTTP_BLOCK';
      throw err;
    }
  }

  if (tool === 'sqlmap' && SQLMAP_FORBIDDEN_DIRECTIVE_RE.test(text)) {
    const m = text.match(SQLMAP_FORBIDDEN_DIRECTIVE_RE);
    const err = new Error(`sqlmap config blocked: offensive/OS-exec directive "${m[0].trim()}" is forbidden`);
    err.code = 'SQLMAP_FORBIDDEN_DIRECTIVE';
    throw err;
  }

  if (GENERAL_EXEC_DIRECTIVE_RE.test(text)) {
    const m = text.match(GENERAL_EXEC_DIRECTIVE_RE);
    const err = new Error(`Config for ${tool} blocked: arbitrary execution hook "${m[0].trim()}" is forbidden`);
    err.code = 'CONFIG_FORBIDDEN_EXEC_DIRECTIVE';
    throw err;
  }

  if (REMOTE_INCLUDE_RE.test(text)) {
    const err = new Error(`Config for ${tool} blocked: remote http(s):// config include is forbidden`);
    err.code = 'CONFIG_REMOTE_INCLUDE';
    throw err;
  }

  if (Array.isArray(options.exclusions) && options.exclusions.length > 0 && Array.isArray(options.protectedFiles) && options.protectedFiles.length > 0) {
    validateExclusionsAgainstProtectedPaths(options.exclusions, options.protectedFiles);
  }

  return { ok: true, toolId: tool, bytes: Buffer.byteLength(text, 'utf8') };
}

function validateConfigFileBeforeRun(toolId, targetPath, options = {}) {
  const tool = String(toolId || '').toLowerCase();
  const raw = String(targetPath || '').trim();
  if (!raw || raw.includes('\0')) {
    const err = new Error(`Invalid config path for ${tool}`);
    err.code = 'INVALID_CONFIG_PATH';
    throw err;
  }
  if (REMOTE_URL_RE.test(raw)) {
    const err = new Error(`Remote config URL blocked for ${tool}: "${raw}"`);
    err.code = 'REMOTE_CONFIG_URL_BLOCKED';
    throw err;
  }
  const normalizedSegments = raw.replace(/\\/g, '/').split('/');
  if (normalizedSegments.includes('..')) {
    const err = new Error(`Path traversal ("..") blocked in config path for ${tool}: "${raw}"`);
    err.code = 'CONFIG_PATH_TRAVERSAL';
    throw err;
  }

  // Reject symlinks (including dangling symlinks) BEFORE existence checks
  const st = assertNotSymlinkIfExists(raw, `${tool} config path`);
  // If file/dir does not exist on disk (e.g. unit test building args with virtual path), enforce path checks only unless requireExists=true
  if (!st) {
    if (options.requireExists) {
      const err = new Error(`Config path for ${tool} does not exist: ${raw}`);
      err.code = 'CONFIG_NOT_FOUND';
      throw err;
    }
    return { ok: true, validatedFiles: 0 };
  }

  if (st.isDirectory()) {
    assertNoSymlinksInTree(raw, `${tool} config directory`);
    const visitedDirs = new Set();
    const rootId = dirIdentityKey(st);
    if (rootId) visitedDirs.add(rootId);
    const stack = [{ dir: raw, depth: 0 }];
    let count = 0;
    while (stack.length > 0) {
      const { dir, depth } = stack.pop();
      const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1));
      for (const ent of entries) {
        const child = path.join(dir, ent.name);
        const childStat = assertNotSymlinkIfExists(child, `${tool} template ${ent.name}`);
        if (childStat && childStat.isDirectory()) {
          if (depth + 1 > MAX_WALK_DEPTH) {
            const err = new Error(`Config directory for ${tool} exceeds max nesting depth (${MAX_WALK_DEPTH})`);
            err.code = 'CONFIG_TOO_DEEP';
            throw err;
          }
          const cid = dirIdentityKey(childStat);
          if (cid && visitedDirs.has(cid)) continue;
          if (cid) visitedDirs.add(cid);
          stack.push({ dir: child, depth: depth + 1 });
        } else if (childStat && childStat.isFile() && /\.(?:ya?ml|json|toml|conf|tsv|txt)$/i.test(ent.name)) {
          if (count >= MAX_MIRROR_FILES) {
            const err = new Error(`Config directory for ${tool} exceeds maximum file limit (${MAX_MIRROR_FILES})`);
            err.code = 'MIRROR_TOO_MANY_FILES';
            throw err;
          }
          const text = readRegularFileBounded(child, MAX_CONFIG_BYTES, ent.name);
          validateGeneratedConfig(tool, text, options);
          count += 1;
        }
      }
    }
    return { ok: true, validatedFiles: count };
  }

  const text = readRegularFileBounded(raw, MAX_CONFIG_BYTES, path.basename(raw));
  validateGeneratedConfig(tool, text, options);
  return { ok: true, validatedFiles: 1 };
}

function wrapMirrorFsError(err, defaultCode = 'MIRROR_SYMLINK_REJECTED') {
  if (err && typeof err.code === 'string' && /^(?:MIRROR_|CONFIG_|NUCLEI_|SQLMAP_|REMOTE_CONFIG_|INVALID_CONFIG_)/.test(err.code)) {
    return err;
  }
  const msg = String((err && err.message) || err || 'Pinned mirror validation failed');
  const wrapped = new Error(msg);
  if (/symlink|ELOOP/i.test(msg)) {
    wrapped.code = 'MIRROR_SYMLINK_REJECTED';
  } else if (/out-of-root|escapes/i.test(msg)) {
    wrapped.code = 'MIRROR_OUTSIDE_DATASETS_ROOT';
  } else if (/exceeds max size/i.test(msg)) {
    wrapped.code = 'CONFIG_TOO_LARGE';
  } else {
    wrapped.code = defaultCode;
  }
  return wrapped;
}

function validatePinnedMirrorDir(toolId, dirPath, env = process.env, options = {}) {
  const rawTool = String(toolId || '').trim().toLowerCase();
  if (!rawTool) {
    const err = new Error('Invalid toolId for pinned mirror validation');
    err.code = 'INVALID_CONFIG_PATH';
    throw err;
  }
  const tool = MIRROR_TOOL_ALIASES[rawTool] || rawTool;
  const raw = String(dirPath || '').trim();
  if (!raw || raw.includes('\0')) {
    const err = new Error(`Invalid pinned mirror path for ${tool}`);
    err.code = 'INVALID_CONFIG_PATH';
    throw err;
  }
  if (REMOTE_URL_RE.test(raw) || ANY_URL_SCHEME_RE.test(raw)) {
    const err = new Error(`Remote config URL blocked for ${tool} pinned mirror: "${raw}"`);
    err.code = 'REMOTE_CONFIG_URL_BLOCKED';
    throw err;
  }
  const normalizedSegments = raw.replace(/\\/g, '/').split('/');
  if (normalizedSegments.includes('..')) {
    const err = new Error(`Path traversal ("..") blocked in pinned mirror path for ${tool}: "${raw}"`);
    err.code = 'CONFIG_PATH_TRAVERSAL';
    throw err;
  }

  const safeEnv = env || process.env;
  let configDir;
  let datasetsRoot;
  let datasetsStat;
  try {
    configDir = resolveCrewConfigDir(safeEnv);
    datasetsRoot = path.join(configDir, 'datasets');
    assertNoAncestorSymlinks(configDir, 'CREW_CONFIG_DIR');
    assertNotSymlinkIfExists(configDir, 'CREW_CONFIG_DIR');
    assertNoAncestorSymlinks(datasetsRoot, 'datasets root');
    datasetsStat = assertNotSymlinkIfExists(datasetsRoot, 'datasets root');
  } catch (err) {
    throw wrapMirrorFsError(err, 'MIRROR_SYMLINK_REJECTED');
  }

  if (!datasetsStat || !datasetsStat.isDirectory()) {
    const err = new Error(`Pinned mirror directory for ${tool} rejected: datasets root does not exist under CREW_CONFIG_DIR`);
    err.code = 'MIRROR_OUTSIDE_DATASETS_ROOT';
    throw err;
  }

  if (path.isAbsolute(raw)) {
    try {
      assertNotSymlinkIfExists(raw, `${tool} pinned mirror directory`);
    } catch (err) {
      throw wrapMirrorFsError(err, 'MIRROR_SYMLINK_REJECTED');
    }
  }

  let contained;
  try {
    contained = resolveContainedPath(datasetsRoot, raw, `${tool} pinned mirror directory`);
  } catch (err) {
    throw wrapMirrorFsError(err, 'MIRROR_OUTSIDE_DATASETS_ROOT');
  }

  if (!contained.relPosix) {
    const err = new Error(`Pinned mirror path for ${tool} must be a subdirectory strictly under datasets/`);
    err.code = 'MIRROR_OUTSIDE_DATASETS_ROOT';
    throw err;
  }

  let dirStat;
  try {
    dirStat = assertNotSymlinkIfExists(contained.absPath, `${tool} pinned mirror directory`);
  } catch (err) {
    throw wrapMirrorFsError(err, 'MIRROR_SYMLINK_REJECTED');
  }
  if (!dirStat) {
    const err = new Error(`Pinned mirror directory for ${tool} does not exist: ${contained.relPosix}`);
    err.code = 'CONFIG_NOT_FOUND';
    throw err;
  }
  if (!dirStat.isDirectory()) {
    const err = new Error(`Pinned mirror path for ${tool} must be a directory: ${contained.relPosix}`);
    err.code = 'MIRROR_INVALID_DIR';
    throw err;
  }

  try {
    assertNoSymlinksInTree(contained.absPath, `${tool} pinned mirror directory`);
  } catch (err) {
    throw wrapMirrorFsError(err, 'MIRROR_SYMLINK_REJECTED');
  }

  const maxFiles = Number.isInteger(options.maxFiles) && options.maxFiles > 0
    ? Math.min(options.maxFiles, MAX_MIRROR_FILES)
    : MAX_MIRROR_FILES;
  const visitedDirs = new Set();
  const rootId = dirIdentityKey(dirStat);
  if (rootId) visitedDirs.add(rootId);
  const stack = [{ dir: contained.absPath, depth: 0 }];
  let validatedFiles = 0;
  let validatedRuleFiles = 0;
  let scannedFiles = 0;

  while (stack.length > 0) {
    const { dir, depth } = stack.pop();
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1));
    for (const ent of entries) {
      const child = path.join(dir, ent.name);
      let childStat;
      try {
        childStat = assertNotSymlinkIfExists(child, `${tool} mirror entry ${ent.name}`);
      } catch (err) {
        throw wrapMirrorFsError(err, 'MIRROR_SYMLINK_REJECTED');
      }
      if (childStat && childStat.isDirectory()) {
        if (depth + 1 > MAX_WALK_DEPTH) {
          const err = new Error(`Pinned mirror directory for ${tool} exceeds max nesting depth (${MAX_WALK_DEPTH})`);
          err.code = 'MIRROR_INVALID_DIR';
          throw err;
        }
        const cid = dirIdentityKey(childStat);
        if (cid && visitedDirs.has(cid)) continue;
        if (cid) visitedDirs.add(cid);
        stack.push({ dir: child, depth: depth + 1 });
      } else if (childStat && childStat.isFile()) {
        scannedFiles += 1;
        if (scannedFiles > maxFiles) {
          const err = new Error(`Pinned mirror directory for ${tool} exceeds maximum file limit (${maxFiles})`);
          err.code = 'MIRROR_TOO_MANY_FILES';
          throw err;
        }
        const isYaml = /\.(?:ya?ml)$/i.test(ent.name);
        const isConfigExt = /\.(?:ya?ml|json|toml|conf|tsv|txt)$/i.test(ent.name);
        if (tool === 'nuclei') {
          if (isYaml) {
            let text;
            try {
              text = readRegularFileBounded(child, MAX_CONFIG_BYTES, ent.name, contained.root);
            } catch (err) {
              throw wrapMirrorFsError(err, 'CONFIG_TOO_LARGE');
            }
            validateGeneratedConfig('nuclei', text, options);
            validatedFiles += 1;
            validatedRuleFiles += 1;
          } else if (isConfigExt) {
            let text;
            try {
              text = readRegularFileBounded(child, MAX_CONFIG_BYTES, ent.name, contained.root);
            } catch (err) {
              throw wrapMirrorFsError(err, 'CONFIG_TOO_LARGE');
            }
            validateGeneratedConfig('generic', text, options);
            validatedFiles += 1;
          }
        } else if (isConfigExt) {
          let text;
          try {
            text = readRegularFileBounded(child, MAX_CONFIG_BYTES, ent.name, contained.root);
          } catch (err) {
            throw wrapMirrorFsError(err, 'CONFIG_TOO_LARGE');
          }
          validateGeneratedConfig(tool, text, options);
          validatedFiles += 1;
          if (ent.name.toLowerCase() !== 'current.json') {
            validatedRuleFiles += 1;
          }
        }
      } else {
        const err = new Error(`Refusing non-regular file in ${tool} pinned mirror: ${ent.name}`);
        err.code = 'MIRROR_INVALID_ENTRY';
        throw err;
      }
    }
  }

  if (validatedRuleFiles === 0) {
    const err = new Error(`Pinned mirror directory for ${tool} contains zero valid rule/template files`);
    err.code = 'MIRROR_EMPTY';
    throw err;
  }

  return {
    ok: true,
    toolId: tool,
    mirrorDir: contained.absPath,
    relUnderDatasets: contained.relPosix,
    validatedFiles,
    validatedRuleFiles,
    readOnly: true,
  };
}

function normalizeChromeSwitch(arg) {
  const trimmed = String(arg || '').trim();
  if (trimmed.startsWith('--')) return trimmed.slice(2).toLowerCase();
  if (trimmed.startsWith('-') || trimmed.startsWith('/')) return trimmed.slice(1).toLowerCase();
  return null;
}

function assertSafeHeadlessChromeArgs(args) {
  if (!Array.isArray(args)) {
    const err = new Error('Invalid headless Chrome/CDP launch arguments: expected an argument array');
    err.code = 'CHROME_INVALID_ARGS';
    throw err;
  }

  for (let i = 0; i < args.length; i += 1) {
    const item = args[i];
    if (typeof item !== 'string' || item.includes('\0')) {
      const err = new Error(`Invalid headless Chrome/CDP argument at index ${i}: expected NUL-free string`);
      err.code = 'CHROME_INVALID_ARGS';
      throw err;
    }
  }

  // Chromium stops parsing switches at the first exact `--` option terminator.
  const terminatorIdx = args.indexOf('--');
  const activeArgs = terminatorIdx >= 0 ? args.slice(0, terminatorIdx) : args;

  // Required flags must appear verbatim (no leading/trailing whitespace) before `--`.
  const hasMockKeychain = activeArgs.includes('--use-mock-keychain');
  const hasBasicPasswordStore = activeArgs.includes('--password-store=basic');

  const missingFlags = [];
  if (!hasMockKeychain) missingFlags.push('--use-mock-keychain');
  if (!hasBasicPasswordStore) missingFlags.push('--password-store=basic');

  if (missingFlags.length > 0) {
    const err = new Error(
      `Unsafe headless Chrome/CDP launch flags blocked: missing required ${missingFlags.join(' and ')}`
    );
    err.code = 'CHROME_UNSAFE_HEADLESS_ARGS';
    err.missingFlags = missingFlags;
    throw err;
  }

  for (let i = 0; i < activeArgs.length; i += 1) {
    const flag = activeArgs[i];
    const sw = normalizeChromeSwitch(flag);
    if (!sw) continue;

    if (
      sw === 'no-use-mock-keychain'
      || sw.startsWith('no-use-mock-keychain=')
      || sw.startsWith('use-mock-keychain=')
    ) {
      const err = new Error(
        `Unsafe headless Chrome/CDP launch flags blocked: conflicting "${flag}" overrides --use-mock-keychain`
      );
      err.code = 'CHROME_UNSAFE_HEADLESS_ARGS';
      throw err;
    }

    if (sw.startsWith('password-store=') && sw !== 'password-store=basic') {
      const err = new Error(
        `Unsafe headless Chrome/CDP launch flags blocked: conflicting "${flag}" overrides --password-store=basic`
      );
      err.code = 'CHROME_UNSAFE_HEADLESS_ARGS';
      throw err;
    }
    if (sw === 'password-store') {
      const next = activeArgs[i + 1];
      if (!next || next !== 'basic') {
        const err = new Error(
          'Unsafe headless Chrome/CDP launch flags blocked: conflicting --password-store overrides --password-store=basic'
        );
        err.code = 'CHROME_UNSAFE_HEADLESS_ARGS';
        throw err;
      }
    }
    if (sw.startsWith('remote-debugging-address=')) {
      const host = sw.slice('remote-debugging-address='.length).trim();
      if (!LOOPBACK_CDP_HOSTS.has(host)) {
        const err = new Error(
          `Unsafe headless Chrome/CDP bind address blocked: "${host}" is not loopback`
        );
        err.code = 'CHROME_UNSAFE_CDP_BIND';
        throw err;
      }
    } else if (sw === 'remote-debugging-address') {
      const host = String(activeArgs[i + 1] || '').trim().toLowerCase();
      if (!LOOPBACK_CDP_HOSTS.has(host)) {
        const err = new Error(
          `Unsafe headless Chrome/CDP bind address blocked: "${host || '<missing>'}" is not loopback`
        );
        err.code = 'CHROME_UNSAFE_CDP_BIND';
        throw err;
      }
    }
  }

  return {
    ok: true,
    args: [...args],
    requiredFlags: [...REQUIRED_HEADLESS_CHROME_FLAGS],
  };
}

module.exports = {
  MAX_CONFIG_BYTES,
  MAX_MIRROR_FILES,
  REQUIRED_HEADLESS_CHROME_FLAGS,
  collectProtectedFiles,
  exclusionPatternMatchesFile,
  validateExclusionsAgainstProtectedPaths,
  validateGeneratedConfig,
  validateConfigFileBeforeRun,
  validatePinnedMirrorDir,
  assertSafeHeadlessChromeArgs,
};
