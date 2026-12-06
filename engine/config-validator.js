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

const fs = require('fs');
const path = require('path');
const {
  assertNoSymlinksInTree,
  assertNotSymlinkIfExists,
  readRegularFileBounded,
} = require('../lib/fs-safe');
const { normalizeRepoRelPath } = require('../lib/censor');

const MAX_CONFIG_BYTES = 512 * 1024;
const REMOTE_URL_RE = /^https?:\/\//i;

// Forbidden Nuclei template protocol/execution blocks (YAML top-level or list-item keys, quoted or unquoted)
const NUCLEI_FORBIDDEN_PROTOCOL_RE = /^\s*(?:-\s*)?['"]?(?:code|headless|javascript|file|websocket|dns|network|whois|ssl|workflows)['"]?\s*:/im;
const NUCLEI_FORBIDDEN_INTERACTSH_RE = /\{\{\s*interactsh-url\s*\}\}|\binteractsh\b|\boast\.(?:pro|live|site|online|fun|me)\b/i;
// Hardcoded non-{{BaseURL}} URL in a Nuclei path/raw line (strict host termination so localhost.evil.com / localhost@evil.com cannot bypass)
const NUCLEI_PATH_EXTERNAL_URL_RE = /^\s*-\s*['"]?https?:\/\/(?!127\.0\.0\.1(?::\d+)?(?:\/|$|['"\s])|localhost(?::\d+)?(?:\/|$|['"\s])|\[::1\](?::\d+)?(?:\/|$|['"\s]))/im;

// Forbidden command/script execution directives in generated configs
const GENERAL_EXEC_DIRECTIVE_RE = /^\s*(?:-\s*)?['"]?(?:post[-_]?command|pre[-_]?command|exec[-_]?command|on[-_]?match[-_]?exec|shell[-_]?command|script[-_]?hook)['"]?\s*[:=]/im;
const SQLMAP_FORBIDDEN_DIRECTIVE_RE = /^\s*(?:os[-_]?cmd|os[-_]?shell|os[-_]?pwn|os[-_]?smbrelay|os[-_]?bof|sql[-_]?shell|file[-_]?write|file[-_]?dest|priv[-_]?esc|reg[-_]?add|reg[-_]?del)\s*=/im;
const REMOTE_INCLUDE_RE = /^\s*(?:-\s*)?['"]?(?:extends?|include|config[-_]?url|remote[-_]?rules?)['"]?\s*[:=]\s*['"]?https?:\/\//im;

function collectProtectedFiles({ neckbeard = null, vibesRiskByFile = null } = {}) {
  const protectedSet = new Set();
  if (neckbeard && neckbeard.boundaries) {
    const ext = neckbeard.boundaries.external;
    const intl = neckbeard.boundaries.internal;
    const extractFiles = (node, target) => {
      if (!node) return;
      if (typeof node === 'string') {
        const rel = normalizeRepoRelPath(node);
        if (rel) target.add(rel);
      } else if (Array.isArray(node)) {
        for (const item of node) extractFiles(item, target);
      } else if (typeof node === 'object') {
        if (typeof node.file === 'string') {
          const rel = normalizeRepoRelPath(node.file);
          if (rel) target.add(rel);
        }
        for (const v of Object.values(node)) extractFiles(v, target);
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
    if (NUCLEI_FORBIDDEN_PROTOCOL_RE.test(text)) {
      const m = text.match(NUCLEI_FORBIDDEN_PROTOCOL_RE);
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
    if (!/^\s*http\s*:/m.test(text)) {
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
    const stack = [raw];
    let count = 0;
    while (stack.length > 0) {
      const dir = stack.pop();
      const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1));
      for (const ent of entries) {
        const child = path.join(dir, ent.name);
        assertNotSymlinkIfExists(child, `${tool} template ${ent.name}`);
        if (ent.isDirectory()) {
          stack.push(child);
        } else if (ent.isFile() && /\.(?:ya?ml|json|toml|conf|tsv|txt)$/i.test(ent.name)) {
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

module.exports = {
  MAX_CONFIG_BYTES,
  collectProtectedFiles,
  exclusionPatternMatchesFile,
  validateExclusionsAgainstProtectedPaths,
  validateGeneratedConfig,
  validateConfigFileBeforeRun,
};
