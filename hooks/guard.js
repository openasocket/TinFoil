'use strict';
// PreToolUse Security Fence for TinFoil (hooks/guard.js).
// Enforces 3 non-negotiable invariants deterministically across all 9 harnesses:
//  1. Strictly Read-Only on application source code, .ai-audit/**, .crew.json, and all dynamic sibling .<peer>.json stores.
//     Allows writes ONLY to .tinfoil.json, .rainmaker-inbox.jsonl, .security-audit/**, and security-audit/** (or TINFOIL_OUT_DIR).
//  2. Multi-view RT-GATE-01 censorship on .tinfoil.json and .rainmaker-inbox.jsonl (including MultiEdit edits[]).
//  3. DAST Target Scope Lock: blocks active network scanners / remote probes (URL or bare positional target) targeting
//     non-loopback hosts without valid .security-audit/dast-scope.local.json + unexpired cryptographic attestation.

const fs = require('fs');
const path = require('path');
const { emitDeny, readInput, recordGuardBlock, stateDir, defaultLevel, getDynamicPeerStoreFiles } = require('./lib');
const _act = require('./activation');
const { assertNoAncestorSymlinks, assertNotSymlinkIfExists } = require('../lib/fs-safe');
const { checkCrewStoreJson } = require('../lib/censor');
const {
  isLoopbackHost,
  loadAndValidateScopeConfig,
  verifyAttestation,
  isExcludedPath,
} = require('../engine/dast-gate');

const WRITE_TOOLS = new Set([
  'Write', 'Edit', 'MultiEdit', 'NotebookEdit', 'apply_patch',
  'write_file', 'edit_file', 'create_file', 'search_replace', 'patch_file', 'multi_edit', 'notebook_edit', 'StrReplace',
]);
const SHELL_TOOLS = new Set([
  'Bash', 'Shell', 'run_terminal_cmd', 'run_command', 'run_terminal_command', 'terminal', 'exec_command', 'shell_command',
]);

const DAST_BINARIES_RE = /\b(?:zap-baseline\.py|zap-full-scan\.py|zap\.sh|zaproxy|nuclei|sqlmap|ffuf|dalfox|schemathesis|nikto|wapiti|nmap|masscan|gobuster|wfuzz|hydra|commix)\b/i;
const URL_IN_CMD_RE = /\bhttps?:\/\/[^\s"'`<>|;]+/gi;

function getProtectedSiblingStoreSet(env = process.env) {
  const dyn = getDynamicPeerStoreFiles('tinfoil', env);
  const set = new Set(['.crew.json', ...Object.values(dyn)]);
  set.delete('.tinfoil.json');
  return set;
}

function getAllowedOutDir(env = process.env) {
  const raw = String((env && env.TINFOIL_OUT_DIR) || 'security-audit').trim().replace(/^\/+|\/+$/g, '');
  if (!raw || raw.includes('..') || raw.includes('\\') || raw.startsWith('.')) return 'security-audit';
  return raw;
}

function classifyWriteTarget(rawPath, cwd = process.cwd(), env = process.env) {
  const s = String(rawPath || '').trim();
  if (!s || s.includes('\0')) return { allowed: false, kind: 'invalid-path', reason: 'empty or invalid target path' };

  const canonRoot = fs.existsSync(cwd) ? fs.realpathSync(cwd) : path.resolve(cwd);
  const abs = path.isAbsolute(s) ? path.resolve(s) : path.resolve(canonRoot, s);
  const rel = path.relative(canonRoot, abs).split(path.sep).join('/');

  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    return { allowed: false, kind: 'outside-repo', reason: 'TinFoil refuses writes outside the repository root' };
  }

  try {
    assertNoAncestorSymlinks(abs, 'write target', canonRoot);
    assertNotSymlinkIfExists(abs, 'write target');
  } catch (err) {
    return { allowed: false, kind: 'symlink', reason: `TinFoil refuses symlink escape: ${err.message}` };
  }

  if (rel === '.ai-audit' || rel.startsWith('.ai-audit/')) {
    return { allowed: false, kind: 'protected-ai-audit', reason: 'TinFoil is strictly read-only on .ai-audit/** provenance files' };
  }
  const siblingStores = getProtectedSiblingStoreSet(env);
  if (siblingStores.has(rel) || (/^\.[a-z0-9-]+\.json$/i.test(rel) && rel !== '.tinfoil.json')) {
    return { allowed: false, kind: 'sibling-store', reason: `TinFoil cannot mutate sibling Crew store or policy file (${rel})` };
  }

  if (rel === '.tinfoil.json') return { allowed: true, kind: 'tinfoil-store', rel };
  if (rel === '.rainmaker-inbox.jsonl') return { allowed: true, kind: 'rainmaker-inbox', rel };
  if (rel === '.security-audit' || rel.startsWith('.security-audit/')) {
    return { allowed: true, kind: 'raw-workspace', rel };
  }

  const outDir = getAllowedOutDir(env);
  if (rel === outDir || rel.startsWith(`${outDir}/`)) {
    return { allowed: true, kind: 'artifact-dir', rel };
  }

  return {
    allowed: false,
    kind: 'readonly-source',
    reason: `TinFoil is strictly read-only on application source code (${rel}). Hand remediation to NeckBeard via security-audit/remediation-handoff.md.`,
  };
}

function validateCensoredPayload(kind, content) {
  if (typeof content !== 'string') return null;
  if (kind === 'tinfoil-store') {
    const err = checkCrewStoreJson(content);
    if (err) return `TinFoil .tinfoil.json censorship violation: ${err}`;
    return null;
  }
  if (kind === 'rainmaker-inbox') {
    if (content.includes('\r')) return 'TinFoil .rainmaker-inbox.jsonl must be LF-only (no CR)';
    const lines = content.split('\n').filter((l) => l.trim().length > 0);
    for (const line of lines) {
      if (Buffer.byteLength(line + '\n', 'utf8') >= 4096) {
        return 'TinFoil .rainmaker-inbox.jsonl line exceeds 4096-byte cap';
      }
      const err = checkCrewStoreJson(line);
      if (err) return `TinFoil .rainmaker-inbox.jsonl censorship violation: ${err}`;
    }
  }
  return null;
}

function extractApplyPatchPaths(patchText) {
  const paths = [];
  const re = /^\*\*\*\s+(?:Update|Add|Delete|Move to)\s+File:\s*(.+)$/gm;
  let m;
  while ((m = re.exec(String(patchText || ''))) !== null) {
    const p = m[1].trim();
    if (p) paths.push(p);
  }
  return paths;
}

function checkShellCommandMutation(command, cwd = process.cwd(), env = process.env) {
  const cmd = String(command || '');

  // Track effective working dir if command starts with `cd <subdir> && ...`
  let effectiveCwd = cwd;
  const cdMatch = cmd.match(/^\s*cd\s+["']?([^\s"'&;|]+)["']?\s*(?:&&|;)/);
  if (cdMatch) {
    effectiveCwd = path.resolve(cwd, cdMatch[1]);
  }

  // Block in-place code editors, patchers, git workspace mutations, sponge, dd of=, and inline script file writers
  if (/\b(?:sed\s+-i|perl\s+-pi|git\s+(?:apply|checkout|restore|clean|rm|mv)|patch\s+-p|sponge\b|dd\s+[^|;]*\bof=)\b/.test(cmd)) {
    return 'TinFoil read-only fence blocks in-place source file mutation commands';
  }
  if (/\b(?:node\s+-e|python3?\s+-c|ruby\s+-e)\b/.test(cmd) && /(?:writeFile(?:Sync)?|appendFile(?:Sync)?|createWriteStream|open\([^)]*['"][wa]|fs\.(?:rm|unlink|rename)(?:Sync)?|os\.(?:remove|unlink|rename))/i.test(cmd)) {
    return 'TinFoil read-only fence blocks inline script file mutation commands';
  }

  // Check redirections (> file, 1> file, 2> file, &> file, >> file, tee file)
  const redirMatches = [
    ...cmd.matchAll(/(?:^|[\s;|&])(?:[12&]?>|>>)\s*["']?([^\s"'|;&>]+)["']?/g),
    ...cmd.matchAll(/\btee\s+(?:-a\s+)?["']?([^\s"'|;&>]+)["']?/g),
  ];
  for (const m of redirMatches) {
    const target = m[1];
    if (!target || target === '/dev/null' || target.startsWith('&')) continue;
    const cls = classifyWriteTarget(target, effectiveCwd, env);
    if (!cls.allowed) return cls.reason;
  }

  // Check dynamic sibling store or .ai-audit references in destructive/mutating shell ops
  if (/\b(?:rm|mv|cp|touch|chmod|truncate|ln)\b/.test(cmd)) {
    const siblingStores = getProtectedSiblingStoreSet(env);
    for (const st of siblingStores) {
      if (cmd.includes(st)) {
        return `TinFoil read-only fence blocks shell mutation of sibling Crew store (${st})`;
      }
    }
    if (/\.ai-audit\b/.test(cmd)) {
      return 'TinFoil read-only fence blocks shell mutation of .ai-audit/**';
    }
  }
  return null;
}

function checkDastShellCommand(command, cwd = process.cwd(), env = process.env) {
  const cmd = String(command || '');
  const isDastBinary = DAST_BINARIES_RE.test(cmd);
  const urls = [...cmd.matchAll(URL_IN_CMD_RE)].map((m) => m[0].replace(/[),.;]+$/, ''));

  if (!isDastBinary && urls.length === 0) return null;

  const isActiveHttpProbe = isDastBinary || /\b(?:curl|wget|httpie|http)\b/i.test(cmd);
  if (!isActiveHttpProbe) return null;

  for (const rawUrl of urls) {
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      continue;
    }
    if (isLoopbackHost(parsed.hostname)) continue;

    try {
      const { scope, scopeConfigSha256 } = loadAndValidateScopeConfig(cwd, null, { env });
      if (!scope.allowedOrigins.includes(parsed.origin)) {
        return `TinFoil DAST Scope Lock: remote origin ${parsed.origin} is NOT in .security-audit/dast-scope.local.json allowedOrigins.`;
      }
      if (isExcludedPath(parsed.pathname, scope.excludedPaths)) {
        return `TinFoil DAST Scope Lock: path ${parsed.pathname} is excluded by dast-scope.local.json.`;
      }
      verifyAttestation({ repoRoot: cwd, scope, scopeConfigSha256 });
    } catch (err) {
      return `TinFoil DAST Scope Lock (Scoped & Attested gate): ${err.message}`;
    }
  }

  // Block bare host flags OR bare positional IP/host arguments passed to DAST binaries without URLs (e.g. `nmap 10.0.0.1`, `sqlmap example.com`)
  if (isDastBinary && urls.length === 0) {
    const tokens = cmd.split(/\s+/).slice(1);
    for (const tok of tokens) {
      const clean = tok.replace(/^["']|["']$/g, '').split(':')[0];
      if (!clean || clean.startsWith('-') || clean.startsWith('/') || clean.startsWith('.')) continue;
      if (/^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?$|^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(clean)) {
        if (!isLoopbackHost(clean)) {
          return `TinFoil DAST Scope Lock: remote target "${clean}" requires explicit origin in .security-audit/dast-scope.local.json + valid dast-authorization-attestation.json.`;
        }
      }
    }
  }

  return null;
}

function evaluateGuard(toolName, toolInput = {}, options = {}) {
  const cwd = options.cwd || process.cwd();
  const env = options.env || process.env;

  if (WRITE_TOOLS.has(toolName)) {
    // Handle Codex apply_patch multi-file input
    const targetPaths = [];
    const primaryPath = toolInput.file_path || toolInput.path || toolInput.notebook_path || '';
    if (primaryPath) targetPaths.push(primaryPath);
    if (toolName === 'apply_patch' || toolName === 'patch_file') {
      const patchText = toolInput.input || toolInput.patch || '';
      targetPaths.push(...extractApplyPatchPaths(patchText));
    }
    if (targetPaths.length === 0) {
      return { allow: false, kind: 'invalid-path', reason: 'TinFoil refuses write/patch tool call with no identifiable target path' };
    }

    const payloads = [];
    if (toolInput.content !== undefined) payloads.push(String(toolInput.content));
    if (toolInput.new_string !== undefined) payloads.push(String(toolInput.new_string));
    if (toolInput.patch !== undefined) payloads.push(String(toolInput.patch));
    if (toolInput.input !== undefined) payloads.push(String(toolInput.input));
    if (Array.isArray(toolInput.edits)) {
      for (const e of toolInput.edits) {
        if (e && e.new_string !== undefined) payloads.push(String(e.new_string));
        if (e && e.Replacement !== undefined) payloads.push(String(e.Replacement));
      }
    }

    for (const tp of targetPaths) {
      const cls = classifyWriteTarget(tp, cwd, env);
      if (!cls.allowed) {
        return { allow: false, kind: cls.kind || 'readonly-source', reason: cls.reason };
      }
      if (cls.kind === 'tinfoil-store' || cls.kind === 'rainmaker-inbox') {
        for (const body of payloads) {
          const censorErr = validateCensoredPayload(cls.kind, body);
          if (censorErr) {
            return { allow: false, kind: 'censorship', reason: censorErr };
          }
        }
      }
    }
    return { allow: true };
  }

  if (SHELL_TOOLS.has(toolName)) {
    const command = String(toolInput.command || '');
    const dastErr = checkDastShellCommand(command, cwd, env);
    if (dastErr) return { allow: false, kind: 'dast-scope', reason: dastErr };

    const mutErr = checkShellCommandMutation(command, cwd, env);
    if (mutErr) return { allow: false, kind: 'shell-mutation', reason: mutErr };

    return { allow: true };
  }

  return { allow: true };
}

module.exports = {
  WRITE_TOOLS,
  SHELL_TOOLS,
  getProtectedSiblingStoreSet,
  classifyWriteTarget,
  validateCensoredPayload,
  extractApplyPatchPaths,
  checkShellCommandMutation,
  checkDastShellCommand,
  evaluateGuard,
};

if (require.main === module) {
  (async () => {
    const input = await readInput(1000, { failClosed: true });
    if (input._parseError) {
      recordGuardBlock('parse-error', 'malformed-stdin', process.cwd(), process.env);
      emitDeny(`TinFoil fail-closed guard denied malformed PreToolUse payload: ${input._parseError}`);
      return;
    }
    const sessionId = input.session_id || input.sessionId || '';
    const cwd = input.cwd || process.cwd();
    const act = _act.resolveActivation('tinfoil', sessionId, process.env, {
      personaStateDir: stateDir(process.env),
      defaultLevelFn: defaultLevel,
    });
    if (!act.active) return;

    const res = evaluateGuard(input.tool_name || '', input.tool_input || {}, { cwd, env: process.env });
    if (!res.allow) {
      recordGuardBlock(sessionId, res.kind || 'blocked', cwd, process.env);
      emitDeny(res.reason);
    }
  })().finally(() => setTimeout(() => process.exit(0), 0));
}
