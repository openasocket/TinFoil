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
  'write', 'edit', 'multiedit', 'patch', 'notebookedit', 'strreplace',
  'delete_file', 'remove_file', 'rename_file', 'move_file',
  'write_to_file', 'replace_file_content', 'multi_replace_file_content',
]);
const SHELL_TOOLS = new Set([
  'Bash', 'Shell', 'run_terminal_cmd', 'run_command', 'run_terminal_command', 'terminal', 'exec_command', 'shell_command',
  'bash', 'shell',
]);

const DAST_BINARIES_RE = /\b(?:zap-baseline\.py|zap-full-scan\.py|zap\.sh|zaproxy|nuclei|sqlmap|ffuf|dalfox|schemathesis|nikto|wapiti|nmap|masscan|gobuster|wfuzz|hydra|commix|httpx|feroxbuster|dirsearch|nc|ncat|socat|grpcurl)\b/i;
const HTTP_PROBES_RE = /\b(?:curl|wget|httpie|http)\b/i;
const URL_IN_CMD_RE = /\bhttps?:\/\/[^\s<>|;]+/gi;
const PROTECTED_DAST_FILES = new Set([
  'dast-scope.local.json',
  'dast-authorization-attestation.json',
  'dast-authorization-attestation.md',
]);
const PROTECTED_DAST_RE = /\b(?:dast-scope\.local\.json|dast-authorization-attestation\.(?:json|md))\b/i;

function getProtectedSiblingStoreSet(env = process.env) {
  const dyn = getDynamicPeerStoreFiles('tinfoil', env);
  const set = new Set(['.crew.json', ...Object.values(dyn)]);
  set.delete('.tinfoil.json');
  return set;
}

function getAllowedOutDir(env = process.env) {
  const raw = String((env && env.TINFOIL_OUT_DIR) || 'security-audit')
    .trim()
    .replace(/^\/+/, '')
    .replace(/(?<!\/)\/+$/, '');
  if (!raw || raw.includes('..') || raw.includes('\\') || raw.startsWith('.')) return 'security-audit';
  return raw;
}

function resolvesInsideRootViaSymlink(abs, canonRoot) {
  let cur = path.dirname(abs);
  const tail = [path.basename(abs)];
  while (cur && cur !== path.dirname(cur)) {
    if (fs.existsSync(cur)) {
      try {
        const realDir = fs.realpathSync(cur);
        const realAbs = path.join(realDir, ...tail.reverse());
        const realRel = path.relative(canonRoot, realAbs).split(path.sep).join('/');
        return !realRel.startsWith('..') && !path.isAbsolute(realRel);
      } catch {
        return true;
      }
    }
    tail.push(path.basename(cur));
    cur = path.dirname(cur);
  }
  return false;
}

function classifyWriteTarget(rawPath, cwd = process.cwd(), env = process.env, options = {}) {
  const enforceReadOnlyFence = options.enforceReadOnlyFence !== false;
  const s = String(rawPath || '').trim();
  if (!s || s.includes('\0')) return { allowed: false, kind: 'invalid-path', reason: 'empty or invalid target path' };

  const canonRoot = fs.existsSync(cwd) ? fs.realpathSync(cwd) : path.resolve(cwd);
  const abs = path.isAbsolute(s) ? path.resolve(s) : path.resolve(canonRoot, s);
  const rel = path.relative(canonRoot, abs).split(path.sep).join('/');

  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    if (enforceReadOnlyFence) {
      return { allowed: false, kind: 'outside-repo', reason: 'TinFoil refuses writes outside the repository root' };
    }
    const baseOutsideLower = path.basename(abs).toLowerCase();
    if (PROTECTED_DAST_FILES.has(baseOutsideLower)) {
      return {
        allowed: false,
        kind: 'dast-attestation-protected',
        reason: `TinFoil blocks model/tool writes to ${path.basename(abs)} (Scoped & Attested gate requires human-authored scope and interactive human attestation)`,
      };
    }
    try {
      assertNotSymlinkIfExists(abs, 'write target');
    } catch (err) {
      return { allowed: false, kind: 'symlink', reason: `TinFoil refuses symlink escape: ${err.message}` };
    }
    if (resolvesInsideRootViaSymlink(abs, canonRoot)) {
      return {
        allowed: false,
        kind: 'symlink',
        reason: 'TinFoil refuses symlink escape resolving back inside the repository root',
      };
    }
    return { allowed: true, kind: 'crew-outside-repo', rel };
  }

  try {
    assertNoAncestorSymlinks(abs, 'write target', canonRoot);
    assertNotSymlinkIfExists(abs, 'write target');
  } catch (err) {
    return { allowed: false, kind: 'symlink', reason: `TinFoil refuses symlink escape: ${err.message}` };
  }

  const relLower = rel.toLowerCase();
  const baseLower = path.posix.basename(relLower);

  // RT-02: Never allow model/tool writes to DAST scope config or human authorization attestation artifacts
  if (PROTECTED_DAST_FILES.has(baseLower)) {
    return {
      allowed: false,
      kind: 'dast-attestation-protected',
      reason: `TinFoil blocks model/tool writes to ${rel} (Scoped & Attested gate requires human-authored scope and interactive human attestation)`,
    };
  }

  // Case-insensitive checks protect case-insensitive filesystems (macOS/Windows) against .AI-AUDIT / .CREW.JSON bypasses
  if (relLower === '.ai-audit' || relLower.startsWith('.ai-audit/')) {
    return { allowed: false, kind: 'protected-ai-audit', reason: 'TinFoil is strictly read-only on .ai-audit/** provenance files' };
  }
  const siblingStores = getProtectedSiblingStoreSet(env);
  const siblingStoresLower = new Set([...siblingStores].map((x) => x.toLowerCase()));
  if (siblingStoresLower.has(relLower) || (/^\.[a-z0-9-]+\.json$/i.test(rel) && relLower !== '.tinfoil.json')) {
    if (!enforceReadOnlyFence) {
      return { allowed: true, kind: 'crew-sibling-store', rel };
    }
    return { allowed: false, kind: 'sibling-store', reason: `TinFoil cannot mutate sibling Crew store or policy file (${rel})` };
  }

  if (relLower === '.tinfoil.json') return { allowed: true, kind: 'tinfoil-store', rel };
  if (relLower === '.rainmaker-inbox.jsonl') return { allowed: true, kind: 'rainmaker-inbox', rel };
  if (relLower === '.security-audit' || relLower.startsWith('.security-audit/')) {
    return { allowed: true, kind: 'raw-workspace', rel };
  }

  const outDir = getAllowedOutDir(env);
  const outDirLower = outDir.toLowerCase();
  if (relLower === outDirLower || relLower.startsWith(`${outDirLower}/`)) {
    return { allowed: true, kind: 'artifact-dir', rel };
  }

  if (!enforceReadOnlyFence) {
    return { allowed: true, kind: 'crew-writable', rel };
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

// Linear O(N) shell segment tokenizer (no regex backtracking on unclosed quotes/backslashes).
function tokenizeShellSegment(segment) {
  const s = String(segment || '');
  const len = s.length;
  const tokens = [];
  let i = 0;
  while (i < len) {
    while (i < len && (s[i] === ' ' || s[i] === '\t' || s[i] === '\r' || s[i] === '\n')) i += 1;
    if (i >= len) break;
    const ch = s[i];
    if (ch === '"') {
      i += 1;
      let tok = '';
      let closed = false;
      while (i < len) {
        const c = s[i];
        if (c === '\\' && i + 1 < len) {
          tok += c + s[i + 1];
          i += 2;
          continue;
        }
        if (c === '"') {
          i += 1;
          closed = true;
          break;
        }
        tok += c;
        i += 1;
      }
      tokens.push(closed ? tok : `"${tok}`);
    } else if (ch === '\'') {
      i += 1;
      let tok = '';
      let closed = false;
      while (i < len) {
        const c = s[i];
        if (c === '\'') {
          i += 1;
          closed = true;
          break;
        }
        tok += c;
        i += 1;
      }
      tokens.push(closed ? tok : `'${tok}`);
    } else {
      const start = i;
      while (i < len && s[i] !== ' ' && s[i] !== '\t' && s[i] !== '\r' && s[i] !== '\n') i += 1;
      tokens.push(s.slice(start, i));
    }
  }
  return tokens;
}

function dequoteShellCommand(cmd) {
  return String(cmd || '').replace(/\\(?=[/:.@])/g, '').replace(/['"`]/g, '');
}

const SHELL_WRAPPERS = new Set(['env', 'sudo', 'command', 'nohup', 'time', 'nice']);

function findCommandBinaryIndex(tokens) {
  let idx = 0;
  while (idx < tokens.length) {
    const t = tokens[idx];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) {
      idx += 1;
      continue;
    }
    const base = path.posix.basename(t).toLowerCase();
    if (SHELL_WRAPPERS.has(base)) {
      idx += 1;
      while (idx < tokens.length && tokens[idx].startsWith('-')) {
        const flag = tokens[idx];
        idx += 1;
        if (
          (base === 'env' && (flag === '-u' || flag === '--unset' || flag === '-C')) ||
          (base === 'sudo' && (flag === '-u' || flag === '-g')) ||
          (base === 'nice' && flag === '-n')
        ) {
          idx += 1;
        }
      }
      continue;
    }
    break;
  }
  return idx;
}

function splitShellSubcommands(cmd) {
  return String(cmd || '').split(/(?:&&|\|\||;|(?<!>)\||\n)/).map((s) => s.trim()).filter(Boolean);
}

// Linear O(N) segment-scoped check: finds the FIRST match of `prefixRe` inside each
// delimiter-split segment and tests only the trailing slice against `tailRe`.
function hasCommandFlagInSegments(text, delimRe, prefixRe, tailRe) {
  const segments = String(text || '').split(delimRe);
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    const m = prefixRe.exec(seg);
    if (!m) continue;
    const rest = seg.slice(m.index + m[0].length);
    if (tailRe.test(rest)) return true;
  }
  return false;
}

// Linear O(N) check for `open(...['"][wa+]...)` without quadratic `[^)]*` backtracking.
function hasInlineOpenWriteCall(text) {
  const lower = String(text || '').toLowerCase();
  let pos = 0;
  while (pos < lower.length) {
    const idx = lower.indexOf('open(', pos);
    if (idx === -1) return false;
    const closeIdx = lower.indexOf(')', idx + 5);
    const argsSlice = closeIdx === -1 ? lower.slice(idx + 5) : lower.slice(idx + 5, closeIdx);
    if (/['"][wa+]/.test(argsSlice)) return true;
    if (closeIdx === -1) return false;
    pos = closeIdx + 1;
  }
  return false;
}

function touchesAlwaysProtectedShellTarget(text) {
  const s = String(text || '');
  return /\.ai-audit\b/i.test(s) || PROTECTED_DAST_RE.test(s);
}

function touchesSymlinkProtectedShellTarget(text, env = process.env) {
  const s = String(text || '');
  if (touchesAlwaysProtectedShellTarget(s)) return true;
  if (/\.tinfoil\.json\b/i.test(s) || /\.rainmaker-inbox\.jsonl\b/i.test(s) || /\.security-audit\b/i.test(s)) {
    return true;
  }
  const outDir = getAllowedOutDir(env).toLowerCase();
  return s.toLowerCase().includes(outDir);
}

function checkShellCommandMutation(command, cwd = process.cwd(), env = process.env, options = {}) {
  const enforceReadOnlyFence = options.enforceReadOnlyFence !== false;
  const cmd = String(command || '');
  const dequoted = dequoteShellCommand(cmd);

  // RT-02: Block shell invocations of dast-attest, cli.js/tinfoil attest alias, --human-confirmed, or createAttestation
  if (
    /\bdast-attest\b/i.test(dequoted) ||
    /\bcreateAttestation\b/.test(dequoted) ||
    /--human-confirmed\b/i.test(dequoted) ||
    hasCommandFlagInSegments(dequoted, /[\n|;&]/, /\b(?:cli\.js|tinfoil)\b/i, /\battest\b/i)
  ) {
    return 'TinFoil DAST Scope Lock (Scoped & Attested gate): model/tool shell invocation of dast-attest/attest is forbidden; human operator must run interactive attestation directly';
  }

  // RT-04: Block symlinks (ln), in-place editors (sed -i/--in-place, perl -i), patchers, git workspace mutations, sponge, dd of=, and inline script file writers
  if (/\bln\b/.test(cmd)) {
    if (enforceReadOnlyFence || touchesSymlinkProtectedShellTarget(dequoted, env)) {
      return 'TinFoil read-only fence blocks symlink/link creation via ln';
    }
  }
  if (
    hasCommandFlagInSegments(cmd, /[|;\n]/, /\bsed\b/, /(?:\s-[a-zA-Z]*i|--in-place\b)/) ||
    hasCommandFlagInSegments(cmd, /[|;\n]/, /\bperl\b/, /\s-[a-zA-Z]*i/)
  ) {
    if (enforceReadOnlyFence || touchesAlwaysProtectedShellTarget(dequoted)) {
      return 'TinFoil read-only fence blocks in-place source file mutation commands';
    }
  }
  if (
    /\b(?:git\s+(?:apply|checkout|restore|clean|rm|mv|reset|revert|merge|rebase|switch|stash)|patch|sponge)\b/.test(cmd) ||
    hasCommandFlagInSegments(cmd, /[|;\n]/, /\bdd\s+/, /\bof=/)
  ) {
    if (enforceReadOnlyFence || touchesAlwaysProtectedShellTarget(dequoted)) {
      return 'TinFoil read-only fence blocks in-place source file mutation commands';
    }
  }
  if (
    /\b(?:node\s+(?:-e|--eval)\b|python3?\s+-c\b|ruby\s+-e\b|perl\s+-e\b)/.test(cmd) &&
    (
      /(?:writeFile(?:Sync)?|appendFile(?:Sync)?|createWriteStream|copyFile(?:Sync)?|cpSync|truncate(?:Sync)?|fs\.(?:rm|unlink|rename|chmod|mkdir)(?:Sync)?|os\.(?:remove|unlink|rename|chmod)|pathlib\b|shutil\b|write_text\b|write_bytes\b)/i.test(cmd) ||
      hasInlineOpenWriteCall(cmd)
    )
  ) {
    if (enforceReadOnlyFence || touchesAlwaysProtectedShellTarget(dequoted)) {
      return 'TinFoil read-only fence blocks inline script file mutation commands';
    }
  }

  const siblingStoresLower = new Set([...getProtectedSiblingStoreSet(env)].map((x) => x.toLowerCase()));
  const subcommands = splitShellSubcommands(cmd);
  let effectiveCwd = cwd;

  for (const sub of subcommands) {
    // Track `cd <subdir>` across chained subcommands
    const cdMatch = sub.match(/^cd\s+["']?([^\s"'&;|]+)["']?$/);
    if (cdMatch) {
      effectiveCwd = path.resolve(effectiveCwd, cdMatch[1]);
      continue;
    }

    // Check all redirections in this subcommand: > file, >| file, >> file, <> file, 1> file, 2>> file, &> file
    const redirMatches = [...sub.matchAll(/(?:^|[\s])(?:[0-9&]?(?:>>|>\|?|<>))\s*["']?([^\s"'|;&>]+)["']?/g)];
    for (const m of redirMatches) {
      const target = m[1];
      if (!target || target === '/dev/null' || target.startsWith('&')) continue;
      if (/[$`]/.test(target)) {
        if (enforceReadOnlyFence || touchesAlwaysProtectedShellTarget(sub)) {
          return 'TinFoil read-only fence blocks dynamic shell variable redirection target';
        }
        continue;
      }
      const cls = classifyWriteTarget(target, effectiveCwd, env, { enforceReadOnlyFence });
      if (!cls.allowed) return cls.reason;
    }

    // Strip redirections before parsing command & path operands
    const strippedSub = sub.replace(/(?:^|[\s])(?:[0-9&]?(?:>>|>\|?|<>))\s*["']?[^\s"'|;&>]+["']?/g, ' ').trim();
    const rawTokens = tokenizeShellSegment(strippedSub);
    if (rawTokens.length === 0) continue;

    // Skip leading env assignments (FOO=bar) and wrappers (env, sudo, command)
    let idx = 0;
    while (idx < rawTokens.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(rawTokens[idx]) || rawTokens[idx] === 'env' || rawTokens[idx] === 'sudo' || rawTokens[idx] === 'command')) {
      idx += 1;
    }
    if (idx >= rawTokens.length) continue;

    const bin = path.posix.basename(rawTokens[idx]).toLowerCase();
    const args = rawTokens.slice(idx + 1);

    // Check ALL non-flag targets of `tee`
    if (bin === 'tee') {
      for (const a of args) {
        if (!a || a === '-' || a.startsWith('-')) continue;
        if (a === '/dev/null') continue;
        if (/[$`]/.test(a)) {
          if (enforceReadOnlyFence || touchesAlwaysProtectedShellTarget(sub)) {
            return 'TinFoil read-only fence blocks dynamic tee target';
          }
          continue;
        }
        const cls = classifyWriteTarget(a, effectiveCwd, env, { enforceReadOnlyFence });
        if (!cls.allowed) return cls.reason;
      }
      continue;
    }

    // Validate path operands of destructive/mutating shell commands against classifyWriteTarget
    if (bin === 'rm' || bin === 'mv' || bin === 'cp' || bin === 'touch' || bin === 'chmod' || bin === 'truncate' || bin === 'install' || bin === 'rsync') {
      // Case-insensitive quick check for protected sibling stores or .ai-audit / DAST authorization files
      const subLower = sub.toLowerCase();
      if (enforceReadOnlyFence) {
        for (const st of siblingStoresLower) {
          if (subLower.includes(st)) {
            return `TinFoil read-only fence blocks shell mutation of sibling Crew store (${st})`;
          }
        }
      }
      if (/\.ai-audit\b/i.test(sub)) {
        return 'TinFoil read-only fence blocks shell mutation of .ai-audit/**';
      }
      if (PROTECTED_DAST_RE.test(sub)) {
        return 'TinFoil blocks shell mutation of protected DAST authorization files';
      }

      const operands = [];
      let explicitDestDir = null;
      let skipNext = false;
      for (let i = 0; i < args.length; i += 1) {
        const tok = args[i];
        if (skipNext) {
          skipNext = false;
          continue;
        }
        if (tok === '--') {
          operands.push(...args.slice(i + 1));
          break;
        }
        if ((bin === 'cp' || bin === 'mv' || bin === 'install') && (tok === '-t' || tok === '--target-directory')) {
          if (i + 1 < args.length) {
            explicitDestDir = args[i + 1];
            skipNext = true;
          }
          continue;
        }
        if ((bin === 'cp' || bin === 'mv' || bin === 'install') && tok.startsWith('--target-directory=')) {
          explicitDestDir = tok.slice('--target-directory='.length);
          continue;
        }
        if (bin === 'truncate' && (tok === '-s' || tok === '--size' || tok === '-r' || tok === '--reference')) {
          skipNext = true;
          continue;
        }
        if (bin === 'install' && (tok === '-m' || tok === '-o' || tok === '-g' || tok === '-S')) {
          skipNext = true;
          continue;
        }
        if (bin === 'touch' && (tok === '-t' || tok === '-d' || tok === '-r' || tok === '--date' || tok === '--reference')) {
          skipNext = true;
          continue;
        }
        if (tok.startsWith('-')) continue;
        operands.push(tok);
      }

      let targetsToCheck = [];
      if (bin === 'chmod') {
        // First non-flag operand of chmod is mode (e.g. 755, +x, u+w)
        targetsToCheck = operands.slice(1);
      } else if (bin === 'cp' || bin === 'install' || bin === 'rsync') {
        if (explicitDestDir) targetsToCheck = [explicitDestDir];
        else if (operands.length >= 2) targetsToCheck = [operands[operands.length - 1]];
        else targetsToCheck = operands;
      } else {
        // rm, mv, touch, truncate: all operands are mutated
        targetsToCheck = explicitDestDir ? [...operands, explicitDestDir] : operands;
      }

      if (targetsToCheck.length === 0) {
        if (enforceReadOnlyFence) {
          return `TinFoil read-only fence blocks ambiguous ${bin} mutation command`;
        }
        continue;
      }
      for (const target of targetsToCheck) {
        if (/[$`]/.test(target)) {
          if (enforceReadOnlyFence) {
            return `TinFoil read-only fence blocks dynamic ${bin} target (${target})`;
          }
          continue;
        }
        const cls = classifyWriteTarget(target, effectiveCwd, env, { enforceReadOnlyFence });
        if (!cls.allowed) return cls.reason;
      }
    }
  }
  return null;
}

function isObfuscatedOrNumericIp(host) {
  if (/^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?$/.test(host)) return true;
  if (/^0x[0-9a-f]{2,}$/i.test(host)) return true; // hex IP (e.g. 0xa9fea9fe)
  if (/^0[0-7]+(?:\.0?[0-7]+){0,3}$/.test(host) && host !== '0') return true; // octal IP
  if (/^\d{8,10}$/.test(host)) {
    const n = Number(host);
    if (n >= 16777216 && n <= 4294967295) return true; // decimal IPv4 (1.0.0.0 - 255.255.255.255)
  }
  return false;
}

function extractBareHostFromToken(rawTok) {
  let tok = String(rawTok || '').trim();
  if (!tok || tok.startsWith('-') || tok.startsWith('/') || tok.startsWith('.') || tok.startsWith('@')) return null;
  if (/^https?:\/\//i.test(tok)) return null;
  // Strip socat address prefixes like TCP:host:port, OPENSSL:host:port
  tok = tok.replace(/^(?:TCP[46]?|UDP[46]?|OPENSSL|SSL|PROXY|SOCKS4A?):/i, '');
  // Handle user@host
  if (tok.includes('@') && !tok.includes('://')) {
    tok = tok.slice(tok.lastIndexOf('@') + 1);
  }
  // Handle bracketed IPv6 & IPv4-mapped IPv6: [2001:db8::1]:8080/path, [::ffff:169.254.169.254], [::1]:3000
  const v6Bracket = tok.match(/^\[([0-9a-fA-F:.]+)\](?::\d+)?(?:\/.*)?$/);
  if (v6Bracket && (v6Bracket[1].match(/:/g) || []).length >= 2) return v6Bracket[1];
  // Handle unbracketed IPv6 / IPv4-mapped IPv6 (at least 2 colons, hex/colon/dot only, optionally /cidr)
  const beforeSlash = tok.split('/')[0];
  if (/^[0-9a-fA-F:.]+$/.test(beforeSlash) && (beforeSlash.match(/:/g) || []).length >= 2) {
    return beforeSlash;
  }
  // Strip path (/...) and optional :port
  const hostPort = beforeSlash;
  const host = hostPort.replace(/:\d+$/, '');
  if (!host) return null;
  if (isObfuscatedOrNumericIp(host)) return host;
  if (/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(host)) return host;
  return null;
}

function hasRemoteScopeAndAttestation(cwd, env) {
  try {
    const { scope, scopeConfigSha256 } = loadAndValidateScopeConfig(cwd, null, { env });
    verifyAttestation({ repoRoot: cwd, scope, scopeConfigSha256 });
    return true;
  } catch {
    return false;
  }
}

function checkDastShellCommand(command, cwd = process.cwd(), env = process.env) {
  const cmd = String(command || '');
  // RT-05: Strip shell quote boundaries & backslash escapes before URL/host scanning (defeats http:'//'evil.com)
  const dequoted = dequoteShellCommand(cmd);

  // RT-05: Block inline script outbound network calls (python -c / node -e / ruby -e / perl -e)
  if (
    /\b(?:node\s+(?:-e|--eval)\b|python3?\s+-c\b|ruby\s+-e\b|perl\s+-e\b)/i.test(cmd) &&
    /(?:\bfetch\s*\(|\bhttps?\.request\b|\bhttps?\.get\b|\bnet\.(?:connect|createConnection)\b|\btls\.connect\b|\burllib\b|\brequests\.(?:get|post|put|delete|head|patch|request)\b|\bhttpx\b|\baiohttp\b|\bsocket\.(?:create_connection|connect)\b|\bNet::HTTP\b|\bLWP::UserAgent\b)/i.test(cmd)
  ) {
    return 'TinFoil DAST Scope Lock: inline script outbound network calls are blocked; use scoped loopback probes or engine/runner.js with attested scope.';
  }

  const isDastBinary = DAST_BINARIES_RE.test(dequoted);
  const isHttpProbe = HTTP_PROBES_RE.test(dequoted);
  const isActiveHttpProbe = isDastBinary || isHttpProbe;
  const urls = [...dequoted.matchAll(URL_IN_CMD_RE)].map((m) => m[0].replace(/(?<![),.;])[),.;]+$/, ''));

  if (!isActiveHttpProbe) return null;

  const hasRedirectFlag = /(?:^|\s)(?:-L\b|--location\b|-[a-zA-Z]*L[a-zA-Z]*\b)/.test(cmd);

  for (const rawUrl of urls) {
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return `TinFoil DAST Scope Lock: unparseable URL "${rawUrl}" rejected (fail-closed).`;
    }
    if (isLoopbackHost(parsed.hostname)) {
      // RT-05: Block redirect following (-L/--location) on loopback probes unless valid remote scope + attestation exist
      if (hasRedirectFlag && !hasRemoteScopeAndAttestation(cwd, env)) {
        return 'TinFoil DAST Scope Lock: redirect following (-L/--location) on loopback probe is blocked without remote DAST scope + attestation.';
      }
      continue;
    }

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

  // RT-05: Run bare-host/IP/IPv6/decimal/hex/octal extraction for BOTH DAST binaries and curl/wget/http/httpie
  const VALUE_SKIP_FLAGS = new Set([
    '-o', '--output', '-H', '--header', '-d', '--data', '--data-raw', '--data-binary',
    '-A', '--user-agent', '-b', '--cookie', '-c', '--cookie-jar', '-K', '--config',
    '-F', '--form', '-T', '--upload-file', '-w', '--write-out', '-l', '-t', '--templates',
    '-p', '--port', '-m', '--max-time', '--connect-timeout', '-r', '--rate-limit', '-X', '--request',
  ]);
  const subcommands = splitShellSubcommands(dequoted);
  for (const sub of subcommands) {
    const tokens = sub.split(/\s+/).filter(Boolean);
    const binIdx = findCommandBinaryIndex(tokens);
    if (binIdx >= tokens.length - 1) continue;
    const subHasProbe = DAST_BINARIES_RE.test(tokens[binIdx]) || HTTP_PROBES_RE.test(tokens[binIdx]);
    if (!subHasProbe) continue;

    let skipNext = false;
    for (let i = binIdx + 1; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (skipNext) {
        skipNext = false;
        continue;
      }
      if (VALUE_SKIP_FLAGS.has(tok)) {
        skipNext = true;
        continue;
      }
      let candidate = tok;
      if (tok.startsWith('-')) {
        const eqIdx = tok.indexOf('=');
        if (eqIdx === -1) continue;
        const flagName = tok.slice(0, eqIdx);
        if (VALUE_SKIP_FLAGS.has(flagName)) continue;
        candidate = tok.slice(eqIdx + 1);
        if (!candidate) continue;
      }
      const host = extractBareHostFromToken(candidate);
      if (!host) continue;
      // Reject obfuscated numeric/hex/octal/IPv4-mapped IPv6 outright unless loopback
      if (!isLoopbackHost(host)) {
        return `TinFoil DAST Scope Lock: remote target "${host}" requires explicit origin in .security-audit/dast-scope.local.json + valid dast-authorization-attestation.json.`;
      }
    }
  }

  return null;
}

function resolveGuardPolicy(act, input = null) {
  if (act && act.mode === 'off') {
    return { active: false, enforceReadOnlyFence: false, scope: 'off' };
  }
  if (_act.isSubagentTargetingSelf('tinfoil', input)) {
    return { active: true, enforceReadOnlyFence: true, scope: 'self-subagent' };
  }
  if (!act || !act.active) {
    return { active: false, enforceReadOnlyFence: false, scope: 'standby' };
  }
  if (act.mode === 'crew') {
    return { active: true, enforceReadOnlyFence: false, scope: 'crew-coexistence' };
  }
  return { active: true, enforceReadOnlyFence: true, scope: act.mode || 'explicit' };
}

function evaluateGuard(toolName, toolInput = {}, options = {}) {
  const cwd = options.cwd || process.cwd();
  const env = options.env || process.env;
  const enforceReadOnlyFence = options.enforceReadOnlyFence !== false;

  if (WRITE_TOOLS.has(toolName)) {
    // Handle Codex apply_patch multi-file input + Antigravity/Cursor/OpenCode/Pi path keys
    const targetPaths = [];
    for (const key of ['file_path', 'filePath', 'path', 'notebook_path', 'target_file', 'TargetFile', 'source_path', 'dest_path', 'destination', 'old_path', 'new_path', 'from', 'to']) {
      if (toolInput[key]) targetPaths.push(toolInput[key]);
    }
    if (toolName === 'apply_patch' || toolName === 'patch_file' || toolName === 'patch') {
      const patchText = toolInput.input || toolInput.patch || '';
      targetPaths.push(...extractApplyPatchPaths(patchText));
    }
    if (targetPaths.length === 0) {
      return { allow: false, kind: 'invalid-path', reason: 'TinFoil refuses write/patch tool call with no identifiable target path' };
    }

    const payloads = [];
    if (toolInput.content !== undefined) payloads.push(String(toolInput.content));
    if (toolInput.CodeContent !== undefined) payloads.push(String(toolInput.CodeContent));
    if (toolInput.ReplacementContent !== undefined) payloads.push(String(toolInput.ReplacementContent));
    if (toolInput.new_string !== undefined) payloads.push(String(toolInput.new_string));
    if (toolInput.newString !== undefined) payloads.push(String(toolInput.newString));
    if (toolInput.patch !== undefined) payloads.push(String(toolInput.patch));
    if (toolInput.input !== undefined) payloads.push(String(toolInput.input));
    if (Array.isArray(toolInput.edits)) {
      for (const e of toolInput.edits) {
        if (e && e.new_string !== undefined) payloads.push(String(e.new_string));
        if (e && e.newString !== undefined) payloads.push(String(e.newString));
        if (e && e.Replacement !== undefined) payloads.push(String(e.Replacement));
        if (e && e.ReplacementContent !== undefined) payloads.push(String(e.ReplacementContent));
      }
    }
    if (Array.isArray(toolInput.ReplacementChunks)) {
      for (const c of toolInput.ReplacementChunks) {
        if (c && c.ReplacementContent !== undefined) payloads.push(String(c.ReplacementContent));
      }
    }

    for (const tp of targetPaths) {
      const cls = classifyWriteTarget(tp, cwd, env, { enforceReadOnlyFence });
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
    const command = String(toolInput.command || toolInput.cmd || '');
    const dastErr = checkDastShellCommand(command, cwd, env);
    if (dastErr) return { allow: false, kind: 'dast-scope', reason: dastErr };

    const mutErr = checkShellCommandMutation(command, cwd, env, { enforceReadOnlyFence });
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
  resolveGuardPolicy,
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
    const policy = resolveGuardPolicy(act, input);
    if (!policy.active) return;

    const res = evaluateGuard(input.tool_name || '', input.tool_input || {}, {
      cwd,
      env: process.env,
      enforceReadOnlyFence: policy.enforceReadOnlyFence,
    });
    if (!res.allow) {
      recordGuardBlock(sessionId, res.kind || 'blocked', cwd, process.env);
      emitDeny(res.reason);
    }
  })().finally(() => setTimeout(() => process.exit(0), 0));
}
