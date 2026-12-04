'use strict';
// Safe Argument-Array Scanner Runner (engine/runner.js).
// Never invokes a shell (`shell: false`), never silently installs binaries,
// reports missing tools cleanly under `Not checked:`, and enforces `dast-gate.js`
// before spawning ANY active DAST scanner.

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { assertDastAuthorized } = require('./dast-gate');
const {
  filterWindowsPathext,
  getHomeDir,
  resolveContainedPath,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');

const DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024;
const MAX_RAW_CAPTURE_BYTES = 32 * 1024 * 1024;
const SAFE_BIN_NAME_RE = /^[A-Za-z0-9._-]+$/;
const ACTIVE_ONLY_DAST_TOOLS = Object.freeze(new Set(['sqlmap', 'dalfox', 'ffuf']));

const SCANNER_CATALOG = Object.freeze({
  // SAST
  semgrep: { category: 'sast', binaries: ['semgrep'], format: 'sarif' },
  codeql: { category: 'sast', binaries: ['codeql'], format: 'sarif' },
  bandit: { category: 'sast', binaries: ['bandit'], format: 'sarif' },
  gosec: { category: 'sast', binaries: ['gosec'], format: 'sarif' },
  // SCA & Supply Chain
  trivy: { category: 'sca', binaries: ['trivy'], format: 'sarif' },
  grype: { category: 'sca', binaries: ['grype'], format: 'sarif' },
  'osv-scanner': { category: 'sca', binaries: ['osv-scanner'], format: 'sarif' },
  // Secrets
  gitleaks: { category: 'secrets', binaries: ['gitleaks'], format: 'sarif' },
  trufflehog: { category: 'secrets', binaries: ['trufflehog'], format: 'json' },
  // IaC
  checkov: { category: 'iac', binaries: ['checkov'], format: 'sarif' },
  hadolint: { category: 'iac', binaries: ['hadolint'], format: 'sarif' },
  // DAST (requires dast-gate.js authorization!)
  nuclei: { category: 'dast', binaries: ['nuclei'], format: 'jsonl', requiresDastGate: true },
  zap: { category: 'dast', binaries: ['zap-baseline.py', 'zap.sh', 'zaproxy'], format: 'json', requiresDastGate: true },
  schemathesis: { category: 'dast', binaries: ['schemathesis', 'st'], format: 'junit', requiresDastGate: true },
  ffuf: { category: 'dast', binaries: ['ffuf'], format: 'json', requiresDastGate: true },
  dalfox: { category: 'dast', binaries: ['dalfox'], format: 'json', requiresDastGate: true },
  sqlmap: { category: 'dast', binaries: ['sqlmap'], format: 'json', requiresDastGate: true },
  nikto: { category: 'dast', binaries: ['nikto'], format: 'json', requiresDastGate: true },
  wapiti: { category: 'dast', binaries: ['wapiti'], format: 'json', requiresDastGate: true },
});

function findBinary(binName, env = process.env, options = {}) {
  if (typeof binName !== 'string' || !SAFE_BIN_NAME_RE.test(binName) || binName === '.' || binName === '..') {
    return null;
  }
  const isWin = process.platform === 'win32';
  const includeDefaultDirs = options.includeDefaultDirs !== false;
  const home = getHomeDir(env);
  const pathSep = isWin ? ';' : ':';
  const rawDirs = String((env && env.PATH) || '').split(pathSep).filter(Boolean);
  const extraDirs = (isWin || !includeDefaultDirs)
    ? []
    : ['/opt/homebrew/bin', '/usr/local/bin', path.join(home, '.local', 'bin')];
  const dirs = [...new Set([...rawDirs, ...extraDirs])];
  const exts = isWin ? filterWindowsPathext(env && env.PATHEXT) : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binName}${ext}` : binName);
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) continue;
        if (!isWin) fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      } catch {
        continue;
      }
    }
  }
  return null;
}

function detectInstalledScanners(env = process.env, options = {}) {
  const available = {};
  const missing = [];
  for (const [id, spec] of Object.entries(SCANNER_CATALOG)) {
    let foundPath = null;
    for (const bin of spec.binaries) {
      // Avoid confusing SlopTimize `st` with Schemathesis `st`
      if (id === 'schemathesis' && bin === 'st') continue;
      foundPath = findBinary(bin, env, options);
      if (foundPath) break;
    }
    if (foundPath) {
      available[id] = { ...spec, id, binary: foundPath };
    } else {
      missing.push({ id, category: spec.category, binaries: spec.binaries });
    }
  }
  return { available, missing };
}

function formatNotChecked(missing = []) {
  return missing.map((m) => `${m.id} (not installed on PATH)`);
}

function buildDastArgs(toolId, targetUrl, auth, outFile) {
  const rpsNum = Math.max(1, Number((auth && auth.maxRps) || 5) || 5);
  const maxMinNum = Math.max(1, Number((auth && auth.maxDurationMinutes) || 30) || 30);
  const rps = String(rpsNum);
  const maxMin = String(maxMinNum);
  const mode = (auth && auth.mode) || 'active-safe';
  const excludedPaths = Array.isArray(auth && auth.excludedPaths) ? auth.excludedPaths : [];

  if (mode === 'passive' && ACTIVE_ONLY_DAST_TOOLS.has(toolId)) {
    const err = new Error(`Active-only DAST scanner "${toolId}" is forbidden under passive mode authorization`);
    err.code = 'PASSIVE_MODE_FORBIDS_ACTIVE_SCANNER';
    err.exitCode = 2;
    throw err;
  }

  let origin = '';
  try {
    origin = new URL(targetUrl).origin;
  } catch { /* direct callers may pass mock string */ }

  switch (toolId) {
    case 'nuclei': {
      const args = [
        '-u', targetUrl,
        '-jsonl',
        '-o', outFile,
        '-rl', rps,
        '-max-redirects', '0',
        '-no-interactsh',
        '-disable-update-check',
        '-max-host-error', '10',
      ];
      if (mode === 'passive') {
        args.push('-tags', 'exposure,misconfig,tech,ssl,headers');
      }
      return args;
    }
    case 'ffuf':
      return ['-u', `${targetUrl.replace(/\/$/, '')}/FUZZ`, '-o', outFile, '-of', 'json', '-rate', rps, '-maxtime', String(maxMinNum * 60)];
    case 'dalfox':
      return ['url', targetUrl, '--format', 'json', '--output', outFile, '--delay', String(Math.ceil(1000 / rpsNum)), '--no-color', '--follow-redirects=false'];
    case 'zap':
      return ['-t', targetUrl, '-J', outFile, '-m', maxMin];
    case 'nikto':
      return ['-h', targetUrl, '-Format', 'json', '-output', outFile, '-maxtime', `${maxMin}m`, '-nofollowredirects'];
    case 'wapiti': {
      const args = ['-u', targetUrl, '-f', 'json', '-o', outFile, '--max-scan-time', String(maxMinNum * 60), '--scope', 'folder'];
      if (origin) {
        for (const p of excludedPaths) {
          args.push('-x', `${origin}${p}`);
        }
      }
      return args;
    }
    case 'schemathesis': {
      const args = [
        'run',
        targetUrl,
        '--junit-xml', outFile,
        '--rate-limit', `${rps}/s`,
        '--max-response-time', '15000',
        '--request-timeout', '15000',
      ];
      if (mode === 'passive') {
        args.push('--checks', 'not_a_server_error,status_code_conformance');
      }
      for (const p of excludedPaths) {
        args.push('--exclude-path', p);
      }
      return args;
    }
    case 'sqlmap':
      return [
        '-u', targetUrl,
        '--batch',
        '--disable-coloring',
        '--ignore-redirects',
        '--level', mode === 'active-full' ? '3' : '1',
        '--risk', mode === 'active-full' ? '2' : '1',
        '--delay', String(Math.max(0.1, Math.round((1 / rpsNum) * 10) / 10)),
        '--output-dir', path.dirname(outFile),
      ];
    default:
      throw new Error(`Unsupported DAST scanner ID: ${toolId}`);
  }
}

function buildStaticScannerArgs(toolId, repoRoot, outFile) {
  switch (toolId) {
    case 'semgrep':
      return ['scan', '--config', 'auto', '--sarif', '--output', outFile, '--metrics=off', repoRoot];
    case 'codeql':
      return ['database', 'analyze', path.join(path.dirname(outFile), 'codeql-db'), '--format=sarif-latest', `--output=${outFile}`];
    case 'trivy':
      return ['fs', '--format', 'sarif', '--output', outFile, '--quiet', repoRoot];
    case 'grype':
      return [`dir:${repoRoot}`, '-o', 'sarif', '--file', outFile, '-q'];
    case 'gitleaks':
      return ['detect', '--source', repoRoot, '--report-format', 'sarif', '--report-path', outFile, '--no-banner', '--redact'];
    case 'trufflehog':
      return ['filesystem', repoRoot, '--json', '--no-update'];
    case 'osv-scanner':
      return ['scan', '--format', 'sarif', '--output', outFile, '-r', repoRoot];
    case 'bandit':
      return ['-r', repoRoot, '-f', 'sarif', '-o', outFile];
    case 'gosec':
      return ['-fmt=sarif', `-out=${outFile}`, './...'];
    case 'checkov':
      return ['-d', repoRoot, '-o', 'sarif', '--output-file-path', path.dirname(outFile)];
    case 'hadolint':
      return ['-f', 'sarif', path.join(repoRoot, 'Dockerfile')];
    default:
      throw new Error(`Unsupported static scanner ID: ${toolId}`);
  }
}

function truncateOutput(raw, maxBytes) {
  const str = String(raw || '');
  const limit = Math.max(1, Number(maxBytes) || DEFAULT_MAX_OUTPUT_BYTES);
  const buf = Buffer.from(str, 'utf8');
  if (buf.length <= limit) {
    return { text: str, truncated: false };
  }
  return {
    text: buf.subarray(0, limit).toString('utf8') + '\n...[truncated]',
    truncated: true,
  };
}

function runCommand(binary, args = [], options = {}) {
  if (typeof binary !== 'string' || !binary.trim() || binary.includes('\0')) {
    throw new Error('Invalid command binary: expected non-empty string without NUL bytes');
  }
  if (!Array.isArray(args)) {
    throw new Error('Invalid command args: expected an argument array (shell: false)');
  }
  for (let i = 0; i < args.length; i += 1) {
    if (typeof args[i] !== 'string' || args[i].includes('\0')) {
      throw new Error(`Invalid command argument at index ${i}: expected string without NUL bytes`);
    }
  }

  const {
    cwd = process.cwd(),
    env = process.env,
    timeoutMs = 120000,
    maxOutputBytes = DEFAULT_MAX_OUTPUT_BYTES,
    spawnFn = spawnSync,
  } = options;

  const res = spawnFn(binary, args, {
    cwd,
    env,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: Math.max(1024 * 1024, (Number(maxOutputBytes) || DEFAULT_MAX_OUTPUT_BYTES) * 4),
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  const timedOut = Boolean(res && res.error && res.error.code === 'ETIMEDOUT');
  const out = truncateOutput(res && res.stdout, maxOutputBytes);
  const err = truncateOutput(res && res.stderr, maxOutputBytes);
  const status = res && typeof res.status === 'number' ? res.status : -1;

  return {
    ok: !res.error && status === 0,
    status,
    signal: (res && res.signal) || null,
    timedOut,
    error: res && res.error ? res.error.message : null,
    stdout: out.text,
    stderr: err.text,
    stdoutTruncated: out.truncated,
    stderrTruncated: err.truncated,
  };
}

function writeRawCapture(repoRoot, fileName, content) {
  if (typeof fileName !== 'string' || !fileName.trim() || fileName.includes('\0')) {
    throw new Error('Invalid raw capture fileName');
  }
  if (typeof content !== 'string' && !Buffer.isBuffer(content)) {
    throw new Error('Invalid raw capture content: expected string or Buffer');
  }
  const byteLen = Buffer.isBuffer(content) ? content.length : Buffer.byteLength(content, 'utf8');
  if (byteLen > MAX_RAW_CAPTURE_BYTES) {
    throw new Error(`Raw capture exceeds maximum size (${MAX_RAW_CAPTURE_BYTES} bytes)`);
  }
  const rawDir = resolveContainedPath(repoRoot, '.security-audit/raw', 'Tier 2 raw capture directory');
  const target = resolveContainedPath(rawDir.absPath, fileName, 'Tier 2 raw capture file');
  writeAtomicNoFollow(target.absPath, content, 'Tier 2 raw capture file', 0o600, rawDir.root);
  return {
    absPath: target.absPath,
    relPosix: path.posix.join('.security-audit/raw', target.relPosix),
    bytes: byteLen,
  };
}

async function runScanner({
  toolId,
  repoRoot = process.cwd(),
  targetUrl = null,
  outFile,
  scopePath = null,
  attestationPath = null,
  timeoutMs = 120000,
  maxOutputBytes = DEFAULT_MAX_OUTPUT_BYTES,
  env = process.env,
  spawnFn = spawnSync,
  dnsLookup = undefined,
  includeDefaultDirs = true,
}) {
  const spec = SCANNER_CATALOG[toolId];
  if (!spec) {
    throw new Error(`Unknown scanner tool "${toolId}"`);
  }

  let auth = null;
  if (spec.requiresDastGate) {
    if (!targetUrl) {
      throw new Error(`DAST scanner "${toolId}" requires an explicit targetUrl`);
    }
    auth = await assertDastAuthorized(targetUrl, {
      repoRoot,
      scopePath,
      attestationPath,
      env,
      ...(dnsLookup ? { dnsLookup } : {}),
    });
  }

  const detected = detectInstalledScanners(env, { includeDefaultDirs });
  const toolInfo = detected.available[toolId];
  if (!toolInfo) {
    return {
      ok: false,
      skipped: true,
      toolId,
      reason: `binary not installed on PATH (${spec.binaries.join(' / ')}); never auto-installed`,
      auth,
    };
  }

  const args = spec.requiresDastGate
    ? buildDastArgs(toolId, auth.targetUrl, auth, outFile)
    : buildStaticScannerArgs(toolId, repoRoot, outFile);

  const res = runCommand(toolInfo.binary, args, {
    cwd: repoRoot,
    env,
    timeoutMs,
    maxOutputBytes,
    spawnFn,
  });

  const allowedFindingExit = (toolId === 'gitleaks' && res.status === 1) || (toolId === 'bandit' && res.status === 1);
  return {
    ok: !res.error && (res.status === 0 || allowedFindingExit),
    skipped: false,
    toolId,
    binary: toolInfo.binary,
    args,
    status: res.status,
    signal: res.signal,
    timedOut: res.timedOut,
    error: res.error,
    stdout: res.stdout,
    stderr: res.stderr,
    stdoutTruncated: res.stdoutTruncated,
    stderrTruncated: res.stderrTruncated,
    outFile,
    auth,
  };
}

module.exports = {
  SCANNER_CATALOG,
  DEFAULT_MAX_OUTPUT_BYTES,
  MAX_RAW_CAPTURE_BYTES,
  findBinary,
  detectInstalledScanners,
  formatNotChecked,
  buildDastArgs,
  buildStaticScannerArgs,
  runCommand,
  writeRawCapture,
  runScanner,
};
