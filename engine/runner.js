'use strict';
// Safe Argument-Array Scanner Runner (engine/runner.js).
// Never invokes a shell (`shell: false`), never silently installs binaries,
// reports missing tools cleanly under `Not checked:`, and enforces `dast-gate.js`
// before spawning ANY active DAST scanner.

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { assertDastAuthorized } = require('./dast-gate');
const { filterWindowsPathext, getHomeDir } = require('../lib/fs-safe');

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

function findBinary(binName, env = process.env) {
  const isWin = process.platform === 'win32';
  const home = getHomeDir(env);
  const pathSep = isWin ? ';' : ':';
  const rawDirs = String((env && env.PATH) || '').split(pathSep).filter(Boolean);
  const extraDirs = isWin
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

function detectInstalledScanners(env = process.env) {
  const available = {};
  const missing = [];
  for (const [id, spec] of Object.entries(SCANNER_CATALOG)) {
    let foundPath = null;
    for (const bin of spec.binaries) {
      // Avoid confusing SlopTimize `st` with Schemathesis `st`
      if (id === 'schemathesis' && bin === 'st') continue;
      foundPath = findBinary(bin, env);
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

function buildDastArgs(toolId, targetUrl, auth, outFile) {
  const rps = String(auth.maxRps || 5);
  const maxMin = String(auth.maxDurationMinutes || 30);
  switch (toolId) {
    case 'nuclei': {
      const args = [
        '-u', targetUrl,
        '-jsonl',
        '-o', outFile,
        '-rl', rps,
        '-no-interactsh',
        '-disable-update-check',
        '-max-host-error', '10',
      ];
      if (auth.mode === 'passive') {
        args.push('-tags', 'exposure,misconfig,tech,ssl,headers');
      }
      return args;
    }
    case 'ffuf':
      return ['-u', `${targetUrl.replace(/\/$/, '')}/FUZZ`, '-o', outFile, '-of', 'json', '-rate', rps, '-maxtime', String(Number(maxMin) * 60)];
    case 'dalfox':
      return ['url', targetUrl, '--format', 'json', '--output', outFile, '--delay', String(Math.ceil(1000 / Number(rps))), '--no-color', '--follow-redirects=false'];
    case 'zap':
      return ['-t', targetUrl, '-J', outFile, '-m', maxMin];
    case 'nikto':
      return ['-h', targetUrl, '-Format', 'json', '-output', outFile, '-maxtime', `${maxMin}m`, '-nofollowredirects'];
    case 'wapiti':
      return ['-u', targetUrl, '-f', 'json', '-o', outFile, '--max-scan-time', String(Number(maxMin) * 60), '--scope', 'folder'];
    case 'schemathesis': {
      const args = [
        'run',
        targetUrl,
        '--junit-xml', outFile,
        '--rate-limit', `${rps}/s`,
        '--max-response-time', '15000',
        '--request-timeout', '15000',
      ];
      if (auth.mode === 'passive') {
        args.push('--checks', 'not_a_server_error,status_code_conformance');
      }
      return args;
    }
    case 'sqlmap':
      return [
        '-u', targetUrl,
        '--batch',
        '--disable-coloring',
        '--level', auth.mode === 'active-full' ? '3' : '1',
        '--risk', auth.mode === 'active-full' ? '2' : '1',
        '--delay', String(Math.max(0.1, Math.round((1 / Number(rps)) * 10) / 10)),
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
    case 'trivy':
      return ['fs', '--format', 'sarif', '--output', outFile, '--quiet', repoRoot];
    case 'gitleaks':
      return ['detect', '--source', repoRoot, '--report-format', 'sarif', '--report-path', outFile, '--no-banner', '--redact'];
    case 'osv-scanner':
      return ['scan', '--format', 'sarif', '--output', outFile, '-r', repoRoot];
    case 'bandit':
      return ['-r', repoRoot, '-f', 'sarif', '-o', outFile];
    case 'gosec':
      return ['-fmt=sarif', `-out=${outFile}`, './...'];
    case 'checkov':
      return ['-d', repoRoot, '-o', 'sarif', '--output-file-path', path.dirname(outFile)];
    default:
      throw new Error(`Unsupported static scanner ID: ${toolId}`);
  }
}

async function runScanner({
  toolId,
  repoRoot = process.cwd(),
  targetUrl = null,
  outFile,
  scopePath = null,
  attestationPath = null,
  timeoutMs = 120000,
  env = process.env,
  spawnFn = spawnSync,
  dnsLookup = undefined,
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

  const detected = detectInstalledScanners(env);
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
    ? buildDastArgs(toolId, targetUrl, auth, outFile)
    : buildStaticScannerArgs(toolId, repoRoot, outFile);

  const res = spawnFn(toolInfo.binary, args, {
    cwd: repoRoot,
    env,
    encoding: 'utf8',
    timeout: timeoutMs,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  return {
    ok: res.status === 0 || (toolId === 'gitleaks' && res.status === 1) || (toolId === 'bandit' && res.status === 1),
    skipped: false,
    toolId,
    binary: toolInfo.binary,
    args,
    status: res.status ?? -1,
    stdout: String(res.stdout || ''),
    stderr: String(res.stderr || ''),
    outFile,
    auth,
  };
}

module.exports = {
  SCANNER_CATALOG,
  findBinary,
  detectInstalledScanners,
  buildDastArgs,
  buildStaticScannerArgs,
  runScanner,
};
