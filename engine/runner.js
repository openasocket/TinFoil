'use strict';
// Safe Argument-Array Scanner Runner (engine/runner.js).
// Never invokes a shell (`shell: false`), never silently installs binaries,
// reports missing tools cleanly under `Not checked:`, and enforces `dast-gate.js`
// before spawning ANY active DAST scanner.

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { assertDastAuthorized } = require('./dast-gate');
const { validateConfigFileBeforeRun } = require('./config-validator');
const { isEnclaveMode, resolvePinnedMirror } = require('./datasets');
const {
  assertNoSymlinksInTree,
  assertNotSymlinkIfExists,
  dirIdentityKey,
  filterWindowsPathext,
  getHomeDir,
  readRegularFileBounded,
  resolveContainedPath,
  resolveCrewConfigDir,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const {
  CREW_GRAPH_GIT_URL,
  CREW_GRAPH_REPO_URL,
  findCrewGraphBinary,
} = require('../lib/graph-owner');

const DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024;
const MAX_RAW_CAPTURE_BYTES = 32 * 1024 * 1024;
const SAFE_BIN_NAME_RE = /^[A-Za-z0-9._-]+$/;
const ACTIVE_ONLY_DAST_TOOLS = Object.freeze(new Set(['sqlmap', 'dalfox', 'ffuf']));

const SCANNER_CATALOG = Object.freeze({
  // SAST
  semgrep: { category: 'sast', binaries: ['semgrep'], format: 'sarif' },
  codeql: { category: 'sast', binaries: ['codeql'], format: 'sarif' },
  bandit: { category: 'sast', binaries: ['bandit'], format: 'bandit-json' },
  gosec: { category: 'sast', binaries: ['gosec'], format: 'sarif' },
  // SCA & Supply Chain
  trivy: { category: 'sca', binaries: ['trivy'], format: 'sarif' },
  grype: { category: 'sca', binaries: ['grype'], format: 'sarif' },
  syft: { category: 'sca', binaries: ['syft'], format: 'sbom' },
  'osv-scanner': { category: 'sca', binaries: ['osv-scanner'], format: 'sarif' },
  // Secrets
  gitleaks: { category: 'secrets', binaries: ['gitleaks'], format: 'sarif' },
  trufflehog: { category: 'secrets', binaries: ['trufflehog'], format: 'trufflehog-jsonl', writesToStdout: true },
  // IaC
  checkov: { category: 'iac', binaries: ['checkov'], format: 'sarif' },
  hadolint: { category: 'iac', binaries: ['hadolint'], format: 'sarif', writesToStdout: true },
  // DAST (requires dast-gate.js authorization!)
  nuclei: { category: 'dast', binaries: ['nuclei'], format: 'nuclei-jsonl', requiresDastGate: true },
  zap: { category: 'dast', binaries: ['zap-baseline.py', 'zap.sh', 'zaproxy'], format: 'zap', requiresDastGate: true },
  schemathesis: { category: 'dast', binaries: ['schemathesis', 'st'], format: 'schemathesis', requiresDastGate: true },
  ffuf: { category: 'dast', binaries: ['ffuf'], format: 'ffuf', requiresDastGate: true },
  dalfox: { category: 'dast', binaries: ['dalfox'], format: 'dalfox', requiresDastGate: true },
  sqlmap: { category: 'dast', binaries: ['sqlmap'], format: 'sqlmap', requiresDastGate: true },
  nikto: { category: 'dast', binaries: ['nikto'], format: 'nikto', requiresDastGate: true },
  wapiti: { category: 'dast', binaries: ['wapiti'], format: 'wapiti', requiresDastGate: true },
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
    ? (isWin && includeDefaultDirs
      ? [
        path.join(home, 'scoop', 'shims'),
        path.join(home, 'go', 'bin'),
        path.join(home, '.local', 'bin'),
        path.join(home, '.cargo', 'bin'),
        path.join(resolveCrewConfigDir(env), 'bin'),
      ]
      : [])
    : [
      '/opt/homebrew/bin',
      '/usr/local/bin',
      '/home/linuxbrew/.linuxbrew/bin',
      path.join(home, '.local', 'bin'),
      path.join(home, '.cargo', 'bin'),
      path.join(home, 'go', 'bin'),
      path.join(resolveCrewConfigDir(env), 'bin'),
      '/Applications/ZAP.app/Contents/Java',
    ];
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

function detectCodeGraphTools(env = process.env, options = {}) {
  const primary = findCrewGraphBinary(env, { ...options, allowLegacy: false });
  const legacyPropeller = primary.found ? null : findCrewGraphBinary(env, { ...options, allowLegacy: true });
  const legacyRusty = findBinary('rustygraphify', env, options);
  return {
    primary: 'crew-graph',
    available: Boolean(primary.found || (legacyPropeller && legacyPropeller.found) || legacyRusty),
    crewGraph: {
      id: 'crew-graph',
      installed: primary.found,
      binary: primary.path,
      category: 'graph',
      repoUrl: CREW_GRAPH_REPO_URL,
      installCommand: 'node scripts/install-tools.js --tools crew-graph',
      cargoInstallCommand: `cargo install --git ${CREW_GRAPH_GIT_URL} --locked crew-graph`,
    },
    ...(legacyPropeller && legacyPropeller.found && legacyPropeller.binary !== 'crew-graph' ? {
      legacyPropellerGraph: {
        id: 'propeller-graph',
        installed: true,
        binary: legacyPropeller.path,
        readOnlyLegacy: true,
      },
    } : {}),
    ...(legacyRusty ? {
      legacyRustygraphify: {
        id: 'rustygraphify',
        installed: true,
        binary: legacyRusty,
        readOnlyLegacy: true,
      },
    } : {}),
  };
}

function formatNotChecked(missing = []) {
  return missing.map((m) => `${m.id} (not installed on PATH)`);
}

function isOfflineMode(opts = {}, env = process.env) {
  if (opts && (opts.offline === true || opts.enclave === true)) return true;
  return isEnclaveMode(env, opts);
}

function validateNucleiTemplatePathRecursive(tplPath) {
  validateConfigFileBeforeRun('nuclei', tplPath);
  const st = assertNotSymlinkIfExists(tplPath, 'nuclei template path');
  if (!st || !st.isDirectory()) return;
  assertNoSymlinksInTree(tplPath, 'nuclei template directory');
  const visitedDirs = new Set();
  const rootId = dirIdentityKey(st);
  if (rootId) visitedDirs.add(rootId);
  const stack = [{ dir: tplPath, depth: 0 }];
  let scanned = 0;
  while (stack.length > 0) {
    const { dir, depth } = stack.pop();
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1));
    for (const ent of entries) {
      const child = path.join(dir, ent.name);
      const childStat = assertNotSymlinkIfExists(child, `nuclei template ${ent.name}`);
      if (childStat && childStat.isDirectory()) {
        if (depth + 1 > 32) {
          throw new Error('Nuclei template directory exceeds maximum nesting depth (32)');
        }
        const cid = dirIdentityKey(childStat);
        if (cid && visitedDirs.has(cid)) continue;
        if (cid) visitedDirs.add(cid);
        stack.push({ dir: child, depth: depth + 1 });
      } else if (childStat && childStat.isFile() && /\.(?:ya?ml)$/i.test(ent.name)) {
        scanned += 1;
        if (scanned > 10000) {
          throw new Error('Nuclei template directory exceeds maximum file limit (10000)');
        }
        validateConfigFileBeforeRun('nuclei', child, { requireExists: true });
      }
    }
  }
}

function resolveRunnerMirror(kind, opts = {}, env = process.env) {
  if (opts && opts.useMirrors === false) return null;
  const mirror = resolvePinnedMirror(kind, env, { enclave: isOfflineMode(opts, env) });
  return mirror && mirror.available && mirror.mirrorPath ? mirror : null;
}

function buildDastArgs(toolId, targetUrl, auth, outFile, scannerOptions = {}) {
  const rpsNum = Math.max(1, Number((auth && auth.maxRps) || 5) || 5);
  const maxMinNum = Math.max(1, Number((auth && auth.maxDurationMinutes) || 30) || 30);
  const rps = String(rpsNum);
  const maxMin = String(maxMinNum);
  const mode = (auth && auth.mode) || 'active-safe';
  const excludedPaths = Array.isArray(auth && auth.excludedPaths) ? auth.excludedPaths : [];
  const opts = scannerOptions && typeof scannerOptions === 'object' ? scannerOptions : {};
  const optEnv = (opts.env && typeof opts.env === 'object') ? opts.env : process.env;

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
      // Config/template flags first; Gate-1 non-overridable flags (-rl, -max-redirects 0, -no-interactsh, -disable-update-check) strictly last
      const args = ['-u', targetUrl, '-jsonl', '-o', outFile];
      const templates = Array.isArray(opts.templates)
        ? opts.templates
        : (opts.templates ? [opts.templates] : []);
      let effectiveTemplateCount = 0;
      for (const tpl of templates) {
        if (typeof tpl === 'string' && tpl.trim()) {
          validateNucleiTemplatePathRecursive(tpl.trim());
          args.push('-t', tpl.trim());
          effectiveTemplateCount += 1;
        }
      }
      if (effectiveTemplateCount === 0 || opts.includeMirrorTemplates === true) {
        const mirror = resolveRunnerMirror('nuclei-templates', opts, optEnv);
        if (mirror) {
          args.push('-t', mirror.mirrorPath);
          effectiveTemplateCount += 1;
        }
      }
      if (mode === 'passive' && effectiveTemplateCount === 0) {
        args.push('-tags', 'exposure,misconfig,tech,ssl,headers');
      }
      if (Array.isArray(opts.excludeTags) && opts.excludeTags.length > 0 && effectiveTemplateCount === 0) {
        const cleanTags = opts.excludeTags.filter((t) => typeof t === 'string' && /^[a-z0-9-]+$/i.test(t));
        if (cleanTags.length > 0) args.push('-etags', cleanTags.join(','));
      }
      if (Number.isInteger(opts.timeoutSeconds) && opts.timeoutSeconds > 0) {
        args.push('-timeout', String(opts.timeoutSeconds));
      }
      // Non-overridable Gate 1 enforcement flags always appended after config/template flags
      args.push(
        '-rl', rps,
        '-max-redirects', '0',
        '-no-interactsh',
        '-disable-update-check',
        '-max-host-error', '10',
        '-silent',
        '-no-color'
      );
      return args;
    }
    case 'ffuf': {
      const args = ['-u', `${targetUrl.replace(/\/$/, '')}/FUZZ`, '-o', outFile, '-of', 'json'];
      if (typeof opts.wordlist === 'string' && opts.wordlist.trim()) {
        validateConfigFileBeforeRun('ffuf', opts.wordlist.trim());
        args.push('-w', opts.wordlist.trim());
      }
      args.push('-rate', rps, '-maxtime', String(maxMinNum * 60));
      return args;
    }
    case 'dalfox': {
      // Dalfox does not follow redirects unless --follow-redirects is passed; avoid invalid --follow-redirects=false
      const args = ['url', targetUrl, '--format', 'json', '--output', outFile];
      if (typeof opts.param === 'string' && /^[A-Za-z_][A-Za-z0-9_-]{0,47}$/.test(opts.param.trim())) {
        args.push('-p', opts.param.trim());
      }
      args.push('--delay', String(Math.ceil(1000 / rpsNum)), '--no-color');
      return args;
    }
    case 'zap': {
      const binName = String(opts.binaryName || '').toLowerCase();
      if (binName === 'zap.sh' || binName === 'zaproxy') {
        return ['-cmd', '-quickurl', targetUrl, '-quickout', outFile];
      }
      const args = ['-t', targetUrl, '-J', outFile];
      if (typeof opts.configPath === 'string' && opts.configPath.trim()) {
        validateConfigFileBeforeRun('zap', opts.configPath.trim());
        args.push('-c', opts.configPath.trim());
      }
      args.push('-m', maxMin);
      return args;
    }
    case 'nikto': {
      const args = ['-h', targetUrl, '-Format', 'json', '-output', outFile];
      if (typeof opts.tuning === 'string' && /^[0-9a-cx]+$/i.test(opts.tuning.trim())) {
        args.push('-Tuning', opts.tuning.trim());
      }
      args.push('-maxtime', `${maxMin}m`, '-nofollowredirects');
      return args;
    }
    case 'wapiti': {
      const args = ['-u', targetUrl, '-f', 'json', '-o', outFile];
      if (Array.isArray(opts.modules) && opts.modules.length > 0) {
        const cleanMods = opts.modules.filter((m) => typeof m === 'string' && /^[a-z0-9_]+$/i.test(m));
        if (cleanMods.length > 0) args.push('-m', cleanMods.join(','));
      }
      args.push('--max-scan-time', String(maxMinNum * 60), '--scope', 'folder');
      if (origin) {
        for (const p of excludedPaths) {
          args.push('-x', `${origin}${p}`);
        }
      }
      return args;
    }
    case 'schemathesis': {
      const args = ['run', targetUrl, '--junit-xml', outFile];
      if (mode === 'passive') {
        args.push('--checks', 'not_a_server_error,status_code_conformance');
      } else if (typeof opts.checks === 'string' && /^[a-z0-9_,]+$/i.test(opts.checks.trim())) {
        args.push('--checks', opts.checks.trim());
      }
      args.push('--rate-limit', `${rps}/s`, '--max-response-time', '15000', '--request-timeout', '15000');
      for (const p of excludedPaths) {
        args.push('--exclude-path', p);
      }
      return args;
    }
    case 'sqlmap': {
      const args = ['-u', targetUrl];
      if (typeof opts.configPath === 'string' && opts.configPath.trim()) {
        validateConfigFileBeforeRun('sqlmap', opts.configPath.trim());
        args.push('-c', opts.configPath.trim());
      }
      // Non-overridable Gate 1 enforcement flags strictly after -c
      args.push(
        '--batch',
        '--disable-coloring',
        '--ignore-redirects',
        '--level', mode === 'active-full' ? '3' : '1',
        '--risk', mode === 'active-full' ? '2' : '1',
        '--delay', String(Math.max(0.1, Math.round((1 / rpsNum) * 10) / 10)),
        '--output-dir', path.dirname(outFile)
      );
      return args;
    }
    default:
      throw new Error(`Unsupported DAST scanner ID: ${toolId}`);
  }
}

function buildStaticScannerArgs(toolId, repoRoot, outFile, scannerOptions = {}) {
  const opts = scannerOptions && typeof scannerOptions === 'object' ? scannerOptions : {};
  const optEnv = (opts.env && typeof opts.env === 'object') ? opts.env : process.env;
  const offline = isOfflineMode(opts, optEnv);
  const cfgPath = typeof opts.configPath === 'string' && opts.configPath.trim() ? opts.configPath.trim() : null;
  if (cfgPath) validateConfigFileBeforeRun(toolId, cfgPath);
  switch (toolId) {
    case 'semgrep': {
      const customRules = typeof opts.customRules === 'string' && opts.customRules.trim()
        ? opts.customRules.trim()
        : null;
      if (customRules) {
        validateConfigFileBeforeRun('semgrep', customRules);
      }

      let mirrorPath = null;
      if (typeof opts.semgrepRulesMirror === 'string' && opts.semgrepRulesMirror.trim()) {
        validateConfigFileBeforeRun('semgrep', opts.semgrepRulesMirror.trim(), { requireExists: true });
        mirrorPath = opts.semgrepRulesMirror.trim();
      } else {
        const mirror = resolveRunnerMirror('semgrep-rules', opts, optEnv);
        if (mirror) mirrorPath = mirror.mirrorPath;
      }

      const args = ['scan'];
      if (mirrorPath) {
        args.push('--config', mirrorPath);
        if (customRules) args.push('--config', customRules);
      } else if (offline) {
        if (customRules) {
          args.push('--config', customRules);
        } else {
          const err = new Error('Offline/enclave mode blocks `semgrep --config auto`: sync pinned `semgrep-rules` mirror under $CREW_CONFIG_DIR/datasets/semgrep-rules or pass local customRules');
          err.code = 'OFFLINE_MIRROR_REQUIRED';
          err.exitCode = 2;
          throw err;
        }
      } else {
        args.push('--config', 'auto');
        if (customRules) args.push('--config', customRules);
      }
      args.push('--sarif', '--output', outFile, '--metrics=off', repoRoot);
      return args;
    }
    case 'codeql':
      return ['database', 'analyze', opts.codeqlDb || path.join(path.dirname(outFile), 'codeql-db'), '--format=sarif-latest', `--output=${outFile}`];
    case 'trivy': {
      const args = ['fs', '--format', 'sarif', '--output', outFile, '--quiet'];
      if (offline) args.push('--offline-scan', '--skip-db-update', '--skip-check-update');
      if (cfgPath) args.push('--config', cfgPath);
      args.push(repoRoot);
      return args;
    }
    case 'grype': {
      const args = [`dir:${repoRoot}`, '-o', 'sarif', '--file', outFile, '-q'];
      if (cfgPath) args.push('-c', cfgPath);
      return args;
    }
    case 'syft': {
      const args = ['scan', `dir:${repoRoot}`, '-o', `cyclonedx-json=${outFile}`];
      if (cfgPath) args.push('-c', cfgPath);
      return args;
    }
    case 'gitleaks': {
      const args = ['detect', '--source', repoRoot, '--report-format', 'sarif', '--report-path', outFile, '--no-banner', '--redact'];
      if (cfgPath) args.push('-c', cfgPath);
      return args;
    }
    case 'trufflehog': {
      const args = ['filesystem', repoRoot, '--json', '--no-update'];
      if (typeof opts.excludePaths === 'string' && opts.excludePaths.trim()) {
        validateConfigFileBeforeRun('trufflehog', opts.excludePaths.trim());
        args.push('--exclude-paths', opts.excludePaths.trim());
      }
      return args;
    }
    case 'osv-scanner': {
      const args = ['scan', '--format', 'sarif', '--output', outFile, '-r'];
      if (offline) args.push('--offline');
      if (cfgPath) args.push('--config', cfgPath);
      args.push(repoRoot);
      return args;
    }
    case 'bandit': {
      const args = ['-r', repoRoot, '-f', 'json', '-o', outFile];
      if (cfgPath) args.push('-c', cfgPath);
      return args;
    }
    case 'gosec': {
      const args = ['-fmt=sarif', `-out=${outFile}`];
      if (cfgPath) args.push('-conf', cfgPath);
      args.push('./...');
      return args;
    }
    case 'checkov': {
      const args = ['-d', repoRoot, '-o', 'sarif', '--output-file-path', path.dirname(outFile)];
      if (cfgPath) args.push('--config-file', cfgPath);
      return args;
    }
    case 'hadolint': {
      const args = ['-f', 'sarif'];
      if (cfgPath) args.push('--config', cfgPath);
      const targets = Array.isArray(opts.dockerfiles) && opts.dockerfiles.length > 0
        ? opts.dockerfiles.filter((d) => typeof d === 'string' && d.trim())
        : [opts.dockerfile || path.join(repoRoot, 'Dockerfile')];
      args.push(...targets);
      return args;
    }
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

function findSqlmapOutputFile(outDir, targetUrl) {
  try {
    const host = new URL(targetUrl).hostname;
    for (const relCandidate of [path.join(host, 'log'), path.join(host, 'results.csv')]) {
      try {
        const contained = resolveContainedPath(outDir, relCandidate, 'sqlmap output');
        const st = assertNotSymlinkIfExists(contained.absPath, 'sqlmap output');
        if (st && st.isFile()) return contained.absPath;
      } catch { /* skip invalid or symlinked candidate */ }
    }
    const dirStat = assertNotSymlinkIfExists(outDir, 'sqlmap output directory');
    if (dirStat && dirStat.isDirectory()) {
      const csvFiles = fs.readdirSync(outDir).filter((f) => f.endsWith('.csv')).sort();
      for (const csv of csvFiles) {
        try {
          const contained = resolveContainedPath(outDir, csv, 'sqlmap csv output');
          const st = assertNotSymlinkIfExists(contained.absPath, 'sqlmap csv output');
          if (st && st.isFile()) return contained.absPath;
        } catch { /* skip symlinked csv */ }
      }
    }
  } catch { /* ignore */ }
  return null;
}

function isNonEmptyRegularFile(filePath) {
  try {
    const st = fs.lstatSync(filePath);
    return !st.isSymbolicLink() && st.isFile() && st.size > 0;
  } catch {
    return false;
  }
}

function detectScannerDbCache(toolId, env = process.env, platform = process.platform) {
  const safeEnv = env || process.env;
  let home = '';
  try { home = getHomeDir(safeEnv); } catch { home = ''; }

  if (toolId === 'trivy') {
    const dirs = [];
    if (typeof safeEnv.TRIVY_CACHE_DIR === 'string' && safeEnv.TRIVY_CACHE_DIR.trim()) {
      dirs.push(safeEnv.TRIVY_CACHE_DIR.trim());
    }
    if (home) {
      if (platform === 'darwin') {
        dirs.push(path.join(home, 'Library', 'Caches', 'trivy'));
      } else if (platform === 'win32') {
        const localAppData = (typeof safeEnv.LOCALAPPDATA === 'string' && safeEnv.LOCALAPPDATA.trim())
          || path.join(home, 'AppData', 'Local');
        dirs.push(path.join(localAppData, 'trivy'));
      } else {
        const xdg = (typeof safeEnv.XDG_CACHE_HOME === 'string' && safeEnv.XDG_CACHE_HOME.trim())
          || path.join(home, '.cache');
        dirs.push(path.join(xdg, 'trivy'));
      }
    }
    for (const dir of dirs) {
      if (isNonEmptyRegularFile(path.join(dir, 'db', 'trivy.db'))) {
        return { toolId: 'trivy', initialized: true, warmCommand: 'trivy image --download-db-only' };
      }
    }
    return { toolId: 'trivy', initialized: false, warmCommand: 'trivy image --download-db-only' };
  }

  if (toolId === 'grype') {
    const dirs = [];
    if (typeof safeEnv.GRYPE_DB_CACHE_DIR === 'string' && safeEnv.GRYPE_DB_CACHE_DIR.trim()) {
      dirs.push(safeEnv.GRYPE_DB_CACHE_DIR.trim());
    }
    if (home) {
      if (platform === 'darwin') {
        dirs.push(path.join(home, 'Library', 'Caches', 'grype', 'db'));
      } else if (platform === 'win32') {
        const localAppData = (typeof safeEnv.LOCALAPPDATA === 'string' && safeEnv.LOCALAPPDATA.trim())
          || path.join(home, 'AppData', 'Local');
        dirs.push(path.join(localAppData, 'grype', 'db'));
      } else {
        const xdg = (typeof safeEnv.XDG_CACHE_HOME === 'string' && safeEnv.XDG_CACHE_HOME.trim())
          || path.join(home, '.cache');
        dirs.push(path.join(xdg, 'grype', 'db'));
      }
    }
    for (const dir of dirs) {
      if (isNonEmptyRegularFile(path.join(dir, 'vulnerability.db'))) {
        return { toolId: 'grype', initialized: true, warmCommand: 'grype db update' };
      }
      try {
        const st = fs.lstatSync(dir);
        if (!st.isSymbolicLink() && st.isDirectory()) {
          for (const ent of fs.readdirSync(dir)) {
            if (isNonEmptyRegularFile(path.join(dir, ent, 'vulnerability.db'))) {
              return { toolId: 'grype', initialized: true, warmCommand: 'grype db update' };
            }
          }
        }
      } catch { /* next */ }
    }
    return { toolId: 'grype', initialized: false, warmCommand: 'grype db update' };
  }

  return null;
}

const ALLOWED_FINDING_EXIT_CODES = Object.freeze({
  gitleaks: new Set([1]),
  bandit: new Set([1]),
  trufflehog: new Set([183]),
  hadolint: new Set([1]),
  checkov: new Set([1]),
  'osv-scanner': new Set([1]),
  gosec: new Set([1]),
  zap: new Set([1, 2]),
});

async function runScanner({
  toolId,
  repoRoot = process.cwd(),
  targetUrl = null,
  outFile,
  scopePath = null,
  attestationPath = null,
  scannerOptions = {},
  offline = undefined,
  enclave = undefined,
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

  const opts = {
    ...(scannerOptions && typeof scannerOptions === 'object' ? scannerOptions : {}),
    ...(typeof offline === 'boolean' ? { offline } : {}),
    ...(typeof enclave === 'boolean' ? { enclave } : {}),
    env: (scannerOptions && scannerOptions.env && typeof scannerOptions.env === 'object')
      ? scannerOptions.env
      : env,
    binaryName: path.basename(toolInfo.binary),
  };
  const effectiveOffline = isOfflineMode(opts, opts.env);

  // Pre-flight checks when executing real binaries so missing prerequisites fail cleanly
  if (spawnFn === spawnSync) {
    if (toolId === 'ffuf' && (!opts.wordlist || !fs.existsSync(opts.wordlist))) {
      return {
        ok: false,
        skipped: true,
        toolId,
        reason: 'ffuf requires an existing wordlist (--wordlist <path>)',
        auth,
      };
    }
    if (toolId === 'codeql') {
      const dbDir = opts.codeqlDb || path.join(path.dirname(outFile), 'codeql-db');
      if (!fs.existsSync(dbDir)) {
        return {
          ok: false,
          skipped: true,
          toolId,
          reason: 'codeql requires a pre-built CodeQL database (--codeql-db <dir>)',
          auth,
        };
      }
    }
    if (toolId === 'hadolint') {
      const dockerfile = opts.dockerfile || path.join(repoRoot, 'Dockerfile');
      if (!fs.existsSync(dockerfile)) {
        return {
          ok: false,
          skipped: true,
          toolId,
          reason: 'no Dockerfile found for hadolint',
          auth,
        };
      }
    }
  }

  const args = spec.requiresDastGate
    ? buildDastArgs(toolId, auth.targetUrl, auth, outFile, opts)
    : buildStaticScannerArgs(toolId, repoRoot, outFile, opts);

  if (outFile) {
    fs.mkdirSync(path.dirname(outFile), { recursive: true, mode: 0o700 });
  }

  const baseChildEnv = opts.env;
  const childEnv = effectiveOffline
    ? {
      ...baseChildEnv,
      SEMGREP_SEND_METRICS: 'off',
      GRYPE_DB_AUTO_UPDATE: 'false',
      GRYPE_CHECK_FOR_APP_UPDATE: 'false',
      SYFT_CHECK_FOR_APP_UPDATE: 'false',
      TRIVY_SKIP_DB_UPDATE: 'true',
      TRIVY_OFFLINE_SCAN: 'true',
    }
    : baseChildEnv;

  const dbCacheBefore = (toolId === 'trivy' || toolId === 'grype')
    ? detectScannerDbCache(toolId, childEnv)
    : null;

  const res = runCommand(toolInfo.binary, args, {
    cwd: repoRoot,
    env: childEnv,
    timeoutMs,
    maxOutputBytes,
    spawnFn,
  });

  // Normalize stdout-emitting or directory-emitting scanners onto outFile with 0o600 mode
  if (outFile) {
    const outDir = path.dirname(outFile);
    if (spec.writesToStdout && typeof res.stdout === 'string' && res.stdout.trim()) {
      writeAtomicNoFollow(outFile, res.stdout, `${toolId} stdout capture`, 0o600, outDir);
    } else if (toolId === 'checkov') {
      const checkovSarif = resolveContainedPath(outDir, 'results_sarif.sarif', 'checkov sarif capture').absPath;
      const checkovStat = assertNotSymlinkIfExists(checkovSarif, 'checkov sarif capture');
      if (checkovStat && checkovStat.isFile()) {
        if (!fs.existsSync(outFile)) {
          const sarifText = readRegularFileBounded(checkovSarif, MAX_RAW_CAPTURE_BYTES, 'checkov sarif capture', outDir);
          writeAtomicNoFollow(outFile, sarifText, 'checkov sarif capture', 0o600, outDir);
        }
        // Unlink Checkov's default 0644 results_sarif.sarif after atomic 0600 capture so Tier 2 stays strictly 0600
        if (path.resolve(checkovSarif) !== path.resolve(outFile)) {
          try {
            const postStat = assertNotSymlinkIfExists(checkovSarif, 'checkov sarif cleanup');
            if (postStat && postStat.isFile()) fs.unlinkSync(checkovSarif);
          } catch { /* best-effort cleanup */ }
        }
      }
    } else if (toolId === 'sqlmap' && !fs.existsSync(outFile) && auth && auth.targetUrl) {
      const sqlmapOut = findSqlmapOutputFile(outDir, auth.targetUrl);
      if (sqlmapOut) {
        const sqlmapText = readRegularFileBounded(sqlmapOut, MAX_RAW_CAPTURE_BYTES, 'sqlmap capture', outDir);
        writeAtomicNoFollow(outFile, sqlmapText, 'sqlmap capture', 0o600, outDir);
      }
    } else if (toolId === 'nuclei' && !res.error && res.status === 0 && !fs.existsSync(outFile)) {
      // Nuclei omits creating -o when 0 findings match; materialize an empty 0o600 JSONL receipt
      writeAtomicNoFollow(outFile, '', 'nuclei clean capture', 0o600, outDir);
    }
    const outStat = assertNotSymlinkIfExists(outFile, `${toolId} output capture`);
    if (outStat && outStat.isFile()) {
      try { fs.chmodSync(outFile, 0o600); } catch { /* ignore on win32 */ }
    }
  }

  const allowedCodes = ALLOWED_FINDING_EXIT_CODES[toolId];
  const allowedFindingExit = Boolean(allowedCodes && allowedCodes.has(res.status));
  const outFileExists = Boolean(outFile && fs.existsSync(outFile));
  const ok = !res.error && (res.status === 0 || allowedFindingExit);

  let reason = null;
  let errorMsg = res.error;
  let dbCacheUninitialized = false;
  if (
    dbCacheBefore &&
    !dbCacheBefore.initialized &&
    !ok &&
    (res.timedOut || /database|trivy\.db|vulnerability\.db|failed to download|db.*does not exist/i.test(`${res.stderr || ''} ${res.error || ''}`))
  ) {
    dbCacheUninitialized = true;
    reason = `DB cache uninitialized for ${toolId} (${res.timedOut ? 'first-run DB download timed out' : 'vulnerability DB missing'}). Pre-warm with: node scripts/install-tools.js --datasets --warm-db (or \`${dbCacheBefore.warmCommand}\`)`;
    errorMsg = res.error ? `${res.error} (${reason})` : reason;
  }

  return {
    ok,
    skipped: false,
    toolId,
    format: spec.format,
    binary: toolInfo.binary,
    args,
    offline: effectiveOffline,
    status: res.status,
    signal: res.signal,
    timedOut: res.timedOut,
    ...(dbCacheUninitialized ? { dbCacheUninitialized: true } : {}),
    ...(reason ? { reason } : {}),
    error: errorMsg,
    stdout: res.stdout,
    stderr: res.stderr,
    stdoutTruncated: res.stdoutTruncated,
    stderrTruncated: res.stderrTruncated,
    outFile,
    outFileExists,
    auth,
  };
}

module.exports = {
  SCANNER_CATALOG,
  DEFAULT_MAX_OUTPUT_BYTES,
  MAX_RAW_CAPTURE_BYTES,
  isOfflineMode,
  findBinary,
  detectInstalledScanners,
  detectCodeGraphTools,
  detectScannerDbCache,
  formatNotChecked,
  buildDastArgs,
  buildStaticScannerArgs,
  runCommand,
  writeRawCapture,
  runScanner,
};
