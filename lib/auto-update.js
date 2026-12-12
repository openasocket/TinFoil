'use strict';
/**
 * Zero-dependency, zero-token 24-hour solo-mode auto-update checker & CLI-harness
 * updater for TinFoil.
 *
 * Design & safety contract:
 *  1. Defers to CrewFlashMob when `$CREW_CONFIG_DIR/registry/personas/flashmob.json`
 *     exists AND CrewFlashMob auto-update is enabled with persona updates on
 *     (`$CREW_CONFIG_DIR/auto-update.json` does not disable `enabled`/`updatePersonas`),
 *     returning `status: "deferred_to_flashmob"` so CrewFlashMob's 8h updater owns it.
 *  2. Persists state atomically (0o600, symlink fail-closed via `lstatSync`) in
 *     `$CREW_CONFIG_DIR/auto-update/tinfoil.json` with an exclusive `wx` lockfile
 *     (`tinfoil.lock`, 5-minute stale guard). Default cadence: 24 hours
 *     (`DEFAULT_INTERVAL_HOURS = 24`, configurable `1..168`; disableable via
 *     `CREW_AUTO_UPDATE=0`, `TINFOIL_AUTO_UPDATE=0`, or config).
 *  3. Fast (<1 ms) non-blocking trigger (`maybeSpawnBackgroundUpdateCheck`) spawns
 *     a detached, unref'd background updater ONLY when >= intervalHours elapsed,
 *     in a supported CLI harness (never inside Crew Desktop `CREW_APP=1`), not in
 *     test context (`NODE_TEST_CONTEXT`), not deferred to CrewFlashMob, and not
 *     under `CREW_ENCLAVE=1` / `CREW_NO_NETWORK=1`. Emits 0 stdout bytes.
 *  4. Safe HTTPS & git update: queries
 *     `https://api.github.com/repos/openasocket/TinFoil/releases/latest`
 *     (HTTPS-only, strict host allowlist, strict semver tag check, 5s timeout,
 *     <= 256 KiB body). Never overwrites a dirty local git worktree (reports
 *     `update_available`). For standalone installs, shallow-clones `v<latest>`
 *     into a private 0o700 temp dir with hardened git flags (`core.hooksPath=/dev/null`,
 *     `core.fsmonitor=false`, `core.symlinks=false`, `protocol.file.allow=never`,
 *     `shell: false`), verifies manifest versions match the tag, and runs
 *     `scripts/install-all.js --no-pull` to sync installed harness copies.
 */

const crypto = require('crypto');
const fs = require('fs');
const https = require('https');
const os = require('os');
const path = require('path');
const { spawn, spawnSync } = require('child_process');

const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  readRegularFileBounded,
  writeAtomicNoFollow,
  resolveCrewConfigDir,
} = require('./fs-safe');

const ROOT = path.resolve(__dirname, '..');
const CLI_ENTRY_PATH = path.join(ROOT, 'engine', 'cli.js');

const PERSONA_ID = 'tinfoil';
const AUTO_UPDATE_SCHEMA_VERSION = 1;
const DEFAULT_INTERVAL_HOURS = 24;
const MIN_INTERVAL_HOURS = 1;
const MAX_INTERVAL_HOURS = 168;
const MAX_STATE_FILE_BYTES = 16 * 1024;
const MAX_GITHUB_RESPONSE_BYTES = 256 * 1024;
const DEFAULT_HTTP_TIMEOUT_MS = 5000;
const DEFAULT_GIT_TIMEOUT_MS = 20000;
const DEFAULT_INSTALL_TIMEOUT_MS = 45000;
const LOCK_STALE_MS = 5 * 60 * 1000;
const MAX_AUTO_UPDATE_CLI_BYTES = 8192;

const REPO_SLUG = 'openasocket/TinFoil';
const REPO_GIT_URL = `https://github.com/${REPO_SLUG}.git`;
const GITHUB_LATEST_RELEASE_URL = `https://api.github.com/repos/${REPO_SLUG}/releases/latest`;

const ALLOWED_RELEASE_HOSTS = Object.freeze(
  new Set([
    'api.github.com',
    'github.com',
    'objects.githubusercontent.com',
  ])
);

const CLI_HARNESS_IDS = Object.freeze(
  new Set([
    'claude',
    'codex',
    'antigravity',
    'grok',
    'gemini',
    'copilot',
    'pi',
    'opencode',
  ])
);

const VALID_HARNESS_IDS = Object.freeze(
  new Set([
    ...CLI_HARNESS_IDS,
    'cursor',
    'crew',
  ])
);

const ENV_HARNESS_PROBES = Object.freeze([
  { host: 'crew', vars: ['CREW_APP', 'CREW_ACTIVE_PERSONA'] },
  {
    host: 'antigravity',
    vars: [
      'ANTIGRAVITY_CLI',
      'AGY_SESSION_ID',
      'ANTIGRAVITY_SESSION_ID',
      'ANTIGRAVITY_CONVERSATION_ID',
      'ANTIGRAVITY_AGENT',
      'AGY_CONFIG_DIR',
    ],
  },
  { host: 'claude', vars: ['CLAUDE_PLUGIN_ROOT', 'CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT'] },
  { host: 'codex', vars: ['CODEX_THREAD_ID', 'CODEX_SANDBOX', 'CODEX_CI'] },
  { host: 'grok', vars: ['GROK_SESSION_ID', 'GROK_HOOK_EVENT', 'GROK_WORKSPACE_ROOT', 'GROK_LEADER_SOCKET'] },
  { host: 'cursor', vars: ['CURSOR_PLUGIN_ROOT', 'CURSOR_AGENT', 'CURSOR_TRACE_ID'] },
  { host: 'gemini', vars: ['GEMINI_CLI', 'GEMINI_EXTENSION_DIR'] },
  { host: 'copilot', vars: ['COPILOT_CLI', 'GITHUB_COPILOT_CLI'] },
  { host: 'opencode', vars: ['OPENCODE', 'OPENCODE_SESSION_ID'] },
  { host: 'pi', vars: ['PI_CODING_AGENT', 'OMP_SESSION_ID'] },
]);

const HARDENED_GIT_FLAGS = Object.freeze([
  '-c', 'core.hooksPath=/dev/null',
  '-c', 'core.fsmonitor=false',
  '-c', 'core.symlinks=false',
  '-c', 'protocol.file.allow=never',
]);

const SCRUBBED_CHILD_ENV_KEYS = Object.freeze(
  new Set([
    'NODE_OPTIONS',
    'LD_PRELOAD',
    'LD_LIBRARY_PATH',
    'LD_AUDIT',
    'DYLD_INSERT_LIBRARIES',
    'DYLD_LIBRARY_PATH',
    'DYLD_FALLBACK_LIBRARY_PATH',
    'DYLD_FRAMEWORK_PATH',
    'BASH_ENV',
    'ENV',
    'PROMPT_COMMAND',
    'GIT_SSH_COMMAND',
    'GIT_EXEC_PATH',
  ])
);

const VALID_SEMVER_RE = /^v?(\d{1,5})\.(\d{1,5})\.(\d{1,5})(?:-([0-9A-Za-z.-]{1,32}))?$/;

function scrubChildEnv(env = process.env) {
  const out = {};
  for (const [k, v] of Object.entries(env || {})) {
    if (v === undefined || v === null) continue;
    const upper = k.toUpperCase();
    if (SCRUBBED_CHILD_ENV_KEYS.has(upper)) continue;
    if (upper.startsWith('LD_') || upper.startsWith('DYLD_') || upper.startsWith('BASH_FUNC_')) continue;
    out[k] = String(v);
  }
  return out;
}

function normalizeSemver(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  const match = VALID_SEMVER_RE.exec(trimmed);
  if (!match) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    return null;
  }
  const pre = match[4] ? `-${match[4]}` : '';
  return `${major}.${minor}.${patch}${pre}`;
}

function parseSemverParts(raw) {
  const norm = normalizeSemver(raw);
  if (!norm) return null;
  const match = VALID_SEMVER_RE.exec(norm);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] || '',
  };
}

/**
 * Compare two semver strings (`a` vs `b`).
 * Returns 1 if a > b, -1 if a < b, 0 if equal, or null if either is invalid.
 */
function compareSemver(a, b) {
  const pa = parseSemverParts(a);
  const pb = parseSemverParts(b);
  if (!pa || !pb) return null;
  if (pa.major !== pb.major) return pa.major > pb.major ? 1 : -1;
  if (pa.minor !== pb.minor) return pa.minor > pb.minor ? 1 : -1;
  if (pa.patch !== pb.patch) return pa.patch > pb.patch ? 1 : -1;
  if (!pa.prerelease && pb.prerelease) return 1;
  if (pa.prerelease && !pb.prerelease) return -1;
  if (pa.prerelease === pb.prerelease) return 0;
  return pa.prerelease > pb.prerelease ? 1 : -1;
}

function readManifestVersionSafe(filePath, rootDir) {
  try {
    const resolvedRoot = path.resolve(rootDir);
    assertNoAncestorSymlinks(filePath, path.basename(filePath), resolvedRoot);
    const st = assertNotSymlinkIfExists(filePath, path.basename(filePath));
    if (!st || !st.isFile() || st.size <= 0 || st.size > 65536) return null;
    const raw = readRegularFileBounded(filePath, 65536, path.basename(filePath), resolvedRoot);
    const parsed = JSON.parse(raw);
    return normalizeSemver(parsed && parsed.version);
  } catch {
    return null;
  }
}

function readInstalledVersion(rootDir = ROOT) {
  const resolvedRoot = path.resolve(rootDir);
  return (
    readManifestVersionSafe(path.join(resolvedRoot, 'package.json'), resolvedRoot) ||
    readManifestVersionSafe(path.join(resolvedRoot, 'crew-persona.json'), resolvedRoot) ||
    '0.0.0'
  );
}

function parseIntervalHours(raw, fallback = DEFAULT_INTERVAL_HOURS) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < MIN_INTERVAL_HOURS || n > MAX_INTERVAL_HOURS) {
    throw new Error(
      `Invalid auto-update interval "${raw}": expected integer hours between ${MIN_INTERVAL_HOURS} and ${MAX_INTERVAL_HOURS}`
    );
  }
  return n;
}

function parseEnvBool(raw) {
  if (raw === undefined || raw === null) return null;
  const s = String(raw).trim().toLowerCase();
  if (s === '1' || s === 'true' || s === 'yes' || s === 'on') return true;
  if (s === '0' || s === 'false' || s === 'no' || s === 'off') return false;
  return null;
}

function isEnclaveOrNoNetwork(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  return (
    parseEnvBool(safeEnv.CREW_ENCLAVE) === true ||
    parseEnvBool(safeEnv.CREW_NO_NETWORK) === true
  );
}

function hasNonEmptyEnv(env, name) {
  return Boolean(env && env[name] !== undefined && String(env[name]).trim() !== '');
}

function detectRuntimeHarness(env = process.env, explicitHarness = null) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;

  if (explicitHarness !== null && explicitHarness !== undefined && String(explicitHarness).trim() !== '') {
    const norm = String(explicitHarness).trim().toLowerCase();
    if (norm !== 'auto') {
      if (!VALID_HARNESS_IDS.has(norm)) {
        throw new Error(`Invalid harness "${explicitHarness}": unsupported harness`);
      }
      return { host: norm, source: 'explicit' };
    }
  }

  if (hasNonEmptyEnv(safeEnv, 'CREW_HARNESS')) {
    const norm = String(safeEnv.CREW_HARNESS).trim().toLowerCase();
    if (norm !== 'auto') {
      if (!VALID_HARNESS_IDS.has(norm)) {
        throw new Error(`Invalid CREW_HARNESS "${safeEnv.CREW_HARNESS}": unsupported harness`);
      }
      return { host: norm, source: 'env:CREW_HARNESS' };
    }
  }

  for (const probe of ENV_HARNESS_PROBES) {
    for (const varName of probe.vars) {
      if (hasNonEmptyEnv(safeEnv, varName)) {
        return { host: probe.host, source: `env:${varName}` };
      }
    }
  }

  return { host: null, source: 'undetected' };
}

function isRunningInCliHarness(env = process.env, explicitHarness = null) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  // Crew Desktop explicitly sets CREW_APP — never auto-update inside Crew Desktop
  if (hasNonEmptyEnv(safeEnv, 'CREW_APP')) {
    return { isCliHarness: false, harness: 'crew', source: 'env:CREW_APP' };
  }
  let detected;
  try {
    detected = detectRuntimeHarness(safeEnv, explicitHarness);
  } catch {
    return { isCliHarness: false, harness: 'unknown', source: 'invalid' };
  }
  const host = detected && detected.host ? String(detected.host).toLowerCase() : 'unknown';
  return {
    isCliHarness: CLI_HARNESS_IDS.has(host),
    harness: host,
    source: (detected && detected.source) || 'none',
  };
}

function resolveAutoUpdatePaths(env = process.env) {
  const cfgDir = resolveCrewConfigDir(env);
  const autoUpdateDir = path.join(cfgDir, 'auto-update');
  return {
    cfgDir,
    autoUpdateDir,
    statePath: path.join(autoUpdateDir, `${PERSONA_ID}.json`),
    lockPath: path.join(autoUpdateDir, `${PERSONA_ID}.lock`),
    flashmobRegistryPath: path.join(cfgDir, 'registry', 'personas', 'flashmob.json'),
    flashmobAutoUpdatePath: path.join(cfgDir, 'auto-update.json'),
  };
}

function sanitizeShortText(raw, maxLen = 160) {
  if (raw === undefined || raw === null) return null;
  const cleaned = String(raw).replace(/[\x00-\x1f\x7f]/g, ' ').trim();
  if (!cleaned) return null;
  return cleaned.length <= maxLen ? cleaned : `${cleaned.slice(0, maxLen - 1)}…`;
}

/**
 * Determine whether TinFoil should defer auto-updates to CrewFlashMob.
 * Defers when `$CREW_CONFIG_DIR/registry/personas/flashmob.json` exists as a
 * non-symlink regular file AND CrewFlashMob auto-update is enabled with persona
 * updates on (`$CREW_CONFIG_DIR/auto-update.json` does not set `enabled: false`
 * or `updatePersonas: false`, and `CREW_AUTO_UPDATE_PERSONAS` is not false).
 */
function shouldDeferToFlashmob(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  const { cfgDir, flashmobRegistryPath, flashmobAutoUpdatePath } = resolveAutoUpdatePaths(safeEnv);

  let regStat = null;
  try {
    assertNoAncestorSymlinks(flashmobRegistryPath, 'flashmob registry descriptor', cfgDir);
    regStat = assertNotSymlinkIfExists(flashmobRegistryPath, 'flashmob registry descriptor');
  } catch {
    return { defer: false, flashmobInstalled: false, reason: 'flashmob_registry_unreadable' };
  }

  if (!regStat || !regStat.isFile()) {
    return { defer: false, flashmobInstalled: false, reason: 'flashmob_not_installed' };
  }

  if (parseEnvBool(safeEnv.CREW_AUTO_UPDATE_PERSONAS) === false) {
    return { defer: false, flashmobInstalled: true, reason: 'flashmob_persona_updates_disabled' };
  }

  let fmEnabled = true;
  let fmUpdatePersonas = true;
  try {
    assertNoAncestorSymlinks(flashmobAutoUpdatePath, 'flashmob auto-update config', cfgDir);
    const fmStat = assertNotSymlinkIfExists(flashmobAutoUpdatePath, 'flashmob auto-update config');
    if (fmStat && fmStat.isFile() && fmStat.size > 0 && fmStat.size <= MAX_STATE_FILE_BYTES) {
      const raw = readRegularFileBounded(
        flashmobAutoUpdatePath,
        MAX_STATE_FILE_BYTES,
        'flashmob auto-update config',
        cfgDir
      );
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        if (parsed.enabled === false) fmEnabled = false;
        if (parsed.updatePersonas === false) fmUpdatePersonas = false;
      }
    }
  } catch {
    // Missing or unreadable CrewFlashMob config uses CrewFlashMob defaults (enabled=true, updatePersonas=true)
  }

  if (!fmEnabled) {
    return { defer: false, flashmobInstalled: true, reason: 'flashmob_auto_update_disabled' };
  }
  if (!fmUpdatePersonas) {
    return { defer: false, flashmobInstalled: true, reason: 'flashmob_persona_updates_disabled' };
  }
  return { defer: true, flashmobInstalled: true, reason: 'flashmob_owns_persona_updates' };
}

function defaultAutoUpdateState(rootDir = ROOT) {
  return {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    persona: PERSONA_ID,
    enabled: true,
    intervalHours: DEFAULT_INTERVAL_HOURS,
    installedVersion: readInstalledVersion(rootDir),
    latestVersion: null,
    lastCheckedAt: null,
    lastCheckStatus: 'idle',
    lastUpdatedAt: null,
    lastUpdatedFrom: null,
    lastHarness: null,
    lastError: null,
    sourceRepo: REPO_SLUG,
  };
}

function readAutoUpdateState(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const defaults = defaultAutoUpdateState(rootDir);
  const { cfgDir, statePath } = resolveAutoUpdatePaths(env);

  let merged = { ...defaults };
  try {
    assertNoAncestorSymlinks(statePath, 'tinfoil auto-update config', cfgDir);
    const st = assertNotSymlinkIfExists(statePath, 'tinfoil auto-update config');
    if (st && st.isFile() && st.size > 0 && st.size <= MAX_STATE_FILE_BYTES) {
      const raw = readRegularFileBounded(statePath, MAX_STATE_FILE_BYTES, 'tinfoil auto-update config', cfgDir);
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const intervalHours = Number.isInteger(parsed.intervalHours) &&
          parsed.intervalHours >= MIN_INTERVAL_HOURS &&
          parsed.intervalHours <= MAX_INTERVAL_HOURS
          ? parsed.intervalHours
          : DEFAULT_INTERVAL_HOURS;
        merged = {
          ...defaults,
          enabled: typeof parsed.enabled === 'boolean' ? parsed.enabled : defaults.enabled,
          intervalHours,
          installedVersion: defaults.installedVersion,
          latestVersion: normalizeSemver(parsed.latestVersion),
          lastCheckedAt: typeof parsed.lastCheckedAt === 'string' && parsed.lastCheckedAt.trim()
            ? parsed.lastCheckedAt.trim()
            : null,
          lastCheckStatus: typeof parsed.lastCheckStatus === 'string' && parsed.lastCheckStatus.trim()
            ? sanitizeShortText(parsed.lastCheckStatus, 40)
            : 'idle',
          lastUpdatedAt: typeof parsed.lastUpdatedAt === 'string' && parsed.lastUpdatedAt.trim()
            ? parsed.lastUpdatedAt.trim()
            : null,
          lastUpdatedFrom: normalizeSemver(parsed.lastUpdatedFrom),
          lastHarness: typeof parsed.lastHarness === 'string' && parsed.lastHarness.trim()
            ? sanitizeShortText(parsed.lastHarness, 32)
            : null,
          lastError: sanitizeShortText(parsed.lastError, 160),
        };
      }
    }
  } catch (err) {
    if (opts.strictSymlinks && err && /symlink/i.test(String(err.message || ''))) {
      throw err;
    }
    // Fail safe to defaults if config is absent or unreadable
  }

  // Env kill-switches (`CREW_AUTO_UPDATE=0|false|off` or `TINFOIL_AUTO_UPDATE=0|false|off`)
  if (parseEnvBool(env.CREW_AUTO_UPDATE) === false || parseEnvBool(env.TINFOIL_AUTO_UPDATE) === false) {
    merged.enabled = false;
  }

  return merged;
}

function writeAutoUpdateState(nextState, options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const { cfgDir, autoUpdateDir, statePath } = resolveAutoUpdatePaths(env);

  assertNoAncestorSymlinks(statePath, 'tinfoil auto-update config', cfgDir);
  fs.mkdirSync(autoUpdateDir, { recursive: true, mode: 0o700 });
  assertNoAncestorSymlinks(statePath, 'tinfoil auto-update config', cfgDir);
  assertNotSymlinkIfExists(statePath, 'tinfoil auto-update config');

  const defaults = defaultAutoUpdateState(rootDir);
  const payload = {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    persona: PERSONA_ID,
    enabled: typeof nextState.enabled === 'boolean' ? nextState.enabled : defaults.enabled,
    intervalHours: parseIntervalHours(nextState.intervalHours, defaults.intervalHours),
    installedVersion: normalizeSemver(nextState.installedVersion) || defaults.installedVersion,
    latestVersion: normalizeSemver(nextState.latestVersion),
    lastCheckedAt: typeof nextState.lastCheckedAt === 'string' && nextState.lastCheckedAt.trim()
      ? nextState.lastCheckedAt.trim()
      : null,
    lastCheckStatus: sanitizeShortText(nextState.lastCheckStatus, 40) || 'idle',
    lastUpdatedAt: typeof nextState.lastUpdatedAt === 'string' && nextState.lastUpdatedAt.trim()
      ? nextState.lastUpdatedAt.trim()
      : null,
    lastUpdatedFrom: normalizeSemver(nextState.lastUpdatedFrom),
    lastHarness: sanitizeShortText(nextState.lastHarness, 32),
    lastError: sanitizeShortText(nextState.lastError, 160),
    sourceRepo: REPO_SLUG,
  };

  writeAtomicNoFollow(
    statePath,
    `${JSON.stringify(payload, null, 2)}\n`,
    'tinfoil auto-update config',
    0o600,
    cfgDir
  );
  return payload;
}

function updateAutoUpdateConfig(patch = {}, options = {}) {
  const current = readAutoUpdateState(options);
  const next = { ...current };
  if (patch.toggle === true) {
    next.enabled = !current.enabled;
  } else if (typeof patch.enabled === 'boolean') {
    next.enabled = patch.enabled;
  }
  if (patch.intervalHours !== undefined) {
    next.intervalHours = parseIntervalHours(patch.intervalHours, current.intervalHours);
  }
  return writeAutoUpdateState(next, options);
}

function isUpdateCheckDue(state, nowMs = Date.now()) {
  const s = state && typeof state === 'object' ? state : defaultAutoUpdateState();
  const intervalHours = Number.isInteger(s.intervalHours) &&
    s.intervalHours >= MIN_INTERVAL_HOURS &&
    s.intervalHours <= MAX_INTERVAL_HOURS
    ? s.intervalHours
    : DEFAULT_INTERVAL_HOURS;
  const intervalMs = intervalHours * 60 * 60 * 1000;

  if (!s.enabled) {
    return { due: false, reason: 'disabled', intervalMs, nextCheckAt: null };
  }
  if (!s.lastCheckedAt) {
    return { due: true, reason: 'never_checked', intervalMs, nextCheckAt: new Date(nowMs).toISOString() };
  }
  const lastMs = Date.parse(s.lastCheckedAt);
  if (!Number.isFinite(lastMs)) {
    return { due: true, reason: 'invalid_timestamp', intervalMs, nextCheckAt: new Date(nowMs).toISOString() };
  }
  const nextMs = lastMs + intervalMs;
  if (nowMs >= nextMs) {
    return { due: true, reason: 'interval_elapsed', intervalMs, nextCheckAt: new Date(nextMs).toISOString() };
  }
  return { due: false, reason: 'not_due', intervalMs, nextCheckAt: new Date(nextMs).toISOString() };
}

function tryAcquireUpdateLock(lockPath, cfgDir, nowMs = Date.now()) {
  try {
    const lockDir = path.dirname(lockPath);
    assertNoAncestorSymlinks(lockPath, 'tinfoil auto-update lock', cfgDir);
    fs.mkdirSync(lockDir, { recursive: true, mode: 0o700 });
    assertNoAncestorSymlinks(lockPath, 'tinfoil auto-update lock', cfgDir);
    const existing = assertNotSymlinkIfExists(lockPath, 'tinfoil auto-update lock');
    if (existing && existing.isFile()) {
      const ageMs = nowMs - existing.mtimeMs;
      if (ageMs < LOCK_STALE_MS) {
        return null;
      }
      try {
        fs.unlinkSync(lockPath);
      } catch {
        return null;
      }
    }
    const fd = fs.openSync(lockPath, 'wx', 0o600);
    try {
      fs.writeSync(fd, JSON.stringify({ pid: process.pid, startedAt: new Date(nowMs).toISOString() }));
    } finally {
      fs.closeSync(fd);
    }
    return () => {
      try {
        fs.unlinkSync(lockPath);
      } catch {
        // ignore cleanup races
      }
    };
  } catch {
    return null;
  }
}

function fetchJsonHttps(
  urlString,
  { timeoutMs = DEFAULT_HTTP_TIMEOUT_MS, userAgent = 'tinfoil' } = {},
  redirectsLeft = 3
) {
  return new Promise((resolve, reject) => {
    let parsedUrl;
    try {
      parsedUrl = new URL(urlString);
    } catch (err) {
      reject(new Error(`Invalid URL: ${err.message}`));
      return;
    }
    if (parsedUrl.protocol !== 'https:') {
      reject(new Error('Refusing non-HTTPS update check URL'));
      return;
    }
    if (!ALLOWED_RELEASE_HOSTS.has(parsedUrl.hostname.toLowerCase())) {
      reject(new Error(`Refusing disallowed update check host: ${parsedUrl.hostname}`));
      return;
    }

    const req = https.get(
      parsedUrl,
      {
        headers: {
          'User-Agent': userAgent,
          Accept: 'application/vnd.github+json',
        },
        timeout: timeoutMs,
      },
      (res) => {
        const status = res.statusCode || 0;
        if ((status === 301 || status === 302 || status === 307 || status === 308) && res.headers.location && redirectsLeft > 0) {
          res.resume();
          const nextUrl = new URL(res.headers.location, parsedUrl).toString();
          fetchJsonHttps(nextUrl, { timeoutMs, userAgent }, redirectsLeft - 1).then(resolve, reject);
          return;
        }
        if (status < 200 || status >= 300) {
          res.resume();
          reject(new Error(`HTTP ${status} from release check`));
          return;
        }
        const chunks = [];
        let total = 0;
        res.on('data', (chunk) => {
          total += chunk.length;
          if (total > MAX_GITHUB_RESPONSE_BYTES) {
            req.destroy(new Error('Release metadata exceeded 256 KiB cap'));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          try {
            const text = Buffer.concat(chunks, total).toString('utf8');
            resolve(JSON.parse(text));
          } catch (err) {
            reject(new Error(`Invalid release JSON: ${err.message}`));
          }
        });
        res.on('error', reject);
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error(`Release check timed out after ${timeoutMs}ms`));
    });
    req.on('error', reject);
  });
}

function runGitSync(args, { cwd, env = process.env, timeoutMs = DEFAULT_GIT_TIMEOUT_MS } = {}) {
  const res = spawnSync('git', [...HARDENED_GIT_FLAGS, ...args], {
    cwd,
    env: scrubChildEnv(env),
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 512 * 1024,
    shell: false,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: Boolean(res && !res.error && res.status === 0),
    status: res && typeof res.status === 'number' ? res.status : 1,
    stdout: res && typeof res.stdout === 'string' ? res.stdout : '',
    stderr: res && typeof res.stderr === 'string' ? res.stderr : (res && res.error ? res.error.message : ''),
  };
}

function fetchLatestVersionViaGitTags({ env = process.env, timeoutMs = DEFAULT_GIT_TIMEOUT_MS, runGit = runGitSync } = {}) {
  const res = runGit(['ls-remote', '--tags', '--refs', REPO_GIT_URL, 'v*'], {
    env,
    timeoutMs,
  });
  if (!res || !res.ok || typeof res.stdout !== 'string') {
    return null;
  }
  let best = null;
  for (const line of res.stdout.split(/\r?\n/)) {
    const idx = line.indexOf('refs/tags/');
    if (idx < 0) continue;
    const tag = line.slice(idx + 'refs/tags/'.length).trim();
    const ver = normalizeSemver(tag);
    if (!ver) continue;
    if (ver.includes('-')) continue;
    if (!best || compareSemver(ver, best) > 0) {
      best = ver;
    }
  }
  return best;
}

async function fetchLatestReleaseVersion(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const installedVersion = opts.installedVersion || readInstalledVersion(opts.rootDir || ROOT);
  const timeoutMs = Number.isInteger(opts.timeoutMs) && opts.timeoutMs > 0
    ? opts.timeoutMs
    : DEFAULT_HTTP_TIMEOUT_MS;
  const fetchJson = typeof opts.fetchJson === 'function' ? opts.fetchJson : fetchJsonHttps;

  try {
    const body = await fetchJson(GITHUB_LATEST_RELEASE_URL, {
      timeoutMs,
      userAgent: `tinfoil/${installedVersion}`,
    });
    const ver = normalizeSemver(body && (body.tag_name || body.name));
    if (ver) {
      return { ok: true, version: ver, source: 'github-releases' };
    }
  } catch (httpErr) {
    if (opts.noGitFallback) {
      return {
        ok: false,
        version: null,
        error: sanitizeShortText(httpErr && httpErr.message ? httpErr.message : String(httpErr), 140),
      };
    }
    const gitVer = fetchLatestVersionViaGitTags({
      env: opts.env || process.env,
      timeoutMs: Math.max(timeoutMs, 10000),
      runGit: typeof opts.runGit === 'function' ? opts.runGit : runGitSync,
    });
    if (gitVer) {
      return { ok: true, version: gitVer, source: 'git-tags' };
    }
    return {
      ok: false,
      version: null,
      error: sanitizeShortText(httpErr && httpErr.message ? httpErr.message : String(httpErr), 140),
    };
  }
  return { ok: false, version: null, error: 'Latest release did not contain a valid semver tag' };
}

function runInstallAllScript(installScriptPath, { cwd, env = process.env, timeoutMs = DEFAULT_INSTALL_TIMEOUT_MS } = {}) {
  const res = spawnSync(process.execPath, [installScriptPath, '--no-pull'], {
    cwd,
    env: scrubChildEnv(env),
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 1024 * 1024,
    shell: false,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: Boolean(res && !res.error && res.status === 0),
    status: res && typeof res.status === 'number' ? res.status : 1,
    stdout: res && typeof res.stdout === 'string' ? res.stdout : '',
    stderr: res && typeof res.stderr === 'string' ? res.stderr : (res && res.error ? res.error.message : ''),
  };
}

function verifyClonedManifestVersions(cloneDir, expectedVer) {
  const pkgVer = readManifestVersionSafe(path.join(cloneDir, 'package.json'), cloneDir);
  if (pkgVer !== expectedVer) {
    return { ok: false, version: pkgVer, error: `Cloned tag v${expectedVer} package.json mismatch (${pkgVer || 'missing'})` };
  }
  const personaPath = path.join(cloneDir, 'crew-persona.json');
  const personaSt = assertNotSymlinkIfExists(personaPath, 'crew-persona.json');
  if (personaSt && personaSt.isFile()) {
    const personaVer = readManifestVersionSafe(personaPath, cloneDir);
    if (personaVer !== expectedVer) {
      return { ok: false, version: personaVer, error: `Cloned tag v${expectedVer} crew-persona.json mismatch (${personaVer || 'missing'})` };
    }
  }
  return { ok: true, version: pkgVer };
}

function applyTinfoilUpdate({
  latestVersion,
  rootDir = ROOT,
  env = process.env,
  runGit = runGitSync,
  runInstall = runInstallAllScript,
} = {}) {
  const resolvedRoot = path.resolve(rootDir);
  const hasGitDir = fs.existsSync(path.join(resolvedRoot, '.git'));

  // Strategy 1: In-place fast-forward update when running from a clean git checkout on `main`
  if (hasGitDir) {
    const statusRes = runGit(['status', '--porcelain'], { cwd: resolvedRoot, env, timeoutMs: 3000 });
    if (!statusRes.ok || statusRes.stdout.trim() !== '') {
      return {
        ok: false,
        skippedDirtyWorktree: true,
        error: 'Local git checkout has uncommitted changes; skipping automatic update',
      };
    }
    const branchRes = runGit(['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: resolvedRoot, env, timeoutMs: 3000 });
    const remotesRes = runGit(['remote'], { cwd: resolvedRoot, env, timeoutMs: 3000 });
    const remotes = remotesRes.ok ? remotesRes.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean) : [];

    if (branchRes.ok && branchRes.stdout.trim() === 'main' && remotes.includes('origin')) {
      const pullRes = runGit(['pull', '--ff-only', 'origin', 'main', '--tags'], {
        cwd: resolvedRoot,
        env,
        timeoutMs: DEFAULT_GIT_TIMEOUT_MS,
      });
      if (!pullRes.ok) {
        return {
          ok: false,
          error: sanitizeShortText(pullRes.stderr || 'git pull --ff-only failed', 140),
        };
      }
      const installScript = path.join(resolvedRoot, 'scripts', 'install-all.js');
      if (!fs.existsSync(installScript)) {
        return { ok: false, error: 'scripts/install-all.js missing after git pull' };
      }
      const syncRes = runInstall(installScript, { cwd: resolvedRoot, env });
      if (!syncRes.ok) {
        return {
          ok: false,
          error: sanitizeShortText(syncRes.stderr || 'install-all sync failed', 140),
        };
      }
      return {
        ok: true,
        method: 'git-ff-install',
        installedVersion: readInstalledVersion(resolvedRoot),
      };
    }
  }

  // Strategy 2: Standalone/cached install — shallow-clone v<latest> into private temp dir and sync harnesses
  const safeVer = normalizeSemver(latestVersion);
  if (!safeVer) {
    return { ok: false, error: 'Invalid target version for standalone update' };
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `tinfoil-auto-update-${crypto.randomBytes(4).toString('hex')}-`));
  try {
    if (process.platform !== 'win32') {
      try { fs.chmodSync(tmpDir, 0o700); } catch { /* ignore */ }
    }
    const cloneDir = path.join(tmpDir, 'repo');
    const cloneRes = runGit(
      ['clone', '--depth', '1', '--branch', `v${safeVer}`, REPO_GIT_URL, cloneDir],
      { cwd: tmpDir, env, timeoutMs: DEFAULT_GIT_TIMEOUT_MS }
    );
    if (!cloneRes.ok) {
      return {
        ok: false,
        error: sanitizeShortText(cloneRes.stderr || `git clone v${safeVer} failed`, 140),
      };
    }
    const verCheck = verifyClonedManifestVersions(cloneDir, safeVer);
    if (!verCheck.ok) {
      return {
        ok: false,
        error: verCheck.error,
      };
    }
    const installScript = path.join(cloneDir, 'scripts', 'install-all.js');
    if (!fs.existsSync(installScript)) {
      return { ok: false, error: 'scripts/install-all.js missing in cloned release' };
    }
    const syncRes = runInstall(installScript, { cwd: cloneDir, env });
    if (!syncRes.ok) {
      return {
        ok: false,
        error: sanitizeShortText(syncRes.stderr || 'install-all sync failed', 140),
      };
    }
    return {
      ok: true,
      method: 'release-clone-install',
      installedVersion: verCheck.version,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Check for TinFoil updates (every `intervalHours`, default 24h) and apply
 * automatically when running solo inside a CLI harness.
 * Defers to CrewFlashMob (`status: "deferred_to_flashmob"`) when CrewFlashMob
 * is registered and has auto-update + persona updates enabled.
 */
async function checkAndMaybeAutoUpdate(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const force = Boolean(opts.force);
  const checkOnly = Boolean(opts.checkOnly);
  const fetchLatest = typeof opts.fetchLatest === 'function' ? opts.fetchLatest : fetchLatestReleaseVersion;
  const applyUpdate = typeof opts.applyUpdate === 'function' ? opts.applyUpdate : applyTinfoilUpdate;

  const state = readAutoUpdateState({ env, rootDir });
  const installedVersion = readInstalledVersion(rootDir);
  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);

  if (!force && !state.enabled) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'skipped_disabled',
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  if (isEnclaveOrNoNetwork(env)) {
    const nextState = writeAutoUpdateState(
      {
        ...state,
        installedVersion,
        lastCheckStatus: 'skipped_enclave',
        lastHarness: harnessInfo.harness,
        lastError: null,
      },
      { env, rootDir }
    );
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'skipped_enclave',
      installedVersion,
      latestVersion: nextState.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state: nextState,
    };
  }

  const deferral = shouldDeferToFlashmob(env);
  if (deferral.defer && !opts.bypassFlashmobDeferral) {
    const nextState = writeAutoUpdateState(
      {
        ...state,
        installedVersion,
        lastCheckStatus: 'deferred_to_flashmob',
        lastHarness: harnessInfo.harness,
        lastError: null,
      },
      { env, rootDir }
    );
    return {
      ok: true,
      checked: false,
      updated: false,
      deferred: true,
      status: 'deferred_to_flashmob',
      reason: deferral.reason,
      installedVersion,
      latestVersion: nextState.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state: nextState,
    };
  }

  const dueInfo = isUpdateCheckDue(state, nowMs);
  if (!force && !dueInfo.due) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: state.lastCheckStatus || 'not_due',
      reason: dueInfo.reason,
      nextCheckAt: dueInfo.nextCheckAt,
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  const { cfgDir, lockPath } = resolveAutoUpdatePaths(env);
  const releaseLock = tryAcquireUpdateLock(lockPath, cfgDir, nowMs);
  if (!releaseLock) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'locked',
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  try {
    const latestRes = await fetchLatest({ installedVersion, env, rootDir, timeoutMs: opts.timeoutMs });
    if (!latestRes || !latestRes.ok || !normalizeSemver(latestRes.version)) {
      const errMsg = sanitizeShortText(
        (latestRes && latestRes.error) || 'Failed to resolve latest release version',
        160
      );
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'error',
          lastHarness: harnessInfo.harness,
          lastError: errMsg,
        },
        { env, rootDir }
      );
      return {
        ok: false,
        checked: true,
        updated: false,
        status: 'error',
        error: errMsg,
        installedVersion,
        latestVersion: nextState.latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    const latestVersion = normalizeSemver(latestRes.version);
    const cmp = compareSemver(latestVersion, installedVersion);

    if (cmp === null || cmp <= 0) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'up_to_date',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        status: 'up_to_date',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    // Newer version available
    if (checkOnly) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'update_available',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        updateAvailable: true,
        status: 'update_available',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    if (!harnessInfo.isCliHarness && !opts.allowNonCli) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'skipped_non_cli',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        updateAvailable: true,
        status: 'skipped_non_cli',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: false,
        state: nextState,
      };
    }

    const applyRes = await applyUpdate({
      installedVersion,
      latestVersion,
      rootDir,
      env,
      harness: harnessInfo.harness,
    });

    if (applyRes && applyRes.ok) {
      const updatedVersion = normalizeSemver(applyRes.installedVersion) || latestVersion;
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion: updatedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'updated',
          lastUpdatedAt: nowIso,
          lastUpdatedFrom: installedVersion,
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: true,
        status: 'updated',
        method: applyRes.method || 'auto',
        previousVersion: installedVersion,
        installedVersion: updatedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: true,
        state: nextState,
      };
    }

    const applyErr = sanitizeShortText(
      (applyRes && applyRes.error) || 'Failed to apply TinFoil update',
      160
    );
    const nextStatus = applyRes && applyRes.skippedDirtyWorktree ? 'update_available' : 'error';
    const nextState = writeAutoUpdateState(
      {
        ...state,
        installedVersion,
        latestVersion,
        lastCheckedAt: nowIso,
        lastCheckStatus: nextStatus,
        lastHarness: harnessInfo.harness,
        lastError: applyErr,
      },
      { env, rootDir }
    );
    return {
      ok: nextStatus === 'update_available',
      checked: true,
      updated: false,
      updateAvailable: true,
      status: nextStatus,
      error: applyErr,
      installedVersion,
      latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: true,
      state: nextState,
    };
  } finally {
    releaseLock();
  }
}

/**
 * Fast (< 1 ms) non-blocking trigger called from TinFoil lightweight hooks
 * (SessionStart / harness session_start). Spawns a detached, unref'd background
 * `node engine/cli.js update check --background --harness <id>` ONLY when:
 *   1. Not in unit test context (`NODE_TEST_CONTEXT`)
 *   2. Not in enclave / no-network mode (`CREW_ENCLAVE=1` / `CREW_NO_NETWORK=1`)
 *   3. Running inside a CLI harness (never inside Crew Desktop `CREW_APP=1`)
 *   4. Not deferred to CrewFlashMob (`flashmob.json` + enabled + `updatePersonas`)
 *   5. Enabled and >= `intervalHours` (default 24h) elapsed since `lastCheckedAt`
 *   6. No active update lock exists (< 5m)
 * Emits 0 bytes to stdout/stderr.
 */
function maybeSpawnBackgroundUpdateCheck(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const spawnFn = typeof opts.spawn === 'function' ? opts.spawn : spawn;

  if (
    env.NODE_TEST_CONTEXT &&
    !opts.allowInTest &&
    parseEnvBool(env.CREW_AUTO_UPDATE_ALLOW_IN_TEST) !== true
  ) {
    return { spawned: false, reason: 'test_context' };
  }
  if (isEnclaveOrNoNetwork(env)) {
    return { spawned: false, reason: 'enclave' };
  }

  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);
  if (!harnessInfo.isCliHarness) {
    return { spawned: false, reason: 'non_cli_harness', harness: harnessInfo.harness };
  }

  const deferral = shouldDeferToFlashmob(env);
  if (deferral.defer) {
    return { spawned: false, reason: 'deferred_to_flashmob', harness: harnessInfo.harness };
  }

  const state = readAutoUpdateState({ env, rootDir: opts.rootDir || ROOT });
  const due = isUpdateCheckDue(state, nowMs);
  if (!due.due) {
    return { spawned: false, reason: due.reason, nextCheckAt: due.nextCheckAt };
  }

  const { cfgDir, lockPath } = resolveAutoUpdatePaths(env);
  try {
    assertNoAncestorSymlinks(lockPath, 'tinfoil auto-update lock', cfgDir);
    const lockSt = assertNotSymlinkIfExists(lockPath, 'tinfoil auto-update lock');
    if (lockSt && lockSt.isFile() && nowMs - lockSt.mtimeMs < LOCK_STALE_MS) {
      return { spawned: false, reason: 'locked' };
    }
  } catch {
    return { spawned: false, reason: 'lock_error' };
  }

  const cliPath = opts.cliPath || CLI_ENTRY_PATH;
  const child = spawnFn(
    process.execPath,
    [cliPath, 'update', 'check', '--background', '--harness', harnessInfo.harness],
    {
      detached: true,
      stdio: 'ignore',
      env: scrubChildEnv(env),
      shell: false,
      windowsHide: true,
    }
  );
  if (child && typeof child.unref === 'function') {
    child.unref();
  }
  return { spawned: true, reason: due.reason, harness: harnessInfo.harness };
}

function getAutoUpdateStatusSummary(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const state = readAutoUpdateState({ env, rootDir: opts.rootDir || ROOT });
  const due = isUpdateCheckDue(state, nowMs);
  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);
  const deferral = shouldDeferToFlashmob(env);
  return {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    persona: PERSONA_ID,
    enabled: state.enabled,
    intervalHours: state.intervalHours,
    installedVersion: state.installedVersion,
    latestVersion: state.latestVersion,
    lastCheckedAt: state.lastCheckedAt,
    nextCheckAt: due.nextCheckAt,
    checkDue: due.due && !deferral.defer,
    status: deferral.defer ? 'deferred_to_flashmob' : state.lastCheckStatus,
    deferredToFlashmob: deferral.defer,
    deferralReason: deferral.reason,
    lastUpdatedAt: state.lastUpdatedAt,
    lastUpdatedFrom: state.lastUpdatedFrom,
    lastError: state.lastError,
    harness: harnessInfo.harness,
    isCliHarness: harnessInfo.isCliHarness,
    enclaveBlocked: isEnclaveOrNoNetwork(env),
  };
}

module.exports = {
  PERSONA_ID,
  AUTO_UPDATE_SCHEMA_VERSION,
  DEFAULT_INTERVAL_HOURS,
  MIN_INTERVAL_HOURS,
  MAX_INTERVAL_HOURS,
  LOCK_STALE_MS,
  MAX_GITHUB_RESPONSE_BYTES,
  DEFAULT_HTTP_TIMEOUT_MS,
  MAX_AUTO_UPDATE_CLI_BYTES,
  ALLOWED_RELEASE_HOSTS,
  CLI_HARNESS_IDS,
  VALID_HARNESS_IDS,
  HARDENED_GIT_FLAGS,
  REPO_SLUG,
  REPO_GIT_URL,
  GITHUB_LATEST_RELEASE_URL,
  scrubChildEnv,
  readInstalledVersion,
  normalizeSemver,
  compareSemver,
  parseIntervalHours,
  parseEnvBool,
  isEnclaveOrNoNetwork,
  detectRuntimeHarness,
  isRunningInCliHarness,
  resolveAutoUpdatePaths,
  shouldDeferToFlashmob,
  defaultAutoUpdateState,
  readAutoUpdateState,
  writeAutoUpdateState,
  updateAutoUpdateConfig,
  isUpdateCheckDue,
  tryAcquireUpdateLock,
  fetchJsonHttps,
  fetchLatestVersionViaGitTags,
  fetchLatestReleaseVersion,
  verifyClonedManifestVersions,
  applyTinfoilUpdate,
  checkAndMaybeAutoUpdate,
  maybeSpawnBackgroundUpdateCheck,
  getAutoUpdateStatusSummary,
};
