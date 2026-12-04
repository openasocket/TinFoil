'use strict';
// Shared TinFoil hook primitives: levels, alter-ego (pete/petra), per-session state,
// guard block counters, token estimation, and fail-closed-capable hook stdin/stdout I/O.

const os = require('os');
const path = require('path');
const { createHash } = require('crypto');
const { isPlainObject, readRegularFileBounded, writeAtomicNoFollow } = require('../lib/fs-safe');
const ensemble = require('./ensemble');

const LEVELS = ['lite', 'full', 'paranoid'];
const DEFAULT_LEVEL = 'full';
const ALTER_EGOS = Object.freeze({ pete: 'Paranoid Pete', petra: 'Paranoid Petra' });
const MAX_STATE_BYTES = 1024 * 1024;
const MAX_INPUT = 4 * 1024 * 1024;

function normalizeLevel(value) {
  const v = String(value || '').trim().toLowerCase();
  if (v === 'ultra') return 'paranoid';
  return v === 'off' || LEVELS.includes(v) ? v : null;
}

function normalizeAlterEgo(value) {
  const v = String(value || '').trim().toLowerCase();
  if (v === 'petra' || v === 'paranoid petra') return 'petra';
  if (v === 'pete' || v === 'peter' || v === 'paranoid pete') return 'pete';
  return null;
}

function configBase(env = process.env) {
  const safeEnv = env || process.env;
  return safeEnv.XDG_CONFIG_HOME || path.join(ensemble.getHomeDir(safeEnv), '.config');
}

function stateDir(env = process.env) {
  const safeEnv = env || process.env;
  const uid = typeof process.getuid === 'function' ? process.getuid() : 'u';
  return safeEnv.TINFOIL_STATE_DIR || path.join(os.tmpdir(), `tinfoil-${uid}`);
}

function statePath(sessionId, env = process.env) {
  if (!sessionId) return null;
  const key = createHash('sha256').update(String(sessionId)).digest('hex').slice(0, 32);
  return path.join(stateDir(env), key);
}

function defaultLevel(env = process.env) {
  const fromEnv = normalizeLevel((env || process.env).TINFOIL_LEVEL);
  if (fromEnv) return fromEnv;
  try {
    const raw = readRegularFileBounded(
      path.join(configBase(env), 'tinfoil', 'config.json'),
      MAX_STATE_BYTES,
      'TinFoil config'
    );
    const cfg = JSON.parse(raw);
    return isPlainObject(cfg) ? (normalizeLevel(cfg.defaultLevel) || DEFAULT_LEVEL) : DEFAULT_LEVEL;
  } catch {
    return DEFAULT_LEVEL;
  }
}

function defaultAlterEgo(env = process.env) {
  const fromEnv = normalizeAlterEgo((env || process.env).TINFOIL_PERSONA);
  if (fromEnv) return fromEnv;
  try {
    const raw = readRegularFileBounded(
      path.join(configBase(env), 'tinfoil', 'config.json'),
      MAX_STATE_BYTES,
      'TinFoil config'
    );
    const cfg = JSON.parse(raw);
    return isPlainObject(cfg) ? (normalizeAlterEgo(cfg.persona) || 'pete') : 'pete';
  } catch {
    return 'pete';
  }
}

function readLevel(sessionId, env = process.env) {
  const file = statePath(sessionId, env);
  if (file) {
    try {
      const v = normalizeLevel(readRegularFileBounded(file, MAX_STATE_BYTES, 'session level'));
      if (v) return v;
    } catch { /* none */ }
  }
  return defaultLevel(env);
}

function writeLevel(sessionId, level, env = process.env) {
  const file = statePath(sessionId, env);
  if (file) writeAtomicNoFollow(file, level, 'TinFoil session level', 0o600);
}

function guardStatsPath(env = process.env) {
  return path.join(stateDir(env), 'guard-stats.json');
}

function recordGuardBlock(sessionId, kind, _cwd = process.cwd(), env = process.env) {
  try {
    const file = guardStatsPath(env);
    let data = { total: 0, byKind: {}, sessions: {} };
    try {
      const parsed = JSON.parse(readRegularFileBounded(file, MAX_STATE_BYTES, 'guard stats'));
      if (isPlainObject(parsed)) {
        data = {
          total: Number(parsed.total) || 0,
          byKind: isPlainObject(parsed.byKind) ? parsed.byKind : {},
          sessions: isPlainObject(parsed.sessions) ? parsed.sessions : {},
        };
      }
    } catch { /* fresh */ }
    data.total += 1;
    data.byKind[kind] = (Number(data.byKind[kind]) || 0) + 1;
    const sid = String(sessionId || 'default');
    data.sessions[sid] = (Number(data.sessions[sid]) || 0) + 1;
    writeAtomicNoFollow(file, JSON.stringify(data), 'TinFoil guard stats', 0o600);
  } catch { /* best-effort */ }
}

function readGuardStats(env = process.env) {
  try {
    const parsed = JSON.parse(readRegularFileBounded(guardStatsPath(env), MAX_STATE_BYTES, 'guard stats'));
    if (isPlainObject(parsed)) {
      return {
        total: Number(parsed.total) || 0,
        byKind: isPlainObject(parsed.byKind) ? parsed.byKind : {},
        sessions: isPlainObject(parsed.sessions) ? parsed.sessions : {},
      };
    }
  } catch { /* none */ }
  return { total: 0, byKind: {}, sessions: {} };
}

function estimateTokens(text) {
  return Math.ceil(Buffer.byteLength(String(text || ''), 'utf8') / 4);
}

function readInput(timeoutMs = 1000, opts = {}) {
  const failClosed = Boolean(opts && opts.failClosed);
  return new Promise((resolve) => {
    let raw = '';
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      const cleaned = raw.replace(/^\uFEFF/, '');
      if (!cleaned.trim()) {
        resolve(failClosed ? { _parseError: 'empty or timed-out PreToolUse stdin' } : {});
        return;
      }
      try {
        const parsed = JSON.parse(cleaned);
        if (isPlainObject(parsed)) {
          resolve(parsed);
        } else {
          resolve(failClosed ? { _parseError: 'non-object PreToolUse payload' } : {});
        }
      } catch (err) {
        resolve(failClosed ? { _parseError: `malformed PreToolUse JSON: ${err.message}` } : {});
      }
    };
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (c) => {
      if (raw.length < MAX_INPUT) raw += c.slice(0, MAX_INPUT - raw.length);
      if (raw.length >= MAX_INPUT) finish();
    });
    process.stdin.on('end', finish);
    process.stdin.on('error', finish);
    setTimeout(finish, timeoutMs).unref();
  });
}

function emitContext(event, text) {
  if (!text) return;
  process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: event, additionalContext: text } }));
}

function emitDeny(reason) {
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason },
  }));
}

const SKILL_PATH = path.join(__dirname, '..', 'skills', 'tinfoil', 'SKILL.md');

function rules(level = DEFAULT_LEVEL, persona = 'pete') {
  const personaName = ALTER_EGOS[persona] || ALTER_EGOS.pete;
  let body;
  try {
    body = readRegularFileBounded(SKILL_PATH, MAX_STATE_BYTES, 'skills/tinfoil/SKILL.md', path.join(__dirname, '..'))
      .replace(/^---[\s\S]*?---\s*/, '');
  } catch {
    body = 'TinFoil (Paranoid Pete / Paranoid Petra): Formal AppSec, scoped DAST attestation, universal SAST/DAST verification, and auditable SARIF/STRIDE/HTML/PDF reports. Read-only on application source code.';
  }
  return `TINFOIL MODE ACTIVE (${personaName}), level: ${level}. Switch via /tinfoil [lite|full|paranoid|off|pete|petra].\n\n${body.trim()}`;
}

module.exports = {
  LEVELS,
  DEFAULT_LEVEL,
  ALTER_EGOS,
  normalizeLevel,
  normalizeAlterEgo,
  configBase,
  stateDir,
  statePath,
  defaultLevel,
  defaultAlterEgo,
  readLevel,
  writeLevel,
  recordGuardBlock,
  readGuardStats,
  estimateTokens,
  readInput,
  emitContext,
  emitDeny,
  rules,
  ...ensemble,
};
