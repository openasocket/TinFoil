'use strict';
// Standalone Standby, explicit enable, whole-Crew toggle, and one-shot activation coordinator (hooks/activation.js).
// Uses Crew's canonical consolidated session-state file `<sessionStateDir>/<sha256(sid)>.json`:
//   { crewEnabled, crewLevel, personas: { [id]: { enabled, level, persona, hydrated } }, oneshot: { persona, level } }
// so Crew's crew-hook-dispatcher.js and TinFoil's hooks stay 100% interoperable.

const os = require('os');
const path = require('path');
const { createHash } = require('crypto');
const { isPlainObject, readRegularFileBounded, writeAtomicNoFollow } = require('../lib/fs-safe');

const VALID_LEVELS = new Set(['lite', 'full', 'paranoid']);
const MAX_STATE_BYTES = 64 * 1024;

const TINFOIL_RELEVANCE_RE = /\b(tinfoil|paranoid\s+pet(?:e|ra)|sarif|sast|dast|semgrep|codeql|trivy|gitleaks|nuclei|owasp\s+zap|burp\s+suite|schemathesis|dalfox|sqlmap|ffuf|stride|threat\s+model|cvss|cwe-\d+|dast\s+attestation|appsec\s+audit|security\s+report)\b/i;

const UTILITY_SUBAGENTS = new Set([
  'explore',
  'plan',
  'claude-code-guide',
  'statusline-setup',
  'research',
  'image-generator',
  'compaction',
  'summarizer',
]);

function normalizeLevelValue(value) {
  const v = String(value || '').trim().toLowerCase();
  if (v === 'ultra') return 'paranoid';
  if (v === 'off' || VALID_LEVELS.has(v)) return v;
  return null;
}

function validActiveLevel(value, fallback = 'full') {
  const v = normalizeLevelValue(value);
  return v && VALID_LEVELS.has(v) ? v : fallback;
}

function isTruthyEnv(value) {
  const v = String(value || '').trim().toLowerCase();
  return v === '1' || v === 'true' || v === 'yes' || v === 'on';
}

function sessionHash(sessionId) {
  return createHash('sha256').update(String(sessionId || 'default')).digest('hex').slice(0, 32);
}

function crewSessionStateDir(env = process.env) {
  const safe = env || process.env;
  if (safe.CREW_SESSION_STATE_DIR && String(safe.CREW_SESSION_STATE_DIR).trim()) {
    return String(safe.CREW_SESSION_STATE_DIR).trim();
  }
  if (safe.CREW_CONFIG_DIR && String(safe.CREW_CONFIG_DIR).trim()) {
    return path.join(String(safe.CREW_CONFIG_DIR).trim(), 'session-state');
  }
  const envHome = safe.HOME || safe.USERPROFILE;
  if (envHome && path.resolve(envHome) !== path.resolve(os.homedir())) {
    return path.join(envHome, '.config', 'crew', 'session-state');
  }
  const uid = typeof process.getuid === 'function' ? process.getuid() : 'u';
  return path.join(os.tmpdir(), `crew-sessions-${uid}`);
}

function unifiedSessionStatePath(sessionId, env = process.env) {
  if (!sessionId) return null;
  return path.join(crewSessionStateDir(env), `${sessionHash(sessionId)}.json`);
}

function readJsonSafe(filePath) {
  if (!filePath) return null;
  try {
    const raw = readRegularFileBounded(filePath, MAX_STATE_BYTES, 'activation state');
    const parsed = JSON.parse(raw);
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function atomicWriteJson(filePath, data) {
  try {
    writeAtomicNoFollow(filePath, JSON.stringify(data), 'activation state', 0o600);
    return true;
  } catch {
    return false;
  }
}

function readUnifiedSessionState(sessionId, env = process.env) {
  const base = readJsonSafe(unifiedSessionStatePath(sessionId, env));
  if (base) return base;
  return { crewEnabled: false, personas: {}, oneshot: null };
}

function writeUnifiedSessionState(sessionId, updater, env = process.env) {
  const file = unifiedSessionStatePath(sessionId, env);
  if (!file) return null;
  const cur = readUnifiedSessionState(sessionId, env);
  const next = updater({
    crewEnabled: Boolean(cur.crewEnabled),
    crewLevel: cur.crewLevel || 'full',
    personas: isPlainObject(cur.personas) ? { ...cur.personas } : {},
    oneshot: isPlainObject(cur.oneshot) ? { ...cur.oneshot } : null,
  });
  next.updatedAt = Date.now();
  atomicWriteJson(file, next);
  return next;
}

function readCrewSessionState(sessionId, env = process.env) {
  const st = readUnifiedSessionState(sessionId, env);
  return { enabled: Boolean(st.crewEnabled), level: st.crewLevel || 'full' };
}

function writeCrewSessionState(sessionId, patch, env = process.env) {
  return writeUnifiedSessionState(sessionId, (st) => {
    if (patch && typeof patch.enabled === 'boolean') st.crewEnabled = patch.enabled;
    if (patch && patch.level) st.crewLevel = normalizeLevelValue(patch.level) || st.crewLevel || 'full';
    return st;
  }, env);
}

function readPersonaSessionState(personaId, sessionId, env = process.env) {
  const id = String(personaId || 'tinfoil').trim().toLowerCase();
  const st = readUnifiedSessionState(sessionId, env);
  const entry = isPlainObject(st.personas) && isPlainObject(st.personas[id]) ? st.personas[id] : {};
  const isOneShot = Boolean(st.oneshot && st.oneshot.persona === id);
  return {
    ...entry,
    oneShot: isOneShot,
    oneShotLevel: isOneShot ? (st.oneshot.level || 'full') : null,
  };
}

function writePersonaSessionState(personaId, sessionId, patch, env = process.env) {
  const id = String(personaId || 'tinfoil').trim().toLowerCase();
  return writeUnifiedSessionState(sessionId, (st) => {
    const prev = isPlainObject(st.personas[id]) ? { ...st.personas[id] } : {};
    const nextEntry = { ...prev };
    if (patch && typeof patch.enabled === 'boolean') nextEntry.enabled = patch.enabled;
    if (patch && patch.level) nextEntry.level = normalizeLevelValue(patch.level) || prev.level || 'full';
    if (patch && patch.persona) nextEntry.persona = String(patch.persona).trim().toLowerCase();
    if (patch && typeof patch.hydrated === 'boolean') nextEntry.hydrated = patch.hydrated;
    st.personas[id] = nextEntry;

    if (patch && patch.oneShot === true) {
      st.oneshot = { persona: id, level: validActiveLevel(patch.oneShotLevel, 'full') };
    } else if (patch && patch.oneShot === false && st.oneshot && st.oneshot.persona === id) {
      st.oneshot = null;
    }
    return st;
  }, env);
}

function clearPersonaOneShot(personaId, sessionId, env = process.env) {
  const id = String(personaId || 'tinfoil').trim().toLowerCase();
  const st = readUnifiedSessionState(sessionId, env);
  if (!st.oneshot || st.oneshot.persona !== id) return;
  writeUnifiedSessionState(sessionId, (cur) => {
    if (cur.oneshot && cur.oneshot.persona === id) cur.oneshot = null;
    return cur;
  }, env);
}

function markHydrated(personaId, sessionId, _personaStateDir = null, env = process.env) {
  writePersonaSessionState(personaId, sessionId, { hydrated: true }, env);
}

function resolveSessionPersona(personaId, sessionId, env = process.env, fallbackFn = null) {
  const entry = readPersonaSessionState(personaId, sessionId, env);
  if (entry && (entry.persona === 'petra' || entry.persona === 'pete')) {
    return entry.persona;
  }
  return typeof fallbackFn === 'function' ? fallbackFn(env) : 'pete';
}

function resolveActivation(personaId, sessionId, env = process.env, opts = {}) {
  const safe = env || process.env;
  const id = String(personaId || 'tinfoil').trim().toLowerCase();
  const envPrefix = id.toUpperCase();
  const explicitEnvLevel = normalizeLevelValue(safe[`${envPrefix}_LEVEL`]);
  const activeEnvLevel = explicitEnvLevel && VALID_LEVELS.has(explicitEnvLevel) ? explicitEnvLevel : null;
  let fallbackLevel = 'full';
  if (typeof opts.defaultLevelFn === 'function') {
    const dl = normalizeLevelValue(opts.defaultLevelFn(safe));
    if (dl && dl !== 'off') fallbackLevel = dl;
  }

  const personaState = readPersonaSessionState(id, sessionId, safe);
  const crewState = readCrewSessionState(sessionId, safe);
  const crewEnabled = Boolean(crewState && crewState.enabled === true);

  // 1. One-shot turn-scoped activation
  if (personaState && personaState.oneShot === true) {
    return {
      active: true,
      mode: 'one-shot',
      level: validActiveLevel(personaState.oneShotLevel, fallbackLevel),
      hydrated: Boolean(personaState.hydrated),
      persona: personaState.persona || null,
    };
  }

  // 2. Explicit session persona enable/disable
  if (personaState && personaState.enabled === false) {
    return { active: false, mode: 'off', level: 'off', hydrated: false, persona: personaState.persona || null };
  }
  if (personaState && personaState.enabled === true) {
    return {
      active: true,
      mode: 'persona',
      level: validActiveLevel(personaState.level, fallbackLevel),
      hydrated: Boolean(personaState.hydrated),
      persona: personaState.persona || null,
    };
  }

  // 3. Explicit Crew-wide session enable
  if (crewEnabled) {
    return {
      active: true,
      mode: 'crew',
      level: validActiveLevel(crewState.level, fallbackLevel),
      hydrated: Boolean(personaState && personaState.hydrated),
      persona: personaState.persona || null,
    };
  }

  // 4. Explicit env / Crew Studio orchestrated opt-in
  const activeTarget = String(safe.CREW_ACTIVE_PERSONA || safe.CREW_SOLO_PERSONA || '').trim().toLowerCase();
  if (activeTarget) {
    if (activeTarget === id) {
      return { active: true, mode: 'orchestrated', level: activeEnvLevel || fallbackLevel, hydrated: false, persona: personaState.persona || null };
    }
    return { active: false, mode: 'standby', level: 'off', hydrated: false, persona: personaState.persona || null };
  }
  if (isTruthyEnv(safe.CREW_EAGER_LOAD)) {
    return { active: true, mode: 'env', level: activeEnvLevel || fallbackLevel, hydrated: false, persona: personaState.persona || null };
  }
  if (isTruthyEnv(safe.CREW_ENABLED)) {
    return { active: true, mode: 'crew', level: activeEnvLevel || fallbackLevel, hydrated: false, persona: personaState.persona || null };
  }
  if (activeEnvLevel) {
    return { active: true, mode: 'env', level: activeEnvLevel, hydrated: false, persona: personaState.persona || null };
  }
  if (isTruthyEnv(safe[`${envPrefix}_AUTO_ACTIVATE`])) {
    return { active: true, mode: 'env', level: fallbackLevel, hydrated: false, persona: personaState.persona || null };
  }

  // 5. Default: Standalone Standby (0 bytes, 0 guard interference)
  return { active: false, mode: 'standby', level: 'off', hydrated: false, persona: personaState.persona || null };
}

function isPromptRelevantToTinfoil(promptText) {
  return TINFOIL_RELEVANCE_RE.test(String(promptText || ''));
}

function extractAgentType(input) {
  if (!input || typeof input !== 'object') return '';
  return String(
    input.agent_type ||
    input.subagent_type ||
    input.agent_name ||
    input.agent ||
    input.agentType ||
    input.subagentType ||
    input.agentName ||
    ''
  ).trim().toLowerCase();
}

function matchesPersonaAgentType(personaId, rawType) {
  const id = String(personaId || 'tinfoil').trim().toLowerCase();
  const type = String(rawType || '').trim().toLowerCase();
  if (!id || !type) return false;
  if (
    type === id ||
    type.startsWith(`${id}-`) ||
    type.endsWith(`-${id}`) ||
    type.startsWith(`${id}:`) ||
    type.endsWith(`:${id}`)
  ) {
    return true;
  }
  const colonIdx = type.lastIndexOf(':');
  if (colonIdx !== -1) {
    const local = type.slice(colonIdx + 1);
    if (local === id || local.startsWith(`${id}-`) || local.endsWith(`-${id}`)) {
      return true;
    }
  }
  return false;
}

function isSubagentTargetingSelf(personaId, input) {
  const id = String(personaId || 'tinfoil').trim().toLowerCase();
  const type = extractAgentType(input);
  return matchesPersonaAgentType(id, type);
}

function isSubagentUtilityOrSibling(personaId, input, ensembleInfo) {
  const id = String(personaId || 'tinfoil').trim().toLowerCase();
  const type = extractAgentType(input);
  if (!type) return false;
  const colonIdx = type.lastIndexOf(':');
  const local = colonIdx !== -1 ? type.slice(colonIdx + 1) : type;
  if (UTILITY_SUBAGENTS.has(type) || UTILITY_SUBAGENTS.has(local)) return true;
  if (matchesPersonaAgentType(id, type)) return false;
  const peers = (ensembleInfo && ensembleInfo.installedPeers) || [];
  for (const p of peers) {
    const pid = typeof p === 'string' ? p : (p && p.id);
    if (pid && pid !== id && matchesPersonaAgentType(pid, type)) return true;
  }
  return false;
}

function formatCrewRosterBanner(ensembleInfo, level = 'full') {
  const descriptors = (ensembleInfo && ensembleInfo.peerDescriptors) || [];
  const names = descriptors.length > 0
    ? descriptors.map((p) => `${p.handle || p.id}(/${p.id})`).join(', ')
    : ((ensembleInfo && ensembleInfo.installedPeers) || ['tinfoil']).map((id) => `/${id}`).join(', ');
  return `Crew active [level=${level}]: ${names}. Personas hydrate lazily on domain match.`;
}

module.exports = {
  VALID_LEVELS,
  TINFOIL_RELEVANCE_RE,
  normalizeLevelValue,
  crewSessionStateDir,
  unifiedSessionStatePath,
  readUnifiedSessionState,
  readCrewSessionState,
  writeCrewSessionState,
  readPersonaSessionState,
  writePersonaSessionState,
  clearPersonaOneShot,
  markHydrated,
  resolveSessionPersona,
  resolveActivation,
  isPromptRelevantToTinfoil,
  extractAgentType,
  matchesPersonaAgentType,
  isSubagentTargetingSelf,
  isSubagentUtilityOrSibling,
  formatCrewRosterBanner,
};
