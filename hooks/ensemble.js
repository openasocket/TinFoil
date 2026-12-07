'use strict';
// Dynamic Self-Describing Persona Discovery & Multi-Peer Ensemble Coexistence (hooks/ensemble.js).
// Mirrors Crew/scripts/crew-ensemble.js & crates/crew-core/src/registry_discovery.rs:
//   - Scans $CREW_CONFIG_DIR/registry/personas/*.json (symlink-rejected, bounded 32 KiB, max 128)
//   - Scans installed harness dirs (.claude, .codex, .copilot, .grok, .gemini, .pi, .opencode, .cursor)
//   - Scans workspace .<peer>.json stores
//   - Falls back to 13-persona official catalog when registry dir is absent
//   - Enforces anti-hijack clamping (>= 200), duplicate-key / unknown-key / proto-key / official wire-tag checks,
//     and deterministic ASCII sorting by (pipelinePriority ASC, id ASC).

const fs = require('fs');
const path = require('path');
const {
  assertNoAncestorSymlinks,
  getHomeDir,
  isPlainObject,
  readRegularFileBounded,
  resolveCrewConfigDir,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const { checkCrewStoreJson, containsUuid, redactEvidence } = require('../lib/censor');

const OFFICIAL_CORE_PRIORITIES = Object.freeze({
  headhoncho: 10,
  rainmaker: 20,
  propellerhead: 30,
  neckbeard: 40,
  hipster: 50,
  edgelord: 60,
  infrasmith: 70,
  storyteller: 80,
  cloutchaser: 90,
  userchamp: 100,
  redline: 110,
  measureup: 120,
  dealmaker: 130,
});

const OFFICIAL_WIRE_TAGS = Object.freeze({
  headhoncho: 'HEADHONCHO-DIRECTIVE',
  rainmaker: 'RAINMAKER-SCOPE',
  propellerhead: 'PROPELLERHEAD-SPEC',
  neckbeard: 'NECKBEARD-DONE',
  hipster: 'HIPSTER-GLASS',
  edgelord: 'EDGELORD-BREACH',
  infrasmith: 'INFRASMITH-DEPLOY',
  storyteller: 'STORYTELLER-COPY',
  cloutchaser: 'CLOUTCHASER-GROWTH',
  userchamp: 'USERCHAMP-TRIAGE',
  redline: 'REDLINE-REVIEW',
  measureup: 'MEASUREUP-METRIC',
  dealmaker: 'DEALMAKER-DEAL',
});

const CREW_PIPELINE_ORDER = Object.freeze(Object.keys(OFFICIAL_CORE_PRIORITIES));
const CREW_STORE_FILES = Object.freeze(
  CREW_PIPELINE_ORDER.reduce((acc, id) => {
    acc[id] = `.${id}.json`;
    return acc;
  }, {})
);

const PERSONA_ID_RE = /^[a-z][a-z0-9-]{1,47}$/;
const WINDOWS_RESERVED_DEVICE_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])$/i;
const RESERVED_PERSONA_IDS = new Set([
  'crew', 'crew-policy', 'ai-audit', 'rainmaker-inbox', 'universe-links',
  'maestro', 'all', 'coordinator', 'constructor', 'prototype', '__proto__', 'tostring', 'valueof',
]);
const RESERVED_SYSTEM_WIRE_TAGS = new Set(['CREW-PUSHBACK', 'CREW-SYNC', 'DYNAMIC-PERSONA']);
const ALLOWED_DESCRIPTOR_KEYS = new Set([
  'schemaVersion', 'id', 'handle', 'version', 'kind', 'squad', 'pipelinePriority',
  'storeFile', 'wireEnvelope', 'alterEgos', 'themePosture', 'gates', 'pushbackDomain',
  'skills', 'memoryNamespace', 'enclaveAware', 'installerScript', 'installerTargets', 'tooling',
]);
const ALLOWED_ALTER_EGO_KEYS = new Set(['id', 'name']);
const ALLOWED_TOOLING_KEYS = new Set(['engine', 'toolInstaller', 'datasets', 'foundryBuiltins']);
const TOOLING_PATH_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;
const TOOLING_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const VALID_KINDS = new Set(['universal', 'domaincraft', 'community']);
const VALID_SQUADS = new Set(['governance', 'build', 'ops', 'growth', 'domaincraft']);
const VALID_THEMES = new Set(['dual-adaptive', 'dark-only', 'multi-theme']);
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const WIRE_ENVELOPE_RE = /^\[([A-Z][A-Z0-9-]{1,40})\]$/;
const MAX_DESCRIPTOR_BYTES = 32768;
const MAX_REGISTRY_FILES = 128;
const NON_CORE_MIN_PRIORITY = 200;

function asciiCompare(a, b) {
  return a < b ? -1 : (a > b ? 1 : 0);
}

function comparePeers(a, b) {
  if (a.pipelinePriority !== b.pipelinePriority) return a.pipelinePriority - b.pipelinePriority;
  return asciiCompare(String(a.id || ''), String(b.id || ''));
}

function getCrewConfigDir(env = process.env) {
  return resolveCrewConfigDir(env);
}

function getPersonasRegistryDir(env = process.env) {
  return path.join(getCrewConfigDir(env), 'registry', 'personas');
}

function getPresenceLogPath(env = process.env) {
  return path.join(getCrewConfigDir(env), 'registry', 'presence.jsonl');
}

function hasDuplicateJsonKeys(raw) {
  // Lightweight stack-based JSON key duplicate detector
  const stack = [];
  let i = 0;
  const len = raw.length;
  const readStr = () => {
    let out = '';
    i += 1; // skip opening "
    while (i < len) {
      const ch = raw[i];
      if (ch === '\\') {
        out += raw.slice(i, i + 2);
        i += 2;
        continue;
      }
      if (ch === '"') {
        i += 1;
        return out;
      }
      out += ch;
      i += 1;
    }
    return out;
  };
  while (i < len) {
    const ch = raw[i];
    if (ch === '{') {
      stack.push({ type: 'obj', keys: new Set(), expectKey: true });
      i += 1;
    } else if (ch === '[') {
      stack.push({ type: 'arr' });
      i += 1;
    } else if (ch === '}' || ch === ']') {
      stack.pop();
      i += 1;
    } else if (ch === ',') {
      const top = stack[stack.length - 1];
      if (top && top.type === 'obj') top.expectKey = true;
      i += 1;
    } else if (ch === '"') {
      const top = stack[stack.length - 1];
      const str = readStr();
      if (top && top.type === 'obj' && top.expectKey) {
        let j = i;
        while (j < len && /\s/.test(raw[j])) j += 1;
        if (raw[j] === ':') {
          if (top.keys.has(str)) return true;
          top.keys.add(str);
          top.expectKey = false;
        }
      }
    } else {
      i += 1;
    }
  }
  return false;
}

function hasForbiddenProtoKeys(obj, depth = 0, seen = new WeakSet(), budget = { count: 0 }) {
  if (depth > 8 || !obj || typeof obj !== 'object' || seen.has(obj) || budget.count >= 5000) return false;
  seen.add(obj);
  budget.count += 1;
  try {
    for (const k of Object.keys(obj)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') return true;
      if (hasForbiddenProtoKeys(obj[k], depth + 1, seen, budget)) return true;
    }
    return false;
  } finally {
    seen.delete(obj);
  }
}

function isSafeRepoRelativePath(value) {
  if (typeof value !== 'string') return false;
  if (value.length === 0 || value.length > 256) return false;
  if (value !== value.trim()) return false;
  if (value.includes('\0') || value.includes('\\') || value.includes('://') || value.includes('..')) return false;
  if (/^[A-Za-z]:/.test(value)) return false;
  if (value.startsWith('/') || value.startsWith('~')) return false;
  const segments = value.split('/');
  for (const seg of segments) {
    if (!seg || seg === '.' || seg === '..' || !TOOLING_PATH_SEGMENT_RE.test(seg)) return false;
  }
  return path.posix.normalize(value) === value;
}

function validateToolingMetadata(tooling) {
  if (!isPlainObject(tooling)) {
    return { valid: false, reason: 'tooling must be a plain object' };
  }
  for (const tk of Object.keys(tooling)) {
    if (!ALLOWED_TOOLING_KEYS.has(tk)) {
      return { valid: false, reason: `unknown tooling field "${tk}" rejected` };
    }
  }
  if (tooling.engine !== undefined && !isSafeRepoRelativePath(tooling.engine)) {
    return { valid: false, reason: 'invalid tooling.engine: must be a repo-relative non-traversal path' };
  }
  if (tooling.toolInstaller !== undefined && !isSafeRepoRelativePath(tooling.toolInstaller)) {
    return { valid: false, reason: 'invalid tooling.toolInstaller: must be a repo-relative non-traversal path' };
  }
  for (const listField of ['datasets', 'foundryBuiltins']) {
    if (tooling[listField] !== undefined) {
      const list = tooling[listField];
      if (!Array.isArray(list) || list.length > 32) {
        return { valid: false, reason: `invalid tooling.${listField}: expected array (max 32 entries)` };
      }
      for (const item of list) {
        if (typeof item !== 'string' || item.includes('..') || !TOOLING_ID_RE.test(item)) {
          return { valid: false, reason: `invalid tooling.${listField} entry` };
        }
      }
    }
  }
  return { valid: true };
}

function validatePersonaDescriptor(rawOrObj, opts = {}) {
  let rawText = '';
  let parsed = rawOrObj;
  if (typeof rawOrObj === 'string') {
    rawText = rawOrObj;
    if (Buffer.byteLength(rawText, 'utf8') > MAX_DESCRIPTOR_BYTES) {
      return { valid: false, reason: `descriptor exceeds ${MAX_DESCRIPTOR_BYTES} bytes` };
    }
    if (rawText.includes('\0')) return { valid: false, reason: 'contains NUL bytes' };
    if (containsUuid(rawText)) return { valid: false, reason: 'static UUID rejected (INV-17)' };
    const censorErr = checkCrewStoreJson(rawText);
    if (censorErr) return { valid: false, reason: `censorship guard rejected descriptor: ${censorErr}` };
    if (hasDuplicateJsonKeys(rawText)) return { valid: false, reason: 'duplicate JSON keys rejected' };
    try {
      parsed = JSON.parse(rawText);
    } catch (err) {
      return { valid: false, reason: `invalid JSON: ${err.message}` };
    }
  } else if (isPlainObject(rawOrObj)) {
    const censorErr = checkCrewStoreJson(rawOrObj);
    if (censorErr) return { valid: false, reason: `censorship guard rejected descriptor: ${censorErr}` };
  } else {
    return { valid: false, reason: 'expected JSON object' };
  }

  if (!isPlainObject(parsed)) return { valid: false, reason: 'root must be a JSON object' };
  if (hasForbiddenProtoKeys(parsed)) return { valid: false, reason: 'forbidden prototype key rejected' };

  for (const k of Object.keys(parsed)) {
    if (!ALLOWED_DESCRIPTOR_KEYS.has(k)) return { valid: false, reason: `unknown field "${k}" rejected` };
    if (opts.fromRegistry && k === 'installerTargets') {
      return { valid: false, reason: 'installerTargets must be stripped from drop-in registry descriptors' };
    }
    if (opts.fromRegistry && k === 'tooling') {
      return { valid: false, reason: 'tooling must be stripped from drop-in registry descriptors' };
    }
  }

  if (parsed.schemaVersion !== 1) return { valid: false, reason: 'schemaVersion must be 1' };

  const id = parsed.id;
  if (
    typeof id !== 'string' ||
    !PERSONA_ID_RE.test(id) ||
    id.endsWith('-') ||
    id.includes('--') ||
    WINDOWS_RESERVED_DEVICE_RE.test(id)
  ) {
    return { valid: false, reason: 'invalid persona id' };
  }
  if (RESERVED_PERSONA_IDS.has(id)) return { valid: false, reason: `reserved persona id "${id}"` };
  if (opts.expectedStem && opts.expectedStem !== id) {
    return { valid: false, reason: `filename stem "${opts.expectedStem}" does not match id "${id}"` };
  }
  if (parsed.storeFile !== `.${id}.json`) return { valid: false, reason: `storeFile must equal ".${id}.json"` };
  if (parsed.memoryNamespace !== `memory/agents/${id}`) {
    return { valid: false, reason: `memoryNamespace must equal "memory/agents/${id}"` };
  }
  if (typeof parsed.handle !== 'string' || parsed.handle.trim().length < 2 || parsed.handle.length > 64) {
    return { valid: false, reason: 'invalid handle' };
  }
  if (typeof parsed.version !== 'string' || !SEMVER_RE.test(parsed.version)) {
    return { valid: false, reason: 'invalid semver version' };
  }
  if (!VALID_KINDS.has(parsed.kind)) return { valid: false, reason: 'invalid kind' };
  if (!VALID_SQUADS.has(parsed.squad)) return { valid: false, reason: 'invalid squad' };
  if (!VALID_THEMES.has(parsed.themePosture)) return { valid: false, reason: 'invalid themePosture' };

  const wireMatch = String(parsed.wireEnvelope || '').match(WIRE_ENVELOPE_RE);
  if (!wireMatch) return { valid: false, reason: 'invalid wireEnvelope' };
  const wireTag = wireMatch[1];
  if (RESERVED_SYSTEM_WIRE_TAGS.has(wireTag)) return { valid: false, reason: `reserved wireEnvelope [${wireTag}]` };
  for (const [officialId, officialTag] of Object.entries(OFFICIAL_WIRE_TAGS)) {
    if (wireTag === officialTag && id !== officialId) {
      return { valid: false, reason: `wireEnvelope [${wireTag}] owned by ${officialId}` };
    }
  }

  if (!Array.isArray(parsed.alterEgos) || parsed.alterEgos.length === 0 || parsed.alterEgos.length > 8) {
    return { valid: false, reason: 'invalid alterEgos' };
  }
  for (const ae of parsed.alterEgos) {
    if (!isPlainObject(ae)) return { valid: false, reason: 'alterEgos entries must be objects' };
    for (const ak of Object.keys(ae)) {
      if (!ALLOWED_ALTER_EGO_KEYS.has(ak)) return { valid: false, reason: `unknown alterEgos field "${ak}"` };
    }
  }
  if (!Array.isArray(parsed.gates) || parsed.gates.length === 0 || parsed.gates.length > 8) {
    return { valid: false, reason: 'invalid gates' };
  }
  if (!Array.isArray(parsed.skills) || parsed.skills.length > 32) {
    return { valid: false, reason: 'invalid skills' };
  }

  if (parsed.tooling !== undefined) {
    const toolingCheck = validateToolingMetadata(parsed.tooling);
    if (!toolingCheck.valid) return toolingCheck;
  }

  let priority = Number(parsed.pipelinePriority);
  if (!Number.isInteger(priority) || priority < 0 || priority > 1000000) {
    return { valid: false, reason: 'invalid pipelinePriority' };
  }
  const officialSlot = OFFICIAL_CORE_PRIORITIES[id];
  if (officialSlot !== undefined) {
    priority = officialSlot;
  } else if (priority < NON_CORE_MIN_PRIORITY) {
    priority = NON_CORE_MIN_PRIORITY;
  }

  return { valid: true, descriptor: { ...parsed, pipelinePriority: priority } };
}

function loadRegisteredPersonas(env = process.env) {
  const dir = getPersonasRegistryDir(env);
  const peers = [];
  if (!fs.existsSync(dir)) return peers;
  try {
    assertNoAncestorSymlinks(dir, 'Crew persona registry directory');
  } catch {
    return peers;
  }
  let entries;
  try {
    entries = fs.readdirSync(dir).filter((f) => f.endsWith('.json')).sort(asciiCompare).slice(0, MAX_REGISTRY_FILES);
  } catch {
    return peers;
  }
  for (const file of entries) {
    const full = path.join(dir, file);
    const stem = file.slice(0, -5);
    try {
      const raw = readRegularFileBounded(full, MAX_DESCRIPTOR_BYTES, `persona descriptor ${file}`, dir);
      const res = validatePersonaDescriptor(raw, { expectedStem: stem, fromRegistry: true });
      if (res.valid) peers.push(res.descriptor);
    } catch { /* ignore invalid or symlinked descriptors */ }
  }
  peers.sort(comparePeers);
  return peers;
}

function scanInstalledHarnessPeers(env = process.env) {
  const home = getHomeDir(env);
  const detectedHarnesses = new Set();
  const discoveredIds = new Set();

  const harnessProbes = [
    { id: 'claude', dir: path.join(env.CLAUDE_CONFIG_DIR || path.join(home, '.claude'), 'plugins', 'marketplaces') },
    { id: 'codex', dir: path.join(env.CODEX_HOME || path.join(home, '.codex'), 'plugins', 'cache') },
    { id: 'grok', dir: path.join(home, '.grok', 'installed-plugins') },
    { id: 'antigravity', dir: path.join(home, '.gemini', 'config', 'plugins') },
    { id: 'gemini', dir: path.join(home, '.gemini', 'extensions') },
    { id: 'pi', dir: path.join(home, '.pi', 'agent', 'extensions') },
    { id: 'opencode', dir: path.join(home, '.config', 'opencode', 'plugins') },
    { id: 'cursor', dir: path.join(env.CURSOR_CONFIG_DIR || path.join(home, '.cursor'), 'plugins') },
  ];

  for (const probe of harnessProbes) {
    try {
      if (!fs.existsSync(probe.dir)) continue;
      detectedHarnesses.add(probe.id);
      const entries = fs.readdirSync(probe.dir);
      for (const name of entries) {
        const clean = name.replace(/(?:-local)?(?:\.(?:m?js|ts))?$/i, '').toLowerCase();
        if (OFFICIAL_CORE_PRIORITIES[clean] !== undefined || clean === 'tinfoil') {
          discoveredIds.add(clean);
        }
      }
    } catch { /* ignore unreadable harness dir */ }
  }

  return { detectedHarnesses: [...detectedHarnesses].sort(asciiCompare), discoveredIds };
}

function scanWorkspaceStores(cwd = process.cwd()) {
  const ids = new Set();
  try {
    const entries = fs.readdirSync(cwd);
    for (const name of entries) {
      const m = name.match(/^\.([a-z][a-z0-9-]{1,47})\.json$/);
      if (m && !RESERVED_PERSONA_IDS.has(m[1])) ids.add(m[1]);
    }
  } catch { /* ignore */ }
  return ids;
}

function getDynamicPeerStoreFiles(selfId = 'tinfoil', env = process.env) {
  const map = { ...CREW_STORE_FILES, tinfoil: '.tinfoil.json' };
  for (const p of loadRegisteredPersonas(env)) {
    if (p.id && p.storeFile) map[p.id] = p.storeFile;
  }
  if (selfId) delete map[selfId];
  return map;
}

function detectCrewEnsemble(selfId = 'tinfoil', cwd = process.cwd(), env = process.env) {
  const registered = loadRegisteredPersonas(env);
  const { detectedHarnesses, discoveredIds } = scanInstalledHarnessPeers(env);
  const workspaceIds = scanWorkspaceStores(cwd);

  const byId = new Map();
  for (const p of registered) byId.set(p.id, p);

  const ensureEntry = (id) => {
    if (byId.has(id)) return;
    byId.set(id, {
      id,
      handle: id === 'tinfoil' ? 'TinFoil' : id,
      pipelinePriority: OFFICIAL_CORE_PRIORITIES[id] ?? NON_CORE_MIN_PRIORITY,
      storeFile: `.${id}.json`,
      wireEnvelope: OFFICIAL_WIRE_TAGS[id] ? `[${OFFICIAL_WIRE_TAGS[id]}]` : `[${id.toUpperCase()}-AUDIT]`,
    });
  };

  ensureEntry(selfId);
  for (const id of discoveredIds) ensureEntry(id);
  for (const id of workspaceIds) ensureEntry(id);

  const peerDescriptors = [...byId.values()].sort(comparePeers);
  const installedPeers = peerDescriptors.map((p) => p.id);
  const leader = peerDescriptors[0] || { id: selfId, pipelinePriority: NON_CORE_MIN_PRIORITY };
  const protectedSiblingStores = Object.values(getDynamicPeerStoreFiles(selfId, env)).sort(asciiCompare);

  return {
    selfId,
    cwd,
    installedPeers,
    peerDescriptors,
    detectedHarnesses,
    protectedSiblingStores,
    leaderId: leader.id,
    isEnsembleLeader: leader.id === selfId,
    isEnsemble: installedPeers.length > 1,
    isMultiPeer: installedPeers.length > 1,
  };
}

function shouldDeferSessionStart(ensembleInfo, env = process.env) {
  if (!ensembleInfo) return false;
  const safeEnv = env || process.env;
  if (safeEnv.CREW_EAGER_LOAD === '1') return false;
  if (String(safeEnv.CREW_SOLO_PERSONA || safeEnv.CREW_ACTIVE_PERSONA || '').toLowerCase() === ensembleInfo.selfId) {
    return false;
  }
  return Boolean(ensembleInfo.isEnsemble);
}

function formatEnsembleRosterIndex(ensembleInfo) {
  const peers = (ensembleInfo && ensembleInfo.peerDescriptors) || [];
  if (peers.length === 0) return '';
  const list = peers.map((p) => `${p.handle || p.id} (/${p.id})`).join(', ');
  return `Crew Ensemble active (${peers.length} personas): ${list}. Hydrate any persona on demand via /<id>.`;
}

function formatEnsembleRules(baseRules, ensembleInfo) {
  if (!ensembleInfo || !ensembleInfo.isEnsemble) return baseRules;
  const rewritten = String(baseRules || '').replace(
    /End every audit reply with/i,
    'When leading a Crew security pass, end your specialist reply with'
  );
  const peerList = (ensembleInfo.installedPeers || []).join(', ');
  const banner = `[Crew Ensemble Active: peers=${peerList} | leader=${ensembleInfo.leaderId} | own=.tinfoil.json | sibling_stores=RO]`;
  return redactEvidence(`${banner}\n\n${rewritten}`).text;
}

function markPersonaHydrated(personaId, sessionId, stateDirPath) {
  if (!sessionId || !stateDirPath) return;
  try {
    const file = path.join(stateDirPath, `.${personaId}-${String(sessionId).replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 32)}.hydrated`);
    writeAtomicNoFollow(file, String(Date.now()), 'hydrated marker', 0o600);
  } catch { /* best-effort */ }
}

function decideSubagentInjection(selfId, input, ensembleInfo, env = process.env) {
  const safeEnv = env || process.env;
  const agentType = String((input && (input.agent_type || input.subagent_type || input.agent_name)) || '').toLowerCase();
  if (agentType.includes(selfId)) return 'full';
  if (safeEnv.CREW_EAGER_LOAD === '1' || !ensembleInfo || !ensembleInfo.isEnsemble) return 'full';
  return 'skip';
}

module.exports = {
  OFFICIAL_CORE_PRIORITIES,
  OFFICIAL_WIRE_TAGS,
  CREW_PIPELINE_ORDER,
  CREW_STORE_FILES,
  getHomeDir,
  getCrewConfigDir,
  getPersonasRegistryDir,
  getPresenceLogPath,
  isSafeRepoRelativePath,
  validateToolingMetadata,
  validatePersonaDescriptor,
  loadRegisteredPersonas,
  getDynamicPeerStoreFiles,
  detectCrewEnsemble,
  shouldDeferSessionStart,
  formatEnsembleRosterIndex,
  formatEnsembleRules,
  markPersonaHydrated,
  decideSubagentInjection,
};
