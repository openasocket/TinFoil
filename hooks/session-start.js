'use strict';
// SessionStart hook for TinFoil (hooks/session-start.js).
// Respects Standalone Standby (0 bytes when dormant), Crew Ensemble deferral,
// session alter-ego persistence, and hard token budget (<= 1,100 tokens solo empty).

const _act = require('./activation');
const {
  readInput,
  readLevel,
  writeLevel,
  defaultLevel,
  defaultAlterEgo,
  stateDir,
  emitContext,
  rules,
  detectCrewEnsemble,
  formatEnsembleRules,
  shouldDeferSessionStart,
  formatEnsembleRosterIndex,
  markPersonaHydrated,
} = require('./lib');
const { formatPeerContext } = require('./peer-bridge');
const { maybeSpawnBackgroundUpdateCheck } = require('../lib/auto-update');

function buildFullTinfoilContext(input = {}, env = process.env, ensembleInfoOverride = null, levelOverride = null) {
  const safeInput = input || {};
  const safeEnv = env || process.env;
  const sessionId = safeInput.session_id || safeInput.sessionId || '';
  let level = levelOverride;
  if (!level) {
    const act = _act.resolveActivation('tinfoil', sessionId, safeEnv, {
      personaStateDir: stateDir(safeEnv),
      defaultLevelFn: defaultLevel,
    });
    if (act.mode === 'off') return '';
    level = act.active ? act.level : readLevel(sessionId, safeEnv);
  }
  if (!level || level === 'off') return '';

  const cwd = safeInput.cwd || process.cwd();
  const persona = _act.resolveSessionPersona('tinfoil', sessionId, safeEnv, defaultAlterEgo);
  const ensembleInfo = ensembleInfoOverride || detectCrewEnsemble('tinfoil', cwd, safeEnv);
  let text = formatEnsembleRules(rules(level, persona), ensembleInfo);

  try {
    const peerCtx = formatPeerContext(cwd);
    if (peerCtx) text += '\n\n' + peerCtx;
  } catch { /* best-effort */ }

  return text;
}

function handleSessionStart(input = {}, env = process.env, options = {}) {
  const safeInput = input || {};
  const safeEnv = env || process.env;
  const sessionId = safeInput.session_id || safeInput.sessionId || '';
  const cwd = safeInput.cwd || process.cwd();

  // Zero-token, <1ms non-blocking solo daily auto-update trigger (emits 0 stdout bytes)
  try {
    const autoUpdateOpts = options && typeof options === 'object' && options.autoUpdate ? options.autoUpdate : {};
    maybeSpawnBackgroundUpdateCheck({
      env: safeEnv,
      harness: safeInput.harness || null,
      ...autoUpdateOpts,
    });
  } catch { /* best-effort */ }

  const act = _act.resolveActivation('tinfoil', sessionId, safeEnv, {
    personaStateDir: stateDir(safeEnv),
    defaultLevelFn: defaultLevel,
  });
  if (!act.active) return '';

  const level = act.level;
  try { writeLevel(sessionId, level, safeEnv); } catch { /* best-effort */ }
  const ensembleInfo = detectCrewEnsemble('tinfoil', cwd, safeEnv);

  if (act.mode === 'crew') {
    if (ensembleInfo.isEnsembleLeader || (ensembleInfo.installedPeers && ensembleInfo.installedPeers.length <= 1)) {
      return _act.formatCrewRosterBanner(ensembleInfo, level) || '';
    }
    return '';
  }

  if (shouldDeferSessionStart(ensembleInfo, safeEnv) && act.mode !== 'orchestrated' && act.mode !== 'persona' && act.mode !== 'env' && act.mode !== 'one-shot') {
    if (ensembleInfo.isEnsembleLeader) {
      return formatEnsembleRosterIndex(ensembleInfo) || '';
    }
    return '';
  }

  const text = buildFullTinfoilContext(safeInput, safeEnv, ensembleInfo, level);
  _act.markHydrated('tinfoil', sessionId, stateDir(safeEnv), safeEnv);
  markPersonaHydrated('tinfoil', sessionId, stateDir(safeEnv));
  return text || '';
}

module.exports = {
  buildFullTinfoilContext,
  buildFullContext: buildFullTinfoilContext,
  handleSessionStart,
};

if (require.main === module) {
  (async () => {
    const input = await readInput();
    const text = handleSessionStart(input, process.env);
    if (text) emitContext('SessionStart', text);
  })().finally(() => setTimeout(() => process.exit(0), 0));
}
