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

function buildFullTinfoilContext(input = {}, env = process.env, ensembleInfoOverride = null, levelOverride = null) {
  const safeInput = input || {};
  const safeEnv = env || process.env;
  const sessionId = safeInput.session_id || safeInput.sessionId || '';
  const level = levelOverride || readLevel(sessionId, safeEnv);
  if (level === 'off') return '';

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

module.exports = {
  buildFullTinfoilContext,
  buildFullContext: buildFullTinfoilContext,
};

if (require.main === module) {
  (async () => {
    const input = await readInput();
    const sessionId = input.session_id || input.sessionId || '';
    const cwd = input.cwd || process.cwd();
    const act = _act.resolveActivation('tinfoil', sessionId, process.env, {
      personaStateDir: stateDir(process.env),
      defaultLevelFn: defaultLevel,
    });
    if (!act.active) return;

    const level = act.level;
    try { writeLevel(sessionId, level, process.env); } catch { /* best-effort */ }
    const ensembleInfo = detectCrewEnsemble('tinfoil', cwd, process.env);

    if (act.mode === 'crew') {
      if (ensembleInfo.isEnsembleLeader || (ensembleInfo.installedPeers && ensembleInfo.installedPeers.length <= 1)) {
        const roster = _act.formatCrewRosterBanner(ensembleInfo, level);
        if (roster) emitContext('SessionStart', roster);
      }
      return;
    }

    if (shouldDeferSessionStart(ensembleInfo, process.env) && act.mode !== 'orchestrated' && act.mode !== 'persona' && act.mode !== 'env') {
      if (ensembleInfo.isEnsembleLeader) {
        const roster = formatEnsembleRosterIndex(ensembleInfo);
        if (roster) emitContext('SessionStart', roster);
      }
      return;
    }

    const text = buildFullTinfoilContext(input, process.env, ensembleInfo, level);
    _act.markHydrated('tinfoil', sessionId, stateDir(process.env), process.env);
    markPersonaHydrated('tinfoil', sessionId, stateDir(process.env));
    if (text) emitContext('SessionStart', text);
  })().finally(() => setTimeout(() => process.exit(0), 0));
}
