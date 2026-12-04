'use strict';
// SubagentStart hook for TinFoil (hooks/subagent-start.js).
// Injects TinFoil ruleset only when targeting tinfoil (or solo/eager mode); skips utility & sibling subagents.

const _act = require('./activation');
const {
  readInput,
  defaultLevel,
  defaultAlterEgo,
  stateDir,
  emitContext,
  rules,
  detectCrewEnsemble,
  formatEnsembleRules,
  decideSubagentInjection,
} = require('./lib');
const { formatPeerContext } = require('./peer-bridge');

function buildSubagentContext(input = {}, env = process.env) {
  const safeInput = input || {};
  const safeEnv = env || process.env;
  if (safeEnv.TINFOIL_SUBAGENTS === '0') return '';

  const sid = safeInput.session_id || safeInput.sessionId || '';
  const cwd = safeInput.cwd || process.cwd();
  const ensembleInfo = detectCrewEnsemble('tinfoil', cwd, safeEnv);

  if (_act.isSubagentUtilityOrSibling('tinfoil', safeInput, ensembleInfo)) return '';
  const selfSub = _act.isSubagentTargetingSelf('tinfoil', safeInput);
  const actRes = _act.resolveActivation('tinfoil', sid, safeEnv, {
    personaStateDir: stateDir(safeEnv),
    defaultLevelFn: defaultLevel,
  });
  if (actRes.mode === 'off') return '';
  if (!selfSub && !actRes.active) return '';

  const mode = decideSubagentInjection('tinfoil', safeInput, ensembleInfo, safeEnv);
  if (!selfSub && mode === 'skip') return '';

  const level = actRes.active ? actRes.level : (defaultLevel(safeEnv) !== 'off' ? defaultLevel(safeEnv) : 'full');
  const persona = _act.resolveSessionPersona('tinfoil', sid, safeEnv, defaultAlterEgo);
  let text = formatEnsembleRules(rules(level, persona), ensembleInfo);
  try {
    const peerCtx = formatPeerContext(cwd);
    if (peerCtx) text += '\n\n' + peerCtx;
  } catch { /* best-effort */ }

  return text;
}

module.exports = {
  buildSubagentContext,
};

if (require.main === module) {
  (async () => {
    const input = await readInput();
    const text = buildSubagentContext(input, process.env);
    if (text) emitContext('SubagentStart', text);
  })().finally(() => setTimeout(() => process.exit(0), 0));
}
