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

if (require.main === module) {
  (async () => {
    if (process.env.TINFOIL_SUBAGENTS === '0') return;
    const input = await readInput();
    const sid = input.session_id || input.sessionId || '';
    const cwd = input.cwd || process.cwd();
    const ensembleInfo = detectCrewEnsemble('tinfoil', cwd, process.env);

    if (_act.isSubagentUtilityOrSibling('tinfoil', input, ensembleInfo)) return;
    const selfSub = _act.isSubagentTargetingSelf('tinfoil', input);
    const actRes = _act.resolveActivation('tinfoil', sid, process.env, {
      personaStateDir: stateDir(process.env),
      defaultLevelFn: defaultLevel,
    });
    if (!selfSub && !actRes.active) return;

    const mode = decideSubagentInjection('tinfoil', input, ensembleInfo, process.env);
    if (!selfSub && mode === 'skip') return;

    const level = actRes.active ? actRes.level : (defaultLevel(process.env) !== 'off' ? defaultLevel(process.env) : 'full');
    const persona = _act.resolveSessionPersona('tinfoil', sid, process.env, defaultAlterEgo);
    let text = formatEnsembleRules(rules(level, persona), ensembleInfo);
    try {
      const peerCtx = formatPeerContext(cwd);
      if (peerCtx) text += '\n\n' + peerCtx;
    } catch { /* best-effort */ }

    emitContext('SubagentStart', text);
  })().finally(() => setTimeout(() => process.exit(0), 0));
}
