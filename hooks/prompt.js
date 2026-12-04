'use strict';
// UserPromptSubmit slash command router for TinFoil (hooks/prompt.js).
// Supports /, $, @ prefixes for root /tinfoil and all /tinfoil-* sub-skills (including /tinfoil-memory),
// plus persisted alter-ego switching (pete/petra) and /crew on|off.

const _act = require('./activation');
const {
  readInput,
  writeLevel,
  defaultLevel,
  defaultAlterEgo,
  normalizeLevel,
  normalizeAlterEgo,
  stateDir,
  readGuardStats,
  emitContext,
  detectCrewEnsemble,
} = require('./lib');
const { buildFullTinfoilContext } = require('./session-start');
const { formatPeerContext } = require('./peer-bridge');

function parseCommand(rawPrompt) {
  const text = String(rawPrompt || '').trim();
  if (!text) return null;

  // Whole-Crew toggle
  const crewMatch = text.match(/^(?:\/|\$|@)crew(?:\s+(.*))?$/i);
  if (crewMatch) {
    const rest = (crewMatch[1] || '').trim().toLowerCase();
    if (!rest || rest === 'on' || rest === 'enable') return { type: 'crew-on', level: 'full' };
    if (rest === 'off' || rest === 'disable') return { type: 'crew-off' };
    const lvl = normalizeLevel(rest);
    if (lvl) return { type: 'crew-on', level: lvl };
    return null;
  }

  // Sub-skills: /, $, or @ prefix for /tinfoil-{audit,surface,dast,ingest,reverify,report,memory}
  const skillMatch = text.match(/^(?:\/|\$|@)(tinfoil-(?:audit|surface|dast|ingest|reverify|report|memory))(?:\s+([\s\S]*))?$/i);
  if (skillMatch) {
    return { type: 'skill', skill: skillMatch[1].toLowerCase(), args: (skillMatch[2] || '').trim() };
  }

  // Root /tinfoil, $tinfoil, @tinfoil
  const rootMatch = text.match(/^(?:\/|\$|@)tinfoil(?:\s+([\s\S]*))?$/i);
  if (!rootMatch) return null;

  const rest = (rootMatch[1] || '').trim();
  if (!rest) return { type: 'status' };

  const wholeEgo = normalizeAlterEgo(rest);
  if (wholeEgo) return { type: 'alter-ego', persona: wholeEgo };

  const tokens = rest.split(/\s+/);
  const first = tokens[0].toLowerCase();

  if (tokens.length === 1) {
    if (first === 'status') return { type: 'status' };
    if (first === 'on' || first === 'enable') return { type: 'enable', level: 'full' };
    if (first === 'off' || first === 'disable') return { type: 'disable' };
    const lvl = normalizeLevel(first);
    if (lvl) return lvl === 'off' ? { type: 'disable' } : { type: 'enable', level: lvl };
  }

  return { type: 'one-shot', prompt: rest };
}

function handlePromptEvent(input = {}, env = process.env) {
  const sessionId = input.session_id || input.sessionId || '';
  const cwd = input.cwd || process.cwd();
  const promptText = String(input.prompt || input.user_prompt || input.message || '');
  const sDir = stateDir(env);

  const cmd = parseCommand(promptText);
  if (cmd) {
    if (cmd.type === 'crew-on') {
      _act.writeCrewSessionState(sessionId, { enabled: true, level: cmd.level }, env);
      return '';
    }
    if (cmd.type === 'crew-off') {
      _act.writeCrewSessionState(sessionId, { enabled: false }, env);
      return '';
    }
    if (cmd.type === 'disable') {
      _act.writePersonaSessionState('tinfoil', sessionId, { enabled: false, oneShot: false }, env);
      try { writeLevel(sessionId, 'off', env); } catch { /* ignore */ }
      return 'TinFoil returned to Standby mode (read-only fence paused for this session).';
    }
    if (cmd.type === 'enable') {
      _act.writePersonaSessionState('tinfoil', sessionId, { enabled: true, level: cmd.level, oneShot: false }, env);
      try { writeLevel(sessionId, cmd.level, env); } catch { /* ignore */ }
      const ensembleInfo = detectCrewEnsemble('tinfoil', cwd, env);
      return buildFullTinfoilContext(input, env, ensembleInfo, cmd.level);
    }
    if (cmd.type === 'alter-ego') {
      const label = cmd.persona === 'petra' ? 'Paranoid Petra' : 'Paranoid Pete';
      _act.writePersonaSessionState('tinfoil', sessionId, { persona: cmd.persona }, env);
      return `TinFoil alter-ego switched to ${label}.`;
    }
    if (cmd.type === 'status') {
      const act = _act.resolveActivation('tinfoil', sessionId, env, { personaStateDir: sDir, defaultLevelFn: defaultLevel });
      const stats = readGuardStats(env);
      const peerLine = formatPeerContext(cwd);
      const activePersona = _act.resolveSessionPersona('tinfoil', sessionId, env, defaultAlterEgo);
      const ego = activePersona === 'petra' ? 'Paranoid Petra' : 'Paranoid Pete';
      return [
        `TinFoil (${ego}) · mode=${act.mode} · level=${act.level} · guardBlocks=${stats.total}`,
        peerLine || 'No .tinfoil.json or peer stores found in workspace.',
      ].join('\n');
    }
    if (cmd.type === 'one-shot' || cmd.type === 'skill') {
      const curAct = _act.resolveActivation('tinfoil', sessionId, env, { personaStateDir: sDir, defaultLevelFn: defaultLevel });
      const fallback = defaultLevel(env) !== 'off' ? defaultLevel(env) : 'full';
      const lvl = curAct.active && curAct.level && curAct.level !== 'off' ? curAct.level : fallback;
      _act.writePersonaSessionState('tinfoil', sessionId, { oneShot: true, oneShotLevel: lvl }, env);
      const ensembleInfo = detectCrewEnsemble('tinfoil', cwd, env);
      const ctx = buildFullTinfoilContext(input, env, ensembleInfo, lvl);
      return cmd.type === 'skill'
        ? `${ctx}\n\n[Active Skill] Execute skills/${cmd.skill}/SKILL.md (${cmd.args || 'default scope'}).`
        : ctx;
    }
  }

  _act.clearPersonaOneShot('tinfoil', sessionId, env);

  const act = _act.resolveActivation('tinfoil', sessionId, env, { personaStateDir: sDir, defaultLevelFn: defaultLevel });
  if (act.active && act.mode === 'crew' && !act.hydrated && _act.isPromptRelevantToTinfoil(promptText)) {
    _act.markHydrated('tinfoil', sessionId, sDir, env);
    const ensembleInfo = detectCrewEnsemble('tinfoil', cwd, env);
    return buildFullTinfoilContext(input, env, ensembleInfo, act.level);
  }

  return '';
}

module.exports = {
  parseCommand,
  handlePromptEvent,
};

if (require.main === module) {
  (async () => {
    const input = await readInput();
    const ctx = handlePromptEvent(input, process.env);
    if (ctx) emitContext('UserPromptSubmit', ctx);
  })().finally(() => setTimeout(() => process.exit(0), 0));
}
