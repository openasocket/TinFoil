// TinFoil native extension for Pi and Oh My Pi (pi-extension/index.js).
// Honors hooks/activation.js (Standalone Standby + CREW_ACTIVE_PERSONA + /crew on|off),
// hooks/ensemble.js (multi-peer coexistence), sub-skill activation from standby, and alter-ego persistence.

import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const {
  LEVELS,
  DEFAULT_LEVEL,
  defaultLevel,
  defaultAlterEgo,
  normalizeLevel,
  normalizeAlterEgo,
  recordGuardBlock,
  readGuardStats,
  stateDir,
  rules,
  detectCrewEnsemble,
  formatEnsembleRules,
} = require('../hooks/lib.js');
const activation = require('../hooks/activation.js');
const { evaluateGuard, resolveGuardPolicy } = require('../hooks/guard.js');
const { formatPeerContext, readPeerContext } = require('../hooks/peer-bridge.js');
const { maybeSpawnBackgroundUpdateCheck } = require('../lib/auto-update.js');

export function parseTinfoilPiCommand(rawInput, currentLevel = 'off') {
  const trimmed = String(rawInput || '').trim();
  if (!trimmed) {
    return currentLevel && currentLevel !== 'off'
      ? { type: 'status' }
      : { type: 'set-level', level: DEFAULT_LEVEL };
  }
  const verb = trimmed.split(/\s+/)[0].toLowerCase();
  if (verb === 'status') return { type: 'status' };
  if (verb === 'on' || verb === 'enable') return { type: 'set-level', level: DEFAULT_LEVEL };
  if (verb === 'off' || verb === 'disable') return { type: 'set-level', level: 'off' };
  const ego = normalizeAlterEgo(verb);
  if (ego) return { type: 'alter-ego', persona: ego };
  const lvl = normalizeLevel(verb);
  if (lvl) return { type: 'set-level', level: lvl };
  return { type: 'invalid' };
}

export default function registerTinfoilPi(host) {
  let activeLevel = 'off';
  let activePersona = defaultAlterEgo();
  let agentBusy = false;

  function resolveSessionId(evt, ctx) {
    return String(
      (evt && (evt.session_id || evt.sessionId)) ||
      (ctx && (ctx.session_id || ctx.sessionId)) ||
      process.env.PI_SESSION_ID ||
      process.env.OMP_SESSION_ID ||
      'pi-default'
    );
  }

  function resolveCwd(evt, ctx) {
    return (evt && evt.cwd) || (ctx && ctx.cwd) || process.cwd();
  }

  function syncFromActivation(sessionId) {
    const sid = sessionId || resolveSessionId();
    const act = activation.resolveActivation('tinfoil', sid, process.env, {
      personaStateDir: stateDir(process.env),
      defaultLevelFn: defaultLevel,
    });
    activeLevel = act.active ? act.level : 'off';
    activePersona = activation.resolveSessionPersona('tinfoil', sid, process.env, defaultAlterEgo);
    return act;
  }

  function renderStatusStrip(ctx) {
    const ui = ctx?.ui;
    if (!ui?.setStatus) return;
    if (activeLevel === 'off') {
      ui.setStatus('tinfoil', undefined);
      return;
    }
    let paint = (_tone, text) => text;
    if (ui.theme && typeof ui.theme.fg === 'function') {
      paint = (t, s) => {
        try {
          return ui.theme.fg(t, s);
        } catch {
          return s;
        }
      };
    }
    const dot = agentBusy ? paint('accent', '●') : paint('dim', '○');
    const egoTag = activePersona === 'petra' ? 'Petra' : 'Pete';
    const badge = `${dot} 🛰️ ${paint('muted', `tinfoil(${egoTag}):`)} ${paint('text', activeLevel.toUpperCase())}`;
    const peer = readPeerContext(resolveCwd(null, ctx));
    const guard = readGuardStats(process.env);
    const details = [];
    if (peer.tinfoil && peer.tinfoil.posture) details.push(`posture:${peer.tinfoil.posture}`);
    if (guard && guard.total > 0) details.push(`🛡️ ${guard.total} fenced`);
    const suffix = details.length ? paint('muted', ` · ${details.join(' · ')}`) : '';
    ui.setStatus('tinfoil', badge + suffix);
  }

  host.registerCommand('tinfoil', {
    description: 'Configure TinFoil AppSec mode (on|off|lite|full|paranoid|pete|petra|status)',
    getArgumentCompletions: (prefix) => {
      const p = String(prefix || '').trimStart();
      return ['on', 'off', ...LEVELS, 'pete', 'petra', 'status']
        .filter((opt) => opt.startsWith(p))
        .map((value) => ({ value, label: value }));
    },
    handler: async (args, ctx) => {
      const sid = resolveSessionId(null, ctx);
      syncFromActivation(sid);
      const cmd = parseTinfoilPiCommand(args, activeLevel);
      if (cmd.type === 'status') {
        const peer = formatPeerContext(resolveCwd(null, ctx));
        ctx?.ui?.notify?.(`TinFoil [${activeLevel}] (${activePersona}) · ${peer || 'no .tinfoil.json'}`, 'info');
        return;
      }
      if (cmd.type === 'set-level') {
        activeLevel = cmd.level;
        activation.writePersonaSessionState('tinfoil', sid, {
          enabled: activeLevel !== 'off',
          level: activeLevel === 'off' ? DEFAULT_LEVEL : activeLevel,
          oneShot: false,
        }, process.env);
        renderStatusStrip(ctx);
        ctx?.ui?.notify?.(`TinFoil level set to ${activeLevel}.`, 'info');
        return;
      }
      if (cmd.type === 'alter-ego') {
        activePersona = cmd.persona;
        activation.writePersonaSessionState('tinfoil', sid, { persona: activePersona }, process.env);
        renderStatusStrip(ctx);
        ctx?.ui?.notify?.(`TinFoil alter-ego switched to ${activePersona === 'petra' ? 'Paranoid Petra' : 'Paranoid Pete'}.`, 'info');
        return;
      }
      ctx?.ui?.notify?.('Usage: /tinfoil [on|off|lite|full|paranoid|pete|petra|status]', 'warning');
    },
  });

  for (const skillCmd of ['tinfoil-audit', 'tinfoil-surface', 'tinfoil-dast', 'tinfoil-ingest', 'tinfoil-reverify', 'tinfoil-report', 'tinfoil-memory']) {
    host.registerCommand(skillCmd, {
      description: `Run /skill:${skillCmd}`,
      handler: (args, ctx) => {
        const sid = resolveSessionId(null, ctx);
        syncFromActivation(sid);
        // Activate one-shot turn scope from standby so before_agent_start injects TinFoil's 3 Gates & peer context
        const fallback = defaultLevel(process.env) !== 'off' ? defaultLevel(process.env) : DEFAULT_LEVEL;
        const lvl = activeLevel && activeLevel !== 'off' ? activeLevel : fallback;
        activeLevel = lvl;
        activation.writePersonaSessionState('tinfoil', sid, { oneShot: true, oneShotLevel: lvl }, process.env);
        renderStatusStrip(ctx);
        const trimmed = String(args || '').trim();
        const prompt = trimmed ? `/skill:${skillCmd} ${trimmed}` : `/skill:${skillCmd}`;
        if (ctx?.isIdle?.() === false) {
          host.sendUserMessage?.(prompt, { expandPromptTemplates: true, deliverAs: 'followUp' });
        } else {
          host.sendUserMessage?.(prompt, { expandPromptTemplates: true });
        }
      },
    });
  }

  host.on('session_start', async (evt, ctx) => {
    try { maybeSpawnBackgroundUpdateCheck({ env: process.env, harness: 'pi' }); } catch { /* best-effort */ }
    syncFromActivation(resolveSessionId(evt, ctx));
    renderStatusStrip(ctx);
  });
  host.on('agent_start', async (evt, ctx) => {
    syncFromActivation(resolveSessionId(evt, ctx));
    agentBusy = true;
    renderStatusStrip(ctx);
  });
  host.on('agent_end', async (evt, ctx) => {
    const sid = resolveSessionId(evt, ctx);
    agentBusy = false;
    activation.clearPersonaOneShot('tinfoil', sid, process.env);
    syncFromActivation(sid);
    renderStatusStrip(ctx);
  });

  host.on('tool_call', async (evt, ctx) => {
    const sid = resolveSessionId(evt, ctx);
    const act = syncFromActivation(sid);
    const callerInput = {
      agent_type:
        (evt && (evt.agent_type || evt.subagent_type || evt.agent_name || evt.agent || evt.agentType || evt.subagentType)) ||
        (ctx && (ctx.agent_type || ctx.subagent_type || ctx.agent_name || ctx.agent || ctx.agentType || ctx.subagentType)) ||
        '',
    };
    const policy = resolveGuardPolicy(act, callerInput);
    if (!policy.active) return;
    const toolName = String((evt && (evt.toolName || evt.tool_name || evt.name)) || '');
    const toolInput = (evt && (evt.input || evt.tool_input || evt.args)) || {};
    const cwd = resolveCwd(evt, ctx);
    const res = evaluateGuard(toolName, toolInput, {
      cwd,
      env: process.env,
      enforceReadOnlyFence: policy.enforceReadOnlyFence,
    });
    if (!res.allow) {
      recordGuardBlock(sid, res.kind || 'blocked', cwd, process.env);
      renderStatusStrip(ctx);
      return { block: true, reason: res.reason };
    }
  });

  host.on('before_agent_start', async (evt, ctx) => {
    syncFromActivation(resolveSessionId(evt, ctx));
    if (!activeLevel || activeLevel === 'off') {
      if (evt?.systemPromptOptions?.sections) delete evt.systemPromptOptions.sections.tinfoil;
      return;
    }
    const cwd = resolveCwd(evt, ctx);
    const ensembleInfo = detectCrewEnsemble('tinfoil', cwd, process.env);
    const parts = [formatEnsembleRules(rules(activeLevel, activePersona), ensembleInfo)];
    try {
      const peer = formatPeerContext(cwd);
      if (peer) parts.push(peer);
    } catch { /* best-effort */ }
    const bundle = parts.join('\n\n');
    if (evt?.systemPromptOptions?.sections && typeof evt.systemPromptOptions.sections === 'object') {
      evt.systemPromptOptions.sections.tinfoil = bundle;
      return;
    }
    if (Array.isArray(evt?.systemPrompt)) return { systemPrompt: [...evt.systemPrompt, bundle] };
    const prefix = evt?.systemPrompt ? `${evt.systemPrompt}\n\n` : '';
    return { systemPrompt: `${prefix}${bundle}` };
  });
}
