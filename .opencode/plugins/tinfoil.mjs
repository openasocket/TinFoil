// TinFoil native plugin for OpenCode & Kilo Code (.opencode/plugins/tinfoil.mjs).
// Resolves package root reliably whether loaded from the repo checkout or ~/.config/opencode/plugins/tinfoil/.

import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const pluginDir = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const MAX_SKILL_BYTES = 256 * 1024;

function resolvePackageRoot() {
  const candidates = [
    path.resolve(pluginDir, '../..'),
    path.resolve(pluginDir, 'tinfoil'),
    pluginDir,
  ];
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'hooks', 'lib.js')) && fs.existsSync(path.join(dir, 'lib', 'fs-safe.js'))) {
      return dir;
    }
  }
  return path.resolve(pluginDir, '../..');
}

const pkgRoot = resolvePackageRoot();
const { readRegularFileBounded } = require(path.join(pkgRoot, 'lib', 'fs-safe.js'));
const {
  defaultAlterEgo,
  defaultLevel,
  normalizeAlterEgo,
  normalizeLevel,
  recordGuardBlock,
  readGuardStats,
  stateDir,
  rules,
  detectCrewEnsemble,
  formatEnsembleRules,
} = require(path.join(pkgRoot, 'hooks', 'lib.js'));
const { parseCommand } = require(path.join(pkgRoot, 'hooks', 'prompt.js'));
const { evaluateGuard, resolveGuardPolicy } = require(path.join(pkgRoot, 'hooks', 'guard.js'));
const { formatPeerContext } = require(path.join(pkgRoot, 'hooks', 'peer-bridge.js'));
const activation = require(path.join(pkgRoot, 'hooks', 'activation.js'));
const { maybeSpawnBackgroundUpdateCheck } = require(path.join(pkgRoot, 'lib', 'auto-update.js'));

const SKILL_COMMANDS = [
  'tinfoil-audit',
  'tinfoil-surface',
  'tinfoil-dast',
  'tinfoil-ingest',
  'tinfoil-reverify',
  'tinfoil-report',
  'tinfoil-memory',
];

function resolveSessionId(evt, env = process.env) {
  return String(
    (evt && (evt.session_id || evt.sessionID || evt.sessionId)) ||
    (env && env.OPENCODE_SESSION_ID) ||
    'opencode-default'
  );
}

function resolveEffectiveState(sessionId = 'opencode-default', env = process.env) {
  const act = activation.resolveActivation('tinfoil', sessionId, env, {
    personaStateDir: stateDir(env),
    defaultLevelFn: defaultLevel,
  });
  const persona = activation.resolveSessionPersona('tinfoil', sessionId, env, defaultAlterEgo);
  return {
    active: Boolean(act.active),
    mode: act.mode,
    level: act.active ? act.level : 'off',
    persona,
  };
}

export function assembleContextPayload(workspaceRoot = process.cwd(), sessionId = 'opencode-default', env = process.env) {
  const st = resolveEffectiveState(sessionId, env);
  if (!st.active || !st.level || st.level === 'off') return '';
  const ensembleInfo = detectCrewEnsemble('tinfoil', workspaceRoot, env);
  const blocks = [formatEnsembleRules(rules(st.level, st.persona), ensembleInfo)];
  try {
    const peerBlock = formatPeerContext(workspaceRoot);
    if (peerBlock) blocks.push(peerBlock);
  } catch { /* best-effort */ }
  return blocks.join('\n\n');
}

export function handleOpenCodeCommand(rawCommand, opts = {}) {
  const env = opts.env || process.env;
  const cwd = opts.cwd || process.cwd();
  const sessionId = opts.sessionId || resolveSessionId(opts, env);
  const parsed = parseCommand(rawCommand);
  if (!parsed) return '';

  if (parsed.type === 'enable') {
    const lvl = normalizeLevel(parsed.level) || 'full';
    activation.writePersonaSessionState('tinfoil', sessionId, { enabled: true, level: lvl, oneShot: false }, env);
    return `TinFoil level set to ${lvl}.`;
  }
  if (parsed.type === 'disable') {
    activation.writePersonaSessionState('tinfoil', sessionId, { enabled: false, oneShot: false }, env);
    return 'TinFoil returned to Standby mode (read-only fence paused for this session).';
  }
  if (parsed.type === 'alter-ego') {
    const ego = normalizeAlterEgo(parsed.persona) || 'pete';
    activation.writePersonaSessionState('tinfoil', sessionId, { persona: ego }, env);
    return `TinFoil alter-ego switched to ${ego === 'petra' ? 'Paranoid Petra' : 'Paranoid Pete'}.`;
  }
  if (parsed.type === 'status') {
    const st = resolveEffectiveState(sessionId, env);
    const stats = readGuardStats(env);
    const egoLabel = st.persona === 'petra' ? 'Paranoid Petra' : 'Paranoid Pete';
    let peer = '';
    try { peer = formatPeerContext(cwd); } catch { peer = ''; }
    return `TinFoil (${egoLabel}) · mode=${st.mode} · level=${st.level} · guardBlocks=${stats.total}${peer ? `\n${peer}` : ''}`;
  }
  if (parsed.type === 'crew-on') {
    activation.writeCrewSessionState(sessionId, { enabled: true, level: parsed.level || 'full' }, env);
    return '';
  }
  if (parsed.type === 'crew-off') {
    activation.writeCrewSessionState(sessionId, { enabled: false }, env);
    return '';
  }
  if (parsed.type === 'one-shot' || parsed.type === 'skill') {
    const cur = resolveEffectiveState(sessionId, env);
    const fallback = defaultLevel(env) !== 'off' ? defaultLevel(env) : 'full';
    const lvl = cur.active && cur.level !== 'off' ? cur.level : fallback;
    activation.writePersonaSessionState('tinfoil', sessionId, { oneShot: true, oneShotLevel: lvl }, env);
    return assembleContextPayload(cwd, sessionId, env);
  }
  return '';
}

export function enforceToolGuard(input = {}, output = {}, opts = {}) {
  const env = opts.env || process.env;
  const sessionId = opts.sessionId || resolveSessionId(input, env);
  const st = resolveEffectiveState(sessionId, env);
  const callerInput = {
    ...(opts && typeof opts === 'object' ? opts : {}),
    ...(input && typeof input === 'object' ? input : {}),
  };
  const policy = resolveGuardPolicy(st, callerInput);
  if (!policy.active) return { allow: true };

  const toolName = String(
    (input && (input.tool || input.tool_name || input.toolName || input.name)) || ''
  );
  const rawArgs =
    (output && output.args && typeof output.args === 'object' ? output.args : null) ||
    (input && input.args && typeof input.args === 'object' ? input.args : null) ||
    (input && input.tool_input && typeof input.tool_input === 'object' ? input.tool_input : null) ||
    (input && input.input && typeof input.input === 'object' ? input.input : null) ||
    {};
  const cwd = (input && input.cwd) || (output && output.cwd) || opts.cwd || process.cwd();
  const res = evaluateGuard(toolName, rawArgs, {
    cwd,
    env,
    enforceReadOnlyFence: policy.enforceReadOnlyFence,
  });
  if (!res.allow) {
    recordGuardBlock(sessionId, res.kind || 'blocked', cwd, env);
    throw new Error(res.reason || 'Blocked by TinFoil read-only / DAST guard.');
  }
  return res;
}

export function loadBundledSkills() {
  const rootSkillsDir = path.join(pkgRoot, 'skills');
  let entries;
  try {
    entries = fs.readdirSync(rootSkillsDir, { withFileTypes: true });
  } catch {
    return [];
  }
  const skills = [];
  for (const ent of entries) {
    if (!ent.isDirectory()) continue;
    try {
      const skillPath = path.join(rootSkillsDir, ent.name, 'SKILL.md');
      const raw = readRegularFileBounded(skillPath, MAX_SKILL_BYTES, `${ent.name}/SKILL.md`, rootSkillsDir);
      skills.push({
        id: ent.name,
        name: ent.name,
        description: `TinFoil skill (${ent.name})`,
        path: skillPath,
        content: raw.replace(/^---[\s\S]*?---\s*/, '').trim(),
      });
    } catch { /* skip invalid skill */ }
  }
  return skills;
}

export default {
  id: 'tinfoil',

  async setup(hostCtx) {
    try { maybeSpawnBackgroundUpdateCheck({ env: process.env, harness: 'opencode' }); } catch { /* best-effort */ }
    const skills = loadBundledSkills();
    if (hostCtx?.skill?.transform) {
      await hostCtx.skill.transform((registry) => {
        for (const s of skills) registry.add(s);
      });
    }
    if (hostCtx?.command?.transform) {
      await hostCtx.command.transform((registry) => {
        registry.add({
          name: 'tinfoil',
          description: 'Configure TinFoil AppSec mode (on|off|lite|full|paranoid|pete|petra|status)',
          execute: async (arg) => {
            const rawText = typeof arg === 'string'
              ? arg
              : typeof arg?.prompt === 'string'
                ? arg.prompt
                : (arg?.prompt?.text || arg?.args || arg?.text || '');
            const sid = resolveSessionId(arg, process.env);
            const cwd = (arg && arg.cwd) || process.cwd();
            return handleOpenCodeCommand(`/tinfoil ${rawText}`.trim(), { sessionId: sid, cwd, env: process.env });
          },
        });
        for (const skillName of SKILL_COMMANDS) {
          registry.add({
            name: skillName,
            description: `Run TinFoil skill (${skillName})`,
            execute: async (arg) => {
              const rawText = typeof arg === 'string'
                ? arg
                : typeof arg?.prompt === 'string'
                  ? arg.prompt
                  : (arg?.prompt?.text || arg?.args || arg?.text || '');
              const sid = resolveSessionId(arg, process.env);
              const cwd = (arg && arg.cwd) || process.cwd();
              return handleOpenCodeCommand(`/${skillName} ${rawText}`.trim(), { sessionId: sid, cwd, env: process.env });
            },
          });
        }
      });
    }
    const appendSystemContext = (evt) => {
      const sid = resolveSessionId(evt, process.env);
      const cwd = (evt && evt.cwd) || process.cwd();
      const payload = assembleContextPayload(cwd, sid, process.env);
      if (payload && Array.isArray(evt?.system)) {
        evt.system.push({ type: 'text', text: payload });
      }
    };
    if (hostCtx?.session?.hook) {
      await hostCtx.session.hook('context', appendSystemContext);
      await hostCtx.session.hook('compaction', appendSystemContext);
      await hostCtx.session.hook('idle', (evt) => {
        activation.clearPersonaOneShot('tinfoil', resolveSessionId(evt, process.env), process.env);
      });
    }
    if (hostCtx?.tool?.hook) {
      await hostCtx.tool.hook('before', (input, output) => enforceToolGuard(input, output, { env: process.env }));
    }
  },

  async server() {
    try { maybeSpawnBackgroundUpdateCheck({ env: process.env, harness: 'opencode' }); } catch { /* best-effort */ }
    return {
      config: async (cfg) => {
        cfg.skills = cfg.skills || {};
        cfg.skills.paths = cfg.skills.paths || [];
        const rootSkillsDir = path.join(pkgRoot, 'skills');
        if (!cfg.skills.paths.includes(rootSkillsDir)) cfg.skills.paths.push(rootSkillsDir);
      },
      'experimental.chat.system.transform': async (req, res) => {
        const sid = resolveSessionId(req, process.env);
        const cwd = (req && req.cwd) || process.cwd();
        const payload = assembleContextPayload(cwd, sid, process.env);
        if (!payload || !Array.isArray(res?.system)) return;
        if (res.system.length > 0) res.system[res.system.length - 1] += '\n\n' + payload;
        else res.system.push(payload);
      },
      'tool.execute.before': async (input, output) => {
        enforceToolGuard(input, output, { env: process.env });
      },
      event: async ({ event } = {}) => {
        if (event && event.type === 'session.idle') {
          const sid = resolveSessionId(event.properties || event, process.env);
          activation.clearPersonaOneShot('tinfoil', sid, process.env);
        }
      },
    };
  },
};
