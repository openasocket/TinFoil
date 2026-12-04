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
const { defaultAlterEgo, normalizeAlterEgo, normalizeLevel, rules, detectCrewEnsemble, formatEnsembleRules } = require(path.join(pkgRoot, 'hooks', 'lib.js'));
const { parseCommand } = require(path.join(pkgRoot, 'hooks', 'prompt.js'));
const { formatPeerContext } = require(path.join(pkgRoot, 'hooks', 'peer-bridge.js'));
const activation = require(path.join(pkgRoot, 'hooks', 'activation.js'));

let sessionLevel = 'off'; // Standalone Standby by default
let sessionPersona = defaultAlterEgo();

function assembleContextPayload(workspaceRoot = process.cwd()) {
  const act = activation.resolveActivation('tinfoil', 'opencode-default', process.env);
  const effLevel = sessionLevel !== 'off' ? sessionLevel : (act.active ? act.level : 'off');
  if (!effLevel || effLevel === 'off') return '';
  const ensembleInfo = detectCrewEnsemble('tinfoil', workspaceRoot, process.env);
  const blocks = [formatEnsembleRules(rules(effLevel, sessionPersona), ensembleInfo)];
  try {
    const peerBlock = formatPeerContext(workspaceRoot);
    if (peerBlock) blocks.push(peerBlock);
  } catch { /* best-effort */ }
  return blocks.join('\n\n');
}

function loadBundledSkills() {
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
          execute: async ({ prompt }) => {
            const parsed = parseCommand(`/tinfoil ${(prompt && prompt.text) || ''}`);
            if (!parsed) return;
            if (parsed.type === 'enable') sessionLevel = normalizeLevel(parsed.level) || 'full';
            else if (parsed.type === 'disable') sessionLevel = 'off';
            else if (parsed.type === 'alter-ego') sessionPersona = normalizeAlterEgo(parsed.persona) || 'pete';
            else if (parsed.type === 'one-shot' || parsed.type === 'skill') sessionLevel = sessionLevel === 'off' ? 'full' : sessionLevel;
          },
        });
      });
    }
    const appendSystemContext = (evt) => {
      const payload = assembleContextPayload(process.cwd());
      if (payload && Array.isArray(evt?.system)) {
        evt.system.push({ type: 'text', text: payload });
      }
    };
    if (hostCtx?.session?.hook) {
      await hostCtx.session.hook('context', appendSystemContext);
      await hostCtx.session.hook('compaction', appendSystemContext);
    }
  },

  async server() {
    return {
      config: async (cfg) => {
        cfg.skills = cfg.skills || {};
        cfg.skills.paths = cfg.skills.paths || [];
        const rootSkillsDir = path.join(pkgRoot, 'skills');
        if (!cfg.skills.paths.includes(rootSkillsDir)) cfg.skills.paths.push(rootSkillsDir);
      },
      'experimental.chat.system.transform': async (_req, res) => {
        const payload = assembleContextPayload(process.cwd());
        if (!payload || !Array.isArray(res?.system)) return;
        if (res.system.length > 0) res.system[res.system.length - 1] += '\n\n' + payload;
        else res.system.push(payload);
      },
    };
  },
};
