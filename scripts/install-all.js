#!/usr/bin/env node
'use strict';
// Cross-platform 9-harness auto-discovery installer & §4.5 Crew Registry registrar for TinFoil.
// Enforces RT-GATE-10 (no cmd.exe /c spawning, scrubbed child env, atomic fsync writes,
// symlink-free containment), Crew presence.jsonl schema, OpenCode full-package install,
// Pi direct extension sync, Grok config.toml enablement, Antigravity 1x skills mode,
// and Claude/Codex superseded version cache pruning.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { syncCursorHarness } = require('./cursor-sync');
const {
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  assertNoSymlinksInTree,
  readRegularFileBounded,
  readJsonObjectBounded,
  isPlainObject,
  writeAtomicNoFollow,
  appendNoFollow,
  copyTreeSafe,
  filterWindowsPathext,
  getHomeDir,
} = require('../lib/fs-safe');
const { checkCrewStoreJson, containsUuid } = require('../lib/censor');
const {
  getCrewConfigDir,
  getPersonasRegistryDir,
  getPresenceLogPath,
  validatePersonaDescriptor,
} = require('../hooks/ensemble');

const ROOT = path.resolve(__dirname, '..');
const PLUGIN_ID = 'tinfoil';
const REPO_SLUG = 'openasocket/TinFoil';
const REPO_URL = 'https://github.com/openasocket/TinFoil';
const PERSONA_MANIFEST_FILE = path.join(ROOT, 'crew-persona.json');
const MAX_PRESENCE_LINE_BYTES = 4096;
const MAX_CONFIG_BYTES = 1024 * 1024;
const MAX_MANIFEST_BYTES = 256 * 1024;

const SCRUBBED_CHILD_ENV_KEYS = new Set([
  'NODE_OPTIONS',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'GIT_SSH_COMMAND',
  'GIT_EXEC_PATH',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
]);

const SUPPORTED_HARNESSES = Object.freeze([
  'claude',
  'codex',
  'copilot',
  'cursor',
  'grok',
  'antigravity',
  'gemini',
  'pi',
  'opencode',
]);
const HARNESS_ALLOWLIST = new Set(SUPPORTED_HARNESSES);

const HARNESS_LABELS = Object.freeze({
  claude: 'Claude Code',
  codex: 'OpenAI Codex',
  copilot: 'GitHub Copilot CLI',
  cursor: 'Cursor',
  grok: 'Grok CLI',
  antigravity: 'Antigravity CLI',
  gemini: 'Gemini CLI',
  pi: 'Pi / Oh My Pi',
  opencode: 'OpenCode / Kilo',
});

const SYNC_ITEMS = [
  'AGENTS.md',
  'CLAUDE.md',
  'CREW_PROTOCOL.md',
  'README.md',
  'INSTALL.md',
  'SPEC.md',
  'LICENSE',
  'crew-persona.json',
  'package.json',
  'plugin.json',
  'gemini-extension.json',
  'lib',
  'engine',
  '.claude-plugin',
  '.cursor-plugin',
  'rules',
  '.codex-plugin',
  '.github',
  '.grok-plugin',
  '.opencode',
  'pi-extension',
  'agents',
  'skills',
  'hooks',
  'assets',
  'docs',
];

function pathExistsOrSymlink(targetPath) {
  try {
    fs.lstatSync(targetPath);
    return true;
  } catch (err) {
    if (err && err.code === 'ENOENT') return false;
    return fs.existsSync(targetPath);
  }
}

function scrubChildEnv(env = process.env) {
  const clean = {};
  for (const [k, v] of Object.entries(env || {})) {
    if (!SCRUBBED_CHILD_ENV_KEYS.has(k.toUpperCase())) clean[k] = v;
  }
  return clean;
}

function readCurrentVersion() {
  try {
    const pkg = readJsonObjectBounded(path.join(ROOT, 'package.json'), MAX_MANIFEST_BYTES, 'package.json');
    return typeof pkg.version === 'string' && pkg.version.trim() ? pkg.version.trim() : '0.2.2';
  } catch {
    return '0.2.2';
  }
}

function findBinaryOnPath(binaryName, env = process.env, options = {}) {
  if (typeof binaryName !== 'string' || !binaryName.trim()) return null;
  const platform = (options && options.platform) || process.platform;
  const isWin = platform === 'win32';
  const home = getHomeDir(env);
  const pathSep = isWin ? ';' : ':';
  const rawDirs = String((env && env.PATH) || '').split(pathSep).filter(Boolean);
  const extraDirs = isWin
    ? [path.join(home, '.grok', 'bin'), path.join(home, 'AppData', 'Roaming', 'npm')]
    : [path.join(home, '.grok', 'bin'), path.join(home, '.local', 'bin'), '/opt/homebrew/bin', '/usr/local/bin'];
  const searchDirs = [...new Set([...rawDirs, ...extraDirs])];
  const exts = isWin ? filterWindowsPathext(env && env.PATHEXT) : [''];

  for (const dir of searchDirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binaryName}${ext}` : binaryName);
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) continue;
        if (!isWin) fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      } catch { /* next */ }
    }
  }
  return null;
}

// RT-GATE-10: Never spawn cmd.exe /c for npm .cmd shims on Windows — resolve the underlying JS entry point directly for process.execPath.
function resolveWindowsNpmCmdTarget(cmdPath) {
  try {
    const text = readRegularFileBounded(cmdPath, 16 * 1024, 'Windows npm shim');
    const m = text.match(/["']?%dp0%\\([^"'\r\n]+\.(?:js|cjs|mjs))["']?/i);
    if (!m) return null;
    const resolved = path.resolve(path.dirname(cmdPath), m[1]);
    return fs.existsSync(resolved) ? resolved : null;
  } catch {
    return null;
  }
}

function runCliSafe(binPath, args, env = process.env, timeoutMs = 25000, options = {}) {
  if (typeof binPath !== 'string' || !binPath.trim() || !Array.isArray(args)) {
    return { ok: false, status: -1, stdout: '', stderr: 'invalid command' };
  }
  const platform = (options && options.platform) || process.platform;
  const cwd = (options && options.cwd) || ROOT;
  const cleanEnv = scrubChildEnv(env);
  const isWinCmd = platform === 'win32' && /\.(cmd|bat)$/i.test(binPath);

  let execBin = binPath;
  let execArgs = args;
  if (isWinCmd) {
    const jsEntry = resolveWindowsNpmCmdTarget(binPath);
    if (!jsEntry) {
      return { ok: false, status: 1, stdout: '', stderr: 'RT-GATE-10: refusing cmd.exe shell wrap for unresolvable .cmd shim' };
    }
    execBin = process.execPath;
    execArgs = [jsEntry, ...args];
  }

  const res = spawnSync(execBin, execArgs, {
    cwd,
    env: cleanEnv,
    encoding: 'utf8',
    timeout: timeoutMs,
    shell: false,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: res.status === 0,
    status: res.status ?? -1,
    stdout: String(res.stdout || '').trim(),
    stderr: String(res.stderr || '').trim(),
  };
}

function createSyncFilter(srcRoot) {
  const resolvedSrc = path.resolve(srcRoot);
  return function syncFilter(srcPath) {
    if (path.basename(srcPath) === '.DS_Store') return false;
    const rel = path.relative(resolvedSrc, srcPath);
    if (!rel) return true;
    const norm = rel.split(path.sep).join('/');
    if (norm === '.github/workflows' || norm.startsWith('.github/workflows/')) return false;
    if (norm.startsWith('assets/') && /\.png$/i.test(norm)) return false;
    return true;
  };
}

function copyTreeFiltered(srcRoot, destDir, label = 'plugin sync directory') {
  return copyTreeSafe(srcRoot, destDir, { items: SYNC_ITEMS, filter: createSyncFilter(srcRoot), label });
}

function pruneOldCacheVersions(cacheParent, keepVersion) {
  if (!fs.existsSync(cacheParent)) return;
  assertNoAncestorSymlinks(cacheParent, 'plugin cache parent');
  for (const sub of fs.readdirSync(cacheParent)) {
    if (sub === keepVersion) continue;
    const subPath = path.join(cacheParent, sub);
    try {
      const st = fs.lstatSync(subPath);
      if (!st.isSymbolicLink() && st.isDirectory()) {
        fs.rmSync(subPath, { recursive: true, force: true });
      }
    } catch { /* ignore */ }
  }
}

function getLatestCommitSha(env = process.env) {
  const gitBin = findBinaryOnPath('git', env);
  if (!gitBin) return '';
  const res = runCliSafe(gitBin, ['rev-parse', 'HEAD'], env, 5000);
  return res.ok ? res.stdout.slice(0, 40) : '';
}

function mergeGrokEnabledPluginsToml(existingToml, pluginName = PLUGIN_ID) {
  const text = String(existingToml || '');
  const lines = text.split(/\r?\n/);
  let inPlugins = false;
  let pluginsHeaderIdx = -1;

  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
      if (trimmed === '[plugins]') {
        inPlugins = true;
        if (pluginsHeaderIdx === -1) pluginsHeaderIdx = i;
      } else {
        inPlugins = false;
      }
      continue;
    }
    if (inPlugins && /^enabled[ \t]*=[ \t]*\[/.test(trimmed)) {
      const openIdx = lines[i].indexOf('[');
      let closeLine = i;
      let closeCol = lines[i].indexOf(']', openIdx + 1);
      while (closeCol === -1 && closeLine + 1 < lines.length) {
        closeLine += 1;
        closeCol = lines[closeLine].indexOf(']');
      }
      if (closeCol !== -1) {
        const inner = closeLine === i
          ? lines[i].slice(openIdx + 1, closeCol)
          : [lines[i].slice(openIdx + 1), ...lines.slice(i + 1, closeLine), lines[closeLine].slice(0, closeCol)].join('\n');
        if (inner.includes(`"${pluginName}"`) || inner.includes(`'${pluginName}'`)) {
          return text;
        }
        const trimmedInner = inner.trim();
        const nextInner = trimmedInner ? `${trimmedInner}, "${pluginName}"` : `"${pluginName}"`;
        const prefix = lines[i].slice(0, openIdx + 1);
        const suffix = lines[closeLine].slice(closeCol);
        const updated = [...lines.slice(0, i), `${prefix}${nextInner}${suffix}`, ...lines.slice(closeLine + 1)];
        return updated.join('\n');
      }
    }
  }

  if (pluginsHeaderIdx !== -1) {
    const updated = [
      ...lines.slice(0, pluginsHeaderIdx + 1),
      `enabled = ["${pluginName}"]`,
      ...lines.slice(pluginsHeaderIdx + 1),
    ];
    return updated.join('\n');
  }
  const block = `[plugins]\nenabled = ["${pluginName}"]\n`;
  return text.trim().length === 0 ? block : `${text.trimEnd()}\n\n${block}`;
}

function mergeCodexConfigToml(existingToml, pluginName = PLUGIN_ID, repoUrl = REPO_URL) {
  let out = String(existingToml || '');
  let changed = false;
  // Remove legacy dead plugin_hooks feature toggle if present (docs/19)
  const cleaned = out.replace(/^[ \t]*plugin_hooks[ \t]*=[ \t]*(?:true|false)[ \t]*\r?\n?/gm, '');
  if (cleaned !== out) {
    out = cleaned;
    changed = true;
  }
  const mpHeader = `[marketplaces.${pluginName}]`;
  if (!out.includes(mpHeader)) {
    const block = `${mpHeader}\nsource_type = "git"\nsource = "${repoUrl}.git"\n`;
    out = out.trim().length === 0 ? block : `${out.trimEnd()}\n\n${block}`;
    changed = true;
  }
  const plHeader = `[plugins."${pluginName}@${pluginName}"]`;
  if (!out.includes(plHeader)) {
    const block = `${plHeader}\nenabled = true\n`;
    out = out.trim().length === 0 ? block : `${out.trimEnd()}\n\n${block}`;
    changed = true;
  }
  return { content: out, changed };
}

function applyAntigravityMode(pluginDir, mode = 'skills') {
  const agentsDir = path.join(pluginDir, 'agents');
  const disabledDir = path.join(pluginDir, 'agents.disabled');
  const pluginJsonPath = path.join(pluginDir, 'plugin.json');

  if (mode === 'skills') {
    if (fs.existsSync(agentsDir)) {
      if (fs.existsSync(disabledDir)) fs.rmSync(disabledDir, { recursive: true, force: true });
      fs.renameSync(agentsDir, disabledDir);
    }
    if (fs.existsSync(pluginJsonPath)) {
      const manifest = readJsonObjectBounded(pluginJsonPath, MAX_MANIFEST_BYTES, 'Antigravity plugin.json', pluginDir);
      if ('agents' in manifest) {
        delete manifest.agents;
        writeAtomicNoFollow(pluginJsonPath, JSON.stringify(manifest, null, 2) + '\n', 'Antigravity plugin.json', 0o644, pluginDir);
      }
    }
  } else if (mode === 'agents') {
    if (fs.existsSync(disabledDir) && !fs.existsSync(agentsDir)) {
      fs.renameSync(disabledDir, agentsDir);
    }
    if (fs.existsSync(pluginJsonPath) && fs.existsSync(agentsDir)) {
      const manifest = readJsonObjectBounded(pluginJsonPath, MAX_MANIFEST_BYTES, 'Antigravity plugin.json', pluginDir);
      if (manifest.agents !== './agents') {
        manifest.agents = './agents';
        writeAtomicNoFollow(pluginJsonPath, JSON.stringify(manifest, null, 2) + '\n', 'Antigravity plugin.json', 0o644, pluginDir);
      }
    }
  }
}

function syncClaudeCode(binPath, home, version, commitSha, opts) {
  const claudeRoot = opts.env.CLAUDE_CONFIG_DIR || path.join(home, '.claude');
  const pluginsRoot = path.join(claudeRoot, 'plugins');
  if (!binPath && !pathExistsOrSymlink(claudeRoot)) {
    return { id: 'claude', harness: HARNESS_LABELS.claude, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'claude', harness: HARNESS_LABELS.claude, detected: true, binary: binPath || claudeRoot, action: `would update to v${version}` };
  }

  assertNoAncestorSymlinks(claudeRoot, 'Claude config directory');
  assertNoAncestorSymlinks(pluginsRoot, 'Claude plugins directory');
  const mpDir = path.join(pluginsRoot, 'marketplaces', PLUGIN_ID);
  const cacheParent = path.join(pluginsRoot, 'cache', PLUGIN_ID, PLUGIN_ID);
  const targetCacheDir = path.join(cacheParent, version);
  const knownMpFile = path.join(pluginsRoot, 'known_marketplaces.json');
  const installedFile = path.join(pluginsRoot, 'installed_plugins.json');
  const settingsFile = path.join(claudeRoot, 'settings.json');

  assertNoSymlinksInTree(mpDir, 'Claude marketplace directory');
  assertNoSymlinksInTree(targetCacheDir, 'Claude plugin cache directory');

  fs.mkdirSync(pluginsRoot, { recursive: true });
  copyTreeFiltered(ROOT, mpDir, 'Claude marketplace directory');
  copyTreeFiltered(ROOT, targetCacheDir, 'Claude plugin cache directory');
  pruneOldCacheVersions(cacheParent, version);

  const nowIso = new Date().toISOString();
  const known = assertNotSymlinkIfExists(knownMpFile, 'Claude known_marketplaces.json')
    ? readJsonObjectBounded(knownMpFile, MAX_CONFIG_BYTES, 'Claude known_marketplaces.json')
    : {};
  known[PLUGIN_ID] = { source: { source: 'github', repo: REPO_SLUG }, installLocation: mpDir, lastUpdated: nowIso };
  writeAtomicNoFollow(knownMpFile, JSON.stringify(known, null, 2) + '\n', 'Claude known_marketplaces.json', 0o600);

  const data = assertNotSymlinkIfExists(installedFile, 'Claude installed_plugins.json')
    ? readJsonObjectBounded(installedFile, MAX_CONFIG_BYTES, 'Claude installed_plugins.json')
    : { version: 2, plugins: {} };
  if (!isPlainObject(data.plugins)) data.plugins = {};
  data.plugins[`${PLUGIN_ID}@${PLUGIN_ID}`] = [{
    scope: 'user',
    installPath: targetCacheDir,
    version,
    installedAt: nowIso,
    lastUpdated: nowIso,
    ...(commitSha ? { gitCommitSha: commitSha } : {}),
  }];
  writeAtomicNoFollow(installedFile, JSON.stringify(data, null, 2) + '\n', 'Claude installed_plugins.json', 0o600);

  const s = assertNotSymlinkIfExists(settingsFile, 'Claude settings.json')
    ? readJsonObjectBounded(settingsFile, MAX_CONFIG_BYTES, 'Claude settings.json')
    : {};
  if (!isPlainObject(s.enabledPlugins)) s.enabledPlugins = {};
  if (!isPlainObject(s.extraKnownMarketplaces)) s.extraKnownMarketplaces = {};
  s.enabledPlugins[`${PLUGIN_ID}@${PLUGIN_ID}`] = true;
  s.extraKnownMarketplaces[PLUGIN_ID] = { source: { source: 'github', repo: REPO_SLUG } };
  writeAtomicNoFollow(settingsFile, JSON.stringify(s, null, 2) + '\n', 'Claude settings.json', 0o600);

  return { id: 'claude', harness: HARNESS_LABELS.claude, detected: true, binary: binPath || claudeRoot, action: `cache synced -> v${version}` };
}

function syncCodex(binPath, home, version, opts) {
  const codexRoot = opts.env.CODEX_HOME || path.join(home, '.codex');
  if (!binPath && !pathExistsOrSymlink(codexRoot)) {
    return { id: 'codex', harness: HARNESS_LABELS.codex, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'codex', harness: HARNESS_LABELS.codex, detected: true, binary: binPath || codexRoot, action: `would update to v${version}` };
  }
  assertNoAncestorSymlinks(codexRoot, 'Codex config directory');
  const cacheParent = path.join(codexRoot, 'plugins', 'cache', PLUGIN_ID, PLUGIN_ID);
  const targetCacheDir = path.join(cacheParent, version);
  const configToml = path.join(codexRoot, 'config.toml');
  copyTreeFiltered(ROOT, targetCacheDir, 'Codex plugin cache directory');
  pruneOldCacheVersions(cacheParent, version);

  const existing = assertNotSymlinkIfExists(configToml, 'Codex config.toml')
    ? readRegularFileBounded(configToml, MAX_CONFIG_BYTES, 'Codex config.toml')
    : '';
  const merged = mergeCodexConfigToml(existing, PLUGIN_ID, REPO_URL);
  if (merged.changed || !existing) {
    writeAtomicNoFollow(configToml, merged.content, 'Codex config.toml', 0o600);
  }
  return { id: 'codex', harness: HARNESS_LABELS.codex, detected: true, binary: binPath || codexRoot, action: `cache synced -> v${version}` };
}

function syncGrok(binPath, home, version, commitSha, opts) {
  const grokRoot = path.join(home, '.grok');
  if (!binPath && !pathExistsOrSymlink(grokRoot)) {
    return { id: 'grok', harness: HARNESS_LABELS.grok, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'grok', harness: HARNESS_LABELS.grok, detected: true, binary: binPath || grokRoot, action: `would update to v${version}` };
  }
  assertNoAncestorSymlinks(grokRoot, 'Grok config directory');
  const installedDir = path.join(grokRoot, 'installed-plugins');
  fs.mkdirSync(installedDir, { recursive: true });

  // Prune duplicate tinfoil-* directories before writing canonical folder
  const targetFolder = `${PLUGIN_ID}-local`;
  for (const ent of fs.readdirSync(installedDir)) {
    if (ent.startsWith(`${PLUGIN_ID}-`) && ent !== targetFolder) {
      const p = path.join(installedDir, ent);
      try {
        const st = fs.lstatSync(p);
        if (!st.isSymbolicLink() && st.isDirectory()) fs.rmSync(p, { recursive: true, force: true });
      } catch { /* ignore */ }
    }
  }

  const targetPath = path.join(installedDir, targetFolder);
  copyTreeFiltered(ROOT, targetPath, 'Grok installed plugin directory');
  if (String(opts.env.CREW_GROK_MODE || '').toLowerCase() === 'skills') {
    applyAntigravityMode(targetPath, 'skills');
  }

  const regFile = path.join(installedDir, 'registry.json');
  const reg = assertNotSymlinkIfExists(regFile, 'Grok registry.json')
    ? readJsonObjectBounded(regFile, MAX_CONFIG_BYTES, 'Grok registry.json')
    : { version: 1, repos: {} };
  if (!isPlainObject(reg.repos)) reg.repos = {};
  const nowIso = new Date().toISOString();
  reg.repos[targetFolder] = {
    kind: { type: 'Git', url: REPO_URL, commit: commitSha || 'HEAD' },
    installed_at: nowIso,
    updated_at: nowIso,
    path: targetPath,
    plugins: { [PLUGIN_ID]: {} },
  };
  writeAtomicNoFollow(regFile, JSON.stringify(reg, null, 2) + '\n', 'Grok registry.json', 0o600);

  const cfgFile = path.join(grokRoot, 'config.toml');
  const existingCfg = assertNotSymlinkIfExists(cfgFile, 'Grok config.toml')
    ? readRegularFileBounded(cfgFile, MAX_CONFIG_BYTES, 'Grok config.toml')
    : '';
  const updatedCfg = mergeGrokEnabledPluginsToml(existingCfg, PLUGIN_ID);
  if (!existingCfg || updatedCfg !== existingCfg) {
    writeAtomicNoFollow(cfgFile, updatedCfg, 'Grok config.toml', 0o600);
  }

  return { id: 'grok', harness: HARNESS_LABELS.grok, detected: true, binary: binPath || grokRoot, action: `synced ${targetFolder} & enabled in config.toml -> v${version}` };
}

function syncAntigravity(binPath, home, version, opts) {
  const agyPluginsRoot = path.join(home, '.gemini', 'config', 'plugins');
  const agyPluginDir = path.join(agyPluginsRoot, PLUGIN_ID);
  if (!binPath && !pathExistsOrSymlink(agyPluginsRoot)) {
    return { id: 'antigravity', harness: HARNESS_LABELS.antigravity, detected: false, action: 'skipped (not installed)' };
  }
  const mode = String(opts.antigravityMode || opts.env.CREW_ANTIGRAVITY_MODE || 'skills').toLowerCase() === 'agents' ? 'agents' : 'skills';
  if (opts.dryRun) {
    return { id: 'antigravity', harness: HARNESS_LABELS.antigravity, detected: true, binary: binPath || agyPluginDir, action: `would update to v${version} (mode=${mode})` };
  }
  assertNoAncestorSymlinks(agyPluginDir, 'Antigravity plugin directory');
  copyTreeFiltered(ROOT, agyPluginDir, 'Antigravity plugin directory');
  applyAntigravityMode(agyPluginDir, mode);
  return { id: 'antigravity', harness: HARNESS_LABELS.antigravity, detected: true, binary: binPath || agyPluginDir, action: `synced ~/.gemini/config/plugins/${PLUGIN_ID} -> v${version} (mode=${mode})` };
}

function syncGeminiCli(binPath, home, version, opts) {
  const geminiExtRoot = path.join(home, '.gemini', 'extensions');
  if (!binPath && !pathExistsOrSymlink(geminiExtRoot)) {
    return { id: 'gemini', harness: HARNESS_LABELS.gemini, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'gemini', harness: HARNESS_LABELS.gemini, detected: true, binary: binPath || geminiExtRoot, action: `would update to v${version}` };
  }
  const extDir = path.join(geminiExtRoot, PLUGIN_ID);
  assertNoAncestorSymlinks(extDir, 'Gemini extension directory');
  copyTreeFiltered(ROOT, extDir, 'Gemini extension directory');
  return { id: 'gemini', harness: HARNESS_LABELS.gemini, detected: true, binary: binPath || extDir, action: `synced ~/.gemini/extensions/${PLUGIN_ID} -> v${version}` };
}

function syncCopilotCli(binPath, version, opts) {
  if (!binPath) {
    return { id: 'copilot', harness: HARNESS_LABELS.copilot, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'copilot', harness: HARNESS_LABELS.copilot, detected: true, binary: binPath, action: `would update to v${version}` };
  }
  runCliSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.env);
  const up = runCliSafe(binPath, ['plugin', 'update', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.env);
  if (!up.ok) runCliSafe(binPath, ['plugin', 'install', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.env);
  return { id: 'copilot', harness: HARNESS_LABELS.copilot, detected: true, binary: binPath, action: `CLI updated -> v${version}` };
}

function syncPi(bins, home, version, opts) {
  const piBin = bins.pi || bins.omp;
  const piRoot = path.join(home, '.pi', 'agent');
  const piExtDir = path.join(piRoot, 'extensions');
  const hasDir = pathExistsOrSymlink(piRoot) || pathExistsOrSymlink(piExtDir);
  if (!piBin && !hasDir) {
    return { id: 'pi', harness: HARNESS_LABELS.pi, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'pi', harness: HARNESS_LABELS.pi, detected: true, binary: piBin || piExtDir, action: `would sync ~/.pi/agent/extensions/${PLUGIN_ID} -> v${version}` };
  }
  const destDir = path.join(piExtDir, PLUGIN_ID);
  assertNoAncestorSymlinks(destDir, 'Pi extension directory');
  copyTreeFiltered(ROOT, destDir, 'Pi extension directory');
  return { id: 'pi', harness: HARNESS_LABELS.pi, detected: true, synced: true, binary: piBin || destDir, action: `synced ~/.pi/agent/extensions/${PLUGIN_ID} -> v${version}` };
}

function syncOpenCode(bins, home, version, opts) {
  const ocBin = bins.opencode || bins.kilo;
  const ocRoot = path.join(home, '.config', 'opencode');
  const ocDir = path.join(ocRoot, 'plugins');
  if (!ocBin && !pathExistsOrSymlink(ocRoot)) {
    return { id: 'opencode', harness: HARNESS_LABELS.opencode, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'opencode', harness: HARNESS_LABELS.opencode, detected: true, binary: ocBin || ocDir, action: `would sync ${PLUGIN_ID}/ + ${PLUGIN_ID}.mjs loader -> v${version}` };
  }
  assertNoAncestorSymlinks(ocDir, 'OpenCode plugins directory');
  const pkgDest = path.join(ocDir, PLUGIN_ID);
  copyTreeFiltered(ROOT, pkgDest, 'OpenCode plugin package directory');
  const loaderShim = `// Auto-generated TinFoil OpenCode loader shim (v${version})\nexport { default } from './${PLUGIN_ID}/.opencode/plugins/${PLUGIN_ID}.mjs';\n`;
  writeAtomicNoFollow(path.join(ocDir, `${PLUGIN_ID}.mjs`), loaderShim, 'OpenCode plugin loader shim', 0o644);
  return { id: 'opencode', harness: HARNESS_LABELS.opencode, detected: true, binary: ocBin || ocDir, action: `synced ${PLUGIN_ID}/ + loader -> v${version}` };
}

// §4.5 Atomic Drop-In Presence Registration:
// Validates crew-persona.json, strips installerTargets and tooling (Rust #[serde(deny_unknown_fields)]),
// writes $CREW_CONFIG_DIR/registry/personas/tinfoil.json, and appends Crew's exact presence.jsonl schema.
function registerPersonaPresence(options = {}) {
  const env = options.env || process.env;
  const dryRun = Boolean(options.dryRun);
  const manifestPath = options.manifestPath || PERSONA_MANIFEST_FILE;

  const rawManifest = readRegularFileBounded(manifestPath, MAX_MANIFEST_BYTES, 'crew-persona.json');
  const validated = validatePersonaDescriptor(rawManifest, { fromRegistry: false });
  if (!validated.valid) {
    throw new Error(`Invalid crew-persona.json: ${validated.reason}`);
  }
  const manifestObj = JSON.parse(rawManifest);
  if (!isPlainObject(manifestObj)) {
    throw new Error('Invalid crew-persona.json: expected JSON object');
  }
  delete manifestObj.installerTargets;
  delete manifestObj.tooling;
  const desc = validated.descriptor;
  const registryCheck = validatePersonaDescriptor(JSON.stringify(manifestObj), {
    expectedStem: desc.id,
    fromRegistry: true,
  });
  if (!registryCheck.valid) {
    throw new Error(`Invalid registry persona descriptor: ${registryCheck.reason}`);
  }

  const crewDir = getCrewConfigDir(env);
  const personasDir = getPersonasRegistryDir(env);
  const targetPath = path.join(personasDir, `${desc.id}.json`);
  const presencePath = getPresenceLogPath(env);
  const alreadyExists = pathExistsOrSymlink(targetPath);

  if (dryRun) {
    return {
      registered: false,
      dryRun: true,
      id: desc.id,
      crewConfigDir: crewDir,
      targetPath,
      presencePath,
      action: `would register ${targetPath} + append ${presencePath}`,
    };
  }

  assertNoAncestorSymlinks(targetPath, 'Crew persona descriptor');
  assertNoAncestorSymlinks(presencePath, 'Crew presence log');

  fs.mkdirSync(personasDir, { recursive: true, mode: 0o700 });
  writeAtomicNoFollow(targetPath, JSON.stringify(manifestObj, null, 2) + '\n', 'Crew persona descriptor', 0o600);

  // Crew canonical presence.jsonl schema (matches Crew/scripts/install-crew.js:2305-2316)
  const presenceRecord = {
    event: alreadyExists ? 'persona_updated' : 'persona_installed',
    id: desc.id,
    kind: desc.kind,
    squad: desc.squad,
    version: desc.version,
    pipelinePriority: desc.pipelinePriority,
    storeFile: desc.storeFile,
    wireEnvelope: desc.wireEnvelope,
    enclaveAware: Boolean(desc.enclaveAware),
    timestamp: new Date().toISOString(),
  };
  const censorErr = checkCrewStoreJson(presenceRecord);
  if (censorErr) {
    throw new Error(`Refusing uncensored presence.jsonl record: ${censorErr}`);
  }
  const presenceLine = JSON.stringify(presenceRecord).replace(/\r/g, '') + '\n';
  if (containsUuid(presenceLine)) {
    throw new Error('Refusing static UUID in presence.jsonl record (INV-17)');
  }
  if (Buffer.byteLength(presenceLine, 'utf8') >= MAX_PRESENCE_LINE_BYTES) {
    throw new Error(`Presence event exceeds < ${MAX_PRESENCE_LINE_BYTES} UTF-8 bytes`);
  }
  appendNoFollow(presencePath, presenceLine, 'Crew presence log', 0o600);

  return {
    registered: true,
    dryRun: false,
    id: desc.id,
    crewConfigDir: crewDir,
    targetPath,
    presencePath,
    event: presenceRecord,
    action: `registered ${targetPath}`,
  };
}

function parseHarnessTokens(rawValue, flagName = '--harness') {
  if (typeof rawValue !== 'string' || !rawValue.trim()) {
    throw new Error(`Invalid ${flagName}: expected non-empty harness ID or CSV (${SUPPORTED_HARNESSES.join(', ')})`);
  }
  const parts = rawValue.split(',');
  if (parts.some((p) => !p.trim())) {
    throw new Error(`Invalid ${flagName}: empty harness ID in "${rawValue.slice(0, 80)}"`);
  }
  const ids = [];
  for (const part of parts) {
    const id = part.trim().toLowerCase();
    if (!HARNESS_ALLOWLIST.has(id)) {
      throw new Error(`Invalid ${flagName} "${id}": allowed harnesses are ${SUPPORTED_HARNESSES.join(', ')}`);
    }
    ids.push(id);
  }
  return ids;
}

function normalizeSelectedHarnesses(harnesses) {
  if (harnesses === undefined || harnesses === null) return null;
  const rawList = typeof harnesses === 'string' ? parseHarnessTokens(harnesses, '--harness') : harnesses;
  if (!Array.isArray(rawList) || rawList.length === 0) {
    throw new Error(`Invalid harnesses selection: expected non-empty list (${SUPPORTED_HARNESSES.join(', ')})`);
  }
  const unique = [];
  for (const entry of rawList) {
    for (const id of parseHarnessTokens(String(entry), '--harness')) {
      if (!unique.includes(id)) unique.push(id);
    }
  }
  return unique;
}

function parseCliArgs(argv = []) {
  const opts = { dryRun: false, json: false, help: false, harnesses: null, antigravityMode: undefined };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = String(argv[i]);
    if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--no-pull') { /* accepted for Crew install-crew.js compatibility */ }
    else if (arg === '--antigravity-skills') opts.antigravityMode = 'skills';
    else if (arg === '--antigravity-agents') opts.antigravityMode = 'agents';
    else if (arg.startsWith('--antigravity-mode=')) {
      const modeVal = arg.slice('--antigravity-mode='.length).trim().toLowerCase();
      if (modeVal !== 'skills' && modeVal !== 'agents') {
        throw new Error(`Invalid --antigravity-mode "${modeVal}": expected "skills" or "agents"`);
      }
      opts.antigravityMode = modeVal;
    }
    else if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--harness' || arg === '--harnesses' || arg.startsWith('--harness=') || arg.startsWith('--harnesses=')) {
      const hasEq = arg.includes('=');
      const flagName = hasEq ? arg.slice(0, arg.indexOf('=')) : arg;
      const rawVal = hasEq ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      const parsedIds = parseHarnessTokens(rawVal, flagName);
      opts.harnesses = opts.harnesses || [];
      for (const id of parsedIds) {
        if (!opts.harnesses.includes(id)) opts.harnesses.push(id);
      }
    } else {
      throw new Error(`Unknown installer option: ${arg.slice(0, 80)}`);
    }
  }
  return opts;
}

function formatUsage() {
  return [
    'Usage: node scripts/install-all.js [options]',
    '',
    'Options:',
    `  --harness <id[,id...]>           Target only selected harness(es): ${SUPPORTED_HARNESSES.join(', ')} (repeatable)`,
    '  --dry-run                        Inspect detected harnesses & registry without writing files',
    '  --antigravity-mode=skills|agents Configure Antigravity 1x skills mode (default) vs 4x custom agents',
    '  --no-pull                        Compatibility flag (installer never mutates git remote)',
    '  --json                           Emit machine-readable JSON output',
    '  -h, --help                       Show this help message',
  ].join('\n');
}

function syncCliShim(home, opts) {
  const binDir = path.join(home, '.local', 'bin');
  const isWin = process.platform === 'win32';
  const shimPath = path.join(binDir, isWin ? 'tinfoil.cmd' : 'tinfoil');
  const cliPath = path.join(ROOT, 'engine', 'cli.js');
  const content = isWin
    ? `@echo off\r\nnode "${cliPath}" %*\r\n`
    : `#!/usr/bin/env sh\nexec node "${cliPath}" "$@"\n`;

  if (opts.dryRun) {
    return {
      targetPath: shimPath,
      action: `would install CLI shim ${shimPath}`,
    };
  }
  fs.mkdirSync(binDir, { recursive: true });
  writeAtomicNoFollow(shimPath, content, 'tinfoil CLI shim', isWin ? 0o644 : 0o755, home);
  if (!isWin) {
    try { fs.chmodSync(shimPath, 0o755); } catch { /* ignore */ }
  }
  return {
    targetPath: shimPath,
    action: `installed CLI shim ${shimPath}`,
  };
}

function syncAllHarnesses(options = {}) {
  const env = options.env || process.env;
  const dryRun = Boolean(options.dryRun);
  const home = getHomeDir(env);
  const selectedHarnesses = normalizeSelectedHarnesses(
    options.harnesses !== undefined ? options.harnesses : options.harness
  );
  const selectedSet = selectedHarnesses ? new Set(selectedHarnesses) : null;
  const shouldSync = (id) => !selectedSet || selectedSet.has(id);

  const version = readCurrentVersion();
  const commitSha = getLatestCommitSha(env);

  const bins = {
    claude: shouldSync('claude') ? findBinaryOnPath('claude', env) : null,
    codex: shouldSync('codex') ? findBinaryOnPath('codex', env) : null,
    copilot: shouldSync('copilot') ? findBinaryOnPath('copilot', env) : null,
    grok: shouldSync('grok') ? findBinaryOnPath('grok', env) : null,
    agy: shouldSync('antigravity') ? findBinaryOnPath('agy', env) : null,
    gemini: shouldSync('gemini') ? findBinaryOnPath('gemini', env) : null,
    pi: shouldSync('pi') ? findBinaryOnPath('pi', env) : null,
    omp: shouldSync('pi') ? findBinaryOnPath('omp', env) : null,
    opencode: shouldSync('opencode') ? findBinaryOnPath('opencode', env) : null,
    kilo: shouldSync('opencode') ? findBinaryOnPath('kilo', env) : null,
  };

  const opts = { env, dryRun, antigravityMode: options.antigravityMode };
  const results = [];
  const errors = [];

  const runHarnessSync = (id, fn) => {
    try {
      const res = fn();
      if (res && res.error) errors.push({ id, harness: res.harness || HARNESS_LABELS[id], error: res.error });
      results.push(res);
    } catch (err) {
      const msg = err && err.message ? err.message : String(err);
      errors.push({ id, harness: HARNESS_LABELS[id], error: msg });
      results.push({ id, harness: HARNESS_LABELS[id], detected: true, error: msg, action: `error: ${msg}` });
    }
  };

  if (shouldSync('claude')) runHarnessSync('claude', () => syncClaudeCode(bins.claude, home, version, commitSha, opts));
  if (shouldSync('codex')) runHarnessSync('codex', () => syncCodex(bins.codex, home, version, opts));
  if (shouldSync('grok')) runHarnessSync('grok', () => syncGrok(bins.grok, home, version, commitSha, opts));
  if (shouldSync('antigravity')) runHarnessSync('antigravity', () => syncAntigravity(bins.agy, home, version, opts));
  if (shouldSync('gemini')) runHarnessSync('gemini', () => syncGeminiCli(bins.gemini, home, version, opts));
  if (shouldSync('copilot')) runHarnessSync('copilot', () => syncCopilotCli(bins.copilot, version, opts));
  if (shouldSync('pi')) runHarnessSync('pi', () => syncPi(bins, home, version, opts));
  if (shouldSync('opencode')) runHarnessSync('opencode', () => syncOpenCode(bins, home, version, opts));
  if (shouldSync('cursor')) {
    runHarnessSync('cursor', () => {
      const r = syncCursorHarness({ rootDir: ROOT, pluginId: PLUGIN_ID, version, env, home, dryRun, syncItems: SYNC_ITEMS });
      return { ...r, id: 'cursor', harness: r.harness || HARNESS_LABELS.cursor };
    });
  }

  const presence = registerPersonaPresence({ env, dryRun });
  const cliShim = syncCliShim(home, opts);

  return {
    persona: PLUGIN_ID,
    version,
    platform: `${process.platform} (${os.arch()})`,
    dryRun,
    selectedHarnesses,
    presence,
    cliShim,
    errors,
    results,
  };
}

function formatSyncReport(report) {
  const lines = [
    `TinFoil 9-Harness Installer & Crew Registry Sync (v${report.version} · ${report.platform}${report.dryRun ? ' · DRY RUN' : ''})`,
    '─'.repeat(86),
  ];
  for (const r of report.results) {
    const icon = r.error ? '✗' : r.detected ? '✓' : '○';
    const label = String(r.harness || HARNESS_LABELS[r.id] || r.id).padEnd(20, ' ');
    lines.push(`  ${icon} ${label} : ${r.action}`);
  }
  lines.push('─'.repeat(86));
  const updated = report.results.filter((r) => r.detected && !r.error).length;
  lines.push(`  Harnesses detected: ${updated} / ${report.results.length}`);
  if (report.cliShim && report.cliShim.targetPath) {
    lines.push(`  CLI Binary        : ${report.cliShim.action}`);
  }
  if (report.presence && report.presence.targetPath) {
    lines.push(`  Crew Registry     : ${report.presence.action}`);
  }
  return lines.join('\n');
}

if (require.main === module) {
  let cliOpts;
  try {
    cliOpts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  }
  if (cliOpts.help) {
    process.stdout.write(formatUsage() + '\n');
    process.exit(0);
  }
  let report;
  try {
    report = syncAllHarnesses(cliOpts);
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  }
  if (cliOpts.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    process.stdout.write(formatSyncReport(report) + '\n');
  }
  if (report.errors && report.errors.length > 0) process.exitCode = 1;
}

module.exports = {
  SUPPORTED_HARNESSES,
  HARNESS_LABELS,
  SYNC_ITEMS,
  parseHarnessTokens,
  normalizeSelectedHarnesses,
  mergeGrokEnabledPluginsToml,
  mergeCodexConfigToml,
  applyAntigravityMode,
  parseCliArgs,
  formatUsage,
  registerPersonaPresence,
  syncAllHarnesses,
  formatSyncReport,
};
