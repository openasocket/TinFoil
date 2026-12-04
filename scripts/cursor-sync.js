'use strict';
// Cross-platform Cursor IDE / CLI sync helper for TinFoil (scripts/cursor-sync.js).
// Zero external dependencies, zero shell interpolation, fail-closed symlink checks,
// and idempotent multi-persona merging into ~/.cursor/hooks.json.

const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  assertNoSymlinksInTree,
  readRegularFileBounded,
  readJsonObjectBounded,
  isPlainObject,
  writeAtomicNoFollow,
  copyTreeSafe,
  filterWindowsPathext,
} = require('../lib/fs-safe');

const MAX_PATH_ENTRIES = 128;
const MAX_SYNC_FILE_BYTES = 1024 * 1024;
const MAX_HOOKS_JSON_BYTES = 1024 * 1024;
const UNSAFE_ADAPTER_PATH_RE = /["$`\x00-\x1f\x7f;|&<>%^!]/;

const CURSOR_EVENTS = [
  { event: 'sessionStart' },
  { event: 'subagentStart' },
  { event: 'beforeSubmitPrompt' },
  { event: 'beforeShellExecution' },
  { event: 'preToolUse', matcher: 'Write|Edit|MultiEdit|StrReplace|NotebookEdit|apply_patch|write_file|edit_file|delete_file|remove_file|rename_file|move_file|search_replace|Shell|Bash|run_terminal_cmd' },
];

function assertSafeAdapterPath(adapterPath) {
  if (typeof adapterPath !== 'string' || !adapterPath.trim()) {
    throw new Error('Invalid Cursor hook adapter path: expected a non-empty path');
  }
  if (UNSAFE_ADAPTER_PATH_RE.test(adapterPath) || adapterPath.endsWith('\\')) {
    throw new Error('Unsafe Cursor hook adapter path: contains forbidden shell metacharacters or control characters');
  }
  return adapterPath;
}

function createPluginSyncFilter(rootDir) {
  const resolvedRoot = path.resolve(rootDir);
  return (srcPath) => {
    const base = path.basename(srcPath);
    if (base === '.DS_Store') return false;
    const rel = path.relative(resolvedRoot, path.resolve(srcPath)).split(path.sep).join('/');
    if (!rel || rel.startsWith('..')) return true;
    if (rel === '.github/workflows' || rel.startsWith('.github/workflows/')) return false;
    if (rel.startsWith('assets/') && rel.toLowerCase().endsWith('.png')) return false;
    return true;
  };
}

function resolveCursorRoot(home, env = process.env) {
  if (env && env.CURSOR_CONFIG_DIR && String(env.CURSOR_CONFIG_DIR).trim()) {
    return path.resolve(String(env.CURSOR_CONFIG_DIR).trim());
  }
  return path.join(home || os.homedir(), '.cursor');
}

function findCursorBinary(env = process.env) {
  const isWin = process.platform === 'win32';
  const home = (env && (env.HOME || env.USERPROFILE)) || os.homedir();
  const pathSep = isWin ? ';' : ':';
  const rawDirs = String((env && env.PATH) || '').split(pathSep).filter(Boolean).slice(0, MAX_PATH_ENTRIES);
  const extraDirs = isWin
    ? [path.join(home, 'AppData', 'Local', 'Programs', 'cursor', 'resources', 'app', 'bin')]
    : ['/usr/local/bin', '/opt/homebrew/bin', path.join(home, '.local', 'bin')];
  const dirs = [...new Set([...rawDirs, ...extraDirs])];
  const winExts = isWin ? filterWindowsPathext(env && env.PATHEXT) : [''];
  const baseNames = ['cursor', 'cursor-agent'];
  const names = isWin ? baseNames.flatMap((b) => winExts.map((ext) => `${b}${ext}`)) : baseNames;

  for (const dir of dirs) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      try {
        if (!fs.statSync(candidate).isFile()) continue;
        if (!isWin) fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      } catch { /* next */ }
    }
  }
  return null;
}

function mergeCursorHooksJson(existing, pluginId, pluginDir) {
  if (existing !== undefined && existing !== null && !isPlainObject(existing)) {
    throw new Error('Invalid Cursor hooks.json: expected a JSON object');
  }
  const base = existing ? { ...existing } : {};
  if (base.hooks !== undefined && !isPlainObject(base.hooks)) {
    throw new Error('Invalid Cursor hooks.json: expected "hooks" to be a plain object');
  }
  base.version = 1;
  const hooks = base.hooks ? { ...base.hooks } : {};
  const adapterPath = assertSafeAdapterPath(path.join(pluginDir, 'hooks', 'cursor-adapter.js'));
  const marker = `/${pluginId}/hooks/cursor-adapter.js`;
  const winMarker = `\\${pluginId}\\hooks\\cursor-adapter.js`;

  for (const spec of CURSOR_EVENTS) {
    const prev = Array.isArray(hooks[spec.event]) ? hooks[spec.event] : [];
    const filtered = prev.filter((item) => {
      if (!item || typeof item !== 'object') return true;
      const cmd = String(item.command || '');
      return !cmd.includes(marker) && !cmd.includes(winMarker) && item._crewPersona !== pluginId;
    });
    const entry = { command: `node "${adapterPath}" ${spec.event}`, timeout: 10 };
    if (spec.matcher) entry.matcher = spec.matcher;
    filtered.push(entry);
    hooks[spec.event] = filtered;
  }

  base.hooks = hooks;
  return base;
}

function syncCursorHarness({ rootDir, pluginId = 'tinfoil', version, env = process.env, home, dryRun = false, syncItems = [] }) {
  const resolvedHome = home || (env && (env.HOME || env.USERPROFILE)) || os.homedir();
  const cursorRoot = resolveCursorRoot(resolvedHome, env);
  const binPath = findCursorBinary(env);

  assertNoAncestorSymlinks(cursorRoot, 'cursor config dir');
  const cursorRootStat = assertNotSymlinkIfExists(cursorRoot, 'cursor config dir');
  if (cursorRootStat && !cursorRootStat.isDirectory()) {
    throw new Error(`Expected directory at cursor config dir: ${cursorRoot}`);
  }
  const hasDir = Boolean(cursorRootStat);

  if (!binPath && !hasDir) {
    return { harness: 'Cursor', id: 'cursor', detected: false, status: 'skipped', action: 'skipped (not installed)' };
  }
  if (dryRun) {
    return {
      harness: 'Cursor',
      id: 'cursor',
      detected: true,
      binary: binPath || cursorRoot,
      status: 'would-sync',
      action: `would sync plugin, rules, skills, agents & hooks -> v${version}`,
    };
  }

  fs.mkdirSync(cursorRoot, { recursive: true });
  const pluginDest = path.join(cursorRoot, 'plugins', pluginId);
  assertNoAncestorSymlinks(pluginDest, 'cursor plugin dir', cursorRoot);
  assertNoSymlinksInTree(pluginDest, 'cursor plugin dir');

  const items = syncItems.length > 0
    ? syncItems
    : ['AGENTS.md', 'README.md', 'package.json', 'crew-persona.json', 'lib', 'engine', '.cursor-plugin', 'rules', 'skills', 'agents', 'hooks', 'assets'];
  copyTreeSafe(rootDir, pluginDest, {
    items,
    filter: createPluginSyncFilter(rootDir),
    label: 'cursor plugin dir',
    stopDir: cursorRoot,
  });

  // Sync skills into ~/.cursor/skills/<skill-name>
  const srcSkills = path.join(rootDir, 'skills');
  if (fs.existsSync(srcSkills)) {
    const destSkills = path.join(cursorRoot, 'skills');
    assertNoAncestorSymlinks(destSkills, 'cursor skills dir', cursorRoot);
    fs.mkdirSync(destSkills, { recursive: true });
    for (const ent of fs.readdirSync(srcSkills, { withFileTypes: true })) {
      if (!ent.isDirectory()) continue;
      const skillSrc = path.join(srcSkills, ent.name);
      if (!fs.existsSync(path.join(skillSrc, 'SKILL.md'))) continue;
      copyTreeSafe(skillSrc, path.join(destSkills, ent.name), {
        filter: (p) => path.basename(p) !== '.DS_Store',
        label: `cursor skill ${ent.name}`,
        stopDir: cursorRoot,
      });
    }
  }

  // Sync agents into ~/.cursor/agents/
  const srcAgents = path.join(rootDir, 'agents');
  if (fs.existsSync(srcAgents)) {
    const destAgents = path.join(cursorRoot, 'agents');
    assertNoAncestorSymlinks(destAgents, 'cursor agents dir', cursorRoot);
    fs.mkdirSync(destAgents, { recursive: true });
    for (const ent of fs.readdirSync(srcAgents, { withFileTypes: true })) {
      if (!ent.isFile() || !ent.name.endsWith('.md')) continue;
      const content = readRegularFileBounded(path.join(srcAgents, ent.name), MAX_SYNC_FILE_BYTES, ent.name, rootDir);
      writeAtomicNoFollow(path.join(destAgents, ent.name), content, `cursor agent ${ent.name}`, 0o644, cursorRoot);
    }
  }

  // Sync MDC rules into ~/.cursor/rules/
  const srcRules = path.join(rootDir, 'rules');
  if (fs.existsSync(srcRules)) {
    const destRules = path.join(cursorRoot, 'rules');
    assertNoAncestorSymlinks(destRules, 'cursor rules dir', cursorRoot);
    fs.mkdirSync(destRules, { recursive: true });
    for (const ent of fs.readdirSync(srcRules, { withFileTypes: true })) {
      if (!ent.isFile() || !ent.name.endsWith('.mdc')) continue;
      const content = readRegularFileBounded(path.join(srcRules, ent.name), MAX_SYNC_FILE_BYTES, ent.name, rootDir);
      writeAtomicNoFollow(path.join(destRules, ent.name), content, `cursor rule ${ent.name}`, 0o644, cursorRoot);
    }
  }

  const hooksFile = path.join(cursorRoot, 'hooks.json');
  const hooksStat = assertNotSymlinkIfExists(hooksFile, 'Cursor hooks.json');
  const existingHooks = hooksStat !== null
    ? readJsonObjectBounded(hooksFile, MAX_HOOKS_JSON_BYTES, 'Cursor hooks.json', cursorRoot)
    : {};
  const mergedHooks = mergeCursorHooksJson(existingHooks, pluginId, pluginDest);
  writeAtomicNoFollow(hooksFile, JSON.stringify(mergedHooks, null, 2) + '\n', 'Cursor hooks.json', 0o600, cursorRoot);

  return {
    harness: 'Cursor',
    id: 'cursor',
    detected: true,
    binary: binPath || cursorRoot,
    status: 'synced',
    targets: [pluginDest],
    action: `synced plugin, rules, skills, agents & hooks -> v${version}`,
  };
}

module.exports = {
  CURSOR_EVENTS,
  assertSafeAdapterPath,
  resolveCursorRoot,
  findCursorBinary,
  mergeCursorHooksJson,
  syncCursorHarness,
};
