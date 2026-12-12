'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { performance } = require('perf_hooks');

const ROOT = path.resolve(__dirname, '..');
const autoUpdate = require('../lib/auto-update');
const { runCli } = require('../engine/cli');
const { handleSessionStart } = require('../hooks/session-start');

function makeEnvSandbox(extra = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-autoupdate-test-'));
  const home = path.join(root, 'home');
  const crewDir = path.join(root, 'crew-config');
  const stateDir = path.join(root, 'state');
  const workspace = path.join(root, 'workspace');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(crewDir, { recursive: true });
  fs.mkdirSync(stateDir, { recursive: true });
  fs.mkdirSync(workspace, { recursive: true });

  const env = {
    PATH: process.env.PATH || '/usr/bin:/bin',
    HOME: home,
    CREW_CONFIG_DIR: crewDir,
    TINFOIL_STATE_DIR: stateDir,
    ...extra,
  };

  return {
    root,
    home,
    crewDir,
    stateDir,
    workspace,
    env,
    cleanup: () => fs.rmSync(root, { recursive: true, force: true }),
  };
}

function makeFakePkgRoot(dir, version = '0.2.5') {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'tinfoil', version }, null, 2) + '\n');
  fs.writeFileSync(path.join(dir, 'crew-persona.json'), JSON.stringify({ id: 'tinfoil', version }, null, 2) + '\n');
  return dir;
}

test('24-hour default cadence, configurable 1..168h interval, atomic 0o600 state, symlink fail-closed, and wx lockfile', async () => {
  const sb = makeEnvSandbox({ CLAUDE_PLUGIN_ROOT: '/opt/claude/tinfoil' });
  const fakeRoot = makeFakePkgRoot(path.join(sb.root, 'pkg'), '0.2.5');
  try {
    assert.equal(autoUpdate.DEFAULT_INTERVAL_HOURS, 24);
    assert.equal(autoUpdate.MIN_INTERVAL_HOURS, 1);
    assert.equal(autoUpdate.MAX_INTERVAL_HOURS, 168);

    const paths = autoUpdate.resolveAutoUpdatePaths(sb.env);
    assert.equal(paths.statePath, path.join(sb.crewDir, 'auto-update', 'tinfoil.json'));
    assert.equal(paths.lockPath, path.join(sb.crewDir, 'auto-update', 'tinfoil.lock'));

    // Default state has 24h interval and is due on first run
    const initial = autoUpdate.readAutoUpdateState({ env: sb.env, rootDir: fakeRoot });
    assert.equal(initial.enabled, true);
    assert.equal(initial.intervalHours, 24);
    assert.equal(initial.installedVersion, '0.2.5');
    const t0 = Date.parse('2026-12-12T00:00:00.000Z');
    assert.equal(autoUpdate.isUpdateCheckDue(initial, t0).due, true);
    assert.equal(autoUpdate.isUpdateCheckDue(initial, t0).reason, 'never_checked');

    // First check runs, persists atomically at 0o600
    let fetchCalls = 0;
    const firstRes = await autoUpdate.checkAndMaybeAutoUpdate({
      env: sb.env,
      rootDir: fakeRoot,
      nowMs: t0,
      fetchLatest: async () => {
        fetchCalls += 1;
        return { ok: true, version: '0.2.5', source: 'mock' };
      },
    });
    assert.equal(firstRes.ok, true);
    assert.equal(firstRes.checked, true);
    assert.equal(firstRes.status, 'up_to_date');
    assert.equal(fetchCalls, 1);
    assert.ok(fs.existsSync(paths.statePath));
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(paths.statePath).mode & 0o777, 0o600, 'state file must be 0o600');
    }

    // 23h59m later -> still not due (zero fetch calls)
    const before24h = t0 + (24 * 60 * 60 * 1000) - 60_000;
    const notDueRes = await autoUpdate.checkAndMaybeAutoUpdate({
      env: sb.env,
      rootDir: fakeRoot,
      nowMs: before24h,
      fetchLatest: async () => {
        fetchCalls += 1;
        return { ok: true, version: '0.2.6', source: 'mock' };
      },
    });
    assert.equal(notDueRes.checked, false);
    assert.equal(notDueRes.reason, 'not_due');
    assert.equal(fetchCalls, 1);

    // 24h00m later -> due and applies update in CLI harness
    const at24h = t0 + (24 * 60 * 60 * 1000);
    let applyCalls = 0;
    const dueRes = await autoUpdate.checkAndMaybeAutoUpdate({
      env: sb.env,
      rootDir: fakeRoot,
      nowMs: at24h,
      fetchLatest: async () => {
        fetchCalls += 1;
        return { ok: true, version: '0.2.6', source: 'mock' };
      },
      applyUpdate: async ({ latestVersion }) => {
        applyCalls += 1;
        return { ok: true, method: 'release-clone-install', installedVersion: latestVersion };
      },
    });
    assert.equal(dueRes.checked, true);
    assert.equal(dueRes.updated, true);
    assert.equal(dueRes.status, 'updated');
    assert.equal(dueRes.previousVersion, '0.2.5');
    assert.equal(dueRes.installedVersion, '0.2.6');
    assert.equal(fetchCalls, 2);
    assert.equal(applyCalls, 1);

    // Configurable intervalHours bounds (1..168)
    const updatedCfg = autoUpdate.updateAutoUpdateConfig({ intervalHours: 72 }, { env: sb.env, rootDir: fakeRoot });
    assert.equal(updatedCfg.intervalHours, 72);
    assert.throws(() => autoUpdate.parseIntervalHours(0), /between 1 and 168/);
    assert.throws(() => autoUpdate.parseIntervalHours(169), /between 1 and 168/);
    assert.throws(() => autoUpdate.parseIntervalHours(12.5), /between 1 and 168/);

    // CREW_AUTO_UPDATE=0 and config enabled:false disable solo auto-update
    const envDisabledRes = await autoUpdate.checkAndMaybeAutoUpdate({
      env: { ...sb.env, CREW_AUTO_UPDATE: '0' },
      rootDir: fakeRoot,
      nowMs: at24h + (100 * 60 * 60 * 1000),
      fetchLatest: async () => { throw new Error('must not fetch when disabled'); },
    });
    assert.equal(envDisabledRes.status, 'skipped_disabled');
    assert.equal(envDisabledRes.checked, false);

    // Exclusive wx lockfile blocks concurrent checks while fresh (<5m) and reclaims stale (>=5m)
    const lockNow = Date.now();
    const release = autoUpdate.tryAcquireUpdateLock(paths.lockPath, paths.cfgDir, lockNow);
    assert.equal(typeof release, 'function');
    assert.equal(autoUpdate.tryAcquireUpdateLock(paths.lockPath, paths.cfgDir, lockNow + 60_000), null);
    const lockedRes = await autoUpdate.checkAndMaybeAutoUpdate({
      env: sb.env,
      rootDir: fakeRoot,
      nowMs: lockNow + 60_000,
      force: true,
      fetchLatest: async () => { throw new Error('must not fetch while locked'); },
    });
    assert.equal(lockedRes.status, 'locked');
    assert.equal(lockedRes.checked, false);

    // Stale lock (> 5m) is reclaimed cleanly
    const staleMtime = new Date(lockNow - autoUpdate.LOCK_STALE_MS - 10_000);
    fs.utimesSync(paths.lockPath, staleMtime, staleMtime);
    const reclaimed = autoUpdate.tryAcquireUpdateLock(paths.lockPath, paths.cfgDir, lockNow);
    assert.equal(typeof reclaimed, 'function', 'stale lock >5m must be reclaimed');
    reclaimed();
    release();

    // Symlink fail-closed on statePath and lockPath
    const decoy = path.join(sb.root, 'decoy.json');
    fs.writeFileSync(decoy, '{}');
    fs.unlinkSync(paths.statePath);
    fs.symlinkSync(decoy, paths.statePath);
    assert.throws(
      () => autoUpdate.writeAutoUpdateState({ enabled: true, intervalHours: 24 }, { env: sb.env, rootDir: fakeRoot }),
      /symlink/i
    );
    fs.symlinkSync(decoy, paths.lockPath);
    assert.equal(autoUpdate.tryAcquireUpdateLock(paths.lockPath, paths.cfgDir, lockNow), null);
  } finally {
    sb.cleanup();
  }
});

test('CrewFlashMob deferral: skips solo self-update when flashmob.json exists and persona updates are enabled, runs solo otherwise', async () => {
  const sb = makeEnvSandbox({ CLAUDE_PLUGIN_ROOT: '/opt/claude/tinfoil' });
  const fakeRoot = makeFakePkgRoot(path.join(sb.root, 'pkg'), '0.2.5');
  try {
    const regDir = path.join(sb.crewDir, 'registry', 'personas');
    const flashmobReg = path.join(regDir, 'flashmob.json');
    const flashmobCfg = path.join(sb.crewDir, 'auto-update.json');

    // 1. No flashmob.json -> solo mode active (does not defer)
    assert.equal(autoUpdate.shouldDeferToFlashmob(sb.env).defer, false);

    // 2. flashmob.json exists, no auto-update.json (CrewFlashMob defaults enabled=true, updatePersonas=true) -> defers!
    fs.mkdirSync(regDir, { recursive: true });
    fs.writeFileSync(flashmobReg, JSON.stringify({ id: 'flashmob', version: '0.8.9' }) + '\n');
    const defDefault = autoUpdate.shouldDeferToFlashmob(sb.env);
    assert.equal(defDefault.defer, true);
    assert.equal(defDefault.reason, 'flashmob_owns_persona_updates');

    let fetchCalled = false;
    const defRes = await autoUpdate.checkAndMaybeAutoUpdate({
      env: sb.env,
      rootDir: fakeRoot,
      force: true,
      fetchLatest: async () => {
        fetchCalled = true;
        return { ok: true, version: '0.2.9' };
      },
    });
    assert.equal(defRes.ok, true);
    assert.equal(defRes.checked, false);
    assert.equal(defRes.updated, false);
    assert.equal(defRes.deferred, true);
    assert.equal(defRes.status, 'deferred_to_flashmob');
    assert.equal(fetchCalled, false, 'must make zero network calls when deferred to CrewFlashMob');

    // Background trigger also skips spawning when deferred
    let spawned = false;
    const bgDef = autoUpdate.maybeSpawnBackgroundUpdateCheck({
      env: sb.env,
      rootDir: fakeRoot,
      allowInTest: true,
      spawn: () => {
        spawned = true;
        return { unref() {} };
      },
    });
    assert.equal(bgDef.spawned, false);
    assert.equal(bgDef.reason, 'deferred_to_flashmob');
    assert.equal(spawned, false);

    // 3. flashmob.json exists, auto-update.json sets enabled: false -> TinFoil runs solo!
    fs.writeFileSync(flashmobCfg, JSON.stringify({ enabled: false, updatePersonas: true }) + '\n');
    assert.equal(autoUpdate.shouldDeferToFlashmob(sb.env).defer, false);
    const soloWhenFmDisabled = await autoUpdate.checkAndMaybeAutoUpdate({
      env: sb.env,
      rootDir: fakeRoot,
      force: true,
      fetchLatest: async () => ({ ok: true, version: '0.2.5', source: 'mock' }),
    });
    assert.equal(soloWhenFmDisabled.status, 'up_to_date');
    assert.equal(soloWhenFmDisabled.checked, true);

    // 4. flashmob.json exists, auto-update.json sets updatePersonas: false -> TinFoil runs solo!
    fs.writeFileSync(flashmobCfg, JSON.stringify({ enabled: true, updatePersonas: false }) + '\n');
    assert.equal(autoUpdate.shouldDeferToFlashmob(sb.env).defer, false);

    // 5. flashmob.json exists, auto-update.json enabled + updatePersonas true, but CREW_AUTO_UPDATE_PERSONAS=0 -> does NOT defer
    fs.writeFileSync(flashmobCfg, JSON.stringify({ enabled: true, updatePersonas: true }) + '\n');
    assert.equal(autoUpdate.shouldDeferToFlashmob(sb.env).defer, true);
    assert.equal(autoUpdate.shouldDeferToFlashmob({ ...sb.env, CREW_AUTO_UPDATE_PERSONAS: '0' }).defer, false);

    // 6. Symlinked flashmob.json is rejected fail-closed (not trusted)
    const decoy = path.join(sb.root, 'decoy-fm.json');
    fs.writeFileSync(decoy, '{}');
    fs.unlinkSync(flashmobReg);
    fs.symlinkSync(decoy, flashmobReg);
    assert.equal(autoUpdate.shouldDeferToFlashmob(sb.env).defer, false);
  } finally {
    sb.cleanup();
  }
});

test('Crew Desktop (CREW_APP=1), enclave/no-network, test context, and non-CLI harness guards block network and spawning', async () => {
  const sb = makeEnvSandbox();
  const fakeRoot = makeFakePkgRoot(path.join(sb.root, 'pkg'), '0.2.5');
  try {
    // 1. Crew Desktop CREW_APP=1 ALWAYS blocks CLI harness classification, even with CLAUDE_PLUGIN_ROOT or explicit harness
    const crewAppEnv = { ...sb.env, CREW_APP: '1', CLAUDE_PLUGIN_ROOT: '/opt/claude/tinfoil' };
    assert.equal(autoUpdate.isRunningInCliHarness(crewAppEnv).isCliHarness, false);
    assert.equal(autoUpdate.isRunningInCliHarness(crewAppEnv).harness, 'crew');
    assert.equal(autoUpdate.isRunningInCliHarness(crewAppEnv, 'claude').isCliHarness, false);

    const crewBg = autoUpdate.maybeSpawnBackgroundUpdateCheck({
      env: crewAppEnv,
      rootDir: fakeRoot,
      allowInTest: true,
      spawn: () => { throw new Error('must never spawn under CREW_APP=1'); },
    });
    assert.equal(crewBg.spawned, false);
    assert.equal(crewBg.reason, 'non_cli_harness');
    assert.equal(crewBg.harness, 'crew');

    let applyCalled = false;
    const crewCheck = await autoUpdate.checkAndMaybeAutoUpdate({
      env: crewAppEnv,
      rootDir: fakeRoot,
      force: true,
      fetchLatest: async () => ({ ok: true, version: '0.2.6', source: 'mock' }),
      applyUpdate: async () => {
        applyCalled = true;
        return { ok: true };
      },
    });
    assert.equal(crewCheck.status, 'skipped_non_cli');
    assert.equal(crewCheck.updated, false);
    assert.equal(crewCheck.updateAvailable, true);
    assert.equal(applyCalled, false);

    // 2. CREW_ENCLAVE=1 and CREW_NO_NETWORK=1 hard-block both background spawn and checkAndMaybeAutoUpdate
    for (const flagEnv of [{ CREW_ENCLAVE: '1' }, { CREW_NO_NETWORK: '1' }]) {
      const env = { ...sb.env, CLAUDE_PLUGIN_ROOT: '/opt/claude/tinfoil', ...flagEnv };
      const bg = autoUpdate.maybeSpawnBackgroundUpdateCheck({
        env,
        rootDir: fakeRoot,
        allowInTest: true,
        spawn: () => { throw new Error('must never spawn in enclave/no-network'); },
      });
      assert.equal(bg.spawned, false);
      assert.equal(bg.reason, 'enclave');

      const res = await autoUpdate.checkAndMaybeAutoUpdate({
        env,
        rootDir: fakeRoot,
        force: true,
        fetchLatest: async () => { throw new Error('must never touch network in enclave/no-network'); },
      });
      assert.equal(res.status, 'skipped_enclave');
      assert.equal(res.checked, false);
    }

    // 3. Test context guard blocks background spawn unless explicitly allowed
    const testCtxBg = autoUpdate.maybeSpawnBackgroundUpdateCheck({
      env: { ...sb.env, CLAUDE_PLUGIN_ROOT: '/opt/claude/tinfoil', NODE_TEST_CONTEXT: 'child-v8' },
      rootDir: fakeRoot,
      spawn: () => { throw new Error('must never spawn in NODE_TEST_CONTEXT'); },
    });
    assert.equal(testCtxBg.spawned, false);
    assert.equal(testCtxBg.reason, 'test_context');

    // 4. Eligible CLI harness spawns detached unref'd background updater when >=24h elapsed with shell:false and stdio:'ignore'
    const spawnRecords = [];
    let unrefCalled = false;
    const okBg = autoUpdate.maybeSpawnBackgroundUpdateCheck({
      env: { ...sb.env, CODEX_THREAD_ID: 'thr-123' },
      rootDir: fakeRoot,
      nowMs: Date.now() + 25 * 60 * 60 * 1000,
      allowInTest: true,
      spawn: (bin, args, opts) => {
        spawnRecords.push({ bin, args, opts });
        return { unref: () => { unrefCalled = true; } };
      },
    });
    assert.equal(okBg.spawned, true);
    assert.equal(okBg.harness, 'codex');
    assert.equal(unrefCalled, true);
    assert.equal(spawnRecords.length, 1);
    assert.equal(spawnRecords[0].opts.detached, true);
    assert.equal(spawnRecords[0].opts.stdio, 'ignore');
    assert.equal(spawnRecords[0].opts.shell, false);
    assert.deepEqual(spawnRecords[0].args.slice(-5), ['update', 'check', '--background', '--harness', 'codex']);
  } finally {
    sb.cleanup();
  }
});

test('Safe HTTPS validation, dirty git worktree protection, hardened git clone flags, and manifest version verification', async () => {
  const sb = makeEnvSandbox({ CLAUDE_PLUGIN_ROOT: '/opt/claude/tinfoil' });
  try {
    // 1. HTTPS-only and strict host allowlist (zero network needed)
    await assert.rejects(
      () => autoUpdate.fetchJsonHttps('http://api.github.com/repos/openasocket/TinFoil/releases/latest'),
      /non-HTTPS/i
    );
    await assert.rejects(
      () => autoUpdate.fetchJsonHttps('https://evil.example.test/releases/latest'),
      /disallowed update check host/i
    );

    // 2. Strict semver validation rejects malformed or shell-injection tags
    const badTag = await autoUpdate.fetchLatestReleaseVersion({
      fetchJson: async () => ({ tag_name: 'v0.2.6; rm -rf /' }),
      noGitFallback: true,
    });
    assert.equal(badTag.ok, false);
    assert.equal(badTag.version, null);

    const goodTag = await autoUpdate.fetchLatestReleaseVersion({
      fetchJson: async () => ({ tag_name: 'v0.2.6' }),
      noGitFallback: true,
    });
    assert.equal(goodTag.ok, true);
    assert.equal(goodTag.version, '0.2.6');

    // 3. Hardened git flags and zero shell:true in lib/auto-update.js
    assert.ok(autoUpdate.HARDENED_GIT_FLAGS.includes('core.hooksPath=/dev/null'));
    assert.ok(autoUpdate.HARDENED_GIT_FLAGS.includes('core.symlinks=false'));
    assert.ok(autoUpdate.HARDENED_GIT_FLAGS.includes('protocol.file.allow=never'));
    const src = fs.readFileSync(path.join(ROOT, 'lib', 'auto-update.js'), 'utf8');
    assert.equal(/shell\s*:\s*true\b/i.test(src), false, 'lib/auto-update.js must never use shell: true');

    // 4. Dirty local git worktree MUST NEVER be overwritten — reports update_available
    const dirtyRepo = makeFakePkgRoot(path.join(sb.root, 'dirty-repo'), '0.2.5');
    execFileSync('git', ['init', '-b', 'main'], { cwd: dirtyRepo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dirtyRepo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dirtyRepo, stdio: 'ignore' });
    execFileSync('git', ['add', '.'], { cwd: dirtyRepo, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: dirtyRepo, stdio: 'ignore' });
    // Modify tracked file to make worktree dirty
    fs.appendFileSync(path.join(dirtyRepo, 'package.json'), '\n');

    const dirtyApply = autoUpdate.applyTinfoilUpdate({
      latestVersion: '0.2.6',
      rootDir: dirtyRepo,
      env: sb.env,
    });
    assert.equal(dirtyApply.ok, false);
    assert.equal(dirtyApply.skippedDirtyWorktree, true);

    const dirtyCheck = await autoUpdate.checkAndMaybeAutoUpdate({
      env: sb.env,
      rootDir: dirtyRepo,
      force: true,
      fetchLatest: async () => ({ ok: true, version: '0.2.6', source: 'mock' }),
    });
    assert.equal(dirtyCheck.ok, true);
    assert.equal(dirtyCheck.updated, false);
    assert.equal(dirtyCheck.updateAvailable, true);
    assert.equal(dirtyCheck.status, 'update_available');

    // 5. Standalone install (no .git): shallow-clones v<latest>, verifies manifest version matches tag, syncs harness copy
    const standaloneDir = makeFakePkgRoot(path.join(sb.root, 'standalone-install'), '0.2.5');
    const gitCalls = [];
    const installCalls = [];

    // 5a. Version mismatch in cloned manifest is rejected BEFORE running install-all.js
    const mismatchRes = autoUpdate.applyTinfoilUpdate({
      latestVersion: '0.2.6',
      rootDir: standaloneDir,
      env: sb.env,
      runGit: (args) => {
        gitCalls.push(args);
        const cloneDir = args[args.length - 1];
        makeFakePkgRoot(cloneDir, '0.2.5'); // mismatched!
        fs.mkdirSync(path.join(cloneDir, 'scripts'), { recursive: true });
        fs.writeFileSync(path.join(cloneDir, 'scripts', 'install-all.js'), '// stub\n');
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
      runInstall: () => {
        installCalls.push('should-not-run');
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(mismatchRes.ok, false);
    assert.match(mismatchRes.error, /mismatch/i);
    assert.equal(installCalls.length, 0);

    // 5b. Matching manifest version succeeds and invokes install-all.js
    gitCalls.length = 0;
    const matchRes = autoUpdate.applyTinfoilUpdate({
      latestVersion: '0.2.6',
      rootDir: standaloneDir,
      env: sb.env,
      runGit: (args) => {
        gitCalls.push(args);
        const cloneDir = args[args.length - 1];
        makeFakePkgRoot(cloneDir, '0.2.6');
        fs.mkdirSync(path.join(cloneDir, 'scripts'), { recursive: true });
        fs.writeFileSync(path.join(cloneDir, 'scripts', 'install-all.js'), '// stub\n');
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
      runInstall: (scriptPath, opts) => {
        installCalls.push({ scriptPath, cwd: opts.cwd });
        return { ok: true, status: 0, stdout: 'synced', stderr: '' };
      },
    });
    assert.equal(matchRes.ok, true);
    assert.equal(matchRes.method, 'release-clone-install');
    assert.equal(matchRes.installedVersion, '0.2.6');
    assert.equal(gitCalls.length, 1);
    assert.deepEqual(gitCalls[0].slice(0, 6), ['clone', '--depth', '1', '--branch', 'v0.2.6', autoUpdate.REPO_GIT_URL]);
    assert.equal(installCalls.length, 1);
    assert.ok(installCalls[0].scriptPath.endsWith(path.join('scripts', 'install-all.js')));
    // Temp clone dir must be cleaned up
    assert.equal(fs.existsSync(installCalls[0].cwd), false, 'private temp clone dir must be cleaned up');
  } finally {
    sb.cleanup();
  }
});

test('CLI update subcommand and SessionStart hook wiring (zero stdout bytes, <1ms fast-path)', async () => {
  const sb = makeEnvSandbox({ CLAUDE_PLUGIN_ROOT: '/opt/claude/tinfoil' });
  const fakeRoot = makeFakePkgRoot(path.join(sb.root, 'pkg'), '0.2.5');
  try {
    // 1. CLI `update status --json`
    const statusRes = await runCli(['update', 'status', '--json'], {
      env: sb.env,
      autoUpdate: { rootDir: fakeRoot },
    });
    assert.equal(statusRes.exitCode, 0);
    assert.equal(statusRes.data.intervalHours, 24);
    assert.equal(statusRes.data.enabled, true);
    assert.equal(statusRes.data.harness, 'claude');
    assert.ok(Buffer.byteLength(JSON.stringify(statusRes.data), 'utf8') <= autoUpdate.MAX_AUTO_UPDATE_CLI_BYTES);

    // 2. CLI `update config --interval-hours 48 --disable --json`
    const cfgRes = await runCli(['update', 'config', '--interval-hours', '48', '--disable', '--json'], {
      env: sb.env,
      autoUpdate: { rootDir: fakeRoot },
    });
    assert.equal(cfgRes.exitCode, 0);
    assert.equal(cfgRes.data.enabled, false);
    assert.equal(cfgRes.data.intervalHours, 48);

    // Re-enable for check test
    await runCli(['update', 'config', '--enable', '--interval-hours', '24'], {
      env: sb.env,
      autoUpdate: { rootDir: fakeRoot },
    });

    // 3. CLI `update check --force --json` (mocked fetchLatest, zero network)
    const chkRes = await runCli(['update', 'check', '--force', '--json'], {
      env: sb.env,
      autoUpdate: {
        rootDir: fakeRoot,
        fetchLatest: async () => ({ ok: true, version: '0.2.5', source: 'mock' }),
      },
    });
    assert.equal(chkRes.exitCode, 0);
    assert.equal(chkRes.data.status, 'up_to_date');

    // 4. CLI `update check --background` emits strictly 0 bytes on stdout (subprocess with CREW_ENCLAVE=1 for zero network)
    const bgStdout = execFileSync(
      process.execPath,
      [path.join(ROOT, 'engine', 'cli.js'), 'update', 'check', '--background'],
      {
        cwd: sb.workspace,
        env: { ...sb.env, CREW_ENCLAVE: '1' },
        encoding: 'utf8',
      }
    );
    assert.equal(bgStdout, '', 'CLI update check --background must emit 0 stdout bytes');

    // 5. SessionStart hook triggers non-blocking background updater when due, emits 0 stdout bytes in Standby
    const spawnedCalls = [];
    const oldCheckedAt = new Date(Date.now() - 25 * 60 * 60 * 1000).toISOString();
    autoUpdate.writeAutoUpdateState(
      { enabled: true, intervalHours: 24, lastCheckedAt: oldCheckedAt, lastCheckStatus: 'up_to_date' },
      { env: sb.env, rootDir: fakeRoot }
    );
    const out = handleSessionStart(
      { cwd: sb.workspace, session_id: 'hook-wiring-1' },
      sb.env,
      {
        autoUpdate: {
          rootDir: fakeRoot,
          allowInTest: true,
          spawn: (bin, args, opts) => {
            spawnedCalls.push({ bin, args, opts });
            return { unref() {} };
          },
        },
      }
    );
    assert.equal(out, '', 'Standby SessionStart must still emit 0 bytes');
    assert.equal(spawnedCalls.length, 1, 'SessionStart must trigger background updater when >=24h elapsed');

    // 6. Fast-path check when NOT due completes quickly (< 5ms even on cold filesystem; sub-ms warm)
    autoUpdate.writeAutoUpdateState(
      { enabled: true, intervalHours: 24, lastCheckedAt: new Date().toISOString(), lastCheckStatus: 'up_to_date' },
      { env: sb.env, rootDir: fakeRoot }
    );
    // Warm up once, then measure median of 20 fast-path checks
    autoUpdate.maybeSpawnBackgroundUpdateCheck({ env: sb.env, rootDir: fakeRoot, allowInTest: true });
    const samples = [];
    for (let i = 0; i < 20; i += 1) {
      const t0 = performance.now();
      const r = autoUpdate.maybeSpawnBackgroundUpdateCheck({ env: sb.env, rootDir: fakeRoot, allowInTest: true });
      samples.push(performance.now() - t0);
      assert.equal(r.spawned, false);
      assert.equal(r.reason, 'not_due');
    }
    samples.sort((a, b) => a - b);
    const medianMs = samples[Math.floor(samples.length / 2)];
    assert.ok(medianMs < 5, `fast-path median should be sub-ms/fast (< 5ms), got ${medianMs.toFixed(3)}ms`);
  } finally {
    sb.cleanup();
  }
});
