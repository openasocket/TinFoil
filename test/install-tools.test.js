'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const { SCANNER_CATALOG } = require('../engine/runner');
const {
  MAX_JSON_REPORT_BYTES,
  SCRUBBED_ENV_KEYS,
  TOOL_INSTALL_RECIPES,
  buildDatasetSyncPlan,
  buildInstallPlan,
  executeInstallPlan,
  formatJsonReport,
  parseCliArgs,
  resolveInstallCommand,
  resolveWindowsSafeInvocation,
  scrubChildEnv,
  selectTargetTools,
} = require('../scripts/install-tools');

const ROOT = path.resolve(__dirname, '..');

test('install-tools.js covers every scanner in SCANNER_CATALOG across darwin, linux, and win32', () => {
  const catalogIds = Object.keys(SCANNER_CATALOG);
  assert.equal(catalogIds.length, 20);

  for (const id of catalogIds) {
    const recipe = TOOL_INSTALL_RECIPES[id];
    assert.ok(recipe, `missing install recipe for scanner ${id}`);
    assert.match(recipe.homepage, /^https:\/\//, `${id} homepage must be HTTPS`);
    for (const plat of ['darwin', 'linux', 'win32']) {
      assert.ok(Array.isArray(recipe[plat]) && recipe[plat].length > 0, `${id} missing ${plat} install strategy`);
      for (const strat of recipe[plat]) {
        assert.ok(typeof strat.manager === 'string' && strat.manager.length > 0);
        assert.ok(Array.isArray(strat.args) && strat.args.length > 0);
        for (const arg of strat.args) {
          assert.ok(typeof arg === 'string' && !/[|;&`]/.test(arg), `${id}/${plat} arg must not contain shell metacharacters: ${arg}`);
        }
      }
    }
  }
});

test('install-tools.js builds accurate plans for macOS, Linux (sudo vs --no-sudo), and Windows', () => {
  // macOS with brew + uv covers all 20 tools with zero manual-required
  const macPlan = buildInstallPlan({
    platform: 'darwin',
    managers: { brew: '/opt/homebrew/bin/brew', uv: '/opt/homebrew/bin/uv' },
    skipDetectInstalled: true,
  });
  assert.equal(macPlan.totalSelected, 20);
  assert.equal(macPlan.toInstall, 20);
  assert.equal(macPlan.manualRequired, 0);
  assert.equal(macPlan.items.find((i) => i.id === 'zap').command, 'brew install --cask zap');
  assert.equal(macPlan.items.find((i) => i.id === 'wapiti').command, 'uv tool install wapiti3');

  // Linux with apt + sudo wraps root commands with sudo; --no-sudo falls back to user-space uv/go
  const linuxRootPlan = buildInstallPlan({
    platform: 'linux',
    managers: { apt: '/usr/bin/apt-get', sudo: '/usr/bin/sudo', uv: '/home/u/.local/bin/uv', go: '/usr/local/go/bin/go' },
    tools: ['nikto', 'ffuf', 'wapiti'],
    isRoot: false,
    noSudo: false,
    skipDetectInstalled: true,
  });
  assert.equal(linuxRootPlan.items.find((i) => i.id === 'nikto').binary, '/usr/bin/sudo');
  assert.deepEqual(linuxRootPlan.items.find((i) => i.id === 'nikto').args, ['/usr/bin/apt-get', 'install', '-y', 'nikto']);
  assert.equal(linuxRootPlan.items.find((i) => i.id === 'wapiti').binary, '/home/u/.local/bin/uv');

  const linuxNoSudoPlan = buildInstallPlan({
    platform: 'linux',
    managers: { apt: '/usr/bin/apt-get', sudo: '/usr/bin/sudo', go: '/usr/local/go/bin/go' },
    tools: ['nikto', 'ffuf'],
    isRoot: false,
    noSudo: true,
    skipDetectInstalled: true,
  });
  assert.equal(linuxNoSudoPlan.items.find((i) => i.id === 'nikto').action, 'manual-required');
  assert.equal(linuxNoSudoPlan.items.find((i) => i.id === 'ffuf').manager, 'go');

  // Windows with winget + scoop + choco + uv covers all 20 tools
  const winPlan = buildInstallPlan({
    platform: 'win32',
    managers: {
      winget: 'C:\\Windows\\System32\\winget.exe',
      scoop: 'C:\\Users\\demo\\scoop\\shims\\scoop.cmd',
      choco: 'C:\\ProgramData\\chocolatey\\bin\\choco.exe',
      uv: 'C:\\Users\\demo\\.local\\bin\\uv.exe',
    },
    skipDetectInstalled: true,
  });
  assert.equal(winPlan.totalSelected, 20);
  assert.equal(winPlan.toInstall, 20);
  assert.equal(winPlan.manualRequired, 0);
  assert.equal(winPlan.items.find((i) => i.id === 'trivy').manager, 'winget');
  assert.equal(winPlan.items.find((i) => i.id === 'ffuf').manager, 'scoop');
  assert.equal(winPlan.items.find((i) => i.id === 'nikto').manager, 'choco');
  assert.equal(winPlan.items.find((i) => i.id === 'schemathesis').manager, 'uv');

  // Windows .cmd shim with sibling .ps1 resolves to pwsh/powershell safely without cmd.exe /c
  const tmpWin = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-win-shim-'));
  const cmdShim = path.join(tmpWin, 'scoop.cmd');
  const ps1Shim = path.join(tmpWin, 'scoop.ps1');
  fs.writeFileSync(cmdShim, '@echo off\r\n');
  fs.writeFileSync(ps1Shim, '# scoop\n');
  const safeInv = resolveWindowsSafeInvocation(cmdShim, ['install', 'ffuf'], { PATH: '' }, { platform: 'win32' });
  assert.match(safeInv.binary, /powershell/i);
  assert.equal(safeInv.args[4], ps1Shim);
  assert.deepEqual(safeInv.args.slice(5), ['install', 'ffuf']);
  fs.rmSync(tmpWin, { recursive: true, force: true });
});

test('install-tools.js filters categories/tools, fails closed on unknown IDs, and executes with shell:false & scrubbed env', () => {
  assert.equal(selectTargetTools({ categories: ['static'] }).length, 12);
  assert.equal(selectTargetTools({ categories: ['dast'] }).length, 8);
  assert.deepEqual(selectTargetTools({ tools: ['nuclei', 'syft'] }), ['nuclei', 'syft']);
  assert.throws(() => selectTargetTools({ tools: ['not-a-tool'] }), /Unknown scanner tool ID/);
  assert.throws(() => selectTargetTools({ categories: ['bogus'] }), /Unknown category/);
  assert.throws(() => parseCliArgs(['--unknown-flag']), /Unknown option/);

  const scrubbed = scrubChildEnv({ PATH: '/usr/bin', NODE_OPTIONS: '--evil', LD_PRELOAD: '/tmp/x.so', DYLD_INSERT_LIBRARIES: '/tmp/y.dylib', BASH_ENV: '/tmp/b' });
  assert.equal(scrubbed.PATH, '/usr/bin');
  assert.equal('NODE_OPTIONS' in scrubbed, false);
  assert.equal('LD_PRELOAD' in scrubbed, false);
  assert.equal('DYLD_INSERT_LIBRARIES' in scrubbed, false);
  assert.equal('BASH_ENV' in scrubbed, false);

  const plan = buildInstallPlan({
    platform: 'darwin',
    managers: { brew: '/opt/homebrew/bin/brew' },
    tools: ['trivy', 'nuclei'],
    skipDetectInstalled: true,
  });

  // Dry-run executes zero spawns
  let calls = [];
  const dryRes = executeInstallPlan(plan, {
    dryRun: true,
    spawnFn: (b, a, o) => { calls.push({ b, a, o }); return { status: 0 }; },
  });
  assert.equal(calls.length, 0);
  assert.equal(dryRes.summary.wouldInstall, 2);

  // Real execution enforces shell: false and scrubbed env; fail-fast stops on error
  const failRes = executeInstallPlan(plan, {
    dryRun: false,
    failFast: true,
    env: { PATH: '/usr/bin', NODE_OPTIONS: '--inspect', LD_PRELOAD: 'bad' },
    spawnFn: (b, a, o) => {
      calls.push({ b, a, o });
      return { status: 1, stderr: 'network error' };
    },
  });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].o.shell, false);
  assert.equal('NODE_OPTIONS' in calls[0].o.env, false);
  assert.equal(failRes.summary.failed, 1);

  // CLI --dry-run --json exits 0
  const cliOut = execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'install-tools.js'), '--dry-run', '--json', '--platform', 'win32'], {
    cwd: ROOT,
    encoding: 'utf8',
  });
  const parsed = JSON.parse(cliOut);
  assert.equal(parsed.platform, 'win32');
  assert.equal(parsed.dryRun, true);
  assert.equal(parsed.summary.total, 20);
  assert.ok(resolveInstallCommand('gitleaks', { platform: 'darwin', managers: {} }).homepage.startsWith('https://'));
});

function createMockCrewBinary(binDir, markerFile) {
  fs.mkdirSync(binDir, { recursive: true });
  const isWin = process.platform === 'win32';
  const crewPath = path.join(binDir, isWin ? 'crew.cmd' : 'crew');
  if (isWin) {
    fs.writeFileSync(
      crewPath,
      `@echo off\r\necho invoked >> "${markerFile}"\r\nexit /b 99\r\n`,
      'utf8'
    );
  } else {
    fs.writeFileSync(
      crewPath,
      `#!/bin/sh\necho invoked >> "${markerFile}"\nexit 99\n`,
      { encoding: 'utf8', mode: 0o755 }
    );
    fs.chmodSync(crewPath, 0o755);
  }
  return crewPath;
}

function writeVerifiedDatasetBundle(configDir, datasetId, fileMap, extraPointer = {}) {
  const datasetDir = path.join(configDir, 'datasets', datasetId);
  fs.mkdirSync(datasetDir, { recursive: true });
  const files = [];
  for (const [relPath, content] of Object.entries(fileMap)) {
    const fullPath = path.join(datasetDir, relPath);
    fs.mkdirSync(path.dirname(fullPath), { recursive: true });
    fs.writeFileSync(fullPath, content, 'utf8');
    files.push({
      path: relPath,
      sha256: crypto.createHash('sha256').update(content, 'utf8').digest('hex'),
    });
  }
  const pointer = {
    schemaVersion: 1,
    dataset: datasetId,
    version: extraPointer.version || '2026-12-05',
    updatedAt: extraPointer.updatedAt || '2026-12-05T00:00:00Z',
    files,
    ...extraPointer,
  };
  fs.writeFileSync(path.join(datasetDir, 'current.json'), `${JSON.stringify(pointer, null, 2)}\n`, 'utf8');
  return datasetDir;
}

test('install-tools.js --datasets --dry-run --json with mocked crew binary emits exact sync argv and never spawns mutating commands', (t) => {
  const tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-ds-dry-')));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const binDir = path.join(tmp, 'bin');
  const configDir = path.join(tmp, 'crew-config');
  const markerFile = path.join(tmp, 'crew-invoked.marker');
  const crewBin = createMockCrewBinary(binDir, markerFile);

  const cliOut = execFileSync(
    process.execPath,
    [path.join(ROOT, 'scripts', 'install-tools.js'), '--datasets', '--dry-run', '--json'],
    {
      cwd: ROOT,
      encoding: 'utf8',
      env: {
        ...process.env,
        PATH: `${binDir}${path.delimiter}${process.env.PATH || ''}`,
        CREW_CONFIG_DIR: configDir,
        CREW_ENCLAVE: '',
      },
    }
  );

  assert.equal(fs.existsSync(markerFile), false, 'dry-run must never spawn mocked crew binary');
  const parsed = JSON.parse(cliOut);
  assert.equal(parsed.dryRun, true);
  assert.equal(parsed.datasetSync.enabled, true);
  assert.equal(parsed.datasetSync.includeDatasets, true);
  assert.equal(parsed.datasetSync.crewBinary, crewBin);

  const intelItem = parsed.datasetSync.results.find((r) => r.id === 'datasets-intel');
  assert.ok(intelItem, 'expected datasets-intel entry in datasetSync.results');
  assert.equal(intelItem.action, 'sync');
  assert.equal(intelItem.status, 'would-sync');
  assert.equal(intelItem.binary, crewBin);
  assert.deepEqual(intelItem.args, ['datasets', 'sync', '--dataset', 'cisa-kev-epss', '--dataset', 'osv-rustsec']);
  assert.equal(intelItem.command, 'crew datasets sync --dataset cisa-kev-epss --dataset osv-rustsec');

  // When crew binary is absent from PATH, degrade cleanly to manual-required with zero shell-pipe fallback
  const noCrewPlan = buildDatasetSyncPlan({
    env: { PATH: '', CREW_CONFIG_DIR: configDir },
    includeDatasets: true,
    includeRulesSync: false,
    includeDefaultDirs: false,
  });
  const manualItem = noCrewPlan.items.find((i) => i.id === 'datasets-intel');
  assert.equal(manualItem.action, 'manual-required');
  assert.equal(manualItem.binary, null);
  assert.deepEqual(manualItem.args, []);
  assert.doesNotMatch(manualItem.note, /curl\s+.*\|\s*sh|wget\s+.*\|\s*sh/i);
});

test('executeInstallPlan() executes dataset sync with shell:false and scrubbed child env', (t) => {
  const tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-ds-exec-')));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const binDir = path.join(tmp, 'bin');
  const configDir = path.join(tmp, 'crew-config');
  const markerFile = path.join(tmp, 'crew-invoked.marker');
  const crewBin = createMockCrewBinary(binDir, markerFile);

  const plan = buildInstallPlan({
    platform: process.platform,
    env: { PATH: binDir, CREW_CONFIG_DIR: configDir },
    includeDefaultDirs: false,
    skipTools: true,
    datasets: true,
    rulesSync: true,
  });

  const pollutedEnv = {
    PATH: binDir,
    CREW_CONFIG_DIR: configDir,
    NODE_OPTIONS: '--require=/tmp/evil.js',
    LD_PRELOAD: '/tmp/evil.so',
    LD_LIBRARY_PATH: '/tmp/evil-lib',
    DYLD_INSERT_LIBRARIES: '/tmp/evil.dylib',
    DYLD_LIBRARY_PATH: '/tmp/evil-dyld',
    BASH_ENV: '/tmp/evil-bash.sh',
    ENV: '/tmp/evil-sh.sh',
    PROMPT_COMMAND: 'echo pwned',
    GIT_SSH_COMMAND: 'sh -c pwned',
    GIT_EXEC_PATH: '/tmp/evil-git',
    BENIGN_MARKER: 'keep-me',
  };

  const calls = [];
  const report = executeInstallPlan(plan, {
    dryRun: false,
    env: pollutedEnv,
    spawnFn: (binary, args, opts) => {
      calls.push({ binary, args, opts });
      return { status: 0, stdout: 'synced', stderr: '' };
    },
  });

  assert.equal(fs.existsSync(markerFile), false, 'mocked spawnFn must intercept all subprocesses');
  assert.equal(calls.length, 3, 'expected sync invocations for datasets-intel, semgrep-rules, and nuclei-templates');
  assert.equal(calls[0].binary, crewBin);
  assert.deepEqual(calls[0].args, ['datasets', 'sync', '--dataset', 'cisa-kev-epss', '--dataset', 'osv-rustsec']);
  assert.deepEqual(calls[1].args, ['datasets', 'sync', '--dataset', 'semgrep-rules']);
  assert.deepEqual(calls[2].args, ['datasets', 'sync', '--dataset', 'nuclei-templates']);

  const requiredStrippedKeys = [
    'NODE_OPTIONS',
    'LD_PRELOAD',
    'LD_LIBRARY_PATH',
    'DYLD_INSERT_LIBRARIES',
    'DYLD_LIBRARY_PATH',
    'BASH_ENV',
    'ENV',
    'PROMPT_COMMAND',
    'GIT_SSH_COMMAND',
    'GIT_EXEC_PATH',
  ];
  for (const k of requiredStrippedKeys) {
    assert.ok(SCRUBBED_ENV_KEYS.has(k), `SCRUBBED_ENV_KEYS must include ${k}`);
  }
  for (const call of calls) {
    assert.equal(call.opts.shell, false, 'every dataset sync spawn MUST enforce shell: false');
    for (const k of requiredStrippedKeys) {
      assert.equal(k in call.opts.env, false, `${k} must be stripped from child env`);
    }
    assert.equal(call.opts.env.BENIGN_MARKER, 'keep-me');
    assert.equal(call.opts.env.CREW_CONFIG_DIR, configDir);
  }

  assert.equal(report.datasetSync.ok, true);
  assert.equal(report.datasetSync.summary.synced, 3);
  assert.equal(report.datasetSync.summary.failed, 0);
});

test('install-tools.js --datasets --rules-sync --enclave refuses remote sync while reporting local verification status cleanly', (t) => {
  const tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-ds-enclave-')));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const binDir = path.join(tmp, 'bin');
  const configDir = path.join(tmp, 'crew-config');
  const markerFile = path.join(tmp, 'crew-invoked.marker');
  createMockCrewBinary(binDir, markerFile);

  // Seed verified local cisa-kev-epss dataset and verified semgrep-rules mirror; leave nuclei-templates missing
  writeVerifiedDatasetBundle(configDir, 'cisa-kev-epss', {
    'kev.json': JSON.stringify({ vulnerabilities: [{ cveID: 'CVE-2026-0001' }] }),
  }, { version: '2026-12-05' });
  writeVerifiedDatasetBundle(configDir, 'semgrep-rules', {
    'rules/js-exec.yaml': 'rules:\n  - id: local.js.exec\n    message: avoid exec\n    severity: ERROR\n    languages: [javascript]\n    pattern: child_process.exec(...)\n',
  }, { version: '2026.12.05', root: 'rules' });

  // 1. CLI execution WITHOUT --dry-run under --enclave must still refuse all remote installs/syncs and exit 0
  const cliOut = execFileSync(
    process.execPath,
    [path.join(ROOT, 'scripts', 'install-tools.js'), '--datasets', '--rules-sync', '--enclave', '--json'],
    {
      cwd: ROOT,
      encoding: 'utf8',
      env: {
        ...process.env,
        PATH: `${binDir}${path.delimiter}${process.env.PATH || ''}`,
        CREW_CONFIG_DIR: configDir,
        CREW_ENCLAVE: '',
      },
    }
  );
  assert.equal(fs.existsSync(markerFile), false, '--enclave must never execute crew sync even without --dry-run');

  const parsed = JSON.parse(cliOut);
  assert.equal(parsed.enclave, true);
  assert.equal(parsed.datasetSync.enabled, true);
  assert.equal(parsed.datasetSync.enclave, true);
  assert.equal(parsed.datasetSync.offlineOnly, true);
  assert.ok(parsed.datasetSync.installed.includes('cisa-kev-epss'));
  assert.ok(parsed.datasetSync.installed.includes('semgrep-rules'));
  assert.ok(parsed.datasetSync.missing.includes('nuclei-templates'));
  assert.deepEqual(parsed.datasetSync.tampered, []);
  assert.equal(parsed.datasetSync.datasets['semgrep-rules'].status, 'verified');
  assert.equal(parsed.datasetSync.summary.synced, 0);
  assert.equal(parsed.datasetSync.summary.enclaveOfflineOnly, 3);
  for (const r of parsed.datasetSync.results) {
    assert.equal(r.action, 'enclave-offline-check-only');
    assert.equal(r.status, 'enclave-offline-check-only');
    assert.equal(r.binary, null);
  }

  // 2. Defense-in-depth: executeInstallPlan() with enclave:true refuses spawns even if passed a non-enclave plan
  const nonEnclavePlan = buildInstallPlan({
    platform: process.platform,
    env: { PATH: binDir, CREW_CONFIG_DIR: configDir },
    includeDefaultDirs: false,
    skipTools: true,
    datasets: true,
    rulesSync: true,
    enclave: false,
  });
  let spawnCount = 0;
  const enclaveExec = executeInstallPlan(nonEnclavePlan, {
    dryRun: false,
    enclave: true,
    env: { PATH: binDir, CREW_CONFIG_DIR: configDir },
    spawnFn: () => {
      spawnCount += 1;
      return { status: 0 };
    },
  });
  assert.equal(spawnCount, 0, 'enclave execution must refuse every remote spawn');
  assert.equal(enclaveExec.datasetSync.summary.enclaveOfflineOnly, 3);

  // 3. Tampered mirror under --enclave is detected and reported cleanly while still refusing remote sync
  fs.writeFileSync(
    path.join(configDir, 'datasets', 'semgrep-rules', 'rules', 'js-exec.yaml'),
    'rules:\n  - id: tampered\n',
    'utf8'
  );
  const tamperedPlan = buildDatasetSyncPlan({
    env: { PATH: binDir, CREW_CONFIG_DIR: configDir },
    includeDatasets: true,
    includeRulesSync: true,
    enclave: true,
    includeDefaultDirs: false,
  });
  assert.ok(tamperedPlan.inspection.tampered.includes('semgrep-rules'));
  const semgrepItem = tamperedPlan.items.find((i) => i.id === 'semgrep-rules');
  assert.equal(semgrepItem.action, 'enclave-offline-check-only');
  assert.equal(semgrepItem.mirrorStatus, 'tampered');
  assert.equal(semgrepItem.integrityOk, false);
});

test('install-tools.js static safety assertions (zero shell:true, zero curl|sh / wget|sh) and <= 8192 byte JSON cap', (t) => {
  const src = fs.readFileSync(path.join(ROOT, 'scripts', 'install-tools.js'), 'utf8');
  assert.equal(/\bshell\s*:\s*true\b/i.test(src), false, 'scripts/install-tools.js must NEVER contain shell: true');
  assert.equal(/\bcurl\b[^\n]*\|\s*(?:ba|z|da|k|a)?sh\b/i.test(src), false, 'scripts/install-tools.js must NEVER contain curl | sh');
  assert.equal(/\bwget\b[^\n]*\|\s*(?:ba|z|da|k|a)?sh\b/i.test(src), false, 'scripts/install-tools.js must NEVER contain wget | sh');
  assert.equal(/\bexecSync\b/m.test(src), false, 'scripts/install-tools.js must NEVER use shell-invoking execSync');

  const tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-ds-cap-')));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const configDir = path.join(tmp, 'crew-config');
  const binDir = path.join(tmp, 'bin');
  createMockCrewBinary(binDir, path.join(tmp, 'crew.marker'));

  const checkOut = execFileSync(
    process.execPath,
    [path.join(ROOT, 'scripts', 'install-tools.js'), '--check', '--datasets', '--rules-sync', '--json'],
    {
      cwd: ROOT,
      encoding: 'utf8',
      env: {
        ...process.env,
        PATH: `${binDir}${path.delimiter}${process.env.PATH || ''}`,
        CREW_CONFIG_DIR: configDir,
        CREW_ENCLAVE: '',
      },
    }
  );
  const checkBytes = Buffer.byteLength(checkOut, 'utf8');
  assert.ok(
    checkBytes <= MAX_JSON_REPORT_BYTES && checkBytes <= 8192,
    `--check --datasets --rules-sync --json output exceeded 8192 UTF-8 bytes (got ${checkBytes})`
  );
  const checkJson = JSON.parse(checkOut);
  assert.equal(checkJson.dryRun, true);
  assert.equal(checkJson.datasetSync.enabled, true);
  assert.equal(checkJson.datasetSync.includeDatasets, true);
  assert.equal(checkJson.datasetSync.includeRulesSync, true);

  // package.json exposes check:tools script
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts['check:tools'], 'node scripts/install-tools.js --check --datasets --rules-sync');

  // formatJsonReport strictly enforces <= maxBytes even with oversized crewBinary paths or tight caps
  const oversizedReport = {
    ...checkJson,
    datasetSync: {
      ...checkJson.datasetSync,
      crewBinary: `/opt/${'a'.repeat(4000)}/crew`,
      results: (checkJson.datasetSync.results || []).map((r) => ({
        ...r,
        binary: `/opt/${'b'.repeat(4000)}/crew`,
        command: `/opt/${'c'.repeat(4000)}/crew datasets sync`,
      })),
    },
  };
  const capped8k = formatJsonReport(oversizedReport, { maxBytes: 8192 });
  assert.ok(Buffer.byteLength(capped8k, 'utf8') <= 8192, 'formatJsonReport must enforce <= 8192 B even with oversized crewBinary');
  assert.equal(JSON.parse(capped8k).truncated, true);

  const capped512 = formatJsonReport(oversizedReport, { maxBytes: 512 });
  assert.ok(Buffer.byteLength(capped512, 'utf8') <= 512, 'formatJsonReport must enforce tight maxBytes cap');
  assert.equal(JSON.parse(capped512).truncated, true);

  // Mixed-case env scrubbing strips all 10 keys regardless of case
  const mixedScrubbed = scrubChildEnv({
    Path: 'C:\\Windows\\System32',
    node_options: '--evil',
    Ld_Preload: '/tmp/x.so',
    dyld_insert_libraries: '/tmp/y.dylib',
    Git_Ssh_Command: 'evil',
    bash_env: '/tmp/b',
    prompt_command: 'evil',
  });
  assert.equal(mixedScrubbed.Path, 'C:\\Windows\\System32');
  assert.equal(Object.keys(mixedScrubbed).length, 1);

  // CREW_ENCLAVE=1 via CLI env forces enclave isolation without --enclave flag
  const enclaveEnvOut = execFileSync(
    process.execPath,
    [path.join(ROOT, 'scripts', 'install-tools.js'), '--dry-run', '--datasets', '--rules-sync', '--json'],
    {
      cwd: ROOT,
      encoding: 'utf8',
      env: {
        ...process.env,
        PATH: `${binDir}${path.delimiter}${process.env.PATH || ''}`,
        CREW_CONFIG_DIR: configDir,
        CREW_ENCLAVE: '1',
      },
    }
  );
  const enclaveEnvJson = JSON.parse(enclaveEnvOut);
  assert.equal(enclaveEnvJson.enclave, true);
  assert.equal(enclaveEnvJson.datasetSync.enclave, true);
  assert.equal(enclaveEnvJson.datasetSync.offlineOnly, true);
});

test('beta-fix #6: install-tools.js --datasets --warm-db plans Trivy/Grype DB pre-warm with shell:false and honors --enclave', (t) => {
  const tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-warmdb-')));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const binDir = path.join(tmp, 'bin');
  const configDir = path.join(tmp, 'crew-config');
  fs.mkdirSync(binDir, { recursive: true });
  const isWin = process.platform === 'win32';
  for (const name of ['trivy', 'grype']) {
    const p = path.join(binDir, isWin ? `${name}.cmd` : name);
    fs.writeFileSync(p, isWin ? '@echo off\r\nexit /b 0\r\n' : '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  }

  const baseEnv = {
    PATH: binDir,
    HOME: tmp,
    CREW_CONFIG_DIR: configDir,
    TRIVY_CACHE_DIR: path.join(tmp, 'trivy-cache'),
    GRYPE_DB_CACHE_DIR: path.join(tmp, 'grype-cache'),
  };

  // Dry-run plans exact trivy/grype pre-warm argv and reports uninitialized cache status
  const plan = buildInstallPlan({
    platform: process.platform,
    env: baseEnv,
    includeDefaultDirs: false,
    skipTools: true,
    datasets: true,
    warmDb: true,
  });
  assert.equal(plan.datasetSync.scannerDbCaches.trivy, 'uninitialized');
  assert.equal(plan.datasetSync.scannerDbCaches.grype, 'uninitialized');
  const trivyItem = plan.datasetSync.items.find((i) => i.id === 'trivy-db');
  const grypeItem = plan.datasetSync.items.find((i) => i.id === 'grype-db');
  assert.deepEqual(trivyItem.args, ['image', '--download-db-only']);
  assert.deepEqual(grypeItem.args, ['db', 'update']);

  // Enclave mode refuses remote DB pre-warm while keeping status reporting intact
  const encPlan = buildInstallPlan({
    platform: process.platform,
    env: baseEnv,
    includeDefaultDirs: false,
    skipTools: true,
    datasets: true,
    warmDb: true,
    enclave: true,
  });
  assert.equal(encPlan.datasetSync.items.find((i) => i.id === 'trivy-db').action, 'enclave-offline-check-only');
  assert.equal(encPlan.datasetSync.items.find((i) => i.id === 'grype-db').action, 'enclave-offline-check-only');

  // CLI --datasets --warm-db --dry-run --json exits 0 and stays <= 8192 UTF-8 bytes
  const cliOut = execFileSync(
    process.execPath,
    [path.join(ROOT, 'scripts', 'install-tools.js'), '--datasets', '--warm-db', '--dry-run', '--json'],
    { cwd: ROOT, encoding: 'utf8', env: { ...process.env, ...baseEnv, CREW_ENCLAVE: '' } }
  );
  assert.ok(Buffer.byteLength(cliOut, 'utf8') <= 8192);
  const parsed = JSON.parse(cliOut);
  assert.equal(parsed.datasetSync.includeWarmDb, true);
  assert.ok(parsed.datasetSync.results.some((r) => r.id === 'trivy-db' && r.status === 'would-sync'));
  assert.ok(parsed.datasetSync.results.some((r) => r.id === 'grype-db' && r.status === 'would-sync'));
});
