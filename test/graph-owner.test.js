'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');

const {
  CREW_GRAPH_GIT_URL,
  CREW_GRAPH_RELEASES_BASE,
  CREW_GRAPH_REPO_URL,
  FLASHMOB_OWNER,
  PERSONA_OWNER,
  buildSoloCrewGraphArgs,
  checkGraphOwnership,
  findCrewGraphBinary,
  inspectRepoGraphMetadata,
  installCrewGraphPrebuilt,
  parseSha256Sums,
  readGraphOwner,
  resolveCrewGraphReleaseAsset,
  runSoloCrewGraphBuild,
  verifyBufferSha256,
} = require('../lib/graph-owner');
const {
  COMPANION_TOOL_CATALOG,
  TOOL_INSTALL_RECIPES,
  buildInstallPlan,
  executeInstallPlan,
  resolveInstallCommand,
  selectTargetTools,
} = require('../scripts/install-tools');
const { runCli } = require('../engine/cli');

const ROOT = path.resolve(__dirname, '..');

function mkTmp(t, prefix = 'tinfoil-graph-owner-') {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeFakeCrewGraphBinary(binDir) {
  fs.mkdirSync(binDir, { recursive: true });
  const isWin = process.platform === 'win32';
  const binPath = path.join(binDir, isWin ? 'crew-graph.exe' : 'crew-graph');
  fs.writeFileSync(binPath, isWin ? 'MZ' : '#!/bin/sh\necho "{}"\n', { mode: 0o755 });
  if (!isWin) fs.chmodSync(binPath, 0o755);
  return binPath;
}

test('solo persona mode: crew-graph installer prefers SHA-256 prebuilt release with cargo fallback and zero private rustygraphify URLs', (t) => {
  const tmp = mkTmp(t);
  const configDir = path.join(tmp, 'crew-config');
  const env = { HOME: tmp, PATH: '', CREW_CONFIG_DIR: configDir };

  assert.ok(COMPANION_TOOL_CATALOG['crew-graph']);
  assert.equal(COMPANION_TOOL_CATALOG['crew-graph'].homepage, CREW_GRAPH_REPO_URL);
  assert.deepEqual(selectTargetTools({ categories: ['graph'] }), ['crew-graph']);
  assert.deepEqual(selectTargetTools({ tools: ['crew-graph'] }), ['crew-graph']);

  // No private openasocket/rustygraphify URL anywhere in TOOL_INSTALL_RECIPES
  const recipesJson = JSON.stringify(TOOL_INSTALL_RECIPES);
  assert.equal(/openasocket\/rustygraphify/i.test(recipesJson), false);

  // Prebuilt release strategy selected on supported platform/arch
  const prebuiltPlan = resolveInstallCommand('crew-graph', {
    platform: 'darwin',
    arch: 'arm64',
    managers: {},
  });
  assert.equal(prebuiltPlan.manager, 'prebuilt');
  assert.equal(prebuiltPlan.releaseAsset, 'crew-graph-aarch64-apple-darwin.tar.gz');
  assert.equal(prebuiltPlan.archiveUrl, `${CREW_GRAPH_RELEASES_BASE}/crew-graph-aarch64-apple-darwin.tar.gz`);
  assert.equal(prebuiltPlan.checksumsUrl, `${CREW_GRAPH_RELEASES_BASE}/SHA256SUMS.txt`);

  // Cargo fallback when --from-source or unsupported arch
  const cargoPlan = resolveInstallCommand('crew-graph', {
    platform: 'linux',
    arch: 'riscv64',
    managers: { cargo: '/home/u/.cargo/bin/cargo' },
  });
  assert.equal(cargoPlan.manager, 'cargo');
  assert.deepEqual(cargoPlan.args, ['install', '--git', CREW_GRAPH_GIT_URL, '--locked', 'crew-graph']);

  const fromSourcePlan = resolveInstallCommand('crew-graph', {
    platform: 'darwin',
    arch: 'arm64',
    fromSource: true,
    managers: { cargo: '/Users/u/.cargo/bin/cargo' },
  });
  assert.equal(fromSourcePlan.manager, 'cargo');
  assert.deepEqual(fromSourcePlan.args, ['install', '--git', CREW_GRAPH_GIT_URL, '--locked', 'crew-graph']);

  // Enclave mode blocks remote crew-graph install cleanly
  const encPlan = buildInstallPlan({
    platform: 'darwin',
    arch: 'arm64',
    tools: ['crew-graph'],
    env,
    includeDefaultDirs: false,
    enclave: true,
  });
  assert.equal(encPlan.items[0].action, 'enclave-offline-check-only');
  assert.equal(encPlan.items[0].binary, null);

  // Solo persona build passes exact --owner tinfoil --respect-owner argv with shell: false
  const binDir = path.join(tmp, 'bin');
  const fakeBin = writeFakeCrewGraphBinary(binDir);
  const repoDir = path.join(tmp, 'repo');
  fs.mkdirSync(repoDir, { recursive: true });

  assert.deepEqual(
    buildSoloCrewGraphArgs({ root: repoDir }),
    ['build', '--json', '--owner', PERSONA_OWNER, '--respect-owner', '--root', repoDir]
  );

  const calls = [];
  const res = runSoloCrewGraphBuild({
    cwd: repoDir,
    env: { HOME: tmp, PATH: binDir, CREW_CONFIG_DIR: configDir, NODE_OPTIONS: '--evil' },
    includeDefaultDirs: false,
    spawnFn: (binary, args, opts) => {
      calls.push({ binary, args, opts });
      return { status: 0, stdout: JSON.stringify({ ok: true, owner: 'tinfoil', nodeCount: 12, edgeCount: 18 }), stderr: '' };
    },
  });
  assert.equal(res.ok, true);
  assert.equal(res.deferred, false);
  assert.equal(res.owner, 'tinfoil');
  assert.equal(res.nodeCount, 12);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].binary, fakeBin);
  assert.deepEqual(calls[0].args, ['build', '--json', '--owner', 'tinfoil', '--respect-owner', '--root', repoDir]);
  assert.equal(calls[0].opts.shell, false);
  assert.equal('NODE_OPTIONS' in calls[0].opts.env, false);
});

test('CrewFlashMob ownership takeover: TinFoil defers writes and install-tools when $CREW_CONFIG_DIR/graph-owner.json or .crew/graph.json is owned by crew-flashmob', async (t) => {
  const tmp = mkTmp(t);
  const configDir = path.join(tmp, 'crew-config');
  const binDir = path.join(tmp, 'bin');
  const repoDir = path.join(tmp, 'repo');
  fs.mkdirSync(configDir, { recursive: true });
  fs.mkdirSync(repoDir, { recursive: true });
  writeFakeCrewGraphBinary(binDir);

  // 1. Global ownership claimed by CrewFlashMob
  fs.writeFileSync(
    path.join(configDir, 'graph-owner.json'),
    JSON.stringify({ schemaVersion: 1, owner: FLASHMOB_OWNER, version: '0.5.0', binary: 'crew-graph', storePath: '.crew/graph.json' })
  );

  const env = { HOME: tmp, PATH: binDir, CREW_CONFIG_DIR: configDir };
  const ownerInfo = readGraphOwner({ env });
  assert.equal(ownerInfo.exists, true);
  assert.equal(ownerInfo.owner, FLASHMOB_OWNER);
  assert.equal(ownerInfo.ownedByFlashmob, true);

  // runSoloCrewGraphBuild MUST defer with zero spawns
  let spawnCount = 0;
  const buildRes = runSoloCrewGraphBuild({
    cwd: repoDir,
    env,
    includeDefaultDirs: false,
    spawnFn: () => {
      spawnCount += 1;
      return { status: 0, stdout: '{}' };
    },
  });
  assert.equal(spawnCount, 0, 'must never invoke crew-graph build when owned by crew-flashmob');
  assert.equal(buildRes.ok, true);
  assert.equal(buildRes.deferred, true);
  assert.equal(buildRes.ownedByFlashmob, true);
  assert.equal(buildRes.delegateCommand, 'crew-flashmob graph refresh');

  // install-tools.js --tools crew-graph reports managed-by-flashmob with zero spawns
  const installPlan = buildInstallPlan({
    platform: 'darwin',
    arch: 'arm64',
    tools: ['crew-graph'],
    env: { HOME: tmp, PATH: '', CREW_CONFIG_DIR: configDir },
    includeDefaultDirs: false,
  });
  assert.equal(installPlan.items[0].action, 'managed-by-flashmob');
  assert.equal(installPlan.items[0].managedBy, FLASHMOB_OWNER);
  assert.equal(installPlan.items[0].delegateCommand, 'crew-flashmob graph refresh');

  const execRes = executeInstallPlan(installPlan, {
    dryRun: false,
    spawnFn: () => {
      spawnCount += 1;
      return { status: 0 };
    },
  });
  assert.equal(spawnCount, 0, 'install-tools must never spawn when crew-graph is owned by crew-flashmob');
  assert.equal(execRes.results[0].status, 'managed-by-flashmob');
  assert.equal(execRes.results[0].ok, true);
  assert.equal(execRes.summary.managedByFlashmob, 1);

  // CLI --tools crew-graph --dry-run --json exits 0 cleanly
  const cliOut = execFileSync(
    process.execPath,
    [path.join(ROOT, 'scripts', 'install-tools.js'), '--tools', 'crew-graph', '--dry-run', '--json'],
    { cwd: ROOT, encoding: 'utf8', env: { ...process.env, CREW_CONFIG_DIR: configDir, CREW_ENCLAVE: '' } }
  );
  const cliJson = JSON.parse(cliOut);
  assert.equal(cliJson.results[0].status, 'managed-by-flashmob');

  // 2. Repo-level .crew/graph.json owner === "crew-flashmob" ALSO defers even without global graph-owner.json
  const soloConfigDir = path.join(tmp, 'solo-config');
  fs.mkdirSync(soloConfigDir, { recursive: true });
  fs.mkdirSync(path.join(repoDir, '.crew'), { recursive: true });
  fs.writeFileSync(
    path.join(repoDir, '.crew', 'graph.json'),
    JSON.stringify({ schema: 'crew.code-graph.v1', owner: FLASHMOB_OWNER, nodes: [], edges: [] })
  );
  const repoOwnership = checkGraphOwnership({ env: { HOME: tmp, CREW_CONFIG_DIR: soloConfigDir }, cwd: repoDir });
  assert.equal(repoOwnership.ownedByFlashmob, true);
  assert.equal(repoOwnership.reason, 'repo-graph-owner');
  assert.equal(repoOwnership.delegateCommand, 'crew-flashmob graph refresh');

  const repoMeta = inspectRepoGraphMetadata(repoDir);
  assert.equal(repoMeta.present, true);
  assert.equal(repoMeta.path, '.crew/graph.json');
  assert.equal(repoMeta.owner, FLASHMOB_OWNER);

  // 3. tinfoil doctor / tools surfaces codeGraph probe & ownership cleanly
  const doctorRes = await runCli(['doctor', '--repo', repoDir]);
  assert.equal(doctorRes.exitCode, 0);
  assert.equal(doctorRes.data.codeGraph.primary, 'crew-graph');
  assert.equal(doctorRes.data.codeGraph.ownership.ownedByFlashmob, true);
});

test('fail-closed symlink rejection on $CREW_CONFIG_DIR/graph-owner.json and prebuilt SHA-256 verification', async (t) => {
  const tmp = mkTmp(t);
  const configDir = path.join(tmp, 'crew-config');
  fs.mkdirSync(configDir, { recursive: true });
  const outside = path.join(tmp, 'outside.json');
  fs.writeFileSync(outside, JSON.stringify({ schemaVersion: 1, owner: FLASHMOB_OWNER }));
  fs.symlinkSync(outside, path.join(configDir, 'graph-owner.json'));

  assert.throws(
    () => readGraphOwner({ env: { HOME: tmp, CREW_CONFIG_DIR: configDir } }),
    /symlink/i
  );

  // findCrewGraphBinary detects ~/.cargo/bin/crew-graph and rejects symlinks
  const cargoBin = path.join(tmp, '.cargo', 'bin');
  const realBin = writeFakeCrewGraphBinary(cargoBin);
  const found = findCrewGraphBinary({ HOME: tmp, PATH: '', CREW_CONFIG_DIR: path.join(tmp, 'clean-cfg') });
  assert.equal(found.found, true);
  assert.equal(found.binary, 'crew-graph');
  assert.equal(found.path, realBin);

  // Release asset & SHA-256 verification
  assert.equal(resolveCrewGraphReleaseAsset('linux', 'x64').asset, 'crew-graph-x86_64-unknown-linux-gnu.tar.gz');
  assert.equal(resolveCrewGraphReleaseAsset('win32', 'x64').asset, 'crew-graph-x86_64-pc-windows-msvc.zip');
  assert.equal(resolveCrewGraphReleaseAsset('linux', 'riscv64'), null);

  const sampleBuf = Buffer.from('fake-tarball-payload', 'utf8');
  const expectedDigest = crypto.createHash('sha256').update(sampleBuf).digest('hex');
  const sumsTxt = `${expectedDigest}  crew-graph-aarch64-apple-darwin.tar.gz\n`;
  assert.equal(parseSha256Sums(sumsTxt, 'crew-graph-aarch64-apple-darwin.tar.gz'), expectedDigest);
  assert.equal(verifyBufferSha256(sampleBuf, expectedDigest), true);
  assert.equal(verifyBufferSha256(Buffer.from('tampered'), expectedDigest), false);

  // Prebuilt installer rejects checksum mismatch before extracting anything
  await assert.rejects(
    () => installCrewGraphPrebuilt({
      env: { HOME: tmp },
      platform: 'darwin',
      arch: 'arm64',
      installDir: path.join(tmp, 'out-bin'),
      fetchFn: async (url) => {
        if (url.endsWith('SHA256SUMS.txt')) return Buffer.from(`${'0'.repeat(64)}  crew-graph-aarch64-apple-darwin.tar.gz\n`);
        return sampleBuf;
      },
    }),
    /SHA-256 verification failed/
  );

  // Prebuilt installer extracts and atomically installs verified archive on POSIX
  if (process.platform !== 'win32') {
    const srcDir = path.join(tmp, 'tar-src');
    const archivePath = path.join(tmp, 'crew-graph-aarch64-apple-darwin.tar.gz');
    fs.mkdirSync(srcDir, { recursive: true });
    fs.writeFileSync(path.join(srcDir, 'crew-graph'), '#!/bin/sh\necho ok\n', { mode: 0o755 });
    const tarRes = spawnSync('tar', ['-czf', archivePath, '-C', srcDir, 'crew-graph'], { shell: false });
    assert.equal(tarRes.status, 0);
    const archiveBytes = fs.readFileSync(archivePath);
    const archiveSha = crypto.createHash('sha256').update(archiveBytes).digest('hex');
    const outBinDir = path.join(tmp, '.local', 'bin');

    const installed = await installCrewGraphPrebuilt({
      env: { HOME: tmp },
      platform: 'darwin',
      arch: 'arm64',
      installDir: outBinDir,
      fetchFn: async (url) => {
        if (url.endsWith('SHA256SUMS.txt')) return Buffer.from(`${archiveSha}  crew-graph-aarch64-apple-darwin.tar.gz\n`);
        return archiveBytes;
      },
    });
    assert.equal(installed.installedPath, path.join(outBinDir, 'crew-graph'));
    assert.equal(installed.sha256, archiveSha);
    assert.equal(fs.lstatSync(installed.installedPath).isFile(), true);
    assert.equal(fs.lstatSync(installed.installedPath).isSymbolicLink(), false);
  }
});
