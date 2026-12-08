'use strict';
/**
 * Zero-dependency TinFoil Graph Ownership & `crew-graph` Coordinator (Option A).
 *
 * Implements Option A ownership handoff between solo persona (`tinfoil`) and CrewFlashMob:
 *   - Solo persona mode (when CrewFlashMob is NOT installed):
 *     Installs `crew-graph` from `openasocket/crew-graph` (SHA-256-verified prebuilt
 *     GitHub Release binary or `cargo install --git https://github.com/openasocket/crew-graph.git --locked crew-graph`)
 *     and invokes `crew-graph build --json --owner tinfoil --respect-owner`.
 *   - CrewFlashMob ownership takeover (when `$CREW_CONFIG_DIR/graph-owner.json` OR
 *     `.crew/graph.json` has `owner === "crew-flashmob"`):
 *     TinFoil yields all graph writes/management to CrewFlashMob, reads `.crew/graph.json`
 *     strictly read-only (with read-only legacy fallbacks `.propellerhead-graph/graph.json`
 *     -> `rustygraphify-out/graph.json`), and delegates refresh to `crew-flashmob graph refresh`.
 *
 * Security invariants:
 *   - Fail-closed symlink rejection via `lstatSync` / `assertNoAncestorSymlinks` / `assertNotSymlinkIfExists`.
 *   - `shell: false` everywhere with scrubbed child environment and strict argument arrays.
 *   - Constant-time `crypto.timingSafeEqual` SHA-256 verification against `SHA256SUMS.txt`
 *     for prebuilt release binaries, with strict HTTPS host allowlisting.
 */

const crypto = require('crypto');
const fs = require('fs');
const https = require('https');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  getHomeDir,
  readRegularFileBounded,
  resolveCrewConfigDir,
  writeAtomicNoFollow,
} = require('./fs-safe');

const GRAPH_OWNER_SCHEMA_VERSION = 1;
const PERSONA_OWNER = 'tinfoil';
const FLASHMOB_OWNER = 'crew-flashmob';
const CREW_GRAPH_BINARY = 'crew-graph';
const CREW_GRAPH_REPO = 'openasocket/crew-graph';
const CREW_GRAPH_REPO_URL = `https://github.com/${CREW_GRAPH_REPO}`;
const CREW_GRAPH_GIT_URL = `${CREW_GRAPH_REPO_URL}.git`;
const CREW_GRAPH_RELEASES_BASE = `${CREW_GRAPH_REPO_URL}/releases/latest/download`;
const CREW_GRAPH_STORE_REL = '.crew/graph.json';
const LEGACY_PROPELLER_STORE_REL = '.propellerhead-graph/graph.json';
const LEGACY_RUSTY_STORE_REL = 'rustygraphify-out/graph.json';
const MAX_OWNER_FILE_BYTES = 16 * 1024;
const MAX_GRAPH_META_READ_BYTES = 8 * 1024 * 1024;
const MAX_RELEASE_ARCHIVE_BYTES = 32 * 1024 * 1024;
const MAX_CHECKSUMS_BYTES = 64 * 1024;
const MAX_HTTP_REDIRECTS = 5;
const DEFAULT_BUILD_TIMEOUT_MS = 60000;
const DEFAULT_DOWNLOAD_TIMEOUT_MS = 30000;
const OWNER_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;

const ALLOWED_RELEASE_HOSTS = Object.freeze(new Set([
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
]));

const CREW_GRAPH_RELEASE_ASSETS = Object.freeze({
  'darwin:arm64': 'crew-graph-aarch64-apple-darwin.tar.gz',
  'darwin:x64': 'crew-graph-x86_64-apple-darwin.tar.gz',
  'linux:x64': 'crew-graph-x86_64-unknown-linux-gnu.tar.gz',
  'linux:arm64': 'crew-graph-aarch64-unknown-linux-gnu.tar.gz',
  'win32:x64': 'crew-graph-x86_64-pc-windows-msvc.zip',
});

const SCRUBBED_ENV_KEYS = Object.freeze(new Set([
  'NODE_OPTIONS',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'LD_AUDIT',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'DYLD_FALLBACK_LIBRARY_PATH',
  'DYLD_FRAMEWORK_PATH',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
  'GIT_SSH_COMMAND',
  'GIT_EXEC_PATH',
]));

function scrubChildEnv(env = process.env) {
  const out = {};
  for (const [k, v] of Object.entries(env || {})) {
    if (v === undefined || v === null) continue;
    const upper = k.toUpperCase();
    if (SCRUBBED_ENV_KEYS.has(upper)) continue;
    if (upper.startsWith('LD_') || upper.startsWith('DYLD_') || upper.startsWith('BASH_FUNC_')) continue;
    out[k] = String(v);
  }
  return out;
}

function isValidOwnerId(raw) {
  return typeof raw === 'string' && OWNER_ID_RE.test(raw.trim());
}

function resolveGraphOwnerPath(env = process.env, crewConfigDir = null) {
  const baseDir = crewConfigDir ? path.resolve(crewConfigDir) : resolveCrewConfigDir(env);
  return {
    configDir: baseDir,
    ownerPath: path.join(baseDir, 'graph-owner.json'),
  };
}

function resolveStopDirForConfig(configDir, env = process.env) {
  const home = getHomeDir(env);
  if (!home) return path.dirname(configDir);
  const resolvedHome = path.resolve(home);
  const resolvedCfg = path.resolve(configDir);
  if (resolvedCfg === resolvedHome || resolvedCfg.startsWith(`${resolvedHome}${path.sep}`)) {
    return resolvedHome;
  }
  return path.dirname(resolvedCfg);
}

/**
 * Read `$CREW_CONFIG_DIR/graph-owner.json` fail-closed.
 * Throws on symlink tampering (ancestor or target); returns `{ exists: false, ownedByFlashmob: false }` when absent.
 */
function readGraphOwner(options = {}) {
  const env = options.env || process.env;
  const { configDir, ownerPath } = resolveGraphOwnerPath(env, options.crewConfigDir || null);
  const stopDir = resolveStopDirForConfig(configDir, env);

  assertNoAncestorSymlinks(ownerPath, 'graph-owner.json', stopDir);
  const st = assertNotSymlinkIfExists(ownerPath, 'graph-owner.json');
  if (!st || !st.isFile()) {
    return {
      exists: false,
      owner: null,
      ownedByFlashmob: false,
      version: null,
      binary: CREW_GRAPH_BINARY,
      storePath: CREW_GRAPH_STORE_REL,
      repoUrl: CREW_GRAPH_REPO_URL,
      updatedAt: null,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
    };
  }

  const raw = readRegularFileBounded(ownerPath, MAX_OWNER_FILE_BYTES, 'graph-owner.json', stopDir);
  let parsed = null;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {
      exists: true,
      owner: null,
      ownedByFlashmob: false,
      version: null,
      binary: CREW_GRAPH_BINARY,
      storePath: CREW_GRAPH_STORE_REL,
      repoUrl: CREW_GRAPH_REPO_URL,
      updatedAt: null,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
      invalid: true,
    };
  }

  const owner = parsed && isValidOwnerId(parsed.owner) ? parsed.owner.trim() : null;
  return {
    exists: true,
    owner,
    ownedByFlashmob: owner === FLASHMOB_OWNER,
    version: typeof parsed.version === 'string' ? parsed.version : null,
    binary: typeof parsed.binary === 'string' ? parsed.binary : CREW_GRAPH_BINARY,
    storePath: typeof parsed.storePath === 'string' ? parsed.storePath : CREW_GRAPH_STORE_REL,
    repoUrl: typeof parsed.repoUrl === 'string' ? parsed.repoUrl : CREW_GRAPH_REPO_URL,
    updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : null,
    ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
  };
}

function isExecutableRegularFile(filePath, platform = process.platform) {
  try {
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile()) return false;
    if (platform !== 'win32') {
      fs.accessSync(filePath, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Locate the `crew-graph` executable (or legacy `propeller-graph` when `allowLegacy: true`)
 * on PATH and standard user bin directories (`~/.local/bin`, `~/.cargo/bin`, `$CREW_CONFIG_DIR/bin`).
 */
function findCrewGraphBinary(env = process.env, options = {}) {
  const platform = options.platform || process.platform;
  const allowLegacy = Boolean(options.allowLegacy);
  const includeDefaultDirs = options.includeDefaultDirs !== false;
  const names = platform === 'win32'
    ? (allowLegacy ? ['crew-graph.exe', 'crew-graph', 'propeller-graph.exe', 'propeller-graph'] : ['crew-graph.exe', 'crew-graph'])
    : (allowLegacy ? ['crew-graph', 'propeller-graph'] : ['crew-graph']);

  const searchDirs = [];
  const seenDirs = new Set();
  const addDir = (d) => {
    if (typeof d !== 'string' || !d.trim()) return;
    const resolved = path.resolve(d.trim());
    if (!seenDirs.has(resolved)) {
      seenDirs.add(resolved);
      searchDirs.push(resolved);
    }
  };

  const pathSep = platform === 'win32' ? ';' : ':';
  const pathEnv = (env && (env.PATH || env.Path)) || '';
  for (const entry of String(pathEnv).split(pathSep)) {
    addDir(entry);
  }

  if (includeDefaultDirs) {
    try {
      const home = getHomeDir(env);
      if (home) {
        addDir(path.join(home, '.local', 'bin'));
        addDir(path.join(home, '.cargo', 'bin'));
      }
    } catch { /* ignore */ }
    try {
      addDir(path.join(resolveCrewConfigDir(env), 'bin'));
    } catch { /* ignore */ }
  }

  for (const name of names) {
    for (const dir of searchDirs) {
      const candidate = path.join(dir, name);
      if (isExecutableRegularFile(candidate, platform)) {
        return {
          found: true,
          binary: name.replace(/\.exe$/i, ''),
          path: candidate,
        };
      }
    }
  }

  return { found: false, binary: null, path: null };
}

/**
 * Inspect workspace code-graph metadata in priority order:
 *   1. `.crew/graph.json` (`crew-graph`)
 *   2. `.propellerhead-graph/graph.json` (read-only legacy fallback)
 *   3. `rustygraphify-out/graph.json` (read-only legacy fallback)
 */
function inspectRepoGraphMetadata(cwd) {
  const resolvedCwd = path.resolve(cwd || process.cwd());
  const candidates = [
    { rel: CREW_GRAPH_STORE_REL, source: 'crew-graph' },
    { rel: LEGACY_PROPELLER_STORE_REL, source: 'propeller-graph' },
    { rel: LEGACY_RUSTY_STORE_REL, source: 'rustygraphify' },
  ];

  for (const cand of candidates) {
    const full = path.join(resolvedCwd, ...cand.rel.split('/'));
    assertNoAncestorSymlinks(full, cand.rel, resolvedCwd);
    const st = assertNotSymlinkIfExists(full, cand.rel);
    if (!st || !st.isFile()) continue;

    let owner = null;
    let schema = null;
    let nodeCount = null;
    let edgeCount = null;
    if (st.size > 0 && st.size <= MAX_GRAPH_META_READ_BYTES) {
      try {
        const raw = readRegularFileBounded(full, MAX_GRAPH_META_READ_BYTES, cand.rel, resolvedCwd);
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          owner = isValidOwnerId(parsed.owner) ? parsed.owner.trim() : null;
          schema = typeof parsed.schema === 'string' ? parsed.schema : null;
          if (parsed.stats && typeof parsed.stats === 'object') {
            if (Number.isInteger(parsed.stats.nodeCount)) nodeCount = parsed.stats.nodeCount;
            if (Number.isInteger(parsed.stats.edgeCount)) edgeCount = parsed.stats.edgeCount;
          } else if (Array.isArray(parsed.nodes)) {
            nodeCount = parsed.nodes.length;
            edgeCount = Array.isArray(parsed.edges)
              ? parsed.edges.length
              : Array.isArray(parsed.links)
                ? parsed.links.length
                : null;
          }
        }
      } catch {
        // leave metadata null if unparseable
      }
    }

    return {
      present: true,
      path: cand.rel,
      source: cand.source,
      owner,
      schema,
      bytes: st.size,
      mtimeUtc: new Date(st.mtimeMs).toISOString(),
      nodeCount,
      edgeCount,
    };
  }

  return {
    present: false,
    path: CREW_GRAPH_STORE_REL,
    source: 'none',
    owner: null,
    schema: null,
    bytes: null,
    mtimeUtc: null,
    nodeCount: null,
    edgeCount: null,
  };
}

/**
 * Determine whether CrewFlashMob owns graph management (via global `$CREW_CONFIG_DIR/graph-owner.json`
 * OR project `.crew/graph.json` `"owner": "crew-flashmob"`).
 */
function checkGraphOwnership(options = {}) {
  const env = options.env || process.env;
  const cwd = options.cwd ? path.resolve(options.cwd) : null;
  const globalOwner = readGraphOwner({ env, crewConfigDir: options.crewConfigDir });
  const repoGraph = cwd ? inspectRepoGraphMetadata(cwd) : null;
  const repoOwnedByFlashmob = Boolean(
    repoGraph &&
    repoGraph.present &&
    repoGraph.path === CREW_GRAPH_STORE_REL &&
    repoGraph.owner === FLASHMOB_OWNER
  );
  const ownedByFlashmob = Boolean(globalOwner.ownedByFlashmob || repoOwnedByFlashmob);
  const effectiveOwner = ownedByFlashmob
    ? FLASHMOB_OWNER
    : (globalOwner.owner || (repoGraph && repoGraph.owner) || PERSONA_OWNER);

  return {
    schemaVersion: GRAPH_OWNER_SCHEMA_VERSION,
    ownedByFlashmob,
    effectiveOwner,
    reason: globalOwner.ownedByFlashmob
      ? 'global-graph-owner'
      : (repoOwnedByFlashmob ? 'repo-graph-owner' : 'solo-persona'),
    delegateCommand: ownedByFlashmob ? 'crew-flashmob graph refresh' : null,
    soloBuildCommand: `crew-graph build --json --owner ${PERSONA_OWNER} --respect-owner`,
    globalOwner,
    repoGraph,
  };
}

function buildSoloCrewGraphArgs({ root, force = false, owner = PERSONA_OWNER } = {}) {
  const cleanOwner = isValidOwnerId(owner) ? owner.trim() : PERSONA_OWNER;
  const args = ['build', '--json', '--owner', cleanOwner, '--respect-owner'];
  if (root) {
    args.push('--root', path.resolve(root));
  }
  if (force) {
    args.push('--force');
  }
  return args;
}

/**
 * Build `.crew/graph.json` in solo-persona mode (`--owner tinfoil --respect-owner`),
 * or defer cleanly without writing when `crew-flashmob` owns the graph.
 */
function runSoloCrewGraphBuild(options = {}) {
  const env = options.env || process.env;
  const cwd = path.resolve(options.cwd || process.cwd());
  const force = Boolean(options.force);
  const spawnFn = options.spawnFn || spawnSync;
  const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0
    ? Math.min(options.timeoutMs, 300000)
    : DEFAULT_BUILD_TIMEOUT_MS;

  const ownership = checkGraphOwnership({
    env,
    cwd,
    crewConfigDir: options.crewConfigDir,
  });

  if (ownership.ownedByFlashmob) {
    return {
      schemaVersion: GRAPH_OWNER_SCHEMA_VERSION,
      ok: true,
      deferred: true,
      ownedByFlashmob: true,
      owner: FLASHMOB_OWNER,
      graphPath: CREW_GRAPH_STORE_REL,
      delegateCommand: 'crew-flashmob graph refresh',
      note: 'Graph is owned by crew-flashmob; reading .crew/graph.json read-only. Run `crew-flashmob graph refresh` (or `crew-flashmob graph build`) to refresh.',
    };
  }

  const bin = findCrewGraphBinary(env, {
    allowLegacy: false,
    includeDefaultDirs: options.includeDefaultDirs,
    platform: options.platform,
  });
  if (!bin.found) {
    return {
      schemaVersion: GRAPH_OWNER_SCHEMA_VERSION,
      ok: false,
      deferred: false,
      ownedByFlashmob: false,
      owner: PERSONA_OWNER,
      binaryAvailable: false,
      graphPath: CREW_GRAPH_STORE_REL,
      error: `crew-graph binary not found on PATH; install with: node scripts/install-tools.js --tools crew-graph (or cargo install --git ${CREW_GRAPH_GIT_URL} --locked crew-graph)`,
    };
  }

  const args = buildSoloCrewGraphArgs({ root: cwd, force, owner: PERSONA_OWNER });
  const res = spawnFn(bin.path, args, {
    encoding: 'utf8',
    shell: false,
    env: scrubChildEnv(env),
    timeout: timeoutMs,
    maxBuffer: 256 * 1024,
  });

  if (res && res.error) {
    return {
      schemaVersion: GRAPH_OWNER_SCHEMA_VERSION,
      ok: false,
      deferred: false,
      ownedByFlashmob: false,
      owner: PERSONA_OWNER,
      binaryAvailable: true,
      graphPath: CREW_GRAPH_STORE_REL,
      error: res.error.message || 'crew-graph execution failed',
    };
  }

  if (!res || res.status !== 0) {
    const errText = String((res && (res.stderr || res.stdout)) || '').trim().slice(0, 300);
    return {
      schemaVersion: GRAPH_OWNER_SCHEMA_VERSION,
      ok: false,
      deferred: false,
      ownedByFlashmob: false,
      owner: PERSONA_OWNER,
      binaryAvailable: true,
      graphPath: CREW_GRAPH_STORE_REL,
      exitCode: res ? res.status : 1,
      error: errText || `crew-graph exited with code ${res ? res.status : 1}`,
    };
  }

  let buildJson = null;
  try {
    buildJson = JSON.parse(String(res.stdout || '').trim());
  } catch {
    buildJson = null;
  }

  return {
    schemaVersion: GRAPH_OWNER_SCHEMA_VERSION,
    ok: true,
    deferred: false,
    ownedByFlashmob: false,
    owner: (buildJson && isValidOwnerId(buildJson.owner) ? buildJson.owner.trim() : PERSONA_OWNER),
    binaryAvailable: true,
    graphPath: CREW_GRAPH_STORE_REL,
    args,
    nodeCount: buildJson && Number.isInteger(buildJson.nodeCount) ? buildJson.nodeCount : null,
    edgeCount: buildJson && Number.isInteger(buildJson.edgeCount) ? buildJson.edgeCount : null,
    cycleCount: buildJson && Number.isInteger(buildJson.cycleCount) ? buildJson.cycleCount : null,
    symbolCount: buildJson && Number.isInteger(buildJson.symbolCount) ? buildJson.symbolCount : null,
  };
}

// ---------------------------------------------------------------------------
// Prebuilt SHA-256-Verified Release Helpers (`openasocket/crew-graph`)
// ---------------------------------------------------------------------------

function resolveCrewGraphReleaseAsset(platform = process.platform, arch = process.arch) {
  const key = `${String(platform || '').toLowerCase()}:${String(arch || '').toLowerCase()}`;
  const asset = CREW_GRAPH_RELEASE_ASSETS[key] || null;
  if (!asset) return null;
  return {
    asset,
    archiveUrl: `${CREW_GRAPH_RELEASES_BASE}/${asset}`,
    checksumsUrl: `${CREW_GRAPH_RELEASES_BASE}/SHA256SUMS.txt`,
    isZip: asset.endsWith('.zip'),
    binaryName: platform === 'win32' ? 'crew-graph.exe' : 'crew-graph',
  };
}

function parseSha256Sums(text, assetName) {
  if (typeof text !== 'string' || typeof assetName !== 'string' || !assetName.trim()) return null;
  const target = assetName.trim();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = line.match(/^([a-f0-9]{64})\s+\*?(.+)$/i);
    if (!match) continue;
    const digest = match[1].toLowerCase();
    const fileField = match[2].trim().replace(/^\.\//, '');
    if (fileField === target || path.posix.basename(fileField) === target) {
      return digest;
    }
  }
  return null;
}

function verifyBufferSha256(buffer, expectedHex) {
  if (!Buffer.isBuffer(buffer) || typeof expectedHex !== 'string' || !SHA256_HEX_RE.test(expectedHex)) {
    return false;
  }
  const actualHex = crypto.createHash('sha256').update(buffer).digest('hex');
  const a = Buffer.from(actualHex, 'hex');
  const b = Buffer.from(expectedHex.toLowerCase(), 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function fetchHttpsBuffer(urlString, { maxBytes = MAX_RELEASE_ARCHIVE_BYTES, timeoutMs = DEFAULT_DOWNLOAD_TIMEOUT_MS, redirects = 0 } = {}) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(urlString);
    } catch {
      return reject(new Error(`Invalid download URL: ${urlString}`));
    }
    if (parsed.protocol !== 'https:' || !ALLOWED_RELEASE_HOSTS.has(parsed.hostname.toLowerCase())) {
      return reject(new Error(`Refusing disallowed download host/scheme: ${parsed.protocol}//${parsed.hostname}`));
    }

    const req = https.get(
      parsed,
      {
        timeout: timeoutMs,
        headers: { 'User-Agent': 'TinFoil-CrewGraph-Installer/1.0' },
      },
      (res) => {
        const status = res.statusCode || 0;
        if ([301, 302, 303, 307, 308].includes(status) && res.headers.location) {
          res.resume();
          if (redirects >= MAX_HTTP_REDIRECTS) {
            return reject(new Error('Too many HTTP redirects downloading crew-graph release'));
          }
          const nextUrl = new URL(res.headers.location, parsed).toString();
          return fetchHttpsBuffer(nextUrl, { maxBytes, timeoutMs, redirects: redirects + 1 })
            .then(resolve, reject);
        }
        if (status !== 200) {
          res.resume();
          return reject(new Error(`HTTP ${status} downloading ${parsed.pathname}`));
        }
        const chunks = [];
        let total = 0;
        res.on('data', (chunk) => {
          total += chunk.length;
          if (total > maxBytes) {
            res.destroy();
            reject(new Error(`Download exceeds ${maxBytes} byte limit`));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => resolve(Buffer.concat(chunks, total)));
        res.on('error', reject);
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error(`Download timed out after ${timeoutMs}ms`));
    });
    req.on('error', reject);
  });
}

function resolveDefaultInstallBinDir(env = process.env, platform = process.platform) {
  const home = getHomeDir(env);
  return path.join(home, '.local', 'bin');
}

/**
 * Download, SHA-256-verify against `SHA256SUMS.txt`, and install prebuilt `crew-graph`
 * binary into `~/.local/bin/crew-graph` (or custom `installDir`). Zero `shell: true`.
 */
async function installCrewGraphPrebuilt(options = {}) {
  const env = options.env || process.env;
  const platform = options.platform || process.platform;
  const arch = options.arch || process.arch;
  const release = resolveCrewGraphReleaseAsset(platform, arch);
  if (!release) {
    throw new Error(`No prebuilt crew-graph release asset for ${platform}/${arch}`);
  }

  const fetchFn = options.fetchFn || fetchHttpsBuffer;
  const spawnFn = options.spawnFn || spawnSync;
  const installDir = path.resolve(options.installDir || resolveDefaultInstallBinDir(env, platform));
  const targetPath = path.join(installDir, release.binaryName);

  const [checksumsBuf, archiveBuf] = await Promise.all([
    fetchFn(release.checksumsUrl, { maxBytes: MAX_CHECKSUMS_BYTES }),
    fetchFn(release.archiveUrl, { maxBytes: MAX_RELEASE_ARCHIVE_BYTES }),
  ]);

  const expectedSha256 = parseSha256Sums(checksumsBuf.toString('utf8'), release.asset);
  if (!expectedSha256) {
    throw new Error(`SHA256SUMS.txt did not contain an entry for ${release.asset}`);
  }
  if (!verifyBufferSha256(archiveBuf, expectedSha256)) {
    throw new Error(`SHA-256 verification failed for ${release.asset}`);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-crew-graph-'));
  try {
    const archivePath = path.join(tmpDir, release.asset);
    const extractDir = path.join(tmpDir, 'extract');
    fs.mkdirSync(extractDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(archivePath, archiveBuf, { mode: 0o600 });

    const extractRes = release.isZip
      ? spawnFn(
        'powershell.exe',
        ['-NoProfile', '-Command', `Expand-Archive -LiteralPath '${archivePath.replace(/'/g, "''")}' -DestinationPath '${extractDir.replace(/'/g, "''")}' -Force`],
        { encoding: 'utf8', shell: false, env: scrubChildEnv(env), timeout: 30000 }
      )
      : spawnFn(
        'tar',
        ['-xzf', archivePath, '-C', extractDir],
        { encoding: 'utf8', shell: false, env: scrubChildEnv(env), timeout: 30000 }
      );

    if (!extractRes || extractRes.error || extractRes.status !== 0) {
      throw new Error(`Failed to extract ${release.asset}: ${(extractRes && (extractRes.stderr || (extractRes.error && extractRes.error.message))) || 'unknown error'}`);
    }

    // Locate extracted binary safely (reject symlinks, bounded depth 2)
    let extractedBin = null;
    const scanDir = (dir, depth = 0) => {
      if (depth > 2 || extractedBin) return;
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, ent.name);
        const st = fs.lstatSync(full);
        if (st.isSymbolicLink()) continue;
        if (st.isFile() && ent.name === release.binaryName) {
          extractedBin = full;
          return;
        }
        if (st.isDirectory()) scanDir(full, depth + 1);
      }
    };
    scanDir(extractDir, 0);
    if (!extractedBin) {
      throw new Error(`Extracted archive ${release.asset} did not contain ${release.binaryName}`);
    }

    const home = getHomeDir(env);
    const stopDir = installDir.startsWith(path.resolve(home)) ? path.resolve(home) : path.dirname(installDir);
    assertNoAncestorSymlinks(targetPath, release.binaryName, stopDir);
    assertNotSymlinkIfExists(targetPath, release.binaryName);
    fs.mkdirSync(installDir, { recursive: true, mode: 0o755 });
    const binBytes = fs.readFileSync(extractedBin);
    writeAtomicNoFollow(targetPath, binBytes, release.binaryName, 0o755, stopDir);

    return {
      installedPath: targetPath,
      asset: release.asset,
      sha256: expectedSha256,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

module.exports = {
  GRAPH_OWNER_SCHEMA_VERSION,
  PERSONA_OWNER,
  FLASHMOB_OWNER,
  CREW_GRAPH_BINARY,
  CREW_GRAPH_REPO,
  CREW_GRAPH_REPO_URL,
  CREW_GRAPH_GIT_URL,
  CREW_GRAPH_RELEASES_BASE,
  CREW_GRAPH_STORE_REL,
  LEGACY_PROPELLER_STORE_REL,
  LEGACY_RUSTY_STORE_REL,
  CREW_GRAPH_RELEASE_ASSETS,
  ALLOWED_RELEASE_HOSTS,
  isValidOwnerId,
  resolveGraphOwnerPath,
  readGraphOwner,
  findCrewGraphBinary,
  inspectRepoGraphMetadata,
  checkGraphOwnership,
  buildSoloCrewGraphArgs,
  runSoloCrewGraphBuild,
  resolveCrewGraphReleaseAsset,
  parseSha256Sums,
  verifyBufferSha256,
  fetchHttpsBuffer,
  resolveDefaultInstallBinDir,
  installCrewGraphPrebuilt,
};
