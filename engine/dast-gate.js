'use strict';
// Fail-closed DAST Target Scope & Cryptographic Authorization Attestation Gate (engine/dast-gate.js).
// Implements docs/dast-attestation-contract.md deterministically in code (never prompt-only).

const crypto = require('crypto');
const dns = require('dns');
const fs = require('fs');
const net = require('net');
const path = require('path');
const { execFileSync } = require('child_process');
const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  isPlainObject,
  readJsonObjectBounded,
  resolveContainedPath,
  resolveCrewConfigDir,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const { canonicalJsonStringify, sanitizeText } = require('../lib/censor');

const MAX_SCOPE_BYTES = 256 * 1024;
const MAX_ATTESTATION_BYTES = 256 * 1024;
const MAX_EXPIRY_DAYS = 7;
const MAX_EXPIRY_MS = MAX_EXPIRY_DAYS * 24 * 60 * 60 * 1000;
const ALLOWED_MODES = new Set(['passive', 'active-safe', 'active-full']);
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const BLOCKED_HOSTNAMES = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
  'instance-data.ec2.internal',
]);
const DEFAULT_SCOPE_REL = '.security-audit/dast-scope.local.json';
const DEFAULT_ATTESTATION_JSON_REL = 'security-audit/dast-authorization-attestation.json';
const DEFAULT_ATTESTATION_MD_REL = 'security-audit/dast-authorization-attestation.md';

function sha256Hex(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest('hex');
}

function isLoopbackHost(hostname) {
  const h = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (LOOPBACK_HOSTS.has(h)) return true;
  if (/^127\.(?:\d{1,3}\.){2}\d{1,3}$/.test(h)) return true;
  return false;
}

function parseIpv4Octets(ip) {
  const parts = String(ip || '').trim().split('.');
  if (parts.length !== 4) return null;
  const nums = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

function classifyIpAddress(rawIp) {
  const ip = String(rawIp || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return { kind: 'invalid', blocked: true, reason: 'empty IP address' };

  // Handle IPv4-mapped IPv6 addresses (e.g. ::ffff:169.254.169.254)
  if (ip.startsWith('::ffff:')) {
    const v4Part = ip.slice('::ffff:'.length);
    if (net.isIPv4(v4Part)) return classifyIpAddress(v4Part);
  }

  if (net.isIPv4(ip)) {
    const [a, b] = parseIpv4Octets(ip);
    if (a === 0) return { kind: 'unspecified', blocked: true, reason: `blocked unspecified IPv4 (${ip})` };
    if (a === 127) return { kind: 'loopback', blocked: false, loopback: true };
    if (a === 169 && b === 254) {
      return { kind: 'metadata-link-local', blocked: true, reason: `blocked cloud metadata / link-local IP (${ip})` };
    }
    if (a >= 224) return { kind: 'multicast-broadcast', blocked: true, reason: `blocked multicast/reserved IP (${ip})` };
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) {
      return { kind: 'rfc1918', blocked: false, privateNetwork: true };
    }
    if (a === 100 && b >= 64 && b <= 127) {
      return { kind: 'cgnat', blocked: false, privateNetwork: true };
    }
    return { kind: 'public-ipv4', blocked: false };
  }

  if (net.isIPv6(ip)) {
    if (ip === '::1') return { kind: 'loopback', blocked: false, loopback: true };
    if (ip === '::' || ip === '0:0:0:0:0:0:0:0') {
      return { kind: 'unspecified', blocked: true, reason: `blocked unspecified IPv6 (${ip})` };
    }
    if (ip === 'fd00:ec2::254' || ip.startsWith('fe80:') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) {
      return { kind: 'metadata-link-local-v6', blocked: true, reason: `blocked IPv6 metadata/link-local (${ip})` };
    }
    if (ip.startsWith('ff')) {
      return { kind: 'multicast-v6', blocked: true, reason: `blocked IPv6 multicast (${ip})` };
    }
    if (ip.startsWith('fc') || ip.startsWith('fd')) {
      return { kind: 'ula-v6', blocked: false, privateNetwork: true };
    }
    return { kind: 'public-ipv6', blocked: false };
  }

  return { kind: 'hostname', blocked: false };
}

function validateOriginUrl(rawOrigin, allowPrivateNetwork = false) {
  if (typeof rawOrigin !== 'string' || !rawOrigin.trim()) {
    throw new Error('allowedOrigins entries must be non-empty origin strings');
  }
  const s = rawOrigin.trim();
  if (s.includes('*') || /\s/.test(s)) {
    throw new Error(`Wildcard or whitespace origin rejected: ${sanitizeText(s, 80)}`);
  }
  let parsed;
  try {
    parsed = new URL(s);
  } catch {
    throw new Error(`Invalid origin URL: ${sanitizeText(s, 80)}`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported origin protocol (${parsed.protocol}); expected https: or http:`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Origin must not contain embedded userinfo credentials');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('Origin must not include query string or fragment');
  }
  if (parsed.pathname && parsed.pathname !== '/') {
    throw new Error(`Origin must not include a path (${parsed.pathname})`);
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || host.includes('*') || BLOCKED_HOSTNAMES.has(host)) {
    throw new Error(`Blocked target hostname: ${sanitizeText(host, 80)}`);
  }

  const ipClass = classifyIpAddress(host);
  if (ipClass.blocked) {
    throw new Error(ipClass.reason);
  }
  if (ipClass.privateNetwork && !allowPrivateNetwork) {
    throw new Error(`RFC1918/private IP (${host}) rejected unless allowPrivateNetwork: true is set in local scope config`);
  }

  return parsed.origin;
}

function validateScopeConfigObject(rawObj, nowMs = Date.now()) {
  if (!isPlainObject(rawObj)) {
    throw new Error('dast-scope.local.json must be a JSON object');
  }
  if (rawObj.schemaVersion !== 1) {
    throw new Error(`Unsupported dast-scope.local.json schemaVersion: ${String(rawObj.schemaVersion)} (expected 1)`);
  }
  const allowPrivateNetwork = rawObj.allowPrivateNetwork === true;
  if (!Array.isArray(rawObj.allowedOrigins) || rawObj.allowedOrigins.length === 0 || rawObj.allowedOrigins.length > 32) {
    throw new Error('dast-scope.local.json must specify 1..32 allowedOrigins');
  }

  const normalizedOrigins = [];
  const seen = new Set();
  for (const orig of rawObj.allowedOrigins) {
    const clean = validateOriginUrl(orig, allowPrivateNetwork);
    if (!seen.has(clean)) {
      seen.add(clean);
      normalizedOrigins.push(clean);
    }
  }

  const mode = String(rawObj.mode || '').trim();
  if (!ALLOWED_MODES.has(mode)) {
    throw new Error(`Invalid DAST mode "${sanitizeText(mode, 40)}": expected passive, active-safe, or active-full`);
  }

  const maxRps = rawObj.maxRps === undefined ? 5 : Number(rawObj.maxRps);
  if (!Number.isInteger(maxRps) || maxRps < 1 || maxRps > 50) {
    throw new Error(`Invalid maxRps (${String(rawObj.maxRps)}): must be an integer 1..50`);
  }

  const maxDurationMinutes = rawObj.maxDurationMinutes === undefined ? 30 : Number(rawObj.maxDurationMinutes);
  if (!Number.isInteger(maxDurationMinutes) || maxDurationMinutes < 1 || maxDurationMinutes > 120) {
    throw new Error(`Invalid maxDurationMinutes (${String(rawObj.maxDurationMinutes)}): must be an integer 1..120`);
  }

  const excludedPaths = [];
  if (rawObj.excludedPaths !== undefined) {
    if (!Array.isArray(rawObj.excludedPaths) || rawObj.excludedPaths.length > 128) {
      throw new Error('excludedPaths must be an array of at most 128 path prefixes');
    }
    for (const p of rawObj.excludedPaths) {
      if (typeof p !== 'string' || !p.startsWith('/') || p.includes('..') || /[\x00-\x1f\x7f]/.test(p)) {
        throw new Error(`Invalid excludedPath entry: ${sanitizeText(String(p), 60)}`);
      }
      excludedPaths.push(p);
    }
  }

  const owner = sanitizeText(rawObj.owner, 120);
  if (!owner || owner.length < 2) {
    throw new Error('dast-scope.local.json must declare a valid owner');
  }

  const ticketRef = sanitizeText(rawObj.ticketRef, 80);
  if (!ticketRef || ticketRef.length < 2) {
    throw new Error('dast-scope.local.json must declare a valid ticketRef');
  }

  const expiresAtUtc = String(rawObj.expiresAtUtc || '').trim();
  const expiresMs = Date.parse(expiresAtUtc);
  if (!expiresAtUtc || !Number.isFinite(expiresMs) || !expiresAtUtc.endsWith('Z')) {
    throw new Error('expiresAtUtc must be a valid ISO-8601 UTC timestamp ending in Z');
  }
  if (expiresMs <= nowMs) {
    throw new Error(`DAST scope expired at ${expiresAtUtc}`);
  }
  if (expiresMs - nowMs > MAX_EXPIRY_MS) {
    throw new Error(`expiresAtUtc exceeds maximum ${MAX_EXPIRY_DAYS}-day authorization window`);
  }

  const normalized = {
    schemaVersion: 1,
    allowedOrigins: normalizedOrigins,
    mode,
    maxRps,
    maxDurationMinutes,
    excludedPaths,
    owner,
    ticketRef,
    expiresAtUtc,
    ...(allowPrivateNetwork ? { allowPrivateNetwork: true } : {}),
  };

  return {
    scope: normalized,
    scopeConfigSha256: sha256Hex(canonicalJsonStringify(normalized)),
  };
}

function resolveScopePath(repoRoot, explicitScopePath, env = process.env) {
  if (explicitScopePath) {
    const abs = path.isAbsolute(explicitScopePath)
      ? path.resolve(explicitScopePath)
      : path.resolve(repoRoot, explicitScopePath);
    const crewScopesDir = path.join(resolveCrewConfigDir(env), 'dast-scopes');
    const relToCrew = path.relative(path.resolve(crewScopesDir), abs);
    if (!relToCrew.startsWith('..') && !path.isAbsolute(relToCrew)) {
      assertNoAncestorSymlinks(abs, 'DAST scope config', crewScopesDir);
      return abs;
    }
    return resolveContainedPath(repoRoot, abs, 'DAST scope config').absPath;
  }
  return resolveContainedPath(repoRoot, DEFAULT_SCOPE_REL, 'DAST scope config').absPath;
}

function loadAndValidateScopeConfig(repoRoot, scopePath = null, options = {}) {
  const resolved = resolveScopePath(repoRoot, scopePath, options.env);
  const st = assertNotSymlinkIfExists(resolved, 'DAST scope config');
  if (!st) {
    throw new Error(`Remote DAST scope config not found: ${DEFAULT_SCOPE_REL}`);
  }
  const rawObj = readJsonObjectBounded(resolved, MAX_SCOPE_BYTES, 'DAST scope config');
  const validated = validateScopeConfigObject(rawObj, options.nowMs ?? Date.now());
  return { ...validated, scopePath: resolved };
}

function getGitStamp(repoRoot) {
  try {
    const commit = execFileSync('git', ['rev-parse', 'HEAD'], {
      cwd: repoRoot, encoding: 'utf8', timeout: 4000, stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    const tree = execFileSync('git', ['rev-parse', 'HEAD^{tree}'], {
      cwd: repoRoot, encoding: 'utf8', timeout: 4000, stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    const dirty = execFileSync('git', ['status', '--porcelain'], {
      cwd: repoRoot, encoding: 'utf8', timeout: 4000, stdio: ['ignore', 'pipe', 'ignore'],
    }).trim().length > 0;
    return {
      gitCommit: /^[0-9a-f]{40}$/i.test(commit) ? commit.toLowerCase() : '0'.repeat(40),
      gitTree: /^[0-9a-f]{40}$/i.test(tree) ? tree.toLowerCase() : '0'.repeat(40),
      gitDirty: dirty,
    };
  } catch {
    return { gitCommit: '0'.repeat(40), gitTree: '0'.repeat(40), gitDirty: false };
  }
}

function computeAttestationSha256(attBody) {
  const clone = { ...attBody };
  delete clone.attestationSha256;
  return sha256Hex(canonicalJsonStringify(clone));
}

function formatApprovalPrompt({ scope, scopeConfigSha256, gitCommit, gitTree }) {
  return [
    '[TINFOIL REMOTE DAST APPROVAL REQUIRED]',
    `Target Origin(s): ${scope.allowedOrigins.join(', ')}`,
    `Mode:             ${scope.mode} (max ${scope.maxRps} req/s, max ${scope.maxDurationMinutes} min)`,
    `Excluded Paths:   ${scope.excludedPaths.length ? scope.excludedPaths.join(', ') : '(none)'}`,
    `Declared Owner:   ${scope.owner} (ticket: ${scope.ticketRef})`,
    `Expires (UTC):    ${scope.expiresAtUtc}`,
    `Config SHA-256:   ${scopeConfigSha256}`,
    `Git Commit/Tree:  ${gitCommit} / ${gitTree}`,
    '',
    `Confirm you own or hold written authorization to run ${scope.mode} DAST`,
    'against the exact origin(s) above and generate an Authorization Attestation',
    'Artifact? [explicit user confirmation required]',
  ].join('\n');
}

function formatAttestationMarkdown(att) {
  return [
    '# TinFoil DAST Authorization Attestation (Rules of Engagement Receipt)',
    '',
    '| Field | Value |',
    '|---|---|',
    `| **Kind** | \`${att.kind}\` |`,
    `| **Approved By** | \`${att.approvedBy}\` |`,
    `| **Approved At (UTC)** | \`${att.approvedAtUtc}\` |`,
    `| **Expires At (UTC)** | \`${att.expiresAtUtc}\` |`,
    `| **Ticket Ref** | \`${att.ticketRef}\` |`,
    `| **Mode** | \`${att.mode}\` |`,
    `| **Rate Limit** | \`${att.maxRps} req/s\` |`,
    `| **Max Duration** | \`${att.maxDurationMinutes} min\` |`,
    `| **Allowed Origins** | ${att.allowedOrigins.map((o) => `\`${o}\``).join(', ')} |`,
    `| **Excluded Paths** | ${att.excludedPaths.length ? att.excludedPaths.map((p) => `\`${p}\``).join(', ') : '_(none)_'} |`,
    `| **Git Commit** | \`${att.gitCommit}\` |`,
    `| **Git Tree** | \`${att.gitTree}\` |`,
    `| **Scope Config SHA-256** | \`${att.scopeConfigSha256}\` |`,
    `| **Attestation SHA-256** | \`${att.attestationSha256}\` |`,
    '',
    '> **Fail-Closed Verification:** Any change to `.security-audit/dast-scope.local.json`, origin list, mode, or expiry invalidates `scopeConfigSha256` / `attestationSha256` and halts DAST execution with exit code `2`.',
    '',
  ].join('\n');
}

// Explicitly forbids env-var or implicit auto-approval: caller MUST pass { humanConfirmed: true }.
function createAttestation({
  repoRoot,
  scopePath = null,
  outDir = 'security-audit',
  approvedBy = null,
  humanConfirmed = false,
  nowMs = Date.now(),
  env = process.env,
}) {
  if (humanConfirmed !== true) {
    const err = new Error('Explicit interactive human confirmation (humanConfirmed: true) is mandatory to issue a DAST Authorization Attestation');
    err.exitCode = 2;
    throw err;
  }

  const { scope, scopeConfigSha256 } = loadAndValidateScopeConfig(repoRoot, scopePath, { nowMs, env });
  const stamp = getGitStamp(repoRoot);
  const body = {
    schemaVersion: 1,
    kind: 'tinfoil-dast-authorization-attestation',
    approvedBy: sanitizeText(approvedBy || scope.owner, 120),
    approvedAtUtc: new Date(nowMs).toISOString().replace(/\.\d{3}Z$/, 'Z'),
    expiresAtUtc: scope.expiresAtUtc,
    ticketRef: scope.ticketRef,
    allowedOrigins: [...scope.allowedOrigins],
    mode: scope.mode,
    maxRps: scope.maxRps,
    maxDurationMinutes: scope.maxDurationMinutes,
    excludedPaths: [...scope.excludedPaths],
    gitCommit: stamp.gitCommit,
    gitTree: stamp.gitTree,
    scopeConfigSha256,
  };
  const attestation = {
    ...body,
    attestationSha256: computeAttestationSha256(body),
  };

  const jsonTarget = resolveContainedPath(repoRoot, path.join(outDir, 'dast-authorization-attestation.json'), 'DAST attestation JSON');
  const mdTarget = resolveContainedPath(repoRoot, path.join(outDir, 'dast-authorization-attestation.md'), 'DAST attestation Markdown');

  writeAtomicNoFollow(jsonTarget.absPath, JSON.stringify(attestation, null, 2) + '\n', 'DAST attestation JSON', 0o600, jsonTarget.root);
  writeAtomicNoFollow(mdTarget.absPath, formatAttestationMarkdown(attestation), 'DAST attestation Markdown', 0o644, mdTarget.root);

  return {
    attestation,
    jsonPath: jsonTarget.absPath,
    mdPath: mdTarget.absPath,
    jsonRel: jsonTarget.relPosix,
    mdRel: mdTarget.relPosix,
  };
}

function verifyAttestation({
  repoRoot,
  scope,
  scopeConfigSha256,
  attestationPath = null,
  nowMs = Date.now(),
}) {
  const target = resolveContainedPath(
    repoRoot,
    attestationPath || DEFAULT_ATTESTATION_JSON_REL,
    'DAST attestation JSON'
  );
  const st = assertNotSymlinkIfExists(target.absPath, 'DAST attestation JSON');
  if (!st) {
    const err = new Error(`Missing DAST authorization attestation: ${target.relPosix}`);
    err.code = 'MISSING_ATTESTATION';
    err.exitCode = 2;
    throw err;
  }

  const att = readJsonObjectBounded(target.absPath, MAX_ATTESTATION_BYTES, 'DAST attestation JSON', target.root);
  if (att.schemaVersion !== 1 || att.kind !== 'tinfoil-dast-authorization-attestation') {
    throw new Error('Invalid DAST authorization attestation schema or kind');
  }
  if (typeof att.attestationSha256 !== 'string' || !/^[0-9a-f]{64}$/.test(att.attestationSha256)) {
    throw new Error('Invalid or missing attestationSha256');
  }
  const expectedAttHash = computeAttestationSha256(att);
  if (att.attestationSha256 !== expectedAttHash) {
    throw new Error('Tampered DAST attestation detected: attestationSha256 mismatch');
  }
  if (att.scopeConfigSha256 !== scopeConfigSha256) {
    const err = new Error('Stale or tampered DAST attestation: scopeConfigSha256 does not match current dast-scope.local.json');
    err.code = 'SCOPE_HASH_MISMATCH';
    err.exitCode = 2;
    throw err;
  }
  if (att.mode !== scope.mode) {
    throw new Error(`Attestation mode (${att.mode}) does not match scope mode (${scope.mode})`);
  }
  if (JSON.stringify(att.allowedOrigins) !== JSON.stringify(scope.allowedOrigins)) {
    throw new Error('Attestation allowedOrigins does not match scope allowedOrigins');
  }
  if (att.maxRps !== scope.maxRps || att.maxDurationMinutes !== scope.maxDurationMinutes) {
    throw new Error('Attestation rate/duration caps do not match scope config');
  }
  const expiresMs = Date.parse(att.expiresAtUtc);
  if (!Number.isFinite(expiresMs) || nowMs >= expiresMs) {
    const err = new Error(`DAST authorization attestation expired at ${att.expiresAtUtc}`);
    err.code = 'EXPIRED_ATTESTATION';
    err.exitCode = 2;
    throw err;
  }
  return { attestation: att, attestationPath: target.absPath, attestationRel: target.relPosix };
}

function defaultDnsLookupAll(hostname) {
  return dns.promises.lookup(hostname, { all: true, verbatim: true });
}

function checkResolvedAddresses(addresses, allowPrivateNetwork) {
  if (!Array.isArray(addresses) || addresses.length === 0) {
    throw new Error('DNS resolution returned no IP addresses (fail-closed)');
  }
  const ips = [];
  for (const entry of addresses) {
    const addr = typeof entry === 'string' ? entry : (entry && entry.address);
    const cls = classifyIpAddress(addr);
    if (cls.blocked) {
      throw new Error(`DNS resolved to blocked IP: ${cls.reason}`);
    }
    if (cls.loopback) {
      throw new Error(`Remote hostname resolved to loopback IP (${addr}) — potential DNS rebinding`);
    }
    if (cls.privateNetwork && !allowPrivateNetwork) {
      throw new Error(`DNS resolved to RFC1918/private IP (${addr}) without allowPrivateNetwork: true`);
    }
    ips.push(String(addr));
  }
  return ips.sort();
}

async function verifyDnsRebindingGuard(hostname, allowPrivateNetwork, lookupFn = defaultDnsLookupAll) {
  const cleanHost = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (BLOCKED_HOSTNAMES.has(cleanHost)) {
    throw new Error(`Blocked cloud metadata hostname: ${cleanHost}`);
  }
  if (net.isIP(cleanHost)) {
    return checkResolvedAddresses([{ address: cleanHost }], allowPrivateNetwork);
  }
  const first = checkResolvedAddresses(await lookupFn(cleanHost), allowPrivateNetwork);
  const second = checkResolvedAddresses(await lookupFn(cleanHost), allowPrivateNetwork);
  // Fail closed if DNS answer set shifts mid-check (classic DNS rebinding / fast-flux trap)
  if (JSON.stringify(first) !== JSON.stringify(second)) {
    throw new Error(`DNS resolution changed mid-check for ${cleanHost} (possible DNS rebinding)`);
  }
  return first;
}

function isExcludedPath(pathname, excludedPaths = []) {
  const norm = String(pathname || '/');
  for (const prefix of excludedPaths) {
    if (norm === prefix || norm.startsWith(prefix.endsWith('/') ? prefix : `${prefix}/`)) {
      return true;
    }
  }
  return false;
}

async function assertDastAuthorized(targetUrl, options = {}) {
  const {
    repoRoot = process.cwd(),
    scopePath = null,
    attestationPath = null,
    nowMs = Date.now(),
    env = process.env,
    dnsLookup = defaultDnsLookupAll,
  } = options;

  let parsed;
  try {
    parsed = new URL(String(targetUrl || '').trim());
  } catch {
    throw new Error(`Invalid DAST target URL: ${sanitizeText(String(targetUrl || ''), 80)}`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Disallowed DAST target protocol: ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('DAST target URL must not include embedded credentials');
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (isLoopbackHost(host)) {
    return {
      authorized: true,
      tier: 'loopback',
      targetUrl: parsed.href,
      origin: parsed.origin,
      mode: options.mode || 'active-safe',
      maxRps: Math.min(Math.max(1, Number(options.maxRps) || 10), 50),
      maxDurationMinutes: Math.min(Math.max(1, Number(options.maxDurationMinutes) || 30), 120),
      excludedPaths: Array.isArray(options.excludedPaths) ? options.excludedPaths : [],
      ephemeralRuntime: {
        portBase: env.CREW_PORT_BASE || null,
        dbPath: env.CREW_DB_PATH || null,
        tmpDir: env.CREW_TMP_DIR || null,
      },
      attestation: null,
    };
  }

  // Non-loopback Tier B: hard-fail unless scope config + valid attestation + DNS rebinding check all pass.
  const { scope, scopeConfigSha256, scopePath: resolvedScope } = loadAndValidateScopeConfig(
    repoRoot,
    scopePath,
    { nowMs, env }
  );

  if (!scope.allowedOrigins.includes(parsed.origin)) {
    const err = new Error(`Target origin ${parsed.origin} is NOT in allowedOrigins (${scope.allowedOrigins.join(', ')})`);
    err.exitCode = 2;
    throw err;
  }
  if (isExcludedPath(parsed.pathname, scope.excludedPaths)) {
    const err = new Error(`Target path ${parsed.pathname} is blocked by excludedPaths`);
    err.exitCode = 2;
    throw err;
  }

  let verifiedAtt;
  try {
    verifiedAtt = verifyAttestation({
      repoRoot,
      scope,
      scopeConfigSha256,
      attestationPath,
      nowMs,
    });
  } catch (err) {
    const stamp = getGitStamp(repoRoot);
    err.approvalPrompt = formatApprovalPrompt({
      scope,
      scopeConfigSha256,
      gitCommit: stamp.gitCommit,
      gitTree: stamp.gitTree,
    });
    err.exitCode = 2;
    throw err;
  }

  const resolvedIps = await verifyDnsRebindingGuard(host, scope.allowPrivateNetwork === true, dnsLookup);

  return {
    authorized: true,
    tier: 'remote-attested',
    targetUrl: parsed.href,
    origin: parsed.origin,
    mode: scope.mode,
    maxRps: scope.maxRps,
    maxDurationMinutes: scope.maxDurationMinutes,
    excludedPaths: scope.excludedPaths,
    resolvedIps,
    scopePath: resolvedScope,
    scopeConfigSha256,
    attestation: verifiedAtt.attestation,
    attestationRel: verifiedAtt.attestationRel,
  };
}

module.exports = {
  MAX_SCOPE_BYTES,
  MAX_ATTESTATION_BYTES,
  MAX_EXPIRY_DAYS,
  ALLOWED_MODES,
  DEFAULT_SCOPE_REL,
  DEFAULT_ATTESTATION_JSON_REL,
  DEFAULT_ATTESTATION_MD_REL,
  isLoopbackHost,
  classifyIpAddress,
  validateOriginUrl,
  validateScopeConfigObject,
  loadAndValidateScopeConfig,
  computeAttestationSha256,
  formatApprovalPrompt,
  formatAttestationMarkdown,
  createAttestation,
  verifyAttestation,
  verifyDnsRebindingGuard,
  isExcludedPath,
  assertDastAuthorized,
  getGitStamp,
};
