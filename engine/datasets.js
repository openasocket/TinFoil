'use strict';
// Offline Exploit-Intelligence Dataset & Pinned Rules-Mirror Loader (engine/datasets.js).
//
// Strictly offline, zero-dependency, fail-closed loader for Crew datasets stored under
// `$CREW_CONFIG_DIR/datasets/<id>/`:
//   - `cisa-kev-epss`    : CISA KEV JSON + FIRST EPSS daily scores CSV
//   - `osv-rustsec`      : NVD / OSV / RUSTSEC offline JSON, NDJSON, or read-only SQLite index
//   - `mitre-cwe-capec`  : MITRE CWE -> CAPEC mapping (+ compact built-in OWASP core fallback)
//   - `semgrep-rules`    : Pinned local Semgrep community rules mirror
//   - `nuclei-templates` : Pinned local Nuclei HTTP-only templates mirror
//
// Security invariants:
//   1. Zero outbound network I/O (100% offline & `--enclave` / `CREW_ENCLAVE=1` safe).
//   2. Canonical root containment, ancestor + tree symlink rejection (`O_NOFOLLOW`),
//      and bounded reads (`<= 32 MiB` per bundle file, `<= 256 KiB` for `current.json`).
//   3. Strict SHA-256 checksum verification (`crypto.timingSafeEqual`) before reading any
//      dataset or activating any rule mirror; fails closed on tamper or symlink traversal.
//   4. Graceful `missing` degradation (with `Not checked:` entries) when unsynced.
//   5. Compact `queryDatasetSummary()` strictly capped at `<= 8192` UTF-8 bytes.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const {
  assertJsonDepth,
  assertNoAncestorSymlinks,
  assertNoSymlinksInTree,
  assertNotSymlinkIfExists,
  dirIdentityKey,
  isPlainObject,
  readRegularFileBounded,
  resolveContainedPath,
  resolveCrewConfigDir,
} = require('../lib/fs-safe');
const { redactEvidence, sanitizeText } = require('../lib/censor');
const {
  MAX_CONFIG_BYTES,
  MAX_MIRROR_FILES,
  validateConfigFileBeforeRun,
  validateGeneratedConfig,
} = require('./config-validator');

const MAX_DATASET_FILE_BYTES = 32 * 1024 * 1024; // 32 MiB
const MAX_POINTER_BYTES = 256 * 1024;            // 256 KiB
const MAX_SUMMARY_BYTES = 8192;                  // 8 KiB hard context budget
const READ_CHUNK_BYTES = 65536;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;
const CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/i;
const CWE_ID_RE = /^(?:CWE-)?(\d{1,6})$/i;
const CAPEC_ID_RE = /^(?:CAPEC-)?(\d{1,6})$/i;
const SQLITE_HEADER_PREFIX = Buffer.from('SQLite format 3\0', 'ascii');

const DATASET_CATALOG = Object.freeze({
  'cisa-kev-epss': Object.freeze({
    id: 'cisa-kev-epss',
    kind: 'intel',
    description: 'CISA Known Exploited Vulnerabilities (KEV) JSON and FIRST EPSS daily scores CSV',
    formats: Object.freeze(['kev-json', 'epss-csv']),
  }),
  'osv-rustsec': Object.freeze({
    id: 'osv-rustsec',
    kind: 'intel',
    description: 'Offline NVD / OSV / RUSTSEC vulnerability advisory index (JSON, NDJSON, or read-only SQLite)',
    formats: Object.freeze(['json', 'ndjson', 'sqlite']),
  }),
  'mitre-cwe-capec': Object.freeze({
    id: 'mitre-cwe-capec',
    kind: 'intel',
    description: 'MITRE CWE-to-CAPEC attack-pattern mapping with built-in OWASP core fallback',
    formats: Object.freeze(['json']),
    hasCoreFallback: true,
  }),
  'semgrep-rules': Object.freeze({
    id: 'semgrep-rules',
    kind: 'mirror',
    toolId: 'semgrep',
    description: 'Pinned local Semgrep community rules mirror (offline SAST)',
    formats: Object.freeze(['yaml', 'yml', 'json']),
  }),
  'nuclei-templates': Object.freeze({
    id: 'nuclei-templates',
    kind: 'mirror',
    toolId: 'nuclei',
    description: 'Pinned local Nuclei HTTP-only templates mirror (Gate-1 verified)',
    formats: Object.freeze(['yaml', 'yml']),
  }),
});

const SUPPORTED_DATASETS = Object.freeze(Object.keys(DATASET_CATALOG));

const MIRROR_KIND_MAP = Object.freeze({
  semgrep: 'semgrep-rules',
  'semgrep-rules': 'semgrep-rules',
  nuclei: 'nuclei-templates',
  'nuclei-templates': 'nuclei-templates',
});

// Tiny built-in core fallback for top OWASP CWEs when `mitre-cwe-capec` is unsynced.
const BUILTIN_CWE_CAPEC_CORE = Object.freeze({
  'CWE-22': Object.freeze(['CAPEC-126', 'CAPEC-139']),
  'CWE-78': Object.freeze(['CAPEC-88', 'CAPEC-108']),
  'CWE-79': Object.freeze(['CAPEC-86', 'CAPEC-588', 'CAPEC-591']),
  'CWE-89': Object.freeze(['CAPEC-66', 'CAPEC-7']),
  'CWE-94': Object.freeze(['CAPEC-35', 'CAPEC-242']),
  'CWE-200': Object.freeze(['CAPEC-118', 'CAPEC-37']),
  'CWE-287': Object.freeze(['CAPEC-114', 'CAPEC-115']),
  'CWE-306': Object.freeze(['CAPEC-115', 'CAPEC-122']),
  'CWE-352': Object.freeze(['CAPEC-62', 'CAPEC-467']),
  'CWE-434': Object.freeze(['CAPEC-1', 'CAPEC-650']),
  'CWE-502': Object.freeze(['CAPEC-586']),
  'CWE-601': Object.freeze(['CAPEC-194']),
  'CWE-611': Object.freeze(['CAPEC-201', 'CAPEC-221']),
  'CWE-639': Object.freeze(['CAPEC-122', 'CAPEC-180']),
  'CWE-798': Object.freeze(['CAPEC-70', 'CAPEC-191']),
  'CWE-862': Object.freeze(['CAPEC-1', 'CAPEC-122']),
  'CWE-863': Object.freeze(['CAPEC-122', 'CAPEC-180']),
  'CWE-918': Object.freeze(['CAPEC-664']),
  'CWE-1321': Object.freeze(['CAPEC-653']),
});

function makeError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function isEnclaveMode(env = process.env, options = {}) {
  if (options && typeof options.enclave === 'boolean') return options.enclave;
  const raw = String((env && env.CREW_ENCLAVE) || '').trim().toLowerCase();
  return raw === '1' || raw === 'true' || raw === 'yes';
}

function cleanStr(value, maxLen = 160) {
  return sanitizeText(redactEvidence(String(value ?? '')).text, maxLen);
}

function normalizeCveId(raw) {
  const s = String(raw || '').trim().toUpperCase();
  return CVE_ID_RE.test(s) ? s : '';
}

function normalizeCweId(raw) {
  const s = String(raw || '').trim().toUpperCase();
  const m = s.match(CWE_ID_RE);
  return m ? `CWE-${Number(m[1])}` : '';
}

function normalizeCapecId(raw) {
  const s = String(raw || '').trim().toUpperCase();
  const m = s.match(CAPEC_ID_RE);
  return m ? `CAPEC-${Number(m[1])}` : '';
}

function normalizeAdvisoryKey(raw) {
  const s = String(raw || '').trim().toUpperCase();
  if (!s || s.length > 80) return '';
  if (/^(?:CVE-\d{4}-\d{4,}|GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}|RUSTSEC-\d{4}-\d{4,}|OSV-[A-Z0-9._-]+|PYSEC-\d{4}-\d+|GO-\d{4}-\d+)$/.test(s)) {
    return s;
  }
  return '';
}

function sha256Hex(bufferOrString) {
  return crypto.createHash('sha256').update(bufferOrString).digest('hex');
}

function timingSafeHexEqual(actualHex, expectedHex) {
  const a = String(actualHex || '').trim().toLowerCase();
  const b = String(expectedHex || '').trim().toLowerCase();
  if (!SHA256_HEX_RE.test(a) || !SHA256_HEX_RE.test(b)) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

function assertSafeRelativeDatasetPath(rawRel, label = 'dataset file path') {
  if (typeof rawRel !== 'string') {
    throw makeError('DATASET_PATH_TRAVERSAL', `Invalid ${label}: expected relative path string`);
  }
  const trimmed = rawRel.trim();
  if (!trimmed || trimmed.includes('\0') || trimmed.length > 512) {
    throw makeError('DATASET_PATH_TRAVERSAL', `Invalid ${label}: empty, oversized, or NUL-bearing path`);
  }
  if (/^[A-Za-z]:/.test(trimmed) || trimmed.startsWith('/') || trimmed.startsWith('\\') || trimmed.includes('://')) {
    throw makeError('DATASET_PATH_TRAVERSAL', `Refusing absolute or URL ${label}: ${cleanStr(trimmed, 80)}`);
  }
  const normalized = trimmed.replace(/\\/g, '/').replace(/^\.\//, '');
  const parts = normalized.split('/');
  if (parts.some((seg) => !seg || seg === '.' || seg === '..')) {
    throw makeError('DATASET_PATH_TRAVERSAL', `Refusing path traversal in ${label}: ${cleanStr(trimmed, 80)}`);
  }
  return parts.join('/');
}

function wrapFsSafetyError(err, defaultCode = 'DATASET_SYMLINK_REJECTED') {
  if (err && typeof err.code === 'string' && (err.code.startsWith('DATASET_') || err.code.startsWith('MIRROR_') || err.code.startsWith('NUCLEI_') || err.code.startsWith('CONFIG_'))) {
    return err;
  }
  const msg = String((err && err.message) || err || 'Filesystem safety failure');
  if (/symlink|ELOOP/i.test(msg)) {
    return makeError('DATASET_SYMLINK_REJECTED', msg);
  }
  if (/out-of-root|traversal/i.test(msg)) {
    return makeError('DATASET_PATH_TRAVERSAL', msg);
  }
  if (/exceeds max size/i.test(msg)) {
    return makeError('DATASET_TOO_LARGE', msg);
  }
  return makeError(defaultCode, msg);
}

// Resolves `$CREW_CONFIG_DIR/datasets` and enforces ancestor + leaf symlink rejection fail-closed.
function resolveDatasetsRoot(env = process.env) {
  const configDir = resolveCrewConfigDir(env);
  const datasetsRoot = path.join(configDir, 'datasets');
  try {
    assertNoAncestorSymlinks(configDir, 'CREW_CONFIG_DIR');
    assertNotSymlinkIfExists(configDir, 'CREW_CONFIG_DIR');
    assertNoAncestorSymlinks(datasetsRoot, 'datasets directory');
    const st = assertNotSymlinkIfExists(datasetsRoot, 'datasets directory');
    if (st && !st.isDirectory()) {
      throw makeError('DATASET_INVALID_ROOT', 'Datasets root exists but is not a directory');
    }
    return { configDir, datasetsRoot, exists: Boolean(st) };
  } catch (err) {
    throw wrapFsSafetyError(err, 'DATASET_SYMLINK_REJECTED');
  }
}

// Reads raw bytes of a regular file with O_NOFOLLOW, canonical containment, bounded size, and SHA-256 check.
function readVerifiedFileBytes(datasetDir, relPosix, expectedSha256, maxBytes = MAX_DATASET_FILE_BYTES, label = 'dataset file') {
  if (!SHA256_HEX_RE.test(String(expectedSha256 || '').trim())) {
    throw makeError('DATASET_INVALID_CHECKSUM', `Missing or malformed SHA-256 checksum for ${label}`);
  }
  const safeRel = assertSafeRelativeDatasetPath(relPosix, label);
  let contained;
  try {
    contained = resolveContainedPath(datasetDir, safeRel, label);
  } catch (err) {
    throw wrapFsSafetyError(err, 'DATASET_PATH_TRAVERSAL');
  }

  let lst;
  try {
    lst = assertNotSymlinkIfExists(contained.absPath, label);
  } catch (err) {
    throw wrapFsSafetyError(err, 'DATASET_SYMLINK_REJECTED');
  }
  if (!lst) {
    throw makeError('DATASET_FILE_MISSING', `Declared bundle file does not exist: ${safeRel}`);
  }
  if (!lst.isFile()) {
    throw makeError('DATASET_INVALID_FILE', `Refusing non-regular file at ${label}: ${safeRel}`);
  }
  if (lst.size > maxBytes) {
    throw makeError('DATASET_TOO_LARGE', `${label} exceeds max size of ${maxBytes} bytes (${lst.size} bytes)`);
  }

  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(contained.absPath, flags);
  } catch (err) {
    if (err && err.code === 'ELOOP') {
      throw makeError('DATASET_SYMLINK_REJECTED', `Refusing symlink at ${label}: ${safeRel}`);
    }
    throw wrapFsSafetyError(err, 'DATASET_READ_ERROR');
  }

  let buffer;
  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) {
      throw makeError('DATASET_INVALID_FILE', `Refusing non-regular file at ${label}: ${safeRel}`);
    }
    if (fst.size > maxBytes) {
      throw makeError('DATASET_TOO_LARGE', `${label} exceeds max size of ${maxBytes} bytes (${fst.size} bytes)`);
    }

    const chunkSize = Math.min(Math.max(maxBytes + 1, 1), READ_CHUNK_BYTES);
    const scratch = Buffer.allocUnsafe(chunkSize);
    const chunks = [];
    let total = 0;

    while (true) {
      const toRead = Math.min(scratch.length, (maxBytes - total) + 1);
      const n = fs.readSync(fd, scratch, 0, toRead, null);
      if (n === 0) break;
      total += n;
      if (total > maxBytes) {
        throw makeError('DATASET_TOO_LARGE', `${label} exceeds max size of ${maxBytes} bytes`);
      }
      chunks.push(Buffer.from(scratch.subarray(0, n)));
    }
    buffer = Buffer.concat(chunks, total);
  } finally {
    fs.closeSync(fd);
  }

  const actualSha256 = sha256Hex(buffer);
  if (!timingSafeHexEqual(actualSha256, expectedSha256)) {
    throw makeError(
      'DATASET_SHA256_MISMATCH',
      `SHA-256 mismatch for ${label} (${safeRel}): expected ${String(expectedSha256).toLowerCase()}, got ${actualSha256}`
    );
  }

  return {
    absPath: contained.absPath,
    relPath: safeRel,
    bytes: buffer.length,
    sha256: actualSha256,
    buffer,
  };
}

function normalizePointerFileEntries(pointer, version) {
  const entries = [];
  const rawFiles = pointer.files;

  const resolveRel = (rawPath) => {
    const clean = assertSafeRelativeDatasetPath(rawPath, 'pointer file entry');
    return clean;
  };

  if (Array.isArray(rawFiles)) {
    for (const item of rawFiles) {
      if (!isPlainObject(item)) {
        throw makeError('DATASET_INVALID_MANIFEST', 'current.json files array entries must be objects');
      }
      const p = item.path || item.relPath || item.file;
      const sha = item.sha256;
      const role = typeof item.role === 'string' ? cleanStr(item.role, 32).toLowerCase() : '';
      entries.push({ relPath: resolveRel(p), sha256: String(sha || '').trim().toLowerCase(), role });
    }
  } else if (isPlainObject(rawFiles)) {
    for (const [k, v] of Object.entries(rawFiles)) {
      if (typeof v === 'string') {
        entries.push({ relPath: resolveRel(k), sha256: v.trim().toLowerCase(), role: '' });
      } else if (isPlainObject(v)) {
        const p = v.path || v.relPath || v.file || k;
        const sha = v.sha256;
        const role = typeof v.role === 'string' ? cleanStr(v.role, 32).toLowerCase() : cleanStr(k, 32).toLowerCase();
        entries.push({ relPath: resolveRel(p), sha256: String(sha || '').trim().toLowerCase(), role });
      } else {
        throw makeError('DATASET_INVALID_MANIFEST', 'current.json files map values must be sha256 strings or objects');
      }
    }
  } else if (pointer.path || pointer.relPath || pointer.file) {
    const p = pointer.path || pointer.relPath || pointer.file;
    entries.push({
      relPath: resolveRel(p),
      sha256: String(pointer.sha256 || '').trim().toLowerCase(),
      role: typeof pointer.role === 'string' ? cleanStr(pointer.role, 32).toLowerCase() : '',
    });
  }

  if (entries.length === 0) {
    throw makeError('DATASET_INVALID_MANIFEST', 'current.json must declare at least one SHA-256-verified file');
  }

  // If version is provided and a declared relative path does not start with `<version>/`,
  // allow resolving against `<version>/<relPath>` only when `<relPath>` does not exist directly.
  const safeVersion = version ? assertSafeRelativeDatasetPath(version, 'dataset version') : '';
  return entries.map((entry) => ({
    ...entry,
    versionPrefixedRelPath: safeVersion && !entry.relPath.startsWith(`${safeVersion}/`)
      ? `${safeVersion}/${entry.relPath}`
      : null,
  }));
}

function loadAndVerifyDatasetBundle(datasetId, env = process.env, options = {}) {
  const spec = DATASET_CATALOG[datasetId];
  if (!spec) {
    throw makeError('DATASET_UNKNOWN_ID', `Unsupported dataset ID: ${cleanStr(datasetId, 64)}`);
  }
  const { datasetsRoot, exists: rootExists } = resolveDatasetsRoot(env);
  if (!rootExists) {
    return { status: 'missing', id: datasetId, spec, files: [] };
  }

  const datasetDir = path.join(datasetsRoot, datasetId);
  let dirStat;
  try {
    dirStat = assertNotSymlinkIfExists(datasetDir, `dataset directory ${datasetId}`);
  } catch (err) {
    throw wrapFsSafetyError(err, 'DATASET_SYMLINK_REJECTED');
  }
  if (!dirStat) {
    return { status: 'missing', id: datasetId, spec, files: [] };
  }
  if (!dirStat.isDirectory()) {
    throw makeError('DATASET_INVALID_DIR', `Dataset path for ${datasetId} is not a directory`);
  }

  let containedDir;
  try {
    containedDir = resolveContainedPath(datasetsRoot, datasetId, `dataset directory ${datasetId}`);
  } catch (err) {
    throw wrapFsSafetyError(err, 'DATASET_PATH_TRAVERSAL');
  }

  const pointerPath = path.join(containedDir.absPath, 'current.json');
  let pointerStat;
  try {
    pointerStat = assertNotSymlinkIfExists(pointerPath, `${datasetId} current.json`);
  } catch (err) {
    throw wrapFsSafetyError(err, 'DATASET_SYMLINK_REJECTED');
  }
  if (!pointerStat) {
    return { status: 'missing', id: datasetId, spec, files: [] };
  }

  let pointerRaw;
  try {
    pointerRaw = readRegularFileBounded(pointerPath, MAX_POINTER_BYTES, `${datasetId} current.json`, containedDir.absPath);
  } catch (err) {
    throw wrapFsSafetyError(err, 'DATASET_READ_ERROR');
  }

  let pointer;
  try {
    pointer = JSON.parse(pointerRaw);
    assertJsonDepth(pointer, 16);
  } catch (err) {
    throw makeError('DATASET_INVALID_MANIFEST', `Invalid JSON in ${datasetId}/current.json: ${cleanStr(err.message, 120)}`);
  }
  if (!isPlainObject(pointer)) {
    throw makeError('DATASET_INVALID_MANIFEST', `${datasetId}/current.json root must be a JSON object`);
  }

  if (pointer.dataset && String(pointer.dataset).trim() !== datasetId) {
    throw makeError(
      'DATASET_INVALID_MANIFEST',
      `${datasetId}/current.json declares mismatched dataset "${cleanStr(pointer.dataset, 48)}"`
    );
  }

  const version = typeof pointer.version === 'string' && pointer.version.trim()
    ? cleanStr(pointer.version.trim(), 64)
    : '';
  const updatedAt = typeof pointer.updatedAt === 'string' && pointer.updatedAt.trim()
    ? cleanStr(pointer.updatedAt.trim(), 64)
    : (typeof pointer.syncedAt === 'string' && pointer.syncedAt.trim() ? cleanStr(pointer.syncedAt.trim(), 64) : null);
  const manifestSha256 = sha256Hex(Buffer.from(pointerRaw, 'utf8'));

  const declaredEntries = normalizePointerFileEntries(pointer, version);
  const verifiedFiles = [];
  for (const entry of declaredEntries) {
    let targetRel = entry.relPath;
    if (entry.versionPrefixedRelPath) {
      const directCandidate = path.join(containedDir.absPath, entry.relPath);
      const versionCandidate = path.join(containedDir.absPath, entry.versionPrefixedRelPath);
      // Check symlink safety on direct candidate before deciding fallback
      try {
        const directStat = assertNotSymlinkIfExists(directCandidate, `${datasetId}/${entry.relPath}`);
        if (!directStat) {
          const verStat = assertNotSymlinkIfExists(versionCandidate, `${datasetId}/${entry.versionPrefixedRelPath}`);
          if (verStat) targetRel = entry.versionPrefixedRelPath;
        }
      } catch (err) {
        throw wrapFsSafetyError(err, 'DATASET_SYMLINK_REJECTED');
      }
    }

    const fileData = readVerifiedFileBytes(
      containedDir.absPath,
      targetRel,
      entry.sha256,
      MAX_DATASET_FILE_BYTES,
      `${datasetId}/${targetRel}`
    );
    verifiedFiles.push({
      ...fileData,
      role: entry.role,
    });
  }

  // Optional explicit mirror root subdir declared in current.json
  let declaredRootRel = null;
  const rawRoot = pointer.root || pointer.rulesDir || pointer.templatesDir || null;
  if (typeof rawRoot === 'string' && rawRoot.trim()) {
    declaredRootRel = assertSafeRelativeDatasetPath(rawRoot.trim(), `${datasetId} mirror root`);
  }

  return {
    status: 'verified',
    id: datasetId,
    spec,
    datasetDir: containedDir.absPath,
    version: version || 'unversioned',
    updatedAt,
    manifestSha256,
    declaredRootRel,
    files: options.includeBuffers === false
      ? verifiedFiles.map(({ buffer: _b, ...rest }) => rest)
      : verifiedFiles,
  };
}

// ---------------------------------------------------------------------------
// Parsers for offline exploit-intelligence datasets (zero external deps)
// ---------------------------------------------------------------------------

function parseKevJson(rawText, kevByCve) {
  let parsed;
  try {
    parsed = JSON.parse(rawText);
    assertJsonDepth(parsed, 16);
  } catch (err) {
    throw makeError('DATASET_PARSE_ERROR', `Invalid CISA KEV JSON: ${cleanStr(err.message, 120)}`);
  }

  const addRecord = (cveRaw, rec) => {
    const cve = normalizeCveId(cveRaw || (rec && (rec.cveID || rec.cveId || rec.cve || rec.id)));
    if (!cve) return;
    const obj = isPlainObject(rec) ? rec : {};
    const cwes = [];
    if (Array.isArray(obj.cwes)) {
      for (const c of obj.cwes) {
        const norm = normalizeCweId(c);
        if (norm) cwes.push(norm);
      }
    }
    kevByCve.set(cve, {
      cve,
      dueDate: cleanStr(obj.dueDate || obj.due_date || '', 32),
      dateAdded: cleanStr(obj.dateAdded || obj.date_added || '', 32),
      ransomware: cleanStr(obj.knownRansomwareCampaignUse || obj.ransomware || 'Unknown', 32),
      vendorProject: cleanStr(obj.vendorProject || obj.vendor || '', 80),
      product: cleanStr(obj.product || '', 80),
      name: cleanStr(obj.vulnerabilityName || obj.name || '', 120),
      cwes,
    });
  };

  if (Array.isArray(parsed)) {
    for (const item of parsed) addRecord(null, item);
  } else if (isPlainObject(parsed)) {
    const list = Array.isArray(parsed.vulnerabilities)
      ? parsed.vulnerabilities
      : (Array.isArray(parsed.items) ? parsed.items : null);
    if (list) {
      for (const item of list) addRecord(null, item);
    } else {
      for (const [k, v] of Object.entries(parsed)) {
        if (normalizeCveId(k)) addRecord(k, v);
      }
    }
  }
}

function parseEpssCsv(rawText, epssByCve) {
  const text = rawText.charCodeAt(0) === 0xfeff ? rawText.slice(1) : rawText;
  let pos = 0;
  const len = text.length;
  let cveIdx = 0;
  let epssIdx = 1;
  let pctIdx = 2;
  let sawHeader = false;

  while (pos < len) {
    let end = text.indexOf('\n', pos);
    if (end === -1) end = len;
    let line = text.slice(pos, end);
    pos = end + 1;
    if (line.endsWith('\r')) line = line.slice(0, -1);
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const cols = trimmed.split(',').map((c) => c.trim().replace(/^"|"$/g, ''));
    if (!sawHeader && cols.length >= 2 && cols[0].toLowerCase() === 'cve') {
      sawHeader = true;
      cveIdx = 0;
      const eIdx = cols.findIndex((c) => c.toLowerCase() === 'epss');
      const pIdx = cols.findIndex((c) => c.toLowerCase() === 'percentile');
      if (eIdx >= 0) epssIdx = eIdx;
      if (pIdx >= 0) pctIdx = pIdx;
      continue;
    }

    const cve = normalizeCveId(cols[cveIdx]);
    if (!cve) continue;
    const epssVal = Number(cols[epssIdx]);
    if (!Number.isFinite(epssVal)) continue;
    const pctVal = Number(cols[pctIdx]);
    epssByCve.set(cve, {
      cve,
      epss: Math.max(0, Math.min(1, Math.round(epssVal * 100000) / 100000)),
      percentile: Number.isFinite(pctVal) ? Math.max(0, Math.min(1, Math.round(pctVal * 100000) / 100000)) : null,
    });
  }
}

function extractOsvPackages(rec) {
  const pkgs = new Set();
  const ecosystems = new Set();
  const fixedIn = new Set();

  if (typeof rec.package === 'string' && rec.package.trim()) {
    pkgs.add(cleanStr(rec.package.trim(), 120).toLowerCase());
  } else if (typeof rec.packageName === 'string' && rec.packageName.trim()) {
    pkgs.add(cleanStr(rec.packageName.trim(), 120).toLowerCase());
  }
  if (typeof rec.ecosystem === 'string' && rec.ecosystem.trim()) {
    ecosystems.add(cleanStr(rec.ecosystem.trim(), 48));
  }

  if (Array.isArray(rec.affected)) {
    for (const aff of rec.affected) {
      if (!isPlainObject(aff)) continue;
      if (isPlainObject(aff.package)) {
        if (typeof aff.package.name === 'string' && aff.package.name.trim()) {
          pkgs.add(cleanStr(aff.package.name.trim(), 120).toLowerCase());
        }
        if (typeof aff.package.ecosystem === 'string' && aff.package.ecosystem.trim()) {
          ecosystems.add(cleanStr(aff.package.ecosystem.trim(), 48));
        }
      }
      if (Array.isArray(aff.ranges)) {
        for (const r of aff.ranges) {
          if (!isPlainObject(r) || !Array.isArray(r.events)) continue;
          for (const ev of r.events) {
            if (isPlainObject(ev) && typeof ev.fixed === 'string' && ev.fixed.trim()) {
              fixedIn.add(cleanStr(ev.fixed.trim(), 64));
            }
          }
        }
      }
    }
  }
  return {
    packages: [...pkgs].sort(),
    ecosystems: [...ecosystems].sort(),
    fixedIn: [...fixedIn].sort().slice(0, 6),
  };
}

function indexOsvRecord(rec, osvById, osvByPackage) {
  if (!isPlainObject(rec)) return;
  const primaryId = normalizeAdvisoryKey(rec.id || rec.advisoryId || rec.cve || rec.cveId);
  const aliasSet = new Set();
  if (primaryId) aliasSet.add(primaryId);
  if (Array.isArray(rec.aliases)) {
    for (const al of rec.aliases) {
      const k = normalizeAdvisoryKey(al);
      if (k) aliasSet.add(k);
    }
  }
  if (typeof rec.cve === 'string') {
    const k = normalizeAdvisoryKey(rec.cve);
    if (k) aliasSet.add(k);
  }
  if (aliasSet.size === 0) return;

  const id = primaryId || [...aliasSet][0];
  const cwes = [];
  const rawCwes = (rec.database_specific && rec.database_specific.cwe_ids) || rec.cwes || rec.cwe || [];
  if (Array.isArray(rawCwes)) {
    for (const c of rawCwes) {
      const norm = normalizeCweId(c);
      if (norm && !cwes.includes(norm)) cwes.push(norm);
    }
  }

  let cvssScore = null;
  if (typeof rec.cvssScore === 'number' && Number.isFinite(rec.cvssScore)) {
    cvssScore = Math.max(0, Math.min(10, Math.round(rec.cvssScore * 10) / 10));
  } else if (isPlainObject(rec.cvss) && typeof rec.cvss.score === 'number' && Number.isFinite(rec.cvss.score)) {
    cvssScore = Math.max(0, Math.min(10, Math.round(rec.cvss.score * 10) / 10));
  }

  const { packages, ecosystems, fixedIn } = extractOsvPackages(rec);
  const entry = {
    id,
    aliases: [...aliasSet].filter((a) => a !== id).sort(),
    summary: cleanStr(rec.summary || rec.title || rec.details || '', 140),
    severity: cleanStr(
      typeof rec.severity === 'string'
        ? rec.severity
        : (rec.database_specific && rec.database_specific.severity) || '',
      24
    ).toLowerCase(),
    cvssScore,
    packages,
    ecosystems,
    fixedIn,
    cwes,
  };

  for (const key of aliasSet) {
    if (!osvById.has(key)) osvById.set(key, entry);
  }
  for (const pkg of packages) {
    if (!osvByPackage.has(pkg)) osvByPackage.set(pkg, []);
    const arr = osvByPackage.get(pkg);
    if (!arr.some((existing) => existing.id === entry.id)) {
      arr.push(entry);
    }
  }
}

function parseSqliteListColumn(val) {
  if (Array.isArray(val)) return val.map((x) => String(x || '').trim()).filter(Boolean);
  if (typeof val !== 'string') return [];
  const trimmed = val.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        return parsed.map((x) => String(x || '').trim()).filter(Boolean);
      }
    } catch { /* fall back to comma split */ }
  }
  return trimmed.split(',').map((s) => s.trim()).filter(Boolean);
}

function isValidSqliteHeader(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 100) return false;
  if (!buf.subarray(0, SQLITE_HEADER_PREFIX.length).equals(SQLITE_HEADER_PREFIX)) return false;
  const pageSize = buf.readUInt16BE(16);
  const validPageSize = pageSize === 1 || (pageSize >= 512 && pageSize <= 32768 && (pageSize & (pageSize - 1)) === 0);
  if (!validPageSize) return false;
  // Format write/read version bytes (offsets 18 and 19) must be 1 (legacy) or 2 (WAL)
  const writeVer = buf[18];
  const readVer = buf[19];
  if ((writeVer !== 1 && writeVer !== 2) || (readVer !== 1 && readVer !== 2)) return false;
  return true;
}

function parseOsvFile(fileObj, osvById, osvByPackage) {
  const lower = fileObj.relPath.toLowerCase();
  if (lower.endsWith('.sqlite') || lower.endsWith('.sqlite3') || lower.endsWith('.db')) {
    if (!isValidSqliteHeader(fileObj.buffer)) {
      throw makeError('DATASET_PARSE_ERROR', `Invalid SQLite header in ${fileObj.relPath}`);
    }
    // Optional zero-dep read-only query if runtime provides built-in `node:sqlite` (Node >= 22.5).
    // Only ignore unavailability of the built-in module; any database corruption fails closed.
    let nodeSqlite = null;
    try {
      nodeSqlite = require('node:sqlite');
    } catch {
      nodeSqlite = null;
    }
    if (nodeSqlite && typeof nodeSqlite.DatabaseSync === 'function') {
      let db;
      try {
        db = new nodeSqlite.DatabaseSync(fileObj.absPath, { readOnly: true });
        const checkRow = db.prepare('PRAGMA quick_check(1)').get();
        const checkVal = checkRow && (checkRow.quick_check || Object.values(checkRow)[0]);
        if (String(checkVal || '').toLowerCase() !== 'ok') {
          throw new Error(`SQLite quick_check failed: ${String(checkVal || 'unknown')}`);
        }
        const tbl = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='advisories'").get();
        if (tbl) {
          const colInfo = db.prepare('PRAGMA table_info(advisories)').all();
          const colSet = new Set(colInfo.map((c) => String(c && c.name || '').toLowerCase()));
          const selectCols = ['id', 'aliases', 'summary', 'severity', 'package', 'ecosystem', 'cwes']
            .filter((c) => colSet.has(c));
          if (colSet.has('cvss_score')) selectCols.push('cvss_score');
          if (colSet.has('fixed_in')) selectCols.push('fixed_in');
          if (selectCols.includes('id')) {
            const rows = db.prepare(`SELECT ${selectCols.join(', ')} FROM advisories LIMIT 50000`).all();
            for (const row of rows) {
              const fixedList = parseSqliteListColumn(row.fixed_in);
              const cvssNum = typeof row.cvss_score === 'number' && Number.isFinite(row.cvss_score)
                ? row.cvss_score
                : undefined;
              const rec = {
                id: row.id,
                aliases: parseSqliteListColumn(row.aliases),
                summary: row.summary || '',
                severity: row.severity || '',
                package: row.package || '',
                ecosystem: row.ecosystem || '',
                cwes: parseSqliteListColumn(row.cwes),
                ...(cvssNum !== undefined ? { cvssScore: cvssNum } : {}),
                ...(fixedList.length > 0 && row.package ? {
                  affected: [{
                    package: { name: row.package, ecosystem: row.ecosystem || '' },
                    ranges: [{ events: fixedList.map((fixed) => ({ fixed })) }],
                  }],
                } : {}),
              };
              indexOsvRecord(rec, osvById, osvByPackage);
            }
          }
        }
      } catch (err) {
        if (err && err.code === 'DATASET_PARSE_ERROR') throw err;
        throw makeError('DATASET_PARSE_ERROR', `Corrupt or invalid SQLite database in ${fileObj.relPath}: ${cleanStr(err && err.message, 120)}`);
      } finally {
        if (db) {
          try { db.close(); } catch { /* ignore close error */ }
        }
      }
    }
    return { sqliteVerified: true };
  }

  const text = fileObj.buffer.toString('utf8');
  if (lower.endsWith('.ndjson') || lower.endsWith('.jsonl')) {
    const lines = text.split(/\r?\n/);
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      let obj;
      try {
        obj = JSON.parse(trimmed);
        assertJsonDepth(obj, 16);
      } catch (err) {
        throw makeError('DATASET_PARSE_ERROR', `Invalid NDJSON line in ${fileObj.relPath}: ${cleanStr(err.message, 80)}`);
      }
      indexOsvRecord(obj, osvById, osvByPackage);
    }
    return { sqliteVerified: false };
  }

  let parsed;
  try {
    parsed = JSON.parse(text);
    assertJsonDepth(parsed, 16);
  } catch (err) {
    throw makeError('DATASET_PARSE_ERROR', `Invalid OSV/RUSTSEC JSON in ${fileObj.relPath}: ${cleanStr(err.message, 120)}`);
  }

  if (Array.isArray(parsed)) {
    for (const item of parsed) indexOsvRecord(item, osvById, osvByPackage);
  } else if (isPlainObject(parsed)) {
    const arr = Array.isArray(parsed.advisories)
      ? parsed.advisories
      : (Array.isArray(parsed.vulnerabilities)
        ? parsed.vulnerabilities
        : (Array.isArray(parsed.records)
          ? parsed.records
          : (Array.isArray(parsed.items) ? parsed.items : null)));
    if (arr) {
      for (const item of arr) indexOsvRecord(item, osvById, osvByPackage);
    } else {
      for (const [k, v] of Object.entries(parsed)) {
        if (isPlainObject(v)) {
          indexOsvRecord({ id: v.id || k, ...v }, osvById, osvByPackage);
        }
      }
    }
  }
  return { sqliteVerified: false };
}

function parseCweCapecJson(rawText, cweToCapec) {
  let parsed;
  try {
    parsed = JSON.parse(rawText);
    assertJsonDepth(parsed, 16);
  } catch (err) {
    throw makeError('DATASET_PARSE_ERROR', `Invalid MITRE CWE/CAPEC JSON: ${cleanStr(err.message, 120)}`);
  }

  const addMapping = (cweRaw, capecsRaw) => {
    const cwe = normalizeCweId(cweRaw);
    if (!cwe) return;
    const list = Array.isArray(capecsRaw) ? capecsRaw : (typeof capecsRaw === 'string' ? [capecsRaw] : []);
    const existing = new Set(cweToCapec.get(cwe) || []);
    for (const cap of list) {
      const norm = normalizeCapecId(typeof cap === 'string' ? cap : (cap && (cap.id || cap.capec)));
      if (norm) existing.add(norm);
    }
    if (existing.size > 0) {
      cweToCapec.set(cwe, [...existing].sort());
    }
  };

  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      if (isPlainObject(item)) addMapping(item.cwe || item.cweId || item.id, item.capec || item.capecs || item.attackPatterns);
    }
  } else if (isPlainObject(parsed)) {
    const mapObj = isPlainObject(parsed.mappings)
      ? parsed.mappings
      : (isPlainObject(parsed.cweToCapec) ? parsed.cweToCapec : null);
    if (mapObj) {
      for (const [k, v] of Object.entries(mapObj)) addMapping(k, v);
    } else if (Array.isArray(parsed.items)) {
      for (const item of parsed.items) {
        if (isPlainObject(item)) addMapping(item.cwe || item.cweId || item.id, item.capec || item.capecs);
      }
    } else {
      for (const [k, v] of Object.entries(parsed)) addMapping(k, v);
    }
  }
}

// ---------------------------------------------------------------------------
// Public API: resolvePinnedMirror
// ---------------------------------------------------------------------------

const MAX_MIRROR_WALK_DEPTH = 32;

function collectMirrorFilesRecursive(dirPath, rootDir, out = []) {
  const visitedDirs = new Set();
  const rootStat = assertNotSymlinkIfExists(dirPath, 'mirror directory');
  const rootId = dirIdentityKey(rootStat);
  if (rootId) visitedDirs.add(rootId);

  const stack = [{ dir: dirPath, depth: 0 }];
  while (stack.length > 0) {
    const { dir, depth } = stack.pop();
    const entries = fs.readdirSync(dir, { withFileTypes: true })
      .sort((a, b) => (a.name < b.name ? -1 : 1));
    const subdirs = [];
    for (const ent of entries) {
      const child = path.join(dir, ent.name);
      const childStat = assertNotSymlinkIfExists(child, `mirror entry ${ent.name}`);
      if (childStat && childStat.isDirectory()) {
        if (depth + 1 > MAX_MIRROR_WALK_DEPTH) {
          throw makeError('MIRROR_INVALID_DIR', `Mirror directory exceeds max nesting depth (${MAX_MIRROR_WALK_DEPTH})`);
        }
        const cid = dirIdentityKey(childStat);
        if (cid && visitedDirs.has(cid)) continue;
        if (cid) visitedDirs.add(cid);
        subdirs.push({ dir: child, depth: depth + 1 });
      } else if (childStat && childStat.isFile()) {
        if (out.length >= MAX_MIRROR_FILES) {
          throw makeError('MIRROR_TOO_MANY_FILES', `Mirror directory exceeds maximum file limit (${MAX_MIRROR_FILES})`);
        }
        const relFromDataset = path.relative(rootDir, child).split(path.sep).join('/');
        out.push({ absPath: child, relFromDataset, name: ent.name });
      } else {
        throw makeError('MIRROR_INVALID_ENTRY', `Refusing non-regular entry in mirror: ${ent.name}`);
      }
    }
    for (let i = subdirs.length - 1; i >= 0; i -= 1) {
      stack.push(subdirs[i]);
    }
  }
  return out;
}

function resolveMirrorRootPath(bundle) {
  if (bundle.declaredRootRel) {
    const contained = resolveContainedPath(bundle.datasetDir, bundle.declaredRootRel, `${bundle.id} mirror root`);
    const st = assertNotSymlinkIfExists(contained.absPath, `${bundle.id} mirror root`);
    if (!st) {
      throw makeError('DATASET_FILE_MISSING', `Declared mirror root does not exist: ${bundle.declaredRootRel}`);
    }
    return contained.absPath;
  }

  // Derive common top-level subdirectory from verified files (avoiding datasetDir where current.json lives)
  const firstSegs = new Set(
    bundle.files.map((f) => {
      const parts = f.relPath.split('/');
      return parts.length > 1 ? parts[0] : '';
    })
  );
  if (firstSegs.size === 1) {
    const onlySeg = [...firstSegs][0];
    if (onlySeg) {
      const contained = resolveContainedPath(bundle.datasetDir, onlySeg, `${bundle.id} mirror directory`);
      return contained.absPath;
    }
  }

  // Single file directly in datasetDir -> return that file directly so current.json is never passed as a rule
  if (bundle.files.length === 1) {
    return bundle.files[0].absPath;
  }

  // Multiple files across mixed top-level paths -> prefer version subdir if it exists and is a directory
  if (bundle.version && bundle.version !== 'unversioned') {
    const containedVer = resolveContainedPath(bundle.datasetDir, bundle.version, `${bundle.id} version directory`);
    const st = assertNotSymlinkIfExists(containedVer.absPath, `${bundle.id} version directory`);
    if (st && st.isDirectory()) return containedVer.absPath;
  }

  return bundle.files[0].absPath;
}

function resolvePinnedMirror(kind, env = process.env, options = {}) {
  const key = String(kind || '').trim().toLowerCase();
  const datasetId = MIRROR_KIND_MAP[key];
  if (!datasetId) {
    throw makeError('DATASET_UNKNOWN_MIRROR', `Unsupported rules mirror kind "${cleanStr(kind, 48)}"; expected semgrep-rules or nuclei-templates`);
  }
  const spec = DATASET_CATALOG[datasetId];
  const bundle = loadAndVerifyDatasetBundle(datasetId, env, { includeBuffers: true });

  if (bundle.status === 'missing') {
    return {
      available: false,
      status: 'missing',
      id: datasetId,
      toolId: spec.toolId,
      version: null,
      updatedAt: null,
      mirrorPath: null,
      verifiedFilesCount: 0,
      manifestSha256: null,
      files: [],
      notChecked: `mirror:${datasetId} (not synced offline under $CREW_CONFIG_DIR/datasets/)`,
    };
  }

  const mirrorPath = resolveMirrorRootPath(bundle);
  try {
    assertNoSymlinksInTree(mirrorPath, `${datasetId} mirror tree`);
  } catch (err) {
    throw wrapFsSafetyError(err, 'DATASET_SYMLINK_REJECTED');
  }

  const verifiedByRel = new Map(bundle.files.map((f) => [f.relPath, f]));
  const st = fs.lstatSync(mirrorPath);

  const validateSingleMirrorFile = (absPath, relFromDataset) => {
    const verified = verifiedByRel.get(relFromDataset);
    const isRuleExt = /\.(?:ya?ml|json|toml|conf|tsv|txt)$/i.test(absPath);
    if (!verified) {
      throw makeError(
        'MIRROR_UNVERIFIED_FILE',
        `Mirror ${datasetId} contains unverified file not listed in current.json SHA-256 manifest: ${relFromDataset}`
      );
    }
    if (spec.toolId === 'nuclei') {
      if (/\.(?:ya?ml)$/i.test(absPath)) {
        validateConfigFileBeforeRun('nuclei', absPath, { requireExists: true });
      } else if (isRuleExt) {
        const text = readRegularFileBounded(absPath, MAX_CONFIG_BYTES, path.basename(absPath), bundle.datasetDir);
        validateGeneratedConfig('generic', text);
      }
    } else if (isRuleExt) {
      validateConfigFileBeforeRun(spec.toolId, absPath, { requireExists: true });
    }
  };

  if (st.isDirectory()) {
    const diskFiles = collectMirrorFilesRecursive(mirrorPath, bundle.datasetDir);
    if (diskFiles.length === 0) {
      throw makeError('MIRROR_EMPTY', `Pinned mirror ${datasetId} contains zero files`);
    }
    for (const df of diskFiles) {
      validateSingleMirrorFile(df.absPath, df.relFromDataset);
    }
  } else if (st.isFile()) {
    const relFromDataset = path.relative(bundle.datasetDir, mirrorPath).split(path.sep).join('/');
    validateSingleMirrorFile(mirrorPath, relFromDataset);
  } else {
    throw makeError('MIRROR_INVALID_ENTRY', `Pinned mirror ${datasetId} path is neither file nor directory`);
  }

  return {
    available: true,
    status: 'verified',
    id: datasetId,
    toolId: spec.toolId,
    version: bundle.version,
    updatedAt: bundle.updatedAt,
    mirrorPath,
    verifiedFilesCount: bundle.files.length,
    manifestSha256: bundle.manifestSha256,
    files: bundle.files.map((f) => ({
      relPath: f.relPath,
      sha256: f.sha256,
      bytes: f.bytes,
    })),
    enclave: isEnclaveMode(env, options),
    notChecked: null,
  };
}

// ---------------------------------------------------------------------------
// Public API: inspectDatasets
// ---------------------------------------------------------------------------

function inspectDatasets(env = process.env, options = {}) {
  const strict = Boolean(options && options.strict === true);
  const enclave = isEnclaveMode(env, options);

  // Symlinked CREW_CONFIG_DIR or datasets/ root always fails closed
  resolveDatasetsRoot(env);

  const datasets = {};
  const installed = [];
  const missing = [];
  const tampered = [];
  const notChecked = [];
  const provenance = {};

  for (const id of SUPPORTED_DATASETS) {
    const spec = DATASET_CATALOG[id];
    try {
      if (spec.kind === 'mirror') {
        const mirror = resolvePinnedMirror(id, env, options);
        if (!mirror.available) {
          missing.push(id);
          notChecked.push(mirror.notChecked);
          datasets[id] = {
            id,
            kind: spec.kind,
            status: 'missing',
            version: null,
            updatedAt: null,
            fileCount: 0,
            manifestSha256: null,
          };
        } else {
          installed.push(id);
          datasets[id] = {
            id,
            kind: spec.kind,
            status: 'verified',
            version: mirror.version,
            updatedAt: mirror.updatedAt,
            fileCount: mirror.verifiedFilesCount,
            manifestSha256: mirror.manifestSha256,
          };
          provenance[id] = {
            version: mirror.version,
            manifestSha256: mirror.manifestSha256,
            files: mirror.files,
          };
        }
      } else {
        const bundle = loadAndVerifyDatasetBundle(id, env, { includeBuffers: false });
        if (bundle.status === 'missing') {
          missing.push(id);
          notChecked.push(
            spec.hasCoreFallback
              ? `dataset:${id} (not synced offline; using compact built-in OWASP CWE->CAPEC fallback)`
              : `dataset:${id} (not synced offline under $CREW_CONFIG_DIR/datasets/)`
          );
          datasets[id] = {
            id,
            kind: spec.kind,
            status: 'missing',
            version: null,
            updatedAt: null,
            fileCount: 0,
            manifestSha256: null,
            ...(spec.hasCoreFallback ? { usingCoreFallback: true } : {}),
          };
        } else {
          installed.push(id);
          datasets[id] = {
            id,
            kind: spec.kind,
            status: 'verified',
            version: bundle.version,
            updatedAt: bundle.updatedAt,
            fileCount: bundle.files.length,
            manifestSha256: bundle.manifestSha256,
          };
          provenance[id] = {
            version: bundle.version,
            manifestSha256: bundle.manifestSha256,
            files: bundle.files.map((f) => ({
              relPath: f.relPath,
              sha256: f.sha256,
              bytes: f.bytes,
            })),
          };
        }
      }
    } catch (err) {
      if (strict) throw err;
      tampered.push(id);
      const code = (err && err.code) || 'DATASET_INTEGRITY_ERROR';
      const status = code === 'DATASET_SYMLINK_REJECTED' ? 'symlink-rejected' : 'tampered';
      const safeErrMsg = cleanStr(
        String((err && err.message) || '')
          .replace(/(?:[A-Za-z]:\\|\/)(?:[^\s:'"`<>|]+[/\\])+[^\s:'"`<>|]*/g, '<local-path>'),
        160
      );
      datasets[id] = {
        id,
        kind: spec.kind,
        status,
        errorCode: code,
        error: safeErrMsg,
      };
      notChecked.push(`dataset:${id} (${status}: ${code})`);
    }
  }

  return {
    ok: tampered.length === 0,
    enclave,
    offlineOnly: true,
    datasets,
    installed,
    missing,
    tampered,
    notChecked,
    provenance,
  };
}

// ---------------------------------------------------------------------------
// Public API: loadExploitIntel
// ---------------------------------------------------------------------------

function loadExploitIntel(env = process.env, options = {}) {
  const enclave = isEnclaveMode(env, options);

  // Fail-closed check on root directory symlinks first
  resolveDatasetsRoot(env);

  const kevByCve = new Map();
  const epssByCve = new Map();
  const osvById = new Map();
  const osvByPackage = new Map();
  const cweToCapec = new Map();

  // Always seed compact built-in OWASP CWE -> CAPEC core fallback
  for (const [cwe, capecs] of Object.entries(BUILTIN_CWE_CAPEC_CORE)) {
    cweToCapec.set(cwe, [...capecs]);
  }

  const statusByDataset = {};
  const missingDatasets = [];
  const notChecked = [];
  const provenance = {};
  let sqliteIndexVerified = false;

  // 1. cisa-kev-epss
  const kevEpssBundle = loadAndVerifyDatasetBundle('cisa-kev-epss', env, { includeBuffers: true });
  if (kevEpssBundle.status === 'missing') {
    statusByDataset['cisa-kev-epss'] = 'missing';
    missingDatasets.push('cisa-kev-epss');
    notChecked.push('dataset:cisa-kev-epss (not synced offline under $CREW_CONFIG_DIR/datasets/)');
  } else {
    for (const file of kevEpssBundle.files) {
      const lower = file.relPath.toLowerCase();
      const role = file.role || '';
      const text = file.buffer.toString('utf8');
      if (role === 'kev' || lower.endsWith('.json')) {
        parseKevJson(text, kevByCve);
      } else if (role === 'epss' || lower.endsWith('.csv')) {
        parseEpssCsv(text, epssByCve);
      }
    }
    statusByDataset['cisa-kev-epss'] = 'verified';
    provenance['cisa-kev-epss'] = {
      version: kevEpssBundle.version,
      manifestSha256: kevEpssBundle.manifestSha256,
      files: kevEpssBundle.files.map((f) => ({ relPath: f.relPath, sha256: f.sha256, bytes: f.bytes })),
    };
  }

  // 2. osv-rustsec
  const osvBundle = loadAndVerifyDatasetBundle('osv-rustsec', env, { includeBuffers: true });
  if (osvBundle.status === 'missing') {
    statusByDataset['osv-rustsec'] = 'missing';
    missingDatasets.push('osv-rustsec');
    notChecked.push('dataset:osv-rustsec (not synced offline under $CREW_CONFIG_DIR/datasets/)');
  } else {
    for (const file of osvBundle.files) {
      const parsedMeta = parseOsvFile(file, osvById, osvByPackage);
      if (parsedMeta.sqliteVerified) sqliteIndexVerified = true;
    }
    statusByDataset['osv-rustsec'] = 'verified';
    provenance['osv-rustsec'] = {
      version: osvBundle.version,
      manifestSha256: osvBundle.manifestSha256,
      files: osvBundle.files.map((f) => ({ relPath: f.relPath, sha256: f.sha256, bytes: f.bytes })),
    };
  }

  // 3. mitre-cwe-capec
  const capecBundle = loadAndVerifyDatasetBundle('mitre-cwe-capec', env, { includeBuffers: true });
  if (capecBundle.status === 'missing') {
    statusByDataset['mitre-cwe-capec'] = 'missing';
    missingDatasets.push('mitre-cwe-capec');
    notChecked.push('dataset:mitre-cwe-capec (not synced offline; using compact built-in OWASP CWE->CAPEC fallback)');
  } else {
    for (const file of capecBundle.files) {
      if (file.relPath.toLowerCase().endsWith('.json') || file.role === 'cwe-capec') {
        parseCweCapecJson(file.buffer.toString('utf8'), cweToCapec);
      }
    }
    statusByDataset['mitre-cwe-capec'] = 'verified';
    provenance['mitre-cwe-capec'] = {
      version: capecBundle.version,
      manifestSha256: capecBundle.manifestSha256,
      files: capecBundle.files.map((f) => ({ relPath: f.relPath, sha256: f.sha256, bytes: f.bytes })),
    };
  }

  const lookupCve = (cveId) => {
    const cve = normalizeCveId(cveId);
    if (!cve) return null;
    const kevEntry = kevByCve.get(cve) || null;
    const epssEntry = epssByCve.get(cve) || null;
    const osvEntry = osvById.get(cve) || null;
    if (!kevEntry && !epssEntry && !osvEntry) return null;
    return {
      cve,
      kev: Boolean(kevEntry),
      kevDueDate: kevEntry ? kevEntry.dueDate : '',
      kevEntry,
      epss: epssEntry ? epssEntry.epss : null,
      percentile: epssEntry ? epssEntry.percentile : null,
      osv: osvEntry,
    };
  };

  const lookupAdvisory = (advisoryId) => {
    const key = normalizeAdvisoryKey(advisoryId);
    if (!key) return null;
    return osvById.get(key) || null;
  };

  const lookupCapecForCwes = (cwes = []) => {
    const out = new Set();
    const list = Array.isArray(cwes) ? cwes : [cwes];
    for (const raw of list) {
      const cwe = normalizeCweId(raw);
      if (!cwe) continue;
      const mapped = cweToCapec.get(cwe);
      if (mapped) {
        for (const cap of mapped) out.add(cap);
      }
    }
    return [...out].sort();
  };

  return {
    offlineOnly: true,
    enclave,
    hasEpssKev: statusByDataset['cisa-kev-epss'] === 'verified' && (kevByCve.size > 0 || epssByCve.size > 0),
    hasSyncedIntel: statusByDataset['cisa-kev-epss'] === 'verified' || statusByDataset['osv-rustsec'] === 'verified',
    cweCapecSource: statusByDataset['mitre-cwe-capec'] === 'verified' ? 'bundle' : 'builtin-core-fallback',
    sqliteIndexVerified,
    statusByDataset,
    missingDatasets,
    notChecked,
    provenance,
    counts: {
      kev: kevByCve.size,
      epss: epssByCve.size,
      osvIds: osvById.size,
      osvPackages: osvByPackage.size,
      cweCapec: cweToCapec.size,
    },
    kevByCve,
    epssByCve,
    osvById,
    osvByPackage,
    cweToCapec,
    lookupCve,
    lookupAdvisory,
    lookupCapecForCwes,
  };
}

// ---------------------------------------------------------------------------
// Public API: queryDatasetSummary (strictly <= 8192 UTF-8 bytes)
// ---------------------------------------------------------------------------

function enforceSummaryByteBudget(payload, maxBytes = MAX_SUMMARY_BYTES) {
  const cap = Math.max(512, Math.min(Number(maxBytes) || MAX_SUMMARY_BYTES, MAX_SUMMARY_BYTES));
  const out = { ...payload };
  const byteLen = (obj) => Buffer.byteLength(JSON.stringify(obj), 'utf8');

  if (byteLen(out) <= cap) {
    return out;
  }

  out.truncated = true;

  const shrinkList = (key, onUpdate = null) => {
    if (!Array.isArray(out[key]) || out[key].length === 0 || byteLen(out) <= cap) return;
    const orig = out[key];
    let lo = 0;
    let hi = orig.length;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      out[key] = orig.slice(0, mid);
      if (onUpdate) onUpdate(mid);
      if (byteLen(out) <= cap) lo = mid;
      else hi = mid - 1;
    }
    let best = lo;
    out[key] = orig.slice(0, best);
    if (onUpdate) onUpdate(best);
    while (best > 0 && byteLen(out) > cap) {
      best -= 1;
      out[key] = orig.slice(0, best);
      if (onUpdate) onUpdate(best);
    }
  };

  shrinkList('results', (n) => { out.includedCount = n; });
  shrinkList('notChecked');

  if (isPlainObject(out.datasets) && byteLen(out) > cap) {
    const slim = {};
    for (const [k, v] of Object.entries(out.datasets)) {
      slim[k] = { status: v.status, version: v.version || null };
    }
    out.datasets = slim;
  }

  if (byteLen(out) > cap) {
    // Minimal guaranteed <= cap fallback
    return {
      ok: Boolean(out.ok),
      offlineOnly: true,
      enclave: Boolean(out.enclave),
      mode: out.mode || 'summary',
      truncated: true,
      includedCount: 0,
      totalMatches: Number(out.totalMatches) || 0,
      results: [],
    };
  }

  return out;
}

function queryDatasetSummary({
  dataset = null,
  cve = null,
  cwe = null,
  advisory = null,
  pkg = null,
  limit = 10,
  env = process.env,
  enclave = undefined,
  maxBytes = MAX_SUMMARY_BYTES,
} = {}) {
  const safeLimit = Math.max(1, Math.min(Number.isFinite(Number(limit)) ? Math.floor(Number(limit)) : 10, 50));
  const enclaveFlag = isEnclaveMode(env, { enclave });
  const targetDataset = dataset ? String(dataset).trim().toLowerCase() : null;

  if (targetDataset && targetDataset !== 'all' && !DATASET_CATALOG[targetDataset]) {
    return enforceSummaryByteBudget({
      ok: false,
      offlineOnly: true,
      enclave: enclaveFlag,
      mode: 'error',
      errorCode: 'DATASET_UNKNOWN_ID',
      error: `Unsupported dataset "${cleanStr(targetDataset, 48)}". Supported: ${SUPPORTED_DATASETS.join(', ')}`,
      results: [],
    }, maxBytes);
  }

  // Status-only overview when no filter or dataset=all is requested
  if ((!targetDataset || targetDataset === 'all') && !cve && !cwe && !advisory && !pkg) {
    const status = inspectDatasets(env, { enclave: enclaveFlag });
    return enforceSummaryByteBudget({
      ok: status.ok,
      offlineOnly: true,
      enclave: status.enclave,
      mode: 'status',
      installed: status.installed,
      missing: status.missing,
      tampered: status.tampered,
      datasets: status.datasets,
      notChecked: status.notChecked,
      truncated: false,
    }, maxBytes);
  }

  // Mirror dataset summary query
  if (targetDataset === 'semgrep-rules' || targetDataset === 'nuclei-templates') {
    const mirror = resolvePinnedMirror(targetDataset, env, { enclave: enclaveFlag });
    const files = mirror.files.slice(0, safeLimit).map((f) => ({
      relPath: cleanStr(f.relPath, 120),
      sha256: f.sha256.slice(0, 16),
      bytes: f.bytes,
    }));
    return enforceSummaryByteBudget({
      ok: true,
      offlineOnly: true,
      enclave: enclaveFlag,
      mode: 'mirror',
      dataset: targetDataset,
      status: mirror.status,
      available: mirror.available,
      version: mirror.version,
      updatedAt: mirror.updatedAt,
      manifestSha256: mirror.manifestSha256,
      totalMatches: mirror.files.length,
      includedCount: files.length,
      truncated: mirror.files.length > files.length,
      results: files,
      notChecked: mirror.notChecked ? [mirror.notChecked] : [],
    }, maxBytes);
  }

  // Exploit-intel queries load verified local bundles fail-closed
  const intel = loadExploitIntel(env, { enclave: enclaveFlag });

  // Specific CVE lookup
  if (cve) {
    const normCve = normalizeCveId(cve);
    if (!normCve) {
      return enforceSummaryByteBudget({
        ok: false,
        offlineOnly: true,
        enclave: enclaveFlag,
        mode: 'cve',
        errorCode: 'INVALID_CVE_ID',
        error: `Invalid CVE identifier: ${cleanStr(cve, 40)}`,
        results: [],
      }, maxBytes);
    }
    const hit = intel.lookupCve(normCve);
    const linkedCwes = [
      ...(hit && hit.kevEntry && Array.isArray(hit.kevEntry.cwes) ? hit.kevEntry.cwes : []),
      ...(hit && hit.osv && Array.isArray(hit.osv.cwes) ? hit.osv.cwes : []),
    ];
    const capec = intel.lookupCapecForCwes(linkedCwes);
    const results = hit
      ? [{
        cve: hit.cve,
        kev: hit.kev,
        kevDueDate: hit.kevDueDate || null,
        ransomware: hit.kevEntry ? hit.kevEntry.ransomware : null,
        epss: hit.epss,
        percentile: hit.percentile,
        osv: hit.osv ? {
          id: hit.osv.id,
          aliases: hit.osv.aliases.slice(0, 6),
          severity: hit.osv.severity || null,
          cvssScore: hit.osv.cvssScore,
          packages: hit.osv.packages.slice(0, 6),
          fixedIn: hit.osv.fixedIn.slice(0, 4),
          summary: hit.osv.summary,
        } : null,
        capec: capec.slice(0, 8),
      }]
      : [];

    return enforceSummaryByteBudget({
      ok: true,
      offlineOnly: true,
      enclave: enclaveFlag,
      mode: 'cve',
      query: { cve: normCve },
      statusByDataset: intel.statusByDataset,
      totalMatches: results.length,
      includedCount: results.length,
      truncated: false,
      results,
      notChecked: intel.notChecked,
    }, maxBytes);
  }

  // Specific CWE -> CAPEC lookup
  if (cwe) {
    const normCwe = normalizeCweId(cwe);
    if (!normCwe) {
      return enforceSummaryByteBudget({
        ok: false,
        offlineOnly: true,
        enclave: enclaveFlag,
        mode: 'cwe',
        errorCode: 'INVALID_CWE_ID',
        error: `Invalid CWE identifier: ${cleanStr(cwe, 40)}`,
        results: [],
      }, maxBytes);
    }
    const capec = intel.lookupCapecForCwes([normCwe]);
    const results = capec.length > 0 ? [{ cwe: normCwe, capec, source: intel.cweCapecSource }] : [];
    return enforceSummaryByteBudget({
      ok: true,
      offlineOnly: true,
      enclave: enclaveFlag,
      mode: 'cwe',
      query: { cwe: normCwe },
      source: intel.cweCapecSource,
      totalMatches: results.length,
      includedCount: results.length,
      truncated: false,
      results,
      notChecked: intel.notChecked,
    }, maxBytes);
  }

  // Specific advisory ID lookup (GHSA / RUSTSEC / OSV / CVE)
  if (advisory) {
    const normAdv = normalizeAdvisoryKey(advisory);
    const hit = normAdv ? intel.lookupAdvisory(normAdv) : null;
    const results = hit ? [hit] : [];
    return enforceSummaryByteBudget({
      ok: true,
      offlineOnly: true,
      enclave: enclaveFlag,
      mode: 'advisory',
      query: { advisory: normAdv || cleanStr(advisory, 48) },
      totalMatches: results.length,
      includedCount: results.length,
      truncated: false,
      results,
      notChecked: intel.notChecked,
    }, maxBytes);
  }

  // Package lookup against OSV/RUSTSEC
  if (pkg) {
    const normPkg = cleanStr(pkg, 120).toLowerCase();
    const matches = intel.osvByPackage.get(normPkg) || [];
    const sliced = matches.slice(0, safeLimit);
    return enforceSummaryByteBudget({
      ok: true,
      offlineOnly: true,
      enclave: enclaveFlag,
      mode: 'package',
      query: { pkg: normPkg },
      totalMatches: matches.length,
      includedCount: sliced.length,
      truncated: matches.length > sliced.length,
      results: sliced,
      notChecked: intel.notChecked,
    }, maxBytes);
  }

  // Dataset-scoped top-K summary
  if (targetDataset === 'cisa-kev-epss') {
    const allCves = new Set([...intel.kevByCve.keys(), ...intel.epssByCve.keys()]);
    const ranked = [...allCves].map((id) => {
      const k = intel.kevByCve.get(id);
      const e = intel.epssByCve.get(id);
      return {
        cve: id,
        kev: Boolean(k),
        kevDueDate: k ? k.dueDate : null,
        epss: e ? e.epss : null,
        percentile: e ? e.percentile : null,
      };
    }).sort((a, b) => {
      if (a.kev !== b.kev) return a.kev ? -1 : 1;
      const eDiff = (b.epss ?? -1) - (a.epss ?? -1);
      if (eDiff !== 0) return eDiff;
      return a.cve < b.cve ? -1 : 1;
    });
    const sliced = ranked.slice(0, safeLimit);
    return enforceSummaryByteBudget({
      ok: true,
      offlineOnly: true,
      enclave: enclaveFlag,
      mode: 'dataset',
      dataset: 'cisa-kev-epss',
      status: intel.statusByDataset['cisa-kev-epss'],
      counts: { kev: intel.counts.kev, epss: intel.counts.epss },
      totalMatches: ranked.length,
      includedCount: sliced.length,
      truncated: ranked.length > sliced.length,
      results: sliced,
      notChecked: intel.notChecked,
    }, maxBytes);
  }

  if (targetDataset === 'osv-rustsec') {
    const uniqueById = new Map();
    for (const rec of intel.osvById.values()) {
      if (!uniqueById.has(rec.id)) uniqueById.set(rec.id, rec);
    }
    const sorted = [...uniqueById.values()].sort((a, b) => (a.id < b.id ? -1 : 1));
    const sliced = sorted.slice(0, safeLimit);
    return enforceSummaryByteBudget({
      ok: true,
      offlineOnly: true,
      enclave: enclaveFlag,
      mode: 'dataset',
      dataset: 'osv-rustsec',
      status: intel.statusByDataset['osv-rustsec'],
      counts: { advisories: sorted.length, packages: intel.counts.osvPackages },
      sqliteIndexVerified: intel.sqliteIndexVerified,
      totalMatches: sorted.length,
      includedCount: sliced.length,
      truncated: sorted.length > sliced.length,
      results: sliced,
      notChecked: intel.notChecked,
    }, maxBytes);
  }

  // mitre-cwe-capec
  const entries = [...intel.cweToCapec.entries()]
    .sort((a, b) => (a[0] < b[0] ? -1 : 1))
    .map(([k, v]) => ({ cwe: k, capec: v }));
  const sliced = entries.slice(0, safeLimit);
  return enforceSummaryByteBudget({
    ok: true,
    offlineOnly: true,
    enclave: enclaveFlag,
    mode: 'dataset',
    dataset: 'mitre-cwe-capec',
    status: intel.statusByDataset['mitre-cwe-capec'],
    source: intel.cweCapecSource,
    totalMatches: entries.length,
    includedCount: sliced.length,
    truncated: entries.length > sliced.length,
    results: sliced,
    notChecked: intel.notChecked,
  }, maxBytes);
}

module.exports = {
  DATASET_CATALOG,
  SUPPORTED_DATASETS,
  BUILTIN_CWE_CAPEC_CORE,
  MAX_DATASET_FILE_BYTES,
  MAX_POINTER_BYTES,
  MAX_SUMMARY_BYTES,
  isEnclaveMode,
  resolveDatasetsRoot,
  inspectDatasets,
  loadExploitIntel,
  resolvePinnedMirror,
  queryDatasetSummary,
};
