'use strict';
// Tamper-Evident SHA-256 Audit Artifact Manifest Emitter & Verifier (engine/emit/manifest.js).
// Computes deterministic SHA-256 digests using O_NOFOLLOW bounded regular-file reads (lib/fs-safe.js),
// records verified dataset/mirror provenance, validates strict RT-GATE-01 censorship, and fails closed
// on any tampered, missing, non-regular, out-of-root, or symlinked artifact.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  isPlainObject,
  readJsonObjectBounded,
  resolveContainedPath,
} = require('../../lib/fs-safe');
const {
  canonicalJsonStringify,
  checkCrewStoreJson,
  findSensitiveMatch,
  normalizeRepoRelPath,
  redactEvidence,
  sanitizeText,
} = require('../../lib/censor');

const MANIFEST_FILENAME = 'audit-manifest.json';
const MANIFEST_KIND = 'tinfoil-audit-manifest';
const MAX_ARTIFACT_BYTES = 32 * 1024 * 1024; // 32 MiB per artifact
const MAX_MANIFEST_BYTES = 1024 * 1024;      // 1 MiB for audit-manifest.json
const MAX_VERIFY_REPORT_BYTES = 8192;        // 8 KiB hard context budget
const HASH_CHUNK_BYTES = 65536;

const SHA40_RE = /^[0-9a-f]{40}$/i;
const SHA256_RE = /^[0-9a-f]{64}$/i;
const DATASET_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;

function compareAscii(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function sanitizeSha40(raw) {
  const s = String(raw || '').trim();
  return SHA40_RE.test(s) ? s.toLowerCase() : '0'.repeat(40);
}

function sanitizeSha256(raw) {
  const s = String(raw || '').trim();
  return SHA256_RE.test(s) ? s.toLowerCase() : '';
}

function timingSafeSha256Equal(actualHex, expectedHex) {
  const a = sanitizeSha256(actualHex);
  const b = sanitizeSha256(expectedHex);
  if (!a || !b) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

function sanitizeDisplayRel(raw, fallback = 'unknown') {
  const norm = normalizeRepoRelPath(raw);
  if (norm && !findSensitiveMatch(norm)) return norm;
  const cleaned = sanitizeText(redactEvidence(String(raw || '')).text, 96)
    .replace(/(?:[A-Za-z]:\\|\/)(?:[^\s:'"`<>|/\\]+[/\\])+[^\s:'"`<>|]*/g, '<redacted-path>');
  if (cleaned && !findSensitiveMatch(cleaned)) return cleaned;
  return fallback;
}

function isSymlinkError(err) {
  if (!err) return false;
  if (err.code === 'ELOOP') return true;
  return /symlink/i.test(String(err.message || ''));
}

function isOutOfRootError(err) {
  if (!err) return false;
  return /out-of-root|escapes/i.test(String(err.message || ''));
}

// Streams a regular file with O_NOFOLLOW + fstat verification into SHA-256 without UTF-8 corruption.
function hashRegularFileBounded(filePath, maxBytes = MAX_ARTIFACT_BYTES, label = 'artifact', stopDir = null) {
  if (typeof maxBytes !== 'number' || !Number.isInteger(maxBytes) || maxBytes < 0) {
    throw new Error(`Invalid maxBytes for ${label}: expected non-negative integer`);
  }

  const resolved = assertNoAncestorSymlinks(filePath, label, stopDir);
  const lst = fs.lstatSync(resolved);
  if (lst.isSymbolicLink()) {
    const err = new Error(`Refusing symlink at ${label}`);
    err.code = 'ELOOP';
    throw err;
  }
  if (!lst.isFile()) {
    const err = new Error(`Refusing non-regular file at ${label}`);
    err.code = 'ENOTFILE';
    throw err;
  }
  if (lst.size > maxBytes) {
    const err = new Error(`${label} exceeds max size of ${maxBytes} bytes (${lst.size} bytes)`);
    err.code = 'EFBIG';
    throw err;
  }

  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(resolved, flags);
  } catch (err) {
    if (err && err.code === 'ELOOP') {
      const symErr = new Error(`Refusing symlink at ${label}`);
      symErr.code = 'ELOOP';
      throw symErr;
    }
    throw err;
  }

  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) {
      const err = new Error(`Refusing non-regular file at ${label}`);
      err.code = 'ENOTFILE';
      throw err;
    }
    if (fst.size > maxBytes) {
      const err = new Error(`${label} exceeds max size of ${maxBytes} bytes (${fst.size} bytes)`);
      err.code = 'EFBIG';
      throw err;
    }

    const hash = crypto.createHash('sha256');
    const chunkSize = Math.min(Math.max(maxBytes + 1, 1), HASH_CHUNK_BYTES);
    const buf = Buffer.allocUnsafe(chunkSize);
    let total = 0;

    while (true) {
      const toRead = Math.min(buf.length, (maxBytes - total) + 1);
      const bytesRead = fs.readSync(fd, buf, 0, toRead, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        const err = new Error(`${label} exceeds max size of ${maxBytes} bytes`);
        err.code = 'EFBIG';
        throw err;
      }
      hash.update(buf.subarray(0, bytesRead));
    }

    return {
      sha256: hash.digest('hex'),
      bytes: total,
    };
  } finally {
    fs.closeSync(fd);
  }
}

function normalizeDatasetProvenance(rawProvenance) {
  if (!rawProvenance || typeof rawProvenance !== 'object') return {};
  const source = isPlainObject(rawProvenance.provenance)
    ? rawProvenance.provenance
    : rawProvenance;
  if (!isPlainObject(source)) return {};

  const out = {};
  const ids = Object.keys(source).sort(compareAscii);

  for (const rawId of ids) {
    const id = sanitizeText(rawId, 64);
    if (!id || !DATASET_ID_RE.test(id) || findSensitiveMatch(id)) continue;
    const entry = source[rawId];

    if (typeof entry === 'string') {
      const digest = sanitizeSha256(entry);
      if (digest) {
        out[id] = {
          version: 'unversioned',
          manifestSha256: digest,
          files: [],
        };
      }
      continue;
    }

    if (!isPlainObject(entry)) continue;

    const rawVer = sanitizeText(redactEvidence(entry.version || 'unversioned').text, 64);
    const version = (rawVer && !findSensitiveMatch(rawVer)) ? rawVer : 'unversioned';
    const manifestSha256 = sanitizeSha256(entry.manifestSha256 || entry.sha256 || '') || null;

    const files = [];
    if (Array.isArray(entry.files)) {
      const seenFiles = new Set();
      for (const f of entry.files) {
        if (!isPlainObject(f)) continue;
        const relPath = normalizeRepoRelPath(f.relPath || f.path || '');
        const sha256 = sanitizeSha256(f.sha256 || '');
        if (!relPath || !sha256 || findSensitiveMatch(relPath) || seenFiles.has(relPath)) continue;
        seenFiles.add(relPath);
        const bytes = Number.isInteger(Number(f.bytes)) && Number(f.bytes) >= 0 ? Number(f.bytes) : 0;
        files.push({ relPath, sha256, bytes });
      }
      files.sort((a, b) => compareAscii(a.relPath, b.relPath));
    }

    if (manifestSha256 || files.length > 0) {
      out[id] = {
        version,
        manifestSha256,
        files,
      };
    }
  }

  return out;
}

function computeManifestSha256(manifestBody) {
  const copy = { ...manifestBody };
  delete copy.manifestSha256;
  return crypto.createHash('sha256').update(canonicalJsonStringify(copy), 'utf8').digest('hex');
}

function buildAuditManifest({
  repoRoot = process.cwd(),
  outDirRel = 'security-audit',
  artifactRelPaths = [],
  gitStamp = {},
  datasetProvenance = null,
  attestationSha256 = null,
} = {}) {
  const outInfo = resolveContainedPath(repoRoot, outDirRel || 'security-audit', 'audit output directory');
  const safeOutDirRel = outInfo.relPosix || 'security-audit';
  const manifestRelPath = normalizeRepoRelPath(`${safeOutDirRel}/${MANIFEST_FILENAME}`) || MANIFEST_FILENAME;

  let normAttestationSha256 = null;
  if (attestationSha256 !== null && attestationSha256 !== undefined && String(attestationSha256).trim() !== '') {
    const valid = sanitizeSha256(attestationSha256);
    if (!valid) {
      throw new Error('Invalid attestationSha256: expected 64-character hex SHA-256 digest');
    }
    normAttestationSha256 = valid;
  }

  if (!Array.isArray(artifactRelPaths)) {
    throw new Error('Invalid artifactRelPaths: expected an array of repo-relative paths');
  }

  const dedupedTargets = new Map();
  for (const rawRel of artifactRelPaths) {
    if (typeof rawRel !== 'string' || !rawRel.trim()) continue;
    const target = resolveContainedPath(repoRoot, rawRel, `audit artifact ${rawRel}`);
    const relPosix = normalizeRepoRelPath(target.relPosix);
    if (!relPosix) {
      throw new Error(`Invalid audit artifact relative path: ${sanitizeDisplayRel(rawRel)}`);
    }
    if (relPosix === manifestRelPath) continue; // never self-hash audit-manifest.json
    if (!dedupedTargets.has(relPosix)) {
      dedupedTargets.set(relPosix, target);
    }
  }

  const sortedRelPaths = [...dedupedTargets.keys()].sort(compareAscii);
  const artifacts = [];

  for (const relPath of sortedRelPaths) {
    const target = dedupedTargets.get(relPath);
    const digest = hashRegularFileBounded(target.absPath, MAX_ARTIFACT_BYTES, `artifact ${relPath}`, target.root);
    artifacts.push({
      relPath,
      sha256: digest.sha256,
      bytes: digest.bytes,
    });
  }

  const body = {
    schemaVersion: 1,
    kind: MANIFEST_KIND,
    auditCommit: sanitizeSha40(gitStamp && (gitStamp.gitCommit || gitStamp.auditCommit)),
    auditTree: sanitizeSha40(gitStamp && (gitStamp.gitTree || gitStamp.auditTree)),
    auditDirty: Boolean(gitStamp && (gitStamp.gitDirty || gitStamp.auditDirty)),
    outDir: safeOutDirRel,
    attestationSha256: normAttestationSha256,
    datasetProvenance: normalizeDatasetProvenance(datasetProvenance),
    artifacts,
  };

  const manifest = {
    ...body,
    manifestSha256: computeManifestSha256(body),
  };

  const violation = checkCrewStoreJson(manifest);
  if (violation) {
    throw new Error(`Refusing to emit uncensored ${MANIFEST_FILENAME}: ${violation}`);
  }

  return manifest;
}

function byteLengthJson(obj) {
  return Buffer.byteLength(JSON.stringify(obj), 'utf8');
}

function finalizeVerifyReport(baseFields, lists, maxBytes) {
  const cap = Number.isFinite(Number(maxBytes)) && Number(maxBytes) > 0
    ? Math.min(Math.floor(Number(maxBytes)), MAX_VERIFY_REPORT_BYTES)
    : MAX_VERIFY_REPORT_BYTES;

  const totalMismatches = lists.mismatches.length;
  const totalMissing = lists.missing.length;
  const totalSymlinks = lists.symlinkViolations.length;
  const totalIssues = totalMismatches + totalMissing + totalSymlinks;

  let mCount = totalMismatches;
  let missCount = totalMissing;
  let symCount = totalSymlinks;

  const makeDoc = (mc, mic, sc) => {
    const truncatedCount = (totalMismatches - mc) + (totalMissing - mic) + (totalSymlinks - sc);
    return {
      schemaVersion: 1,
      ok: baseFields.ok,
      exitCode: baseFields.ok ? 0 : 2,
      auditCommit: baseFields.auditCommit,
      auditTree: baseFields.auditTree,
      auditDirty: baseFields.auditDirty,
      outDir: baseFields.outDir,
      manifestRelPath: baseFields.manifestRelPath,
      totalArtifacts: baseFields.totalArtifacts,
      verifiedCount: baseFields.verifiedCount,
      mismatches: lists.mismatches.slice(0, mc),
      missing: lists.missing.slice(0, mic),
      symlinkViolations: lists.symlinkViolations.slice(0, sc),
      totalIssues,
      truncatedCount,
      truncated: truncatedCount > 0,
    };
  };

  const shrinkCount = (current, builder) => {
    let lo = 0;
    let hi = current;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      if (byteLengthJson(builder(mid)) <= cap) lo = mid;
      else hi = mid - 1;
    }
    let best = lo;
    while (best > 0 && byteLengthJson(builder(best)) > cap) best -= 1;
    return best;
  };

  let doc = makeDoc(mCount, missCount, symCount);
  if (byteLengthJson(doc) > cap) {
    if (mCount > 0) {
      mCount = shrinkCount(mCount, (m) => makeDoc(m, missCount, symCount));
      doc = makeDoc(mCount, missCount, symCount);
    }
    if (byteLengthJson(doc) > cap && missCount > 0) {
      missCount = shrinkCount(missCount, (mi) => makeDoc(mCount, mi, symCount));
      doc = makeDoc(mCount, missCount, symCount);
    }
    if (byteLengthJson(doc) > cap && symCount > 0) {
      symCount = shrinkCount(symCount, (s) => makeDoc(mCount, missCount, s));
      doc = makeDoc(mCount, missCount, symCount);
    }
  }

  const finalBytes = byteLengthJson(doc);
  if (finalBytes > cap) {
    throw new Error(`Manifest verification report (${finalBytes}B) exceeds maxBytes cap (${cap}B)`);
  }

  const violation = checkCrewStoreJson(doc);
  if (violation) {
    throw new Error(`Refusing to emit uncensored verification report: ${violation}`);
  }

  return doc;
}

function verifyAuditManifest({
  repoRoot = process.cwd(),
  outDir = 'security-audit',
  maxBytes = MAX_VERIFY_REPORT_BYTES,
} = {}) {
  const safeOutDisplay = sanitizeDisplayRel(outDir, 'security-audit');
  const manifestRelDisplay = sanitizeDisplayRel(`${safeOutDisplay}/${MANIFEST_FILENAME}`, MANIFEST_FILENAME);

  const mismatches = [];
  const missing = [];
  const symlinkViolations = [];

  const baseFields = {
    ok: false,
    auditCommit: '0'.repeat(40),
    auditTree: '0'.repeat(40),
    auditDirty: false,
    outDir: safeOutDisplay,
    manifestRelPath: manifestRelDisplay,
    totalArtifacts: 0,
    verifiedCount: 0,
  };

  // 1. Validate repoRoot + outDir containment & ancestor symlinks
  let outInfo;
  try {
    outInfo = resolveContainedPath(repoRoot, outDir || 'security-audit', 'audit output directory');
    baseFields.outDir = sanitizeDisplayRel(outInfo.relPosix || 'security-audit', 'security-audit');
    baseFields.manifestRelPath = sanitizeDisplayRel(`${baseFields.outDir}/${MANIFEST_FILENAME}`, MANIFEST_FILENAME);
  } catch (err) {
    if (isSymlinkError(err)) {
      symlinkViolations.push(baseFields.outDir);
    } else {
      mismatches.push({
        relPath: baseFields.outDir,
        reason: isOutOfRootError(err) ? 'out-of-root' : 'invalid-out-dir',
      });
    }
    return finalizeVerifyReport(baseFields, { mismatches, missing, symlinkViolations }, maxBytes);
  }

  // 2. Locate and verify audit-manifest.json itself (no symlinks, bounded JSON, RT-GATE-01)
  let manifestTarget;
  try {
    manifestTarget = resolveContainedPath(repoRoot, path.join(outInfo.relPosix || 'security-audit', MANIFEST_FILENAME), MANIFEST_FILENAME);
  } catch (err) {
    if (isSymlinkError(err)) {
      symlinkViolations.push(baseFields.manifestRelPath);
    } else {
      mismatches.push({
        relPath: baseFields.manifestRelPath,
        reason: isOutOfRootError(err) ? 'out-of-root' : 'invalid-manifest-path',
      });
    }
    return finalizeVerifyReport(baseFields, { mismatches, missing, symlinkViolations }, maxBytes);
  }

  let manifestStat;
  try {
    manifestStat = assertNotSymlinkIfExists(manifestTarget.absPath, MANIFEST_FILENAME);
  } catch (err) {
    if (isSymlinkError(err)) {
      symlinkViolations.push(baseFields.manifestRelPath);
    } else {
      mismatches.push({ relPath: baseFields.manifestRelPath, reason: 'stat-error' });
    }
    return finalizeVerifyReport(baseFields, { mismatches, missing, symlinkViolations }, maxBytes);
  }

  if (!manifestStat) {
    missing.push(baseFields.manifestRelPath);
    return finalizeVerifyReport(baseFields, { mismatches, missing, symlinkViolations }, maxBytes);
  }
  if (!manifestStat.isFile()) {
    mismatches.push({ relPath: baseFields.manifestRelPath, reason: 'non-regular-file' });
    return finalizeVerifyReport(baseFields, { mismatches, missing, symlinkViolations }, maxBytes);
  }

  let manifest;
  try {
    manifest = readJsonObjectBounded(manifestTarget.absPath, MAX_MANIFEST_BYTES, MANIFEST_FILENAME, manifestTarget.root, 32);
  } catch (err) {
    if (isSymlinkError(err)) {
      symlinkViolations.push(baseFields.manifestRelPath);
    } else if (err && err.code === 'ENOENT') {
      missing.push(baseFields.manifestRelPath);
    } else {
      mismatches.push({ relPath: baseFields.manifestRelPath, reason: 'invalid-manifest-json' });
    }
    return finalizeVerifyReport(baseFields, { mismatches, missing, symlinkViolations }, maxBytes);
  }

  baseFields.auditCommit = sanitizeSha40(manifest.auditCommit);
  baseFields.auditTree = sanitizeSha40(manifest.auditTree);
  baseFields.auditDirty = Boolean(manifest.auditDirty);

  // 3. Validate manifest schema, censorship, and self-digest
  const censorViolation = checkCrewStoreJson(manifest);
  if (censorViolation) {
    mismatches.push({ relPath: baseFields.manifestRelPath, reason: 'censorship-violation' });
    return finalizeVerifyReport(baseFields, { mismatches, missing, symlinkViolations }, maxBytes);
  }

  if (manifest.schemaVersion !== 1 || manifest.kind !== MANIFEST_KIND || !Array.isArray(manifest.artifacts)) {
    mismatches.push({ relPath: baseFields.manifestRelPath, reason: 'invalid-manifest-schema' });
    return finalizeVerifyReport(baseFields, { mismatches, missing, symlinkViolations }, maxBytes);
  }

  const declaredOutDir = typeof manifest.outDir === 'string' ? normalizeRepoRelPath(manifest.outDir) : null;
  const expectedOutDir = normalizeRepoRelPath(outInfo.relPosix || 'security-audit') || 'security-audit';
  if (!declaredOutDir || declaredOutDir !== expectedOutDir) {
    mismatches.push({ relPath: baseFields.manifestRelPath, reason: 'manifest-outdir-mismatch' });
  }

  const declaredManifestSha = sanitizeSha256(manifest.manifestSha256);
  const computedManifestSha = computeManifestSha256(manifest);
  if (!declaredManifestSha || !timingSafeSha256Equal(computedManifestSha, declaredManifestSha)) {
    mismatches.push({
      relPath: baseFields.manifestRelPath,
      reason: 'manifest-digest-mismatch',
      expectedSha256: declaredManifestSha || null,
      actualSha256: computedManifestSha,
    });
  }

  // 4. Verify every listed artifact with O_NOFOLLOW bounded SHA-256 + timing-safe comparison
  baseFields.totalArtifacts = manifest.artifacts.length;
  const seenRelPaths = new Set();

  for (let i = 0; i < manifest.artifacts.length; i += 1) {
    const entry = manifest.artifacts[i];
    if (!isPlainObject(entry)) {
      mismatches.push({ relPath: `entry[${i}]`, reason: 'invalid-artifact-entry' });
      continue;
    }

    const rawRel = typeof entry.relPath === 'string' ? entry.relPath : '';
    const normRel = normalizeRepoRelPath(rawRel);
    const displayRel = sanitizeDisplayRel(rawRel, `entry[${i}]`);
    const expectedSha = sanitizeSha256(entry.sha256);

    if (!normRel || !expectedSha) {
      mismatches.push({ relPath: displayRel, reason: 'invalid-artifact-entry' });
      continue;
    }
    if (seenRelPaths.has(normRel)) {
      mismatches.push({ relPath: displayRel, reason: 'duplicate-artifact' });
      continue;
    }
    seenRelPaths.add(normRel);

    let target;
    try {
      target = resolveContainedPath(repoRoot, normRel, `artifact ${normRel}`);
    } catch (err) {
      if (isSymlinkError(err)) {
        symlinkViolations.push(displayRel);
      } else {
        mismatches.push({
          relPath: displayRel,
          reason: isOutOfRootError(err) ? 'out-of-root' : 'invalid-artifact-path',
        });
      }
      continue;
    }

    let digest;
    try {
      digest = hashRegularFileBounded(target.absPath, MAX_ARTIFACT_BYTES, `artifact ${normRel}`, target.root);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        missing.push(displayRel);
      } else if (isSymlinkError(err)) {
        symlinkViolations.push(displayRel);
      } else if (err && err.code === 'ENOTFILE') {
        mismatches.push({ relPath: displayRel, reason: 'non-regular-file' });
      } else if (err && err.code === 'EFBIG') {
        mismatches.push({ relPath: displayRel, reason: 'size-limit-exceeded' });
      } else {
        mismatches.push({ relPath: displayRel, reason: 'read-error' });
      }
      continue;
    }

    if (!timingSafeSha256Equal(digest.sha256, expectedSha)) {
      mismatches.push({
        relPath: displayRel,
        reason: 'digest-mismatch',
        expectedSha256: expectedSha,
        actualSha256: digest.sha256,
      });
      continue;
    }

    if (entry.bytes !== undefined && (!Number.isInteger(entry.bytes) || entry.bytes !== digest.bytes)) {
      mismatches.push({
        relPath: displayRel,
        reason: 'size-mismatch',
        expectedBytes: Number.isInteger(entry.bytes) ? entry.bytes : null,
        actualBytes: digest.bytes,
      });
      continue;
    }

    baseFields.verifiedCount += 1;
  }

  baseFields.ok = (
    mismatches.length === 0 &&
    missing.length === 0 &&
    symlinkViolations.length === 0 &&
    baseFields.verifiedCount === baseFields.totalArtifacts
  );

  return finalizeVerifyReport(baseFields, { mismatches, missing, symlinkViolations }, maxBytes);
}

module.exports = {
  MANIFEST_FILENAME,
  MANIFEST_KIND,
  MAX_ARTIFACT_BYTES,
  MAX_MANIFEST_BYTES,
  MAX_VERIFY_REPORT_BYTES,
  hashRegularFileBounded,
  computeManifestSha256,
  buildAuditManifest,
  verifyAuditManifest,
};
