'use strict';
// Read-Only Crew Peer & VIBES Bridge (hooks/peer-bridge.js).
// Reads .neckbeard.json, .ai-audit/annotations.jsonl, .edgelord.json, .redline.json, .tinfoil.json
// using symlink-safe, bounded (<= 1 MB) regular-file reads inside canonical repo root.
// Never mutates any peer store.

const fs = require('fs');
const path = require('path');
const { isPlainObject, readRegularFileBounded, resolveContainedPath } = require('../lib/fs-safe');
const { normalizeRepoRelPath, sanitizeText } = require('../lib/censor');

const MAX_PEER_BYTES = 1024 * 1024; // 1 MiB

function readBoundedJsonPeer(repoRoot, relFile) {
  try {
    const info = resolveContainedPath(repoRoot, relFile, relFile);
    const raw = readRegularFileBounded(info.absPath, MAX_PEER_BYTES, relFile, info.root);
    const parsed = JSON.parse(raw);
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function readVibesPrismRisks(repoRoot) {
  const riskByFile = new Map();
  try {
    const info = resolveContainedPath(repoRoot, '.ai-audit/annotations.jsonl', '.ai-audit/annotations.jsonl');
    const raw = readRegularFileBounded(info.absPath, MAX_PEER_BYTES, '.ai-audit/annotations.jsonl', info.root);
    for (const line of raw.split('\n')) {
      const t = line.trim();
      if (!t.startsWith('{')) continue;
      try {
        const rec = JSON.parse(t);
        if (!isPlainObject(rec)) continue;
        const score = Number(rec.risk_score ?? rec.riskScore ?? (rec.prism && rec.prism.risk_score));
        const file = normalizeRepoRelPath(rec.file || rec.path || '');
        if (file && Number.isFinite(score) && score >= 0.6) {
          const prev = riskByFile.get(file) || 0;
          if (score > prev) riskByFile.set(file, score);
        }
      } catch { /* skip malformed line */ }
    }
  } catch { /* no .ai-audit */ }
  return riskByFile;
}

function readPeerContext(repoRoot = process.cwd()) {
  const neckbeard = readBoundedJsonPeer(repoRoot, '.neckbeard.json');
  const edgelord = readBoundedJsonPeer(repoRoot, '.edgelord.json');
  const redline = readBoundedJsonPeer(repoRoot, '.redline.json');
  const rainmaker = readBoundedJsonPeer(repoRoot, '.rainmaker.json');
  const tinfoil = readBoundedJsonPeer(repoRoot, '.tinfoil.json');
  const vibesRiskByFile = readVibesPrismRisks(repoRoot);

  let hasDastScope = false;
  try {
    const scopeInfo = resolveContainedPath(repoRoot, '.security-audit/dast-scope.local.json', 'dast-scope.local.json');
    const st = fs.lstatSync(scopeInfo.absPath);
    hasDastScope = !st.isSymbolicLink() && st.isFile();
  } catch {
    hasDastScope = false;
  }

  return {
    neckbeard,
    edgelord,
    redline,
    rainmaker,
    tinfoil,
    vibesRiskByFile,
    hasDastScope,
  };
}

function formatPeerContext(repoRoot = process.cwd()) {
  const peer = readPeerContext(repoRoot);
  const parts = [];

  if (peer.tinfoil && isPlainObject(peer.tinfoil.counts)) {
    const c = peer.tinfoil.counts;
    parts.push(
      `Self(.tinfoil.json): posture=${sanitizeText(peer.tinfoil.posture || 'unknown', 16)} (${Number(c.critical) || 0}C/${Number(c.high) || 0}H, ${Number(c.dastVerified) || 0} DAST-verified)`
    );
  }
  if (peer.neckbeard) {
    const b = peer.neckbeard.boundaries || {};
    const extCount = b.external ? Object.values(b.external).flat().length : 0;
    const intCount = b.internal ? Object.values(b.internal).flat().length : 0;
    parts.push(`NeckBeard(.neckbeard.json): ${extCount} ext / ${intCount} int boundaries${peer.neckbeard.load ? `, load=${sanitizeText(peer.neckbeard.load, 24)}` : ''}`);
  }
  if (peer.edgelord) {
    const open = Number(peer.edgelord.openBreaches ?? peer.edgelord.openFaults ?? (Array.isArray(peer.edgelord.breaches) ? peer.edgelord.breaches.length : 0)) || 0;
    parts.push(`EdgeLord: ${open} open breach(es)`);
  }
  if (peer.vibesRiskByFile.size > 0) {
    parts.push(`VIBES PRISM: ${peer.vibesRiskByFile.size} high-risk file(s) >= 0.60`);
  }
  if (peer.hasDastScope) {
    parts.push('DAST scope: local config present (attestation required for remote)');
  }

  return parts.length > 0 ? `TinFoil Peer Context [read-only] ${parts.join(' | ')}` : '';
}

module.exports = {
  MAX_PEER_BYTES,
  readBoundedJsonPeer,
  readVibesPrismRisks,
  readPeerContext,
  formatPeerContext,
};
