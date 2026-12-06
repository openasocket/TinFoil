'use strict';
// TruffleHog v3 JSONL / JSON Array Adapter (engine/ingest/adapters/trufflehog.js).
// Normalizes TruffleHog secret findings while strictly redacting Raw/Redacted values.

const {
  MAX_FINDINGS,
  buildCanonicalFinding,
  normalizeIngestFilePath,
  parseBoundedJson,
} = require('../common');
const { sanitizeText } = require('../../../lib/censor');

function extractFileAndLine(item) {
  const data = item && item.SourceMetadata && item.SourceMetadata.Data;
  if (!data || typeof data !== 'object') return { file: null, line: null };
  for (const key of ['Filesystem', 'Git', 'Github', 'Gitlab', 'S3']) {
    const src = data[key];
    if (src && typeof src === 'object') {
      const file = src.file || src.path || src.repository || src.key || null;
      const line = Number.isInteger(src.line) && src.line > 0 ? src.line : null;
      if (file) return { file: String(file), line };
    }
  }
  return { file: null, line: null };
}

function ingestTrufflehogText(rawText, options = {}) {
  const trimmed = String(rawText || '').trim();
  const entries = [];

  if (trimmed.startsWith('[')) {
    const parsed = parseBoundedJson(trimmed, 'TruffleHog JSON');
    if (!Array.isArray(parsed)) {
      throw new Error('Invalid TruffleHog JSON: expected array');
    }
    for (const item of parsed) {
      if (item && typeof item === 'object' && (item.DetectorName || item.DetectorType !== undefined)) {
        entries.push(item);
      }
    }
  } else if (trimmed) {
    const lines = trimmed.split(/\r?\n/);
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || !line.startsWith('{')) continue;
      let parsed;
      try {
        parsed = parseBoundedJson(line, 'TruffleHog JSONL line');
      } catch {
        continue;
      }
      if (!parsed || typeof parsed !== 'object') continue;
      // Skip TruffleHog status/summary log lines (`level`, `msg`, `chunks`)
      if (!parsed.DetectorName && parsed.DetectorType === undefined) continue;
      entries.push(parsed);
    }
  }

  const findings = [];
  for (const item of entries) {
    if (findings.length >= MAX_FINDINGS) break;
    const detector = sanitizeText(item.DetectorName || item.DetectorDescription || 'secret', 120);
    const verified = Boolean(item.Verified);
    const { file: rawFile, line } = extractFileAndLine(item);
    const relFile = normalizeIngestFilePath(rawFile, options.repoRoot || null);
    const severity = verified ? 'critical' : 'high';

    findings.push(buildCanonicalFinding({
      tool: 'trufflehog',
      ruleId: `trufflehog:${detector.toLowerCase().replace(/[^a-z0-9._-]+/g, '-')}`,
      title: `Exposed ${detector} secret (${verified ? 'verified active' : 'unverified candidate'})`,
      severity,
      verification: verified ? 'sast-confirmed' : 'static-only',
      cwe: ['CWE-798'],
      file: relFile,
      repoRoot: options.repoRoot || null,
      line,
      summary: sanitizeText(
        `TruffleHog detector ${detector} matched in ${relFile || 'repository'}${line ? `:${line}` : ''} (secret value redacted).`,
        320
      ),
      rootFix: 'Revoke and rotate the exposed credential immediately, remove it from source/history, and load secrets from a managed secret store.',
    }));
  }

  return {
    format: 'trufflehog-jsonl',
    tools: ['trufflehog'],
    findings,
  };
}

module.exports = { ingestTrufflehogText };
