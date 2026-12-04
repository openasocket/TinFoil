'use strict';
// Thin Adapter: Nuclei JSONL (-jsonl) & JSON array (-json-export) output.

const { MAX_FINDINGS, assertBoundedText, buildCanonicalFinding, parseBoundedJson } = require('../common');

const HTTP_METHOD_RE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)$/i;

function normalizeNucleiItem(item, options) {
  const info = (item.info && typeof item.info === 'object') ? item.info : {};
  const cls = (info.classification && typeof info.classification === 'object') ? info.classification : {};
  const cweRaw = cls['cwe-id'] || cls.cwe || [];
  const rawScore = cls['cvss-score'];
  const hasScore = rawScore !== undefined && rawScore !== null && String(rawScore).trim() !== '';
  const cvssScore = hasScore ? Number(rawScore) : NaN;

  let method = '';
  if (item.type === 'http' && item.request) {
    const token = String(item.request).trim().split(/\s+/)[0] || '';
    if (HTTP_METHOD_RE.test(token)) method = token.toUpperCase();
  }

  return buildCanonicalFinding({
    title: info.name || item['template-id'] || 'Nuclei match',
    cwe: Array.isArray(cweRaw) ? cweRaw : [cweRaw],
    cvss: {
      version: '3.1',
      score: Number.isFinite(cvssScore) ? cvssScore : undefined,
      vector: cls['cvss-metrics'] || '',
    },
    severity: info.severity || 'medium',
    verification: 'dast-confirmed',
    location: {
      route: item['matched-at'] || item.url || item.host || '',
      method,
    },
    tools: ['nuclei'],
    evidence: {
      summary: info.description || item['matcher-name'] || item['template-id'] || 'Nuclei template matched',
      rawRef: options.rawRef || '',
    },
    remediation: { rootFix: info.remediation || '' },
  });
}

function ingestNucleiJsonlText(rawText, options = {}) {
  assertBoundedText(rawText, 'Nuclei output');
  const trimmed = rawText.trim();
  const findings = [];

  if (!trimmed) {
    return { format: 'nuclei-jsonl', tools: ['nuclei'], findings };
  }

  // JSON array export (-json-export)
  if (trimmed.startsWith('[')) {
    const arr = parseBoundedJson(trimmed, 'Nuclei JSON array');
    if (!Array.isArray(arr)) {
      throw new Error('Invalid Nuclei JSON report: expected array');
    }
    for (const item of arr) {
      if (findings.length >= MAX_FINDINGS) break;
      if (!item || typeof item !== 'object') continue;
      findings.push(normalizeNucleiItem(item, options));
    }
    return { format: 'nuclei-json', tools: ['nuclei'], findings };
  }

  // JSONL (-jsonl) with single pretty-printed JSON object fallback
  const lines = trimmed.split(/\r?\n/);
  const nonEmptyLines = lines.map((l) => l.trim()).filter(Boolean);
  if (nonEmptyLines.length > 1 && !nonEmptyLines[0].endsWith('}') && trimmed.startsWith('{')) {
    const single = parseBoundedJson(trimmed, 'Nuclei JSON record');
    if (single && typeof single === 'object' && !Array.isArray(single)) {
      findings.push(normalizeNucleiItem(single, options));
      return { format: 'nuclei-json', tools: ['nuclei'], findings };
    }
  }

  for (const line of lines) {
    if (findings.length >= MAX_FINDINGS) break;
    const t = line.trim();
    if (!t || !t.startsWith('{')) continue;
    const item = parseBoundedJson(t, 'Nuclei JSONL record');
    if (!item || typeof item !== 'object') continue;
    findings.push(normalizeNucleiItem(item, options));
  }

  return { format: 'nuclei-jsonl', tools: ['nuclei'], findings };
}

module.exports = { ingestNucleiJsonlText };
