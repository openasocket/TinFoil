'use strict';
// Thin Adapter: Nuclei JSONL (-jsonl) output.

const { MAX_FINDINGS, buildCanonicalFinding, parseBoundedJson } = require('../common');

function ingestNucleiJsonlText(rawText, options = {}) {
  const lines = String(rawText || '').split(/\r?\n/);
  const findings = [];

  for (const line of lines) {
    if (findings.length >= MAX_FINDINGS) break;
    const trimmed = line.trim();
    if (!trimmed || !trimmed.startsWith('{')) continue;
    const item = parseBoundedJson(trimmed, 'Nuclei JSONL record');
    const info = (item.info && typeof item.info === 'object') ? item.info : {};
    const cls = (info.classification && typeof info.classification === 'object') ? info.classification : {};
    const cweRaw = cls['cwe-id'] || cls.cwe || [];
    const cvssScore = Number(cls['cvss-score']);

    findings.push(buildCanonicalFinding({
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
        method: item.type === 'http' ? (item.request ? String(item.request).split(' ')[0] : '') : '',
      },
      tools: ['nuclei'],
      evidence: {
        summary: info.description || item['matcher-name'] || item['template-id'] || 'Nuclei template matched',
        rawRef: options.rawRef || '',
      },
      remediation: { rootFix: info.remediation || '' },
    }));
  }

  return { format: 'nuclei-jsonl', tools: ['nuclei'], findings };
}

module.exports = { ingestNucleiJsonlText };
