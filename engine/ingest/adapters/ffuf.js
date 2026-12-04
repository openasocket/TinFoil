'use strict';
// Thin Adapter: ffuf JSON endpoint discovery output.

const { MAX_FINDINGS, buildCanonicalFinding, parseBoundedJson } = require('../common');

const SENSITIVE_ENDPOINT_RE = /\/(?:\.env|\.git|admin|debug|actuator|swagger|graphql|backup|config|internal|metrics|phpinfo)/i;

function ingestFfufJsonText(rawText, options = {}) {
  const doc = parseBoundedJson(rawText, 'ffuf JSON report');
  if (!doc || typeof doc !== 'object') {
    throw new Error('Invalid ffuf JSON report: expected JSON object');
  }
  const results = Array.isArray(doc.results) ? doc.results : [];
  const findings = [];
  const minLength = typeof options.minLength === 'number' ? options.minLength : -1;
  const excludeLengths = Array.isArray(options.excludeLengths) ? new Set(options.excludeLengths.map(Number)) : null;
  const excludeStatuses = Array.isArray(options.excludeStatuses) ? new Set(options.excludeStatuses.map(Number)) : null;

  for (const r of results) {
    if (findings.length >= MAX_FINDINGS) break;
    if (!r || typeof r !== 'object') continue;
    const status = Number(r.status) || 0;
    if (status < 200 || status >= 400) continue;
    if (excludeStatuses && excludeStatuses.has(status)) continue;
    const contentLength = Number(r.length) || 0;
    if (minLength >= 0 && contentLength < minLength) continue;
    if (excludeLengths && excludeLengths.has(contentLength)) continue;

    const url = String(r.url || '');
    const isSensitive = SENSITIVE_ENDPOINT_RE.test(url);
    findings.push(buildCanonicalFinding({
      title: isSensitive ? `Sensitive endpoint exposed (${status})` : `Unlisted endpoint discovered (${status})`,
      cwe: isSensitive ? ['CWE-200', 'CWE-862'] : ['CWE-200'],
      severity: isSensitive ? 'high' : 'low',
      verification: 'dast-confirmed',
      location: { route: url, method: 'GET' },
      tools: ['ffuf'],
      evidence: {
        summary: `HTTP ${status}, content-length ${contentLength}, words ${Number(r.words) || 0}`,
        rawRef: options.rawRef || '',
      },
      remediation: { rootFix: 'Remove or gate administrative/debug/internal endpoints behind server-side authentication and authorization.' },
    }));
  }

  return { format: 'ffuf-json', tools: ['ffuf'], findings };
}

module.exports = { ingestFfufJsonText };
