'use strict';
// Thin Adapter: ffuf JSON endpoint discovery output.

const { MAX_FINDINGS, buildCanonicalFinding, parseBoundedJson } = require('../common');

const SENSITIVE_ENDPOINT_RE = /\/(?:\.env|\.git|admin|debug|actuator|swagger|graphql|backup|config|internal|metrics|phpinfo)/i;

function ingestFfufJsonText(rawText, options = {}) {
  const doc = parseBoundedJson(rawText, 'ffuf JSON report');
  const results = Array.isArray(doc.results) ? doc.results : [];
  const findings = [];

  for (const r of results) {
    if (findings.length >= MAX_FINDINGS) break;
    if (!r || typeof r !== 'object') continue;
    const status = Number(r.status) || 0;
    if (status < 200 || status >= 400) continue;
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
        summary: `HTTP ${status}, content-length ${Number(r.length) || 0}, words ${Number(r.words) || 0}`,
        rawRef: options.rawRef || '',
      },
      remediation: { rootFix: 'Remove or gate administrative/debug/internal endpoints behind server-side authentication and authorization.' },
    }));
  }

  return { format: 'ffuf-json', tools: ['ffuf'], findings };
}

module.exports = { ingestFfufJsonText };
