'use strict';
// Thin Adapter: Dalfox JSON XSS verification output.

const { MAX_FINDINGS, buildCanonicalFinding, parseBoundedJson } = require('../common');

function ingestDalfoxJsonText(rawText, options = {}) {
  const parsed = parseBoundedJson(rawText, 'Dalfox JSON report');
  const items = Array.isArray(parsed) ? parsed : (Array.isArray(parsed.results) ? parsed.results : [parsed]);
  const findings = [];

  for (const item of items) {
    if (findings.length >= MAX_FINDINGS) break;
    if (!item || typeof item !== 'object') continue;
    const type = String(item.type || '').trim().toUpperCase();
    const verified = type === 'V' || String(item.poc_type || '').toLowerCase() === 'verified';
    findings.push(buildCanonicalFinding({
      title: verified ? 'Verified Cross-Site Scripting (XSS)' : 'Reflected Cross-Site Scripting (XSS) candidate',
      cwe: ['CWE-79'],
      severity: verified ? 'high' : 'medium',
      verification: verified ? 'dast-confirmed' : 'unconfirmed',
      location: {
        route: item.data || item.url || '',
        method: item.method || 'GET',
        param: item.param || '',
        sink: 'dom',
      },
      tools: ['dalfox'],
      evidence: {
        summary: `Dalfox ${verified ? 'verified' : 'reflected'} XSS on param ${item.param || '(unknown)'} (${item.inject_type || 'context'})`,
        rawRef: options.rawRef || '',
      },
      remediation: { rootFix: 'Contextually encode untrusted output, avoid innerHTML/unsafe DOM sinks, and enforce a strict Content-Security-Policy.' },
    }));
  }

  return { format: 'dalfox-json', tools: ['dalfox'], findings };
}

module.exports = { ingestDalfoxJsonText };
