'use strict';
// Thin Adapter: Schemathesis JSON & JUnit XML (OpenAPI / GraphQL fuzzing).

const {
  MAX_FINDINGS,
  assertSafeXml,
  buildCanonicalFinding,
  extractXmlBlocks,
  extractXmlTagText,
  parseBoundedJson,
} = require('../common');

function ingestSchemathesisText(rawText, options = {}) {
  const trimmed = String(rawText || '').trim();
  const findings = [];

  if (trimmed.startsWith('<')) {
    assertSafeXml(trimmed, 'Schemathesis JUnit XML');
    const cases = extractXmlBlocks(trimmed, 'testcase');
    for (const tc of cases) {
      if (findings.length >= MAX_FINDINGS) break;
      const failBlocks = extractXmlBlocks(tc.inner, 'failure');
      if (failBlocks.length === 0) continue;
      const name = tc.attrs.name || 'Schemathesis failure';
      const msg = failBlocks[0].attrs.message || extractXmlTagText(tc.inner, 'failure') || name;
      const m = name.match(/\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/\S*)/i);
      findings.push(buildCanonicalFinding({
        title: `API fuzz failure: ${name}`,
        cwe: ['CWE-20'],
        severity: /500|server error|unhandled/i.test(msg) ? 'high' : 'medium',
        verification: 'dast-confirmed',
        location: {
          method: m ? m[1] : '',
          route: m ? m[2] : '',
        },
        tools: ['schemathesis'],
        evidence: { summary: msg, rawRef: options.rawRef || '' },
        remediation: { rootFix: 'Validate request payload and schema strictly at API ingress and handle malformed inputs without 5xx.' },
      }));
    }
    return { format: 'schemathesis-junit', tools: ['schemathesis'], findings };
  }

  const doc = parseBoundedJson(trimmed, 'Schemathesis JSON report');
  const checks = Array.isArray(doc.failures) ? doc.failures : (Array.isArray(doc.results) ? doc.results : []);
  for (const item of checks) {
    if (findings.length >= MAX_FINDINGS) break;
    if (!item || typeof item !== 'object') continue;
    if (item.status && String(item.status).toLowerCase() === 'success') continue;
    findings.push(buildCanonicalFinding({
      title: item.title || item.check || `Schemathesis violation on ${item.endpoint || item.path || 'endpoint'}`,
      cwe: item.cwe || ['CWE-20'],
      severity: Number(item.status_code) >= 500 ? 'high' : 'medium',
      verification: 'dast-confirmed',
      location: {
        route: item.endpoint || item.path || '',
        method: item.method || '',
        param: item.parameter || '',
      },
      tools: ['schemathesis'],
      evidence: { summary: item.message || item.check || 'Schema/security check violated', rawRef: options.rawRef || '' },
      remediation: { rootFix: 'Enforce strict schema validation and authorization checks on this API operation.' },
    }));
  }

  return { format: 'schemathesis-json', tools: ['schemathesis'], findings };
}

module.exports = { ingestSchemathesisText };
