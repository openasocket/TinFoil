'use strict';
// Thin Adapter: Dynamic exploit reproducer test receipts (Playwright, Cypress, pytest, Jest, Vitest, Go test).
// Supports JUnit XML (XXE-hardened) and structured JSON test receipts.

const {
  MAX_FINDINGS,
  assertSafeXml,
  buildCanonicalFinding,
  extractXmlBlocks,
  extractXmlTagText,
  parseBoundedJson,
} = require('../common');

function ingestTestReceiptText(rawText, options = {}) {
  const trimmed = String(rawText || '').trim();
  const toolName = String(options.toolName || 'test-reproducer').toLowerCase();
  const findings = [];
  const verifiedFixedIds = [];

  if (trimmed.startsWith('<')) {
    assertSafeXml(trimmed, 'JUnit XML test receipt');
    const cases = extractXmlBlocks(trimmed, 'testcase');
    for (const tc of cases) {
      if (findings.length >= MAX_FINDINGS) break;
      const name = tc.attrs.name || 'security-reproducer';
      const idMatch = name.match(/\b(TF-[A-Z0-9-]+)\b/);
      const cweMatches = name.match(/CWE-\d+/gi) || [];
      const failures = extractXmlBlocks(tc.inner, 'failure');
      const errors = extractXmlBlocks(tc.inner, 'error');
      const failed = failures.length > 0 || errors.length > 0;
      const file = tc.attrs.file || '';

      if (!failed) {
        if (idMatch) verifiedFixedIds.push(idMatch[1]);
        continue;
      }

      const msg = (failures[0] && failures[0].attrs.message) ||
        extractXmlTagText(tc.inner, 'failure') ||
        extractXmlTagText(tc.inner, 'error') ||
        name;

      findings.push(buildCanonicalFinding({
        id: idMatch ? idMatch[1] : undefined,
        title: `Exploit reproducer failed: ${name}`,
        cwe: cweMatches,
        severity: 'high',
        status: 'open',
        verification: 'test-confirmed',
        location: { file },
        tools: [toolName],
        evidence: { summary: msg, rawRef: options.rawRef || '' },
      }));
    }
    return { format: 'junit-xml', tools: [toolName], findings, verifiedFixedIds };
  }

  const doc = parseBoundedJson(trimmed, 'JSON test receipt');
  const results = Array.isArray(doc.tests) ? doc.tests : (Array.isArray(doc.results) ? doc.results : []);
  for (const t of results) {
    if (findings.length >= MAX_FINDINGS) break;
    if (!t || typeof t !== 'object') continue;
    const status = String(t.status || '').toLowerCase();
    const findingId = t.findingId || (String(t.name || '').match(/\b(TF-[A-Z0-9-]+)\b/) || [])[1];
    if (status === 'passed' || status === 'pass' || status === 'fixed') {
      if (findingId) verifiedFixedIds.push(findingId);
      continue;
    }
    findings.push(buildCanonicalFinding({
      id: findingId,
      title: t.title || t.name || 'Dynamic security reproducer failed',
      cwe: t.cwe || [],
      severity: t.severity || 'high',
      status: 'open',
      verification: 'test-confirmed',
      location: { file: t.file || '', line: t.line || 0, route: t.route || '' },
      tools: [t.runner || toolName],
      evidence: { summary: t.error || t.message || 'Security test assertion failed', rawRef: options.rawRef || '' },
    }));
  }

  return { format: 'test-receipt-json', tools: [toolName], findings, verifiedFixedIds };
}

module.exports = { ingestTestReceiptText };
