'use strict';
// Thin Adapter: Dynamic exploit reproducer test receipts (Playwright, Cypress, pytest, Jest, Vitest, Go test).
// Supports JUnit XML (XXE-hardened), Jest/Vitest JSON, pytest-json-report, and generic JSON test receipts.

const {
  MAX_FINDINGS,
  assertBoundedText,
  assertSafeXml,
  buildCanonicalFinding,
  extractXmlBlocks,
  extractXmlTagText,
  parseBoundedJson,
} = require('../common');

const PASS_STATUSES = new Set(['passed', 'pass', 'fixed']);
const SKIP_STATUSES = new Set(['skipped', 'skip', 'pending', 'todo', 'disabled', 'xfailed', 'xpassed']);
const FINDING_ID_RE = /(?:^|[^A-Za-z0-9])(TF-[A-Z0-9]+(?:-[A-Z0-9]+)*)(?=$|[^A-Za-z0-9-])/;

function extractFindingId(text) {
  const m = String(text || '').match(FINDING_ID_RE);
  return m ? m[1] : undefined;
}

function ingestTestReceiptText(rawText, options = {}) {
  assertBoundedText(rawText, 'test receipt');
  const trimmed = rawText.trim();
  const toolName = String(options.toolName || 'test-reproducer').toLowerCase();
  const findings = [];
  const verifiedFixedIds = [];
  let executedTests = 0;

  if (trimmed.startsWith('<')) {
    assertSafeXml(trimmed, 'JUnit XML test receipt');
    const cases = extractXmlBlocks(trimmed, 'testcase');
    for (const tc of cases) {
      if (findings.length >= MAX_FINDINGS) break;
      const name = tc.attrs.name || 'security-reproducer';
      const findingId = extractFindingId(name);
      const cweMatches = name.match(/CWE-\d+/gi) || [];
      const failures = extractXmlBlocks(tc.inner, 'failure');
      const errors = extractXmlBlocks(tc.inner, 'error');
      const skipped = extractXmlBlocks(tc.inner, 'skipped');
      const failed = failures.length > 0 || errors.length > 0;
      const file = tc.attrs.file || '';

      if (skipped.length > 0 && !failed) {
        continue;
      }

      executedTests += 1;

      if (!failed) {
        if (findingId) verifiedFixedIds.push(findingId);
        continue;
      }

      const msg = (failures[0] && failures[0].attrs.message) ||
        (errors[0] && errors[0].attrs.message) ||
        extractXmlTagText(tc.inner, 'failure') ||
        extractXmlTagText(tc.inner, 'error') ||
        name;

      findings.push(buildCanonicalFinding({
        id: findingId,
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
    return { format: 'junit-xml', tools: [toolName], findings, verifiedFixedIds, executedTests };
  }

  const doc = parseBoundedJson(trimmed, 'JSON test receipt');
  if (!doc || typeof doc !== 'object') {
    throw new Error('Invalid JSON test receipt: expected JSON object');
  }

  // Jest / Vitest JSON output: { testResults: [ { name, assertionResults: [ { fullName, title, status, failureMessages } ] } ] }
  if (Array.isArray(doc.testResults)) {
    const runnerName = String(options.toolName || 'jest').toLowerCase();
    for (const suite of doc.testResults) {
      if (findings.length >= MAX_FINDINGS) break;
      if (!suite || typeof suite !== 'object') continue;
      const suiteFile = suite.name || '';
      const assertions = Array.isArray(suite.assertionResults) ? suite.assertionResults : [];
      for (const a of assertions) {
        if (findings.length >= MAX_FINDINGS) break;
        if (!a || typeof a !== 'object') continue;
        const status = String(a.status || '').toLowerCase();
        const name = a.fullName || a.title || 'security-reproducer';
        const findingId = extractFindingId(name);
        if (SKIP_STATUSES.has(status)) continue;
        executedTests += 1;
        if (PASS_STATUSES.has(status)) {
          if (findingId) verifiedFixedIds.push(findingId);
          continue;
        }
        const cweMatches = name.match(/CWE-\d+/gi) || [];
        const failureText = Array.isArray(a.failureMessages) && a.failureMessages.length > 0
          ? a.failureMessages.join(' | ')
          : 'Security test assertion failed';
        findings.push(buildCanonicalFinding({
          id: findingId,
          title: `Exploit reproducer failed: ${name}`,
          cwe: cweMatches,
          severity: 'high',
          status: 'open',
          verification: 'test-confirmed',
          location: {
            file: suiteFile,
            line: (a.location && a.location.line) || 0,
          },
          tools: [runnerName],
          evidence: { summary: failureText, rawRef: options.rawRef || '' },
        }));
      }
    }
    return { format: 'jest-json', tools: [runnerName], findings, verifiedFixedIds, executedTests };
  }

  // pytest-json-report & generic JSON test receipts: { tests: [...] } or { results: [...] }
  const results = Array.isArray(doc.tests) ? doc.tests : (Array.isArray(doc.results) ? doc.results : []);
  for (const t of results) {
    if (findings.length >= MAX_FINDINGS) break;
    if (!t || typeof t !== 'object') continue;
    const status = String(t.status || t.outcome || '').toLowerCase();
    const label = t.name || t.nodeid || t.title || '';
    const findingId = t.findingId || extractFindingId(label);
    if (SKIP_STATUSES.has(status)) continue;
    executedTests += 1;
    if (PASS_STATUSES.has(status)) {
      if (findingId) verifiedFixedIds.push(findingId);
      continue;
    }
    const cweList = Array.isArray(t.cwe) && t.cwe.length > 0
      ? t.cwe
      : (t.cwe ? [t.cwe] : (String(label).match(/CWE-\d+/gi) || []));
    const derivedFile = t.file || (typeof t.nodeid === 'string' && t.nodeid.includes('::') ? t.nodeid.split('::')[0] : '');
    const longrepr = (t.call && t.call.longrepr) || (t.setup && t.setup.longrepr) || '';
    const runner = t.runner || (t.nodeid ? 'pytest' : toolName);
    findings.push(buildCanonicalFinding({
      id: findingId,
      title: t.title || t.name || t.nodeid || 'Dynamic security reproducer failed',
      cwe: cweList,
      severity: t.severity || 'high',
      status: 'open',
      verification: 'test-confirmed',
      location: { file: derivedFile, line: t.line || t.lineno || 0, route: t.route || '' },
      tools: [runner],
      evidence: { summary: t.error || t.message || longrepr || 'Security test assertion failed', rawRef: options.rawRef || '' },
    }));
  }

  return { format: 'test-receipt-json', tools: [toolName], findings, verifiedFixedIds, executedTests };
}

module.exports = { ingestTestReceiptText };
