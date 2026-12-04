'use strict';
// Thin Adapter: Schemathesis JSON, NDJSON event stream, & JUnit XML (OpenAPI / GraphQL fuzzing).

const {
  MAX_FINDINGS,
  assertBoundedText,
  assertSafeXml,
  buildCanonicalFinding,
  extractXmlBlocks,
  extractXmlTagText,
  parseBoundedJson,
} = require('../common');

const PASSING_STATUSES = new Set(['success', 'passed', 'pass', 'ok', 'skipped', 'skip']);

function pushSchemathesisItem(item, findings, options) {
  if (findings.length >= MAX_FINDINGS) return;
  if (!item || typeof item !== 'object') return;

  // Handle Schemathesis event-stream wrappers (e.g. AfterExecution with nested result.checks)
  if (item.result && typeof item.result === 'object') {
    const res = item.result;
    const status = String(item.status || res.status || '').toLowerCase();
    if (PASSING_STATUSES.has(status)) return;

    const checks = Array.isArray(res.checks) ? res.checks : [];
    const failedChecks = checks.filter((c) => c && typeof c === 'object' && !PASSING_STATUSES.has(String(c.value || c.status || '').toLowerCase()));
    if (failedChecks.length > 0) {
      for (const chk of failedChecks) {
        if (findings.length >= MAX_FINDINGS) break;
        const statusCode = Number(chk.status_code ?? (chk.response && chk.response.status_code) ?? res.status_code) || 0;
        const msg = chk.message || chk.name || 'Schema/security check violated';
        findings.push(buildCanonicalFinding({
          title: chk.title || chk.name || `Schemathesis violation on ${res.endpoint || res.path || 'endpoint'}`,
          cwe: chk.cwe || ['CWE-20'],
          severity: statusCode >= 500 || /500|server error|unhandled/i.test(msg) ? 'high' : 'medium',
          verification: 'dast-confirmed',
          location: {
            route: res.endpoint || res.path || '',
            method: res.method || '',
            param: chk.parameter || res.parameter || '',
          },
          tools: ['schemathesis'],
          evidence: { summary: msg, rawRef: options.rawRef || '' },
          remediation: { rootFix: 'Enforce strict schema validation and authorization checks on this API operation.' },
        }));
      }
      return;
    }

    if (status === 'failure' || status === 'failed' || status === 'error') {
      const statusCode = Number(res.status_code) || 0;
      const msg = res.message || item.message || 'Schema/security check violated';
      findings.push(buildCanonicalFinding({
        title: res.title || res.check || `Schemathesis violation on ${res.endpoint || res.path || 'endpoint'}`,
        cwe: res.cwe || ['CWE-20'],
        severity: statusCode >= 500 || /500|server error|unhandled/i.test(msg) ? 'high' : 'medium',
        verification: 'dast-confirmed',
        location: {
          route: res.endpoint || res.path || '',
          method: res.method || '',
          param: res.parameter || '',
        },
        tools: ['schemathesis'],
        evidence: { summary: msg, rawRef: options.rawRef || '' },
        remediation: { rootFix: 'Enforce strict schema validation and authorization checks on this API operation.' },
      }));
    }
    return;
  }

  // Non-failure lifecycle events (e.g. Initialized, BeforeExecution, Finished)
  if (item.event && !item.endpoint && !item.path && !item.check && !item.title && !item.message) {
    return;
  }

  const status = String(item.status || '').toLowerCase();
  if (status && PASSING_STATUSES.has(status)) return;

  const statusCode = Number(item.status_code) || 0;
  const summary = item.message || item.check || 'Schema/security check violated';
  findings.push(buildCanonicalFinding({
    title: item.title || item.check || `Schemathesis violation on ${item.endpoint || item.path || 'endpoint'}`,
    cwe: item.cwe || ['CWE-20'],
    severity: statusCode >= 500 || /500|server error|unhandled/i.test(summary) ? 'high' : 'medium',
    verification: 'dast-confirmed',
    location: {
      route: item.endpoint || item.path || '',
      method: item.method || '',
      param: item.parameter || '',
    },
    tools: ['schemathesis'],
    evidence: { summary, rawRef: options.rawRef || '' },
    remediation: { rootFix: 'Enforce strict schema validation and authorization checks on this API operation.' },
  }));
}

function ingestSchemathesisText(rawText, options = {}) {
  assertBoundedText(rawText, 'Schemathesis report');
  const trimmed = rawText.trim();
  const findings = [];

  if (trimmed.startsWith('<')) {
    assertSafeXml(trimmed, 'Schemathesis JUnit XML');
    const cases = extractXmlBlocks(trimmed, 'testcase');
    for (const tc of cases) {
      if (findings.length >= MAX_FINDINGS) break;
      const failBlocks = extractXmlBlocks(tc.inner, 'failure');
      const errBlocks = extractXmlBlocks(tc.inner, 'error');
      const badBlocks = failBlocks.length > 0 ? failBlocks : errBlocks;
      if (badBlocks.length === 0) continue;
      const name = tc.attrs.name || 'Schemathesis failure';
      const msg = badBlocks[0].attrs.message ||
        extractXmlTagText(tc.inner, 'failure') ||
        extractXmlTagText(tc.inner, 'error') ||
        name;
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

  // Try single JSON document first; fall back to NDJSON event stream when multiple JSON lines are present.
  let doc;
  let isNdjson = false;
  try {
    doc = parseBoundedJson(trimmed, 'Schemathesis JSON report');
  } catch (err) {
    const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.length > 1 && lines.every((l) => l.startsWith('{'))) {
      isNdjson = true;
      for (const line of lines) {
        if (findings.length >= MAX_FINDINGS) break;
        const ev = parseBoundedJson(line, 'Schemathesis NDJSON event');
        pushSchemathesisItem(ev, findings, options);
      }
      return { format: 'schemathesis-ndjson', tools: ['schemathesis'], findings };
    }
    throw err;
  }

  if (!doc || typeof doc !== 'object') {
    throw new Error('Invalid Schemathesis JSON report: expected JSON object or array');
  }

  let checks;
  if (Array.isArray(doc)) {
    checks = doc;
  } else if (Array.isArray(doc.failures)) {
    checks = doc.failures;
  } else if (Array.isArray(doc.results)) {
    checks = doc.results;
  } else if (doc.event || doc.result || doc.endpoint || doc.check) {
    checks = [doc];
  } else {
    checks = [];
  }

  for (const item of checks) {
    if (findings.length >= MAX_FINDINGS) break;
    pushSchemathesisItem(item, findings, options);
  }

  return { format: isNdjson ? 'schemathesis-ndjson' : 'schemathesis-json', tools: ['schemathesis'], findings };
}

module.exports = { ingestSchemathesisText };
