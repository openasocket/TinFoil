'use strict';
// Bandit Native JSON Adapter (engine/ingest/adapters/bandit.js).
// Supports `bandit -r <repo> -f json -o <out>` without requiring third-party SARIF plugins.

const {
  MAX_FINDINGS,
  buildCanonicalFinding,
  normalizeSeverity,
  parseBoundedJson,
} = require('../common');
const { sanitizeText } = require('../../../lib/censor');

function ingestBanditJsonText(rawText, options = {}) {
  const doc = parseBoundedJson(rawText, 'Bandit JSON');
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    throw new Error('Invalid Bandit JSON: expected top-level object');
  }

  const results = Array.isArray(doc.results) ? doc.results : [];
  const findings = [];

  for (const item of results) {
    if (findings.length >= MAX_FINDINGS) break;
    if (!item || typeof item !== 'object') continue;
    const testId = sanitizeText(item.test_id || item.test_name || 'bandit-issue', 80);
    const testName = sanitizeText(item.test_name || testId, 120);
    const issueText = sanitizeText(item.issue_text || testName, 260);
    const severity = normalizeSeverity(item.issue_severity || 'medium');
    const cweId = item.issue_cwe && item.issue_cwe.id ? `CWE-${item.issue_cwe.id}` : null;
    const line = Number.isInteger(item.line_number) && item.line_number > 0 ? item.line_number : null;

    findings.push(buildCanonicalFinding({
      tool: 'bandit',
      ruleId: testId,
      title: `${testName}: ${issueText}`,
      severity,
      verification: 'static-only',
      cwe: cweId ? [cweId] : [],
      file: item.filename || null,
      repoRoot: options.repoRoot || null,
      line,
      summary: sanitizeText(
        `${issueText} (confidence: ${sanitizeText(item.issue_confidence || 'MEDIUM', 20)})`,
        320
      ),
      rootFix: 'Replace the flagged unsafe Python construct with a parameterized or safe standard-library API and add a regression test.',
    }));
  }

  return {
    format: 'bandit-json',
    tools: ['bandit'],
    findings,
  };
}

module.exports = { ingestBanditJsonText };
