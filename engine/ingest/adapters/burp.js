'use strict';
// Thin Adapter: Burp Suite XML issue export (XXE-hardened).
// Decodes base64 request/response ONLY into git-ignored .security-audit/raw/ (0o600) when rawDir is provided;
// deliverables receive strictly redacted summaries.

const crypto = require('crypto');
const path = require('path');
const {
  MAX_FINDINGS,
  assertSafeXml,
  buildCanonicalFinding,
  extractXmlBlocks,
  extractXmlTagText,
} = require('../common');
const { writeAtomicNoFollow } = require('../../../lib/fs-safe');

function ingestBurpXmlText(rawText, options = {}) {
  assertSafeXml(rawText, 'Burp Suite XML report');
  const issues = extractXmlBlocks(rawText, 'issue');
  const findings = [];

  for (let i = 0; i < issues.length && findings.length < MAX_FINDINGS; i += 1) {
    const inner = issues[i].inner;
    const name = extractXmlTagText(inner, 'name') || 'Burp Suite issue';
    const severity = extractXmlTagText(inner, 'severity') || 'medium';
    const confidence = extractXmlTagText(inner, 'confidence').toLowerCase();
    const issuePath = extractXmlTagText(inner, 'path') || extractXmlTagText(inner, 'location');
    const detail = extractXmlTagText(inner, 'issueDetail') || extractXmlTagText(inner, 'issueBackground');
    const remediation = extractXmlTagText(inner, 'remediationDetail') || extractXmlTagText(inner, 'remediationBackground');
    const cweMatch = `${detail} ${extractXmlTagText(inner, 'vulnerabilityClassifications')}`.match(/CWE-\d+/gi) || [];

    let rawRef = options.rawRef || '';
    const reqBlocks = extractXmlBlocks(inner, 'request');
    if (reqBlocks.length > 0 && options.rawDir) {
      const b = reqBlocks[0];
      const decoded = b.attrs.base64 === 'true'
        ? Buffer.from(b.inner.trim(), 'base64').toString('utf8')
        : b.inner;
      const hash = crypto.createHash('sha256').update(decoded).digest('hex').slice(0, 12);
      const rawFile = path.join(options.rawDir, `burp-trace-${i + 1}-${hash}.txt`);
      writeAtomicNoFollow(rawFile, decoded, 'Burp raw trace', 0o600);
      rawRef = `.security-audit/raw/burp-trace-${i + 1}-${hash}.txt`;
    }

    findings.push(buildCanonicalFinding({
      title: name,
      cwe: cweMatch,
      severity,
      verification: confidence === 'certain' || confidence === 'firm' ? 'dast-confirmed' : 'unconfirmed',
      location: { route: issuePath },
      tools: ['burp'],
      evidence: { summary: detail || name, rawRef },
      remediation: { rootFix: remediation },
    }));
  }

  return { format: 'burp-xml', tools: ['burp'], findings };
}

module.exports = { ingestBurpXmlText };
