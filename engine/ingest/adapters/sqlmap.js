'use strict';
// Thin Adapter: sqlmap structured JSON / log summary output.

const { MAX_FINDINGS, buildCanonicalFinding, parseBoundedJson } = require('../common');

function ingestSqlmapText(rawText, options = {}) {
  const trimmed = String(rawText || '').trim();
  const findings = [];

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    const doc = parseBoundedJson(trimmed, 'sqlmap JSON report');
    const items = Array.isArray(doc) ? doc : (Array.isArray(doc.vulnerabilities) ? doc.vulnerabilities : (Array.isArray(doc.data) ? doc.data : [doc]));
    for (const item of items) {
      if (findings.length >= MAX_FINDINGS) break;
      if (!item || typeof item !== 'object') continue;
      const param = item.parameter || item.param || '';
      const dbms = item.dbms || '';
      const technique = item.technique || item.title || 'SQL injection';
      findings.push(buildCanonicalFinding({
        title: `Confirmed SQL injection (${param || 'parameter'})`,
        cwe: ['CWE-89'],
        cvss: { version: '3.1', score: 9.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L' },
        severity: 'critical',
        verification: 'dast-confirmed',
        location: {
          route: item.url || item.target || '',
          method: item.method || '',
          param,
          sink: 'sql',
        },
        tools: ['sqlmap'],
        evidence: {
          summary: `sqlmap confirmed ${technique}${dbms ? ` on ${dbms}` : ''}`,
          rawRef: options.rawRef || '',
        },
        remediation: { rootFix: 'Use strictly parameterized SQL queries / prepared statements and validate input types at the boundary.' },
      }));
    }
    return { format: 'sqlmap-json', tools: ['sqlmap'], findings };
  }

  // Fallback for sqlmap text log summaries
  const paramMatches = [...trimmed.matchAll(/Parameter:\s*([^\s(]+)\s*\(([^)]+)\)/gi)];
  const dbmsMatch = trimmed.match(/back-end DBMS:\s*([^\r\n]+)/i);
  const urlMatch = trimmed.match(/testing URL\s+['"]?([^\s'"]+)/i);
  for (const m of paramMatches) {
    if (findings.length >= MAX_FINDINGS) break;
    findings.push(buildCanonicalFinding({
      title: `Confirmed SQL injection (${m[1]})`,
      cwe: ['CWE-89'],
      cvss: { version: '3.1', score: 9.1, vector: '' },
      severity: 'critical',
      verification: 'dast-confirmed',
      location: {
        route: urlMatch ? urlMatch[1] : '',
        method: m[2] || '',
        param: m[1],
        sink: 'sql',
      },
      tools: ['sqlmap'],
      evidence: {
        summary: `sqlmap log confirmed injectable parameter ${m[1]}${dbmsMatch ? ` (${dbmsMatch[1].trim()})` : ''}`,
        rawRef: options.rawRef || '',
      },
      remediation: { rootFix: 'Replace concatenated SQL with parameterized queries and server-side ownership checks.' },
    }));
  }

  return { format: 'sqlmap-log', tools: ['sqlmap'], findings };
}

module.exports = { ingestSqlmapText };
