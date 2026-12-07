'use strict';
// Thin Adapter: sqlmap structured JSON, results CSV, and raw text log output.

const { MAX_FINDINGS, assertBoundedText, buildCanonicalFinding, parseBoundedJson } = require('../common');

function parseCsvLine(line) {
  const fields = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"' && line[i + 1] === '"') {
        cur += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cur += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      fields.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  fields.push(cur.trim());
  return fields;
}

function isSqlmapCsv(trimmed) {
  const firstLine = trimmed.split(/\r?\n/, 1)[0] || '';
  const cols = parseCsvLine(firstLine).map((c) => c.toLowerCase());
  const hasTarget = cols.some((c) => c === 'target url' || c === 'url' || c === 'target');
  const hasParam = cols.some((c) => c === 'parameter' || c === 'param');
  return hasTarget && hasParam;
}

function hasSqlmapItemEvidence(item) {
  if (!item || typeof item !== 'object') return false;
  if (item.vulnerable === false) return false;
  if (typeof item.status === 'string' && /not\s+vulnerable|safe|clean/i.test(item.status)) return false;
  return Boolean(item.parameter || item.param || item.technique || item.payload || item.dbms || item.title);
}

function ingestSqlmapText(rawText, options = {}) {
  assertBoundedText(rawText, 'sqlmap output');
  const trimmed = rawText.trim();
  const findings = [];

  if (!trimmed) {
    return { format: 'sqlmap-log', tools: ['sqlmap'], findings };
  }

  if (trimmed.startsWith('{') || /^\[\s*(?:[{"\d\-[\]]|true|false|null|\])/.test(trimmed)) {
    const doc = parseBoundedJson(trimmed, 'sqlmap JSON report');
    if (!doc || typeof doc !== 'object') {
      throw new Error('Invalid sqlmap JSON report: expected JSON object or array');
    }
    let items;
    if (Array.isArray(doc)) {
      items = doc;
    } else if (Array.isArray(doc.vulnerabilities)) {
      items = doc.vulnerabilities;
    } else if (Array.isArray(doc.data)) {
      items = doc.data;
    } else {
      items = hasSqlmapItemEvidence(doc) ? [doc] : [];
    }

    for (const item of items) {
      if (findings.length >= MAX_FINDINGS) break;
      if (!hasSqlmapItemEvidence(item)) continue;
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
          method: item.method || item.place || '',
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

  if (isSqlmapCsv(trimmed)) {
    const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0);
    const headers = parseCsvLine(lines[0]).map((h) => h.toLowerCase());
    const idxUrl = headers.findIndex((h) => h === 'target url' || h === 'url' || h === 'target');
    const idxPlace = headers.findIndex((h) => h === 'place' || h === 'method');
    const idxParam = headers.findIndex((h) => h === 'parameter' || h === 'param');
    const idxTech = headers.findIndex((h) => h.startsWith('technique'));
    const idxNote = headers.findIndex((h) => h.startsWith('note'));

    for (let i = 1; i < lines.length && findings.length < MAX_FINDINGS; i += 1) {
      const cols = parseCsvLine(lines[i]);
      const url = idxUrl >= 0 ? (cols[idxUrl] || '') : '';
      const place = idxPlace >= 0 ? (cols[idxPlace] || '') : '';
      const param = idxParam >= 0 ? (cols[idxParam] || '') : '';
      const tech = idxTech >= 0 ? (cols[idxTech] || '') : '';
      const note = idxNote >= 0 ? (cols[idxNote] || '') : '';
      if (!param && !tech) continue;
      if (/not\s+injectable|not\s+vulnerable/i.test(note)) continue;

      findings.push(buildCanonicalFinding({
        title: `Confirmed SQL injection (${param || 'parameter'})`,
        cwe: ['CWE-89'],
        cvss: { version: '3.1', score: 9.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L' },
        severity: 'critical',
        verification: 'dast-confirmed',
        location: {
          route: url,
          method: place,
          param,
          sink: 'sql',
        },
        tools: ['sqlmap'],
        evidence: {
          summary: `sqlmap CSV confirmed ${tech || 'SQL injection'} on ${param || 'parameter'}${note ? ` (${note})` : ''}`,
          rawRef: options.rawRef || '',
        },
        remediation: { rootFix: 'Use strictly parameterized SQL queries / prepared statements and validate input types at the boundary.' },
      }));
    }
    return { format: 'sqlmap-csv', tools: ['sqlmap'], findings };
  }

  // Fallback for sqlmap text log summaries (supports multi-URL and multi-parameter blocks)
  const dbmsMatch = trimmed.match(/back-end DBMS:\s*([^\r\n]+)/i);
  const urlMatches = [...trimmed.matchAll(/(?:testing URL|target URL:?)\s+['"]?([^\s'"]+)/gi)];
  const paramMatches = [...trimmed.matchAll(/Parameter:\s*([^\s(]+)\s*\(([^\r\n]+?)\)\s*$/gim)];

  let urlCursor = 0;
  for (let i = 0; i < paramMatches.length && findings.length < MAX_FINDINGS; i += 1) {
    const m = paramMatches[i];
    const startIdx = m.index;
    const endIdx = i + 1 < paramMatches.length ? paramMatches[i + 1].index : trimmed.length;
    const block = trimmed.slice(startIdx, endIdx);
    const typeMatch = block.match(/^[ \t]*Type:[ \t]*([^\r\n]+)/im);

    while (urlCursor + 1 < urlMatches.length && urlMatches[urlCursor + 1].index <= startIdx) {
      urlCursor += 1;
    }
    const route = urlMatches.length > 0 ? urlMatches[urlCursor][1] : '';

    findings.push(buildCanonicalFinding({
      title: `Confirmed SQL injection (${m[1]})`,
      cwe: ['CWE-89'],
      cvss: { version: '3.1', score: 9.1, vector: '' },
      severity: 'critical',
      verification: 'dast-confirmed',
      location: {
        route,
        method: m[2] || '',
        param: m[1],
        sink: 'sql',
      },
      tools: ['sqlmap'],
      evidence: {
        summary: `sqlmap log confirmed injectable parameter ${m[1]}${typeMatch ? ` via ${typeMatch[1].trim()}` : ''}${dbmsMatch ? ` (${dbmsMatch[1].trim()})` : ''}`,
        rawRef: options.rawRef || '',
      },
      remediation: { rootFix: 'Replace concatenated SQL with parameterized queries and server-side ownership checks.' },
    }));
  }

  return { format: 'sqlmap-log', tools: ['sqlmap'], findings };
}

module.exports = { ingestSqlmapText };
