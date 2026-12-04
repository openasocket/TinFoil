'use strict';
// Thin Adapter: Nikto JSON/XML & Wapiti JSON/XML reports (XXE-hardened).

const {
  MAX_FINDINGS,
  assertSafeXml,
  buildCanonicalFinding,
  extractXmlBlocks,
  extractXmlTagText,
  parseBoundedJson,
} = require('../common');

function wapitiLevelToSeverity(level, fallbackSeverity) {
  if (level !== undefined && level !== null && String(level).trim() !== '') {
    const lvl = Number(level);
    if (Number.isFinite(lvl)) {
      if (lvl >= 4) return 'critical';
      if (lvl === 3) return 'high';
      if (lvl === 2) return 'medium';
      if (lvl === 1) return 'low';
      if (lvl === 0) return 'info';
    }
  }
  return fallbackSeverity || 'medium';
}

function ingestNiktoWapitiText(rawText, options = {}) {
  const trimmed = String(rawText || '').trim();
  const findings = [];

  if (trimmed.startsWith('<')) {
    assertSafeXml(trimmed, 'Nikto/Wapiti XML report');

    // Nikto XML format: <niktoscan><scandetails><item id="..." osvdbid="..." method="..."><description>...<uri>...
    if (/<niktoscan\b|<scandetails\b/i.test(trimmed)) {
      const items = extractXmlBlocks(trimmed, 'item');
      for (const item of items) {
        if (findings.length >= MAX_FINDINGS) break;
        const inner = item.inner;
        const desc = extractXmlTagText(inner, 'description');
        const uri = extractXmlTagText(inner, 'uri') || extractXmlTagText(inner, 'namelink') || '/';
        const method = item.attrs.method || 'GET';
        const id = item.attrs.id || '';
        const osvdb = item.attrs.osvdbid || '';
        const osvdbSuffix = osvdb && osvdb !== '0' ? ` (OSVDB-${osvdb})` : '';
        findings.push(buildCanonicalFinding({
          title: desc || `Nikto finding ${id}`.trim(),
          cwe: ['CWE-16'],
          severity: item.attrs.severity || 'medium',
          verification: 'dast-confirmed',
          location: { route: uri, method },
          tools: ['nikto'],
          evidence: {
            summary: `${desc || 'Webserver misconfiguration'}${osvdbSuffix}`,
            rawRef: options.rawRef || '',
          },
        }));
      }
      return { format: 'nikto-xml', tools: ['nikto'], findings };
    }

    // Wapiti XML format: <report><vulnerabilities><vulnerability name="..."><entries><entry>...
    const vulnBlocks = extractXmlBlocks(trimmed, 'vulnerability');
    for (const vb of vulnBlocks) {
      if (findings.length >= MAX_FINDINGS) break;
      const category = vb.attrs.name || 'Wapiti vulnerability';
      const solution = extractXmlTagText(vb.inner, 'solution');
      const cweMatches = vb.inner.match(/CWE-\d+/gi) || [];
      const entries = extractXmlBlocks(vb.inner, 'entry');
      for (const entry of entries) {
        if (findings.length >= MAX_FINDINGS) break;
        const eInner = entry.inner;
        const info = extractXmlTagText(eInner, 'info') || category;
        const pathVal = extractXmlTagText(eInner, 'path');
        const method = extractXmlTagText(eInner, 'method');
        const param = extractXmlTagText(eInner, 'parameter');
        const level = extractXmlTagText(eInner, 'level');
        findings.push(buildCanonicalFinding({
          title: `${category}: ${info}`,
          cwe: cweMatches,
          severity: wapitiLevelToSeverity(level, 'medium'),
          verification: 'dast-confirmed',
          location: { route: pathVal, method, param },
          tools: ['wapiti'],
          evidence: { summary: info, rawRef: options.rawRef || '' },
          remediation: { rootFix: solution },
        }));
      }
    }
    return { format: 'wapiti-xml', tools: ['wapiti'], findings };
  }

  const doc = parseBoundedJson(trimmed, 'Nikto/Wapiti JSON report');
  if (!doc || typeof doc !== 'object') {
    throw new Error('Invalid Nikto/Wapiti JSON report: expected JSON object or array');
  }

  // Wapiti JSON format: { vulnerabilities: { "<category>": [ { path, method, parameter, info, level, ... } ] } }
  if (doc.vulnerabilities && typeof doc.vulnerabilities === 'object' && !Array.isArray(doc.vulnerabilities)) {
    for (const [category, list] of Object.entries(doc.vulnerabilities)) {
      if (!Array.isArray(list)) continue;
      for (const item of list) {
        if (findings.length >= MAX_FINDINGS) break;
        if (!item || typeof item !== 'object') continue;
        const sev = wapitiLevelToSeverity(item.level, item.severity);
        findings.push(buildCanonicalFinding({
          title: `${category}: ${item.info || 'Wapiti alert'}`,
          cwe: item.cwe ? [item.cwe] : [],
          severity: sev,
          verification: 'dast-confirmed',
          location: {
            route: item.path || '',
            method: item.method || '',
            param: item.parameter || '',
          },
          tools: ['wapiti'],
          evidence: { summary: item.info || category, rawRef: options.rawRef || '' },
        }));
      }
    }
    return { format: 'wapiti-json', tools: ['wapiti'], findings };
  }

  // Nikto JSON format: { vulnerabilities: [...] } or [ { vulnerabilities: [...] } ]
  const hosts = Array.isArray(doc) ? doc : [doc];
  for (const h of hosts) {
    const vulns = Array.isArray(h && h.vulnerabilities) ? h.vulnerabilities : [];
    for (const v of vulns) {
      if (findings.length >= MAX_FINDINGS) break;
      if (!v || typeof v !== 'object') continue;
      const osvdb = v.OSVDB ?? v.osvdb ?? '';
      const osvdbSuffix = osvdb && String(osvdb) !== '0' ? ` (OSVDB-${osvdb})` : '';
      const baseMsg = v.msg || v.message || 'Webserver misconfiguration';
      findings.push(buildCanonicalFinding({
        title: v.msg || v.message || `Nikto finding ${v.id || ''}`.trim(),
        cwe: ['CWE-16'],
        severity: v.severity || 'medium',
        verification: 'dast-confirmed',
        location: {
          route: v.url || v.uri || '/',
          method: v.method || 'GET',
        },
        tools: ['nikto'],
        evidence: { summary: `${baseMsg}${osvdbSuffix}`, rawRef: options.rawRef || '' },
      }));
    }
  }
  return { format: 'nikto-json', tools: ['nikto'], findings };
}

module.exports = { ingestNiktoWapitiText };
