'use strict';
// Thin Adapter: Nikto JSON & Wapiti JSON reports.

const { MAX_FINDINGS, buildCanonicalFinding, parseBoundedJson } = require('../common');

function ingestNiktoWapitiText(rawText, options = {}) {
  const doc = parseBoundedJson(rawText, 'Nikto/Wapiti JSON report');
  const findings = [];

  // Wapiti JSON format: { vulnerabilities: { "<category>": [ { path, method, parameter, info, level, ... } ] } }
  if (doc && typeof doc.vulnerabilities === 'object' && !Array.isArray(doc.vulnerabilities)) {
    for (const [category, list] of Object.entries(doc.vulnerabilities)) {
      if (!Array.isArray(list)) continue;
      for (const item of list) {
        if (findings.length >= MAX_FINDINGS) break;
        if (!item || typeof item !== 'object') continue;
        const lvl = Number(item.level);
        const sev = lvl >= 3 ? 'high' : (lvl === 2 ? 'medium' : 'low');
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
      findings.push(buildCanonicalFinding({
        title: v.msg || v.message || `Nikto finding ${v.id || ''}`,
        cwe: ['CWE-16'],
        severity: v.severity || 'medium',
        verification: 'dast-confirmed',
        location: {
          route: v.url || v.uri || '/',
          method: v.method || 'GET',
        },
        tools: ['nikto'],
        evidence: { summary: v.msg || v.message || 'Webserver misconfiguration', rawRef: options.rawRef || '' },
      }));
    }
  }
  return { format: 'nikto-json', tools: ['nikto'], findings };
}

module.exports = { ingestNiktoWapitiText };
