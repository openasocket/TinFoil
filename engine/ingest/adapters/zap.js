'use strict';
// Thin Adapter: OWASP ZAP JSON (traditional-json / traditional-json-plus) & XXE-safe XML.

const {
  MAX_FINDINGS,
  assertSafeXml,
  buildCanonicalFinding,
  extractXmlBlocks,
  extractXmlTagText,
  parseBoundedJson,
} = require('../common');

function riskCodeToSeverity(riskcode) {
  const code = String(riskcode ?? '').trim();
  if (code === '3') return 'high';
  if (code === '2') return 'medium';
  if (code === '1') return 'low';
  if (code === '0') return 'info';
  const head = code.split(/\s+/)[0].toLowerCase();
  return head || code;
}

function ingestZapText(rawText, options = {}) {
  const trimmed = String(rawText || '').trim();
  const findings = [];

  if (trimmed.startsWith('<')) {
    assertSafeXml(trimmed, 'OWASP ZAP XML report');
    const items = extractXmlBlocks(trimmed, 'alertitem');
    for (const item of items) {
      if (findings.length >= MAX_FINDINGS) break;
      const inner = item.inner;
      const title = extractXmlTagText(inner, 'name') || extractXmlTagText(inner, 'alert');
      const riskcode = extractXmlTagText(inner, 'riskcode') || extractXmlTagText(inner, 'riskdesc');
      const cweid = extractXmlTagText(inner, 'cweid');
      const desc = extractXmlTagText(inner, 'desc');
      const solution = extractXmlTagText(inner, 'solution');
      const instances = extractXmlBlocks(inner, 'instance');
      const firstInst = instances[0] ? instances[0].inner : inner;
      const uri = extractXmlTagText(firstInst, 'uri');
      const method = extractXmlTagText(firstInst, 'method');
      const param = extractXmlTagText(firstInst, 'param');
      const evidence = extractXmlTagText(firstInst, 'evidence');
      const conf = extractXmlTagText(inner, 'confidence');

      findings.push(buildCanonicalFinding({
        title,
        cwe: cweid ? [`CWE-${cweid}`] : [],
        severity: riskCodeToSeverity(riskcode),
        verification: Number(conf) >= 2 || evidence ? 'dast-confirmed' : 'unconfirmed',
        location: { route: uri, method, param },
        tools: ['zap'],
        evidence: { summary: evidence || desc || title, rawRef: options.rawRef || '' },
        remediation: { rootFix: solution },
      }));
    }
    return { format: 'zap-xml', tools: ['zap'], findings };
  }

  const doc = parseBoundedJson(trimmed, 'OWASP ZAP JSON report');
  if (!doc || typeof doc !== 'object') {
    throw new Error('Invalid OWASP ZAP JSON report: expected JSON object');
  }
  let sites = [];
  if (Array.isArray(doc.site)) sites = doc.site;
  else if (Array.isArray(doc.sites)) sites = doc.sites;
  else if (doc.site && typeof doc.site === 'object') sites = [doc.site];

  for (const site of sites) {
    const alerts = Array.isArray(site && site.alerts) ? site.alerts : [];
    for (const alert of alerts) {
      if (findings.length >= MAX_FINDINGS) break;
      if (!alert || typeof alert !== 'object') continue;
      const instances = Array.isArray(alert.instances) && alert.instances.length > 0 ? alert.instances : [{}];
      const inst = instances[0] || {};
      const conf = Number(alert.confidence);
      findings.push(buildCanonicalFinding({
        title: alert.name || alert.alert || 'ZAP alert',
        cwe: alert.cweid ? [`CWE-${alert.cweid}`] : [],
        severity: riskCodeToSeverity(alert.riskcode ?? alert.riskdesc),
        verification: conf >= 2 || Boolean(inst.evidence) ? 'dast-confirmed' : 'unconfirmed',
        location: {
          route: inst.uri || site['@name'] || '',
          method: inst.method || '',
          param: inst.param || '',
        },
        tools: ['zap'],
        evidence: {
          summary: inst.evidence || alert.desc || alert.name || '',
          rawRef: options.rawRef || '',
        },
        remediation: { rootFix: alert.solution || '' },
      }));
    }
  }

  return { format: 'zap-json', tools: ['zap'], findings };
}

module.exports = { ingestZapText };
