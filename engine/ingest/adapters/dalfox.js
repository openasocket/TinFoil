'use strict';
// Thin Adapter: Dalfox JSON & plain PoC text XSS verification output.

const { MAX_FINDINGS, assertBoundedText, buildCanonicalFinding, parseBoundedJson } = require('../common');

function extractParamFromUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    for (const key of u.searchParams.keys()) {
      return key;
    }
  } catch { /* ignore */ }
  return '';
}

function buildDalfoxFinding({ verified, route, method, param, injectType, rawRef }) {
  return buildCanonicalFinding({
    title: verified ? 'Verified Cross-Site Scripting (XSS)' : 'Reflected Cross-Site Scripting (XSS) candidate',
    cwe: ['CWE-79'],
    severity: verified ? 'high' : 'medium',
    verification: verified ? 'dast-confirmed' : 'unconfirmed',
    location: {
      route: route || '',
      method: method || 'GET',
      param: param || '',
      sink: 'dom',
    },
    tools: ['dalfox'],
    evidence: {
      summary: `Dalfox ${verified ? 'verified' : 'reflected'} XSS on param ${param || '(unknown)'} (${injectType || 'context'})`,
      rawRef: rawRef || '',
    },
    remediation: { rootFix: 'Contextually encode untrusted output, avoid innerHTML/unsafe DOM sinks, and enforce a strict Content-Security-Policy.' },
  });
}

function hasDalfoxFields(item) {
  return Boolean(item && typeof item === 'object' && (item.data || item.url || item.poc || item.param || item.type || item.poc_type));
}

function ingestDalfoxJsonText(rawText, options = {}) {
  assertBoundedText(rawText, 'Dalfox report');
  const trimmed = rawText.trim();
  const findings = [];

  if (!trimmed) {
    return { format: 'dalfox-poc', tools: ['dalfox'], findings };
  }

  if (trimmed.startsWith('{') || /^\[\s*(?:[{"\d\-[\]]|true|false|null|\])/.test(trimmed) || trimmed === 'null') {
    let parsed;
    try {
      parsed = parseBoundedJson(trimmed, 'Dalfox JSON report');
    } catch (err) {
      // Support JSONL (one Dalfox JSON object per line)
      const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      if (lines.length > 1 && lines.every((l) => l.startsWith('{'))) {
        parsed = lines.map((l) => parseBoundedJson(l, 'Dalfox JSONL record'));
      } else {
        throw err;
      }
    }
    if (!parsed || typeof parsed !== 'object') {
      throw new Error('Invalid Dalfox JSON report: expected JSON object or array');
    }
    let items;
    if (Array.isArray(parsed)) {
      items = parsed;
    } else if (Array.isArray(parsed.findings)) {
      items = parsed.findings;
    } else if (Array.isArray(parsed.results)) {
      items = parsed.results;
    } else {
      items = hasDalfoxFields(parsed) ? [parsed] : [];
    }

    for (const item of items) {
      if (findings.length >= MAX_FINDINGS) break;
      if (!hasDalfoxFields(item)) continue;
      const type = String(item.type || '').trim().toUpperCase();
      const verified = type === 'V' || String(item.poc_type || '').toLowerCase() === 'verified';
      const route = item.data || item.url || item.poc || '';
      findings.push(buildDalfoxFinding({
        verified,
        route,
        method: item.method || 'GET',
        param: item.param || extractParamFromUrl(route),
        injectType: item.inject_type || 'context',
        rawRef: options.rawRef || '',
      }));
    }
    return { format: 'dalfox-json', tools: ['dalfox'], findings };
  }

  // Plain PoC line format:
  //   [POC][V][GET][inHTML-none] http://127.0.0.1:3000/search?q=<script>alert(1)</script>
  //   [V] Triggered XSS Payload: http://127.0.0.1:3000/search?q=...
  const lines = trimmed.split(/\r?\n/);
  for (const line of lines) {
    if (findings.length >= MAX_FINDINGS) break;
    const t = line.trim();
    if (!t) continue;
    const pocMatch = t.match(/^\[POC\]\[([VR])\]\[([A-Z]+)\]\[([^\]]*)\]\s+(\S+)/i);
    if (pocMatch) {
      const verified = pocMatch[1].toUpperCase() === 'V';
      const url = pocMatch[4];
      findings.push(buildDalfoxFinding({
        verified,
        route: url,
        method: pocMatch[2].toUpperCase(),
        param: extractParamFromUrl(url),
        injectType: pocMatch[3] || 'context',
        rawRef: options.rawRef || '',
      }));
      continue;
    }
    const shortMatch = t.match(/^\[([VR])\][^\n]*?(https?:\/\/\S+|\/\S+)/i);
    if (shortMatch) {
      const verified = shortMatch[1].toUpperCase() === 'V';
      const url = shortMatch[2];
      findings.push(buildDalfoxFinding({
        verified,
        route: url,
        method: 'GET',
        param: extractParamFromUrl(url),
        injectType: 'plain-poc',
        rawRef: options.rawRef || '',
      }));
    }
  }

  return { format: 'dalfox-poc', tools: ['dalfox'], findings };
}

module.exports = { ingestDalfoxJsonText };
