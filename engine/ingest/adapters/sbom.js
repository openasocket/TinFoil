'use strict';
// Thin Adapter: CycloneDX JSON & SPDX JSON SBOM component inventory & embedded vulnerability extractor.

const { MAX_FINDINGS, buildCanonicalFinding, parseBoundedJson } = require('../common');
const { sanitizeText } = require('../../../lib/censor');

function ingestSbomJsonText(rawText, options = {}) {
  const doc = parseBoundedJson(rawText, 'SBOM JSON');
  const components = [];
  const findings = [];

  if (doc.bomFormat === 'CycloneDX' || Array.isArray(doc.components)) {
    for (const c of (doc.components || []).slice(0, MAX_FINDINGS)) {
      if (!c || typeof c !== 'object') continue;
      components.push({
        name: sanitizeText(c.name, 120),
        version: sanitizeText(c.version, 64),
        purl: sanitizeText(c.purl, 200),
        licenses: Array.isArray(c.licenses)
          ? c.licenses.map((l) => sanitizeText((l.license && (l.license.id || l.license.name)) || l.expression, 64)).filter(Boolean)
          : [],
      });
    }
    const vulns = Array.isArray(doc.vulnerabilities) ? doc.vulnerabilities : [];
    for (const v of vulns) {
      if (findings.length >= MAX_FINDINGS) break;
      if (!v || typeof v !== 'object') continue;
      const rating = Array.isArray(v.ratings) && v.ratings[0] ? v.ratings[0] : {};
      findings.push(buildCanonicalFinding({
        title: `${v.id || 'Advisory'}: ${v.description || 'Vulnerable dependency'}`,
        cwe: Array.isArray(v.cwes) ? v.cwes.map((n) => `CWE-${n}`) : ['CWE-1104'],
        cvss: { version: '3.1', score: Number(rating.score), vector: rating.vector || '' },
        severity: rating.severity || 'medium',
        verification: 'sast-confirmed',
        location: { file: options.manifestFile || 'package-lock.json', sink: 'supply' },
        tools: ['cyclonedx'],
        evidence: { summary: v.description || v.id || 'SBOM vulnerability', rawRef: options.rawRef || '' },
        remediation: { rootFix: v.recommendation || 'Upgrade the affected dependency to a patched version.' },
      }));
    }
    return { format: 'cyclonedx-json', tools: ['cyclonedx'], components, findings };
  }

  if (doc.spdxVersion || Array.isArray(doc.packages)) {
    for (const p of (doc.packages || []).slice(0, MAX_FINDINGS)) {
      if (!p || typeof p !== 'object') continue;
      const purlRef = Array.isArray(p.externalRefs)
        ? p.externalRefs.find((r) => r && r.referenceType === 'purl')
        : null;
      components.push({
        name: sanitizeText(p.name, 120),
        version: sanitizeText(p.versionInfo, 64),
        purl: sanitizeText(purlRef ? purlRef.referenceLocator : '', 200),
        licenses: p.licenseConcluded ? [sanitizeText(p.licenseConcluded, 64)] : [],
      });
    }
    return { format: 'spdx-json', tools: ['spdx'], components, findings };
  }

  throw new Error('Unrecognized SBOM JSON format (expected CycloneDX or SPDX)');
}

module.exports = { ingestSbomJsonText };
