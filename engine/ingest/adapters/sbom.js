'use strict';
// Thin Adapter: CycloneDX JSON, SPDX JSON, Trivy JSON, & Grype JSON SBOM / SCA extractor.

const {
  MAX_FINDINGS,
  buildCanonicalFinding,
  normalizeAdvisoryIds,
  normalizePackageName,
  parseBoundedJson,
} = require('../common');
const { sanitizeText } = require('../../../lib/censor');

function parseOptionalScore(val) {
  if (val === undefined || val === null || String(val).trim() === '') return undefined;
  const n = Number(val);
  return Number.isFinite(n) ? n : undefined;
}

function pickBestCycloneDxRating(ratings) {
  if (!Array.isArray(ratings) || ratings.length === 0) return {};
  let best = ratings[0] && typeof ratings[0] === 'object' ? ratings[0] : {};
  let bestScore = parseOptionalScore(best.score) ?? -1;
  for (const r of ratings) {
    if (!r || typeof r !== 'object') continue;
    const sc = parseOptionalScore(r.score);
    if (sc !== undefined && sc > bestScore) {
      best = r;
      bestScore = sc;
    } else if (bestScore < 0 && !best.severity && r.severity) {
      best = r;
    }
  }
  return best;
}

function extractTrivyCvss(cvssMap) {
  if (!cvssMap || typeof cvssMap !== 'object') return { score: undefined, vector: '' };
  let bestScore;
  let bestVector = '';
  for (const entry of Object.values(cvssMap)) {
    if (!entry || typeof entry !== 'object') continue;
    const score = parseOptionalScore(entry.V3Score ?? entry.V2Score);
    const vector = entry.V3Vector || entry.V2Vector || '';
    if (score !== undefined && (bestScore === undefined || score > bestScore)) {
      bestScore = score;
      bestVector = vector;
    }
  }
  return { score: bestScore, vector: bestVector };
}

function extractGrypeCvss(cvssList) {
  if (!Array.isArray(cvssList)) return { score: undefined, vector: '' };
  let bestScore;
  let bestVector = '';
  for (const entry of cvssList) {
    if (!entry || typeof entry !== 'object') continue;
    const score = parseOptionalScore(entry.metrics && entry.metrics.baseScore);
    const vector = entry.vector || '';
    if (score !== undefined && (bestScore === undefined || score > bestScore)) {
      bestScore = score;
      bestVector = vector;
    }
  }
  return { score: bestScore, vector: bestVector };
}

function ingestSbomJsonText(rawText, options = {}) {
  const doc = parseBoundedJson(rawText, 'SBOM JSON');
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    throw new Error('Unrecognized SBOM JSON format (expected CycloneDX, SPDX, Trivy, or Grype)');
  }
  const components = [];
  const findings = [];

  if (doc.bomFormat === 'CycloneDX' || Array.isArray(doc.components)) {
    const compByRef = new Map();
    for (const c of (doc.components || []).slice(0, MAX_FINDINGS)) {
      if (!c || typeof c !== 'object') continue;
      const compName = sanitizeText(c.name, 120);
      const compPurl = sanitizeText(c.purl, 200);
      const normPkg = normalizePackageName(compName || compPurl || '');
      if (normPkg) {
        if (typeof c['bom-ref'] === 'string' && c['bom-ref'].trim()) {
          compByRef.set(c['bom-ref'].trim(), normPkg);
        }
        if (typeof c.purl === 'string' && c.purl.trim()) {
          compByRef.set(c.purl.trim(), normPkg);
        }
      }
      components.push({
        name: compName,
        version: sanitizeText(c.version, 64),
        purl: compPurl,
        licenses: Array.isArray(c.licenses)
          ? c.licenses.map((l) => sanitizeText((l && l.license && (l.license.id || l.license.name)) || (l && l.expression), 64)).filter(Boolean)
          : [],
      });
    }
    const vulns = Array.isArray(doc.vulnerabilities) ? doc.vulnerabilities : [];
    for (const v of vulns) {
      if (findings.length >= MAX_FINDINGS) break;
      if (!v || typeof v !== 'object') continue;
      const rating = pickBestCycloneDxRating(v.ratings);
      const score = parseOptionalScore(rating.score);
      const advisories = normalizeAdvisoryIds([
        v.id,
        v.aliases,
        Array.isArray(v.references) ? v.references.map((r) => (r && typeof r === 'object' ? [r.id, r.url] : r)) : null,
        Array.isArray(v.advisories) ? v.advisories.map((a) => (a && typeof a === 'object' ? [a.title, a.url] : a)) : null,
        v.description,
        v.detail,
      ]);
      let packageName = normalizePackageName(
        v.packageName ||
        (typeof v.package === 'string' ? v.package : (v.package && v.package.name)) ||
        ''
      );
      if (!packageName && Array.isArray(v.affects)) {
        for (const aff of v.affects) {
          if (!aff || typeof aff !== 'object' || typeof aff.ref !== 'string') continue;
          const refKey = aff.ref.trim();
          const mapped = compByRef.get(refKey);
          if (mapped) {
            packageName = mapped;
            break;
          }
          const parsed = normalizePackageName(refKey);
          if (parsed) {
            packageName = parsed;
            break;
          }
        }
      }
      if (!packageName && components.length === 1) {
        packageName = normalizePackageName(components[0].name || components[0].purl || '');
      }
      findings.push(buildCanonicalFinding({
        title: `${v.id || 'Advisory'}: ${v.description || 'Vulnerable dependency'}`,
        cwe: Array.isArray(v.cwes) && v.cwes.length > 0 ? v.cwes.map((n) => `CWE-${n}`) : ['CWE-1104'],
        advisories,
        packageName,
        cvss: { version: '3.1', score, vector: rating.vector || '' },
        severity: rating.severity || '',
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

  // Trivy JSON format: { SchemaVersion: 2, Results: [ { Target, Packages?, Vulnerabilities? } ] }
  if (Array.isArray(doc.Results)) {
    const seenComps = new Set();
    for (const res of doc.Results) {
      if (!res || typeof res !== 'object') continue;
      const targetFile = res.Target || options.manifestFile || 'package-lock.json';
      const pkgs = Array.isArray(res.Packages) ? res.Packages : [];
      for (const p of pkgs) {
        if (components.length >= MAX_FINDINGS) break;
        if (!p || typeof p !== 'object') continue;
        const key = `${p.Name || ''}@${p.Version || ''}`;
        if (seenComps.has(key)) continue;
        seenComps.add(key);
        components.push({
          name: sanitizeText(p.Name, 120),
          version: sanitizeText(p.Version, 64),
          purl: sanitizeText((p.Identifier && p.Identifier.PURL) || '', 200),
          licenses: Array.isArray(p.Licenses) ? p.Licenses.map((l) => sanitizeText(l, 64)).filter(Boolean) : [],
        });
      }
      const vulns = Array.isArray(res.Vulnerabilities) ? res.Vulnerabilities : [];
      for (const v of vulns) {
        if (findings.length >= MAX_FINDINGS) break;
        if (!v || typeof v !== 'object') continue;
        const pkgKey = `${v.PkgName || ''}@${v.InstalledVersion || ''}`;
        if (v.PkgName && !seenComps.has(pkgKey) && components.length < MAX_FINDINGS) {
          seenComps.add(pkgKey);
          components.push({
            name: sanitizeText(v.PkgName, 120),
            version: sanitizeText(v.InstalledVersion, 64),
            purl: sanitizeText((v.PkgIdentifier && v.PkgIdentifier.PURL) || '', 200),
            licenses: [],
          });
        }
        const cvss = extractTrivyCvss(v.CVSS);
        const sevRaw = v.Severity && String(v.Severity).toUpperCase() !== 'UNKNOWN' ? v.Severity : '';
        const advisories = normalizeAdvisoryIds([
          v.VulnerabilityID,
          v.Aliases,
          v.VendorIDs,
          v.References,
          v.Title,
          v.Description,
        ]);
        const packageName = normalizePackageName(
          v.PkgName ||
          (v.PkgIdentifier && v.PkgIdentifier.PURL) ||
          v.PkgID ||
          ''
        );
        findings.push(buildCanonicalFinding({
          title: `${v.VulnerabilityID || 'Advisory'}: ${v.Title || v.PkgName || 'Vulnerable dependency'}`,
          cwe: Array.isArray(v.CweIDs) && v.CweIDs.length > 0 ? v.CweIDs : ['CWE-1104'],
          advisories,
          packageName,
          cvss: { version: '3.1', score: cvss.score, vector: cvss.vector },
          severity: sevRaw,
          verification: 'sast-confirmed',
          location: { file: targetFile, sink: 'supply' },
          tools: ['trivy'],
          evidence: { summary: v.Description || v.Title || v.VulnerabilityID || 'Trivy vulnerability', rawRef: options.rawRef || '' },
          remediation: {
            rootFix: v.FixedVersion
              ? `Upgrade ${v.PkgName || 'dependency'} from ${v.InstalledVersion || 'current'} to ${v.FixedVersion}.`
              : 'Upgrade the affected dependency to a patched version.',
          },
        }));
      }
    }
    return { format: 'trivy-json', tools: ['trivy'], components, findings };
  }

  // Grype JSON format: { matches: [ { vulnerability: {...}, artifact: {...} } ] }
  if (Array.isArray(doc.matches)) {
    const seenComps = new Set();
    for (const m of doc.matches) {
      if (findings.length >= MAX_FINDINGS) break;
      if (!m || typeof m !== 'object') continue;
      const v = (m.vulnerability && typeof m.vulnerability === 'object') ? m.vulnerability : {};
      const art = (m.artifact && typeof m.artifact === 'object') ? m.artifact : {};
      const compKey = `${art.name || ''}@${art.version || ''}`;
      if (art.name && !seenComps.has(compKey) && components.length < MAX_FINDINGS) {
        seenComps.add(compKey);
        components.push({
          name: sanitizeText(art.name, 120),
          version: sanitizeText(art.version, 64),
          purl: sanitizeText(art.purl, 200),
          licenses: Array.isArray(art.licenses) ? art.licenses.map((l) => sanitizeText(l, 64)).filter(Boolean) : [],
        });
      }
      const cvss = extractGrypeCvss(v.cvss);
      const sevRaw = v.severity && String(v.severity).toLowerCase() !== 'unknown' && String(v.severity).toLowerCase() !== 'negligible'
        ? v.severity
        : (String(v.severity || '').toLowerCase() === 'negligible' ? 'info' : '');
      const locPath = (Array.isArray(art.locations) && art.locations[0] && art.locations[0].path) || options.manifestFile || 'package-lock.json';
      const fixVers = v.fix && Array.isArray(v.fix.versions) && v.fix.versions.length > 0 ? v.fix.versions.join(', ') : '';
      const relatedIds = Array.isArray(m.relatedVulnerabilities)
        ? m.relatedVulnerabilities.map((rv) => (rv && typeof rv === 'object' ? [rv.id, rv.urls] : null))
        : null;
      const advisories = normalizeAdvisoryIds([
        v.id,
        v.aliases,
        relatedIds,
        v.urls,
        v.description,
      ]);
      const packageName = normalizePackageName(art.name || art.purl || '');
      findings.push(buildCanonicalFinding({
        title: `${v.id || 'Advisory'}: ${art.name ? `${art.name}@${art.version || ''}` : 'Vulnerable dependency'}`,
        cwe: ['CWE-1104'],
        advisories,
        packageName,
        cvss: { version: '3.1', score: cvss.score, vector: cvss.vector },
        severity: sevRaw,
        verification: 'sast-confirmed',
        location: { file: locPath, sink: 'supply' },
        tools: ['grype'],
        evidence: { summary: v.description || v.id || 'Grype vulnerability match', rawRef: options.rawRef || '' },
        remediation: {
          rootFix: fixVers
            ? `Upgrade ${art.name || 'dependency'} to fixed version (${fixVers}).`
            : 'Upgrade the affected dependency to a patched version.',
        },
      }));
    }
    return { format: 'grype-json', tools: ['grype'], components, findings };
  }

  throw new Error('Unrecognized SBOM JSON format (expected CycloneDX, SPDX, Trivy, or Grype)');
}

module.exports = { ingestSbomJsonText };
