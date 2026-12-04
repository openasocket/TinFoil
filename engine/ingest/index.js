'use strict';
// Unified Universal Scanner Ingester (engine/ingest/index.js).
// Auto-detects SARIF 2.1.0 + all 10 non-SARIF adapters with strict size, depth, and XXE bounds.

const { readBoundedIngestText } = require('./common');
const { ingestSarifText } = require('./sarif');
const { ingestZapText } = require('./adapters/zap');
const { ingestBurpXmlText } = require('./adapters/burp');
const { ingestNucleiJsonlText } = require('./adapters/nuclei');
const { ingestSchemathesisText } = require('./adapters/schemathesis');
const { ingestFfufJsonText } = require('./adapters/ffuf');
const { ingestDalfoxJsonText } = require('./adapters/dalfox');
const { ingestSqlmapText } = require('./adapters/sqlmap');
const { ingestNiktoWapitiText } = require('./adapters/nikto-wapiti');
const { ingestSbomJsonText } = require('./adapters/sbom');
const { ingestTestReceiptText } = require('./adapters/test-receipt');

function detectFormat(rawText, hint = '') {
  const h = String(hint || '').trim().toLowerCase();
  if (h) return h;

  const trimmed = String(rawText || '').trim();
  if (trimmed.startsWith('<')) {
    if (/<issues\b/i.test(trimmed) && /<issue\b/i.test(trimmed)) return 'burp';
    if (/<OWASPZAPReport\b|<alertitem\b/i.test(trimmed)) return 'zap';
    if (/<testsuite\b|<testsuites\b/i.test(trimmed)) {
      return /schemathesis/i.test(trimmed) ? 'schemathesis' : 'test-receipt';
    }
    return 'test-receipt';
  }

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    if (trimmed.includes('"runs"') && (trimmed.includes('"$schema"') || trimmed.includes('"version"'))) {
      if (/"version"\s*:\s*"2\.1\.0"/.test(trimmed) || /sarif/i.test(trimmed)) return 'sarif';
    }
    if (/"template-id"\s*:/.test(trimmed)) return 'nuclei';
    if (/"@programName"\s*:\s*"ZAP"|"site"\s*:\s*\[/.test(trimmed)) return 'zap';
    if (/"bomFormat"\s*:\s*"CycloneDX"|"spdxVersion"\s*:/.test(trimmed)) return 'sbom';
    if (/"commandline"\s*:.*ffuf|"config"\s*:.*"fuzz"/i.test(trimmed)) return 'ffuf';
    if (/"poc_type"\s*:|"inject_type"\s*:/.test(trimmed)) return 'dalfox';
    if (/"vulnerabilities"\s*:\s*\{/.test(trimmed)) return 'wapiti';
    if (/"vulnerabilities"\s*:\s*\[/.test(trimmed)) return 'nikto';
    if (/"tests"\s*:\s*\[/.test(trimmed)) return 'test-receipt';
    // Check JSONL (multiple JSON objects separated by newlines)
    const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().startsWith('{'));
    if (lines.length > 1 && lines[0].includes('"template-id"')) return 'nuclei';
    return 'sarif';
  }

  if (/Parameter:\s*[^\s(]+\s*\(/i.test(trimmed) || /back-end DBMS:/i.test(trimmed)) {
    return 'sqlmap';
  }
  throw new Error('Unable to detect scanner output format; pass explicit format hint');
}

function ingestText(rawText, options = {}) {
  const format = detectFormat(rawText, options.format);
  switch (format) {
    case 'sarif': return ingestSarifText(rawText, options);
    case 'zap':
    case 'zap-json':
    case 'zap-xml': return ingestZapText(rawText, options);
    case 'burp':
    case 'burp-xml': return ingestBurpXmlText(rawText, options);
    case 'nuclei':
    case 'nuclei-jsonl': return ingestNucleiJsonlText(rawText, options);
    case 'schemathesis': return ingestSchemathesisText(rawText, options);
    case 'ffuf': return ingestFfufJsonText(rawText, options);
    case 'dalfox': return ingestDalfoxJsonText(rawText, options);
    case 'sqlmap': return ingestSqlmapText(rawText, options);
    case 'nikto':
    case 'wapiti':
    case 'nikto-wapiti': return ingestNiktoWapitiText(rawText, options);
    case 'sbom':
    case 'cyclonedx':
    case 'spdx': return ingestSbomJsonText(rawText, options);
    case 'test-receipt':
    case 'junit':
    case 'playwright': return ingestTestReceiptText(rawText, options);
    default:
      throw new Error(`Unsupported scanner ingestion format: ${format}`);
  }
}

function ingestFile(filePath, options = {}) {
  const raw = readBoundedIngestText(filePath, 'scanner report', options.stopDir || null);
  return ingestText(raw, options);
}

module.exports = {
  detectFormat,
  ingestText,
  ingestFile,
};
