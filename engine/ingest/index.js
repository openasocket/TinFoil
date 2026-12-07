'use strict';
// Unified Universal Scanner Ingester (engine/ingest/index.js).
// Auto-detects SARIF 2.1.0 + all 10 non-SARIF adapters with strict size, depth, and XXE bounds.

const { assertBoundedText, readBoundedIngestText } = require('./common');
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
const { ingestTrufflehogText } = require('./adapters/trufflehog');
const { ingestBanditJsonText } = require('./adapters/bandit');

function looksLikeJson(trimmed) {
  return trimmed.startsWith('{') || /^\[\s*(?:[{"\d\-[\]]|true|false|null|\])/.test(trimmed);
}

function detectFormat(rawText, hint = '') {
  const h = String(hint || '').trim().toLowerCase();
  if (h) return h;

  const trimmed = String(rawText || '').trim();
  if (trimmed.startsWith('<')) {
    if (/<issues\b/i.test(trimmed) && /<issue\b/i.test(trimmed)) return 'burp';
    if (/<OWASPZAPReport\b|<alertitem\b/i.test(trimmed)) return 'zap';
    if (/<niktoscan\b|<scandetails\b/i.test(trimmed)) return 'nikto';
    if (/<report\b[^<>]{0,512}type\s*=\s*["']security["']|<vulnerabilities\b/i.test(trimmed)) return 'wapiti';
    if (/<testsuite\b|<testsuites\b/i.test(trimmed)) {
      return /schemathesis/i.test(trimmed) ? 'schemathesis' : 'test-receipt';
    }
    return 'test-receipt';
  }

  if (looksLikeJson(trimmed)) {
    if (trimmed.includes('"runs"') && (trimmed.includes('"$schema"') || trimmed.includes('"version"'))) {
      if (/"version"\s*:\s*"2\.1\.0"/.test(trimmed) || /sarif/i.test(trimmed)) return 'sarif';
    }
    if (/"template-id"\s*:/.test(trimmed)) return 'nuclei';
    if (/"DetectorName"\s*:/.test(trimmed) && (/"SourceMetadata"\s*:/.test(trimmed) || /"DetectorType"\s*:/.test(trimmed))) return 'trufflehog';
    if (/"results"\s*:\s*\[/.test(trimmed) && (/"test_id"\s*:/.test(trimmed) || /"issue_severity"\s*:/.test(trimmed) || (/"generated_at"\s*:/.test(trimmed) && /"metrics"\s*:/.test(trimmed)))) return 'bandit';
    if (/"@programName"\s*:\s*"[^"\r\n]{0,128}ZAP"|"site"\s*:\s*[\[{]|"sites"\s*:\s*\[/i.test(trimmed)) return 'zap';
    if (/"bomFormat"\s*:\s*"CycloneDX"|"spdxVersion"\s*:/.test(trimmed)) return 'sbom';
    if (/"SchemaVersion"\s*:\s*2/.test(trimmed) && /"Results"\s*:\s*\[/.test(trimmed)) return 'sbom';
    if (/"matches"\s*:\s*\[/.test(trimmed) && ((/"descriptor"\s*:/.test(trimmed) && /"grype"/i.test(trimmed)) || (/"vulnerability"\s*:/.test(trimmed) && /"artifact"\s*:/.test(trimmed)))) return 'sbom';
    if ((/"commandline"\s*:/.test(trimmed) && /ffuf/i.test(trimmed)) || (/"config"\s*:/.test(trimmed) && /"fuzz"/i.test(trimmed))) return 'ffuf';
    if (/"results"\s*:\s*\[/.test(trimmed) && /"words"\s*:/.test(trimmed) && /"status"\s*:/.test(trimmed)) return 'ffuf';
    if (/"poc_type"\s*:|"inject_type"\s*:|"dalfox_version"\s*:/.test(trimmed)) return 'dalfox';
    if (/"findings"\s*:\s*\[/.test(trimmed) && /"meta"\s*:\s*\{/.test(trimmed) && !/"schemaVersion"\s*:/.test(trimmed)) return 'dalfox';
    if (/"event"\s*:\s*"(?:AfterExecution|BeforeExecution|Initialized|Finished)"/.test(trimmed)) return 'schemathesis';
    if (/"failures"\s*:\s*\[/.test(trimmed) && (/"endpoint"\s*:|"check"\s*:|"status_code"\s*:/.test(trimmed))) return 'schemathesis';
    if (/"vulnerabilities"\s*:\s*\{/.test(trimmed)) return 'wapiti';
    if (/"vulnerabilities"\s*:\s*\[/.test(trimmed)) return 'nikto';
    if (/"tests"\s*:\s*\[|"testResults"\s*:\s*\[/.test(trimmed)) return 'test-receipt';
    if (/"dbms"\s*:/.test(trimmed) && (/"parameter"\s*:|"param"\s*:|"technique"\s*:/.test(trimmed))) return 'sqlmap';
    return 'sarif';
  }

  if (/^[ \t]*\{[^\r\n]{0,4096}"template-id"[ \t]*:/m.test(trimmed)) {
    return 'nuclei';
  }
  if (/^[ \t]*\{[^\r\n]{0,4096}"DetectorName"[ \t]*:/m.test(trimmed)) {
    return 'trufflehog';
  }
  if (/Parameter:\s*[^\s(]+\s*\(/i.test(trimmed) || /back-end DBMS:/i.test(trimmed) || /^"?Target URL"?\s*,\s*"?Place"?\s*,\s*"?Parameter"?/im.test(trimmed)) {
    return 'sqlmap';
  }
  if (/^\[POC\]\[[VR]\]/im.test(trimmed)) {
    return 'dalfox';
  }
  throw new Error('Unable to detect scanner output format; pass explicit format hint');
}

function ingestText(rawText, options = {}) {
  assertBoundedText(rawText, 'scanner report');
  const format = detectFormat(rawText, options.format);
  switch (format) {
    case 'sarif': return ingestSarifText(rawText, options);
    case 'zap':
    case 'zap-json':
    case 'zap-xml': return ingestZapText(rawText, options);
    case 'burp':
    case 'burp-xml': return ingestBurpXmlText(rawText, options);
    case 'nuclei':
    case 'nuclei-json':
    case 'nuclei-jsonl': return ingestNucleiJsonlText(rawText, options);
    case 'schemathesis': return ingestSchemathesisText(rawText, options);
    case 'ffuf': return ingestFfufJsonText(rawText, options);
    case 'dalfox': return ingestDalfoxJsonText(rawText, options);
    case 'sqlmap': return ingestSqlmapText(rawText, options);
    case 'nikto':
    case 'nikto-xml':
    case 'wapiti':
    case 'wapiti-xml':
    case 'nikto-wapiti': return ingestNiktoWapitiText(rawText, options);
    case 'sbom':
    case 'cyclonedx':
    case 'spdx':
    case 'trivy':
    case 'grype':
    case 'syft': return ingestSbomJsonText(rawText, options);
    case 'trufflehog':
    case 'trufflehog-json':
    case 'trufflehog-jsonl': return ingestTrufflehogText(rawText, options);
    case 'bandit':
    case 'bandit-json': return ingestBanditJsonText(rawText, options);
    case 'test-receipt':
    case 'junit':
    case 'jest':
    case 'vitest':
    case 'pytest':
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
