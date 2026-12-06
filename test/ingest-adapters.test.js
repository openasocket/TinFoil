'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { detectFormat, ingestText, ingestFile } = require('../engine/ingest');
const { ingestSarifText, ingestSarifFile } = require('../engine/ingest/sarif');
const {
  MAX_INGEST_BYTES,
  assertBoundedText,
  assertSafeXml,
  buildCanonicalFinding,
  decodeXmlEntities,
  decodeXmlText,
  defaultCvssForSeverity,
  extractXmlBlocks,
  extractXmlTagText,
  inferOwaspFromCwe,
  inferSinkFromCwe,
  normalizeCweList,
  normalizeRoutePath,
  normalizeSeverity,
  parseBoundedJson,
  parseXmlAttrs,
} = require('../engine/ingest/common');

// ---------------------------------------------------------------------------
// 1. sqlmap adapter (JSON, CSV, raw logs, multi-param, non-vulnerable, malformed)
// ---------------------------------------------------------------------------
test('sqlmap: JSON variants (array, vulnerabilities[], data[], single object) and empty/non-vulnerable JSON', () => {
  const arr = JSON.stringify([
    { url: 'http://127.0.0.1:3000/orders', method: 'GET', parameter: 'id', dbms: 'PostgreSQL', technique: 'boolean-based blind' },
    { target: 'http://127.0.0.1:3000/login', place: 'POST', param: 'user', title: 'time-based blind' },
    { parameter: 'ignored', vulnerable: false },
    { parameter: 'alsoIgnored', status: 'not vulnerable' },
    null,
  ]);
  const rArr = ingestText(arr, { format: 'sqlmap' });
  assert.equal(rArr.format, 'sqlmap-json');
  assert.equal(rArr.findings.length, 2);
  assert.equal(rArr.findings[0].location.param, 'id');
  assert.equal(rArr.findings[0].location.route, '/orders');
  assert.equal(rArr.findings[0].severity, 'critical');
  assert.equal(rArr.findings[0].verification, 'dast-confirmed');
  assert.match(rArr.findings[0].evidence.summary, /boolean-based blind on PostgreSQL/);
  assert.equal(rArr.findings[1].location.param, 'user');
  assert.equal(rArr.findings[1].location.method, 'POST');

  const wrappedVulns = JSON.stringify({ vulnerabilities: [{ param: 'q', url: 'http://127.0.0.1/s', dbms: 'MySQL' }] });
  assert.equal(ingestText(wrappedVulns, { format: 'sqlmap' }).findings.length, 1);

  const wrappedData = JSON.stringify({ data: [{ parameter: 'pid', url: 'http://127.0.0.1/p' }] });
  assert.equal(ingestText(wrappedData, { format: 'sqlmap' }).findings.length, 1);

  const singleObj = JSON.stringify({ parameter: 'sku', dbms: 'SQLite', url: 'http://127.0.0.1/items' });
  assert.equal(ingestText(singleObj, { format: 'sqlmap' }).findings.length, 1);

  // Non-vulnerable / empty JSON produces 0 findings (no phantom findings)
  assert.equal(ingestText('{}', { format: 'sqlmap' }).findings.length, 0);
  assert.equal(ingestText('[]', { format: 'sqlmap' }).findings.length, 0);
  assert.equal(ingestText(JSON.stringify({ vulnerabilities: [] }), { format: 'sqlmap' }).findings.length, 0);
  assert.equal(ingestText(JSON.stringify({ vulnerable: false, parameter: 'id' }), { format: 'sqlmap' }).findings.length, 0);
});

test('sqlmap: CSV format with multi-param, quoted techniques, and non-injectable rows', () => {
  const csv = [
    'Target URL,Place,Parameter,Technique(s),Note(s)',
    'http://127.0.0.1:3000/orders,GET,id,"B,E,U","PostgreSQL ""15"""',
    'http://127.0.0.1:3000/search,POST,query,T,',
    'http://127.0.0.1:3000/health,GET,,,not injectable',
    'http://127.0.0.1:3000/ping,GET,x,B,not vulnerable',
  ].join('\n');
  const res = ingestText(csv); // auto-detected!
  assert.equal(res.format, 'sqlmap-csv');
  assert.equal(res.findings.length, 2);
  assert.equal(res.findings[0].location.route, '/orders');
  assert.equal(res.findings[0].location.method, 'GET');
  assert.equal(res.findings[0].location.param, 'id');
  assert.match(res.findings[0].evidence.summary, /B,E,U/);
  assert.equal(res.findings[1].location.route, '/search');
  assert.equal(res.findings[1].location.method, 'POST');
  assert.equal(res.findings[1].location.param, 'query');
});

test('sqlmap: raw text log multi-URL multi-parameter, non-vulnerable log, and malformed inputs', () => {
  const log = [
    "[INFO] testing URL 'http://127.0.0.1:3000/api/orders'",
    'Parameter: id (GET)',
    '    Type: boolean-based blind',
    '    Title: AND boolean-based blind - WHERE or HAVING clause',
    'Parameter: sort (GET)',
    '    Type: error-based',
    "[INFO] testing URL 'http://127.0.0.1:3000/api/users'",
    'Parameter: role ((custom) POST)',
    '    Type: time-based blind',
    'back-end DBMS: MySQL >= 8.0',
  ].join('\n');
  const res = ingestText(log, { format: 'sqlmap' });
  assert.equal(res.format, 'sqlmap-log');
  assert.equal(res.findings.length, 3);
  assert.equal(res.findings[0].location.route, '/api/orders');
  assert.equal(res.findings[0].location.param, 'id');
  assert.match(res.findings[0].evidence.summary, /boolean-based blind.*MySQL >= 8\.0/);
  assert.equal(res.findings[1].location.route, '/api/orders');
  assert.equal(res.findings[1].location.param, 'sort');
  assert.equal(res.findings[2].location.route, '/api/users');
  assert.equal(res.findings[2].location.param, 'role');

  // Non-vulnerable log and empty input -> 0 findings
  const cleanLog = "[WARNING] all tested parameters do not appear to be injectable\n[*] ending @ 12:00:00";
  assert.equal(ingestText(cleanLog, { format: 'sqlmap' }).findings.length, 0);
  assert.equal(ingestText('   ', { format: 'sqlmap' }).findings.length, 0);

  // Malformed JSON and hostile inputs
  assert.throws(() => ingestText('{invalid', { format: 'sqlmap' }), /Invalid JSON/i);
  assert.equal(ingestText('null', { format: 'sqlmap' }).findings.length, 0);
  assert.equal(ingestText('{"vulnerabilities":null}', { format: 'sqlmap' }).findings.length, 0);
  assert.throws(() => ingestText('Parameter: id (GET)\0', { format: 'sqlmap' }), /NUL/i);
});

// ---------------------------------------------------------------------------
// 2. Schemathesis adapter (JUnit XML, JSON, NDJSON event stream, passing runs)
// ---------------------------------------------------------------------------
test('schemathesis: JUnit XML with failures, errors, and clean passing run', () => {
  const xml = [
    '<testsuite name="schemathesis" tests="3" failures="1" errors="1">',
    '  <testcase name="POST /api/orders">',
    '    <failure message="Received 500 Internal Server Error">Unhandled exception</failure>',
    '  </testcase>',
    '  <testcase name="GET /api/items">',
    '    <error>Response schema conformance violated</error>',
    '  </testcase>',
    '  <testcase name="GET /health"/>',
    '</testsuite>',
  ].join('\n');
  const res = ingestText(xml); // auto-detected as schemathesis!
  assert.equal(res.format, 'schemathesis-junit');
  assert.equal(res.findings.length, 2);
  assert.equal(res.findings[0].severity, 'high');
  assert.equal(res.findings[0].location.method, 'POST');
  assert.equal(res.findings[0].location.route, '/api/orders');
  assert.equal(res.findings[1].severity, 'medium');
  assert.equal(res.findings[1].location.method, 'GET');
  assert.equal(res.findings[1].location.route, '/api/items');

  const cleanXml = '<testsuite name="schemathesis" tests="2" failures="0"><testcase name="GET /health"/><testcase name="GET /ping"/></testsuite>';
  assert.equal(ingestText(cleanXml, { format: 'schemathesis' }).findings.length, 0);

  const xxe = '<!DOCTYPE x [<!ENTITY e "boom">]><testsuite name="schemathesis"><testcase/></testsuite>';
  assert.throws(() => ingestText(xxe, { format: 'schemathesis' }), /XXE\/DTD/i);
});

test('schemathesis: JSON report (failures[], results[], array) & NDJSON event stream variants', () => {
  const jsonReport = JSON.stringify({
    results: [
      { endpoint: '/api/health', method: 'GET', status: 'success', status_code: 200 },
      { endpoint: '/api/skip', method: 'GET', status: 'skipped' },
      { endpoint: '/api/orders', method: 'POST', status: 'failure', status_code: 500, check: 'not_a_server_error', parameter: 'qty' },
      { path: '/api/users', method: 'PUT', status: 'failure', status_code: 400, check: 'response_schema_conformance', message: 'Missing required field id' },
      null,
    ],
  });
  const rJson = ingestText(jsonReport, { format: 'schemathesis' });
  assert.equal(rJson.format, 'schemathesis-json');
  assert.equal(rJson.findings.length, 2);
  assert.equal(rJson.findings[0].severity, 'high');
  assert.equal(rJson.findings[0].location.param, 'qty');
  assert.equal(rJson.findings[1].severity, 'medium');
  assert.equal(rJson.findings[1].location.route, '/api/users');

  // Top-level array, single failure object, empty object + clean passing run
  assert.equal(ingestText(JSON.stringify([{ status: 'passed', endpoint: '/ok' }]), { format: 'schemathesis' }).findings.length, 0);
  assert.equal(ingestText(JSON.stringify({ failures: [] }), { format: 'schemathesis' }).findings.length, 0);
  assert.equal(ingestText(JSON.stringify({ endpoint: '/single', check: 'not_a_server_error', status_code: 500 }), { format: 'schemathesis' }).findings.length, 1);
  assert.equal(ingestText(JSON.stringify({}), { format: 'schemathesis' }).findings.length, 0);

  // NDJSON event stream with nested AfterExecution checks
  const ndjson = [
    JSON.stringify({ event: 'Initialized', schema_location: 'http://127.0.0.1:3000/openapi.json' }),
    JSON.stringify({
      event: 'AfterExecution',
      status: 'success',
      result: { endpoint: '/health', method: 'GET', checks: [{ name: 'not_a_server_error', value: 'success' }] },
    }),
    JSON.stringify({
      event: 'AfterExecution',
      status: 'failure',
      result: {
        endpoint: '/api/checkout',
        method: 'POST',
        checks: [
          { name: 'response_headers', value: 'success' },
          { name: 'not_a_server_error', value: 'failure', message: 'Received 500', response: { status_code: 500 } },
          { name: 'content_type_conformance', value: 'failure', message: 'Wrong content-type', response: { status_code: 415 } },
        ],
      },
    }),
    JSON.stringify({
      event: 'AfterExecution',
      status: 'error',
      result: { endpoint: '/api/crash', method: 'DELETE', status_code: 502, message: 'Bad gateway' },
    }),
    JSON.stringify({ event: 'Finished' }),
  ].join('\n');
  const rNdjson = ingestText(ndjson); // auto-detected!
  assert.equal(rNdjson.format, 'schemathesis-ndjson');
  assert.equal(rNdjson.findings.length, 3);
  assert.equal(rNdjson.findings[0].severity, 'high');
  assert.equal(rNdjson.findings[0].location.route, '/api/checkout');
  assert.equal(rNdjson.findings[1].severity, 'medium');
  assert.equal(rNdjson.findings[2].severity, 'high');
  assert.equal(rNdjson.findings[2].location.route, '/api/crash');

  assert.throws(() => ingestText('null', { format: 'schemathesis' }), /expected JSON object/i);
  assert.throws(() => ingestText('{bad json', { format: 'schemathesis' }), /Invalid JSON/i);
});

// ---------------------------------------------------------------------------
// 3. Nikto & Wapiti adapter (JSON & XML for both, missing fields, empty scans)
// ---------------------------------------------------------------------------
test('nikto-wapiti: Nikto JSON & XML (missing severity/OSVDB + empty scans)', () => {
  const niktoJson = JSON.stringify([
    {
      host: '127.0.0.1',
      vulnerabilities: [
        { id: '999990', OSVDB: '3233', method: 'GET', url: '/admin', msg: 'Directory indexing found', severity: 'high' },
        { id: '999991', OSVDB: '0', uri: '/robots.txt', message: 'Robots file exposes paths' },
        { id: '999992' },
        null,
      ],
    },
  ]);
  const rJson = ingestText(niktoJson); // auto-detected as nikto!
  assert.equal(rJson.format, 'nikto-json');
  assert.equal(rJson.findings.length, 3);
  assert.equal(rJson.findings[0].severity, 'high');
  assert.match(rJson.findings[0].evidence.summary, /OSVDB-3233/);
  assert.equal(rJson.findings[1].severity, 'medium');
  assert.ok(!rJson.findings[1].evidence.summary.includes('OSVDB-0'));
  assert.equal(rJson.findings[2].location.route, '/');
  assert.match(rJson.findings[2].title, /Nikto finding 999992/);

  // Empty Nikto JSON
  assert.equal(ingestText(JSON.stringify({ vulnerabilities: [] }), { format: 'nikto' }).findings.length, 0);

  // Nikto XML
  const niktoXml = [
    '<niktoscan version="2.5.0">',
    '  <scandetails targetip="127.0.0.1">',
    '    <item id="101" osvdbid="3092" method="GET" severity="low">',
    '      <description><![CDATA[X-Frame-Options header is not present]]></description>',
    '      <uri><![CDATA[/login]]></uri>',
    '    </item>',
    '    <item id="102" osvdbid="0">',
    '      <description>Server leaks version banner</description>',
    '      <namelink>http://127.0.0.1:3000/</namelink>',
    '    </item>',
    '  </scandetails>',
    '</niktoscan>',
  ].join('\n');
  const rXml = ingestText(niktoXml); // auto-detected!
  assert.equal(rXml.format, 'nikto-xml');
  assert.equal(rXml.findings.length, 2);
  assert.equal(rXml.findings[0].severity, 'low');
  assert.equal(rXml.findings[0].location.route, '/login');
  assert.match(rXml.findings[0].evidence.summary, /OSVDB-3092/);
  assert.equal(rXml.findings[1].severity, 'medium');
  assert.equal(rXml.findings[1].location.route, '/');

  // Empty Nikto XML
  assert.equal(ingestText('<niktoscan><scandetails/></niktoscan>', { format: 'nikto' }).findings.length, 0);
});

test('nikto-wapiti: Wapiti JSON & XML (levels 0-4, missing level, empty scans, XXE)', () => {
  const wapitiJson = JSON.stringify({
    vulnerabilities: {
      'Command execution': [{ path: '/run', method: 'POST', parameter: 'cmd', level: 4, cwe: 'CWE-78', info: 'OS command injection' }],
      'Cross Site Scripting': [{ path: '/search', method: 'GET', parameter: 'q', level: 2, info: 'Reflected XSS' }],
      'Content Security Policy': [{ path: '/', level: 1, info: 'Missing CSP' }],
      'Banner': [{ path: '/', level: 0, info: 'Server header' }],
      'Misconfig': [{ path: '/cfg', info: 'No level set' }],
      'EmptyCategory': 'not-an-array',
    },
  });
  const rWapJson = ingestText(wapitiJson); // auto-detected!
  assert.equal(rWapJson.format, 'wapiti-json');
  assert.equal(rWapJson.findings.length, 5);
  assert.deepEqual(rWapJson.findings.map((f) => f.severity), ['critical', 'medium', 'low', 'info', 'medium']);
  assert.deepEqual(rWapJson.findings[0].cwe, ['CWE-78']);

  // Empty Wapiti JSON
  assert.equal(ingestText(JSON.stringify({ vulnerabilities: {} }), { format: 'wapiti' }).findings.length, 0);

  // Wapiti XML
  const wapitiXml = [
    '<report type="security">',
    '  <vulnerabilities>',
    '    <vulnerability name="SQL Injection">',
    '      <description>CWE-89 SQLi possible</description>',
    '      <solution>Use parameterized statements</solution>',
    '      <entries>',
    '        <entry>',
    '          <method>POST</method>',
    '          <path>/api/orders</path>',
    '          <level>3</level>',
    '          <parameter>orderId</parameter>',
    '          <info>SQL injection in orderId</info>',
    '        </entry>',
    '      </entries>',
    '    </vulnerability>',
    '  </vulnerabilities>',
    '</report>',
  ].join('\n');
  const rWapXml = ingestText(wapitiXml); // auto-detected!
  assert.equal(rWapXml.format, 'wapiti-xml');
  assert.equal(rWapXml.findings.length, 1);
  assert.equal(rWapXml.findings[0].severity, 'high');
  assert.deepEqual(rWapXml.findings[0].cwe, ['CWE-89']);
  assert.equal(rWapXml.findings[0].location.param, 'orderId');
  assert.match(rWapXml.findings[0].remediation.rootFix, /parameterized/i);

  // Empty Wapiti XML + XXE + null JSON
  assert.equal(ingestText('<report type="security"><vulnerabilities/></report>', { format: 'wapiti' }).findings.length, 0);
  assert.throws(() => ingestText('<!DOCTYPE a><niktoscan/>', { format: 'nikto' }), /XXE\/DTD/i);
  assert.throws(() => ingestText('null', { format: 'nikto' }), /expected JSON object/i);
});

// ---------------------------------------------------------------------------
// 4. SBOM / SCA adapter (CycloneDX, SPDX, Trivy, Grype, fallbacks, empty)
// ---------------------------------------------------------------------------
test('sbom: CycloneDX JSON with components, ratings fallback, and empty SBOM', () => {
  const cdx = JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    components: [
      { name: 'lodash', version: '4.17.15', purl: 'pkg:npm/lodash@4.17.15', licenses: [{ license: { id: 'MIT' } }] },
      { name: 'express', version: '4.18.2', licenses: [{ expression: 'MIT' }] },
      { name: 'custom-pkg', version: '1.0.0', licenses: [{ license: { name: 'Proprietary' } }] },
      null,
    ],
    vulnerabilities: [
      {
        id: 'CVE-2021-9999',
        description: 'Critical RCE',
        cwes: [94],
        ratings: [
          { score: 5.0 },
          { score: 9.8, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
        ],
        recommendation: 'Upgrade to 2.0.0',
      },
      {
        id: 'CVE-2021-0001',
        description: 'No CVSS or severity provided',
        ratings: [],
      },
      {
        id: 'CVE-2021-0002',
        ratings: [{}, { severity: 'low' }],
      },
    ],
  });
  const res = ingestText(cdx); // auto-detected!
  assert.equal(res.format, 'cyclonedx-json');
  assert.equal(res.components.length, 3);
  assert.deepEqual(res.components[0].licenses, ['MIT']);
  assert.deepEqual(res.components[1].licenses, ['MIT']);
  assert.deepEqual(res.components[2].licenses, ['Proprietary']);
  assert.equal(res.findings.length, 3);
  // Missing severity derives critical from highest rating score (9.8)
  assert.equal(res.findings[0].severity, 'critical');
  assert.equal(res.findings[0].cvss.score, 9.8);
  assert.deepEqual(res.findings[0].cwe, ['CWE-94']);
  // Missing both severity and score defaults to medium / 5.3
  assert.equal(res.findings[1].severity, 'medium');
  assert.equal(res.findings[1].cvss.score, 5.3);
  assert.deepEqual(res.findings[1].cwe, ['CWE-1104']);
  assert.equal(res.findings[2].severity, 'low');

  // Empty CycloneDX
  const emptyCdx = ingestText(JSON.stringify({ bomFormat: 'CycloneDX', components: [], vulnerabilities: [] }));
  assert.equal(emptyCdx.components.length, 0);
  assert.equal(emptyCdx.findings.length, 0);
});

test('sbom: SPDX JSON, Trivy JSON, Grype JSON, and error handling', () => {
  // SPDX
  const spdx = JSON.stringify({
    spdxVersion: 'SPDX-2.3',
    packages: [
      {
        name: 'openssl',
        versionInfo: '3.0.10',
        licenseConcluded: 'Apache-2.0',
        externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:generic/openssl@3.0.10' }],
      },
      { name: 'zlib', versionInfo: '1.2.13' },
    ],
  });
  const rSpdx = ingestText(spdx); // auto-detected!
  assert.equal(rSpdx.format, 'spdx-json');
  assert.equal(rSpdx.components.length, 2);
  assert.equal(rSpdx.components[0].purl, 'pkg:generic/openssl@3.0.10');
  assert.deepEqual(rSpdx.components[0].licenses, ['Apache-2.0']);
  assert.equal(rSpdx.findings.length, 0);

  // Trivy JSON
  const trivy = JSON.stringify({
    SchemaVersion: 2,
    Results: [
      {
        Target: 'package-lock.json',
        Packages: [{ Name: 'minimist', Version: '1.2.5', Licenses: ['MIT'], Identifier: { PURL: 'pkg:npm/minimist@1.2.5' } }],
        Vulnerabilities: [
          {
            VulnerabilityID: 'CVE-2021-44906',
            PkgName: 'minimist',
            InstalledVersion: '1.2.5',
            FixedVersion: '1.2.6',
            Title: 'Prototype pollution',
            Severity: 'CRITICAL',
            CweIDs: ['CWE-1321'],
            CVSS: { nvd: { V3Score: 9.8, V3Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } },
          },
          {
            VulnerabilityID: 'CVE-2022-0001',
            PkgName: 'foo',
            InstalledVersion: '0.1.0',
            Severity: 'UNKNOWN',
            CVSS: { ghsa: { V2Score: 6.5 } },
          },
        ],
      },
      { Target: 'Dockerfile', Vulnerabilities: null },
    ],
  });
  const rTrivy = ingestText(trivy); // auto-detected!
  assert.equal(rTrivy.format, 'trivy-json');
  assert.equal(rTrivy.tools[0], 'trivy');
  assert.equal(rTrivy.components.length, 2);
  assert.equal(rTrivy.findings.length, 2);
  assert.equal(rTrivy.findings[0].severity, 'critical');
  assert.equal(rTrivy.findings[0].cvss.score, 9.8);
  assert.match(rTrivy.findings[0].remediation.rootFix, /1\.2\.6/);
  assert.equal(rTrivy.findings[1].severity, 'medium');
  assert.equal(rTrivy.findings[1].cvss.score, 6.5);

  // Grype JSON
  const grype = JSON.stringify({
    descriptor: { name: 'grype' },
    matches: [
      {
        vulnerability: {
          id: 'CVE-2020-8203',
          severity: 'High',
          description: 'Prototype pollution in lodash',
          cvss: [{ version: '3.1', vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H', metrics: { baseScore: 7.4 } }],
          fix: { versions: ['4.17.19'], state: 'fixed' },
        },
        artifact: {
          name: 'lodash',
          version: '4.17.15',
          purl: 'pkg:npm/lodash@4.17.15',
          licenses: ['MIT'],
          locations: [{ path: 'package-lock.json' }],
        },
      },
      {
        vulnerability: { id: 'CVE-2020-0002', severity: 'Negligible' },
        artifact: { name: 'lodash', version: '4.17.15' },
      },
      {
        vulnerability: { id: 'CVE-2020-0003', severity: 'Unknown' },
        artifact: { name: 'bar', version: '1.0.0' },
      },
    ],
  });
  const rGrype = ingestText(grype); // auto-detected!
  assert.equal(rGrype.format, 'grype-json');
  assert.equal(rGrype.tools[0], 'grype');
  assert.equal(rGrype.components.length, 2); // lodash deduplicated
  assert.equal(rGrype.findings.length, 3);
  assert.equal(rGrype.findings[0].severity, 'high');
  assert.equal(rGrype.findings[0].cvss.score, 7.4);
  assert.match(rGrype.findings[0].remediation.rootFix, /4\.17\.19/);
  assert.equal(rGrype.findings[1].severity, 'info');
  assert.equal(rGrype.findings[2].severity, 'medium');

  // Empty Grype & invalid SBOM
  assert.equal(ingestText(JSON.stringify({ matches: [] }), { format: 'grype' }).findings.length, 0);
  assert.throws(() => ingestText(JSON.stringify({ unknown: true }), { format: 'sbom' }), /Unrecognized SBOM/i);
  assert.throws(() => ingestText('[]', { format: 'sbom' }), /Unrecognized SBOM/i);
});

// ---------------------------------------------------------------------------
// 5. Secondary formats & edge cases: ZAP, Burp, Nuclei, Dalfox, ffuf, test-receipt
// ---------------------------------------------------------------------------
test('zap: multi-site JSON, single-site object, riskdesc fallback, and ZAP XML', () => {
  const zapMulti = JSON.stringify({
    '@programName': 'OWASP ZAP',
    site: [
      {
        '@name': 'http://127.0.0.1:3000',
        alerts: [
          { name: 'Info leak', riskcode: '0', confidence: '1', cweid: '-1', desc: 'Informational banner' },
          { alert: 'Low risk', riskcode: '1', confidence: '2', cweid: '200', instances: [{ uri: 'http://127.0.0.1:3000/a', method: 'GET' }] },
        ],
      },
      {
        '@name': 'http://127.0.0.1:4000',
        alerts: [
          { name: 'Med alert', riskdesc: 'Medium (High)', confidence: '3', cweid: '0', instances: [{ uri: 'http://127.0.0.1:4000/b', evidence: 'matched' }] },
          { name: 'High via riskdesc', riskdesc: 'High (Medium)', confidence: '1', instances: [] },
        ],
      },
    ],
  });
  const rMulti = ingestText(zapMulti); // auto-detected!
  assert.equal(rMulti.format, 'zap-json');
  assert.equal(rMulti.findings.length, 4);
  assert.deepEqual(rMulti.findings.map((f) => f.severity), ['info', 'low', 'medium', 'high']);
  assert.equal(rMulti.findings[0].verification, 'unconfirmed');
  assert.deepEqual(rMulti.findings[0].cwe, []); // -1 ignored
  assert.deepEqual(rMulti.findings[2].cwe, []); // 0 ignored
  assert.equal(rMulti.findings[2].verification, 'dast-confirmed');

  // Single-site object variant & sites[] variant
  const zapSingleSite = JSON.stringify({
    site: { '@name': 'http://127.0.0.1:3000', alerts: [{ name: 'CSRF', riskcode: '2', confidence: '2' }] },
  });
  assert.equal(ingestText(zapSingleSite, { format: 'zap' }).findings.length, 1);

  const zapSitesArr = JSON.stringify({
    sites: [{ '@name': 'http://127.0.0.1:3000', alerts: [{ name: 'HSTS', riskcode: '1', confidence: '3' }] }],
  });
  assert.equal(ingestText(zapSitesArr).findings.length, 1);

  // ZAP XML with self-closing tag edge case + entities + missing riskcode
  const zapXml = [
    '<OWASPZAPReport>',
    '  <site name="http://127.0.0.1:3000">',
    '    <alerts>',
    '      <alertitem>',
    '        <alert>Cross-Domain Misconfiguration &amp; CORS</alert>',
    '        <riskcode>2</riskcode>',
    '        <confidence>3</confidence>',
    '        <cweid>942</cweid>',
    '        <desc>Access-Control-Allow-Origin: *</desc>',
    '        <solution/>',
    '        <instances><instance><uri>http://127.0.0.1:3000/api</uri><method>GET</method><param>origin</param><evidence>ACAO: *</evidence></instance></instances>',
    '      </alertitem>',
    '      <alertitem>',
    '        <name>Header Missing</name>',
    '        <riskdesc>Low (Medium)</riskdesc>',
    '        <confidence>1</confidence>',
    '        <solution>Set strict headers</solution>',
    '      </alertitem>',
    '    </alerts>',
    '  </site>',
    '</OWASPZAPReport>',
  ].join('\n');
  const rXml = ingestText(zapXml); // auto-detected!
  assert.equal(rXml.format, 'zap-xml');
  assert.equal(rXml.findings.length, 2);
  assert.equal(rXml.findings[0].title, 'Cross-Domain Misconfiguration & CORS');
  assert.equal(rXml.findings[0].remediation.rootFix, ''); // self-closing <solution/> did not swallow next tag!
  assert.equal(rXml.findings[0].verification, 'dast-confirmed');
  assert.equal(rXml.findings[1].severity, 'low');
  assert.equal(rXml.findings[1].verification, 'unconfirmed');
  assert.equal(rXml.findings[1].remediation.rootFix, 'Set strict headers');

  assert.throws(() => ingestText('null', { format: 'zap' }), /expected JSON object/i);
});

test('burp: base64 CDATA, plain request, confidence levels, Information severity, fallbacks', () => {
  const tmpRaw = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-burp-adv-'));
  const b64Req = Buffer.from('POST /transfer HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\namount=100').toString('base64');
  const burpXml = [
    '<issues>',
    '  <issue>',
    '    <name><![CDATA[CSRF on /transfer]]></name>',
    '    <severity>High</severity>',
    '    <confidence>Firm</confidence>',
    '    <location>/transfer</location>',
    '    <issueBackground>Cross-site request forgery</issueBackground>',
    '    <remediationBackground>Use anti-CSRF tokens</remediationBackground>',
    '    <vulnerabilityClassifications>CWE-352</vulnerabilityClassifications>',
    `    <request base64="true"><![CDATA[${b64Req}]]></request>`,
    '  </issue>',
    '  <issue>',
    '    <name>Verbose Server Header</name>',
    '    <severity>Information</severity>',
    '    <confidence>Tentative</confidence>',
    '    <path>/status</path>',
    '    <issueDetail>Server banner exposed</issueDetail>',
    '    <request base64="false"><![CDATA[GET /status HTTP/1.1]]></request>',
    '  </issue>',
    '</issues>',
  ].join('\n');

  const res = ingestText(burpXml, { rawDir: tmpRaw }); // auto-detected!
  assert.equal(res.format, 'burp-xml');
  assert.equal(res.findings.length, 2);
  assert.equal(res.findings[0].verification, 'dast-confirmed');
  assert.deepEqual(res.findings[0].cwe, ['CWE-352']);
  assert.equal(res.findings[0].location.route, '/transfer');
  assert.match(res.findings[0].evidence.rawRef, /^\.security-audit\/raw\/burp-trace-1-/);
  // Verify raw trace decoded properly from CDATA-wrapped base64
  const files = fs.readdirSync(tmpRaw).sort();
  assert.equal(files.length, 2);
  const trace1 = fs.readFileSync(path.join(tmpRaw, files[0]), 'utf8');
  assert.match(trace1, /POST \/transfer HTTP\/1\.1/);
  // Second issue: Information -> info, Tentative -> unconfirmed
  assert.equal(res.findings[1].severity, 'info');
  assert.equal(res.findings[1].verification, 'unconfirmed');
  const trace2 = fs.readFileSync(path.join(tmpRaw, files[1]), 'utf8');
  assert.equal(trace2, 'GET /status HTTP/1.1');
});

test('nuclei: JSONL + JSON array + pretty JSON + all 5 severities + template metadata', () => {
  const jsonl = [
    '# comment line ignored',
    JSON.stringify({ 'template-id': 't-info', info: { name: 'Info', severity: 'info' }, host: 'http://127.0.0.1:3000/i' }),
    JSON.stringify({ 'template-id': 't-low', info: { name: 'Low', severity: 'low', classification: { 'cwe-id': 'CWE-200' } }, url: 'http://127.0.0.1:3000/l' }),
    JSON.stringify({ 'template-id': 't-med', info: { name: 'Med', severity: 'medium', remediation: 'Fix headers' }, 'matched-at': 'http://127.0.0.1:3000/m', type: 'http', request: 'POST /m HTTP/1.1\r\nHost: x' }),
    JSON.stringify({ 'template-id': 't-high', info: { name: 'High', severity: 'high', classification: { 'cvss-score': '', 'cvss-metrics': 'CVSS:3.1/...' } }, 'matched-at': 'http://127.0.0.1:3000/h', type: 'http', request: 'INVALID_VERB /h' }),
    JSON.stringify({ 'template-id': 't-crit', info: { name: 'Crit', severity: 'critical', description: 'RCE matched' }, 'matcher-name': 'rce-check', 'matched-at': 'http://127.0.0.1:3000/c' }),
  ].join('\n');
  const rJsonl = ingestText(jsonl); // auto-detected!
  assert.equal(rJsonl.format, 'nuclei-jsonl');
  assert.equal(rJsonl.findings.length, 5);
  assert.deepEqual(rJsonl.findings.map((f) => f.severity), ['info', 'low', 'medium', 'high', 'critical']);
  assert.equal(rJsonl.findings[2].location.method, 'POST');
  assert.equal(rJsonl.findings[2].remediation.rootFix, 'Fix headers');
  assert.equal(rJsonl.findings[3].location.method, ''); // invalid HTTP verb rejected
  assert.equal(rJsonl.findings[3].cvss.score, 7.5); // empty cvss-score didn't turn into 0!

  // JSON array export
  const arr = JSON.stringify([
    { 'template-id': 'arr-1', info: { name: 'Arr Finding', severity: 'high' }, 'matched-at': 'http://127.0.0.1/a' },
    null,
  ]);
  const rArr = ingestText(arr); // auto-detected!
  assert.equal(rArr.format, 'nuclei-json');
  assert.equal(rArr.findings.length, 1);

  // Pretty-printed single JSON object
  const pretty = JSON.stringify({ 'template-id': 'pretty-1', info: { name: 'Pretty', severity: 'low' }, host: 'http://127.0.0.1/p' }, null, 2);
  const rPretty = ingestText(pretty, { format: 'nuclei' });
  assert.equal(rPretty.format, 'nuclei-json');
  assert.equal(rPretty.findings.length, 1);

  assert.equal(ingestText('   ', { format: 'nuclei' }).findings.length, 0);
});

test('dalfox: JSON variants (array, results[], single, JSONL) + plain PoC lines', () => {
  const wrapped = JSON.stringify({
    results: [
      { poc_type: 'verified', param: 'q', data: 'http://127.0.0.1:3000/search', inject_type: 'inHTML-none', method: 'GET' },
      { type: 'R', param: 'msg', url: 'http://127.0.0.1:3000/echo', inject_type: 'inATTR-double', method: 'POST' },
    ],
  });
  const rJson = ingestText(wrapped); // auto-detected!
  assert.equal(rJson.format, 'dalfox-json');
  assert.equal(rJson.findings.length, 2);
  assert.equal(rJson.findings[0].verification, 'dast-confirmed');
  assert.equal(rJson.findings[0].severity, 'high');
  assert.equal(rJson.findings[1].verification, 'unconfirmed');
  assert.equal(rJson.findings[1].severity, 'medium');

  // JSONL & single object & empty object
  const dalfoxJsonl = [
    JSON.stringify({ type: 'V', param: 'a', data: 'http://127.0.0.1/a' }),
    JSON.stringify({ type: 'R', param: 'b', data: 'http://127.0.0.1/b' }),
  ].join('\n');
  assert.equal(ingestText(dalfoxJsonl, { format: 'dalfox' }).findings.length, 2);
  assert.equal(ingestText(JSON.stringify({ type: 'V', param: 'x', data: 'http://127.0.0.1/x' }), { format: 'dalfox' }).findings.length, 1);
  assert.equal(ingestText('{}', { format: 'dalfox' }).findings.length, 0);

  // Plain PoC lines
  const poc = [
    '[*] Starting dalfox scan...',
    '[POC][V][GET][inHTML-none] http://127.0.0.1:3000/search?q=%3Cscript%3Ealert(1)%3C/script%3E',
    '[POC][R][POST][inATTR-double] http://127.0.0.1:3000/comment?body=test',
    '[V] Triggered XSS Payload: http://127.0.0.1:3000/profile?name=evil',
    '[R] Reflected param on /legacy?id=1',
  ].join('\n');
  const rPoc = ingestText(poc); // auto-detected!
  assert.equal(rPoc.format, 'dalfox-poc');
  assert.equal(rPoc.findings.length, 4);
  assert.equal(rPoc.findings[0].verification, 'dast-confirmed');
  assert.equal(rPoc.findings[0].location.param, 'q');
  assert.equal(rPoc.findings[1].verification, 'unconfirmed');
  assert.equal(rPoc.findings[1].location.method, 'POST');
  assert.equal(rPoc.findings[2].verification, 'dast-confirmed');
  assert.equal(rPoc.findings[2].location.param, 'name');
  assert.equal(rPoc.findings[3].verification, 'unconfirmed');

  assert.equal(ingestText('', { format: 'dalfox' }).findings.length, 0);
  assert.throws(() => ingestText('null', { format: 'dalfox' }), /expected JSON object/i);
});

test('ffuf: status-code/size filtering and sensitive vs non-sensitive endpoints', () => {
  const ffufDoc = JSON.stringify({
    commandline: 'ffuf -u http://127.0.0.1:3000/FUZZ',
    results: [
      { url: 'http://127.0.0.1:3000/.env', status: 200, length: 512, words: 40 },
      { url: 'http://127.0.0.1:3000/about', status: 200, length: 1200, words: 180 },
      { url: 'http://127.0.0.1:3000/redirect', status: 301, length: 0, words: 0 },
      { url: 'http://127.0.0.1:3000/soft404', status: 200, length: 42, words: 5 },
      { url: 'http://127.0.0.1:3000/missing', status: 404, length: 100, words: 12 },
      { url: 'http://127.0.0.1:3000/boom', status: 500, length: 100, words: 12 },
      null,
    ],
  });
  const rDefault = ingestText(ffufDoc); // auto-detected!
  assert.equal(rDefault.format, 'ffuf-json');
  assert.equal(rDefault.findings.length, 4); // 404 and 500 dropped
  assert.equal(rDefault.findings[0].severity, 'high');
  assert.deepEqual(rDefault.findings[0].cwe, ['CWE-200', 'CWE-862']);
  assert.equal(rDefault.findings[1].severity, 'low');
  assert.deepEqual(rDefault.findings[1].cwe, ['CWE-200']);

  // With optional size & status filtering
  const rFiltered = ingestText(ffufDoc, {
    format: 'ffuf',
    minLength: 10,
    excludeLengths: [42],
    excludeStatuses: [301],
  });
  assert.equal(rFiltered.findings.length, 2);
  assert.deepEqual(rFiltered.findings.map((f) => f.location.route), ['/.env', '/about']);

  assert.throws(() => ingestText('null', { format: 'ffuf' }), /expected JSON object/i);
});

test('test-receipt: JUnit XML (failure/error/skipped/pass), Jest/Vitest JSON, pytest JSON, generic JSON', () => {
  // JUnit XML with skipped test NOT marked verified-fixed
  const junit = [
    '<testsuites>',
    '  <testsuite name="security">',
    '    <testcase name="TF-001 CWE-89 sqli" file="test/sqli.test.js"><failure message="row leaked"/></testcase>',
    '    <testcase name="TF-002 CWE-78 cmdi"><error message="spawn succeeded"/></testcase>',
    '    <testcase name="TF-003 CWE-79 xss"><skipped/></testcase>',
    '    <testcase name="TF-004 CWE-22 traversal"/>',
    '    <testcase name="non-tf passing test"/>',
    '  </testsuite>',
    '</testsuites>',
  ].join('\n');
  const rJunit = ingestText(junit); // auto-detected!
  assert.equal(rJunit.format, 'junit-xml');
  assert.equal(rJunit.findings.length, 2);
  assert.equal(rJunit.findings[0].id, 'TF-001');
  assert.equal(rJunit.findings[0].location.file, 'test/sqli.test.js');
  assert.equal(rJunit.findings[1].id, 'TF-002');
  assert.match(rJunit.findings[1].evidence.summary, /spawn succeeded/);
  assert.deepEqual(rJunit.verifiedFixedIds, ['TF-004']); // TF-003 skipped NOT included!

  // Jest / Vitest JSON
  const jestJson = JSON.stringify({
    success: false,
    testResults: [
      {
        name: 'test/auth.test.js',
        assertionResults: [
          { fullName: 'auth TF-010 CWE-862 rejects unauthenticated admin', status: 'failed', failureMessages: ['Expected 401 got 200'], location: { line: 19 } },
          { fullName: 'auth TF-011 CWE-639 blocks IDOR', status: 'passed' },
          { fullName: 'auth TF-012 skipped check', status: 'pending' },
        ],
      },
    ],
  });
  const rJest = ingestText(jestJson); // auto-detected!
  assert.equal(rJest.format, 'jest-json');
  assert.equal(rJest.findings.length, 1);
  assert.equal(rJest.findings[0].id, 'TF-010');
  assert.deepEqual(rJest.findings[0].cwe, ['CWE-862']);
  assert.equal(rJest.findings[0].location.file, 'test/auth.test.js');
  assert.equal(rJest.findings[0].location.line, 19);
  assert.deepEqual(rJest.verifiedFixedIds, ['TF-011']);

  // pytest-json-report
  const pytestJson = JSON.stringify({
    tests: [
      { nodeid: 'tests/test_sec.py::test_TF-020_CWE-89', outcome: 'failed', lineno: 44, call: { longrepr: 'AssertionError: SQLi' } },
      { nodeid: 'tests/test_sec.py::test_TF-021_fixed', outcome: 'passed' },
      { nodeid: 'tests/test_sec.py::test_TF-022_skip', outcome: 'skipped' },
    ],
  });
  const rPytest = ingestText(pytestJson); // auto-detected!
  assert.equal(rPytest.format, 'test-receipt-json');
  assert.equal(rPytest.findings.length, 1);
  assert.equal(rPytest.findings[0].id, 'TF-020');
  assert.equal(rPytest.findings[0].location.file, 'tests/test_sec.py');
  assert.equal(rPytest.findings[0].location.line, 44);
  assert.deepEqual(rPytest.findings[0].tools, ['pytest']);
  assert.deepEqual(rPytest.verifiedFixedIds, ['TF-021']);

  // Generic JSON receipt
  const genericJson = JSON.stringify({
    results: [
      { findingId: 'TF-030', status: 'fixed' },
      { name: 'TF-031 repro', status: 'failed', cwe: ['CWE-918'], route: '/fetch', error: 'SSRF hit' },
    ],
  });
  const rGen = ingestText(genericJson, { format: 'test-receipt' });
  assert.equal(rGen.findings.length, 1);
  assert.deepEqual(rGen.verifiedFixedIds, ['TF-030']);

  assert.throws(() => ingestText('null', { format: 'test-receipt' }), /expected JSON object/i);
});

// ---------------------------------------------------------------------------
// 6. SARIF 2.1.0, common.js, index.js auto-detection, thresholds & hostile inputs
// ---------------------------------------------------------------------------
test('sarif: multi-run, security-severity thresholds (<4, 4-6.9, 7-8.9, >=9.0, 0.0), missing locations/URIs, ruleIndex', () => {
  const sarif = JSON.stringify({
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      null,
      {
        tool: {
          driver: {
            name: 'CodeQL',
            rules: [
              { id: 'r-info', properties: { 'security-severity': '0.0' } },
              { id: 'r-low', properties: { 'security-severity': '3.5', cwe: 'CWE-200' } },
              { id: 'r-med', properties: { 'security-severity': '5.8', cweid: '79' } },
              { id: 'r-high', properties: { 'security-severity': '8.2', tags: ['security', 'external/cwe/cwe-22'] } },
              { id: 'r-crit', properties: { 'security-severity': '9.4', cwe: ['CWE-89'] }, help: { text: 'Parameterize SQL' } },
              { id: 'r-noscore', defaultConfiguration: { level: 'error' }, shortDescription: { text: 'No numeric score' } },
            ],
          },
        },
        results: [
          { ruleId: 'r-info', level: 'warning', message: { text: 'Info item' } },
          { ruleId: 'r-low', level: 'warning', message: { text: 'Low item' } },
          { ruleId: 'r-med', message: { text: 'Med item' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'file:///Users/dev/secret.js' } } }] },
          { ruleIndex: 3, level: 'warning', message: { text: 'High via ruleIndex' }, locations: [{ physicalLocation: { artifactLocation: { uri: './src/fs.js' }, region: { startLine: 10, endLine: 15 } } }] },
          { ruleId: 'r-crit', level: 'error', message: { text: 'Crit item' } },
          { ruleId: 'r-noscore', message: { text: 'Default CVSS for high' } },
          null,
        ],
      },
      {
        tool: { driver: { name: 'OWASP ZAP' } },
        results: [
          {
            ruleId: 'CWE-79',
            level: 'note',
            properties: { 'security-severity': '3.1', method: 'GET', param: 'q' },
            message: { text: 'Reflected XSS' },
            locations: [{ physicalLocation: { artifactLocation: { uri: 'http://127.0.0.1:3000/search' } } }],
          },
        ],
      },
    ],
  });

  const res = ingestText(sarif); // auto-detected!
  assert.equal(res.format, 'sarif');
  assert.deepEqual(res.tools, ['codeql', 'owasp zap']);
  assert.equal(res.findings.length, 7);

  // Threshold verification: 0.0 -> info, 3.5 -> low, 5.8 -> medium, 8.2 -> high, 9.4 -> critical
  assert.equal(res.findings[0].severity, 'info');
  assert.equal(res.findings[1].severity, 'low');
  assert.equal(res.findings[2].severity, 'medium');
  assert.equal(res.findings[2].location.file, ''); // file:// absolute URI stripped!
  assert.equal(res.findings[3].severity, 'high');
  assert.deepEqual(res.findings[3].cwe, ['CWE-22']);
  assert.equal(res.findings[3].location.file, 'src/fs.js');
  assert.equal(res.findings[3].location.endLine, 15);
  assert.equal(res.findings[4].severity, 'critical');
  assert.equal(res.findings[4].remediation.rootFix, 'Parameterize SQL');
  // Missing security-severity must use defaultCvssForSeverity(high) = 7.5, NOT 0!
  assert.equal(res.findings[5].severity, 'high');
  assert.equal(res.findings[5].cvss.score, 7.5);
  // Second run: ZAP DAST tool + note with security-severity 3.1 -> low, dast-confirmed
  assert.equal(res.findings[6].severity, 'low');
  assert.equal(res.findings[6].verification, 'dast-confirmed');
  assert.equal(res.findings[6].location.route, '/search');

  assert.throws(() => ingestSarifText(JSON.stringify({ version: '2.1.0' })), /missing runs/i);
});

test('common.js: severity/CWE/OWASP/sink/route/XML entities/CDATA/control-bidi & hostile guards', () => {
  // normalizeSeverity full matrix
  assert.equal(normalizeSeverity('crit'), 'critical');
  assert.equal(normalizeSeverity('4'), 'critical');
  assert.equal(normalizeSeverity('error', 9.0), 'critical');
  assert.equal(normalizeSeverity('error', 7.5), 'high');
  assert.equal(normalizeSeverity('3'), 'high');
  assert.equal(normalizeSeverity('warning', 9.2), 'critical');
  assert.equal(normalizeSeverity('warning', 7.1), 'high');
  assert.equal(normalizeSeverity('warning', 5.0), 'medium');
  assert.equal(normalizeSeverity('warning', 2.0), 'low');
  assert.equal(normalizeSeverity('warning', 0.0), 'info');
  assert.equal(normalizeSeverity('moderate'), 'medium');
  assert.equal(normalizeSeverity('low'), 'low');
  assert.equal(normalizeSeverity('1'), 'low');
  assert.equal(normalizeSeverity('information'), 'info');
  assert.equal(normalizeSeverity('note', 9.1), 'critical');
  assert.equal(normalizeSeverity('note', 7.5), 'high');
  assert.equal(normalizeSeverity('note', 5.5), 'medium');
  assert.equal(normalizeSeverity('note', 2.5), 'low');
  assert.equal(normalizeSeverity('note', 0), 'info');
  assert.equal(normalizeSeverity('none'), 'info');
  assert.equal(normalizeSeverity('', 9.5), 'critical');
  assert.equal(normalizeSeverity('', 7.0), 'high');
  assert.equal(normalizeSeverity('', 4.0), 'medium');
  assert.equal(normalizeSeverity('', 0.5), 'low');
  assert.equal(normalizeSeverity('', 0), 'info');
  assert.equal(normalizeSeverity('unknown-val'), 'medium');

  assert.equal(defaultCvssForSeverity('critical'), 9.1);
  assert.equal(defaultCvssForSeverity('high'), 7.5);
  assert.equal(defaultCvssForSeverity('medium'), 5.3);
  assert.equal(defaultCvssForSeverity('low'), 3.1);
  assert.equal(defaultCvssForSeverity('info'), 0.0);

  // normalizeCweList & OWASP/sink inference
  assert.deepEqual(normalizeCweList(['CWE-89', '89', 'CWE-0', '0', 'cwe_79', 'bad']), ['CWE-89', 'CWE-79']);
  assert.deepEqual(inferOwaspFromCwe(['CWE-89', 'CWE-918', 'CWE-99999']), [
    'A03:2021-Injection',
    'A10:2021-Server-Side-Request-Forgery',
  ]);
  assert.equal(inferSinkFromCwe(['CWE-89']), 'sql');
  assert.equal(inferSinkFromCwe(['CWE-78']), 'proc');
  assert.equal(inferSinkFromCwe(['CWE-22']), 'fs');
  assert.equal(inferSinkFromCwe(['CWE-502']), 'serde');
  assert.equal(inferSinkFromCwe(['CWE-918']), 'http-out');
  assert.equal(inferSinkFromCwe(['CWE-79']), 'dom');
  assert.equal(inferSinkFromCwe(['CWE-287']), 'auth');
  assert.equal(inferSinkFromCwe(['CWE-327']), 'crypto');
  assert.equal(inferSinkFromCwe(['CWE-798']), 'env');
  assert.equal(inferSinkFromCwe([]), 'app');
  assert.equal(inferSinkFromCwe(['CWE-89'], 'CUSTOM'), 'custom');

  // normalizeRoutePath
  assert.equal(normalizeRoutePath('https://example.com/v1/orders?a=1'), '/v1/orders');
  assert.equal(normalizeRoutePath('/api/items'), '/api/items');
  assert.equal(normalizeRoutePath('relative/no-slash'), '');
  assert.equal(normalizeRoutePath('http://[invalid'), '');
  assert.equal(normalizeRoutePath(''), '');

  // buildCanonicalFinding: bidi/control stripping, secret redaction, waiver, CVSS 4.0, explicit fingerprint
  const fp = 'a'.repeat(64);
  const f = buildCanonicalFinding({
    title: 'Bad\x07\u202E title\u200B',
    fingerprint: fp,
    cvss: { version: '4.0', score: 8.1, vector: 'CVSS:4.0/...' },
    status: 'invalid-status',
    verification: 'bogus',
    summary: 'Leaked Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk',
    waiver: { reason: 'Accepted\u202E', approvedBy: 'sec-lead', expiresAtUtc: '2030-01-01T00:00:00Z' },
  });
  assert.equal(f.title, 'Bad title');
  assert.equal(f.fingerprint, fp);
  assert.equal(f.cvss.version, '4.0');
  assert.equal(f.status, 'open');
  assert.equal(f.verification, 'static-only');
  assert.ok(!f.evidence.summary.includes('eyJhbGci'));
  assert.equal(f.waiver.reason, 'Accepted');

  // XML entities, CDATA, and self-closing tags
  assert.equal(decodeXmlEntities('&lt;b&gt;&quot;hi&apos;&amp;lt;&#65;&#x42;&#0;&#9999999;'), '<b>"hi\'&lt;AB');
  assert.equal(decodeXmlText('pre &amp; <![CDATA[<raw>&lt;]]> post'), 'pre & <raw>&lt; post');
  assert.equal(extractXmlTagText('<root><a/><b attr="1">ok</b></root>', 'a'), '');
  assert.equal(extractXmlTagText('<root><a/><a attr="1">real</a></root>', 'a'), 'real');
  const parsedAttrs = parseXmlAttrs(`x="1 &amp; 2" y='3'`);
  assert.equal(Object.getPrototypeOf(parsedAttrs), null);
  assert.deepEqual({ ...parsedAttrs }, { x: '1 & 2', y: '3' });
  assert.equal(extractXmlBlocks('<items><item id="1"/><item id="2">x</item></items>', 'item').length, 2);

  // Hostile guards: XXE, entity expansion, NUL, non-string, >32MiB, deep JSON
  assert.throws(() => assertSafeXml(123), /expected UTF-8 string/i);
  assert.throws(() => assertSafeXml('<a/>\0'), /NUL/i);
  assert.throws(() => assertSafeXml('<!  ENTITY lol "lol"><a/>'), /XXE\/DTD/i);
  assert.throws(() => assertBoundedText(null), /expected UTF-8 string/i);
  assert.throws(() => parseBoundedJson(null), /expected UTF-8 string/i);
  assert.throws(() => assertBoundedText('a'.repeat(MAX_INGEST_BYTES + 1)), /exceeds maximum size/i);
  assert.throws(() => parseBoundedJson('a'.repeat(MAX_INGEST_BYTES + 1)), /exceeds maximum size/i);
});

test('index.js: auto-detection routing, unknown/corrupt files, ingestFile & ingestSarifFile', () => {
  assert.equal(detectFormat('<issues><issue/></issues>'), 'burp');
  assert.equal(detectFormat('<OWASPZAPReport/>'), 'zap');
  assert.equal(detectFormat('<niktoscan/>'), 'nikto');
  assert.equal(detectFormat('<report type="security"/>'), 'wapiti');
  assert.equal(detectFormat('<testsuite name="schemathesis"/>'), 'schemathesis');
  assert.equal(detectFormat('<testsuite name="jest"/>'), 'test-receipt');
  assert.equal(detectFormat('<unknown/>'), 'test-receipt');
  assert.equal(detectFormat('{"version":"2.1.0","runs":[]}'), 'sarif');
  assert.equal(detectFormat('{"template-id":"x"}'), 'nuclei');
  assert.equal(detectFormat('{"@programName":"ZAP","site":[]}'), 'zap');
  assert.equal(detectFormat('{"bomFormat":"CycloneDX"}'), 'sbom');
  assert.equal(detectFormat('{"spdxVersion":"SPDX-2.3"}'), 'sbom');
  assert.equal(detectFormat('{"SchemaVersion":2,"Results":[]}'), 'sbom');
  assert.equal(detectFormat('{"matches":[],"descriptor":{"name":"grype"}}'), 'sbom');
  assert.equal(detectFormat('{"results":[{"url":"http://127.0.0.1/a","status":200,"words":5}]}'), 'ffuf');
  assert.equal(detectFormat('{"poc_type":"verified"}'), 'dalfox');
  assert.equal(detectFormat('{"failures":[{"endpoint":"/a","check":"not_a_server_error"}]}'), 'schemathesis');
  assert.equal(detectFormat('{"event":"AfterExecution"}'), 'schemathesis');
  assert.equal(detectFormat('{"vulnerabilities":{}}'), 'wapiti');
  assert.equal(detectFormat('{"vulnerabilities":[]}'), 'nikto');
  assert.equal(detectFormat('{"tests":[]}'), 'test-receipt');
  assert.equal(detectFormat('{"testResults":[]}'), 'test-receipt');
  assert.equal(detectFormat('{"dbms":"MySQL","parameter":"id"}'), 'sqlmap');
  assert.equal(detectFormat('Parameter: id (GET)'), 'sqlmap');
  assert.equal(detectFormat('Target URL,Place,Parameter,Technique(s)\nhttp://127.0.0.1,GET,id,B'), 'sqlmap');
  assert.equal(detectFormat('[POC][V][GET][inHTML] http://127.0.0.1/?x=1'), 'dalfox');

  assert.throws(() => detectFormat('random unrecognized garbage'), /Unable to detect/i);
  assert.throws(() => detectFormat(''), /Unable to detect/i);
  assert.throws(() => ingestText('{}', { format: 'does-not-exist' }), /Unsupported scanner ingestion format/i);

  // File-based ingestion: valid SARIF, corrupt file, symlink rejected
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-ingest-files-'));
  const sarifPath = path.join(tmpDir, 'ok.sarif');
  fs.writeFileSync(sarifPath, JSON.stringify({
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'semgrep' } }, results: [{ ruleId: 'CWE-79', message: { text: 'XSS' } }] }],
  }));
  const fromIngestFile = ingestFile(sarifPath);
  assert.equal(fromIngestFile.findings.length, 1);
  const fromSarifFile = ingestSarifFile(sarifPath);
  assert.equal(fromSarifFile.findings.length, 1);

  const corruptPath = path.join(tmpDir, 'corrupt.json');
  fs.writeFileSync(corruptPath, '{not valid json');
  assert.throws(() => ingestFile(corruptPath), /Invalid JSON/i);

  const linkPath = path.join(tmpDir, 'link.sarif');
  fs.symlinkSync(sarifPath, linkPath);
  assert.throws(() => ingestFile(linkPath), /symlink/i);
});

// ---------------------------------------------------------------------------
// 7. Red-team regression tests (RT-07, RT-10, RT-11, RT-15, RT-18)
// ---------------------------------------------------------------------------
test('RT-07: buildCanonicalFinding redacts secrets across title, route, param, rootFix, hostileTestHint', () => {
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk123';
  const awsKey = 'AKIAIOSFODNN7REALKEY';
  const skKey = 'sk-live-1234567890abcdefghijklmnop';
  const ghTok = 'ghp_1234567890abcdefghij1234567890abcd';
  const finding = buildCanonicalFinding({
    title: `Exposed key ${awsKey} in header`,
    location: {
      route: `/api/debug/${jwt}`,
      param: `token=${skKey}`,
    },
    evidence: { summary: `Cookie: sid=topsecret123` },
    remediation: {
      rootFix: `Rotate leaked token ${ghTok} immediately`,
      hostileTestHint: `Replay Authorization: Bearer ${jwt} against /admin`,
    },
  });

  assert.ok(!finding.title.includes(awsKey), 'title redacted');
  assert.ok(!finding.location.route.includes('eyJhbGci'), 'route redacted');
  assert.ok(!finding.location.param.includes(skKey), 'param redacted');
  assert.ok(!finding.evidence.summary.includes('topsecret123'), 'summary redacted');
  assert.ok(!finding.remediation.rootFix.includes(ghTok), 'rootFix redacted');
  assert.ok(!finding.remediation.hostileTestHint.includes('eyJhbGci'), 'hostileTestHint redacted');
});

test('RT-10: skipped JUnit/Jest/pytest receipts report executedTests=0 and NEVER add skipped cases to verifiedFixedIds', () => {
  const junit = [
    '<testsuite name="repro">',
    '  <testcase name="TF-001 SQLi"><skipped message="env unavailable"/></testcase>',
    '  <testcase name="TF-002 XSS"><skipped>db not seeded</skipped></testcase>',
    '  <testcase name="TF-003 SSRF"/>',
    '</testsuite>',
  ].join('\n');
  const res = ingestText(junit, { format: 'test-receipt' });
  assert.equal(res.findings.length, 0);
  assert.deepEqual(res.verifiedFixedIds, ['TF-003']);
  assert.equal(res.executedTests, 1);

  // Skipped-only JUnit XML (via both ingestText and ingestFile) -> executedTests === 0
  const skippedOnlyJunit = '<testsuite><testcase name="TF-001 SQLi"><skipped message="not run"/></testcase></testsuite>';
  const rSkipJunit = ingestText(skippedOnlyJunit, { format: 'test-receipt' });
  assert.equal(rSkipJunit.executedTests, 0);
  assert.deepEqual(rSkipJunit.verifiedFixedIds, []);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-skip-receipt-'));
  const skipFile = path.join(tmpDir, 'skipped.xml');
  fs.writeFileSync(skipFile, skippedOnlyJunit);
  const rSkipFile = ingestFile(skipFile, { format: 'test-receipt' });
  assert.equal(rSkipFile.executedTests, 0);

  // Skipped-only Jest JSON vs executed Jest JSON
  const skippedOnlyJest = JSON.stringify({
    testResults: [{ name: 'test/a.test.js', assertionResults: [{ fullName: 'TF-001', status: 'skipped' }, { fullName: 'TF-002', status: 'pending' }] }],
  });
  assert.equal(ingestText(skippedOnlyJest).executedTests, 0);
  const executedJest = JSON.stringify({
    testResults: [{ name: 'test/a.test.js', assertionResults: [{ fullName: 'TF-001', status: 'passed' }, { fullName: 'TF-002', status: 'failed' }, { fullName: 'TF-003', status: 'skipped' }] }],
  });
  assert.equal(ingestText(executedJest).executedTests, 2);

  // Skipped-only pytest JSON vs executed pytest JSON
  const skippedOnlyPytest = JSON.stringify({
    tests: [{ nodeid: 'tests/t.py::test_TF-001', outcome: 'skipped' }],
  });
  assert.equal(ingestText(skippedOnlyPytest).executedTests, 0);
  const executedPytest = JSON.stringify({
    tests: [
      { nodeid: 'tests/t.py::test_TF-001', outcome: 'passed' },
      { nodeid: 'tests/t.py::test_TF-002', outcome: 'failed' },
      { nodeid: 'tests/t.py::test_TF-003', outcome: 'skipped' },
    ],
  });
  assert.equal(ingestText(executedPytest).executedTests, 2);
});

test('RT-11: linear XML scanner resists ReDoS, skips comments, handles quoted > attrs, nesting, Object.create(null), ingestText size cap, and Burp trace cap', () => {
  // 1. Strictly O(N) performance on unclosed tags, repeated '<', and unclosed quotes (no quadratic ReDoS)
  for (const [label, payload] of [
    ['unclosed <issue> x25000', '<issue>'.repeat(25000)],
    ['bare < x50000', '<'.repeat(50000)],
    ['malformed quote x20000', '<a x="'.repeat(20000)],
    ['malformed quote x20000 + >', '<a x="'.repeat(20000) + '>'],
  ]) {
    const t0 = Date.now();
    const blocks = extractXmlBlocks(payload, 'issue');
    const elapsedMs = Date.now() - t0;
    assert.equal(blocks.length, 0);
    assert.ok(elapsedMs < 200, `${label}: expected linear scan <200ms, took ${elapsedMs}ms`);
  }

  // Malformed unclosed <issue attr=" doesn't prevent parsing subsequent valid <issue>
  const recovery = extractXmlBlocks('<issue attr="unclosed<issue><name>ok</name></issue>', 'issue');
  assert.equal(recovery.length, 1);
  assert.equal(extractXmlTagText(recovery[0].inner, 'name'), 'ok');

  // 2. Commented-out tags and XML processing instructions are skipped cleanly
  const commentedBurp = '<?xml version="1.0" encoding="UTF-8"?><issues><!-- <issue><name>Fake Commented Issue</name><severity>High</severity></issue> --><issue><name>Real Issue</name><severity>Low</severity></issue></issues>';
  const rComment = ingestText(commentedBurp, { format: 'burp' });
  assert.equal(rComment.findings.length, 1);
  assert.equal(rComment.findings[0].title, 'Real Issue');
  assert.equal(extractXmlBlocks('<item>unclosed', 'item').length, 0);
  assert.equal(extractXmlBlocks('</item><item>ok</item>', 'item').length, 1);

  // 3. Quoted '>' inside attributes and nested same-name tags
  const quotedXml = '<testsuite><testcase name="a > b" file="test/a.test.js"><failure message="x > y">detail</failure></testcase></testsuite>';
  const tcBlocks = extractXmlBlocks(quotedXml, 'testcase');
  assert.equal(tcBlocks.length, 1);
  assert.equal(tcBlocks[0].attrs.name, 'a > b');
  assert.equal(tcBlocks[0].attrs.file, 'test/a.test.js');
  assert.equal(Object.getPrototypeOf(tcBlocks[0].attrs), null);

  const nestedXml = '<items><item id="outer"><item id="inner">nested-val</item>tail</item></items>';
  const nestedBlocks = extractXmlBlocks(nestedXml, 'item');
  assert.equal(nestedBlocks.length, 1);
  assert.equal(nestedBlocks[0].attrs.id, 'outer');
  assert.equal(nestedBlocks[0].inner, '<item id="inner">nested-val</item>tail');

  // 4. ingestText enforces MAX_INGEST_BYTES at entry (covers sqlmap/nuclei log modes too)
  const hugeLog = 'Parameter: id (GET)\n' + 'x'.repeat(MAX_INGEST_BYTES + 16);
  assert.throws(() => ingestText(hugeLog, { format: 'sqlmap' }), /exceeds maximum size/i);

  // 5. Burp raw trace decoded base64 is capped at 1 MiB and rejects symlink rawDir
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-burp-cap-'));
  const bigPayload = Buffer.alloc(1500 * 1024, 'A').toString('base64');
  const burpBig = `<issues><issue><name>BigReq</name><severity>High</severity><confidence>Certain</confidence><request base64="true">${bigPayload}</request></issue></issues>`;
  const rBig = ingestText(burpBig, { format: 'burp', rawDir: tmpBase });
  assert.equal(rBig.findings.length, 1);
  const writtenFiles = fs.readdirSync(tmpBase);
  assert.equal(writtenFiles.length, 1);
  const stat = fs.statSync(path.join(tmpBase, writtenFiles[0]));
  assert.equal(stat.size, 1024 * 1024);

  const symRawDir = path.join(os.tmpdir(), `tinfoil-burp-sym-${process.pid}-${Date.now()}`);
  fs.symlinkSync(tmpBase, symRawDir);
  try {
    const smallBurp = '<issues><issue><name>Sym</name><request>GET / HTTP/1.1</request></issue></issues>';
    assert.throws(() => ingestText(smallBurp, { format: 'burp', rawDir: symRawDir }), /symlink/i);
  } finally {
    fs.unlinkSync(symRawDir);
  }
});

test('RT-15 & RT-18: JSON null / null vulnerabilities never throw TypeError, and ZAP riskdesc maps leading severity token', () => {
  // RT-15: null vulnerabilities in nikto-wapiti returns 0 findings cleanly (no TypeError)
  const rNullVulns = ingestText('{"vulnerabilities":null}', { format: 'wapiti' });
  assert.equal(rNullVulns.findings.length, 0);

  // All JSON adapters fail cleanly (never TypeError) on JSON "null"
  for (const fmt of ['zap', 'ffuf', 'dalfox', 'schemathesis', 'nikto', 'wapiti', 'sbom', 'test-receipt', 'sarif']) {
    try {
      ingestText('null', { format: fmt });
      assert.fail(`expected ${fmt} to reject JSON null`);
    } catch (err) {
      assert.ok(!(err instanceof TypeError), `${fmt} threw TypeError: ${err.message}`);
    }
  }

  // RT-18: ZAP riskdesc "High (Medium)" without riskcode maps to 'high', not 'medium'
  const zapRiskDesc = JSON.stringify({
    '@programName': 'ZAP',
    site: [{
      '@name': 'http://127.0.0.1:3000',
      alerts: [
        { name: 'SQLi via riskdesc', riskdesc: 'High (Medium)', confidence: '3', cweid: '89' },
        { name: 'Banner via riskdesc', riskdesc: 'Informational (Low)', confidence: '2' },
      ],
    }],
  });
  const rZap = ingestText(zapRiskDesc, { format: 'zap' });
  assert.equal(rZap.findings[0].severity, 'high');
  assert.equal(rZap.findings[1].severity, 'info');
});

test('beta-fix #2: detectFormat & dalfox adapter support Dalfox v3.3.0 JSON envelope (empty and populated findings[])', () => {
  const emptyV33 = JSON.stringify({
    findings: [],
    meta: {
      dalfox_version: '3.3.0',
      target: 'http://127.0.0.1:3000/search',
      duration: '1.2s',
    },
  });
  assert.equal(detectFormat(emptyV33), 'dalfox');
  const rEmpty = ingestText(emptyV33);
  assert.equal(rEmpty.format, 'dalfox-json');
  assert.deepEqual(rEmpty.tools, ['dalfox']);
  assert.equal(rEmpty.findings.length, 0);

  const populatedV33 = JSON.stringify({
    findings: [
      {
        type: 'V',
        inject_type: 'inHTML-none',
        poc_type: 'plain',
        method: 'GET',
        data: 'http://127.0.0.1:3000/search?q=<svg/onload=alert(1)>',
        param: 'q',
      },
      {
        type: 'R',
        method: 'GET',
        url: 'http://127.0.0.1:3000/items?filter=test',
      },
    ],
    meta: { dalfox_version: '3.3.0' },
  });
  assert.equal(detectFormat(populatedV33), 'dalfox');
  const rPop = ingestText(populatedV33);
  assert.equal(rPop.format, 'dalfox-json');
  assert.equal(rPop.findings.length, 2);
  assert.equal(rPop.findings[0].verification, 'dast-confirmed');
  assert.equal(rPop.findings[0].location.route, '/search');
  assert.equal(rPop.findings[0].location.param, 'q');
  assert.equal(rPop.findings[1].verification, 'unconfirmed');
  assert.equal(rPop.findings[1].location.param, 'filter');
});

test('beta-fix #4a: hadolint SARIF and trufflehog JSONL preserve repo-relative location.file while dropping out-of-repo absolute paths', (t) => {
  const repo = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-paths-')));
  t.after(() => fs.rmSync(repo, { recursive: true, force: true }));
  fs.mkdirSync(path.join(repo, 'control', 'src'), { recursive: true });
  const rootDf = path.join(repo, 'Dockerfile');
  const ctrlDf = path.join(repo, 'control', 'Dockerfile.api');
  const authRs = path.join(repo, 'control', 'src', 'auth.rs');
  fs.writeFileSync(rootDf, 'FROM ubuntu:latest\n');
  fs.writeFileSync(ctrlDf, 'FROM debian:latest\n');
  fs.writeFileSync(authRs, 'const K: &str = "fake";\n');

  const hadolintSarif = JSON.stringify({
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'Hadolint', rules: [] } },
      results: [
        {
          ruleId: 'DL3007',
          level: 'warning',
          message: { text: 'Pin latest tag' },
          locations: [{ physicalLocation: { artifactLocation: { uri: `file://${rootDf}` }, region: { startLine: 1 } } }],
        },
        {
          ruleId: 'DL3002',
          level: 'error',
          message: { text: 'Last USER should not be root' },
          locations: [{ physicalLocation: { artifactLocation: { uri: ctrlDf }, region: { startLine: 1 } } }],
        },
        {
          ruleId: 'DL3009',
          level: 'note',
          message: { text: 'Outside repo file must stay stripped (RT-GATE-01)' },
          locations: [{ physicalLocation: { artifactLocation: { uri: '/etc/passwd' }, region: { startLine: 1 } } }],
        },
      ],
    }],
  });
  const rHado = ingestText(hadolintSarif, { repoRoot: repo });
  assert.equal(rHado.findings.length, 3);
  assert.equal(rHado.findings[0].location.file, 'Dockerfile');
  assert.equal(rHado.findings[1].location.file, 'control/Dockerfile.api');
  assert.equal(rHado.findings[2].location.file, '');

  const trufflehogJsonl = [
    JSON.stringify({
      DetectorName: 'AWS',
      Verified: false,
      SourceMetadata: { Data: { Filesystem: { file: authRs, line: 1 } } },
    }),
    JSON.stringify({
      DetectorName: 'Github',
      Verified: false,
      SourceMetadata: { Data: { Filesystem: { file: '/outside/host/secret.env', line: 4 } } },
    }),
  ].join('\n');
  const rTh = ingestText(trufflehogJsonl, { repoRoot: repo });
  assert.equal(rTh.findings.length, 2);
  assert.equal(rTh.findings[0].location.file, 'control/src/auth.rs');
  assert.equal(rTh.findings[0].location.line, 1);
  assert.ok(!rTh.findings[0].evidence.summary.includes(repo), 'summary must not leak absolute local repo path');
  assert.equal(rTh.findings[1].location.file, '');
});
