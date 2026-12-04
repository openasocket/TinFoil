'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { ingestText, ingestFile } = require('../engine/ingest');
const { assertSafeXml, MAX_INGEST_BYTES, parseBoundedJson } = require('../engine/ingest/common');
const { correlateFindings } = require('../engine/correlate');

test('ingests SARIF 2.1.0 + ZAP + Burp + Nuclei + Schemathesis + ffuf + Dalfox + sqlmap + Nikto/Wapiti + SBOM + JUnit', () => {
  // 1. SARIF 2.1.0 (Semgrep)
  const sarif = JSON.stringify({
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'Semgrep',
          rules: [{ id: 'js.sql-injection', shortDescription: { text: 'SQL Injection \u202Eevil' }, properties: { tags: ['CWE-89'], 'security-severity': '9.1' } }],
        },
      },
      results: [{
        ruleId: 'js.sql-injection',
        level: 'error',
        message: { text: 'Unsanitized query with Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/routes/orders.js' }, region: { startLine: 42 } } }],
      }],
    }],
  });
  const rSarif = ingestText(sarif, { format: 'sarif' });
  assert.equal(rSarif.findings.length, 1);
  assert.equal(rSarif.findings[0].location.file, 'src/routes/orders.js');
  assert.ok(!rSarif.findings[0].title.includes('\u202E'), 'bidi override stripped');
  assert.ok(!rSarif.findings[0].evidence.summary.includes('eyJhbGci'), 'JWT redacted');

  // 2. ZAP JSON
  const zapJson = JSON.stringify({
    '@programName': 'ZAP',
    site: [{
      '@name': 'http://127.0.0.1:3000',
      alerts: [{
        name: 'SQL Injection',
        riskcode: '3',
        confidence: '3',
        cweid: '89',
        instances: [{ uri: 'http://127.0.0.1:3000/api/orders', method: 'GET', param: 'orderId', evidence: 'SQL syntax error' }],
      }],
    }],
  });
  const rZap = ingestText(zapJson, { format: 'zap' });
  assert.equal(rZap.findings[0].verification, 'dast-confirmed');
  assert.deepEqual(rZap.findings[0].cwe, ['CWE-89']);

  // 3. Burp XML with base64 trace isolated to rawDir
  const tmpRaw = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-burp-'));
  const burpXml = `<issues><issue><name>XSS Reflected</name><severity>High</severity><confidence>Certain</confidence><path>/search</path><issueDetail>CWE-79 reflected Cookie: sid=secret123456789</issueDetail><request base64="true">${Buffer.from('GET /search HTTP/1.1\r\nCookie: sid=topsecret\r\n\r\n').toString('base64')}</request></issue></issues>`;
  const rBurp = ingestText(burpXml, { format: 'burp', rawDir: tmpRaw });
  assert.equal(rBurp.findings.length, 1);
  assert.ok(rBurp.findings[0].evidence.rawRef.startsWith('.security-audit/raw/burp-trace-'));
  assert.ok(!rBurp.findings[0].evidence.summary.includes('secret123456789'));

  // 4. Nuclei JSONL
  const nuclei = JSON.stringify({ 'template-id': 'exposed-env', info: { name: 'Exposed .env', severity: 'critical', classification: { 'cwe-id': ['CWE-200'], 'cvss-score': 9.0 } }, 'matched-at': 'http://127.0.0.1:3000/.env' });
  assert.equal(ingestText(nuclei, { format: 'nuclei' }).findings[0].severity, 'critical');

  // 5. Schemathesis JSON
  const schema = JSON.stringify({ failures: [{ endpoint: '/api/orders', method: 'POST', status_code: 500, check: 'not_a_server_error' }] });
  assert.equal(ingestText(schema, { format: 'schemathesis' }).findings[0].severity, 'high');

  // 6. ffuf JSON
  const ffuf = JSON.stringify({ results: [{ url: 'http://127.0.0.1:3000/admin/debug', status: 200, length: 400, words: 50 }] });
  assert.equal(ingestText(ffuf, { format: 'ffuf' }).findings[0].severity, 'high');

  // 7. Dalfox JSON
  const dalfox = JSON.stringify([{ type: 'V', param: 'q', data: 'http://127.0.0.1:3000/search' }]);
  assert.equal(ingestText(dalfox, { format: 'dalfox' }).findings[0].verification, 'dast-confirmed');

  // 8. sqlmap log
  const sqlmap = 'testing URL \'http://127.0.0.1:3000/orders\'\nParameter: id (GET)\nback-end DBMS: PostgreSQL';
  assert.equal(ingestText(sqlmap, { format: 'sqlmap' }).findings[0].cwe[0], 'CWE-89');

  // 9. Nikto & Wapiti JSON
  const wapiti = JSON.stringify({ vulnerabilities: { 'SQL Injection': [{ path: '/orders', method: 'GET', level: 3, info: 'SQLi' }] } });
  assert.equal(ingestText(wapiti, { format: 'wapiti' }).findings[0].tools[0], 'wapiti');

  // 10. CycloneDX SBOM
  const sbom = JSON.stringify({ bomFormat: 'CycloneDX', components: [{ name: 'lodash', version: '4.17.15', purl: 'pkg:npm/lodash@4.17.15' }], vulnerabilities: [{ id: 'CVE-2020-8203', ratings: [{ severity: 'high', score: 7.4 }] }] });
  const rSbom = ingestText(sbom, { format: 'sbom' });
  assert.equal(rSbom.components.length, 1);
  assert.equal(rSbom.findings.length, 1);

  // 11. JUnit test receipt (1 failed reproducer + 1 passing fixed ID)
  const junit = '<testsuite><testcase name="TF-001 CWE-89 sqli repro"><failure message="injected row returned"/></testcase><testcase name="TF-002 CWE-79 xss repro"/></testsuite>';
  const rTest = ingestText(junit, { format: 'test-receipt' });
  assert.equal(rTest.findings.length, 1);
  assert.deepEqual(rTest.verifiedFixedIds, ['TF-002']);
});

test('hostile inputs: rejects XXE <!DOCTYPE>/<!ENTITY>, > 32 MB files, and > 32 depth JSON', () => {
  const xxePayload = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><issues><issue><name>&xxe;</name></issue></issues>';
  assert.throws(() => assertSafeXml(xxePayload), /XXE\/DTD/i);
  assert.throws(() => ingestText(xxePayload, { format: 'burp' }), /XXE\/DTD/i);
  assert.throws(() => ingestText(xxePayload, { format: 'zap' }), /XXE\/DTD/i);
  assert.throws(() => ingestText(xxePayload, { format: 'test-receipt' }), /XXE\/DTD/i);

  // > 32 depth nested JSON rejected
  let deep = {};
  let cur = deep;
  for (let i = 0; i < 40; i += 1) {
    cur.a = {};
    cur = cur.a;
  }
  assert.throws(() => parseBoundedJson(JSON.stringify(deep)), /nesting depth/i);

  // > 32 MB scanner file rejected before reading into memory
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-big-'));
  const bigFile = path.join(tmpDir, 'huge.sarif');
  const fd = fs.openSync(bigFile, 'w');
  fs.ftruncateSync(fd, MAX_INGEST_BYTES + 1024);
  fs.closeSync(fd);
  assert.throws(() => ingestFile(bigFile, { format: 'sarif' }), /exceeds max size/i);
});

test('correlates SAST + DAST hits onto same bridge file and reopens expired waivers', () => {
  const neckbeard = {
    boundaries: {
      external: { ingress: ['src/routes/orders.js'] },
      internal: { data: ['src/routes/orders.js'] },
    },
  };
  const vibesRiskByFile = new Map([['src/routes/orders.js', 0.85]]);

  const sast = ingestText(JSON.stringify({
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'semgrep', rules: [{ id: 'sql-i', properties: { tags: ['CWE-89'], 'security-severity': '8.8' } }] } },
      results: [{ ruleId: 'sql-i', level: 'error', message: { text: 'SQLi' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'src/routes/orders.js' }, region: { startLine: 42 } } }] }],
    }],
  }), { format: 'sarif' }).findings;

  const dast = ingestText(JSON.stringify({
    '@programName': 'ZAP',
    site: [{
      '@name': 'http://127.0.0.1:3000',
      alerts: [{ name: 'SQL Injection', riskcode: '3', confidence: '3', cweid: '89', instances: [{ uri: 'http://127.0.0.1:3000/api/orders', method: 'GET', param: 'id', evidence: 'PG syntax error' }] }],
    }],
  }), { format: 'zap' }).findings;

  const expiredWaiverFinding = {
    title: 'Weak cipher',
    cwe: ['CWE-327'],
    severity: 'medium',
    status: 'waived',
    verification: 'static-only',
    file: 'src/crypto.js',
    line: 10,
    tools: ['semgrep'],
    waiver: { reason: 'temp', approvedBy: 'lead', expiresAtUtc: '2020-01-01T00:00:00Z' },
  };

  const correlated = correlateFindings([...sast, ...dast, expiredWaiverFinding], {
    neckbeard,
    vibesRiskByFile,
  });

  // Semgrep + ZAP merged onto src/routes/orders.js (CWE-89 + sql sink)!
  assert.equal(correlated.findings.length, 2);
  const top = correlated.findings[0];
  assert.equal(top.id, 'TF-001');
  assert.equal(top.location.file, 'src/routes/orders.js');
  assert.equal(top.location.isBridge, true);
  assert.equal(top.verification, 'dast-confirmed');
  assert.deepEqual(top.tools, ['semgrep', 'zap']);
  assert.equal(top.prismRiskScore, 0.85);

  // Expired waiver reopened to open
  assert.equal(correlated.expiredWaivers.length, 1);
  assert.equal(correlated.findings[1].status, 'open');
});
