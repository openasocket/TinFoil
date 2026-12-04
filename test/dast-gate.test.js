'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const {
  assertDastAuthorized,
  createAttestation,
  validateOriginUrl,
  validateScopeConfigObject,
  verifyDnsRebindingGuard,
} = require('../engine/dast-gate');

function mkRepo() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-dast-'));
}

function futureIso(days = 2) {
  return new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function writeScope(repo, overrides = {}) {
  const dir = path.join(repo, '.security-audit');
  fs.mkdirSync(dir, { recursive: true });
  const scope = {
    schemaVersion: 1,
    allowedOrigins: ['https://staging.example.test'],
    mode: 'active-safe',
    maxRps: 5,
    maxDurationMinutes: 30,
    excludedPaths: ['/logout', '/admin/delete'],
    owner: 'sec-lead@org-handle',
    ticketRef: 'SEC-2026-0412',
    expiresAtUtc: futureIso(2),
    ...overrides,
  };
  const file = path.join(dir, 'dast-scope.local.json');
  fs.writeFileSync(file, JSON.stringify(scope, null, 2) + '\n', 'utf8');
  return { file, scope };
}

const publicDnsStub = async () => [{ address: '93.184.216.34', family: 4 }];

test('loopback targets (127.0.0.1, localhost, [::1]) are permitted without remote scope config', async () => {
  const repo = mkRepo();
  for (const url of ['http://127.0.0.1:3000/api', 'http://localhost:8080', 'http://[::1]:5173/health']) {
    const res = await assertDastAuthorized(url, { repoRoot: repo });
    assert.equal(res.authorized, true);
    assert.equal(res.tier, 'loopback');
  }
});

test('remote DAST fails closed without scope config or without attestation and surfaces approval prompt', async () => {
  const repo = mkRepo();
  await assert.rejects(
    () => assertDastAuthorized('https://staging.example.test/api', { repoRoot: repo, dnsLookup: publicDnsStub }),
    /Remote DAST scope config not found/
  );

  writeScope(repo);
  await assert.rejects(
    () => assertDastAuthorized('https://staging.example.test/api', { repoRoot: repo, dnsLookup: publicDnsStub }),
    (err) => {
      assert.equal(err.exitCode, 2);
      assert.match(err.approvalPrompt || '', /\[TINFOIL REMOTE DAST APPROVAL REQUIRED\]/);
      return true;
    }
  );
});

test('createAttestation rejects without explicit humanConfirmed: true and succeeds with it', async () => {
  const repo = mkRepo();
  writeScope(repo);

  assert.throws(
    () => createAttestation({ repoRoot: repo, humanConfirmed: false }),
    /human confirmation/i
  );

  const created = createAttestation({ repoRoot: repo, humanConfirmed: true });
  assert.ok(fs.existsSync(created.jsonPath));
  assert.ok(fs.existsSync(created.mdPath));

  const auth = await assertDastAuthorized('https://staging.example.test/orders', {
    repoRoot: repo,
    dnsLookup: publicDnsStub,
  });
  assert.equal(auth.authorized, true);
  assert.equal(auth.tier, 'remote-attested');
  assert.equal(auth.attestation.ticketRef, 'SEC-2026-0412');

  // Excluded path is blocked even with valid attestation
  await assert.rejects(
    () => assertDastAuthorized('https://staging.example.test/admin/delete/42', { repoRoot: repo, dnsLookup: publicDnsStub }),
    /excludedPaths/
  );
});

test('rejects tampered scopeConfigSha256, tampered attestationSha256, expired attestation, and symlinks', async () => {
  const repo = mkRepo();
  const { file: scopeFile } = writeScope(repo);
  const created = createAttestation({ repoRoot: repo, humanConfirmed: true });

  // 1. Expired attestation (simulate nowMs 10 days later)
  const tenDaysLater = Date.now() + 10 * 24 * 60 * 60 * 1000;
  await assert.rejects(
    () => assertDastAuthorized('https://staging.example.test', { repoRoot: repo, nowMs: tenDaysLater, dnsLookup: publicDnsStub }),
    /expired/i
  );

  // 2. Tamper attestationSha256
  const att = JSON.parse(fs.readFileSync(created.jsonPath, 'utf8'));
  att.mode = 'active-full';
  fs.writeFileSync(created.jsonPath, JSON.stringify(att, null, 2));
  await assert.rejects(
    () => assertDastAuthorized('https://staging.example.test', { repoRoot: repo, dnsLookup: publicDnsStub }),
    /attestationSha256 mismatch/i
  );

  // 3. Re-issue clean attestation, then modify scope file -> scopeConfigSha256 mismatch
  createAttestation({ repoRoot: repo, humanConfirmed: true });
  writeScope(repo, { maxRps: 25 });
  await assert.rejects(
    () => assertDastAuthorized('https://staging.example.test', { repoRoot: repo, dnsLookup: publicDnsStub }),
    /scopeConfigSha256/i
  );

  // 4. Symlinked attestation rejected
  const outside = path.join(os.tmpdir(), `outside-att-${Date.now()}.json`);
  fs.writeFileSync(outside, fs.readFileSync(created.jsonPath, 'utf8'));
  fs.unlinkSync(created.jsonPath);
  fs.symlinkSync(outside, created.jsonPath);
  await assert.rejects(
    () => assertDastAuthorized('https://staging.example.test', { repoRoot: repo, dnsLookup: publicDnsStub }),
    /symlink/i
  );

  // 5. Symlinked scope config rejected
  const outsideScope = path.join(os.tmpdir(), `outside-scope-${Date.now()}.json`);
  fs.writeFileSync(outsideScope, fs.readFileSync(scopeFile, 'utf8'));
  fs.unlinkSync(scopeFile);
  fs.symlinkSync(outsideScope, scopeFile);
  await assert.rejects(
    () => assertDastAuthorized('https://staging.example.test', { repoRoot: repo, dnsLookup: publicDnsStub }),
    /symlink/i
  );
});

test('SSRF / cloud metadata IPs, wildcards, userinfo, RFC1918, and DNS rebinding are rejected', async () => {
  for (const bad of [
    'http://169.254.169.254',
    'http://169.254.170.2',
    'http://[fd00:ec2::254]',
    'http://metadata.google.internal',
    'http://0.0.0.0',
    'https://*.example.test',
    'https://user:pass@staging.example.test',
    'https://10.0.0.5',
    'https://192.168.1.10',
  ]) {
    assert.throws(() => validateOriginUrl(bad, false), `should reject ${bad}`);
  }

  // RFC1918 allowed ONLY when allowPrivateNetwork: true
  assert.equal(validateOriginUrl('https://10.0.0.5', true), 'https://10.0.0.5');

  // > 7 days expiry rejected
  assert.throws(
    () => validateScopeConfigObject({
      schemaVersion: 1,
      allowedOrigins: ['https://staging.example.test'],
      mode: 'passive',
      maxRps: 5,
      maxDurationMinutes: 10,
      owner: 'sec-lead',
      ticketRef: 'SEC-1',
      expiresAtUtc: futureIso(14),
    }),
    /maximum 7-day/i
  );

  // DNS rebinding: answer shifts between checks -> fail closed
  let calls = 0;
  const rebindingDns = async () => {
    calls += 1;
    return calls === 1
      ? [{ address: '93.184.216.34', family: 4 }]
      : [{ address: '169.254.169.254', family: 4 }];
  };
  await assert.rejects(() => verifyDnsRebindingGuard('staging.example.test', false, rebindingDns), /blocked/i);

  let shiftCalls = 0;
  const shiftingDns = async () => {
    shiftCalls += 1;
    return shiftCalls === 1
      ? [{ address: '93.184.216.34', family: 4 }]
      : [{ address: '93.184.216.35', family: 4 }];
  };
  await assert.rejects(() => verifyDnsRebindingGuard('staging.example.test', false, shiftingDns), /rebinding/i);
});
