'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { evaluateGuard } = require('../hooks/guard');
const { buildFullTinfoilContext } = require('../hooks/session-start');
const { handlePromptEvent } = require('../hooks/prompt');
const { estimateTokens } = require('../hooks/lib');
const { runCursorEvent } = require('../hooks/cursor-adapter');
const { createAttestation } = require('../engine/dast-gate');

function mkWorkspace() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-guard-'));
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'src', 'app.js'), 'console.log("hi");\n');
  return dir;
}

test('guard.js blocks writes to source code, .neckbeard.json, .ai-audit/**, .crew.json and mutating Bash', () => {
  const ws = mkWorkspace();

  // Application source code blocked across Write/Edit/MultiEdit/NotebookEdit
  for (const tool of ['Write', 'Edit', 'MultiEdit', 'NotebookEdit', 'apply_patch']) {
    const res = evaluateGuard(tool, { file_path: 'src/app.js', content: '// hacked' }, { cwd: ws });
    assert.equal(res.allow, false, `${tool} on src/app.js must be blocked`);
    assert.match(res.reason, /read-only/i);
  }

  // Protected Crew stores & .ai-audit blocked
  for (const p of ['.neckbeard.json', '.edgelord.json', '.crew.json', '.ai-audit/annotations.jsonl']) {
    const res = evaluateGuard('Write', { file_path: p, content: '{}' }, { cwd: ws });
    assert.equal(res.allow, false, `Write to ${p} must be blocked`);
  }

  // Mutating shell commands blocked
  assert.equal(evaluateGuard('Bash', { command: 'sed -i "s/a/b/" src/app.js' }, { cwd: ws }).allow, false);
  assert.equal(evaluateGuard('Bash', { command: 'echo "{}" > .neckbeard.json' }, { cwd: ws }).allow, false);
  assert.equal(evaluateGuard('Bash', { command: 'rm -f .ai-audit/annotations.jsonl' }, { cwd: ws }).allow, false);
});

test('guard.js allows clean .tinfoil.json, .rainmaker-inbox.jsonl, .security-audit/**, security-audit/** and blocks censorship leaks', () => {
  const ws = mkWorkspace();

  // Clean .tinfoil.json allowed
  const cleanStore = JSON.stringify({ schemaVersion: 1, persona: 'pete', posture: 'pass', counts: { critical: 0, high: 0, medium: 0, low: 0, dastVerified: 0 }, findings: [] });
  assert.equal(evaluateGuard('Write', { file_path: '.tinfoil.json', content: cleanStore }, { cwd: ws }).allow, true);

  // Uncensored .tinfoil.json with URL, IP, email, or secret blocked!
  for (const dirty of [
    '{"note":"https://staging.example.test"}',
    '{"note":"10.20.30.40"}',
    '{"note":"ghp_abcdefghijklmnopqrstuvwxyz012345"}',
    '{"note":"/Users/alice/secret/repo"}',
  ]) {
    const r = evaluateGuard('Write', { file_path: '.tinfoil.json', content: dirty }, { cwd: ws });
    assert.equal(r.allow, false, `dirty .tinfoil.json must be blocked: ${dirty}`);
    assert.equal(r.kind, 'censorship');
  }

  // Clean .rainmaker-inbox.jsonl allowed; uncensored or oversized blocked
  const cleanInbox = JSON.stringify({ kind: 'security-audit', from: 'tinfoil', summary: 'SQLi in orders' }) + '\n';
  assert.equal(evaluateGuard('Write', { file_path: '.rainmaker-inbox.jsonl', content: cleanInbox }, { cwd: ws }).allow, true);
  assert.equal(
    evaluateGuard('Write', { file_path: '.rainmaker-inbox.jsonl', content: '{"url":"https://secret.example.com"}\n' }, { cwd: ws }).allow,
    false
  );

  // Deliverables & raw workspace allowed
  assert.equal(evaluateGuard('Write', { file_path: 'security-audit/findings.sarif', content: '{}' }, { cwd: ws }).allow, true);
  assert.equal(evaluateGuard('Write', { file_path: '.security-audit/raw/semgrep.sarif', content: '{}' }, { cwd: ws }).allow, true);
});

test('guard.js enforces DAST scope lock on remote shell commands and permits loopback or attested remote', () => {
  const ws = mkWorkspace();

  // Loopback allowed
  assert.equal(evaluateGuard('Bash', { command: 'nuclei -u http://127.0.0.1:3000' }, { cwd: ws }).allow, true);

  // Unattested remote blocked
  const blocked = evaluateGuard('Bash', { command: 'nuclei -u https://staging.example.test/api' }, { cwd: ws });
  assert.equal(blocked.allow, false);
  assert.equal(blocked.kind, 'dast-scope');

  // Create valid scope + attestation -> now allowed!
  fs.mkdirSync(path.join(ws, '.security-audit'), { recursive: true });
  fs.writeFileSync(path.join(ws, '.security-audit', 'dast-scope.local.json'), JSON.stringify({
    schemaVersion: 1,
    allowedOrigins: ['https://staging.example.test'],
    mode: 'active-safe',
    maxRps: 5,
    maxDurationMinutes: 30,
    excludedPaths: ['/admin/delete'],
    owner: 'sec-lead',
    ticketRef: 'SEC-99',
    expiresAtUtc: new Date(Date.now() + 86400000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
  }));
  createAttestation({ repoRoot: ws, humanConfirmed: true });

  assert.equal(evaluateGuard('Bash', { command: 'nuclei -u https://staging.example.test/api' }, { cwd: ws }).allow, true);
  assert.equal(evaluateGuard('Bash', { command: 'nuclei -u https://staging.example.test/admin/delete' }, { cwd: ws }).allow, false);
});

test('SessionStart solo empty context stays <= 1,100 tokens and prompt router handles Standby, one-shot, and Cursor adapter', () => {
  const ws = mkWorkspace();
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-state-'));
  const crewDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-crew-'));
  const env = { ...process.env, TINFOIL_STATE_DIR: stateDir, CREW_CONFIG_DIR: crewDir };

  const soloCtx = buildFullTinfoilContext({ cwd: ws, session_id: 's1' }, env, {
    selfId: 'tinfoil',
    installedPeers: [{ id: 'tinfoil', handle: 'TinFoil', pipelinePriority: 200 }],
    leaderId: 'tinfoil',
    isEnsembleLeader: true,
    isMultiPeer: false,
  }, 'full');
  const tokens = estimateTokens(soloCtx);
  assert.ok(tokens > 100 && tokens <= 1100, `solo empty SessionStart token budget exceeded: ${tokens} > 1100`);

  // Ordinary prompt in Standby returns empty string
  assert.equal(handlePromptEvent({ session_id: 's2', cwd: ws, prompt: 'fix a typo' }, env), '');

  // One-shot /tinfoil prompt hydrates
  const oneShot = handlePromptEvent({ session_id: 's2', cwd: ws, prompt: '/tinfoil audit this API' }, env);
  assert.match(oneShot, /TINFOIL MODE ACTIVE/);

  // Cursor preToolUse denies write to src/app.js with exitCode 2 when active
  const cursorRes = runCursorEvent('preToolUse', {
    session_id: 's2',
    cwd: ws,
    tool_name: 'Write',
    file_path: 'src/app.js',
    content: 'bad',
  }, { ...env, TINFOIL_LEVEL: 'full' });
  assert.equal(cursorRes.exitCode, 2);
  assert.equal(cursorRes.output.permission, 'deny');

  // Alter-ego switch `/tinfoil petra` persists and is read back by `/tinfoil status` & `buildFullTinfoilContext`
  handlePromptEvent({ session_id: 's-ego', cwd: ws, prompt: '/tinfoil petra' }, env);
  const statusOut = handlePromptEvent({ session_id: 's-ego', cwd: ws, prompt: '/tinfoil status' }, env);
  assert.match(statusOut, /Paranoid Petra/);
  const egoCtx = buildFullTinfoilContext({ session_id: 's-ego', cwd: ws }, env, {
    selfId: 'tinfoil',
    installedPeers: ['tinfoil'],
    isEnsemble: false,
  }, 'full');
  assert.match(egoCtx, /Paranoid Petra/);

  // $ and @ sub-skill prefixes work (including tinfoil-memory)
  assert.match(handlePromptEvent({ session_id: 's-sub', cwd: ws, prompt: '$tinfoil-audit' }, env), /skills\/tinfoil-audit\/SKILL\.md/);
  assert.match(handlePromptEvent({ session_id: 's-sub', cwd: ws, prompt: '@tinfoil-memory inspect' }, env), /skills\/tinfoil-memory\/SKILL\.md/);

  // Unified Crew session-state file `<sha256(sid)>.json` matches crew-hook-dispatcher.js schema
  const { unifiedSessionStatePath } = require('../hooks/activation');
  const stFile = unifiedSessionStatePath('s-ego', env);
  assert.ok(fs.existsSync(stFile), 'unified Crew session-state file written');
  const stObj = JSON.parse(fs.readFileSync(stFile, 'utf8'));
  assert.equal(stObj.personas.tinfoil.persona, 'petra');
});

test('hardened guard & RT-GATE-01 multi-view censorship close apply_patch, MultiEdit, shell, bare DAST, base64, and UUID bypasses', () => {
  const ws = mkWorkspace();
  const { checkCrewStoreJson, containsUuid } = require('../lib/censor');

  // Codex apply_patch targeting source file blocked
  assert.equal(
    evaluateGuard('apply_patch', { input: '*** Begin Patch\n*** Update File: src/app.js\n@@\n+evil\n*** End Patch' }, { cwd: ws }).allow,
    false
  );
  // MultiEdit uncensored edits[].new_string into .tinfoil.json blocked
  assert.equal(
    evaluateGuard('MultiEdit', { file_path: '.tinfoil.json', edits: [{ old_string: 'a', new_string: '{"note":"postgres://u:p@db.internal:5432/prod"}' }] }, { cwd: ws }).allow,
    false
  );
  // Shell bypasses: cd + redirect, inline node write, bare nmap target
  assert.equal(evaluateGuard('Bash', { command: 'cd src && echo x > app.js' }, { cwd: ws }).allow, false);
  assert.equal(evaluateGuard('Bash', { command: 'node -e "require(\'fs\').writeFileSync(\'src/app.js\', \'x\')"' }, { cwd: ws }).allow, false);
  assert.equal(evaluateGuard('Bash', { command: 'nmap 10.0.0.1' }, { cwd: ws }).allow, false);

  // RT-GATE-01 multi-view censorship: base64 URL, JSON unicode escape, non-HTTP URI, UNC path, prefixed UUID
  const b64Url = Buffer.from('https://staging.example.test').toString('base64');
  assert.ok(checkCrewStoreJson(JSON.stringify({ note: b64Url })), 'base64 URL must be caught');
  assert.ok(checkCrewStoreJson('{"note":"\\u0068ttps://evil.example.com"}'), 'JSON unicode-escaped URL must be caught');
  assert.ok(checkCrewStoreJson(JSON.stringify({ note: 'redis://cache.corp:6379' })), 'redis:// scheme must be caught');
  assert.ok(checkCrewStoreJson(JSON.stringify({ note: '\\\\fileserver\\share' })), 'UNC path must be caught');
  assert.equal(containsUuid('id_550e8400-e29b-41d4-a716-446655440000'), true);
});
