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

test('whole-Crew mode (crewEnabled / CREW_ENABLED=1) allows coordinator & sibling writers while strictly fencing TinFoil & core invariants', async () => {
  const { execFileSync } = require('child_process');
  const { pathToFileURL } = require('url');
  const activation = require('../hooks/activation');
  const { resolveGuardPolicy } = require('../hooks/guard');

  const ROOT = path.resolve(__dirname, '..');
  const ws = mkWorkspace();
  fs.mkdirSync(path.join(ws, '.crew', 'flashmob', 'run-1'), { recursive: true });
  fs.mkdirSync(path.join(ws, '.ai-audit'), { recursive: true });
  fs.writeFileSync(path.join(ws, '.ai-audit', 'annotations.jsonl'), '{}\n');
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-outside-'));
  const outsideSecret = path.join(outsideDir, 'secret.txt');
  fs.writeFileSync(outsideSecret, 'secret\n');
  fs.symlinkSync(outsideSecret, path.join(ws, 'src', 'escape-link.js'));
  fs.symlinkSync(path.join(ws, '.ai-audit'), path.join(outsideDir, 'back-into-audit'));

  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-crew-state-'));
  const crewDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-crew-cfg-'));
  const baseEnv = { ...process.env, TINFOIL_STATE_DIR: stateDir, CREW_CONFIG_DIR: crewDir };
  for (const k of ['CREW_ENABLED', 'CREW_EAGER_LOAD', 'CREW_ACTIVE_PERSONA', 'CREW_SOLO_PERSONA', 'TINFOIL_LEVEL', 'TINFOIL_AUTO_ACTIVATE']) {
    delete baseEnv[k];
  }

  const runGuardCli = (payload, env) => {
    const stdout = execFileSync(process.execPath, [path.join(ROOT, 'hooks', 'guard.js')], {
      cwd: ws,
      env,
      input: JSON.stringify(payload),
      encoding: 'utf8',
    });
    return stdout.trim() ? JSON.parse(stdout) : null;
  };

  // 1. Subagent identity matching handles bare, hyphenated, and colon-namespaced Claude Code IDs
  for (const selfType of ['tinfoil', 'tinfoil-auditor', 'tinfoil:tinfoil-auditor', 'tinfoil:tinfoil', 'crew:tinfoil', 'crew:tinfoil-auditor']) {
    assert.equal(activation.isSubagentTargetingSelf('tinfoil', { agent_type: selfType }), true, `expected self match for ${selfType}`);
  }
  for (const otherType of ['', 'neckbeard', 'neckbeard:neckbeard', 'hipster:hipster', 'cipherpunk:cipherpunk', 'Explore', 'general-purpose']) {
    assert.equal(activation.isSubagentTargetingSelf('tinfoil', { agent_type: otherType }), false, `unexpected self match for ${otherType}`);
  }
  assert.equal(
    activation.isSubagentUtilityOrSibling('tinfoil', { agent_type: 'neckbeard:neckbeard' }, { installedPeers: ['tinfoil', 'neckbeard'] }),
    true
  );

  // 2. Whole-Crew mode via session `/crew on` (crewEnabled: true) AND via `CREW_ENABLED=1`
  const sessionCrewSid = 'crew-session-1';
  activation.writeCrewSessionState(sessionCrewSid, { enabled: true, level: 'full' }, baseEnv);
  const crewModes = [
    { label: 'session crewEnabled', sid: sessionCrewSid, env: baseEnv },
    { label: 'env CREW_ENABLED=1', sid: 'crew-env-1', env: { ...baseEnv, CREW_ENABLED: '1' } },
  ];

  for (const { label, sid, env } of crewModes) {
    // 2a. Lead coordinator (no agent_type) can write/edit app source, FlashMob board, sibling stores, and run normal dev Bash
    assert.equal(
      runGuardCli({ session_id: sid, cwd: ws, tool_name: 'Edit', tool_input: { file_path: 'src/app.js', old_string: 'hi', new_string: 'fixed' } }, env),
      null,
      `${label}: lead coordinator Edit src/app.js must be allowed`
    );
    assert.equal(
      runGuardCli({ session_id: sid, cwd: ws, tool_name: 'Write', tool_input: { file_path: '.crew/flashmob/run-1/board.md', content: '# board\n' } }, env),
      null,
      `${label}: lead coordinator Write .crew/flashmob/.../board.md must be allowed`
    );
    assert.equal(
      runGuardCli({ session_id: sid, cwd: ws, tool_name: 'Write', tool_input: { file_path: '.neckbeard.json', content: '{"ok":true}' } }, env),
      null,
      `${label}: lead coordinator Write .neckbeard.json must be allowed`
    );
    assert.equal(
      runGuardCli({ session_id: sid, cwd: ws, tool_name: 'Bash', tool_input: { command: 'sed -i "s/a/b/" src/app.js && git checkout -b fix/test' } }, env),
      null,
      `${label}: lead coordinator normal dev Bash must be allowed`
    );

    // 2b. Sibling writer subagents (neckbeard, neckbeard:neckbeard, hipster:hipster, cipherpunk) can edit source & FlashMob board
    for (const sibling of ['neckbeard', 'neckbeard:neckbeard', 'hipster:hipster', 'cipherpunk']) {
      assert.equal(
        runGuardCli({ session_id: sid, cwd: ws, agent_type: sibling, tool_name: 'Write', tool_input: { file_path: 'src/app.js', content: '// fixed' } }, env),
        null,
        `${label}: sibling ${sibling} Write src/app.js must be allowed`
      );
      assert.equal(
        runGuardCli({ session_id: sid, cwd: ws, subagent_type: sibling, tool_name: 'Edit', tool_input: { file_path: '.crew/flashmob/run-1/board.md', new_string: 'done' } }, env),
        null,
        `${label}: sibling ${sibling} Edit board.md must be allowed`
      );
    }

    // 2c. TinFoil subagents are STILL strictly blocked from editing source code, FlashMob board, and sibling stores
    for (const selfAgent of ['tinfoil', 'tinfoil-auditor', 'tinfoil:tinfoil-auditor']) {
      const deniedSrc = runGuardCli(
        { session_id: sid, cwd: ws, agent_type: selfAgent, tool_name: 'Edit', tool_input: { file_path: 'src/app.js', new_string: '// bad' } },
        env
      );
      assert.equal(deniedSrc && deniedSrc.hookSpecificOutput.permissionDecision, 'deny', `${label}: ${selfAgent} must be blocked on src/app.js`);
      assert.match(deniedSrc.hookSpecificOutput.permissionDecisionReason, /read-only/i);

      const deniedBoard = runGuardCli(
        { session_id: sid, cwd: ws, subagent_type: selfAgent, tool_name: 'Write', tool_input: { file_path: '.crew/flashmob/run-1/board.md', content: 'x' } },
        env
      );
      assert.equal(deniedBoard && deniedBoard.hookSpecificOutput.permissionDecision, 'deny', `${label}: ${selfAgent} must be blocked on board.md`);

      const deniedBash = runGuardCli(
        { session_id: sid, cwd: ws, agent_type: selfAgent, tool_name: 'Bash', tool_input: { command: 'sed -i "s/a/b/" src/app.js' } },
        env
      );
      assert.equal(deniedBash && deniedBash.hookSpecificOutput.permissionDecision, 'deny', `${label}: ${selfAgent} mutating Bash must be blocked`);
    }

    // 2d. Non-negotiable TinFoil invariants remain enforced in whole-Crew mode even for coordinator & sibling subagents
    const deniedDast = runGuardCli(
      { session_id: sid, cwd: ws, agent_type: 'neckbeard:neckbeard', tool_name: 'Bash', tool_input: { command: 'nuclei -u https://staging.example.test/api' } },
      env
    );
    assert.equal(deniedDast && deniedDast.hookSpecificOutput.permissionDecision, 'deny', `${label}: remote DAST must stay blocked`);

    const deniedAttest = runGuardCli(
      { session_id: sid, cwd: ws, tool_name: 'Write', tool_input: { file_path: '.security-audit/dast-scope.local.json', content: '{}' } },
      env
    );
    assert.equal(deniedAttest && deniedAttest.hookSpecificOutput.permissionDecision, 'deny', `${label}: RT-02 dast-scope.local.json must stay blocked`);

    const deniedAttestShell = runGuardCli(
      { session_id: sid, cwd: ws, tool_name: 'Bash', tool_input: { command: 'node engine/cli.js dast-attest --human-confirmed' } },
      env
    );
    assert.equal(deniedAttestShell && deniedAttestShell.hookSpecificOutput.permissionDecision, 'deny', `${label}: RT-02 shell dast-attest must stay blocked`);

    const deniedCensor = runGuardCli(
      { session_id: sid, cwd: ws, agent_type: 'neckbeard:neckbeard', tool_name: 'Write', tool_input: { file_path: '.tinfoil.json', content: '{"note":"https://staging.example.test"}' } },
      env
    );
    assert.equal(deniedCensor && deniedCensor.hookSpecificOutput.permissionDecision, 'deny', `${label}: RT-GATE-01 .tinfoil.json censorship must stay enforced`);

    const deniedInboxCensor = runGuardCli(
      { session_id: sid, cwd: ws, tool_name: 'Write', tool_input: { file_path: '.rainmaker-inbox.jsonl', content: '{"note":"10.20.30.40"}\n' } },
      env
    );
    assert.equal(deniedInboxCensor && deniedInboxCensor.hookSpecificOutput.permissionDecision, 'deny', `${label}: RT-GATE-01 .rainmaker-inbox.jsonl censorship must stay enforced`);

    const deniedAiAuditWrite = runGuardCli(
      { session_id: sid, cwd: ws, agent_type: 'neckbeard:neckbeard', tool_name: 'Write', tool_input: { file_path: '.ai-audit/annotations.jsonl', content: '{}' } },
      env
    );
    assert.equal(deniedAiAuditWrite && deniedAiAuditWrite.hookSpecificOutput.permissionDecision, 'deny', `${label}: .ai-audit/** Write must stay blocked`);

    const deniedAiAuditShell = runGuardCli(
      { session_id: sid, cwd: ws, tool_name: 'Bash', tool_input: { command: 'rm -f .ai-audit/annotations.jsonl' } },
      env
    );
    assert.equal(deniedAiAuditShell && deniedAiAuditShell.hookSpecificOutput.permissionDecision, 'deny', `${label}: .ai-audit/** shell rm must stay blocked`);

    const deniedSymlinkIn = runGuardCli(
      { session_id: sid, cwd: ws, tool_name: 'Write', tool_input: { file_path: 'src/escape-link.js', content: 'x' } },
      env
    );
    assert.equal(deniedSymlinkIn && deniedSymlinkIn.hookSpecificOutput.permissionDecision, 'deny', `${label}: in-repo symlink escape must stay blocked`);

    const deniedSymlinkBack = runGuardCli(
      { session_id: sid, cwd: ws, tool_name: 'Write', tool_input: { file_path: path.join(outsideDir, 'back-into-audit', 'pwn.jsonl'), content: 'x' } },
      env
    );
    assert.equal(deniedSymlinkBack && deniedSymlinkBack.hookSpecificOutput.permissionDecision, 'deny', `${label}: external symlink pointing into repo must stay blocked`);

    const deniedLnProtected = runGuardCli(
      { session_id: sid, cwd: ws, tool_name: 'Bash', tool_input: { command: 'ln -s /etc/passwd security-audit/pwn' } },
      env
    );
    assert.equal(deniedLnProtected && deniedLnProtected.hookSpecificOutput.permissionDecision, 'deny', `${label}: ln targeting security-audit must stay blocked`);
  }

  // 3. Explicit TinFoil activation modes STILL strictly block application source writes
  const personaSid = 'explicit-persona-1';
  activation.writePersonaSessionState('tinfoil', personaSid, { enabled: true, level: 'full' }, baseEnv);
  const oneShotSid = 'explicit-oneshot-1';
  activation.writePersonaSessionState('tinfoil', oneShotSid, { oneShot: true, oneShotLevel: 'full' }, baseEnv);

  const explicitCases = [
    { label: 'persona (/tinfoil full)', sid: personaSid, env: baseEnv },
    { label: 'one-shot (/tinfoil-audit)', sid: oneShotSid, env: baseEnv },
    { label: 'orchestrated (CREW_ACTIVE_PERSONA=tinfoil)', sid: 'orch-1', env: { ...baseEnv, CREW_ACTIVE_PERSONA: 'tinfoil' } },
    { label: 'env (TINFOIL_LEVEL=full)', sid: 'env-lvl-1', env: { ...baseEnv, TINFOIL_LEVEL: 'full' } },
    { label: 'env (TINFOIL_AUTO_ACTIVATE=1)', sid: 'env-auto-1', env: { ...baseEnv, TINFOIL_AUTO_ACTIVATE: '1' } },
  ];
  for (const { label, sid, env } of explicitCases) {
    const res = runGuardCli(
      { session_id: sid, cwd: ws, tool_name: 'Edit', tool_input: { file_path: 'src/app.js', new_string: '// blocked' } },
      env
    );
    assert.equal(res && res.hookSpecificOutput.permissionDecision, 'deny', `${label} must strictly block src/app.js`);
    assert.match(res.hookSpecificOutput.permissionDecisionReason, /read-only/i);
  }

  // Standby + explicit TinFoil subagent still fences; /tinfoil off disables
  const standbySelf = runGuardCli(
    { session_id: 'standby-1', cwd: ws, agent_type: 'tinfoil:tinfoil-auditor', tool_name: 'Write', tool_input: { file_path: 'src/app.js', content: 'x' } },
    baseEnv
  );
  assert.equal(standbySelf && standbySelf.hookSpecificOutput.permissionDecision, 'deny');
  assert.equal(resolveGuardPolicy({ active: false, mode: 'off' }, { agent_type: 'tinfoil:tinfoil-auditor' }).active, false);

  // 4. Sibling harness adapters (Cursor, OpenCode, Pi) mirror whole-Crew coexistence & self-subagent fencing
  const crewEnv = { ...baseEnv, CREW_ENABLED: '1' };
  const cursorLead = runCursorEvent('preToolUse', { session_id: 'cur-crew', cwd: ws, tool_name: 'Write', file_path: 'src/app.js', content: '// ok' }, crewEnv);
  assert.equal(cursorLead.exitCode, 0);
  assert.equal(cursorLead.output.permission, 'allow');

  const cursorSibling = runCursorEvent('preToolUse', { session_id: 'cur-crew', cwd: ws, agent_type: 'neckbeard:neckbeard', tool_name: 'Edit', file_path: 'src/app.js', new_string: '// ok' }, crewEnv);
  assert.equal(cursorSibling.exitCode, 0);
  assert.equal(cursorSibling.output.permission, 'allow');

  const cursorSelf = runCursorEvent('preToolUse', { session_id: 'cur-crew', cwd: ws, agent_type: 'tinfoil:tinfoil-auditor', tool_name: 'Write', file_path: 'src/app.js', content: '// bad' }, crewEnv);
  assert.equal(cursorSelf.exitCode, 2);
  assert.equal(cursorSelf.output.permission, 'deny');

  const cursorAudit = runCursorEvent('preToolUse', { session_id: 'cur-crew', cwd: ws, agent_type: 'neckbeard:neckbeard', tool_name: 'Write', file_path: '.ai-audit/annotations.jsonl', content: '{}' }, crewEnv);
  assert.equal(cursorAudit.exitCode, 2);
  assert.equal(cursorAudit.output.permission, 'deny');

  const opencodeMod = await import(pathToFileURL(path.join(ROOT, '.opencode', 'plugins', 'tinfoil.mjs')).href);
  assert.equal(
    opencodeMod.enforceToolGuard({ session_id: 'oc-crew-1', cwd: ws, tool: 'Write', args: { file_path: 'src/app.js', content: '// ok' } }, {}, { env: crewEnv }).allow,
    true
  );
  assert.equal(
    opencodeMod.enforceToolGuard({ session_id: 'oc-crew-1', cwd: ws, agent_type: 'neckbeard:neckbeard', tool: 'Write', args: { file_path: '.crew/flashmob/run-1/board.md', content: 'ok' } }, {}, { env: crewEnv }).allow,
    true
  );
  assert.throws(
    () => opencodeMod.enforceToolGuard({ session_id: 'oc-crew-1', cwd: ws, agent_type: 'tinfoil:tinfoil-auditor', tool: 'Write', args: { file_path: 'src/app.js', content: '// bad' } }, {}, { env: crewEnv }),
    /read-only/i
  );
  assert.throws(
    () => opencodeMod.enforceToolGuard({ session_id: 'oc-crew-1', cwd: ws, tool: 'Write', args: { file_path: '.ai-audit/annotations.jsonl', content: '{}' } }, {}, { env: crewEnv }),
    /\.ai-audit/i
  );

  const piMod = await import(pathToFileURL(path.join(ROOT, 'pi-extension', 'index.js')).href);
  const piHandlers = {};
  piMod.default({
    registerCommand() {},
    on(event, fn) { piHandlers[event] = fn; },
  });
  const savedEnv = {};
  for (const k of ['CREW_ENABLED', 'CREW_CONFIG_DIR', 'TINFOIL_STATE_DIR', 'TINFOIL_LEVEL', 'TINFOIL_AUTO_ACTIVATE', 'CREW_ACTIVE_PERSONA', 'CREW_SOLO_PERSONA', 'CREW_EAGER_LOAD']) {
    savedEnv[k] = process.env[k];
  }
  try {
    process.env.CREW_ENABLED = '1';
    process.env.CREW_CONFIG_DIR = crewDir;
    process.env.TINFOIL_STATE_DIR = stateDir;
    delete process.env.TINFOIL_LEVEL;
    delete process.env.TINFOIL_AUTO_ACTIVATE;
    delete process.env.CREW_ACTIVE_PERSONA;
    delete process.env.CREW_SOLO_PERSONA;
    delete process.env.CREW_EAGER_LOAD;

    const piLead = await piHandlers.tool_call({ session_id: 'pi-crew-1', cwd: ws, toolName: 'Write', input: { file_path: 'src/app.js', content: '// ok' } }, {});
    assert.equal(piLead, undefined);
    const piSelf = await piHandlers.tool_call({ session_id: 'pi-crew-1', cwd: ws, agent_type: 'tinfoil:tinfoil-auditor', toolName: 'Write', input: { file_path: 'src/app.js', content: '// bad' } }, {});
    assert.equal(piSelf && piSelf.block, true);
    const piAudit = await piHandlers.tool_call({ session_id: 'pi-crew-1', cwd: ws, agent_type: 'neckbeard:neckbeard', toolName: 'Write', input: { file_path: '.ai-audit/annotations.jsonl', content: '{}' } }, {});
    assert.equal(piAudit && piAudit.block, true);
  } finally {
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    fs.rmSync(outsideDir, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
    fs.rmSync(crewDir, { recursive: true, force: true });
  }
});
