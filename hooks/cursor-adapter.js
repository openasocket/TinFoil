'use strict';
// Cursor IDE / CLI Lifecycle Hook Adapter for TinFoil (hooks/cursor-adapter.js).
// Bridges Cursor hooks.json v1 stdin/stdout protocol onto TinFoil's native hooks with zero shell interpolation.

const path = require('path');
const { execFileSync } = require('child_process');

const HOOKS_DIR = __dirname;
const MAX_STDIN = 4 * 1024 * 1024;
const EVENT_MAP = Object.freeze({
  sessionStart: { script: 'session-start.js', nativeEvent: 'SessionStart' },
  subagentStart: { script: 'subagent-start.js', nativeEvent: 'SubagentStart' },
  beforeSubmitPrompt: { script: 'prompt.js', nativeEvent: 'UserPromptSubmit' },
  beforeShellExecution: { script: 'guard.js', nativeEvent: 'PreToolUse' },
  preToolUse: { script: 'guard.js', nativeEvent: 'PreToolUse' },
});
const GUARD_EVENTS = new Set(['preToolUse', 'beforeShellExecution']);

function readStdin(timeoutMs = 1000, opts = {}) {
  const failClosed = Boolean(opts && opts.failClosed);
  return new Promise((resolve) => {
    let raw = '';
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      const cleaned = raw.replace(/^\uFEFF/, '');
      if (!cleaned.trim()) {
        resolve(failClosed ? { _parseError: 'empty or timed-out Cursor hook stdin' } : {});
        return;
      }
      try {
        const parsed = JSON.parse(cleaned);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          resolve(parsed);
        } else {
          resolve(failClosed ? { _parseError: 'non-object Cursor hook payload' } : {});
        }
      } catch (err) {
        resolve(failClosed ? { _parseError: `malformed Cursor hook JSON: ${err.message}` } : {});
      }
    };
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      if (raw.length < MAX_STDIN) raw += chunk.slice(0, MAX_STDIN - raw.length);
      if (raw.length >= MAX_STDIN) finish();
    });
    process.stdin.on('end', finish);
    process.stdin.on('error', finish);
    setTimeout(finish, timeoutMs).unref();
  });
}

function mapCursorToolName(rawName) {
  const n = String(rawName || '').trim();
  const lower = n.toLowerCase();
  if (lower === 'shell' || lower === 'run_terminal_cmd' || lower === 'terminal' || lower === 'bash' || lower === 'run_command' || lower === 'exec_command') return 'Bash';
  if (lower === 'strreplace' || lower === 'str_replace' || lower === 'edit_file' || lower === 'edit' || lower === 'search_replace') return 'Edit';
  if (lower === 'write' || lower === 'write_file' || lower === 'create_file' || lower === 'write_to_file') return 'Write';
  if (lower === 'multiedit' || lower === 'multi_edit') return 'MultiEdit';
  if (lower === 'apply_patch' || lower === 'patch' || lower === 'patch_file') return 'apply_patch';
  if (lower === 'notebookedit' || lower === 'notebook_edit') return 'NotebookEdit';
  if (lower === 'delete_file' || lower === 'remove_file') return 'delete_file';
  if (lower === 'rename_file' || lower === 'move_file') return 'rename_file';
  if (lower === 'replace_file_content' || lower === 'multi_replace_file_content') return lower;
  return n || 'Unknown';
}

function normalizeCursorPayload(event, cursorInput) {
  const safe = cursorInput && typeof cursorInput === 'object' ? cursorInput : {};
  const roots = Array.isArray(safe.workspace_roots) ? safe.workspace_roots : [];
  const cwd = safe.cwd || (roots.length > 0 ? roots[0] : process.cwd());
  const sessionId = safe.session_id || safe.conversation_id || safe.generation_id || 'cursor-default';

  const base = {
    session_id: String(sessionId),
    cwd: String(cwd),
    source: safe.source || 'startup',
    harness: 'cursor',
  };
  const callerAgentType = safe.agent_type || safe.subagent_type || safe.agent_name || safe.agent || safe.agentType || safe.subagentType || safe.agentName || '';
  if (callerAgentType) base.agent_type = String(callerAgentType);

  if (event === 'beforeSubmitPrompt') {
    base.prompt = typeof safe.prompt === 'string' ? safe.prompt : String(safe.user_prompt || safe.message || '');
  } else if (event === 'subagentStart') {
    if (typeof safe.prompt === 'string') base.prompt = safe.prompt;
  } else if (event === 'beforeShellExecution') {
    base.tool_name = 'Bash';
    const ti = safe.tool_input && typeof safe.tool_input === 'object' ? { ...safe.tool_input } : {};
    if (safe.command !== undefined && ti.command === undefined) ti.command = String(safe.command);
    if (safe.cmd !== undefined && ti.command === undefined) ti.command = String(safe.cmd);
    base.tool_input = ti;
  } else if (event === 'preToolUse') {
    base.tool_name = mapCursorToolName(safe.tool_name || safe.tool || (safe.command ? 'Shell' : ''));
    const ti = safe.tool_input && typeof safe.tool_input === 'object' ? { ...safe.tool_input } : {};
    if (safe.command !== undefined && ti.command === undefined) ti.command = safe.command;
    if (safe.file_path && !ti.file_path) ti.file_path = safe.file_path;
    if (safe.filePath && !ti.file_path) ti.file_path = safe.filePath;
    if (safe.target_file && !ti.file_path) ti.file_path = safe.target_file;
    if (safe.TargetFile && !ti.file_path) ti.file_path = safe.TargetFile;
    if (safe.path && !ti.file_path) ti.file_path = safe.path;
    if (safe.source_path && !ti.source_path) ti.source_path = safe.source_path;
    if (safe.dest_path && !ti.dest_path) ti.dest_path = safe.dest_path;
    if (safe.destination && !ti.destination) ti.destination = safe.destination;
    if (safe.old_path && !ti.old_path) ti.old_path = safe.old_path;
    if (safe.new_path && !ti.new_path) ti.new_path = safe.new_path;
    if (safe.from && !ti.from) ti.from = safe.from;
    if (safe.to && !ti.to) ti.to = safe.to;
    if (safe.notebook_path && !ti.notebook_path) ti.notebook_path = safe.notebook_path;
    if (safe.content !== undefined && ti.content === undefined) ti.content = safe.content;
    if (safe.new_string !== undefined && ti.new_string === undefined) ti.new_string = safe.new_string;
    if (safe.newString !== undefined && ti.new_string === undefined) ti.new_string = safe.newString;
    if (safe.patch !== undefined && ti.patch === undefined) ti.patch = safe.patch;
    if (safe.input !== undefined && ti.input === undefined) ti.input = safe.input;
    if (Array.isArray(safe.edits) && !Array.isArray(ti.edits)) ti.edits = safe.edits;
    base.tool_input = ti;
  }

  return base;
}

function translateNativeOutput(event, rawStdout) {
  let parsed = null;
  try {
    parsed = rawStdout && rawStdout.trim() ? JSON.parse(rawStdout) : null;
  } catch {
    parsed = null;
  }
  const hso = parsed && parsed.hookSpecificOutput ? parsed.hookSpecificOutput : {};
  const ctx = typeof hso.additionalContext === 'string' ? hso.additionalContext : '';

  if (GUARD_EVENTS.has(event)) {
    if (rawStdout && rawStdout.trim() && !parsed) {
      const reason = 'TinFoil fail-closed guard denied malformed hook response.';
      return {
        exitCode: 2,
        output: { permission: 'deny', agentMessage: reason, userMessage: reason, additional_context: reason },
      };
    }
    if (hso.permissionDecision === 'deny') {
      const reason = hso.permissionDecisionReason || 'Blocked by TinFoil PreToolUse read-only/DAST guard.';
      return {
        exitCode: 2,
        output: { permission: 'deny', agentMessage: reason, userMessage: reason, additional_context: reason },
      };
    }
    return { exitCode: 0, output: { permission: 'allow' } };
  }
  if (event === 'beforeSubmitPrompt') {
    const out = { continue: true };
    if (ctx) out.additional_context = ctx;
    return { exitCode: 0, output: out };
  }
  if (event === 'subagentStart') {
    const out = { permission: 'allow' };
    if (ctx) out.additional_context = ctx;
    return { exitCode: 0, output: out };
  }
  const out = {};
  if (ctx) out.additional_context = ctx;
  return { exitCode: 0, output: out };
}

function runCursorEvent(event, cursorInput, env = process.env) {
  if (event === 'beforeReadFile') {
    return { exitCode: 0, output: { permission: 'allow' } };
  }
  const entry = EVENT_MAP[event];
  if (!entry) return { exitCode: 0, output: {} };
  if (GUARD_EVENTS.has(event) && cursorInput && cursorInput._parseError) {
    const reason = `TinFoil fail-closed guard denied malformed ${event} payload: ${cursorInput._parseError}`;
    return {
      exitCode: 2,
      output: { permission: 'deny', agentMessage: reason, userMessage: reason, additional_context: reason },
    };
  }
  const scriptPath = path.join(HOOKS_DIR, entry.script);
  const nativePayload = normalizeCursorPayload(event, cursorInput);
  let stdout = '';
  let spawnErr = null;
  try {
    stdout = execFileSync(process.execPath, [scriptPath], {
      input: JSON.stringify(nativePayload),
      encoding: 'utf8',
      timeout: 8000,
      maxBuffer: 2 * 1024 * 1024,
      env,
      shell: false,
      stdio: ['pipe', 'pipe', 'ignore'],
    });
  } catch (err) {
    spawnErr = err;
    stdout = err && err.stdout ? String(err.stdout) : '';
  }
  if (GUARD_EVENTS.has(event) && spawnErr && !stdout.trim()) {
    const reason = `TinFoil fail-closed guard denied ${event} after hook execution failure: ${spawnErr.message || 'unknown error'}`;
    return {
      exitCode: 2,
      output: { permission: 'deny', agentMessage: reason, userMessage: reason, additional_context: reason },
    };
  }
  return translateNativeOutput(event, stdout);
}

module.exports = {
  EVENT_MAP,
  GUARD_EVENTS,
  mapCursorToolName,
  normalizeCursorPayload,
  translateNativeOutput,
  runCursorEvent,
};

if (require.main === module) {
  const event = process.argv[2] || '';
  (async () => {
    const input = await readStdin(1000, { failClosed: GUARD_EVENTS.has(event) });
    const res = runCursorEvent(event, input, process.env);
    process.stdout.write(JSON.stringify(res.output));
    process.exitCode = res.exitCode;
  })().finally(() => setTimeout(() => process.exit(process.exitCode || 0), 0));
}
