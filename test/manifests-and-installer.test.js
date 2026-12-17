'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const { registerPersonaPresence, syncAllHarnesses } = require('../scripts/install-all');
const { validatePersonaDescriptor } = require('../hooks/ensemble');
const { handleSessionStart } = require('../hooks/session-start');
const { handlePromptEvent } = require('../hooks/prompt');
const { buildSubagentContext } = require('../hooks/subagent-start');
const {
  REQUIRED_HEADLESS_CHROME_FLAGS,
  assertSafeHeadlessChromeArgs,
} = require('../engine/config-validator');

function walkFiles(dirPath, out = []) {
  if (!fs.existsSync(dirPath)) return out;
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const abs = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      walkFiles(abs, out);
    } else if (entry.isFile()) {
      out.push(abs);
    }
  }
  return out;
}

function isRepoRelativePath(rel) {
  if (typeof rel !== 'string' || !rel.trim()) return false;
  if (rel.startsWith('/') || rel.startsWith('~') || rel.includes('\\') || rel.includes('://')) return false;
  if (/^[A-Za-z]:/.test(rel)) return false;
  const parts = rel.split('/');
  if (parts.some((p) => !p || p === '.' || p === '..')) return false;
  const resolved = path.resolve(ROOT, rel);
  const relBack = path.relative(ROOT, resolved);
  return Boolean(relBack) && !relBack.startsWith('..') && !path.isAbsolute(relBack);
}

test('AGENTS.md <= 110 lines and byte-identical to skills/tinfoil/SKILL.md body', () => {
  const agentsMd = fs.readFileSync(path.join(ROOT, 'AGENTS.md'), 'utf8');
  const skillMd = fs.readFileSync(path.join(ROOT, 'skills', 'tinfoil', 'SKILL.md'), 'utf8');
  const lineCount = agentsMd.split(/\r?\n/).length;
  assert.ok(lineCount <= 110, `AGENTS.md has ${lineCount} lines (cap 110)`);

  const skillBody = skillMd.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n+/, '');
  assert.equal(agentsMd.trim(), skillBody.trim(), 'AGENTS.md must be byte-identical to skills/tinfoil/SKILL.md body');
  assert.match(skillMd, /Crew: TinFoil/);
  assert.match(skillMd, /https:\/\/thecrewis\.here/);
  assert.match(skillMd, /CREW_GIT_TRAILERS/);
  assert.ok(fs.existsSync(path.join(ROOT, 'CREW_PROTOCOL.md')), 'CREW_PROTOCOL.md required for Crew Persona Browser');
  assert.ok(fs.existsSync(path.join(ROOT, 'skills', 'tinfoil-memory', 'SKILL.md')), 'tinfoil-memory skill required');
});

test('Micro-Spark regression: skills/tinfoil/SKILL.md enforces gate, triggers, SPARK_HYPOTHESIS format, Wave 1 exclusion, byte budgets, and standby frontmatter', () => {
  const skillPath = path.join(ROOT, 'skills', 'tinfoil', 'SKILL.md');
  const agentsPath = path.join(ROOT, 'AGENTS.md');
  const skillMd = fs.readFileSync(skillPath, 'utf8');
  const agentsMd = fs.readFileSync(agentsPath, 'utf8');

  const microSparkLines = skillMd.split(/\r?\n/).filter((line) => /^\s*-\s+\*\*Micro-Spark/i.test(line));
  assert.equal(microSparkLines.length, 1, 'skills/tinfoil/SKILL.md must define exactly one standalone Micro-Spark bullet');

  const hookLine = microSparkLines[0];
  const hookBytes = Buffer.byteLength(hookLine, 'utf8');
  assert.ok(hookBytes > 0 && hookBytes <= 480, `Micro-Spark hook is ${hookBytes} UTF-8 bytes (max 480)`);

  // (a) Gate & zero-bloat skip conditions
  assert.match(hookLine, /0-token skip/i);
  assert.match(hookLine, /\btrivial\b/i);
  assert.match(hookLine, /crew-flashmob/i);
  assert.match(hookLine, /CREW_MICROSPARK=off/);
  assert.match(hookLine, /CREW_MICROSPARK_STANDALONE=0/);
  assert.match(hookLine, /microspark\.json/);

  // (b) TinFoil standalone triggers (WHEN to use)
  assert.match(hookLine, /When:/);
  assert.match(hookLine, /threat-model/i);
  assert.match(hookLine, /audit Stage 1->2/);
  assert.match(hookLine, /trust-boundary/i);

  // (c) SPARK_HYPOTHESIS | wire format & toggle command (HOW to use)
  assert.match(hookLine, /How:/);
  assert.match(hookLine, /zero-tool/i);
  assert.match(hookLine, /\b1-3\b/);
  assert.match(
    hookLine,
    /SPARK_HYPOTHESIS \| id=SPK-## \| breaks=A#\|none \| target= \| hypothesis= \| check=/
  );
  assert.match(hookLine, /crew-flashmob microspark/);
  assert.match(hookLine, /persona-contract/);
  assert.match(hookLine, /toggle/);
  assert.match(hookLine, /--persona tinfoil/);

  // (d) Wave 1 divergence exclusion (Wave 2 sharpen / standalone only)
  assert.match(hookLine, /Wave 2/i);
  assert.match(hookLine, /standalone/i);
  assert.match(hookLine, /never Wave 1/i);

  // (e) SKILL.md byte budget + disable-model-invocation: true + description <= 140 B (+ AGENTS.md mirror parity)
  const skillBytes = Buffer.byteLength(skillMd, 'utf8');
  assert.ok(skillBytes > 0 && skillBytes <= 24576, `skills/tinfoil/SKILL.md is ${skillBytes} UTF-8 bytes (max 24576)`);
  const skillBody = skillMd.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n+/, '');
  const skillBodyBytes = Buffer.byteLength(skillBody, 'utf8');
  assert.ok(skillBodyBytes <= 4400, `skills/tinfoil/SKILL.md body is ${skillBodyBytes} UTF-8 bytes (max 4400 for <=1,100-token solo budget)`);

  const fmMatch = skillMd.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n/);
  assert.ok(fmMatch, 'skills/tinfoil/SKILL.md missing YAML frontmatter');
  assert.match(
    fmMatch[1],
    /^disable-model-invocation:\s*true\s*$/m,
    'skills/tinfoil/SKILL.md must set disable-model-invocation: true'
  );
  const descMatch = fmMatch[1].match(/^description:\s*(.+)$/m);
  assert.ok(descMatch, 'skills/tinfoil/SKILL.md missing single-line description');
  const rawDesc = descMatch[1].trim();
  const unquotedDesc =
    (rawDesc.startsWith('"') && rawDesc.endsWith('"')) || (rawDesc.startsWith("'") && rawDesc.endsWith("'"))
      ? rawDesc.slice(1, -1)
      : rawDesc;
  const descBytes = Buffer.byteLength(unquotedDesc, 'utf8');
  assert.ok(descBytes > 0 && descBytes <= 140, `skills/tinfoil/SKILL.md description is ${descBytes} UTF-8 bytes (max 140)`);

  const agentsMicroSparkLines = agentsMd.split(/\r?\n/).filter((line) => /^\s*-\s+\*\*Micro-Spark/i.test(line));
  assert.deepEqual(agentsMicroSparkLines, microSparkLines, 'AGENTS.md must mirror the exact Micro-Spark hook bullet');
});

test('install-all.js --dry-run exits 0 with zero disk writes and registers clean §4.5 descriptor without installerTargets', () => {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-home-'));
  const tmpCrew = path.join(tmpHome, '.config', 'crew');
  const env = { ...process.env, HOME: tmpHome, CREW_CONFIG_DIR: tmpCrew, PATH: '/usr/bin:/bin' };

  // 1. CLI --dry-run exits 0 and writes nothing
  const out = execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'install-all.js'), '--dry-run', '--json'], {
    cwd: ROOT,
    env,
    encoding: 'utf8',
  });
  const parsed = JSON.parse(out);
  assert.equal(parsed.dryRun, true);
  assert.equal(fs.existsSync(tmpCrew), false, '--dry-run must perform zero disk writes');

  // 2. Selective --harness cursor,opencode,grok,antigravity,pi registration + §4.5 registry write
  fs.mkdirSync(path.join(tmpHome, '.cursor'), { recursive: true });
  fs.mkdirSync(path.join(tmpHome, '.config', 'opencode'), { recursive: true });
  fs.mkdirSync(path.join(tmpHome, '.grok'), { recursive: true });
  fs.mkdirSync(path.join(tmpHome, '.gemini', 'config', 'plugins'), { recursive: true });
  fs.mkdirSync(path.join(tmpHome, '.pi', 'agent'), { recursive: true });

  const syncReport = syncAllHarnesses({
    env,
    dryRun: false,
    harnesses: ['cursor', 'opencode', 'grok', 'antigravity', 'pi'],
  });
  assert.equal(syncReport.errors.length, 0);
  assert.equal(syncReport.presence.registered, true);

  // Verify OpenCode full package + working ESM loader shim
  const ocLoader = path.join(tmpHome, '.config', 'opencode', 'plugins', 'tinfoil.mjs');
  assert.ok(fs.existsSync(ocLoader), 'OpenCode loader shim exists');
  assert.ok(fs.existsSync(path.join(tmpHome, '.config', 'opencode', 'plugins', 'tinfoil', 'lib', 'fs-safe.js')), 'OpenCode full package copied');

  // Verify Grok config.toml enabled plugins
  const grokToml = fs.readFileSync(path.join(tmpHome, '.grok', 'config.toml'), 'utf8');
  assert.match(grokToml, /enabled\s*=\s*\[.*"tinfoil".*\]/);

  // Verify Antigravity 1x skills mode moves agents/ -> agents.disabled/ and removes agents key
  const agyDir = path.join(tmpHome, '.gemini', 'config', 'plugins', 'tinfoil');
  assert.equal(fs.existsSync(path.join(agyDir, 'agents')), false);
  assert.ok(fs.existsSync(path.join(agyDir, 'agents.disabled', 'tinfoil-auditor.md')));
  const agyManifest = JSON.parse(fs.readFileSync(path.join(agyDir, 'plugin.json'), 'utf8'));
  assert.equal('agents' in agyManifest, false);

  // Verify Pi extension synced directly
  assert.ok(fs.existsSync(path.join(tmpHome, '.pi', 'agent', 'extensions', 'tinfoil', 'pi-extension', 'index.js')));

  const regJsonPath = path.join(tmpCrew, 'registry', 'personas', 'tinfoil.json');
  assert.ok(fs.existsSync(regJsonPath), 'registry/personas/tinfoil.json written');
  const regObj = JSON.parse(fs.readFileSync(regJsonPath, 'utf8'));
  assert.equal(regObj.id, 'tinfoil');
  assert.equal(regObj.squad, 'domaincraft');
  assert.equal('installerTargets' in regObj, false, 'installerTargets must be stripped for Rust deny_unknown_fields');
  assert.equal('tooling' in regObj, false, 'tooling must be stripped for Rust deny_unknown_fields');

  // Verify Crew canonical presence.jsonl schema
  const presenceLog = fs.readFileSync(path.join(tmpCrew, 'registry', 'presence.jsonl'), 'utf8');
  assert.ok(!presenceLog.includes('\r'), 'presence.jsonl must be LF-only');
  assert.ok(Buffer.byteLength(presenceLog, 'utf8') < 4096);
  const presenceRec = JSON.parse(presenceLog.trim());
  assert.equal(presenceRec.event, 'persona_installed');
  assert.equal(presenceRec.id, 'tinfoil');
  assert.equal(presenceRec.kind, 'domaincraft');
  assert.equal(presenceRec.squad, 'domaincraft');
  assert.equal(presenceRec.wireEnvelope, '[TINFOIL-AUDIT]');
  assert.equal(presenceRec.enclaveAware, true);
  assert.ok(typeof presenceRec.timestamp === 'string' && presenceRec.timestamp.endsWith('Z'));

  // 3. Validate directly with TinFoil ensemble.js and sibling Crew validators if present
  const rawRepoManifest = fs.readFileSync(path.join(ROOT, 'crew-persona.json'), 'utf8');
  const rawDropInManifest = fs.readFileSync(regJsonPath, 'utf8');
  const localRepoCheck = validatePersonaDescriptor(rawRepoManifest, { expectedStem: 'tinfoil', fromRegistry: false });
  assert.equal(localRepoCheck.valid, true, `TinFoil ensemble.js rejected repo crew-persona.json: ${localRepoCheck.reason}`);
  const localDropInCheck = validatePersonaDescriptor(rawDropInManifest, { expectedStem: 'tinfoil', fromRegistry: true });
  assert.equal(localDropInCheck.valid, true, `TinFoil ensemble.js rejected drop-in registry JSON: ${localDropInCheck.reason}`);

  const crewDir = path.resolve(ROOT, '..', 'Crew');
  const crewValidatorPath = path.join(crewDir, 'scripts', 'validate-manifests.js');
  if (fs.existsSync(crewValidatorPath)) {
    const { validatePersonaRepo } = require(crewValidatorPath);
    const rep = validatePersonaRepo(ROOT);
    const nonLegacyErrors = (rep.errors || []).filter(
      (err) => !/must set maxTurns \(1\.\.(?:20|30)\)/i.test(String(err))
    );
    assert.equal(nonLegacyErrors.length, 0, `Crew validate-manifests.js errors: ${nonLegacyErrors.join('; ')}`);
  }
  const crewEnsemblePath = path.join(crewDir, 'scripts', 'crew-ensemble.js');
  if (fs.existsSync(crewEnsemblePath)) {
    const { validateAndNormalizeDescriptor } = require(crewEnsemblePath);
    let repoManifestCheck = validateAndNormalizeDescriptor(rawRepoManifest, 'tinfoil');
    if (!repoManifestCheck.ok && /unknown field ['"]tooling['"]/i.test(String(repoManifestCheck.reason || ''))) {
      // Sibling Crew checkout predates optional repo-only "tooling"; verify all remaining fields against Crew.
      const withoutTooling = JSON.parse(rawRepoManifest);
      delete withoutTooling.tooling;
      repoManifestCheck = validateAndNormalizeDescriptor(JSON.stringify(withoutTooling), 'tinfoil');
    }
    assert.equal(repoManifestCheck.ok, true, `Crew crew-ensemble.js rejected repo crew-persona.json: ${repoManifestCheck.reason}`);
    const dropInCheck = validateAndNormalizeDescriptor(rawDropInManifest, 'tinfoil');
    assert.equal(dropInCheck.ok, true, `Crew crew-ensemble.js rejected drop-in registry JSON: ${dropInCheck.reason}`);
  }
});

test('all versioned manifests, README badge, default toolVersion constants, skill frontmatter, and bin modes stay in lockstep', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const ver = pkg.version;
  assert.match(ver, /^\d+\.\d+\.\d+$/);

  const versionChecks = [
    ['plugin.json', (d) => d.version],
    ['crew-persona.json', (d) => d.version],
    ['gemini-extension.json', (d) => d.version],
    ['.claude-plugin/plugin.json', (d) => d.version],
    ['.codex-plugin/plugin.json', (d) => d.version],
    ['.cursor-plugin/plugin.json', (d) => d.version],
    ['.cursor-plugin/marketplace.json', (d) => d.metadata && d.metadata.version],
    ['.github/plugin/plugin.json', (d) => d.version],
  ];
  for (const [rel, getter] of versionChecks) {
    const doc = JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
    assert.equal(getter(doc), ver, `${rel} version drift (expected ${ver})`);
  }

  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.ok(readme.includes(`version-v${ver}%20%C2%B7%20AGPL--3.0`), `README.md badge must match v${ver}`);
  assert.ok(readme.includes(`alt="v${ver} AGPL-3.0-only"`), `README.md badge alt must match v${ver}`);

  const emitIdx = fs.readFileSync(path.join(ROOT, 'engine', 'emit', 'index.js'), 'utf8');
  const emitSarif = fs.readFileSync(path.join(ROOT, 'engine', 'emit', 'sarif.js'), 'utf8');
  const installAll = fs.readFileSync(path.join(ROOT, 'scripts', 'install-all.js'), 'utf8');
  assert.ok(emitIdx.includes(`toolVersion = '${ver}'`), `engine/emit/index.js toolVersion must match ${ver}`);
  assert.ok(emitSarif.includes(`toolVersion = '${ver}'`), `engine/emit/sarif.js toolVersion must match ${ver}`);
  assert.ok(installAll.includes(`'${ver}'`), `scripts/install-all.js fallback version must match ${ver}`);

  // Verify every declared skill has matching frontmatter name, bounded single-line description, and openai.yaml
  const crewManifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'crew-persona.json'), 'utf8'));
  for (const skill of crewManifest.skills) {
    const skillPath = path.join(ROOT, 'skills', skill, 'SKILL.md');
    assert.ok(fs.existsSync(skillPath), `missing skill file ${skillPath}`);
    const body = fs.readFileSync(skillPath, 'utf8');
    const fmMatch = body.match(/^---\n([\s\S]*?)\n---\n/);
    assert.ok(fmMatch, `${skill}/SKILL.md missing YAML frontmatter`);
    const nameMatch = fmMatch[1].match(/^name:\s*(.+)$/m);
    const descMatch = fmMatch[1].match(/^description:\s*(.+)$/m);
    assert.equal(nameMatch && nameMatch[1].trim().replace(/^["']|["']$/g, ''), skill, `${skill} frontmatter name mismatch`);
    assert.ok(descMatch && descMatch[1].trim().length > 10 && descMatch[1].trim().length <= 1024, `${skill} description invalid`);
    const openaiYaml = path.join(ROOT, 'skills', skill, 'agents', 'openai.yaml');
    assert.ok(fs.existsSync(openaiYaml), `missing ${skill}/agents/openai.yaml`);
  }

  // Verify package.json bin targets have Node shebang and executable mode on POSIX
  for (const rel of Object.values(pkg.bin || {})) {
    const abs = path.join(ROOT, rel);
    const head = fs.readFileSync(abs, 'utf8').split('\n')[0];
    assert.equal(head, '#!/usr/bin/env node', `${rel} must start with #!/usr/bin/env node`);
    if (process.platform !== 'win32') {
      assert.ok((fs.statSync(abs).mode & 0o111) !== 0, `${rel} must be executable (0o755)`);
    }
  }
});

test('all 8 skills enforce minimal standby frontmatter (<= 140 UTF-8 byte single-line description, disable-model-invocation, openai.yaml)', () => {
  const crewManifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'crew-persona.json'), 'utf8'));
  const skillsDir = path.join(ROOT, 'skills');
  const discoveredSkills = fs
    .readdirSync(skillsDir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && !d.name.startsWith('.'))
    .map((d) => d.name)
    .sort();

  assert.equal(discoveredSkills.length, 8, `expected 8 skill directories, found ${discoveredSkills.length}`);
  assert.deepEqual(
    discoveredSkills,
    [...crewManifest.skills].sort(),
    'skills/ directory must match crew-persona.json skills list'
  );

  for (const skill of discoveredSkills) {
    const skillPath = path.join(skillsDir, skill, 'SKILL.md');
    assert.ok(fs.existsSync(skillPath), `missing ${skillPath}`);
    const body = fs.readFileSync(skillPath, 'utf8');
    const fmMatch = body.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n/);
    assert.ok(fmMatch, `${skill}/SKILL.md missing YAML frontmatter`);

    const fmLines = fmMatch[1].split(/\r?\n/);
    const descIndices = [];
    for (let i = 0; i < fmLines.length; i += 1) {
      if (/^description\s*:/.test(fmLines[i])) descIndices.push(i);
    }
    assert.equal(descIndices.length, 1, `${skill}/SKILL.md must declare exactly one description field`);

    const descIdx = descIndices[0];
    const rawDesc = fmLines[descIdx].replace(/^description\s*:\s*/, '').trim();
    assert.ok(rawDesc.length > 0, `${skill}/SKILL.md description must be non-empty on a single line`);
    assert.equal(/^[>|][-+]?$/.test(rawDesc), false, `${skill}/SKILL.md description must not use multiline YAML block scalars`);
    if (descIdx + 1 < fmLines.length) {
      assert.equal(
        /^[ \t]+/.test(fmLines[descIdx + 1]),
        false,
        `${skill}/SKILL.md description must not wrap onto indented continuation lines`
      );
    }

    const unquotedDesc =
      (rawDesc.startsWith('"') && rawDesc.endsWith('"')) || (rawDesc.startsWith("'") && rawDesc.endsWith("'"))
        ? rawDesc.slice(1, -1)
        : rawDesc;
    const descBytes = Buffer.byteLength(unquotedDesc, 'utf8');
    assert.ok(descBytes > 0 && descBytes <= 140, `${skill}/SKILL.md description is ${descBytes} UTF-8 bytes (max 140)`);

    assert.match(
      fmMatch[1],
      /^disable-model-invocation:\s*true\s*$/m,
      `${skill}/SKILL.md must set disable-model-invocation: true`
    );

    const openaiYamlPath = path.join(skillsDir, skill, 'agents', 'openai.yaml');
    assert.ok(fs.existsSync(openaiYamlPath), `missing ${openaiYamlPath}`);
    const openaiYaml = fs.readFileSync(openaiYamlPath, 'utf8');
    assert.match(
      openaiYaml,
      /^\s*allow_implicit_invocation:\s*false\s*$/m,
      `${skill}/agents/openai.yaml must set allow_implicit_invocation: false`
    );
  }
});

test('skills/, agents/, rules/, and AGENTS.md stay <= 24 KiB with zero inline data blobs', () => {
  const MAX_PROMPT_FILE_BYTES = 24576;
  const MAX_JSON_BLOB_BYTES = 16384;
  const checkedDirs = ['skills', 'agents', 'rules'];
  const allFiles = [];

  for (const dir of checkedDirs) {
    for (const abs of walkFiles(path.join(ROOT, dir))) {
      allFiles.push(abs);
    }
  }
  const agentsMdPath = path.join(ROOT, 'AGENTS.md');
  assert.ok(fs.existsSync(agentsMdPath), 'AGENTS.md must exist');
  allFiles.push(agentsMdPath);

  for (const abs of allFiles) {
    const rel = path.relative(ROOT, abs);
    const size = fs.statSync(abs).size;
    assert.ok(size <= MAX_PROMPT_FILE_BYTES, `${rel} is ${size} bytes (cap ${MAX_PROMPT_FILE_BYTES})`);
    assert.equal(
      /\.(?:csv|sqlite|sqlite3|db)$/i.test(rel),
      false,
      `${rel} must not store inline dataset files (.csv/.sqlite/.db)`
    );
    if (/\.json$/i.test(rel)) {
      assert.ok(size <= MAX_JSON_BLOB_BYTES, `${rel} is ${size} bytes (JSON cap ${MAX_JSON_BLOB_BYTES})`);
    }
  }
});

test('standby hooks emit 0 bytes on ordinary prompts when TinFoil is dormant', () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-standby-'));
  try {
    const tmpHome = path.join(tmpRoot, 'home');
    const tmpCrew = path.join(tmpRoot, 'crew');
    const tmpState = path.join(tmpRoot, 'state');
    const tmpWs = path.join(tmpRoot, 'workspace');
    fs.mkdirSync(tmpHome, { recursive: true });
    fs.mkdirSync(tmpCrew, { recursive: true });
    fs.mkdirSync(tmpState, { recursive: true });
    fs.mkdirSync(tmpWs, { recursive: true });

    const dormantEnv = {
      PATH: process.env.PATH || '/usr/bin:/bin',
      HOME: tmpHome,
      CREW_CONFIG_DIR: tmpCrew,
      TINFOIL_STATE_DIR: tmpState,
    };

    const ordinaryPrompts = [
      'Fix the typo in README.md',
      'Add unit tests for date formatting helpers',
      'What scripts are defined in package.json?',
    ];

    // 1. In-process hook handlers emit empty string (0 bytes)
    const ssOut = handleSessionStart({ cwd: tmpWs, session_id: 'standby-session' }, dormantEnv);
    assert.equal(ssOut, '');
    assert.equal(Buffer.byteLength(ssOut, 'utf8'), 0);

    for (const prompt of ordinaryPrompts) {
      const pOut = handlePromptEvent({ cwd: tmpWs, session_id: 'standby-session', prompt }, dormantEnv);
      assert.equal(pOut, '', `prompt.js must emit 0 bytes for dormant prompt: ${prompt}`);
      assert.equal(Buffer.byteLength(pOut, 'utf8'), 0);
    }

    const subOut = buildSubagentContext(
      { cwd: tmpWs, session_id: 'standby-session', subagent_type: 'general-purpose', prompt: 'Summarize helper modules' },
      dormantEnv
    );
    assert.equal(subOut, '');
    assert.equal(Buffer.byteLength(subOut, 'utf8'), 0);

    // 2. Subprocess CLI hook invocations emit 0 bytes to stdout
    const cliChecks = [
      ['hooks/session-start.js', { cwd: tmpWs, session_id: 'standby-cli' }],
      ['hooks/prompt.js', { cwd: tmpWs, session_id: 'standby-cli', prompt: ordinaryPrompts[0] }],
      ['hooks/subagent-start.js', { cwd: tmpWs, session_id: 'standby-cli', subagent_type: 'general-purpose', prompt: ordinaryPrompts[1] }],
    ];
    for (const [relHook, payload] of cliChecks) {
      const stdout = execFileSync(process.execPath, [path.join(ROOT, relHook)], {
        cwd: tmpWs,
        env: dormantEnv,
        input: JSON.stringify(payload),
        encoding: 'utf8',
      });
      assert.equal(stdout, '', `${relHook} CLI must emit 0 bytes when dormant`);
      assert.equal(Buffer.byteLength(stdout, 'utf8'), 0);
    }
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('crew-persona.json declares valid repo-relative tooling metadata and registerPersonaPresence() strips it for Rust registry', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'crew-persona.json'), 'utf8'));
  assert.ok(manifest.tooling && typeof manifest.tooling === 'object' && !Array.isArray(manifest.tooling), 'crew-persona.json must declare tooling object');

  const { engine, toolInstaller, datasets, foundryBuiltins } = manifest.tooling;
  assert.equal(isRepoRelativePath(engine), true, `tooling.engine must be repo-relative: ${engine}`);
  assert.equal(isRepoRelativePath(toolInstaller), true, `tooling.toolInstaller must be repo-relative: ${toolInstaller}`);
  assert.ok(fs.existsSync(path.join(ROOT, engine)), `tooling.engine target must exist: ${engine}`);
  assert.ok(fs.existsSync(path.join(ROOT, toolInstaller)), `tooling.toolInstaller target must exist: ${toolInstaller}`);
  assert.ok(Array.isArray(datasets) && datasets.length > 0, 'tooling.datasets must be a non-empty array');
  for (const ds of datasets) {
    assert.ok(typeof ds === 'string' && ds.trim().length > 0, `invalid tooling dataset id: ${ds}`);
  }
  assert.ok(Array.isArray(foundryBuiltins), 'tooling.foundryBuiltins must be an array');

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-reg-strip-'));
  try {
    const tmpCrew = path.join(tmpRoot, '.config', 'crew');
    const env = { ...process.env, HOME: tmpRoot, CREW_CONFIG_DIR: tmpCrew };
    const result = registerPersonaPresence({ env, dryRun: false });
    assert.equal(result.registered, true);

    const regPath = path.join(tmpCrew, 'registry', 'personas', 'tinfoil.json');
    assert.ok(fs.existsSync(regPath), 'registry/personas/tinfoil.json must be written');
    const rawReg = fs.readFileSync(regPath, 'utf8');
    const regObj = JSON.parse(rawReg);
    assert.equal('tooling' in regObj, false, 'registerPersonaPresence() must strip tooling');
    assert.equal('installerTargets' in regObj, false, 'registerPersonaPresence() must strip installerTargets');
    const check = validatePersonaDescriptor(rawReg, { expectedStem: 'tinfoil', fromRegistry: true });
    assert.equal(check.valid, true, `registry descriptor invalid after stripping: ${check.reason}`);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('scripts/install-tools.js forbids shell:true and shell pipes, and Chrome/CDP launch flags enforce mock keychain + basic password store', () => {
  const installerSrc = fs.readFileSync(path.join(ROOT, 'scripts', 'install-tools.js'), 'utf8');
  assert.equal(/shell\s*:\s*true\b/i.test(installerSrc), false, 'scripts/install-tools.js must never use shell: true');
  assert.equal(/\bcurl\b[^\n|]*\|\s*(?:ba|z|da|k|a)?sh\b/i.test(installerSrc), false, 'scripts/install-tools.js must never contain curl | sh');
  assert.equal(/\bwget\b[^\n|]*\|\s*(?:ba|z|da|k|a)?sh\b/i.test(installerSrc), false, 'scripts/install-tools.js must never contain wget | sh');

  // Verify Chrome/CDP guardrail helper requires both flags and rejects omissions
  assert.ok(REQUIRED_HEADLESS_CHROME_FLAGS.includes('--use-mock-keychain'));
  assert.ok(REQUIRED_HEADLESS_CHROME_FLAGS.includes('--password-store=basic'));
  assert.doesNotThrow(() => {
    assertSafeHeadlessChromeArgs(['--headless=new', '--use-mock-keychain', '--password-store=basic']);
  });
  assert.throws(
    () => assertSafeHeadlessChromeArgs(['--headless=new', '--password-store=basic']),
    /--use-mock-keychain/
  );
  assert.throws(
    () => assertSafeHeadlessChromeArgs(['--headless=new', '--use-mock-keychain']),
    /--password-store=basic/
  );

  // Static audit across engine/ and scripts/: any Chrome/CDP launch flags must enforce both mock-keychain & password-store=basic
  const chromeLaunchPattern = /(?:--headless(?:=|\b)|--remote-debugging-(?:port|address)|puppeteer\.launch|chromium\.launch|chrome-headless-shell|google-chrome)/i;
  const codeFiles = [
    ...walkFiles(path.join(ROOT, 'engine')),
    ...walkFiles(path.join(ROOT, 'scripts')),
  ].filter((f) => /\.(?:c|m)?js$/i.test(f));

  for (const abs of codeFiles) {
    const src = fs.readFileSync(abs, 'utf8');
    if (chromeLaunchPattern.test(src)) {
      const rel = path.relative(ROOT, abs);
      const enforcesDirectly = src.includes('--use-mock-keychain') && src.includes('--password-store=basic');
      const enforcesViaValidator = src.includes('assertSafeHeadlessChromeArgs');
      assert.ok(
        enforcesDirectly || enforcesViaValidator,
        `${rel} references Chrome/CDP launch flags without enforcing --use-mock-keychain and --password-store=basic`
      );
    }
  }
});

test('verification seals enforce unified 512x512 serrated tax-stamp standard, dark-identity polarity, exact PNG/SVG parity, and README <picture> embeds', () => {
  const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const readPngMeta = (filePath) => {
    const buf = fs.readFileSync(filePath);
    assert.ok(buf.length >= 29 && buf.subarray(0, 8).equals(PNG_SIG), `${filePath} must be a valid PNG`);
    assert.equal(buf.subarray(12, 16).toString('ascii'), 'IHDR', `${filePath} missing IHDR chunk`);
    return {
      buf,
      width: buf.readUInt32BE(16),
      height: buf.readUInt32BE(20),
      bitDepth: buf[24],
      colorType: buf[25],
    };
  };

  // Canonical die-cut stickers exist as 1024x1024 RGBA PNGs
  for (const sticker of ['pete-sticker.png', 'petra-sticker.png']) {
    const meta = readPngMeta(path.join(ROOT, 'assets', sticker));
    assert.equal(meta.width, 1024, `${sticker} width must be 1024`);
    assert.equal(meta.height, 1024, `${sticker} height must be 1024`);
    assert.equal(meta.colorType, 6, `${sticker} must be RGBA (colorType 6)`);
  }

  // All 9 seal stems (default dark + explicit dark/light + Pete & Petra dual-variant twins)
  const sealStems = [
    'seal',
    'seal-dark',
    'seal-light',
    'seal-pete',
    'seal-pete-dark',
    'seal-pete-light',
    'seal-petra',
    'seal-petra-dark',
    'seal-petra-light',
  ];

  const pngByStem = {};
  const svgByStem = {};

  for (const stem of sealStems) {
    const pngPath = path.join(ROOT, 'assets', `${stem}.png`);
    const svgPath = path.join(ROOT, 'assets', `${stem}.svg`);
    assert.ok(fs.existsSync(pngPath), `missing assets/${stem}.png`);
    assert.ok(fs.existsSync(svgPath), `missing assets/${stem}.svg`);

    const meta = readPngMeta(pngPath);
    assert.equal(meta.width, 512, `assets/${stem}.png must be 512px wide`);
    assert.equal(meta.height, 512, `assets/${stem}.png must be 512px tall`);
    assert.equal(meta.colorType, 6, `assets/${stem}.png must be RGBA (transparent outer canvas)`);

    const svg = fs.readFileSync(svgPath, 'utf8');
    assert.match(svg, /viewBox="0 0 512 512"/, `assets/${stem}.svg must declare viewBox="0 0 512 512"`);
    assert.match(svg, /width="512"\s+height="512"/, `assets/${stem}.svg must declare width="512" height="512"`);
    assert.equal(/<script\b|<foreignObject\b|\bon[a-z]+\s*=|javascript:/i.test(svg), false, `assets/${stem}.svg contains unsafe markup`);

    // Exact PNG/SVG parity: embedded base64 payload matches paired PNG byte-for-byte
    const b64Match = svg.match(/href="data:image\/png;base64,([A-Za-z0-9+/=]+)"/);
    assert.ok(b64Match, `assets/${stem}.svg must embed lossless data:image/png;base64 payload`);
    assert.equal(
      Buffer.from(b64Match[1], 'base64').equals(meta.buf),
      true,
      `assets/${stem}.svg embedded image must match assets/${stem}.png byte-for-byte`
    );

    pngByStem[stem] = meta.buf;
    svgByStem[stem] = svg;
  }

  // Dark-Identity Polarity Contract: default = DARK, light != dark, Pete != Petra
  assert.equal(pngByStem['seal'].equals(pngByStem['seal-dark']), true, 'seal.png must equal seal-dark.png (dark-identity default)');
  assert.equal(svgByStem['seal'], svgByStem['seal-dark'], 'seal.svg must equal seal-dark.svg (dark-identity default)');
  assert.equal(pngByStem['seal-pete'].equals(pngByStem['seal-pete-dark']), true, 'seal-pete.png must equal seal-pete-dark.png');
  assert.equal(pngByStem['seal-pete'].equals(pngByStem['seal-dark']), true, 'seal-pete.png must equal seal-dark.png');
  assert.equal(pngByStem['seal-petra'].equals(pngByStem['seal-petra-dark']), true, 'seal-petra.png must equal seal-petra-dark.png');
  assert.equal(pngByStem['seal-dark'].equals(pngByStem['seal-light']), false, 'seal-dark.png must differ from seal-light.png');
  assert.equal(pngByStem['seal-petra-dark'].equals(pngByStem['seal-petra-light']), false, 'seal-petra-dark.png must differ from seal-petra-light.png');
  assert.equal(pngByStem['seal-pete'].equals(pngByStem['seal-petra']), false, 'Pete and Petra seals must be distinct');

  // README.md embeds adaptive dark/light <picture> seals for both Pete and Petra
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.ok(readme.includes('srcset="assets/seal-dark.png"'), 'README.md must reference assets/seal-dark.png');
  assert.ok(readme.includes('srcset="assets/seal-light.png"'), 'README.md must reference assets/seal-light.png');
  assert.ok(readme.includes('src="assets/seal.png" width="210" height="210"'), 'README.md must render square 210x210 seal.png');
  assert.ok(readme.includes('srcset="assets/seal-petra-dark.png"'), 'README.md must reference assets/seal-petra-dark.png');
  assert.ok(readme.includes('srcset="assets/seal-petra-light.png"'), 'README.md must reference assets/seal-petra-light.png');
  assert.ok(readme.includes('src="assets/seal-petra.png" width="210" height="210"'), 'README.md must render square 210x210 seal-petra.png');
});

test('turn caps across agents, docs, and runtime stay aligned with CrewFlashMob v0.8.8 floors (no premature low caps or soft tool-call caps)', () => {
  const CREW_FLASHMOB_HARD_MAX = 500;
  const CREW_FLASHMOB_READONLY_FLOOR = 350;
  const READONLY_NON_AUDITOR_RE = /(?:-(?:reviewer|verifier|postmortem|redteam|triage))\.md$/i;

  const agentsDir = path.join(ROOT, 'agents');
  const agentFiles = fs
    .readdirSync(agentsDir, { withFileTypes: true })
    .filter((d) => d.isFile() && d.name.endsWith('.md'))
    .map((d) => d.name)
    .sort();
  assert.ok(agentFiles.length > 0, 'agents/ must define at least one agent file');

  for (const file of agentFiles) {
    const abs = path.join(agentsDir, file);
    const content = fs.readFileSync(abs, 'utf8');
    const fmMatch = content.match(/^---\r?\n([\s\S]*?)\r?\n---/);
    assert.ok(fmMatch, `agents/${file} missing YAML frontmatter`);

    const turnMatch = fmMatch[1].match(/^(?:maxTurns|max_turns):\s*(\d+)\s*$/m);
    assert.ok(turnMatch, `agents/${file} must declare integer maxTurns / max_turns in frontmatter`);
    const maxTurns = Number(turnMatch[1]);
    const requiredFloor = READONLY_NON_AUDITOR_RE.test(file)
      ? CREW_FLASHMOB_READONLY_FLOOR
      : CREW_FLASHMOB_HARD_MAX;
    assert.ok(
      Number.isInteger(maxTurns) && maxTurns >= requiredFloor,
      `agents/${file} maxTurns=${maxTurns} is below CrewFlashMob floor (${requiredFloor})`
    );
  }

  // Ensure README.md, SPEC.md, engine/, and hooks/ do not hardcode low maxTurns / max_turns caps
  const capCheckedFiles = [
    path.join(ROOT, 'README.md'),
    path.join(ROOT, 'SPEC.md'),
    ...walkFiles(path.join(ROOT, 'agents')),
    ...walkFiles(path.join(ROOT, 'skills')),
    ...walkFiles(path.join(ROOT, 'engine')).filter((f) => /\.(?:c|m)?js$/i.test(f)),
    ...walkFiles(path.join(ROOT, 'hooks')).filter((f) => /\.(?:c|m)?js$/i.test(f)),
  ];
  const turnCapRe = /\b(?:maxTurns|max_turns)\s*[:=]\s*(\d+)\b/g;
  for (const abs of capCheckedFiles) {
    const rel = path.relative(ROOT, abs);
    const text = fs.readFileSync(abs, 'utf8');
    let match;
    while ((match = turnCapRe.exec(text)) !== null) {
      const val = Number(match[1]);
      assert.ok(
        val >= CREW_FLASHMOB_READONLY_FLOOR,
        `${rel} contains low turn cap "${match[0]}" (minimum allowed is ${CREW_FLASHMOB_READONLY_FLOOR}, ceiling ${CREW_FLASHMOB_HARD_MAX})`
      );
    }
  }

  // Ensure skills and agent briefs do not impose soft tool-call caps (e.g., "at most 20 tool calls")
  const softToolCapRe = /\b(?:at most|no more than|max(?:imum)?|cap(?:ped)? at|limit(?:ed)? to)\s+\d+\s+tool[\s-]calls?\b/i;
  const briefFiles = [
    ...walkFiles(path.join(ROOT, 'agents')),
    ...walkFiles(path.join(ROOT, 'skills')),
  ].filter((f) => f.endsWith('.md'));
  for (const abs of briefFiles) {
    const rel = path.relative(ROOT, abs);
    const text = fs.readFileSync(abs, 'utf8');
    const hit = text.match(softToolCapRe);
    assert.equal(hit, null, `${rel} must not contain soft tool-call cap: "${hit && hit[0]}"`);
  }
});
