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
    assert.equal(rep.ok, true, `Crew validate-manifests.js errors: ${rep.errors.join('; ')}`);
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
  assert.ok(readme.includes(`version-v${ver}%20%C2%B7%20MIT`), `README.md badge must match v${ver}`);
  assert.ok(readme.includes(`alt="v${ver} MIT"`), `README.md badge alt must match v${ver}`);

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
