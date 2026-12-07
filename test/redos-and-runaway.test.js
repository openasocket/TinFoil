'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { performance } = require('node:perf_hooks');

const censor = require('../lib/censor');
const fsSafe = require('../lib/fs-safe');
const guard = require('../hooks/guard');
const attackGraph = require('../engine/attack-graph');
const sbomReach = require('../engine/sbom-reach');
const configValidator = require('../engine/config-validator');
const dastGate = require('../engine/dast-gate');
const ingest = require('../engine/ingest');
const ingestCommon = require('../engine/ingest/common');
const mcpAdvisory = require('../engine/mcp-advisory');
const memory = require('../engine/memory');
const installAll = require('../scripts/install-all');

const REPO_ROOT = path.resolve(__dirname, '..');

function walkProductionJsFiles(dir, acc = []) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    if (ent.name === 'node_modules' || ent.name.startsWith('.') || ent.name === 'test') continue;
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) walkProductionJsFiles(full, acc);
    else if (ent.name.endsWith('.js') || ent.name.endsWith('.mjs')) acc.push(full);
  }
  return acc;
}

function extractRegexLiterals(code, file) {
  const results = [];
  let i = 0;
  let line = 1;
  let lastToken = 'punct';
  const kwBeforeRegex = new Set(['return', 'case', 'throw', 'in', 'of', 'typeof', 'void', 'delete', 'new', 'yield', 'await', 'else', 'do']);
  const len = code.length;
  while (i < len) {
    const ch = code[i];
    if (ch === '\n') { line += 1; i += 1; continue; }
    if (/\s/.test(ch)) { i += 1; continue; }
    if (ch === '/' && code[i + 1] === '/') { while (i < len && code[i] !== '\n') i += 1; continue; }
    if (ch === '/' && code[i + 1] === '*') {
      i += 2;
      while (i < len && !(code[i] === '*' && code[i + 1] === '/')) { if (code[i] === '\n') line += 1; i += 1; }
      i += 2;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const q = ch; i += 1;
      while (i < len && code[i] !== q) { if (code[i] === '\\') i += 1; if (code[i] === '\n') line += 1; i += 1; }
      i += 1; lastToken = 'expr'; continue;
    }
    if (ch === '`') {
      i += 1;
      while (i < len && code[i] !== '`') { if (code[i] === '\\') i += 1; if (code[i] === '\n') line += 1; i += 1; }
      i += 1; lastToken = 'expr'; continue;
    }
    if (ch === '/' && lastToken === 'punct') {
      const startLine = line;
      let j = i + 1;
      let inClass = false;
      let body = '';
      let ok = false;
      while (j < len) {
        const c = code[j];
        if (c === '\n') break;
        if (c === '\\') { body += c + (code[j + 1] || ''); j += 2; continue; }
        if (c === '[') inClass = true;
        else if (c === ']') inClass = false;
        else if (c === '/' && !inClass) {
          j += 1;
          let flags = '';
          while (j < len && /[dgimsuvy]/.test(code[j])) { flags += code[j]; j += 1; }
          ok = true;
          results.push({ file: path.relative(REPO_ROOT, file), line: startLine, source: body, flags });
          i = j; lastToken = 'expr'; break;
        }
        body += c; j += 1;
      }
      if (!ok) { i += 1; lastToken = 'punct'; }
      continue;
    }
    if (/[A-Za-z_$]/.test(ch)) {
      let id = '';
      while (i < len && /[A-Za-z0-9_$]/.test(code[i])) { id += code[i]; i += 1; }
      lastToken = kwBeforeRegex.has(id) ? 'punct' : 'expr';
      continue;
    }
    if (/[0-9]/.test(ch)) {
      while (i < len && /[0-9a-fA-FxXoObBn._]/.test(code[i])) i += 1;
      lastToken = 'expr';
      continue;
    }
    lastToken = (ch === ')' || ch === ']') ? 'expr' : 'punct';
    i += 1;
  }
  return results;
}

test('ReDoS audit: every production regex completes in linear time on adversarial inputs', () => {
  const files = walkProductionJsFiles(REPO_ROOT).sort();
  const allRegexes = [];
  for (const f of files) {
    allRegexes.push(...extractRegexLiterals(fs.readFileSync(f, 'utf8'), f));
  }
  assert.ok(allRegexes.length > 100, `expected > 100 production regexes, got ${allRegexes.length}`);

  const n = 12000;
  const adversarialSuite = [
    ['spaces', ' '.repeat(n) + '!'],
    ['newlines', '\n'.repeat(n) + '!'],
    ['dashes', 'a' + '-'.repeat(n) + 'b'],
    ['underscores', 'a' + '_'.repeat(n) + 'b'],
    ['dots', 'a' + '.'.repeat(n) + '!'],
    ['from_dots', 'from ' + '.'.repeat(n) + '!'],
    ['slashes', '/'.repeat(n) + '!'],
    ['word_dash', 'a-'.repeat(n / 2) + '!'],
    ['word_dot', 'a.'.repeat(n / 2) + '!'],
    ['quote_bs', '"' + '\\\\'.repeat(n / 2) + 'a'],
    ['rparens', ')'.repeat(n) + '!'],
    ['sed_rep', 'sed '.repeat(n / 4) + 'x'],
    ['perl_rep', 'perl '.repeat(n / 5) + 'x'],
    ['dd_rep', 'dd '.repeat(n / 3) + 'x'],
    ['open_rep', 'open('.repeat(n / 5) + 'x'],
    ['pub_rep', 'pub('.repeat(n / 4) + 'x'],
    ['export_rep', 'export a '.repeat(Math.floor(n / 9)) + 'x'],
    ['begin_pem', '-----BEGIN PRIVATE KEY-----'.repeat(400) + 'x'],
    ['angle_ws', '< '.repeat(n / 2) + '!'],
  ];

  const slow = [];
  for (const r of allRegexes) {
    let re;
    try {
      re = new RegExp(r.source, r.flags.replace('g', ''));
    } catch {
      continue;
    }
    for (const [label, sample] of adversarialSuite) {
      const t0 = performance.now();
      re.test(sample);
      const dt = performance.now() - t0;
      if (dt > 40) {
        slow.push(`${r.file}:${r.line} (${label}: ${dt.toFixed(1)}ms) /${r.source}/${r.flags}`);
        break;
      }
    }
  }
  assert.deepEqual(slow, [], `Quadratic/exponential regexes detected:\n${slow.join('\n')}`);
});

test('ReDoS & cycle guards: lib/censor.js handles adversarial strings and circular objects safely', () => {
  const cases = [
    () => censor.findSensitiveMatch('a-'.repeat(15000) + '!'),
    () => censor.findSensitiveMatch('a.'.repeat(15000) + '!'),
    () => censor.findSensitiveMatch('/'.repeat(30000) + 'x'),
    () => censor.redactEvidence('-----BEGIN PRIVATE KEY-----'.repeat(1000)),
    () => censor.redactEvidence('-----BEGIN PRIVATE KEY-----'.repeat(500) + 'A'.repeat(20000) + '-----END PRIVATE KEY-----'),
  ];
  for (const fn of cases) {
    const t0 = performance.now();
    fn();
    assert.ok(performance.now() - t0 < 100, 'censor call exceeded 100ms budget');
  }

  // Positive censorship checks still work after hardening
  assert.equal(censor.findSensitiveMatch('user@example.com').kind, 'email');
  assert.equal(censor.findSensitiveMatch('db.prod.internal').kind, 'internal-host');
  assert.equal(censor.findSensitiveMatch('/Users/alice/secret.txt').kind, 'local-path');
  const pemRes = censor.redactEvidence('-----BEGIN RSA PRIVATE KEY-----\nabc123\n-----END RSA PRIVATE KEY-----');
  assert.equal(pemRes.text, '[REDACTED_PRIVATE_KEY]');
  assert.equal(pemRes.hadSecrets, true);

  // Circular object protection in canonicalJsonStringify and assertJsonDepth
  const cyclic = { a: 1 };
  cyclic.self = cyclic;
  assert.throws(() => censor.canonicalJsonStringify(cyclic), /circular/i);
  assert.throws(() => fsSafe.assertJsonDepth(cyclic, 32), /circular/i);
  assert.match(censor.checkCrewStoreJson(cyclic), /non-serializable/i);
});

test('ReDoS & safety: hooks/guard.js stays linear on hostile shell inputs and still blocks mutations', () => {
  const benignAdversarial = [
    'sed '.repeat(5000) + 'echo ok',
    'perl '.repeat(4000) + 'echo ok',
    'dd '.repeat(6000) + 'echo ok',
    'tinfoil '.repeat(3000) + 'status',
    'node -e "' + 'open('.repeat(4000) + '"',
    'echo "' + '\\\\'.repeat(10000) + 'unclosed',
    'curl http://127.0.0.1/' + ')'.repeat(20000) + 'ok',
  ];
  for (const cmd of benignAdversarial) {
    const t0 = performance.now();
    guard.checkShellCommandMutation(cmd);
    guard.checkDastShellCommand(cmd);
    assert.ok(performance.now() - t0 < 100, `guard exceeded 100ms on adversarial shell input (${cmd.slice(0, 32)})`);
  }

  // Positive mutation detection checks still enforce read-only fence
  assert.ok(guard.checkShellCommandMutation('sed -i "s/a/b/" src/app.js'));
  assert.ok(guard.checkShellCommandMutation('sed --in-place "s/a/b/" src/app.js'));
  assert.ok(guard.checkShellCommandMutation('perl -pi -e "s/a/b/" src/app.js'));
  assert.ok(guard.checkShellCommandMutation('dd if=/dev/zero of=/tmp/out.bin bs=1 count=1'));
  assert.ok(guard.checkShellCommandMutation('python3 -c "open(\'x.txt\', \'w\').write(\'hi\')"'));
  assert.ok(guard.checkShellCommandMutation('node engine/cli.js attest --scope x'));
});

test('ReDoS & recursion guards: config-validator, dast-gate, ingest, mcp-advisory, TOML merge, and memory', () => {
  // config-validator on 30k newlines + cyclic boundaries
  const t0 = performance.now();
  configValidator.validateGeneratedConfig('nuclei', '\n'.repeat(30000) + 'http:\n  - method: GET\n');
  assert.ok(performance.now() - t0 < 100, 'validateGeneratedConfig exceeded 100ms on 30k newlines');

  const cycNb = { boundaries: { external: {}, internal: {} } };
  cycNb.boundaries.external.loop = cycNb.boundaries.external;
  assert.deepEqual(configValidator.collectProtectedFiles({ neckbeard: cycNb }), []);

  // dast-gate normalizeHostname on 30k dots
  const t1 = performance.now();
  assert.equal(dastGate.isLoopbackHost('127.0.0.1' + '.'.repeat(30000)), true);
  assert.ok(performance.now() - t1 < 50, 'isLoopbackHost exceeded 50ms on 30k dots');

  // ingest common unclosed XML comments/CDATA + long XML attrs
  const t2 = performance.now();
  const unclosedXml = '<!--'.repeat(5000) + '<![CDATA['.repeat(3000) + 'ok';
  assert.equal(ingestCommon.decodeXmlText(unclosedXml), unclosedXml);
  ingestCommon.parseXmlAttrs('a'.repeat(30000));
  assert.ok(performance.now() - t2 < 100, 'XML helpers exceeded 100ms');

  // ingest detectFormat on hostile repeated JSON/XML prefixes
  const t3 = performance.now();
  assert.throws(() => ingest.detectFormat('x' + '\n'.repeat(25000) + 'y'));
  assert.equal(ingest.detectFormat('<report '.repeat(3000)), 'test-receipt');
  assert.ok(performance.now() - t3 < 100, 'detectFormat exceeded 100ms');

  // mcp-advisory circular config + hostile framing tags
  const cycCfg = { id: 'osv-api', extra: {} };
  cycCfg.extra.self = cycCfg;
  const res = mcpAdvisory.validateAdvisoryConnectorConfig(cycCfg);
  assert.equal(res.valid, false);
  const t4 = performance.now();
  mcpAdvisory.fenceExternalAdvisoryPayload('a' + '_'.repeat(20000) + 'b', '< '.repeat(10000) + '</untrusted_external_human_data>');
  assert.ok(performance.now() - t4 < 100, 'fenceExternalAdvisoryPayload exceeded 100ms');

  // install-all TOML helpers on 20k newlines
  const t5 = performance.now();
  const grokOut = installAll.mergeGrokEnabledPluginsToml('[plugins]\n' + '\n'.repeat(20000) + 'enabled = ["other"]\n', 'tinfoil');
  assert.ok(grokOut.includes('"tinfoil"'));
  const codexOut = installAll.mergeCodexConfigToml('\n'.repeat(20000) + 'plugin_hooks = true\n', 'tinfoil');
  assert.equal(codexOut.changed, true);
  assert.ok(performance.now() - t5 < 100, 'TOML merge exceeded 100ms');

  // engine/memory.js reports actual censorship violation string (regression for undefined.kind bug)
  const tmpCfg = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-mem-redos-'));
  try {
    assert.throws(
      () => memory.pinMemory('bad_key', 'https://evil.example.com/secret', { CREW_CONFIG_DIR: tmpCfg }),
      (err) => err && /contains sensitive url/i.test(err.message) && !err.message.includes('undefined')
    );
  } finally {
    fs.rmSync(tmpCfg, { recursive: true, force: true });
  }
});

test('Runaway & binary/minified guardrails: attack-graph and sbom-reach stay bounded', () => {
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'tinfoil-runaway-'));
  try {
    fs.mkdirSync(path.join(tmpRepo, 'src'), { recursive: true });
    // Minified single-line JS bundle (> 20KB) + binary NUL file + adversarial long-whitespace JS + Python dots
    fs.writeFileSync(path.join(tmpRepo, 'src', 'vendor.min.js'), 'var a=1;'.repeat(4000));
    fs.writeFileSync(path.join(tmpRepo, 'src', 'blob.js'), 'const x = "\0binary";\n' + 'a'.repeat(1024));
    fs.writeFileSync(path.join(tmpRepo, 'src', 'adv.js'), ' '.repeat(25000) + '!\nexport a '.repeat(2000) + '\n');
    fs.writeFileSync(path.join(tmpRepo, 'src', 'adv.py'), 'from ' + '.'.repeat(25000) + '!\n');
    fs.writeFileSync(path.join(tmpRepo, 'src', 'adv.rs'), 'pub('.repeat(5000) + 'x\n');
    fs.writeFileSync(path.join(tmpRepo, 'src', 'app.js'), 'app.get("/ping", (req, res) => db.query(req.query.id));\n');

    const t0 = performance.now();
    const surface = attackGraph.buildAttackSurfaceGraph(tmpRepo, { skipRustyGraphify: true });
    const dtAg = performance.now() - t0;
    assert.ok(dtAg < 500, `buildAttackSurfaceGraph took ${dtAg.toFixed(1)}ms`);
    assert.ok(surface.attackPaths.length >= 1, 'valid app.js route -> sink should still be detected');

    const t1 = performance.now();
    const reach = sbomReach.buildPackageReachabilityIndex(tmpRepo, surface);
    const dtSr = performance.now() - t1;
    assert.ok(dtSr < 500, `buildPackageReachabilityIndex took ${dtSr.toFixed(1)}ms`);
    assert.ok(reach && reach.stats);
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});
