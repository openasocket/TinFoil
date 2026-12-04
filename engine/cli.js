#!/usr/bin/env node
'use strict';
// TinFoil Deterministic CLI Engine (engine/cli.js).
// Subcommands: tools, dast-check, dast-attest, ingest, audit, reverify, report.

const path = require('path');
const { assertDastAuthorized, createAttestation } = require('./dast-gate');
const { detectInstalledScanners } = require('./runner');
const { ingestFile } = require('./ingest');
const { correlateFindings, reverifyFindings } = require('./correlate');
const { emitAllArtifacts } = require('./emit');
const { buildAttackSurfaceGraph, writeAttackSurfaceArtifacts } = require('./attack-graph');
const { readPeerContext } = require('../hooks/peer-bridge');
const { readJsonObjectBounded, resolveContainedPath } = require('../lib/fs-safe');

function loadExistingDastAttestation(repoRoot, outDir, explicitAttPath = null) {
  try {
    const rel = explicitAttPath || path.join(outDir, 'dast-authorization-attestation.json');
    const target = resolveContainedPath(repoRoot, rel, 'DAST attestation JSON');
    const att = readJsonObjectBounded(target.absPath, 256 * 1024, 'DAST attestation JSON', target.root);
    if (att && att.kind === 'tinfoil-dast-authorization-attestation' && att.attestationSha256) {
      return att;
    }
  } catch { /* absent or invalid */ }
  return null;
}

function parseArgs(argv = []) {
  const cmd = argv[0] || 'help';
  const opts = {
    cmd,
    repo: process.cwd(),
    outDir: 'security-audit',
    inputs: [],
    format: '',
    target: '',
    scope: null,
    attestation: null,
    persona: 'pete',
    humanConfirmed: false,
    approvedBy: null,
    touched: [],
    rainmaker: false,
    noGraph: false,
    skipRustyGraphify: false,
    maxDepth: 8,
    maxPaths: 500,
    json: false,
  };

  for (let i = 1; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--repo' && argv[i + 1]) opts.repo = path.resolve(argv[++i]);
    else if (a === '--out' && argv[i + 1]) opts.outDir = argv[++i];
    else if (a === '--in' && argv[i + 1]) opts.inputs.push(argv[++i]);
    else if (a === '--format' && argv[i + 1]) opts.format = argv[++i];
    else if (a === '--target' && argv[i + 1]) opts.target = argv[++i];
    else if (a === '--scope' && argv[i + 1]) opts.scope = argv[++i];
    else if (a === '--attestation' && argv[i + 1]) opts.attestation = argv[++i];
    else if (a === '--persona' && argv[i + 1]) opts.persona = argv[++i].toLowerCase();
    else if (a === '--approved-by' && argv[i + 1]) opts.approvedBy = argv[++i];
    else if (a === '--touched' && argv[i + 1]) opts.touched.push(...argv[++i].split(',').filter(Boolean));
    else if (a === '--max-depth' && argv[i + 1]) opts.maxDepth = Number(argv[++i]) || 8;
    else if (a === '--max-paths' && argv[i + 1]) opts.maxPaths = Number(argv[++i]) || 500;
    else if (a === '--no-graph') opts.noGraph = true;
    else if (a === '--skip-rustygraphify') opts.skipRustyGraphify = true;
    else if (a === '--human-confirmed') opts.humanConfirmed = true;
    else if (a === '--rainmaker') opts.rainmaker = true;
    else if (a === '--json') opts.json = true;
  }
  return opts;
}

function usage() {
  return [
    'Usage: node engine/cli.js <command> [options]',
    '',
    'Commands:',
    '  tools         Detect installed SAST/SCA/DAST scanners on PATH (never auto-installs)',
    '  graph         Build multi-source code-flow & attack-surface execution graph (alias: surface)',
    '  dast-check    Verify DAST target scope & cryptographic attestation (--target <url>)',
    '  dast-attest   Issue immutable DAST Authorization Attestation (--human-confirmed required)',
    '  ingest        Ingest SARIF / webapp scanner reports, correlate with graph & Crew peers, emit artifacts',
    '  reverify      Update existing findings.json with targeted post-fix scan/test receipts',
    '  help          Show this usage text',
  ].join('\n');
}

async function runCli(argv = process.argv.slice(2)) {
  const opts = parseArgs(argv);

  if (opts.cmd === 'help' || opts.cmd === '--help' || opts.cmd === '-h') {
    return { exitCode: 0, output: usage() };
  }

  if (opts.cmd === 'tools') {
    const res = detectInstalledScanners(process.env);
    return { exitCode: 0, data: res };
  }

  if (opts.cmd === 'graph' || opts.cmd === 'surface') {
    const res = writeAttackSurfaceArtifacts(opts.repo, opts.outDir, {
      maxDepth: opts.maxDepth,
      maxPaths: opts.maxPaths,
      skipRustyGraphify: opts.skipRustyGraphify,
    });
    return {
      exitCode: 0,
      data: {
        written: { attackSurface: res.jsonRel, attackGraph: res.mmdRel },
        dataSourcesUsed: res.surface.dataSourcesUsed,
        gapsFilled: res.surface.gapsFilled,
        stats: res.surface.stats,
        dastTargets: res.surface.dastTargets,
        topAttackPaths: res.surface.attackPaths.slice(0, 20),
      },
    };
  }

  if (opts.cmd === 'dast-check') {
    try {
      const auth = await assertDastAuthorized(opts.target, {
        repoRoot: opts.repo,
        scopePath: opts.scope,
        attestationPath: opts.attestation,
      });
      return { exitCode: 0, data: auth };
    } catch (err) {
      return {
        exitCode: err.exitCode || 2,
        error: err.message,
        approvalPrompt: err.approvalPrompt || null,
      };
    }
  }

  if (opts.cmd === 'dast-attest') {
    const res = createAttestation({
      repoRoot: opts.repo,
      scopePath: opts.scope,
      outDir: opts.outDir,
      approvedBy: opts.approvedBy,
      humanConfirmed: opts.humanConfirmed,
    });
    return { exitCode: 0, data: res };
  }

  if (opts.cmd === 'ingest' || opts.cmd === 'audit' || opts.cmd === 'report') {
    const rawFindings = [];
    const scannersRun = new Set();
    for (const file of opts.inputs) {
      const abs = path.isAbsolute(file) ? file : path.resolve(opts.repo, file);
      const parsed = ingestFile(abs, { format: opts.format });
      rawFindings.push(...parsed.findings);
      for (const t of parsed.tools || []) scannersRun.add(t);
    }

    const peer = readPeerContext(opts.repo);
    const attackSurface = opts.noGraph
      ? null
      : buildAttackSurfaceGraph(opts.repo, {
          maxDepth: opts.maxDepth,
          maxPaths: opts.maxPaths,
          skipRustyGraphify: opts.skipRustyGraphify,
        });
    const correlated = correlateFindings(rawFindings, {
      neckbeard: peer.neckbeard,
      edgelord: peer.edgelord,
      vibesRiskByFile: peer.vibesRiskByFile,
      attackSurface,
    });

    const detected = detectInstalledScanners(process.env);
    const notChecked = detected.missing.map((m) => `${m.id} (not installed on PATH)`);

    const dastAttestation = loadExistingDastAttestation(opts.repo, opts.outDir, opts.attestation);
    const emitted = emitAllArtifacts({
      repoRoot: opts.repo,
      outDir: opts.outDir,
      findings: correlated.findings,
      scannersRun: [...scannersRun],
      notChecked,
      neckbeard: peer.neckbeard,
      attackSurface,
      dastAttestation,
      persona: opts.persona,
      appendRainmaker: opts.rainmaker,
    });

    return { exitCode: 0, data: { ...emitted, expiredWaivers: correlated.expiredWaivers } };
  }

  if (opts.cmd === 'reverify') {
    const priorTarget = resolveContainedPath(opts.repo, path.join(opts.outDir, 'findings.json'), 'prior findings.json');
    const priorDoc = readJsonObjectBounded(priorTarget.absPath, 32 * 1024 * 1024, 'prior findings.json', priorTarget.root);

    const freshRaw = [];
    const verifiedFixedIds = [];
    const scannersRun = new Set(Array.isArray(priorDoc.scannersRun) ? priorDoc.scannersRun : []);

    for (const file of opts.inputs) {
      const abs = path.isAbsolute(file) ? file : path.resolve(opts.repo, file);
      const parsed = ingestFile(abs, { format: opts.format });
      freshRaw.push(...parsed.findings);
      if (Array.isArray(parsed.verifiedFixedIds)) verifiedFixedIds.push(...parsed.verifiedFixedIds);
      for (const t of parsed.tools || []) scannersRun.add(t);
    }

    const peer = readPeerContext(opts.repo);
    const correlatedFresh = correlateFindings(freshRaw, {
      neckbeard: peer.neckbeard,
      vibesRiskByFile: peer.vibesRiskByFile,
    });

    const rev = reverifyFindings(priorDoc.findings || [], {
      freshFindings: correlatedFresh.findings,
      verifiedFixedIds,
      touchedFiles: opts.touched,
    });

    const dastAttestation = loadExistingDastAttestation(opts.repo, opts.outDir, opts.attestation);
    const emitted = emitAllArtifacts({
      repoRoot: opts.repo,
      outDir: opts.outDir,
      findings: rev.findings,
      scannersRun: [...scannersRun],
      notChecked: priorDoc.notChecked || [],
      neckbeard: peer.neckbeard,
      dastAttestation,
      persona: opts.persona,
      appendRainmaker: opts.rainmaker,
    });

    return { exitCode: 0, data: { ...emitted, transitions: rev.transitions } };
  }

  return { exitCode: 1, error: `Unknown command: ${opts.cmd}` };
}

if (require.main === module) {
  runCli(process.argv.slice(2))
    .then((res) => {
      if (res.output) {
        process.stdout.write(res.output + '\n');
      } else if (res.error) {
        if (res.approvalPrompt) process.stderr.write(res.approvalPrompt + '\n\n');
        process.stderr.write(`Error: ${res.error}\n`);
      } else if (res.data) {
        process.stdout.write(JSON.stringify(res.data, null, 2) + '\n');
      }
      process.exitCode = res.exitCode || 0;
    })
    .catch((err) => {
      process.stderr.write(`Error: ${err.message}\n`);
      process.exitCode = err.exitCode || 1;
    });
}

module.exports = { parseArgs, runCli };
