#!/usr/bin/env node
'use strict';
// TinFoil Deterministic CLI Engine (engine/cli.js).
// Subcommands: tools, dast-check, dast-attest, ingest, audit, reverify, report.

const path = require('path');
const {
  assertDastAuthorized,
  createAttestation,
  loadAndValidateScopeConfig,
  verifyAttestation,
} = require('./dast-gate');
const { detectInstalledScanners, formatNotChecked } = require('./runner');
const { ingestFile } = require('./ingest');
const { correlateFindings, reverifyFindings } = require('./correlate');
const { emitAllArtifacts } = require('./emit');
const { buildAttackSurfaceGraph, writeAttackSurfaceArtifacts } = require('./attack-graph');
const { readPeerContext } = require('../hooks/peer-bridge');
const { readJsonObjectBounded, resolveContainedPath } = require('../lib/fs-safe');

const TEST_RECEIPT_FORMATS = new Set(['junit-xml', 'test-receipt-json', 'jest-json', 'pytest-json']);

function hasReverifyEvidence(ingestedList = []) {
  for (const parsed of ingestedList) {
    if (!parsed || typeof parsed !== 'object') continue;
    if (typeof parsed.executedTests === 'number') {
      if (parsed.executedTests > 0) return true;
      continue;
    }
    const findingsCount = Array.isArray(parsed.findings) ? parsed.findings.length : 0;
    const fixedCount = Array.isArray(parsed.verifiedFixedIds) ? parsed.verifiedFixedIds.length : 0;
    const toolsCount = Array.isArray(parsed.tools) ? parsed.tools.length : 0;
    if (TEST_RECEIPT_FORMATS.has(parsed.format)) {
      if (findingsCount > 0 || fixedCount > 0) return true;
      continue;
    }
    if (findingsCount > 0 || toolsCount > 0) return true;
  }
  return false;
}

function loadExistingDastAttestation(repoRoot, outDir, explicitAttPath = null, scopePath = null) {
  try {
    const rel = explicitAttPath || path.join(outDir, 'dast-authorization-attestation.json');
    const { scope, scopeConfigSha256 } = loadAndValidateScopeConfig(repoRoot, scopePath);
    const verified = verifyAttestation({
      repoRoot,
      scope,
      scopeConfigSha256,
      attestationPath: rel,
    });
    return verified.attestation;
  } catch { /* absent, expired, tampered, or scope-mismatched */ }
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
    else if (a === '--max-depth' && argv[i + 1]) opts.maxDepth = Math.min(32, Math.max(1, Number(argv[++i]) || 8));
    else if (a === '--max-paths' && argv[i + 1]) opts.maxPaths = Math.min(5000, Math.max(1, Number(argv[++i]) || 500));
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

  if (opts.cmd === 'tools' || opts.cmd === 'doctor' || opts.cmd === 'inventory') {
    const res = detectInstalledScanners(process.env);
    return { exitCode: 0, data: { ...res, notChecked: formatNotChecked(res.missing) } };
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

  if (opts.cmd === 'dast-check' || opts.cmd === 'scope-check') {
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

  if (opts.cmd === 'dast-attest' || opts.cmd === 'attest') {
    try {
      const res = createAttestation({
        repoRoot: opts.repo,
        scopePath: opts.scope,
        outDir: opts.outDir,
        approvedBy: opts.approvedBy,
        humanConfirmed: opts.humanConfirmed,
      });
      return { exitCode: 0, data: res };
    } catch (err) {
      return {
        exitCode: err.exitCode || 2,
        error: err.message,
      };
    }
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
    const notChecked = formatNotChecked(detected.missing);

    const dastAttestation = loadExistingDastAttestation(opts.repo, opts.outDir, opts.attestation, opts.scope);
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
    if (opts.inputs.length === 0) {
      return {
        exitCode: 2,
        error: 'reverify requires at least one fresh scan or test receipt (--in <file>) to verify fixes',
      };
    }

    const priorTarget = resolveContainedPath(opts.repo, path.join(opts.outDir, 'findings.json'), 'prior findings.json');
    const priorDoc = readJsonObjectBounded(priorTarget.absPath, 32 * 1024 * 1024, 'prior findings.json', priorTarget.root);

    const freshRaw = [];
    const verifiedFixedIds = [];
    const ingested = [];
    const scannersRun = new Set(Array.isArray(priorDoc.scannersRun) ? priorDoc.scannersRun : []);

    for (const file of opts.inputs) {
      const abs = path.isAbsolute(file) ? file : path.resolve(opts.repo, file);
      const parsed = ingestFile(abs, { format: opts.format });
      ingested.push(parsed);
      freshRaw.push(...parsed.findings);
      if (Array.isArray(parsed.verifiedFixedIds)) verifiedFixedIds.push(...parsed.verifiedFixedIds);
      for (const t of parsed.tools || []) scannersRun.add(t);
    }

    const hasEvidence = hasReverifyEvidence(ingested);
    const peer = readPeerContext(opts.repo);
    const attackSurface = opts.noGraph
      ? null
      : buildAttackSurfaceGraph(opts.repo, {
          maxDepth: opts.maxDepth,
          maxPaths: opts.maxPaths,
          skipRustyGraphify: opts.skipRustyGraphify,
        });
    const correlatedFresh = correlateFindings(freshRaw, {
      neckbeard: peer.neckbeard,
      vibesRiskByFile: peer.vibesRiskByFile,
      attackSurface,
    });

    const rev = reverifyFindings(priorDoc.findings || [], {
      freshFindings: correlatedFresh.findings,
      verifiedFixedIds: hasEvidence ? verifiedFixedIds : [],
      touchedFiles: hasEvidence ? opts.touched : [],
      hasEvidence,
    });

    const dastAttestation = loadExistingDastAttestation(opts.repo, opts.outDir, opts.attestation, opts.scope);
    const emitted = emitAllArtifacts({
      repoRoot: opts.repo,
      outDir: opts.outDir,
      findings: rev.findings,
      scannersRun: [...scannersRun],
      notChecked: priorDoc.notChecked || [],
      neckbeard: peer.neckbeard,
      attackSurface,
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

module.exports = { parseArgs, runCli, usage, loadExistingDastAttestation, hasReverifyEvidence };
