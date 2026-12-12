#!/usr/bin/env node
'use strict';
// TinFoil Deterministic CLI Engine (engine/cli.js).
// Subcommands: tools, graph, tune, scan, dast-check, dast-attest, datasets, handoff, verify, diff, ingest, audit, reverify, report, waive, memory.

const fs = require('fs');
const path = require('path');
const {
  assertDastAuthorized,
  createAttestation,
  getGitStamp,
  loadAndValidateScopeConfig,
  verifyAttestation,
} = require('./dast-gate');
const {
  SCANNER_CATALOG,
  detectCodeGraphTools,
  detectInstalledScanners,
  formatNotChecked,
  runScanner,
} = require('./runner');
const { checkGraphOwnership } = require('../lib/graph-owner');
const { ingestFile } = require('./ingest');
const { readBoundedIngestText } = require('./ingest/common');
const { correlateFindings, reverifyFindings } = require('./correlate');
const { emitAllArtifacts } = require('./emit');
const { MAX_HANDOFF_BYTES, emitCrewHandoffBrief } = require('./emit/crew-handoff');
const { MAX_VERIFY_REPORT_BYTES, verifyAuditManifest } = require('./emit/manifest');
const {
  MAX_DIFF_BYTES,
  diffAuditSnapshotFiles,
  normalizeSnapshotInput,
} = require('./diff');
const {
  MAX_SUMMARY_BYTES,
  isEnclaveMode,
  loadExploitIntel,
  queryDatasetSummary,
} = require('./datasets');
const { buildPackageReachabilityIndex } = require('./sbom-reach');
const { buildAttackSurfaceGraph, writeAttackSurfaceArtifacts } = require('./attack-graph');
const {
  analyzeRepoForTuning,
  generateCustomConfigs,
  loadExistingCustomConfigs,
  selectApplicableScanners,
} = require('./tune');
const {
  inspectMemory,
  pinMemory,
  editMemory,
  forgetMemory,
  resetMemory,
} = require('./memory');
const { readPeerContext } = require('../hooks/peer-bridge');
const { checkCrewStoreJson, normalizeRepoRelPath } = require('../lib/censor');
const {
  MAX_AUTO_UPDATE_CLI_BYTES,
  checkAndMaybeAutoUpdate,
  getAutoUpdateStatusSummary,
  parseIntervalHours,
  updateAutoUpdateConfig,
} = require('../lib/auto-update');
const {
  assertNotSymlinkIfExists,
  isPlainObject,
  readJsonObjectBounded,
  resolveContainedPath,
} = require('../lib/fs-safe');

const MAX_CLI_BRIEF_BYTES = 8192;
const TEST_RECEIPT_FORMATS = new Set(['junit-xml', 'test-receipt-json', 'jest-json', 'pytest-json']);

function resolveEnclaveFlag(opts, env = process.env) {
  return Boolean(opts && opts.enclave) || isEnclaveMode(env);
}

function resolveEffectiveOutDir(opts) {
  const raw = (opts && opts.outDir) ? String(opts.outDir) : 'security-audit';
  if (!opts || !opts.localReports) return raw;
  const clean = raw.replace(/\\/g, '/').replace(/^\.\//, '');
  if (clean === '.local' || clean.startsWith('.local/')) return clean;
  // Preserve absolute or traversal paths so resolveContainedPath rejects them fail-closed
  if (clean.startsWith('/') || /^[A-Za-z]:/.test(clean) || clean.split('/').some((seg) => seg === '..')) {
    return raw;
  }
  return path.posix.join('.local', clean || 'security-audit');
}

function mergeNotChecked(...lists) {
  const seen = new Set();
  const out = [];
  for (const list of lists) {
    if (!Array.isArray(list)) continue;
    for (const item of list) {
      if (typeof item !== 'string') continue;
      const trimmed = item.trim();
      if (!trimmed || seen.has(trimmed)) continue;
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

function formatCliJsonOutput(data, maxBytes = null) {
  const pretty = JSON.stringify(data, null, 2) + '\n';
  if (!maxBytes || Buffer.byteLength(pretty, 'utf8') <= maxBytes) {
    return pretty;
  }
  const compactNl = JSON.stringify(data) + '\n';
  if (Buffer.byteLength(compactNl, 'utf8') <= maxBytes) {
    return compactNl;
  }
  return JSON.stringify(data);
}

function buildCompactEmitSummary(emitted, {
  outDir = 'security-audit',
  enclave = false,
  localReports = false,
  notChecked = [],
  expiredWaivers = null,
  transitions = null,
  maxBytes = MAX_CLI_BRIEF_BYTES,
} = {}) {
  const summary = {
    posture: emitted.posture,
    counts: emitted.counts,
    outDir: normalizeRepoRelPath(outDir) || 'security-audit',
    enclave: Boolean(enclave),
    localReports: Boolean(localReports),
    gitStamp: emitted.gitStamp,
    written: emitted.written,
    manifestSha256: (emitted.auditManifest && emitted.auditManifest.manifestSha256) || null,
    crewHandoffSummary: emitted.crewHandoff
      ? {
          totalOpen: emitted.crewHandoff.totalOpen,
          includedCount: emitted.crewHandoff.includedCount,
          truncatedCount: emitted.crewHandoff.truncatedCount,
          path: (emitted.written && emitted.written.crewHandoff) || null,
        }
      : null,
    rainmakerResult: emitted.rainmakerResult,
    notChecked: Array.isArray(notChecked) ? [...notChecked] : [],
    ...(Array.isArray(expiredWaivers) ? { expiredWaivers: expiredWaivers.slice(0, 20) } : {}),
    ...(Array.isArray(transitions) ? { transitions: transitions.slice(0, 50) } : {}),
  };

  const byteLen = (obj) => Buffer.byteLength(JSON.stringify(obj), 'utf8');
  if (byteLen(summary) <= maxBytes) return summary;

  summary.truncated = true;
  const shrinkArrayField = (key) => {
    const arr = summary[key];
    if (!Array.isArray(arr) || arr.length === 0 || byteLen(summary) <= maxBytes) return;
    const orig = arr;
    let lo = 0;
    let hi = orig.length;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      summary[key] = orig.slice(0, mid);
      if (byteLen(summary) <= maxBytes) lo = mid;
      else hi = mid - 1;
    }
    let best = lo;
    summary[key] = orig.slice(0, best);
    while (best > 0 && byteLen(summary) > maxBytes) {
      best -= 1;
      summary[key] = orig.slice(0, best);
    }
  };
  shrinkArrayField('notChecked');
  shrinkArrayField('expiredWaivers');
  shrinkArrayField('transitions');
  return summary;
}

function loadOptionalAttackSurface(repoRoot, outDir) {
  try {
    const target = resolveContainedPath(repoRoot, path.join(outDir, 'attack-surface.json'), 'attack-surface.json');
    const st = assertNotSymlinkIfExists(target.absPath, 'attack-surface.json');
    if (!st || !st.isFile()) return null;
    return readJsonObjectBounded(target.absPath, 32 * 1024 * 1024, 'attack-surface.json', target.root);
  } catch {
    return null;
  }
}

function loadHandoffSnapshot(filePath, stopDir = null) {
  const raw = readBoundedIngestText(filePath, 'handoff input', stopDir);
  let gitStamp = null;
  try {
    const parsed = JSON.parse(raw);
    if (isPlainObject(parsed) && typeof parsed.auditCommit === 'string') {
      gitStamp = {
        gitCommit: parsed.auditCommit,
        gitTree: typeof parsed.auditTree === 'string' ? parsed.auditTree : '0'.repeat(40),
        gitDirty: Boolean(parsed.auditDirty),
      };
    }
  } catch { /* normalizeSnapshotInput below handles parse/validation errors */ }
  const findings = normalizeSnapshotInput(raw, 'handoff input');
  return { findings, gitStamp };
}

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
    scanners: [],
    templates: [],
    wordlist: null,
    dockerfile: null,
    codeqlDb: null,
    timeoutMs: 120000,
    ingest: false,
    tune: false,
    noTune: false,
    allScanners: false,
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
    skipCodeGraph: false,
    skipRustyGraphify: false,
    maxDepth: 8,
    maxPaths: 500,
    json: false,
    // memory & waive options
    subAction: '',
    key: '',
    value: '',
    confirm: false,
    findingId: '',
    reason: '',
    expires: '',
    // datasets, diff, enclave & local-reports options
    dataset: '',
    cve: '',
    cwe: '',
    advisory: '',
    pkg: '',
    limit: 10,
    enclave: false,
    localReports: false,
    base: '',
    head: '',
    failOn: '',
    // auto-update options
    help: false,
    harness: null,
    intervalHours: undefined,
    enable: false,
    disable: false,
    toggle: false,
    force: false,
    checkOnly: false,
    background: false,
  };

  for (let i = 1; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--repo' && argv[i + 1]) opts.repo = path.resolve(argv[++i]);
    else if (a === '--out' && argv[i + 1]) opts.outDir = argv[++i];
    else if (a === '--in' && argv[i + 1]) opts.inputs.push(argv[++i]);
    else if (a === '--scanner' && argv[i + 1]) opts.scanners.push(...argv[++i].split(',').filter(Boolean));
    else if (a === '--templates' && argv[i + 1]) opts.templates.push(...argv[++i].split(',').filter(Boolean));
    else if (a === '--wordlist' && argv[i + 1]) opts.wordlist = argv[++i];
    else if (a === '--dockerfile' && argv[i + 1]) opts.dockerfile = argv[++i];
    else if (a === '--codeql-db' && argv[i + 1]) opts.codeqlDb = argv[++i];
    else if (a === '--timeout' && argv[i + 1]) opts.timeoutMs = Math.min(600000, Math.max(1000, Number(argv[++i]) || 120000));
    else if (a === '--ingest') opts.ingest = true;
    else if (a === '--tune' || a === '--custom-configs') opts.tune = true;
    else if (a === '--no-tune') opts.noTune = true;
    else if (a === '--all-scanners') opts.allScanners = true;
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
    else if (a === '--skip-code-graph' || a === '--skip-rustygraphify') {
      opts.skipCodeGraph = true;
      opts.skipRustyGraphify = true;
    }
    else if (a === '--human-confirmed') opts.humanConfirmed = true;
    else if (a === '--rainmaker') opts.rainmaker = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--enclave') opts.enclave = true;
    else if (a === '--local-reports') opts.localReports = true;
    else if (a === '--dataset' && argv[i + 1]) opts.dataset = argv[++i];
    else if (a === '--cve' && argv[i + 1]) opts.cve = argv[++i];
    else if (a === '--cwe' && argv[i + 1]) opts.cwe = argv[++i];
    else if (a === '--advisory' && argv[i + 1]) opts.advisory = argv[++i];
    else if ((a === '--pkg' || a === '--package') && argv[i + 1]) opts.pkg = argv[++i];
    else if (a === '--limit' && argv[i + 1]) opts.limit = Math.min(50, Math.max(1, Number(argv[++i]) || 10));
    else if (a === '--base' && argv[i + 1]) opts.base = argv[++i];
    else if (a === '--head' && argv[i + 1]) opts.head = argv[++i];
    else if (a === '--fail-on' && argv[i + 1]) opts.failOn = argv[++i];
    else if (a === '--key' && argv[i + 1]) opts.key = argv[++i];
    else if (a === '--value' && argv[i + 1]) opts.value = argv[++i];
    else if (a === '--confirm') opts.confirm = true;
    else if (a === '--id' && argv[i + 1]) opts.findingId = argv[++i];
    else if (a === '--reason' && argv[i + 1]) opts.reason = argv[++i];
    else if (a === '--expires' && argv[i + 1]) opts.expires = argv[++i];
    else if (a === '--harness' && argv[i + 1]) opts.harness = argv[++i];
    else if (a.startsWith('--harness=')) opts.harness = a.slice('--harness='.length);
    else if (a === '--interval-hours' && argv[i + 1]) opts.intervalHours = argv[++i];
    else if (a.startsWith('--interval-hours=')) opts.intervalHours = a.slice('--interval-hours='.length);
    else if (a === '--enable') opts.enable = true;
    else if (a === '--disable') opts.disable = true;
    else if (a === '--toggle') opts.toggle = true;
    else if (a === '--force') opts.force = true;
    else if (a === '--check-only') opts.checkOnly = true;
    else if (a === '--background') opts.background = true;
    else if (a === '--help' || a === '-h') opts.help = true;
    else if (!a.startsWith('-') && !opts.subAction) opts.subAction = a;
  }
  return opts;
}

function usage() {
  return [
    'Usage: node engine/cli.js <command> [options]  (or: tinfoil <command> [options])',
    '',
    'Commands:',
    '  tools         Detect installed SAST/SCA/DAST scanners on PATH & evaluate repo applicability (never auto-installs)',
    '  graph         Build multi-source code-flow & attack-surface execution graph (alias: surface)',
    '  tune          Synthesize source-aware custom scanner configs & defensive modules into <out>/custom-configs/ (alias: configs)',
    '  scan          Run applicable installed scanner(s) with source-aware custom configs by default (--scanner <id|static|dast|auto> [--all-scanners] [--no-tune] [--enclave] [--local-reports] [--ingest])',
    '  dast-check    Verify DAST target scope & cryptographic attestation (--target <url>)',
    '  dast-attest   Issue immutable DAST Authorization Attestation (human terminal only, --human-confirmed)',
    '  datasets      Inspect or query offline exploit-intel datasets & mirrors (status|query [--dataset <id>] [--cve <id>] [--cwe <id>] [--enclave] [--json])',
    '  handoff       Emit compact <= 8 KiB sanitized Crew handoff brief (--in <findings.json|sarif> --target edgelord|neckbeard|all [--out <dir>] [--json])',
    '  verify        Verify tamper-evident SHA-256 audit-manifest.json digests ([--out <dir>] [--local-reports] [--json]; exit 0 ok, 2 fail)',
    '  diff          Compare two findings.json/SARIF snapshots for regressions (--base <path> --head <path> [--fail-on critical|high|medium|kev] [--json]; exit 0 pass, 3 fail)',
    '  ingest        Ingest SARIF / webapp scanner reports, correlate with graph, datasets, SBOM reachability & Crew peers, emit artifacts ([--enclave] [--local-reports])',
    '  audit         Alias for ingest/full correlation & artifact emission ([--enclave] [--local-reports])',
    '  report        Alias for ingest/report emission ([--enclave] [--local-reports])',
    '  reverify      Update existing findings.json with targeted post-fix scan/test receipts ([--enclave] [--local-reports])',
    '  waive         Record a time-bounded, censored waiver on an existing finding (--id --reason --expires)',
    '  memory        Manage TinFoil private enclave memory (inspect|pin|edit|forget|reset)',
    '  update        Manage TinFoil solo-mode daily auto-update (status|config|check [--harness <id>] [--interval-hours <1..168>] [--enable|--disable|--toggle] [--force] [--check-only] [--background] [--json])',
    '  help          Show this usage text',
  ].join('\n');
}

async function runCli(argv = process.argv.slice(2), cliOptions = {}) {
  const opts = parseArgs(argv);
  const env = (cliOptions && cliOptions.env) || process.env;
  const autoUpdateOverrides = (cliOptions && cliOptions.autoUpdate) || {};

  if (opts.cmd === 'help' || opts.cmd === '--help' || opts.cmd === '-h') {
    return { exitCode: 0, output: usage() };
  }

  if (opts.cmd === 'update') {
    const sub = (opts.subAction || '').toLowerCase();
    if (!sub || sub === 'help' || opts.help) {
      return {
        exitCode: 0,
        output: [
          'Usage:',
          '  tinfoil update status [--harness <id>] [--json]',
          '  tinfoil update config [--enable|--disable|--toggle] [--interval-hours <1..168>] [--json]',
          '  tinfoil update check [--harness <id>] [--force] [--check-only] [--background] [--json]',
        ].join('\n'),
      };
    }

    try {
      if (sub === 'status') {
        const summary = getAutoUpdateStatusSummary({
          ...autoUpdateOverrides,
          env,
          harness: opts.harness || null,
        });
        if (opts.json) {
          return { exitCode: 0, data: summary, maxStdoutBytes: MAX_AUTO_UPDATE_CLI_BYTES };
        }
        const lines = [
          `TinFoil Solo Auto-Update: ${summary.enabled ? 'ENABLED' : 'DISABLED'} (every ${summary.intervalHours}h${summary.deferredToFlashmob ? ' · deferred to CrewFlashMob' : ''})`,
          `  Installed Version : v${summary.installedVersion}`,
          `  Latest Known      : ${summary.latestVersion ? `v${summary.latestVersion}` : '(not checked yet)'}`,
          `  Status            : ${summary.status}${summary.enclaveBlocked ? ' (enclave/no-network)' : ''}`,
          `  CLI Harness       : ${summary.harness} (${summary.isCliHarness ? 'eligible for auto-update' : 'non-CLI; check-only'})`,
          `  Last Checked      : ${summary.lastCheckedAt || 'never'}`,
          `  Next Check        : ${summary.nextCheckAt || 'disabled'}`,
          ...(summary.lastUpdatedAt ? [`  Last Updated      : ${summary.lastUpdatedAt} (from v${summary.lastUpdatedFrom || '?'})`] : []),
          ...(summary.lastError ? [`  Last Error        : ${summary.lastError}`] : []),
        ];
        return { exitCode: 0, output: lines.join('\n'), data: summary };
      }

      if (sub === 'config') {
        const modeFlags = [opts.enable, opts.disable, opts.toggle].filter(Boolean).length;
        if (modeFlags > 1) {
          return { exitCode: 2, error: 'Specify at most one of --enable, --disable, or --toggle' };
        }
        const patch = {};
        if (opts.enable) patch.enabled = true;
        if (opts.disable) patch.enabled = false;
        if (opts.toggle) patch.toggle = true;
        if (opts.intervalHours !== undefined) {
          patch.intervalHours = parseIntervalHours(opts.intervalHours);
        }
        const saved = updateAutoUpdateConfig(patch, { ...autoUpdateOverrides, env });
        const summary = getAutoUpdateStatusSummary({ ...autoUpdateOverrides, env, harness: opts.harness || null });
        if (opts.json) {
          return { exitCode: 0, data: summary, maxStdoutBytes: MAX_AUTO_UPDATE_CLI_BYTES };
        }
        return {
          exitCode: 0,
          output: `TinFoil solo auto-update -> ${saved.enabled ? 'ENABLED' : 'DISABLED'} (interval: ${saved.intervalHours}h)`,
          data: summary,
        };
      }

      if (sub === 'check') {
        const res = await checkAndMaybeAutoUpdate({
          ...autoUpdateOverrides,
          env,
          harness: opts.harness || null,
          force: opts.force,
          checkOnly: opts.checkOnly,
        });
        if (opts.background) {
          return { exitCode: 0, silent: true, data: res };
        }
        if (opts.json) {
          return {
            exitCode: res.ok === false ? 1 : 0,
            data: res,
            maxStdoutBytes: MAX_AUTO_UPDATE_CLI_BYTES,
          };
        }
        const msg = res.status === 'deferred_to_flashmob'
          ? 'TinFoil solo auto-update deferred to CrewFlashMob (8h updater owns installed personas)'
          : res.updated
            ? `Updated TinFoil v${res.previousVersion} -> v${res.installedVersion} (${res.harness})`
            : res.status === 'up_to_date'
              ? `TinFoil v${res.installedVersion} is up to date`
              : res.status === 'update_available'
                ? `TinFoil update available: v${res.installedVersion} -> v${res.latestVersion}${res.error ? ` (${res.error})` : ''}`
                : res.status === 'skipped_non_cli'
                  ? `TinFoil update available: v${res.installedVersion} -> v${res.latestVersion} (skipped auto-update outside CLI harness: ${res.harness})`
                  : res.status === 'skipped_disabled'
                    ? 'TinFoil solo auto-update is disabled (run `tinfoil update config --enable` or use `--force`)'
                    : res.status === 'skipped_enclave'
                      ? 'TinFoil solo auto-update skipped (enclave/no-network mode)'
                      : res.status === 'error'
                        ? `TinFoil update check failed: ${res.error || 'unknown error'}`
                        : `TinFoil solo auto-update status: ${res.status}${res.nextCheckAt ? ` (next check ${res.nextCheckAt})` : ''}`;
        return { exitCode: res.ok === false ? 1 : 0, output: msg, data: res };
      }

      return { exitCode: 2, error: `Unknown update action: ${sub} (expected status|config|check)` };
    } catch (err) {
      return { exitCode: err.exitCode || 2, error: err.message };
    }
  }

  if (opts.cmd === 'tools' || opts.cmd === 'doctor' || opts.cmd === 'inventory') {
    const res = detectInstalledScanners(process.env);
    const codeGraphTools = detectCodeGraphTools(process.env);
    let codeGraphOwnership = null;
    try {
      codeGraphOwnership = checkGraphOwnership({ env: process.env, cwd: opts.repo });
    } catch (err) {
      codeGraphOwnership = {
        ownedByFlashmob: false,
        error: err && err.message ? err.message : 'failed to inspect graph ownership',
      };
    }
    let applicability = null;
    try {
      const profile = analyzeRepoForTuning(opts.repo, { skipCodeGraph: opts.skipCodeGraph, skipRustyGraphify: opts.skipRustyGraphify });
      applicability = selectApplicableScanners(profile, {
        targetUrl: opts.target || null,
        codeqlDb: opts.codeqlDb,
        dockerfile: opts.dockerfile,
        includeDast: Boolean(opts.target) || profile.routes.length > 0 || profile.frameworks.length > 0 || profile.openapiSpecs.length > 0,
      });
    } catch { /* non-repo cwd fallback */ }
    return {
      exitCode: 0,
      data: {
        ...res,
        codeGraph: {
          ...codeGraphTools,
          ownership: codeGraphOwnership,
        },
        notChecked: formatNotChecked(res.missing),
        ...(applicability ? {
          smartSelectionDefault: true,
          applicableScanners: applicability.applicable,
          skippedNotApplicable: applicability.skippedNotApplicable,
        } : {}),
      },
    };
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

  if (opts.cmd === 'tune' || opts.cmd === 'configs') {
    const res = generateCustomConfigs({
      repoRoot: opts.repo,
      outDir: opts.outDir,
      tools: opts.scanners,
      allScanners: opts.allScanners,
      targetUrl: opts.target || null,
      codeqlDb: opts.codeqlDb,
      dockerfile: opts.dockerfile,
      skipRustyGraphify: opts.skipRustyGraphify,
    });
    return {
      exitCode: 0,
      data: {
        written: {
          manifest: res.manifestRel,
          readme: res.readmeRel,
          copies: res.manifest.configs.map((c) => c.relPath),
        },
        profile: res.manifest.profile,
        smartSelection: !opts.allScanners && opts.scanners.length === 0,
        ...(res.applicability ? { skippedNotApplicable: res.applicability.skippedNotApplicable } : {}),
        configsCount: res.manifest.configs.length,
        configs: res.manifest.configs,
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

  if (opts.cmd === 'datasets' || opts.cmd === 'dataset') {
    const action = (opts.subAction || '').toLowerCase();
    if (action && action !== 'status' && action !== 'query' && action !== 'list') {
      return { exitCode: 2, error: `Unknown datasets action: ${action} (expected status|query)` };
    }
    const enclave = resolveEnclaveFlag(opts, process.env);
    try {
      const hasQueryFilter = Boolean(opts.dataset || opts.cve || opts.cwe || opts.advisory || opts.pkg);
      const summary = (action === 'status' && !hasQueryFilter)
        ? queryDatasetSummary({
            env: process.env,
            enclave,
            maxBytes: MAX_SUMMARY_BYTES,
          })
        : queryDatasetSummary({
            dataset: opts.dataset || null,
            cve: opts.cve || null,
            cwe: opts.cwe || null,
            advisory: opts.advisory || null,
            pkg: opts.pkg || null,
            limit: opts.limit,
            env: process.env,
            enclave,
            maxBytes: MAX_SUMMARY_BYTES,
          });
      return {
        exitCode: summary.ok ? 0 : 2,
        data: summary,
        maxStdoutBytes: MAX_SUMMARY_BYTES,
      };
    } catch (err) {
      return {
        exitCode: err.exitCode || 2,
        error: err.message,
      };
    }
  }

  if (opts.cmd === 'handoff') {
    const effectiveOutDir = resolveEffectiveOutDir(opts);
    const safeOutRel = normalizeRepoRelPath(effectiveOutDir) || 'security-audit';
    try {
      const findings = [];
      let gitStamp = null;

      if (opts.inputs.length > 0) {
        for (const file of opts.inputs) {
          const abs = path.isAbsolute(file) ? file : path.resolve(opts.repo, file);
          const loaded = loadHandoffSnapshot(abs);
          findings.push(...loaded.findings);
          if (!gitStamp && loaded.gitStamp) gitStamp = loaded.gitStamp;
        }
      } else {
        const jsonTarget = resolveContainedPath(opts.repo, path.join(effectiveOutDir, 'findings.json'), 'handoff findings.json');
        const sarifTarget = resolveContainedPath(opts.repo, path.join(effectiveOutDir, 'findings.sarif'), 'handoff findings.sarif');
        const jsonStat = assertNotSymlinkIfExists(jsonTarget.absPath, 'handoff findings.json');
        const sarifStat = (!jsonStat) ? assertNotSymlinkIfExists(sarifTarget.absPath, 'handoff findings.sarif') : null;
        if (jsonStat && jsonStat.isFile()) {
          const loaded = loadHandoffSnapshot(jsonTarget.absPath, jsonTarget.root);
          findings.push(...loaded.findings);
          gitStamp = loaded.gitStamp;
        } else if (sarifStat && sarifStat.isFile()) {
          const loaded = loadHandoffSnapshot(sarifTarget.absPath, sarifTarget.root);
          findings.push(...loaded.findings);
          gitStamp = loaded.gitStamp;
        } else {
          return {
            exitCode: 2,
            error: `handoff requires --in <findings.json|findings.sarif> or existing findings in ${safeOutRel}/`,
          };
        }
      }

      if (!gitStamp) {
        gitStamp = getGitStamp(opts.repo);
      }
      const attackSurface = opts.noGraph ? null : loadOptionalAttackSurface(opts.repo, effectiveOutDir);
      const brief = emitCrewHandoffBrief({
        findings,
        attackSurface,
        gitStamp,
        sarifRel: `${safeOutRel}/findings.sarif`,
        reportHtmlRel: `${safeOutRel}/security-report.html`,
        target: opts.target || 'all',
        maxBytes: MAX_HANDOFF_BYTES,
      });
      return {
        exitCode: 0,
        data: brief,
        maxStdoutBytes: MAX_HANDOFF_BYTES,
      };
    } catch (err) {
      return {
        exitCode: err.exitCode || 2,
        error: err.message,
      };
    }
  }

  if (opts.cmd === 'verify') {
    const effectiveOutDir = resolveEffectiveOutDir(opts);
    try {
      const report = verifyAuditManifest({
        repoRoot: opts.repo,
        outDir: effectiveOutDir,
        maxBytes: MAX_VERIFY_REPORT_BYTES,
      });
      return {
        exitCode: report.ok ? 0 : 2,
        data: report,
        maxStdoutBytes: MAX_VERIFY_REPORT_BYTES,
      };
    } catch (err) {
      return {
        exitCode: err.exitCode || 2,
        error: err.message,
      };
    }
  }

  if (opts.cmd === 'diff') {
    if (!opts.base || !opts.head) {
      return {
        exitCode: 2,
        error: 'diff requires --base <findings.json|findings.sarif> and --head <findings.json|findings.sarif>',
      };
    }
    try {
      const basePath = path.isAbsolute(opts.base) ? opts.base : path.resolve(opts.repo, opts.base);
      const headPath = path.isAbsolute(opts.head) ? opts.head : path.resolve(opts.repo, opts.head);
      const report = diffAuditSnapshotFiles({
        basePath,
        headPath,
        failOn: opts.failOn || null,
        maxBytes: MAX_DIFF_BYTES,
      });
      return {
        exitCode: report.exitCode,
        data: report,
        maxStdoutBytes: MAX_DIFF_BYTES,
      };
    } catch (err) {
      return {
        exitCode: err.exitCode || 2,
        error: err.message,
      };
    }
  }

  if (opts.cmd === 'ingest' || opts.cmd === 'audit' || opts.cmd === 'report') {
    const enclave = resolveEnclaveFlag(opts, process.env);
    const effectiveOutDir = resolveEffectiveOutDir(opts);

    let datasetIntel;
    try {
      datasetIntel = loadExploitIntel(process.env, { enclave });
    } catch (err) {
      return { exitCode: err.exitCode || 2, error: err.message };
    }

    const rawFindings = [];
    const scannersRun = new Set();
    for (const file of opts.inputs) {
      const abs = path.isAbsolute(file) ? file : path.resolve(opts.repo, file);
      const parsed = ingestFile(abs, { format: opts.format, repoRoot: opts.repo });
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
    const packageReachability = buildPackageReachabilityIndex(opts.repo, attackSurface);
    const correlated = correlateFindings(rawFindings, {
      neckbeard: peer.neckbeard,
      edgelord: peer.edgelord,
      vibesRiskByFile: peer.vibesRiskByFile,
      attackSurface,
      datasetIntel,
      packageReachability,
    });

    const detected = detectInstalledScanners(process.env);
    const notChecked = mergeNotChecked(formatNotChecked(detected.missing), datasetIntel.notChecked);

    const dastAttestation = loadExistingDastAttestation(opts.repo, effectiveOutDir, opts.attestation, opts.scope);
    const customConfigs = opts.tune
      ? generateCustomConfigs({
          repoRoot: opts.repo,
          outDir: effectiveOutDir,
          attackSurface,
          tools: opts.scanners,
          skipRustyGraphify: opts.skipRustyGraphify,
        }).manifest
      : loadExistingCustomConfigs(opts.repo, effectiveOutDir);
    const emitted = emitAllArtifacts({
      repoRoot: opts.repo,
      outDir: effectiveOutDir,
      findings: correlated.findings,
      scannersRun: [...scannersRun],
      notChecked,
      neckbeard: peer.neckbeard,
      attackSurface,
      dastAttestation,
      customConfigs,
      datasetProvenance: datasetIntel.provenance,
      persona: opts.persona,
      appendRainmaker: opts.rainmaker,
    });

    return {
      exitCode: 0,
      data: buildCompactEmitSummary(emitted, {
        outDir: effectiveOutDir,
        enclave,
        localReports: opts.localReports,
        notChecked,
        expiredWaivers: correlated.expiredWaivers,
      }),
      maxStdoutBytes: MAX_CLI_BRIEF_BYTES,
    };
  }

  if (opts.cmd === 'reverify') {
    if (opts.inputs.length === 0) {
      return {
        exitCode: 2,
        error: 'reverify requires at least one fresh scan or test receipt (--in <file>) to verify fixes',
      };
    }

    const enclave = resolveEnclaveFlag(opts, process.env);
    const effectiveOutDir = resolveEffectiveOutDir(opts);

    let datasetIntel;
    try {
      datasetIntel = loadExploitIntel(process.env, { enclave });
    } catch (err) {
      return { exitCode: err.exitCode || 2, error: err.message };
    }

    const priorTarget = resolveContainedPath(opts.repo, path.join(effectiveOutDir, 'findings.json'), 'prior findings.json');
    const priorDoc = readJsonObjectBounded(priorTarget.absPath, 32 * 1024 * 1024, 'prior findings.json', priorTarget.root);

    const freshRaw = [];
    const verifiedFixedIds = [];
    const ingested = [];
    const scannersRun = new Set(Array.isArray(priorDoc.scannersRun) ? priorDoc.scannersRun : []);

    for (const file of opts.inputs) {
      const abs = path.isAbsolute(file) ? file : path.resolve(opts.repo, file);
      const parsed = ingestFile(abs, { format: opts.format, repoRoot: opts.repo });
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
    const packageReachability = buildPackageReachabilityIndex(opts.repo, attackSurface);
    const correlatedFresh = correlateFindings(freshRaw, {
      neckbeard: peer.neckbeard,
      vibesRiskByFile: peer.vibesRiskByFile,
      attackSurface,
      datasetIntel,
      packageReachability,
    });

    const rev = reverifyFindings(priorDoc.findings || [], {
      freshFindings: correlatedFresh.findings,
      verifiedFixedIds: hasEvidence ? verifiedFixedIds : [],
      touchedFiles: hasEvidence ? opts.touched : [],
      hasEvidence,
    });

    const notChecked = mergeNotChecked(priorDoc.notChecked || [], datasetIntel.notChecked);
    const dastAttestation = loadExistingDastAttestation(opts.repo, effectiveOutDir, opts.attestation, opts.scope);
    const customConfigs = loadExistingCustomConfigs(opts.repo, effectiveOutDir);
    const emitted = emitAllArtifacts({
      repoRoot: opts.repo,
      outDir: effectiveOutDir,
      findings: rev.findings,
      scannersRun: [...scannersRun],
      notChecked,
      neckbeard: peer.neckbeard,
      attackSurface,
      dastAttestation,
      customConfigs,
      datasetProvenance: datasetIntel.provenance,
      persona: opts.persona,
      appendRainmaker: opts.rainmaker,
    });

    return {
      exitCode: 0,
      data: buildCompactEmitSummary(emitted, {
        outDir: effectiveOutDir,
        enclave,
        localReports: opts.localReports,
        notChecked,
        transitions: rev.transitions,
      }),
      maxStdoutBytes: MAX_CLI_BRIEF_BYTES,
    };
  }

  if (opts.cmd === 'scan' || opts.cmd === 'run') {
    const enclave = resolveEnclaveFlag(opts, process.env);
    const effectiveOutDir = resolveEffectiveOutDir(opts);

    let datasetIntel;
    try {
      datasetIntel = loadExploitIntel(process.env, { enclave });
    } catch (err) {
      return { exitCode: err.exitCode || 2, error: err.message };
    }

    const detected = detectInstalledScanners(process.env);
    const rawRequested = opts.scanners.slice();
    const isAutoMode = rawRequested.length === 0
      || rawRequested.includes('auto')
      || rawRequested.includes('static')
      || rawRequested.includes('dast');

    let requested = rawRequested.slice();
    let skippedNotApplicable = [];
    let notApplicableDisclosures = [];
    let scanProfile = null;

    if (isAutoMode) {
      const wantStatic = rawRequested.length === 0 || rawRequested.includes('auto') || rawRequested.includes('static');
      const wantDast = rawRequested.includes('dast') || ((rawRequested.length === 0 || rawRequested.includes('auto')) && Boolean(opts.target));
      const pool = Object.keys(detected.available).filter((id) => {
        const isDast = Boolean(SCANNER_CATALOG[id].requiresDastGate);
        return (isDast && wantDast) || (!isDast && wantStatic);
      });

      if (opts.allScanners) {
        requested = pool;
      } else {
        // Smart applicability selection is the DEFAULT: only run tools that apply to this repo/target
        scanProfile = analyzeRepoForTuning(opts.repo, { skipRustyGraphify: opts.skipRustyGraphify });
        const sel = selectApplicableScanners(scanProfile, {
          candidates: pool,
          targetUrl: opts.target || null,
          codeqlDb: opts.codeqlDb,
          dockerfile: opts.dockerfile,
          includeDast: wantDast,
        });
        requested = sel.applicableIds;
        skippedNotApplicable = sel.skippedNotApplicable;
        notApplicableDisclosures = sel.notApplicableDisclosures;
      }
    }

    const rawDir = resolveContainedPath(opts.repo, '.security-audit/raw', 'Tier 2 raw directory');
    const ts = new Date().toISOString().replace(/[:.]/g, '-');
    const runs = [];
    const producedInputs = [];
    // Auto-tuning is ON BY DEFAULT in `tinfoil scan` (disable with `--no-tune`)
    const shouldTune = !opts.noTune;
    const tuned = shouldTune && requested.length > 0
      ? generateCustomConfigs({
          repoRoot: opts.repo,
          outDir: effectiveOutDir,
          tools: requested,
          allScanners: opts.allScanners,
          targetUrl: opts.target || null,
          codeqlDb: opts.codeqlDb,
          dockerfile: opts.dockerfile,
          skipRustyGraphify: opts.skipRustyGraphify,
        })
      : null;

    for (const toolId of requested) {
      const spec = SCANNER_CATALOG[toolId];
      if (!spec) {
        return { exitCode: 2, error: `Unknown scanner tool "${toolId}"` };
      }
      const ext = (spec.format === 'nuclei-jsonl' || spec.format === 'trufflehog-jsonl')
        ? 'jsonl'
        : (spec.format === 'sarif' ? 'sarif' : (spec.format === 'schemathesis' ? 'xml' : 'json'));
      const outTarget = resolveContainedPath(rawDir.absPath, `${toolId}-${ts}.${ext}`, `${toolId} raw output`);
      const tunedOpts = (tuned && tuned.runnerOptionsByTool && tuned.runnerOptionsByTool[toolId]) || {};
      // Explicit user --templates/--wordlist/--dockerfile take precedence over auto-generated defaults
      const effectiveTemplates = opts.templates.length > 0
        ? opts.templates
        : (Array.isArray(tunedOpts.templates) ? tunedOpts.templates : []);

      try {
        const res = await runScanner({
          toolId,
          repoRoot: opts.repo,
          targetUrl: opts.target || null,
          outFile: outTarget.absPath,
          scopePath: opts.scope,
          attestationPath: opts.attestation,
          enclave,
          offline: enclave,
          timeoutMs: opts.timeoutMs,
          scannerOptions: {
            ...tunedOpts,
            templates: effectiveTemplates,
            wordlist: opts.wordlist || tunedOpts.wordlist || null,
            dockerfile: opts.dockerfile || tunedOpts.dockerfile || null,
            dockerfiles: opts.dockerfile ? [opts.dockerfile] : (tunedOpts.dockerfiles || null),
            codeqlDb: opts.codeqlDb,
          },
        });
        runs.push({
          toolId: res.toolId,
          ok: res.ok,
          skipped: res.skipped,
          reason: res.reason || null,
          status: res.status,
          timedOut: Boolean(res.timedOut),
          error: res.error || null,
          outFileRel: res.outFileExists ? path.posix.join('.security-audit/raw', outTarget.relPosix) : null,
          format: res.format || spec.format,
        });
        if (!res.skipped && res.outFileExists) {
          producedInputs.push({ absPath: outTarget.absPath, format: res.format || spec.format });
        }
      } catch (err) {
        return {
          exitCode: err.exitCode || 2,
          error: err.message,
          approvalPrompt: err.approvalPrompt || null,
        };
      }
    }

    const allNotChecked = mergeNotChecked(
      formatNotChecked(detected.missing),
      notApplicableDisclosures,
      datasetIntel.notChecked
    );

    let emitted = null;
    if (opts.ingest) {
      const rawFindings = [];
      const scannersRun = new Set();
      for (const item of producedInputs) {
        const parsed = ingestFile(item.absPath, { format: item.format, repoRoot: opts.repo });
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
      const packageReachability = buildPackageReachabilityIndex(opts.repo, attackSurface);
      const correlated = correlateFindings(rawFindings, {
        neckbeard: peer.neckbeard,
        edgelord: peer.edgelord,
        vibesRiskByFile: peer.vibesRiskByFile,
        attackSurface,
        datasetIntel,
        packageReachability,
      });
      const dastAttestation = loadExistingDastAttestation(opts.repo, effectiveOutDir, opts.attestation, opts.scope);
      const customConfigs = tuned ? tuned.manifest : loadExistingCustomConfigs(opts.repo, effectiveOutDir);
      const rawEmitted = emitAllArtifacts({
        repoRoot: opts.repo,
        outDir: effectiveOutDir,
        findings: correlated.findings,
        scannersRun: [...scannersRun],
        notChecked: allNotChecked,
        neckbeard: peer.neckbeard,
        attackSurface,
        dastAttestation,
        customConfigs,
        datasetProvenance: datasetIntel.provenance,
        persona: opts.persona,
        appendRainmaker: opts.rainmaker,
      });
      emitted = buildCompactEmitSummary(rawEmitted, {
        outDir: effectiveOutDir,
        enclave,
        localReports: opts.localReports,
        notChecked: allNotChecked,
        expiredWaivers: correlated.expiredWaivers,
      });
    }

    return {
      exitCode: 0,
      data: {
        smartSelection: isAutoMode && !opts.allScanners,
        selectedScanners: requested,
        skippedNotApplicable,
        enclave,
        localReports: opts.localReports,
        outDir: normalizeRepoRelPath(effectiveOutDir) || 'security-audit',
        runs,
        notChecked: allNotChecked,
        ...(tuned ? { customConfigs: { manifest: tuned.manifestRel, readme: tuned.readmeRel, count: tuned.manifest.configs.length } } : {}),
        ...(emitted ? { emitted } : {}),
      },
    };
  }

  if (opts.cmd === 'memory') {
    try {
      const action = (opts.subAction || 'inspect').toLowerCase();
      if (action === 'inspect' || action === 'list') {
        return { exitCode: 0, data: inspectMemory(process.env) };
      }
      if (action === 'pin') {
        return { exitCode: 0, data: pinMemory(opts.key, opts.value, process.env) };
      }
      if (action === 'edit') {
        return { exitCode: 0, data: editMemory(opts.key, opts.value, process.env) };
      }
      if (action === 'forget' || action === 'delete') {
        return { exitCode: 0, data: forgetMemory(opts.key, process.env) };
      }
      if (action === 'reset') {
        return { exitCode: 0, data: resetMemory({ confirmed: opts.confirm, env: process.env }) };
      }
      return { exitCode: 2, error: `Unknown memory action: ${action} (expected inspect|pin|edit|forget|reset)` };
    } catch (err) {
      return { exitCode: err.exitCode || 2, error: err.message };
    }
  }

  if (opts.cmd === 'waive') {
    if (!opts.findingId || !opts.reason || !opts.expires) {
      return { exitCode: 2, error: 'waive requires --id <TF-XXX>, --reason <text>, and --expires <ISO-8601-UTC>' };
    }
    const expMs = Date.parse(opts.expires);
    if (!Number.isFinite(expMs) || expMs <= Date.now()) {
      return { exitCode: 2, error: 'waive --expires must be a valid future ISO-8601 timestamp' };
    }
    const waiver = {
      reason: String(opts.reason).trim(),
      expiresAtUtc: new Date(expMs).toISOString(),
      approvedBy: opts.approvedBy ? String(opts.approvedBy).trim() : 'human-operator',
      createdAtUtc: new Date().toISOString(),
    };
    const censorViolation = checkCrewStoreJson(waiver);
    if (censorViolation) {
      return {
        exitCode: 2,
        error: `RT-GATE-01 rejected waiver (${censorViolation}): remove URLs, IPs, emails, local paths, or secrets from waiver fields`,
      };
    }

    const effectiveOutDir = resolveEffectiveOutDir(opts);
    const priorTarget = resolveContainedPath(opts.repo, path.join(effectiveOutDir, 'findings.json'), 'prior findings.json');
    const priorDoc = readJsonObjectBounded(priorTarget.absPath, 32 * 1024 * 1024, 'prior findings.json', priorTarget.root);
    const findings = Array.isArray(priorDoc.findings) ? priorDoc.findings : [];
    const target = findings.find((f) => f && f.id === opts.findingId);
    if (!target) {
      return { exitCode: 2, error: `Finding "${opts.findingId}" not found in ${path.posix.join(effectiveOutDir, 'findings.json')}` };
    }
    target.status = 'waived';
    target.waiver = waiver;
    delete target.waiverExpired;

    const peer = readPeerContext(opts.repo);
    const attackSurface = opts.noGraph
      ? null
      : buildAttackSurfaceGraph(opts.repo, {
          maxDepth: opts.maxDepth,
          maxPaths: opts.maxPaths,
          skipRustyGraphify: opts.skipRustyGraphify,
        });
    const dastAttestation = loadExistingDastAttestation(opts.repo, effectiveOutDir, opts.attestation, opts.scope);
    const customConfigs = loadExistingCustomConfigs(opts.repo, effectiveOutDir);
    const emitted = emitAllArtifacts({
      repoRoot: opts.repo,
      outDir: effectiveOutDir,
      findings,
      scannersRun: Array.isArray(priorDoc.scannersRun) ? priorDoc.scannersRun : [],
      notChecked: Array.isArray(priorDoc.notChecked) ? priorDoc.notChecked : [],
      neckbeard: peer.neckbeard,
      attackSurface,
      dastAttestation,
      customConfigs,
      persona: opts.persona,
      appendRainmaker: opts.rainmaker,
    });
    return {
      exitCode: 0,
      data: {
        waived: opts.findingId,
        waiver,
        emitted: buildCompactEmitSummary(emitted, {
          outDir: effectiveOutDir,
          enclave: resolveEnclaveFlag(opts, process.env),
          localReports: opts.localReports,
          notChecked: Array.isArray(priorDoc.notChecked) ? priorDoc.notChecked : [],
        }),
      },
      maxStdoutBytes: MAX_CLI_BRIEF_BYTES,
    };
  }

  return { exitCode: 1, error: `Unknown command: ${opts.cmd}` };
}

if (require.main === module) {
  runCli(process.argv.slice(2))
    .then((res) => {
      if (res.silent) {
        // Background mode: emit 0 bytes
      } else if (res.output) {
        process.stdout.write(res.output + '\n');
      } else if (res.error) {
        if (res.approvalPrompt) process.stderr.write(res.approvalPrompt + '\n\n');
        process.stderr.write(`Error: ${res.error}\n`);
      } else if (res.data) {
        process.stdout.write(formatCliJsonOutput(res.data, res.maxStdoutBytes || null));
      }
      process.exitCode = res.exitCode || 0;
    })
    .catch((err) => {
      process.stderr.write(`Error: ${err.message}\n`);
      process.exitCode = err.exitCode || 1;
    });
}

module.exports = {
  parseArgs,
  runCli,
  usage,
  loadExistingDastAttestation,
  hasReverifyEvidence,
  resolveEffectiveOutDir,
  formatCliJsonOutput,
};
