'use strict';
// Deterministic Security Artifact Suite Emitter (engine/emit/index.js).
// Writes SARIF 2.1.0, findings.json, findings.csv, threat-model.md, security-report.html/.pdf,
// NeckBeard remediation-handoff.md, <= 8 KiB crew-handoff.json, tamper-evident audit-manifest.json,
// strictly censored root .tinfoil.json, and optional .rainmaker-inbox.jsonl.

const fs = require('fs');
const path = require('path');
const { resolveContainedPath, writeAtomicNoFollow } = require('../../lib/fs-safe');
const { getGitStamp } = require('../dast-gate');
const { emitSarifDocument } = require('./sarif');
const { emitFindingsCsv, emitFindingsJson, buildCensoredTinfoilStore } = require('./registers');
const { emitThreatModelMarkdown } = require('./threat-model');
const { emitNeckbeardHandoffMarkdown, appendRainmakerSecurityProposals } = require('./handoff');
const { emitSecurityReportHtml, emitSecurityReportPdfBuffer } = require('./report');
const { MAX_HANDOFF_BYTES, emitCrewHandoffBrief } = require('./crew-handoff');
const { MANIFEST_FILENAME, buildAuditManifest } = require('./manifest');
const { renderAttackGraphMermaid } = require('../attack-graph');

function emitAllArtifacts({
  repoRoot = process.cwd(),
  outDir = 'security-audit',
  findings = [],
  scannersRun = [],
  notChecked = [],
  neckbeard = null,
  attackSurface = null,
  dastAttestation = null,
  customConfigs = null,
  datasetProvenance = null,
  persona = 'pete',
  shared = true,
  writeIndex = true,
  appendRainmaker = false,
  toolVersion = '0.2.3',
}) {
  const gitStamp = getGitStamp(repoRoot);
  const outInfo = resolveContainedPath(repoRoot, outDir, 'artifact output directory');
  const outRel = outInfo.relPosix || 'security-audit';

  const writeArtifact = (fileName, content, mode = 0o644) => {
    const target = resolveContainedPath(repoRoot, path.join(outRel, fileName), `artifact ${fileName}`);
    writeAtomicNoFollow(target.absPath, content, `artifact ${fileName}`, mode, target.root);
    return target;
  };

  const sarifDoc = emitSarifDocument({
    findings,
    toolVersion,
    gitStamp,
    dastAttestation,
    customConfigs,
    notChecked,
    scannersRun,
  });
  const findingsDoc = emitFindingsJson({ findings, gitStamp, scannersRun, notChecked, persona, customConfigs });
  const csvText = emitFindingsCsv(findings);
  const threatMd = emitThreatModelMarkdown({ findings, neckbeard, attackSurface, customConfigs, gitStamp, notChecked });
  const handoffMd = emitNeckbeardHandoffMarkdown({
    findings,
    gitStamp,
    sarifRel: `${outRel}/findings.sarif`,
    notChecked,
    customConfigs,
  });
  const reportHtml = emitSecurityReportHtml({
    findings,
    gitStamp,
    scannersRun,
    notChecked,
    dastAttestation,
    customConfigs,
    persona,
  });
  const reportPdf = emitSecurityReportPdfBuffer({
    findings,
    gitStamp,
    scannersRun,
    notChecked,
    dastAttestation,
    customConfigs,
    persona,
  });

  const crewHandoff = emitCrewHandoffBrief({
    findings,
    attackSurface,
    gitStamp,
    sarifRel: `${outRel}/findings.sarif`,
    reportHtmlRel: `${outRel}/security-report.html`,
    target: 'all',
  });
  const crewHandoffPretty = JSON.stringify(crewHandoff, null, 2) + '\n';
  const crewHandoffText = Buffer.byteLength(crewHandoffPretty, 'utf8') <= MAX_HANDOFF_BYTES
    ? crewHandoffPretty
    : JSON.stringify(crewHandoff);

  const written = {
    sarif: writeArtifact('findings.sarif', JSON.stringify(sarifDoc, null, 2) + '\n').relPosix,
    json: writeArtifact('findings.json', JSON.stringify(findingsDoc, null, 2) + '\n').relPosix,
    csv: writeArtifact('findings.csv', csvText).relPosix,
    threatModel: writeArtifact('threat-model.md', threatMd).relPosix,
    neckbeardHandoff: writeArtifact('remediation-handoff.md', handoffMd).relPosix,
    reportHtml: writeArtifact('security-report.html', reportHtml).relPosix,
    reportPdf: writeArtifact('security-report.pdf', reportPdf).relPosix,
    crewHandoff: writeArtifact('crew-handoff.json', crewHandoffText).relPosix,
  };

  if (attackSurface) {
    written.attackSurface = writeArtifact('attack-surface.json', JSON.stringify(attackSurface, null, 2) + '\n').relPosix;
    written.attackGraph = writeArtifact('attack-graph.mmd', renderAttackGraphMermaid(attackSurface)).relPosix;
  }

  const hasCustomConfigs = Boolean(customConfigs && Array.isArray(customConfigs.configs) && customConfigs.configs.length > 0);
  if (hasCustomConfigs) {
    written.customConfigsManifest = `${outRel}/custom-configs/manifest.json`;
    written.customConfigsReadme = `${outRel}/custom-configs/README.md`;
  }

  let tinfoilStore = null;
  if (writeIndex) {
    tinfoilStore = buildCensoredTinfoilStore({
      findings,
      gitStamp,
      scannersRun,
      persona,
      outDirRel: outRel,
      hasDastAttestation: Boolean(dastAttestation),
      hasAttackSurface: Boolean(attackSurface),
      hasCustomConfigs,
      shared,
    });
    const storeTarget = resolveContainedPath(repoRoot, '.tinfoil.json', '.tinfoil.json');
    writeAtomicNoFollow(
      storeTarget.absPath,
      JSON.stringify(tinfoilStore, null, 2) + '\n',
      '.tinfoil.json',
      0o644,
      storeTarget.root
    );
    written.tinfoilIndex = storeTarget.relPosix;
  }

  const manifestArtifactPaths = [
    written.sarif,
    written.json,
    written.csv,
    written.threatModel,
    written.neckbeardHandoff,
    written.reportHtml,
    written.reportPdf,
    written.crewHandoff,
  ];
  if (written.attackSurface) manifestArtifactPaths.push(written.attackSurface);
  if (written.attackGraph) manifestArtifactPaths.push(written.attackGraph);
  if (written.tinfoilIndex) manifestArtifactPaths.push(written.tinfoilIndex);
  if (hasCustomConfigs) {
    for (const rel of [written.customConfigsManifest, written.customConfigsReadme]) {
      try {
        const candidate = resolveContainedPath(repoRoot, rel, `artifact ${rel}`);
        const st = fs.lstatSync(candidate.absPath);
        if (!st.isSymbolicLink() && st.isFile()) {
          manifestArtifactPaths.push(candidate.relPosix);
        }
      } catch { /* optional custom-configs files may not exist yet */ }
    }
  }

  const attestationSha256 = (dastAttestation && typeof dastAttestation.attestationSha256 === 'string')
    ? dastAttestation.attestationSha256
    : null;
  const auditManifest = buildAuditManifest({
    repoRoot,
    outDirRel: outRel,
    artifactRelPaths: manifestArtifactPaths,
    gitStamp,
    datasetProvenance,
    attestationSha256,
  });
  written.auditManifest = writeArtifact(MANIFEST_FILENAME, JSON.stringify(auditManifest, null, 2) + '\n').relPosix;

  let rainmakerResult = { appended: 0 };
  if (appendRainmaker) {
    rainmakerResult = appendRainmakerSecurityProposals(repoRoot, findings, { persona });
  }

  return {
    gitStamp,
    written,
    tinfoilStore,
    crewHandoff,
    auditManifest,
    rainmakerResult,
    counts: findingsDoc.counts,
    posture: findingsDoc.posture,
  };
}

module.exports = {
  emitAllArtifacts,
};
