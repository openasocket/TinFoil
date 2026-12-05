'use strict';
// Deterministic Security Artifact Suite Emitter (engine/emit/index.js).
// Writes SARIF 2.1.0, findings.json, findings.csv, threat-model.md, security-report.html/.pdf,
// NeckBeard remediation-handoff.md, strictly censored root .tinfoil.json, and optional .rainmaker-inbox.jsonl.

const path = require('path');
const { resolveContainedPath, writeAtomicNoFollow } = require('../../lib/fs-safe');
const { getGitStamp } = require('../dast-gate');
const { emitSarifDocument } = require('./sarif');
const { emitFindingsCsv, emitFindingsJson, buildCensoredTinfoilStore } = require('./registers');
const { emitThreatModelMarkdown } = require('./threat-model');
const { emitNeckbeardHandoffMarkdown, appendRainmakerSecurityProposals } = require('./handoff');
const { emitSecurityReportHtml, emitSecurityReportPdfBuffer } = require('./report');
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
  persona = 'pete',
  shared = true,
  writeIndex = true,
  appendRainmaker = false,
  toolVersion = '0.1.1',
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
    notChecked,
    scannersRun,
  });
  const findingsDoc = emitFindingsJson({ findings, gitStamp, scannersRun, notChecked, persona });
  const csvText = emitFindingsCsv(findings);
  const threatMd = emitThreatModelMarkdown({ findings, neckbeard, attackSurface, gitStamp, notChecked });
  const handoffMd = emitNeckbeardHandoffMarkdown({
    findings,
    gitStamp,
    sarifRel: `${outRel}/findings.sarif`,
    notChecked,
  });
  const reportHtml = emitSecurityReportHtml({
    findings,
    gitStamp,
    scannersRun,
    notChecked,
    dastAttestation,
    persona,
  });
  const reportPdf = emitSecurityReportPdfBuffer({
    findings,
    gitStamp,
    scannersRun,
    notChecked,
    dastAttestation,
    persona,
  });

  const written = {
    sarif: writeArtifact('findings.sarif', JSON.stringify(sarifDoc, null, 2) + '\n').relPosix,
    json: writeArtifact('findings.json', JSON.stringify(findingsDoc, null, 2) + '\n').relPosix,
    csv: writeArtifact('findings.csv', csvText).relPosix,
    threatModel: writeArtifact('threat-model.md', threatMd).relPosix,
    neckbeardHandoff: writeArtifact('remediation-handoff.md', handoffMd).relPosix,
    reportHtml: writeArtifact('security-report.html', reportHtml).relPosix,
    reportPdf: writeArtifact('security-report.pdf', reportPdf).relPosix,
  };

  if (attackSurface) {
    written.attackSurface = writeArtifact('attack-surface.json', JSON.stringify(attackSurface, null, 2) + '\n').relPosix;
    written.attackGraph = writeArtifact('attack-graph.mmd', renderAttackGraphMermaid(attackSurface)).relPosix;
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

  let rainmakerResult = { appended: 0 };
  if (appendRainmaker) {
    rainmakerResult = appendRainmakerSecurityProposals(repoRoot, findings, { persona });
  }

  return {
    gitStamp,
    written,
    tinfoilStore,
    rainmakerResult,
    counts: findingsDoc.counts,
    posture: findingsDoc.posture,
  };
}

module.exports = {
  emitAllArtifacts,
};
