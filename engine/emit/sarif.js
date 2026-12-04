'use strict';
// Deterministic SARIF 2.1.0 Emitter (engine/emit/sarif.js).

const { redactEvidence, sanitizeText } = require('../../lib/censor');

function severityToSarifLevel(sev) {
  if (sev === 'critical' || sev === 'high') return 'error';
  if (sev === 'medium') return 'warning';
  return 'note';
}

function emitSarifDocument({
  findings = [],
  toolVersion = '0.1.0',
  gitStamp = {},
  dastAttestation = null,
  notChecked = [],
  scannersRun = [],
}) {
  const rulesMap = new Map();
  const results = [];

  for (const f of findings) {
    const ruleId = (f.cwe && f.cwe[0]) ? `TINFOIL-${f.cwe[0]}` : `TINFOIL-${f.id}`;
    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: sanitizeText(f.title, 120),
        shortDescription: { text: sanitizeText(f.title, 160) },
        help: {
          text: sanitizeText(
            (f.remediation && f.remediation.rootFix) || 'Apply server-side validation, authorization, and parameterization.',
            400
          ),
        },
        defaultConfiguration: { level: severityToSarifLevel(f.severity) },
        properties: {
          tags: [...new Set(['security', ...(f.cwe || []), ...(f.owasp || [])])],
          'security-severity': String((f.cvss && f.cvss.score) ?? 5.0),
        },
      });
    }

    const cleanMsg = redactEvidence(
      `${f.title} [${f.verification}] (${(f.tools || []).join(', ')}) — ${(f.evidence && f.evidence.summary) || ''}`
    ).text;

    const locations = [];
    if (f.location && f.location.file) {
      locations.push({
        physicalLocation: {
          artifactLocation: { uri: f.location.file },
          region: {
            startLine: Math.max(1, Number(f.location.line) || 1),
            ...(f.location.endLine && f.location.endLine >= (f.location.line || 1)
              ? { endLine: Number(f.location.endLine) }
              : {}),
          },
        },
      });
    } else if (f.location && f.location.route) {
      locations.push({
        logicalLocations: [
          {
            name: sanitizeText(`${f.location.method || 'HTTP'} ${f.location.route}`, 160),
            kind: 'endpoint',
          },
        ],
      });
    }

    results.push({
      ruleId,
      level: severityToSarifLevel(f.severity),
      message: { text: sanitizeText(cleanMsg, 600) },
      partialFingerprints: {
        primaryLocationLineHash: f.fingerprint,
      },
      locations,
      properties: {
        tinfoilId: f.id,
        severity: f.severity,
        status: f.status,
        verification: f.verification,
        cwe: f.cwe || [],
        owasp: f.owasp || [],
        cvss: (f.cvss && f.cvss.score) ?? 0,
        bridge: Boolean(f.location && f.location.isBridge),
        sink: (f.location && f.location.sink) || 'app',
        tools: f.tools || [],
      },
    });
  }

  const invocationProps = {
    auditCommit: gitStamp.gitCommit || '0'.repeat(40),
    auditTree: gitStamp.gitTree || '0'.repeat(40),
    auditDirty: Boolean(gitStamp.gitDirty),
    scannersRun,
    notChecked,
  };
  if (dastAttestation) {
    invocationProps.dastAuthorizationAttestation = {
      kind: dastAttestation.kind,
      approvedBy: dastAttestation.approvedBy,
      approvedAtUtc: dastAttestation.approvedAtUtc,
      expiresAtUtc: dastAttestation.expiresAtUtc,
      ticketRef: dastAttestation.ticketRef,
      mode: dastAttestation.mode,
      scopeConfigSha256: dastAttestation.scopeConfigSha256,
      attestationSha256: dastAttestation.attestationSha256,
    };
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'TinFoil',
            version: toolVersion,
            informationUri: 'https://thecrewis.here/tinfoil',
            rules: [...rulesMap.values()],
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: invocationProps,
          },
        ],
        results,
      },
    ],
  };
}

module.exports = {
  emitSarifDocument,
  severityToSarifLevel,
};
