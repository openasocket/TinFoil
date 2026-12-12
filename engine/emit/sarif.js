'use strict';
// Deterministic SARIF 2.1.0 Emitter (engine/emit/sarif.js).

const crypto = require('crypto');
const { redactEvidence, sanitizeText } = require('../../lib/censor');

const SARIF_LEVEL_RANK = Object.freeze({ error: 3, warning: 2, note: 1 });

function severityToSarifLevel(sev) {
  if (sev === 'critical' || sev === 'high') return 'error';
  if (sev === 'medium') return 'warning';
  return 'note';
}

function fallbackFingerprint(ruleId, f) {
  const loc = f.location || {};
  return crypto
    .createHash('sha256')
    .update(`${ruleId}|${f.id || ''}|${loc.file || loc.route || ''}|${loc.line || 0}|${f.title || ''}`, 'utf8')
    .digest('hex');
}

function emitSarifDocument({
  findings = [],
  toolVersion = '0.2.5',
  gitStamp = {},
  dastAttestation = null,
  customConfigs = null,
  notChecked = [],
  scannersRun = [],
}) {
  const rulesMap = new Map();
  const results = [];

  for (const f of findings) {
    const ruleId = (f.cwe && f.cwe[0]) ? `TINFOIL-${f.cwe[0]}` : `TINFOIL-${f.id || 'UNKNOWN'}`;
    const safeTitle = redactEvidence(f.title || 'Security finding').text;
    const score = (f.cvss && Number.isFinite(Number(f.cvss.score))) ? Number(f.cvss.score) : 5.0;
    const level = severityToSarifLevel(f.severity);
    const ruleTags = [...new Set(['security', ...(f.cwe || []), ...(f.owasp || [])])];

    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: sanitizeText(safeTitle, 120),
        shortDescription: { text: sanitizeText(safeTitle, 160) },
        help: {
          text: sanitizeText(
            redactEvidence((f.remediation && f.remediation.rootFix) || 'Apply server-side validation, authorization, and parameterization.').text,
            400
          ),
        },
        defaultConfiguration: { level },
        properties: {
          tags: ruleTags,
          'security-severity': String(score),
        },
      });
    } else {
      const existing = rulesMap.get(ruleId);
      existing.properties.tags = [...new Set([...existing.properties.tags, ...ruleTags])];
      if (score > Number(existing.properties['security-severity'])) {
        existing.properties['security-severity'] = String(score);
      }
      if (SARIF_LEVEL_RANK[level] > SARIF_LEVEL_RANK[existing.defaultConfiguration.level]) {
        existing.defaultConfiguration.level = level;
      }
    }

    const cleanMsg = redactEvidence(
      `${safeTitle} [${f.verification || 'static-only'}] (${(f.tools || []).join(', ')}) — ${(f.evidence && f.evidence.summary) || ''}`
    ).text;

    const locations = [];
    if (f.location && f.location.file) {
      const startLine = Math.max(1, Number(f.location.line) || 1);
      const colRaw = f.location.startColumn ?? f.location.column;
      const startColumn = Number.isInteger(Number(colRaw)) && Number(colRaw) >= 1 ? Number(colRaw) : null;
      const endLine = f.location.endLine && Number(f.location.endLine) >= startLine
        ? Number(f.location.endLine)
        : null;
      locations.push({
        physicalLocation: {
          artifactLocation: { uri: f.location.file },
          region: {
            startLine,
            ...(startColumn ? { startColumn } : {}),
            ...(endLine ? { endLine } : {}),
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
      level,
      message: { text: sanitizeText(cleanMsg, 600) },
      partialFingerprints: {
        primaryLocationLineHash: f.fingerprint || fallbackFingerprint(ruleId, f),
      },
      locations,
      properties: {
        tinfoilId: f.id || 'TF-000',
        severity: f.severity || 'info',
        status: f.status || 'open',
        verification: f.verification || 'static-only',
        cwe: f.cwe || [],
        owasp: f.owasp || [],
        ...(Array.isArray(f.advisories) && f.advisories.length > 0 ? { advisories: f.advisories } : {}),
        ...(f.packageName ? { packageName: f.packageName } : {}),
        cvss: (f.cvss && f.cvss.score) ?? 0,
        bridge: Boolean(f.location && f.location.isBridge),
        sink: (f.location && f.location.sink) || 'app',
        tools: f.tools || [],
        ...(f.exploitPriority && typeof f.exploitPriority === 'object' ? {
          exploitPriority: {
            score: f.exploitPriority.score,
            epss: f.exploitPriority.epss ?? null,
            kev: Boolean(f.exploitPriority.kev),
            ...(f.exploitPriority.kevDueDate ? { kevDueDate: f.exploitPriority.kevDueDate } : {}),
            ...(typeof f.exploitPriority.reachabilityFactor === 'number'
              ? { reachabilityFactor: f.exploitPriority.reachabilityFactor }
              : {}),
            ...(f.exploitPriority.vexStatus ? { vexStatus: f.exploitPriority.vexStatus } : {}),
            ...(f.exploitPriority.basis ? { basis: f.exploitPriority.basis } : {}),
            ...(Array.isArray(f.exploitPriority.capec) && f.exploitPriority.capec.length > 0
              ? { capec: f.exploitPriority.capec }
              : {}),
          },
        } : {}),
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
  if (customConfigs && Array.isArray(customConfigs.configs) && customConfigs.configs.length > 0) {
    invocationProps.customConfigs = customConfigs.configs.map((c) => ({
      toolId: sanitizeText(c.toolId, 48),
      kind: sanitizeText(c.kind, 32),
      relPath: sanitizeText(c.relPath, 160),
      sha256: sanitizeText(c.sha256, 64),
    }));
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
