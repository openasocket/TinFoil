'use strict';
// STRIDE Threat Model & Mermaid Data-Flow Diagram Emitter (engine/emit/threat-model.js).
// Seeds from .neckbeard.json architecture.modules & flows when present, else falls back cleanly.

const { sanitizeText } = require('../../lib/censor');
const { VERIFICATION_ORDER } = require('../ingest/common');
const { renderAttackGraphMermaid } = require('../attack-graph');

const STRIDE_MAP = Object.freeze([
  { letter: 'S', name: 'Spoofing', cwes: ['CWE-287', 'CWE-798', 'CWE-384', 'CWE-306'] },
  { letter: 'T', name: 'Tampering', cwes: ['CWE-89', 'CWE-78', 'CWE-79', 'CWE-94', 'CWE-502', 'CWE-22', 'CWE-20'] },
  { letter: 'R', name: 'Repudiation', cwes: ['CWE-778', 'CWE-117', 'CWE-223'] },
  { letter: 'I', name: 'Information Disclosure', cwes: ['CWE-200', 'CWE-327', 'CWE-328', 'CWE-532', 'CWE-611'] },
  { letter: 'D', name: 'Denial of Service', cwes: ['CWE-400', 'CWE-770', 'CWE-1333'] },
  { letter: 'E', name: 'Elevation of Privilege', cwes: ['CWE-639', 'CWE-862', 'CWE-863', 'CWE-918', 'CWE-269'] },
]);

function mermaidSafeId(str, idx) {
  const clean = String(str || '').replace(/[^A-Za-z0-9_]/g, '_').replace(/^_+/, '').replace(/(?<!_)_+$/, '').slice(0, 28);
  return clean ? `N_${clean}_${idx}` : `N_${idx}`;
}

function mermaidSafeLabel(label, maxLen = 48) {
  return sanitizeText(label, maxLen)
    .replace(/%%/g, '')
    .replace(/[`"<>|[\]{};]/g, (ch) => {
      if (ch === '<') return '&lt;';
      if (ch === '>') return '&gt;';
      if (ch === '"' || ch === '`') return "'";
      return ' ';
    })
    .replace(/\s{2,}/g, ' ')
    .trim() || 'node';
}

function mdTableCell(text, maxLen = 120) {
  return sanitizeText(text, maxLen)
    .replace(/\|/g, '\\|')
    .replace(/`/g, "'");
}

function buildMermaidDfd(neckbeard, findings) {
  const lines = ['```mermaid', 'flowchart LR', '  EXT["External Untrusted Actor"]'];
  const flows = neckbeard && neckbeard.architecture && Array.isArray(neckbeard.architecture.flows)
    ? neckbeard.architecture.flows.slice(0, 16)
    : [];
  const modules = neckbeard && neckbeard.architecture && Array.isArray(neckbeard.architecture.modules)
    ? neckbeard.architecture.modules.slice(0, 12)
    : [];

  let emittedGraph = false;
  if (flows.length > 0) {
    const nodeIds = new Map();
    let idx = 1;
    const ensureNode = (label) => {
      const clean = mermaidSafeLabel(label, 48);
      if (!nodeIds.has(clean)) {
        const id = mermaidSafeId(clean, idx++);
        nodeIds.set(clean, id);
        lines.push(`  ${id}["${clean}"]`);
      }
      return nodeIds.get(clean);
    };
    for (const fl of flows) {
      if (typeof fl === 'string' && fl.includes('->')) {
        const parts = fl.split('->').map((s) => s.trim()).filter(Boolean);
        for (let i = 0; i < parts.length - 1; i += 1) {
          const a = ensureNode(parts[i]);
          const b = ensureNode(parts[i + 1]);
          lines.push(`  ${a} --> ${b}`);
          emittedGraph = true;
        }
      } else if (fl && typeof fl === 'object' && fl.from && fl.to) {
        const a = ensureNode(fl.from);
        const b = ensureNode(fl.to);
        lines.push(`  ${a} --> ${b}`);
        emittedGraph = true;
      }
    }
  }
  if (!emittedGraph && modules.length > 0) {
    let idx = 1;
    for (const mod of modules) {
      const name = typeof mod === 'string' ? mod : (mod && (mod.name || mod.dir || mod.path));
      if (!name) continue;
      const id = mermaidSafeId(name, idx++);
      const clean = mermaidSafeLabel(name, 48);
      lines.push(`  ${id}["${clean}"]`);
      lines.push(`  EXT --> ${id}`);
      emittedGraph = true;
    }
  }
  if (!emittedGraph) {
    lines.push('  ING["HTTP / CLI Ingress"]');
    lines.push('  APP["Application Logic & AuthZ"]');
    lines.push('  SINK["Privileged Sinks (SQL / FS / Proc / Egress)"]');
    lines.push('  EXT --> ING');
    lines.push('  ING --> APP');
    lines.push('  APP --> SINK');
  }

  const bridgeFiles = [...new Set(findings.filter((f) => f.location && f.location.isBridge && f.location.file).map((f) => f.location.file))].slice(0, 6);
  if (bridgeFiles.length > 0) {
    lines.push('  subgraph BRIDGES["High-Risk Trust Bridges"]');
    bridgeFiles.forEach((bf, i) => {
      const id = `BR_${i + 1}`;
      lines.push(`    ${id}["${mermaidSafeLabel(bf, 48)}"]`);
    });
    lines.push('  end');
  }

  lines.push('```');
  return lines.join('\n');
}

function emitThreatModelMarkdown({
  findings = [],
  neckbeard = null,
  attackSurface = null,
  customConfigs = null,
  gitStamp = {},
  notChecked = [],
}) {
  const openFindings = findings.filter((f) => f.status === 'open' || f.status === 'in-remediation');
  const hasAttackPaths = Boolean(attackSurface && Array.isArray(attackSurface.attackPaths) && attackSurface.attackPaths.length > 0);
  const seedSources = (attackSurface && Array.isArray(attackSurface.dataSourcesUsed) && attackSurface.dataSourcesUsed.length > 0)
    ? attackSurface.dataSourcesUsed.join('; ')
    : (neckbeard ? '`.neckbeard.json` trust-boundary & flow map (read-only)' : 'Standalone fallback boundary scan');

  const lines = [
    '# TinFoil STRIDE Threat Model & Attack-Surface Execution Flow',
    '',
    `- **Audit Commit:** \`${gitStamp.gitCommit || '0'.repeat(40)}\``,
    `- **Audit Tree:** \`${gitStamp.gitTree || '0'.repeat(40)}\``,
    `- **Audit Dirty:** \`${gitStamp.gitDirty ? 'yes' : 'no'}\``,
    `- **Graph & Boundary Sources:** ${seedSources}`,
    '',
    '## 1. Data-Flow & Invocation-Chain Diagram',
    '',
    hasAttackPaths ? `\`\`\`mermaid\n${renderAttackGraphMermaid(attackSurface, 12).trimEnd()}\n\`\`\`` : buildMermaidDfd(neckbeard, openFindings),
    '',
  ];

  if (hasAttackPaths) {
    lines.push('## 1b. Prioritized Entry-to-Sink Attack Chains', '');
    lines.push('| Path | Entry | Sink & CWE | Hops | Guards on Path | Risk |');
    lines.push('|---|---|---|---|---|---|');
    for (const p of attackSurface.attackPaths.slice(0, 15)) {
      const guardLabel = p.unguarded
        ? '**NONE (unguarded)**'
        : mdTableCell(Array.isArray(p.guardsOnPath) && p.guardsOnPath.length ? p.guardsOnPath.join(', ') : 'guarded', 100);
      lines.push(`| \`${mdTableCell(p.id, 40)}\` | \`${mdTableCell(`${p.entryMethod || 'HTTP'} ${p.entryRoute || '/'}`, 80)}\` (\`${mdTableCell(p.entryFile || '', 80)}\`) | \`${mdTableCell(p.sink || 'app', 40)}\` (\`${mdTableCell(p.cwe || '', 20)}\` · \`${mdTableCell(p.sinkFile || '', 80)}:${Number(p.sinkLine) || 0}\`) | ${Number(p.hops) || 0} | ${guardLabel} | ${Number(p.riskScore) || 0}/100 |`);
    }
    lines.push('');
  }

  lines.push(
    '## 2. STRIDE Threat Matrix (Correlated Against Active Findings)',
    '',
    '| STRIDE Category | Open Findings | Highest Verification | Representative Controls & Fixes |',
    '|---|---|---|---|'
  );

  for (const cat of STRIDE_MAP) {
    const matched = openFindings.filter((f) =>
      (f.cwe || []).some((c) => cat.cwes.includes(c))
    );
    const ids = matched.length ? matched.slice(0, 5).map((f) => `\`${mdTableCell(f.id, 40)}\``).join(', ') : '_None detected_';
    let topVer = 'n/a';
    let topRank = -1;
    for (const m of matched) {
      const r = VERIFICATION_ORDER[m.verification] || 0;
      if (r > topRank) {
        topRank = r;
        topVer = m.verification || 'static-only';
      }
    }
    const control = matched.length && matched[0].remediation && matched[0].remediation.rootFix
      ? mdTableCell(matched[0].remediation.rootFix, 100)
      : 'Enforce boundary validation, least privilege, and deterministic verification.';
    lines.push(`| **${cat.letter} — ${cat.name}** | ${ids} | \`${topVer}\` | ${control} |`);
  }

  lines.push('');
  lines.push('## 3. Explicit Scope, Data-Source & Coverage Disclosures');
  lines.push('');
  if (attackSurface && Array.isArray(attackSurface.gapsFilled) && attackSurface.gapsFilled.length > 0) {
    lines.push(`- **Graph Gaps Auto-Filled:** ${attackSurface.gapsFilled.join('; ')}`);
  }
  lines.push(`- **Not checked:** ${notChecked.length ? notChecked.join('; ') : 'All configured SAST/DAST adapters executed.'}`);
  const customList = (customConfigs && Array.isArray(customConfigs.configs)) ? customConfigs.configs : [];
  if (customList.length > 0) {
    lines.push('');
    lines.push('### Custom Scanner Configurations & Defensive Modules Applied', '');
    lines.push(`User copies saved under \`${mdTableCell(customConfigs.outDir || 'security-audit/custom-configs', 120)}\` (index: \`${mdTableCell(customConfigs.readmeRel || 'security-audit/custom-configs/README.md', 140)}\`).`, '');
    lines.push('| Tool | Kind | Copy Path | Rationale |');
    lines.push('|---|---|---|---|');
    for (const c of customList) {
      lines.push(`| \`${mdTableCell(c.toolId || '', 40)}\` | \`${mdTableCell(c.kind || 'config', 32)}\` | \`${mdTableCell(c.relPath || '', 120)}\` | ${mdTableCell(c.rationale || '', 160)} |`);
    }
  }
  lines.push('');

  return lines.join('\n');
}

module.exports = {
  emitThreatModelMarkdown,
};
