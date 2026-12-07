'use strict';
// Executive & Technical Dark-Only HTML Report (XSS-hardened) + Zero-Dep Deterministic PDF 1.4 Writer (engine/emit/report.js).

const path = require('path');
const { readRegularFileBounded } = require('../../lib/fs-safe');
const { escapeHtml, redactEvidence, sanitizeText } = require('../../lib/censor');
const { summarizeCounts } = require('../correlate');

const SEAL_SVG_PATH = path.resolve(__dirname, '..', '..', 'assets', 'seal.svg');
const SEAL_PETRA_SVG_PATH = path.resolve(__dirname, '..', '..', 'assets', 'seal-petra.svg');

function loadSealSvgSafe(svgPath = SEAL_SVG_PATH) {
  try {
    const svg = readRegularFileBounded(svgPath, 512 * 1024, path.basename(String(svgPath || 'seal.svg')));
    if (/<script\b|<foreignObject\b|\bon[a-z]+\s*=|javascript:/i.test(svg)) return '';
    return svg.trim();
  } catch {
    return '';
  }
}

function loadPersonaSealSvg(persona = 'pete') {
  if (persona === 'petra') {
    const petraSvg = loadSealSvgSafe(SEAL_PETRA_SVG_PATH);
    if (petraSvg) return petraSvg;
  }
  return loadSealSvgSafe(SEAL_SVG_PATH);
}

function severityColor(sev) {
  switch (sev) {
    case 'critical': return '#ef4444';
    case 'high': return '#f97316';
    case 'medium': return '#f59e0b';
    case 'low': return '#22d3ee';
    default: return '#94a3b8';
  }
}

function emitSecurityReportHtml({
  findings = [],
  gitStamp = {},
  scannersRun = [],
  notChecked = [],
  dastAttestation = null,
  customConfigs = null,
  persona = 'pete',
}) {
  const { counts, posture } = summarizeCounts(findings);
  const personaLabel = persona === 'petra' ? 'Paranoid Petra' : 'Paranoid Pete';
  const sealSvg = loadPersonaSealSvg(persona);
  const postureColor = posture === 'pass' ? '#22c55e' : (posture === 'warn' ? '#f59e0b' : '#ef4444');

  const rowsHtml = findings.map((f) => {
    const loc = f.location || {};
    const sev = String(f.severity || 'info').toLowerCase();
    const whereRaw = loc.file
      ? `${loc.file}${loc.line ? `:${loc.line}` : ''}`
      : (loc.route ? `${loc.method || 'HTTP'} ${loc.route}` : '—');
    const where = redactEvidence(whereRaw).text;
    const titleClean = redactEvidence(f.title || 'Security finding').text;
    const summary = redactEvidence((f.evidence && f.evidence.summary) || titleClean).text;
    const snippetRaw = f.evidence && f.evidence.snippet ? redactEvidence(f.evidence.snippet).text : '';
    const snippetHtml = snippetRaw ? `<pre class="snippet"><code>${escapeHtml(sanitizeText(snippetRaw, 240))}</code></pre>` : '';
    const ruleTag = f.ruleId ? `<div class="sub">Rule: <code>${escapeHtml(sanitizeText(f.ruleId, 120))}</code></div>` : '';
    return [
      '<tr>',
      `<td><code>${escapeHtml(f.id || '—')}</code></td>`,
      `<td><span class="badge" style="border-color:${severityColor(sev)};color:${severityColor(sev)}">${escapeHtml(sev.toUpperCase())}</span></td>`,
      `<td><code>${escapeHtml(String((f.cvss && f.cvss.score) ?? 0))}</code></td>`,
      `<td><code>${escapeHtml(f.verification || 'static-only')}</code></td>`,
      `<td><code>${escapeHtml(f.status || 'open')}</code></td>`,
      `<td><strong>${escapeHtml(titleClean)}</strong><div class="sub">${escapeHtml(sanitizeText(summary, 220))}</div>${ruleTag}${snippetHtml}</td>`,
      `<td><code>${escapeHtml(where)}</code>${loc.isBridge ? ' <span class="bridge">BRIDGE</span>' : ''}</td>`,
      `<td><code>${escapeHtml((f.cwe || []).join(', ') || '—')}</code></td>`,
      `<td><code>${escapeHtml((f.tools || []).join(', '))}</code></td>`,
      '</tr>',
    ].join('');
  }).join('\n');

  const attHtml = dastAttestation
    ? `<section class="card att">
        <h2>DAST Authorization Attestation</h2>
        <p><strong>Approved By:</strong> <code>${escapeHtml(dastAttestation.approvedBy)}</code> ·
           <strong>Ticket:</strong> <code>${escapeHtml(dastAttestation.ticketRef)}</code> ·
           <strong>Mode:</strong> <code>${escapeHtml(dastAttestation.mode)}</code> ·
           <strong>Expires:</strong> <code>${escapeHtml(dastAttestation.expiresAtUtc)}</code></p>
        <p><strong>Attestation SHA-256:</strong> <code>${escapeHtml(dastAttestation.attestationSha256)}</code></p>
      </section>`
    : '<section class="card"><p><strong>DAST Scope:</strong> Loopback-only / No remote DAST attestation required for this run.</p></section>';

  const customList = (customConfigs && Array.isArray(customConfigs.configs)) ? customConfigs.configs : [];
  const customHtml = customList.length > 0
    ? `<section class="card tuned">
        <h2>Custom Scan Configurations &amp; Defensive Modules (${customList.length})</h2>
        <p class="sub">TinFoil tailored scanner configurations and custom defensive rule/check modules from read-only source &amp; attack-surface analysis. Full user copies are saved under <code>${escapeHtml(sanitizeText(customConfigs.outDir || 'security-audit/custom-configs', 120))}</code> (guide: <code>${escapeHtml(sanitizeText(customConfigs.readmeRel || 'security-audit/custom-configs/README.md', 140))}</code>).</p>
        <table>
          <thead><tr><th>Tool</th><th>Kind</th><th>Copy Path</th><th>Rationale</th><th>SHA-256</th></tr></thead>
          <tbody>
            ${customList.map((c) => `<tr>
              <td><code>${escapeHtml(sanitizeText(c.toolId || '', 48))}</code></td>
              <td><span class="badge" style="border-color:var(--cyan);color:var(--cyan)">${escapeHtml(sanitizeText(c.kind || 'config', 32).toUpperCase())}</span></td>
              <td><code>${escapeHtml(sanitizeText(c.relPath || '', 160))}</code></td>
              <td>${escapeHtml(sanitizeText(redactEvidence(c.rationale || '').text, 240))}</td>
              <td><code>${escapeHtml(String(c.sha256 || '').slice(0, 12))}</code></td>
            </tr>`).join('\n')}
          </tbody>
        </table>
      </section>`
    : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TinFoil Security Audit Report</title>
<style>
  :root { color-scheme: dark; --bg:#0b0e0c; --panel:#111714; --border:#1f2e28; --text:#e2f8fc; --muted:#8ba39e; --cyan:#22d3ee; --green:#22c55e; --red:#ef4444; --amber:#f59e0b; }
  * { box-sizing:border-box; }
  body { margin:0; padding:32px; background:var(--bg); color:var(--text); font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; line-height:1.5; }
  code { font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace; font-size:0.9em; color:var(--cyan); }
  header { display:flex; align-items:center; justify-content:space-between; gap:24px; border-bottom:1px solid var(--border); padding-bottom:20px; margin-bottom:24px; }
  .seal { width:124px; height:124px; flex-shrink:0; }
  .seal svg { width:124px; height:124px; display:block; }
  h1 { margin:0 0 6px 0; font-size:1.8rem; letter-spacing:0.02em; }
  h2 { margin:0 0 12px 0; font-size:1.1rem; color:var(--cyan); text-transform:uppercase; letter-spacing:0.06em; }
  .meta { color:var(--muted); font-size:0.9rem; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr)); gap:12px; margin-bottom:24px; }
  .kpi { background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:14px; }
  .kpi .label { font-size:0.75rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.05em; }
  .kpi .val { font-size:1.6rem; font-weight:700; margin-top:4px; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:18px; margin-bottom:20px; }
  .att { border-color:rgba(34,197,94,0.45); }
  .tuned { border-color:rgba(34,211,238,0.45); }
  table { width:100%; border-collapse:collapse; font-size:0.88rem; }
  th, td { text-align:left; padding:10px 8px; border-bottom:1px solid var(--border); vertical-align:top; }
  th { color:var(--muted); font-size:0.76rem; text-transform:uppercase; letter-spacing:0.05em; }
  .badge { display:inline-block; padding:2px 7px; border-radius:4px; border:1px solid; font-size:0.74rem; font-weight:700; }
  .bridge { display:inline-block; padding:1px 5px; border-radius:3px; background:rgba(239,68,68,0.18); color:#ef4444; font-size:0.7rem; font-weight:700; }
  .sub { color:var(--muted); font-size:0.82rem; margin-top:4px; }
  .snippet { margin:6px 0 0 0; padding:6px 8px; background:#090d0b; border:1px solid var(--border); border-radius:4px; overflow-x:auto; font-size:0.78rem; }
</style>
</head>
<body>
<header>
  <div>
    <h1>TinFoil Formal Security Audit Report</h1>
    <div class="meta">Auditor: <strong>${escapeHtml(personaLabel)}</strong> · Posture: <strong style="color:${postureColor}">${escapeHtml(posture.toUpperCase())}</strong> · Commit: <code>${escapeHtml(gitStamp.gitCommit || '0'.repeat(40))}</code> · Tree: <code>${escapeHtml(gitStamp.gitTree || '0'.repeat(40))}</code> · Dirty: <code>${gitStamp.gitDirty ? 'yes' : 'no'}</code></div>
  </div>
  <div class="seal">${sealSvg}</div>
</header>

<section class="grid">
  <div class="kpi"><div class="label">Critical</div><div class="val" style="color:var(--red)">${counts.critical}</div></div>
  <div class="kpi"><div class="label">High</div><div class="val" style="color:#f97316">${counts.high}</div></div>
  <div class="kpi"><div class="label">Medium</div><div class="val" style="color:var(--amber)">${counts.medium}</div></div>
  <div class="kpi"><div class="label">Low</div><div class="val" style="color:var(--cyan)">${counts.low}</div></div>
  <div class="kpi"><div class="label">DAST Confirmed</div><div class="val" style="color:var(--green)">${counts.dastVerified}</div></div>
  <div class="kpi"><div class="label">Static-Only</div><div class="val" style="color:var(--muted)">${counts.staticOnly}</div></div>
  <div class="kpi"><div class="label">Verified Fixed</div><div class="val" style="color:var(--green)">${counts.verifiedFixed}</div></div>
</section>

${attHtml}
${customHtml}

<section class="card">
  <h2>Correlated Findings (${findings.length})</h2>
  <table>
    <thead><tr><th>ID</th><th>Severity</th><th>CVSS</th><th>Verification</th><th>Status</th><th>Finding</th><th>Location</th><th>CWE</th><th>Tools</th></tr></thead>
    <tbody>
      ${rowsHtml || '<tr><td colspan="9" class="sub">No findings recorded.</td></tr>'}
    </tbody>
  </table>
</section>

<section class="card">
  <h2>Coverage &amp; Disclosures</h2>
  <p><strong>Scanners Run:</strong> <code>${escapeHtml(scannersRun.join(', ') || 'none')}</code></p>
  <p><strong>Not Checked:</strong> ${escapeHtml(notChecked.join('; ') || 'None')}</p>
</section>
</body>
</html>
`;
}

// Deterministic, zero-dependency PDF 1.4 emitter (valid cross-reference table + Helvetica text pages).
function pdfEscapeText(str) {
  return sanitizeText(str, 110)
    .replace(/[^\x20-\x7e]/g, '?')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function emitSecurityReportPdfBuffer({
  findings = [],
  gitStamp = {},
  scannersRun = [],
  notChecked = [],
  dastAttestation = null,
  customConfigs = null,
  persona = 'pete',
}) {
  const { counts, posture } = summarizeCounts(findings);
  const personaLabel = persona === 'petra' ? 'Paranoid Petra' : 'Paranoid Pete';

  const textLines = [
    'TINFOIL FORMAL SECURITY AUDIT REPORT',
    `Auditor: ${personaLabel} | Posture: ${posture.toUpperCase()}`,
    `Audit Commit: ${gitStamp.gitCommit || '0'.repeat(40)} | Dirty: ${gitStamp.gitDirty ? 'yes' : 'no'}`,
    `Audit Tree:   ${gitStamp.gitTree || '0'.repeat(40)}`,
    `Summary: Critical=${counts.critical} High=${counts.high} Medium=${counts.medium} Low=${counts.low} DAST-Confirmed=${counts.dastVerified} Static-Only=${counts.staticOnly} Fixed=${counts.verifiedFixed}`,
    `Scanners Run: ${scannersRun.join(', ') || 'none'}`,
    `DAST Attestation: ${dastAttestation ? `${dastAttestation.ticketRef || 'n/a'} (${dastAttestation.mode || 'unknown'}, sha256:${String(dastAttestation.attestationSha256 || '').slice(0, 16)}...)` : 'Loopback-only / none'}`,
    '----------------------------------------------------------------------------------------------------',
  ];

  if (findings.length === 0) {
    textLines.push('No findings recorded.');
  } else {
    const MAX_PDF_FINDINGS = 42;
    for (const f of findings.slice(0, MAX_PDF_FINDINGS)) {
      const loc = f.location || {};
      const sev = String(f.severity || 'info').toUpperCase();
      const where = redactEvidence(loc.file ? `${loc.file}:${loc.line || 0}` : (loc.route || 'n/a')).text;
      const titleClean = redactEvidence(f.title || 'Security finding').text;
      textLines.push(
        `${f.id || 'TF-000'} [${sev} ${(f.cvss && f.cvss.score) ?? 0}] [${f.verification || 'static-only'}] [${f.status || 'open'}] ${titleClean} (${where})`
      );
    }
    if (findings.length > MAX_PDF_FINDINGS) {
      textLines.push(`... plus ${findings.length - MAX_PDF_FINDINGS} additional finding(s); see findings.json / findings.sarif`);
    }
  }
  textLines.push('----------------------------------------------------------------------------------------------------');
  const customList = (customConfigs && Array.isArray(customConfigs.configs)) ? customConfigs.configs : [];
  if (customList.length > 0) {
    textLines.push(`Custom Scan Configs & Modules (${customList.length} copies in ${customConfigs.outDir || 'security-audit/custom-configs'}):`);
    for (const c of customList.slice(0, 12)) {
      textLines.push(`  - [${c.toolId}/${c.kind}] ${c.relPath} (sha256:${String(c.sha256 || '').slice(0, 10)})`);
    }
    if (customList.length > 12) {
      textLines.push(`  ... plus ${customList.length - 12} more; see ${customConfigs.readmeRel || 'security-audit/custom-configs/README.md'}`);
    }
    textLines.push('----------------------------------------------------------------------------------------------------');
  }
  textLines.push(`Not Checked: ${notChecked.join('; ') || 'None'}`);
  textLines.push('Renderer: Built-in deterministic PDF 1.4 writer (no external headless browser required)');

  const streamOps = ['BT', '/F1 9 Tf', '40 752 Td', '13 TL'];
  textLines.forEach((line, idx) => {
    const escaped = pdfEscapeText(line);
    streamOps.push(idx === 0 ? `(${escaped}) Tj` : `T* (${escaped}) Tj`);
  });
  streamOps.push('ET');
  const streamContent = streamOps.join('\n') + '\n';

  const objects = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n',
    '4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n',
    `5 0 obj\n<< /Length ${Buffer.byteLength(streamContent, 'utf8')} >>\nstream\n${streamContent}endstream\nendobj\n`,
  ];

  let pdf = '%PDF-1.4\n';
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(pdf, 'utf8'));
    pdf += obj;
  }
  const xrefPos = Buffer.byteLength(pdf, 'utf8');
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += '0000000000 65535 f \n';
  for (let i = 1; i < offsets.length; i += 1) {
    pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;

  return Buffer.from(pdf, 'utf8');
}

module.exports = {
  loadSealSvgSafe,
  loadPersonaSealSvg,
  severityColor,
  emitSecurityReportHtml,
  emitSecurityReportPdfBuffer,
};
