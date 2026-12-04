---
name: tinfoil-report
description: "Emit deterministic SARIF 2.1.0, CWE/CVSS JSON/CSV, STRIDE threat model, HTML/PDF reports, and handoff."
argument-hint: "[--out security-audit] [--persona pete|petra]"
disable-model-invocation: true
---

# TinFoil Formal Artifact & Report Generation (`/tinfoil-report`)

Generate the complete, auditable security deliverable package from correlated canonical findings.

## Procedure

1. **Generate Complete Suite:** Run `node engine/cli.js report --in <scan-or-sarif> --out security-audit --persona <pete|petra>` to emit:
   - `security-audit/findings.sarif` (SARIF 2.1.0 with git stamp & DAST attestation reference)
   - `security-audit/findings.json` (Canonical Finding Schema register)
   - `security-audit/findings.csv` (Formula-injection-hardened spreadsheet register)
   - `security-audit/threat-model.md` (STRIDE matrix + Mermaid DFD seeded from `.neckbeard.json`)
   - `security-audit/security-report.html` & `security-audit/security-report.pdf` (Dark-only executive/technical report with embedded `assets/seal.svg`)
   - `security-audit/remediation-handoff.md` (NeckBeard `/neckbeard-rerun`-compatible handoff)
   - `.tinfoil.json` (Strictly censored Tier 1 Crew index)
2. **Verify Compliance Posture:** Confirm zero secrets/URLs/IPs/local paths leaked into `.tinfoil.json`, and include explicit `Not checked:` disclosures for any unavailable scanner or unverified static-only class.
3. **Coordinate with RedLine:** Point `RedLine` to `security-audit/findings.sarif`, `security-audit/dast-authorization-attestation.md`, `security-audit/threat-model.md`, and `security-audit/security-report.pdf` for SOC 2 / HIPAA / CMMC / ISO 27001 evidence.
