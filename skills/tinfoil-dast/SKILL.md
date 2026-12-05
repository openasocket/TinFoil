---
name: tinfoil-dast
description: "Run scoped loopback or attested remote DAST verification with fail-closed SHA-256 attestation enforcement."
argument-hint: "--target <url> [--scope .security-audit/dast-scope.local.json]"
disable-model-invocation: true
---

# TinFoil Scoped DAST Execution (`/tinfoil-dast`)

Execute active dynamic security checks strictly under Gate 1 (**Scoped & Attested**).

## Procedure

1. **Enforce Gate 1 First:** Run `tinfoil dast-check --target <url>` (fallback: `node <tinfoil-dir>/engine/cli.js dast-check --target <url>`).
   - **Loopback (`127.0.0.1`, `localhost`, `::1`):** Permitted against an isolated ephemeral runtime (`CREW_PORT_BASE`, `CREW_DB_PATH`, `CREW_TMP_DIR`). Never point DAST at a shared developer database.
   - **Non-loopback (staging/QA/preview):** Requires human-authored `.security-audit/dast-scope.local.json` AND a valid, unexpired `security-audit/dast-authorization-attestation.json`.
   - If `dast-check` exits `2`, display the `[TINFOIL REMOTE DAST APPROVAL REQUIRED]` prompt verbatim and **STOP**. Instruct the **human** to run `tinfoil dast-attest --human-confirmed` directly in their own terminal (the model must never run `dast-attest` or write scope/attestation files), then re-run `tinfoil dast-check --target <url>`.
2. **Prioritize Attackable Routes & Run Safe Scanners:** Read `security-audit/attack-surface.json` (`dastTargets[]` — run `tinfoil graph --repo . --out security-audit` first if absent) to probe the highest-risk unguarded reachable routes first. Invoke installed DAST scanners (`zap`, `nuclei`, `schemathesis`, `ffuf`, `dalfox`, `sqlmap`, `nikto`, `wapiti`) exclusively through `tinfoil scan --scanner <id> --target <url> --ingest` (`engine/runner.js`, enforcing `dast-gate.js` pre-flight scope/`excludedPaths` checks plus scanner-supported rate-limit, excluded-path (`wapiti`, `schemathesis`), and no-redirect (`nuclei`, `nikto`, `sqlmap`, `dalfox`) flags).
3. **Store Raw Evidence Safely:** Raw HTTP traces and scanner outputs are saved strictly under git-ignored `.security-audit/raw/` (`0o600`), then ingested and correlated (`--ingest` or `tinfoil ingest`) so deliverables contain redacted evidence only.
4. **Never Copy Target URLs into `.tinfoil.json`:** Keep target origins strictly in `security-audit/dast-authorization-attestation.*` and `.security-audit/dast-scope.local.json`.
