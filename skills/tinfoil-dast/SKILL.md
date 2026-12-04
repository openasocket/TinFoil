---
name: tinfoil-dast
description: "Run scoped loopback or attested remote DAST verification with fail-closed SHA-256 attestation enforcement."
argument-hint: "--target <url> [--scope .security-audit/dast-scope.local.json]"
disable-model-invocation: true
---

# TinFoil Scoped DAST Execution (`/tinfoil-dast`)

Execute active dynamic security checks strictly under Gate 1 (**Scoped & Attested**).

## Procedure

1. **Enforce Gate 1 First:** Run `node engine/cli.js dast-check --target <url>`.
   - **Loopback (`127.0.0.1`, `localhost`, `::1`):** Permitted against an isolated ephemeral runtime (`CREW_PORT_BASE`, `CREW_DB_PATH`, `CREW_TMP_DIR`). Never point DAST at a shared developer database.
   - **Non-loopback (staging/QA/preview):** Requires `.security-audit/dast-scope.local.json` AND a valid, unexpired `security-audit/dast-authorization-attestation.json`.
   - If `dast-check` exits `2`, display the `[TINFOIL REMOTE DAST APPROVAL REQUIRED]` prompt verbatim and **STOP**. Only after explicit human confirmation in chat may you run `node engine/cli.js dast-attest --human-confirmed`.
2. **Prioritize Attackable Routes & Run Safe Scanners:** Read `security-audit/attack-surface.json` (`dastTargets[]` — run `node engine/cli.js graph` first if absent) to probe the highest-risk unguarded reachable routes first. Invoke installed DAST scanners (`zap`, `nuclei`, `schemathesis`, `ffuf`, `dalfox`, `sqlmap`, `nikto`, `wapiti`) exclusively through `engine/runner.js` with `maxRps`, `excludedPaths`, and no-out-of-scope-redirect flags.
3. **Store Raw Evidence Safely:** Save raw HTTP traces and scanner outputs strictly under git-ignored `.security-audit/raw/` (`0o600`), then ingest and correlate with `node engine/cli.js ingest` so deliverables contain redacted evidence only.
4. **Never Copy Target URLs into `.tinfoil.json`:** Keep target origins strictly in `security-audit/dast-authorization-attestation.*` and `.security-audit/dast-scope.local.json`.
