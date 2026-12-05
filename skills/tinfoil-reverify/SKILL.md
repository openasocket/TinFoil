---
name: tinfoil-reverify
description: "Re-run targeted SAST/DAST/test reproducers post-fix and mark resolved findings verified-fixed."
argument-hint: "[--in <targeted-scan-or-junit>] [--touched src/routes/orders.js]"
disable-model-invocation: true
---

# TinFoil Targeted Post-Fix Re-Verification (`/tinfoil-reverify`)

Close the remediation loop after engineering applies minimal root fixes and verifies static coverage with `/neckbeard-rerun`.

## Procedure

1. **Load Prior Baseline:** Read `security-audit/findings.json` (and optional `/neckbeard-rerun` receipt) to identify only the open findings and affected files/routes.
2. **Run Targeted Checks Only:** Re-run only the affected SAST rules, dynamic exploit reproducer tests (Playwright/pytest/Jest/Go JUnit/JSON), or scoped loopback/attested DAST checks — avoid wasteful full-suite re-scans when untouched surfaces did not change.
3. **Transition Status Deterministically:** Run `tinfoil reverify --in <fresh-report> --touched <file1,file2> --out security-audit`.
   - Prior open findings whose targeted reproducer passes or whose clean targeted rescan no longer flags the fingerprint transition to `verified-fixed` (requires real executed scan/test evidence — skipped-only tests or empty-runs SARIF never close findings).
   - Newly introduced vulnerabilities are appended as open regressions.
   - To record a human-approved, time-bounded risk acceptance, run `tinfoil waive --id <TF-XXX> --reason "<censored-reason>" --expires <ISO-8601-UTC> --out security-audit`.
4. **Update Deliverables & `.tinfoil.json`:** Re-emit clean `findings.sarif`, `findings.json`, `findings.csv`, `threat-model.md`, `attack-surface.json` and `attack-graph.mmd` (unless `--no-graph`), `security-report.html`/`.pdf`, `remediation-handoff.md`, and strictly censored `.tinfoil.json` so NeckBeard and Crew peers immediately reflect the reduced risk posture.
