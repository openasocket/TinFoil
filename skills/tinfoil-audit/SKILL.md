---
name: tinfoil-audit
description: "Run full SAST/SCA/DAST correlation audit, emit SARIF/STRIDE/HTML/PDF/handoff, and update .tinfoil.json."
argument-hint: "[--out security-audit] [--target http://127.0.0.1:3000]"
disable-model-invocation: true
---

# TinFoil Full Security Audit (`/tinfoil-audit`)

Run an end-to-end formal AppSec audit with zero source-code mutations.

## Procedure

1. **Read Crew Peer Context & Map Attack Surface (Read-Only):** Inspect `.neckbeard.json` (trust boundaries, `[ext]->[int]` bridges, `architecture.flows`, `load`), `.ai-audit/annotations.jsonl` (PRISM `risk_score >= 0.60`), and `.edgelord.json` (open breaches), and run `tinfoil graph --repo . --out security-audit` to build the entry-to-sink invocation graph (`attack-surface.json` + `attack-graph.mmd`, fusing `rustygraphify-out/graph.json` when present and auto-filling gaps via fallback scan).
2. **Inventory Available Scanners:** Run `tinfoil tools` to detect installed SAST/SCA/secret/IaC/DAST scanners on `PATH`. Never auto-install missing tools; record missing scanners under `Not checked:`.
3. **Execute Static & Scoped Dynamic Checks:**
   - Run available static scanners (`semgrep`, `codeql` [requires `--codeql-db`], `bandit`, `gosec`, `trivy`, `grype`, `syft`, `osv-scanner`, `gitleaks`, `trufflehog`, `checkov`, `hadolint`) via `tinfoil scan --scanner static --out security-audit --ingest` (`shell: false`, saving raw dumps to git-ignored `.security-audit/raw/` at `0o600`).
   - If a DAST target URL is requested, run `tinfoil dast-check --target <url>` first. Loopback (`127.0.0.1`/`localhost`/`::1`) runs against isolated worktree env (`CREW_PORT_BASE`, `CREW_DB_PATH`, `CREW_TMP_DIR`). Remote origins require human-authored `.security-audit/dast-scope.local.json` + human-executed `tinfoil dast-attest --human-confirmed` — halt with exit code `2` if missing or mismatched.
4. **Ingest, Correlate & Emit:** Run `tinfoil ingest --in <file> ... --out security-audit --rainmaker` (or `--ingest` on `tinfoil scan`) to normalize findings, enrich bridges, deduplicate by SHA-256 fingerprint, emit `findings.sarif`, `findings.json`, `findings.csv`, `attack-surface.json` and `attack-graph.mmd` (emitted unless `--no-graph`), `threat-model.md`, `security-report.html`, `security-report.pdf`, `remediation-handoff.md`, strictly censored `.tinfoil.json`, and `.rainmaker-inbox.jsonl` (when `--rainmaker` is passed).
5. **Emit Wire Summary (`protocol.rs` dynamic envelope format — space-separated `key=value` inside brackets, required `id=`, no trailing text after `]`):**
   ```text
   [TINFOIL-AUDIT id=<wire-id> posture=<pass|warn|fail> critical=<N> high=<N> dast_confirmed=<N> static_only=<N>]
   DAST scope: <loopback-only | remote-attested | not-run>
   Not checked: <missing tools or skipped layers>
   Handoff: security-audit/remediation-handoff.md -> /neckbeard-rerun -> /tinfoil-reverify
   ```
