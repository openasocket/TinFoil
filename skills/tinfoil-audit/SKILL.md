---
name: tinfoil-audit
description: "Run full SAST/SCA/DAST correlation audit, emit SARIF/STRIDE/HTML/PDF/handoff, and update .tinfoil.json."
argument-hint: "[--out security-audit] [--target http://127.0.0.1:3000]"
disable-model-invocation: true
---

# TinFoil Full Security Audit (`/tinfoil-audit`)

Run an end-to-end formal AppSec audit with zero source-code mutations.

## Procedure

1. **Read Crew Peer Context & Map Attack Surface (Read-Only):** Inspect `.neckbeard.json` (trust boundaries, `[ext]->[int]` bridges, `architecture.flows`, `load`), `.ai-audit/annotations.jsonl` (PRISM `risk_score >= 0.60`), and `.edgelord.json` (open breaches), and run `node engine/cli.js graph --repo . --out security-audit` to build the entry-to-sink invocation graph (`attack-surface.json` + `attack-graph.mmd`, fusing `rustygraphify-out/graph.json` when present and auto-filling gaps via fallback scan).
2. **Inventory Available Scanners:** Run `node engine/cli.js tools` to detect installed SAST/SCA/secret/IaC/DAST scanners on `PATH`. Never auto-install missing tools; record missing scanners under `Not checked:`.
3. **Execute Static & Scoped Dynamic Checks:**
   - Run available static scanners (`semgrep`, `trivy`, `gitleaks`, `osv-scanner`, `checkov`, `bandit`, `gosec`) via `engine/runner.js` (`shell: false`) saving raw dumps to git-ignored `.security-audit/raw/`.
   - If a DAST target URL is requested, run `node engine/cli.js dast-check --target <url>` first. Loopback (`127.0.0.1`/`localhost`/`::1`) runs against isolated worktree env (`CREW_PORT_BASE`, `CREW_DB_PATH`, `CREW_TMP_DIR`). Remote origins require valid `.security-audit/dast-scope.local.json` + explicit human confirmation (`dast-attest`) — halt with exit code `2` if missing or mismatched.
4. **Ingest, Correlate & Emit:** Run `node engine/cli.js ingest --in <file> ... --out security-audit --rainmaker` to normalize findings, enrich bridges, deduplicate by SHA-256 fingerprint, emit `findings.sarif`, `findings.json`, `findings.csv`, `threat-model.md`, `security-report.html`, `security-report.pdf`, `remediation-handoff.md`, and strictly censored `.tinfoil.json`.
5. **Emit Wire Summary (`protocol.rs` dynamic envelope format — space-separated `key=value` inside brackets, required `id=`, no trailing text after `]`):**
   ```text
   [TINFOIL-AUDIT id=<wire-id> posture=<pass|warn|fail> critical=<N> high=<N> dast_confirmed=<N> static_only=<N>]
   DAST scope: <loopback-only | remote-attested | not-run>
   Not checked: <missing tools or skipped layers>
   Handoff: security-audit/remediation-handoff.md -> /neckbeard-rerun -> /tinfoil-reverify
   ```
