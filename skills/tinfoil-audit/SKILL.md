---
name: tinfoil-audit
description: "Run full SAST/SCA/DAST correlation audit, emit SARIF/STRIDE/HTML/PDF/handoff, and update .tinfoil.json."
argument-hint: "[--out security-audit] [--target http://127.0.0.1:3000]"
disable-model-invocation: true
---

# TinFoil Full Security Audit (`/tinfoil-audit`)

Run an end-to-end formal AppSec audit with zero source-code mutations.

## Procedure

1. **Read Crew Peer Context & Map Attack Surface (Read-Only):** Inspect `.neckbeard.json` (trust boundaries, `[ext]->[int]` bridges, `architecture.flows`, `load`), `.ai-audit/annotations.jsonl` (PRISM `risk_score >= 0.60`), and `.edgelord.json` (open breaches), and run `tinfoil graph --repo . --out security-audit` to build the entry-to-sink invocation graph (`attack-surface.json` + `attack-graph.mmd`, fusing `.crew/graph.json` from `crew-graph` — or read-only legacy `.propellerhead-graph/graph.json` / `rustygraphify-out/graph.json` — and auto-filling gaps via fallback scan; defer graph refreshes to `crew-flashmob graph refresh` when `crew-flashmob` owns `$CREW_CONFIG_DIR/graph-owner.json`).
2. **Inventory Available Scanners & Synthesize Custom Configs:** Run `tinfoil tools --repo .` to detect installed SAST/SCA/secret/IaC/DAST scanners on `PATH` and evaluate which tools apply to this codebase (`smartSelectionDefault: true`). Never auto-install missing tools; record missing and non-applicable scanners under `Not checked:`. Optionally run `tinfoil tune --repo . --out security-audit` (or pass `--tune` to `tinfoil scan`) to synthesize source-aware custom scanner configs, defensive rule modules, route wordlists, and Nuclei check templates under `security-audit/custom-configs/` — copies are highlighted in all emitted reports.
3. **Execute Static & Scoped Dynamic Checks:**
   - Run `node engine/cli.js datasets status --enclave --json` to inspect local offline exploit-intel datasets and pinned rule mirrors before scanning (missing datasets are disclosed under `Not checked:`).
   - Run applicable static scanners automatically via `tinfoil scan --scanner static --tune --out security-audit --ingest` (smart applicability filtering is on by default — skips irrelevant tools like `bandit` on non-Python repos, `gosec` on non-Go repos, `hadolint` without a Dockerfile, `codeql` without `--codeql-db`; pass `--all-scanners` to override). Raw dumps are saved to git-ignored `.security-audit/raw/` at `0o600` (`shell: false`).
   - If a DAST target URL is requested, run `tinfoil dast-check --target <url>` first. Loopback (`127.0.0.1`/`localhost`/`::1`) runs against isolated worktree env (`CREW_PORT_BASE`, `CREW_DB_PATH`, `CREW_TMP_DIR`). Remote origins require human-authored `.security-audit/dast-scope.local.json` + human-executed `tinfoil dast-attest --human-confirmed` — halt with exit code `2` if missing or mismatched.
4. **Ingest, Correlate, Diff & Emit:**
   - Run `tinfoil ingest --in <file> ... --out security-audit --rainmaker` (or `--ingest` on `tinfoil scan`) to normalize findings, enrich bridges, rank findings with `EPSS × KEV × Attack-Graph Reachability` (combining SAST attack-graph paths and SBOM import reachability), deduplicate by SHA-256 fingerprint, and emit `findings.sarif`, `findings.json`, `findings.csv`, `attack-surface.json` and `attack-graph.mmd` (emitted unless `--no-graph`), `threat-model.md`, `security-report.html`, `security-report.pdf`, `remediation-handoff.md`, `audit-manifest.json`, strictly censored `.tinfoil.json`, and `.rainmaker-inbox.jsonl` (when `--rainmaker` is passed).
   - Pass `--local-reports` to isolate bulky report deliverables under git-ignored `.local/security-audit/` while keeping Tier 1 `.tinfoil.json` in the repo root.
   - Gate regressions against a prior snapshot via `node engine/cli.js diff --base <prior-findings.json|sarif> --head <new-findings.json|sarif> --fail-on kev --json` (also supports `--fail-on critical|high|medium`; exits `3` on regression).
5. **Emit Wire Summary (`protocol.rs` dynamic envelope format — space-separated `key=value` inside brackets, required `id=`, no trailing text after `]`):**
   ```text
   [TINFOIL-AUDIT id=<wire-id> posture=<pass|warn|fail> critical=<N> high=<N> dast_confirmed=<N> static_only=<N>]
   DAST scope: <loopback-only | remote-attested | not-run>
   Not checked: <missing tools or skipped layers>
   Handoff: security-audit/remediation-handoff.md -> /neckbeard-rerun -> /tinfoil-reverify
   ```
