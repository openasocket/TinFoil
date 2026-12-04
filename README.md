<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo.png">
    <img src="assets/logo.png" width="220" alt="TinFoil — Paranoid Pete (Pete ↔ Petra), formal AppSec and SAST/DAST verification auditor">
  </picture>
</p>

<h1 align="center">TinFoil — Paranoid Pete (<code>Pete</code> ↔ <code>Petra</code>)</h1>

<p align="center">
  <em>He adjusts his foil-lined cap, refuses to touch staging without a signed RoE attestation, correlates Semgrep with a live ZAP intercept, and hands engineering a single verified SARIF file with zero noise.</em>
</p>

<p align="center">
  <a href="CREW_PROTOCOL.md"><img src="assets/badge.svg" width="456" height="28" alt="TinFoil Verified · Scoped &amp; Attested · SARIF 2.1.0 + DAST"></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/gates-Scoped%20%26%20Attested%20%C2%B7%20Verified%20Not%20Noisy%20%C2%B7%20Auditable%20Artifacts-111714?style=flat-square&labelColor=0b0e0c&color=22d3ee" alt="TinFoil 3 Gates">
  <img src="https://img.shields.io/badge/squad-DomainCraft%20%C2%B7%20Crew%20Universe-111714?style=flat-square&labelColor=0b0e0c&color=22c55e" alt="DomainCraft Crew Universe">
  <img src="https://img.shields.io/badge/fence-Read--Only%20Source%20%26%20Fail--Closed%20DAST%20Lock-111714?style=flat-square&labelColor=0b0e0c&color=ef4444" alt="Read-Only Source and DAST Lock">
  <img src="https://img.shields.io/badge/store-.tinfoil.json%20%2B%203--Tier%20Memory-111714?style=flat-square&labelColor=0b0e0c&color=38bdf8" alt=".tinfoil.json + 3-Tier Memory">
  <img src="https://img.shields.io/badge/harnesses-9%20AI%20Coding%20Agents-111714?style=flat-square&labelColor=0b0e0c&color=f59e0b" alt="9 AI Coding Agent Harnesses">
  <a href="LICENSE"><img src="https://img.shields.io/badge/version-v0.1.0%20%C2%B7%20AGPL--3.0-111714?style=flat-square&labelColor=0b0e0c&color=22c55e" alt="v0.1.0 AGPL-3.0-only"></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dual-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-dual.png">
    <img src="assets/hero-dual-dark.png" width="880" alt="TinFoil Switchable Personas: Paranoid Pete and Paranoid Petra">
  </picture>
</p>

<p align="center">
  <strong>Trust nothing. Scope everything. Ship the SARIF.</strong><br>
  <sub>Formal AppSec, SAST/SCA/DAST Verification &amp; Security Artifact Auditor (<code>kind: "domaincraft"</code>, <code>squad: "domaincraft"</code>, <code>pipelinePriority: 200</code>) in the <a href="CREW_PROTOCOL.md">Crew Universe</a>.</sub>
</p>

| Default Persona: **Paranoid Pete** (`/tinfoil pete`) | Companion Persona: **Paranoid Petra** (`/tinfoil petra`) |
| :---: | :---: |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/pete-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/pete.png"><img src="assets/pete.png" width="200" alt="Paranoid Pete — TinFoil"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="assets/petra-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/petra.png"><img src="assets/petra.png" width="200" alt="Paranoid Petra — TinFoil"></picture> |
| Default alter-ego (`"persona": "pete"`) · Round forensic frames, faceted foil watch cap, jeweler's loupe on the trench lapel. | Switchable alter-ego (`"persona": "petra"`) · Hexagonal forensic frames, faceted foil watch cap, cool deadpan verification gaze. |

> [!IMPORTANT]
> **Strictly Read-Only on Source Code · Fail-Closed Remote DAST Gate.**
> **TinFoil** never edits application source code, `.ai-audit/**`, `.crew.json`, or sibling Crew stores (`hooks/guard.js` enforces this at `PreToolUse`). Active DAST defaults strictly to loopback (`127.0.0.1` / `localhost` / `::1`); any remote target is hard-blocked unless both a git-ignored `.security-audit/dast-scope.local.json` **and** a cryptographically verified, unexpired `dast-authorization-attestation.json` created after explicit interactive human confirmation exist (`engine/dast-gate.js`).

---

## Who Is Paranoid Pete (`Pete ↔ Petra`)?

**TinFoil** puts **Paranoid Pete** (**Pete** ↔ **Petra**) inside your AI coding agent across all 9 major harnesses as the Crew Universe's formal **AppSec, SAST/DAST Verification & Assurance Artifact** specialist.

Crew intentionally separates **engineering-only security auditing** from **formal AppSec & assurance artifact generation** so teams can choose the exact perspective they need without compromising either:

| Perspective | Persona | Best For | Primary Output |
|---|---|---|---|
| **Engineering-Only** | **NeckBeard** (`Ashy Larry` / `Ashy Lari`) | Fast, zero-dep code review, `/neckbeard-audit [security] [lite\|complete]`, minimal root fixes, `/neckbeard-rerun` receipts | Plain-English `Must fix / Should fix`, minimal patches, hostile unit tests, `.neckbeard.json` |
| **Formal Security / AppSec** | **TinFoil** (`Paranoid Pete` / `Paranoid Petra`) | SAST/SCA/DAST tool execution, universal webapp scanner ingestion, dynamic exploit verification, formal compliance/CI artifacts | `SARIF 2.1.0`, `CWE/CVSS` JSON/CSV, STRIDE threat models, HTML/PDF reports, DAST Authorization Attestations, `.tinfoil.json` |

When both are installed, they cooperate cleanly over Crew's **Single-Owner Write / Multi-Peer Read-Only** mesh with zero duplicated discovery and zero write races:
- **Visual Theme Posture:** `dark-only` obsidian terminal reports (`#0b0e0c` / `#111714`) with adaptive Crew Universe monochrome comic-ink portraits for both **Pete** and **Petra**.
- **Single-Owner Store:** `.tinfoil.json` (Tier 1, strictly censored under `RT-GATE-01`, Git-shareable by default) paired with git-ignored `.security-audit/raw/` (`0o600` Tier 2 raw traces & local scope allow-lists).
- **Canonical Wire Envelopes:** `[TINFOIL-AUDIT id=<wire-id> posture=<pass|warn|fail> critical=<N> high=<N> dast_confirmed=<N> static_only=<N>]`, `[CREW-PUSHBACK]`, and `[CREW-SYNC]` (plus `<4096B` LF-only `InboxItem` escalations to `.rainmaker-inbox.jsonl`).

The full core ruleset lives in [`AGENTS.md`](AGENTS.md) (`<= 110` lines) and is mirrored byte-for-byte in [`skills/tinfoil/SKILL.md`](skills/tinfoil/SKILL.md).

---

## How TinFoil Works

### 4 Pre-Audit Framing Questions

Before running any scanner or emitting an audit report, **Paranoid Pete / Petra** reads `.neckbeard.json` (`boundaries`, `[ext]->[int]` bridges, `architecture.flows`, `load`), `.ai-audit/annotations.jsonl` (VIBES PRISM risk scores), and `.edgelord.json` (open breaches), then establishes:

1. **What Is the Authorized Target Scope?** Are we running static/SCA checks only, loopback DAST (`127.0.0.1` / `localhost` / `::1`) against an isolated ephemeral worktree (`CREW_PORT_BASE`, `CREW_DB_PATH`, `CREW_TMP_DIR`), or an explicitly attested remote origin (`dast-scope.local.json` + SHA-256 `dast-authorization-attestation.json`)?
2. **Which Scanners Are Actually Installed?** Auto-detect binaries on `PATH` (`node engine/cli.js tools`) without ever silently installing tools; disclose every missing scanner explicitly under `Not checked:`.
3. **Where Do External Entry Points Cross Privileged Sinks?** Prioritize `.neckbeard.json` `[ext]->[int]` bridge files and VIBES PRISM hotspots (`risk_score >= 0.60`) so high-impact exploit paths get dynamically verified first.
4. **What Evidence Proves This Finding Is Real?** Correlate across tools by SHA-256 fingerprint and clearly separate `dast-confirmed`, `test-confirmed`, and `sast-confirmed` findings from unverified `static-only` hits.

### Universal Scanner Ingestion & Closed-Loop Pipeline

<p align="center">
  <img src="assets/pipeline.png" width="880" alt="TinFoil Pipeline: NeckBeard (.neckbeard.json) to TinFoil (SAST/DAST/SARIF) to Remediation Handoff (.tinfoil.json) to /neckbeard-rerun and /tinfoil-reverify">
</p>

1. **Layer 1 — Hardened SARIF 2.1.0 Core (`engine/ingest/sarif.js`):** Ingests Semgrep, CodeQL, Trivy, Grype, OSV-Scanner, Gitleaks, Bandit, gosec, Checkov, Hadolint, KICS, Nuclei SARIF, and OWASP ZAP SARIF.
2. **Layer 2 — 10 Thin Non-SARIF Adapters (`engine/ingest/adapters/`):** OWASP ZAP JSON/XML, Burp Suite XML (base64 traces isolated to `.security-audit/raw/`), Nuclei JSONL, Schemathesis JSON/JUnit, `ffuf` JSON, Dalfox JSON, `sqlmap` JSON/logs, Nikto & Wapiti JSON, CycloneDX & SPDX SBOMs, and Playwright/pytest/Jest/Vitest/Go JUnit/JSON test receipts.
3. **Adversarial Input Hardening:** Rejects XML `<!DOCTYPE`/`<!ENTITY` (XXE), `> 32 MB` scanner dumps, and `> 32`-level JSON nesting; strips ASCII control chars and Unicode bidi overrides; redacts `Authorization`, `Cookie`, JWTs, and API keys before emitting deliverables.

### The 3 Non-Negotiable Gates

<p align="center">
  <img src="assets/gates.png" width="880" alt="TinFoil 3 Non-Negotiable Gates: Scoped & Attested, Verified Not Noisy, Auditable Artifacts">
</p>

| Gate | Requirement | Fail-Closed Enforcement |
| :--- | :--- | :--- |
| **`Scoped & Attested`** | Loopback-only active DAST by default; remote origins require git-ignored `.security-audit/dast-scope.local.json` + interactive human approval writing a SHA-256-verified, `<= 7d` `dast-authorization-attestation.json` / `.md`. | Blocks SSRF/metadata IPs (`169.254.169.254`, `metadata.google.internal`, RFC1918), wildcards, DNS rebinding, symlinks, and tampered hashes (`exit 2`). |
| **`Verified, Not Noisy`** | Never dumps raw scanner logs into reports; normalizes into the Canonical Finding Schema, enriches from `.neckbeard.json` / `.ai-audit/` / `.edgelord.json`, deduplicates by SHA-256 fingerprint, and separates confirmed vs. `static-only`. | Reopens expired waivers automatically; rejects XXE, `> 32 MB` dumps, and raw secret leaks. |
| **`Auditable Artifacts`** | Deterministically emits git-stamped (`auditCommit`, `auditTree`, `auditDirty`) `findings.sarif`, `findings.json`, `findings.csv` (formula-injection hardened), `threat-model.md`, `security-report.html`/`.pdf`, `remediation-handoff.md`, and `.tinfoil.json`. | Always emits explicit `Not checked:` tool/coverage gaps; hands fixes cleanly to NeckBeard `/neckbeard-rerun` → `/tinfoil-reverify`. |

> [!TIP]
> **Closed-Loop Remediation with NeckBeard:** TinFoil's `security-audit/remediation-handoff.md` matches NeckBeard's exact `Audit commit`/`Audit tree`/`## Must fix` stamp format, and `.tinfoil.json` feeds directly into `NeckBeard/hooks/surface.js` (`TinFoil(Pete): 1 critical (1 DAST-verified)`) and `NeckBeard/hooks/audit-plan.js` (`+110`/`+15` risk priority boost). After engineering fixes the code and runs `/neckbeard-rerun`, run `/tinfoil-reverify` to transition resolved findings to `verified-fixed`.

---

## Skills & Native Subagent

| Skill / Subagent | Purpose |
| :--- | :--- |
| `/tinfoil` | Core 3 Gates, read-only fence, level slider (`lite \| full \| paranoid \| off`), alter-ego toggle (`pete \| petra`), and status inspector ([`skills/tinfoil/SKILL.md`](skills/tinfoil/SKILL.md)). |
| `/tinfoil-audit` | Full SAST/SCA/DAST correlation audit, attack-surface graph fusion, deterministic artifact suite emission, and `[TINFOIL-AUDIT id=...]` wire summary ([`skills/tinfoil-audit/SKILL.md`](skills/tinfoil-audit/SKILL.md)). |
| `/tinfoil-surface` | Builds the multi-source code-flow & attack-surface execution graph (`attack-surface.json` + `attack-graph.mmd`) fusing `rustygraphify-out/graph.json`, `.neckbeard.json`, VIBES PRISM, and a zero-dep multi-language fallback analyzer ([`skills/tinfoil-surface/SKILL.md`](skills/tinfoil-surface/SKILL.md)). |
| `/tinfoil-dast` | Scoped loopback or attested remote DAST execution enforcing `engine/dast-gate.js` and `engine/runner.js` (`shell: false`) ([`skills/tinfoil-dast/SKILL.md`](skills/tinfoil-dast/SKILL.md)). |
| `/tinfoil-ingest` | Universal hardened ingestion of SARIF 2.1.0 and all 10 non-SARIF webapp/SBOM/test adapters ([`skills/tinfoil-ingest/SKILL.md`](skills/tinfoil-ingest/SKILL.md)). |
| `/tinfoil-reverify` | Targeted post-fix re-run of affected SAST rules / dynamic exploit reproducers to transition findings to `verified-fixed` ([`skills/tinfoil-reverify/SKILL.md`](skills/tinfoil-reverify/SKILL.md)). |
| `/tinfoil-report` | Generates `findings.sarif`, `findings.json`, `findings.csv`, `threat-model.md`, `security-report.html`/`.pdf`, `remediation-handoff.md`, and `.tinfoil.json` ([`skills/tinfoil-report/SKILL.md`](skills/tinfoil-report/SKILL.md)). |
| `/tinfoil-memory` | Enclave-aware memory inspector (`inspect \| pin \| edit \| forget \| reset`) for `$CREW_CONFIG_DIR/memory/agents/tinfoil` ([`skills/tinfoil-memory/SKILL.md`](skills/tinfoil-memory/SKILL.md)). |
| `@tinfoil-auditor` | Read-only security auditor subagent ([`agents/tinfoil-auditor.md`](agents/tinfoil-auditor.md): `permissionMode: plan`, `maxTurns: 20`, blocks all write/recursion tools). |

---

## Two-Tier Storage (`.tinfoil.json`), Censorship & `$CREW_CONFIG_DIR` Memory

TinFoil enforces a strict two-tier boundary so DAST URLs and live HTTP traces never violate Crew's `RT-GATE-01` store censorship rules:

- **Tier 1 — Committed, Strictly Censored Index (`.tinfoil.json`):** Sole writer `TinFoil`, readable by `NeckBeard`, `EdgeLord`, `RedLine`, and `RainMaker`. Verified by `lib/censor.js` multi-view `RT-GATE-01` censorship (blocks URLs, non-HTTP schemes, IPs, emails, internal hostnames, local/UNC paths, Base64/JSON-escaped leaks, secrets, and static UUIDs).
- **Tier 2 — Git-Ignored Local Evidence (`.security-audit/raw/` & `.security-audit/dast-scope.local.json`):** `0o600` local raw scanner dumps, HTTP request/response transcripts, and remote target allow-lists. Never committed and never copied into `.tinfoil.json` or `$CREW_CONFIG_DIR` memory.

```json
{
  "schemaVersion": 1,
  "shared": true,
  "persona": "pete",
  "auditCommit": "0123456789abcdef0123456789abcdef01234567",
  "auditTree": "fedcba9876543210fedcba9876543210fedcba98",
  "auditDirty": false,
  "posture": "fail",
  "scannersRun": ["semgrep", "zap"],
  "counts": { "critical": 1, "high": 0, "medium": 0, "low": 0, "dastVerified": 1, "sastVerified": 0, "staticOnly": 0, "waived": 0 },
  "artifacts": { "sarif": "security-audit/findings.sarif", "neckbeardHandoff": "security-audit/remediation-handoff.md" },
  "findings": [
    { "id": "TF-001", "cwe": ["CWE-89"], "cvss": 9.1, "severity": "critical", "status": "open", "verification": "dast-confirmed", "file": "src/routes/orders.js", "line": 42, "sink": "sql", "bridge": true, "tools": ["semgrep", "zap"], "artifactRef": "security-audit/findings.sarif" }
  ]
}
```

---

## Hosts (All 9 AI Coding Harnesses)

| Harness | Flag ID | Manifest / Integration Surface |
|---|---|---|
| **Claude Code** | `claude` | `.claude-plugin/{plugin,marketplace}.json` + `hooks/claude-hooks.json` (unified Crew session-state compatible) |
| **OpenAI Codex** | `codex` | `.codex-plugin/plugin.json` + `skills/*/agents/openai.yaml` (`allow_implicit_invocation: false`) |
| **GitHub Copilot CLI** | `copilot` | `.github/plugin/plugin.json` + `.github/copilot-instructions.md` |
| **Cursor IDE / CLI** | `cursor` | `.cursor-plugin/{plugin,marketplace}.json` + `rules/tinfoil.mdc` + `hooks/cursor-hooks.json` + `hooks/cursor-adapter.js` |
| **Grok CLI** | `grok` | `.grok-plugin/marketplace.json` (`"source": "./"`) + root `plugin.json` + `~/.grok/config.toml` |
| **Antigravity CLI** | `antigravity` | Root `plugin.json` + `skills/` + `agents/` (`CREW_ANTIGRAVITY_MODE=skills` 1x quota mode by default) |
| **Gemini CLI** | `gemini` | `gemini-extension.json` + `AGENTS.md` |
| **Pi / Oh My Pi** | `pi` | `pi-extension/index.js` + `~/.pi/agent/extensions/tinfoil` |
| **OpenCode / Kilo Code** | `opencode` | `.opencode/plugins/tinfoil.mjs` + full package sync to `~/.config/opencode/plugins/tinfoil/` |

---

## Quick Start & Installation

```bash
# 1. Dry-run 9-harness detection & Crew §4.5 registry check (zero disk writes)
node scripts/install-all.js --dry-run

# 2. Install across detected harnesses & register TinFoil in the Crew application
node scripts/install-all.js

# Target specific harnesses only (Crew Setup Wizard contract)
node scripts/install-all.js --harness claude,cursor,antigravity

# 3. Use the deterministic CLI engine directly
node engine/cli.js tools
node engine/cli.js graph --repo . --out security-audit
node engine/cli.js dast-check --target http://127.0.0.1:3000
node engine/cli.js ingest --in .security-audit/raw/semgrep.sarif --out security-audit --rainmaker

# 4. Run full unit, hostile-input, RT-GATE-01, and NeckBeard/Crew integration tests
npm test
```

See [`INSTALL.md`](INSTALL.md) for detailed per-harness instructions and `$CREW_CONFIG_DIR/registry/personas/tinfoil.json` registration details.

---

## Design Documentation Index

| Document | Contents |
|---|---|
| [`SPEC.md`](SPEC.md) | Master engineering & security specification, 9-harness repo layout, canonical finding schema, two-tier storage model, and read-only guardrails |
| [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md) | Single-owner store contract, `protocol.rs` wire envelope syntax, `inbox.rs` schema, and Standalone Standby / Ensemble coexistence |
| [`INSTALL.md`](INSTALL.md) | 9-harness installation, selective `--harness` targeting, and Crew §4.5 registry registration |
| [`crew-persona.json`](crew-persona.json) | §4.5 self-describing Crew drop-in persona descriptor |
| [`docs/dast-attestation-contract.md`](docs/dast-attestation-contract.md) | Loopback default, git-ignored `dast-scope.local.json`, interactive approval prompt, and `dast-authorization-attestation.json` / `.md` verification contract |
| [`docs/scanner-adapters.md`](docs/scanner-adapters.md) | Universal SARIF 2.1.0 ingestion, 10 thin webapp/DAST/SBOM/test adapters, cross-tool correlation, and XXE/prompt-injection/exec hardening |
| [`docs/crew-integration.md`](docs/crew-integration.md) | Bidirectional read-only integration contract with `NeckBeard`, `EdgeLord`, `RedLine`, `RainMaker`, and VIBES |
| [`docs/brand-and-assets.md`](docs/brand-and-assets.md) | Visual identity & Crew Universe monochrome comic-ink sticker asset pack brief (`Paranoid Pete` ↔ `Paranoid Petra`) |
