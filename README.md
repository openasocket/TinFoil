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
  <img src="https://img.shields.io/badge/fence-Read--Only%20Source%20%26%20Fail--Closed%20DAST%20Lock-111714?style=flat-square&labelColor=0b0e0c&color=ef4444" alt="Read-Only Source and Fail-Closed DAST Lock">
  <img src="https://img.shields.io/badge/store-.tinfoil.json%20%C2%B7%20Two--Tier%20%2B%20Enclave%20Memory-111714?style=flat-square&labelColor=0b0e0c&color=38bdf8" alt=".tinfoil.json Two-Tier + Enclave Memory">
  <img src="https://img.shields.io/badge/harnesses-9%20AI%20Coding%20Agents-111714?style=flat-square&labelColor=0b0e0c&color=f59e0b" alt="9 AI Coding Agent Harnesses">
  <a href="LICENSE"><img src="https://img.shields.io/badge/version-v0.2.4%20%C2%B7%20AGPL--3.0-111714?style=flat-square&labelColor=0b0e0c&color=22c55e" alt="v0.2.4 AGPL-3.0-only"></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dual-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-dual.png">
    <img src="assets/hero-dual.png" width="880" alt="TinFoil Switchable Personas: Paranoid Pete and Paranoid Petra">
  </picture>
</p>

<p align="center">
  <strong>Trust nothing. Scope everything. Ship the SARIF.</strong><br>
  <sub>Formal AppSec, SAST/SCA/DAST Verification &amp; Security Artifact Auditor (<code>kind: "domaincraft"</code>, <code>squad: "domaincraft"</code>, <code>pipelinePriority: 200</code>) in the <a href="CREW_PROTOCOL.md">Crew Universe</a>.</sub>
</p>

| Default Persona: **Paranoid Pete** (`/tinfoil pete`) | Companion Persona: **Paranoid Petra** (`/tinfoil petra`) |
| :---: | :---: |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/pete-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/pete.png"><img src="assets/pete.png" width="200" alt="Paranoid Pete — TinFoil"></picture>&nbsp;&nbsp;<picture><source media="(prefers-color-scheme: dark)" srcset="assets/seal-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/seal-light.png"><img src="assets/seal.png" width="210" height="210" alt="TinFoil Paranoid Pete 3-Gate Verification Seal"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="assets/petra-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/petra.png"><img src="assets/petra.png" width="200" alt="Paranoid Petra — TinFoil"></picture>&nbsp;&nbsp;<picture><source media="(prefers-color-scheme: dark)" srcset="assets/seal-petra-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/seal-petra-light.png"><img src="assets/seal-petra.png" width="210" height="210" alt="TinFoil Paranoid Petra 3-Gate Verification Seal"></picture> |
| Default alter-ego (`"persona": "pete"`) · Round forensic frames, faceted foil watch cap, jeweler's loupe on the trench lapel. | Switchable alter-ego (`"persona": "petra"`) · Hexagonal forensic frames, faceted foil watch cap, cool deadpan verification gaze. |

> [!IMPORTANT]
> **Strictly Read-Only on Source Code · Fail-Closed Remote DAST Gate.**
> **TinFoil** never edits application source code, `.ai-audit/**`, `.crew.json`, or sibling Crew stores (`hooks/guard.js` enforces this at `PreToolUse` across 26 write tools and 10 shell tools, and fails closed on malformed stdin). Active DAST defaults strictly to loopback (`127.0.0.1` / `localhost` / `::1`); any remote target is hard-blocked unless both a human-authored, git-ignored `.security-audit/dast-scope.local.json` **and** a cryptographically verified, unexpired `dast-authorization-attestation.json` created after explicit interactive human confirmation exist (`engine/dast-gate.js`). Under `RT-02`, `hooks/guard.js` also blocks model/tool writes to `dast-scope.local.json` and `dast-authorization-attestation.{json,md}` and blocks shell invocations of `dast-attest` / `attest` / `--human-confirmed` / `createAttestation`.

---

## Who Is Paranoid Pete (`Pete ↔ Petra`)?

**TinFoil** puts **Paranoid Pete** (**Pete** ↔ **Petra**) inside your AI coding agent across all 9 major harnesses as the Crew Universe's formal **AppSec, SAST/DAST Verification & Assurance Artifact** specialist. Zero runtime dependencies (`Node.js >= 18`).

Crew intentionally separates **engineering-only security auditing** from **formal AppSec & assurance artifact generation** so teams can choose the exact perspective they need without compromising either:

| Perspective | Persona | Best For | Primary Output |
| :--- | :--- | :--- | :--- |
| **Engineering-Only** | **NeckBeard** (`Ashy Larry` / `Ashy Lari`) | Fast, zero-dep code review, `/neckbeard-audit [security] [lite\|complete]`, minimal root fixes, `/neckbeard-rerun` receipts | Plain-English `Must fix / Should fix`, minimal patches, hostile unit tests, `.neckbeard.json` |
| **Formal Security / AppSec** | **TinFoil** (`Paranoid Pete` / `Paranoid Petra`) | SAST/SCA/DAST tool execution, universal webapp scanner ingestion, dynamic exploit verification, formal compliance/CI artifacts | `SARIF 2.1.0`, `CWE/CVSS` JSON/CSV, STRIDE threat models, attack-surface graphs, HTML/PDF reports, DAST Authorization Attestations, `.tinfoil.json` |

When both are installed, they cooperate cleanly over Crew's **Single-Owner Write / Multi-Peer Read-Only** mesh with zero duplicated discovery and zero write races:
- **Visual Theme Posture:** `dark-only` obsidian terminal reports (`#0b0e0c` / `#111714`) with adaptive Crew Universe monochrome comic-ink portraits for both **Pete** and **Petra**.
- **Two-Tier Store + Enclave Memory:** `.tinfoil.json` (Tier 1, strictly censored under `RT-GATE-01`, Git-shareable by default), git-ignored `.security-audit/raw/` & `.security-audit/dast-scope.local.json` (`0o600` Tier 2 raw traces & local scope allow-lists), and `$CREW_CONFIG_DIR/memory/agents/tinfoil/memory.json` (`0o600`, `RT-GATE-01` censored enclave memory).
- **Canonical Wire Envelopes:** `[TINFOIL-AUDIT id=<wire-id> posture=<pass|warn|fail> critical=<N> high=<N> dast_confirmed=<N> static_only=<N>]` (optional `medium=<N> low=<N>`), `[CREW-PUSHBACK]`, and `[CREW-SYNC]` (plus `<4096B` LF-only `InboxItem` escalations to `.rainmaker-inbox.jsonl`).

The full core ruleset lives in [`AGENTS.md`](AGENTS.md) (`<= 110` lines) and is mirrored byte-for-byte in [`skills/tinfoil/SKILL.md`](skills/tinfoil/SKILL.md).

---

## How TinFoil Works

### 4 Pre-Audit Framing Questions

Before running any scanner or emitting an audit report, **Paranoid Pete / Petra** performs bounded, read-only ingestion of `.neckbeard.json` (`boundaries`, `[ext]->[int]` bridges, `architecture.flows`, `load`), `.ai-audit/annotations.jsonl` (VIBES PRISM hotspots `>= 0.60`), `.edgelord.json` (open breaches), `.redline.json`, `.rainmaker.json`, and optional `.crew/graph.json` (`crew-graph`, with read-only legacy fallbacks `.propellerhead-graph/graph.json` → `rustygraphify-out/graph.json`), then establishes:

1. **What Is the Authorized Target Scope?** Are we running static/SCA checks only, loopback DAST (`127.0.0.1` / `localhost` / `::1`) against an isolated ephemeral worktree (`CREW_PORT_BASE`, `CREW_DB_PATH`, `CREW_TMP_DIR`), or an explicitly attested remote origin (`dast-scope.local.json` + SHA-256 `dast-authorization-attestation.json`)?
2. **Which Scanners Are Actually Installed?** Auto-detect binaries on `PATH` (`tinfoil tools` / `node engine/cli.js tools`) across the 20-scanner catalog without ever silently installing tools; disclose every missing scanner explicitly under `Not checked:`.
3. **Where Do External Entry Points Cross Privileged Sinks?** Prioritize `.neckbeard.json` `[ext]->[int]` bridge files, multi-source attack-surface reachability chains, and VIBES PRISM hotspots (`risk_score >= 0.60`) so high-impact exploit paths get dynamically verified first.
4. **What Evidence Proves This Finding Is Real?** Correlate across tools by SHA-256 fingerprint and clearly separate `dast-confirmed`, `test-confirmed`, and `sast-confirmed` findings from unverified `static-only` hits.

### Universal Scanner Ingestion & Closed-Loop Pipeline

<p align="center">
  <img src="assets/pipeline.png" width="880" alt="TinFoil Pipeline: NeckBeard (.neckbeard.json) to TinFoil (SAST/DAST/SARIF) to Remediation Handoff (.tinfoil.json) to /neckbeard-rerun and /tinfoil-reverify">
</p>

1. **Layer 1 — Hardened SARIF 2.1.0 Core (`engine/ingest/sarif.js`):** Ingests Semgrep, CodeQL, Trivy, Grype, OSV-Scanner, Gitleaks, Bandit SARIF, gosec, Checkov, Hadolint, KICS, Nuclei SARIF, and OWASP ZAP SARIF.
2. **Layer 2 — 12 Thin Non-SARIF Adapters (`engine/ingest/adapters/`):**
   - **OWASP ZAP** JSON / XML (`zap.js`)
   - **Burp Suite** XML (`burp.js` — base64 `<request>` traces isolated to `.security-audit/raw/` when `rawDir` is supplied)
   - **Nuclei** JSONL / JSON array (`nuclei.js`)
   - **Schemathesis** JSON / NDJSON / JUnit XML (`schemathesis.js`)
   - **`ffuf`** JSON (`ffuf.js`)
   - **Dalfox** JSON / JSONL / plain `[POC]` text (`dalfox.js`)
   - **`sqlmap`** JSON / CSV / text logs (`sqlmap.js`)
   - **Nikto & Wapiti** JSON / XML (`nikto-wapiti.js`)
   - **SBOM & SCA** CycloneDX JSON / SPDX JSON / Trivy JSON / Grype JSON (`sbom.js`)
   - **TruffleHog v3** JSONL / JSON array (`trufflehog.js`)
   - **Bandit** native JSON (`bandit.js`)
   - **Test Receipts** JUnit XML / Jest JSON / Vitest JSON / pytest JSON / generic JSON (`test-receipt.js`)
3. **Adversarial Input Hardening (`engine/ingest/common.js`):** Rejects XML `<!DOCTYPE`/`<!ENTITY` (XXE), `> 32 MB` scanner dumps, and `> 32`-level JSON nesting; uses a linear-time XML scanner immune to ReDoS; strips ASCII control chars and Unicode bidi overrides; redacts `Authorization`, `Cookie`, JWTs, and API keys before emitting deliverables.

### The 3 Non-Negotiable Gates

<p align="center">
  <img src="assets/gates.png" width="880" alt="TinFoil 3 Non-Negotiable Gates: Scoped & Attested, Verified Not Noisy, Auditable Artifacts">
</p>

| Gate | Requirement | Fail-Closed Enforcement |
| :--- | :--- | :--- |
| **`Scoped & Attested`** | Loopback-only active DAST by default; remote origins require human-authored, git-ignored `.security-audit/dast-scope.local.json` + explicit interactive human confirmation writing a SHA-256-verified, `<= 7d` `dast-authorization-attestation.{json,md}`. | Unconditionally blocks cloud metadata (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`), link-local, unspecified, multicast, and IPv6-embedded IPv4 addresses, wildcards, userinfo, DNS rebinding, symlinks, and tampered hashes (`exit 2`). Blocks RFC1918/private/CGNAT/ULA IPs by default unless `allowPrivateNetwork: true` is explicitly set in `dast-scope.local.json`. Under `RT-02`, `hooks/guard.js` hard-blocks model/tool writes to `dast-scope.local.json` & `dast-authorization-attestation.{json,md}` and blocks shell invocations of `dast-attest`/`attest`/`--human-confirmed`/`createAttestation`. |
| **`Verified, Not Noisy`** | Never dumps raw scanner logs into reports; normalizes into the Canonical Finding Schema, enriches from `.neckbeard.json`, `.ai-audit/` (PRISM `>= 0.60`), `.edgelord.json`, offline `$CREW_CONFIG_DIR/datasets/` (CISA KEV, EPSS CSV, NVD/OSV, MITRE CWE/CAPEC), `engine/sbom-reach.js` package-to-entrypoint reachability + VEX, and `EPSS × KEV × Attack-Graph Reachability` scoring (with CVSS × reachability fallback), deduplicates by SHA-256 fingerprint, and separates confirmed vs. `static-only`. | Reopens expired waivers automatically; refuses empty-evidence reverification (`RT-10`); rejects XXE, `> 32 MB` dumps, and raw secret leaks; fences optional read-only MCP advisories inside `<untrusted_external_human_data>` (`INV-16`). |
| **`Auditable Artifacts`** | Deterministically emits git-stamped (`auditCommit`, `auditTree`, `auditDirty`) `findings.sarif`, `findings.json`, `findings.csv` (formula-injection hardened), `threat-model.md`, `attack-surface.json`, `attack-graph.mmd` (emitted by default unless `--no-graph`), `security-report.html` (dark-only with embedded `assets/seal.svg`), `security-report.pdf` (deterministic zero-dep PDF 1.4 text summary), `remediation-handoff.md`, `crew-handoff.json` (`<= 8 KiB` censored EdgeLord/NeckBeard brief), tamper-evident `audit-manifest.json` (`tinfoil verify`), `dast-authorization-attestation.{json,md}` (when issued for remote DAST), and `.tinfoil.json` (with optional `--local-reports` isolation under `.local/security-audit/`). | Always emits explicit `Not checked:` tool/dataset gaps; supports baseline regression gating (`tinfoil diff --fail-on`); hands fixes cleanly to NeckBeard `/neckbeard-rerun` → `/tinfoil-reverify`. |

> [!TIP]
> **Closed-Loop Remediation with NeckBeard:** TinFoil's `security-audit/remediation-handoff.md` matches NeckBeard's exact `Audit commit`/`Audit tree`/`## Must fix` stamp format, and `.tinfoil.json` feeds directly into `NeckBeard/hooks/surface.js` (`TinFoil(Pete): 1 critical (1 DAST-verified)`) and `NeckBeard/hooks/audit-plan.js` (`+110`/`+15` risk priority boost). After engineering fixes the code and runs `/neckbeard-rerun`, run `/tinfoil-reverify` to transition resolved findings to `verified-fixed`.

---

## Included Skills, Subagent, CLI Commands & Modes

### Slash Skills & Native Subagent

All skills run strictly **read-only on product source code**, writing only to allowed Tier 1 (`.tinfoil.json`, `.rainmaker-inbox.jsonl`), Tier 2 (`.security-audit/**`, excluding human-only `dast-scope.local.json`), declared deliverables (`security-audit/**` or `TINFOIL_OUT_DIR`), or enclave memory (`$CREW_CONFIG_DIR/memory/agents/tinfoil/memory.json`).

| Skill / Subagent | Mode / Write Scope | Purpose |
| :--- | :--- | :--- |
| [`/tinfoil`](skills/tinfoil/SKILL.md) | Read-only (session state only) | Core 3 Gates, read-only fence, level slider (`lite \| full \| paranoid \| off`), alter-ego toggle (`pete \| petra`), and status inspector. |
| [`/tinfoil-audit`](skills/tinfoil-audit/SKILL.md) | Read-only source · Tier 1/2 + deliverables | Full SAST/SCA/DAST correlation audit, attack-surface graph fusion, deterministic artifact suite emission, and `[TINFOIL-AUDIT id=...]` wire summary. |
| [`/tinfoil-surface`](skills/tinfoil-surface/SKILL.md) | Read-only source · deliverables | Builds the multi-source code-flow & attack-surface execution graph (`attack-surface.json` + `attack-graph.mmd`) fusing `.crew/graph.json` (`crew-graph`, with read-only legacy fallbacks `.propellerhead-graph/graph.json` → `rustygraphify-out/graph.json`), `.neckbeard.json`, VIBES PRISM, `.edgelord.json`, and a zero-dep multi-language fallback analyzer. |
| [`/tinfoil-dast`](skills/tinfoil-dast/SKILL.md) | Read-only source · Tier 2 raw traces | Scoped loopback or attested remote DAST execution enforcing `engine/dast-gate.js` and `engine/runner.js` (`shell: false`). |
| [`/tinfoil-ingest`](skills/tinfoil-ingest/SKILL.md) | Read-only source · Tier 1 + deliverables | Universal hardened ingestion of SARIF 2.1.0 and all 12 non-SARIF webapp/SCA/secret/test adapters. |
| [`/tinfoil-reverify`](skills/tinfoil-reverify/SKILL.md) | Read-only source · Tier 1 + deliverables | Targeted post-fix re-run of affected SAST rules / dynamic exploit reproducers / test receipts to transition findings to `verified-fixed` (or reopen regressions/expired waivers). |
| [`/tinfoil-report`](skills/tinfoil-report/SKILL.md) | Read-only source · Tier 1 + deliverables | Generates `findings.sarif`, `findings.json`, `findings.csv`, `threat-model.md`, `attack-surface.json`, `attack-graph.mmd`, `security-report.html`/`.pdf`, `remediation-handoff.md`, and `.tinfoil.json`. |
| [`/tinfoil-memory`](skills/tinfoil-memory/SKILL.md) | Enclave memory (`0o600`, `RT-GATE-01`) | Enclave-aware memory manager (`inspect \| pin \| edit \| forget \| reset`) for `$CREW_CONFIG_DIR/memory/agents/tinfoil/memory.json`. |
| [`@tinfoil-auditor`](agents/tinfoil-auditor.md) | Strictly read-only subagent | Native security auditor subagent (`permissionMode: plan`, `maxTurns: 500`, `model: sonnet`, `effort: medium`, blocks `Agent`, `Task`, `TeamCreate`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`). |

### CLI Commands, Flags & Activation Modes

Invoke via `tinfoil <command>` (global atomic shim at `~/.local/bin/tinfoil`) or `node engine/cli.js <command>`:

| Command (Aliases) | Key Flags | Purpose |
| :--- | :--- | :--- |
| `tools` (`doctor`, `inventory`) | `--repo`, `--target` | Detect installed SAST/SCA/secret/IaC/DAST scanners on `PATH` (20-tool catalog; never auto-installs), evaluate which tools apply to the repo (`smartSelectionDefault: true`), and emit `notChecked`. |
| `graph` (`surface`) | `--repo`, `--out`, `--max-depth`, `--max-paths`, `--skip-code-graph` | Build multi-source attack-surface graph (`attack-surface.json` + `attack-graph.mmd`) and seed DAST targets (`--skip-rustygraphify` accepted as legacy alias). |
| `tune` (`configs`) | `--repo`, `--out`, `--scanner <csv>`, `--all-scanners`, `--target`, `--skip-code-graph` | Synthesize source-aware custom scanner configs, defensive SAST/secret rule modules, route wordlists, and Nuclei check templates for **applicable scanners by default** (`--all-scanners` for all 20) under `<out>/custom-configs/` with SHA-256 `manifest.json` + `README.md` copies highlighted in all reports. |
| `scan` (`run`) | `--scanner <id\|static\|dast\|auto>`, `--all-scanners`, `--no-tune`, `--target`, `--templates`, `--wordlist`, `--dockerfile`, `--codeql-db`, `--timeout`, `--enclave`, `--local-reports`, `--ingest`, `--out`, `--rainmaker` | Smart-selects **only applicable installed scanner(s)** and auto-generates fail-closed, validator-checked custom configs (`engine/config-validator.js`) **by default** (skipping e.g. `bandit` on JS-only repos, `gosec` without Go, `hadolint` without a Dockerfile, `sqlmap` without SQL sinks; multi-Dockerfile `hadolint`, build-dir exclusions for `syft`/`trivy`/`grype`, stack `-etags` + Gate-1 flag precedence for `nuclei`; opt out via `--all-scanners` or `--no-tune`). Captures raw receipts to `.security-audit/raw/` (`0o600`), discloses skipped/missing tools & datasets under `Not checked:`, and optionally ingests + emits artifacts. |
| `dast-check` (`scope-check`) | `--target <url>`, `--repo`, `--scope`, `--attestation` | Verify loopback authorization or remote scope config + SHA-256 attestation + DNS rebinding guard (`exit 2` on failure). |
| `dast-attest` (`attest`) | `--human-confirmed`, `--repo`, `--scope`, `--out`, `--approved-by` | **Human terminal only** (blocked from agent shell by `hooks/guard.js` RT-02). Writes immutable `dast-authorization-attestation.{json,md}`. |
| `datasets` (`dataset`) | `status\|query`, `--dataset <id>`, `--cve <id>`, `--cwe <id>`, `--advisory <id>`, `--pkg <name>`, `--enclave`, `--json` | Inspect local SHA-256 status or run bounded (`<= 8 KiB`) zero-network queries against offline `$CREW_CONFIG_DIR/datasets/` bundles (`cisa-kev-epss`, `osv-rustsec`, `mitre-cwe-capec`) and pinned Semgrep/Nuclei mirrors. |
| `handoff` | `--in <findings.json\|sarif>`, `--target edgelord\|neckbeard\|all`, `--out`, `--local-reports`, `--json` | Emit a compact `<= 8 KiB`, `RT-GATE-01`-censored Crew handoff brief (`engine/emit/crew-handoff.js`) tailored for **EdgeLord** live reproducers or **NeckBeard** minimal root-fix patches. |
| `verify` | `--repo`, `--out`, `--local-reports`, `--json` | Verify tamper-evident `O_NOFOLLOW` SHA-256 digests in `audit-manifest.json` (`engine/emit/manifest.js`; `<= 8 KiB` output; exits `0` ok, `2` fail-closed on tamper/missing/symlink). |
| `diff` | `--base <findings.json\|sarif>`, `--head <findings.json\|sarif>`, `--fail-on critical\|high\|medium\|kev`, `--json` | Compare two snapshots by canonical SHA-256 fingerprint (`engine/diff.js`), emit a `<= 8 KiB` censored regression diff, and exit `3` when the `--fail-on` gate trips. |
| `ingest` (`audit`, `report`) | `--in <file>` (repeatable), `--format`, `--repo`, `--out`, `--persona pete\|petra`, `--no-graph`, `--enclave`, `--local-reports`, `--rainmaker` | Ingest SARIF/adapter reports, correlate with attack graph, SBOM reachability, offline datasets & Crew peers, and emit the full deterministic artifact suite + `audit-manifest.json` + `.tinfoil.json`. |
| `reverify` | `--in <file>` (required, repeatable), `--touched <csv>`, `--repo`, `--out`, `--persona`, `--no-graph`, `--enclave`, `--local-reports`, `--rainmaker` | Update `findings.json` from fresh scan/test receipts (`verified-fixed`, `still-open`, `reopened`, `regression`). Refuses empty evidence. |
| `waive` | `--id <TF-XXX>`, `--reason <text>`, `--expires <ISO-8601-UTC>`, `--approved-by`, `--repo`, `--out`, `--local-reports` | Record a time-bounded, `RT-GATE-01`-censored waiver on an existing finding and re-emit all artifacts. |
| `memory` | `inspect\|list`, `pin --key --value`, `edit --key --value`, `forget\|delete --key`, `reset --confirm` | Manage private `0o600` enclave memory at `$CREW_CONFIG_DIR/memory/agents/tinfoil/memory.json`. |

**Activation Levels & Standby Posture:**
- **Standalone Standby (default):** Dormant (`0` bytes on `SessionStart` and ordinary prompts; zero guard interference) until explicitly activated via `/tinfoil` (`$`/`@` prefixes also accepted), any `/tinfoil-*` sub-skill, `/crew on`, or env opt-in (`CREW_ACTIVE_PERSONA=tinfoil`, `CREW_SOLO_PERSONA=tinfoil`, `CREW_EAGER_LOAD=1`, `CREW_ENABLED=1`, `TINFOIL_LEVEL`, `TINFOIL_AUTO_ACTIVATE=1`).
- **Levels:** `lite` · `full` (default when active) · `paranoid` (`ultra` alias) · `off` (returns to Standby).
- **Alter-Egos:** `pete` (`Paranoid Pete`, default) ↔ `petra` (`Paranoid Petra`), switched via `/tinfoil pete|petra` or `TINFOIL_PERSONA`.

---

## Offline Datasets, SBOM Reachability, Prioritization & Provenance

- **Offline `$CREW_CONFIG_DIR/datasets/` & Pinned Rule Mirrors (`engine/datasets.js`):** Strictly zero-network (`--enclave` / `CREW_ENCLAVE=1` capable) loader with canonical containment, `O_NOFOLLOW` symlink rejection, size caps (`<= 32 MiB`/file, `<= 256 KiB` `current.json`), and constant-time SHA-256 verification for **CISA KEV + FIRST EPSS CSV** (`cisa-kev-epss`), **NVD/OSV/RUSTSEC** (`osv-rustsec`), **MITRE CWE → CAPEC** (`mitre-cwe-capec`, with built-in OWASP core fallback), and pinned local **Semgrep** (`semgrep-rules`) & **HTTP-only Nuclei** (`nuclei-templates`) mirrors. Unsynced datasets degrade cleanly to `Not checked:`.
- **Package-to-Entrypoint SBOM Reachability (`engine/sbom-reach.js`) & `EPSS × KEV × Attack-Graph Reachability` (`engine/correlate.js`):** Scans non-test production imports (JS/TS, Python, Go, Rust; read-only, `<= 600` files) and joins them onto `attackSurface.reachableByFile` (`1.00` unguarded entry / `affected`, `0.75` guarded entry / `affected`, `0.45` non-entry import / `under_investigation`, `0.25` unused/dev-only / `not_affected`). Prioritizes findings `0–100` using `(70 + 20 * effectiveEpss + 10 * cvssNorm) * reachabilityFactor` for KEV hits, `(65 * epss + 35 * cvssNorm) * reachabilityFactor` for EPSS hits, or `(cvssNorm * 100) * reachabilityFactor` (`cvss-reachability-fallback`) when offline datasets are unsynced.
- **Compact `<= 8 KiB` Crew Handoffs, Tamper-Evident Manifests, Diff Gating & `.local/security-audit/`:** Emits censored `<= 8 KiB` briefs (`engine/emit/crew-handoff.js` → `crew-handoff.json` / `tinfoil handoff --target edgelord|neckbeard`) and SHA-256 `audit-manifest.json` (`engine/emit/manifest.js` → `tinfoil verify --json`, exit `2` on tamper); compares baselines via `tinfoil diff --base ... --head ... --fail-on critical|high|medium|kev` (`engine/diff.js`, exit `3` on gate trip); and isolates bulky reports under `.local/security-audit/` when `--local-reports` is set while keeping `.tinfoil.json` committed at repo root.
- **Read-Only MCP Advisory Fencing (`engine/mcp-advisory.js`, `INV-16`):** Read-only connector templates (`github-advisory`, `osv-api`, `nvd-api`) hard-reject inline secrets/mutating scopes, hard-block remote calls in `--enclave` / `CREW_ENCLAVE=1` mode with offline `$CREW_CONFIG_DIR/datasets/` fallback directives, and fence external payloads inside `<untrusted_external_human_data>` (`<= 8 KiB`, stripping control/bidi chars and neutralizing nested framing tags and `[CREW-*]`/`[TINFOIL-*]` wire-tag smuggling). See [`docs/crew-integration.md`](docs/crew-integration.md) for full schemas.

---

## Two-Tier Storage (`.tinfoil.json`) & Enclave Memory

TinFoil enforces a strict two-tier boundary so DAST URLs and live HTTP traces never violate Crew's `RT-GATE-01` store censorship rules:

- **Tier 1 — Committed, Strictly Censored Index (`.tinfoil.json`):** Sole writer `TinFoil`, readable by `NeckBeard`, `EdgeLord`, `RedLine`, and `RainMaker`. Verified by `lib/censor.js` (`checkCrewStoreJson()`) multi-view `RT-GATE-01` censorship (blocks URLs, non-HTTP schemes, IPs, emails, internal hostnames, local/UNC paths, Base64/JSON-escaped leaks, and secrets; static UUID checks live in the separate `containsUuid()` `INV-17` helper applied to `crew-persona.json` and `presence.jsonl`).
- **Tier 2 — Git-Ignored Local Evidence (`.security-audit/raw/` & `.security-audit/dast-scope.local.json`):** `0o600` local raw scanner dumps, HTTP request/response transcripts, and human-authored remote target allow-lists. Never committed and never copied into `.tinfoil.json` or enclave memory.
- **Private Enclave Memory (`$CREW_CONFIG_DIR/memory/agents/tinfoil/memory.json`):** `0o600`, `O_NOFOLLOW`, bounded to `256 KiB`, strictly validated by `lib/censor.js` (`RT-GATE-01`) before every atomic write, and managed via `/tinfoil-memory` or `tinfoil memory`.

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
  "counts": {
    "critical": 1,
    "high": 0,
    "medium": 0,
    "low": 0,
    "dastVerified": 1,
    "sastVerified": 0,
    "staticOnly": 0,
    "waived": 0
  },
  "artifacts": {
    "sarif": "security-audit/findings.sarif",
    "json": "security-audit/findings.json",
    "csv": "security-audit/findings.csv",
    "threatModel": "security-audit/threat-model.md",
    "reportHtml": "security-audit/security-report.html",
    "reportPdf": "security-audit/security-report.pdf",
    "neckbeardHandoff": "security-audit/remediation-handoff.md",
    "attackSurface": "security-audit/attack-surface.json",
    "attackGraph": "security-audit/attack-graph.mmd"
  },
  "findings": [
    {
      "id": "TF-001",
      "cwe": ["CWE-89"],
      "owasp": ["A03:2021"],
      "cvss": 9.1,
      "severity": "critical",
      "status": "open",
      "verification": "dast-confirmed",
      "file": "src/routes/orders.js",
      "line": 42,
      "sink": "sql",
      "bridge": true,
      "tools": ["semgrep", "zap"],
      "artifactRef": "security-audit/findings.sarif"
    }
  ]
}
```

---

## Quick Install & Multi-Harness Setup

```bash
# 1. Dry-run 9-harness detection & Crew §4.5 registry check (zero disk writes)
node scripts/install-all.js --dry-run

# Machine-readable dry-run JSON report
node scripts/install-all.js --dry-run --json

# 2. Full install across detected harnesses + Crew registry + atomic ~/.local/bin/tinfoil CLI shim
node scripts/install-all.js
# or: npm run sync

# 3. Target specific harnesses only (Crew Setup Wizard contract)
node scripts/install-all.js --harness claude,cursor,antigravity

# 4. Antigravity reversible 1x quota switch (default: skills mode -> agents/ moved to agents.disabled/)
node scripts/install-all.js --harness antigravity --antigravity-mode=skills   # default (1x quota)
node scripts/install-all.js --harness antigravity --antigravity-mode=agents   # opt-in custom agent (4x quota)
# 5. Optional: check/install local scanners + offline datasets & pinned rule mirrors (macOS / Linux / Windows)
npm run check:tools                               # node scripts/install-tools.js --check --datasets --rules-sync
node scripts/install-tools.js --dry-run --datasets --rules-sync --json
node scripts/install-tools.js --category static   # install static/SCA/secret/IaC scanners only
node scripts/install-tools.js                     # or: npm run install:tools
```

Every install also atomically writes the global CLI shim **`~/.local/bin/tinfoil`** (`0o755` POSIX shell wrapper) or **`~/.local/bin/tinfoil.cmd`** (`0o644` Windows batch wrapper) using `writeAtomicNoFollow` (**not** a symlink) and registers TinFoil in `$CREW_CONFIG_DIR/registry/personas/tinfoil.json` (`0o600`, default `$CREW_CONFIG_DIR=~/.config/crew`). `crew-persona.json` also declares repo-relative `"tooling"` auto-discovery metadata (`engine/cli.js`, `scripts/install-tools.js`, `datasets`, `foundryBuiltins`), which `scripts/install-all.js` validates and strips alongside `"installerTargets"` before persisting the Rust-strict registry file.

### Hosts (All 9 AI Coding Harnesses)

| Harness | Flag ID | Detection Check | Integration Surface & Install Destination | Env Overrides & Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Claude Code** | `claude` | `claude` on `PATH` or `$CLAUDE_CONFIG_DIR` / `~/.claude` | `.claude-plugin/{plugin,marketplace}.json` + `hooks/claude-hooks.json` → `plugins/marketplaces/tinfoil` & `plugins/cache/tinfoil/tinfoil/<ver>`; updates `known_marketplaces.json`, `installed_plugins.json`, `settings.json` | `$CLAUDE_CONFIG_DIR` · prunes older cache versions |
| **OpenAI Codex** | `codex` | `codex` on `PATH` or `$CODEX_HOME` / `~/.codex` | `.codex-plugin/plugin.json` + `skills/*/agents/openai.yaml` (`allow_implicit_invocation: false`) → `plugins/cache/tinfoil/tinfoil/<ver>` + `config.toml` | `$CODEX_HOME` · strips legacy `plugin_hooks`, prunes old caches |
| **GitHub Copilot CLI** | `copilot` | `copilot` binary on `PATH` (**binary-only**) | `.github/plugin/plugin.json` + `.github/copilot-instructions.md` via `copilot plugin marketplace add` / `update` / `install` | Skipped when `copilot` binary is absent |
| **Cursor IDE / CLI** | `cursor` | `cursor` / `cursor-agent` on `PATH` or `$CURSOR_CONFIG_DIR` / `~/.cursor` | `.cursor-plugin/{plugin,marketplace}.json`, `rules/tinfoil.mdc`, `skills/`, `agents/`, `hooks/cursor-adapter.js` → merges 5 events into `hooks.json` (`sessionStart`, `subagentStart`, `beforeSubmitPrompt`, `beforeShellExecution`, `preToolUse`) | `$CURSOR_CONFIG_DIR` · synced via `scripts/cursor-sync.js` |
| **Grok CLI** | `grok` | `grok` on `PATH` or `~/.grok` | `.grok-plugin/marketplace.json` (`"source": "./"`) + root `plugin.json` → `~/.grok/installed-plugins/tinfoil-local`, `registry.json`, `config.toml` | `CREW_GROK_MODE=skills` disables `agents/` → `agents.disabled/` |
| **Antigravity CLI** | `antigravity` | `agy` on `PATH` or `~/.gemini/config/plugins` | Root `plugin.json` + `skills/` + `agents/` → `~/.gemini/config/plugins/tinfoil` | `CREW_ANTIGRAVITY_MODE=skills` (default 1x: moves `agents/` → `agents.disabled/` and strips `"agents"` from `plugin.json`) or `agents` |
| **Gemini CLI** | `gemini` | `gemini` on `PATH` or `~/.gemini/extensions` | `gemini-extension.json` + `AGENTS.md` → `~/.gemini/extensions/tinfoil` | Direct filtered tree sync (zero symlinks) |
| **Pi / Oh My Pi** | `pi` | `pi` / `omp` on `PATH` or `~/.pi/agent` / `~/.pi/agent/extensions` | `pi-extension/index.js` + `skills/` → `~/.pi/agent/extensions/tinfoil` | Registers TUI status strip & `/tinfoil*` commands |
| **OpenCode / Kilo Code** | `opencode` | `opencode` / `kilo` on `PATH` or `~/.config/opencode` | Full package sync to `~/.config/opencode/plugins/tinfoil/` + atomic ESM loader shim `~/.config/opencode/plugins/tinfoil.mjs` | Zero-symlink atomic swap + loader shim |

See [`INSTALL.md`](INSTALL.md) for the complete installer flags, per-harness configuration mutations, RT-GATE-10 safety guarantees, and `$CREW_CONFIG_DIR` registry schema.

---

## Real Usage Examples

```bash
# 1. Inventory locally installed scanners & offline dataset/mirror status (never auto-installs)
tinfoil tools
tinfoil datasets status --enclave --json
npm run check:tools

# 2. Build the multi-source attack-surface & reachability graph
tinfoil graph --repo . --out security-audit

# 3. Synthesize source-aware custom scanner configs & defensive modules (copies saved under security-audit/custom-configs/)
tinfoil tune --repo . --out security-audit

# 4. Run applicable installed static/SCA/secret/IaC scanners with tailored configs, capture to .security-audit/raw/, ingest & emit artifacts (add --local-reports to isolate bulky reports in .local/security-audit/)
tinfoil scan --scanner static --out security-audit --ingest

# 5. Check DAST authorization before probing loopback or an attested remote target
tinfoil dast-check --target http://127.0.0.1:3000

# 6. Human terminal ONLY: issue an immutable remote DAST Authorization Attestation (blocked inside agent shells)
tinfoil dast-attest --human-confirmed --approved-by "sec-lead" --out security-audit

# 7. Ingest external SARIF + ZAP/Burp/Nuclei/Bandit/TruffleHog/SBOM/test reports and escalate P0s to RainMaker
tinfoil ingest --in .security-audit/raw/semgrep.sarif --in .security-audit/raw/zap.json --out security-audit --rainmaker

# 8. Emit <= 8 KiB Crew handoff briefs, verify tamper-evident audit-manifest.json, and gate baseline regressions
tinfoil handoff --target edgelord --json
tinfoil verify --json
tinfoil diff --base baseline/findings.json --head security-audit/findings.json --fail-on kev --json

# 9. Targeted post-fix re-verification after NeckBeard patches and /neckbeard-rerun completes
tinfoil reverify --in .security-audit/raw/retest-junit.xml --touched src/routes/orders.js --out security-audit

# 10. Record a time-bounded, RT-GATE-01 censored waiver on an open finding
tinfoil waive --id TF-001 --reason "Compensating WAF rule active during scheduled schema migration" --expires 2027-01-01T00:00:00Z

# 11. Inspect TinFoil's private enclave memory ($CREW_CONFIG_DIR/memory/agents/tinfoil/memory.json)
tinfoil memory inspect
```

---

## Verification, Testing & Safety Guarantees

Run the full zero-dependency test suite and installer dry-run check locally:

```bash
# 16 test files · 133 passing tests (unit, hostile-input, RT-GATE-01, DAST gate, datasets/SBOM reachability, crew-handoff/MCP fencing, manifest verify/diff, config-validator, smart applicability & tuning, live scanner E2E, tool installer, standby context-cost guardrails, Crew/NeckBeard loop)
npm test

# Verify 9-harness detection and §4.5 Crew registry payload without touching disk
node scripts/install-all.js --dry-run --json

# Check installed scanners, offline datasets, and pinned local rule mirrors (zero mutations)
npm run check:tools
node scripts/install-tools.js --dry-run --datasets --rules-sync --json
```

**Test Suite Coverage (16 files, 133 tests):**
`test/attack-graph.test.js` · `test/config-validator.test.js` · `test/crew-handoff-and-mcp.test.js` · `test/dast-gate.test.js` · `test/datasets-and-priority.test.js` · `test/e2e-crew-neckbeard.test.js` · `test/emit-runner-cli.test.js` · `test/harnesses-and-hooks.test.js` · `test/hooks-and-guard.test.js` · `test/ingest-adapters.test.js` · `test/ingest-and-correlate.test.js` · `test/install-tools.test.js` · `test/live-scanners-e2e.test.js` · `test/manifest-verify-and-diff.test.js` · `test/manifests-and-installer.test.js` · `test/tune-and-custom-configs.test.js`.

**Code-Enforced Safety Invariants:**
- **`hooks/guard.js`:** Deterministic `PreToolUse` fence covering **26 write tools** and **10 shell tools**; fails closed on empty/malformed/timed-out stdin; enforces `RT-02` lock on `dast-scope.local.json`, `dast-authorization-attestation.{json,md}`, and shell `dast-attest`/`attest`/`--human-confirmed`/`createAttestation`; detects bare/obfuscated numeric IPs (including decimal IPv4 via `isObfuscatedOrNumericIp`); blocks inline script file/network escape hatches and loopback `-L`/`--location` redirects without remote attestation.
- **`lib/censor.js`:** Multi-view `RT-GATE-01` censorship (`checkCrewStoreJson()`) across raw, URL-decoded, Unicode-normalized, Base64-decoded, and JSON-escaped views (blocking URLs, non-HTTP schemes, IPv4/IPv6/octal/hex IPs, emails, internal hostnames, local/UNC paths, and secrets), plus the separate `containsUuid()` (`INV-17`) helper applied to `crew-persona.json` and `presence.jsonl`, CSV formula-injection escaping, and HTML XSS escaping.
- **`engine/runner.js` & `engine/config-validator.js`:** Spawns every scanner via `spawnSync(..., { shell: false })` with strict argument arrays across the **20-scanner catalog**; enforces `engine/dast-gate.js` before any active DAST tool; validates pinned HTTP-only Nuclei and read-only Semgrep mirrors plus `--use-mock-keychain` / `--password-store=basic` Chrome/CDP flags; never silently installs binaries and discloses every missing scanner/dataset under `Not checked:`.
- **`engine/datasets.js`, `engine/emit/manifest.js` & `engine/mcp-advisory.js`:** Enforces zero-network SHA-256 verification (`crypto.timingSafeEqual`) on offline `$CREW_CONFIG_DIR/datasets/`, `O_NOFOLLOW` tamper-evident `audit-manifest.json` verification (`tinfoil verify`), `INV-16` zero-secret read-only MCP config checks with `<untrusted_external_human_data>` fencing, and strict `<= 8 KiB` output budgets across `datasets`, `handoff`, `verify`, and `diff`.
- **`lib/fs-safe.js`, `scripts/install-all.js` & `scripts/install-tools.js`:** `lib/fs-safe.js` enforces zero-symlink containment (`O_NOFOLLOW`, `assertNoAncestorSymlinks`, `assertNoSymlinksInTree`), bounded regular-file reads, JSON depth caps (`<= 32`), atomic writes and staged directory swaps with rollback, and Windows shim/path helpers (`filterWindowsPathext`, `assertSafeWindowsCmdArg`, `formatWindowsCmdShim`); installers enforce `shell: false` (zero `curl | sh` or `wget | sh`), Windows `.cmd` safe JS entry resolution (`resolveWindowsNpmCmdTarget`, zero `cmd.exe /c`), and scrubbed child environments (`SCRUBBED_CHILD_ENV_KEYS` / `scrubChildEnv`: `NODE_OPTIONS`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `GIT_SSH_COMMAND`, `BASH_ENV`, etc.).

---

## Crew Interface & Brand Assets

All brand assets live on disk under `assets/` with measured pixel dimensions (HiDPI raster PNGs + crisp inline SVGs). See [`docs/brand-and-assets.md`](docs/brand-and-assets.md) for the complete visual specification.

| Asset Role | Light Polarity | Dark Polarity | Measured Dimensions |
| :--- | :--- | :--- | :--- |
| **Primary Emblem** | [`assets/logo.png`](assets/logo.png) | [`assets/logo-dark.png`](assets/logo-dark.png) | `1024×1024` (HiDPI PNG) |
| **Paranoid Pete Portrait** | [`assets/pete.png`](assets/pete.png) | [`assets/pete-dark.png`](assets/pete-dark.png) | `1024×1024` (HiDPI PNG) |
| **Paranoid Petra Portrait** | [`assets/petra.png`](assets/petra.png) | [`assets/petra-dark.png`](assets/petra-dark.png) | `1024×1024` (HiDPI PNG) · alt emblem [`assets/logo-petra.png`](assets/logo-petra.png) |
| **Dual Persona Hero** | [`assets/hero-dual.png`](assets/hero-dual.png) | [`assets/hero-dual-dark.png`](assets/hero-dual-dark.png) | `1600×760` (HiDPI PNG) |
| **Feature Diagrams & Social Card** | [`assets/hero.png`](assets/hero.png) · [`assets/pipeline.png`](assets/pipeline.png) · [`assets/gates.png`](assets/gates.png) · [`assets/social-card.png`](assets/social-card.png) | Dark obsidian terminal theme (`#0b0e0c`) | `1376×768` (HiDPI PNG) |
| **Header Verification Badge** | [`assets/badge.svg`](assets/badge.svg) | Dark obsidian SVG | `456×28` (SVG) |
| **Verification Seals (Dark Default)** | [`assets/seal-light.png`](assets/seal-light.png) / [`.svg`](assets/seal-light.svg) · [`assets/seal-pete-light.png`](assets/seal-pete-light.png) / [`.svg`](assets/seal-pete-light.svg) · [`assets/seal-petra-light.png`](assets/seal-petra-light.png) / [`.svg`](assets/seal-petra-light.svg) | [`assets/seal.png`](assets/seal.png) / [`.svg`](assets/seal.svg) (`seal-dark.*`, `seal-pete.*`, `seal-pete-dark.*`) · [`assets/seal-petra.png`](assets/seal-petra.png) / [`.svg`](assets/seal-petra.svg) (`seal-petra-dark.*`) | `512×512` (Unified Serrated Tax-Stamp Medallion · exact PNG/SVG parity; embedded in `security-report.html`) |
| **Die-Cut Portrait Stickers** | [`assets/pete-sticker.png`](assets/pete-sticker.png) · [`assets/petra-sticker.png`](assets/petra-sticker.png) | Transparent RGBA monochrome comic-ink vinyl stickers (source for seal medallions) | `1024×1024` (HiDPI RGBA PNG) |
| **Vector Emblem** | [`assets/logo.svg`](assets/logo.svg) | Dark obsidian SVG | `256×256` (SVG) |
| **Compact Avatar Icons** | [`assets/icons/pete.svg`](assets/icons/pete.svg) · [`assets/icons/petra.svg`](assets/icons/petra.svg) | Dark obsidian SVG | `128×128` (SVG) |

Rebuild all verification seals and die-cut stickers deterministically via [`scripts/build-assets.py`](scripts/build-assets.py):

```bash
npm run build:assets
```

---

## Design Documentation Index

| Document | Contents |
| :--- | :--- |
| [`SPEC.md`](SPEC.md) | Master engineering & security specification, 9-harness repo layout, canonical finding schema, two-tier storage model, and read-only guardrails |
| [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md) | Single-owner store contract, `protocol.rs` wire envelope syntax, `inbox.rs` schema, and Standalone Standby / Ensemble coexistence |
| [`INSTALL.md`](INSTALL.md) | 9-harness installation, CLI flags, atomic CLI shim, selective `--harness` targeting, RT-GATE-10 safety, and Crew §4.5 registry registration |
| [`crew-persona.json`](crew-persona.json) | §4.5 self-describing Crew drop-in persona descriptor |
| [`docs/dast-attestation-contract.md`](docs/dast-attestation-contract.md) | Loopback default, git-ignored `dast-scope.local.json`, interactive approval prompt, and `dast-authorization-attestation.{json,md}` verification contract |
| [`docs/scanner-adapters.md`](docs/scanner-adapters.md) | Universal SARIF 2.1.0 ingestion, 12 thin webapp/DAST/SCA/secret/test adapters, cross-tool correlation, and XXE/prompt-injection/exec hardening |
| [`docs/crew-integration.md`](docs/crew-integration.md) | Bidirectional read-only integration contract with `NeckBeard`, `EdgeLord`, `RedLine`, `RainMaker`, and VIBES |
| [`docs/brand-and-assets.md`](docs/brand-and-assets.md) | Visual identity & Crew Universe monochrome comic-ink sticker asset pack brief (`Paranoid Pete` ↔ `Paranoid Petra`) |

---

## License & Crew Universe

AGPL-3.0-only — see [LICENSE](./LICENSE). Commercial dual-licensing for proprietary or closed-source use is available via [thecrewis.here](https://thecrewis.here).

Part of the [Crew Universe](https://thecrewis.here) (`DomainCraft` squad · `pipelinePriority: 200`).
