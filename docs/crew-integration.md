# TinFoil ↔ NeckBeard & Crew Universe Integration Guide

This guide is the locked bidirectional integration contract between **`TinFoil`** (`Paranoid Pete` / `Paranoid Petra`) and **`NeckBeard`** (`Ashy Larry` / `Ashy Lari`), plus sibling Crew personas (`EdgeLord`, `RedLine`, `RainMaker`, and VIBES `.ai-audit/`).

---

## 1. Core Architectural Rule: Single-Owner Write, Multi-Peer Read-Only

| Store / Path | Sole Writer | Read-Only Consumers | Git-Committed? | Censorship Level |
|---|---|---|---|---|
| `.neckbeard.json` | **NeckBeard** | TinFoil, EdgeLord, PropellerHead, RainMaker | Yes (default `shared: true`) | Strict (no URLs, IPs, emails, paths, secrets) |
| `.tinfoil.json` | **TinFoil** | NeckBeard, EdgeLord, RedLine, RainMaker | Yes (default `shared: true`) | Strict (no URLs, IPs, emails, paths, secrets) |
| `.security-audit/raw/**` | **TinFoil** | TinFoil only | **Never** (git-ignored) | Raw local evidence (`0o600`) |
| `.security-audit/dast-scope.local.json` & `dast-authorization-attestation.{json,md}` | **Human operator only** (model/tool writes hard-blocked by `hooks/guard.js` under RT-02) | TinFoil (`engine/dast-gate.js`), Human, RedLine | `dast-scope.local.json`: **Never** (git-ignored); attestation receipts: User choice | Contains target origins (`0o600` local scope; never copied into `.tinfoil.json`) |
| `security-audit/**` (deliverables) | **TinFoil** | Human, CI, RedLine, EdgeLord, NeckBeard (`/neckbeard-rerun`) | User choice | Redacted tokens/cookies/secrets; includes `crew-handoff.json` (`<= 8 KiB`, `RT-GATE-01` censored) & tamper-evident `audit-manifest.json` |
| `.local/security-audit/**` (optional `--local-reports`) | **TinFoil** | Human, local CI/tools | **Never** (git-ignored) | Same redacted deliverables isolated off the tracked repo root while `.tinfoil.json` remains committed Tier 1 |
| `$CREW_CONFIG_DIR/datasets/<id>/**` | `crew datasets sync` / opt-in `scripts/install-tools.js --datasets --rules-sync` | **TinFoil** (`engine/datasets.js`, RO, zero network I/O) | **Never** (local user config dir) | SHA-256 checksum-verified offline intel bundles & pinned local rule mirrors (`--enclave` capable) |
| `$CREW_CONFIG_DIR/memory/agents/tinfoil/memory.json` | **TinFoil** | TinFoil | **Never** (local user config dir) | Strict (no URLs, IPs, emails, paths, secrets) |
| `.rainmaker-inbox.jsonl` | Append: Any Crew peer; Drain: **RainMaker** | All Crew peers | Yes | Strict (`< 4096B`, LF-only, censored) |
| `.ai-audit/**` | **VIBES CLI** (`vibes`/`vibecheck`/`vibetrace`) | NeckBeard, TinFoil, all Crew peers (RO) | Yes | Immutable provenance |

- **NeckBeard's `hooks/guard.js`** already blocks `Write`/`Edit`/`MultiEdit`/`Bash` mutations targeting `.tinfoil.json` (even when `tinfoil` is not locally registered in `$CREW_CONFIG_DIR/registry/personas/`).
- **TinFoil's `hooks/guard.js`** must symmetrically block all mutations targeting `.neckbeard.json`, all sibling `.<peer>.json` stores, `.crew.json`, `.ai-audit/**`, and all product source files.

---

## 2. Direction A: How TinFoil Consumes NeckBeard (`.neckbeard.json`)

Before running its own reconnaissance, `TinFoil`'s `hooks/peer-bridge.js` reads `.neckbeard.json` (using symlink-safe, bounded regular-file reads `<= 1 MB` inside the canonical repo root):

| `.neckbeard.json` Field | How TinFoil Uses It | Standalone Fallback (No NeckBeard) |
|---|---|---|
| `boundaries.external.ingress` (`http-in`, `cli-in`, `webhook-in`) | Identifies exposed entry points to prioritize SAST rules and seed DAST route discovery & source-to-URL mapping | Lightweight regex route & entry-point scan |
| `boundaries.external.egress` (`http-out`) | Targets SSRF (`CWE-918`) and TLS/redirect verification checks | Regex outbound HTTP client scan |
| `boundaries.external.supply` (`ci`) | Targets CI workflow permission, secret-exposure, and action-pinning checks | Covered by installed IaC/SCA scanners (`checkov`, `hadolint`, `trivy`, `grype`, `osv-scanner`) — not the zero-dep source fallback in `engine/attack-graph.js` (which scans 16 source code extensions) |
| `boundaries.internal` (`auth`, `data`, `exec`, `ai`) | Maps privileged sinks (`sql`, `fs`, `proc`, `serde`, `crypto`, `env`, `ai`) to relevant CWE families and Semgrep/CodeQL rulesets | Built-in sink pattern scan |
| `[ext] -> [int]` bridges (files in both `external` and `internal`) | Highest-priority SAST/DAST verification targets; sets `location.isBridge = true` in canonical findings (`engine/correlate.js`) and `bridge: true` in `.tinfoil.json` and SARIF `properties` | Computed locally from fallback boundary scan |
| `architecture.modules` & `architecture.flows` | Auto-seeds the STRIDE threat model and Mermaid Data-Flow Diagram (`security-audit/threat-model.md`) | Directory-level module/import graph scan |
| `load` | `hooks/peer-bridge.js` reads `load` only (not `boundaryLoad`) to display in the 1-line peer status banner; DAST rate-limit ceilings are NOT auto-calibrated from `.neckbeard.json` | `engine/dast-gate.js` defaults (`maxRps: 10` loopback / `maxRps: 5` remote scope) |

TinFoil also opportunistically reads:
- **`.crew/graph.json` (`crew-graph`, `crew.code-graph.v1`):** Read-only opportunistic ingestion by `engine/attack-graph.js` (bounded `<= 24 MiB`, symlink-safe; with read-only legacy fallbacks `.propellerhead-graph/graph.json` → `rustygraphify-out/graph.json`) to enrich code-flow & reachability paths when present. Solo mode builds with `crew-graph build --json --owner tinfoil --respect-owner` (installed via `node scripts/install-tools.js --tools crew-graph` from `https://github.com/openasocket/crew-graph`); when `$CREW_CONFIG_DIR/graph-owner.json` has `owner: "crew-flashmob"`, TinFoil reads `.crew/graph.json` read-only and delegates refreshes to `crew-flashmob graph refresh`.
- **`.ai-audit/annotations.jsonl` (VIBES):** Boosts priority for files with PRISM `risk_score >= 0.60` (bounded read, no symlink follow).
- **`.edgelord.json` (EdgeLord):** Imports open red-team breaches as corroborating evidence so TinFoil does not re-fuzz already-proven exploits.

---

## 3. Direction B: How NeckBeard Consumes TinFoil (`.tinfoil.json`) — *Already Live in NeckBeard*

NeckBeard already ships built-in read-only integration with `.tinfoil.json` in three places:

1. **Session & Subagent Awareness (`NeckBeard/hooks/surface.js`):**
   - `readCrewPeerStores(root, env)` automatically reads `.tinfoil.json` (symlink-safe, bounded `<= 1 MB`) whether `tinfoil` is registered in `$CREW_CONFIG_DIR/registry/personas/tinfoil.json` or simply committed to the repo by a teammate.
   - `formatCrewContext(root, env)` injects a concise 1-line summary into `SessionStart` / `SubagentStart`:
     ```text
     Crew Peers [active] ... | TinFoil(Pete): 1 critical, 2 high (1 DAST-verified)
     ```
   - `persona: "petra"` renders `TinFoil(Petra): ...`; `persona: "pete"` (or unset) renders `TinFoil(Pete): ...`.

2. **Risk-Ordered Audit Prioritization (`NeckBeard/hooks/audit-plan.js`):**
   - `collectRiskSignals()` calls `extractPeerSecurityFindingFiles()` to collect every **open** finding in `.tinfoil.json` (ignoring `resolved`, `fixed`, `verified-fixed`, `false-positive`, `waived`, and `closed` entries, and dropping any hostile/traversal file paths).
   - `scoreFile()` boosts open `critical`/`high` peer findings by `+110` (plus `+15` when `verification` is `dast-confirmed` or `sast-confirmed`), ahead of lower-risk chunks, and tags them as `peer:tinfoil(critical,dast-confirmed)`.
   - `--security` flag (`skills/neckbeard-audit/SKILL.md`: `/neckbeard-audit security [lite|complete]`) provides the lightweight engineering-only `Safe`-gate perspective while referencing TinFoil for formal AppSec artifacts.

3. **Closed-Loop Remediation with `/neckbeard-rerun` (`NeckBeard/hooks/rerun-plan.js`):**
   To let developers verify fixes with `/neckbeard-rerun` before triggering a full DAST re-scan, TinFoil's emitter produces **`security-audit/remediation-handoff.md`** in NeckBeard's exact stamp & finding format:

   ```markdown
   Audit mode: complete (TinFoil Formal Security Handoff)
   Audit commit: <40-hex from git rev-parse HEAD>
   Audit tree: <40-hex from git rev-parse HEAD^{tree}>
   Audit dirty: no

   ## Must fix

   1. SQL injection in order lookup (`TF-001` · `CWE-89` · `CVSS 9.1` · `dast-confirmed`)
   - Location: `src/routes/orders.js:42`
   - **What this is:** Unparameterized query built from external `orderId` input on an `[ext:http-in]->[int:sql]` bridge.
   - **Problem:** Confirmed via Semgrep + ZAP active probe (see `security-audit/findings.sarif`).
   - **Fix:** Replace string interpolation with parameterized query and enforce server-side `AND owner_id = $2`.
   - **If we skip it:** Arbitrary database read/exfiltration by any authenticated user.
   ```

---

## 4. End-to-End Closed-Loop Workflow (Zero Duplicated Effort)

```mermaid
sequenceDiagram
  participant User
  participant NB as NeckBeard (Build / Eng)
  participant TF as TinFoil (Formal Security)
  participant RM as RainMaker Inbox

  User->>NB: /neckbeard-map
  NB->>NB: Writes .neckbeard.json (boundaries, bridges, arch flows)
  User->>TF: /tinfoil-audit (loopback or attested remote DAST)
  TF-->>NB: Reads .neckbeard.json (targets SAST/DAST & seeds STRIDE DFD)
  TF->>TF: Runs SAST/SCA/DAST, correlates, verifies, emits SARIF/HTML/PDF/handoff
  TF->>TF: Writes censored .tinfoil.json (open verified findings)
  TF->>RM: Appends sanitized critical/high proposals to .rainmaker-inbox.jsonl (when --rainmaker is passed)
  User->>NB: Fix findings from security-audit/remediation-handoff.md
  NB-->>TF: Reads .tinfoil.json at SessionStart + prioritizes files
  NB->>NB: Writes minimal root fix + hostile unit test
  User->>NB: /neckbeard-rerun security-audit/remediation-handoff.md
  NB->>NB: Emits static line-coverage receipt (catches doc-papered fixes)
  User->>TF: /tinfoil-reverify
  TF->>TF: Re-runs ONLY affected SAST rules & DAST reproducers
  TF->>TF: Marks TF-001 verified-fixed in .tinfoil.json & emits clean SARIF/report
```

---

## 5. Coordination with Other Crew Personas

- **`EdgeLord` (Red-Team & Chaos, priority `60`):**
  - TinFoil reads `.edgelord.json` open breaches as verified findings.
  - EdgeLord consumes TinFoil's compact `<= 8 KiB` sanitized handoff brief (`security-audit/crew-handoff.json`, or on-demand `tinfoil handoff --target edgelord --json` via `engine/emit/crew-handoff.js`) as well as `.tinfoil.json` high-severity `static-only` findings to craft targeted live reproducers using normalized `route`, `method`, `cwe`, `capec`, bounded `callChain` (max 6 hops), `priorityScore`, `kev`, `epss`, and `reachabilityFactor` without loading raw SARIF blobs into context.
- **`NeckBeard` (Build & Engineering, priority `40`):**
  - Alongside `security-audit/remediation-handoff.md` (for `/neckbeard-rerun`), `tinfoil handoff --target neckbeard --json` emits a `<= 8 KiB` `RT-GATE-01`-censored JSON brief prioritizing patch targets (`file`, `line`, `sink`, `isBridge`, `packageName`, `vexStatus`, `priorityScore`, `sarifRef`).
- **`RedLine` (Legal, Privacy & Compliance, priority `110`):**
  - RedLine consumes TinFoil's emitted artifacts (`findings.sarif`, `dast-authorization-attestation.md`, `threat-model.md`, `security-report.pdf`, and tamper-evident `audit-manifest.json` verified via `tinfoil verify --json`) as technical audit evidence for SOC 2, HIPAA, CMMC, ISO 27001, and GDPR assessments rather than running code scanners itself.
- **`RainMaker` (Product & Value Triage, priority `20`):**
  - TinFoil appends sanitized, `< 4096B` LF-only `InboxItem` proposals (`id`, `kind: "safe-gate-breach" | "security-gate"`, `from: "tinfoil"`, `persona: "Paranoid Pete"|"Paranoid Petra"`, `status: "pending"`, `safeGateBreach: true`, `timestampIso`) to `.rainmaker-inbox.jsonl` so critical/high vulnerabilities enter `crates/crew-core/src/inbox.rs` and the prioritized backlog cleanly.

---

## 6. Strict Field Contract for `.tinfoil.json` (Required for NeckBeard Interop)

To guarantee `NeckBeard/hooks/surface.js` and `NeckBeard/hooks/audit-plan.js` parse `.tinfoil.json` cleanly without future drift, TinFoil MUST preserve these exact field names and constraints:

- `persona`: `"pete"` | `"petra"`
- `counts`: `{ critical, high, medium, low, dastVerified, sastVerified, staticOnly, waived }` (non-negative integers; NeckBeard reads `critical`, `high`, `medium`, `low`, and `dastVerified`)
- `findings[]`: array (capped `<= 5,000`), each object containing:
  - `file`: repo-relative POSIX path (`src/routes/orders.js`, never leading `/`, never `..`, never backslashes, never control/bidi chars)
  - `severity`: `"critical"` | `"high"` | `"medium"` | `"low"`
  - `status`: `"open"` | `"in-remediation"` | `"verified-fixed"` | `"waived"` | `"false-positive"`
  - `verification`: `"dast-confirmed"` | `"sast-confirmed"` | `"test-confirmed"` | `"static-only"` | `"unconfirmed"`
- **Zero sensitive tokens anywhere in `.tinfoil.json`:** Must pass the same multi-view censorship regex as `NeckBeard/hooks/surface.js` (`checkCrewStoreJson`) — no `http://`, `https://`, IPv4, emails, internal hostnames, absolute local paths, or credential prefixes.

---

## 7. Offline Datasets, SBOM Reachability, `EPSS × KEV × Reachability`, Provenance & Advisory Fencing

### 7.1 Offline `$CREW_CONFIG_DIR/datasets/` Integration & Pinned Rule Mirrors (`engine/datasets.js`)

TinFoil enriches findings and runs offline rules with **zero outbound network I/O** (`--enclave` / `CREW_ENCLAVE=1` capable). Every bundle under `$CREW_CONFIG_DIR/datasets/<id>/` is verified for canonical root containment, ancestor/tree symlink absence (`O_NOFOLLOW`), size bounds (`<= 32 MiB` per file, `<= 256 KiB` for `current.json`), and constant-time SHA-256 checksum parity (`crypto.timingSafeEqual`) before any data is read or any mirror is activated:

| Dataset ID | Kind | Contents & Offline Behavior |
| :--- | :--- | :--- |
| `cisa-kev-epss` | `intel` | CISA Known Exploited Vulnerabilities (KEV) JSON + FIRST EPSS daily scores CSV. |
| `osv-rustsec` | `intel` | Offline NVD / OSV / RUSTSEC vulnerability advisory index (JSON, NDJSON, or read-only SQLite) resolving CVE/GHSA/OSV/RUSTSEC aliases and packages. |
| `mitre-cwe-capec` | `intel` | MITRE CWE → CAPEC attack-pattern mapping, with a compact built-in OWASP core fallback when unsynced. |
| `semgrep-rules` | `mirror` | Pinned local Semgrep community rules mirror validated read-only by `engine/config-validator.js`. |
| `nuclei-templates` | `mirror` | Pinned local Nuclei HTTP-only templates mirror; rejects symlinks, non-HTTP protocols (`code:`, `headless:`, `javascript:`, `file:`, `dns:`, `network:`, `tcp:`, `websocket:`, `whois:`), `interactsh`, and external non-loopback URLs. |

- When a dataset is absent, TinFoil degrades gracefully to `missing` and records an explicit `Not checked:` disclosure; any checksum mismatch or symlink traversal fails closed.
- Inspect status or run bounded `<= 8 KiB` queries via `tinfoil datasets status --enclave --json` or `tinfoil datasets query --cve CVE-... --json`.
- Sync or inspect local bundles explicitly via `node scripts/install-tools.js --check --datasets --rules-sync` (`npm run check:tools`) or `node scripts/install-tools.js --datasets --rules-sync` (delegates to `crew datasets sync` with `shell: false`, never `curl | sh`, and refuses remote syncs under `--enclave`).

### 7.2 Package-to-Entrypoint SBOM Reachability (`engine/sbom-reach.js`) & `EPSS × KEV × Reachability` (`engine/correlate.js`)

- **SBOM Reachability (`engine/sbom-reach.js`):** Scans non-test production source files (JS/TS, Python, Go, Rust; read-only, `O_NOFOLLOW`, `<= 600` files, `<= 512 KiB`/file), extracts third-party package imports, and joins them onto `attackSurface.reachableByFile` so every dependency receives a deterministic reachability factor and VEX status:
  - `1.00` (`affected`): imported by an unguarded entry-reachable file (also applied to `dast-confirmed` / `test-confirmed` findings).
  - `0.75` (`affected`): imported by a guarded entry-reachable file.
  - `0.45` (`under_investigation`): imported in non-entry production source (`0.50` when the attack graph is absent).
  - `0.25` (`not_affected`): unused or dev-only dependency (also applied to unreachable static SAST hits).
- **Exploit-Priority Scoring (`0–100`):** `computeExploitPriority()` in `engine/correlate.js` combines KEV, EPSS, CVSS, and attack-graph/SBOM reachability:
  - **KEV active (`basis: "epss-kev-reachability"`):** `(70 + 20 * effectiveEpss + 10 * (cvss / 10)) * reachabilityFactor` (where `effectiveEpss = epss ?? 0.75`).
  - **EPSS without KEV (`basis: "epss-kev-reachability"`):** `(65 * epss + 35 * (cvss / 10)) * reachabilityFactor`.
  - **Unsynced / offline fallback (`basis: "cvss-reachability-fallback"`):** `(cvss / 10) * 100 * reachabilityFactor`.

### 7.3 Tamper-Evident `audit-manifest.json`, Baseline `diff` Gating & `.local/security-audit/` Isolation

- **`audit-manifest.json` & `tinfoil verify` (`engine/emit/manifest.js`):** Every `emitAllArtifacts()` run writes `audit-manifest.json` with deterministic `O_NOFOLLOW` SHA-256 digests for every emitted artifact (including `findings.sarif`, `findings.json`, `crew-handoff.json`, `.tinfoil.json`, and optional `attack-surface.json`/`custom-configs/`), verified dataset/mirror provenance, and optional `attestationSha256`. Run `tinfoil verify [--out <dir>] [--local-reports] [--json]` (`<= 8 KiB` output; exits `0` on clean match, `2` fail-closed on any tampered, missing, symlinked, or out-of-root file).
- **Baseline Regression Diff Gate (`engine/diff.js`):** `tinfoil diff --base <findings.json|sarif> --head <findings.json|sarif> [--fail-on critical|high|medium|kev] [--json]` compares canonical SHA-256 fingerprints across two snapshots, emits a `<= 8 KiB` `RT-GATE-01`-censored regression report (new, resolved, unchanged, KEV, and bridge regressions), and exits `3` when the `--fail-on` gate trips.
- **Bulky Report Isolation (`--local-reports`):** Passing `--local-reports` to `scan`, `ingest`, `audit`, `report`, `reverify`, `waive`, `handoff`, or `verify` routes bulky deliverables (`security-report.html`/`.pdf`, `findings.sarif`, `findings.json`, `audit-manifest.json`) to `.local/security-audit/` while keeping the strictly censored `.tinfoil.json` index at the repository root.

### 7.4 Read-Only MCP / API Advisory Fencing (`engine/mcp-advisory.js`, `INV-16`)

- Defines read-only advisory connector templates aligned with Crew's `mcp_connectors.rs`: `github-advisory` (`GITHUB_TOKEN`), `osv-api` (optional `OSV_API_TOKEN`), and `nvd-api` (`NVD_API_KEY`).
- **Enclave hard-block:** All remote connectors have `enclaveAllowed: false` and are hard-blocked under `--enclave` or `CREW_ENCLAVE=1`, returning an offline fallback directive pointing to `$CREW_CONFIG_DIR/datasets/`.
- **`INV-16` zero-secret config validation:** Rejects inline tokens, API keys, bearer headers, credential-bearing URLs, UUID tokens, prototype-pollution keys, and mutating tool/HTTP scopes; credentials are only referenced by environment variable name.
- **Prompt-injection & wire-tag fencing:** Untrusted external advisory text is wrapped in `<untrusted_external_human_data source="...">...</untrusted_external_human_data>`, capped at `<= 8192` UTF-8 bytes, stripped of control/bidi characters, redacted for secrets, and neutralized against nested reserved framing tags (`<untrusted_external_human_data>`, `<crew_memory>`, `<executive_nudge>`) and forged `[CREW-*]` / `[TINFOIL-*]` wire envelopes.

---

## 8. `crew-persona.json` `"tooling"` Auto-Discovery Contract

`crew-persona.json` declares an optional repo-level `"tooling"` block so Crew hosts and automation can discover TinFoil's CLI engine, cross-platform tool/dataset installer, and offline dataset IDs without scanning the repository:

```json
"tooling": {
  "engine": "engine/cli.js",
  "toolInstaller": "scripts/install-tools.js",
  "datasets": [
    "cisa-kev-epss",
    "osv-rustsec",
    "mitre-cwe-capec",
    "semgrep-rules",
    "nuclei-templates"
  ],
  "foundryBuiltins": []
}
```

- `hooks/ensemble.js` (`validatePersonaDescriptor(..., { fromRegistry: false })`) validates that `engine` and `toolInstaller` are strictly repo-relative, non-traversal POSIX paths (no leading `/`, `..`, `://`, backslashes, drive letters, or `~`), `datasets` is a non-empty array of safe IDs, and `foundryBuiltins` is an array.
- `scripts/install-all.js` (`registerPersonaPresence()`) strips **both `installerTargets` and `tooling`** before writing `$CREW_CONFIG_DIR/registry/personas/tinfoil.json` (and re-validates under `fromRegistry: true`) to preserve strict Crew Rust `#[serde(deny_unknown_fields)]` compatibility. See [`INSTALL.md`](../INSTALL.md) for registry registration and `scripts/install-tools.js` usage.
