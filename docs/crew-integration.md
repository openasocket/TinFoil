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
| `security-audit/**` (deliverables) | **TinFoil** | Human, CI, RedLine, NeckBeard (`/neckbeard-rerun`) | User choice | Redacted tokens/cookies/secrets |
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
- **`rustygraphify-out/graph.json` (RustyGraphify):** Read-only opportunistic ingestion by `engine/attack-graph.js` (bounded `<= 24 MiB`, symlink-safe) to enrich code-flow & reachability paths when present.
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
  - EdgeLord can read `.tinfoil.json` high-severity `static-only` findings to craft custom concurrency/business-logic/boundary-escape PoCs that automated scanners miss.
- **`RedLine` (Legal, Privacy & Compliance, priority `110`):**
  - RedLine consumes TinFoil's emitted artifacts (`findings.sarif`, `dast-authorization-attestation.md`, `threat-model.md`, `security-report.pdf`) as technical audit evidence for SOC 2, HIPAA, CMMC, ISO 27001, and GDPR assessments rather than running code scanners itself.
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
