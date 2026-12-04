# TinFoil — Engineering & Security Specification (`SPEC.md`)

## 1. Goal & Scope

Build and maintain **`TinFoil`** (`openasocket/TinFoil`), a standalone, 9-harness Crew Universe security-auditing persona starring **`Paranoid Pete`** (`Peter`) ↔ **`Paranoid Petra`**, Independent Formal Security & AppSec Verification Auditor (`kind: "domaincraft"`, `squad: "domaincraft"`, `pipelinePriority: 200`).

TinFoil is **strictly read-only on application source code**. Its mission is to:
1. Run SAST, SCA, secret, IaC, and scoped DAST tools (and ingest outputs from external webapp scanners and test frameworks) safely and deterministically.
2. Correlate and dynamically verify candidate vulnerabilities to eliminate scanner noise.
3. Produce formal, auditable security artifacts (`SARIF 2.1.0`, `CWE/CVSS` JSON/CSV registers, STRIDE threat models, executive/technical HTML & PDF reports, DAST Authorization Attestations, and NeckBeard-compatible remediation handoffs).
4. Integrate bidirectionally and read-only with **NeckBeard** (`.neckbeard.json` ↔ `.tinfoil.json`), **VIBES** (`.ai-audit/`), **EdgeLord** (`.edgelord.json`), **RainMaker** (`.rainmaker-inbox.jsonl`), and **RedLine** (`.redline.json`) without duplicating reconnaissance or violating Single-Owner Store isolation.

---

## 2. Planned Repository Layout

```text
TinFoil/
├── crew-persona.json                     # §4.5 self-describing persona manifest (schemaVersion: 1)
├── AGENTS.md                             # <= 110 line core ruleset (byte-identical to skills/tinfoil/SKILL.md body)
├── SPEC.md                               # This specification
├── README.md                             # Product overview, 3 Gates, perspective split, doc index
├── package.json                          # Node >= 18 package ("name": "tinfoil")
├── plugin.json                           # Antigravity CLI root manifest
├── gemini-extension.json                 # Gemini CLI extension manifest
├── .claude-plugin/                       # Claude Code plugin & marketplace manifests
├── .codex-plugin/                        # OpenAI Codex plugin manifest (no dead hooks key)
├── .cursor-plugin/                       # Cursor IDE/CLI plugin & marketplace manifests
├── .github/                              # Copilot CLI plugin manifest & CI workflows
├── .grok-plugin/                         # Grok CLI marketplace manifest ("source": "./")
├── .opencode/plugins/tinfoil.mjs         # OpenCode & Kilo Code adapter
├── pi-extension/                         # Pi / Oh My Pi TUI status strip & slash commands
├── assets/                               # Monochrome comic-ink portraits, hero, gates, badge, seal
├── docs/
│   ├── dast-attestation-contract.md      # Remote DAST local config & attestation artifact spec
│   ├── scanner-adapters.md               # Universal SARIF 2.1.0 + webapp DAST/SCA/test adapters
│   ├── crew-integration.md               # Bidirectional NeckBeard & Crew Universe integration guide
│   └── brand-and-assets.md               # Visual identity & art production brief
├── agents/
│   └── tinfoil-auditor.md                # Read-only security auditor subagent (permissionMode: plan)
├── skills/
│   ├── tinfoil/                          # Core 3 Gates & persona activation + agents/openai.yaml
│   ├── tinfoil-audit/                    # Full SAST/SCA/DAST/correlation audit + artifacts
│   ├── tinfoil-dast/                     # Scoped loopback/attested-remote DAST execution & verification
│   ├── tinfoil-ingest/                   # Universal SARIF + webapp scanner report ingestion
│   ├── tinfoil-reverify/                 # Targeted re-run of affected SAST/DAST checks post-fix
│   └── tinfoil-report/                   # Artifact generation (SARIF, CSV, STRIDE, HTML/PDF, handoff)
├── engine/
│   ├── ingest/                           # SARIF 2.1.0 primary parser + thin scanner adapters
│   ├── correlate.js                      # Cross-tool deduplication, bridge enrichment, confidence scoring
│   ├── dast-gate.js                      # Fail-closed target scope & attestation SHA-256 verifier
│   ├── runner.js                         # Argument-array scanner launcher (no shell interpolation)
│   └── emit/                             # SARIF, JSON/CSV, STRIDE MD, HTML/PDF, NeckBeard handoff emitters
├── hooks/
│   ├── guard.js                          # Read-only code fence + store censorship + DAST scope lock
│   ├── session-start.js                  # Token-budgeted context (<= 1,100t solo empty)
│   ├── subagent-start.js                 # Subagent context propagation
│   ├── prompt.js                         # /tinfoil slash command router
│   └── peer-bridge.js                    # Read-only .neckbeard.json, .ai-audit/, .edgelord.json reader
├── scripts/
│   └── install-all.js                    # 9-harness installer + atomic §4.5 registry registration
└── test/                                 # Unit, hostile-input, XXE, SSRF, symlink, and parity tests
```

---

## 3. Mandatory Architectural & Security Contracts

### 3.1 The 3 Non-Negotiable Gates
1. **`Scoped & Attested`:** No network scan leaves loopback (`127.0.0.1` / `localhost` / `::1`) without an explicit git-ignored `.security-audit/dast-scope.local.json` **and** a valid, unexpired `dast-authorization-attestation.json` generated after explicit interactive human approval. See [`docs/dast-attestation-contract.md`](docs/dast-attestation-contract.md).
2. **`Verified, Not Noisy`:** Raw scanner outputs are never dumped directly into reports. Findings are normalized into the Canonical Finding Schema, deduplicated across tools, enriched with `.neckbeard.json` `[ext]->[int]` bridges and `.ai-audit/` PRISM risk scores, and dynamically verified where reachable to distinguish `dast-confirmed` / `sast-confirmed` from `static-only`.
3. **`Auditable Artifacts`:** Every completed audit produces deterministic, git-stamped (`auditCommit`, `auditTree`, `auditDirty`) artifacts with schema validation and explicit `Not checked:` / tool-coverage disclosures.

### 3.2 Two-Tier Storage Architecture (Strict Censorship Boundary)

Crew Universe censorship rules forbid URLs (`http://`, `https://`), IPs, internal hostnames, emails, absolute filesystem paths, and secrets in any root `.<peer>.json` store or `.rainmaker-inbox.jsonl`. Because DAST and webapp scanners inherently handle URLs, HTTP headers, cookies, and live responses, TinFoil enforces a **strict two-tier split**:

#### Tier 1 — Committed, Strictly Censored Index (`repo/.tinfoil.json`)
Sole writer: `TinFoil`. Readable by `NeckBeard` and all Crew peers. Zero URLs, zero IPs, zero emails, zero local paths, zero secrets, zero raw exploit payloads:

```json
{
  "schemaVersion": 1,
  "shared": true,
  "persona": "pete",
  "auditCommit": "0123456789abcdef0123456789abcdef01234567",
  "auditTree": "fedcba9876543210fedcba9876543210fedcba98",
  "auditDirty": false,
  "posture": "fail",
  "scannersRun": ["semgrep", "trivy", "zap", "nuclei"],
  "counts": {
    "critical": 1,
    "high": 2,
    "medium": 3,
    "low": 1,
    "dastVerified": 2,
    "sastVerified": 3,
    "staticOnly": 2,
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
    "dastAttestation": "security-audit/dast-authorization-attestation.json"
  },
  "findings": [
    {
      "id": "TF-001",
      "cwe": ["CWE-89"],
      "owasp": ["A03:2021-Injection"],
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

#### Tier 2 — Git-Ignored Raw Evidence & DAST Runtime Workspace (`.security-audit/raw/` & `.security-audit/dast-scope.local.json`)
- Holds raw SARIF/JSON/XML scanner outputs, live HTTP request/response transcripts, Playwright traces, DAST target URLs, and PoC payloads.
- Always listed in `.gitignore` (and `.git/info/exclude` if the user prefers zero repo `.gitignore` churn).
- Never copied verbatim into `.tinfoil.json`, `.rainmaker-inbox.jsonl`, or `$CREW_CONFIG_DIR` memory.

### 3.3 Read-Only Source Code Fence (`hooks/guard.js`)
TinFoil's `PreToolUse` guard enforces separation of duties:
- **Blocks** `Write` / `Edit` / `MultiEdit` / `NotebookEdit` / `apply_patch` and mutating shell commands targeting **any product source file**, `.ai-audit/**`, `.crew.json`, or any sibling `.<peer>.json` store (`.neckbeard.json`, `.edgelord.json`, `.rainmaker.json`, etc.).
- **Allows** writes **only** to:
  1. `.tinfoil.json` (must pass strict multi-view censorship — no URLs, IPs, emails, local paths, or secrets),
  2. `.rainmaker-inbox.jsonl` (append-only, LF-only, `< 4096B`, strictly censored),
  3. `.security-audit/**` (git-ignored raw workspace & scope config), and
  4. The declared artifact output directory (default: `security-audit/**`, symlink-free, canonicalized inside repo root).
- **Enforces** DAST target scope lock before any active scanner command runs.

### 3.4 Canonical Finding Schema (`security-audit/findings.json`)
Every ingested SAST, SCA, DAST, IaC, secret, or test-framework result normalizes into one canonical record before correlation and emission:

| Field | Type | Constraints |
|---|---|---|
| `id` | `string` | Deterministic ID (`TF-001` or content-hash fingerprint) |
| `fingerprint` | `string` | SHA-256 of `(canonicalFileOrRoute, cweFamily, sinkOrParam)` for cross-tool dedup |
| `title` | `string` | Short plain-English title (control/bidi stripped, `<= 160` chars) |
| `cwe` | `string[]` | Validated `CWE-\d+` identifiers |
| `owasp` | `string[]` | OWASP Top 10 / ASVS / LLM Top 10 tags |
| `cvss` | `object` | `{ version: "3.1"\|"4.0", score: 0..10, vector: string }` |
| `severity` | `enum` | `critical` \| `high` \| `medium` \| `low` \| `info` |
| `status` | `enum` | `open` \| `in-remediation` \| `verified-fixed` \| `waived` \| `false-positive` |
| `verification` | `enum` | `dast-confirmed` \| `sast-confirmed` \| `test-confirmed` \| `static-only` \| `unconfirmed` |
| `location` | `object` | `{ file, line, endLine, route, method, param, sink, isBridge }` |
| `tools` | `string[]` | All corroborating tools/adapters (e.g., `["semgrep", "zap", "playwright"]`) |
| `evidence` | `object` | `{ summary, rawRef, redactionApplied: true }` (redacted in deliverables; full raw trace stays in `.security-audit/raw/`) |
| `remediation` | `object` | `{ rootFix, hostileTestHint, neckbeardBoundary }` |
| `waiver` | `object?` | `{ reason, approvedBy, expiresAtUtc }` (illegal for expired waivers; flagged automatically) |

### 3.5 Cross-Harness Parity & Manifest Rules
Must pass `Crew/scripts/validate-manifests.js --repo .`:
- Every `skills/*/SKILL.md` has a 1-line `description <= 140` bytes, `disable-model-invocation: true`, and sibling `skills/*/agents/openai.yaml` with `policy.allow_implicit_invocation: false`.
- `agents/tinfoil-auditor.md` sets `disallowedTools: Agent, Task, TeamCreate, Write, Edit, MultiEdit, NotebookEdit`, `permissionMode: plan`, `maxTurns <= 20`, `model:`, and `effort:`.
- `AGENTS.md <= 110` lines; solo empty `hooks/session-start.js <= 1,100` tokens.
- Zero local paths or secrets in any tracked file.

---

## 4. Verification & Acceptance Criteria (For Implementation)

1. `npm test` runs `node --test test/*.test.js` with 100% pass rate including hostile tests for:
   - Remote DAST refusal without config, without attestation, with expired attestation, with symlinked attestation, or with tampered `scopeConfigSha256` / `attestationSha256`.
   - SSRF / metadata IP (`169.254.169.254`) and wildcard origin rejection.
   - XXE payload rejection in Burp/ZAP XML adapters, `> 32 MB` scanner dump rejection, and bidi/prompt-injection stripping.
   - Read-only source code fence blocking `Write`/`Edit`/`Bash` against app code, `.neckbeard.json`, `.ai-audit/**`, and `.crew.json`.
   - Multi-view censorship blocking URLs/tokens from leaking into `.tinfoil.json` or `.rainmaker-inbox.jsonl`.
2. `node scripts/install-all.js --dry-run` exits `0` without disk writes.
3. End-to-end integration test proves: `.neckbeard.json` → TinFoil audit → `.tinfoil.json` + `remediation-handoff.md` → NeckBeard `formatCrewContext()` & `audit-plan.js` priority boost → `/neckbeard-rerun` receipt → TinFoil targeted re-verify (`verified-fixed`).
