# TinFoil — Engineering & Security Specification (`SPEC.md`)

## 1. Goal & Scope

Build and maintain **`TinFoil`** (`openasocket/TinFoil`), a standalone, 9-harness Crew Universe security-auditing persona starring **`Paranoid Pete`** (`Peter`) ↔ **`Paranoid Petra`**, Independent Formal Security & AppSec Verification Auditor (`kind: "domaincraft"`, `squad: "domaincraft"`, `pipelinePriority: 200`).

TinFoil is **strictly read-only on application source code**. Its mission is to:
1. Run SAST, SCA, secret, IaC, and scoped DAST tools (and ingest outputs from external webapp scanners and test frameworks) safely and deterministically.
2. Correlate and dynamically verify candidate vulnerabilities to eliminate scanner noise.
3. Produce formal, auditable security artifacts (`SARIF 2.1.0`, `CWE/CVSS` JSON/CSV registers, STRIDE threat models, multi-source attack-surface graphs, executive/technical HTML & PDF reports, DAST Authorization Attestations, and NeckBeard-compatible remediation handoffs).
4. Integrate bidirectionally and read-only with **NeckBeard** (`.neckbeard.json` ↔ `.tinfoil.json`), **VIBES** (`.ai-audit/`), **EdgeLord** (`.edgelord.json`), **RainMaker** (`.rainmaker-inbox.jsonl` / `.rainmaker.json`), and **RedLine** (`.redline.json`) without duplicating reconnaissance or violating Single-Owner Store isolation.

---

## 2. Repository Layout

```text
TinFoil/
├── crew-persona.json                     # §4.5 self-describing persona manifest (schemaVersion: 1)
├── AGENTS.md                             # <= 110 line core ruleset (byte-identical to skills/tinfoil/SKILL.md body)
├── CLAUDE.md                             # Claude Code instructions entry point
├── CREW_PROTOCOL.md                      # Single-owner store, wire envelope, and standby/ensemble protocol
├── INSTALL.md                            # 9-harness installer, flags, CLI shim, and Crew registry guide
├── LICENSE                               # GNU AGPL-3.0-only License
├── README.md                             # Product overview, 3 Gates, skills/CLI matrix, doc index
├── SPEC.md                               # This specification
├── package.json                          # Node >= 18 package ("name": "tinfoil", bin: tinfoil, tinfoil-sync)
├── plugin.json                           # Antigravity CLI & Grok root manifest
├── gemini-extension.json                 # Gemini CLI extension manifest
├── .claude-plugin/                       # Claude Code plugin & marketplace manifests
├── .codex-plugin/                        # OpenAI Codex plugin manifest (no dead hooks key)
├── .cursor-plugin/                       # Cursor IDE/CLI plugin & marketplace manifests
├── .github/
│   ├── plugin/plugin.json                # Copilot CLI plugin manifest
│   └── copilot-instructions.md           # Copilot CLI workspace instructions
├── .grok-plugin/                         # Grok CLI marketplace manifest ("source": "./")
├── .opencode/plugins/tinfoil.mjs         # OpenCode & Kilo Code adapter
├── pi-extension/                         # Pi / Oh My Pi TUI status strip & slash commands
├── rules/
│   └── tinfoil.mdc                       # Cursor MDC rule file
├── assets/                               # Adaptive portraits, hero, pipeline, gates, badge.svg, seal.svg, icons/
├── docs/
│   ├── dast-attestation-contract.md      # Remote DAST local config & attestation artifact spec
│   ├── scanner-adapters.md               # Universal SARIF 2.1.0 + 12 thin webapp/DAST/SCA/secret/test adapters
│   ├── crew-integration.md               # Bidirectional NeckBeard & Crew Universe integration guide
│   └── brand-and-assets.md               # Visual identity & art production brief
├── agents/
│   └── tinfoil-auditor.md                # Read-only security auditor subagent (permissionMode: plan)
├── lib/
│   ├── censor.js                         # Multi-view RT-GATE-01 censorship, redaction, CSV/HTML escaping
│   └── fs-safe.js                        # O_NOFOLLOW atomic writes, zero-symlink containment, staged swaps
├── skills/
│   ├── tinfoil/                          # Core 3 Gates & persona activation + agents/openai.yaml
│   ├── tinfoil-audit/                    # Full SAST/SCA/DAST/correlation audit + artifacts + openai.yaml
│   ├── tinfoil-surface/                  # Multi-source code-flow & attack-surface graph + openai.yaml
│   ├── tinfoil-dast/                     # Scoped loopback/attested-remote DAST execution + openai.yaml
│   ├── tinfoil-ingest/                   # Universal SARIF + 12 thin scanner adapters + openai.yaml
│   ├── tinfoil-reverify/                 # Targeted post-fix re-verification state machine + openai.yaml
│   ├── tinfoil-report/                   # Deterministic artifact suite emission + openai.yaml
│   └── tinfoil-memory/                   # Private enclave memory manager + openai.yaml
├── engine/
│   ├── cli.js                            # Deterministic CLI (tools, graph, scan, dast-check, dast-attest, ingest, reverify, waive, memory)
│   ├── attack-graph.js                   # Multi-source reachability & attack-surface graph builder + Mermaid renderer
│   ├── correlate.js                      # Cross-tool deduplication, peer/graph enrichment, reverify state machine
│   ├── dast-gate.js                      # Fail-closed target scope, DNS rebinding & SHA-256 attestation verifier
│   ├── memory.js                         # Enclave-aware private memory ($CREW_CONFIG_DIR/memory/agents/tinfoil/memory.json)
│   ├── runner.js                         # Argument-array scanner launcher (20-tool catalog, shell: false)
│   ├── ingest/
│   │   ├── index.js                      # Auto-detection router (SARIF 2.1.0 + 12 thin adapters)
│   │   ├── common.js                     # Canonical finding builder, XXE/depth/size guards, linear XML scanner
│   │   ├── sarif.js                      # Hardened SARIF 2.1.0 core parser
│   │   └── adapters/                     # 12 non-SARIF adapters:
│   │       ├── bandit.js                 # Bandit native JSON
│   │       ├── burp.js                   # Burp Suite XML (isolates base64 <request> to .security-audit/raw/)
│   │       ├── dalfox.js                 # Dalfox JSON / JSONL / plain [POC] text
│   │       ├── ffuf.js                   # ffuf JSON
│   │       ├── nikto-wapiti.js           # Nikto & Wapiti JSON / XML
│   │       ├── nuclei.js                 # Nuclei JSONL / JSON array
│   │       ├── sbom.js                   # CycloneDX / SPDX / Trivy JSON / Grype JSON
│   │       ├── schemathesis.js           # Schemathesis JSON / NDJSON / JUnit XML
│   │       ├── sqlmap.js                 # sqlmap JSON / CSV / raw text logs
│   │       ├── test-receipt.js           # JUnit XML / Jest / Vitest / pytest / generic JSON receipts
│   │       ├── trufflehog.js             # TruffleHog v3 JSONL / JSON array
│   │       └── zap.js                    # OWASP ZAP JSON / XML
│   └── emit/
│       ├── index.js                      # Full deterministic artifact suite orchestrator
│       ├── sarif.js                      # SARIF 2.1.0 emitter
│       ├── registers.js                  # findings.json, formula-hardened findings.csv, censored .tinfoil.json
│       ├── threat-model.js               # STRIDE + Mermaid DFD emitter
│       ├── report.js                     # Dark-only HTML (embedded seal.svg) + zero-dep PDF 1.4 text summary
│       └── handoff.js                    # NeckBeard remediation-handoff.md + .rainmaker-inbox.jsonl emitter
├── hooks/
│   ├── lib.js                            # Shared hook primitives, alter-ego/level state, guard stats, fail-closed I/O
│   ├── activation.js                     # Standalone Standby, one-shot, and unified Crew session-state coordinator
│   ├── ensemble.js                       # Dynamic §4.5 persona discovery, anti-hijack clamping, peer-store detection
│   ├── guard.js                          # Read-only fence + RT-GATE-01 censorship + RT-02 DAST scope/attestation lock
│   ├── session-start.js                  # Token-budgeted context (<= 1,100t solo empty)
│   ├── subagent-start.js                 # Subagent context propagation
│   ├── prompt.js                         # /tinfoil, /tinfoil-*, and /crew slash command router
│   ├── peer-bridge.js                    # Read-only .neckbeard.json, .ai-audit/, .edgelord.json, .redline.json, .rainmaker.json reader
│   ├── cursor-adapter.js                 # Cursor 5-event hook adapter
│   ├── claude-hooks.json                 # Claude Code hook bindings
│   └── cursor-hooks.json                 # Cursor hook bindings template
├── scripts/
│   ├── install-all.js                    # 9-harness installer + atomic CLI shim + §4.5 registry registrar
│   └── cursor-sync.js                    # Cursor plugin/skills/agents/rules/hooks.json sync helper
└── test/
    ├── attack-graph.test.js              # Multi-language attack-surface graph, cycle, cap & RT tests
    ├── dast-gate.test.js                 # Loopback, remote attestation, SSRF, metadata, RFC1918, DNS rebinding & symlink tests
    ├── e2e-crew-neckbeard.test.js        # Closed-loop NeckBeard <-> TinFoil audit & reverify integration test
    ├── emit-runner-cli.test.js           # Artifact emitters, scanner runner, CLI workflows & IPv6/NAT64/link-local dast-gate edge cases
    ├── harnesses-and-hooks.test.js       # Multi-harness sync, activation, ensemble, expanded tool coverage & RT-02/RT-04/RT-05/RT-08 regressions
    ├── hooks-and-guard.test.js           # Read-only fence, DAST scope lock, SessionStart budget & RT-GATE-01 censorship tests
    ├── ingest-adapters.test.js           # Dedicated tests for all SARIF & non-SARIF adapters
    ├── ingest-and-correlate.test.js      # Cross-tool correlation, waiver expiry, XXE/size/depth hardening tests
    ├── live-scanners-e2e.test.js         # Live nuclei/syft, Bandit/TruffleHog, CLI memory/waive & CLI shim tests
    └── manifests-and-installer.test.js   # AGENTS.md parity & --dry-run §4.5 descriptor validation tests
```

---

## 3. Mandatory Architectural & Security Contracts

### 3.1 The 3 Non-Negotiable Gates
1. **`Scoped & Attested`:** No network scan leaves loopback (`127.0.0.1` / `localhost` / `::1`) without a human-authored, git-ignored `.security-audit/dast-scope.local.json` **and** a valid, unexpired `dast-authorization-attestation.json` generated after explicit interactive human approval. Cloud metadata (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`), link-local, unspecified, multicast, and IPv6-embedded IPv4 addresses are hard-blocked unconditionally; RFC1918/private/CGNAT/ULA IPs are blocked by default unless `allowPrivateNetwork: true` is explicitly set in `dast-scope.local.json`. See [`docs/dast-attestation-contract.md`](docs/dast-attestation-contract.md).
2. **`Verified, Not Noisy`:** Raw scanner outputs are never dumped directly into reports. Findings are normalized into the Canonical Finding Schema, deduplicated across tools, enriched with `.neckbeard.json` `[ext]->[int]` bridges, `.ai-audit/` PRISM risk scores (`>= 0.60`), `.edgelord.json` open breaches, and attack-surface reachability, and dynamically verified where reachable to distinguish `dast-confirmed` / `sast-confirmed` / `test-confirmed` from `static-only`.
3. **`Auditable Artifacts`:** Every completed audit produces deterministic, git-stamped (`auditCommit`, `auditTree`, `auditDirty`) artifacts with schema validation and explicit `Not checked:` / tool-coverage disclosures.

### 3.2 Two-Tier Storage Architecture (Strict Censorship Boundary)

Crew Universe censorship rules forbid URLs (`http://`, `https://`), IPs, internal hostnames, emails, absolute filesystem paths, and secrets in any root `.<peer>.json` store or `.rainmaker-inbox.jsonl`. Because DAST and webapp scanners inherently handle URLs, HTTP headers, cookies, and live responses, TinFoil enforces a **strict two-tier split** (plus `$CREW_CONFIG_DIR/memory/agents/tinfoil/memory.json` for `0o600`, `RT-GATE-01`-censored private enclave memory):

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
    "attackSurface": "security-audit/attack-surface.json",
    "attackGraph": "security-audit/attack-graph.mmd",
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
- Holds raw SARIF/JSON/XML scanner outputs, live HTTP request/response transcripts, Playwright traces, human-authored DAST target URLs, and PoC payloads (`0o600`).
- Always listed in `.gitignore` (and `.git/info/exclude` if the user prefers zero repo `.gitignore` churn).
- Never copied verbatim into `.tinfoil.json`, `.rainmaker-inbox.jsonl`, or `$CREW_CONFIG_DIR` memory.

### 3.3 Read-Only Source Code Fence & Fail-Closed Guard (`hooks/guard.js`)
TinFoil's `PreToolUse` guard enforces separation of duties across **26 write tools** (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `apply_patch`, `write_file`, `edit_file`, `create_file`, `search_replace`, `patch_file`, `multi_edit`, `notebook_edit`, `StrReplace`, `write`, `edit`, `multiedit`, `patch`, `notebookedit`, `strreplace`, `delete_file`, `remove_file`, `rename_file`, `move_file`, `write_to_file`, `replace_file_content`, `multi_replace_file_content`) and **10 shell tools** (`Bash`, `Shell`, `run_terminal_cmd`, `run_command`, `run_terminal_command`, `terminal`, `exec_command`, `shell_command`, `bash`, `shell`):
- **Fail-Closed Stdin (`RT-08`):** Empty, malformed, non-object, or timed-out `PreToolUse` stdin immediately denies tool execution.
- **Blocks** write/patch tools and mutating shell commands (`sed -i`, `perl -i`, `ln`, `git apply/checkout/restore/clean/rm/mv/reset/...`, `patch`, `sponge`, `dd of=`, redirections, `tee`, `rm`/`mv`/`cp`/`touch`/`chmod`/`truncate`/`install`/`rsync`, and inline `node -e`/`python -c`/`ruby -e`/`perl -e` file mutation scripts) targeting **any product source file**, `.ai-audit/**`, `.crew.json`, or any sibling `.<peer>.json` store (`.neckbeard.json`, `.edgelord.json`, `.rainmaker.json`, etc.), case-insensitively.
- **RT-02 Human-Only DAST File & Shell Lock:** Hard-blocks **all** model/tool writes to `dast-scope.local.json`, `dast-authorization-attestation.json`, and `dast-authorization-attestation.md` — **even inside `.security-audit/` or `security-audit/`** — and blocks shell invocations of `dast-attest`, `cli.js`/`tinfoil` `attest` alias, `--human-confirmed`, or `createAttestation`.
- **Allows** writes **only** to:
  1. `.tinfoil.json` (must pass strict multi-view `RT-GATE-01` censorship via `checkCrewStoreJson()` across all payload fields including `MultiEdit` `edits[]` — zero URLs, IPs, emails, local paths, or secrets),
  2. `.rainmaker-inbox.jsonl` (append-only, LF-only, `< 4096B`, strictly censored),
  3. `.security-audit/**` (git-ignored raw workspace, **excluding** human-authored `dast-scope.local.json`), and
  4. The declared artifact output directory (default `security-audit/**` or `TINFOIL_OUT_DIR` env override, symlink-free and canonicalized inside repo root, **excluding** `dast-authorization-attestation.{json,md}`).
- **DAST Network & Redirect Lock (`RT-05`):** Enforces target scope before any active DAST binary or HTTP probe (`curl`, `wget`, `http`, `httpie`), including bare hosts and decimal/hex/octal/IPv6-mapped IP obfuscation; blocks inline script outbound network calls (`fetch`, `https.request`, `net.connect`, `urllib`, `requests.*`, `socket.connect`, etc.); and blocks redirect following (`-L` / `--location`) on loopback probes unless valid remote scope + attestation exist.

### 3.4 Canonical Finding Schema (`security-audit/findings.json`)
Every ingested SAST, SCA, DAST, IaC, secret, or test-framework result normalizes via `buildCanonicalFinding()` (which assigns a temporary deterministic `TF-<8-hex>` ID from the fingerprint until `correlateFindings()` deduplicates, sorts, and assigns sequential `TF-001`..`TF-N` IDs):

| Field | Type | Constraints |
| :--- | :--- | :--- |
| `id` | `string` | Temporary `TF-<8-hex>` in `buildCanonicalFinding()`; sequential `TF-001`..`TF-N` assigned by `correlateFindings()` |
| `fingerprint` | `string` | SHA-256 of `(canonicalFileOrRoute, cweFamily, sinkOrParam)` for cross-tool dedup |
| `title` | `string` | Short plain-English title (control/bidi stripped, redacted, `<= 160` chars) |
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
| `prismRiskScore?` | `number` | Optional VIBES PRISM hotspot score attached when `>= 0.60` (rounded to 2 decimals) |
| `reachability?` | `object` | Optional attack-surface enrichment: `{ reachableFromEntry, unguardedPath, entryMethod?, entryRoute?, pathId?, callChain?, guardsOnPath?, unreachableStatic? }` |
| `waiver?` | `object` | `{ reason, approvedBy, expiresAtUtc, createdAtUtc? }` (expired waivers are rejected fail-closed) |
| `waiverExpired?` | `boolean` | Set to `true` when an expired or missing-expiry waiver is reopened to `open` |
| `reopened?` | `boolean` | Set to `true` by `reverifyFindings()` when a previously `verified-fixed` or `waived` finding reopens |

### 3.5 Cross-Harness Parity & Manifest Rules
Must pass `Crew/scripts/validate-manifests.js --repo .`:
- Every `skills/*/SKILL.md` has a 1-line `description <= 140` bytes, `disable-model-invocation: true`, and sibling `skills/*/agents/openai.yaml` with `policy.allow_implicit_invocation: false`.
- `agents/tinfoil-auditor.md` sets `disallowedTools: Agent, Task, TeamCreate, Write, Edit, MultiEdit, NotebookEdit`, `permissionMode: plan`, `maxTurns: 500`, `model: sonnet`, and `effort: medium`.
- `AGENTS.md <= 110` lines and byte-identical to `skills/tinfoil/SKILL.md` body; solo empty `hooks/session-start.js <= 1,100` tokens.
- Zero local paths or secrets in any tracked file.

### 3.6 Git Commits, Trailer & Release Notes Policy
- **Mandatory Commit Notes & `Crew:` Trailer:** Every git commit MUST have a clear subject line, a concise bulleted body covering what changed and how it was verified (never bare 1-line commits), and end with a single-line `Crew:` trailer (e.g. `Crew: TinFoil <https://thecrewis.here/tinfoil>`, or `plan.gitTrailer` during a FlashMob run). Skip the trailer ONLY if explicitly opted out via `CREW_GIT_TRAILERS=0` or `"gitTrailers": false`.
- **Mandatory Explicit Release Notes:** Every tag / GitHub Release MUST include explicit written Markdown release notes (`gh release create vX.Y.Z --title "vX.Y.Z" --notes "..."` or `--notes-file`) covering `## What's Changed`, highlights, commits included, verification results, and a `**Full Changelog**` compare link. **NEVER** rely on bare `gh release create --generate-notes` alone.

---

## 4. Verification & Acceptance Criteria

The implemented verification suite (`npm test` → `node --test test/*.test.js`) spans **10 test files / 89 passing tests**:

1. **Hostile & Security Invariant Tests (`npm test`, 10 files / 89 tests):**
   - `dast-gate.test.js`: Loopback authorization; remote DAST refusal without config, without attestation, with expired attestation, with symlinked attestation, or with tampered `scopeConfigSha256` / `attestationSha256`; SSRF / cloud metadata IP (`169.254.169.254`), wildcard, userinfo, RFC1918 default block, and DNS rebinding rejection.
   - `ingest-adapters.test.js` & `ingest-and-correlate.test.js`: SARIF 2.1.0 + all 12 non-SARIF adapters (ZAP, Burp, Nuclei, Schemathesis, ffuf, Dalfox, sqlmap, Nikto/Wapiti, SBOM/Trivy/Grype, TruffleHog, Bandit, test receipts); XXE `<!DOCTYPE>`/`<!ENTITY>` rejection, `> 32 MB` dump rejection, `> 32` depth JSON rejection, linear XML ReDoS safety, bidi/secret redaction, and expired-waiver reopening.
   - `hooks-and-guard.test.js`: Core read-only source code fence, DAST scope lock on remote shell commands, `SessionStart` token budget (`<= 1,100` tokens), multi-view `RT-GATE-01` `checkCrewStoreJson()` censorship blocking URLs/IPs/tokens from `.tinfoil.json` and `.rainmaker-inbox.jsonl`, plus standalone `containsUuid()` (`INV-17`) checks for `crew-persona.json` / `presence.jsonl`.
   - `attack-graph.test.js`: Multi-language reachability (JS/TS, Python, Go, Rust, Java/Kotlin, Ruby, PHP, C#), `crew-graph` (`.crew/graph.json`, `crew.code-graph.v1`) + read-only legacy fallback (`.propellerhead-graph/graph.json`, `rustygraphify-out/graph.json`) + `.neckbeard.json` + VIBES PRISM + `.edgelord.json` fusion, cycle/clique caps, Mermaid injection sanitization, and `reverifyFindings` state machine (`RT-10` empty-evidence refusal).
   - `emit-runner-cli.test.js` & `live-scanners-e2e.test.js`: Full artifact emitters, runner argument arrays, `dast-gate.js` IPv4-mapped IPv6 / NAT64 / link-local / redirect / clock-skew edge cases, live scanner execution (`nuclei`, `syft`), CLI `memory`/`waive` commands, and atomic `~/.local/bin/tinfoil` CLI shim E2E.
   - `harnesses-and-hooks.test.js` & `manifests-and-installer.test.js`: Multi-harness install/upgrade, symlink rejection, Standalone Standby / unified session-state activation, expanded 26 write-tool / 10 shell-tool and `RT-02`/`RT-04`/`RT-05`/`RT-08` regression tests (self-attestation lock, inline script file/network bypasses, DAST obfuscation, loopback `-L`, empty-stdin fail-closed), `AGENTS.md` parity, and `node scripts/install-all.js --dry-run` (`exit 0`, zero disk writes, clean §4.5 descriptor without `installerTargets`).
2. **Closed-Loop Crew & NeckBeard Integration (`test/e2e-crew-neckbeard.test.js`):**
   - Proves `.neckbeard.json` → TinFoil audit → `.tinfoil.json` + `remediation-handoff.md` → NeckBeard `formatCrewContext()` & `audit-plan.js` priority boost → `/neckbeard-rerun` receipt → TinFoil targeted `/tinfoil-reverify` (`verified-fixed`).
