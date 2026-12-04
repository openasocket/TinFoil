# TinFoil

![TinFoil Verified Badge](assets/badge.svg)

![TinFoil Hero](assets/hero.png)

> **Paranoid Pete ↔ Paranoid Petra** — Formal AppSec, SAST/DAST Verification & Security Artifact Auditor for the Crew Universe (`kind: "domaincraft"`, `squad: "domaincraft"`, `pipelinePriority: 200`).

*He adjusts his foil-lined cap, refuses to touch staging without a signed RoE attestation, correlates Semgrep with a live ZAP intercept, and hands engineering a single verified SARIF file with zero noise.*

---

## Why TinFoil Exists Alongside NeckBeard

Crew intentionally separates **engineering-only security auditing** from **formal AppSec & assurance artifact generation** so end users can choose the exact perspective they need without compromising either:

| Perspective | Persona | Best For | Primary Output |
|---|---|---|---|
| **Engineering-Only** | **NeckBeard** (`Ashy Larry` / `Ashy Lari`) | Fast, zero-dep code review, `/neckbeard-audit [security] [lite\|complete]`, minimal root fixes, `/neckbeard-rerun` receipts | Plain-English `Must fix / Should fix`, minimal patches, hostile unit tests, `.neckbeard.json` |
| **Formal Security / AppSec** | **TinFoil** (`Paranoid Pete` / `Paranoid Petra`) | SAST/SCA/DAST tool execution, universal webapp scanner ingestion, dynamic exploit verification, formal compliance/CI artifacts | `SARIF 2.1.0`, `CWE/CVSS` JSON/CSV, STRIDE threat models, HTML/PDF reports, DAST Authorization Attestations, `.tinfoil.json` |

When both are installed, they cooperate cleanly over Crew's **Single-Owner Write / Multi-Peer Read-Only** mesh with zero duplicated discovery and zero write races.

![TinFoil Pipeline](assets/pipeline.png)

---

## The 3 Non-Negotiable Gates

![TinFoil 3 Gates](assets/gates.png)

1. **`Scoped & Attested`:** DAST defaults strictly to loopback (`127.0.0.1` / `localhost` / `::1`) against an isolated ephemeral runtime (`CREW_PORT_BASE`, `CREW_DB_PATH`, `CREW_TMP_DIR`). Any remote DAST target requires both an explicit git-ignored local scope configuration **and** an interactive human approval that writes an immutable, time-bounded **DAST Authorization Attestation Artifact**.
2. **`Verified, Not Noisy`:** Every High/Critical candidate is correlated across static/dynamic scanners and `.neckbeard.json` trust-boundary bridges, explicitly separating `dast-confirmed` and `sast-confirmed` findings from unverified `static-only` hits.
3. **`Auditable Artifacts`:** Deterministically emits `SARIF 2.1.0`, `findings.json`, `findings.csv`, `threat-model.md`, `security-report.html`/`.pdf`, a NeckBeard-compatible `remediation-handoff.md`, and a strictly censored `.tinfoil.json` index.

---

## Quickstart & 9-Harness Installation

```bash
# Dry-run 9-harness detection & Crew §4.5 registry check (zero disk writes):
node scripts/install-all.js --dry-run

# Install across detected harnesses & register TinFoil in the Crew application:
node scripts/install-all.js

# Target specific harnesses:
node scripts/install-all.js --harness claude,cursor,antigravity

# Run the deterministic CLI engine directly:
node engine/cli.js tools
node engine/cli.js dast-check --target http://127.0.0.1:3000
node engine/cli.js ingest --in .security-audit/raw/semgrep.sarif --out security-audit

# Run full unit, hostile-input, and Crew/NeckBeard integration test suite:
npm test
```

See [`INSTALL.md`](INSTALL.md) for all 9 harnesses (`claude`, `codex`, `copilot`, `cursor`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`).

---

## Design Documentation Index

| Document | Contents |
|---|---|
| [`SPEC.md`](SPEC.md) | Master engineering & security specification, 9-harness repo layout, canonical finding schema, two-tier storage model, and read-only source code guardrails |
| [`INSTALL.md`](INSTALL.md) | 9-harness installation, selective `--harness` targeting, and Crew §4.5 registry registration |
| [`crew-persona.json`](crew-persona.json) | §4.5 self-describing Crew drop-in persona descriptor |
| [`docs/dast-attestation-contract.md`](docs/dast-attestation-contract.md) | Loopback default, git-ignored `dast-scope.local.json`, interactive approval prompt, and `dast-authorization-attestation.json` / `.md` verification contract |
| [`docs/scanner-adapters.md`](docs/scanner-adapters.md) | Universal SARIF 2.1.0 ingestion, thin webapp/DAST/SBOM/test adapters, cross-tool correlation, and XXE/prompt-injection/exec hardening |
| [`docs/crew-integration.md`](docs/crew-integration.md) | Bidirectional read-only integration contract with `NeckBeard` (`.neckbeard.json` ↔ `.tinfoil.json`, `/neckbeard-rerun` loop), `EdgeLord`, `RedLine`, `RainMaker`, and VIBES |
| [`docs/brand-and-assets.md`](docs/brand-and-assets.md) | Visual identity & monochrome comic-ink asset pack brief (`Paranoid Pete` ↔ `Paranoid Petra`) |

---

## Status

**v0.1.0 — Implemented & Verified.** Engine, 11 universal scanner parsers (SARIF 2.1.0 + 10 thin adapters), fail-closed DAST attestation gate, read-only `PreToolUse` source fence, 6 skills, read-only auditor subagent, 9-harness manifests + installer, monochrome brand assets, and hostile security + NeckBeard/Crew integration test suites are complete.
