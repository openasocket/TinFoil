# TinFoil — Crew Universe Protocol (`CREW_PROTOCOL.md`)

TinFoil (`Paranoid Pete` ↔ `Paranoid Petra`) is a §4.5 self-describing `domaincraft` persona (`pipelinePriority: 200`, `storeFile: ".tinfoil.json"`, `wireEnvelope: "[TINFOIL-AUDIT]"`, `enclaveAware: true`) in the Crew Universe.

## 1. Single-Owner Store, Enclave Memory & Read-Only Boundaries

- **Sole Writer (Agent/Tool Scope):**
  - `.tinfoil.json` (Tier 1 committed index, strictly censored under `RT-GATE-01`),
  - `.security-audit/**` (Tier 2 git-ignored raw scanner evidence, `0o600`), **excluding** `.security-audit/dast-scope.local.json`,
  - `security-audit/**` (or `TINFOIL_OUT_DIR` env override, canonicalized inside repo root; redacted deliverables), **excluding** `dast-authorization-attestation.{json,md}`,
  - `$CREW_CONFIG_DIR/memory/agents/tinfoil/memory.json` (private enclave memory, `0o600`, `O_NOFOLLOW`, `RT-GATE-01` censored, managed via `/tinfoil-memory` or `tinfoil memory`).
- **Human-Only DAST Authorization Files (`RT-02`):** `.security-audit/dast-scope.local.json` and `dast-authorization-attestation.{json,md}` are strictly **human-only** — `hooks/guard.js` hard-blocks all agent/tool writes to these filenames even inside `.security-audit/` or `security-audit/`, and blocks shell invocations of `dast-attest`, `attest`, `--human-confirmed`, or `createAttestation`.
- **Read-Only Consumers:** `.neckbeard.json`, `.edgelord.json`, `.redline.json`, `.rainmaker.json`, `.ai-audit/**`, optional `.crew/graph.json` (`crew-graph`, with read-only legacy fallbacks `.propellerhead-graph/graph.json` → `rustygraphify-out/graph.json`), `.crew.json`, and all application source code.
- **Shared Intake:** Appends strictly censored, `< 4096B`, LF-only `InboxItem` JSONL lines (`kind: "safe-gate-breach" | "security-gate"`, `status: "pending"`, `from: "tinfoil"`, `timestampIso`) to `.rainmaker-inbox.jsonl`.

## 2. Canonical Wire Envelope (`crates/crew-core/src/protocol.rs`)

All dynamic wire emissions strictly follow `parse_dynamic_envelope` syntax (space-separated lowercase `key=value` attributes inside brackets, required `id=`, no trailing text after `]`):

```text
[TINFOIL-AUDIT id=<wire-id> posture=<pass|warn|fail> critical=<N> high=<N> dast_confirmed=<N> static_only=<N>]
DAST scope: <loopback-only | remote-attested | not-run>
Not checked: <explicit missing tools or skipped layers>
Handoff: security-audit/remediation-handoff.md
```

Optional severity attributes `medium=<N> low=<N>` may also be included inside the bracketed envelope (e.g., `[TINFOIL-AUDIT id=<wire-id> posture=<pass|warn|fail> critical=<N> high=<N> medium=<N> low=<N> dast_confirmed=<N> static_only=<N>]`).

## 3. Closed-Loop Peer Handoffs

1. **NeckBeard ↔ TinFoil:** TinFoil reads `.neckbeard.json` boundaries/bridges/flows to target SAST/DAST and seed `threat-model.md` + `attack-surface.json`, emits `.tinfoil.json` + NeckBeard `/neckbeard-rerun`-compatible `security-audit/remediation-handoff.md`, and closes findings via `/tinfoil-reverify` (`verified-fixed`).
2. **VIBES ↔ TinFoil:** Reads `.ai-audit/annotations.jsonl` (read-only, bounded `<= 1 MiB`) and extracts PRISM hotspot risk scores (`>= 0.60`) to prioritize dynamic verification, rank correlated findings (`prismRiskScore`), and weight attack-surface paths.
3. **Graph Navigation (`crew-graph`) → TinFoil:** Optionally fuses `.crew/graph.json` (`crew.code-graph.v1`, 25 languages, pure-Rust AGPL-3.0-only from `openasocket/crew-graph`; read-only legacy fallbacks `.propellerhead-graph/graph.json` → `rustygraphify-out/graph.json`; symlink-rejected, bounded `<= 24 MiB`, absolute paths stripped for `RT-GATE-01`) with `.neckbeard.json` and the zero-dep multi-language fallback analyzer when building `attack-surface.json` and `attack-graph.mmd`. In solo mode, build with `crew-graph build --json --owner tinfoil --respect-owner`; when `$CREW_CONFIG_DIR/graph-owner.json` has `owner: "crew-flashmob"`, TinFoil reads `.crew/graph.json` read-only and delegates refreshes to `crew-flashmob graph refresh`.
4. **EdgeLord ↔ TinFoil:** Imports `.edgelord.json` open breaches as corroborating `dast-confirmed` evidence and boosts matching attack-surface paths (ignoring closed/resolved breaches).
5. **RedLine ↔ TinFoil:** Provides `findings.sarif`, `dast-authorization-attestation.{json,md}`, `threat-model.md`, and `security-report.pdf` as compliance audit evidence.
6. **RainMaker ↔ TinFoil:** Submits P0 `safe-gate-breach` / `security-gate` proposals to `.rainmaker-inbox.jsonl` (strictly censored, `< 4096B` LF-only).

## 4. Standalone Standby & Ensemble Coexistence

- **Default Posture:** Dormant by default (`0` bytes on `SessionStart` / ordinary prompts; zero guard interference when standby) until activated. Note that `hooks/guard.js` fails closed on empty/malformed/timed-out `PreToolUse` stdin before standby resolution.
- **Interactive Activation Triggers:** Accepts `/`, `$`, or `@` prefixes on:
  - Root commands: `/tinfoil <prompt>` (one-shot), `/tinfoil on|lite|full|paranoid|off`, `/tinfoil pete|petra`, `/tinfoil status`,
  - All 7 sub-skills: `/tinfoil-audit`, `/tinfoil-surface`, `/tinfoil-dast`, `/tinfoil-ingest`, `/tinfoil-reverify`, `/tinfoil-report`, `/tinfoil-memory`,
  - Whole-Crew toggle: `/crew on|lite|full|paranoid|off` (lazy-hydrates TinFoil when a prompt matches AppSec/SAST/DAST keywords).
- **Environment Opt-Ins:** `CREW_ACTIVE_PERSONA=tinfoil`, `CREW_SOLO_PERSONA=tinfoil`, `CREW_EAGER_LOAD=1`, `CREW_ENABLED=1`, `TINFOIL_LEVEL=lite|full|paranoid`, or `TINFOIL_AUTO_ACTIVATE=1`.
- **Unified Crew Session State:** Stores session activation in `<sessionStateDir>/<sha256(sid).slice(0,32)>.json` (`0o600`, 32-hex SHA-256 prefix) for interoperability with `crew-hook-dispatcher.js`. `<sessionStateDir>` resolves in exact priority order:
  1. `$CREW_SESSION_STATE_DIR` (when non-empty),
  2. `$CREW_CONFIG_DIR/session-state` (when non-empty),
  3. `$HOME/.config/crew/session-state` (or `%USERPROFILE%\.config\crew\session-state`) when `$HOME`/`USERPROFILE` is overridden away from `os.homedir()`,
  4. `<os.tmpdir()>/crew-sessions-<uid>` (fallback).
- See [`docs/crew-integration.md`](docs/crew-integration.md) and [`SPEC.md`](SPEC.md) for full details.

## 5. Git Commits, Trailer & Release Notes

- **Always Include the `Crew:` Git Commit Trailer & Bulleted Commit Notes:** Every git commit authored by TinFoil MUST include a clear subject line, a concise bulleted body summarizing what changed and how it was verified (never bare 1-line commits without context), and a single-line `Crew:` trailer at the end — e.g. `Crew: TinFoil <https://thecrewis.here/tinfoil>` (or `plan.gitTrailer` during a FlashMob run; combine multiple personas on one line linking `https://thecrewis.here`). Skip the trailer ONLY when explicitly opted out via `CREW_GIT_TRAILERS=0` or `"gitTrailers": false` in `.crew.json` / `$CREW_CONFIG_DIR/registry.json`.
- **Always Provide Explicit Written Release Notes:** Every git tag and GitHub Release MUST be published with explicit written Markdown release notes (`gh release create vX.Y.Z --title "vX.Y.Z" --notes "..."` or `--notes-file`) containing `## What's Changed`, highlights, commits included, verification results, and a `**Full Changelog**` compare link. **NEVER** rely on bare `gh release create --generate-notes` alone (GitHub omits direct-to-main commits and produces empty 1-line changelog links).
