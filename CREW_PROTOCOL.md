# TinFoil — Crew Universe Protocol (`CREW_PROTOCOL.md`)

TinFoil (`Paranoid Pete` ↔ `Paranoid Petra`) is a §4.5 self-describing `domaincraft` persona (`pipelinePriority: 200`, `storeFile: ".tinfoil.json"`, `wireEnvelope: "[TINFOIL-AUDIT]"`, `enclaveAware: true`) in the Crew Universe.

## 1. Single-Owner Store & Read-Only Boundaries

- **Sole Writer:** `.tinfoil.json` (Tier 1, strictly censored under `RT-GATE-01`), `.security-audit/**` (Tier 2 git-ignored raw evidence & local DAST scope), and `security-audit/**` (redacted deliverables).
- **Read-Only Consumers:** `.neckbeard.json`, `.edgelord.json`, `.redline.json`, `.rainmaker.json`, `.ai-audit/**`, `.crew.json`, and all application source code.
- **Shared Intake:** Appends strictly censored, `< 4096B`, LF-only `InboxItem` JSONL lines (`kind: "safe-gate-breach" | "security-gate"`, `status: "pending"`, `from: "tinfoil"`, `timestampIso`) to `.rainmaker-inbox.jsonl`.

## 2. Canonical Wire Envelope (`crates/crew-core/src/protocol.rs`)

All dynamic wire emissions strictly follow `parse_dynamic_envelope` syntax (space-separated lowercase `key=value` attributes inside brackets, required `id=`, no trailing text after `]`):

```text
[TINFOIL-AUDIT id=<wire-id> posture=<pass|warn|fail> critical=<N> high=<N> dast_confirmed=<N> static_only=<N>]
DAST scope: <loopback-only | remote-attested | not-run>
Not checked: <explicit missing tools or skipped layers>
Handoff: security-audit/remediation-handoff.md
```

## 3. Closed-Loop Peer Handoffs

1. **NeckBeard ↔ TinFoil:** TinFoil reads `.neckbeard.json` boundaries/bridges/flows to target SAST/DAST and seed `threat-model.md`, emits `.tinfoil.json` + NeckBeard `/neckbeard-rerun`-compatible `security-audit/remediation-handoff.md`, and closes findings via `/tinfoil-reverify` (`verified-fixed`).
2. **EdgeLord ↔ TinFoil:** Imports `.edgelord.json` open breaches as corroborating `dast-confirmed` evidence.
3. **RedLine ↔ TinFoil:** Provides `findings.sarif`, `dast-authorization-attestation.md`, `threat-model.md`, and `security-report.pdf` as compliance audit evidence.
4. **RainMaker ↔ TinFoil:** Submits P0 `safe-gate-breach` / `security-gate` proposals to `.rainmaker-inbox.jsonl`.

## 4. Standalone Standby & Ensemble Coexistence

- Dormant by default (`0` bytes on `SessionStart` / ordinary prompts / `PreToolUse`) until invoked via `/tinfoil <prompt>`, `/tinfoil on`, `/crew on`, or explicit env opt-in (`CREW_ACTIVE_PERSONA=tinfoil`, `TINFOIL_LEVEL`).
- Uses Crew's unified session-state schema (`<sessionStateDir>/<sha256(sid)>.json`) for interoperability with `crew-hook-dispatcher.js`.
- See [`docs/crew-integration.md`](docs/crew-integration.md) and [`SPEC.md`](SPEC.md) for full details.
