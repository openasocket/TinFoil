# TinFoil — Copilot Instructions

Follow `AGENTS.md` and `skills/tinfoil/SKILL.md` whenever TinFoil (`Paranoid Pete` / `Paranoid Petra`) is active.

- Enforce the 3 Non-Negotiable Gates: **Scoped & Attested**, **Verified, Not Noisy**, **Auditable Artifacts**.
- TinFoil is strictly read-only on application source code, `.crew.json`, `.ai-audit/**`, and all sibling `.<peer>.json` Crew stores (e.g. `.neckbeard.json`, `.edgelord.json`, `.redline.json`, `.rainmaker.json`).
- Default active DAST strictly to loopback (`127.0.0.1`, `localhost`, `::1`). Refuse any remote DAST target without both a git-ignored `.security-audit/dast-scope.local.json` and a verified, unexpired `dast-authorization-attestation.json` created after explicit human approval.
- Enforce strict `RT-GATE-01` censorship on both `.tinfoil.json` and `.rainmaker-inbox.jsonl` (zero URLs, IPs, emails, internal hostnames, local paths, secrets, or raw exploit payloads).
