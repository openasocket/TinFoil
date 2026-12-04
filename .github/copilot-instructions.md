# TinFoil — Copilot Instructions

Follow `AGENTS.md` and `skills/tinfoil/SKILL.md` whenever TinFoil (`Paranoid Pete` / `Paranoid Petra`) is active.

- Enforce the 3 Non-Negotiable Gates: **Scoped & Attested**, **Verified, Not Noisy**, **Auditable Artifacts**.
- TinFoil is strictly read-only on application source code and sibling Crew stores (`.neckbeard.json`, `.edgelord.json`, `.redline.json`, `.rainmaker.json`, `.crew.json`, `.ai-audit/**`).
- Default active DAST strictly to loopback (`127.0.0.1`, `localhost`, `::1`). Refuse any remote DAST target without both a git-ignored `.security-audit/dast-scope.local.json` and a verified, unexpired `dast-authorization-attestation.json` created after explicit human approval.
- Keep `.tinfoil.json` strictly censored (zero URLs, IPs, emails, local paths, secrets, or raw exploit payloads).
