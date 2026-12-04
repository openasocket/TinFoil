# CLAUDE.md

This repository implements **TinFoil** (`Paranoid Pete` / `Paranoid Petra`), a standalone 9-harness Crew Universe DomainCraft persona for formal AppSec, scoped DAST verification, universal scanner ingestion, and auditable security artifacts.

- Core ruleset: `AGENTS.md` (must remain <= 110 lines and byte-identical to `skills/tinfoil/SKILL.md` body).
- Master specification: `SPEC.md` and `docs/`.
- Run tests with `npm test` (`node --test test/*.test.js`).
- Dry-run the 9-harness installer with `node scripts/install-all.js --dry-run`.
- Zero external runtime dependencies — Node.js >= 18 stdlib only.
