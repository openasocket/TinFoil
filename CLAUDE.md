# CLAUDE.md

This repository implements **TinFoil** (`Paranoid Pete` / `Paranoid Petra`), a standalone 9-harness Crew Universe DomainCraft persona for formal AppSec, scoped DAST verification, universal scanner ingestion, and auditable security artifacts.

- Core ruleset: `AGENTS.md` (must remain <= 110 lines and byte-identical to `skills/tinfoil/SKILL.md` body).
- Master specification: `SPEC.md` and `docs/`.
- Run tests with `npm test` (`node --test test/*.test.js`).
- Dry-run the 9-harness installer with `node scripts/install-all.js --dry-run`.
- Zero external runtime dependencies — Node.js >= 18 stdlib only.
- **Git commits & releases:** Every commit MUST include a clear subject, a concise bulleted body (what changed + verification; never bare 1-line commits), and a single-line `Crew:` trailer (`Crew: TinFoil <https://thecrewis.here/tinfoil>`, or `plan.gitTrailer` in FlashMob; skipped ONLY if `CREW_GIT_TRAILERS=0` or `"gitTrailers": false`). Every GitHub Release MUST use explicit written Markdown notes (`gh release create vX.Y.Z --title "vX.Y.Z" --notes "..."` or `--notes-file` with `## What's Changed`, highlights, commits, verification, and `**Full Changelog**` compare link; NEVER bare `--generate-notes`).
