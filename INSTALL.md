# Installing TinFoil Across All 9 Harnesses & the Crew Application

TinFoil (`Paranoid Pete` / `Paranoid Petra`) is a self-describing §4.5 Crew Universe DomainCraft persona (`crew-persona.json`) with zero external runtime dependencies (Node.js >= 18).

## Quick Install (All Detected Harnesses + Crew Registry)

```bash
# Preview detected harnesses and Crew registry paths without writing any files:
node scripts/install-all.js --dry-run

# Sync all detected local harnesses and register TinFoil in $CREW_CONFIG_DIR/registry/personas/tinfoil.json:
node scripts/install-all.js

# Target specific harnesses only (used by Crew Setup Wizard):
node scripts/install-all.js --harness claude,cursor,antigravity
```

## Supported Harnesses (9)

| Harness | Flag ID | Manifest / Entry Point |
|---|---|---|
| Claude Code | `claude` | `.claude-plugin/plugin.json` + `hooks/claude-hooks.json` |
| OpenAI Codex | `codex` | `.codex-plugin/plugin.json` + `skills/*/agents/openai.yaml` |
| GitHub Copilot CLI | `copilot` | `.github/plugin/plugin.json` + `.github/copilot-instructions.md` |
| Cursor IDE / CLI | `cursor` | `.cursor-plugin/plugin.json` + `rules/tinfoil.mdc` + `hooks/cursor-hooks.json` |
| Grok CLI | `grok` | `.grok-plugin/marketplace.json` + root `plugin.json` |
| Antigravity CLI | `antigravity` | root `plugin.json` + `skills/` + `agents/` |
| Gemini CLI | `gemini` | `gemini-extension.json` + `AGENTS.md` |
| Pi / Oh My Pi | `pi` | `pi-extension/index.js` |
| OpenCode / Kilo Code | `opencode` | `.opencode/plugins/tinfoil.mjs` |

## Crew Application Discovery

Running `node scripts/install-all.js` atomically writes `$CREW_CONFIG_DIR/registry/personas/tinfoil.json` (with `installerTargets` stripped for strict Rust `#[serde(deny_unknown_fields)]` compatibility) and appends a presence event to `$CREW_CONFIG_DIR/registry/presence.jsonl`. The Crew desktop app and `Crew/scripts/install-crew.js` also auto-discover `TinFoil/crew-persona.json` directly when checked out as a sibling repository or inside `$CREW_CONFIG_DIR/personas/`.
