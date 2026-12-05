# Installing TinFoil Across All 9 Harnesses & the Crew Application

**TinFoil** (`Paranoid Pete` ↔ `Paranoid Petra`) is a self-describing §4.5 Crew Universe DomainCraft persona (`crew-persona.json`) with zero external runtime dependencies (`Node.js >= 18`).

## Quick Install & Package Entry Points

`package.json` exposes two install/sync npm scripts (alongside `npm test`) and two CLI binaries:
- **Install/Sync Scripts:** `npm run sync` and `npm run install:all` (both execute `node scripts/install-all.js`; alongside `npm test`).
- **Binaries (`package.json` `bin`):** `tinfoil` (`./engine/cli.js`) and `tinfoil-sync` (`./scripts/install-all.js`).

```bash
# Preview detected harnesses, CLI shim, and Crew registry paths without touching disk:
node scripts/install-all.js --dry-run

# Machine-readable dry-run report (used by automation & Crew Setup Wizard):
node scripts/install-all.js --dry-run --json

# Sync all detected local harnesses, install ~/.local/bin/tinfoil, and register in Crew:
node scripts/install-all.js
# or: npm run sync
# or: npm run install:all

# Target specific harnesses only (repeatable or comma-separated):
node scripts/install-all.js --harness claude,cursor,antigravity
node scripts/install-all.js --harnesses codex --harness opencode
```

## Installer CLI Flags (`scripts/install-all.js`)

| Flag | Values / Behavior |
| :--- | :--- |
| `--harness <id[,id...]>` / `--harnesses <id[,id...]>` | Restrict installation to specific harness IDs (`claude`, `codex`, `copilot`, `cursor`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`). Supports `=` or space separator and can be repeated. Unknown IDs fail closed. |
| `--dry-run` | Run full harness detection, manifest validation, and registry path resolution with zero disk writes. |
| `--antigravity-mode=skills\|agents` | Reversible Antigravity quota switch: `skills` (default, 1x quota) renames `agents/` → `agents.disabled/` and strips `"agents"` from the installed `plugin.json`; `agents` (opt-in, 4x custom agent quota) restores `agents/` and sets `"agents": "./agents"`. |
| `--antigravity-skills` | Shorthand for `--antigravity-mode=skills`. |
| `--antigravity-agents` | Shorthand for `--antigravity-mode=agents`. |
| `--no-pull` | Accepted no-op compatibility flag for `Crew/scripts/install-crew.js` (the installer never mutates git remotes). |
| `--json` | Emit a single structured JSON summary to stdout. |
| `-h`, `--help` | Print installer usage text and exit `0`. |

## Environment Variable Overrides

| Variable | Default | Effect |
| :--- | :--- | :--- |
| `CLAUDE_CONFIG_DIR` | `~/.claude` | Overrides Claude Code config, marketplace, cache, and `settings.json` root. |
| `CODEX_HOME` | `~/.codex` | Overrides OpenAI Codex plugin cache and `config.toml` root. |
| `CURSOR_CONFIG_DIR` | `~/.cursor` | Overrides Cursor IDE/CLI plugin, skills, agents, rules, and `hooks.json` root. |
| `CREW_CONFIG_DIR` | `~/.config/crew` | Overrides Crew registry (`registry/personas/tinfoil.json`, `registry/presence.jsonl`) and TinFoil enclave memory root (`memory/agents/tinfoil/memory.json`). |
| `CREW_ANTIGRAVITY_MODE` | `skills` | Sets Antigravity install mode (`skills` for 1x default vs. `agents` for 4x opt-in) when CLI flags are not passed. |
| `CREW_GROK_MODE` | _(unset)_ | When set to `skills`, applies the same `agents/` → `agents.disabled/` transformation to the Grok install. |

## Global CLI Shim (`~/.local/bin/tinfoil`)

Every non-dry-run install writes a standalone global executable wrapper pointing at `<repo>/engine/cli.js`:
- **POSIX (macOS / Linux):** `~/.local/bin/tinfoil` (`0o755`, `#!/usr/bin/env sh` + `exec node "<repo>/engine/cli.js" "$@"`).
- **Windows:** `~/.local/bin/tinfoil.cmd` (`0o644`, `@echo off` + `node "<repo>\engine\cli.js" %*`).

The shim is created via `writeAtomicNoFollow` as a **regular file — never a symlink** — to satisfy `RT-GATE-10` symlink-free containment. Ensure `~/.local/bin` is on your `PATH` to invoke `tinfoil` directly from any repository.

## Supported Harnesses (All 9)

Each harness is synced with a filtered tree copy (excluding `.DS_Store`, `.github/workflows/**`, and heavy `assets/*.png` raster art while preserving vector `assets/*.svg` and `assets/icons/*.svg`):

| Harness | Flag ID | Detection Check | Install Destination | Config Files Mutated & Behavior |
| :--- | :--- | :--- | :--- | :--- |
| **Claude Code** | `claude` | `claude` binary on `PATH` **or** `$CLAUDE_CONFIG_DIR` / `~/.claude` exists | `plugins/marketplaces/tinfoil` and `plugins/cache/tinfoil/tinfoil/<version>` | Atomically updates `known_marketplaces.json`, `installed_plugins.json`, and `settings.json` (`0o600`; enables `tinfoil@tinfoil` + registers marketplace); prunes superseded cache versions. |
| **OpenAI Codex** | `codex` | `codex` binary on `PATH` **or** `$CODEX_HOME` / `~/.codex` exists | `plugins/cache/tinfoil/tinfoil/<version>` | Atomically updates `config.toml` (`0o600`) with `[marketplaces.tinfoil]` and `[plugins."tinfoil@tinfoil"] enabled = true`, strips legacy `plugin_hooks`, and prunes old cache versions. |
| **GitHub Copilot CLI** | `copilot` | `copilot` binary on `PATH` (**binary-only**; no directory fallback) | Managed by `copilot` CLI | Runs `copilot plugin marketplace add openasocket/TinFoil`, then `copilot plugin update tinfoil@tinfoil` (falling back to `install`) via `spawnSync` (`shell: false`). |
| **Cursor IDE / CLI** | `cursor` | `cursor` or `cursor-agent` on `PATH` **or** `$CURSOR_CONFIG_DIR` / `~/.cursor` exists | `plugins/tinfoil/`, `skills/tinfoil*/`, `agents/tinfoil-auditor.md`, `rules/tinfoil.mdc` | Handled by `scripts/cursor-sync.js`: includes `.cursor-plugin/{plugin,marketplace}.json` and idempotently merges 5 hook events (`sessionStart`, `subagentStart`, `beforeSubmitPrompt`, `beforeShellExecution`, `preToolUse`) pointing at `hooks/cursor-adapter.js` into `hooks.json` (`0o600`). |
| **Grok CLI** | `grok` | `grok` binary on `PATH` **or** `~/.grok` exists | `~/.grok/installed-plugins/tinfoil-local` | Prunes duplicate `tinfoil-*` plugin folders, updates `~/.grok/installed-plugins/registry.json` (`0o600`), enables `"tinfoil"` under `[plugins]` in `~/.grok/config.toml` (`0o600`), and respects `CREW_GROK_MODE=skills`. |
| **Antigravity CLI** | `antigravity` | `agy` binary on `PATH` **or** `~/.gemini/config/plugins` exists | `~/.gemini/config/plugins/tinfoil` | Default `skills` mode (1x quota) renames `agents/` → `agents.disabled/` and removes `"agents"` from `plugin.json`; `agents` mode restores `agents/` and sets `"agents": "./agents"`. |
| **Gemini CLI** | `gemini` | `gemini` binary on `PATH` **or** `~/.gemini/extensions` exists | `~/.gemini/extensions/tinfoil` | Copies `gemini-extension.json`, `AGENTS.md`, `skills/`, `engine/`, `hooks/`, and `lib/` atomically. |
| **Pi / Oh My Pi** | `pi` | `pi` or `omp` binary on `PATH` **or** `~/.pi/agent` / `~/.pi/agent/extensions` exists | `~/.pi/agent/extensions/tinfoil` | Syncs `pi-extension/index.js`, `package.json` (`pi` entry), `skills/`, and engine modules. |
| **OpenCode / Kilo Code** | `opencode` | `opencode` or `kilo` binary on `PATH` **or** `~/.config/opencode` exists | `~/.config/opencode/plugins/tinfoil/` + `~/.config/opencode/plugins/tinfoil.mjs` | Full package tree sync plus an atomically written (`0o644`) ESM loader shim `tinfoil.mjs` re-exporting `./tinfoil/.opencode/plugins/tinfoil.mjs`. |

## Crew Application Discovery & §4.5 Registry Registration

Running `node scripts/install-all.js` (non-dry-run) performs atomic §4.5 drop-in registration under `$CREW_CONFIG_DIR` (default `~/.config/crew`):

1. **Validates** `crew-persona.json` with `validatePersonaDescriptor()` and **strips `installerTargets`** before persisting to `$CREW_CONFIG_DIR/registry/personas/tinfoil.json` (`0o600`, parent dir `0o700`) for strict Rust `#[serde(deny_unknown_fields)]` compatibility.
2. **Appends** a canonical presence event (`persona_installed` or `persona_updated`) to `$CREW_CONFIG_DIR/registry/presence.jsonl` (`0o600`, LF-only, `< 4096` UTF-8 bytes, validated by `checkCrewStoreJson` and `containsUuid` for `RT-GATE-01` & `INV-17` compliance).
3. The Crew desktop app and `Crew/scripts/install-crew.js` also auto-discover `TinFoil/crew-persona.json` directly when checked out as a sibling repository or inside `$CREW_CONFIG_DIR/personas/`.

## RT-GATE-10 Installer Safety Guarantees

- **Zero Symlinks & `O_NOFOLLOW`:** Every target path and ancestor is verified with `assertNoAncestorSymlinks`, `assertNotSymlinkIfExists`, and `assertNoSymlinksInTree`; files are written via `writeAtomicNoFollow` and appended via `appendNoFollow`.
- **Atomic Staged Directory Swaps:** `copyTreeSafe` copies into a sibling staging directory and swaps atomically with automatic rollback on failure.
- **Scrubbed Child Environment & No Shell Wraps:** Subprocesses (`git`, `copilot`) run with `shell: false` and strip dangerous env vars (`NODE_OPTIONS`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `GIT_SSH_COMMAND`, `GIT_EXEC_PATH`, `BASH_ENV`, `ENV`, `PROMPT_COMMAND`). On Windows, npm `.cmd` shims are resolved directly to their underlying JS entry point and executed via `process.execPath` — never via `cmd.exe /c`.
