# Installing TinFoil Across All 9 Harnesses & the Crew Application

**TinFoil** (`Paranoid Pete` ↔ `Paranoid Petra`) is a self-describing §4.5 Crew Universe DomainCraft persona (`crew-persona.json`) with zero external runtime dependencies (`Node.js >= 18`).

## Quick Install & Package Entry Points

`package.json` exposes four install/check npm scripts (alongside `npm test`) and three CLI binaries:
- **Install/Check Scripts:** `npm run sync`, `npm run install:all` (both execute `node scripts/install-all.js`), `npm run install:tools` (opt-in cross-platform local scanner/dataset installer `node scripts/install-tools.js`), and `npm run check:tools` (`node scripts/install-tools.js --check --datasets --rules-sync`).
- **Binaries (`package.json` `bin`):** `tinfoil` (`./engine/cli.js`), `tinfoil-sync` (`./scripts/install-all.js`), and `tinfoil-install-tools` (`./scripts/install-tools.js`).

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
| `CREW_CONFIG_DIR` | `~/.config/crew` | Overrides Crew registry (`registry/personas/tinfoil.json`, `registry/presence.jsonl`), TinFoil enclave memory (`memory/agents/tinfoil/memory.json`), and offline datasets/mirrors (`datasets/<id>/`). |
| `CREW_ENCLAVE` | _(unset)_ | When set to `1`/`true`/`yes`, enforces air-gapped enclave mode across `engine/cli.js`, `engine/datasets.js`, `engine/mcp-advisory.js`, and `scripts/install-tools.js` (refuses remote installs/syncs and remote advisory connectors; verifies local SHA-256 bundles only). |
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

1. **Validates** `crew-persona.json` with `validatePersonaDescriptor()` — including the optional repo-level `"tooling"` auto-discovery block (`engine`: `engine/cli.js`, `toolInstaller`: `scripts/install-tools.js`, `datasets`: `["cisa-kev-epss", "osv-rustsec", "mitre-cwe-capec", "semgrep-rules", "nuclei-templates"]`, `foundryBuiltins`: `[]`, enforcing strictly repo-relative non-traversal paths via `hooks/ensemble.js`) — and **strips both `installerTargets` and `tooling`** before persisting `$CREW_CONFIG_DIR/registry/personas/tinfoil.json` (`0o600`, parent dir `0o700`) for strict Rust `#[serde(deny_unknown_fields)]` compatibility.
2. **Appends** a canonical presence event (`persona_installed` or `persona_updated`) to `$CREW_CONFIG_DIR/registry/presence.jsonl` (`0o600`, LF-only, `< 4096` UTF-8 bytes, validated by `checkCrewStoreJson` and `containsUuid` for `RT-GATE-01` & `INV-17` compliance).
3. The Crew desktop app and `Crew/scripts/install-crew.js` also auto-discover `TinFoil/crew-persona.json` (and its repo-relative `"tooling"` paths) directly when checked out as a sibling repository or inside `$CREW_CONFIG_DIR/personas/`.

## Optional Local Scanner, Dataset & Pinned Rules-Mirror Installer (`scripts/install-tools.js` — macOS / Linux / Windows)

TinFoil **never** silently installs missing scanners or syncs remote datasets during audits (`engine/runner.js` and `engine/datasets.js` report missing tools/datasets under `Not checked:`). When you want to inspect or explicitly install the 20 supported SAST, SCA, secret, IaC, and DAST scanners — or verify/sync offline `$CREW_CONFIG_DIR/datasets/` bundles (`cisa-kev-epss`, `osv-rustsec`, `mitre-cwe-capec`) and pinned local rule mirrors (`semgrep-rules`, `nuclei-templates`) — across **macOS**, **Linux**, or **Windows**, use `scripts/install-tools.js` (strict `shell: false`, zero `curl | sh` or `wget | sh`, scrubbed child environment):

```bash
# Check installed scanners + local SHA-256 status of offline datasets & pinned rule mirrors (zero mutations):
node scripts/install-tools.js --check --datasets --rules-sync
# or: npm run check:tools

# Compact <= 8 KiB machine-readable status / dry-run plan for tools, datasets, and rule mirrors:
node scripts/install-tools.js --check --datasets --rules-sync --json
node scripts/install-tools.js --dry-run --datasets --rules-sync --json

# Air-gapped enclave verification (refuses all remote installs/syncs; verifies local SHA-256 bundles only):
node scripts/install-tools.js --check --datasets --rules-sync --enclave --json

# Sync offline exploit-intel datasets & pinned Semgrep/Nuclei mirrors via `crew datasets sync` (shell: false):
node scripts/install-tools.js --datasets --rules-sync

# Install all missing scanners for your OS (macOS: brew/uv/pipx/go; Linux: uv/pipx/brew/go/apt/dnf/pacman/snap; Windows: winget/scoop/choco/uv/go):
node scripts/install-tools.js
# or: npm run install:tools

# Install only static/SCA/secret/IaC scanners, specific tools, or standalone crew-graph (solo mode):
node scripts/install-tools.js --category static
node scripts/install-tools.js --tools semgrep,trivy,gitleaks,nuclei
node scripts/install-tools.js --tools crew-graph
# (Uses SHA-256-verified prebuilt release binary from https://github.com/openasocket/crew-graph or --from-source via cargo;
#  automatically defers to crew-flashmob when $CREW_CONFIG_DIR/graph-owner.json has owner="crew-flashmob".)

# Linux user-space only (skip sudo/system package managers):
node scripts/install-tools.js --no-sudo

# Machine-readable dry-run plan for any OS (darwin | linux | win32):
node scripts/install-tools.js --dry-run --json --platform win32
```

- **Offline Dataset & Mirror Layout (`$CREW_CONFIG_DIR/datasets/<id>/`):** When `crew` is on `PATH`, `--datasets` and `--rules-sync` invoke `crew datasets sync` with `shell: false`; when `crew` is absent, the installer emits safe manual-required instructions with zero shell pipes. Under `--enclave` or `CREW_ENCLAVE=1`, any remote sync is refused and local bundles are verified strictly by SHA-256 (`crypto.timingSafeEqual`).
- **Optional Read-Only Online Advisory Env Vars (`INV-16`):** Outside enclave mode, optional read-only advisory connectors (`engine/mcp-advisory.js`: `github-advisory`, `osv-api`, `nvd-api`) only accept environment variable names (`GITHUB_TOKEN`, `NVD_API_KEY`, `OSV_API_TOKEN`) exported in your local shell or secret manager — inline tokens in config files are hard-rejected, and all remote connectors are hard-blocked under `--enclave` / `CREW_ENCLAVE=1`.

## RT-GATE-10 Installer Safety Guarantees

- **Zero Symlinks & `O_NOFOLLOW`:** Every target path and ancestor is verified with `assertNoAncestorSymlinks`, `assertNotSymlinkIfExists`, and `assertNoSymlinksInTree`; files are written via `writeAtomicNoFollow` and appended via `appendNoFollow`.
- **Atomic Staged Directory Swaps:** `copyTreeSafe` copies into a sibling staging directory and swaps atomically with automatic rollback on failure.
- **Scrubbed Child Environment, Zero Shell Pipes & Chrome/CDP Guardrails:** Subprocesses in `scripts/install-all.js` and `scripts/install-tools.js` (`git`, `copilot`, `crew`, package managers) run with `shell: false` (zero `curl | sh` or `wget | sh`) and strip dangerous env vars (`NODE_OPTIONS`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `GIT_SSH_COMMAND`, `GIT_EXEC_PATH`, `BASH_ENV`, `ENV`, `PROMPT_COMMAND`). On Windows, npm `.cmd` shims are resolved directly to their underlying JS entry point and executed via `process.execPath` — never via `cmd.exe /c`. Any headless Chrome/CDP launch arguments validated across `engine/` and `scripts/` enforce `--use-mock-keychain`, `--password-store=basic`, and loopback CDP binding (`engine/config-validator.js`).
