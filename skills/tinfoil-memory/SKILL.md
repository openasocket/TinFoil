---
name: tinfoil-memory
description: "Inspect, pin, edit, forget, or reset TinFoil agent memory under $CREW_CONFIG_DIR/memory/agents/tinfoil."
argument-hint: "[inspect|pin --key <k> --value <v>|edit --key <k> --value <v>|forget --key <k>|reset --confirm]"
disable-model-invocation: true
---

# TinFoil Agent Memory (`/tinfoil-memory`)

Manage TinFoil's strictly censored, enclave-aware private memory namespace (`$CREW_CONFIG_DIR/memory/agents/tinfoil`) without leaking secrets, URLs, IPs, emails, or local paths (Crew expansion memory spec §4.3).

## Subcommands

- **`inspect` (default):** Run `tinfoil memory inspect` to list pinned security preferences (preferred scanners, compliance frameworks, waiver policies, default alter-ego) stored under `$CREW_CONFIG_DIR/memory/agents/tinfoil/memory.json`.
- **`pin <preference>`:** Run `tinfoil memory pin --key <key> --value "<preference>"` to record a durable, strictly censored AppSec preference. Rejects any input containing URLs, IPs, emails, local paths, tokens, or raw scanner output (`RT-GATE-01`).
- **`edit` / `forget <key>`:** Run `tinfoil memory edit --key <key> --value "<new>"` or `tinfoil memory forget --key <key>` (`O_NOFOLLOW`, `0o600`).
- **`reset`:** Run `tinfoil memory reset --confirm` after explicit user confirmation.

## Security Rules

- Never store DAST target URLs, `.security-audit/dast-scope.local.json` contents, raw scanner traces, HTTP headers, cookies, or exploit payloads in memory.
- Never write to sibling persona memory namespaces (`$CREW_CONFIG_DIR/memory/agents/<peer>`).
