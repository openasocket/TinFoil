---
name: tinfoil-memory
description: "Inspect, pin, edit, forget, or reset TinFoil agent memory under $CREW_CONFIG_DIR/memory/agents/tinfoil."
argument-hint: "[inspect|pin <rule>|edit|forget <id>|reset]"
disable-model-invocation: true
---

# TinFoil Agent Memory (`/tinfoil-memory`)

Manage TinFoil's strictly censored, enclave-aware private memory namespace (`$CREW_CONFIG_DIR/memory/agents/tinfoil`) without leaking secrets, URLs, IPs, emails, or local paths (`docs/11` §4.3).

## Subcommands

- **`inspect` (default):** List pinned security preferences (preferred scanners, compliance frameworks, waiver policies, default alter-ego) stored under `$CREW_CONFIG_DIR/memory/agents/tinfoil/`.
- **`pin <preference>`:** Record a durable, strictly censored AppSec preference (e.g., preferred SARIF rulesets, compliance target such as SOC 2 / HIPAA / CMMC, or default `pete`/`petra` alter-ego). Rejects any input containing URLs, IPs, emails, local paths, tokens, or raw scanner output (`RT-GATE-01`).
- **`edit` / `forget <key>`:** Update or remove an existing pinned memory entry atomically (`O_NOFOLLOW`, `0o600`).
- **`reset`:** Clear all entries in TinFoil's private memory namespace after explicit user confirmation.

## Security Rules

- Never store DAST target URLs, `.security-audit/dast-scope.local.json` contents, raw scanner traces, HTTP headers, cookies, or exploit payloads in memory.
- Never write to sibling persona memory namespaces (`$CREW_CONFIG_DIR/memory/agents/<peer>`).
