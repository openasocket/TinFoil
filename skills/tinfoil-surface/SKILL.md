---
name: tinfoil-surface
description: "Build code-flow & attack-surface execution graph tracing entry points to sinks and unguarded DAST targets."
argument-hint: "[--out security-audit] [--max-depth 8] [--max-paths 500]"
disable-model-invocation: true
---

# TinFoil Attack-Surface & Execution-Flow Graph (`/tinfoil-surface`)

Trace entry-to-sink invocation chains (`[ENTRY] -> [HOP/GUARD] -> [SINK]`) deterministically to identify genuinely reachable attack surfaces, unguarded privileged sinks, and prioritized DAST probe targets — without mutating any source code.

## Multi-Source Data Fusion & Gap Filling

Run:

```bash
tinfoil graph --repo . --out security-audit
```

`engine/attack-graph.js` automatically fuses every available workspace data source and fills all gaps when some or none are installed:
1. **`rustygraphify-out/graph.json`** (when present): Ingests 20-language tree-sitter symbols and cross-file `calls`/`imports`/`contains`/`inherits`/`references`/`uses` edges, stripping absolute paths via `normalizeRepoRelPath()` (`RT-GATE-01`).
2. **`.neckbeard.json`** (when present): Feeds `boundaries.external`, `boundaries.internal`, and `[ext]->[int]` bridges into `attack-graph.js` (while `architecture.flows` is used only as a fallback DFD in `threat-model.md`).
3. **`.ai-audit/annotations.jsonl` & `.edgelord.json`** (when present): Boosts risk scores for VIBES PRISM `risk_score >= 0.60` files and open red-team breaches.
4. **Zero-Dep Multi-Language Fallback:** When `rustygraphify-out/graph.json` or `.neckbeard.json` is missing (or incomplete), scans JS/TS, Python, Go, Rust, Java/Kotlin, Ruby, PHP, and C# files safely (`O_NOFOLLOW`, bounded) to extract routes/IPC/CLI entries, imports, function calls, auth/validation guards, and dangerous sinks (`sql`, `proc`, `fs`, `http-out`, `serde`, `dom`, `crypto`, `ai`, `env`).

## Emitted Deliverables & Next Steps

- **`security-audit/attack-surface.json`:** Ranked `attackPaths[]` (`AP-001..AP-N`, `unguarded`, `guardsOnPath`, `hops`, `riskScore`), prioritized `dastTargets[]`, `reachableByFile`, `dataSourcesUsed[]`, and `gapsFilled[]`.
- **`security-audit/attack-graph.mmd`:** Mermaid `flowchart LR` visualization of the highest-risk entry-to-sink call chains.
- Feed directly into `/tinfoil-dast` (probing top `dastTargets[]` strictly under Gate 1 loopback/attested scope) and `/tinfoil-audit` (correlating SAST hits against `reachableByFile` to eliminate unreachable static noise).
