# TinFoil SAST/DAST Execution & Universal Scanner Ingestion Specification

## 1. Design Strategy: SARIF-First + Thin Adapters

Attempting to write and maintain 30 bespoke parser engines creates brittle bloat and parser bugs. Instead, TinFoil uses a **two-layer universal ingestion architecture**:

1. **Layer 1 — Hardened SARIF 2.1.0 Core Ingester (`engine/ingest/sarif.js`):**
   One strict, schema-validated SARIF 2.1.0 parser immediately ingests outputs from **20+ industry-standard SAST, SCA, secret, IaC, and modern DAST tools** with zero per-tool parser duplication.
2. **Layer 2 — Thin Normalizer Adapters (`engine/ingest/adapters/*.js`):**
   Small, bounded adapters (`~60–150` LOC each) convert major webapp DAST, proxy, API-fuzzing, SBOM, and test-framework exports that do not speak SARIF natively into the same **Canonical Finding Schema** (`SPEC.md §3.4`).

---

## 2. Supported Tools & Ingestion Matrix

### 2.1 Native SARIF 2.1.0 Tools (Handled Directly by `engine/ingest/sarif.js`)

| Category | Tools Supported via SARIF 2.1.0 |
|---|---|
| **SAST (Multi-Lang & Lang-Specific)** | Semgrep (`--sarif`), CodeQL, Bandit, gosec, Brakeman, ESLint (`@microsoft/eslint-formatter-sarif`), PHPStan / Psalm, SpotBugs / FindSecBugs, Bearer, Snyk Code |
| **SCA & Container / Supply Chain** | Trivy (`--format sarif`), Grype (`-o sarif`), OWASP Dependency-Check (`--format SARIF`), Snyk Open Source, OSV-Scanner (`--format sarif`) |
| **Secret Scanning** | Gitleaks (`-f sarif`), TruffleHog (SARIF converter / JSON adapter) |
| **IaC & Cloud / Container Config** | Checkov (`-o sarif`), tfsec / Trivy Config, Hadolint (`-f sarif`), KICS (`--report-formats sarif`) |
| **DAST (SARIF-Capable)** | Nuclei (`-sarif`), OWASP ZAP (SARIF export / `zap-sarif`) |

### 2.2 Thin Non-SARIF Webapp DAST, Proxy, Fuzzing, SBOM & Test Adapters

| Adapter | Input Format | Key Extracted Signals |
|---|---|---|
| `zap.js` | OWASP ZAP JSON (`traditional-json` / `traditional-json-plus`) & XML | Alert `cweid`, `riskcode`, `confidence`, `instances[].uri/method/param/evidence` |
| `burp.js` | Burp Suite XML issue export | `type`, `name`, `severity`, `confidence`, `path`, `requestresponse` (base64 decoded safely into `.security-audit/raw/`, redacted in deliverables) |
| `nuclei.js` | Nuclei JSONL (`-jsonl`) | `template-id`, `info.severity`, `info.classification.cwe-id/cvss-score`, `matched-at`, `curl-command` (redacted) |
| `schemathesis.js` | Schemathesis JSON / JUnit XML (OpenAPI & GraphQL fuzzing) | Failing endpoint, HTTP method, status code, schema/security check violated, minimized reproducer seed |
| `ffuf.js` | `ffuf` JSON output | Discovered unauthenticated/hidden endpoints, status codes, content lengths (mapped to attack-surface & authz checks) |
| `dalfox.js` | Dalfox JSON (XSS verification) | Verified reflected/DOM XSS parameter, payload context, proof status (`V` verified vs `R` reflected) |
| `sqlmap.js` | `sqlmap` structured JSON / log summary | Confirmed injection technique, parameter, DBMS fingerprint (`dast-confirmed` CWE-89) |
| `nikto-wapiti.js` | Nikto JSON & Wapiti JSON | Webserver misconfig, headers, cookies, injection/traversal alerts |
| `sbom.js` | CycloneDX JSON & SPDX JSON | Component inventory (`purl`), license/version baseline paired with Trivy/Grype/OSV advisories |
| `test-receipt.js` | Playwright / Cypress / pytest / Jest / Vitest / Go test (JUnit XML or JSON) | Dynamic exploit reproducer pass/fail status (`test-confirmed` before fix, `verified-fixed` after fix) |

---

## 3. Cross-Tool Correlation & Dynamic Verification Pipeline

```text
[1. Ingest & Normalize] ──► Canonical Findings (bounded <= 5,000 findings, <= 32 MB/file)
          │
          ▼
[2. Enrich from Crew]   ──► Read .neckbeard.json (boundaries, [ext]->[int] bridges, arch flows)
                            Read .ai-audit/annotations.jsonl (VIBES PRISM risk_score >= 0.60)
                            Read .edgelord.json (existing red-team breaches)
          │
          ▼
[3. Deduplicate]        ──► Merge by fingerprint = SHA-256(canonicalFileOrRoute, cweFamily, sinkOrParam)
                            Preserve all corroborating tools[] and highest verified confidence
          │
          ▼
[4. Active Verification]──► For open High/Critical SAST hits on reachable [ext:http-in] routes:
                            run targeted loopback/attested DAST check or Playwright/HTTP reproducer
                            Upgrade: static-only ──► dast-confirmed / test-confirmed
                            Trace DAST route hits back to source file:line via .neckbeard.json ingress map
          │
          ▼
[5. Deterministic Emit] ──► findings.sarif, findings.json, findings.csv, threat-model.md,
                            security-report.html/.pdf, remediation-handoff.md, .tinfoil.json
```

---

## 4. Non-Negotiable `Safe` Gate Rules for Scanner Execution & Ingestion

1. **Untrusted Input Posture:** Every scanner export (SARIF, JSON, XML, JUnit) and every live HTTP response from DAST is treated as **adversarial input**.
   - **XML hardening:** Disable DTDs, external entities (`XXE`), and entity expansion bombs in every XML parser (`burp.js`, `zap.js`, JUnit). Reject any XML document containing `<!DOCTYPE` or `<!ENTITY`.
   - **Memory & size bounds:** Cap individual ingested files at `32 MB` (`MAX_INGEST_BYTES`), total findings per run at `5,000` (`MAX_FINDINGS`), and JSON nesting depth at `32` so malformed or zip-bombed reports cannot OOM the process.
   - **Prompt-injection & control-char defense:** Parse and correlate strictly inside deterministic Node.js engine scripts—never stuff raw multi-megabyte scanner JSON or scraped HTML directly into LLM prompts. Strip ASCII control chars and Unicode bidi overrides (`U+202A..U+202E`, `U+2066..U+2069`, `U+FEFF`) from every emitted title, path, and summary.
   - **Never let scanner data choose commands or URLs:** Parsed scanner strings may never be passed to a shell, used as URLs for further requests without passing `dast-gate.js`, or written into `$CREW_CONFIG_DIR` memory.
2. **Safe Tool Invocation (`engine/runner.js`):**
   - Always invoke binaries via `execFileSync` / `spawn` with **argument arrays** and `shell: false`.
   - Auto-detect already-installed tools on `PATH` (or an explicitly configured pinned container runner). Report missing tools cleanly under `Not checked:`.
   - **Never silently download or install scanners** (`curl | sh`, `brew install`, `pip install`, `docker pull`) without explicit user confirmation.
3. **Secret & Token Redaction:**
   - Redact `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, JWTs, and known token prefixes (`AKIA`, `ghp_`, `sk-`, etc.) before writing any evidence snippet into `security-audit/` deliverables (`findings.sarif`, `security-report.html`, `remediation-handoff.md`).
   - Keep unredacted debugging captures strictly inside git-ignored `.security-audit/raw/` with `0o600` file permissions.
