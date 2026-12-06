---
name: tinfoil-ingest
description: "Ingest SARIF 2.1.0 and ZAP/Burp/Nuclei/Schemathesis/ffuf/Dalfox/sqlmap/SBOM/JUnit reports safely."
argument-hint: "--in <report-path> [--format sarif|zap|burp|nuclei|schemathesis|ffuf|dalfox|sqlmap|nikto|wapiti|sbom|trufflehog|bandit|test-receipt]"
disable-model-invocation: true
---

# TinFoil Universal Scanner Ingestion (`/tinfoil-ingest`)

Normalize, harden, and correlate external scanner outputs without stuffing raw scanner dumps into the LLM context.

## Procedure

1. **Treat All Scanner Outputs as Hostile:** Never paste multi-megabyte SARIF/JSON/XML files into prompts. Always run deterministic parsing via `tinfoil ingest --in <file1> --in <file2> ...` (supports SARIF, ZAP, Burp, Nuclei, Schemathesis, ffuf, Dalfox, sqlmap, Nikto/Wapiti, CycloneDX/SPDX/Trivy/Grype/Syft SBOM, TruffleHog, Bandit JSON, and JUnit/Jest/pytest receipts).
2. **Enforced Hardening:**
   - Rejects files `> 32 MB`, JSON depth `> 32`, and XML documents containing `<!DOCTYPE` or `<!ENTITY` (XXE protection).
   - Strips ASCII control chars and Unicode bidi overrides from every emitted title, path, and summary.
   - Redacts `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, JWTs, and cloud/API secret prefixes before writing deliverables.
3. **Extract Advisories & Correlate with Datasets and Crew Peers:**
   - Automatically extracts `CVE`/`GHSA`/`OSV` advisory IDs and package names/versions from SARIF and SBOM/SCA reports and enriches findings offline from `$CREW_CONFIG_DIR/datasets/` (CISA KEV, EPSS, OSV, and CWE/CAPEC; supports `--enclave` zero-network mode).
   - Enriches findings using `.neckbeard.json` `[ext]->[int]` bridges, `.ai-audit/annotations.jsonl` PRISM scores, `.edgelord.json` open breaches, and attack-graph/SBOM import reachability, deduplicating across tools by SHA-256 fingerprint.
4. **Verify Output:** Report counts by severity and verification tier (`dast-confirmed`, `test-confirmed`, `sast-confirmed`, `static-only`) and list all emitted artifact paths.
