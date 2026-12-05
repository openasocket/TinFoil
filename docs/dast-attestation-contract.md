# TinFoil Remote DAST Scope & Authorization Attestation Contract

## 1. Security Principle: Fail-Closed by Default

Active Dynamic Application Security Testing (DAST) sends live HTTP/WebSocket/API probes, fuzz payloads, and authentication tests against a running target. Running DAST through an AI coding agent crosses a critical legal and operational trust boundary: **an untrusted repository, OpenAPI specification, HTTP redirect, or scanner response must NEVER choose or expand the network target.**

TinFoil enforces a two-tier execution lock in deterministic engine code (`engine/dast-gate.js` and `hooks/guard.js`), never by prompt instruction alone.

---

## 2. Tier A — Default Mode: Loopback & Isolated Worktree Only (Zero Config)

With no remote DAST configuration present, TinFoil permits active DAST **only** against:
- Loopback hosts: `127.0.0.1`, `localhost`, `[::1]`
- Preferably bound to an isolated git worktree's ephemeral runtime allocations (`CREW_PORT_BASE`, `CREW_DB_PATH`, `CREW_TMP_DIR` — matching `INV-LLM-06`) or an isolated local container stack so fuzzing never mutates a shared developer database.
- Out-of-scope HTTP redirects (`301`/`302`/`307`/`308`) are blocked across three enforcement layers: `validateRedirectTarget()` in `engine/dast-gate.js`, scanner no-redirect flags in `engine/runner.js` (`nuclei` `-max-redirects 0`, `nikto` `-nofollowredirects`, `sqlmap` `--ignore-redirects`, and `dalfox` omitting `--follow-redirects`), and `hooks/guard.js` blocking `-L`/`--location` on unattested loopback probes.

---

## 3. Tier B — Remote DAST Opt-In (Requires Config Change + Interactive Approval + Attestation Artifact)

Any non-loopback target (staging, QA, preview environment, or explicitly owned sandbox) is **hard-blocked** unless **both** of the following prerequisites exist and pass cryptographic integrity verification:

### Step 1: Explicit Local Scope Configuration (`.security-audit/dast-scope.local.json`)

The user must manually create or edit `.security-audit/dast-scope.local.json` (git-ignored; never committed and never read from `.tinfoil.json` or `.neckbeard.json`):

```json
{
  "schemaVersion": 1,
  "allowedOrigins": [
    "https://staging.example.test"
  ],
  "mode": "passive",
  "maxRps": 5,
  "maxDurationMinutes": 30,
  "excludedPaths": [
    "/logout",
    "/billing",
    "/admin/delete"
  ],
  "owner": "sec-lead@org-handle",
  "ticketRef": "SEC-2026-0412",
  "expiresAtUtc": "2026-12-11T18:00:00Z"
}
```

#### Hard Validation Rules on `dast-scope.local.json`
1. **No symlinks & scope path resolution:** `lstatSync` must confirm a regular file inside the canonical repo root (default `.security-audit/dast-scope.local.json`); `$CREW_CONFIG_DIR/dast-scopes/...` is used only when passed explicitly via `--scope`.
2. **Exact origin allow-list:** Every entry in `allowedOrigins` must parse as an explicit `https://` (or `http://` for local/private lab explicitly opted in) origin with no wildcards (`*`), no userinfo (`user:pass@`), no query/fragment, and no path traversal.
3. **Anti-SSRF & cloud metadata block:** Always reject `169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`, `metadata.google.internal`, `0.0.0.0`, and multicast/broadcast ranges. Reject RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) unless `"allowPrivateNetwork": true` is explicitly set in the local config.
4. **DNS rebinding guard:** Resolve target hostnames twice sequentially before launch (`verifyDnsRebindingGuard()`), validate every resolved IP against the blocklist, and fail closed if the resolved IP sets differ or resolve to loopback/blocked ranges.
5. **Mode enum:** Must be one of:
   - `"passive"` — Safe read-only inspection (headers, TLS, cookies, CSP, CORS, passive spidering; `GET`/`HEAD`/`OPTIONS` only).
   - `"active-safe"` — Non-destructive vulnerability verification probes (auth/IDOR checks, safe reflection checks, rate-limited).
   - `"active-full"` — Full fuzzing & exploitation verification (e.g., ZAP active scan, Nuclei active templates, Schemathesis fuzzing, sqlmap verification).
6. **Mandatory rate, time & clock-skew caps:** `maxRps` must be an integer `1..50` (default `5`), `maxDurationMinutes` an integer `1..120` (default `30`), `expiresAtUtc` a valid future UTC timestamp **at most 7 days** from approval time, and attestation verification enforces a 5-minute maximum forward clock skew (`MAX_CLOCK_SKEW_MS = 5 min`) on `approvedAtUtc`.

---

### Step 2: Mandatory Interactive Human Approval Prompt

Before executing any non-loopback scanner, `engine/dast-gate.js` computes `scopeConfigSha256` (SHA-256 of canonicalized `dast-scope.local.json`) and checks whether a matching, unexpired attestation artifact already exists.

If missing, stale, or mismatched, the engine **halts (`exit 2`)** and presents an explicit approval summary to the user:

```text
[TINFOIL REMOTE DAST APPROVAL REQUIRED]
Target Origin(s): https://staging.example.test
Mode:             active-safe (max 5 req/s, max 30 min)
Excluded Paths:   /logout, /billing, /admin/delete
Declared Owner:   sec-lead@org-handle (ticket: SEC-2026-0412)
Expires (UTC):    2026-12-11T18:00:00Z
Config SHA-256:   <64-hex>
Git Commit/Tree:  <40-hex> / <40-hex>

Confirm you own or hold written authorization to run active-safe DAST
against the exact origin(s) above and generate an Authorization Attestation
Artifact? [explicit user confirmation required]
```

Auto-approval via environment variables, repo config files, or model self-approval is **strictly forbidden** (`Safe` gate non-overridable).

---

### Step 3: Immutable Authorization Attestation Artifacts

Upon explicit human approval, `engine/dast-gate.js` atomically writes two paired artifacts into the run's deliverable directory (e.g., `security-audit/`):

1. **`security-audit/dast-authorization-attestation.json`**
   ```json
   {
     "schemaVersion": 1,
     "kind": "tinfoil-dast-authorization-attestation",
     "approvedBy": "sec-lead@org-handle",
     "approvedAtUtc": "2026-12-04T21:05:00Z",
     "expiresAtUtc": "2026-12-11T18:00:00Z",
     "ticketRef": "SEC-2026-0412",
     "allowedOrigins": ["https://staging.example.test"],
     "mode": "active-safe",
     "maxRps": 5,
     "maxDurationMinutes": 30,
     "excludedPaths": ["/logout", "/billing", "/admin/delete"],
     "gitCommit": "0123456789abcdef0123456789abcdef01234567",
     "gitTree": "fedcba9876543210fedcba9876543210fedcba98",
     "scopeConfigSha256": "<64-hex>",
     "attestationSha256": "<64-hex-over-canonical-body-without-this-field>"
   }
   ```

2. **`security-audit/dast-authorization-attestation.md`**
   - Human-readable Rules of Engagement (RoE) receipt summarizing every field above, with attestation metadata (`approvedBy`, `ticketRef`, `mode`, `attestationSha256`) summarized inline in `security-report.html` / `security-report.pdf` and embedded in `findings.sarif` under `runs[].invocations[].properties.dastAuthorizationAttestation`.

*(Note: Because `dast-authorization-attestation.json` contains target origins, keep it in the run's deliverable folder—which teams may keep local, attach to an audit ticket, or store in a private audit bucket—and **never** copy its target URLs into the root `.tinfoil.json` Crew index store.)*

---

## 4. Runtime Enforcement Checklist (`engine/dast-gate.js`)

Every DAST scanner invocation (`engine/runner.js`) calls `assertDastAuthorized(targetUrl, { repoRoot, scopePath, attestationPath, ... })` before spawning any process:

1. Parse `targetUrl`; if loopback (`127.0.0.1`, `localhost`, `::1`), allow under isolated worktree/local defaults.
2. Otherwise:
   - Verify `dast-scope.local.json` exists, is not a symlink, and passes schema + anti-SSRF checks.
   - Verify `targetUrl.origin` is an exact member of `allowedOrigins` and `targetUrl.pathname` does not match `excludedPaths`.
   - Verify `dast-authorization-attestation.json` exists, is not a symlink, its `scopeConfigSha256` matches the current `dast-scope.local.json`, its `attestationSha256` validates cleanly, `allowedOrigins`/`mode` match, `approvedAtUtc` passes the 5-minute clock-skew check, and `Date.now() < Date.parse(expiresAtUtc)`.
   - Verify DNS resolution of the target host twice sequentially (`verifyDnsRebindingGuard()`) and ensure resolved IP sets match and do not land in loopback/blocked ranges.
3. Pass explicit rate limits (`maxRps`), scanner-level no-redirect flags (`nuclei`, `nikto`, `sqlmap`, `dalfox`), and scanner-level `excludedPaths` flags (`wapiti` `-x`, `schemathesis` `--exclude-path` — while `engine/dast-gate.js` checks `excludedPaths` pre-flight on all target/redirect URLs) via **argument arrays** (`spawnSync(..., { shell: false })`) to the underlying scanner binary.
4. Any failure aborts immediately with a non-zero exit code and logs zero network packets sent.
