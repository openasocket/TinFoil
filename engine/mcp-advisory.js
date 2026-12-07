'use strict';
// Optional Read-Only MCP / API Advisory Fencing Module (engine/mcp-advisory.js).
//
// Defines read-only advisory connector templates aligned with Crew's mcp_connectors.rs
// (`github-advisory`, `osv-api`, `nvd-api`), enforces INV-16 zero-secret configuration
// validation and `--enclave` / `CREW_ENCLAVE=1` hard-blocking with offline dataset
// fallback directives, and fences untrusted external advisory payloads inside
// `<untrusted_external_human_data source="...">...</untrusted_external_human_data>`
// with <= 8 KiB UTF-8 caps, control/bidi stripping, secret redaction, nested closing-tag
// neutralization, and `[CREW-*]` / `[TINFOIL-*]` wire-tag smuggling neutralization.

const {
  CONTROL_OR_BIDI_TEST_RE,
  checkCrewStoreJson,
  containsUuid,
  findSensitiveMatch,
  foldHomoglyphsNfkc,
  redactEvidence,
  sanitizeText,
  stripControlAndBidi,
} = require('../lib/censor');
const {
  assertJsonDepth,
  isPlainObject,
} = require('../lib/fs-safe');

const MAX_ADVISORY_RESPONSE_BYTES = 8192; // 8 KiB hard context budget
const MIN_FENCE_MAX_BYTES = 128;
const MAX_CONFIG_DEPTH = 12;
const MAX_FIXED_POINT_PASSES = 16;

const FENCE_TAG_NAME = 'untrusted_external_human_data';
const OFFLINE_DATASETS_DIR = '$CREW_CONFIG_DIR/datasets/';

// Control & bidi chars stripped from advisory payloads while preserving `\n` line structure.
// Mirrors lib/censor.js CONTROL_AND_BIDI_RE minus `\n` (0x0a), with `\r` and `\t` normalized separately.
const PAYLOAD_CONTROL_AND_BIDI_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u00AD\u034F\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\u2800\u3164\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}]/gu;

const ENV_VAR_NAME_RE = /^[A-Z][A-Z0-9_]{1,63}$/;
const AWS_KEY_LIKE_RE = /^(?:AKIA|ASIA)[A-Z0-9]{16}$/;
const TOOL_NAME_RE = /^[a-z][a-z0-9_.:-]{0,63}$/i;
const CREDENTIAL_URL_RE = /:\/\/[^/\s:@]+:[^/\s@]+@/;
const SAFE_SOURCE_CHARS_RE = /[^a-zA-Z0-9._:-]+/g;

const PROTO_POLLUTION_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

// Config keys that MUST NEVER hold inline credentials or literal secrets (INV-16).
const FORBIDDEN_SECRET_CONFIG_KEYS = new Set([
  'token',
  'accesstoken',
  'access_token',
  'refreshtoken',
  'refresh_token',
  'bearertoken',
  'bearer_token',
  'bearer',
  'apikey',
  'api_key',
  'secret',
  'secrets',
  'clientsecret',
  'client_secret',
  'password',
  'passwd',
  'passphrase',
  'pwd',
  'authorization',
  'auth',
  'authheader',
  'auth_header',
  'cookie',
  'cookies',
  'privatekey',
  'private_key',
  'credentials',
  'credential',
  'headers',
  'xapikey',
  'x_api_key',
  'xauthtoken',
  'x_auth_token',
  'sessiontoken',
  'session_token',
  'github_token',
  'githubtoken',
  'gh_token',
  'ghtoken',
  'nvd_api_key',
  'nvdapikey',
  'osv_api_token',
  'osvapitoken',
]);

// Config keys that must never smuggle mutating capabilities.
const EXTRA_TOOL_SCOPE_KEYS = Object.freeze([
  'tools',
  'allowedTools',
  'toolScopes',
  'scopes',
  'permissions',
  'writeTools',
  'mutatingTools',
]);

// Mutating tool / scope verbs rejected fail-closed regardless of allowlist.
const MUTATING_SCOPE_TOKEN_RE = /(?:^|[_.:/\s-])(write|create|update|delete|del|remove|rm|drop|patch|put|push|merge|commit|publish|close|reopen|approve|dismiss|edit|set|modify|mutate|exec|execute|run|shell|eval|admin|sudo|grant|revoke|upload|deploy|trigger|comment|assign|label|fork|transfer|archive|purge|wipe|destroy|rw|readwrite)(?:$|[_.:/\s-])/i;

const FORBIDDEN_HTTP_METHODS = new Set(['PUT', 'PATCH', 'DELETE', 'CONNECT', 'TRACE']);

// Reserved framing tags neutralized inside external advisory payloads (Crew memory.rs parity).
const RESERVED_FRAMING_TAG_NAMES = Object.freeze([
  'untrusted_external_human_data',
  'untrusted_cross_effort_data',
  'untrusted_event_data',
  'crew_memory',
  'executive_nudge',
]);
const RESERVED_FRAMING_TAG_SET = new Set(RESERVED_FRAMING_TAG_NAMES);
const RESERVED_FRAMING_TAG_RE = /<[\s]{0,16}\/?[\s]{0,16}(?:untrusted_external_human_data|untrusted_cross_effort_data|untrusted_event_data|crew_memory|executive_nudge)(?:\b[^<>]{0,512}>|\b|$)/gi;

// Crew / TinFoil / sibling persona wire-tag prefixes neutralized inside untrusted payloads.
const WIRE_TAG_PREFIX_RE = /^(?:crew|tinfoil|neckbeard|edgelord|redline|rainmaker|vibes|dynamic|flashmob|safe-gate|safegate|sloptimize|soupnazi|benchmark|persona|enclave|handoff)(?:[-_\u2010-\u2015\u2212][a-z0-9_-]*|\b)/i;
const DYNAMIC_ENVELOPE_ATTR_RE = /^[a-z]{2,}(?:[-_\u2010-\u2015\u2212][a-z]{2,})+\s+(?:[a-z0-9_-]+=[^\s\]]+)/i;

// Read-only advisory connector templates aligned with Crew's mcp_connectors.rs.
const ADVISORY_CONNECTOR_TEMPLATES = Object.freeze({
  'github-advisory': Object.freeze({
    id: 'github-advisory',
    kind: 'mcp-readonly',
    description: 'Read-only GitHub Security Advisory (GHSA) lookup connector',
    readOnly: true,
    readOnlyToolsAllowlist: Object.freeze([
      'get_advisory',
      'list_advisories',
      'search_advisories',
      'get_vulnerability_alerts',
    ]),
    requiredEnvVars: Object.freeze(['GITHUB_TOKEN']),
    optionalEnvVars: Object.freeze([]),
    enclaveAllowed: false,
    maxResponseBytes: MAX_ADVISORY_RESPONSE_BYTES,
    offlineDatasetFallback: '$CREW_CONFIG_DIR/datasets/osv-rustsec/',
  }),
  'osv-api': Object.freeze({
    id: 'osv-api',
    kind: 'api-readonly',
    description: 'Read-only OSV vulnerability advisory query connector',
    readOnly: true,
    readOnlyToolsAllowlist: Object.freeze([
      'query_osv',
      'get_vulnerability',
      'query_batch_osv',
    ]),
    requiredEnvVars: Object.freeze([]),
    optionalEnvVars: Object.freeze(['OSV_API_TOKEN']),
    enclaveAllowed: false,
    maxResponseBytes: MAX_ADVISORY_RESPONSE_BYTES,
    offlineDatasetFallback: '$CREW_CONFIG_DIR/datasets/osv-rustsec/',
  }),
  'nvd-api': Object.freeze({
    id: 'nvd-api',
    kind: 'api-readonly',
    description: 'Read-only NVD CVE 2.0 advisory lookup connector',
    readOnly: true,
    readOnlyToolsAllowlist: Object.freeze([
      'get_cve',
      'search_cves',
      'get_cve_history',
    ]),
    requiredEnvVars: Object.freeze(['NVD_API_KEY']),
    optionalEnvVars: Object.freeze([]),
    enclaveAllowed: false,
    maxResponseBytes: MAX_ADVISORY_RESPONSE_BYTES,
    offlineDatasetFallback: '$CREW_CONFIG_DIR/datasets/cisa-kev-epss/',
  }),
});

const SUPPORTED_CONNECTOR_IDS = Object.freeze(Object.keys(ADVISORY_CONNECTOR_TEMPLATES));

function getAdvisoryConnectorTemplate(id) {
  const key = String(id || '').trim().toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(ADVISORY_CONNECTOR_TEMPLATES, key)) {
    return null;
  }
  const tpl = ADVISORY_CONNECTOR_TEMPLATES[key];
  return {
    ...tpl,
    readOnlyToolsAllowlist: [...tpl.readOnlyToolsAllowlist],
    requiredEnvVars: [...tpl.requiredEnvVars],
    optionalEnvVars: [...tpl.optionalEnvVars],
  };
}

function listAdvisoryConnectorTemplates() {
  return SUPPORTED_CONNECTOR_IDS.map((id) => getAdvisoryConnectorTemplate(id));
}

// Fail-closed enclave detection: either explicit `{ enclave: true }` OR `CREW_ENCLAVE=1|true|yes` activates enclave.
function isEnclaveActive(options = {}) {
  if (options && options.enclave === true) return true;
  const env = (options && options.env) || process.env;
  const raw = String((env && env.CREW_ENCLAVE) || '').trim().toLowerCase();
  return raw === '1' || raw === 'true' || raw === 'yes';
}

function buildOfflineFallbackDirective(template) {
  const datasetPath = (template && template.offlineDatasetFallback) || OFFLINE_DATASETS_DIR;
  const idLabel = (template && template.id) || 'remote-advisory';
  return {
    directive: `Remote advisory connector "${idLabel}" is hard-blocked in enclave mode. Use offline SHA-256-verified datasets under ${OFFLINE_DATASETS_DIR} (fallback: ${datasetPath}).`,
    datasetsDir: OFFLINE_DATASETS_DIR,
    datasetPath,
  };
}

function safeErrorLabel(raw, maxLen = 40) {
  const cleaned = sanitizeText(redactEvidence(String(raw ?? '')).text, maxLen);
  if (!cleaned || findSensitiveMatch(cleaned) || containsUuid(cleaned)) {
    return '[redacted]';
  }
  return cleaned;
}

function addError(errors, code, message) {
  if (!errors.some((e) => e.code === code && e.message === message)) {
    errors.push({ code, message });
  }
}

function isSecretLiteralString(raw) {
  const str = String(raw ?? '');
  if (!str) return null;
  if (str.includes('\0')) return 'nul-byte';
  if (CREDENTIAL_URL_RE.test(str)) return 'credential-url';
  const sensitive = findSensitiveMatch(str);
  if (sensitive) return sensitive.kind;
  const redacted = redactEvidence(str);
  if (redacted.hadSecrets) return 'redacted-secret';
  if (containsUuid(str)) return 'uuid-token';
  const folded = foldHomoglyphsNfkc(stripControlAndBidi(str));
  if (CREDENTIAL_URL_RE.test(folded)) return 'credential-url';
  if (/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b/i.test(folded)) return 'bearer-token';
  if (/\b(?:password|passwd|passphrase|secret|token|api[_-]?key|bearer|cookie|authorization)\s*[:=]\s*\S+/i.test(folded)) {
    return 'secret-kv';
  }
  return null;
}

const MAX_CONFIG_NODES = 50000;

// Walks the entire config object to detect prototype keys, NULs, forbidden secret fields,
// literal env values, or embedded secret literals in any string field (INV-16).
function scanConfigForSecrets(node, errors, pathParts = [], depth = 0, state = { seen: new WeakSet(), visited: 0 }) {
  if (depth > MAX_CONFIG_DEPTH) {
    addError(errors, 'INVALID_CONFIG', `Connector config exceeds maximum nesting depth (${MAX_CONFIG_DEPTH})`);
    return;
  }
  state.visited += 1;
  if (state.visited > MAX_CONFIG_NODES) {
    addError(errors, 'INVALID_CONFIG', `Connector config exceeds maximum node count (${MAX_CONFIG_NODES})`);
    return;
  }
  if (node === null || node === undefined) return;

  if (typeof node === 'string') {
    const kind = isSecretLiteralString(node);
    if (kind) {
      const loc = pathParts.length > 0 ? safeErrorLabel(pathParts.join('.'), 48) : 'config';
      addError(
        errors,
        'INV16_SECRET_LITERAL',
        `Embedded secret or sensitive literal (${kind}) rejected at "${loc}" (INV-16: reference env var names only)`
      );
    }
    return;
  }

  if (typeof node === 'object') {
    if (state.seen.has(node)) {
      addError(errors, 'INVALID_CONFIG', 'Circular reference detected in connector config');
      return;
    }
    state.seen.add(node);
    try {
      if (Array.isArray(node)) {
        for (let i = 0; i < node.length; i += 1) {
          if (state.visited > MAX_CONFIG_NODES) break;
          scanConfigForSecrets(node[i], errors, pathParts.concat(String(i)), depth + 1, state);
        }
        return;
      }

      for (const key of Object.keys(node)) {
        if (state.visited > MAX_CONFIG_NODES) break;
        if (PROTO_POLLUTION_KEYS.has(key)) {
          addError(errors, 'INVALID_CONFIG', 'Forbidden prototype key in connector config');
          continue;
        }
        if (key.includes('\0') || CONTROL_OR_BIDI_TEST_RE.test(key)) {
          addError(errors, 'INVALID_CONFIG', 'Control or NUL character forbidden in connector config key');
          continue;
        }

        const normKey = key.toLowerCase().replace(/[^a-z0-9_]/g, '');
        const val = node[key];

        if (FORBIDDEN_SECRET_CONFIG_KEYS.has(normKey)) {
          // Reject any non-empty value placed in a secret-bearing field (INV-16).
          const isEmpty = val === undefined || val === null || val === '' ||
            (Array.isArray(val) && val.length === 0) ||
            (isPlainObject(val) && Object.keys(val).length === 0);
          if (!isEmpty) {
            addError(
              errors,
              'INV16_SECRET_LITERAL',
              `Forbidden credential field "${safeErrorLabel(key, 32)}" rejected (INV-16: declare env var names in requiredEnvVars only)`
            );
            continue;
          }
        }

        // Reject inline `env: { VAR: "literal-secret" }` maps (env var names only!).
        if (normKey === 'env' && isPlainObject(val)) {
          const entries = Object.entries(val);
          if (entries.length > 0) {
            addError(
              errors,
              'INV16_SECRET_LITERAL',
              'Inline "env" value map rejected (INV-16: list env var names in requiredEnvVars/optionalEnvVars only)'
            );
            continue;
          }
        }

        // Check the key name itself against secret literals
        const keyKind = isSecretLiteralString(key);
        if (keyKind) {
          addError(
            errors,
            'INV16_SECRET_LITERAL',
            `Embedded secret or sensitive literal (${keyKind}) rejected in config key (INV-16)`
          );
          continue;
        }

        scanConfigForSecrets(val, errors, pathParts.concat(key), depth + 1, state);
      }
    } finally {
      state.seen.delete(node);
    }
  }
}

function validateEnvVarList(rawList, fieldName, errors) {
  if (rawList === undefined) return null;
  if (!Array.isArray(rawList)) {
    addError(errors, 'INVALID_ENV_VARS', `"${fieldName}" must be an array of environment variable names`);
    return [];
  }
  const clean = [];
  const seen = new Set();
  for (const item of rawList) {
    if (typeof item !== 'string') {
      addError(errors, 'INVALID_ENV_VARS', `"${fieldName}" entries must be environment variable name strings`);
      continue;
    }
    const trimmed = item.trim();
    const secretKind = isSecretLiteralString(trimmed);
    if (secretKind || AWS_KEY_LIKE_RE.test(trimmed)) {
      addError(
        errors,
        'INV16_SECRET_LITERAL',
        `Literal credential rejected inside "${fieldName}" (INV-16: reference env var names only)`
      );
      continue;
    }
    if (!ENV_VAR_NAME_RE.test(trimmed)) {
      addError(
        errors,
        'INVALID_ENV_VAR_NAME',
        `Invalid env var name in "${fieldName}": must match ^[A-Z][A-Z0-9_]{1,63}$`
      );
      continue;
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      clean.push(trimmed);
    }
  }
  return clean;
}

function isMutatingToolScope(rawTool) {
  const s = foldHomoglyphsNfkc(stripControlAndBidi(String(rawTool ?? ''))).trim();
  if (!s) return false;
  if (s.includes('*') || s.toLowerCase() === 'all') return true;
  return MUTATING_SCOPE_TOKEN_RE.test(s);
}

function validateToolScopes(config, template, errors) {
  if (config.readOnly === false || config.allowMutations === true || config.writeAccess === true) {
    addError(errors, 'MUTATING_SCOPE_REJECTED', 'Advisory connectors must be strictly read-only');
  }

  if (config.methods !== undefined) {
    if (!Array.isArray(config.methods)) {
      addError(errors, 'MUTATING_SCOPE_REJECTED', '"methods" must be an array of read-only HTTP methods');
    } else {
      for (const rawMethod of config.methods) {
        const m = String(rawMethod || '').trim().toUpperCase();
        if (FORBIDDEN_HTTP_METHODS.has(m) || (m !== 'GET' && m !== 'HEAD' && m !== 'POST')) {
          addError(
            errors,
            'MUTATING_SCOPE_REJECTED',
            `Mutating or disallowed HTTP method "${safeErrorLabel(m, 16)}" rejected for read-only advisory connector`
          );
        }
      }
    }
  }

  if (config.method !== undefined) {
    const m = typeof config.method === 'string' ? config.method.trim().toUpperCase() : '';
    if (!m || FORBIDDEN_HTTP_METHODS.has(m) || (m !== 'GET' && m !== 'HEAD' && m !== 'POST')) {
      addError(
        errors,
        'MUTATING_SCOPE_REJECTED',
        `Mutating or disallowed HTTP method "${safeErrorLabel(m || 'invalid', 16)}" rejected for read-only advisory connector`
      );
    }
  }

  const allowSet = template ? new Set(template.readOnlyToolsAllowlist) : new Set();

  const validateList = (rawList, fieldName) => {
    if (!Array.isArray(rawList)) {
      addError(errors, 'INVALID_TOOL_LIST', `"${fieldName}" must be an array of read-only tool names`);
      return [];
    }
    const accepted = [];
    const seen = new Set();
    for (const rawTool of rawList) {
      if (typeof rawTool !== 'string' || !rawTool.trim()) {
        addError(errors, 'INVALID_TOOL_LIST', `"${fieldName}" entries must be non-empty strings`);
        continue;
      }
      const trimmed = rawTool.trim();
      if (CONTROL_OR_BIDI_TEST_RE.test(trimmed)) {
        addError(errors, 'INVALID_TOOL_LIST', `Control or bidi character rejected in "${fieldName}"`);
        continue;
      }
      if (isMutatingToolScope(trimmed)) {
        addError(
          errors,
          'MUTATING_TOOL_REJECTED',
          `Mutating tool or scope "${safeErrorLabel(trimmed, 48)}" rejected in "${fieldName}"`
        );
        continue;
      }
      if (!TOOL_NAME_RE.test(trimmed)) {
        addError(
          errors,
          'INVALID_TOOL_LIST',
          `Malformed tool name "${safeErrorLabel(trimmed, 48)}" rejected in "${fieldName}"`
        );
        continue;
      }
      if (template && !allowSet.has(trimmed)) {
        addError(
          errors,
          'TOOL_NOT_ALLOWLISTED',
          `Tool "${safeErrorLabel(trimmed, 48)}" is not in the read-only allowlist for "${template.id}"`
        );
        continue;
      }
      if (!seen.has(trimmed)) {
        seen.add(trimmed);
        accepted.push(trimmed);
      }
    }
    return accepted;
  };

  let validatedAllowlist = template ? [...template.readOnlyToolsAllowlist] : [];
  if (config.readOnlyToolsAllowlist !== undefined) {
    validatedAllowlist = validateList(config.readOnlyToolsAllowlist, 'readOnlyToolsAllowlist');
    if (Array.isArray(config.readOnlyToolsAllowlist) && config.readOnlyToolsAllowlist.length === 0) {
      addError(errors, 'INVALID_TOOL_LIST', '"readOnlyToolsAllowlist" must include at least one allowlisted read-only tool');
    }
  }

  for (const extraKey of EXTRA_TOOL_SCOPE_KEYS) {
    if (config[extraKey] !== undefined) {
      validateList(config[extraKey], extraKey);
    }
  }

  return validatedAllowlist;
}

/**
 * Validates an optional read-only MCP/API advisory connector config.
 *
 * Enforces:
 * - Known read-only connector template (`github-advisory`, `osv-api`, `nvd-api`).
 * - INV-16 zero-secret policy via `lib/censor.js` (env var names ONLY, zero embedded literals).
 * - Strict read-only tool scope allowlisting (rejects mutating tools/scopes/methods).
 * - Response byte cap `<= 8192` UTF-8 bytes.
 * - Hard-block under `--enclave` or `CREW_ENCLAVE=1`, returning a clean offline fallback
 *   directive pointing to `$CREW_CONFIG_DIR/datasets/`.
 */
function validateAdvisoryConnectorConfig(config, options = {}) {
  const enclave = isEnclaveActive(options);
  const errors = [];

  if (!isPlainObject(config)) {
    addError(errors, 'INVALID_CONFIG', 'Connector config must be a plain JSON object');
    return {
      valid: false,
      ok: false,
      enclave,
      blockedByEnclave: false,
      connectorId: null,
      errors,
      offlineFallback: enclave ? buildOfflineFallbackDirective(null) : null,
      sanitizedConfig: null,
    };
  }

  try {
    assertJsonDepth(config, MAX_CONFIG_DEPTH);
  } catch {
    addError(errors, 'INVALID_CONFIG', `Connector config exceeds maximum nesting depth (${MAX_CONFIG_DEPTH})`);
    return {
      valid: false,
      ok: false,
      enclave,
      blockedByEnclave: false,
      connectorId: null,
      errors,
      offlineFallback: enclave ? buildOfflineFallbackDirective(null) : null,
      sanitizedConfig: null,
    };
  }

  // 1. Identify template
  const rawId = typeof config.id === 'string' ? config.id.trim().toLowerCase() : '';
  const template = Object.prototype.hasOwnProperty.call(ADVISORY_CONNECTOR_TEMPLATES, rawId)
    ? ADVISORY_CONNECTOR_TEMPLATES[rawId]
    : null;
  if (!template) {
    addError(
      errors,
      'UNKNOWN_CONNECTOR',
      `Unsupported advisory connector "${safeErrorLabel(config.id, 32)}". Expected one of: ${SUPPORTED_CONNECTOR_IDS.join(', ')}`
    );
  }

  // 2. INV-16 deep secret & credential scan across entire config object
  scanConfigForSecrets(config, errors);

  // 3. Env var declarations (env var names ONLY)
  const reqVars = validateEnvVarList(config.requiredEnvVars, 'requiredEnvVars', errors);
  const optVars = validateEnvVarList(config.optionalEnvVars, 'optionalEnvVars', errors);

  // 4. Read-only tool scope validation
  const validatedTools = validateToolScopes(config, template, errors);

  // 5. Enclave policy & hard-block
  if (config.enclaveAllowed === true) {
    addError(errors, 'ENCLAVE_POLICY_VIOLATION', 'Remote advisory connectors cannot set enclaveAllowed=true');
  }

  const enabled = config.enabled !== false;
  let blockedByEnclave = false;
  let offlineFallback = enclave ? buildOfflineFallbackDirective(template) : null;
  if (enclave && enabled) {
    blockedByEnclave = true;
    addError(
      errors,
      'ENCLAVE_REMOTE_BLOCKED',
      `Remote advisory connector blocked under enclave mode; use offline datasets under ${OFFLINE_DATASETS_DIR}`
    );
  }

  // 6. Response byte cap (`<= 8192`)
  let maxResponseBytes = template ? template.maxResponseBytes : MAX_ADVISORY_RESPONSE_BYTES;
  if (config.maxResponseBytes !== undefined) {
    const parsed = Number(config.maxResponseBytes);
    if (!Number.isInteger(parsed) || parsed < MIN_FENCE_MAX_BYTES || parsed > MAX_ADVISORY_RESPONSE_BYTES) {
      addError(
        errors,
        'MAX_RESPONSE_BYTES_INVALID',
        `maxResponseBytes must be an integer between ${MIN_FENCE_MAX_BYTES} and ${MAX_ADVISORY_RESPONSE_BYTES}`
      );
    } else {
      maxResponseBytes = parsed;
    }
  }

  const valid = errors.length === 0;
  const sanitizedConfig = (valid && template)
    ? {
        id: template.id,
        kind: template.kind,
        enabled,
        readOnly: true,
        readOnlyToolsAllowlist: validatedTools,
        requiredEnvVars: reqVars !== null ? reqVars : [...template.requiredEnvVars],
        optionalEnvVars: optVars !== null ? optVars : [...template.optionalEnvVars],
        enclaveAllowed: false,
        maxResponseBytes,
        offlineDatasetFallback: template.offlineDatasetFallback,
      }
    : null;

  const result = {
    valid,
    ok: valid,
    enclave,
    blockedByEnclave,
    connectorId: template ? template.id : null,
    errors,
    offlineFallback,
    sanitizedConfig,
  };

  // Fail-closed RT-GATE-01 check ensuring the validation result itself leaks zero secrets/URLs/paths.
  const violation = checkCrewStoreJson(result);
  if (violation) {
    throw new Error(`Refusing to emit uncensored advisory connector validation result: ${violation}`);
  }

  return result;
}

// ---------------------------------------------------------------------------
// Untrusted External Advisory Payload Fencing
// ---------------------------------------------------------------------------

function sanitizeSourceAttr(rawSource) {
  const stripped = stripControlAndBidi(String(rawSource ?? '')).trim();
  if (!stripped) return 'external-advisory';
  const cleaned = stripped
    .replace(SAFE_SOURCE_CHARS_RE, '_')
    .replace(/^_+/, '')
    .replace(/(?<!_)_+$/, '')
    .slice(0, 64);
  if (!cleaned || findSensitiveMatch(cleaned) || containsUuid(cleaned)) {
    return 'external-advisory';
  }
  return cleaned;
}

function normalizeFullwidthDelimiters(text) {
  return text
    .replace(/\uFF1C/g, '<')
    .replace(/\uFF1E/g, '>')
    .replace(/\uFF3B/g, '[')
    .replace(/\uFF3D/g, ']')
    .replace(/[\uFF0F\u2044\u2215]/g, '/');
}

// Neutralizes reserved framing tags (including homoglyph-obfuscated and nested reconstructions)
// using a bounded fixed-point loop.
function neutralizeReservedFramingTags(input) {
  let current = input;
  let totalRemoved = 0;

  for (let pass = 0; pass < MAX_FIXED_POINT_PASSES; pass += 1) {
    let changed = false;

    const nextDirect = current.replace(RESERVED_FRAMING_TAG_RE, () => {
      totalRemoved += 1;
      changed = true;
      return '(neutralized-tag)';
    });
    current = nextDirect;

    // Catch homoglyph-obfuscated angle-bracket tags (e.g. Cyrillic `е` in `</untrustеd_external_human_data>`)
    const nextHomoglyph = current.replace(/<[\s]{0,16}\/?[\s]{0,16}([^\s<>\/]{1,64})(?:[^<>]{0,512}>|\b|$)/g, (full, rawName) => {
      const foldedName = foldHomoglyphsNfkc(rawName).toLowerCase();
      if (RESERVED_FRAMING_TAG_SET.has(foldedName)) {
        totalRemoved += 1;
        changed = true;
        return '(neutralized-tag)';
      }
      return full;
    });
    current = nextHomoglyph;

    if (!changed) break;
  }

  return { text: current, count: totalRemoved };
}

function isWireTagPayload(innerText) {
  const folded = foldHomoglyphsNfkc(innerText).trim();
  if (!folded) return false;
  if (WIRE_TAG_PREFIX_RE.test(folded)) return true;
  if (DYNAMIC_ENVELOPE_ATTR_RE.test(folded)) return true;
  return false;
}

// Neutralizes `[CREW-*]`, `[TINFOIL-*]`, sibling persona, and dynamic wire-envelope tags
// (including nested reconstructions, homoglyphs, Unicode hyphens, and unclosed tags) via fixed-point loop.
function neutralizeWireTags(input) {
  let current = input;
  let totalRemoved = 0;

  for (let pass = 0; pass < MAX_FIXED_POINT_PASSES; pass += 1) {
    let changed = false;

    // 1. Closed bracketed tags (innermost first so nested smuggling like `[CR[CREW-SYNC]EW-SYNC]` collapses)
    const nextClosed = current.replace(/\[([^\[\]\r\n]*)\]/g, (full, inner) => {
      if (isWireTagPayload(inner)) {
        totalRemoved += 1;
        changed = true;
        return '(neutralized-wire-tag)';
      }
      return full;
    });
    current = nextClosed;

    // 2. Unclosed bracketed wire-tag prefixes running to end of line (e.g. `[CREW-SYNC id=1`)
    const nextUnclosed = current.replace(/\[([^\[\]\r\n]+)(?=$|\n)/g, (full, inner) => {
      if (isWireTagPayload(inner)) {
        totalRemoved += 1;
        changed = true;
        return '(neutralized-wire-tag)';
      }
      return full;
    });
    current = nextUnclosed;

    if (!changed) break;
  }

  return { text: current, count: totalRemoved };
}

// Truncates a string cleanly at Unicode code-point boundaries so UTF-8 byte length <= maxBytes.
function truncateUtf8Safe(text, maxBytes) {
  if (maxBytes <= 0) return '';
  if (Buffer.byteLength(text, 'utf8') <= maxBytes) return text;

  let byteCount = 0;
  let endIndex = 0;
  for (let i = 0; i < text.length; ) {
    const cp = text.codePointAt(i);
    const step = cp > 0xffff ? 2 : 1;
    let charBytes;
    if (cp <= 0x7f) charBytes = 1;
    else if (cp <= 0x7ff) charBytes = 2;
    else if (cp <= 0xffff) charBytes = 3;
    else charBytes = 4;

    if (byteCount + charBytes > maxBytes) break;
    byteCount += charBytes;
    i += step;
    endIndex = i;
  }
  return text.slice(0, endIndex);
}

/**
 * Sanitizes and fences untrusted external advisory text inside
 * `<untrusted_external_human_data source="...">...</untrusted_external_human_data>`.
 *
 * Pipeline:
 * 1. Sanitize `source` attribute to a strict safe identifier (zero attribute breakout).
 * 2. Normalize CRLF/tabs and strip all control & bidi override/zero-width characters.
 * 3. Redact secrets & tokens via `redactEvidence()` (`lib/censor.js`).
 * 4. Normalize fullwidth angle/square delimiters and neutralize nested reserved framing tags
 *    (`</untrusted_external_human_data>`, `<crew_memory>`, etc.) via fixed-point loop.
 * 5. Neutralize `[CREW-*]`, `[TINFOIL-*]`, and sibling persona wire-tag smuggling via fixed-point loop.
 * 6. Escape remaining `<` / `>` inside the body to `&lt;` / `&gt;` so XML breakout is impossible.
 * 7. Enforce hard `<= maxBytes` (capped at `8192` UTF-8 bytes) across the entire wrapped output.
 */
function fenceExternalAdvisoryPayload(source, rawText, { maxBytes = MAX_ADVISORY_RESPONSE_BYTES } = {}) {
  const parsedMax = Number(maxBytes);
  const cap = Number.isFinite(parsedMax) && parsedMax > 0
    ? Math.min(Math.floor(parsedMax), MAX_ADVISORY_RESPONSE_BYTES)
    : MAX_ADVISORY_RESPONSE_BYTES;

  const safeSource = sanitizeSourceAttr(source);
  const openTag = `<${FENCE_TAG_NAME} source="${safeSource}">\n`;
  const closeTag = `\n</${FENCE_TAG_NAME}>`;
  const wrapperBytes = Buffer.byteLength(openTag, 'utf8') + Buffer.byteLength(closeTag, 'utf8');

  if (cap < wrapperBytes) {
    throw new Error(`maxBytes (${cap}) is smaller than required fence wrapper (${wrapperBytes} bytes)`);
  }

  let inputStr = '';
  if (typeof rawText === 'string') {
    inputStr = rawText;
  } else if (rawText !== null && rawText !== undefined) {
    if (typeof rawText === 'object') {
      try {
        inputStr = JSON.stringify(rawText);
      } catch {
        inputStr = String(rawText);
      }
    } else {
      inputStr = String(rawText);
    }
  }

  // 1. Normalize line endings & tabs, strip control/bidi/zero-width chars
  const lineNormalized = inputStr.replace(/\r\n/g, '\n').replace(/\r/g, '\n').replace(/\t/g, ' ');
  const stripped = lineNormalized.replace(PAYLOAD_CONTROL_AND_BIDI_RE, '');
  const controlCharsStripped = stripped !== lineNormalized;

  // 2. Redact secrets via lib/censor.js
  const redacted = redactEvidence(stripped);
  const hadSecrets = redacted.hadSecrets;

  // 3. Normalize fullwidth brackets/angle delimiters before tag & wire-tag neutralization
  const delimiterNorm = normalizeFullwidthDelimiters(redacted.text);

  // 4. Neutralize nested/obfuscated framing tags via fixed-point loop
  const tagPass = neutralizeReservedFramingTags(delimiterNorm);

  // 5. Neutralize [CREW-*] / [TINFOIL-*] / sibling persona wire-tag smuggling via fixed-point loop
  const wirePass = neutralizeWireTags(tagPass.text);

  // 6. Escape remaining angle brackets inside body so XML tag injection/breakout is impossible
  let body = wirePass.text
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .trim();

  // 7. Enforce hard UTF-8 byte budget on the complete wrapped output
  const bodyBudget = cap - wrapperBytes;
  let truncated = false;
  if (Buffer.byteLength(body, 'utf8') > bodyBudget) {
    truncated = true;
    const marker = '\n[truncated]';
    const markerBytes = Buffer.byteLength(marker, 'utf8');
    if (bodyBudget > markerBytes) {
      body = `${truncateUtf8Safe(body, bodyBudget - markerBytes).trimEnd()}${marker}`;
    } else {
      body = truncateUtf8Safe(body, bodyBudget);
    }
  }

  const fenced = `${openTag}${body}${closeTag}`;
  const bytes = Buffer.byteLength(fenced, 'utf8');
  if (bytes > cap) {
    throw new Error(`Fenced advisory payload (${bytes}B) exceeds maxBytes cap (${cap}B)`);
  }

  return {
    fenced,
    source: safeSource,
    bytes,
    maxBytes: cap,
    truncated,
    hadSecrets,
    controlCharsStripped,
    closingTagsNeutralized: tagPass.count,
    wireTagsNeutralized: wirePass.count,
  };
}

module.exports = {
  MAX_ADVISORY_RESPONSE_BYTES,
  FENCE_TAG_NAME,
  OFFLINE_DATASETS_DIR,
  ADVISORY_CONNECTOR_TEMPLATES,
  SUPPORTED_CONNECTOR_IDS,
  getAdvisoryConnectorTemplate,
  listAdvisoryConnectorTemplates,
  isEnclaveActive,
  validateAdvisoryConnectorConfig,
  fenceExternalAdvisoryPayload,
};
