'use strict';
// Multi-view RT-GATE-01 censorship (matching Crew/crates/crew-core/src/guard.rs),
// prompt-injection/bidi neutralization, deliverable secret redaction,
// deterministic JSON canonicalization, and CSV/HTML escaping for TinFoil.

const net = require('net');

const CONTROL_AND_BIDI_RE = /[\x00-\x1f\x7f\u00AD\u034F\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\u2800\u3164\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}]/gu;
const CONTROL_OR_BIDI_TEST_RE = /[\x00-\x1f\x7f\u00AD\u034F\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\u2800\u3164\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}]/u;
// Preserve \t, \n, \r in multi-line evidence redaction so per-line header regexes never eat across lines.
const REDACT_CONTROL_AND_BIDI_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u00AD\u034F\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\u2800\u3164\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}]/gu;

// Non-word-boundary UUID check (catches `id_<uuid>` as well as standalone UUIDs, INV-17).
const UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;

// Minimal Cyrillic/Greek confusable homoglyph fold map for RT-GATE-01 NFKC view.
const HOMOGLYPH_MAP = Object.freeze({
  '\u0430': 'a', '\u0410': 'A', '\u03b1': 'a', '\u0391': 'A',
  '\u0435': 'e', '\u0415': 'E', '\u03b5': 'e', '\u0395': 'E',
  '\u043e': 'o', '\u041e': 'O', '\u03bf': 'o', '\u039f': 'O',
  '\u0440': 'p', '\u0420': 'P', '\u03c1': 'p', '\u03a1': 'P',
  '\u0441': 'c', '\u0421': 'C', '\u0443': 'y', '\u0423': 'Y',
  '\u0445': 'x', '\u0425': 'X', '\u03c7': 'x', '\u03a7': 'X',
  '\u0456': 'i', '\u0406': 'I', '\u03b9': 'i', '\u0399': 'I',
  '\u0455': 's', '\u0405': 'S', '\u04bb': 'h', '\u041d': 'H',
  '\u041c': 'M', '\u0422': 'T', '\u0412': 'B', '\u041a': 'K',
  '\u2044': '/', '\u2215': '/',
});

// Multi-view store censorship rules (RT-GATE-01 parity with Crew guard.rs & NeckBeard).
const SENSITIVE_PATTERNS = Object.freeze([
  { kind: 'url', re: /(?:https?|ftps?|ssh|wss?|file|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?):\/\/[^\s"'<>]+/i },
  { kind: 'localhost-port', re: /\blocalhost:\d{2,5}\b/i },
  { kind: 'ipv4', re: /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/ },
  { kind: 'ipv4-obfuscated', re: /\b(?:0x[0-9a-f]{8}|0[0-7]{1,3}\.(?:[0-9]{1,3}\.){2}[0-9]{1,3}|[0-9]{1,3}\.0[0-7]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|[0-9]{1,3}\.[0-9]{1,3}\.0[0-7]{1,3}\.[0-9]{1,3}|[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.0[0-7]{1,3})\b/i },
  { kind: 'ipv6', re: /(?:^|[^A-Za-z0-9:])(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}(?:$|[^A-Za-z0-9:])|(?:^|[^A-Za-z0-9:_./])(?:[0-9a-f]{1,4}:){2,6}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5})?(?:$|[^A-Za-z0-9:_./])|(?:^|[^A-Za-z0-9:_./])[0-9a-f]{1,4}::(?:[0-9a-f]{1,4}:){1,5}[0-9a-f]{1,4}(?:$|[^A-Za-z0-9:_./])|(?:^|[^A-Za-z0-9:_./])(?:(?:fe[89ab][0-9a-f]|f[cd][0-9a-f]{2})::[0-9a-f]{1,4}|::ffff:[0-9a-f]{1,4}:[0-9a-f]{1,4}|\[::1\])(?:$|[^A-Za-z0-9:_./])|::ffff:\d{1,3}(?:\.\d{1,3}){3}/i },
  { kind: 'email', re: /(?<![A-Za-z0-9_.+-])[A-Za-z0-9_.+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9.-]+\b/ },
  { kind: 'internal-host', re: /(?<![A-Za-z0-9_-])[A-Za-z0-9_-]+\.(?:internal|corp|local|lan|intranet|amazonaws\.com|rds\.amazonaws\.com|svc\.cluster\.local)\b/i },
  { kind: 'local-path', re: /(?<![A-Za-z0-9_.\-\/])(?:\/{1,3}(?:Users|home|private|var|tmp|Volumes|etc|root|opt|srv|mnt|proc|Library|Applications)\/\S+|~\/[^\s"'<>]+)/ },
  { kind: 'win-path', re: /(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s"'<>]+/ },
  { kind: 'unc-path', re: /\\\\[A-Za-z0-9_.-]+\\[A-Za-z0-9_.$ -]+/ },
  { kind: 'private-key', re: /-----BEGIN (?:[A-Z0-9 ]{1,32} )?PRIVATE KEY-----/ },
  { kind: 'secret-aws', re: /\b(?:AKIA|ASIA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\b|aws_secret_access_key\s*[:=]\s*["']?[A-Za-z0-9/+=]{20,}/i },
  { kind: 'secret-github', re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { kind: 'secret-api', re: /\b(?:sk-(?:ant-|proj-|live-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]{20,}|whsec_[0-9A-Za-z_-]{20,}|(?:sk|rk|pk)_live_[0-9A-Za-z]{20,})\b/ },
  { kind: 'secret-jwt', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { kind: 'secret-auth-header', re: /\b(?:Authorization|Cookie|Set-Cookie|X-API-Key|X-Auth-Token)\s*:\s*\S+/i },
]);

const PEM_START_RE = /-----BEGIN (?:[A-Z0-9 ]{1,32} )?PRIVATE KEY-----/g;
const PEM_END_RE = /-----END (?:[A-Z0-9 ]{1,32} )?PRIVATE KEY-----/g;
const MAX_PEM_BLOCK_LEN = 16384;

function redactPemBlocksLinear(text) {
  if (!text.includes('-----BEGIN ') || !text.includes('PRIVATE KEY-----')) return text;
  const parts = [];
  let pos = 0;
  let cachedEnd = null;
  let noMoreEnds = false;
  PEM_START_RE.lastIndex = 0;
  let m;
  while ((m = PEM_START_RE.exec(text)) !== null) {
    if (m.index < pos) continue;
    const bodyStart = m.index + m[0].length;
    if (!noMoreEnds && (!cachedEnd || cachedEnd.index < bodyStart)) {
      PEM_END_RE.lastIndex = bodyStart;
      cachedEnd = PEM_END_RE.exec(text);
      if (!cachedEnd) noMoreEnds = true;
    }
    if (noMoreEnds || !cachedEnd) break;
    if (cachedEnd.index - bodyStart <= MAX_PEM_BLOCK_LEN) {
      parts.push(text.slice(pos, m.index), '[REDACTED_PRIVATE_KEY]');
      pos = cachedEnd.index + cachedEnd[0].length;
      PEM_START_RE.lastIndex = pos;
      cachedEnd = null;
    } else {
      PEM_START_RE.lastIndex = bodyStart;
    }
  }
  if (pos === 0) return text;
  parts.push(text.slice(pos));
  return parts.join('');
}

const REDACTION_PATTERNS = Object.freeze([
  { re: /(Authorization\s*:\s*)(?:Bearer|Basic|Token|Digest)\s+[^\r\n"']+/gi, rep: '$1[REDACTED_AUTH]' },
  { re: /(Authorization\s*:\s*)[^\r\n"']+/gi, rep: '$1[REDACTED_AUTH]' },
  { re: /((?:Set-)?Cookie\s*:\s*)[^\r\n]+/gi, rep: '$1[REDACTED_COOKIE]' },
  { re: /(X-(?:API-Key|Auth-Token|Session-Token)\s*:\s*)[^\r\n"']+/gi, rep: '$1[REDACTED_API_KEY]' },
  { re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, rep: '[REDACTED_JWT]' },
  { re: /\b(?:AKIA|ASIA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\b/g, rep: '[REDACTED_AWS_KEY]' },
  { re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, rep: '[REDACTED_GH_TOKEN]' },
  { re: /\bsk-(?:ant-|proj-|live-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/g, rep: '[REDACTED_API_KEY]' },
  { re: /\b(?:xox[abprs]|xapp)-[A-Za-z0-9-]{10,}\b/g, rep: '[REDACTED_SLACK_TOKEN]' },
  { re: /\bnpm_[A-Za-z0-9]{20,}\b/g, rep: '[REDACTED_NPM_TOKEN]' },
  { re: /\b(?:AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]{20,})\b/g, rep: '[REDACTED_GOOGLE_KEY]' },
  { re: /\b(?:(?:sk|rk|pk)_live_|whsec_)[0-9A-Za-z_-]{20,}\b/g, rep: '[REDACTED_STRIPE_KEY]' },
  { re: /\b(password|passwd|secret|token|api[_-]?key|aws_secret_access_key)(["']?\s*[:=]\s*)(?!\[REDACTED)(?:["'][^"'\r\n]{6,}["']|[^\s"'&,;}\]]{6,})/gi, rep: '$1$2[REDACTED]' },
]);

const EXTRA_SCRUB_PATTERNS = Object.freeze([
  { re: /(?:https?|ftps?|ssh|wss?|file|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?):\/\/[^\s"'<>]+/gi, rep: '[redacted-url]' },
  { re: /\blocalhost:\d{2,5}\b/gi, rep: '[redacted-host]' },
  { re: /\b(?:Authorization|Cookie|Set-Cookie|X-API-Key|X-Auth-Token)\s*:\s*\S+/gi, rep: '[redacted-header]' },
  { re: /(?<![A-Za-z0-9_.+-])[A-Za-z0-9_.+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9.-]+\b/g, rep: '[redacted-email]' },
  { re: /(?<![A-Za-z0-9_-])[A-Za-z0-9_-]+\.(?:internal|corp|local|lan|intranet|amazonaws\.com|rds\.amazonaws\.com|svc\.cluster\.local)\b/gi, rep: '[redacted-host]' },
  { re: /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g, rep: '[redacted-ip]' },
  { re: /\b(?:0x[0-9a-f]{8}|0[0-7]{1,3}\.(?:[0-9]{1,3}\.){2}[0-9]{1,3}|[0-9]{1,3}\.0[0-7]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|[0-9]{1,3}\.[0-9]{1,3}\.0[0-7]{1,3}\.[0-9]{1,3}|[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.0[0-7]{1,3})\b/gi, rep: '[redacted-ip]' },
  { re: /(?<![A-Za-z0-9_.\-\/])(?:\/{1,3}(?:Users|home|private|var|tmp|Volumes|etc|root|opt|srv|mnt|proc|Library|Applications)\/\S+|~\/[^\s"'<>]+)/g, rep: '[redacted-path]' },
  { re: /(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s"'<>]+/g, rep: '[redacted-path]' },
  { re: /\\\\[A-Za-z0-9_.-]+\\[A-Za-z0-9_.$ -]+/g, rep: '[redacted-path]' },
]);

function stripControlAndBidi(input) {
  return String(input ?? '').replace(CONTROL_AND_BIDI_RE, '');
}

function foldHomoglyphsNfkc(input) {
  const nfkc = String(input ?? '').normalize('NFKC');
  let out = '';
  for (let i = 0; i < nfkc.length; i += 1) {
    const ch = nfkc[i];
    out += HOMOGLYPH_MAP[ch] || ch;
  }
  return out;
}

function unescapeJsonAndHex(input) {
  return String(input ?? '')
    .replace(/\\\//g, '/')
    .replace(/\\u([0-9a-fA-F]{4})/g, (_m, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\x([0-9a-fA-F]{2})/g, (_m, hex) => String.fromCharCode(parseInt(hex, 16)));
}

const MAX_B64_DECODED_BYTES = 32 * 1024; // 32 KiB total decoded byte budget

function decodeBase64Candidates(input, maxDepth = 2) {
  const decoded = [];
  const seenTokens = new Set();
  const queue = [{ text: String(input ?? ''), depth: 0 }];
  const b64Re = /[A-Za-z0-9+/_-]{16,}={0,2}/g;
  let totalDecodedBytes = 0;

  while (queue.length > 0 && totalDecodedBytes < MAX_B64_DECODED_BYTES) {
    const { text, depth } = queue.shift();
    if (depth >= maxDepth) continue;
    const matches = text.match(b64Re) || [];
    for (let idx = 0; idx < matches.length && totalDecodedBytes < MAX_B64_DECODED_BYTES; idx += 1) {
      const tok = matches[idx];
      if (tok.length > 2048 || tok.length % 4 === 1) continue;
      if (seenTokens.has(tok)) continue;
      seenTokens.add(tok);
      // Avoid decoding pure hex strings (e.g. git SHAs / SHA-256 hashes)
      if (/^[0-9a-f]+$/i.test(tok)) continue;
      try {
        const norm = tok.replace(/-/g, '+').replace(/_/g, '/');
        const buf = Buffer.from(norm, 'base64');
        if (buf.length < 6) continue;
        const str = buf.toString('utf8');
        // Keep only mostly-printable ASCII/UTF-8 decoded segments
        let printable = 0;
        for (let i = 0; i < str.length; i += 1) {
          const c = str.charCodeAt(i);
          if (c >= 0x20 && c <= 0x7e) printable += 1;
        }
        if (str.length > 0 && printable / str.length >= 0.85) {
          totalDecodedBytes += buf.length;
          decoded.push(str);
          if (depth + 1 < maxDepth) queue.push({ text: str, depth: depth + 1 });
        }
      } catch { /* ignore */ }
    }
  }
  return decoded;
}

function sanitizeText(input, maxLen = 160) {
  const cleaned = String(input ?? '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(CONTROL_AND_BIDI_RE, '')
    .replace(/\s{2,}/g, ' ')
    .trim();
  if (maxLen > 0 && cleaned.length > maxLen) {
    return cleaned.slice(0, maxLen).trimEnd();
  }
  return cleaned;
}

function redactEvidence(input) {
  let out = String(input ?? '').replace(REDACT_CONTROL_AND_BIDI_RE, '');
  let changed = false;
  const pemNext = redactPemBlocksLinear(out);
  if (pemNext !== out) {
    changed = true;
    out = pemNext;
  }
  for (const { re, rep } of REDACTION_PATTERNS) {
    const next = out.replace(re, rep);
    if (next !== out) {
      changed = true;
      out = next;
    }
  }
  return { text: out, redactionApplied: true, hadSecrets: changed };
}

function normalizeRepoRelPath(rawPath) {
  let s = String(rawPath || '').trim();
  if (!s || s.startsWith('file://')) return '';
  s = s.replace(/^\.\//, '');
  if (!s || s.length > 240) return '';
  if (CONTROL_OR_BIDI_TEST_RE.test(s) || /[<>$`\\]/.test(s)) return '';
  if (s.startsWith('/') || /^[A-Za-z]:/.test(s) || s.includes('://')) return '';
  const parts = s.split('/');
  if (parts.some((p) => !p || p === '.' || p === '..')) return '';
  return parts.join('/');
}

function safeUrlDecode(str) {
  const s = String(str ?? '');
  try {
    return decodeURIComponent(s);
  } catch {
    return s.replace(/(?:%[0-9a-fA-F]{2})+/g, (run) => {
      try {
        return decodeURIComponent(run);
      } catch {
        return run.replace(/%([0-9a-fA-F]{2})/g, (_m, hex) => String.fromCharCode(parseInt(hex, 16)));
      }
    });
  }
}

const MAX_CENSOR_JSON_DEPTH = 32;
const MAX_CENSOR_JSON_NODES = 100000;

function collectJsonStrings(value, out = [], depth = 0, state = { depthExceeded: false, nodesExceeded: false, visited: 0, seen: new WeakSet() }) {
  if (depth > MAX_CENSOR_JSON_DEPTH) {
    state.depthExceeded = true;
    return out;
  }
  state.visited = (state.visited || 0) + 1;
  if (state.visited > MAX_CENSOR_JSON_NODES) {
    state.nodesExceeded = true;
    return out;
  }
  if (value === null || value === undefined) return out;
  if (typeof value === 'string') {
    out.push(value);
    return out;
  }
  if (typeof value === 'object') {
    const seen = state.seen || (state.seen = new WeakSet());
    if (seen.has(value)) return out;
    seen.add(value);
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) {
        collectJsonStrings(value[i], out, depth + 1, state);
        if (state.depthExceeded || state.nodesExceeded) return out;
      }
      seen.delete(value);
      return out;
    }
    for (const [k, v] of Object.entries(value)) {
      out.push(k);
      collectJsonStrings(v, out, depth + 1, state);
      if (state.depthExceeded || state.nodesExceeded) return out;
    }
    seen.delete(value);
  }
  return out;
}

function buildMultiViews(text) {
  const s = String(text ?? '');
  const stripped = stripControlAndBidi(s);
  const unescaped = stripControlAndBidi(unescapeJsonAndHex(stripped));
  const url1 = stripControlAndBidi(safeUrlDecode(unescaped));
  const url2 = stripControlAndBidi(safeUrlDecode(url1));
  const nfkc = foldHomoglyphsNfkc(url2);
  const views = [
    { name: 'raw', text: s },
    { name: 'stripped', text: stripped },
    { name: 'unescaped', text: unescaped },
    { name: 'url-decoded', text: url2 },
    { name: 'nfkc-homoglyph', text: nfkc },
  ];
  const b64Parts = decodeBase64Candidates(url2, 2);
  for (let i = 0; i < b64Parts.length; i += 1) {
    const b64Clean = stripControlAndBidi(safeUrlDecode(unescapeJsonAndHex(stripControlAndBidi(b64Parts[i]))));
    views.push({ name: `base64[${i}]`, text: foldHomoglyphsNfkc(b64Clean) });
  }
  return views;
}

function findIpv6Token(text) {
  const re = /(?:^|[^A-Za-z0-9:_./])(\[?[0-9a-fA-F:.]{2,45}\]?)(?=$|[^A-Za-z0-9:_./])/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const raw = m[1];
    const bracketed = raw.startsWith('[') && raw.endsWith(']');
    const tok = bracketed ? raw.slice(1, -1) : raw.replace(/^\.+/, '').replace(/(?<!\.)\.+$/, '');
    if (!tok.includes(':')) continue;
    const colonCount = (tok.match(/:/g) || []).length;
    if (colonCount < 2) continue;
    if (!net.isIPv6(tok)) continue;
    // Preserve short non-IP code tokens like `a::b` or `dead::beef` (2 hex-alpha-only groups around ::)
    if (!bracketed && tok.includes('::') && !tok.startsWith('::')) {
      const groups = tok.split(':').filter(Boolean);
      if (groups.length <= 2 && !/\d/.test(tok)) continue;
      if (groups.length === 2 && !/^(?:fe[89ab][0-9a-f]|f[cd][0-9a-f]{2}|ff[0-9a-f]{2}|2[0-9a-f]{3}|1[0-9a-f]{3})$/i.test(groups[0])) continue;
    }
    return raw;
  }
  return null;
}

function findSensitiveMatch(text) {
  for (const view of buildMultiViews(text)) {
    for (const pat of SENSITIVE_PATTERNS) {
      const m = view.text.match(pat.re);
      if (m) {
        return { kind: pat.kind, view: view.name, sample: m[0].slice(0, 32) };
      }
    }
    const ipv6Hit = findIpv6Token(view.text);
    if (ipv6Hit) {
      return { kind: 'ipv6', view: view.name, sample: ipv6Hit.slice(0, 32) };
    }
  }
  return null;
}

function checkCrewStoreJson(rawOrObj) {
  let raw = '';
  let parsed;
  if (typeof rawOrObj === 'string') {
    raw = rawOrObj;
    if (raw.includes('\0')) return 'contains NUL byte';
    const rawHit = findSensitiveMatch(raw);
    if (rawHit) return `contains sensitive ${rawHit.kind} (${rawHit.view})`;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return 'invalid JSON';
    }
  } else if (rawOrObj && typeof rawOrObj === 'object' && !Array.isArray(rawOrObj)) {
    parsed = rawOrObj;
    try {
      raw = JSON.stringify(parsed);
    } catch {
      return 'non-serializable JSON object';
    }
    const rawHit = findSensitiveMatch(raw);
    if (rawHit) return `contains sensitive ${rawHit.kind} (${rawHit.view})`;
  } else {
    return 'root must be a JSON object';
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return 'root must be a JSON object';
  }
  const state = { depthExceeded: false, nodesExceeded: false, visited: 0, seen: new WeakSet() };
  const strings = collectJsonStrings(parsed, [], 0, state);
  if (state.depthExceeded) {
    return `JSON nesting depth exceeds maximum (${MAX_CENSOR_JSON_DEPTH})`;
  }
  if (state.nodesExceeded) {
    return `JSON node count exceeds maximum (${MAX_CENSOR_JSON_NODES})`;
  }
  for (const val of strings) {
    const hit = findSensitiveMatch(val);
    if (hit) return `contains sensitive ${hit.kind} (${hit.view})`;
  }
  return null;
}

function containsUuid(text) {
  for (const view of buildMultiViews(text)) {
    if (UUID_RE.test(view.text)) return true;
  }
  return false;
}

const MAX_CANONICAL_DEPTH = 64;

function canonicalizeValue(value, depth = 0, seen = new WeakSet(), budget = { count: 0 }) {
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new Error(`Canonical JSON nesting depth exceeds maximum (${MAX_CANONICAL_DEPTH})`);
  }
  budget.count += 1;
  if (budget.count > MAX_CENSOR_JSON_NODES) {
    throw new Error(`Canonical JSON node count exceeds maximum (${MAX_CENSOR_JSON_NODES})`);
  }
  if (value && typeof value === 'object') {
    if (seen.has(value)) {
      throw new Error('Cannot canonicalize circular JSON structure');
    }
    seen.add(value);
    try {
      if (Array.isArray(value)) {
        return value.map((item) => canonicalizeValue(item, depth + 1, seen, budget));
      }
      const out = {};
      for (const k of Object.keys(value).sort()) {
        if (value[k] !== undefined) out[k] = canonicalizeValue(value[k], depth + 1, seen, budget);
      }
      return out;
    } finally {
      seen.delete(value);
    }
  }
  return value;
}

function canonicalJsonStringify(value) {
  return JSON.stringify(canonicalizeValue(value));
}

function escapeCsvCell(value) {
  let s = sanitizeText(value, 2000);
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

module.exports = {
  CONTROL_AND_BIDI_RE,
  CONTROL_OR_BIDI_TEST_RE,
  SENSITIVE_PATTERNS,
  EXTRA_SCRUB_PATTERNS,
  stripControlAndBidi,
  foldHomoglyphsNfkc,
  unescapeJsonAndHex,
  sanitizeText,
  redactEvidence,
  normalizeRepoRelPath,
  findSensitiveMatch,
  checkCrewStoreJson,
  containsUuid,
  canonicalJsonStringify,
  escapeCsvCell,
  escapeHtml,
};
