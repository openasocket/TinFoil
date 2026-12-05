'use strict';
// Enclave-Aware Private Memory Manager (engine/memory.js).
// Stores strictly censored AppSec preferences under `$CREW_CONFIG_DIR/memory/agents/tinfoil/memory.json`
// with O_NOFOLLOW, 0o600 permissions, and RT-GATE-01 enforcement (zero URLs, IPs, emails, paths, secrets).

const fs = require('fs');
const path = require('path');
const { getCrewConfigDir } = require('../hooks/lib');
const { checkCrewStoreJson } = require('../lib/censor');
const {
  readJsonObjectBounded,
  resolveContainedPath,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');

const MAX_MEMORY_BYTES = 256 * 1024;
const SAFE_KEY_RE = /^[a-zA-Z0-9._-]{1,64}$/;

function getMemoryPaths(env = process.env) {
  const rawCrewDir = getCrewConfigDir(env);
  fs.mkdirSync(rawCrewDir, { recursive: true, mode: 0o700 });
  const target = resolveContainedPath(
    rawCrewDir,
    path.join('memory', 'agents', 'tinfoil', 'memory.json'),
    'tinfoil memory'
  );
  return {
    crewDir: target.root,
    memDir: path.dirname(target.absPath),
    filePath: target.absPath,
  };
}

function defaultMemoryDoc() {
  return {
    schemaVersion: 1,
    persona: 'tinfoil',
    updatedAtUtc: new Date().toISOString(),
    entries: {},
  };
}

function loadMemoryDoc(env = process.env) {
  const { crewDir, filePath } = getMemoryPaths(env);
  if (!fs.existsSync(filePath)) {
    return defaultMemoryDoc();
  }
  const doc = readJsonObjectBounded(filePath, MAX_MEMORY_BYTES, 'tinfoil memory', crewDir);
  if (!doc.entries || typeof doc.entries !== 'object' || Array.isArray(doc.entries)) {
    doc.entries = {};
  }
  return doc;
}

function saveMemoryDoc(doc, env = process.env) {
  const { crewDir, memDir, filePath } = getMemoryPaths(env);
  const violation = checkCrewStoreJson(doc);
  if (violation) {
    const err = new Error(
      `RT-GATE-01 rejected TinFoil memory write (${violation.kind} at ${violation.path}): never store URLs, IPs, emails, local paths, or secrets in memory`
    );
    err.code = 'MEMORY_CENSORSHIP_VIOLATION';
    err.exitCode = 2;
    throw err;
  }
  fs.mkdirSync(memDir, { recursive: true, mode: 0o700 });
  const payload = JSON.stringify(doc, null, 2) + '\n';
  writeAtomicNoFollow(filePath, payload, 'tinfoil memory', 0o600, crewDir);
  return { filePath, count: Object.keys(doc.entries || {}).length };
}

function validateKey(key) {
  const k = String(key || '').trim();
  if (!SAFE_KEY_RE.test(k) || k === '__proto__' || k === 'constructor' || k === 'prototype') {
    const err = new Error(`Invalid memory key "${k}": expected 1-64 characters matching [a-zA-Z0-9._-]`);
    err.exitCode = 2;
    throw err;
  }
  return k;
}

function inspectMemory(env = process.env) {
  const doc = loadMemoryDoc(env);
  return {
    schemaVersion: doc.schemaVersion || 1,
    persona: 'tinfoil',
    updatedAtUtc: doc.updatedAtUtc || null,
    count: Object.keys(doc.entries || {}).length,
    entries: doc.entries || {},
  };
}

function pinMemory(key, value, env = process.env) {
  const k = validateKey(key);
  const v = String(value == null ? '' : value).trim();
  if (!v || v.length > 512) {
    const err = new Error('Memory value must be a non-empty string (<= 512 chars)');
    err.exitCode = 2;
    throw err;
  }
  const doc = loadMemoryDoc(env);
  const now = new Date().toISOString();
  doc.entries[k] = {
    value: v,
    pinnedAtUtc: (doc.entries[k] && doc.entries[k].pinnedAtUtc) || now,
    updatedAtUtc: now,
  };
  doc.updatedAtUtc = now;
  const saved = saveMemoryDoc(doc, env);
  return { action: 'pinned', key: k, entry: doc.entries[k], count: saved.count };
}

function editMemory(key, value, env = process.env) {
  const k = validateKey(key);
  const doc = loadMemoryDoc(env);
  if (!Object.prototype.hasOwnProperty.call(doc.entries, k)) {
    const err = new Error(`Memory key "${k}" does not exist (use pin to create)`);
    err.exitCode = 2;
    throw err;
  }
  return pinMemory(k, value, env);
}

function forgetMemory(key, env = process.env) {
  const k = validateKey(key);
  const doc = loadMemoryDoc(env);
  const existed = Object.prototype.hasOwnProperty.call(doc.entries, k);
  delete doc.entries[k];
  doc.updatedAtUtc = new Date().toISOString();
  const saved = saveMemoryDoc(doc, env);
  return { action: 'forgotten', key: k, existed, count: saved.count };
}

function resetMemory({ confirmed = false, env = process.env } = {}) {
  if (!confirmed) {
    const err = new Error('Refusing to reset TinFoil memory without explicit --confirm flag');
    err.exitCode = 2;
    throw err;
  }
  const doc = defaultMemoryDoc();
  const saved = saveMemoryDoc(doc, env);
  return { action: 'reset', count: saved.count };
}

module.exports = {
  getMemoryPaths,
  inspectMemory,
  pinMemory,
  editMemory,
  forgetMemory,
  resetMemory,
};
