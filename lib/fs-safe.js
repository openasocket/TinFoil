'use strict';
// Zero-dependency stdlib-only filesystem & Windows command-safety helpers for TinFoil.
// Enforces fail-closed symlink rejection, bounded regular-file reads, atomic no-follow writes,
// canonicalized root containment, staged directory swaps with rollback, and Windows cmd safety.

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const DARWIN_SYSTEM_SYMLINKS = new Set(['/var', '/tmp', '/etc']);
const ALLOWED_WIN_PATHEXT = Object.freeze(['.exe', '.cmd', '.bat', '.com']);
const ALLOWED_WIN_PATHEXT_SET = new Set(ALLOWED_WIN_PATHEXT);

const READ_CHUNK_MAX_BYTES = 65536;
const UNSAFE_WIN_CMD_ARG_RE = /["\x00-\x1f\x7f%&|^<>!]/;
const UNSAFE_WIN_SHIM_CTRL_RE = /[\x00-\x1f\x7f!`]/;

function assertNonEmptyPath(targetPath, label = 'path') {
  if (typeof targetPath !== 'string' || targetPath.trim().length === 0 || targetPath.includes('\0')) {
    throw new Error(`Invalid ${label}: expected a non-empty path without null bytes`);
  }
  return targetPath;
}

function assertNotSymlinkIfExists(targetPath, label = 'path') {
  assertNonEmptyPath(targetPath, label);
  let st;
  try {
    st = fs.lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing symlink at ${label}: ${targetPath}`);
  }
  return st;
}

function assertNoAncestorSymlinks(targetPath, label = 'path', stopDir = null) {
  assertNonEmptyPath(targetPath, label);
  const resolvedTarget = path.resolve(targetPath);
  const parsedRoot = path.parse(resolvedTarget).root;

  let startBase = parsedRoot;
  let relFromStart = resolvedTarget.slice(parsedRoot.length);
  let checkStartBase = false;

  if (stopDir !== null && stopDir !== undefined) {
    assertNonEmptyPath(stopDir, 'stop directory');
    const resolvedStop = path.resolve(stopDir);
    const rel = path.relative(resolvedStop, resolvedTarget);
    if (rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel))) {
      startBase = resolvedStop;
      relFromStart = rel;
      checkStartBase = resolvedStop !== parsedRoot;
    }
  }

  const segments = relFromStart ? relFromStart.split(path.sep).filter(Boolean) : [];
  const checkPoints = [];
  if (checkStartBase) checkPoints.push(startBase);

  let cur = startBase;
  for (const seg of segments) {
    cur = path.join(cur, seg);
    checkPoints.push(cur);
  }
  if (checkPoints.length === 0) checkPoints.push(resolvedTarget);

  for (let i = 0; i < checkPoints.length; i += 1) {
    const point = checkPoints[i];
    const isLeaf = i === checkPoints.length - 1;
    if (!isLeaf && process.platform === 'darwin' && DARWIN_SYSTEM_SYMLINKS.has(point)) {
      continue;
    }
    const st = assertNotSymlinkIfExists(point, isLeaf ? label : `${label} ancestor`);
    if (st === null) break;
  }

  return resolvedTarget;
}

function resolveContainedPath(rootDir, targetPath, label = 'path') {
  assertNonEmptyPath(rootDir, 'root directory');
  assertNonEmptyPath(targetPath, label);
  const resolvedRoot = path.resolve(rootDir);
  const canonRoot = fs.existsSync(rootDir) ? fs.realpathSync(rootDir) : resolvedRoot;
  let candidate;
  if (path.isAbsolute(targetPath)) {
    const resolvedTarget = path.resolve(targetPath);
    const relFromRawRoot = path.relative(resolvedRoot, resolvedTarget);
    if (resolvedRoot !== canonRoot && relFromRawRoot !== '' && !relFromRawRoot.startsWith('..') && !path.isAbsolute(relFromRawRoot)) {
      candidate = path.resolve(canonRoot, relFromRawRoot);
    } else if (resolvedRoot !== canonRoot && relFromRawRoot === '') {
      candidate = canonRoot;
    } else {
      candidate = resolvedTarget;
    }
  } else {
    candidate = path.resolve(canonRoot, targetPath);
  }

  const rel = path.relative(canonRoot, candidate);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Refusing out-of-root ${label}: escapes ${canonRoot}`);
  }
  assertNoAncestorSymlinks(candidate, label, canonRoot);
  return { root: canonRoot, absPath: candidate, relPosix: rel.split(path.sep).join('/') };
}

const MAX_TREE_DEPTH = 64;
const MAX_TREE_ENTRIES = 100000;
const MAX_JSON_NODES = 500000;

function dirIdentityKey(st) {
  return (st && typeof st.dev === 'number' && typeof st.ino === 'number' && st.ino > 0)
    ? `${st.dev}:${st.ino}`
    : null;
}

function assertNoSymlinksInTree(rootPath, label = 'directory tree', options = {}) {
  assertNonEmptyPath(rootPath, label);
  const rootStat = assertNotSymlinkIfExists(rootPath, label);
  if (rootStat === null) return null;
  if (!rootStat.isDirectory()) return rootStat;

  const maxDepth = Number.isInteger(options.maxDepth) && options.maxDepth > 0 ? options.maxDepth : MAX_TREE_DEPTH;
  const maxEntries = Number.isInteger(options.maxEntries) && options.maxEntries > 0 ? options.maxEntries : MAX_TREE_ENTRIES;
  const visitedDirs = new Set();
  const rootId = dirIdentityKey(rootStat);
  if (rootId) visitedDirs.add(rootId);

  const stack = [{ dir: rootPath, depth: 0 }];
  let scanned = 0;
  while (stack.length > 0) {
    const { dir: current, depth } = stack.pop();
    const names = fs.readdirSync(current);
    for (const name of names) {
      scanned += 1;
      if (scanned > maxEntries) {
        throw new Error(`${label} exceeds maximum entry scan limit (${maxEntries})`);
      }
      const entryPath = path.join(current, name);
      const st = assertNotSymlinkIfExists(entryPath, label);
      if (st && st.isDirectory()) {
        if (depth + 1 > maxDepth) {
          throw new Error(`${label} exceeds maximum directory nesting depth (${maxDepth})`);
        }
        const id = dirIdentityKey(st);
        if (id && visitedDirs.has(id)) {
          throw new Error(`Refusing directory cycle at ${label}: ${entryPath}`);
        }
        if (id) visitedDirs.add(id);
        stack.push({ dir: entryPath, depth: depth + 1 });
      }
    }
  }
  return rootStat;
}

function assertNoSymlinksInFilteredTree(srcPath, destPath, filter, label, options = {}) {
  assertNonEmptyPath(srcPath, label);
  if (typeof filter === 'function' && !filter(srcPath, destPath)) return null;
  const rootStat = assertNotSymlinkIfExists(srcPath, label);
  if (rootStat === null) return null;
  if (!rootStat.isDirectory()) return rootStat;

  const maxDepth = Number.isInteger(options.maxDepth) && options.maxDepth > 0 ? options.maxDepth : MAX_TREE_DEPTH;
  const maxEntries = Number.isInteger(options.maxEntries) && options.maxEntries > 0 ? options.maxEntries : MAX_TREE_ENTRIES;
  const visitedDirs = new Set();
  const rootId = dirIdentityKey(rootStat);
  if (rootId) visitedDirs.add(rootId);

  const stack = [{ src: srcPath, dst: destPath, depth: 0 }];
  let scanned = 0;
  while (stack.length > 0) {
    const current = stack.pop();
    const names = fs.readdirSync(current.src);
    for (const name of names) {
      scanned += 1;
      if (scanned > maxEntries) {
        throw new Error(`${label} exceeds maximum entry scan limit (${maxEntries})`);
      }
      const nextSrc = path.join(current.src, name);
      const nextDst = path.join(current.dst, name);
      if (typeof filter === 'function' && !filter(nextSrc, nextDst)) continue;
      const st = assertNotSymlinkIfExists(nextSrc, label);
      if (st && st.isDirectory()) {
        if (current.depth + 1 > maxDepth) {
          throw new Error(`${label} exceeds maximum directory nesting depth (${maxDepth})`);
        }
        const id = dirIdentityKey(st);
        if (id && visitedDirs.has(id)) {
          throw new Error(`Refusing directory cycle at ${label}: ${nextSrc}`);
        }
        if (id) visitedDirs.add(id);
        stack.push({ src: nextSrc, dst: nextDst, depth: current.depth + 1 });
      }
    }
  }
  return rootStat;
}

function readRegularFileBounded(filePath, maxBytes, label = 'file', stopDir = null) {
  assertNonEmptyPath(filePath, label);
  if (typeof maxBytes !== 'number' || !Number.isInteger(maxBytes) || maxBytes < 0) {
    throw new Error(`Invalid maxBytes for ${label}: expected non-negative integer`);
  }

  const resolved = assertNoAncestorSymlinks(filePath, label, stopDir);
  const lst = fs.lstatSync(resolved);
  if (lst.isSymbolicLink()) throw new Error(`Refusing symlink at ${label}: ${resolved}`);
  if (!lst.isFile()) throw new Error(`Refusing non-regular file at ${label}: ${resolved}`);
  if (lst.size > maxBytes) {
    throw new Error(`${label} exceeds max size of ${maxBytes} bytes (${lst.size} bytes): ${resolved}`);
  }

  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(resolved, flags);
  } catch (err) {
    if (err && err.code === 'ELOOP') throw new Error(`Refusing symlink at ${label}: ${resolved}`);
    throw err;
  }

  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) throw new Error(`Refusing non-regular file at ${label}: ${resolved}`);
    if (fst.size > maxBytes) {
      throw new Error(`${label} exceeds max size of ${maxBytes} bytes (${fst.size} bytes): ${resolved}`);
    }

    const chunkSize = Math.min(Math.max(maxBytes + 1, 1), READ_CHUNK_MAX_BYTES);
    const buf = Buffer.allocUnsafe(chunkSize);
    const chunks = [];
    let total = 0;

    while (true) {
      const toRead = Math.min(buf.length, (maxBytes - total) + 1);
      const bytesRead = fs.readSync(fd, buf, 0, toRead, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        throw new Error(`${label} exceeds max size of ${maxBytes} bytes: ${resolved}`);
      }
      chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
    }

    return Buffer.concat(chunks, total).toString('utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function isPlainObject(value) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function assertJsonDepth(value, maxDepth = 32, depth = 0, state = { seen: new WeakSet(), visited: 0, maxNodes: MAX_JSON_NODES }) {
  if (depth > maxDepth) {
    throw new Error(`JSON nesting depth exceeds maximum (${maxDepth})`);
  }
  state.visited += 1;
  if (state.visited > state.maxNodes) {
    throw new Error(`JSON node count exceeds maximum (${state.maxNodes})`);
  }
  if (value && typeof value === 'object') {
    if (state.seen.has(value)) {
      throw new Error('JSON circular reference detected');
    }
    state.seen.add(value);
    try {
      if (Array.isArray(value)) {
        for (let i = 0; i < value.length; i += 1) {
          assertJsonDepth(value[i], maxDepth, depth + 1, state);
        }
      } else {
        const keys = Object.keys(value);
        for (let i = 0; i < keys.length; i += 1) {
          assertJsonDepth(value[keys[i]], maxDepth, depth + 1, state);
        }
      }
    } finally {
      state.seen.delete(value);
    }
  }
}

function readJsonObjectBounded(filePath, maxBytes = 1024 * 1024, label = 'JSON file', stopDir = null, maxDepth = 32) {
  const raw = readRegularFileBounded(filePath, maxBytes, label, stopDir);
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in ${label}: ${err.message}`);
  }
  assertJsonDepth(parsed, maxDepth);
  if (!isPlainObject(parsed)) {
    const actual = parsed === null ? 'null' : Array.isArray(parsed) ? 'array' : typeof parsed;
    throw new Error(`Expected JSON object in ${label}, got ${actual}`);
  }
  return parsed;
}

function unlinkTempIfRegularFile(tmpPath) {
  try {
    const st = fs.lstatSync(tmpPath);
    if (!st.isSymbolicLink() && st.isFile()) fs.unlinkSync(tmpPath);
  } catch { /* ignore */ }
}

function writeAtomicNoFollow(filePath, content, label = 'file', mode = 0o600, stopDir = null) {
  assertNonEmptyPath(filePath, label);
  if (typeof content !== 'string' && !Buffer.isBuffer(content)) {
    throw new Error(`Invalid content for ${label}: expected string or Buffer`);
  }

  const resolved = assertNoAncestorSymlinks(filePath, label, stopDir);
  const dir = path.dirname(resolved);
  fs.mkdirSync(dir, { recursive: true, mode: mode === 0o600 ? 0o700 : 0o755 });
  assertNoAncestorSymlinks(resolved, label, stopDir);

  const tmpPath = `${resolved}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  try {
    const fd = fs.openSync(tmpPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, mode);
    try {
      const buf = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
      let off = 0;
      while (off < buf.length) {
        const w = fs.writeSync(fd, buf, off, buf.length - off);
        if (w <= 0) throw new Error(`Short write for ${label}`);
        off += w;
      }
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    if (process.platform !== 'win32') fs.chmodSync(tmpPath, mode);
    assertNotSymlinkIfExists(resolved, label);
    fs.renameSync(tmpPath, resolved);
    return resolved;
  } catch (err) {
    unlinkTempIfRegularFile(tmpPath);
    throw err;
  }
}

function appendNoFollow(filePath, content, label = 'file', mode = 0o600, stopDir = null) {
  assertNonEmptyPath(filePath, label);
  if (typeof content !== 'string' && !Buffer.isBuffer(content)) {
    throw new Error(`Invalid content for ${label}: expected string or Buffer`);
  }

  const resolved = assertNoAncestorSymlinks(filePath, label, stopDir);
  assertNotSymlinkIfExists(resolved, label);
  const dir = path.dirname(resolved);
  fs.mkdirSync(dir, { recursive: true, mode: mode === 0o600 ? 0o700 : 0o755 });
  assertNoAncestorSymlinks(resolved, label, stopDir);

  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_APPEND |
    fs.constants.O_CREAT |
    (fs.constants.O_NOFOLLOW || 0);

  let fd;
  try {
    fd = fs.openSync(resolved, flags, mode);
  } catch (err) {
    if (err && err.code === 'ELOOP') throw new Error(`Refusing symlink at ${label}: ${resolved}`);
    throw err;
  }

  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) throw new Error(`Refusing non-regular file at ${label}: ${resolved}`);
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
    let offset = 0;
    while (offset < buf.length) {
      const written = fs.writeSync(fd, buf, offset, buf.length - offset);
      if (written <= 0) throw new Error(`Short write while appending to ${label}: ${resolved}`);
      offset += written;
    }
    return resolved;
  } finally {
    fs.closeSync(fd);
  }
}

function removeDirIfNotSymlink(dirPath) {
  try {
    const st = fs.lstatSync(dirPath);
    if (!st.isSymbolicLink()) fs.rmSync(dirPath, { recursive: true, force: true });
  } catch { /* ignore */ }
}

function copyTreeSafe(srcRoot, destDir, options = {}) {
  const { items, filter, label = 'destination directory', stopDir = null } = options || {};
  assertNonEmptyPath(srcRoot, 'source directory');
  assertNonEmptyPath(destDir, label);
  if (items !== undefined && !Array.isArray(items)) {
    throw new Error(`Invalid items option for ${label}: expected array`);
  }
  if (filter !== undefined && typeof filter !== 'function') {
    throw new Error(`Invalid filter option for ${label}: expected function`);
  }

  const resolvedSrc = path.resolve(srcRoot);
  const resolvedDest = path.resolve(destDir);

  assertNoAncestorSymlinks(resolvedDest, label, stopDir);
  const existingDestStat = assertNoSymlinksInTree(resolvedDest, label);
  if (existingDestStat && !existingDestStat.isDirectory()) {
    throw new Error(`Refusing to overwrite non-directory at ${label}: ${resolvedDest}`);
  }

  const srcStat = assertNotSymlinkIfExists(resolvedSrc, 'source directory');
  if (!srcStat) throw new Error(`Source directory does not exist: ${resolvedSrc}`);
  if (!srcStat.isDirectory()) throw new Error(`Source path is not a directory: ${resolvedSrc}`);

  const relDestFromSrc = path.relative(resolvedSrc, resolvedDest);
  if (resolvedDest === resolvedSrc || (!items && !relDestFromSrc.startsWith('..') && !path.isAbsolute(relDestFromSrc))) {
    throw new Error(`Refusing overlapping destination inside source for ${label}: ${resolvedDest}`);
  }

  fs.mkdirSync(path.dirname(resolvedDest), { recursive: true });
  assertNoAncestorSymlinks(resolvedDest, label, stopDir);

  const token = `${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
  const stageDir = `${resolvedDest}.${token}.stage`;
  const backupDir = `${resolvedDest}.${token}.bak`;
  fs.mkdirSync(stageDir, { mode: 0o755 });

  let movedExistingToBackup = false;
  let swapped = false;

  try {
    const cpOpts = {
      recursive: true,
      force: true,
      dereference: false,
      ...(typeof filter === 'function' ? { filter } : {}),
    };

    if (items) {
      for (const item of items) {
        assertNonEmptyPath(item, 'copy item');
        const srcItem = path.resolve(resolvedSrc, item);
        const relItem = path.relative(resolvedSrc, srcItem);
        if (!relItem || relItem.startsWith('..') || path.isAbsolute(relItem)) {
          throw new Error(`Refusing out-of-root copy item: ${item}`);
        }
        assertNoAncestorSymlinks(srcItem, `source item ${item}`, resolvedSrc);
        const dstItem = path.resolve(stageDir, relItem);
        const itemStat = typeof filter === 'function'
          ? assertNoSymlinksInFilteredTree(srcItem, dstItem, filter, `source item ${item}`)
          : assertNoSymlinksInTree(srcItem, `source item ${item}`);
        if (!itemStat) continue;

        fs.mkdirSync(path.dirname(dstItem), { recursive: true });
        fs.cpSync(srcItem, dstItem, cpOpts);
      }
    } else {
      if (typeof filter === 'function') {
        assertNoSymlinksInFilteredTree(resolvedSrc, stageDir, filter, 'source directory');
      } else {
        assertNoSymlinksInTree(resolvedSrc, 'source directory');
      }
      fs.cpSync(resolvedSrc, stageDir, cpOpts);
    }

    const preSwapStat = assertNotSymlinkIfExists(resolvedDest, label);
    if (preSwapStat) {
      if (!preSwapStat.isDirectory()) {
        throw new Error(`Refusing to overwrite non-directory at ${label}: ${resolvedDest}`);
      }
      fs.renameSync(resolvedDest, backupDir);
      movedExistingToBackup = true;
    }

    fs.renameSync(stageDir, resolvedDest);
    swapped = true;

    if (movedExistingToBackup) removeDirIfNotSymlink(backupDir);
    return resolvedDest;
  } catch (err) {
    if (movedExistingToBackup && !swapped) {
      try {
        if (!fs.existsSync(resolvedDest) && fs.existsSync(backupDir)) {
          fs.renameSync(backupDir, resolvedDest);
        }
      } catch { /* best-effort restore */ }
    }
    if (!swapped) removeDirIfNotSymlink(stageDir);
    throw err;
  }
}

function filterWindowsPathext(pathextEnv) {
  if (typeof pathextEnv !== 'string' || pathextEnv.trim().length === 0) {
    return [...ALLOWED_WIN_PATHEXT];
  }
  const seen = new Set();
  const filtered = [];
  for (const raw of pathextEnv.split(';')) {
    const ext = raw.trim().toLowerCase();
    if (!ext || seen.has(ext)) continue;
    if (ALLOWED_WIN_PATHEXT_SET.has(ext)) {
      seen.add(ext);
      filtered.push(ext);
    }
  }
  return filtered.length > 0 ? filtered : [...ALLOWED_WIN_PATHEXT];
}

function assertSafeWindowsCmdArg(value, label = 'argument') {
  if (typeof value !== 'string') throw new Error(`Invalid ${label}: expected string`);
  if (UNSAFE_WIN_CMD_ARG_RE.test(value) || value.endsWith('\\')) {
    throw new Error(`Unsafe Windows cmd.exe ${label}: contains forbidden metacharacters or trailing backslash`);
  }
  return value;
}

function formatWindowsCmdShim(nodeTargetPath) {
  assertNonEmptyPath(nodeTargetPath, 'Windows cmd shim target');
  if (nodeTargetPath !== nodeTargetPath.trim()) {
    throw new Error('Unsafe Windows cmd shim target: leading or trailing whitespace is not allowed');
  }
  if (UNSAFE_WIN_SHIM_CTRL_RE.test(nodeTargetPath)) {
    throw new Error('Unsafe Windows cmd shim target: contains control or shell-expansion characters');
  }
  assertSafeWindowsCmdArg(nodeTargetPath, 'Windows cmd shim target');
  return `@echo off\r\nnode "${nodeTargetPath}" %*\r\n`;
}

function getHomeDir(env = process.env) {
  const safeEnv = env || process.env;
  const raw =
    (typeof safeEnv.HOME === 'string' && safeEnv.HOME.trim()) ||
    (typeof safeEnv.USERPROFILE === 'string' && safeEnv.USERPROFILE.trim()) ||
    os.homedir();
  assertNonEmptyPath(raw, 'home directory');
  return raw;
}

function resolveCrewConfigDir(env = process.env) {
  const safeEnv = env || process.env;
  const explicit = typeof safeEnv.CREW_CONFIG_DIR === 'string' ? safeEnv.CREW_CONFIG_DIR.trim() : '';
  if (explicit) {
    assertNonEmptyPath(explicit, 'CREW_CONFIG_DIR');
    return path.resolve(explicit);
  }
  return path.join(getHomeDir(safeEnv), '.config', 'crew');
}

module.exports = {
  DARWIN_SYSTEM_SYMLINKS,
  ALLOWED_WIN_PATHEXT,
  assertNonEmptyPath,
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  resolveContainedPath,
  assertNoSymlinksInTree,
  dirIdentityKey,
  readRegularFileBounded,
  isPlainObject,
  assertJsonDepth,
  readJsonObjectBounded,
  writeAtomicNoFollow,
  appendNoFollow,
  copyTreeSafe,
  filterWindowsPathext,
  assertSafeWindowsCmdArg,
  formatWindowsCmdShim,
  getHomeDir,
  resolveCrewConfigDir,
};
