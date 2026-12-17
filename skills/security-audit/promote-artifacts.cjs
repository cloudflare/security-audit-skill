#!/usr/bin/env node
"use strict";

/**
 * Promotes allowlisted files from an agent's scratch/ into its parent-owned
 * artifacts/ (the Promotion procedure of SKILL.md). Node built-ins only.
 *
 * Usage:
 *   node promote-artifacts.cjs [--unsafe-open] --check
 *   node promote-artifacts.cjs [--unsafe-open] <scratch-dir> <artifacts-dir> <allowlist.json>
 *
 * The allowlist is {"max_total_bytes": N, "files": [{"path": "a/b.txt", "max_bytes": N}]}.
 * Each path is scratch-relative and lands at the same relative path below artifacts/.
 *
 * Two ways to walk the directories:
 * - anchored (Linux with /proc/self/fd): each component opens relative to the
 *   descriptor of its parent, no-follow, starting from descriptors that the
 *   parent retains for both roots. No path is reopened from the top.
 * - walk (Windows, macOS, and other platforms): each component is checked with
 *   lstat, the leaf opens through safe-open.cjs, and every component is checked
 *   again after the copy. A swap between the checks is detected, not prevented.
 *
 * Both open the leaf no-follow and nonblocking through safe-open.cjs, so the
 * platform policy is the one of the validators: Windows works by default;
 * another platform without O_NOFOLLOW needs --unsafe-open. A symlink, FIFO,
 * socket, device, directory, hard-linked file, oversize file, or file that
 * changes during the copy is never promoted, with or without --unsafe-open.
 */

const nodeFs = require("node:fs");
const nodePath = require("node:path");
const { SafeOpenError, UNSAFE_OPEN_ENV, createOpener } = require("./safe-open.cjs");
const {
  JsonStructureError,
  LIMITS,
  isSafeRelativePath,
  preflightJsonText,
  readFileWithinLimit,
  safeQuote,
} = require("./validate-coverage-ledger.cjs");

const COPY_CHUNK_BYTES = 64 * 1024;
const OPT_IN = `--unsafe-open (${UNSAFE_OPEN_ENV}=1)`;
const USAGE = [
  "Usage: node promote-artifacts.cjs [--unsafe-open] <scratch-dir> <artifacts-dir> <allowlist.json>",
  "       node promote-artifacts.cjs [--unsafe-open] --check",
  "  The allowlist is {\"max_total_bytes\": N, \"files\": [{\"path\": \"<scratch-relative>\", \"max_bytes\": N}]}.",
  "  --check: report whether this platform can promote, and how.",
  "  --unsafe-open: run on a platform other than Windows that cannot open files without following links",
  `  (no O_NOFOLLOW), with a weaker check. ${UNSAFE_OPEN_ENV}=1 has the same effect. It never promotes a symlink.`,
].join("\n");

const hasOwn = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);

class PromotionError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

function validateAllowlist(allowlist) {
  const errors = [];
  if (!isObject(allowlist)) return ["$: expected an object with max_total_bytes and files"];
  for (const key of Object.keys(allowlist)) {
    if (key !== "max_total_bytes" && key !== "files") errors.push(`$: unexpected property ${safeQuote(key)}`);
  }
  const total = allowlist.max_total_bytes;
  const validTotal = Number.isSafeInteger(total) && total >= 0;
  if (!validTotal) errors.push("$.max_total_bytes: expected a non-negative safe integer");
  if (!Array.isArray(allowlist.files)) {
    errors.push("$.files: expected an array");
    return errors;
  }
  if (allowlist.files.length > LIMITS.collectionItems) {
    errors.push(`$.files: exceeds ${LIMITS.collectionItems} entries`);
    return errors;
  }
  const seen = new Set();
  allowlist.files.forEach((entry, index) => {
    const at = `$.files[${index}]`;
    if (!isObject(entry)) {
      errors.push(`${at}: expected an object with path and max_bytes`);
      return;
    }
    for (const key of Object.keys(entry)) {
      if (key !== "path" && key !== "max_bytes") errors.push(`${at}: unexpected property ${safeQuote(key)}`);
    }
    if (!hasOwn(entry, "path") || !isSafeRelativePath(entry.path)) {
      errors.push(`${at}.path: expected a safe relative path (no absolute, empty, ".", "..", or reserved component)`);
    } else if (seen.has(entry.path.toLowerCase())) {
      errors.push(`${at}.path: duplicate path ${safeQuote(entry.path)}`);
    } else {
      seen.add(entry.path.toLowerCase());
    }
    if (!Number.isSafeInteger(entry.max_bytes) || entry.max_bytes < 0) {
      errors.push(`${at}.max_bytes: expected a non-negative safe integer`);
    } else if (validTotal && entry.max_bytes > total) {
      errors.push(`${at}.max_bytes: exceeds max_total_bytes`);
    }
  });
  return errors.slice(0, LIMITS.validationErrors);
}

const sameId = (a, b) => a.dev === b.dev && a.ino === b.ino;

// deps: { fs, path, platform, env, warn, anchored }. Every field is optional;
// tests inject a wrapped fs and a platform. anchored: false forces the walk.
function createPromoter(deps = {}) {
  const fs = deps.fs || nodeFs;
  const path = deps.path || nodePath;
  const platform = deps.platform || process.platform;
  const env = deps.env || process.env;
  const warn = deps.warn || ((message) => process.stderr.write(`${message}\n`));
  // checkSupport prints the weak-check warning once, in the words of this script.
  const opener = createOpener({ fs, path, platform, env, warn: (message) => { if (!/weaker lstat and fstat check/.test(message)) warn(message); } });
  const c = fs.constants;
  const has = (flag) => Number.isInteger(flag) && flag !== 0;
  const strongOpen = has(c.O_NOFOLLOW) && has(c.O_NONBLOCK);
  let anchoredResult;
  let warnedWeak = false;

  const fstat = (fd) => fs.fstatSync(fd, { bigint: true });
  const lstat = (file) => fs.lstatSync(file, { bigint: true });
  const close = (fd) => { try { fs.closeSync(fd); } catch { /* the first error matters more */ } };
  const proc = (fd, name) => `/proc/self/fd/${fd}/${name}`;
  const dirFlags = () => c.O_RDONLY | c.O_DIRECTORY | c.O_NOFOLLOW | c.O_NONBLOCK;

  // Descriptor-relative opens need /proc/self/fd/<fd>/<name> to resolve against
  // the directory that <fd> holds. Probe it once instead of trusting the platform name.
  function anchored() {
    if (anchoredResult !== undefined) return anchoredResult;
    anchoredResult = false;
    if (deps.anchored === false || platform !== "linux" || !strongOpen || !has(c.O_DIRECTORY)) return anchoredResult;
    let fd;
    try {
      fd = fs.openSync(".", dirFlags());
      anchoredResult = sameId(fs.statSync(proc(fd, "."), { bigint: true }), fstat(fd));
    } catch {
      anchoredResult = false;
    } finally {
      if (fd !== undefined) close(fd);
    }
    return anchoredResult;
  }

  // O_DIRECTORY | O_NOFOLLOW on a symlink fails with ELOOP or, on Linux, ENOTDIR.
  // lstat tells the two cases apart for the message only; the open already failed.
  function isLink(error, file) {
    if (error && (error.code === "ELOOP" || error.code === "EMLINK")) return true;
    if (!error || error.code !== "ENOTDIR") return false;
    try { return lstat(file).isSymbolicLink(); } catch { return false; }
  }

  function unsafeOpenSet(options) {
    return options.unsafeOpen === true || env[UNSAFE_OPEN_ENV] === "1";
  }

  // Returns { supported, mode, reason }. Mode "anchored" or "walk".
  function checkSupport(options = {}) {
    if (anchored()) return { supported: true, mode: "anchored", reason: "descriptor-relative no-follow opens through /proc/self/fd" };
    if (strongOpen || platform === "win32") {
      return { supported: true, mode: "walk", reason: "lstat walk with identity checks before and after the copy; no descriptor-relative opens on this platform" };
    }
    const reason = "this platform cannot open files without following links (no O_NOFOLLOW)";
    if (!unsafeOpenSet(options)) {
      return { supported: false, mode: "walk", reason: `${reason}. Run in Docker or WSL2, or pass ${OPT_IN} to use a weaker check at your own risk.` };
    }
    if (!warnedWeak) {
      warnedWeak = true;
      warn(`warning: ${OPT_IN} is set and ${reason}; promotion uses a weaker lstat and fstat check`);
    }
    return { supported: true, mode: "walk", reason: `${reason}; ${OPT_IN} is set, so promotion uses a weaker lstat and fstat check` };
  }

  // Opens and retains both roots. Call it before the sandbox starts and keep the
  // handle out of the sandbox. libuv opens every descriptor close-on-exec.
  function openTrustedRoots(scratchDir, artifactsDir, options = {}) {
    const support = checkSupport(options);
    if (!support.supported) throw new PromotionError("PLATFORM_UNSUPPORTED", support.reason);
    const roots = { mode: support.mode, unsafeOpen: unsafeOpenSet(options) && !strongOpen && platform !== "win32" };
    const openRoot = (dir, label) => {
      if (support.mode === "anchored") {
        let fd;
        try {
          fd = fs.openSync(dir, dirFlags());
        } catch (error) {
          if (isLink(error, dir)) throw new PromotionError("SYMLINK_REJECTED", `${label} root must not be a symlink`);
          throw new PromotionError("ROOT_OPEN_FAILED", `${label} root could not be opened as a directory`);
        }
        return { fd, id: fstat(fd) };
      }
      const resolved = path.resolve(dir);
      let stat;
      try {
        stat = lstat(resolved);
      } catch {
        throw new PromotionError("ROOT_OPEN_FAILED", `${label} root could not be opened as a directory`);
      }
      if (stat.isSymbolicLink()) throw new PromotionError("SYMLINK_REJECTED", `${label} root must not be a symlink`);
      if (!stat.isDirectory()) throw new PromotionError("ROOT_OPEN_FAILED", `${label} root could not be opened as a directory`);
      return { path: resolved, id: stat };
    };
    roots.scratch = openRoot(scratchDir, "scratch");
    try {
      roots.artifacts = openRoot(artifactsDir, "artifacts");
    } catch (error) {
      closeRoots(roots);
      throw error;
    }
    if (sameId(roots.scratch.id, roots.artifacts.id)) {
      closeRoots(roots);
      throw new PromotionError("SAME_ROOT", "scratch and artifacts roots must be different directories");
    }
    return roots;
  }

  function closeRoots(roots) {
    for (const root of [roots.scratch, roots.artifacts]) {
      if (root && root.fd !== undefined) {
        close(root.fd);
        root.fd = undefined;
      }
    }
  }

  function rootPath(root, label) {
    const now = lstat(root.path);
    if (now.isSymbolicLink() || !now.isDirectory() || !sameId(now, root.id)) {
      throw new PromotionError("ROOT_CHANGED", `${label} root changed after it was opened`);
    }
    return root.path;
  }

  function openError(error, label) {
    const code = error && error.code;
    if (code === "ELOOP" || code === "EMLINK") return new PromotionError("SYMLINK_REJECTED", `${label} must not be a symlink`);
    if (code === "ENOENT") return new PromotionError("NOT_FOUND", `${label} does not exist`);
    if (code === "ENOTDIR") return new PromotionError("NOT_A_DIRECTORY", `${label} has a parent that is not a directory`);
    if (code === "ENXIO" || code === "EISDIR") return new PromotionError("NOT_REGULAR_FILE", `${label} must be a regular file`);
    if (error instanceof SafeOpenError) {
      if (/symlink/.test(error.message)) return new PromotionError("SYMLINK_REJECTED", `${label} must not be a symlink`);
      if (/regular file/.test(error.message)) return new PromotionError("NOT_REGULAR_FILE", `${label} must be a regular file`);
      if (/changed/.test(error.message)) return new PromotionError("SOURCE_CHANGED", `${label} changed while it was opened`);
    }
    return new PromotionError("OPEN_FAILED", `${label} could not be opened safely`);
  }

  // Steps 2 and 7 (anchored): open each directory relative to its parent's
  // descriptor, no-follow. With create, make a missing one exclusively, then reopen it.
  function openDirs(rootFd, segments, create, label) {
    let fd = rootFd;
    try {
      for (const segment of segments) {
        let next;
        try {
          next = fs.openSync(proc(fd, segment), dirFlags());
        } catch (error) {
          if (isLink(error, proc(fd, segment))) throw new PromotionError("SYMLINK_REJECTED", `${label} directory must not be a symlink`);
          if (!create || !error || error.code !== "ENOENT") throw openError(error, `${label} directory`);
          try {
            fs.mkdirSync(proc(fd, segment), { mode: 0o700 });
            next = fs.openSync(proc(fd, segment), dirFlags());
          } catch (inner) {
            throw openError(inner, `${label} directory`);
          }
        }
        if (!fstat(next).isDirectory()) {
          close(next);
          throw new PromotionError("NOT_A_DIRECTORY", `${label} directory is not a directory`);
        }
        if (fd !== rootFd) close(fd);
        fd = next;
      }
      return fd;
    } catch (error) {
      if (fd !== rootFd) close(fd);
      throw error;
    }
  }

  // Steps 2 and 7 (walk): lstat each directory below the root. With create, make
  // a missing one exclusively (never recursively), then check it. Returns the
  // checked components so they can be checked again after the copy.
  function walkDirs(root, segments, create, label) {
    const checked = [];
    let current = root;
    for (const segment of segments) {
      current = path.join(current, segment);
      let stat;
      try {
        stat = lstat(current);
      } catch (error) {
        if (!create || !error || error.code !== "ENOENT") throw openError(error, `${label} directory`);
        try {
          fs.mkdirSync(current, { mode: 0o700 });
          stat = lstat(current);
        } catch (inner) {
          throw openError(inner, `${label} directory`);
        }
      }
      if (stat.isSymbolicLink()) throw new PromotionError("SYMLINK_REJECTED", `${label} directory must not be a symlink`);
      if (!stat.isDirectory()) throw new PromotionError("NOT_A_DIRECTORY", `${label} directory is not a directory`);
      checked.push([current, stat]);
    }
    return { dir: current, checked };
  }

  function recheck(checked, code, label) {
    for (const [file, before] of checked) {
      let now;
      try {
        now = lstat(file);
      } catch {
        throw new PromotionError(code, `${label} changed during the copy`);
      }
      if (now.isSymbolicLink() || !sameId(now, before)) throw new PromotionError(code, `${label} changed during the copy`);
    }
  }

  const unchanged = (a, b) => b.isFile() && sameId(a, b) && b.nlink === 1n && b.size === a.size &&
    b.mtimeNs === a.mtimeNs && b.ctimeNs === a.ctimeNs;

  function promoteOne(roots, entry, remaining) {
    // Step 1. The allowlist was validated; this guards a direct caller.
    if (!isSafeRelativePath(entry.path)) throw new PromotionError("INVALID_PATH", "path is not a safe relative path");
    const segments = entry.path.split("/");
    const leaf = segments.pop();
    const anchoredMode = roots.mode === "anchored";
    const toClose = [];
    const walked = [];
    let source;
    let destination;
    let removeDestination = null;
    let promoted = false;
    try {
      // Steps 2 and 3: walk to the leaf and open it no-follow and nonblocking.
      let sourcePath;
      let before;
      if (anchoredMode) {
        const dirFd = openDirs(roots.scratch.fd, segments, false, "scratch");
        if (dirFd !== roots.scratch.fd) toClose.push(dirFd);
        sourcePath = proc(dirFd, leaf);
      } else {
        const walk = walkDirs(rootPath(roots.scratch, "scratch"), segments, false, "scratch");
        sourcePath = path.join(walk.dir, leaf);
        try {
          before = lstat(sourcePath);
        } catch (error) {
          throw openError(error, "scratch entry");
        }
        if (before.isSymbolicLink()) throw new PromotionError("SYMLINK_REJECTED", "scratch entry must not be a symlink");
        if (!before.isFile()) throw new PromotionError("NOT_REGULAR_FILE", "scratch entry must be a regular file");
        walked.push(...walk.checked, [sourcePath, before]);
      }
      try {
        source = opener.openWithoutFollowing(sourcePath, { label: "scratch entry", unsafeOpen: roots.unsafeOpen });
      } catch (error) {
        throw openError(error, "scratch entry");
      }

      // Step 4: a regular file with one link, within both limits.
      const initial = fstat(source);
      if (!initial.isFile()) throw new PromotionError("NOT_REGULAR_FILE", "scratch entry must be a regular file");
      if (before && !sameId(initial, before)) throw new PromotionError("SOURCE_CHANGED", "scratch entry changed while it was opened");
      if (initial.nlink !== 1n) throw new PromotionError("HARD_LINK_REJECTED", "scratch entry must have exactly one link");
      const limit = BigInt(Math.min(entry.max_bytes, remaining));
      if (initial.size > BigInt(entry.max_bytes)) throw new PromotionError("FILE_TOO_LARGE", `scratch entry exceeds its limit of ${entry.max_bytes} bytes`);
      if (initial.size > limit) throw new PromotionError("TOTAL_TOO_LARGE", "scratch entry exceeds the remaining cumulative limit");

      // Step 7: walk the destination, creating missing directories exclusively.
      // Step 8: create the leaf exclusively and check it.
      const createFlags = c.O_WRONLY | c.O_CREAT | c.O_EXCL | (has(c.O_NOFOLLOW) ? c.O_NOFOLLOW : 0) | (has(c.O_NONBLOCK) ? c.O_NONBLOCK : 0);
      let destinationPath;
      if (anchoredMode) {
        const dirFd = openDirs(roots.artifacts.fd, segments, true, "artifacts");
        if (dirFd !== roots.artifacts.fd) toClose.push(dirFd);
        destinationPath = proc(dirFd, leaf);
      } else {
        const walk = walkDirs(rootPath(roots.artifacts, "artifacts"), segments, true, "artifacts");
        destinationPath = path.join(walk.dir, leaf);
        walked.push(...walk.checked);
      }
      try {
        destination = fs.openSync(destinationPath, createFlags, 0o600);
      } catch (error) {
        if (error && error.code === "EEXIST") throw new PromotionError("DESTINATION_EXISTS", "destination already exists");
        throw openError(error, "destination");
      }
      const created = fstat(destination);
      removeDestination = () => {
        if (!anchoredMode) {
          // Remove only the file that this call created.
          let now;
          try { now = lstat(destinationPath); } catch { return; }
          if (!sameId(now, created)) return;
        }
        try { fs.unlinkSync(destinationPath); } catch { /* nothing more to do */ }
      };
      if (!created.isFile() || created.nlink !== 1n) throw new PromotionError("DESTINATION_CHANGED", "destination is not a new regular file with one link");
      if (!anchoredMode) walked.push([destinationPath, created]);

      // Steps 5, 6, and 8: copy from the verified descriptor, bounded by the
      // verified size and the limits, then fstat both sides again.
      const buffer = Buffer.allocUnsafe(COPY_CHUNK_BYTES);
      let copied = 0n;
      for (;;) {
        const count = fs.readSync(source, buffer, 0, buffer.length, Number(copied));
        if (count === 0) break;
        copied += BigInt(count);
        if (copied > BigInt(entry.max_bytes)) throw new PromotionError("FILE_TOO_LARGE", `scratch entry exceeded its limit of ${entry.max_bytes} bytes during the copy`);
        if (copied > limit) throw new PromotionError("TOTAL_TOO_LARGE", "scratch entry exceeded the remaining cumulative limit during the copy");
        if (copied > initial.size) throw new PromotionError("SOURCE_CHANGED", "scratch entry grew during the copy");
        let offset = 0;
        while (offset < count) {
          const written = fs.writeSync(destination, buffer, offset, count - offset);
          if (written <= 0) throw new PromotionError("WRITE_FAILED", "destination write made no progress");
          offset += written;
        }
      }
      if (copied !== initial.size || !unchanged(initial, fstat(source))) {
        throw new PromotionError("SOURCE_CHANGED", "scratch entry changed during the copy");
      }
      const final = fstat(destination);
      if (!final.isFile() || !sameId(final, created) || final.nlink !== 1n || final.size !== copied) {
        throw new PromotionError("DESTINATION_CHANGED", "destination changed during the copy");
      }
      if (!anchoredMode) {
        recheck(walked.slice(0, walked.length - 1), "SOURCE_CHANGED", "a scratch or artifacts directory or the scratch entry");
        recheck(walked.slice(-1), "DESTINATION_CHANGED", "destination");
      }
      promoted = true;
      return { path: entry.path, bytes: Number(copied) };
    } finally {
      if (source !== undefined) close(source);
      if (destination !== undefined) close(destination);
      if (!promoted && removeDestination) removeDestination();
      for (const fd of toClose) close(fd);
    }
  }

  // Step 11: a failed entry is discarded (never promoted) and reported with its
  // reason; the caller keeps decisive evidence as needs_validation with that reason.
  function promoteFromRoots(roots, allowlist) {
    const errors = validateAllowlist(allowlist);
    if (errors.length) return { ok: false, promoted: [], discarded: [], totalBytes: 0, errors };
    const promoted = [];
    const discarded = [];
    let totalBytes = 0;
    for (const entry of allowlist.files) {
      try {
        const item = promoteOne(roots, entry, allowlist.max_total_bytes - totalBytes);
        promoted.push(item);
        totalBytes += item.bytes;
      } catch (error) {
        const known = error instanceof PromotionError;
        discarded.push({
          path: entry.path,
          code: known ? error.code : "PROMOTION_FAILED",
          reason: known ? error.message : "scratch entry could not be promoted safely",
        });
      }
    }
    return { ok: discarded.length === 0, promoted, discarded, totalBytes, errors: [] };
  }

  function promoteArtifacts(scratchDir, artifactsDir, allowlist, options = {}) {
    const errors = validateAllowlist(allowlist);
    if (errors.length) return { ok: false, promoted: [], discarded: [], totalBytes: 0, errors };
    let roots;
    try {
      roots = openTrustedRoots(scratchDir, artifactsDir, options);
    } catch (error) {
      const reason = error instanceof PromotionError ? error.message : "the roots could not be opened safely";
      return { ok: false, promoted: [], discarded: [], totalBytes: 0, errors: [reason] };
    }
    try {
      return promoteFromRoots(roots, allowlist);
    } finally {
      closeRoots(roots);
    }
  }

  function run(argv) {
    const unsafeOpen = argv.includes("--unsafe-open");
    const args = argv.filter((arg) => arg !== "--unsafe-open");
    const out = deps.stdout || ((line) => console.log(line));
    const err = deps.stderr || ((line) => console.error(line));
    if (args.length === 1 && args[0] === "--check") {
      const support = checkSupport({ unsafeOpen });
      if (!support.supported) {
        err(`FAIL: ${support.reason}`);
        return 1;
      }
      out(`PASS: artifact promotion can run (${support.mode}: ${support.reason})`);
      return 0;
    }
    if (args.length !== 3 || args.some((arg) => arg === "" || arg.startsWith("-"))) {
      err(USAGE);
      return 1;
    }
    const [scratchDir, artifactsDir, allowlistFile] = args;
    let allowlist;
    try {
      const contents = readFileWithinLimit(allowlistFile, unsafeOpen, "allowlist");
      preflightJsonText(contents);
      allowlist = JSON.parse(contents);
    } catch (error) {
      const reason = error instanceof SafeOpenError || error instanceof JsonStructureError
        ? error.message
        : error instanceof SyntaxError ? "invalid JSON syntax" : "allowlist could not be read safely";
      err(`Failed to read allowlist: ${reason}`);
      return 1;
    }
    const result = promoteArtifacts(scratchDir, artifactsDir, allowlist, { unsafeOpen });
    for (const message of result.errors) err(`ERROR: ${message}`);
    for (const item of result.promoted) out(`PROMOTED: ${safeQuote(item.path)} (${item.bytes} bytes)`);
    for (const item of result.discarded) err(`DISCARDED: ${safeQuote(item.path)}: ${item.code}: ${item.reason}`);
    if (!result.ok) {
      const count = result.errors.length || result.discarded.length;
      err(`FAIL: ${count} ${result.errors.length ? "allowlist error(s)" : "entry(ies) discarded"}`);
      return 1;
    }
    out(`PASS: promoted ${result.promoted.length} file(s), ${result.totalBytes} bytes`);
    return 0;
  }

  return { checkSupport, closeRoots, openTrustedRoots, promoteArtifacts, promoteFromRoots, run };
}

const defaultPromoter = createPromoter();

module.exports = {
  PromotionError,
  createPromoter,
  validateAllowlist,
  checkSupport: defaultPromoter.checkSupport,
  closeRoots: defaultPromoter.closeRoots,
  openTrustedRoots: defaultPromoter.openTrustedRoots,
  promoteArtifacts: defaultPromoter.promoteArtifacts,
  promoteFromRoots: defaultPromoter.promoteFromRoots,
};

if (require.main === module) process.exit(defaultPromoter.run(process.argv.slice(2)));
