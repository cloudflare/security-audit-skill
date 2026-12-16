"use strict";

/**
 * Opens a validator input file for reading without following a link and
 * without blocking on a FIFO. Node built-ins only.
 *
 * - With O_NOFOLLOW and O_NONBLOCK: open no-follow and nonblocking, then fstat
 *   for a regular file.
 * - On Windows, and on another platform without those flags when the user opts
 *   in with --unsafe-open or SECURITY_AUDIT_UNSAFE_OPEN=1: an identity check.
 *   lstat, open, fstat, lstat again; all three must name the same regular file
 *   (same ino and birth time; a dev of 0, which some Windows builds report from
 *   lstat, counts as unknown).
 * - On another platform without those flags and without the opt-in: refuse.
 *
 * A symlink input is refused unless the user opts in; then the validator reads
 * the resolved target with the same checks. A FIFO, device, socket, directory,
 * a path that starts with "\\", and an identity change are always refused.
 */

const nodeFs = require("node:fs");
const nodePath = require("node:path");

const UNSAFE_OPEN_ENV = "SECURITY_AUDIT_UNSAFE_OPEN";
const OPT_IN = `--unsafe-open (${UNSAFE_OPEN_ENV}=1)`;
const UNSAFE_CHARACTER = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu;

const NO_LOCAL_PATH_HINT = "copy the file to a local drive, or run in WSL2 or Docker";

class SafeOpenError extends Error {}

// Whether two bigint stats name the same file. A file ID (ino) of 0n names no file. A dev of 0n is unknown: on Windows,
// Node can report dev 0n from lstat and the volume serial from fstat for the same file (#240).
function sameFile(a, b) {
  return a.ino !== 0n && a.ino === b.ino && a.birthtimeNs === b.birthtimeNs && (a.dev === b.dev || a.dev === 0n || b.dev === 0n);
}

function quote(value) {
  return JSON.stringify(String(value)).replace(UNSAFE_CHARACTER, (character) => {
    const codePoint = character.codePointAt(0);
    return codePoint <= 0xffff ? `\\u${codePoint.toString(16).padStart(4, "0")}` : `\\u{${codePoint.toString(16)}}`;
  });
}

function hasFlag(value) {
  return Number.isInteger(value) && value !== 0;
}

function isLinkError(error) {
  return Boolean(error) && (error.code === "ELOOP" || error.code === "EMLINK");
}

function symlinkRefusal(label) {
  return new SafeOpenError(`${label} must not be a symlink; use ${OPT_IN} to read its target at your own risk`);
}

// deps: { fs, path, platform, env, warn }. Every field is optional; tests inject
// a fake fs and platform. Each opener prints the weak-check warning at most once.
function createOpener(deps = {}) {
  const fs = deps.fs || nodeFs;
  const path = deps.path || nodePath;
  const platform = deps.platform || process.platform;
  const env = deps.env || process.env;
  const warn = deps.warn || ((message) => process.stderr.write(`${message}\n`));
  let warnedWeakOpen = false;

  function regularFileRefusal(label, stat) {
    return stat.isSymbolicLink() ? symlinkRefusal(label) : new SafeOpenError(`${label} must be a regular file`);
  }

  function closeAndThrow(descriptor, error) {
    try { fs.closeSync(descriptor); } catch { /* the refusal matters more */ }
    throw error;
  }

  function followLink(file, label) {
    const target = fs.realpathSync(file);
    warn(`warning: ${label} is a symlink; ${OPT_IN} is set, so the validator reads its target ${quote(target)}`);
    return target;
  }

  function openNoFollow(file, label, unsafeOpen, followed) {
    const flags = fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK;
    let descriptor;
    try {
      descriptor = fs.openSync(file, flags);
    } catch (error) {
      if (!isLinkError(error)) throw error;
      if (!unsafeOpen || followed) throw symlinkRefusal(label);
      return openNoFollow(followLink(file, label), label, unsafeOpen, true);
    }
    let stat;
    try {
      stat = fs.fstatSync(descriptor, { bigint: true });
    } catch (error) {
      closeAndThrow(descriptor, error);
    }
    if (!stat.isFile()) closeAndThrow(descriptor, new SafeOpenError(`${label} must be a regular file`));
    return descriptor;
  }

  // Windows has no O_NOFOLLOW. Node reports a junction as a symlink. On a file
  // system that reports no file ID (0), a swap cannot be detected.
  function openWithIdentityCheck(file, label, unsafeOpen, followed) {
    const resolved = path.resolve(file);
    if (resolved.startsWith("\\\\")) {
      throw new SafeOpenError(`${label} must not be a device, UNC, or \\\\?\\ path; ${NO_LOCAL_PATH_HINT}`);
    }
    const before = fs.lstatSync(resolved, { bigint: true });
    if (before.isSymbolicLink()) {
      if (!unsafeOpen || followed) throw symlinkRefusal(label);
      return openWithIdentityCheck(followLink(resolved, label), label, unsafeOpen, true);
    }
    if (!before.isFile()) throw regularFileRefusal(label, before);
    if (before.ino === 0n) {
      throw new SafeOpenError(`${label} is on a file system that reports no file ID, so the validator cannot check that it did not change; ${NO_LOCAL_PATH_HINT}`);
    }

    const nonBlock = fs.constants.O_NONBLOCK;
    const descriptor = fs.openSync(resolved, fs.constants.O_RDONLY | (hasFlag(nonBlock) ? nonBlock : 0));
    let after;
    let again;
    try {
      after = fs.fstatSync(descriptor, { bigint: true });
      again = fs.lstatSync(resolved, { bigint: true });
    } catch (error) {
      closeAndThrow(descriptor, error);
    }
    // lstat reports a link as not a regular file, so !again.isFile() also refuses a link. The two lstat calls must
    // also agree on dev.
    if (!after.isFile() || !again.isFile() || !sameFile(after, before) || !sameFile(again, before) || again.dev !== before.dev) {
      closeAndThrow(descriptor, new SafeOpenError(`${label} changed while it was opened`));
    }
    return descriptor;
  }

  // options: { label = "input", unsafeOpen = false }. The environment variable
  // also turns on unsafeOpen. Returns a descriptor that the caller must close.
  function openWithoutFollowing(file, options = {}) {
    const label = options.label || "input";
    const unsafeOpen = options.unsafeOpen === true || env[UNSAFE_OPEN_ENV] === "1";
    const hasNoFollow = hasFlag(fs.constants.O_NOFOLLOW);
    const hasNonBlock = hasFlag(fs.constants.O_NONBLOCK);

    if (hasNoFollow && hasNonBlock) return openNoFollow(file, label, unsafeOpen, false);
    if (platform === "win32") return openWithIdentityCheck(file, label, unsafeOpen, false);
    const reason = hasNoFollow
      ? "this platform cannot open files without blocking on a FIFO (no O_NONBLOCK)"
      : "this platform cannot open files without following links (no O_NOFOLLOW)";
    if (!unsafeOpen) {
      throw new SafeOpenError(`${label}: ${reason}. Run in Docker or WSL2, or pass ${OPT_IN} to use a weaker check at your own risk.`);
    }
    if (!warnedWeakOpen) {
      warnedWeakOpen = true;
      warn(`warning: ${OPT_IN} is set and ${reason}; the validator uses a weaker lstat and fstat check`);
    }
    return openWithIdentityCheck(file, label, unsafeOpen, false);
  }

  return { openWithoutFollowing };
}

const defaultOpener = createOpener();

module.exports = {
  SafeOpenError,
  UNSAFE_OPEN_ENV,
  createOpener,
  openWithoutFollowing: defaultOpener.openWithoutFollowing,
  sameFile,
};
