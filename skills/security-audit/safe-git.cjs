"use strict";

/**
 * Runs git on the audited repository, which can be hostile. The configuration of a copied repository (.git/config,
 * config.worktree, and the files that they include) can name programs that git starts during a read: core.fsmonitor,
 * diff.external, diff.<driver>.textconv and .command, filter.<driver>.clean, .smudge, and .process (named by
 * .gitattributes), hooks, and a transport (core.sshCommand, remote.<name>.uploadpack) for the lazy fetch of a partial
 * clone. core.worktree can move the work tree to another directory. Every script runs git on the target through
 * gitTarget(). Node built-ins only.
 *
 * What gitTarget does:
 * - Git 2.31 or later is required: older versions silently ignore GIT_CONFIG_COUNT/GIT_CONFIG_KEY_n/GIT_CONFIG_VALUE_n,
 *   so a hostile repository configuration would run its programs. The version probe runs `git --version` (which reads
 *   no repository configuration or hooks) once and is cached; an older or unparseable version throws GitRefused.
 * - Config overrides go in GIT_CONFIG_COUNT/GIT_CONFIG_KEY_n/GIT_CONFIG_VALUE_n, not `-c`: `-c` splits at the first
 *   "=", so a driver name with "=" (filter.a=b.clean) escapes a `-c` override. The environment has the key and the
 *   value apart. This "command" scope is above every configuration file, so a key that is set here cannot be set by
 *   the repository, also not through include.path or includeIf: an included file has the scope of the file that
 *   includes it. An include can only set keys that are not set here, as the repository file itself can, and an
 *   include of a FIFO only blocks git: the first commands on a repository time out after LIMITS.prepareMs, and
 *   gitTarget refuses.
 * - The filter, diff, and merge drivers of the repository and worktree scopes are listed (`git config --list
 *   --show-scope`, includes followed) and each command is set to "" (filter.<driver>.required to false). A driver
 *   with an empty command does not run. There is no way to stop .gitattributes from naming a driver: the attributes
 *   of the repository ($GIT_DIR/info/attributes, .gitattributes) are above core.attributesFile. The drivers of the
 *   global and system configuration are the user's own and run as before. When the list fails, when it has more than
 *   LIMITS.overrides settings, or when the overrides do not fit in the environment (E2BIG), gitTarget refuses.
 * - diff, show, and log get --no-ext-diff --no-textconv --no-color; diff also gets --ignore-submodules=dirty, because a diff of
 *   the work tree runs `git status` in each submodule, with the filters of the submodule configuration.
 * - GIT_ALLOW_PROTOCOL="" allows no transport: it is above protocol.<name>.allow=always in the repository
 *   configuration, which protocol.allow=never is not. GIT_NO_LAZY_FETCH=1 also stops the lazy fetch. A partial clone
 *   then fails on a missing object: the callers say so.
 * - The .git entry is validated before any git read command. A .git symlink or other special file is refused. A .git
 *   directory must be contained in the repository. A .git file (gitdir: ...) may point outside the repository only
 *   when it is a linked worktree (the gitdir's gitdir backlink points to this worktree's .git file) or a submodule
 *   (the gitdir's core.worktree points to this repository). A commondir file must stay in the repository (or be the
 *   validated linked worktree's worktrees parent), object directories may not be symlinks outside the allowed
 *   repository directories, and each objects/info/alternates entry (relative or absolute) must resolve inside the
 *   repository, gitdir, or common dir. Missing files are safe; malformed or escaping pointers throw GitRefused.
 * - core.worktree: the work tree must be the directory where git found the repository (the first ancestor of the
 *   repository directory, or the directory itself, that has a .git entry). A directory that is a git directory itself
 *   (HEAD, objects, refs; no .git entry) and has a work tree is refused. Else gitTarget throws GitRefused, and the
 *   script stops with exit status 2 (rethrowRefused keeps a fallback from hiding it). A submodule or a linked worktree
 *   sets core.worktree to that same directory and is accepted. GIT_DIR and GIT_WORK_TREE in the environment of the
 *   user are not handled: with them, git can use another repository than the one that the check finds, and a valid
 *   setup can be refused.
 * - The global and system configuration are not changed.
 */

const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync } = require("child_process");

// A git command on the target is stopped at this time: a FIFO in an include.path blocks git. The first two commands
// on a repository (prepare) have a short time, so that such a repository stops the script fast. Tests can change it.
const LIMITS = { timeoutMs: 10 * 60 * 1000, prepareMs: 30 * 1000, overrides: 1000 };
// The driver name can be empty: [filter ""] with "* filter=" in the attributes.
const DRIVER_KEY = /^(filter|diff|merge)\.(.*)\.(clean|smudge|process|required|textconv|command|driver)$/s;
const DRIVER_KEYS = { filter: ["clean", "smudge", "process"], diff: ["textconv", "command"], merge: ["driver"] };
// --no-color: color.diff=always in the repository puts escape codes in the output that the scripts parse.
const NO_DIFF_DRIVERS = ["--no-ext-diff", "--no-textconv", "--no-color"];
// The errors of a git that did not start: the callers report them (plan-units.cjs gitStartWarning).
const START_ERRORS = /^(EPERM|EACCES|ENOENT|EAGAIN)$/;
const FIXED_CONFIG = [
  ["core.fsmonitor", "false"],
  // No hook runs from a read command; a path that is not a directory has no hooks.
  ["core.hooksPath", os.devNull],
  ["diff.external", ""],
  // log.showSignature runs gpg.program; diff.submodule=diff runs git in the submodule.
  ["log.showSignature", "false"],
  ["diff.submodule", "short"],
  ["submodule.recurse", "false"],
  ["protocol.allow", "never"],
];
const FIXED_ENV = { GIT_PAGER: "cat", PAGER: "cat", GIT_TERMINAL_PROMPT: "0", GIT_OPTIONAL_LOCKS: "0", GIT_ALLOW_PROTOCOL: "", GIT_NO_LAZY_FETCH: "1" };

/**
 * gitTarget did not run git: the repository configuration moves the work tree, blocks git, or cannot be overridden.
 * The script must stop (exit 2).
 */
class GitRefused extends Error {
  constructor(message) { super(message); this.code = "EGITREFUSED"; }
}

/** Throws `error` again when it is a GitRefused: a catch that falls back to other data calls this first. */
function rethrowRefused(error) {
  if (error instanceof GitRefused) throw error;
}

const prepared = new Map();

function realOrNull(p) {
  try { return fs.realpathSync.native(p); } catch (_) { return null; }
}

const samePath = (a, b) => (process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b);

/** The first ancestor of `dir`, or `dir`, with a .git entry: where git discovery stops. null when none. */
function discoveryRoot(dir) {
  for (let d = dir; ; d = path.dirname(d)) {
    try { fs.lstatSync(path.join(d, ".git")); return d; } catch (_) { /* go up */ }
    if (path.dirname(d) === d) return null;
  }
}

const lstatOrNull = (p) => {
  try { return fs.lstatSync(p); } catch (error) {
    if (error.code === "ENOENT" || error.code === "ENOTDIR") return null;
    throw new GitRefused(`git refused: cannot inspect ${p} (${error.code || error.message}); audit a fresh clone`);
  }
};

/** Whether `child` (an absolute real path) is `parent` or below it. */
function isInside(parent, child) {
  const a = process.platform === "win32" ? parent.toLowerCase() : parent;
  const b = process.platform === "win32" ? child.toLowerCase() : child;
  const rel = path.relative(a, b);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

/** Resolves a path even when its leaf does not exist: the existing ancestor is realpath'd. */
function canonicalPath(p) {
  const abs = path.resolve(p);
  const real = realOrNull(abs);
  if (real) return real;
  const parent = path.dirname(abs);
  if (parent === abs) return abs;
  return path.join(canonicalPath(parent), path.basename(abs));
}

/** Reads a small regular file, refusing symlinks and other special files. Returns null when absent. */
function readRegularFile(file, label, maxBytes) {
  const st = lstatOrNull(file);
  if (!st) return null;
  if (st.isSymbolicLink() || !st.isFile()) throw new GitRefused(`git refused: ${label} is not a regular file; audit a fresh clone`);
  if (st.size > maxBytes) throw new GitRefused(`git refused: ${label} is too large; audit a fresh clone`);
  let text;
  try { text = fs.readFileSync(file, "utf8"); } catch (error) {
    throw new GitRefused(`git refused: cannot read ${label} (${error.code || error.message}); audit a fresh clone`);
  }
  return { text, real: realOrNull(file) };
}

/** The path in a `gitdir: <path>` file. Throws GitRefused on an unreadable or malformed file. */
function readGitFile(file) {
  const fileInfo = readRegularFile(file, file, 64 * 1024);
  if (!fileInfo) throw new GitRefused(`git refused: cannot read ${file}; audit a fresh clone`);
  const line = fileInfo.text.replace(/\r?\n$/, "");
  if (/[\r\n]/.test(line)) throw new GitRefused(`git refused: ${file} is malformed; audit a fresh clone`);
  const m = /^gitdir:[ \t]+(.+)$/.exec(line);
  if (!m) throw new GitRefused(`git refused: ${file} has no gitdir line; audit a fresh clone`);
  const target = m[1].trim();
  if (!target) throw new GitRefused(`git refused: ${file} has an empty gitdir line; audit a fresh clone`);
  return target;
}

/** A quoted or bare value of a git config key, or null when it cannot be parsed. */
function configValue(raw) {
  const v = raw.trim();
  if (!v) return "";
  if (v.startsWith('"')) {
    let out = "";
    for (let i = 1; i < v.length; i += 1) {
      const c = v[i];
      if (c === '"') return out;
      if (c === "\\") {
        i += 1;
        if (i >= v.length) return null;
        const map = { n: "\n", t: "\t", b: "\b", r: "\r", f: "\f", v: "\v", "\\": "\\", '"': '"' };
        if (!(v[i] in map)) return null;
        out += map[v[i]];
      } else out += c;
    }
    return null;
  }
  return v.replace(/\s+[#;].*$/, "").trim();
}

/** The direct core.worktree value of a git config file (no includes), or null when absent/invalid. */
function coreWorktreeValue(text) {
  let section = null;
  let value = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    if (line.startsWith("[")) {
      const close = line.indexOf("]");
      const header = close < 0 ? "" : line.slice(1, close).trim();
      section = /^[A-Za-z0-9-]+$/.test(header) ? header.toLowerCase() : null;
      continue;
    }
    if (section !== "core") continue;
    const m = /^([A-Za-z][A-Za-z0-9-]*)\s*(?:=\s*(.*))?$/.exec(line);
    if (!m || m[1].toLowerCase() !== "worktree" || m[2] === undefined) continue;
    const parsed = configValue(m[2]);
    if (parsed === null) return null;
    value = parsed;
  }
  return value || null;
}

/** A .git file in a linked worktree has a backlink file in the gitdir that points to this worktree's .git file. */
function hasLinkedBacklink(root, gitDir) {
  const info = readRegularFile(path.join(gitDir, "gitdir"), path.join(gitDir, "gitdir"), 64 * 1024);
  if (!info || !info.real || !isInside(gitDir, info.real)) return false;
  const line = info.text.replace(/\r?\n$/, "");
  if (!line || /[\r\n]/.test(line)) return false;
  const target = path.resolve(gitDir, line);
  const expected = path.join(root, ".git");
  if (samePath(target, expected)) return true;
  const realTarget = realOrNull(target);
  return Boolean(realTarget && samePath(realTarget, expected));
}

/** A submodule gitdir has core.worktree pointing to the submodule work tree (this repository root). */
function hasSubmoduleWorktree(root, gitDir) {
  const info = readRegularFile(path.join(gitDir, "config"), path.join(gitDir, "config"), 1024 * 1024);
  if (!info || !info.real || !isInside(gitDir, info.real)) return false;
  const value = coreWorktreeValue(info.text);
  if (!value) return false;
  const target = realOrNull(path.resolve(gitDir, value));
  return Boolean(target && samePath(target, root));
}

/** An unquoted or C-quoted alternates entry, or null when malformed. */
function unquoteAlternate(line) {
  if (!line.startsWith('"')) return line;
  if (line.length < 2 || !line.endsWith('"')) return null;
  let out = "";
  for (let i = 1; i < line.length - 1; i += 1) {
    const c = line[i];
    if (c !== "\\") { out += c; continue; }
    i += 1;
    if (i >= line.length - 1) return null;
    const map = { n: "\n", t: "\t", b: "\b", r: "\r", f: "\f", v: "\v", "\\": "\\", '"': '"' };
    if (line[i] in map) { out += map[line[i]]; continue; }
    if (/[0-7]/.test(line[i])) {
      let oct = line[i];
      while (oct.length < 3 && i + 1 < line.length - 1 && /[0-7]/.test(line[i + 1])) {
        i += 1;
        oct += line[i];
      }
      out += String.fromCharCode(parseInt(oct, 8));
      continue;
    }
    return null;
  }
  return out;
}

/** Refuse objects/info/alternates entries that resolve outside the allowed repository directories. */
function checkAlternates(objectsReal, allowed) {
  const file = path.join(objectsReal, "info", "alternates");
  const info = readRegularFile(file, file, 1024 * 1024);
  if (!info) return;
  if (!info.real || !isInside(objectsReal, info.real)) {
    throw new GitRefused(`git refused: ${file} resolves outside the object directory; audit a fresh clone`);
  }
  for (const raw of info.text.split(/\r?\n/)) {
    if (!raw || raw.startsWith("#")) continue;
    const entry = unquoteAlternate(raw);
    if (!entry) throw new GitRefused(`git refused: ${file} has an entry that cannot be parsed; audit a fresh clone`);
    const target = canonicalPath(path.resolve(objectsReal, entry));
    if (!allowed.some((dir) => isInside(dir, target))) {
      throw new GitRefused(`git refused: ${file} names ${entry} outside the repository; audit a fresh clone`);
    }
  }
}

/** Validate the common dir and object directories of a gitdir: kind is contained, linked, or submodule. */
function validateGitDir(root, gitDir, kind) {
  let commonDir = gitDir;
  const commonFile = path.join(gitDir, "commondir");
  const commonInfo = readRegularFile(commonFile, commonFile, 64 * 1024);
  if (commonInfo) {
    if (!commonInfo.real || !isInside(gitDir, commonInfo.real)) {
      throw new GitRefused(`git refused: ${commonFile} resolves outside the git directory; audit a fresh clone`);
    }
    const line = commonInfo.text.replace(/\r?\n$/, "");
    if (!line || /[\r\n]/.test(line)) throw new GitRefused(`git refused: ${commonFile} is malformed; audit a fresh clone`);
    const resolved = realOrNull(path.resolve(gitDir, line));
    if (!resolved) throw new GitRefused(`git refused: ${commonFile} points to a missing directory; audit a fresh clone`);
    let st;
    try { st = fs.statSync(resolved); } catch (_) { st = null; }
    if (!st || !st.isDirectory()) throw new GitRefused(`git refused: ${commonFile} does not point to a directory; audit a fresh clone`);
    commonDir = resolved;
    if (kind === "contained") {
      if (!isInside(root, commonDir)) {
        throw new GitRefused(`git refused: ${commonFile} points outside the repository to ${commonDir}; audit a fresh clone`);
      }
    } else if (kind === "linked") {
      const expected = path.join(commonDir, "worktrees");
      const parent = realOrNull(path.dirname(gitDir)) || path.dirname(gitDir);
      if (!samePath(parent, expected)) {
        throw new GitRefused(`git refused: ${commonFile} points to an unexpected common directory (${commonDir}); audit a fresh clone`);
      }
    } else if (!samePath(commonDir, gitDir) && !isInside(root, commonDir)) {
      throw new GitRefused(`git refused: ${commonFile} points outside the repository to ${commonDir}; audit a fresh clone`);
    }
  }
  const allowed = [...new Set([root, gitDir, commonDir])];
  for (const dir of new Set([gitDir, commonDir])) {
    const objects = path.join(dir, "objects");
    const st = lstatOrNull(objects);
    if (!st) continue;
    const objectsReal = realOrNull(objects);
    if (!objectsReal) throw new GitRefused(`git refused: ${objects} cannot be resolved; audit a fresh clone`);
    let dirStat;
    try { dirStat = fs.statSync(objectsReal); } catch (_) { dirStat = null; }
    if (!dirStat || !dirStat.isDirectory()) throw new GitRefused(`git refused: ${objects} is not a directory; audit a fresh clone`);
    if (!allowed.some((base) => isInside(base, objectsReal))) {
      throw new GitRefused(`git refused: ${objects} points outside the repository; audit a fresh clone`);
    }
    checkAlternates(objectsReal, allowed);
  }
}

/** Validate root/.git before any git read command on root. Refuses symlinks, escaping gitdirs, and alternates. */
function validateGitEntry(root) {
  const entry = path.join(root, ".git");
  let st;
  try { st = fs.lstatSync(entry); } catch (_) { return; }
  if (st.isSymbolicLink()) throw new GitRefused(`git refused: ${entry} is a symbolic link; audit a fresh clone`);
  let gitDir;
  let kind = "contained";
  if (st.isDirectory()) {
    gitDir = realOrNull(entry);
    if (!gitDir || !isInside(root, gitDir)) {
      throw new GitRefused(`git refused: ${entry} is not contained in the repository; audit a fresh clone`);
    }
  } else if (st.isFile()) {
    const target = readGitFile(entry);
    const realTarget = realOrNull(path.resolve(root, target));
    if (!realTarget) throw new GitRefused(`git refused: ${entry} points to a missing git directory (${target}); audit a fresh clone`);
    let dst;
    try { dst = fs.statSync(realTarget); } catch (_) { dst = null; }
    if (!dst || !dst.isDirectory()) throw new GitRefused(`git refused: ${entry} does not point to a git directory (${target}); audit a fresh clone`);
    gitDir = realTarget;
    if (!isInside(root, gitDir)) {
      if (hasLinkedBacklink(root, gitDir)) kind = "linked";
      else if (hasSubmoduleWorktree(root, gitDir)) kind = "submodule";
      else throw new GitRefused(`git refused: ${entry} points outside the repository to ${gitDir}; audit a fresh clone`);
    }
  } else {
    throw new GitRefused(`git refused: ${entry} is not a directory or a regular file; audit a fresh clone`);
  }
  validateGitDir(root, gitDir, kind);
}

/** Validate a target that is a git directory itself (HEAD, objects, refs; no .git entry). */
function validateGitDirTarget(real) {
  const head = lstatOrNull(path.join(real, "HEAD"));
  if (!head || head.isSymbolicLink() || !head.isFile()) return;
  const objects = lstatOrNull(path.join(real, "objects"));
  const refs = lstatOrNull(path.join(real, "refs"));
  if (!objects || !refs) return;
  validateGitDir(real, real, "contained");
}

/** The .git containment check, or null when there is no .git entry to validate. */
function layoutRefusal(key) {
  const real = realOrNull(key);
  if (!real) return null;
  let st;
  try { st = fs.statSync(real); } catch (_) { return null; }
  if (!st.isDirectory()) return null;
  const root = discoveryRoot(real);
  if (root) validateGitEntry(root);
  else validateGitDirTarget(real);
  return null;
}

/** The environment of a git process: `config` pairs appended to the GIT_CONFIG_COUNT entries of `base`. */
function configEnv(base, config) {
  const env = { ...base, ...FIXED_ENV };
  let n = /^\d+$/.test(base.GIT_CONFIG_COUNT || "") ? Number(base.GIT_CONFIG_COUNT) : 0;
  for (const [key, value] of config) {
    env[`GIT_CONFIG_KEY_${n}`] = key;
    env[`GIT_CONFIG_VALUE_${n}`] = value;
    n += 1;
  }
  env.GIT_CONFIG_COUNT = String(n);
  return env;
}

const run = (repo, args, env) => execFileSync("git", ["-C", repo, ...args], { env, stdio: ["ignore", "pipe", "ignore"], timeout: LIMITS.prepareMs, maxBuffer: 64 * 1024 * 1024 });
const timedOut = (error) => error.code === "ETIMEDOUT" || Boolean(error.signal);
const slow = () => new GitRefused(`git refused: git did not answer in ${LIMITS.prepareMs / 1000} s (an include.path in the repository configuration can name a FIFO); audit a fresh clone`);

// Git before 2.31 ignores GIT_CONFIG_COUNT/GIT_CONFIG_KEY_n/GIT_CONFIG_VALUE_n. The probe reads no repository
// configuration or hooks, and its result (including a refusal) is cached for the process.
let versionCheck = null;

function requireGitVersion() {
  if (!versionCheck) {
    let version = null;
    let refusal = null;
    try {
      const out = execFileSync("git", ["--version"], { stdio: ["ignore", "pipe", "ignore"], timeout: LIMITS.prepareMs, maxBuffer: 64 * 1024 }).toString("utf8").trim();
      const m = /^git version (\d+)\.(\d+)(?:\.(\d+))?/.exec(out);
      if (!m) refusal = new GitRefused(`git refused: cannot parse the git version "${out.slice(0, 80)}"; git 2.31 or later is required`);
      else {
        const major = Number(m[1]);
        const minor = Number(m[2]);
        if (major < 2 || (major === 2 && minor < 31)) {
          refusal = new GitRefused(`git refused: git ${major}.${minor} is older than 2.31 and ignores the configuration overrides that disable the repository's programs; install git 2.31 or later`);
        } else version = { major, minor };
      }
    } catch (error) {
      if (START_ERRORS.test(error.code || "")) throw error;
      refusal = timedOut(error)
        ? new GitRefused(`git refused: git --version did not answer in ${LIMITS.prepareMs / 1000} s; install git 2.31 or later`)
        : new GitRefused(`git refused: cannot read the git version to check the minimum version 2.31 (${error.code || error.message})`);
    }
    versionCheck = { version, refusal };
  }
  if (versionCheck.refusal) throw versionCheck.refusal;
  return versionCheck.version;
}

/**
 * The overrides of the drivers in the repository and worktree configuration of `repo`. A git without --show-scope
 * (before 2.26) gets the overrides of the drivers of every scope. Throws GitRefused when the list fails.
 */
function driverOverrides(repo, env) {
  // -z: "<scope>\0<key>\n<value>\0" with --show-scope, else "<key>\n<value>\0". A key has no newline.
  let entries;
  try {
    const items = run(repo, ["config", "--list", "-z", "--show-scope"], env).toString("utf8").split("\0");
    entries = [];
    for (let i = 0; i + 1 < items.length; i += 2) entries.push([items[i], items[i + 1]]);
  } catch (error) {
    if (START_ERRORS.test(error.code || "")) throw error;
    if (timedOut(error)) throw slow();
    try { entries = run(repo, ["config", "--list", "-z"], env).toString("utf8").split("\0").map((item) => ["unknown", item]); } catch (again) {
      if (START_ERRORS.test(again.code || "")) throw again;
      throw timedOut(again) ? slow() : new GitRefused("git refused: git cannot list the repository configuration, so its filter and diff drivers cannot be turned off; audit a fresh clone");
    }
  }
  const names = { filter: new Set(), diff: new Set(), merge: new Set() };
  for (const [scope, item] of entries) {
    const m = DRIVER_KEY.exec(item.split("\n")[0]);
    if (m && scope !== "global" && scope !== "system" && scope !== "command") names[m[1]].add(m[2]);
  }
  const overrides = [];
  for (const [section, set] of Object.entries(names)) {
    for (const name of set) {
      for (const key of DRIVER_KEYS[section]) overrides.push([`${section}.${name}.${key}`, ""]);
      if (section === "filter") overrides.push([`filter.${name}.required`, "false"]);
    }
  }
  if (overrides.length > LIMITS.overrides) throw new GitRefused(`git refused: the repository configuration names more than ${LIMITS.overrides} driver settings to turn off; audit a fresh clone`);
  return overrides;
}

/** The work tree check: a GitRefused, or null. Throws the error of a git that did not start. */
function worktreeRefusal(key, base) {
  let top = null;
  try { top = run(key, ["rev-parse", "--show-toplevel"], base).toString("utf8").replace(/\r?\n$/, ""); } catch (error) {
    if (START_ERRORS.test(error.code || "")) throw error;
    if (timedOut(error)) return slow();
    return null; // not a work tree: the command fails or reads no work tree
  }
  if (!top) return null;
  const real = realOrNull(key);
  const root = real && discoveryRoot(real);
  const realTop = realOrNull(top);
  // No .git entry, but a work tree: the directory is a git directory (HEAD, objects, refs) with core.bare=false.
  if (!root) return new GitRefused(`git refused: ${key} is a git directory with no .git entry, and its core.worktree points to ${top}; audit a fresh clone`);
  if (!realTop || !samePath(realTop, root)) return new GitRefused(`git refused: the repository's core.worktree points outside it (${root} has the work tree ${top}); audit a fresh clone`);
  return null;
}

/** The config overrides for git on `repo`, or a GitRefused. Throws the error of a git that did not start. */
function prepare(repo) {
  requireGitVersion();
  const key = path.resolve(repo);
  if (prepared.has(key)) return prepared.get(key);
  // A directory that does not exist: the command fails, as without gitTarget.
  if (!fs.existsSync(key)) return FIXED_CONFIG;
  const base = configEnv(process.env, FIXED_CONFIG);
  let result = null;
  try { layoutRefusal(key); } catch (error) {
    if (!(error instanceof GitRefused)) throw error;
    result = error;
  }
  if (!result) result = worktreeRefusal(key, base);
  if (!result) {
    try { result = [...FIXED_CONFIG, ...driverOverrides(key, base)]; } catch (error) {
      if (!(error instanceof GitRefused)) throw error;
      result = error;
    }
  }
  prepared.set(key, result);
  return result;
}

/**
 * Runs `git -C repo <args>` with the overrides above and returns stdout as execFileSync does. `options` go to
 * execFileSync (encoding, maxBuffer, stdio, timeout); `options.env` is added to the environment and `options.config`
 * ([key, value] pairs of the caller) to the overrides. Throws GitRefused when core.worktree moves the work tree.
 */
function gitTarget(repo, args, options = {}) {
  const config = prepare(repo);
  if (config instanceof GitRefused) throw config;
  const [command, ...rest] = args;
  let full = args;
  if (command === "diff") full = [command, ...NO_DIFF_DRIVERS, "--ignore-submodules=dirty", ...rest];
  else if (command === "show" || command === "log") full = [command, ...NO_DIFF_DRIVERS, ...rest];
  const { env: extra, config: own, ...execOptions } = options;
  try {
    return execFileSync("git", ["-C", path.resolve(repo), ...full], {
      stdio: ["ignore", "pipe", "ignore"], timeout: LIMITS.timeoutMs, ...execOptions,
      env: { ...configEnv(process.env, [...(own || []), ...config]), ...(extra || {}) },
    });
  } catch (error) {
    // The overrides do not fit in the environment.
    if (error.code === "E2BIG") throw new GitRefused("git refused: the repository configuration needs more overrides than the environment can hold; audit a fresh clone");
    throw error;
  }
}

module.exports = { GitRefused, LIMITS, gitTarget, rethrowRefused };
