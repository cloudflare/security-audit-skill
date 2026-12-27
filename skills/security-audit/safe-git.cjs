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
  let result = worktreeRefusal(key, base);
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
