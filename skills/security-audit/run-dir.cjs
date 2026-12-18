"use strict";

/**
 * The output path and the run identity of a six-phase audit. Node built-ins only.
 *
 * The repository name is target-controlled: the directory name comes from whoever packaged the
 * target, and a Git remote comes from the target's own `.git/config`. Used raw it decides where the
 * run writes and which earlier runs count as prior runs for the same repository (#94). So:
 *
 * - `repoId(target)` derives the one identifier that both uses take. It is a sanitized slug of the
 *   final component of the target's canonical path, then the first 16 hex characters of the
 *   SHA-256 of that whole canonical path. It matches `REPO_ID`, so it holds no `/`, `\`, `.`, or
 *   `..`, and it never equals a Windows device name. Two targets with the same name do not collide,
 *   and the same target keeps its identity across runs.
 * - `createRunDir` resolves the output root to a real path, refuses a symlinked component below it,
 *   keeps the run directory under that root, and creates `run-<N>` exclusively, so no earlier run is
 *   reused or overwritten.
 * - `priorRuns` returns only the runs whose `run-metadata.json` names this `repo_id` and this
 *   canonical `target`. Every other run is reported as incompatible with its reason, and its
 *   records are not read. Their contents stay untrusted evidence that the current run rechecks.
 *
 * CLI: node run-dir.cjs --target <dir> [--root <dir>] [--json]
 */

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");

const safeOpen = require("./safe-open.cjs");

/** A repository ID: a slug of at most 48 characters, then the hash of the canonical target path. */
const REPO_ID = /^[a-z0-9][a-z0-9_-]{0,47}-[0-9a-f]{16}$/;
const RUN_DIR = /^run-(\d+)$/;
const SLUG_MAX = 48;
const METADATA = "run-metadata.json";
const METADATA_BYTES = 1 << 20;

class RunDirError extends Error {}

/** The default output root: never inside the target. */
function defaultRoot(home = os.homedir()) {
  return path.join(home, "security-audit-skill");
}

/** The canonical absolute path of an existing directory. */
function canonicalTarget(target) {
  if (typeof target !== "string" || target === "") throw new RunDirError("target must be a path");
  let resolved;
  try {
    resolved = fs.realpathSync(path.resolve(target));
  } catch (error) {
    throw new RunDirError(`target ${JSON.stringify(String(target))} cannot be resolved (${error.code})`);
  }
  if (!fs.lstatSync(resolved).isDirectory()) throw new RunDirError("target must be a directory");
  return resolved;
}

/**
 * The display label, reduced to `[a-z0-9_-]`. Anything else becomes `-`; runs of `-` collapse. A
 * name that is empty, or that holds no usable character (`..`, `/`, `%2e%2e`), becomes `repo`.
 */
function slug(name) {
  const out = String(name)
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/-{2,}/g, "-")
    .replace(/^[-_]+|[-_]+$/g, "")
    .slice(0, SLUG_MAX)
    .replace(/[-_]+$/g, "");
  return out === "" ? "repo" : out;
}

/**
 * The run identity of a target. `target` is the repository root; the name of the checkout is a
 * label only. Never pass a Git remote or any other target-supplied string here.
 */
function repoId(target) {
  const canonical = canonicalTarget(target);
  const digest = crypto.createHash("sha256").update(canonical, "utf8").digest("hex").slice(0, 16);
  const id = `${slug(path.basename(canonical))}-${digest}`;
  if (!REPO_ID.test(id)) throw new RunDirError(`derived repository ID ${JSON.stringify(id)} is not canonical`);
  return id;
}

/** Each component of `child` below `root`, from the top down. */
function componentsBelow(root, child) {
  const relative = path.relative(root, child);
  if (relative === "" || relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
    throw new RunDirError(`${child} is not below the output root ${root}`);
  }
  const out = [];
  let at = root;
  for (const part of relative.split(path.sep)) out.push((at = path.join(at, part)));
  return out;
}

/** Refuses a symbolic link, junction, or other non-directory in a component below the root. */
function checkNoLinks(root, child) {
  for (const component of componentsBelow(root, child)) {
    let stat;
    try {
      stat = fs.lstatSync(component);
    } catch (error) {
      if (error.code === "ENOENT") return;
      throw error;
    }
    if (stat.isSymbolicLink()) throw new RunDirError(`${component} is a symbolic link; the output path must hold no link`);
    if (!stat.isDirectory()) throw new RunDirError(`${component} is not a directory`);
  }
}

/** The real path of the output root, created when it does not exist. */
function realRoot(root) {
  const resolved = path.resolve(root);
  fs.mkdirSync(resolved, { recursive: true });
  const real = fs.realpathSync(resolved);
  if (!fs.lstatSync(real).isDirectory()) throw new RunDirError("the output root must be a directory");
  return real;
}

/** The existing `run-<N>` directories of a repository directory, by number. */
function runNumbers(repoDir) {
  let entries;
  try {
    entries = fs.readdirSync(repoDir, { withFileTypes: true });
  } catch (error) {
    if (error.code === "ENOENT") return [];
    throw error;
  }
  return entries
    .filter((e) => RUN_DIR.test(e.name))
    .map((e) => Number(RUN_DIR.exec(e.name)[1]))
    .filter((n) => Number.isSafeInteger(n) && n >= 1)
    .sort((a, b) => a - b);
}

/**
 * Creates `<root>/<repo-id>/run-<N>` for the next unused `<N>`. Returns
 * { root, repoId, repoDir, runDir, run, repoName }. An existing `run-<N>` is never reused: the
 * directory is created exclusively, and a race with another run takes the next number.
 */
function createRunDir(options = {}) {
  const target = canonicalTarget(options.target);
  const id = options.repoId === undefined ? repoId(target) : options.repoId;
  if (typeof id !== "string" || !REPO_ID.test(id)) throw new RunDirError(`repository ID ${JSON.stringify(String(id))} is not canonical`);
  const root = realRoot(options.root || defaultRoot());
  const repoDir = path.join(root, id);
  if (path.dirname(repoDir) !== root) throw new RunDirError("the repository directory must sit directly under the output root");
  checkNoLinks(root, repoDir);
  fs.mkdirSync(repoDir, { recursive: true });
  checkNoLinks(root, repoDir);

  const taken = new Set(runNumbers(repoDir));
  let run = 1;
  while (taken.has(run)) run += 1;
  for (;;) {
    const runDir = path.join(repoDir, `run-${run}`);
    try {
      fs.mkdirSync(runDir); // Not recursive: it fails when this run directory already exists.
      checkNoLinks(root, runDir);
      return { root, repoId: id, repoDir, runDir, run, repoName: path.basename(target), target };
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
      run += 1;
    }
  }
}

/** Reads a `run-metadata.json` without following a link. Returns undefined when it cannot be read. */
function readMetadata(file, options = {}) {
  let descriptor;
  try {
    descriptor = safeOpen.openWithoutFollowing(file, { label: METADATA, unsafeOpen: options.unsafeOpen === true });
  } catch {
    return undefined;
  }
  try {
    const text = fs.readFileSync(descriptor, { encoding: "utf8" });
    if (text.length > METADATA_BYTES) return undefined;
    const value = JSON.parse(text);
    return value !== null && typeof value === "object" && !Array.isArray(value) ? value : undefined;
  } catch {
    return undefined;
  } finally {
    try { fs.closeSync(descriptor); } catch { /* the result matters more */ }
  }
}

/**
 * The prior runs of this target. Returns { repoId, repoDir, compatible, incompatible }.
 * `compatible` holds, oldest first, { run, path, metadata } for each run below this repository ID
 * whose metadata names this `repo_id` and this canonical `target`. Everything else is in
 * `incompatible` as { path, reason } and is not read further. A compatible run is still untrusted
 * evidence: the caller validates its ledger and findings and rechecks every record against source.
 */
function priorRuns(options = {}) {
  const target = canonicalTarget(options.target);
  const id = options.repoId === undefined ? repoId(target) : options.repoId;
  if (typeof id !== "string" || !REPO_ID.test(id)) throw new RunDirError(`repository ID ${JSON.stringify(String(id))} is not canonical`);
  const root = realRoot(options.root || defaultRoot());
  const repoDir = path.join(root, id);
  const compatible = [];
  const incompatible = [];
  for (const run of runNumbers(repoDir)) {
    const dir = path.join(repoDir, `run-${run}`);
    if (options.exclude && path.resolve(options.exclude) === dir) continue;
    let reason = null;
    try {
      checkNoLinks(root, dir);
    } catch (error) {
      incompatible.push({ path: dir, reason: error.message });
      continue;
    }
    const metadata = readMetadata(path.join(dir, METADATA), options);
    if (metadata === undefined) reason = `no readable ${METADATA}`;
    else if (metadata.repo_id !== id) reason = `${METADATA} names another repository ID`;
    else if (typeof metadata.target !== "string" || path.resolve(metadata.target) !== target) reason = `${METADATA} names another target`;
    if (reason) incompatible.push({ path: dir, reason });
    else compatible.push({ run, path: dir, metadata });
  }
  return { repoId: id, repoDir, compatible, incompatible };
}

function parseArgs(argv) {
  const opts = { target: process.cwd(), root: null, json: false, help: false, unsafeOpen: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") { opts.help = true; continue; }
    if (arg === "--json") { opts.json = true; continue; }
    if (arg === "--unsafe-open") { opts.unsafeOpen = true; continue; }
    if (arg === "--target" || arg === "--root") {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("--")) throw new RunDirError(`${arg} needs a value`);
      opts[arg === "--target" ? "target" : "root"] = value;
      i += 1;
      continue;
    }
    throw new RunDirError(`unknown argument ${arg}`);
  }
  return opts;
}

const USAGE = `Usage: node run-dir.cjs --target <dir> [--root <dir>] [--json]

Prints the repository ID of a target, the prior runs that belong to it, and a new
run directory under the output root (default ~/security-audit-skill).`;

function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (error) {
    process.stderr.write(`${error.message}\n${USAGE}\n`);
    return 2;
  }
  if (opts.help) { process.stdout.write(`${USAGE}\n`); return 0; }
  try {
    const prior = priorRuns(opts);
    const made = createRunDir({ ...opts, repoId: prior.repoId });
    const result = {
      repo_name: made.repoName,
      repo_id: made.repoId,
      target: made.target,
      output_root: made.root,
      run_dir: made.runDir,
      run: made.run,
      prior_runs: prior.compatible.map((p) => p.path),
      incompatible_runs: prior.incompatible,
    };
    if (opts.json) process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    else {
      process.stdout.write(`repo name (label only): ${result.repo_name}\nrepo id: ${result.repo_id}\ntarget: ${result.target}\nrun dir: ${result.run_dir}\n`);
      process.stdout.write(`prior runs: ${result.prior_runs.length ? result.prior_runs.join(", ") : "none"}\n`);
      for (const bad of result.incompatible_runs) process.stdout.write(`incompatible: ${bad.path} (${bad.reason})\n`);
    }
    return 0;
  } catch (error) {
    process.stderr.write(`${error instanceof RunDirError ? error.message : String(error && error.message)}\n`);
    return 1;
  }
}

module.exports = { REPO_ID, RunDirError, canonicalTarget, createRunDir, defaultRoot, parseArgs, priorRuns, repoId, slug };

if (require.main === module) process.exitCode = main(process.argv.slice(2));
