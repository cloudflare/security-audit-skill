#!/usr/bin/env node
"use strict";

/**
 * Plans a unit review: divides the files of a repository into units and writes one review packet for each unit.
 *
 * A unit is a small group of files from one directory (or from neighbour directories) that one reviewer reads
 * completely. A full audit is one review for each unit, then a merge. The reviewer, the finding contract, and the
 * threat model are the same as in diff review mode.
 *
 * Usage:
 *   node plan-units.cjs --repo <dir> --out <dir> [options]
 *
 *   --scope <path>          review only this directory or file (repeat for more). Default: the scope of the
 *                           baseline when --baseline is given, and the repository when it is not. `--scope .` is
 *                           the repository. A path that matches no file is an error.
 *   --exclude <path>        do not review this directory or file (repeat for more), for example a large UI tree. It
 *                           applies after --scope. plan.json and the baseline record it in `scope` as `!<path>`, so
 *                           every later pass and an incremental audit keep to it.
 *   --threat-model <file>   threat model file (default: the first of the standard paths that exists, else the
 *                           tracked file that diff-review/build-packet.cjs findThreatModelPath chooses)
 *   --no-threat-model       do not use a threat model
 *   --org-context <file>    organisation context file (default: .security-audit/context.md of the repository when it
 *                           exists; org-context.cjs). Each packet gets the topics that the words of its files select
 *   --instructions <file>   reviewer instructions (default: instructions.md beside this script)
 *   --baseline <file>       baseline of an earlier audit: a unit whose files did not change is marked `current`,
 *                           and each packet lists the findings that the audit had in the files of its unit
 *   --stale-only            with --baseline: write packets only for the units that are not current
 *   --max-files <n>         files in one unit (default 12)
 *   --max-bytes <n>         bytes of file content in one unit (default 96000)
 *   --budget <n>            tool-call budget stated in the instructions (default 12)
 *   --accept-symlinks       follow the symbolic links of the repository, also links that leave it. Only when the
 *                           user agreed: without it, the planner lists the tracked links and stops (exit 11)
 *   --skip-symlinks         the other answer: continue and read no link; a link stays out of the units
 *   --help                  print this text
 *
 * Output: <out>/plan.json and <out>/packets/<unit>.md. The name of a packet file is the id of its unit.
 * Each packet holds the ordinary attack classes, and up to 6 KB of the companion class files that the words and
 * paths of its files select (attack-classes.cjs companionSection; in plan.json: units[].companions), and the security
 * defaults of each framework or server whose configuration is a file of the unit (framework-defaults.cjs; in
 * plan.json: units[].frameworks), and up to 2 KB of the topics of the organisation context file (in plan.json:
 * units[].org_context, only when there is a file).
 * The summary names each `paths:` entry of the threat model that matches no file of the checkout (in plan.json:
 * threat_model.unmatched_paths). The plan is written all the same.
 * plan.json records the decision on symbolic links (`symlinks`: { accepted, skipped, links }); the later scripts read it.
 * plan.json `checkout` names what the checkout does not hold (issue #177), only when there is some: `sparse` (the files
 * of the scope that git tracks with the skip-worktree bit and that are not in the worktree, skipped as SKIP_SPARSE) and
 * `lfs_pointers` (the files that are Git LFS pointer files, skipped as SKIP_LFS), and `unmatched_scope` (the paths of
 * the scope of the baseline that match no file: renamed or deleted since that audit), which merge-units.cjs and
 * final-report.cjs name as gaps; and `shallow` (a shallow clone), which they name in a note: the units read the
 * worktree, a baseline compares blobs, and only the optional history lens reads the history.
 * Exit status: 0 packets written. 10 no packet written: no file is left to review, or with --stale-only every unit
 * is current. 11 the repository has tracked symbolic links and the user has not chosen --accept-symlinks or
 * --skip-symlinks: no packet written.
 * 2 usage or file error.
 * The script reads files and runs `git ls-files` and `git rev-parse`. It runs no code of the repository. It does not
 * plan the files under <out> and the baseline file when they are in the repository directory.
 */

const fs = require("fs");
const path = require("path");
const classes = require("../attack-classes.cjs");
const frameworks = require("../framework-defaults.cjs");
const orgContext = require("../org-context.cjs");
const targetFiles = require("../target-files.cjs");
const { gitTarget, rethrowRefused } = require("../safe-git.cjs");
// The same for every packet, so it is built once.
const classSection = `${classes.candidateRules(path.join(__dirname, ".."))}\n\n${classes.reviewerSection(path.join(__dirname, ".."))}`;
const crypto = require("crypto");
const { execFileSync } = require("child_process");
// The threat model files and the file rules of diff review mode.
const { ALWAYS_REVIEW, THREAT_MODEL_PATHS, classify, findThreatModelPath, visible, parseThreatModel, focusThreatModel } = require("../diff-review/build-packet.cjs");

const PLAN_VERSION = 1;
const EXIT_NOTHING_TO_REVIEW = 10;
const DATA_MARKER = "=== REVIEW DATA ===";
const LIMITS = Object.freeze({
  inlineFileBytes: 160000, // a larger file is not shown in the packet: the reviewer reads it in parts
  dataFileBytes: 32000,    // a larger configuration or data file is not reviewed
  meanLineLength: 400,     // above this a file is generated or minified
  listedFiles: 300,
  threatModelBytes: 60000,
  walkFiles: 200000,
  readBytes: 100 * 1024 * 1024, // a larger file is not read (the file limit of GitHub)
  previousFindings: 40,   // findings of the last audit that the packet of one unit lists
});

// Program text. A file with one of these extensions is reviewed at any size.
const CODE = new RegExp(
  "\\.(c|cc|cpp|cxx|h|hh|hpp|hxx|m|mm|cs|fs|vb|go|rs|java|kt|kts|scala|groovy|clj|cljs|swift|dart|js|jsx|cjs|mjs|ts|tsx|cts|mts" +
  "|vue|svelte|astro|py|pyx|rb|php|phtml|pl|pm|lua|ex|exs|erl|hrl|hs|ml|mli|nim|zig|jl|r|sol|vy|move|cairo|sh|bash|zsh|fish" +
  "|ps1|psm1|bat|cmd|sql|tf|hcl|rego|cue|nix|bzl|gradle|cmake|s|asm)$", "i");
// Templates, interface descriptions, and configuration. Reviewed up to LIMITS.dataFileBytes.
const CONFIG = new RegExp(
  "\\.(html?|xhtml|erb|ejs|hbs|handlebars|mustache|jinja2?|j2|twig|tpl|tmpl|liquid|pug|jade|haml|slim|jsp|jspx|cshtml|razor|aspx" +
  "|ya?ml|json5?|jsonc|toml|ini|conf|cfg|cnf|xml|plist|properties|env|proto|thrift|graphqls?|gql|avsc|service|socket|timer" +
  "|rules|policy|htaccess)$", "i");
const NAMED = /(^|\/)(Dockerfile|Containerfile|Makefile|GNUmakefile|Jenkinsfile|Vagrantfile|Rakefile|Gemfile|Procfile|Caddyfile|Tiltfile|Justfile|BUILD|WORKSPACE|\.env(\.[\w.-]+)?|\.npmrc|\.pypirc|nginx\.conf|sudoers|_headers|_redirects)(\.[\w.-]+)?$/;
const WALK_SKIP = new Set([".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".gradle", ".idea"]);
const gate = require("../diff-review/gate.cjs");
const FINDING_ID = gate.KNOWN_ID;
const SEVERITY_ORDER = [...gate.SEVERITIES].reverse();
// A file that git-lfs did not replace with its content (no git-lfs, or GIT_LFS_SKIP_SMUDGE=1) starts with this line.
const LFS_POINTER = Buffer.from("version https://git-lfs.github.com/spec/v1");
const SKIP_LFS = "Git LFS pointer";
const SKIP_SPARSE = "not in the worktree (sparse checkout)";
const GENERATED_HEAD = /(@generated|\bDO NOT EDIT\b|\bauto-?generated\b|\bgenerated by\b|\bcode generated\b)/i;

function parseArgs(argv) {
  const opts = {
    repo: process.cwd(), out: null, scope: [], exclude: [], threatModel: null, useThreatModel: true, instructions: null,
    baseline: null, staleOnly: false, maxFiles: 12, maxBytes: 96000, budget: 12, orgContext: null, acceptSymlinks: false, skipSymlinks: false, help: false,
  };
  const values = {
    "--repo": "repo", "--out": "out", "--threat-model": "threatModel", "--instructions": "instructions",
    "--baseline": "baseline", "--max-files": "maxFiles", "--max-bytes": "maxBytes", "--budget": "budget", "--org-context": "orgContext",
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") return { ...opts, help: true };
    if (arg === "--no-threat-model") opts.useThreatModel = false;
    else if (arg === "--stale-only") opts.staleOnly = true;
    else if (arg === "--accept-symlinks") opts.acceptSymlinks = true;
    else if (arg === "--skip-symlinks") opts.skipSymlinks = true;
    else if (arg === "--scope" || arg === "--exclude" || values[arg]) {
      if (i + 1 >= argv.length) throw new Error(`${arg} needs a value`);
      i += 1;
      if ((arg === "--scope" || arg === "--exclude") && argv[i].startsWith("!")) throw new Error(`${arg} takes a path, not !${argv[i].slice(1)}`);
      if (arg === "--scope") opts.scope.push(argv[i]);
      else if (arg === "--exclude") opts.exclude.push(argv[i]);
      else opts[values[arg]] = argv[i];
    } else throw new Error(`unknown argument ${arg}`);
  }
  for (const key of ["maxFiles", "maxBytes", "budget"]) {
    const n = Number(opts[key]);
    if (!Number.isInteger(n) || n < 1) throw new Error(`--${key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)} must be a positive integer`);
    opts[key] = n;
  }
  if (!opts.out) throw new Error("--out is required");
  if (opts.staleOnly && !opts.baseline) throw new Error("--stale-only needs --baseline");
  targetFiles.checkLinkChoice(opts);
  return opts;
}

/** Tracked and untracked-but-not-ignored files from git, or a walk of the directory when it is not a git repository. */
// The warnings of gitStartWarning that this process printed: each one time.
const warned = new Set();

/**
 * When git did not start at all (a sandbox denies the process: EPERM, EACCES; or no git: ENOENT), prints one warning
 * to stderr for the script `who` and returns true. A git that started and failed (not a git repository) is not such a
 * case: it returns false. The scripts that call git use this, so that a blocked git is not read as empty data.
 */
function gitStartWarning(error, who) {
  const code = error && typeof error.code === "string" ? error.code : null;
  if (!code || !/^(EPERM|EACCES|ENOENT|EAGAIN)$/.test(code)) return false;
  const text = `${who}: WARNING: git could not start (${code}${error.syscall ? ` ${error.syscall}` : ""}): the harness sandbox can block it. The results that need git (tracked files, history, commit) are missing or partial: run where git can start, or report this as a gap.\n`;
  if (!warned.has(text)) { warned.add(text); process.stderr.write(text); }
  return true;
}

function listFiles(repo) {
  try {
    const out = gitTarget(repo, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], { maxBuffer: 256 * 1024 * 1024 });
    const names = out.toString("utf8").split("\0").filter(Boolean);
    if (names.length) return { files: [...new Set(names)], source: "git" };
  } catch (error) { rethrowRefused(error); gitStartWarning(error, "plan-units"); /* not a git repository, or no git: walk */ }
  const files = [];
  const walk = (rel) => {
    for (const entry of fs.readdirSync(path.join(repo, rel), { withFileTypes: true })) {
      if (files.length >= LIMITS.walkFiles) return;
      const child = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) { if (!WALK_SKIP.has(entry.name)) walk(child); } else if (entry.isFile()) files.push(child);
    }
  };
  walk("");
  return { files, source: "walk" };
}

/** The files that git tracks, relative to the repository directory. Empty when it is not a git repository. */
function trackedFiles(repo) {
  try {
    const out = gitTarget(repo, ["ls-files", "-z", "--cached"], { maxBuffer: 256 * 1024 * 1024 });
    return out.toString("utf8").split("\0").filter(Boolean);
  } catch (error) { rethrowRefused(error); gitStartWarning(error, "plan-units"); return []; }
}

function commitOf(repo) {
  try {
    return gitTarget(repo, ["rev-parse", "HEAD"]).toString().trim() || null;
  } catch (error) { rethrowRefused(error); return null; }
}

/**
 * What git says about the checkout: `shallow` (rev-parse --is-shallow-repository) and the tracked files with the
 * skip-worktree bit (`git ls-files -t` tag S), which a sparse checkout (core.sparseCheckout) leaves out of the worktree.
 */
function checkoutState(repo) {
  const ask = (args) => { try { return gitTarget(repo, args, { maxBuffer: 256 * 1024 * 1024 }).toString("utf8"); } catch (error) { rethrowRefused(error); return ""; } };
  const hidden = ask(["ls-files", "-t", "-z"]).split("\0").filter((e) => e.startsWith("S ")).map((e) => e.slice(2));
  return { shallow: ask(["rev-parse", "--is-shallow-repository"]).trim() === "true", skipWorktree: new Set(hidden) };
}

/** The gaps of plan.json `checkout`, one sentence each, for the advice and the reports. Empty when there is none. A shallow clone is not a gap: SHALLOW_NOTE. */
function checkoutGaps(checkout) {
  const c = checkout && typeof checkout === "object" ? checkout : {};
  const n = (v) => (Number.isInteger(v) && v > 0 ? v : 0);
  const gaps = [];
  if (n(c.sparse)) gaps.push(`${c.sparse} tracked file${c.sparse === 1 ? " is" : "s are"} not in the worktree (sparse checkout): no unit reads ${c.sparse === 1 ? "it" : "them"}.`);
  if (n(c.lfs_pointers)) gaps.push(`${c.lfs_pointers} file${c.lfs_pointers === 1 ? " is a Git LFS pointer" : "s are Git LFS pointers"}, not the content: no unit reads ${c.lfs_pointers === 1 ? "it" : "them"}.`);
  const gone = Array.isArray(c.unmatched_scope) ? c.unmatched_scope : [];
  if (gone.length) {
    const names = gone.slice(0, 5).map((s) => `\`${gate.cleanText(s, 400).replace(/`/g, "'")}\``).join(", ");
    gaps.push(`${gone.length} path${gone.length === 1 ? "" : "s"} of the scope of the last audit match${gone.length === 1 ? "es" : ""} no file: ${names}${gone.length > 5 ? ", and more in plan.json" : ""}. No unit reads code that moved out of the scope. Plan again in a new output directory, and give the whole scope: each --scope, with the new path, and each --exclude.`);
  }
  return gaps;
}

// The note of the reports for plan.json `checkout.shallow`.
const SHALLOW_NOTE = "The checkout is shallow: the history lens saw only the fetched commits. git fetch --unshallow gives it the full history.";

/** The paths of a scope list: `!<path>` entries (plan-units.cjs --exclude) are exclusions, the others inclusions. */
function scopeParts(scopes) {
  const list = (scopes || []).filter((s) => typeof s === "string");
  return { include: list.filter((s) => !s.startsWith("!")), exclude: list.filter((s) => s.startsWith("!")).map((s) => s.slice(1)) };
}

/** Is a file in the scope: in an included path (or no path is included), and in no excluded path. */
function inScope(file, scopes) {
  const match = (s) => s === "." || s === "" || file === s || file.startsWith(`${s}/`);
  const { include, exclude } = scopeParts(scopes);
  return (!include.length || include.some(match)) && !exclude.some(match);
}

/** The scope as text, each path formatted by `fmt`: "the repository" or the included paths, then "except" the excluded ones. */
function scopeText(scopes, fmt = (s) => s) {
  const { include, exclude } = scopeParts(scopes);
  return `${include.length ? include.map(fmt).join(", ") : "the repository"}${exclude.length ? ` except ${exclude.map(fmt).join(", ")}` : ""}`;
}

/** The id that git gives the content of a file. */
function blobId(buffer) {
  return crypto.createHash("sha1").update(`blob ${buffer.length}\0`).update(buffer).digest("hex");
}

/** What the name of a file says: { review: true, kind } or { review: false, reason }. */
function roleOfPath(file) {
  const role = classify({ path: file, binary: false });
  if (role.role === "skip") return { review: false, reason: role.reason };
  if (role.role === "low") return { review: false, reason: role.reason };
  if (CODE.test(file)) return { review: true, kind: "code" };
  // A text file that steers an agent, a pipeline, or a dependency install is reviewed, as in diff review mode.
  if (CONFIG.test(file) || NAMED.test(file) || ALWAYS_REVIEW.test(file)) return { review: true, kind: "config" };
  return { review: false, reason: "not code" };
}

/**
 * Reads one file and decides if a reviewer reads it. Returns the record for plan.json, with `text` when it is reviewed.
 * With `acceptLinks` (--accept-symlinks), a symbolic link is read as its target, which must be a regular file.
 * With `namedInScope` (the file itself is a --scope entry), the large-data-file limit does not apply: naming a file
 * is how advise.cjs tells the user to get a skipped schema or template reviewed, so the scope must lift it.
 */
function inspect(repo, file, acceptLinks = false, namedInScope = false) {
  const named = roleOfPath(file);
  let stat;
  try { stat = fs.lstatSync(path.join(repo, file)); } catch (_) { return { path: file, review: false, reason: "not readable" }; }
  if (!stat.isFile() && !(acceptLinks && stat.isSymbolicLink())) return { path: file, review: false, reason: stat.isSymbolicLink() ? "symbolic link" : "not a file" };
  // A script without an extension is code; any other file that its name does not select is not read.
  if (!named.review && (named.reason !== "not code" || path.basename(file).includes("."))) return { path: file, review: false, reason: named.reason };
  const opened = targetFiles.openTarget(repo, file, { acceptLinks });
  if (opened.skip !== undefined) return { path: file, review: false, reason: opened.skip };
  try {
    let kind = named.kind;
    if (!named.review) {
      if (opened.size < 3) return { path: file, review: false, reason: named.reason };
      const head = Buffer.alloc(Math.min(opened.size, 64));
      fs.readSync(opened.fd, head, 0, head.length, 0);
      if (head[0] !== 0x23 || head[1] !== 0x21) return { path: file, review: false, reason: named.reason };
      kind = "code";
    }
    if (opened.size === 0) return { path: file, review: false, reason: "empty" };
    if (kind === "config" && !namedInScope && opened.size > LIMITS.dataFileBytes) return { path: file, review: false, reason: "large data file", bytes: opened.size };
    const read = targetFiles.readOpen(opened.fd, opened.size, LIMITS.readBytes);
    if (read.skip !== undefined) return { path: file, review: false, reason: read.skip };
    const buffer = read.buffer;
    // A pointer file is at most 1024 bytes (the Git LFS specification).
    if (buffer.length <= 1024 && buffer.subarray(0, LFS_POINTER.length).equals(LFS_POINTER)) return { path: file, review: false, reason: SKIP_LFS };
    if (buffer.subarray(0, 8000).includes(0)) return { path: file, review: false, reason: "binary" };
    const text = buffer.toString("utf8");
    const lines = text.split("\n");
    if (lines[lines.length - 1] === "") lines.pop();
    if (buffer.length / Math.max(lines.length, 1) > LIMITS.meanLineLength) return { path: file, review: false, reason: "generated", bytes: buffer.length };
    if (GENERATED_HEAD.test(lines.slice(0, 5).join("\n"))) return { path: file, review: false, reason: "generated", bytes: buffer.length };
    return { path: file, review: true, kind, bytes: buffer.length, lines: lines.length, blob: blobId(buffer), text: lines };
  } finally { fs.closeSync(opened.fd); }
}

function byteOrder(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Units from the reviewed files. The files of one directory stay together. A small directory joins the unit before
 * it when both fit. A directory that does not fit is cut into parts, and a file above the byte limit is a unit alone.
 */
function makeUnits(files, maxFiles, maxBytes) {
  const dirs = new Map();
  for (const f of [...files].sort((a, b) => byteOrder(a.path, b.path))) {
    const dir = path.posix.dirname(f.path);
    if (!dirs.has(dir)) dirs.set(dir, []);
    dirs.get(dir).push(f);
  }
  const units = [];
  let open = null;
  const close = () => { if (open && open.files.length) units.push(open); open = null; };
  const fits = (list) => open && open.files.length + list.length <= maxFiles && open.bytes + list.reduce((n, f) => n + f.bytes, 0) <= maxBytes;
  const add = (f) => { open.files.push(f); open.bytes += f.bytes; };
  for (const dir of [...dirs.keys()].sort(byteOrder)) {
    const list = dirs.get(dir);
    if (fits(list)) { list.forEach(add); continue; }
    close();
    for (const f of list) {
      if (f.bytes > maxBytes) { units.push({ files: [f], bytes: f.bytes }); continue; }
      if (!open) open = { files: [], bytes: 0 };
      if (!fits([f])) { close(); open = { files: [], bytes: 0 }; }
      add(f);
    }
  }
  close();
  const width = Math.max(3, String(units.length).length);
  units.forEach((u, i) => { u.id = `u${String(i + 1).padStart(width, "0")}`; });
  return units;
}

function findThreatModel(repo, opts) {
  if (!opts.useThreatModel) return { path: null, text: null };
  // A file that the user names is the choice of the user, as it was before.
  if (opts.threatModel) {
    const full = path.resolve(repo, opts.threatModel);
    if (fs.existsSync(full) && fs.statSync(full).isFile()) return { path: path.relative(repo, full).split(path.sep).join("/"), text: fs.readFileSync(full, "utf8") };
    throw new Error(`threat model ${opts.threatModel} not found`);
  }
  // A file of the repository: a link is followed only with --accept-symlinks (target-files.cjs).
  for (const candidate of [...THREAT_MODEL_PATHS, findThreatModelPath(trackedFiles(repo))].filter(Boolean)) {
    const read = targetFiles.readTarget(repo, candidate, { maxBytes: LIMITS.readBytes, acceptLinks: opts.acceptSymlinks });
    if (read.text !== undefined) return { path: candidate, text: read.text };
  }
  return { path: null, text: null };
}

/** The threat model for one unit: the surfaces that no file of the unit matches are reduced when the file is long. */
function threatModelFor(tm, surfaces, unit) {
  if (tm.text === null) return null;
  let text = tm.text;
  const touched = surfaces.filter((s) => unit.files.some((f) => s.patterns.some((p) => p.test(f.path)))).map((s) => s.id);
  if (text.length > LIMITS.threatModelBytes) {
    text = focusThreatModel(text, surfaces, new Set(touched)).text;
    if (text.length > LIMITS.threatModelBytes) text = `${text.slice(0, LIMITS.threatModelBytes)}\n[threat model truncated at ${LIMITS.threatModelBytes} bytes]`;
  }
  return { text, touched };
}

/** The list of reviewed files with their units, so that a reviewer can find the code around its unit. */
function scopeMap(units, self) {
  const total = units.reduce((n, u) => n + u.files.length, 0);
  const out = [];
  if (total <= LIMITS.listedFiles) {
    for (const u of units) for (const f of u.files) out.push(`- \`${visible(f.path)}\` (${f.lines} lines, ${u.id === self.id ? "this unit" : u.id})`);
    return out;
  }
  // A long list becomes one line for each directory. The directories of this unit keep their files.
  const own = new Set(self.files.map((f) => path.posix.dirname(f.path)));
  const dirs = new Map();
  for (const u of units) {
    for (const f of u.files) {
      const dir = path.posix.dirname(f.path);
      if (own.has(dir)) { out.push(`- \`${visible(f.path)}\` (${f.lines} lines, ${u.id === self.id ? "this unit" : u.id})`); continue; }
      const row = dirs.get(dir) || { files: 0, units: new Set() };
      row.files += 1;
      row.units.add(u.id);
      dirs.set(dir, row);
    }
  }
  const rows = [...dirs.entries()].sort((a, b) => byteOrder(a[0], b[0]));
  for (const [dir, row] of rows.slice(0, LIMITS.listedFiles)) {
    const ids = [...row.units];
    out.push(`- \`${visible(dir)}/\` (${row.files} files, ${ids.length > 2 ? `${ids[0]} to ${ids[ids.length - 1]}` : ids.join(", ")})`);
  }
  if (rows.length > LIMITS.listedFiles) out.push(`- [${rows.length - LIMITS.listedFiles} more directories not listed]`);
  return out;
}

/** The findings that the last audit had in the files of a unit, as the packet lists them. */
function previousFindings(baseline, unit) {
  if (!baseline) return [];
  const files = new Set(unit.files.map((f) => f.path));
  const text = (value, max) => (typeof value === "string" ? visible(value.replace(/\s+/g, " ").trim()).slice(0, max) : "");
  return baseline.findings
    .filter((k) => k !== null && typeof k === "object" && typeof k.id === "string" && FINDING_ID.test(k.id)
      && typeof k.file === "string" && files.has(k.file) && typeof k.title === "string" && SEVERITY_ORDER.includes(k.severity))
    .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || byteOrder(a.id, b.id))
    .slice(0, LIMITS.previousFindings)
    .map((k) => ({ id: k.id, file: k.file, line: Number.isInteger(k.line) && k.line > 0 ? k.line : null, severity: k.severity,
      category: text(k.category, 60), title: text(k.title, 160), missing_control: text(k.missing_control, 300) }));
}

function renderPacket(instructions, plan, units, unit, tm, surfaces, opts, previous = [], companions = "", defaults = "", context = "") {
  const out = [classes.withParts(instructions.trim(), { MARKER: DATA_MARKER, BUDGET: opts.budget }, path.join(__dirname, "..")), "", classSection, ""];
  if (companions) out.push(companions, "");
  if (defaults) out.push(defaults, "");
  if (context) out.push(context, "");
  out.push(DATA_MARKER, "");
  out.push("## Audit", "");
  out.push(`- Unit ${unit.id}, one of ${units.length}. ${unit.files.length} file${unit.files.length === 1 ? "" : "s"}, ${unit.files.reduce((n, f) => n + f.lines, 0)} lines.`);
  out.push(`- Scope of the audit: ${scopeText(plan.scope, (s) => `\`${visible(s)}\``)}.`);
  if (plan.commit) out.push(`- Commit: ${plan.commit}.`);
  out.push("");
  const model = threatModelFor(tm, surfaces, unit);
  if (model) {
    out.push(`## Threat model (\`${visible(tm.path)}\`)`, "");
    if (model.touched.length) out.push(`Surfaces that match files of this unit: ${model.touched.join(", ")}.`, "");
    out.push(model.text.trim(), "");
  } else {
    out.push("## Threat model", "", "No threat model file. State the attacker that you assume.", "");
  }
  out.push("## Files of the audit", "", "Each file is in one unit. Read a file of another unit when you need it to decide.", "");
  out.push(...scopeMap(units, unit), "");
  if (previous.length) {
    out.push("## Findings of the last audit", "");
    out.push(`The last audit${plan.baseline && plan.baseline.commit ? ` (commit ${plan.baseline.commit.slice(0, 12)})` : ""} reported these defects in files of this unit. The files can be different now, and a line number is from that audit.`, "");
    for (const k of previous) {
      out.push(`- ${k.id} \`${visible(k.file)}${k.line ? `:${k.line}` : ""}\` [${k.severity}] ${k.category ? `${k.category}: ` : ""}${k.title}${k.missing_control ? ` Missing control: ${k.missing_control}` : ""}`);
    }
    out.push("");
  }
  out.push("## Files of this unit", "");
  for (const f of unit.files) {
    if (f.bytes > LIMITS.inlineFileBytes) {
      out.push(`--- file: ${visible(f.path)} (${f.lines} lines, not shown) ---`);
      out.push("This file is too large for the packet. Read all of it with the Read tool, in parts, before you decide.");
      out.push("--- end of file ---", "");
      continue;
    }
    out.push(`--- file: ${visible(f.path)} (${f.lines} lines) ---`);
    // Each line starts with its number, so the content of a file cannot write a line that looks like a part of the packet.
    f.text.forEach((line, i) => out.push(`${i + 1}\t${visible(line.replace(/\r$/, ""))}`));
    out.push("--- end of file ---", "");
  }
  out.push(gate.endMarker(DATA_MARKER), "");
  return out.join("\n");
}

function loadBaseline(file) {
  const data = JSON.parse(fs.readFileSync(file, "utf8"));
  if (!data || typeof data !== "object" || typeof data.files !== "object" || data.files === null) throw new Error(`${file} is not a baseline: no \`files\` object`);
  if (!Array.isArray(data.findings)) data.findings = [];
  data.scope = Array.isArray(data.scope) ? data.scope.filter((s) => typeof s === "string" && s.length <= 4096 && !/[\0\r\n]/.test(s)).slice(0, 200) : [];
  return data;
}

/** Path of a file or directory relative to the repository, with `/`, or null when it is not in the repository. */
function insideRepo(repo, target) {
  const rel = path.relative(repo, path.resolve(target));
  return rel && !rel.startsWith("..") && !path.isAbsolute(rel) ? rel.split(path.sep).join("/") : null;
}

function build(opts) {
  const repo = path.resolve(opts.repo);
  // A tracked symbolic link stops the planner until the user decides (--accept-symlinks or --skip-symlinks): nothing is read or written.
  const links = targetFiles.trackedLinks(repo);
  // advise.cjs --request change sets linkStop false: diff review never stops, and inspect still skips each link.
  if (links.length && !opts.acceptSymlinks && !opts.skipSymlinks && opts.linkStop !== false) throw new targetFiles.LinksFound(links);
  const baseline = opts.baseline ? loadBaseline(opts.baseline) : null;
  // An incremental audit has the scope of the audit that wrote the baseline, unless the command line gives one.
  const scopeFromBaseline = !opts.scope.length && !opts.exclude.length && baseline !== null && baseline.scope.length > 0;
  const given = scopeFromBaseline ? baseline.scope : [...opts.scope, ...opts.exclude.map((s) => `!${s}`)];
  const scopes = given.map((s) => {
    const not = s.startsWith("!") ? "!" : "";
    const p = s.slice(not.length).replace(/^\.\//, "").replace(/\/+$/, "");
    if (not && (p === "." || p === "")) throw new Error("--exclude . leaves no file to review");
    return p === "." || p === "" ? "" : `${not}${p}`;
  }).filter(Boolean);
  // Files that this audit wrote into the checkout are not code of the repository.
  const own = [opts.out, opts.baseline].filter(Boolean).map((p) => insideRepo(repo, p)).filter(Boolean);
  const listed = listFiles(repo);
  const state = checkoutState(repo);
  // A path of --scope that matches no file is a wrong path: the reports would name it as audited. A path of the
  // baseline was right at the last audit, so it does not stop the plan: it is a gap (checkoutGaps). git also lists a
  // file that was deleted without `git add`, a submodule (a directory), and a link to a directory: no unit can read
  // these. A file that exists and cannot be read is skipped as `not readable`, and a link without a target as a link.
  const present = (f) => {
    const file = path.join(repo, f);
    try { return !fs.statSync(file).isDirectory(); } catch (error) { if (!["ENOENT", "ENOTDIR"].includes(error.code) || state.skipWorktree.has(f)) return true; }
    try { fs.lstatSync(file); return true; } catch (_) { return false; }
  };
  const unmatchedScope = scopeParts(scopes).include.filter((s) => !listed.files.some((f) => inScope(f, [s]) && present(f)));
  // A path that the change under review deleted is right for diff review (linkStop false).
  if (unmatchedScope.length && !scopeFromBaseline && opts.linkStop !== false) {
    throw new Error(`--scope ${unmatchedScope.map((s) => JSON.stringify(s)).join(", ")} match${unmatchedScope.length === 1 ? "es" : ""} no file of the repository (a file that git ignores or a file of a submodule does not count): give the path of a file or a directory, relative to --repo`);
  }
  const reviewed = [];
  const skipped = {};
  const named = new Set(scopeParts(scopes).include);
  for (const file of listed.files.filter((f) => inScope(f, scopes) && !(own.length && inScope(f, own))).sort(byteOrder)) {
    const record = inspect(repo, file, opts.acceptSymlinks, named.has(file));
    // A tracked file that the sparse checkout leaves out is a gap, not a file that cannot be read.
    if (record.reason === "not readable" && state.skipWorktree.has(file)) record.reason = SKIP_SPARSE;
    if (record.review) reviewed.push(record);
    else (skipped[record.reason] = skipped[record.reason] || []).push(file);
  }
  const units = makeUnits(reviewed, opts.maxFiles, opts.maxBytes);
  const tm = findThreatModel(repo, opts);
  const surfaces = tm.text === null ? [] : parseThreatModel(tm.text);
  const tmHash = tm.text === null ? null : crypto.createHash("sha256").update(tm.text).digest("hex");
  const context = orgContext.readContext(repo, opts.orgContext, { acceptLinks: opts.acceptSymlinks });
  // A new, changed, or removed context file makes every unit stale, as a changed threat model does.
  const contextChanged = Boolean(baseline) && ((baseline.org_context || {}).sha256 || null) !== (context ? context.sha256 : null);
  // A `paths:` entry that matches no file of the checkout names code that moved or a path that is written wrong.
  const checkout = {
    ...(state.shallow ? { shallow: true } : {}),
    ...(skipped[SKIP_SPARSE] ? { sparse: skipped[SKIP_SPARSE].length } : {}),
    ...(skipped[SKIP_LFS] ? { lfs_pointers: skipped[SKIP_LFS].length } : {}),
    ...(unmatchedScope.length ? { unmatched_scope: unmatchedScope } : {}),
  };
  const unmatched = [];
  for (const s of surfaces) {
    for (const p of s.patterns) if (!listed.files.some((f) => p.test(f))) unmatched.push({ surface: s.id, glob: p.glob });
  }
  const plan = {
    version: PLAN_VERSION, skill_version: classes.skillVersion(path.join(__dirname, "..")), commit: commitOf(repo), scope: scopes, scope_source: scopeFromBaseline ? "baseline" : "option", file_source: listed.source,
    symlinks: { accepted: Boolean(opts.acceptSymlinks), skipped: Boolean(opts.skipSymlinks), links },
    threat_model: tm.path ? { path: tm.path, sha256: tmHash, surfaces: surfaces.length, unmatched_paths: unmatched } : null,
    limits: { max_files: opts.maxFiles, max_bytes: opts.maxBytes, budget: opts.budget },
    baseline: baseline ? { commit: typeof baseline.commit === "string" && /^[0-9a-f]{7,64}$/.test(baseline.commit) ? baseline.commit : null, threat_model_changed: ((baseline.threat_model || {}).sha256 || null) !== tmHash, ...(contextChanged ? { org_context_changed: true } : {}) } : null,
    ...(Object.keys(checkout).length ? { checkout } : {}),
    ...(context ? { org_context: { source: context.source, sha256: context.sha256, topics: context.topics.length, skipped: context.skipped } } : {}),
    units: [], files: {}, skipped: Object.fromEntries(Object.entries(skipped).map(([reason, list]) => [reason, { count: list.length, files: list.slice(0, 50) }])),
  };
  const instructionsPath = opts.instructions || path.join(__dirname, "instructions.md");
  const instructions = fs.readFileSync(instructionsPath, "utf8");
  const packets = path.join(opts.out, "packets");
  fs.mkdirSync(packets, { recursive: true });
  let written = 0;
  for (const unit of units) {
    // A unit is current when the baseline holds every file of it with the same content. A changed threat model makes every unit stale.
    const current = Boolean(baseline) && !plan.baseline.threat_model_changed && !contextChanged
      && unit.files.every((f) => (baseline.files[f.path] || {}).blob === f.blob);
    const record = { id: unit.id, files: unit.files.map((f) => f.path), bytes: unit.bytes, lines: unit.files.reduce((n, f) => n + f.lines, 0) };
    if (baseline) record.current = current;
    if (!(opts.staleOnly && current)) {
      record.packet = `packets/${unit.id}.md`;
      // A unit that is reviewed again gets the findings that the last audit had in its files, so that a defect
      // that is still present keeps its id.
      const previous = previousFindings(baseline, unit);
      if (previous.length) record.previous = previous.map((k) => k.id);
      // The sections of the companion class files that the words and paths of the unit select (lens 1).
      const texts = unit.files.map((f) => ({ path: f.path, text: f.text.join("\n") }));
      const companions = classes.companionSection(texts, path.join(__dirname, ".."));
      record.companions = companions.chosen;
      // The security defaults of each framework or server whose configuration is a file of the unit (FRAMEWORK-DEFAULTS.md).
      const defaults = frameworks.frameworkSection(texts, path.join(__dirname, ".."));
      record.frameworks = defaults.chosen;
      // The topics of the organisation context file that the words of the unit select.
      const topics = orgContext.contextSection(texts, context);
      if (context) record.org_context = topics.chosen;
      fs.writeFileSync(path.join(opts.out, record.packet), renderPacket(instructions, plan, units, unit, tm, surfaces, opts, previous, companions.text, defaults.text, topics.text));
      written += 1;
    }
    plan.units.push(record);
    for (const f of unit.files) plan.files[f.path] = { blob: f.blob, bytes: f.bytes, lines: f.lines, kind: f.kind, unit: unit.id };
  }
  plan.packets = written;
  fs.writeFileSync(path.join(opts.out, "plan.json"), `${JSON.stringify(plan, null, 1)}\n`);
  return plan;
}

/**
 * Warnings about the copy of the skill that runs: a path through a symlink (the target can change during the audit),
 * or a git tree with uncommitted changes in the skill directory. `invoked` is the path of the script as it was called.
 * Returns the lines to print, each with the real directory to use as SKILL_DIR; empty when the copy is pinned.
 */
function skillPinWarnings(invoked, skillDir = path.join(__dirname, "..")) {
  const real = fs.realpathSync(skillDir);
  const lines = [];
  let called = null;
  try { called = path.resolve(path.dirname(invoked), ".."); } catch { /* no path */ }
  if (called && called !== real && fs.existsSync(called) && fs.realpathSync(called) === real) {
    lines.push(`plan-units: WARNING: the skill directory ${called} is reached through a symlink: its target can change during the audit. Copy it with the links resolved (cp -rL ${called} <dir>), or use SKILL_DIR=${real} for every later step.`);
  }
  let status = "";
  try { status = execFileSync("git", ["-C", real, "status", "--porcelain", "--", "."], { stdio: ["ignore", "pipe", "ignore"] }).toString("utf8"); } catch (error) { gitStartWarning(error, "plan-units"); }
  if (status.trim()) {
    lines.push(`plan-units: WARNING: the skill directory ${real} is a git tree with uncommitted changes (${status.trim().split("\n").length} files): the files can change during the audit. Copy it with the links resolved (cp -rL ${real} <dir>), and use the copy as SKILL_DIR for every step.`);
  }
  return lines;
}

function main(argv) {
  for (const line of skillPinWarnings(process.argv[1] || __filename)) process.stderr.write(`${line}\n`);
  let opts;
  try { opts = parseArgs(argv); } catch (error) { process.stderr.write(`plan-units: ${error.message}\n`); return 2; }
  if (opts.help) {
    process.stdout.write(`${fs.readFileSync(__filename, "utf8").split("*/")[0].split("/**")[1].replace(/^ \* ?/gm, "").trim()}\n`);
    return 0;
  }
  let plan;
  try { plan = build(opts); } catch (error) {
    if (error instanceof targetFiles.LinksFound) { process.stderr.write(targetFiles.linkStop("plan-units", error.links)); return targetFiles.EXIT_SYMLINKS; }
    process.stderr.write(`plan-units: ${error.message}\n`);
    return 2;
  }
  const files = Object.keys(plan.files).length;
  const scope = plan.scope.length ? `, scope ${scopeText(plan.scope)}${plan.scope_source === "baseline" ? " (from the baseline)" : ""}` : "";
  const count = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
  process.stdout.write(`${count(plan.units.length, "unit")}, ${count(files, "file")}, ${count(plan.packets, "packet")} in ${path.join(opts.out, "packets")}${scope}\n`);
  const links = targetFiles.linkReport(targetFiles.linkSummary(plan.symlinks));
  if (links) process.stdout.write(`${links}\n`);
  const unmatched = plan.threat_model ? plan.threat_model.unmatched_paths : [];
  if (unmatched.length) {
    const shown = unmatched.slice(0, 5).map((u) => `${u.surface} ${JSON.stringify(u.glob)}`).join(", ");
    process.stdout.write(`threat model ${plan.threat_model.path}: ${count(unmatched.length, "path")} of a surface match${unmatched.length === 1 ? "es" : ""} no file of the checkout: ${shown}${unmatched.length > 5 ? ", and more in plan.json" : ""}\n`);
  }
  const skippedTopics = plan.org_context ? plan.org_context.skipped : [];
  for (const gap of checkoutGaps(plan.checkout)) process.stdout.write(`checkout: ${gap}\n`);
  if (plan.checkout && plan.checkout.shallow === true) process.stdout.write(`checkout: ${SHALLOW_NOTE}\n`);
  if (skippedTopics.length) process.stdout.write(`organisation context ${plan.org_context.source}: ${count(skippedTopics.length, "topic")} without a Signals: line with words or without text, not used: ${skippedTopics.slice(0, 5).join(", ")}\n`);
  if (!plan.packets) process.stdout.write(opts.staleOnly && plan.units.length ? "every unit is current: no review is necessary; run merge-units.cjs to move the baseline to this commit\n" : "no file to review\n");
  return plan.packets ? 0 : EXIT_NOTHING_TO_REVIEW;
}

if (require.main === module) process.exitCode = main(process.argv.slice(2));

module.exports = { DATA_MARKER, EXIT_NOTHING_TO_REVIEW, LIMITS, SHALLOW_NOTE, SKIP_LFS, SKIP_SPARSE, THREAT_MODEL_PATHS, blobId, build, checkoutGaps, gitStartWarning, inScope, scopeParts, scopeText, skillPinWarnings, inspect, listFiles, makeUnits, parseArgs, roleOfPath };
