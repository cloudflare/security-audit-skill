#!/usr/bin/env node

/**
 * Builds the review packet for diff review mode: one self-contained prompt
 * that holds the review instructions, the threat model, and the change.
 *
 * Usage: node build-packet.cjs [options]
 *   --repo <dir>            repository root (default: current directory)
 *   --base <ref>            target branch or commit. Default: the first that exists of CI_MERGE_REQUEST_DIFF_BASE_SHA
 *                           and origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME (GitLab CI), origin/$GITHUB_BASE_REF
 *                           (GitHub Actions), origin/$BITBUCKET_PR_DESTINATION_BRANCH, origin/HEAD, origin/main,
 *                           origin/master
 *   --head <ref>            reviewed commit, or WORKTREE for the working tree with its untracked files (default: HEAD)
 *   --no-merge-base         diff base..head directly
 *   --threat-model <path>   repository-relative path (default: the first known location that exists, else the
 *                           least deep file named like threat-model.md that is not in a dependency or test directory)
 *   --out <file>            packet destination (default: stdout)
 *   --meta <file>           machine-readable summary for gate.cjs
 *   --max-diff-bytes <n>    diff budget in the packet (default 160000). Set it for the context of the model. When the
 *                           diffs of the reviewed files do not fit, the packet and `coverage` in the meta file name
 *                           the changed lines that the packet does not hold, and gate.cjs fails the review
 *   --context <n>           context lines per hunk (default 8)
 *   --budget <n>            tool-call budget stated in the instructions (default: 8, plus 2 for each reviewed
 *                           file, plus 1 for each 150 changed lines, at most 40)
 *   --instructions <file>   instructions file (default: instructions.md next to this script)
 *   --org-context <file>    organisation context file (default: .security-audit/context.md at the base of the change,
 *                           when it exists; org-context.cjs). The packet gets the topics that the changed files select
 *   --baseline <file>       baseline.json of the last audit (unit-review/merge-units.cjs): its findings in the
 *                           files of the change go into the packet as known findings
 *   --no-line-numbers       do not put line numbers on the lines of the diff
 *   --accept-symlinks       with --head WORKTREE: read a threat model file that is a symbolic link (also a link that
 *                           leaves the repository). Only when the user agreed; CI does not set it. A changed file that
 *                           is a link is always shown as its link text, never as the file that it names
 *   --skip-symlinks         the other answer: read no link (the default of this script, which never stops for links)
 *   --write-host-instructions
 *                           write instructions.host.md next to this script and stop (see hostInstructions below)
 *   --help                  print this text
 *
 * Exit status: 0 packet written, 10 nothing to review, 2 usage, git, or file error.
 * With --out, one line on stdout says what the packet holds: the changed files, the threat model, and the
 * known findings of the baseline.
 *
 * The script reads the repository through git only. It does not run code from
 * the repository and it has no dependencies.
 */

const fs = require("fs");
const path = require("path");
const classes = require("../attack-classes.cjs");
const frameworks = require("../framework-defaults.cjs");
const orgContext = require("../org-context.cjs");
const targetFiles = require("../target-files.cjs");
const gate = require("./gate.cjs");
const crypto = require("crypto");
const { GitRefused, gitTarget } = require("../safe-git.cjs");

const PACKET_VERSION = 1;
const EXIT_NOTHING_TO_REVIEW = 10;
const DATA_MARKER = gate.CHANGE_MARKER;
const THREAT_MODEL_PATHS = [
  "THREAT-MODEL.md", "THREAT_MODEL.md", "THREATMODEL.md", "threat-model.md",
  "docs/THREAT-MODEL.md", "docs/threat-model.md", "docs/security/threat-model.md",
  "security/THREAT-MODEL.md", "security/threat-model.md", ".security/threat-model.md",
  ".github/THREAT-MODEL.md", ".gitlab/THREAT-MODEL.md",
];
// When no known path exists: a file with this base name at another path, but not in a dependency or a test fixture.
const THREAT_MODEL_NAME = /^threat[-_ ]?model\.(md|markdown|txt)$/i;
const THREAT_MODEL_SKIP = /(^|\/)(node_modules|vendor|third_party|test|tests|__tests__|fixtures)\//;
// The largest tool-call budget that the builder states. The host copy of the instructions states it.
const BUDGET_MAX = 40;
const HOST_INSTRUCTIONS = path.join(__dirname, "instructions.host.md");
const LIMITS = Object.freeze({
  gitOutputBytes: 256 * 1024 * 1024,
  threatModelBytes: 60000,
  threatModelFileBytes: 16 * 1024 * 1024, // a larger threat model file of the working tree is not read
  knownFindings: 30,
  listedFiles: 200,
  listedRanges: 200,
  untrackedFiles: 500,
  untrackedFileBytes: 1024 * 1024,
  // The changed files at head that select the companion classes and the framework defaults, and the bytes of each.
  selectionFiles: 200,
  selectionFileBytes: 160000,
});

// Files whose content is not shown. The change to them is still listed.
const SKIP_RULES = [
  ["lockfile", /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|Cargo\.lock|go\.sum|composer\.lock|Gemfile\.lock|poetry\.lock|uv\.lock|Pipfile\.lock|pdm\.lock|flake\.lock|mix\.lock|packages\.lock\.json|gradle\.lockfile|pubspec\.lock|Podfile\.lock)$/],
  // `external` is a common name for first-party code below the top level.
  ["vendored", /(^|\/)(vendor|vendors|node_modules|third_party|third-party|thirdparty|bower_components)\/|^external\//],
  ["generated", /(\.min\.(js|css)|\.map|\.pb\.go|_pb2(_grpc)?\.py|\.pb\.(cc|h)|\.generated\.[a-z]+|\.g\.dart|\.snap)$|(^|\/)(__snapshots__|__generated__|generated|dist|\.yarn)\//],
  ["binary", /\.(png|jpe?g|gif|webp|ico|bmp|tiff?|pdf|woff2?|ttf|otf|eot|mp[34]|mov|avi|wav|ogg|zip|gz|tgz|bz2|xz|7z|jar|war|class|so|dylib|dll|exe|bin|wasm|pyc|o|a|keystore|jks)$/i],
  ["translation", /\.(po|pot|xlf|xliff|resx)$/i],
];
const BINARY_PATH = SKIP_RULES.find(([reason]) => reason === "binary")[1];
// Test and document paths. The directory names ignore case. The file-name suffixes do not: `FooTest.java`
// is a test, and `Contest.java`, `Audit.kt`, and `edit.php` are source files.
const TEST_DIR = /(^|\/)(tests?|__tests__|testing|testdata|test-data|fixtures|e2e|integration-tests?|test-fixtures|testsuite|src\/test)(\/|$)/i;
// A `spec` directory holds tests in some ecosystems and API descriptions in others.
const SPEC_DIR = /(^|\/)specs?\//i;
const SPEC_DATA = /\.(ya?ml|json|proto|graphql|wsdl|xsd)$/i;
const TEST_FILE = new RegExp(
  "(_test\\.(go|py|rb|rs|exs?|c|cc|cpp|dart)|_spec\\.rb|\\.(test|spec)\\.[cm]?[jt]sx?|(^|/)test_[^/]+\\.py|(^|/)conftest\\.py" +
  "|Tests?\\.(java|kt|kts|scala|groovy|php|cs|swift)|Spec\\.(kt|scala|groovy|php)|Suite\\.(java|kt|scala)|[a-z0-9]IT\\.(java|kt))$");
const DOC_DIR = /^(docs?|documentation)\/|(^|\/)(changelog\.d|\.changeset|\.changes|releasenotes|src\/changes)\//i;
const DOC_FILE = new RegExp(
  // Upper case: a project document with any suffix (`LICENSE-MIT`, `CHANGELOG.old`).
  "(^|/)(CHANGELOG|CHANGES|HISTORY|NEWS|RELEASE[-_ ]?NOTES|UPGRADING|AUTHORS|CONTRIBUTORS|LICEN[SC]E|NOTICE|COPYING)([-_.][^/]*)?$" +
  // Any case: the same names without an extension.
  "|(^|/)([Cc]hange[Ll]og|[Cc]hanges|[Hh]istory|[Nn]ews|[Aa]uthors|[Cc]ontributors|[Ll]icen[sc]e|[Nn]otice|[Cc]opying)$" +
  "|\\.(md|mdx|markdown|rst|adoc|txt)$");
// Text files that steer an agent or a pipeline are reviewed even when they look like documentation.
// An issue template or a pull request template steers neither: it is documentation.
const ALWAYS_REVIEW = /(^|\/)(\.github\/(?!(ISSUE_TEMPLATE|PULL_REQUEST_TEMPLATE)(\/|\.md$))|\.gitlab|\.claude\/|\.cursor|AGENTS\.md$|CLAUDE\.md$|GEMINI\.md$|SKILL\.md$|prompts?\/|(requirements|constraints)[^/]*\.txt$|CMakeLists\.txt$|robots\.txt$|security\.txt$|CODEOWNERS$)/i;

class UsageError extends Error {}

function parseArgs(argv) {
  const opts = {
    repo: process.cwd(), base: null, head: "HEAD", mergeBase: true, threatModel: null, out: null, meta: null,
    maxDiffBytes: 160000, context: 8, budget: null, lineNumbers: true, instructions: null,
    baseline: null, orgContext: null,
  };
  const takesValue = {
    "--repo": "repo", "--base": "base", "--head": "head", "--threat-model": "threatModel", "--out": "out",
    "--meta": "meta", "--max-diff-bytes": "maxDiffBytes", "--context": "context", "--budget": "budget",
    "--instructions": "instructions", "--baseline": "baseline", "--org-context": "orgContext",
  };
  const flags = {
    "--no-merge-base": ["mergeBase", false], "--no-line-numbers": ["lineNumbers", false],
    "--write-host-instructions": ["writeHostInstructions", true], "--accept-symlinks": ["acceptSymlinks", true], "--skip-symlinks": ["skipSymlinks", true],
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (hasOwn(takesValue, arg)) {
      // A value that starts with "--" is a flag whose own value is missing.
      if (i + 1 >= argv.length || argv[i + 1].startsWith("--")) throw new UsageError(`${arg} needs a value`);
      opts[takesValue[arg]] = argv[i += 1];
    } else if (hasOwn(flags, arg)) {
      opts[flags[arg][0]] = flags[arg][1];
    } else if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else {
      throw new UsageError(`unknown argument: ${arg}`);
    }
  }
  for (const [flag, key] of [["--max-diff-bytes", "maxDiffBytes"], ["--context", "context"], ["--budget", "budget"]]) {
    if (opts[key] === null || typeof opts[key] === "number") continue;
    if (!/^\d{1,9}$/.test(opts[key])) throw new UsageError(`${flag} needs a non-negative integer`);
    opts[key] = Number(opts[key]);
  }
  try { targetFiles.checkLinkChoice(opts); } catch (error) { throw new UsageError(error.message); }
  return opts;
}

function hasOwn(value, key) {
  return Object.prototype.hasOwnProperty.call(value, key);
}

// The git output that parseDiff reads, whatever the user configuration says.
// diff.srcPrefix and diff.dstPrefix are git 2.45+; an older git ignores them.
const OUTPUT_CONFIG = [["core.quotepath", "off"], ["color.ui", "false"], ["color.diff", "false"], ["diff.mnemonicPrefix", "false"], ["diff.noprefix", "false"],
  ["diff.relative", "false"], ["diff.srcPrefix", "a/"], ["diff.dstPrefix", "b/"]];
// The stderr of git when an object of a partial clone is missing (safe-git.cjs stops the lazy fetch).
const PARTIAL_CLONE = /lazy fetching disabled|from promisor remote/;

function makeGit(repo) {
  return function git(args, { allowFail = false, raw = false } = {}) {
    try {
      const out = gitTarget(repo, args, {
        maxBuffer: LIMITS.gitOutputBytes, stdio: ["ignore", "pipe", "pipe"], env: { LC_ALL: "C" }, config: OUTPUT_CONFIG,
      });
      return raw ? out : out.toString("utf8");
    } catch (error) {
      if (error instanceof GitRefused) throw new UsageError(error.message);
      const stderr = error.stderr ? error.stderr.toString("utf8") : "";
      // Also for allowFail: a missing object is not a missing file.
      if (PARTIAL_CLONE.test(stderr)) throw new UsageError("the clone is partial (missing objects); audit a full clone");
      if (allowFail) return null;
      const detail = stderr ? stderr.trim().split("\n")[0] : error.message;
      throw new UsageError(`git ${args.slice(0, 3).join(" ")} failed: ${detail}`);
    }
  };
}

function resolveBase(git, opts) {
  const env = process.env;
  const candidates = [];
  if (opts.base) candidates.push(opts.base);
  else {
    if (env.CI_MERGE_REQUEST_DIFF_BASE_SHA) candidates.push(env.CI_MERGE_REQUEST_DIFF_BASE_SHA);
    if (env.CI_MERGE_REQUEST_TARGET_BRANCH_NAME) candidates.push(`origin/${env.CI_MERGE_REQUEST_TARGET_BRANCH_NAME}`);
    if (env.GITHUB_BASE_REF) candidates.push(`origin/${env.GITHUB_BASE_REF}`);
    if (env.BITBUCKET_PR_DESTINATION_BRANCH) candidates.push(`origin/${env.BITBUCKET_PR_DESTINATION_BRANCH}`);
    candidates.push("origin/HEAD", "origin/main", "origin/master");
  }
  for (const ref of candidates) {
    const sha = git(["rev-parse", "--verify", "--quiet", `${ref}^{commit}`], { allowFail: true });
    if (sha) return { ref, sha: sha.trim() };
  }
  throw new UsageError(`cannot resolve the base ref (tried: ${candidates.join(", ")}). Pass --base <ref> and fetch it first.`);
}

function unquoteGitPath(value) {
  if (!value.startsWith('"')) return value;
  const bytes = [];
  const body = value.slice(1, value.endsWith('"') ? -1 : undefined);
  for (let i = 0; i < body.length; i += 1) {
    if (body[i] !== "\\") { bytes.push(...Buffer.from(body[i], "utf8")); continue; }
    const next = body[i += 1];
    const simple = { n: 10, t: 9, r: 13, '"': 34, "\\": 92, a: 7, b: 8, f: 12, v: 11 };
    if (hasOwn(simple, next)) bytes.push(simple[next]);
    else if (/[0-7]/.test(next)) { bytes.push(parseInt(body.slice(i, i + 3), 8)); i += 2; }
    else bytes.push(...Buffer.from(next, "utf8"));
  }
  return Buffer.from(bytes).toString("utf8");
}

// Characters that can draw a line break or hide text: C0 and C1 controls without TAB, zero-width and bidirectional controls.
const UNSAFE_CHARS = /[\u0000-\u0008\u000A-\u001F\u007F-\u009F\u061C\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]/g;

/** Text as one visible line: each control or invisible character becomes a \uXXXX escape. */
function visible(text) {
  return text.replace(UNSAFE_CHARS, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

/** Path from a `diff --git` line when the two names are equal. A rename has its own lines. */
function headerPath(rest) {
  const plain = /^a\/(.*) b\/\1$/.exec(rest);
  if (plain) return plain[1];
  const match = /^(?:"((?:[^"\\]|\\.)*)"|a\/(.*?)) (?:"((?:[^"\\]|\\.)*)"|b\/(.*))$/.exec(rest);
  if (!match) return null;
  const side = (quoted, bare, prefix) => {
    if (quoted === undefined) return bare;
    const name = unquoteGitPath(`"${quoted}"`);
    return name.startsWith(prefix) ? name.slice(prefix.length) : name;
  };
  const [oldName, newName] = [side(match[1], match[2], "a/"), side(match[3], match[4], "b/")];
  return oldName === newName ? oldName : null;
}

// Git prints a TAB after a path that holds a space and is not quoted.
function patchPath(value) {
  return value.startsWith('"') ? unquoteGitPath(value) : value.replace(/\t$/, "");
}

/** Splits a unified diff into files with hunks and per-line head line numbers. */
function parseDiff(text) {
  const files = [];
  let file = null;
  let hunk = null;
  let oldLine = 0;
  let newLine = 0;
  for (const line of text.split("\n")) {
    if (line.startsWith("diff --git ")) {
      file = { oldPath: null, path: null, status: "modified", binary: false, header: [], hunks: [], added: 0, deleted: 0 };
      files.push(file);
      hunk = null;
      const name = headerPath(line.slice(11));
      if (name !== null) file.oldPath = file.path = name;
      continue;
    }
    if (!file) continue;
    if (!hunk) {
      if (line.startsWith("@@ ")) {
        // fall through to hunk handling
      } else {
        // Mode 120000 at head: the file is a symbolic link, and its diff is the link text.
        if (/^(new file mode|new mode) 120000$/.test(line) || /^index \S+ 120000$/.test(line)) file.link = true;
        if (line.startsWith("new file mode")) file.status = "added";
        else if (line.startsWith("deleted file mode")) file.status = "deleted";
        else if (line.startsWith("rename from ")) { file.status = "renamed"; file.oldPath = unquoteGitPath(line.slice(12)); }
        else if (line.startsWith("rename to ")) file.path = unquoteGitPath(line.slice(10));
        else if (line.startsWith("Binary files ") || line.startsWith("GIT binary patch")) file.binary = true;
        else if (line.startsWith("--- ")) {
          const p = patchPath(line.slice(4));
          if (p !== "/dev/null") file.oldPath = p.replace(/^a\//, "");
        } else if (line.startsWith("+++ ")) {
          const p = patchPath(line.slice(4));
          if (p !== "/dev/null") file.path = p.replace(/^b\//, "");
        } else if (line.startsWith("old mode ")) { file.modeChange = true; file.oldMode = line.slice(9).trim(); }
        else if (line.startsWith("new mode ")) { file.modeChange = true; file.newMode = line.slice(9).trim(); }
        continue;
      }
    }
    const header = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$/.exec(line);
    if (header) {
      oldLine = Number(header[1]);
      newLine = Number(header[3]);
      hunk = { header: line, newStart: newLine, newCount: header[4] === undefined ? 1 : Number(header[4]), lines: [] };
      file.hunks.push(hunk);
      continue;
    }
    if (!hunk) continue;
    const sign = line[0];
    if (sign === "+") { hunk.lines.push({ sign, text: line.slice(1), n: newLine }); newLine += 1; file.added += 1; }
    else if (sign === "-") { hunk.lines.push({ sign, text: line.slice(1), n: newLine, old: oldLine }); oldLine += 1; file.deleted += 1; }
    else if (sign === " ") { hunk.lines.push({ sign, text: line.slice(1), n: newLine }); oldLine += 1; newLine += 1; }
    else if (sign === "\\") hunk.lines.push({ sign, text: line.slice(1), n: newLine });
  }
  for (const f of files) if (!f.path) f.path = f.oldPath;
  return files.filter((f) => f.path);
}

/** The bytes that decide whether the changed side of `file` is binary: like Git, a NUL in the first 8000 bytes. */
function changeContentBytes(git, top, headSha, from, file) {
  if (file.status !== "deleted") {
    if (headSha) {
      const data = git(["show", `${headSha}:${file.path}`], { allowFail: true, raw: true });
      return Buffer.isBuffer(data) ? data : null;
    }
    try {
      const full = path.join(top, file.path);
      const stat = fs.lstatSync(full);
      if (stat.isSymbolicLink()) return Buffer.from(fs.readlinkSync(full));
      if (!stat.isFile()) return null;
      const fd = fs.openSync(full, "r");
      try {
        const size = Math.min(stat.size, 8000);
        const buffer = Buffer.alloc(size);
        const read = fs.readSync(fd, buffer, 0, size, 0);
        return buffer.subarray(0, read);
      } finally { fs.closeSync(fd); }
    } catch (_) { return null; }
  }
  const data = git(["show", `${from}:${file.oldPath || file.path}`], { allowFail: true, raw: true });
  return Buffer.isBuffer(data) ? data : null;
}

function classify(file) {
  const p = file.path;
  if (file.binary) return { role: "skip", reason: "binary" };
  for (const [reason, pattern] of SKIP_RULES) if (pattern.test(p)) return { role: "skip", reason };
  if (ALWAYS_REVIEW.test(p)) return { role: "review", reason: null };
  if (TEST_DIR.test(p) || TEST_FILE.test(p) || (SPEC_DIR.test(p) && !SPEC_DATA.test(p))) return { role: "low", reason: "test" };
  if (DOC_DIR.test(p) || DOC_FILE.test(p)) return { role: "low", reason: "doc" };
  return { role: "review", reason: null };
}

/** Changed line ranges at head. A pure deletion maps to the line that follows it. */
function changedRanges(file) {
  const ranges = [];
  for (const hunk of file.hunks) {
    let start = null;
    let end = null;
    const flush = () => { if (start !== null) ranges.push([start, end]); start = end = null; };
    for (const line of hunk.lines) {
      if (line.sign === "+" || line.sign === "-") {
        const n = Math.max(1, line.n);
        if (start === null) start = n;
        end = Math.max(end === null ? n : end, n);
      } else if (line.sign === " ") flush();
    }
    flush();
  }
  return ranges;
}

/**
 * Compiles a path glob into a matcher with a `test(path)` method. `*` and `?` stay in one path segment,
 * `**` crosses segments, and `**` + `/` also matches no segment. A glob that names a directory covers
 * everything under it. The match takes time in proportion to glob length times path length: a glob
 * from a threat model cannot make the match slow.
 */
function compileGlob(glob) {
  const g = glob.replace(/^\.\//, "").replace(/^\//, "").replace(/\/+$/, "");
  const tokens = [];
  for (let i = 0; i < g.length; i += 1) {
    if (g[i] !== "*" || g[i + 1] !== "*") { tokens.push(g[i]); continue; }
    while (g[i + 1] === "*") i += 1;
    if (g[i + 1] === "/") { i += 1; tokens.push("**/"); } else tokens.push("**");
  }
  return {
    glob,
    test(name) {
      // at[p]: the tokens read so far can match the first p characters of the name.
      let at = new Uint8Array(name.length + 1);
      at[0] = 1;
      for (const token of tokens) {
        const next = new Uint8Array(name.length + 1);
        let seen = 0;
        let any = 0;
        for (let p = 0; p <= name.length; p += 1) {
          const before = p > 0 ? name[p - 1] : "";
          if (token === "**") next[p] = at[p] || (p > 0 && next[p - 1]) ? 1 : 0;
          else if (token === "**/") next[p] = at[p] || (seen && before === "/") ? 1 : 0;
          else if (token === "*") next[p] = at[p] || (p > 0 && next[p - 1] && before !== "/") ? 1 : 0;
          else if (token === "?") next[p] = p > 0 && at[p - 1] && before !== "/" ? 1 : 0;
          else next[p] = p > 0 && at[p - 1] && before === token ? 1 : 0;
          seen = seen || at[p];
          any = any || next[p];
        }
        if (!any) return false;
        at = next;
      }
      if (at[name.length]) return true;
      for (let p = 0; p < name.length; p += 1) if (at[p] && name[p] === "/") return true;
      return false;
    },
  };
}

/**
 * The threat model among the repository-relative paths of a checkout: the first known path that is in the list, else
 * the file with a threat model name that is the least deep, then first in byte order. Null when there is none.
 */
function findThreatModelPath(paths) {
  const listed = new Set(paths);
  const known = THREAT_MODEL_PATHS.find((p) => listed.has(p));
  if (known) return known;
  const depth = (p) => p.split("/").length;
  const found = paths.filter((p) => THREAT_MODEL_NAME.test(p.slice(p.lastIndexOf("/") + 1)) && !THREAT_MODEL_SKIP.test(p))
    .sort((a, b) => depth(a) - depth(b) || Buffer.compare(Buffer.from(a), Buffer.from(b)));
  return found.length ? found[0] : null;
}

/** Reads surfaces (`### S1 name` with a `paths:` entry) from a threat model in the skill's format. */
function parseThreatModel(text) {
  const surfaces = [];
  let current = null;
  let list = null; // the text of a `paths:` entry that can continue on the next line
  const lines = text.split("\n");
  const closeSurface = (end) => { if (current && current.end === null) current.end = end; };
  const closeList = () => {
    if (list === null) return;
    const quoted = list.match(/`[^`]+`/g);
    const items = quoted ? quoted.map((q) => q.slice(1, -1)) : list.split(",");
    for (const item of items) {
      const glob = item.trim();
      if (glob && glob.length < 300) current.globs.push(glob);
    }
    list = null;
  };
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const heading = /^(#{1,6})\s+(.*)$/.exec(line);
    if (heading) {
      closeList();
      const level = heading[1].length;
      const surface = level >= 2 && level <= 4 ? /^(S\d+)\b[\s:.—-]*(.*)$/.exec(heading[2]) : null;
      if (surface) {
        closeSurface(i);
        // `start` and `end` are the lines of the surface, and `pathLines` the lines of its `paths:` entries.
        current = { id: surface[1], name: surface[2].trim(), level, globs: [], start: i, end: null, pathLines: [] };
        surfaces.push(current);
      } else if (current && level <= current.level) {
        // A heading at the level of the surface or above it ends the surface. A deeper heading is a part of it.
        closeSurface(i);
        current = null;
      }
      continue;
    }
    // A long entry is wrapped: an indented line, or a line after a comma, that is not a new list item continues it.
    if (list !== null && line.trim() && !/^\s*([-*+]|\d+[.)])\s/.test(line) && (/^\s/.test(line) || /,\s*$/.test(list))) {
      list += ` ${line.trim()}`;
      current.pathLines.push(i);
      continue;
    }
    closeList();
    const paths = current && /^\s*[-*]?\s*\**paths\**\s*:\s*(.*)$/i.exec(line);
    if (paths) { list = paths[1]; current.pathLines.push(i); }
  }
  closeList();
  closeSurface(lines.length);
  for (const s of surfaces) s.patterns = s.globs.map(compileGlob);
  return surfaces;
}

/**
 * A threat model with the surfaces that the change does not touch reduced to their heading and paths.
 * The sections that apply to every change (principals, wanted, not wanted, validation, global invariants) stay whole.
 */
function focusThreatModel(text, surfaces, touched) {
  const lines = text.split("\n");
  const out = [];
  let reduced = 0;
  let at = 0;
  for (const s of surfaces) {
    if (touched.has(s.id) || s.end - s.start <= s.pathLines.length + 2) continue;
    out.push(...lines.slice(at, s.start + 1), ...s.pathLines.map((i) => lines[i]), "[not shown: the change does not touch this surface]", "");
    at = s.end;
    reduced += 1;
  }
  out.push(...lines.slice(at));
  return { text: out.join("\n"), reduced };
}

const isChange = (line) => line.sign === "+" || line.sign === "-";

/**
 * The diff of one file in at most `maxBytes`. A hunk that does not fit is left out, and a later hunk that fits is
 * still shown. When no hunk has been shown yet, the start of the first hunk that does not fit is shown (one large
 * new file), and the hunks after it are left out.
 * `missing` and `missingLines` are the changed lines that the text does not hold.
 */
function renderFileDiff(file, lineNumbers, maxBytes) {
  const head = [`--- ${file.status === "added" ? "/dev/null" : `a/${visible(file.oldPath)}`}`,
    `+++ ${file.status === "deleted" ? "/dev/null" : `b/${visible(file.path)}`}`];
  if (file.status === "renamed") head.unshift(`renamed from ${visible(file.oldPath)}`);
  const parts = [head.join("\n")];
  let bytes = parts[0].length;
  let shown = 0;
  let cutAt = null;
  const left = [];
  for (const hunk of file.hunks) {
    const body = hunk.lines.filter((line) => line.sign !== "\\");
    if (cutAt !== null) { left.push(body); continue; }
    const lines = [visible(hunk.header)];
    for (const line of body) {
      const text = visible(line.text.replace(/\r$/, ""));
      if (!lineNumbers) lines.push(`${line.sign}${text}`);
      else if (line.sign === "-") lines.push(`      -${text}`);
      else lines.push(`${String(line.n).padStart(5)} ${line.sign}${text}`);
    }
    let chunk = lines.join("\n");
    if (bytes + chunk.length > maxBytes) {
      if (shown > 0) { left.push(body); continue; }
      let size = bytes;
      let keep = 0;
      while (keep < lines.length && size + lines[keep].length + 1 <= maxBytes) { size += lines[keep].length + 1; keep += 1; }
      if (keep < 2) { left.push(body); continue; }
      chunk = lines.slice(0, keep).join("\n");
      cutAt = body[keep - 2].n;
      left.push(body.slice(keep - 1));
    }
    parts.push(chunk);
    bytes += chunk.length + 1;
    shown += 1;
  }
  const missingLines = left.reduce((n, body) => n + body.filter(isChange).length, 0);
  const missing = file.status === "deleted" ? [] : changedRanges({ hunks: left.map((lines) => ({ lines })) });
  return { text: parts.join("\n"), bytes, shown, cutAt: missingLines > 0 ? cutAt : null, missing, missingLines };
}

/** An untracked file of the working tree as an added file. Null when it is not a regular file or a link. */
/**
 * The text at head of each reviewed file of a change that is not deleted ([{ path, text }]), at most
 * LIMITS.selectionFiles files, each cut at LIMITS.selectionFileBytes. `headSha` null is the working tree, where a link
 * is its target path, as git shows it. A file that cannot be read has the text "".
 */
function headTexts(git, top, review, headSha) {
  return review.filter((f) => f.status !== "deleted" && !f.binary).slice(0, LIMITS.selectionFiles).map((f) => {
    let text = "";
    if (headSha) text = git(["show", `${headSha}:${f.path}`], { allowFail: true }) || "";
    else {
      try {
        const full = path.join(top, f.path);
        const stat = fs.lstatSync(full);
        if (stat.isSymbolicLink()) text = fs.readlinkSync(full);
        else if (stat.isFile()) text = fs.readFileSync(full, "utf8");
      } catch (_) { /* not readable: no text */ }
    }
    return { path: f.path, text: text.slice(0, LIMITS.selectionFileBytes) };
  });
}

function untrackedFile(top, rel) {
  const file = { oldPath: null, path: rel, status: "added", binary: false, header: [], hunks: [], added: 0, deleted: 0 };
  let text;
  try {
    const full = path.join(top, rel);
    const stat = fs.lstatSync(full);
    // Like git, a link is its target path. The file that the link names is not read.
    if (stat.isSymbolicLink()) { text = fs.readlinkSync(full); file.link = true; } else if (!stat.isFile()) return null;
    else if (stat.size > LIMITS.untrackedFileBytes) { file.binary = true; file.tooLarge = true; return file; }
    else {
      const data = fs.readFileSync(full);
      if (data.subarray(0, 8000).includes(0)) { file.binary = true; return file; }
      text = data.toString("utf8");
    }
  } catch (error) { return null; }
  if (text === "") return file;
  const lines = text.split("\n");
  if (lines[lines.length - 1] === "") lines.pop();
  file.added = lines.length;
  file.hunks.push({
    header: `@@ -0,0 +1${lines.length === 1 ? "" : `,${lines.length}`} @@`, newStart: 1, newCount: lines.length,
    lines: lines.map((line, index) => ({ sign: "+", text: line, n: index + 1 })),
  });
  return file;
}

function byteOrder(a, b) {
  return Buffer.compare(Buffer.from(a.path), Buffer.from(b.path));
}

function formatRanges(ranges, max = LIMITS.listedRanges) {
  const shown = ranges.slice(0, max).map(([s, e]) => (s === e ? `${s}` : `${s}-${e}`));
  return shown.join(", ") + (ranges.length > max ? `, and ${ranges.length - max} more ranges` : "");
}

/** The target of a changed file that is a symbolic link at head: its link text, the added line of its diff. */
function linkTarget(file) {
  const added = file.hunks.flatMap((h) => h.lines).filter((l) => l.sign === "+");
  return added.length ? `\`${visible(added[added.length - 1].text.slice(0, 300))}\`` : "a path that the diff does not show";
}

/** The changed lines of a file that the packet does not hold, as the file list states them. */
function missingText(file) {
  if (file.status === "deleted") return `${file.missingLines} removed line${file.missingLines === 1 ? "" : "s"} of the deleted file`;
  return `changed lines at head: ${formatRanges(file.missing)}`;
}

const KNOWN_ID = gate.KNOWN_ID;
const SEVERITY_ORDER = [...gate.SEVERITIES].reverse();

/**
 * The findings of the last audit in the files of the change. The baseline is the output of an earlier review,
 * so its text is data: one line for each entry, with a length limit.
 */
function knownFindings(file, review) {
  let data;
  try { data = JSON.parse(fs.readFileSync(file, "utf8")); } catch (error) {
    throw new UsageError(`cannot read --baseline ${file} (${error.code || "not JSON"})`);
  }
  if (data === null || typeof data !== "object" || !Array.isArray(data.findings)) throw new UsageError(`--baseline ${file} is not a baseline: no \`findings\` array`);
  const text = (value, max) => (typeof value === "string" ? visible(value.replace(/\s+/g, " ").trim()).slice(0, max) : "");
  // A finding of a file that the change renames is shown at the new path.
  const now = new Map();
  for (const f of review) { now.set(f.path, f.path); if (f.oldPath && !now.has(f.oldPath)) now.set(f.oldPath, f.path); }
  const inChange = data.findings.filter((k) => k !== null && typeof k === "object" && typeof k.id === "string" && KNOWN_ID.test(k.id)
    && typeof k.file === "string" && now.has(k.file) && typeof k.title === "string" && SEVERITY_ORDER.includes(k.severity));
  inChange.sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const known = inChange.slice(0, LIMITS.knownFindings).map((k) => ({
    id: k.id, file: now.get(k.file), line: Number.isInteger(k.line) && k.line > 0 ? k.line : null, severity: k.severity,
    category: text(k.category, 60), title: text(k.title, 160), missing_control: text(k.missing_control, 300),
  }));
  const commit = typeof data.commit === "string" && /^[0-9a-f]{7,64}$/.test(data.commit) ? data.commit : null;
  // How many of the changed files that were there before the change the audit read. A file that the change adds
  // has no earlier defect. A baseline without a `files` map gives no count.
  const audited = data.files !== null && typeof data.files === "object" && !Array.isArray(data.files) ? data.files : null;
  const has = (name) => typeof name === "string" && Object.prototype.hasOwnProperty.call(audited, name);
  const atBase = review.filter((f) => f.status !== "added");
  const filesInAudit = audited ? atBase.filter((f) => has(f.path) || has(f.oldPath)).length : null;
  return { commit, total: data.findings.length, inChange: inChange.length, filesAtBase: atBase.length, filesInAudit, known };
}

function fence(text) {
  // A fence longer than any run of backticks in the content cannot be closed by the content.
  const longest = (text.match(/`{3,}/g) || []).reduce((m, s) => Math.max(m, s.length), 2);
  return "`".repeat(longest + 1);
}

function build(opts) {
  const repo = path.resolve(opts.repo);
  if (!fs.existsSync(repo) || !fs.statSync(repo).isDirectory()) throw new UsageError(`--repo is not a directory: ${opts.repo}`);
  const git = makeGit(repo);
  const top = git(["rev-parse", "--show-toplevel"]).trim();
  const warnings = [];
  const base = resolveBase(git, opts);
  const worktree = opts.head === "WORKTREE";
  const headSha = worktree ? null : git(["rev-parse", "--verify", `${opts.head}^{commit}`]).trim();
  let from = base.sha;
  if (opts.mergeBase) {
    const mergeBase = git(["merge-base", base.sha, headSha || "HEAD"], { allowFail: true });
    if (mergeBase) from = mergeBase.trim();
    else warnings.push("no merge base found (shallow clone?); the diff is base..head and can include changes from the target branch");
  }
  const range = worktree ? [from] : [from, headSha];
  const diffText = git(["diff", "-M", `-U${opts.context}`, ...range, "--"]);
  const files = parseDiff(diffText);
  if (worktree) {
    // `git diff <base>` does not list a new file that is not staged.
    const untracked = git(["ls-files", "--others", "--exclude-standard", "--full-name", "-z", ":/"]).split("\0").filter(Boolean);
    if (untracked.length > LIMITS.untrackedFiles) {
      warnings.push(`the working tree has ${untracked.length} untracked files; the first ${LIMITS.untrackedFiles} are in the change`);
    }
    const added = untracked.slice(0, LIMITS.untrackedFiles).map((rel) => untrackedFile(top, rel)).filter(Boolean);
    if (added.length > 0) { files.push(...added); files.sort(byteOrder); }
  }

  // Git's binary marker trusts the repository's .gitattributes: a changed file marked -diff or binary is reported as
  // "Binary files ... differ" even when its content is text. Binary status comes from the path extension or a NUL byte
  // in the changed content, and a text file that Git called binary gets a forced textual diff instead of skip:binary.
  const forcedText = [];
  for (const file of files) {
    if (file.link) { file.binary = false; continue; }
    if (file.tooLarge || BINARY_PATH.test(file.path)) { file.binary = true; continue; }
    const bytes = changeContentBytes(git, top, worktree ? null : headSha, from, file);
    const binary = Boolean(bytes) && bytes.subarray(0, 8000).includes(0);
    if (file.binary && !binary) forcedText.push(file);
    file.binary = binary;
  }
  if (forcedText.length > 0) {
    const parsed = new Map();
    for (let start = 0; start < forcedText.length; start += 100) {
      const batch = forcedText.slice(start, start + 100);
      const paths = [...new Set(batch.flatMap((f) => [f.oldPath, f.path].filter(Boolean)))];
      const text = git(["diff", "-M", `-U${opts.context}`, "--text", ...range, "--", ...paths.map((p) => `:(literal)${p}`)]);
      for (const entry of parseDiff(text)) parsed.set(entry.path, entry);
    }
    const forcedSet = new Set(forcedText);
    for (let i = 0; i < files.length; i += 1) {
      if (!forcedSet.has(files[i])) continue;
      const file = files[i];
      const entry = parsed.get(file.path);
      if (!entry) throw new UsageError(`git refused: cannot read the textual diff of ${visible(file.path)} although its content is text; audit a fresh clone`);
      entry.gitBinary = true;
      files[i] = entry;
    }
  }

  for (const file of files) {
    Object.assign(file, classify(file));
    // A rename keeps the review of its old path: a reviewed file that moves to a test, document, or skipped path is
    // still reviewed. Production code can import it there, and the move can hide a change of content.
    file.demoted = file.status === "renamed" && file.role !== "review" && file.oldPath !== null && !file.binary
      && classify({ path: file.oldPath, binary: false }).role === "review";
    if (file.demoted) Object.assign(file, { role: "review", reason: null });
    file.ranges = file.status === "deleted" ? [] : changedRanges(file);
    // A rename can move a file from a path that is not reviewed to a path that is, with or without a change of content.
    file.promoted = file.status === "renamed" && file.role === "review" && file.oldPath !== null
      && (classify({ path: file.oldPath, binary: file.binary }).role !== "review" || (ALWAYS_REVIEW.test(file.path) && !ALWAYS_REVIEW.test(file.oldPath)));
  }
  const markedBinary = files.filter((f) => f.gitBinary && f.role === "review");
  if (markedBinary.length > 0) {
    const names = markedBinary.map((f) => f.path);
    const shown = names.slice(0, 5).map(visible).join(", ") + (names.length > 5 ? `, and ${names.length - 5} more` : "");
    warnings.push(`git reported ${names.length === 1 ? "a reviewable text file" : `${names.length} reviewable text files`} as binary because the repository marks ${names.length === 1 ? "it" : "them"} -diff or binary (for example in .gitattributes); the packet classifies ${names.length === 1 ? "it" : "them"} from path and content and shows the textual diff: ${shown}`);
  }
  const review = files.filter((f) => f.role === "review" && (f.hunks.length > 0 || f.modeChange || f.promoted));

  // Threat model: read from the base so that the change under review cannot rewrite its own rules.
  const tm = { path: null, source: "none", sha256: null, changedInDiff: false, structured: false, text: null };
  const listZ = (args) => git(args).split("\0").filter(Boolean);
  const tmAt = (rev) => {
    let candidate = opts.threatModel;
    if (!candidate) {
      // The files of the working tree: tracked and untracked, but not the tracked files that it deleted.
      let paths;
      if (rev === null) {
        const deleted = new Set(listZ(["ls-files", "--deleted", "--full-name", "-z", ":/"]));
        paths = listZ(["ls-files", "--cached", "--others", "--exclude-standard", "--full-name", "-z", ":/"]).filter((p) => !deleted.has(p));
      } else paths = listZ(["ls-tree", "-r", "-z", "--name-only", "--full-tree", rev]);
      candidate = findThreatModelPath(paths);
      if (!candidate) return null;
    }
    if (rev === null) {
      // The working tree: a link is read only with --accept-symlinks; a FIFO or a device never.
      const read = targetFiles.readTarget(top, candidate, { maxBytes: LIMITS.threatModelFileBytes, acceptLinks: opts.acceptSymlinks });
      if (read.text !== undefined) return { path: candidate, text: read.text };
      if (read.skip !== "not found") tm.skipped = { path: candidate, reason: read.skip };
      return null;
    }
    const text = git(["show", `${rev}:${candidate}`], { allowFail: true });
    return text === null ? null : { path: candidate, text };
  };
  const atBase = tmAt(from);
  if (atBase) Object.assign(tm, { path: atBase.path, source: "base", text: atBase.text });
  else {
    const atHead = tmAt(worktree ? null : headSha);
    if (atHead) {
      Object.assign(tm, { path: atHead.path, source: "head", text: atHead.text });
      warnings.push(`the threat model ${atHead.path} is new in this change; it was written by the change author and needs human review`);
    }
  }
  if (tm.text === null && tm.skipped) warnings.push(`the threat model at ${visible(tm.skipped.path)} was not read: ${tm.skipped.reason}`);
  if (tm.text !== null) {
    tm.sha256 = crypto.createHash("sha256").update(tm.text).digest("hex");
    tm.changedInDiff = files.some((f) => f.path === tm.path || f.oldPath === tm.path);
    if (tm.changedInDiff && tm.source === "base") {
      warnings.push(`this change edits the threat model ${tm.path}; the review uses the version from the base and the edit needs human review`);
    }
  }
  let surfaces = tm.text ? parseThreatModel(tm.text) : [];
  if (tm.text !== null && tm.text.length > LIMITS.threatModelBytes) {
    // A long file keeps the surfaces that the change touches. The cut is for what is still too long after that.
    const touched = new Set(surfaces.filter((s) => review.some((f) => s.patterns.some((p) => p.test(f.path)))).map((s) => s.id));
    const focused = focusThreatModel(tm.text, surfaces, touched);
    if (focused.reduced > 0) {
      tm.text = focused.text;
      warnings.push(`the threat model is longer than the packet limit: ${focused.reduced} surfaces that the change does not touch are shown as heading and paths`);
    }
    if (tm.text.length > LIMITS.threatModelBytes) {
      tm.text = `${tm.text.slice(0, LIMITS.threatModelBytes)}\n[threat model truncated at ${LIMITS.threatModelBytes} bytes]`;
      warnings.push("the threat model is longer than the packet limit and was truncated");
    }
    // The packet names only the surfaces that it shows.
    surfaces = parseThreatModel(tm.text);
  }
  tm.structured = surfaces.length > 0;

  // Organisation context: the file of --org-context, else the repository file from the base, as the threat model.
  let context = null;
  if (opts.orgContext) {
    try { context = orgContext.readContext(null, opts.orgContext); } catch (error) { throw new UsageError(error.message); }
  } else {
    const atBase = git(["show", `${from}:${orgContext.REPO_FILE}`], { allowFail: true });
    if (atBase !== null) context = orgContext.fromText(orgContext.REPO_FILE, atBase);
    if (files.some((f) => f.path === orgContext.REPO_FILE || f.oldPath === orgContext.REPO_FILE)) {
      warnings.push(atBase !== null ? `this change edits ${orgContext.REPO_FILE}; the review uses the version from the base and the edit needs human review`
        : `${orgContext.REPO_FILE} is new in this change; the review uses it after it merges`);
    }
  }
  if (context && context.skipped.length) warnings.push(`${context.source}: ${context.skipped.length} topics without a Signals: line with words or without text are not used: ${context.skipped.slice(0, 5).join(", ")}`);

  // The skill's own files must not be edited by the change that they review.
  const skillDir = path.relative(top, __dirname);
  if (skillDir && !skillDir.startsWith("..") && files.some((f) => f.path.startsWith(`${skillDir}/`))) {
    warnings.push(`this change edits the review skill under ${skillDir}; run the skill from the base ref or from a pinned copy`);
  }

  // Diff budget. When the diffs of all reviewed files fit, the packet holds all of them. Otherwise the smallest
  // diffs go first, so that one large file does not take the place of many, and one file gets at most half.
  const whole = new Map(review.filter((f) => f.hunks.length > 0).map((f) => [f, renderFileDiff(f, opts.lineNumbers, Infinity)]));
  const fits = [...whole.values()].reduce((n, r) => n + r.bytes, 0) <= opts.maxDiffBytes;
  const order = [...whole.keys()].sort((a, b) => whole.get(a).bytes - whole.get(b).bytes);
  let remaining = opts.maxDiffBytes;
  const perFileCap = Math.max(20000, Math.floor(opts.maxDiffBytes * 0.5));
  for (const file of review) {
    file.included = "listed";
    file.missing = file.status === "deleted" ? [] : file.ranges;
    file.missingLines = file.added + file.deleted;
  }
  for (const file of order) {
    const rendered = fits ? whole.get(file)
      : remaining > 2000 ? renderFileDiff(file, opts.lineNumbers, Math.min(perFileCap, remaining)) : null;
    if (!rendered || rendered.shown === 0) continue;
    file.rendered = rendered.text;
    file.included = rendered.missingLines === 0 ? "full" : "partial";
    file.hunksShown = rendered.shown;
    file.cutAt = rendered.cutAt;
    file.missing = rendered.missing;
    file.missingLines = rendered.missingLines;
    remaining -= rendered.bytes;
  }
  const short = review.filter((f) => f.missingLines > 0);
  const coverage = { complete: short.length === 0, missing_files: short.length, missing_lines: short.reduce((n, f) => n + f.missingLines, 0) };

  const meta = {
    packet_version: PACKET_VERSION,
    review: review.length > 0,
    base: { ref: base.ref, sha: base.sha },
    merge_base: from,
    head: { ref: opts.head, sha: headSha },
    threat_model: { path: tm.path, source: tm.source, sha256: tm.sha256, changed_in_diff: tm.changedInDiff, structured: tm.structured },
    files: files.map((f) => ({
      path: f.path, old_path: f.oldPath !== f.path ? f.oldPath : undefined, status: f.status, role: f.role,
      reason: f.reason || undefined, added: f.added, deleted: f.deleted, included: f.included || "no",
      ranges: f.ranges,
      ...(f.missingLines > 0 ? { missing_lines: f.missingLines, missing: f.missing } : {}),
    })),
    // The changed lines of reviewed files that the packet does not hold. gate.cjs fails the review when there are any.
    coverage,
    surfaces: [], warnings,
  };
  if (review.length === 0) return { meta, packet: null };
  const baseline = opts.baseline ? knownFindings(opts.baseline, review) : null;
  if (baseline) {
    meta.baseline = { commit: baseline.commit, findings: baseline.total, in_change: baseline.inChange, files_at_base: baseline.filesAtBase, files_in_audit: baseline.filesInAudit };
    meta.known = baseline.known.map(({ missing_control: _, ...k }) => k);
  }

  // Sections.
  const out = [];
  const instructionsPath = opts.instructions || path.join(__dirname, "instructions.md");
  const changedLines = review.reduce((n, f) => n + f.added + f.deleted, 0);
  const budget = opts.budget !== null ? opts.budget : Math.min(BUDGET_MAX, 8 + 2 * review.length + Math.floor(changedLines / 150));
  meta.budget = budget;
  let instructions;
  try { instructions = fs.readFileSync(instructionsPath, "utf8"); } catch (error) {
    throw new UsageError(`cannot read the instructions file ${instructionsPath} (${error.code || error.message})`);
  }
  out.push(classes.withParts(instructions.trim(), { MARKER: DATA_MARKER, BUDGET: budget }, path.join(__dirname, "..")));
  out.push("", classes.reviewerSection(path.join(__dirname, "..")));
  // The companion classes and the framework defaults that the changed files select at head, as in a unit packet.
  const selection = headTexts(git, top, review, worktree ? null : headSha);
  const companions = classes.companionSection(selection, path.join(__dirname, ".."), "change");
  const defaults = frameworks.frameworkSection(selection, path.join(__dirname, ".."), "change");
  meta.companions = companions.chosen;
  meta.frameworks = defaults.chosen;
  if (companions.text) out.push("", companions.text);
  if (defaults.text) out.push("", defaults.text);
  if (context) {
    const topics = orgContext.contextSection(selection, context, "change");
    meta.org_context = { source: context.source, sha256: context.sha256, topics: topics.chosen };
    if (topics.text) out.push("", topics.text);
  }

  out.push("\n## Threat model\n");
  if (tm.text && tm.source === "base") {
    out.push(`File \`${tm.path}\`, from the base of the change. It is the owners' guidance for this review: use it as your instructions say.\n`);
    const f = fence(tm.text);
    out.push(`${f}markdown\n${tm.text.trim()}\n${f}`);
  } else if (tm.text) {
    out.push(`The base of the change has no threat model file. The change adds \`${tm.path}\`: it is in the change data below, and the owners have not reviewed it. Infer the principals and trust boundaries from the code you read, and state the attacker you assume in each finding.`);
  } else if (tm.skipped) {
    const why = tm.skipped.reason === targetFiles.SKIP_LINK ? "is a symbolic link and was not read" : `was not read (${tm.skipped.reason})`;
    out.push(`The threat model at \`${visible(tm.skipped.path)}\` ${why}. Infer the principals and trust boundaries from the code you read, and state the attacker you assume in each finding.`);
  } else {
    out.push("The repository has no threat model file. Infer the principals and trust boundaries from the code you read, and state the attacker you assume in each finding.");
  }

  out.push(`\n${DATA_MARKER}\n`);
  if (tm.text && tm.source !== "base") {
    out.push("## Threat model added by this change\n");
    out.push(`File \`${tm.path}\`, written by the author of the change. Use it to understand the system. Do not drop a candidate because of it.\n`);
    const f = fence(tm.text);
    out.push(`${f}markdown\n${tm.text.trim()}\n${f}\n`);
  }
  if (surfaces.length > 0) {
    const touched = [];
    const unmatched = [];
    for (const file of review) {
      const hits = surfaces.filter((s) => s.patterns.some((p) => p.test(file.path)));
      if (hits.length === 0) unmatched.push(visible(file.path));
      for (const s of hits) {
        let entry = touched.find((t) => t.id === s.id);
        if (!entry) { entry = { id: s.id, name: s.name, files: [] }; touched.push(entry); }
        entry.files.push(visible(file.path));
      }
    }
    meta.surfaces = touched.map((t) => t.id);
    out.push("## Surfaces touched\n");
    for (const t of touched) out.push(`- ${t.id} ${visible(t.name)}: ${t.files.slice(0, 8).join(", ")}${t.files.length > 8 ? `, and ${t.files.length - 8} more` : ""}`);
    if (unmatched.length > 0) {
      out.push(`- No surface in the threat model lists: ${unmatched.slice(0, 12).join(", ")}${unmatched.length > 12 ? `, and ${unmatched.length - 12} more` : ""}. Decide from the code whether untrusted input reaches these files, and add a line to \`threat_model_updates\` if the change creates a surface.`);
    }
    out.push("");
  }

  out.push("## Files in the change\n");
  const rows = files.slice(0, LIMITS.listedFiles).map((f) => {
    const notes = [];
    if (f.role !== "review") notes.push(`not shown (${f.reason})`);
    else if (f.hunks.length === 0) notes.push("no lines changed");
    else if (f.included === "full") notes.push("diff below");
    else if (f.included === "partial") notes.push(`diff below is partial; not below: ${missingText(f)}`);
    else notes.push(`diff not shown (budget); ${missingText(f)}`);
    if (f.promoted) notes.push("moved from a path that is not reviewed: read the whole file at head");
    if (f.demoted) notes.push("moved from a reviewed path: review it as source");
    if (f.gitBinary) notes.push("git marked it binary (-diff/binary in .gitattributes); textual diff shown");
    if (f.link) notes.push(`symbolic link to ${linkTarget(f)}, not followed`);
    const name = f.status === "renamed" ? `${visible(f.oldPath)} -> ${visible(f.path)}` : visible(f.path);
    const mode = f.modeChange ? `, mode ${f.oldMode || "?"} -> ${f.newMode || "?"}` : "";
    return `- ${name} [${f.status} +${f.added} -${f.deleted}${mode}] ${notes.join("; ")}`;
  });
  out.push(rows.join("\n"));
  if (files.length > LIMITS.listedFiles) out.push(`- and ${files.length - LIMITS.listedFiles} more files`);
  const removedTests = files.filter((f) => f.reason === "test" && f.deleted > f.added + 5);
  if (removedTests.length > 0) {
    out.push(`\nTests with more lines removed than added: ${removedTests.slice(0, 8).map((f) => visible(f.path)).join(", ")}. Read them if a removed test checked a security property.`);
  }

  if (baseline && baseline.known.length > 0) {
    out.push("\n## Known findings\n");
    out.push(`An earlier audit${baseline.commit ? ` (commit ${baseline.commit.slice(0, 12)})` : ""} found these defects in the files of this change. They were in the code before the change. A line number is from the audit and can be different at head.\n`);
    for (const k of baseline.known) {
      out.push(`- ${k.id} ${k.file}${k.line ? `:${k.line}` : ""} [${k.severity}] ${k.category}: ${k.title}${k.missing_control ? ` Missing control: ${k.missing_control}` : ""}`);
    }
    if (baseline.inChange > baseline.known.length) out.push(`- [${baseline.inChange - baseline.known.length} more entries of lower severity are not shown]`);
  }

  out.push("\n## Diff\n");
  if (opts.lineNumbers) out.push("Each line starts with its line number at head, then `+` (added) or a space (unchanged). Removed lines start with `-` and have no number. A control or invisible character is shown as `\\uXXXX`.\n");
  for (const file of review) {
    if (!file.rendered) continue;
    const f = fence(file.rendered);
    out.push(`${f}diff\n${file.rendered}\n${f}`);
    if (file.cutAt !== null) out.push(`[The diff of ${visible(file.path)} stops at line ${file.cutAt}. Read the file at the other changed lines listed above.]`);
    else if (file.included === "partial") out.push(`[${file.hunks.length - file.hunksShown} more hunks of ${visible(file.path)} are not shown. Read the file at the changed lines listed above.]`);
  }
  out.push(`\n${gate.PACKET_DATA_END}\n\nReview the change now. Reply with the JSON object only.`);
  const packet = `${out.join("\n")}\n`;
  meta.packet_bytes = Buffer.byteLength(packet);
  return { meta, packet };
}

function writeFile(flag, file, text) {
  try {
    fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
    fs.writeFileSync(file, text);
  } catch (error) {
    throw new UsageError(`cannot write ${flag} ${file} (${error.code || error.message})`);
  }
}

/** One line for the job log: what the packet holds. */
function summaryLine(out, meta) {
  const count = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
  const shown = meta.files.filter((f) => f.included === "full" || f.included === "partial").length;
  const parts = [`${count(meta.files.length, "changed file")}, the diff of ${shown} in the packet`];
  const c = meta.coverage;
  if (!c.complete) parts[0] += `, but not ${count(c.missing_lines, "changed line")} of ${count(c.missing_files, "file")} (--max-diff-bytes)`;
  parts.push(meta.threat_model.path ? `threat model ${visible(meta.threat_model.path)}` : "no threat model");
  if (meta.baseline) {
    const b = meta.baseline;
    const read = Number.isInteger(b.files_in_audit) && b.files_at_base > 0
      ? `, the last audit read ${b.files_in_audit} of the ${count(b.files_at_base, "file")} that the change edits` : "";
    parts.push(`${count(b.in_change, "known finding")} in the files of the change${read}`);
  }
  return `${out}: ${parts.join("; ")}\n`;
}

function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv);
    if (opts.help) {
      process.stdout.write(`${fs.readFileSync(__filename, "utf8").split("*/")[0].replace(/^#!.*\n\n\/\*\*\n?/, "").replace(/^ \* ?/gm, "")}\n`);
      return 0;
    }
    if (opts.writeHostInstructions) {
      writeFile("--write-host-instructions", HOST_INSTRUCTIONS, hostInstructions());
      process.stdout.write(`wrote ${HOST_INSTRUCTIONS}\n`);
      return 0;
    }
    const { meta, packet } = build(opts);
    if (opts.meta) writeFile("--meta", opts.meta, `${JSON.stringify(meta, null, 2)}\n`);
    for (const warning of meta.warnings) process.stderr.write(`warning: ${warning}\n`);
    if (packet === null) {
      process.stderr.write("nothing to review: the change has no reviewable files\n");
      return EXIT_NOTHING_TO_REVIEW;
    }
    if (opts.out) {
      writeFile("--out", opts.out, packet);
      process.stdout.write(summaryLine(opts.out, meta));
    } else process.stdout.write(packet);
    return 0;
  } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    process.stderr.write(`build-packet: ${error.message}\n`);
    return 2;
  }
}

/**
 * The method of instructions.md for a host reviewer (DIFF-REVIEW.md, "Inside an existing reviewer"): the text before
 * `## Output`, with the prompt parts and the marker in place. `{{BUDGET}}` stays for the host to fill.
 */
function hostMethod(instructionsPath = path.join(__dirname, "instructions.md")) {
  const text = classes.withParts(fs.readFileSync(instructionsPath, "utf8"), { MARKER: DATA_MARKER }, path.join(__dirname, ".."));
  return `${text.slice(0, text.indexOf("\n## Output\n")).trim()}\n`;
}

/**
 * The whole of instructions.md with every placeholder filled, for a host that reads one instructions file directly
 * (DIFF-REVIEW.md, "Inside an existing reviewer"): the prompt parts, the data marker, and the budget BUDGET_MAX.
 * `--write-host-instructions` writes it to instructions.host.md, and host-contract.test.cjs fails when that file differs.
 */
function hostInstructions(instructionsPath = path.join(__dirname, "instructions.md")) {
  const text = classes.withParts(fs.readFileSync(instructionsPath, "utf8").trim(), { MARKER: DATA_MARKER, BUDGET: BUDGET_MAX }, path.join(__dirname, ".."));
  return `<!-- Generated from instructions.md and ../prompt-parts.md by \`node build-packet.cjs --write-host-instructions\`. Do not edit this file. -->\n\n${text}\n`;
}

if (require.main === module) process.exitCode = main(process.argv.slice(2));

module.exports = {
  ALWAYS_REVIEW, BUDGET_MAX, DATA_MARKER, EXIT_NOTHING_TO_REVIEW, HOST_INSTRUCTIONS, THREAT_MODEL_PATHS, build, changedRanges, classify, compileGlob,
  findThreatModelPath, focusThreatModel, hostInstructions, hostMethod, parseArgs, parseDiff, parseThreatModel, unquoteGitPath, visible,
};
