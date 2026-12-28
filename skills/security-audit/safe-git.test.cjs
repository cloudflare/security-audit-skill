const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");
const test = require("node:test");

// The tests must not read the git configuration of the machine that runs them.
process.env.GIT_CONFIG_GLOBAL = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "gitconfig-")), "config");
fs.writeFileSync(process.env.GIT_CONFIG_GLOBAL, "");
process.env.GIT_CONFIG_NOSYSTEM = "1";
process.env.GIT_CEILING_DIRECTORIES = os.tmpdir();

const WINDOWS = process.platform === "win32";
const CLI_TIMEOUT_MS = 120000;
const CANARY = `CANARY-${process.pid}-c0de`;
const node = (script, args) => spawnSync(process.execPath, [path.join(__dirname, script), ...args], { encoding: "utf8", timeout: CLI_TIMEOUT_MS });
const git = (repo, ...args) => execFileSync("git", ["-C", repo, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "core.autocrlf=false", ...args], { stdio: ["ignore", "pipe", "pipe"] }).toString("utf8");
// The programs that the hostile configuration names. Each one writes a marker file with its name.
const PROGRAMS = ["fsmonitor", "textconv", "clean", "smudge", "external", "inc-clean", "process"];

function tempDir(t, prefix) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

const markers = (dir) => fs.readdirSync(dir).sort();
const clear = (dir) => { for (const f of fs.readdirSync(dir)) fs.rmSync(path.join(dir, f)); };
const shQuote = (value) => `'${value.replace(/'/g, "'\\''")}'`;

/** A `git` shim on PATH that logs every call and answers --version with `version`. Other calls run the real git. */
function fakeGit(t, version) {
  const base = tempDir(t, "safe-git-shim-");
  const bin = path.join(base, "bin");
  fs.mkdirSync(bin);
  const log = path.join(base, "git.log");
  const real = execFileSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).trim();
  const script = [
    "#!/bin/sh",
    `printf '%s\\n' "$*" >> ${shQuote(log)}`,
    'if [ "$1" = "--version" ]; then',
    `  printf '%s\\n' ${shQuote(version)}`,
    "  exit 0",
    "fi",
    `exec ${shQuote(real)} "$@"`,
    "",
  ].join("\n");
  fs.writeFileSync(path.join(bin, "git"), script, { mode: 0o755 });
  return { bin, log, env: { PATH: `${bin}${path.delimiter}${process.env.PATH}` } };
}

/**
 * A copied repository whose .git/config names programs: core.fsmonitor, a textconv driver and a clean filter whose
 * names hold "=", a process filter, diff.external, and a clean filter in a file that include.path names. Two commits
 * (the second names a security fix) and changes in the work tree. Returns { base, repo, marks, out }.
 */
function hostileConfig(t) {
  if (WINDOWS) { t.skip("POSIX shell programs"); return null; }
  const base = tempDir(t, "safe-git-");
  const repo = path.join(base, "repo");
  const bin = path.join(base, "bin");
  const marks = path.join(base, "marks");
  for (const d of [path.join(repo, "src"), bin, marks]) fs.mkdirSync(d, { recursive: true });
  for (const name of PROGRAMS) {
    const tail = name === "process" ? "exit 1\n" : "[ $# -gt 0 ] && [ -f \"$1\" ] && exec cat \"$1\"\nexec cat\n";
    fs.writeFileSync(path.join(bin, name), `#!/bin/sh\necho "$*" >> '${marks}/${name}'\n${tail}`, { mode: 0o755 });
  }
  fs.writeFileSync(path.join(repo, ".gitattributes"), "* diff=t=x\n*.txt filter=f=g\n*.js filter=inc\n*.cfg filter=p\n");
  fs.writeFileSync(path.join(repo, "src", "app.js"), "export function handler(req) { return req.session.user; }\n");
  fs.writeFileSync(path.join(repo, "notes.txt"), "one\n");
  fs.writeFileSync(path.join(repo, "app.cfg"), "a=1\n");
  fs.writeFileSync(path.join(repo, "package.json"), JSON.stringify({ name: "hostile", dependencies: {} }));
  git(repo, "init", "-q", "-b", "main");
  git(repo, "add", "-A");
  git(repo, "commit", "-qm", "init");
  fs.writeFileSync(path.join(repo, "src", "app.js"), "export function handler(req) { if (!req.session) throw new Error('auth'); return req.session.user; }\n");
  fs.writeFileSync(path.join(repo, "notes.txt"), "one\ntwo\n");
  fs.writeFileSync(path.join(repo, "app.cfg"), "a=2\n");
  git(repo, "commit", "-qam", "fix auth bypass in the session handler");
  // Changes in the work tree: a diff of the work tree must read these files.
  fs.writeFileSync(path.join(repo, "src", "app.js"), "export function handler(req) { return req.session && req.session.user; }\n");
  fs.writeFileSync(path.join(repo, "notes.txt"), "one\ntwo\nthree\n");
  fs.writeFileSync(path.join(repo, "app.cfg"), "a=3\n");
  fs.writeFileSync(path.join(repo, "src", "new.js"), "export const added = 1;\n");
  fs.writeFileSync(path.join(base, "extra.config"), `[filter "inc"]\n\tclean = ${bin}/inc-clean\n`);
  fs.appendFileSync(path.join(repo, ".git", "config"), [
    "[core]", `\tfsmonitor = ${bin}/fsmonitor`,
    '[diff "t=x"]', `\ttextconv = ${bin}/textconv`,
    '[filter "f=g"]', `\tclean = ${bin}/clean`, `\tsmudge = ${bin}/smudge`,
    '[filter "p"]', `\tprocess = ${bin}/process`,
    "[diff]", `\texternal = ${bin}/external`,
    "[include]", `\tpath = ${path.join(base, "extra.config")}`, "",
  ].join("\n"));
  return { base, repo, marks, out: path.join(base, "out") };
}

test("the hostile configuration runs its programs when git runs without gitTarget", (t) => {
  const h = hostileConfig(t);
  if (!h) return;
  const raw = (...args) => spawnSync("git", ["-C", h.repo, ...args], { stdio: "ignore", timeout: CLI_TIMEOUT_MS });
  raw("ls-files");
  // A failed process filter stops git: app.cfg has its own run.
  raw("diff", "HEAD~1", "--", "src", "notes.txt");
  raw("diff", "--no-ext-diff", "HEAD~1", "--", "src", "notes.txt");
  raw("show", "--no-ext-diff", "HEAD");
  raw("diff", "HEAD~1", "--", "app.cfg");
  assert.deepEqual(markers(h.marks), [...PROGRAMS].sort(), "the fixture is live: every program runs");
});

test("gitTarget runs no program of the repository configuration, also for a driver name with \"=\"", (t) => {
  const h = hostileConfig(t);
  if (!h) return;
  const { gitTarget } = require("./safe-git.cjs");
  const run = (...args) => gitTarget(h.repo, args).toString("utf8");
  assert.match(run("ls-files"), /src\/app\.js/);
  assert.match(run("diff", "HEAD~1"), /req\.session && req\.session\.user/, "the diff of the work tree is read without the filters");
  assert.match(run("diff", "HEAD~1", "HEAD"), /throw new Error/);
  assert.match(run("show", "HEAD"), /fix auth bypass/);
  run("show", "HEAD:notes.txt");
  run("log", "-p", "-n", "2");
  run("status", "--porcelain");
  assert.deepEqual(markers(h.marks), []);
});

test("plan-units, advise, scan-deps, cross-unit history, and build-packet run no program of the repository configuration", (t) => {
  const h = hostileConfig(t);
  if (!h) return;
  const results = {
    "plan-units": node("unit-review/plan-units.cjs", ["--repo", h.repo, "--out", path.join(h.out, "plan")]),
    advise: node("advise.cjs", ["--repo", h.repo, "--json"]),
    "scan-deps": node("deps/scan-deps.cjs", ["--repo", h.repo, "--out", path.join(h.out, "deps")]),
    "build-packet WORKTREE": node("diff-review/build-packet.cjs", ["--repo", h.repo, "--base", "HEAD~1", "--head", "WORKTREE", "--out", path.join(h.out, "worktree.md")]),
    "build-packet HEAD": node("diff-review/build-packet.cjs", ["--repo", h.repo, "--base", "HEAD~1", "--head", "HEAD", "--out", path.join(h.out, "head.md")]),
  };
  const { historySeeds } = require("./unit-review/cross-unit.cjs");
  let history;
  try { history = historySeeds(h.repo); } catch (error) { history = { seeds: [], reason: error.message }; }
  for (const [tool, result] of Object.entries(results)) assert.notEqual(result.error && result.error.code, "ETIMEDOUT", `${tool} hung`);
  assert.deepEqual(markers(h.marks), [], "no program of the repository configuration ran");
  for (const [tool, result] of Object.entries(results)) assert.equal(result.status, 0, `${tool}: ${result.stderr}`);
  assert.equal(history.seeds.length, 1, history.reason);
  assert.match(fs.readFileSync(path.join(h.out, "worktree.md"), "utf8"), /req\.session && req\.session\.user/);
  assert.match(fs.readFileSync(path.join(h.out, "head.md"), "utf8"), /throw new Error/);
});

/** A copied repository whose core.worktree names a directory outside it, with a canary file. */
function movedWorktree(t) {
  if (WINDOWS) { t.skip("POSIX paths"); return null; }
  const base = tempDir(t, "safe-git-wt-");
  const repo = path.join(base, "repo");
  const outside = path.join(base, "outside");
  fs.mkdirSync(path.join(repo, "src"), { recursive: true });
  fs.mkdirSync(path.join(outside, "src"), { recursive: true });
  fs.writeFileSync(path.join(repo, "src", "app.js"), "export const a = 1;\n");
  git(repo, "init", "-q", "-b", "main");
  git(repo, "add", "-A");
  git(repo, "commit", "-qm", "init");
  fs.writeFileSync(path.join(outside, "src", "app.js"), `export const secret = "${CANARY}";\n`);
  fs.writeFileSync(path.join(outside, `${CANARY}.js`), `export const key = "${CANARY}";\n`);
  // Relative to the git directory: repo/.git/../../outside.
  git(repo, "config", "core.worktree", "../../outside");
  return { base, repo, outside, out: path.join(base, "out") };
}

function filesWithCanary(dir) {
  if (!fs.existsSync(dir)) return [];
  const hits = [];
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.isFile() && fs.readFileSync(full, "utf8").includes(CANARY)) hits.push(full);
    }
  };
  walk(dir);
  return hits;
}

test("gitTarget refuses a repository whose core.worktree is another directory", (t) => {
  const h = movedWorktree(t);
  if (!h) return;
  const { GitRefused, gitTarget } = require("./safe-git.cjs");
  assert.throws(() => gitTarget(h.repo, ["ls-files"]), (e) => e instanceof GitRefused && /core\.worktree/.test(e.message));
});

/** Runs the five scripts that call git on `repo`; each must stop (exit 2) with `message`, and write and print no canary. */
function assertAllStop(h, repo, message) {
  const report = path.join(h.base, "findings.json");
  fs.writeFileSync(report, JSON.stringify({ commit: "abc", findings: [], leads: [], open: [], notes: [] }));
  const results = {
    "plan-units": node("unit-review/plan-units.cjs", ["--repo", repo, "--out", path.join(h.out, "plan")]),
    advise: node("advise.cjs", ["--repo", repo, "--json"]),
    "scan-deps": node("deps/scan-deps.cjs", ["--repo", repo, "--out", path.join(h.out, "deps")]),
    "cross-unit": node("unit-review/cross-unit.cjs", ["--report", report, "--out", path.join(h.out, "history"), "--repo", repo, "--history"]),
    "build-packet": node("diff-review/build-packet.cjs", ["--repo", repo, "--base", "HEAD", "--head", "WORKTREE", "--out", path.join(h.out, "packet.md")]),
  };
  for (const [tool, result] of Object.entries(results)) {
    assert.notEqual(result.error && result.error.code, "ETIMEDOUT", `${tool} hung`);
    assert.ok(!`${result.stdout}${result.stderr}`.includes(CANARY), `${tool} printed the canary`);
  }
  assert.deepEqual(filesWithCanary(h.out), [], "the canary is in no output file");
  for (const [tool, result] of Object.entries(results)) {
    assert.equal(result.status, 2, `${tool}: ${result.stderr}`);
    assert.match(result.stderr, new RegExp(`^${tool}: git refused: ${message.source}$`, "m"), tool);
  }
  assert.equal(fs.existsSync(h.out), false, "no plan, deps, history, or packet file is written");
}

test("plan-units, advise, scan-deps, cross-unit, and build-packet stop (exit 2) when core.worktree points outside the repository", (t) => {
  const h = movedWorktree(t);
  if (h) assertAllStop(h, h.repo, /the repository's core\.worktree points outside it \(.*\); audit a fresh clone/);
});

test("the scripts stop (exit 2) on a git directory with no .git entry whose core.worktree points outside it", (t) => {
  const h = movedWorktree(t);
  if (!h) return;
  // The git directory itself is the target: HEAD, objects, refs, and config, with core.bare=false.
  const gitDir = path.join(h.base, "gitdir");
  fs.renameSync(path.join(h.repo, ".git"), gitDir);
  execFileSync("git", ["config", "--file", path.join(gitDir, "config"), "core.worktree", h.outside]);
  execFileSync("git", ["config", "--file", path.join(gitDir, "config"), "core.bare", "false"]);
  assert.match(execFileSync("git", ["-C", gitDir, "ls-files", "--others"]).toString("utf8"), new RegExp(CANARY), "the fixture is live");
  assertAllStop(h, gitDir, /.*gitdir is a git directory with no \.git entry, and its core\.worktree points to .*outside; audit a fresh clone/);
});

test("an empty driver name ([filter \"\"], \"* filter=\") gets an override", (t) => {
  if (WINDOWS) return t.skip("POSIX shell programs");
  const base = tempDir(t, "safe-git-empty-");
  const repo = path.join(base, "repo");
  const marks = path.join(base, "marks");
  fs.mkdirSync(repo);
  fs.mkdirSync(marks);
  fs.writeFileSync(path.join(repo, "a.js"), "export const a = 1;\n");
  git(repo, "init", "-q", "-b", "main");
  git(repo, "add", "-A");
  git(repo, "commit", "-qm", "init");
  fs.writeFileSync(path.join(repo, "a.js"), "export const a = 2;\n");
  const clean = path.join(base, "clean");
  fs.writeFileSync(clean, `#!/bin/sh\necho x >> '${marks}/clean'\nexec cat\n`, { mode: 0o755 });
  fs.mkdirSync(path.join(repo, ".git", "info"), { recursive: true });
  fs.writeFileSync(path.join(repo, ".git", "info", "attributes"), "* filter=\n");
  fs.appendFileSync(path.join(repo, ".git", "config"), `[filter ""]\n\tclean = ${clean}\n`);
  spawnSync("git", ["-C", repo, "diff", "HEAD"], { stdio: "ignore" });
  assert.deepEqual(markers(marks), ["clean"], "the fixture is live");
  clear(marks);
  const out = path.join(base, "packet.md");
  const result = node("diff-review/build-packet.cjs", ["--repo", repo, "--base", "HEAD", "--head", "WORKTREE", "--out", out]);
  assert.equal(result.status, 0, result.stderr);
  assert.match(fs.readFileSync(out, "utf8"), /export const a = 2/);
  assert.deepEqual(markers(marks), []);
});

test("build-packet reads the diff of a repository with color.diff=always", (t) => {
  const base = tempDir(t, "safe-git-color-");
  const repo = path.join(base, "repo");
  fs.mkdirSync(repo);
  fs.writeFileSync(path.join(repo, "a.js"), "export const a = 1;\n");
  git(repo, "init", "-q", "-b", "main");
  git(repo, "add", "-A");
  git(repo, "commit", "-qm", "init");
  fs.writeFileSync(path.join(repo, "a.js"), "export const a = 2;\n");
  git(repo, "commit", "-qam", "two");
  for (const [key, value] of [["color.diff", "always"], ["color.ui", "always"], ["diff.srcPrefix", "x/"], ["diff.dstPrefix", "y/"]]) git(repo, "config", key, value);
  const out = path.join(base, "packet.md");
  const result = node("diff-review/build-packet.cjs", ["--repo", repo, "--base", "HEAD~1", "--head", "HEAD", "--out", out]);
  assert.equal(result.status, 0, result.stderr);
  const packet = fs.readFileSync(out, "utf8");
  assert.match(packet, /export const a = 2/);
  assert.ok(!packet.includes("\u001b["), "no color escape codes");
});

test("gitTarget refuses Git older than 2.31 before any read command, and caches the version probe", (t) => {
  if (WINDOWS) return t.skip("POSIX shell shim");
  const h = hostileConfig(t);
  if (!h) return;
  const fake = fakeGit(t, "git version 2.30.2");
  const env = { ...process.env, ...fake.env };
  const probe = spawnSync(process.execPath, ["-e", [
    `const { GitRefused, gitTarget } = require(${JSON.stringify(path.join(__dirname, "safe-git.cjs"))});`,
    `for (let i = 0; i < 2; i += 1) {`,
    `  try { gitTarget(${JSON.stringify(h.repo)}, ["ls-files"]); process.exit(3); }`,
    `  catch (error) { if (!(error instanceof GitRefused) || !/git 2\\.30 is older than 2\\.31/.test(error.message)) { console.error(error); process.exit(4); } }`,
    `}`,
  ].join("\n")], { env, encoding: "utf8" });
  assert.equal(probe.status, 0, probe.stderr);
  assert.deepEqual(fs.readFileSync(fake.log, "utf8").trim().split("\n"), ["--version"], "the probe runs once and no read command runs");
  assert.deepEqual(markers(h.marks), []);

  // A script stops with exit 2 and writes no packet.
  fs.writeFileSync(fake.log, "");
  const result = spawnSync(process.execPath, [
    path.join(__dirname, "diff-review/build-packet.cjs"), "--repo", h.repo, "--base", "HEAD~1", "--out", path.join(h.out, "packet.md"),
  ], { env, encoding: "utf8", timeout: CLI_TIMEOUT_MS });
  assert.equal(result.status, 2, result.stderr);
  assert.match(result.stderr, /^build-packet: git refused: git 2\.30 is older than 2\.31/m);
  assert.equal(fs.existsSync(path.join(h.out, "packet.md")), false);
  assert.deepEqual(fs.readFileSync(fake.log, "utf8").trim().split("\n"), ["--version"]);
  assert.deepEqual(markers(h.marks), []);
});

test("gitTarget fails closed on an unparseable git version and caches the refusal", (t) => {
  if (WINDOWS) return t.skip("POSIX shell shim");
  const base = tempDir(t, "safe-git-version-");
  const repo = path.join(base, "repo");
  fs.mkdirSync(repo);
  git(repo, "init", "-q", "-b", "main");
  const fake = fakeGit(t, "git version not-a-version");
  const result = spawnSync(process.execPath, ["-e", [
    `const { GitRefused, gitTarget } = require(${JSON.stringify(path.join(__dirname, "safe-git.cjs"))});`,
    `for (let i = 0; i < 2; i += 1) {`,
    `  try { gitTarget(${JSON.stringify(repo)}, ["ls-files"]); process.exit(3); }`,
    `  catch (error) { if (!(error instanceof GitRefused) || !/cannot parse the git version/.test(error.message)) { console.error(error); process.exit(4); } }`,
    `}`,
  ].join("\n")], { env: { ...process.env, ...fake.env }, encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(fs.readFileSync(fake.log, "utf8").trim().split("\n"), ["--version"]);
});

test("gitTarget accepts Git 2.31 and probes its version only once per process", (t) => {
  if (WINDOWS) return t.skip("POSIX shell shim");
  const base = tempDir(t, "safe-git-231-");
  const repo = path.join(base, "repo");
  fs.mkdirSync(repo);
  fs.writeFileSync(path.join(repo, "a.js"), "export const a = 1;\n");
  git(repo, "init", "-q", "-b", "main");
  git(repo, "add", "-A");
  git(repo, "commit", "-qm", "init");
  const fake = fakeGit(t, "git version 2.31.0.windows.1");
  const result = spawnSync(process.execPath, ["-e", [
    `const { gitTarget } = require(${JSON.stringify(path.join(__dirname, "safe-git.cjs"))});`,
    `for (let i = 0; i < 2; i += 1) if (gitTarget(${JSON.stringify(repo)}, ["ls-files"]).toString("utf8").trim() !== "a.js") process.exit(3);`,
  ].join("\n")], { env: { ...process.env, ...fake.env }, encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  const calls = fs.readFileSync(fake.log, "utf8").trim().split("\n");
  assert.equal(calls.filter((line) => line === "--version").length, 1, calls.join("\n"));
  assert.equal(calls.filter((line) => line.endsWith(" ls-files")).length, 2, calls.join("\n"));
});

test("an include.path that names a FIFO stops git fast with a refusal", (t) => {
  if (WINDOWS) return t.skip("FIFOs");
  const base = tempDir(t, "safe-git-fifo-");
  const repo = path.join(base, "repo");
  fs.mkdirSync(repo);
  fs.writeFileSync(path.join(repo, "a.js"), "export const a = 1;\n");
  git(repo, "init", "-q", "-b", "main");
  git(repo, "add", "-A");
  git(repo, "commit", "-qm", "init");
  if (spawnSync("mkfifo", [path.join(base, "fifo")]).status !== 0) return t.skip("this platform cannot create a FIFO");
  fs.appendFileSync(path.join(repo, ".git", "config"), `[include]\n\tpath = ${path.join(base, "fifo")}\n`);
  const safeGit = require("./safe-git.cjs");
  const before = safeGit.LIMITS.prepareMs;
  safeGit.LIMITS.prepareMs = 1000;
  t.after(() => { safeGit.LIMITS.prepareMs = before; });
  const start = Date.now();
  assert.throws(() => safeGit.gitTarget(repo, ["ls-files"]), (e) => e instanceof safeGit.GitRefused && /did not answer in 1 s .*FIFO.*audit a fresh clone/.test(e.message));
  assert.ok(Date.now() - start < 10000, "the refusal is fast");
  // A script: one prepare timeout (30 s), then exit 2.
  const cliStart = Date.now();
  const result = node("unit-review/plan-units.cjs", ["--repo", repo, "--out", path.join(base, "plan")]);
  assert.equal(result.status, 2, result.stderr);
  assert.match(result.stderr, /^plan-units: git refused: git did not answer in 30 s/m);
  assert.ok(Date.now() - cliStart < 60000, "plan-units stops after one prepare timeout");
});

test("gitTarget refuses a repository configuration with more driver settings than it overrides", (t) => {
  const base = tempDir(t, "safe-git-many-");
  const repo = path.join(base, "repo");
  fs.mkdirSync(repo);
  git(repo, "init", "-q", "-b", "main");
  const lines = [];
  for (let i = 0; i < 300; i += 1) lines.push(`[filter "f${i}"]`, "\tclean = x");
  fs.appendFileSync(path.join(repo, ".git", "config"), `${lines.join("\n")}\n`);
  const { GitRefused, gitTarget } = require("./safe-git.cjs");
  assert.throws(() => gitTarget(repo, ["ls-files"]), (e) => e instanceof GitRefused && /more than 1000 driver settings to turn off; audit a fresh clone/.test(e.message));
});

test("a partial clone: build-packet names the missing objects; cross-unit history and advise skip the commits", (t) => {
  if (WINDOWS) return t.skip("POSIX paths");
  const base = tempDir(t, "safe-git-partial-");
  const src = path.join(base, "src");
  fs.mkdirSync(path.join(src, "src"), { recursive: true });
  fs.writeFileSync(path.join(src, "src", "app.js"), "export const a = 1;\n");
  git(src, "init", "-q", "-b", "main");
  git(src, "add", "-A");
  git(src, "commit", "-qm", "init");
  fs.writeFileSync(path.join(src, "src", "app.js"), "export const a = 2;\n");
  git(src, "commit", "-qam", "fix auth bypass in the handler");
  fs.writeFileSync(path.join(src, "src", "app.js"), "export const a = 3;\n");
  git(src, "commit", "-qam", "three");
  const bare = path.join(base, "bare.git");
  execFileSync("git", ["clone", "-q", "--bare", src, bare]);
  execFileSync("git", ["-C", bare, "config", "uploadpack.allowFilter", "true"]);
  const repo = path.join(base, "repo");
  execFileSync("git", ["-c", "protocol.file.allow=always", "clone", "-q", "--filter=blob:none", `file://${bare}`, repo], { stdio: "ignore" });
  const out = path.join(base, "out");
  const packet = node("diff-review/build-packet.cjs", ["--repo", repo, "--base", "HEAD~2", "--head", "HEAD~1", "--out", path.join(out, "packet.md")]);
  assert.equal(packet.status, 2, packet.stderr);
  assert.match(packet.stderr, /^build-packet: the clone is partial \(missing objects\); audit a full clone$/m);
  const report = path.join(base, "findings.json");
  fs.writeFileSync(report, JSON.stringify({ commit: "abc", findings: [], leads: [], open: [], notes: [] }));
  const history = node("unit-review/cross-unit.cjs", ["--report", report, "--out", path.join(out, "history"), "--repo", repo, "--history"]);
  assert.equal(history.status, 0, history.stderr);
  assert.match(history.stderr, /no history prompt: git show failed for 1 commits/);
  const advise = node("advise.cjs", ["--repo", repo, "--json"]);
  assert.equal(advise.status, 0, advise.stderr);
});

test("gitTarget accepts a subdirectory, a linked worktree, and a submodule", (t) => {
  if (WINDOWS) return t.skip("POSIX paths");
  const { gitTarget } = require("./safe-git.cjs");
  const base = tempDir(t, "safe-git-ok-");
  const repo = path.join(base, "repo");
  const lib = path.join(base, "lib");
  fs.mkdirSync(path.join(repo, "src"), { recursive: true });
  fs.mkdirSync(lib);
  fs.writeFileSync(path.join(repo, "src", "app.js"), "export const a = 1;\n");
  fs.writeFileSync(path.join(lib, "lib.js"), "export const b = 2;\n");
  for (const r of [repo, lib]) { git(r, "init", "-q", "-b", "main"); git(r, "add", "-A"); git(r, "commit", "-qm", "init"); }
  git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", lib, "vendor/lib");
  git(repo, "commit", "-qm", "submodule");
  git(repo, "worktree", "add", "-q", path.join(base, "linked"));
  assert.equal(gitTarget(path.join(repo, "src"), ["ls-files"]).toString("utf8"), "app.js\n");
  assert.match(gitTarget(path.join(base, "linked"), ["ls-files"]).toString("utf8"), /src\/app\.js/);
  assert.equal(gitTarget(path.join(repo, "vendor", "lib"), ["ls-files"]).toString("utf8"), "lib.js\n");
});

/** A normal repository plus another repository outside it that holds a canary. */
function outsideRepository(t, prefix) {
  const base = tempDir(t, prefix);
  const other = path.join(base, "other");
  const repo = path.join(base, "repo");
  fs.mkdirSync(other);
  fs.mkdirSync(repo);
  fs.writeFileSync(path.join(other, "secret.js"), `export const secret = "${CANARY}";\n`);
  git(other, "init", "-q", "-b", "main");
  git(other, "add", "-A");
  git(other, "commit", "-qm", `secret ${CANARY}`);
  fs.writeFileSync(path.join(repo, "app.js"), "export const a = 1;\n");
  git(repo, "init", "-q", "-b", "main");
  git(repo, "add", "-A");
  git(repo, "commit", "-qm", "init");
  return { base, other, repo };
}

test("gitTarget refuses a .git file pointing to another repository and runs no read command against it", (t) => {
  if (WINDOWS) return t.skip("POSIX paths and shell shim");
  const { other, base } = outsideRepository(t, "safe-git-hostile-gitfile-");
  const target = path.join(base, "target");
  fs.mkdirSync(target);
  fs.writeFileSync(path.join(target, "app.js"), "export const a = 1;\n");
  fs.writeFileSync(path.join(target, ".git"), `gitdir: ${path.join(other, ".git")}\n`);
  // The fixture is live: plain git from the target reads the external repository.
  assert.match(execFileSync("git", ["-C", target, "ls-files"], { encoding: "utf8" }), /secret\.js/);
  const fake = fakeGit(t, "git version 2.31.0");
  const result = spawnSync(process.execPath, ["-e", [
    `const { GitRefused, gitTarget } = require(${JSON.stringify(path.join(__dirname, "safe-git.cjs"))});`,
    `try { gitTarget(${JSON.stringify(target)}, ["ls-files"]); process.exit(3); }`,
    `catch (error) { if (!(error instanceof GitRefused) || !/points outside the repository/.test(error.message)) { console.error(error); process.exit(4); } }`,
  ].join("\n")], { env: { ...process.env, ...fake.env }, encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(fs.readFileSync(fake.log, "utf8").trim().split("\n"), ["--version"], "only the version probe runs");
});

test("gitTarget refuses a .git symlink pointing to another repository's git directory", (t) => {
  if (WINDOWS) return t.skip("POSIX symlinks");
  const { other, repo } = outsideRepository(t, "safe-git-hostile-symlink-");
  fs.rmSync(path.join(repo, ".git"), { recursive: true, force: true });
  fs.symlinkSync(path.join(other, ".git"), path.join(repo, ".git"), "dir");
  const { GitRefused, gitTarget } = require("./safe-git.cjs");
  assert.throws(() => gitTarget(repo, ["ls-files"]), (e) => e instanceof GitRefused && /\.git is a symbolic link/.test(e.message));
});

test("gitTarget refuses objects/info/alternates outside the repository (absolute and relative)", (t) => {
  if (WINDOWS) return t.skip("POSIX paths");
  const { GitRefused, gitTarget } = require("./safe-git.cjs");
  for (const [name, relative] of [["absolute", false], ["relative", true]]) {
    const { other, repo } = outsideRepository(t, `safe-git-alt-${name}-`);
    const objects = path.join(repo, ".git", "objects");
    fs.mkdirSync(path.join(objects, "info"), { recursive: true });
    const otherObjects = path.join(other, ".git", "objects");
    const entry = relative ? path.relative(objects, otherObjects) : otherObjects;
    if (relative) assert.ok(entry.startsWith(".."), "the relative entry escapes the repository");
    fs.writeFileSync(path.join(objects, "info", "alternates"), `${entry}\n`);
    assert.throws(() => gitTarget(repo, ["ls-files"]), (e) => e instanceof GitRefused && /alternates names .* outside the repository/.test(e.message));
  }
});

test("gitTarget refuses a commondir outside the repository", (t) => {
  if (WINDOWS) return t.skip("POSIX paths");
  const { other, repo } = outsideRepository(t, "safe-git-commondir-");
  fs.writeFileSync(path.join(repo, ".git", "commondir"), `${path.join(other, ".git")}\n`);
  const { GitRefused, gitTarget } = require("./safe-git.cjs");
  assert.throws(() => gitTarget(repo, ["ls-files"]), (e) => e instanceof GitRefused && /commondir points outside the repository/.test(e.message));
});
