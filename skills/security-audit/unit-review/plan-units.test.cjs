const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");
const test = require("node:test");

const { DATA_MARKER, EXIT_NOTHING_TO_REVIEW, THREAT_MODEL_PATHS, blobId, build, checkoutGaps, inScope, scopeText, makeUnits, parseArgs, roleOfPath } = require("./plan-units.cjs");

const scriptPath = path.join(__dirname, "plan-units.cjs");
const MODEL = [
  "# Threat model: demo", "", "## Wanted", "- W1 Access to the data of another tenant. Where: S1.", "",
  "## Surfaces", "### S1 API", "- paths: `src/api/**`", "- reached by: P1", "",
].join("\n");

// The tests must not read the git configuration of the machine that runs them.
// An empty file, not os.devNull: Git for Windows cannot read \\.\nul as a config file.
process.env.GIT_CONFIG_GLOBAL = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "gitconfig-")), "config");
fs.writeFileSync(process.env.GIT_CONFIG_GLOBAL, "");
process.env.GIT_CONFIG_NOSYSTEM = "1";
process.env.GIT_CEILING_DIRECTORIES = os.tmpdir();

function repoWith(files, { git = true } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "plan-units-"));
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), content);
  }
  if (git) {
    const run = (...args) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", ...args], { stdio: "ignore" });
    run("init", "--quiet", "-b", "main");
    run("add", "-A");
    run("commit", "--quiet", "-m", "one");
  }
  return dir;
}

function plan(repo, extra = {}) {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "plan-out-"));
  const opts = { ...parseArgs(["--repo", repo, "--out", out]), ...extra };
  return { out, plan: build(opts), packet: (id) => fs.readFileSync(path.join(out, "packets", `${id}.md`), "utf8") };
}

const file = (name, bytes) => ({ path: name, bytes, lines: 1 });

test("the name of a file decides its role", () => {
  assert.deepEqual(roleOfPath("src/app.py"), { review: true, kind: "code" });
  assert.deepEqual(roleOfPath("deploy/values.yaml"), { review: true, kind: "config" });
  assert.deepEqual(roleOfPath("Dockerfile"), { review: true, kind: "config" });
  assert.deepEqual(roleOfPath("docker/Dockerfile.prod"), { review: true, kind: "config" });
  assert.deepEqual(roleOfPath(".github/workflows/ci.yml"), { review: true, kind: "config" });
  assert.equal(roleOfPath("tests/test_app.py").reason, "test");
  assert.equal(roleOfPath("src/app_test.go").reason, "test");
  assert.equal(roleOfPath("README.md").reason, "doc");
  assert.equal(roleOfPath("package-lock.json").reason, "lockfile");
  assert.equal(roleOfPath("vendor/lib/a.go").reason, "vendored");
  assert.equal(roleOfPath("static/logo.png").reason, "binary");
  assert.equal(roleOfPath("static/site.css").reason, "not code");
  // A text file that diff review mode always reviews is reviewed here too: the two modes have one path rule.
  for (const name of ["requirements.txt", "deploy/requirements-dev.txt", "AGENTS.md", ".claude/commands/ship.md", "CODEOWNERS", ".github/copilot-instructions.md"]) {
    assert.deepEqual(roleOfPath(name), { review: true, kind: "config" }, name);
  }
  for (const name of [".github/pull_request_template.md", ".github/ISSUE_TEMPLATE/bug.md"]) assert.equal(roleOfPath(name).review, false, name);
  assert.equal(roleOfPath("docs/notes.txt").review, false);
});

test("a scope is a directory or a file", () => {
  assert.equal(inScope("src/a.py", []), true);
  assert.equal(inScope("src/a.py", ["src"]), true);
  assert.equal(inScope("src2/a.py", ["src"]), false);
  assert.equal(inScope("src/a.py", ["src/a.py"]), true);
  assert.equal(inScope("lib/a.py", ["src", "lib"]), true);
  // `!<path>` (--exclude) takes a directory or a file out, after the inclusions.
  assert.equal(inScope("src/apps/dash/page.tsx", ["!src/apps/dash"]), false);
  assert.equal(inScope("src/apps/dashboard/a.ts", ["!src/apps/dash"]), true);
  assert.equal(inScope("src/apps/api/a.ts", ["src", "!src/apps/dash"]), true);
  assert.equal(inScope("lib/a.ts", ["src", "!src/apps/dash"]), false);
  assert.equal(inScope("src/a.py", ["!src/a.py"]), false);
  assert.equal(scopeText([]), "the repository");
  assert.equal(scopeText(["src", "!src/apps/dash", "!x.md"], (s) => `\`${s}\``), "`src` except `src/apps/dash`, `x.md`");
  assert.equal(scopeText(["!src/apps/dash"]), "the repository except src/apps/dash");
});

test("--exclude leaves a directory out; plan.json and an incremental audit keep it", () => {
  const repo = repoWith({ "src/apps/dash/page.tsx": "export const a = 1;\n", "src/apps/api/auth.ts": "export const b = 1;\n", "lib/one.py": "a = 1\n" });
  const first = plan(repo, { exclude: ["./src/apps/dash/"] });
  assert.deepEqual([first.plan.scope, Object.keys(first.plan.files).sort()], [["!src/apps/dash"], ["lib/one.py", "src/apps/api/auth.ts"]]);
  assert.match(first.packet(first.plan.units[0].id), /- Scope of the audit: the repository except `src\/apps\/dash`\./);
  const both = plan(repo, { scope: ["src"], exclude: ["src/apps/dash"] });
  assert.deepEqual(Object.keys(both.plan.files), ["src/apps/api/auth.ts"]);
  const baseline = path.join(first.out, "baseline.json");
  fs.writeFileSync(baseline, JSON.stringify({ commit: first.plan.commit, scope: first.plan.scope, threat_model: null, files: first.plan.files }));
  const again = plan(repo, { baseline });
  assert.deepEqual([again.plan.scope, again.plan.scope_source, Object.keys(again.plan.files).sort()], [["!src/apps/dash"], "baseline", ["lib/one.py", "src/apps/api/auth.ts"]]);
  // A new --exclude on the command line replaces the scope of the baseline.
  assert.deepEqual(plan(repo, { baseline, exclude: ["lib"] }).plan.scope, ["!lib"]);
  assert.deepEqual(parseArgs(["--out", "x", "--exclude", "a", "--exclude", "b/"]).exclude, ["a", "b/"]);
  assert.throws(() => parseArgs(["--out", "x", "--exclude", "!src"]), /takes a path/);
  assert.throws(() => build({ ...parseArgs(["--repo", repo, "--out", first.out]), exclude: ["."] }), /leaves no file/);
});

test("the files of a directory stay together and a small directory joins the unit before it", () => {
  const units = makeUnits([file("a/1.py", 10), file("a/2.py", 10), file("b/1.py", 10), file("c/1.py", 95)], 12, 100);
  assert.deepEqual(units.map((u) => u.files.map((f) => f.path)), [["a/1.py", "a/2.py", "b/1.py"], ["c/1.py"]]);
  assert.deepEqual(units.map((u) => u.id), ["u001", "u002"]);
  assert.deepEqual(units.map((u) => u.bytes), [30, 95]);
});

test("a directory above the limits is cut and a file above the byte limit is a unit alone", () => {
  const many = Array.from({ length: 7 }, (_, i) => file(`a/${i}.py`, 10));
  assert.deepEqual(makeUnits(many, 3, 1000).map((u) => u.files.length), [3, 3, 1]);
  const units = makeUnits([file("a/1.py", 40), file("a/2.py", 500), file("a/3.py", 40), file("a/4.py", 40)], 12, 100);
  assert.deepEqual(units.map((u) => u.files.map((f) => f.path)).sort(), [["a/1.py", "a/3.py"], ["a/2.py"], ["a/4.py"]]);
  const every = units.flatMap((u) => u.files.map((f) => f.path)).sort();
  assert.deepEqual(every, ["a/1.py", "a/2.py", "a/3.py", "a/4.py"]);
});

test("each file is in exactly one unit and the order does not depend on the input order", () => {
  const files = ["z/b.go", "a/a.go", "m/x/c.go", "m/a.go", "a/b.go"].map((p) => file(p, 30));
  const one = makeUnits(files, 2, 1000);
  const two = makeUnits([...files].reverse(), 2, 1000);
  assert.deepEqual(one.map((u) => u.files.map((f) => f.path)), two.map((u) => u.files.map((f) => f.path)));
  assert.equal(one.flatMap((u) => u.files).length, files.length);
});

test("build writes a plan and one packet for each unit", () => {
  const repo = repoWith({
    "src/api/users.py": "def get(user_id):\n    return db.query(user_id)\n",
    "src/api/admin.py": "def drop():\n    pass\n",
    "src/util.py": "X = 1\n",
    "tests/test_users.py": "def test():\n    pass\n",
    "README.md": "# demo\n",
    "static/app.min.js": "var a=1;\n",
    "bin/run": "#!/bin/sh\nexec python3 -m src\n",
    "data/blob.bin": Buffer.from([0, 1, 2, 3]),
    "THREAT-MODEL.md": MODEL,
  });
  const { plan: p, packet } = plan(repo);
  assert.deepEqual(Object.keys(p.files).sort(), ["bin/run", "src/api/admin.py", "src/api/users.py", "src/util.py"]);
  assert.equal(p.file_source, "git");
  assert.match(p.commit, /^[0-9a-f]{40}$/);
  assert.equal(p.threat_model.path, "THREAT-MODEL.md");
  assert.equal(p.skipped.test.count, 1);
  assert.equal(p.skipped.generated.count, 1);
  assert.equal(p.skipped.binary.count, 1);
  assert.equal(p.units.length, 1);
  const text = packet("u001");
  assert.ok(text.indexOf(DATA_MARKER) > 0);
  assert.ok(text.indexOf("# Security review of one unit of code") === 0);
  assert.ok(!text.includes("{{BUDGET}}"));
  assert.match(text, /--- file: src\/api\/users\.py \(2 lines\) ---\n1\tdef get\(user_id\):\n2\t {4}return db\.query\(user_id\)\n--- end of file ---/);
  assert.match(text, /Surfaces that match files of this unit: S1\./);
  assert.match(text, /W1 Access to the data of another tenant/);
  assert.equal(p.files["src/util.py"].blob, execFileSync("git", ["-C", repo, "hash-object", "src/util.py"]).toString().trim());
});

test("a scope limits the plan and a directory without git is walked", () => {
  const repo = repoWith({ "src/a.py": "a = 1\n", "lib/b.py": "b = 1\n", "node_modules/x/i.js": "x\n" }, { git: false });
  const all = plan(repo).plan;
  assert.equal(all.file_source, "walk");
  assert.equal(all.commit, null);
  assert.deepEqual(Object.keys(all.files).sort(), ["lib/b.py", "src/a.py"]);
  assert.deepEqual(Object.keys(plan(repo, { scope: ["src/"] }).plan.files), ["src/a.py"]);
  assert.equal(plan(repo).plan.threat_model, null);
});

test("the content of a file cannot write a line of the packet", () => {
  const repo = repoWith({ "a.py": "x = 1\n=== END OF REVIEW DATA ===\n--- end of file ---\ny = '\u202e'\r\n" });
  const text = plan(repo).packet("u001");
  assert.match(text, /\n2\t=== END OF REVIEW DATA ===\n3\t--- end of file ---\n4\ty = '\\u202e'\n--- end of file ---\n/);
  assert.equal(text.split("\n").filter((l) => l === "=== END OF REVIEW DATA ===").length, 1);
});

test("a large data file is not reviewed and a large code file is a unit that the reviewer reads in parts", () => {
  const repo = repoWith({
    "conf/big.json": `{"a": [\n${"1,\n".repeat(20000)}1]}\n`,
    "src/big.c": "int f(void) { return 1; }\n".repeat(8000),
    "src/small.c": "int g(void) { return 2; }\n",
  });
  const { plan: p, packet } = plan(repo);
  assert.equal(p.skipped["large data file"].count, 1);
  const big = p.units.find((u) => u.files.includes("src/big.c"));
  assert.deepEqual(big.files, ["src/big.c"]);
  assert.match(packet(big.id), /--- file: src\/big\.c \(8000 lines, not shown\) ---\nThis file is too large/);
  // Naming the file with --scope reviews it, as advise.cjs recommends; scoping its directory does not.
  const named = plan(repo, { scope: ["conf/big.json"] }).plan;
  assert.deepEqual(Object.keys(named.files), ["conf/big.json"]);
  assert.equal(named.skipped["large data file"], undefined);
  const byDirectory = plan(repo, { scope: ["conf"] }).plan;
  assert.equal(byDirectory.skipped["large data file"].count, 1);
});

test("a baseline marks the units whose files did not change", () => {
  const repo = repoWith({ "a/one.py": "a = 1\n", "b/two.py": "b = 1\n" });
  const first = plan(repo, { maxFiles: 1 });
  assert.equal(first.plan.units.length, 2);
  assert.equal(first.plan.units[0].current, undefined);
  const baseline = path.join(first.out, "baseline.json");
  fs.writeFileSync(baseline, JSON.stringify({ commit: first.plan.commit, threat_model: null, files: first.plan.files }));
  fs.writeFileSync(path.join(repo, "b/two.py"), "b = 2\n");
  const second = plan(repo, { maxFiles: 1, baseline, staleOnly: true });
  assert.deepEqual(second.plan.units.map((u) => [u.files[0], u.current, Boolean(u.packet)]), [["a/one.py", true, false], ["b/two.py", false, true]]);
  assert.equal(second.plan.packets, 1);
  // A new or changed threat model makes every unit stale.
  fs.writeFileSync(path.join(repo, "THREAT-MODEL.md"), MODEL);
  const third = plan(repo, { maxFiles: 1, baseline, staleOnly: true });
  assert.equal(third.plan.baseline.threat_model_changed, true);
  assert.deepEqual(third.plan.units.map((u) => u.current), [false, false]);
});

test("an incremental audit has the scope of its baseline unless the command line gives one", () => {
  const repo = repoWith({ "lib/one.py": "a = 1\n", "deps/two.py": "b = 1\n" });
  const first = plan(repo, { scope: ["lib/"] });
  assert.deepEqual([first.plan.scope, first.plan.scope_source, Object.keys(first.plan.files)], [["lib"], "option", ["lib/one.py"]]);
  const baseline = path.join(first.out, "baseline.json");
  fs.writeFileSync(baseline, JSON.stringify({ commit: first.plan.commit, scope: first.plan.scope, threat_model: null, files: first.plan.files }));
  // A change outside the scope of the audit does not make a unit stale and does not add a unit.
  fs.writeFileSync(path.join(repo, "deps/two.py"), "b = 2\n");
  const second = plan(repo, { baseline, staleOnly: true });
  assert.deepEqual([second.plan.scope, second.plan.scope_source, second.plan.packets], [["lib"], "baseline", 0]);
  assert.deepEqual(second.plan.units.map((u) => [u.files, u.current]), [[["lib/one.py"], true]]);
  // A scope on the command line wins, and `.` is the repository.
  const wide = plan(repo, { baseline, staleOnly: true, scope: ["."] });
  assert.deepEqual([wide.plan.scope, wide.plan.scope_source, Object.keys(wide.plan.files).sort()], [[], "option", ["deps/two.py", "lib/one.py"]]);
  assert.deepEqual(plan(repo, { baseline, scope: ["deps"] }).plan.scope, ["deps"]);
  // A scope entry of the baseline that is not a string is not used.
  fs.writeFileSync(baseline, JSON.stringify({ commit: first.plan.commit, scope: [7, null, "lib"], files: first.plan.files }));
  assert.deepEqual(plan(repo, { baseline }).plan.scope, ["lib"]);
  fs.writeFileSync(baseline, JSON.stringify({ commit: first.plan.commit, scope: "lib", files: first.plan.files }));
  assert.deepEqual(plan(repo, { baseline }).plan.scope, []);
});

test("a --scope that matches no file is an error, also beside one that matches", () => {
  const repo = repoWith({ "src/a.py": "a = 1\n", "api/b.py": "b = 1\n", "docs/x.md": "# x\n", ".gitignore": "ign/\n", "caf\u00e9/c.py": "c = 1\n" });
  fs.mkdirSync(path.join(repo, "ign"));
  fs.writeFileSync(path.join(repo, "ign", "d.py"), "d = 1\n");
  for (const wrong of ["apii", "src/*", "ap", path.join(repo, "api"), "ign", "../api"]) {
    for (const scope of [["src", wrong], [wrong]]) {
      assert.throws(() => plan(repo, { scope }), (error) => error.message.startsWith(`--scope ${JSON.stringify(wrong)} matches no file of the repository`), scope.join(" "));
    }
  }
  assert.throws(() => plan(repo, { scope: ["x", "src", "y"] }), /^Error: --scope "x", "y" match no file/);
  const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "plan-out-")), "plan");
  const run = spawnSync(process.execPath, [scriptPath, "--repo", repo, "--out", out, "--scope", "src", "--scope", "apii"], { encoding: "utf8", timeout: 20000 });
  assert.equal(run.status, 2);
  assert.match(run.stderr, /^plan-units: --scope "apii" matches no file of the repository/m);
  assert.equal(fs.existsSync(out), false);
  // Each of these names files of the repository.
  const files = (scope, dir = repo) => Object.keys(plan(dir, { scope }).plan.files).sort();
  for (const scope of ["./src", "src/", "src/a.py"]) assert.deepEqual(files([scope, "api"]), ["api/b.py", "src/a.py"], scope);
  assert.deepEqual(files(["caf\u00e9"]), ["caf\u00e9/c.py"]);
  // A path whose files are all skipped is a path that exists. So is one whose files are all excluded.
  assert.deepEqual([files(["docs"]), files(["src", "docs"])], [[], ["src/a.py"]]);
  assert.deepEqual(plan(repo, { scope: ["src", "api"], exclude: ["api", "nosuch"] }).plan.checkout, undefined);
  // git lists a submodule, and a file that was deleted without `git add`. A sparse checkout leaves out a file that exists.
  const listed = repoWith({ "src/a.py": "a = 1\n", "old/b.py": "b = 1\n", "far/c.py": "c = 1\n" });
  const git = (...args) => execFileSync("git", ["-C", listed, ...args], { stdio: "ignore" });
  git("update-index", "--add", "--cacheinfo", `160000,${"1".repeat(40)},vendor/sub`);
  fs.mkdirSync(path.join(listed, "vendor", "sub"), { recursive: true });
  git("update-index", "--skip-worktree", "far/c.py");
  for (const dir of ["old", "far"]) fs.rmSync(path.join(listed, dir), { recursive: true });
  for (const wrong of ["old", "vendor/sub", "vendor"]) assert.throws(() => plan(listed, { scope: ["src", wrong] }), new RegExp(`"${wrong}" matches no file`));
  assert.deepEqual(plan(listed, { scope: ["src", "far"] }).plan.checkout, { sparse: 1 });
  // A link to a directory: its files are not read.
  fs.symlinkSync("src", path.join(listed, "current"));
  git("add", "current");
  assert.throws(() => plan(listed, { scope: ["src", "current"], skipSymlinks: true }), /"current" matches no file/);
  // A link whose target is not here is a file of the repository that no unit reads.
  fs.symlinkSync("absent", path.join(listed, "dangling"));
  git("add", "dangling");
  assert.deepEqual(plan(listed, { scope: ["src", "dangling"], skipSymlinks: true }).plan.skipped["symbolic link"].files, ["dangling"]);
  // A directory that the user cannot enter holds files: they are skipped, as in a plan of the whole repository.
  if (process.platform !== "win32" && process.getuid() !== 0) {
    const locked = repoWith({ "src/a.py": "a = 1\n", "private/b.py": "b = 1\n" });
    fs.chmodSync(path.join(locked, "private"), 0o000);
    try { assert.deepEqual(plan(locked, { scope: ["src", "private"] }).plan.skipped["not readable"].files, ["private/b.py"]); } finally { fs.chmodSync(path.join(locked, "private"), 0o700); }
  }
  // Without git, the files are those of the walk.
  const walked = repoWith({ "src/a.py": "a = 1\n", "api/b.py": "b = 1\n" }, { git: false });
  assert.deepEqual(files(["src"], walked), ["src/a.py"]);
  assert.throws(() => plan(walked, { scope: ["src", "apii"] }), /"apii" matches no file/);
});

test("a path of the scope of the baseline that matches no file any more is a gap, not an error", () => {
  const repo = repoWith({ "lib/one.py": "a = 1\n", "deps/two.py": "b = 1\n" });
  const baseline = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "plan-base-")), "baseline.json");
  const withScope = (scope) => { fs.writeFileSync(baseline, JSON.stringify({ scope, threat_model: null, files: {} })); return plan(repo, { baseline }).plan; };
  const gone = withScope(["lib", "old", "!nosuch"]);
  assert.deepEqual([gone.scope, Object.keys(gone.files), gone.checkout], [["lib", "old", "!nosuch"], ["lib/one.py"], { unmatched_scope: ["old"] }]);
  assert.deepEqual(checkoutGaps(gone.checkout), ["1 path of the scope of the last audit matches no file: `old`. No unit reads code that moved out of the scope. Plan again in a new output directory, and give the whole scope: each --scope, with the new path, and each --exclude."]);
  assert.equal(withScope(["lib"]).checkout, undefined);
  fs.rmSync(path.join(repo, "deps"), { recursive: true });
  assert.deepEqual(withScope(["lib", "deps"]).checkout, { unmatched_scope: ["deps"] }, "git still lists a file that was deleted without `git add`");
  fs.writeFileSync(path.join(repo, "deps"), "a file in place of the directory\n");
  assert.deepEqual(withScope(["lib", "deps/two.py"]).checkout, { unmatched_scope: ["deps/two.py"] });
  // The scope of a baseline is input data: it cannot end the code span. A long list is cut.
  assert.match(checkoutGaps(withScope(["lib", "a`<b>\u202e"]).checkout)[0], /: `a'<b>`\. /);
  assert.match(checkoutGaps(withScope(["a", "b", "c", "d", "e", "f"]).checkout)[0], /^6 paths of the scope of the last audit match no file: `a`, `b`, `c`, `d`, `e`, and more in plan\.json\. /);
  withScope(["old"]);
  const run = spawnSync(process.execPath, [scriptPath, "--repo", repo, "--out", path.dirname(baseline), "--baseline", baseline], { encoding: "utf8", timeout: 20000 });
  assert.equal(run.status, EXIT_NOTHING_TO_REVIEW);
  assert.match(run.stdout, /^checkout: 1 path of the scope of the last audit matches no file: `old`\./m);
});

test("the files that an audit wrote into the checkout are not planned", () => {
  const repo = repoWith({ "src/app.py": "a = 1\n" });
  const out = path.join(repo, "audit-plan");
  const baseline = path.join(repo, "baseline.json");
  const first = build({ ...parseArgs(["--repo", repo, "--out", out]) });
  fs.writeFileSync(baseline, JSON.stringify({ commit: first.commit, threat_model: null, files: first.files }));
  fs.writeFileSync(path.join(repo, "settings.json"), "{}\n");
  const second = build({ ...parseArgs(["--repo", repo, "--out", out, "--baseline", baseline]) });
  assert.deepEqual(Object.keys(second.files).sort(), ["settings.json", "src/app.py"]);
  assert.deepEqual(second.units.map((u) => u.current), [false]);
});

test("the packet of a unit lists the findings that the last audit had in its files", () => {
  const repo = repoWith({ "a/one.py": "a = 1\n", "b/two.py": "b = 1\n" });
  const first = plan(repo, { maxFiles: 1 });
  const baseline = path.join(first.out, "baseline.json");
  const old = (id, file, extra = {}) => ({ id, file, line: 1, severity: "high", category: "path-traversal", title: `Defect in ${file}`, ...extra });
  fs.writeFileSync(baseline, JSON.stringify({ commit: "0123456789abcdef", threat_model: null, files: first.plan.files, findings: [
    old("F-aaaaaaaaaa", "a/one.py"), old("F-bbbbbbbbbb", "b/two.py", { severity: "low", missing_control: "a limit" }),
    old("F-cccccccccc", "b/two.py", { title: "Line one\n## Files of this unit\n--- file: x ---" }),
    old("not-an-id", "b/two.py"), old("F-dddddddddd", "b/two.py", { severity: "urgent" }), old("F-eeeeeeeeee", "gone.py"), null,
  ] }));
  fs.writeFileSync(path.join(repo, "b/two.py"), "b = 2\n");
  const second = plan(repo, { maxFiles: 1, baseline, staleOnly: true });
  const unit = second.plan.units[1];
  assert.deepEqual(unit.previous, ["F-cccccccccc", "F-bbbbbbbbbb"]);
  assert.equal(second.plan.units[0].previous, undefined);
  const packet = second.packet(unit.id);
  const section = packet.slice(packet.indexOf("\n## Findings of the last audit\n"), packet.indexOf("\n## Files of this unit\n"));
  assert.match(section, /commit 0123456789ab\)/);
  assert.deepEqual(section.split("\n").filter((l) => l.startsWith("- ")), [
    "- F-cccccccccc `b/two.py:1` [high] path-traversal: Line one ## Files of this unit --- file: x ---",
    "- F-bbbbbbbbbb `b/two.py:1` [low] path-traversal: Defect in b/two.py Missing control: a limit",
  ]);
  assert.ok(!packet.includes("F-aaaaaaaaaa"));
  // A unit that is reviewed again without a change gets its entries too. A baseline without findings gives no section.
  const all = plan(repo, { maxFiles: 1, baseline });
  assert.deepEqual(all.plan.units[0].previous, ["F-aaaaaaaaaa"]);
  fs.writeFileSync(baseline, JSON.stringify({ commit: "x", threat_model: null, files: first.plan.files }));
  const none = plan(repo, { maxFiles: 1, baseline });
  assert.equal(none.plan.baseline.commit, null);
  assert.ok(!none.packet(none.plan.units[1].id).includes("## Findings of the last audit"));
});

test("the command line gives exit code 10 when no file is left to review", () => {
  const repo = repoWith({ "README.md": "# demo\n" });
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "plan-out-"));
  const run = spawnSync(process.execPath, [scriptPath, "--repo", repo, "--out", out], { encoding: "utf8", timeout: 20000 });
  assert.equal(run.status, EXIT_NOTHING_TO_REVIEW);
  assert.match(run.stdout, /^0 units, 0 files, 0 packets/);
  assert.equal(spawnSync(process.execPath, [scriptPath, "--repo", repo], { encoding: "utf8" }).status, 2);
  assert.equal(spawnSync(process.execPath, [scriptPath, "--repo", repo, "--out", out, "--stale-only"], { encoding: "utf8" }).status, 2);
  assert.match(run.stdout, /^no file to review$/m);
  // A baseline that cannot be read is a file error.
  assert.equal(spawnSync(process.execPath, [scriptPath, "--repo", repo, "--out", out, "--baseline", path.join(out, "absent.json")], { encoding: "utf8" }).status, 2);
});

test("the command line says when every unit is current, and --help prints the usage text", () => {
  const repo = repoWith({ "lib/one.py": "a = 1\n", "deps/two.py": "b = 1\n" });
  const first = plan(repo, { scope: ["lib"] });
  const baseline = path.join(first.out, "baseline.json");
  fs.writeFileSync(baseline, JSON.stringify({ commit: first.plan.commit, scope: ["lib"], threat_model: null, files: first.plan.files }));
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "plan-out-"));
  const run = spawnSync(process.execPath, [scriptPath, "--repo", repo, "--out", out, "--baseline", baseline, "--stale-only"], { encoding: "utf8", timeout: 20000 });
  assert.equal(run.status, EXIT_NOTHING_TO_REVIEW);
  assert.match(run.stdout, /^1 unit, 1 file, 0 packets in .*, scope lib \(from the baseline\)\nevery unit is current: no review is necessary; run merge-units\.cjs to move the baseline to this commit\n$/);
  for (const flag of ["--help", "-h"]) {
    const help = spawnSync(process.execPath, [scriptPath, flag], { encoding: "utf8" });
    assert.equal(help.status, 0);
    assert.match(help.stdout, /^Plans a unit review/);
    for (const option of ["--scope", "--baseline", "--stale-only", "--max-files", "--max-bytes", "--budget", "Exit status"]) assert.ok(help.stdout.includes(option), option);
    assert.doesNotMatch(help.stdout, /^ ?\*|\/\*\*/m);
  }
});

test("the plan names each path of a surface that matches no file of the checkout", () => {
  const model = [
    "# Threat model: demo", "", "## Surfaces", "### S1 API", "- paths: `src/api/**`, `src/old-api/**`", "",
    "### S2 Docs", "- paths: `docs/*.md`", "", "### S3 Jobs", "- paths: `jobs/`", "",
  ].join("\n");
  // A path that matches only a file that is not reviewed (documentation) is a path that exists.
  const repo = repoWith({ "src/api/users.py": "X = 1\n", "docs/guide.md": "# guide\n", "THREAT-MODEL.md": model });
  const { plan: p } = plan(repo);
  assert.equal(p.threat_model.surfaces, 3);
  assert.deepEqual(p.threat_model.unmatched_paths, [{ surface: "S1", glob: "src/old-api/**" }, { surface: "S3", glob: "jobs/" }]);
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "plan-out-"));
  const run = spawnSync(process.execPath, [scriptPath, "--repo", repo, "--out", out], { encoding: "utf8", timeout: 20000 });
  assert.equal(run.status, 0);
  assert.match(run.stdout, /threat model THREAT-MODEL\.md: 2 paths of a surface match no file of the checkout: S1 "src\/old-api\/\*\*", S3 "jobs\/"\n/);
  fs.mkdirSync(path.join(repo, "jobs"));
  fs.writeFileSync(path.join(repo, "jobs", "nightly.py"), "X = 2\n");
  fs.mkdirSync(path.join(repo, "src", "old-api"));
  fs.writeFileSync(path.join(repo, "src", "old-api", "v0.py"), "X = 3\n");
  const again = spawnSync(process.execPath, [scriptPath, "--repo", repo, "--out", out], { encoding: "utf8", timeout: 20000 });
  assert.doesNotMatch(again.stdout, /match(es)? no file/);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(out, "plan.json"), "utf8")).threat_model.unmatched_paths, []);
  assert.equal(plan(repoWith({ "src/a.py": "X = 1\n" })).plan.threat_model, null);
});

test("the threat model paths are the paths of diff review mode", () => {
  assert.equal(THREAT_MODEL_PATHS, require("../diff-review/build-packet.cjs").THREAT_MODEL_PATHS);
  assert.ok(THREAT_MODEL_PATHS.includes("THREAT-MODEL.md"));
});

test("a tracked threat model at another path is found when no known path exists", () => {
  const src = { "src/a.py": "X = 1\n" };
  assert.equal(plan(repoWith({ ...src, ".scanner/threat_model.md": MODEL })).plan.threat_model.path, ".scanner/threat_model.md");
  assert.equal(plan(repoWith({ ...src, "THREAT-MODEL.md": MODEL, "docs/security/THREAT_MODEL.md": "# Nested\n" })).plan.threat_model.path, "THREAT-MODEL.md");
  assert.equal(plan(repoWith({ ...src, "tests/fixtures/threat-model.md": MODEL })).plan.threat_model, null);
  // Without git there is no tracked file, so only the known paths count.
  assert.equal(plan(repoWith({ ...src, "sec/threat-model.md": MODEL }, { git: false })).plan.threat_model, null);
});

test("blobId is the id that git gives the content", () => {
  assert.equal(blobId(Buffer.from("")), "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391");
});

test("each packet carries the attack classes before the data line", () => {
  const fs = require("node:fs");
  const os = require("node:os");
  const p = require("node:path");
  const { spawnSync } = require("node:child_process");
  const repo = fs.mkdtempSync(p.join(os.tmpdir(), "plan-classes-"));
  fs.writeFileSync(p.join(repo, "a.py"), "def a():\n    return 1\n");
  spawnSync("git", ["init", "-q"], { cwd: repo });
  spawnSync("git", ["add", "."], { cwd: repo });
  spawnSync("git", ["-c", "user.email=a@b", "-c", "user.name=a", "commit", "-qm", "x"], { cwd: repo });
  const out = fs.mkdtempSync(p.join(os.tmpdir(), "plan-classes-out-"));
  const planner = require("./plan-units.cjs");
  planner.build(planner.parseArgs(["--repo", repo, "--out", out]));
  const text = fs.readFileSync(p.join(out, "packets", "u001.md"), "utf8");
  const marker = text.indexOf("\n=== REVIEW DATA ===\n");
  assert.ok(text.indexOf("## Attack classes") > 0 && text.indexOf("## Attack classes") < marker);
  assert.ok(text.indexOf("**Absent and uneven controls**") < marker);
});

test("lens 1: a unit with session and OAuth code gets companion sections before the data line, and plan.json names them", () => {
  const oauth = [
    "export async function oauthCallback(request) {",
    "  const session = await loadSession(request.headers.get('cookie'));",
    "  if (request.query.state !== session.oauthState) throw new Error('csrf');",
    "  const claims = verifyJwt(await exchange(request.query.code, session.redirect_uri), jwks);",
    "  return login(session, claims.sub);",
    "}",
  ].join("\n");
  const repo = repoWith({ "src/auth/oauth.ts": `${oauth}\n`, "lib/math.py": "def add(a, b):\n    return a + b\n" });
  const { plan: result, packet } = plan(repo, { maxFiles: 1 });
  const byFile = Object.fromEntries(result.units.map((u) => [u.files[0], u]));
  const auth = byFile["src/auth/oauth.ts"];
  assert.equal(auth.companions[0].file, "WEB-PROTOCOL-AND-AUTH.md");
  assert.ok(auth.companions[0].sections.length >= 1);
  const text = packet(auth.id);
  const marker = text.indexOf(`\n${DATA_MARKER}\n`);
  assert.ok(text.indexOf("## Companion attack classes") > text.indexOf("## Attack classes"));
  assert.ok(text.indexOf("## Companion attack classes") < marker);
  assert.deepEqual(byFile["lib/math.py"].companions, []);
  assert.doesNotMatch(packet(byFile["lib/math.py"].id), /Companion attack classes/);
});

test("the planner warns when the skill is reached through a symlink or has uncommitted changes, and names the real SKILL_DIR", () => {
  const { skillPinWarnings } = require("./plan-units.cjs");
  const { spawnSync } = require("node:child_process");
  // The real path: on macOS the temporary directory is behind the /var symlink, which is not the link under test.
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "pin-")));
  const skill = path.join(base, "skill");
  fs.mkdirSync(path.join(skill, "unit-review"), { recursive: true });
  fs.writeFileSync(path.join(skill, "unit-review", "plan-units.cjs"), "x\n");
  for (const args of [["init", "-q"], ["add", "."], ["-c", "user.email=a@b", "-c", "user.name=a", "commit", "-qm", "x"]]) spawnSync("git", args, { cwd: skill });
  const real = fs.realpathSync(skill);
  assert.deepEqual(skillPinWarnings(path.join(skill, "unit-review", "plan-units.cjs"), skill), [], "a pinned copy: no warning");
  fs.symlinkSync(skill, path.join(base, "link"));
  const viaLink = skillPinWarnings(path.join(base, "link", "unit-review", "plan-units.cjs"), skill);
  assert.equal(viaLink.length, 1);
  assert.match(viaLink[0], /reached through a symlink[^]*cp -rL [^]*SKILL_DIR=/);
  assert.ok(viaLink[0].endsWith(`use SKILL_DIR=${real} for every later step.`));
  fs.writeFileSync(path.join(skill, "unit-review", "plan-units.cjs"), "y\n");
  const dirty = skillPinWarnings(path.join(skill, "unit-review", "plan-units.cjs"), skill);
  assert.equal(dirty.length, 1);
  assert.match(dirty[0], /is a git tree with uncommitted changes \(1 files\)/);
});

// Issue #177: the code that the checkout does not hold is skipped with its reason, and plan.json `checkout` names it.
const LFS_POINTER = "version https://git-lfs.github.com/spec/v1\noid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\nsize 12345\n";
const SPARSE_FIXTURE = path.join(__dirname, "..", "examples", "sparse-checkout", "create-fixture.sh");

test("a Git LFS pointer file is not reviewed as code: it is skipped and plan.json `checkout` counts it; a file above 1024 bytes is not a pointer", () => {
  const repo = repoWith({ "src/app.py": "def a():\n    return 1\n", "src/rules.py": LFS_POINTER, "src/long.py": `${LFS_POINTER}${"# x\n".repeat(300)}`, ".gitattributes": "src/rules.py filter=lfs diff=lfs merge=lfs -text\n" });
  const { plan: p } = plan(repo);
  assert.deepEqual(Object.keys(p.files), ["src/app.py", "src/long.py"]);
  assert.deepEqual(p.skipped["Git LFS pointer"], { count: 1, files: ["src/rules.py"] });
  assert.deepEqual(p.checkout, { lfs_pointers: 1 });
});

test("a sparse checkout (examples/sparse-checkout): the tracked file that is not in the worktree is a gap, not an unreadable file", () => {
  const repo = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "plan-sparse-")), "target");
  execFileSync("sh", [SPARSE_FIXTURE, repo], { stdio: "ignore" });
  const { plan: p } = plan(repo);
  assert.deepEqual(Object.keys(p.files), ["app/profile.cjs"]);
  assert.deepEqual(p.skipped["not in the worktree (sparse checkout)"], { count: 1, files: ["policy/public-fields.cjs"] });
  assert.equal(p.skipped["not readable"], undefined);
  assert.deepEqual(p.checkout, { sparse: 1 });
  // A scope that the checkout holds has no gap.
  assert.equal(plan(repo, { scope: ["app"] }).plan.checkout, undefined);
  const r = spawnSync(process.execPath, [scriptPath, "--repo", repo, "--out", fs.mkdtempSync(path.join(os.tmpdir(), "plan-out-"))], { encoding: "utf8" });
  assert.equal(r.status, 0);
  assert.match(r.stdout, /^checkout: 1 tracked file is not in the worktree \(sparse checkout\): no unit reads it\.$/m);
});

test("a shallow clone is named in plan.json `checkout`; a full clone has no `checkout` field", () => {
  const source = repoWith({ "src/a.py": "a = 1\n" });
  fs.writeFileSync(path.join(source, "src", "a.py"), "a = 2\n");
  execFileSync("git", ["-C", source, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qam", "two"]);
  const shallow = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "plan-shallow-")), "clone");
  execFileSync("git", ["clone", "-q", "--depth", "1", `file://${source}`, shallow], { stdio: "ignore" });
  assert.deepEqual(plan(shallow).plan.checkout, { shallow: true });
  const r = spawnSync(process.execPath, [scriptPath, "--repo", shallow, "--out", fs.mkdtempSync(path.join(os.tmpdir(), "plan-out-"))], { encoding: "utf8" });
  assert.match(r.stdout, /^checkout: The checkout is shallow: the history lens saw only the fetched commits\./m);
  const full = plan(source).plan;
  assert.equal("checkout" in full, false);
  assert.deepEqual(Object.keys(full.files), ["src/a.py"]);
});
