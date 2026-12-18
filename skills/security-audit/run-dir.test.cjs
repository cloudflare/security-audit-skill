"use strict";

const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const runDir = require("./run-dir.cjs");

const SCRIPT = path.join(__dirname, "run-dir.cjs");

function work(prefix) {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

/** A target checkout whose directory name is `name`. */
function targetNamed(name) {
  const dir = path.join(work("run-dir-target-"), name);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "index.js"), "x\n");
  return dir;
}

/** Whether this process may create a symbolic link (Windows needs a privilege). */
function canSymlink() {
  const dir = work("run-dir-link-");
  try {
    fs.symlinkSync(dir, path.join(dir, "self"), "junction");
    return true;
  } catch {
    return false;
  } finally {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ }
  }
}

const SYMLINK = canSymlink();

test("a target-controlled name never becomes a path component: the repository ID is a slug and a hash", () => {
  // Names that a hostile remote or archive supplies. The slug keeps only [a-z0-9_-], so none of
  // them can leave the output root, and the hash suffix keeps every ID off a Windows device name.
  const hostile = ["..", "../..", "../../escape", "/", "/etc", "x\\..\\..\\y", "%2e%2e", "https://host/x/..",
    "git@host:../../foo", "con", "nul", "com1", ".", "...", "", "\u202eevil", "a\u0000b"];
  for (const name of hostile) {
    const id = `${runDir.slug(name)}-0123456789abcdef`;
    assert.match(id, runDir.REPO_ID, `${JSON.stringify(name)} -> ${JSON.stringify(id)}`);
    assert.equal(path.basename(id), id, "the ID holds no path separator");
    assert.ok(!/(^|[^a-z0-9_-])\.{1,2}($|[^a-z0-9_-])/.test(id), id);
    assert.ok(!/^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i.test(id), id);
  }
  assert.equal(runDir.slug("../../escape"), "escape");
  assert.equal(runDir.slug("/"), "repo");
  assert.equal(runDir.slug(".."), "repo");
  assert.equal(runDir.slug("x".repeat(80)).length, 48);
  // A real checkout, whatever its directory name is called.
  for (const name of ["api", "a.b", "a b", "UPPER", "@scope", "-lead-", "x%2e%2e"]) {
    const id = runDir.repoId(targetNamed(name));
    assert.match(id, runDir.REPO_ID, `${JSON.stringify(name)} -> ${JSON.stringify(id)}`);
    assert.equal(path.basename(id), id);
  }
});

test("two targets with the same name get different IDs, and one target keeps its ID", () => {
  const a = targetNamed("api");
  const b = targetNamed("api");
  assert.notEqual(a, b);
  assert.notEqual(runDir.repoId(a), runDir.repoId(b), "same name, different targets");
  assert.equal(runDir.repoId(a), runDir.repoId(a));
  assert.equal(runDir.repoId(a), runDir.repoId(path.join(a, ".", "..", path.basename(a))), "the canonical path decides");
});

test("the run directory stays under the output root and no existing run is reused", () => {
  const root = work("run-dir-root-");
  const target = targetNamed("api");
  const first = runDir.createRunDir({ root, target });
  assert.equal(first.run, 1);
  assert.equal(first.runDir, path.join(root, first.repoId, "run-1"));
  assert.equal(path.dirname(first.repoDir), fs.realpathSync(root));
  fs.writeFileSync(path.join(first.runDir, "findings.json"), "{}\n");
  const second = runDir.createRunDir({ root, target });
  assert.equal(second.run, 2);
  assert.notEqual(second.runDir, first.runDir);
  assert.equal(fs.readFileSync(path.join(first.runDir, "findings.json"), "utf8"), "{}\n", "run-1 is untouched");
  // A gap left by a removed run is not filled below an existing one.
  fs.mkdirSync(path.join(first.repoDir, "run-7"));
  assert.equal(runDir.createRunDir({ root, target }).run, 3);
  // A repository ID that is not canonical is refused rather than joined into a path.
  for (const bad of ["..", "a/b", "a\\b", "api", ".", ""]) {
    assert.throws(() => runDir.createRunDir({ root, target, repoId: bad }), runDir.RunDirError, bad);
  }
});

test("a symbolic link in the output path is refused", { skip: !SYMLINK && "cannot create a symbolic link here" }, () => {
  const root = work("run-dir-root-");
  const outside = work("run-dir-outside-");
  const target = targetNamed("api");
  const id = runDir.repoId(target);
  fs.symlinkSync(outside, path.join(root, id), "junction");
  assert.throws(() => runDir.createRunDir({ root, target }), /symbolic link/);
  assert.deepEqual(fs.readdirSync(outside), [], "nothing was written through the link");
});

test("a prior run is used only when its metadata names this repository ID and this target", () => {
  const root = work("run-dir-root-");
  const target = targetNamed("api");
  const other = targetNamed("api");
  const id = runDir.repoId(target);

  const good = runDir.createRunDir({ root, target });
  fs.writeFileSync(path.join(good.runDir, "run-metadata.json"), JSON.stringify({ run_id: "1", repo_id: id, target }));
  // Same directory name, another target: the attacker's own run, written under this repository ID.
  const stolen = runDir.createRunDir({ root, target });
  fs.writeFileSync(path.join(stolen.runDir, "run-metadata.json"), JSON.stringify({ run_id: "2", repo_id: runDir.repoId(other), target: other }));
  // This repository ID but another target path.
  const moved = runDir.createRunDir({ root, target });
  fs.writeFileSync(path.join(moved.runDir, "run-metadata.json"), JSON.stringify({ run_id: "3", repo_id: id, target: other }));
  // No metadata at all, and metadata that is not an object.
  const bare = runDir.createRunDir({ root, target });
  const junk = runDir.createRunDir({ root, target });
  fs.writeFileSync(path.join(junk.runDir, "run-metadata.json"), "[]");

  const prior = runDir.priorRuns({ root, target });
  assert.equal(prior.repoId, id);
  assert.deepEqual(prior.compatible.map((p) => p.path), [good.runDir]);
  assert.deepEqual(
    prior.incompatible.map((p) => p.path).sort(),
    [stolen.runDir, moved.runDir, bare.runDir, junk.runDir].sort(),
  );
  assert.ok(prior.incompatible.every((p) => typeof p.reason === "string" && p.reason.length > 0), JSON.stringify(prior.incompatible));
  // The current run is not its own prior run.
  assert.deepEqual(runDir.priorRuns({ root, target, exclude: good.runDir }).compatible, []);
  // A run of a repository with the same name lands elsewhere and is never prior input here.
  const theirs = runDir.createRunDir({ root, target: other });
  assert.notEqual(path.dirname(theirs.runDir), good.repoDir);
  assert.deepEqual(runDir.priorRuns({ root, target }).compatible.map((p) => p.path), [good.runDir]);
});

test("a prior run-metadata.json that is a symbolic link is not read", { skip: !SYMLINK && "cannot create a symbolic link here" }, () => {
  const root = work("run-dir-root-");
  const target = targetNamed("api");
  const id = runDir.repoId(target);
  const made = runDir.createRunDir({ root, target });
  const elsewhere = path.join(work("run-dir-elsewhere-"), "run-metadata.json");
  fs.writeFileSync(elsewhere, JSON.stringify({ run_id: "1", repo_id: id, target }));
  fs.symlinkSync(elsewhere, path.join(made.runDir, "run-metadata.json"));
  const prior = runDir.priorRuns({ root, target });
  assert.deepEqual(prior.compatible, []);
  assert.deepEqual(prior.incompatible.map((p) => p.path), [made.runDir]);
});

test("CLI: prints the repository ID, the new run directory, and the incompatible runs", () => {
  const root = work("run-dir-root-");
  const target = targetNamed("%%%");
  const id = runDir.repoId(target);
  fs.mkdirSync(path.join(root, id, "run-1"), { recursive: true });

  const result = spawnSync(process.execPath, [SCRIPT, "--target", target, "--root", root, "--json"], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  const out = JSON.parse(result.stdout);
  assert.equal(out.repo_name, "%%%");
  assert.equal(out.repo_id, id);
  assert.match(out.repo_id, /^repo-[0-9a-f]{16}$/);
  assert.equal(out.run_dir, path.join(fs.realpathSync(root), id, "run-2"));
  assert.deepEqual(out.prior_runs, []);
  assert.deepEqual(out.incompatible_runs.map((p) => p.path), [path.join(fs.realpathSync(root), id, "run-1")]);
  assert.equal(fs.existsSync(out.run_dir), true);

  for (const argv of [["--target"], ["--root"], ["--what"]]) {
    const bad = spawnSync(process.execPath, [SCRIPT, ...argv], { encoding: "utf8" });
    assert.equal(bad.status, 2, argv.join(" "));
    assert.match(bad.stderr, /Usage:/);
  }
  const missing = spawnSync(process.execPath, [SCRIPT, "--target", path.join(root, "no-such-target")], { encoding: "utf8" });
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /cannot be resolved/);
});

test("SKILL.md and RECONNAISSANCE.md derive the output path and prior runs from the repository ID", () => {
  const skill = fs.readFileSync(path.join(__dirname, "SKILL.md"), "utf8");
  const recon = fs.readFileSync(path.join(__dirname, "RECONNAISSANCE.md"), "utf8");
  assert.ok(!/<repo-name>/.test(skill), "the raw repository name is still a path component in SKILL.md");
  assert.match(skill, /~\/security-audit-skill\/<repo-id>\/run-<N>/);
  assert.match(skill, /run-dir\.cjs/);
  assert.match(skill, /repo_id/);
  assert.ok(!/prior `coverage-ledger\.json` and `findings\.json` for the same repo\b/.test(recon), "prior runs are still matched by repository name in RECONNAISSANCE.md");
  assert.match(recon, /compatible/);
});
