const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const { PromotionError, createPromoter, promoteArtifacts, validateAllowlist } = require("./promote-artifacts.cjs");
const { UNSAFE_OPEN_ENV } = require("./safe-open.cjs");
const { canonicalCoverageId, validateDocument } = require("./validate-coverage-ledger.cjs");

const promoterPath = path.join(__dirname, "promote-artifacts.cjs");
const validatorPath = path.join(__dirname, "validate-coverage-ledger.cjs");
const CLI_TIMEOUT_MS = 5000;

// Every test runs the lstat walk. On Linux with /proc/self/fd it also runs the
// descriptor-anchored walk, which the CLI uses there by default.
const MODES = [{ name: "walk", deps: { anchored: false } }];
if (createPromoter().checkSupport().mode === "anchored") MODES.unshift({ name: "anchored", deps: {} });

function withTemporaryDirectory(callback) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "promote-artifacts-"));
  try {
    return callback(directory);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

// Makes <directory>/scratch and <directory>/artifacts and writes the scratch files.
function layout(directory, files = {}) {
  const scratch = path.join(directory, "scratch");
  const artifacts = path.join(directory, "artifacts");
  fs.mkdirSync(scratch, { recursive: true });
  fs.mkdirSync(artifacts);
  for (const [relative, contents] of Object.entries(files)) {
    const file = path.join(scratch, ...relative.split("/"));
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, contents);
  }
  return { scratch, artifacts };
}

function allow(entries, maxTotal = 1024 * 1024) {
  return { max_total_bytes: maxTotal, files: entries.map(([file, maxBytes = 1024]) => ({ path: file, max_bytes: maxBytes })) };
}

function codes(result) {
  return Object.fromEntries(result.discarded.map((item) => [item.path, item.code]));
}

function listFiles(root) {
  const found = [];
  const visit = (directory, prefix) => {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) visit(path.join(directory, entry.name), relative);
      else found.push(relative);
    }
  };
  visit(root, "");
  return found.sort();
}

function symlinkOrSkip(t, target, linkPath, type) {
  try {
    fs.symlinkSync(target, linkPath, type);
    return true;
  } catch (error) {
    t.skip(`this platform cannot create a symlink: ${error.code}`);
    return false;
  }
}

function fifoOrSkip(t, fifoPath) {
  if (process.platform === "win32") {
    t.skip("this platform has no FIFO files");
    return false;
  }
  const created = spawnSync("mkfifo", [fifoPath], { encoding: "utf8", timeout: CLI_TIMEOUT_MS });
  if (created.error || created.status !== 0) {
    t.skip("this platform cannot create a FIFO");
    return false;
  }
  return true;
}

// An fs whose readSync runs mutate() once, after the first chunk of the copy.
function mutatingFs(mutate) {
  const wrapped = Object.create(fs);
  let done = false;
  wrapped.readSync = (...args) => {
    const count = fs.readSync(...args);
    if (!done) {
      done = true;
      mutate();
    }
    return count;
  };
  return wrapped;
}

// An fs without O_NOFOLLOW and O_NONBLOCK, as on Windows or another platform that lacks them.
function fsWithoutOpenFlags() {
  const constants = Object.assign({}, fs.constants);
  delete constants.O_NOFOLLOW;
  delete constants.O_NONBLOCK;
  const limited = Object.create(fs);
  Object.defineProperty(limited, "constants", { value: Object.freeze(constants), enumerable: true });
  return limited;
}

function cli(args, env = {}) {
  const childEnv = Object.assign({}, process.env, env);
  delete childEnv[UNSAFE_OPEN_ENV];
  Object.assign(childEnv, env);
  return spawnSync(process.execPath, [promoterPath, ...args], { encoding: "utf8", timeout: CLI_TIMEOUT_MS, env: childEnv });
}

for (const mode of MODES) {
  const promoter = createPromoter(mode.deps);

  test(`${mode.name}: promotes allowlisted regular files byte-identical with one link`, () => {
    withTemporaryDirectory((directory) => {
      const binary = Buffer.from([0, 1, 2, 255, 254, 10, 13]);
      const large = Buffer.alloc(200 * 1024, 7);
      const { scratch, artifacts } = layout(directory, {
        "result.txt": "evidence\n",
        "logs/deep/run.bin": binary,
        "large.bin": large,
        "empty.txt": "",
        "not-listed.txt": "stays in scratch\n",
      });
      const result = promoter.promoteArtifacts(scratch, artifacts, allow([
        ["result.txt"], ["logs/deep/run.bin"], ["large.bin", large.length], ["empty.txt", 0],
      ]));
      assert.deepEqual(result.discarded, []);
      assert.equal(result.ok, true);
      assert.equal(result.totalBytes, 9 + binary.length + large.length);
      assert.deepEqual(listFiles(artifacts), ["empty.txt", "large.bin", "logs/deep/run.bin", "result.txt"]);
      for (const relative of listFiles(artifacts)) {
        const promoted = path.join(artifacts, ...relative.split("/"));
        assert.deepEqual(fs.readFileSync(promoted), fs.readFileSync(path.join(scratch, ...relative.split("/"))));
        assert.equal(fs.lstatSync(promoted).nlink, 1, relative);
        assert.equal(fs.lstatSync(promoted).isFile(), true, relative);
      }
    });
  });

  test(`${mode.name}: discards a symlinked scratch entry, scratch directory, artifacts directory, or destination`, (t) => {
    withTemporaryDirectory((directory) => {
      const { scratch, artifacts } = layout(directory, { "real.txt": "inside\n", "sub/ok.txt": "ok\n" });
      const outside = path.join(directory, "outside");
      fs.mkdirSync(outside);
      fs.writeFileSync(path.join(outside, "secret.txt"), "outside\n");
      if (!symlinkOrSkip(t, path.join(outside, "secret.txt"), path.join(scratch, "leaf.txt"), "file")) return;
      fs.symlinkSync("real.txt", path.join(scratch, "alias.txt"), "file");
      fs.symlinkSync(outside, path.join(scratch, "linked-dir"), "dir");
      fs.symlinkSync(outside, path.join(artifacts, "sub"), "dir");
      fs.mkdirSync(path.join(scratch, "dest"));
      fs.writeFileSync(path.join(scratch, "dest", "planted.txt"), "planted\n");
      fs.mkdirSync(path.join(artifacts, "dest"));
      fs.symlinkSync(path.join(outside, "secret.txt"), path.join(artifacts, "dest", "planted.txt"), "file");

      const result = promoter.promoteArtifacts(scratch, artifacts, allow([
        ["leaf.txt"], ["alias.txt"], ["linked-dir/secret.txt"], ["sub/ok.txt"], ["dest/planted.txt"],
      ]));
      assert.equal(result.ok, false);
      assert.deepEqual(result.promoted, []);
      assert.deepEqual(codes(result), {
        "leaf.txt": "SYMLINK_REJECTED",
        "alias.txt": "SYMLINK_REJECTED",
        "linked-dir/secret.txt": "SYMLINK_REJECTED",
        "sub/ok.txt": "SYMLINK_REJECTED",
        "dest/planted.txt": "DESTINATION_EXISTS",
      });
      assert.deepEqual(fs.readdirSync(outside), ["secret.txt"]);
      assert.equal(fs.readFileSync(path.join(outside, "secret.txt"), "utf8"), "outside\n");
    });
  });

  test(`${mode.name}: discards a hard-linked scratch entry`, () => {
    withTemporaryDirectory((directory) => {
      const { scratch, artifacts } = layout(directory, { "original.txt": "linked\n" });
      fs.linkSync(path.join(scratch, "original.txt"), path.join(scratch, "linked.txt"));
      const result = promoter.promoteArtifacts(scratch, artifacts, allow([["linked.txt"], ["original.txt"]]));
      assert.deepEqual(codes(result), { "linked.txt": "HARD_LINK_REJECTED", "original.txt": "HARD_LINK_REJECTED" });
      assert.deepEqual(listFiles(artifacts), []);
    });
  });

  test(`${mode.name}: discards a FIFO without blocking, and a directory`, (t) => {
    withTemporaryDirectory((directory) => {
      const { scratch, artifacts } = layout(directory);
      fs.mkdirSync(path.join(scratch, "folder"));
      if (!fifoOrSkip(t, path.join(scratch, "pipe"))) return;
      const result = promoter.promoteArtifacts(scratch, artifacts, allow([["pipe"], ["folder"]]));
      assert.deepEqual(codes(result), { pipe: "NOT_REGULAR_FILE", folder: "NOT_REGULAR_FILE" });
      assert.deepEqual(listFiles(artifacts), []);
    });
  });

  test(`${mode.name}: enforces the per-file and cumulative byte limits`, () => {
    withTemporaryDirectory((directory) => {
      const { scratch, artifacts } = layout(directory, { "a.txt": "12345", "b.txt": "12345", "c.txt": "123456" });
      const result = promoter.promoteArtifacts(scratch, artifacts, allow([["a.txt", 5], ["b.txt", 5], ["c.txt", 5]], 8));
      assert.deepEqual(result.promoted, [{ path: "a.txt", bytes: 5 }]);
      assert.deepEqual(codes(result), { "b.txt": "TOTAL_TOO_LARGE", "c.txt": "FILE_TOO_LARGE" });
      assert.deepEqual(listFiles(artifacts), ["a.txt"]);
    });
  });

  test(`${mode.name}: discards an entry that grows or shrinks during the copy and removes the partial destination`, () => {
    for (const [name, mutate] of [
      ["grows", (file) => fs.appendFileSync(file, "more")],
      ["shrinks", (file) => fs.truncateSync(file, 1)],
    ]) {
      withTemporaryDirectory((directory) => {
        const { scratch, artifacts } = layout(directory, { "out/result.txt": "evidence\n" });
        const file = path.join(scratch, "out", "result.txt");
        const mutating = createPromoter(Object.assign({}, mode.deps, { fs: mutatingFs(() => mutate(file)) }));
        const result = mutating.promoteArtifacts(scratch, artifacts, allow([["out/result.txt"]]));
        assert.deepEqual(codes(result), { "out/result.txt": "SOURCE_CHANGED" }, name);
        assert.deepEqual(listFiles(artifacts), [], name);
      });
    }
  });

  test(`${mode.name}: never overwrites an existing destination`, () => {
    withTemporaryDirectory((directory) => {
      const { scratch, artifacts } = layout(directory, { "result.txt": "new\n" });
      fs.writeFileSync(path.join(artifacts, "result.txt"), "old\n");
      const result = promoter.promoteArtifacts(scratch, artifacts, allow([["result.txt"]]));
      assert.deepEqual(codes(result), { "result.txt": "DESTINATION_EXISTS" });
      assert.equal(fs.readFileSync(path.join(artifacts, "result.txt"), "utf8"), "old\n");
    });
  });

  test(`${mode.name}: refuses the same directory for both roots, a symlinked root, and a missing root`, (t) => {
    withTemporaryDirectory((directory) => {
      const { scratch, artifacts } = layout(directory, { "result.txt": "x\n" });
      const same = promoter.promoteArtifacts(scratch, scratch, allow([["result.txt"]]));
      assert.deepEqual(same.errors, ["scratch and artifacts roots must be different directories"]);
      const missing = promoter.promoteArtifacts(path.join(directory, "absent"), artifacts, allow([["result.txt"]]));
      assert.deepEqual(missing.errors, ["scratch root could not be opened as a directory"]);
      if (!symlinkOrSkip(t, artifacts, path.join(directory, "artifacts-link"), "dir")) return;
      const linked = promoter.promoteArtifacts(scratch, path.join(directory, "artifacts-link"), allow([["result.txt"]]));
      assert.deepEqual(linked.errors, ["artifacts root must not be a symlink"]);
      assert.deepEqual(listFiles(artifacts), []);
    });
  });
}

test("walk: discards an entry that is replaced during the copy", (t) => {
  if (process.platform === "win32") {
    t.skip("Windows does not replace a file that is open");
    return;
  }
  withTemporaryDirectory((directory) => {
    const { scratch, artifacts } = layout(directory, { "result.txt": "evidence\n", "other.txt": "swapped\n" });
    const swap = () => fs.renameSync(path.join(scratch, "other.txt"), path.join(scratch, "result.txt"));
    const promoter = createPromoter({ anchored: false, fs: mutatingFs(swap) });
    const result = promoter.promoteArtifacts(scratch, artifacts, allow([["result.txt"]]));
    assert.deepEqual(codes(result), { "result.txt": "SOURCE_CHANGED" });
    assert.deepEqual(listFiles(artifacts), []);
  });
});

test("Windows works by default; another platform without O_NOFOLLOW needs --unsafe-open", (t) => {
  withTemporaryDirectory((directory) => {
    const { scratch, artifacts } = layout(directory, { "result.txt": "evidence\n", "original.txt": "linked\n" });
    fs.linkSync(path.join(scratch, "original.txt"), path.join(scratch, "linked.txt"));
    const entries = allow([["result.txt"], ["linked.txt"]]);

    const windows = createPromoter({ fs: fsWithoutOpenFlags(), platform: "win32", env: {}, warn: () => assert.fail("no warning on Windows") });
    assert.equal(windows.checkSupport().supported, true);
    const onWindows = windows.promoteArtifacts(scratch, artifacts, entries);
    assert.deepEqual(onWindows.promoted, [{ path: "result.txt", bytes: 9 }]);
    assert.deepEqual(codes(onWindows), { "linked.txt": "HARD_LINK_REJECTED" });
    fs.rmSync(path.join(artifacts, "result.txt"));

    const warnings = [];
    const other = createPromoter({ fs: fsWithoutOpenFlags(), platform: "aix", env: {}, warn: (message) => warnings.push(message) });
    const refused = other.checkSupport();
    assert.equal(refused.supported, false);
    assert.match(refused.reason, /no O_NOFOLLOW\)\. Run in Docker or WSL2, or pass --unsafe-open \(SECURITY_AUDIT_UNSAFE_OPEN=1\)/);
    const notRun = other.promoteArtifacts(scratch, artifacts, entries);
    assert.deepEqual(notRun.errors, [refused.reason]);
    assert.deepEqual(listFiles(artifacts), []);

    const optedIn = other.promoteArtifacts(scratch, artifacts, entries, { unsafeOpen: true });
    assert.deepEqual(optedIn.promoted, [{ path: "result.txt", bytes: 9 }]);
    assert.deepEqual(codes(optedIn), { "linked.txt": "HARD_LINK_REJECTED" });
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /^warning: --unsafe-open \(SECURITY_AUDIT_UNSAFE_OPEN=1\) is set/);
    fs.rmSync(path.join(artifacts, "result.txt"));

    const byEnv = createPromoter({ fs: fsWithoutOpenFlags(), platform: "aix", env: { [UNSAFE_OPEN_ENV]: "1" }, warn: () => {} });
    assert.deepEqual(byEnv.promoteArtifacts(scratch, artifacts, entries).promoted, [{ path: "result.txt", bytes: 9 }]);
    fs.rmSync(path.join(artifacts, "result.txt"));

    // The opt-in weakens the check; it never promotes a symlink.
    if (!symlinkOrSkip(t, path.join(scratch, "result.txt"), path.join(scratch, "alias.txt"), "file")) return;
    const linked = other.promoteArtifacts(scratch, artifacts, allow([["alias.txt"]]), { unsafeOpen: true });
    assert.deepEqual(codes(linked), { "alias.txt": "SYMLINK_REJECTED" });
    assert.deepEqual(listFiles(artifacts), []);
  });
});

test("validateAllowlist accepts a valid allowlist and rejects malformed, unsafe, or duplicate entries", () => {
  assert.deepEqual(validateAllowlist(allow([["a.txt"], ["logs/b.txt", 0]])), []);
  assert.deepEqual(validateAllowlist([]), ["$: expected an object with max_total_bytes and files"]);
  assert.deepEqual(validateAllowlist({ max_total_bytes: -1, files: {}, extra: 1 }), [
    '$: unexpected property "extra"',
    "$.max_total_bytes: expected a non-negative safe integer",
    "$.files: expected an array",
  ]);
  const unsafe = ["", "/etc/passwd", "../up.txt", "a/../b", "./a", "a//b", "C:/x", "a\\b", "~/x", "con", "dir/nul.txt", "trailing.", " lead"];
  for (const value of unsafe) {
    assert.deepEqual(validateAllowlist({ max_total_bytes: 10, files: [{ path: value, max_bytes: 1 }] }), [
      '$.files[0].path: expected a safe relative path (no absolute, empty, ".", "..", or reserved component)',
    ], JSON.stringify(value));
  }
  assert.deepEqual(validateAllowlist({ max_total_bytes: 10, files: [
    { path: "a.txt", max_bytes: 1 },
    { path: "A.TXT", max_bytes: 1 },
    { path: "b.txt", max_bytes: 11, mode: 7 },
    "c.txt",
  ] }), [
    '$.files[1].path: duplicate path "A.TXT"',
    '$.files[2]: unexpected property "mode"',
    "$.files[2].max_bytes: exceeds max_total_bytes",
    "$.files[3]: expected an object with path and max_bytes",
  ]);
  assert.ok(promoteArtifacts("x", "y", { max_total_bytes: 1, files: [{ path: "..", max_bytes: 1 }] }).errors.length === 1);
  assert.ok(new PromotionError("CODE", "message") instanceof Error);
});

test("CLI: --check, usage, promotion, and a promoted artifact that passes the ledger validator", () => {
  const check = cli(["--check"]);
  assert.equal(check.status, 0, check.stderr);
  assert.match(check.stdout, /^PASS: artifact promotion can run \((anchored|walk): /);

  for (const args of [[], ["--check", "extra"], ["a", "b"], ["a", "b", "c", "d"], ["-x", "b", "c"]]) {
    const usage = cli(args);
    assert.equal(usage.status, 1, JSON.stringify(args));
    assert.match(usage.stderr, /^Usage: node promote-artifacts\.cjs/, JSON.stringify(args));
  }

  withTemporaryDirectory((directory) => {
    const agent = path.join(directory, "agents", "hunter-1");
    const { scratch, artifacts } = layout(agent, { "out/result.txt": "evidence\n", "big.txt": "too big\n" });
    const allowlist = path.join(directory, "allowlist.json");
    fs.writeFileSync(allowlist, JSON.stringify(allow([["out/result.txt"], ["big.txt", 2]])));
    const result = cli([scratch, artifacts, allowlist]);
    assert.equal(result.status, 1, result.stderr);
    assert.equal(result.stdout, 'PROMOTED: "out/result.txt" (9 bytes)\n');
    assert.equal(result.stderr, 'DISCARDED: "big.txt": FILE_TOO_LARGE: scratch entry exceeds its limit of 2 bytes\nFAIL: 1 entry(ies) discarded\n');

    fs.writeFileSync(path.join(directory, "bad.json"), "{");
    const bad = cli([scratch, artifacts, path.join(directory, "bad.json")]);
    assert.equal(bad.status, 1);
    assert.match(bad.stderr, /^Failed to read allowlist: /);

    // The promoted file is what a local check links in the coverage ledger.
    const refs = { surface: "src/router.ts#POST /users/:id", boundary: "src/authz.ts#requireOwner", subsystem: "packages/api", attack_class: "ATTACK-CLASSES.md#Access control" };
    const unit = {
      coverage_id: canonicalCoverageId(refs), canonical_refs: refs, surface: "Update-user route", boundary: "Object ownership",
      subsystem: "API", attack_class: "Access control", starting_paths: ["src/router.ts"], ordinary_attack_class_block: "ATTACK-CLASSES.md#Access control",
      selected_companion_blocks: [], excluded_blocks: [], prior_status: "new", attempts: [], wave: 1, status: "covered", agent_id: "hunter-1",
      reviewed_paths: ["src/router.ts"], result_fingerprints: [], unresolved: [],
      local_checks: [{ agent_id: "hunter-1", reviewed_paths: ["src/router.ts"], invariant: "Only the owner can update the user.", method: "local",
        result: "The bounded fixture accepted the other owner's object.", artifact: "agents/hunter-1/artifacts/out/result.txt" }],
    };
    assert.deepEqual(validateDocument([unit], directory), []);
    const ledger = path.join(directory, "coverage-ledger.json");
    fs.writeFileSync(ledger, JSON.stringify([unit]));
    const validated = spawnSync(process.execPath, [validatorPath, ledger], { encoding: "utf8", timeout: CLI_TIMEOUT_MS });
    assert.equal(validated.status, 0, validated.stderr);
  });
});
