const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const { SafeOpenError, UNSAFE_OPEN_ENV, createOpener, openWithoutFollowing, sameFile } = require("./safe-open.cjs");

const NO_FOLLOW_REFUSAL = "input: this platform cannot open files without following links (no O_NOFOLLOW). Run in Docker or WSL2, or pass --unsafe-open (SECURITY_AUDIT_UNSAFE_OPEN=1) to use a weaker check at your own risk.";
const POSIX_FLAGS = { O_RDONLY: 0, O_NOFOLLOW: 0x100, O_NONBLOCK: 0x800 };

function stat({ type = "file", dev = 1n, ino = 10n, birthtimeNs = 100n } = {}) {
  return {
    dev,
    ino,
    birthtimeNs,
    isFile: () => type === "file",
    isSymbolicLink: () => type === "link",
  };
}

// A scripted fs. lstat maps a path to one stat or to a list that it returns in
// order (the last one repeats). fstat maps the opened path to its stat.
function fakeFs({ constants = { O_RDONLY: 0 }, lstat = {}, fstat = {}, realpath = {}, openErrors = {} } = {}) {
  const calls = [];
  const queues = new Map(Object.entries(lstat).map(([file, value]) => [file, Array.isArray(value) ? [...value] : [value]]));
  const descriptors = new Map();
  let next = 3;
  const missing = (file) => Object.assign(new Error(`ENOENT: ${file}`), { code: "ENOENT" });
  return {
    calls,
    constants,
    descriptors,
    lstatSync(file, options) {
      calls.push(["lstat", file]);
      assert.deepEqual(options, { bigint: true });
      const queue = queues.get(file);
      if (!queue) throw missing(file);
      return queue.length > 1 ? queue.shift() : queue[0];
    },
    openSync(file, flags) {
      calls.push(["open", file, flags]);
      if (openErrors[file]) throw Object.assign(new Error(openErrors[file]), { code: openErrors[file] });
      if (!fstat[file]) throw missing(file);
      const descriptor = next++;
      descriptors.set(descriptor, file);
      return descriptor;
    },
    fstatSync(descriptor, options) {
      calls.push(["fstat", descriptor]);
      assert.deepEqual(options, { bigint: true });
      return fstat[descriptors.get(descriptor)];
    },
    closeSync(descriptor) {
      calls.push(["close", descriptor]);
      descriptors.delete(descriptor);
    },
    realpathSync(file) {
      calls.push(["realpath", file]);
      if (!realpath[file]) throw missing(file);
      return realpath[file];
    },
  };
}

function opener(fakes, { platform = "win32", env = {} } = {}) {
  const warnings = [];
  const pathModule = platform === "win32" ? path.win32 : path.posix;
  const open = createOpener({ fs: fakes, path: pathModule, platform, env, warn: (message) => warnings.push(message) });
  return { open: open.openWithoutFollowing, warnings };
}

function assertRefused(callback, pattern) {
  assert.throws(callback, (error) => error instanceof SafeOpenError && pattern.test(error.message));
}

const FILE = "C:\\audit\\findings.json";
const LINK = "C:\\audit\\link.json";

test("Windows: opens an unchanged regular file with lstat, open, fstat, and a second lstat", () => {
  const fakes = fakeFs({ lstat: { [FILE]: stat() }, fstat: { [FILE]: stat() } });
  const { open, warnings } = opener(fakes);
  const descriptor = open(FILE);
  assert.deepEqual(fakes.calls, [["lstat", FILE], ["open", FILE, 0], ["fstat", descriptor], ["lstat", FILE]]);
  assert.deepEqual(warnings, []);
  assert.equal(fakes.descriptors.size, 1);
});

test("Windows: refuses a file that changes between lstat and open or after open", () => {
  const cases = {
    "swap between lstat and open": { lstat: stat(), fstat: stat({ ino: 11n }) },
    "swap after open": { lstat: [stat(), stat({ ino: 11n })], fstat: stat() },
    "link after open": { lstat: [stat(), stat({ type: "link" })], fstat: stat() },
    "different dev": { lstat: stat(), fstat: stat({ dev: 2n }) },
    "different dev after open": { lstat: [stat(), stat({ dev: 2n })], fstat: stat() },
    "birthtime change": { lstat: stat(), fstat: stat({ birthtimeNs: 101n }) },
    "birthtime change after open": { lstat: [stat(), stat({ birthtimeNs: 101n })], fstat: stat() },
    "not a regular file once opened": { lstat: stat(), fstat: stat({ type: "directory" }) },
  };
  for (const [name, scripted] of Object.entries(cases)) {
    for (const unsafeOpen of [false, true]) {
      const fakes = fakeFs({ lstat: { [FILE]: scripted.lstat }, fstat: { [FILE]: scripted.fstat } });
      const { open } = opener(fakes);
      assertRefused(() => open(FILE, { unsafeOpen }), /^input changed while it was opened$/);
      assert.equal(fakes.descriptors.size, 0, `${name}: the descriptor is closed`);
    }
  }
});

test("sameFile: a dev of 0n is unknown; ino, birthtime, and a known dev must match", () => {
  assert.equal(sameFile(stat({ dev: 5n }), stat({ dev: 0n })), true);
  assert.equal(sameFile(stat({ dev: 0n }), stat({ dev: 5n })), true);
  assert.equal(sameFile(stat({ dev: 5n }), stat()), false);
  assert.equal(sameFile(stat({ dev: 5n, ino: 11n }), stat({ dev: 0n })), false);
  assert.equal(sameFile(stat({ dev: 5n, birthtimeNs: 101n }), stat({ dev: 0n })), false);
  assert.equal(sameFile(stat({ ino: 0n }), stat({ ino: 0n })), false);
});

// #240: Node 22.14 on Windows reports dev 0n from lstat and the volume serial from fstat.
test("Windows: accepts a file when lstat reports dev 0n and fstat the volume serial", () => {
  const lstat = stat({ dev: 0n });
  const fakes = fakeFs({ lstat: { [FILE]: lstat }, fstat: { [FILE]: stat({ dev: 5n }) } });
  assert.equal(fakes.descriptors.get(opener(fakes).open(FILE)), FILE);

  const refused = {
    "different ino": stat({ dev: 5n, ino: 11n }),
    "different birthtime": stat({ dev: 5n, birthtimeNs: 101n }),
  };
  for (const [name, fstat] of Object.entries(refused)) {
    const changed = fakeFs({ lstat: { [FILE]: lstat }, fstat: { [FILE]: fstat } });
    assertRefused(() => opener(changed).open(FILE), /^input changed while it was opened$/);
    assert.equal(changed.descriptors.size, 0, name);
  }
  const lstatDevChanged = fakeFs({ lstat: { [FILE]: [lstat, stat({ dev: 5n })] }, fstat: { [FILE]: stat({ dev: 5n }) } });
  assertRefused(() => opener(lstatDevChanged).open(FILE), /^input changed while it was opened$/);
});

test("Windows: refuses a file system that reports file ID 0 before it opens the file", () => {
  const fakes = fakeFs({ lstat: { [FILE]: stat({ ino: 0n }) }, fstat: { [FILE]: stat({ ino: 0n }) } });
  const { open } = opener(fakes);
  assertRefused(() => open(FILE, { unsafeOpen: true }), /reports no file ID, so the validator cannot check that it did not change; copy the file to a local drive, or run in WSL2 or Docker$/);
  assert.deepEqual(fakes.calls, [["lstat", FILE]]);
});

test("Windows: refuses device, \\\\?\\, and UNC paths without touching the file system", () => {
  for (const file of ["\\\\.\\pipe\\findings", "\\\\?\\C:\\audit\\findings.json", "\\\\server\\share\\findings.json", "//server/share/findings.json", "//./COM1"]) {
    const fakes = fakeFs();
    const { open } = opener(fakes);
    assertRefused(() => open(file, { unsafeOpen: true }), /must not be a device, UNC, or \\\\\?\\ path; copy the file to a local drive, or run in WSL2 or Docker$/);
    assert.deepEqual(fakes.calls, [], file);
  }
});

test("Windows: refuses a non-regular file even with the opt-in", () => {
  for (const type of ["directory", "fifo", "socket", "device"]) {
    const fakes = fakeFs({ lstat: { [FILE]: stat({ type }) }, fstat: { [FILE]: stat({ type }) } });
    const { open } = opener(fakes);
    assertRefused(() => open(FILE, { label: "source file", unsafeOpen: true }), /^source file must be a regular file$/);
    assert.deepEqual(fakes.calls, [["lstat", FILE]]);
  }
});

test("Windows: refuses a link or junction unless the user opts in", () => {
  const scripted = { lstat: { [LINK]: stat({ type: "link" }), [FILE]: stat() }, fstat: { [FILE]: stat() }, realpath: { [LINK]: FILE } };

  const refusedFakes = fakeFs(scripted);
  assertRefused(() => opener(refusedFakes).open(LINK), /^input must not be a symlink; use --unsafe-open \(SECURITY_AUDIT_UNSAFE_OPEN=1\)/);
  assert.deepEqual(refusedFakes.calls, [["lstat", LINK]]);

  for (const options of [{ call: { unsafeOpen: true } }, { call: {}, env: { [UNSAFE_OPEN_ENV]: "1" } }]) {
    const fakes = fakeFs(scripted);
    const { open, warnings } = opener(fakes, { env: options.env });
    const descriptor = open(LINK, options.call);
    assert.equal(fakes.descriptors.get(descriptor), FILE);
    assert.deepEqual(warnings, [`warning: input is a symlink; --unsafe-open (SECURITY_AUDIT_UNSAFE_OPEN=1) is set, so the validator reads its target ${JSON.stringify(FILE)}`]);
  }

  const otherValue = fakeFs(scripted);
  assertRefused(() => opener(otherValue, { env: { [UNSAFE_OPEN_ENV]: "yes" } }).open(LINK), /must not be a symlink/);
});

test("Windows: applies every check to the target of a followed link", () => {
  const targets = {
    "a UNC target": { realpath: "\\\\server\\share\\findings.json", pattern: /must not be a device, UNC/ },
    "a FIFO target": { lstat: stat({ type: "fifo" }), pattern: /must be a regular file/ },
    "a link target": { lstat: stat({ type: "link" }), pattern: /must not be a symlink/ },
    "a target that changes": { lstat: [stat(), stat({ ino: 12n })], pattern: /changed while it was opened/ },
  };
  for (const [name, target] of Object.entries(targets)) {
    const fakes = fakeFs({
      lstat: { [LINK]: stat({ type: "link" }), [FILE]: target.lstat || stat() },
      fstat: { [FILE]: stat() },
      realpath: { [LINK]: target.realpath || FILE },
    });
    assertRefused(() => opener(fakes).open(LINK, { unsafeOpen: true }), target.pattern);
    assert.equal(fakes.descriptors.size, 0, name);
  }
});

test("Windows: passes through a missing file as an ordinary error", () => {
  const { open } = opener(fakeFs());
  assert.throws(() => open(FILE), (error) => !(error instanceof SafeOpenError) && error.code === "ENOENT");
});

test("other platforms without O_NOFOLLOW fail closed unless the user opts in", () => {
  const scripted = { lstat: { "/audit/findings.json": stat() }, fstat: { "/audit/findings.json": stat() } };
  const fakes = fakeFs(scripted);
  const { open, warnings } = opener(fakes, { platform: "aix" });
  assertRefused(() => open("/audit/findings.json"), new RegExp(`^${NO_FOLLOW_REFUSAL.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`));
  assert.deepEqual(fakes.calls, []);
  assert.deepEqual(warnings, []);

  const labelled = fakeFs(scripted);
  assertRefused(() => opener(labelled, { platform: "aix" }).open("/audit/findings.json", { label: "source file" }), /^source file: this platform cannot open/);

  const nonBlockOnly = fakeFs({ ...scripted, constants: { O_RDONLY: 0, O_NOFOLLOW: 0x100 } });
  assertRefused(() => opener(nonBlockOnly, { platform: "aix" }).open("/audit/findings.json"), /without blocking on a FIFO \(no O_NONBLOCK\)/);
  const nonBlockWarned = opener(fakeFs({ ...scripted, constants: { O_RDONLY: 0, O_NOFOLLOW: 0x100 } }), { platform: "aix" });
  nonBlockWarned.open("/audit/findings.json", { unsafeOpen: true });
  assert.match(nonBlockWarned.warnings[0], /is set and this platform cannot open files without blocking on a FIFO \(no O_NONBLOCK\); the validator/);
});

test("other platforms without O_NOFOLLOW use the identity check with the opt-in and warn once", () => {
  const file = "/audit/findings.json";
  const fakes = fakeFs({ constants: { O_RDONLY: 0, O_NONBLOCK: 0x800 }, lstat: { [file]: stat() }, fstat: { [file]: stat() } });
  const { open, warnings } = opener(fakes, { platform: "aix", env: { [UNSAFE_OPEN_ENV]: "1" } });
  const first = open(file);
  open(file, { unsafeOpen: true });
  assert.deepEqual(fakes.calls.slice(0, 4), [["lstat", file], ["open", file, 0x800], ["fstat", first], ["lstat", file]]);
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /is set and this platform cannot open files without following links \(no O_NOFOLLOW\); the validator uses a weaker lstat and fstat check$/);

  const swapped = fakeFs({ lstat: { [file]: [stat(), stat({ ino: 11n })] }, fstat: { [file]: stat() } });
  assertRefused(() => opener(swapped, { platform: "aix" }).open(file, { unsafeOpen: true }), /changed while it was opened/);
  assert.equal(swapped.descriptors.size, 0);

  const fifo = fakeFs({ lstat: { [file]: stat({ type: "fifo" }) }, fstat: { [file]: stat({ type: "fifo" }) } });
  assertRefused(() => opener(fifo, { platform: "aix" }).open(file, { unsafeOpen: true }), /must be a regular file/);
  assert.equal(fifo.calls.some(([name]) => name === "open"), false);
});

test("POSIX: opens no-follow and nonblocking and requires a regular file", () => {
  const file = "/audit/findings.json";
  const fakes = fakeFs({ constants: POSIX_FLAGS, fstat: { [file]: stat() } });
  const { open } = opener(fakes, { platform: "linux" });
  const descriptor = open(file);
  assert.deepEqual(fakes.calls, [["open", file, 0x900], ["fstat", descriptor]]);

  const fifo = fakeFs({ constants: POSIX_FLAGS, fstat: { [file]: stat({ type: "fifo" }) } });
  assertRefused(() => opener(fifo, { platform: "linux" }).open(file, { unsafeOpen: true }), /must be a regular file/);
  assert.equal(fifo.descriptors.size, 0);
});

test("POSIX: refuses a symlink unless the user opts in, then opens the target no-follow", () => {
  const link = "/audit/link.json";
  const target = "/audit/target.json";
  const scripted = { constants: POSIX_FLAGS, openErrors: { [link]: "ELOOP" }, fstat: { [target]: stat() }, realpath: { [link]: target } };

  assertRefused(() => opener(fakeFs(scripted), { platform: "linux" }).open(link), /must not be a symlink; use --unsafe-open/);
  assertRefused(() => opener(fakeFs({ ...scripted, openErrors: { [link]: "EMLINK" } }), { platform: "freebsd" }).open(link), /must not be a symlink/);

  const fakes = fakeFs(scripted);
  const { open, warnings } = opener(fakes, { platform: "linux" });
  const descriptor = open(link, { unsafeOpen: true });
  assert.equal(fakes.descriptors.get(descriptor), target);
  assert.deepEqual(fakes.calls.slice(0, 3), [["open", link, 0x900], ["realpath", link], ["open", target, 0x900]]);
  assert.equal(warnings.length, 1);
  assert.ok(warnings[0].endsWith(JSON.stringify(target)));

  // A target that is a link again (a race) is refused.
  const raced = fakeFs({ ...scripted, openErrors: { [link]: "ELOOP", [target]: "ELOOP" } });
  assertRefused(() => opener(raced, { platform: "linux" }).open(link, { unsafeOpen: true }), /must not be a symlink/);
});

test("quotes control characters in a followed link target", () => {
  const target = "C:\\audit\\\u001b[31mred\u202e.json";
  const fakes = fakeFs({ lstat: { [LINK]: stat({ type: "link" }), [target]: stat() }, fstat: { [target]: stat() }, realpath: { [LINK]: target } });
  const { open, warnings } = opener(fakes);
  open(LINK, { unsafeOpen: true });
  assert.doesNotMatch(warnings[0], /[\u001b\u202e]/);
  assert.match(warnings[0], /\\u001b\[31mred\\u202e\.json"$/);
});

// The tests below use the real file system of the host.

function withTemporaryDirectory(callback) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "safe-open-"));
  try {
    return callback(directory);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

function readAndClose(descriptor) {
  try {
    return fs.readFileSync(descriptor, "utf8");
  } finally {
    fs.closeSync(descriptor);
  }
}

function silentOpener(options = {}) {
  const warnings = [];
  const open = createOpener({ env: {}, warn: (message) => warnings.push(message), ...options });
  return { open: open.openWithoutFollowing, warnings };
}

// The real fs without O_NOFOLLOW and O_NONBLOCK.
function flaglessFs() {
  const constants = { ...fs.constants };
  delete constants.O_NOFOLLOW;
  delete constants.O_NONBLOCK;
  return Object.create(fs, { constants: { value: constants } });
}

test("host: opens a regular file and refuses a directory", () => {
  withTemporaryDirectory((directory) => {
    const file = path.join(directory, "findings.json");
    fs.writeFileSync(file, "[]");
    assert.equal(readAndClose(openWithoutFollowing(file)), "[]");
    assertRefused(() => silentOpener().open(directory), /must be a regular file/);

    // The Windows identity check on the host file system.
    const windows = silentOpener({ fs: flaglessFs(), platform: "win32" });
    assert.equal(readAndClose(windows.open(file)), "[]");
    assertRefused(() => windows.open(directory), /must be a regular file/);

    // #240 on the host: lstat reports dev 0n, fstat the real dev.
    const devZeroFs = flaglessFs();
    devZeroFs.lstatSync = (...args) => Object.assign(fs.lstatSync(...args), { dev: 0n });
    assert.equal(readAndClose(silentOpener({ fs: devZeroFs, platform: "win32" }).open(file)), "[]");

    const other = silentOpener({ fs: flaglessFs(), platform: "aix" });
    assertRefused(() => other.open(file), /no O_NOFOLLOW/);
    assert.equal(readAndClose(other.open(file, { unsafeOpen: true })), "[]");
    assert.equal(other.warnings.length, 1);
  });
});

test("host: refuses a symlink unless the user opts in", (t) => {
  withTemporaryDirectory((directory) => {
    const file = path.join(directory, "target.json");
    const link = path.join(directory, "link.json");
    fs.writeFileSync(file, "[]");
    try {
      fs.symlinkSync(file, link);
    } catch (error) {
      t.skip(`this platform cannot create a symlink: ${error.code}`);
      return;
    }
    for (const options of [{}, { fs: flaglessFs(), platform: "win32" }]) {
      const { open, warnings } = silentOpener(options);
      assertRefused(() => open(link), /must not be a symlink/);
      assert.equal(readAndClose(open(link, { unsafeOpen: true })), "[]");
      assert.ok(warnings[0].endsWith(JSON.stringify(fs.realpathSync(file))));
    }
  });
});

test("host: refuses a FIFO and a link to a FIFO even with the opt-in", (t) => {
  if (process.platform === "win32") {
    t.skip("this platform has no FIFO files");
    return;
  }
  withTemporaryDirectory((directory) => {
    const fifo = path.join(directory, "findings.json");
    const link = path.join(directory, "link.json");
    const created = spawnSync("mkfifo", [fifo], { encoding: "utf8", timeout: 5000 });
    if (created.error || created.status !== 0) {
      t.skip("this platform cannot create a FIFO");
      return;
    }
    fs.symlinkSync(fifo, link);
    for (const options of [{}, { fs: flaglessFs(), platform: "aix" }, { fs: flaglessFs(), platform: "win32" }]) {
      const { open } = silentOpener(options);
      for (const file of [fifo, link]) assertRefused(() => open(file, { unsafeOpen: true }), /must be a regular file/);
    }
  });
});
