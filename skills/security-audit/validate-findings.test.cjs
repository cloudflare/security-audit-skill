const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const schema = require("./report-schema.json");
const {
  LIMITS,
  collect,
  collectSchemaErrors,
  validateDocument,
} = require("./validate-findings.cjs");

const validatorPath = path.join(__dirname, "validate-findings.cjs");
const CLI_TIMEOUT_MS = 5000;
const HOSTILE_CLI_TIMEOUT_MS = 15000;
// Preload source that hides O_NOFOLLOW and O_NONBLOCK from the validator and
// reports the given process.platform, as on a platform that does not define them.
const hideOpenFlagsPreload = (platform) => `
Object.defineProperty(process, "platform", { value: ${JSON.stringify(platform)} });
const Module = require("node:module");
const realFs = require("node:fs");
const constants = Object.assign({}, realFs.constants);
delete constants.O_NOFOLLOW;
delete constants.O_NONBLOCK;
const limitedFs = Object.create(realFs);
Object.defineProperty(limitedFs, "constants", { value: Object.freeze(constants), enumerable: true });
const load = Module._load;
Module._load = function (request, ...rest) {
  return request === "fs" || request === "node:fs" ? limitedFs : load.call(this, request, ...rest);
};
`;
const UNSAFE_OPEN_ENV = "SECURITY_AUDIT_UNSAFE_OPEN";
const NO_FOLLOW_REFUSAL = "input: this platform cannot open files without following links (no O_NOFOLLOW). Run in Docker or WSL2, or pass --unsafe-open (SECURITY_AUDIT_UNSAFE_OPEN=1) to use a weaker check at your own risk.";
const TERMINAL_CONTROL_PAYLOAD = "\u001b\u0007\u0085\u202e\u034f\ufe0f";
const TERMINAL_CONTROL_BYTES = [
  Buffer.from([0x1b]),
  Buffer.from([0x07]),
  Buffer.from("\u0085"),
  Buffer.from("\u202e"),
  Buffer.from("\u034f"),
  Buffer.from("\ufe0f"),
];

function source(kind = "entrypoint", file = "src/handler.c", line = 10) {
  return { kind, file, line, scope: "handle", description: "Attacker data reaches the operation." };
}

function evidence(file = "src/handler.c", line = 10) {
  return { file, line, description: "The source performs the operation without the required check." };
}

function confirmed() {
  return {
    verdict: "confirmed",
    fingerprint: "src-handler-missing-check",
    title: "Missing ownership check",
    description: "An attacker can reach an operation without the intended ownership check.",
    root_cause: "handle omits the ownership check before changing the object.",
    intended_behavior: "Only the object's owner can change it.",
    trace: [source("entrypoint"), source("propagation", "src/model.c", 20), source("sink", "src/store.c", 30)],
    evidence: [evidence()],
    conditions: [],
    execution: {
      attacker_perspective: "An unprivileged remote user with their own account.",
      payloads: ["An object identifier owned by another user."],
      instructions: ["Submit the identifier through the public operation."],
      observed_result: "The other user's object changes.",
    },
    remediation: { strategy: "Check ownership before the state change." },
    severity: {
      likelihood: { score: "medium", reason: "The operation is directly reachable." },
      impact: { score: "medium", reason: "The attacker changes one protected object." },
      overall_severity: "medium",
    },
    confidence: { score: "high", reason: "The source path and result were reproduced." },
  };
}

function needsValidation() {
  return {
    verdict: "needs_validation",
    fingerprint: "src-parser-size-hypothesis",
    title: "Unchecked parsed size",
    description: "A parsed size may reach an allocation without a limit.",
    claimed_root_cause: "parse_size may pass an unbounded value to allocate.",
    trace: [source()],
    evidence: [evidence()],
    blockers: ["The generated parser source is absent from this checkout."],
    validation_plan: {
      local: "Generate the parser and submit the smallest input that exceeds the documented limit.",
      deployment: "In an approved test deployment, confirm the request reaches the generated parser and record the bounded observable result.",
    },
  };
}

function rejected() {
  return {
    verdict: "rejected",
    fingerprint: "src-router-auth-bypass",
    title: "Authorization bypass in router",
    description: "The candidate claimed a route bypassed authorization.",
    claimed_root_cause: "dispatch was claimed to skip the authorization wrapper.",
    trace: [source("sink")],
    evidence: [evidence()],
    reason: "All routes pass through the authorization wrapper before dispatch.",
  };
}

function errorsFor(value) {
  return validateDocument(value, schema);
}

// The child environment never inherits the opt-in from the test environment.
function childEnv(extra = {}) {
  const env = { ...process.env };
  delete env[UNSAFE_OPEN_ENV];
  return { ...env, ...extra };
}

function runCli(contents, options = {}) {
  const { args = [], nodeArgs = [], env = {}, timeout = CLI_TIMEOUT_MS } = options;
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "validate-findings-"));
  const findingsPath = path.join(directory, "findings.json");
  try {
    fs.writeFileSync(findingsPath, contents);
    return spawnSync(process.execPath, [...nodeArgs, validatorPath, ...args, findingsPath], {
      encoding: "utf8",
      env: childEnv(env),
      timeout,
    });
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

function runValidator(args, options = {}) {
  const { nodeArgs = [], env = {}, timeout = CLI_TIMEOUT_MS } = options;
  return spawnSync(process.execPath, [...nodeArgs, validatorPath, ...args], {
    encoding: "utf8",
    env: childEnv(env),
    timeout,
  });
}

function withTemporaryDirectory(prefix, callback) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    return callback(directory);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

function writeFiles(directory, files) {
  for (const [name, contents] of Object.entries(files)) {
    const target = path.join(directory, ...name.split("/"));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, contents);
  }
}

// Source files that hold every location of confirmed(), each on its last line.
function sourceFiles() {
  return {
    "src/handler.c": "line\n".repeat(10),
    "src/model.c": "line\n".repeat(20),
    "src/store.c": "line\n".repeat(30),
  };
}

function withRepository(files, callback) {
  return withTemporaryDirectory("validate-findings-repo-", (directory) => {
    writeFiles(directory, files);
    return callback(directory);
  });
}

function symlinkOrSkip(t, target, linkPath) {
  try {
    fs.symlinkSync(target, linkPath);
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

// The default platform "aix" stands for any platform other than Windows.
function writeHideOpenFlagsPreload(directory, platform = "aix") {
  const preloadPath = path.join(directory, `hide-open-flags-${platform}.cjs`);
  fs.writeFileSync(preloadPath, hideOpenFlagsPreload(platform));
  const probe = spawnSync(process.execPath, [
    "--require", preloadPath, "-e",
    "const { constants } = require('node:fs'); console.log(typeof constants.O_NOFOLLOW, typeof constants.O_NONBLOCK, typeof constants.O_RDONLY, process.platform);",
  ], { encoding: "utf8", timeout: CLI_TIMEOUT_MS });
  assert.equal(probe.stdout, `undefined undefined number ${platform}\n`, cliOutput(probe));
  return ["--require", preloadPath];
}

function cliOutput(result) {
  return `${result.stdout}${result.stderr}`;
}

function assertNoInjectedControlBytes(output) {
  const bytes = Buffer.isBuffer(output) ? output : Buffer.from(output, "utf8");
  for (const marker of TERMINAL_CONTROL_BYTES) {
    assert.equal(bytes.indexOf(marker), -1, `found raw control bytes ${marker.toString("hex")}`);
  }
}

function producerShapedFindings() {
  const demonstrated = confirmed();
  demonstrated.conditions = [{
    kind: "authentication_level",
    description: "The attacker needs a normal account.",
  }];
  demonstrated.execution.payloads = ["", " \t\r\n", "\u0000\u001f\u007f", "\u034f", "\ufe0f", "\ud800", "\udc00", "[{,}]\\\""];
  demonstrated.remediation.code_changes = [{
    file_name: "src/handler.c",
    fixed_code: "",
  }];

  const blocked = needsValidation();
  delete blocked.validation_plan.deployment;

  return [demonstrated, blocked, rejected()];
}

function rejectMutation(factory, mutate) {
  const value = factory();
  mutate(value);
  assert.notEqual(errorsFor([value]).length, 0);
}

test("schema is an actual top-level array with exactly three branches", () => {
  assert.equal(schema.type, "array");
  assert.equal(schema.items.oneOf.length, 3);
  assert.deepEqual(schema.items.oneOf.map((branch) => branch.properties.verdict.const), [
    "confirmed", "needs_validation", "rejected",
  ]);
  const confirmedSchema = schema.items.oneOf[0].properties;
  assert.equal(confirmedSchema.title.visibleContent, true);
  assert.equal(confirmedSchema.execution.properties.payloads.items.minLength, undefined);
  assert.equal(confirmedSchema.execution.properties.payloads.items.visibleContent, undefined);
  assert.equal(confirmedSchema.remediation.properties.code_changes.items.properties.fixed_code.minLength, undefined);
});

test("accepts a producer-shaped findings document through the CLI", () => {
  const result = runCli(JSON.stringify(producerShapedFindings()));
  assert.equal(result.status, 0, cliOutput(result));
  assert.match(result.stdout, /PASS: 3 findings valid/);
});

test("accepts empty output and each complete branch", () => {
  assert.deepEqual(errorsFor([]), []);
  assert.deepEqual(errorsFor([confirmed(), needsValidation(), rejected()]), []);
  const localOnly = needsValidation();
  delete localOnly.validation_plan.deployment;
  assert.deepEqual(errorsFor([localOnly]), []);
  const deploymentOnly = needsValidation();
  delete deploymentOnly.validation_plan.local;
  assert.deepEqual(errorsFor([deploymentOnly]), []);
});

test("allows a one-line finding trace", () => {
  const finding = confirmed();
  finding.trace = [source("entrypoint")];
  assert.deepEqual(errorsFor([finding]), []);
});

test("bounds source line numbers from above", () => {
  // The schema only bounds `line` from below, and Number.isInteger is true for
  // 1e21 and 1e308, so without an upper bound a finding can claim a line no
  // file has and JSON re-serializes it in exponential form.
  for (const line of [LIMITS.sourceLine + 1, Number.MAX_SAFE_INTEGER, 1e21, 1e308]) {
    rejectMutation(confirmed, (finding) => { finding.trace[0].line = line; });
    rejectMutation(confirmed, (finding) => { finding.evidence[0].line = line; });
  }
});

test("allows source line numbers up to the limit", () => {
  for (const line of [1, 2, LIMITS.sourceLine]) {
    const finding = confirmed();
    finding.trace[0].line = line;
    finding.evidence[0].line = line;
    assert.deepEqual(errorsFor([finding]), []);
  }
});

test("a bounded line number survives a JSON round trip as an integer", () => {
  const finding = confirmed();
  finding.trace[0].line = LIMITS.sourceLine;
  assert.deepEqual(errorsFor([finding]), []);
  assert.equal(JSON.stringify(finding.trace[0].line), String(LIMITS.sourceLine));
  assert.ok(!JSON.stringify(finding.trace[0].line).includes("e"));
});

test("rejects empty required content", () => {
  const cases = [
    [confirmed, (finding) => { finding.title = ""; }],
    [confirmed, (finding) => { finding.title = "   "; }],
    [confirmed, (finding) => { finding.evidence = []; }],
    [confirmed, (finding) => { finding.execution.payloads = []; }],
    [confirmed, (finding) => { finding.execution.instructions = []; }],
    [confirmed, (finding) => { finding.execution.observed_result = ""; }],
    [confirmed, (finding) => { finding.remediation.strategy = ""; }],
    [needsValidation, (finding) => { finding.blockers = []; }],
    [needsValidation, (finding) => { finding.validation_plan = {}; }],
    [needsValidation, (finding) => { finding.validation_plan = { local: " " }; }],
    [rejected, (finding) => { finding.claimed_root_cause = ""; }],
  ];
  for (const [factory, mutate] of cases) rejectMutation(factory, mutate);
});

test("preserves exact payload and replacement-code strings", () => {
  const finding = confirmed();
  const payloads = ["", " \t\r\n", "\u0000\u001f\u007f", "\u034f", "\ufe0f", "\ud800", "\udc00"];
  const fixedCode = "\u0000 \t\r\n\u001f\u007f\u034f\ufe0f\ud800x\udc00";
  finding.execution.payloads = payloads.slice();
  finding.remediation.code_changes = [{ file_name: "src/handler.c", fixed_code: fixedCode }];

  assert.deepEqual(errorsFor([finding]), []);
  assert.deepEqual(finding.execution.payloads, payloads);
  assert.equal(finding.remediation.code_changes[0].fixed_code, fixedCode);
});

test("rejects invalid scalars and whitespace, control, format, or default-ignorable prose", () => {
  for (const invisible of ["\u0000\t\r\n\u001f\u007f\u200b", "\u034f", "\ufe0f", "\ud800", "\udc00", "visible\ud800"]) {
    const cases = [
      [confirmed, (finding) => { finding.title = invisible; }],
      [confirmed, (finding) => { finding.trace[0].scope = invisible; }],
      [confirmed, (finding) => { finding.evidence[0].description = invisible; }],
      [confirmed, (finding) => { finding.execution.instructions = [invisible]; }],
      [confirmed, (finding) => { finding.remediation.strategy = invisible; }],
      [confirmed, (finding) => { finding.severity.impact.reason = invisible; }],
      [confirmed, (finding) => { finding.confidence.reason = invisible; }],
      [needsValidation, (finding) => { finding.blockers = [invisible]; }],
      [needsValidation, (finding) => { finding.validation_plan = { local: invisible }; }],
      [rejected, (finding) => { finding.reason = invisible; }],
    ];
    for (const [factory, mutate] of cases) rejectMutation(factory, mutate);
  }
});

test("quotes input-derived controls in direct validation values and paths", () => {
  const finding = confirmed();
  finding.trace[0].kind = `invalid-${TERMINAL_CONTROL_PAYLOAD}`;
  finding.execution[`extra-${TERMINAL_CONTROL_PAYLOAD}`] = "value";

  const cyclic = {};
  cyclic[`path-${TERMINAL_CONTROL_PAYLOAD}`] = cyclic;
  const output = [
    ...errorsFor([finding]),
    ...collect(cyclic, { type: "object" }, "$input"),
  ].join("\n");

  for (const escaped of ["\\u001b", "\\u0007", "\\u0085", "\\u202e", "\\u034f", "\\ufe0f"]) {
    assert(output.includes(escaped), `missing escaped diagnostic ${escaped}`);
  }
  assertNoInjectedControlBytes(output);
});

test("rejects line zero", () => {
  rejectMutation(confirmed, (finding) => { finding.trace[0].line = 0; });
  rejectMutation(rejected, (finding) => { finding.evidence[0].line = 0; });
});

test("does not treat inherited or Object-prototype properties as schema properties", () => {
  rejectMutation(confirmed, (finding) => { finding.constructor = "not allowed"; });
  const inherited = Object.create({ verdict: "confirmed" });
  assert(errorsFor([inherited]).some((error) => error.includes("exactly one")));
  assert(collect(Object.create({ constructor: "inherited" }), {
    type: "object",
    properties: { constructor: { type: "string" } },
    required: ["constructor"],
    additionalProperties: false,
  }).some((error) => error.includes("missing required")));
});

test("oneOf requires exactly one passing branch", () => {
  assert(collect("value", { oneOf: [{ type: "string" }, { minLength: 1 }] }, "$test")
    .some((error) => error.includes("matched 2")));
  assert(collect(7, { oneOf: [{ type: "string" }, { minimum: 10 }] }, "$test")
    .some((error) => error.includes("matched 0")));
});

test("names the verdict when a record matches no verdict branch", () => {
  const allowed = "(expected one of \"confirmed\", \"needs_validation\", \"rejected\")";
  for (const verdict of ["Rejected", "false_positive", 7, null]) {
    const record = rejected();
    record.verdict = verdict;
    const errors = errorsFor([record]);
    assert(errors.some((error) => error.includes("matched 0")));
    assert(errors.some((error) => error.startsWith("$[0].verdict: invalid value ") && error.endsWith(allowed)),
      `no verdict diagnostic for ${JSON.stringify(verdict)}`);
  }

  const missing = rejected();
  delete missing.verdict;
  assert(errorsFor([missing]).includes("$[0]: missing required field \"verdict\""));

  const mismatched = rejected();
  mismatched.severity = confirmed().severity;
  const mismatchedErrors = errorsFor([mismatched]);
  assert(mismatchedErrors.some((error) => error.includes("unexpected field \"severity\"")));
  assert(!mismatchedErrors.some((error) => error.includes("$[0].verdict")));

  assert.deepEqual(
    collect(7, { oneOf: [{ type: "string" }, { minimum: 10 }] }, "$test"),
    ["$test: must match exactly one schema in oneOf; matched 0"],
  );
});

test("rejects duplicate fingerprints and unique array entries", () => {
  const first = confirmed();
  const second = rejected();
  second.fingerprint = first.fingerprint;
  assert(errorsFor([first, second]).some((error) => error.includes("duplicate of")));
  rejectMutation(needsValidation, (finding) => { finding.blockers = [finding.blockers[0], finding.blockers[0]]; });
});

test("uses canonical Set uniqueness for structured entries at the array limit", () => {
  const entries = Array.from({ length: LIMITS.arrayItems }, (_, id) => ({ id, label: String(id) }));
  assert.deepEqual(collect(entries, { type: "array", uniqueItems: true }), []);

  const duplicate = entries.slice(0, -1);
  duplicate.push({ label: "0", id: 0 });
  assert(collect(duplicate, { type: "array", uniqueItems: true })
    .some((error) => error.includes(`duplicate at index ${LIMITS.arrayItems - 1}`)));
});

test("bounds canonical uniqueness keys and Set storage", () => {
  const oversizedKey = "x".repeat(LIMITS.canonicalKeyBytes + 1);
  assert(collect([oversizedKey], { type: "array", uniqueItems: true })
    .some((error) => error.includes("canonical key exceeds")));

  const itemLength = Math.floor(LIMITS.uniqueSetBytes / 6);
  const largeUniqueItems = Array.from({ length: 6 }, (_, index) => `${index}${"x".repeat(itemLength)}`);
  assert(collect(largeUniqueItems, { type: "array", uniqueItems: true })
    .some((error) => error.includes("canonical uniqueness set exceeds")));
});

test("rejects an oversized object in the parsed document", () => {
  const finding = confirmed();
  finding.extra = Object.fromEntries(Array.from({ length: LIMITS.objectFields + 1 }, (_, index) => [`k${index}`, null]));
  assert(errorsFor([finding]).some((error) => error.includes(`exceeds ${LIMITS.objectFields} object fields`)));
});

test("requires findings to be sorted by fingerprint", () => {
  const first = confirmed();
  const second = rejected();
  assert(errorsFor([second, first]).some((error) => error.includes("sorted lexicographically")));
});

test("rejects severity above demonstrated impact", () => {
  rejectMutation(confirmed, (finding) => {
    finding.severity.overall_severity = "high";
    finding.severity.impact.score = "medium";
  });
});

test("rejects unsafe source paths", () => {
  const badPaths = [
    "/etc/passwd",
    "../src/file.c",
    "src/../file.c",
    "src//file.c",
    "C:\\src\\file.c",
    "src/file:name.c",
    "src/file\nname.c",
    "src/file\u0001name.c",
    "src/file\u0085name.c",
    "src/file\u2028name.c",
    "src/file\u202ename.c",
    "src/file\u2066name.c",
    "src/file\u200dname.c",
    "src/file\u034fname.c",
    "src/file\ufe0fname.c",
    "src/file\ud800name.c",
    "src/file\udc00name.c",
    "CON",
    "src/con.txt",
    "src/PRN",
    "src/AUX.c",
    "src/NUL",
    "src/COM1.log",
    "src/lpt9",
    "src/CONIN$",
    "src/CONOUT$.txt",
    "src/CLOCK$.txt",
    "src/COM\u00b9.log",
    "src/LPT\u00b2.log",
    "src /file.c",
    "src./file.c",
    "src/file.c ",
    "src/file.c.",
  ];
  for (const badPath of badPaths) {
    rejectMutation(confirmed, (finding) => { finding.trace[0].file = badPath; });
  }
  rejectMutation(rejected, (finding) => { finding.evidence[0].file = "NUL.txt"; });
  rejectMutation(confirmed, (finding) => {
    finding.remediation.code_changes = [{ file_name: "src/file:name.c", fixed_code: "replacement" }];
  });
});

test("accepts legitimate Unicode source paths and prose", () => {
  const finding = confirmed();
  finding.title = "Finding \ud83d\ude00 cafe\u0301";
  finding.trace[0].file = "src/日本語/cafe\u0301-\ud83d\ude00.ts";
  finding.evidence[0].file = "src/mañana/файл.ts";
  finding.remediation.code_changes = [{
    file_name: "src/修正/éxito.ts",
    fixed_code: "replacement",
  }];
  assert.deepEqual(errorsFor([finding]), []);
});

test("CLI rejects input above the byte limit without an exception trace", () => {
  const result = runCli(Buffer.alloc(LIMITS.inputBytes + 1, 0x20));
  const output = cliOutput(result);
  assert.equal(result.status, 1, output);
  assert.match(output, new RegExp(`input exceeds ${LIMITS.inputBytes} byte limit`));
  assert.doesNotMatch(output, /RangeError|Maximum call stack|heap out of memory/i);
});

test("CLI rejects invalid UTF-8 without replacement or an exception trace", () => {
  const findings = producerShapedFindings();
  findings[0].execution.payloads = ["INVALID_UTF8"];
  const encoded = Buffer.from(JSON.stringify(findings));
  const marker = Buffer.from("INVALID_UTF8");
  const markerOffset = encoded.indexOf(marker);
  assert.notEqual(markerOffset, -1);
  const malformed = Buffer.concat([
    encoded.subarray(0, markerOffset),
    Buffer.from([0x80]),
    encoded.subarray(markerOffset + marker.length),
  ]);

  const result = runCli(malformed);
  const output = cliOutput(result);
  assert.equal(result.status, 1, output);
  assert.match(output, /input is not valid UTF-8/);
  assert.doesNotMatch(output, /TypeError|stack|at validate-findings/i);
});

test("quotes input-derived controls in CLI validation errors", () => {
  const finding = confirmed();
  finding.trace[0].kind = `invalid-${TERMINAL_CONTROL_PAYLOAD}`;
  finding.execution[`extra-${TERMINAL_CONTROL_PAYLOAD}`] = "value";
  const result = runCli(JSON.stringify([finding]));

  assert.equal(result.status, 1, cliOutput(result));
  assert.match(result.stderr, /\$\[0\]\.trace\[0\]\.kind/);
  assert.match(result.stderr, /\\u001b/);
  assert.match(result.stderr, /\\u202e/);
  assertNoInjectedControlBytes(result.stderr);
});

test("returns a generic syntax error without parser-supplied controls", () => {
  const malformed = Buffer.concat([
    Buffer.from("["),
    Buffer.from(TERMINAL_CONTROL_PAYLOAD),
    Buffer.from("]"),
  ]);
  const result = runCli(malformed);

  assert.equal(result.status, 1, cliOutput(result));
  assert.equal(result.stderr, "Failed to parse findings JSON: invalid JSON syntax\n");
  assertNoInjectedControlBytes(result.stderr);
});

test("does not reflect controls from a failed CLI input path", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "validate-findings-path-"));
  const missingPath = path.join(directory, `missing-${TERMINAL_CONTROL_PAYLOAD}.json`);
  try {
    const result = spawnSync(process.execPath, [validatorPath, missingPath], {
      encoding: "utf8",
      timeout: CLI_TIMEOUT_MS,
    });
    assert.equal(result.status, 1, cliOutput(result));
    assert.match(result.stderr, /Failed to read findings JSON:/);
    assertNoInjectedControlBytes(result.stderr);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("CLI rejects lone-surrogate prose without changing payload semantics", () => {
  const findings = producerShapedFindings();
  findings[0].title = "\ud800";
  const result = runCli(JSON.stringify(findings));
  const output = cliOutput(result);
  assert.equal(result.status, 1, output);
  assert.match(output, /must contain only valid Unicode scalar values/);
  assert.doesNotMatch(output, /stack|at validate-findings/i);
});

test("CLI rejects Unicode format controls in source paths", () => {
  const findings = producerShapedFindings();
  findings[0].trace[0].file = "src/file\u202ename.c";
  const result = runCli(JSON.stringify(findings));
  const output = cliOutput(result);
  assert.equal(result.status, 1, output);
  assert.match(output, /must be a safe repository-relative source path/);
  assert.doesNotMatch(output, /stack|at validate-findings/i);
});

test("CLI rejects a FIFO without blocking", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "validate-findings-fifo-"));
  const fifoPath = path.join(directory, "findings.json");
  try {
    if (!fifoOrSkip(t, fifoPath)) return;

    const result = spawnSync(process.execPath, [validatorPath, fifoPath], {
      encoding: "utf8",
      timeout: CLI_TIMEOUT_MS,
    });
    const output = cliOutput(result);
    assert.notEqual(result.error && result.error.code, "ETIMEDOUT", output);
    assert.equal(result.status, 1, output);
    assert.match(output, /input must be a regular file/);
    assert.doesNotMatch(output, /stack|at validate-findings/i);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("CLI rejects a symlink without following it", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "validate-findings-symlink-"));
  const targetPath = path.join(directory, "target.json");
  const symlinkPath = path.join(directory, "findings.json");
  try {
    fs.writeFileSync(targetPath, JSON.stringify(producerShapedFindings()));
    if (!symlinkOrSkip(t, targetPath, symlinkPath)) return;
    const result = runValidator([symlinkPath]);
    const output = cliOutput(result);
    assert.notEqual(result.error && result.error.code, "ETIMEDOUT", output);
    assert.equal(result.status, 1, output);
    assert.match(output, /input must not be a symlink; use --unsafe-open \(SECURITY_AUDIT_UNSAFE_OPEN=1\)/);
    assert.doesNotMatch(output, /PASS|stack|at validate-findings/i);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("CLI reads a symlink target only with the unsafe-open opt-in", (t) => {
  withTemporaryDirectory("validate-findings-symlink-", (directory) => {
    const targetPath = path.join(directory, "target.json");
    const symlinkPath = path.join(directory, "findings.json");
    fs.writeFileSync(targetPath, JSON.stringify(producerShapedFindings()));
    if (!symlinkOrSkip(t, targetPath, symlinkPath)) return;
    const resolved = JSON.stringify(fs.realpathSync(targetPath));
    for (const options of [{ args: ["--unsafe-open", symlinkPath] }, { args: [symlinkPath], env: { [UNSAFE_OPEN_ENV]: "1" } }]) {
      const result = runValidator(options.args, options);
      assert.equal(result.status, 0, cliOutput(result));
      assert.match(result.stdout, /PASS: 3 findings valid/);
      assert.ok(result.stderr.includes(`warning: input is a symlink; --unsafe-open (SECURITY_AUDIT_UNSAFE_OPEN=1) is set, so the validator reads its target ${resolved}`), cliOutput(result));
    }
    // Any other value of the environment variable is not the opt-in.
    const other = runValidator([symlinkPath], { env: { [UNSAFE_OPEN_ENV]: "true" } });
    assert.equal(other.status, 1, cliOutput(other));
  });
});

test("CLI rejects a FIFO even with the unsafe-open opt-in", (t) => {
  withTemporaryDirectory("validate-findings-fifo-", (directory) => {
    const fifoPath = path.join(directory, "findings.json");
    const linkPath = path.join(directory, "link.json");
    if (!fifoOrSkip(t, fifoPath)) return;
    fs.symlinkSync(fifoPath, linkPath);
    for (const target of [fifoPath, linkPath]) {
      const result = runValidator(["--unsafe-open", target]);
      const output = cliOutput(result);
      assert.notEqual(result.error && result.error.code, "ETIMEDOUT", output);
      assert.equal(result.status, 1, output);
      assert.match(output, /input must be a regular file/);
    }
  });
});

test("CLI rejects an argument list that is not one input path", () => {
  withTemporaryDirectory("validate-findings-args-", (directory) => {
    const validPath = path.join(directory, "valid.json");
    const invalidPath = path.join(directory, "invalid.json");
    fs.writeFileSync(validPath, JSON.stringify(producerShapedFindings()));
    fs.writeFileSync(invalidPath, JSON.stringify([{ verdict: "confirmed" }]));

    const single = runValidator([validPath]);
    assert.equal(single.status, 0, cliOutput(single));
    for (const args of [["--unsafe-open", validPath], [validPath, "--unsafe-open"], ["--unsafe-open", "--unsafe-open", validPath]]) {
      const result = runValidator(args);
      assert.equal(result.status, 0, `${JSON.stringify(args)}: ${cliOutput(result)}`);
    }

    for (const args of [
      [],
      [""],
      [validPath, invalidPath],
      [validPath, validPath],
      ["--unknown", validPath],
      [validPath, "--unknown"],
      ["-r", directory, validPath],
      ["--repo=" + directory, validPath],
      ["--", validPath],
      ["--repo", directory],
      [validPath, "--repo"],
      ["--repo", "", validPath],
      ["--repo", directory, "--repo", directory, validPath],
      ["--repo", directory, validPath, invalidPath],
      ["--unsafe-open=1", validPath],
      ["--unsafe-open"],
    ]) {
      const result = runValidator(args);
      assert.equal(result.status, 1, `${JSON.stringify(args)}: ${cliOutput(result)}`);
      assert.match(result.stderr, /^Usage: node validate-findings\.cjs \[--repo <dir>\] \[--unsafe-open\] <path-to-findings\.json>\n[^]*--unsafe-open {2}Read a symlink input/, JSON.stringify(args));
      assert.equal(result.stdout, "", JSON.stringify(args));
    }
  });
});

test("a unit-review findings.json gets a clear error; another object stays a type error; the usage names six-phase files", () => {
  const unitReview = { commit: "abc", summary: { units: { total: 1, reviewed: 1, failed: 0 } }, findings: [] };
  assert.deepEqual(validateDocument(unitReview, schema), ["$: this is a unit-review findings.json (an object); the validators check the files of a six-phase audit (findings.json is a top-level array)"]);
  const result = runCli(JSON.stringify(unitReview));
  assert.equal(result.status, 1, cliOutput(result));
  assert.match(result.stderr, /^ERROR: \$: this is a unit-review findings\.json/m);
  assert.deepEqual(validateDocument({ findings: [] }, schema), ["$: expected array, got object"]);
  assert.match(runValidator([]).stderr, /six-phase audit: a top-level array\. The\nfindings\.json of a unit review is an object/);
});

test("--repo accepts locations that exist in the repository", () => {
  withRepository(sourceFiles(), (repository) => {
    assert.deepEqual(validateDocument([confirmed()], schema, repository), []);

    const contents = JSON.stringify(producerShapedFindings());
    for (const args of [["--repo", repository], ["--repo", `${repository}${path.sep}`]]) {
      const result = runCli(contents, { args });
      assert.equal(result.status, 0, cliOutput(result));
      assert.match(result.stdout, /PASS: 3 findings valid/);
    }
    const optionLast = withTemporaryDirectory("validate-findings-", (directory) => {
      const findingsPath = path.join(directory, "findings.json");
      fs.writeFileSync(findingsPath, contents);
      return runValidator([findingsPath, "--repo", repository]);
    });
    assert.equal(optionLast.status, 0, cliOutput(optionLast));
  });
});

test("the source location checks run only with --repo", () => {
  withRepository({}, (repository) => {
    const contents = JSON.stringify(producerShapedFindings());
    const without = runCli(contents);
    assert.equal(without.status, 0, cliOutput(without));
    const withRepo = runCli(contents, { args: ["--repo", repository] });
    assert.equal(withRepo.status, 1, cliOutput(withRepo));
  });
});

test("--repo leaves an out-of-range line to the semantic check", () => {
  withRepository(sourceFiles(), (repository) => {
    const finding = confirmed();
    finding.trace[0].line = 1e21;
    const errors = validateDocument([finding], schema, repository);
    assert.equal(errors.filter((error) => error.startsWith("$[0].trace[0].line:")).length, 1, JSON.stringify(errors));
  });
});

test("--repo rejects a line past the last line of the file", () => {
  const files = sourceFiles();
  files["src/store.c"] = "line\n".repeat(29);
  files["src/no-final-newline.c"] = "first\nsecond";
  files["src/empty.c"] = "";
  files["src/crlf.c"] = "first\r\nsecond\r\nthird\r\n";
  files["src/cr-only.c"] = "first\rsecond\rthird";
  files["src/mixed.c"] = "first\nsecond\r\nthird\rfourth\n";
  withRepository(files, (repository) => {
    const errors = validateDocument([confirmed()], schema, repository);
    assert.deepEqual(errors, [
      '$[0].trace[2].line: 30 is past the last line of source file "src/store.c", which has 29 line(s)',
    ]);

    const finding = rejected();
    finding.evidence = [evidence("src/no-final-newline.c", 2)];
    assert.deepEqual(validateDocument([finding], schema, repository), []);
    finding.evidence = [evidence("src/no-final-newline.c", 3)];
    assert.deepEqual(validateDocument([finding], schema, repository), [
      '$[0].evidence[0].line: 3 is past the last line of source file "src/no-final-newline.c", which has 2 line(s)',
    ]);
    finding.evidence = [evidence("src/empty.c", 1)];
    assert.deepEqual(validateDocument([finding], schema, repository), [
      '$[0].evidence[0].line: 1 is past the last line of source file "src/empty.c", which has 0 line(s)',
    ]);
    for (const [file, last] of [["src/crlf.c", 3], ["src/cr-only.c", 3], ["src/mixed.c", 4]]) {
      finding.evidence = [evidence(file, last)];
      assert.deepEqual(validateDocument([finding], schema, repository), [], file);
      finding.evidence = [evidence(file, last + 1)];
      assert.deepEqual(validateDocument([finding], schema, repository), [
        `$[0].evidence[0].line: ${last + 1} is past the last line of source file "${file}", which has ${last} line(s)`,
      ]);
    }

    const result = runCli(JSON.stringify([confirmed()]), { args: ["--repo", repository] });
    const output = cliOutput(result);
    assert.equal(result.status, 1, output);
    assert.match(result.stderr, /ERROR: \$\[0\]\.trace\[2\]\.line: 30 is past the last line of source file "src\/store\.c"/);
    assert.match(result.stderr, /FAIL: 1 validation error\(s\)/);
    assert.doesNotMatch(output, /PASS|stack|at validate-findings/i);
  });
});

test("--repo rejects a missing file and a file that is not regular", () => {
  const files = sourceFiles();
  delete files["src/model.c"];
  files["src/directory.c/inner.c"] = "line\n";
  withRepository(files, (repository) => {
    assert.deepEqual(validateDocument([confirmed()], schema, repository), [
      '$[0].trace[1].file: source file "src/model.c" does not exist in the repository directory',
    ]);

    const finding = rejected();
    finding.evidence = [evidence("src/directory.c", 1)];
    assert.deepEqual(validateDocument([finding], schema, repository), [
      '$[0].evidence[0].file: source file "src/directory.c" must be a regular file',
    ]);
    finding.evidence = [evidence("src/handler.c/child.c", 1)];
    assert.deepEqual(validateDocument([finding], schema, repository), [
      '$[0].evidence[0].file: source file "src/handler.c/child.c" does not exist in the repository directory',
    ]);

    const result = runCli(JSON.stringify([confirmed()]), { args: ["--repo", repository] });
    assert.equal(result.status, 1, cliOutput(result));
    assert.match(result.stderr, /ERROR: \$\[0\]\.trace\[1\]\.file: source file "src\/model\.c" does not exist in the repository directory/);
  });
});

test("--repo rejects a FIFO in the repository without blocking", (t) => {
  withRepository(sourceFiles(), (repository) => {
    if (!fifoOrSkip(t, path.join(repository, "src", "pipe.c"))) return;
    const finding = rejected();
    finding.evidence = [evidence("src/pipe.c", 1)];
    const result = runCli(JSON.stringify([finding]), { args: ["--repo", repository] });
    const output = cliOutput(result);
    assert.notEqual(result.error && result.error.code, "ETIMEDOUT", output);
    assert.equal(result.status, 1, output);
    assert.match(output, /source file "src\/pipe\.c" must be a regular file/);
  });
});

test("--repo rejects a source file above the byte limit", () => {
  withRepository(sourceFiles(), (repository) => {
    const largePath = path.join(repository, "src", "large.c");
    fs.writeFileSync(largePath, "");
    fs.truncateSync(largePath, LIMITS.sourceFileBytes + 1);
    const finding = rejected();
    finding.evidence = [evidence("src/large.c", 1)];
    assert.deepEqual(validateDocument([finding], schema, repository), [
      `$[0].evidence[0].file: source file "src/large.c" exceeds ${LIMITS.sourceFileBytes} byte limit`,
    ]);
  });
});

test("--repo rejects a path that leaves the repository directory", (t) => {
  withTemporaryDirectory("validate-findings-escape-", (directory) => {
    const repository = path.join(directory, "repo");
    writeFiles(repository, sourceFiles());
    writeFiles(directory, { "outside/secret.c": "line\n".repeat(10) });

    const dotDot = rejected();
    dotDot.evidence = [evidence("../outside/secret.c", 1)];
    const dotDotErrors = validateDocument([dotDot], schema, repository);
    assert.deepEqual(dotDotErrors, ["$[0].evidence[0].file: must be a safe repository-relative source path"]);
    const result = runCli(JSON.stringify([dotDot]), { args: ["--repo", repository] });
    assert.equal(result.status, 1, cliOutput(result));

    if (!symlinkOrSkip(t, path.join(directory, "outside"), path.join(repository, "linked"))) return;
    fs.symlinkSync(path.join(directory, "outside", "secret.c"), path.join(repository, "src", "leaf.c"));
    fs.symlinkSync("handler.c", path.join(repository, "src", "alias.c"));
    fs.symlinkSync("absent.c", path.join(repository, "src", "dangling.c"));

    const finding = rejected();
    for (const [file, expected] of [
      ["linked/secret.c", 'source file "linked/secret.c" resolves outside the repository directory'],
      ["src/leaf.c", 'source file "src/leaf.c" resolves outside the repository directory'],
      ["src/dangling.c", 'source file "src/dangling.c" does not exist in the repository directory'],
    ]) {
      finding.evidence = [evidence(file, 1)];
      assert.deepEqual(validateDocument([finding], schema, repository), [`$[0].evidence[0].file: ${expected}`]);
    }

    // A symlink that stays inside the repository names a repository file.
    finding.evidence = [evidence("src/alias.c", 10)];
    assert.deepEqual(validateDocument([finding], schema, repository), []);
    finding.evidence = [evidence("src/alias.c", 11)];
    assert.equal(validateDocument([finding], schema, repository).length, 1);

    // The repository directory itself may be reached through a symlink.
    const repositoryLink = path.join(directory, "repo-link");
    fs.symlinkSync(repository, repositoryLink);
    assert.deepEqual(validateDocument([confirmed()], schema, repositoryLink), []);
  });
});

test("--repo fails closed when the directory is not usable", () => {
  withRepository(sourceFiles(), (repository) => {
    const contents = JSON.stringify(producerShapedFindings());
    for (const repo of [path.join(repository, "absent"), path.join(repository, "src", "handler.c")]) {
      const result = runCli(contents, { args: ["--repo", repo] });
      assert.equal(result.status, 1, cliOutput(result));
      assert.equal(result.stderr, "Failed to read repository directory: --repo must name an existing directory\n");
      assert.equal(result.stdout, "");
      assert.deepEqual(validateDocument([confirmed()], schema, repo), [
        "$: repository directory must be an existing directory",
      ]);
    }
    assert.notEqual(validateDocument([confirmed()], schema, "").length, 0);
  });
});

test("--repo caps reported location errors", () => {
  withRepository({}, (repository) => {
    const finding = rejected();
    finding.evidence = Array.from({ length: LIMITS.validationErrors + 50 }, (_, index) => evidence(`src/absent-${index}.c`, 1));
    assert.equal(validateDocument([finding], schema, repository).length, LIMITS.validationErrors);
  });
});

test("fails closed without O_NOFOLLOW and O_NONBLOCK unless the user opts in", () => {
  withTemporaryDirectory("validate-findings-fallback-", (directory) => {
    const nodeArgs = writeHideOpenFlagsPreload(directory);
    const repository = path.join(directory, "repo");
    writeFiles(repository, sourceFiles());
    const contents = JSON.stringify(producerShapedFindings());

    for (const args of [[], ["--repo", repository]]) {
      const refused = runCli(contents, { nodeArgs, args });
      assert.equal(refused.status, 1, cliOutput(refused));
      assert.equal(refused.stderr, `Failed to read findings JSON: ${NO_FOLLOW_REFUSAL}\n`);
      assert.equal(refused.stdout, "");
    }

    for (const optIn of [{ args: ["--unsafe-open"] }, { env: { [UNSAFE_OPEN_ENV]: "1" } }]) {
      const accepted = runCli(contents, { nodeArgs, ...optIn });
      assert.equal(accepted.status, 0, cliOutput(accepted));
      assert.match(accepted.stdout, /PASS: 3 findings valid/);
      assert.match(accepted.stderr, /^warning: --unsafe-open \(SECURITY_AUDIT_UNSAFE_OPEN=1\) is set and this platform cannot open files without following links \(no O_NOFOLLOW\); the validator uses a weaker lstat and fstat check\n$/);
    }
  });
});

test("reads input without O_NOFOLLOW and O_NONBLOCK with the unsafe-open opt-in", () => {
  withTemporaryDirectory("validate-findings-fallback-", (directory) => {
    const nodeArgs = writeHideOpenFlagsPreload(directory);
    const repository = path.join(directory, "repo");
    writeFiles(repository, sourceFiles());
    const optIn = ["--unsafe-open"];

    // The source files that --repo reads are opened with the same check; one warning covers them all.
    const withRepo = runCli(JSON.stringify(producerShapedFindings()), { nodeArgs, args: [...optIn, "--repo", repository] });
    assert.equal(withRepo.status, 0, cliOutput(withRepo));
    assert.equal(withRepo.stderr.match(/^warning:/gm).length, 1, cliOutput(withRepo));

    const pastEnd = confirmed();
    pastEnd.trace[2].line = 31;
    const rejectedLine = runCli(JSON.stringify([pastEnd]), { nodeArgs, args: [...optIn, "--repo", repository] });
    assert.equal(rejectedLine.status, 1, cliOutput(rejectedLine));
    assert.match(rejectedLine.stderr, /\$\[0\]\.trace\[2\]\.line: 31 is past the last line/);

    const invalid = runCli(JSON.stringify([{ verdict: "confirmed" }]), { nodeArgs, args: optIn });
    assert.equal(invalid.status, 1, cliOutput(invalid));
    assert.match(invalid.stderr, /FAIL: \d+ validation error\(s\)/);

    // The size limit holds with the opt-in.
    const oversized = runCli(Buffer.alloc(LIMITS.inputBytes + 1, 0x20), { nodeArgs, args: optIn });
    assert.equal(oversized.status, 1, cliOutput(oversized));
    assert.match(oversized.stderr, new RegExp(`input exceeds ${LIMITS.inputBytes} byte limit`));

    const missing = runValidator([...optIn, path.join(directory, "absent.json")], { nodeArgs });
    assert.equal(missing.status, 1, cliOutput(missing));
    assert.match(missing.stderr, /Failed to read findings JSON: input could not be opened or read safely\n$/);

    const directoryInput = runValidator([...optIn, repository], { nodeArgs });
    assert.equal(directoryInput.status, 1, cliOutput(directoryInput));
    assert.match(directoryInput.stderr, /input must be a regular file/);
  });
});

test("reads a symlink target without O_NOFOLLOW and O_NONBLOCK only with the unsafe-open opt-in", (t) => {
  withTemporaryDirectory("validate-findings-fallback-", (directory) => {
    const nodeArgs = writeHideOpenFlagsPreload(directory);
    const targetPath = path.join(directory, "target.json");
    const symlinkPath = path.join(directory, "findings.json");
    fs.writeFileSync(targetPath, JSON.stringify(producerShapedFindings()));
    if (!symlinkOrSkip(t, targetPath, symlinkPath)) return;

    const refused = runValidator([symlinkPath], { nodeArgs });
    assert.equal(refused.status, 1, cliOutput(refused));
    assert.match(refused.stderr, /no O_NOFOLLOW/);

    const accepted = runValidator(["--unsafe-open", symlinkPath], { nodeArgs });
    assert.equal(accepted.status, 0, cliOutput(accepted));
    assert.ok(accepted.stderr.includes(`reads its target ${JSON.stringify(fs.realpathSync(targetPath))}`), cliOutput(accepted));
  });
});

test("rejects a FIFO without O_NOFOLLOW and O_NONBLOCK even with the unsafe-open opt-in", (t) => {
  withTemporaryDirectory("validate-findings-fallback-", (directory) => {
    const nodeArgs = writeHideOpenFlagsPreload(directory);
    const fifoPath = path.join(directory, "findings.json");
    if (!fifoOrSkip(t, fifoPath)) return;

    const result = runValidator(["--unsafe-open", fifoPath], { nodeArgs });
    const output = cliOutput(result);
    assert.notEqual(result.error && result.error.code, "ETIMEDOUT", output);
    assert.equal(result.status, 1, output);
    assert.match(output, /input must be a regular file/);
    assert.doesNotMatch(output, /PASS|stack|at validate-findings/i);
  });
});

test("reads input on Windows without the unsafe-open opt-in", () => {
  withTemporaryDirectory("validate-findings-windows-", (directory) => {
    const nodeArgs = writeHideOpenFlagsPreload(directory, "win32");
    const repository = path.join(directory, "repo");
    writeFiles(repository, sourceFiles());

    const accepted = runCli(JSON.stringify(producerShapedFindings()), { nodeArgs, args: ["--repo", repository] });
    assert.equal(accepted.status, 0, cliOutput(accepted));
    assert.match(accepted.stdout, /PASS: 3 findings valid/);
    assert.equal(accepted.stderr, "");

    const oversized = runCli(Buffer.alloc(LIMITS.inputBytes + 1, 0x20), { nodeArgs, args: ["--unsafe-open"] });
    assert.equal(oversized.status, 1, cliOutput(oversized));
    assert.match(oversized.stderr, new RegExp(`input exceeds ${LIMITS.inputBytes} byte limit`));

    const directoryInput = runValidator([repository], { nodeArgs });
    assert.equal(directoryInput.status, 1, cliOutput(directoryInput));
    assert.match(directoryInput.stderr, /input must be a regular file/);
  });
});

test("CLI rejects input above the nesting-depth limit without an exception trace", () => {
  const levels = LIMITS.nestingDepth + 1;
  const result = runCli(`${"[".repeat(levels)}0${"]".repeat(levels)}`);
  const output = cliOutput(result);
  assert.equal(result.status, 1, output);
  assert.match(output, new RegExp(`${LIMITS.nestingDepth} level nesting depth limit`));
  assert.doesNotMatch(output, /RangeError|Maximum call stack|heap out of memory/i);
});

test("CLI rejects an oversized array without an exception trace", () => {
  const result = runCli(JSON.stringify(Array(LIMITS.arrayItems + 1).fill(null)));
  const output = cliOutput(result);
  assert.equal(result.status, 1, output);
  assert.match(output, new RegExp(`${LIMITS.arrayItems} item array limit`));
  assert.doesNotMatch(output, /RangeError|Maximum call stack|heap out of memory/i);
});

test("CLI rejects an oversized object without an exception trace", () => {
  const fields = Array.from({ length: LIMITS.objectFields + 1 }, (_, index) => `"field${index}":null`);
  const result = runCli(`[{${fields.join(",")}}]`);
  const output = cliOutput(result);
  assert.equal(result.status, 1, output);
  assert.match(output, new RegExp(`${LIMITS.objectFields} field object limit`));
  assert.doesNotMatch(output, /RangeError|Maximum call stack|heap out of memory/i);
});

test("CLI boundary object at the field limit reaches schema validation", () => {
  const fields = [
    "\"verdict\":\"confirmed\"",
    ...Array.from({ length: LIMITS.objectFields - 1 }, (_, index) => `"field${index}":null`),
  ];
  const result = runCli(`[{${fields.join(",")}}]`);
  const output = cliOutput(result);
  assert.equal(result.status, 1, output);
  assert.match(output, /unexpected field/);
  assert.doesNotMatch(output, /field object limit/);
});

test("CLI rejects duplicate object keys instead of keeping the last one", () => {
  const valid = JSON.stringify([rejected()]);
  assert.equal(runCli(valid).status, 0, cliOutput(runCli(valid)));

  for (const duplicate of [
    "\"verdict\":\"needs_validation\",\"verdict\":",
    "\"verd\\u0069ct\":\"needs_validation\",\"verdict\":",
  ]) {
    const result = runCli(valid.replace("\"verdict\":", duplicate));
    assert.equal(result.status, 1, cliOutput(result));
    assert.match(result.stderr, /duplicate object key "verdict"/);
  }

  const nested = runCli(valid.replace("\"line\":10", "\"line\":0,\"line\":10"));
  assert.equal(nested.status, 1, cliOutput(nested));
  assert.match(nested.stderr, /duplicate object key "line"/);

  const control = runCli(valid.replace("\"reason\":", `"x\\u001b":1,"x\\u001b":1,"reason":`));
  assert.equal(control.status, 1, cliOutput(control));
  assert.match(control.stderr, /\\u001b/);
  assertNoInjectedControlBytes(control.stderr);
});

test("CLI keeps distinct decoded keys and identical keys in separate objects", () => {
  const finding = confirmed();
  finding.execution.payloads = [{}];
  const separateObjects = JSON.stringify([finding]);
  const result = runCli(separateObjects.replace("[{}]", "[{\"a\":1,\"A\":1,\"\\u00e9\":1,\"e\\u0301\":1}]"));
  assert.equal(result.status, 1, cliOutput(result));
  assert.doesNotMatch(result.stderr, /duplicate object key/);
  assert.match(result.stderr, /payloads\[0\]: expected string/);

  const findings = [rejected(), { ...rejected(), fingerprint: "src-router-auth-bypass-2" }];
  const sameKeys = runCli(JSON.stringify(findings));
  assert.equal(sameKeys.status, 0, cliOutput(sameKeys));
});

test("checks pattern and branch invariants", () => {
  rejectMutation(rejected, (finding) => { finding.fingerprint = "not stable"; });
  rejectMutation(needsValidation, (finding) => {
    finding.severity = { impact: { score: "low" }, overall_severity: "low" };
  });
});

test("rejects unsupported and malformed schema keywords", () => {
  assert(collectSchemaErrors({ type: "string", format: "uuid" }).some((error) => error.includes("format")));
  assert(collectSchemaErrors({ type: "string", pattern: "[" }).some((error) => error.includes("regular expression")));
  assert(collectSchemaErrors({ type: "string", visibleContent: "yes" }).some((error) => error.includes("expected boolean")));
  assert(collectSchemaErrors({ type: "array", visibleContent: true }).some((error) => error.includes("requires type")));
  assert.notEqual(validateDocument([], { type: "array", maxItems: 1 }).length, 0);
});

test("caps malformed 1000-finding validation output", () => {
  assert.equal(errorsFor(Array.from({ length: LIMITS.arrayItems }, () => null)).length, LIMITS.validationErrors);

  const result = runCli(JSON.stringify(Array.from({ length: LIMITS.arrayItems }, () => null)));
  const output = cliOutput(result);
  assert.notEqual(result.error && result.error.code, "ETIMEDOUT", output);
  assert.equal(result.status, 1, output);
  assert.match(output, /output capped at 100/);
  assert(output.length < 20000, `unexpected output length ${output.length}`);
  assert.doesNotMatch(output, /RangeError|Maximum call stack|stack|at validate-findings/i);
});

test("caps amplified in-limit findings output under a constrained Node heap", () => {
  const findings = Array.from({ length: 750 }, () => ({
    verdict: "confirmed",
    trace: Array.from({ length: LIMITS.arrayItems }, () => 0),
    evidence: Array.from({ length: LIMITS.arrayItems }, () => 0),
  }));
  const contents = JSON.stringify(findings);
  assert(contents.length > 3 * 1000 * 1000, `hostile input too small: ${contents.length}`);
  assert(contents.length <= LIMITS.inputBytes, `hostile input over limit: ${contents.length}`);

  const result = runCli(contents, {
    nodeArgs: ["--max-old-space-size=64"],
    timeout: HOSTILE_CLI_TIMEOUT_MS,
  });
  const output = cliOutput(result);
  assert.notEqual(result.error && result.error.code, "ETIMEDOUT", output);
  assert.equal(result.status, 1, output);
  assert.match(output, /output capped at 100/);
  assert(output.length < 20000, `unexpected output length ${output.length}`);
  assert.doesNotMatch(output, /heap out of memory|allocation failed|RangeError|Maximum call stack/i);
});

test("keeps shared helpers aligned with the coverage-ledger validator", () => {
  const findingsModule = require("./validate-findings.cjs");
  const ledgerModule = require("./validate-coverage-ledger.cjs");

  for (const name of [
    "VISIBLE_CONTENT",
    "PATH_FORBIDDEN_CHARACTER",
    "WINDOWS_RESERVED_COMPONENT",
    "UNSAFE_DIAGNOSTIC_CHARACTER",
  ]) {
    assert.equal(findingsModule[name].source, ledgerModule[name].source, `${name} source`);
    assert.equal(findingsModule[name].flags, ledgerModule[name].flags, `${name} flags`);
  }

  const sharedLimitKeys = Object.keys(findingsModule.LIMITS)
    .filter((key) => Object.prototype.hasOwnProperty.call(ledgerModule.LIMITS, key))
    .sort();
  assert.deepEqual(sharedLimitKeys, ["inputBytes", "nestingDepth", "objectFields", "validationErrors"]);
  for (const key of sharedLimitKeys) {
    assert.equal(findingsModule.LIMITS[key], ledgerModule.LIMITS[key], `LIMITS.${key}`);
  }

  const pathCorpus = [
    "src/handler.js",
    "src/caf\u00e9/handler.js",
    "src/\u65e5\u672c\u8a9e/\u0444\u0430\u0439\u043b.ts",
    "src/cloc\u212a$.txt",
    "src/CLOCK$.txt",
    "src/con.txt",
    "CON",
    "src/COM\u00b9.log",
    "src/lpt\u00b3",
    "/etc/passwd",
    "../src/file.c",
    "src/../file.c",
    "src//file.c",
    "src\\file.c",
    "src/file:name.c",
    "~home/file.c",
    "C:/file.c",
    "src/file.c ",
    "src/file.c.",
    "src/file\u202ename.c",
    "src/file\u200b.js",
    "src/file\u034f.js",
    "src/file\ufe0f.js",
    "src/file\ud800name.c",
    "src/file\udc00name.c",
  ];
  for (const value of pathCorpus) {
    assert.equal(
      findingsModule.isSafeRelativeSourcePath(value),
      ledgerModule.isSafeRelativePath(value),
      `path verdict diverges for ${JSON.stringify(value)}`,
    );
  }
  assert.equal(findingsModule.isSafeRelativeSourcePath("src/cloc\u212a$.txt"), false);
  assert.equal(ledgerModule.isSafeRelativePath("src/cloc\u212a$.txt"), false);

  const proseCorpus = [
    "Valid prose.",
    "caf\u00e9",
    "",
    " \t\r\n",
    "\u200b",
    "\u034f",
    "\ufe0f",
    "\ud800",
    "\udc00",
    "visible\ud800",
  ];
  for (const value of proseCorpus) {
    assert.equal(
      findingsModule.hasVisibleProse(value),
      ledgerModule.hasVisibleProse(value),
      `prose verdict diverges for ${JSON.stringify(value)}`,
    );
  }
});

test("the CLI sets process.exitCode instead of calling process.exit, so piped diagnostics flush", () => {
  withTemporaryDirectory("validate-findings-exit-", (directory) => {
    const preload = path.join(directory, "observe-exit.cjs");
    fs.writeFileSync(preload, [
      "let called = false;",
      "process.exit = (code) => { called = true; process.stderr.write('PROCESS_EXIT_CALLED\\n'); if (code !== undefined) process.exitCode = code; };",
      "process.on('exit', () => { if (called) process.stderr.write('PROCESS_EXIT_OBSERVED\\n'); });",
      "",
    ].join("\n"));
    const result = runCli("{}\n", { nodeArgs: ["--require", preload] });
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, /FAIL: \d+ validation error\(s\)/);
    assert.doesNotMatch(result.stderr, /PROCESS_EXIT_CALLED|PROCESS_EXIT_OBSERVED/);
  });
});
