const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const {
  LIMITS,
  canonicalCoverageId,
  encodeCanonicalRef,
  isSafeAgentId,
  isSafeRelativePath,
  preflightJsonText,
  validateDocument,
} = require("./validate-coverage-ledger.cjs");

const validatorPath = path.join(__dirname, "validate-coverage-ledger.cjs");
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

// Artifact files that localCheck() names by default. The validator resolves
// artifact paths against this directory in direct validateDocument() calls.
const ARTIFACT_FILES = {
  "agents/hunter-1/artifacts/result.txt": "The fixture accepted the request.\n",
  "agents/verifier-1/artifacts/result.txt": "The fixture accepted the request.\n",
};
const ARTIFACT_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), "validate-coverage-ledger-artifacts-"));
writeFiles(ARTIFACT_ROOT, ARTIFACT_FILES);
test.after(() => fs.rmSync(ARTIFACT_ROOT, { recursive: true, force: true }));

function writeFiles(directory, files) {
  for (const [name, contents] of Object.entries(files)) {
    const target = path.join(directory, ...name.split("/"));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, contents);
  }
}

function unit(overrides = {}) {
  const canonicalRefs = overrides.canonical_refs || {
    surface: "src/router.ts#POST /users/:id",
    boundary: "src/authz.ts#requireOwner",
    subsystem: "packages/api",
    attack_class: "ATTACK-CLASSES.md#Access control",
  };
  const value = {
    coverage_id: canonicalCoverageId(canonicalRefs),
    canonical_refs: canonicalRefs,
    surface: "Update-user route",
    boundary: "Object ownership",
    subsystem: "API",
    attack_class: "Access control",
    starting_paths: ["src/router.ts", "src/authz.ts"],
    ordinary_attack_class_block: "ATTACK-CLASSES.md#Access control",
    selected_companion_blocks: [],
    excluded_blocks: [{ block: "WEB-PROTOCOL-AND-AUTH.md#Cache deception and private-response caching", reason: "The route is not cached." }],
    prior_status: "new",
    attempts: [],
    wave: 1,
    status: "planned",
    agent_id: null,
    reviewed_paths: [],
    local_checks: [],
    result_fingerprints: [],
    unresolved: [],
  };
  return Object.assign(value, overrides, { canonical_refs: canonicalRefs });
}

function errorsFor(value) {
  return validateDocument(value, ARTIFACT_ROOT);
}

// The child environment never inherits the opt-in from the test environment.
function childEnv(extra = {}) {
  const env = { ...process.env };
  delete env[UNSAFE_OPEN_ENV];
  return { ...env, ...extra };
}

function runCli(contents, options = {}) {
  const { args = [], files = {}, nodeArgs = [], env = {}, timeout = CLI_TIMEOUT_MS } = options;
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "validate-coverage-ledger-"));
  const ledgerPath = path.join(directory, "coverage-ledger.json");
  try {
    writeFiles(directory, files);
    fs.writeFileSync(ledgerPath, contents);
    return spawnSync(process.execPath, [...nodeArgs, validatorPath, ...args, ledgerPath], {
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

function coveredByLocalCheck(overrides = {}) {
  return unit({
    status: "covered",
    agent_id: "hunter-1",
    reviewed_paths: ["src/router.ts"],
    local_checks: [localCheck()],
    ...overrides,
  });
}

function cliOutput(result) {
  return `${result.stdout}${result.stderr}`;
}

const TERMINAL_CONTROL_PAYLOAD = "\u001b\u0007\u0085\u202e";
const TERMINAL_CONTROL_BYTES = [
  Buffer.from([0x1b]),
  Buffer.from([0x07]),
  Buffer.from("\u0085"),
  Buffer.from("\u202e"),
];

function assertNoInjectedControlBytes(output) {
  const bytes = Buffer.isBuffer(output) ? output : Buffer.from(output, "utf8");
  for (const marker of TERMINAL_CONTROL_BYTES) {
    assert.equal(bytes.indexOf(marker), -1, `found raw control bytes ${marker.toString("hex")}`);
  }
}

function sourceCheck(agentId = "hunter-1", overrides = {}) {
  return {
    agent_id: agentId,
    reviewed_paths: ["src/router.ts"],
    invariant: "The route checks object ownership.",
    method: "source",
    result: "The owner check applies before the update.",
    artifact: null,
    ...overrides,
  };
}

function localCheck(agentId = "hunter-1", overrides = {}) {
  return sourceCheck(agentId, {
    method: "local",
    result: "The bounded fixture accepted the other owner's object.",
    artifact: `agents/${agentId}/artifacts/result.txt`,
    ...overrides,
  });
}

function archivedAttempt(overrides = {}) {
  const value = {
    wave: 1,
    status: "blocked",
    agent_id: "hunter-1",
    reviewed_paths: ["src/router.ts"],
    local_checks: [sourceCheck()],
    result_fingerprints: [],
    unresolved: ["The deployed policy is unavailable."],
    reassignment_reason: "The critic found an unchecked parallel path.",
  };
  return Object.assign(value, overrides);
}

test("accepts an empty ledger and complete units", () => {
  assert.deepEqual(errorsFor([]), []);
  assert.deepEqual(errorsFor([unit()]), []);

  const missingAttempts = unit();
  delete missingAttempts.attempts;
  assert(errorsFor([missingAttempts]).some((error) => error.includes('missing required field "attempts"')));

  const covered = unit({
    status: "covered",
    agent_id: "hunter-1",
    reviewed_paths: ["src/router.ts"],
    local_checks: [sourceCheck()],
  });
  assert.deepEqual(errorsFor([covered]), []);
});

test("accepts a complete ledger through the CLI", () => {
  const result = runCli(JSON.stringify([unit()]));
  assert.equal(result.status, 0, cliOutput(result));
  assert.match(result.stdout, /PASS: 1 coverage units valid/);
});

test("text preflight ignores structural characters and escapes inside strings", () => {
  const value = unit({
    surface: "Route \\ slash [list] {object}, colon: quoted \"value\"",
    excluded_blocks: [{
      block: "COMPANION.md#Literal [brackets] {braces}",
      reason: "The text contains a backslash \\ before an escaped \"quote\".",
    }],
  });
  const contents = JSON.stringify([value]);
  assert.doesNotThrow(() => preflightJsonText(contents));
  assert.deepEqual(JSON.parse(contents), [value]);
  // The block name is not in the skill files, so the cross check (not the preflight) rejects it.
  const result = runCli(contents);
  assert.equal(result.status, 1, cliOutput(result));
  assert.match(result.stderr, /block "COMPANION\.md#Literal \[brackets\] \{braces\}" is not a heading/);
});

test("text preflight enforces structural cardinality limits", () => {
  const depthLimit = LIMITS.nestingDepth;
  assert.doesNotThrow(() => preflightJsonText(`${"[".repeat(depthLimit)}0${"]".repeat(depthLimit)}`));
  assert.throws(
    () => preflightJsonText(`${"[".repeat(depthLimit + 1)}0${"]".repeat(depthLimit + 1)}`),
    /exceeds nesting depth limit 64/,
  );

  const tooManyUnits = `[${"null,".repeat(LIMITS.units)}null]`;
  assert.throws(() => preflightJsonText(tooManyUnits), /exceeds 10000 top-level unit limit/);

  const tooManyItems = `[[${"null,".repeat(LIMITS.collectionItems)}null]]`;
  assert.throws(() => preflightJsonText(tooManyItems), /exceeds 1000 item array limit/);

  const objectFields = Array.from(
    { length: LIMITS.objectFields + 1 },
    (_, index) => `"field${index}":null`,
  ).join(",");
  assert.throws(() => preflightJsonText(`[{${objectFields}}]`), /exceeds 1000 field object limit/);

  const fullArray = `[${"null,".repeat(LIMITS.collectionItems - 1)}null]`;
  const arraysNeeded = Math.floor(LIMITS.preflightValues / (LIMITS.collectionItems + 1)) + 1;
  const tooManyValues = `[${Array.from({ length: arraysNeeded }, () => fullArray).join(",")}]`;
  assert.throws(() => preflightJsonText(tooManyValues), /exceeds 500000 total value limit/);
});

test("text preflight rejects malformed structural truncation cleanly", () => {
  assert.throws(() => preflightJsonText("["), /truncated JSON structure/);
  assert.throws(() => preflightJsonText("[\"unterminated"), /unterminated JSON string/);
  assert.throws(() => preflightJsonText("[{\"field\":1]"), /mismatched JSON containers/);
});

test("text preflight rejects duplicate object keys instead of keeping the last one", () => {
  const contents = JSON.stringify([unit()]);
  assert.doesNotThrow(() => preflightJsonText(contents));

  for (const duplicate of [
    "\"status\":\"covered\",\"status\":",
    "\"st\\u0061tus\":\"covered\",\"status\":",
  ]) {
    assert.throws(
      () => preflightJsonText(contents.replace("\"status\":", duplicate)),
      /duplicate object key "status"/,
    );
  }
  assert.throws(
    () => preflightJsonText(contents.replace("\"surface\":\"src", "\"surface\":\"other\",\"surface\":\"src")),
    /duplicate object key "surface"/,
  );
  assert.throws(() => preflightJsonText("[{\"\\u001b\":1,\"\\u001b\":2}]"), /duplicate object key "\\u001b"/);

  assert.doesNotThrow(() => preflightJsonText("[{\"a\":1,\"A\":1,\"\\u00e9\":1,\"e\\u0301\":1}]"));
  assert.doesNotThrow(() => preflightJsonText("[{\"a\":{\"a\":1}},{\"a\":[{\"a\":1},{\"a\":1}]}]"));
  assert.doesNotThrow(() => preflightJsonText("[{\"a\":\"a\",\"b\":\"a\"}]"));

  const result = runCli(contents.replace("\"status\":", "\"status\":\"covered\",\"status\":"));
  assert.equal(result.status, 1, cliOutput(result));
  assert.match(result.stderr, /duplicate object key "status"/);
});

test("derives collision-free canonical IDs from exact UTF-8 references", () => {
  assert.equal(encodeCanonicalRef("route:POST /users"), "route%3APOST%20%2Fusers");
  assert.notEqual(encodeCanonicalRef("route name"), encodeCanonicalRef("route-name"));
  assert.equal(
    canonicalCoverageId({ surface: "a", boundary: "b", subsystem: "c", attack_class: "d", lifecycle: "retry" }),
    "a::b::c::d::retry",
  );
  assert.throws(() => encodeCanonicalRef("e\u0301"), /invalid canonical reference/);
  assert.throws(() => encodeCanonicalRef("bad\u0000ref"), /invalid canonical reference/);
  assert.throws(() => encodeCanonicalRef("hidden\u200bref"), /invalid canonical reference/);
});

test("rejects noncanonical, duplicate, and colliding IDs", () => {
  const wrong = unit({ coverage_id: "display-label-slug" });
  assert(errorsFor([wrong]).some((error) => error.includes("expected canonical ID")));

  const duplicate = unit();
  assert(errorsFor([duplicate, unit()]).some((error) => error.includes("duplicate coverage ID")));

  const collision = unit();
  const differentMeaning = unit({ surface: "Delete-user route" });
  assert(errorsFor([collision, differentMeaning]).some((error) => error.includes("canonical identity collision")));
});

test("requires canonical references to be own properties", () => {
  const inherited = Object.create(unit().canonical_refs);
  const value = unit();
  value.canonical_refs = inherited;
  assert(errorsFor([value]).some((error) => error.includes("missing required field")));
});

test("rejects aliases for one semantic tuple", () => {
  const first = unit();
  const refs = { ...first.canonical_refs, surface: "src/alias.ts#updateUser" };
  const alias = unit({ canonical_refs: refs });
  const ledger = [first, alias].sort((left, right) => left.coverage_id.localeCompare(right.coverage_id));
  assert(errorsFor(ledger).some((error) => error.includes("semantic tuple already uses coverage ID")));
});

test("requires lexicographic order", () => {
  const secondRefs = {
    surface: "zzz",
    boundary: "src/authz.ts#requireOwner",
    subsystem: "packages/api",
    attack_class: "ATTACK-CLASSES.md#Access control",
  };
  assert(errorsFor([unit({ canonical_refs: secondRefs }), unit()])
    .some((error) => error.includes("sorted lexicographically")));
});

test("validates assignment block maps", () => {
  const overlap = unit({
    selected_companion_blocks: ["AI-AND-LLM.md#Tool-argument injection into a downstream sink"],
    excluded_blocks: [{ block: "AI-AND-LLM.md#Tool-argument injection into a downstream sink", reason: "Claimed irrelevant." }],
  });
  assert(errorsFor([overlap]).some((error) => error.includes("also selected")));

  const ordinaryExcluded = unit({
    excluded_blocks: [{ block: "ATTACK-CLASSES.md#Access control", reason: "Claimed irrelevant." }],
  });
  assert.deepEqual(errorsFor([ordinaryExcluded]), [
    "$[0].excluded_blocks[0].block: block is also the ordinary attack-class block",
  ]);
  assert.deepEqual(errorsFor([unit({
    ordinary_attack_class_block: null,
    excluded_blocks: [{ block: "ATTACK-CLASSES.md#Access control", reason: "No ordinary block applies." }],
  })]), []);

  const noReason = unit({ excluded_blocks: [{ block: "AI-AND-LLM.md#Tool-argument injection into a downstream sink", reason: "" }] });
  assert(errorsFor([noReason]).some((error) => error.includes("reason")));
});

function assignmentUnit(status) {
  const value = unit({ status });
  if (status !== "planned") value.agent_id = "hunter-1";
  if (["blocked", "covered", "candidate"].includes(status)) {
    value.reviewed_paths = ["src/router.ts"];
    value.local_checks = [sourceCheck()];
  }
  if (status === "blocked") value.unresolved = ["The deployed policy is unavailable."];
  if (status === "candidate") value.result_fingerprints = ["src-router-owner-check"];
  return value;
}

test("requires the canonical ordinary assignment block in active coverage states", async (t) => {
  for (const status of ["in_progress", "blocked", "covered", "candidate"]) {
    const matching = assignmentUnit(status);
    assert.deepEqual(errorsFor([matching]), [], status);
    for (const block of [null, "ATTACK-CLASSES.md#Injection"]) {
      await t.test(`${status} rejects ${block === null ? "missing" : "different"} ordinary block`, () => {
        const value = { ...matching, ordinary_attack_class_block: block };
        assert(errorsFor([value]).some((error) => error.includes(".ordinary_attack_class_block:")));
      });
    }
  }
});

test("does not accept an ordinary assignment block only in the companion list", () => {
  const value = assignmentUnit("in_progress");
  value.ordinary_attack_class_block = null;
  value.selected_companion_blocks = [value.canonical_refs.attack_class];
  assert(errorsFor([value]).some((error) => error.includes(".ordinary_attack_class_block:")));
});

test("allows unassigned exclusions and nonordinary classes without an ordinary assignment block", () => {
  for (const status of ["planned", "not_applicable", "out_of_scope", "deferred"]) {
    const value = unit({
      status,
      ordinary_attack_class_block: null,
      unresolved: status === "planned" ? [] : ["This unit is not assigned in the current pass."],
    });
    assert.deepEqual(errorsFor([value]), [], status);
  }

  for (const attackClass of ["AI-AND-LLM.md#Tool-argument injection into a downstream sink", "src/policy.ts#Custom invariant"]) {
    const value = assignmentUnit("covered");
    value.canonical_refs = { ...value.canonical_refs, attack_class: attackClass };
    value.coverage_id = canonicalCoverageId(value.canonical_refs);
    value.attack_class = attackClass.split("#")[1];
    value.ordinary_attack_class_block = null;
    value.selected_companion_blocks = attackClass.startsWith("AI-AND-LLM.md#")
      ? [attackClass, "AI-AND-LLM.md#Core discipline", "AI-AND-LLM.md#Universal moves", "AI-AND-LLM.md#Validation rules"]
      : [];
    assert.deepEqual(errorsFor([value]), [], attackClass);
  }
});

test("requires an ordinary assignment block when a planned unit is assigned", () => {
  const value = unit({ ordinary_attack_class_block: null });
  assert.deepEqual(errorsFor([value]), []);

  value.status = "in_progress";
  value.agent_id = "hunter-1";
  assert(errorsFor([value]).some((error) => error.includes(".ordinary_attack_class_block:")));
});

test("CLI rejects covered ordinary-class evidence with the wrong assignment block", () => {
  const value = assignmentUnit("covered");
  const valid = runCli(JSON.stringify([value]));
  assert.equal(valid.status, 0, cliOutput(valid));

  value.ordinary_attack_class_block = "ATTACK-CLASSES.md#Injection";
  const invalid = runCli(JSON.stringify([value]));
  assert.equal(invalid.status, 1, cliOutput(invalid));
  assert.match(invalid.stderr, /\$\[0\]\.ordinary_attack_class_block:/);
});

test("requires owned artifacts for local checks and null artifacts for source checks", () => {
  const local = unit({
    status: "covered",
    agent_id: "hunter-1",
    reviewed_paths: ["src/router.ts"],
    local_checks: [localCheck()],
  });
  assert.deepEqual(errorsFor([local]), []);

  const independentlyVerified = unit({
    status: "covered",
    agent_id: "hunter-1",
    reviewed_paths: ["src/router.ts", "src/authz.ts"],
    local_checks: [sourceCheck(), localCheck("verifier-1", { reviewed_paths: ["src/authz.ts"] })],
  });
  assert.deepEqual(errorsFor([independentlyVerified]), []);

  const unownedPath = unit({
    status: "covered",
    agent_id: "hunter-1",
    reviewed_paths: ["src/router.ts", "src/authz.ts"],
    local_checks: [sourceCheck()],
  });
  assert(errorsFor([unownedPath]).some((error) => error.includes("has no check owner")));

  for (const [checkAgentId, artifact] of [
    [null, "agents/hunter-1/artifacts/result.txt"],
    ["hunter-1", null],
    ["hunter-1", "result.txt"],
    ["hunter-1", "agents/hunter-2/artifacts/result.txt"],
    ["../hunter", "agents/../hunter/artifacts/result.txt"],
  ]) {
    const value = unit({
      status: "covered",
      agent_id: "hunter-1",
      reviewed_paths: ["src/router.ts"],
      local_checks: [localCheck(checkAgentId, { artifact })],
    });
    assert.notEqual(errorsFor([value]).length, 0, `${checkAgentId}: ${artifact}`);
  }

  const unownedSource = unit({
    status: "blocked",
    reviewed_paths: ["src/router.ts"],
    local_checks: [sourceCheck()],
    unresolved: ["The boundary behavior is not source-visible."],
  });
  assert(errorsFor([unownedSource]).some((error) => error.includes("unit with status \"blocked\" requires a canonical lowercase agent ID")));

  const sourceWithArtifact = unit({
    status: "covered",
    agent_id: "hunter-1",
    reviewed_paths: ["src/router.ts"],
    local_checks: [sourceCheck("hunter-1", { artifact: "agents/hunter-1/artifacts/source.txt" })],
  });
  assert(errorsFor([sourceWithArtifact]).some((error) => error.includes("source-only check must use null")));
});

test("requires canonical lowercase filesystem-safe agent IDs", () => {
  for (const value of ["hunter-1", "verifier_2", "a0"]) assert.equal(isSafeAgentId(value), true, value);
  for (const value of ["Hunter-1", "hunter.1", "hunter-1.", "hunter ", "con", "prn", "aux", "nul", "com1", "lpt9", "../hunter"]) {
    assert.equal(isSafeAgentId(value), false, value);
  }

  const caseAlias = unit({ status: "in_progress", agent_id: "Hunter-1" });
  assert(errorsFor([caseAlias]).some((error) => error.includes("canonical lowercase agent ID")));
});

test("enforces state evidence", () => {
  assert(errorsFor([unit({ status: "in_progress" })]).some((error) => error.includes("unit with status \"in_progress\" requires")));
  assert(errorsFor([unit({ status: "blocked" })]).some((error) => error.includes("unresolved")));
  assert(errorsFor([unit({ status: "candidate" })]).some((error) => error.includes("reviewed_paths")));

  assert.deepEqual(errorsFor([unit({ status: "in_progress", agent_id: "hunter-1" })]), []);
  const inProgressEvidence = unit({
    status: "in_progress",
    agent_id: "hunter-1",
    reviewed_paths: ["src/router.ts"],
    local_checks: [sourceCheck()],
  });
  assert(errorsFor([inProgressEvidence]).some((error) => error.includes("must keep this array empty")));

  const assignedPlanned = unit({
    agent_id: "hunter-1",
    reviewed_paths: ["src/router.ts"],
    local_checks: [sourceCheck()],
  });
  assert(errorsFor([assignedPlanned]).some((error) => error.includes("planned unit must be unassigned")));

  const candidate = unit({
    status: "candidate",
    agent_id: "hunter-1",
    reviewed_paths: ["src/router.ts"],
    local_checks: [sourceCheck("hunter-1", { invariant: "Ownership is required.", result: "No check exists." })],
    result_fingerprints: ["src-router-missing-owner-check"],
    unresolved: ["validation_budget_exhausted"],
  });
  assert.deepEqual(errorsFor([candidate]), []);

  const blocked = unit({
    status: "blocked",
    agent_id: "hunter-1",
    reviewed_paths: ["src/router.ts"],
    local_checks: [sourceCheck()],
    unresolved: ["The deployed policy is unavailable."],
  });
  assert.deepEqual(errorsFor([blocked]), []);
  const blockedFingerprint = { ...blocked, result_fingerprints: ["forbidden-fingerprint"] };
  assert(errorsFor([blockedFingerprint]).some((error) => error.includes("result_fingerprints")));

  for (const status of ["not_applicable", "out_of_scope", "deferred"]) {
    assert.deepEqual(errorsFor([unit({ status, unresolved: ["Reason recorded."] })]), []);
    const invalid = unit({
      status,
      agent_id: "hunter-1",
      reviewed_paths: ["src/router.ts"],
      local_checks: [sourceCheck()],
      result_fingerprints: ["forbidden-fingerprint"],
      unresolved: ["Reason recorded."],
    });
    const errors = errorsFor([invalid]);
    assert(errors.some((error) => error.includes("must be unassigned")), status);
    assert(errors.some((error) => error.includes("reviewed_paths")), status);
    assert(errors.some((error) => error.includes("result_fingerprints")), status);
  }

  const coveredFingerprint = unit({
    status: "covered",
    agent_id: "hunter-1",
    reviewed_paths: ["src/router.ts"],
    local_checks: [sourceCheck()],
    result_fingerprints: ["forbidden-fingerprint"],
  });
  assert(errorsFor([coveredFingerprint]).some((error) => error.includes("result_fingerprints")));

  const coveredUnresolved = unit({
    status: "covered",
    agent_id: "hunter-1",
    reviewed_paths: ["src/router.ts"],
    local_checks: [sourceCheck()],
    unresolved: ["Unexpected unresolved claim."],
  });
  assert(errorsFor([coveredUnresolved]).some((error) => error.includes("unresolved")));
});

test("archives prior evidence when a critic assigns a fresh owner", () => {
  const reassigned = unit({
    attempts: [archivedAttempt()],
    wave: 2,
    status: "in_progress",
    agent_id: "hunter-2",
  });
  assert.deepEqual(errorsFor([reassigned]), []);

  const finalClosure = unit({
    attempts: [archivedAttempt()],
    wave: 2,
    status: "covered",
    agent_id: "hunter-2",
    reviewed_paths: ["src/authz.ts"],
    local_checks: [sourceCheck("hunter-2", { reviewed_paths: ["src/authz.ts"] })],
  });
  assert.deepEqual(errorsFor([finalClosure]), []);
});

test("preserves candidate provenance when reassignment must be deferred", () => {
  const candidateAttempt = archivedAttempt({
    status: "candidate",
    result_fingerprints: ["src-router-missing-owner-check"],
    unresolved: ["validation_budget_exhausted"],
  });
  const deferred = unit({
    attempts: [candidateAttempt],
    wave: 2,
    status: "deferred",
    unresolved: ["quick_profile_final_critic"],
  });
  assert.deepEqual(errorsFor([deferred]), []);
});

test("allows shared artifacts within an archived attempt but rejects cross-attempt reuse", () => {
  const checks = [
    localCheck(),
    localCheck("hunter-1", { invariant: "The update preserves object ownership." }),
  ];
  const reassigned = unit({
    attempts: [archivedAttempt({ local_checks: checks })],
    wave: 2,
    status: "in_progress",
    agent_id: "hunter-2",
  });
  assert.deepEqual(errorsFor([reassigned]), []);

  const currentReuse = unit({
    ...reassigned,
    local_checks: [localCheck()],
  });
  assert(errorsFor([currentReuse]).some((error) => error.includes("artifact from an archived attempt cannot be reused")));

  const archivedReuse = unit({
    attempts: [
      ...reassigned.attempts,
      archivedAttempt({ wave: 2, agent_id: "hunter-2", local_checks: [localCheck()] }),
    ],
    wave: 3,
    status: "in_progress",
    agent_id: "hunter-3",
  });
  assert(errorsFor([archivedReuse]).some((error) => error.includes("artifact from an earlier attempt cannot be reused")));
});

test("rejects reassignment owner reuse and evidence mixing", () => {
  const reusedOwner = unit({
    attempts: [archivedAttempt()],
    wave: 2,
    status: "in_progress",
    agent_id: "hunter-1",
  });
  assert(errorsFor([reusedOwner]).some((error) => error.includes("current assignment owner must be fresh")));

  const mixedEvidence = unit({
    attempts: [archivedAttempt({ local_checks: [localCheck()] })],
    wave: 2,
    status: "covered",
    agent_id: "hunter-2",
    reviewed_paths: ["src/router.ts"],
    local_checks: [localCheck()],
  });
  const errors = errorsFor([mixedEvidence]);
  assert(errors.some((error) => error.includes("prior assignment owner evidence must remain")));
  assert(errors.some((error) => error.includes("artifact from an archived attempt cannot be reused")));

  const mixedHistory = unit({
    attempts: [
      archivedAttempt({ local_checks: [localCheck()] }),
      archivedAttempt({
        wave: 2,
        agent_id: "hunter-2",
        local_checks: [localCheck()],
      }),
    ],
    wave: 3,
    status: "in_progress",
    agent_id: "hunter-3",
  });
  const historyErrors = errorsFor([mixedHistory]);
  assert(historyErrors.some((error) => error.includes("prior assignment owner evidence must remain in its earlier attempt")));
  assert(historyErrors.some((error) => error.includes("artifact from an earlier attempt cannot be reused")));

  const unordered = unit({
    attempts: [archivedAttempt(), archivedAttempt({
      wave: 1,
      agent_id: "hunter-2",
      local_checks: [sourceCheck("hunter-2")],
    })],
    wave: 3,
    status: "in_progress",
    agent_id: "hunter-3",
  });
  assert(errorsFor([unordered]).some((error) => error.includes("strictly increasing")));
});

test("allows a covered archived attempt to share an artifact across reviewed paths", () => {
  const check1 = localCheck("hunter-1", { reviewed_paths: ["src/router.ts"] });
  const check2 = localCheck("hunter-1", { reviewed_paths: ["src/authz.ts"] });
  const sharedAttempt = archivedAttempt({
    status: "covered",
    reviewed_paths: ["src/router.ts", "src/authz.ts"],
    local_checks: [check1, check2],
    unresolved: [],
  });

  const validReassigned = unit({
    attempts: [sharedAttempt],
    wave: 2,
    status: "in_progress",
    agent_id: "hunter-2",
  });
  assert.deepEqual(errorsFor([validReassigned]), []);
});

test("rejects reuse of verifier owners from archived checks", () => {
  const reusedVerifier = unit({
    attempts: [archivedAttempt({ local_checks: [localCheck("verifier-1")] })],
    wave: 2,
    status: "covered",
    agent_id: "hunter-2",
    reviewed_paths: ["src/router.ts"],
    local_checks: [localCheck("verifier-1")],
  });
  assert(errorsFor([reusedVerifier]).some((error) => error.includes("prior verifier owner evidence must remain in its archived attempt")));

  const reusedAsHunter = unit({
    attempts: [archivedAttempt({ local_checks: [localCheck("verifier-1")] })],
    wave: 2,
    status: "in_progress",
    agent_id: "verifier-1",
  });
  assert(errorsFor([reusedAsHunter]).some((error) => error.includes("current assignment owner must be fresh after reassignment")));
});

test("reports a reused archived owner once when it also wrote a check", () => {
  const archived = () => archivedAttempt({ local_checks: [localCheck("hunter-1")] });
  const ownerErrors = (errors) => errors.filter((error) => error.includes(".agent_id:"));

  const asOwner = unit({ attempts: [archived()], wave: 2, status: "in_progress", agent_id: "hunter-1" });
  assert.deepEqual(ownerErrors(errorsFor([asOwner])), ["$[0].agent_id: current assignment owner must be fresh after reassignment"]);

  const asCurrentCheck = unit({
    attempts: [archived()],
    wave: 2,
    status: "covered",
    agent_id: "hunter-2",
    reviewed_paths: ["src/router.ts"],
    local_checks: [sourceCheck("hunter-1")],
  });
  assert.deepEqual(ownerErrors(errorsFor([asCurrentCheck])), [
    "$[0].local_checks[0].agent_id: prior assignment owner evidence must remain in its archived attempt",
  ]);

  const asArchivedCheck = unit({
    attempts: [archived(), archivedAttempt({ wave: 2, agent_id: "hunter-2", local_checks: [sourceCheck("hunter-1")] })],
    wave: 3,
    status: "in_progress",
    agent_id: "hunter-3",
  });
  assert.deepEqual(ownerErrors(errorsFor([asArchivedCheck])), [
    "$[0].attempts[1].local_checks[0].agent_id: prior assignment owner evidence must remain in its earlier attempt",
  ]);
});

test("rejects unsafe paths and malformed fingerprints", () => {
  for (const value of [
    "/etc/passwd",
    "../src/file.js",
    "src/../file.js",
    "src/con.txt",
    "src/PRN",
    "src/AUX.c",
    "src/NUL",
    "src/CLOCK$.txt",
    "src/conin$.txt",
    "src/conout$",
    "src/COM1.log",
    "src/lpt9",
    "src/COM\u00b9.log",
    "src/COM\u00b2.log",
    "src/COM\u00b3.log",
    "src/lpt\u00b9",
    "src/lpt\u00b2",
    "src/lpt\u00b3",
    "src/file.js.",
    "C:/src/file.js",
    "src/file\n.js",
    "src/file\u0085.js",
    "src/file\u2028.js",
    "src/file\u200b.js",
    "src/file\u034f.js",
    "src/file\ufe0f.js",
  ]) {
    assert.equal(isSafeRelativePath(value), false, value);
  }
  assert.equal(isSafeRelativePath("src/handler.js"), true);
  assert.equal(isSafeRelativePath("src/caf\u00e9/handler.js"), true);
  assert(errorsFor([unit({ starting_paths: ["../src/router.ts"] })]).some((error) => error.includes("repository-relative path")));
  assert(errorsFor([unit({
    status: "candidate",
    agent_id: "hunter-1",
    reviewed_paths: ["src/router.ts"],
    local_checks: [sourceCheck("hunter-1", { invariant: "Ownership is required.", result: "No check exists." })],
    result_fingerprints: ["not stable"],
  })]).some((error) => error.includes("invalid fingerprint")));
});

test("rejects format, default-ignorable, and invalid-scalar prose", () => {
  for (const invisible of ["\u200b", "\u034f", "\ufe0f", "\ud800"]) {
    assert(errorsFor([unit({ surface: invisible })]).some((error) => error.includes("surface")), JSON.stringify(invisible));
    assert(errorsFor([unit({
      excluded_blocks: [{ block: "ATTACK-CLASSES.md#Access control", reason: invisible }],
    })]).some((error) => error.includes("reason")), JSON.stringify(invisible));
  }
});

test("quotes input-derived controls in direct validation errors", () => {
  const invalidStatus = `invalid-${TERMINAL_CONTROL_PAYLOAD}`;
  const invalidPath = `src/${TERMINAL_CONTROL_PAYLOAD}.js`;
  const value = unit({
    status: invalidStatus,
    agent_id: "hunter-1",
    reviewed_paths: [invalidPath],
    local_checks: [sourceCheck()],
    result_fingerprints: ["force-state-error"],
  });
  const output = errorsFor([value]).join("\n");

  assert.match(output, /\$\[0\]\.status/);
  assert.match(output, /\$\[0\]\.reviewed_paths/);
  assert.match(output, /\\u001b/);
  assert.match(output, /\\u0007/);
  assert.match(output, /\\u0085/);
  assert.match(output, /\\u202e/);
  assertNoInjectedControlBytes(output);
});

test("quotes input-derived controls in CLI validation errors", () => {
  const value = unit({
    status: `invalid-${TERMINAL_CONTROL_PAYLOAD}`,
    result_fingerprints: ["force-state-error"],
  });
  const result = runCli(JSON.stringify([value]));

  assert.equal(result.status, 1, cliOutput(result));
  assert.match(result.stderr, /\$\[0\]\.status/);
  assert.match(result.stderr, /\\u001b/);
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
  assert.equal(result.stderr, "Failed to parse coverage ledger: invalid JSON syntax\n");
  assertNoInjectedControlBytes(result.stderr);
});

test("does not reflect controls from a failed CLI input path", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "validate-coverage-ledger-path-"));
  const missingPath = path.join(directory, `missing-${TERMINAL_CONTROL_PAYLOAD}.json`);
  try {
    const result = spawnSync(process.execPath, [validatorPath, missingPath], {
      encoding: "utf8",
      timeout: CLI_TIMEOUT_MS,
    });
    assert.equal(result.status, 1, cliOutput(result));
    assert.match(result.stderr, /Failed to read coverage ledger:/);
    assertNoInjectedControlBytes(result.stderr);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("rejects invalid UTF-8 through the CLI", () => {
  const encoded = Buffer.from(JSON.stringify([unit()]));
  const marker = Buffer.from("Update-user route");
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
  assert.doesNotMatch(output, /TypeError|stack|at validate-coverage-ledger/i);
});

test("rejects a FIFO through the CLI without blocking", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "validate-coverage-ledger-fifo-"));
  const fifoPath = path.join(directory, "coverage-ledger.json");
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
    assert.doesNotMatch(output, /stack|at validate-coverage-ledger/i);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("rejects a symlink through the CLI", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "validate-coverage-ledger-symlink-"));
  const targetPath = path.join(directory, "target.json");
  const symlinkPath = path.join(directory, "coverage-ledger.json");
  try {
    fs.writeFileSync(targetPath, JSON.stringify([unit()]));
    if (!symlinkOrSkip(t, targetPath, symlinkPath)) return;
    const result = runValidator([symlinkPath]);
    const output = cliOutput(result);
    assert.notEqual(result.error && result.error.code, "ETIMEDOUT", output);
    assert.equal(result.status, 1, output);
    assert.match(output, /input must not be a symlink; use --unsafe-open \(SECURITY_AUDIT_UNSAFE_OPEN=1\)/);
    assert.doesNotMatch(output, /PASS|stack|at validate-coverage-ledger/i);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("reads a symlink target through the CLI only with the unsafe-open opt-in", (t) => {
  withTemporaryDirectory("validate-coverage-ledger-symlink-", (directory) => {
    const targetPath = path.join(directory, "target.json");
    const symlinkPath = path.join(directory, "coverage-ledger.json");
    fs.writeFileSync(targetPath, JSON.stringify([unit()]));
    if (!symlinkOrSkip(t, targetPath, symlinkPath)) return;
    const resolved = JSON.stringify(fs.realpathSync(targetPath));
    for (const options of [{ args: ["--unsafe-open", symlinkPath] }, { args: [symlinkPath], env: { [UNSAFE_OPEN_ENV]: "1" } }]) {
      const result = runValidator(options.args, options);
      assert.equal(result.status, 0, cliOutput(result));
      assert.match(result.stdout, /PASS: 1 coverage units valid/);
      assert.ok(result.stderr.includes(`warning: input is a symlink; --unsafe-open (SECURITY_AUDIT_UNSAFE_OPEN=1) is set, so the validator reads its target ${resolved}`), cliOutput(result));
    }
  });
});

test("rejects a FIFO through the CLI even with the unsafe-open opt-in", (t) => {
  withTemporaryDirectory("validate-coverage-ledger-fifo-", (directory) => {
    const fifoPath = path.join(directory, "coverage-ledger.json");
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
  withTemporaryDirectory("validate-coverage-ledger-args-", (directory) => {
    const validPath = path.join(directory, "valid.json");
    const invalidPath = path.join(directory, "invalid.json");
    fs.writeFileSync(validPath, JSON.stringify([unit()]));
    fs.writeFileSync(invalidPath, JSON.stringify([null]));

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
      ["--no-artifact-check", validPath],
      ["--artifact-root", directory, validPath],
      ["--", validPath],
      ["-h"],
      ["--unsafe-open=1", validPath],
      ["--unsafe-open"],
    ]) {
      const result = runValidator(args);
      assert.equal(result.status, 1, `${JSON.stringify(args)}: ${cliOutput(result)}`);
      assert.match(result.stderr, /^Usage: node validate-coverage-ledger\.cjs <path-to-coverage-ledger\.json>\n[^]*\[--unsafe-open\][^]*--unsafe-open: read a symlink input/, JSON.stringify(args));
      assert.match(result.stderr, /coverage ledger of a six-phase audit\. A unit review writes no coverage ledger\./, JSON.stringify(args));
      assert.equal(result.stdout, "", JSON.stringify(args));
    }
  });
});

test("accepts a local check artifact that is an existing regular file", () => {
  assert.deepEqual(errorsFor([coveredByLocalCheck()]), []);

  const result = runCli(JSON.stringify([coveredByLocalCheck()]), { files: ARTIFACT_FILES });
  assert.equal(result.status, 0, cliOutput(result));
  assert.match(result.stdout, /PASS: 1 coverage units valid/);

  const archived = unit({
    attempts: [archivedAttempt({ local_checks: [localCheck()] })],
    wave: 2,
    status: "in_progress",
    agent_id: "hunter-2",
  });
  assert.deepEqual(errorsFor([archived]), []);
});

test("rejects a local check artifact that has no file", () => {
  const missing = coveredByLocalCheck({
    local_checks: [localCheck("hunter-1", { artifact: "agents/hunter-1/artifacts/absent.txt" })],
  });
  assert.deepEqual(errorsFor([missing]), [
    '$[0].local_checks[0].artifact: artifact file "agents/hunter-1/artifacts/absent.txt" does not exist in the ledger directory',
  ]);

  const missingOwnerDirectory = coveredByLocalCheck({
    agent_id: "hunter-9",
    local_checks: [localCheck("hunter-9")],
  });
  assert.deepEqual(errorsFor([missingOwnerDirectory]), [
    '$[0].local_checks[0].artifact: artifact file "agents/hunter-9/artifacts/result.txt" does not exist in the ledger directory',
  ]);

  const belowFile = coveredByLocalCheck({
    local_checks: [localCheck("hunter-1", { artifact: "agents/hunter-1/artifacts/result.txt/inner.txt" })],
  });
  assert.deepEqual(errorsFor([belowFile]), [
    '$[0].local_checks[0].artifact: artifact file "agents/hunter-1/artifacts/result.txt/inner.txt" does not exist in the ledger directory',
  ]);

  const archived = unit({
    attempts: [archivedAttempt({
      local_checks: [localCheck("hunter-1", { artifact: "agents/hunter-1/artifacts/absent.txt" })],
    })],
    wave: 2,
    status: "in_progress",
    agent_id: "hunter-2",
  });
  assert.deepEqual(errorsFor([archived]), [
    '$[0].attempts[0].local_checks[0].artifact: artifact file "agents/hunter-1/artifacts/absent.txt" does not exist in the ledger directory',
  ]);

  // The CLI resolves the path against the directory of the ledger file.
  const result = runCli(JSON.stringify([coveredByLocalCheck()]));
  const output = cliOutput(result);
  assert.equal(result.status, 1, output);
  assert.match(result.stderr, /ERROR: \$\[0\]\.local_checks\[0\]\.artifact: artifact file "agents\/hunter-1\/artifacts\/result\.txt" does not exist in the ledger directory/);
  assert.match(result.stderr, /FAIL: 1 validation error\(s\)/);
  assert.doesNotMatch(output, /PASS|stack|at validate-coverage-ledger/i);

  const otherOwner = runCli(JSON.stringify([coveredByLocalCheck()]), {
    files: { "agents/hunter-2/artifacts/result.txt": "other owner\n" },
  });
  assert.equal(otherOwner.status, 1, cliOutput(otherOwner));
});

test("rejects a local check artifact that is not a regular file", (t) => {
  withTemporaryDirectory("validate-coverage-ledger-artifact-", (directory) => {
    const artifacts = path.join(directory, "agents", "hunter-1", "artifacts");
    fs.mkdirSync(path.join(artifacts, "result.txt"), { recursive: true });
    assert.deepEqual(validateDocument([coveredByLocalCheck()], directory), [
      '$[0].local_checks[0].artifact: artifact file "agents/hunter-1/artifacts/result.txt" must be a regular file',
    ]);

    const fifoCheck = coveredByLocalCheck({
      local_checks: [localCheck("hunter-1", { artifact: "agents/hunter-1/artifacts/pipe.txt" })],
    });
    if (!fifoOrSkip(t, path.join(artifacts, "pipe.txt"))) return;
    assert.deepEqual(validateDocument([fifoCheck], directory), [
      '$[0].local_checks[0].artifact: artifact file "agents/hunter-1/artifacts/pipe.txt" must be a regular file',
    ]);
  });
});

test("rejects a local check artifact that is or passes through a symlink", (t) => {
  withTemporaryDirectory("validate-coverage-ledger-artifact-", (directory) => {
    const root = path.join(directory, "output");
    const outside = path.join(directory, "outside");
    writeFiles(outside, { "result.txt": "outside\n", "artifacts/result.txt": "outside\n" });
    writeFiles(root, { "agents/hunter-1/artifacts/real.txt": "inside\n" });
    const artifacts = path.join(root, "agents", "hunter-1", "artifacts");
    if (!symlinkOrSkip(t, path.join(outside, "result.txt"), path.join(artifacts, "result.txt"))) return;
    fs.symlinkSync("real.txt", path.join(artifacts, "alias.txt"));
    fs.mkdirSync(path.join(root, "agents", "hunter-2"));
    fs.symlinkSync(path.join(outside, "artifacts"), path.join(root, "agents", "hunter-2", "artifacts"));

    for (const [agentId, artifact] of [
      ["hunter-1", "agents/hunter-1/artifacts/result.txt"],
      ["hunter-1", "agents/hunter-1/artifacts/alias.txt"],
      ["hunter-2", "agents/hunter-2/artifacts/result.txt"],
    ]) {
      const value = coveredByLocalCheck({ agent_id: agentId, local_checks: [localCheck(agentId, { artifact })] });
      assert.deepEqual(validateDocument([value], root), [
        `$[0].local_checks[0].artifact: artifact file "${artifact}" must not be or pass through a symlink`,
      ]);
    }

    const real = coveredByLocalCheck({
      local_checks: [localCheck("hunter-1", { artifact: "agents/hunter-1/artifacts/real.txt" })],
    });
    assert.deepEqual(validateDocument([real], root), []);
  });
});

test("fails closed when no ledger directory is given", () => {
  for (const artifactRoot of [undefined, null, "", 7]) {
    assert.deepEqual(validateDocument([coveredByLocalCheck()], artifactRoot), [
      '$[0].local_checks[0].artifact: artifact file "agents/hunter-1/artifacts/result.txt" cannot be checked without the ledger directory',
    ]);
  }
  assert.deepEqual(validateDocument([unit()]), []);
  assert.notEqual(validateDocument([coveredByLocalCheck()], path.join(ARTIFACT_ROOT, "absent")).length, 0);
});

test("fails closed without O_NOFOLLOW and O_NONBLOCK unless the user opts in", () => {
  withTemporaryDirectory("validate-coverage-ledger-fallback-", (directory) => {
    const nodeArgs = writeHideOpenFlagsPreload(directory);
    const contents = JSON.stringify([coveredByLocalCheck()]);

    const refused = runCli(contents, { nodeArgs, files: ARTIFACT_FILES });
    assert.equal(refused.status, 1, cliOutput(refused));
    assert.equal(refused.stderr, `Failed to read coverage ledger: ${NO_FOLLOW_REFUSAL}\n`);
    assert.equal(refused.stdout, "");

    for (const optIn of [{ args: ["--unsafe-open"] }, { env: { [UNSAFE_OPEN_ENV]: "1" } }]) {
      const accepted = runCli(contents, { nodeArgs, files: ARTIFACT_FILES, ...optIn });
      assert.equal(accepted.status, 0, cliOutput(accepted));
      assert.match(accepted.stdout, /PASS: 1 coverage units valid/);
      assert.match(accepted.stderr, /^warning: --unsafe-open \(SECURITY_AUDIT_UNSAFE_OPEN=1\) is set and this platform cannot open files without following links \(no O_NOFOLLOW\); the validator uses a weaker lstat and fstat check\n$/);
    }
  });
});

test("reads input without O_NOFOLLOW and O_NONBLOCK with the unsafe-open opt-in", () => {
  withTemporaryDirectory("validate-coverage-ledger-fallback-", (directory) => {
    const nodeArgs = writeHideOpenFlagsPreload(directory);
    const args = ["--unsafe-open"];

    const missingArtifact = runCli(JSON.stringify([coveredByLocalCheck()]), { nodeArgs, args });
    assert.equal(missingArtifact.status, 1, cliOutput(missingArtifact));
    assert.match(missingArtifact.stderr, /does not exist in the ledger directory/);

    const invalid = runCli(JSON.stringify([null]), { nodeArgs, args });
    assert.equal(invalid.status, 1, cliOutput(invalid));
    assert.match(invalid.stderr, /FAIL: \d+ validation error\(s\)/);

    // The size limit holds with the opt-in.
    const oversized = runCli(Buffer.alloc(LIMITS.inputBytes + 1, 0x20), { nodeArgs, args });
    assert.equal(oversized.status, 1, cliOutput(oversized));
    assert.match(oversized.stderr, new RegExp(`input exceeds ${LIMITS.inputBytes} byte limit`));

    const missing = runValidator([...args, path.join(directory, "absent.json")], { nodeArgs });
    assert.equal(missing.status, 1, cliOutput(missing));
    assert.match(missing.stderr, /Failed to read coverage ledger: input could not be opened or read safely\n$/);
    assert.doesNotMatch(missing.stdout, /PASS/);

    const directoryInput = runValidator([...args, directory], { nodeArgs });
    assert.equal(directoryInput.status, 1, cliOutput(directoryInput));
    assert.match(directoryInput.stderr, /input must be a regular file/);
  });
});

test("reads a symlink target without O_NOFOLLOW and O_NONBLOCK only with the unsafe-open opt-in", (t) => {
  withTemporaryDirectory("validate-coverage-ledger-fallback-", (directory) => {
    const nodeArgs = writeHideOpenFlagsPreload(directory);
    const targetPath = path.join(directory, "target.json");
    const symlinkPath = path.join(directory, "coverage-ledger.json");
    fs.writeFileSync(targetPath, JSON.stringify([unit()]));
    if (!symlinkOrSkip(t, targetPath, symlinkPath)) return;

    const refused = runValidator([symlinkPath], { nodeArgs });
    assert.equal(refused.status, 1, cliOutput(refused));
    assert.match(refused.stderr, /no O_NOFOLLOW/);

    const accepted = runValidator([symlinkPath], { nodeArgs, env: { [UNSAFE_OPEN_ENV]: "1" } });
    assert.equal(accepted.status, 0, cliOutput(accepted));
    assert.ok(accepted.stderr.includes(`reads its target ${JSON.stringify(fs.realpathSync(targetPath))}`), cliOutput(accepted));
  });
});

test("rejects a FIFO without O_NOFOLLOW and O_NONBLOCK even with the unsafe-open opt-in", (t) => {
  withTemporaryDirectory("validate-coverage-ledger-fallback-", (directory) => {
    const nodeArgs = writeHideOpenFlagsPreload(directory);
    const fifoPath = path.join(directory, "coverage-ledger.json");
    if (!fifoOrSkip(t, fifoPath)) return;

    const result = runValidator(["--unsafe-open", fifoPath], { nodeArgs });
    const output = cliOutput(result);
    assert.notEqual(result.error && result.error.code, "ETIMEDOUT", output);
    assert.equal(result.status, 1, output);
    assert.match(output, /input must be a regular file/);
    assert.doesNotMatch(output, /PASS|stack|at validate-coverage-ledger/i);
  });
});

test("reads input on Windows without the unsafe-open opt-in", () => {
  withTemporaryDirectory("validate-coverage-ledger-windows-", (directory) => {
    const nodeArgs = writeHideOpenFlagsPreload(directory, "win32");

    const accepted = runCli(JSON.stringify([coveredByLocalCheck()]), { nodeArgs, files: ARTIFACT_FILES });
    assert.equal(accepted.status, 0, cliOutput(accepted));
    assert.match(accepted.stdout, /PASS: 1 coverage units valid/);
    assert.equal(accepted.stderr, "");

    const oversized = runCli(Buffer.alloc(LIMITS.inputBytes + 1, 0x20), { nodeArgs, args: ["--unsafe-open"] });
    assert.equal(oversized.status, 1, cliOutput(oversized));
    assert.match(oversized.stderr, new RegExp(`input exceeds ${LIMITS.inputBytes} byte limit`));

    const directoryInput = runValidator([directory], { nodeArgs });
    assert.equal(directoryInput.status, 1, cliOutput(directoryInput));
    assert.match(directoryInput.stderr, /input must be a regular file/);
  });
});

test("--findings reads through the safe-open helper with the same opt-in", (t) => {
  withTemporaryDirectory("validate-coverage-ledger-findings-", (directory) => {
    const ledgerPath = path.join(directory, "coverage-ledger.json");
    const findingsPath = path.join(directory, "findings.json");
    const linkPath = path.join(directory, "findings-link.json");
    fs.writeFileSync(ledgerPath, JSON.stringify([unit()]));
    fs.writeFileSync(findingsPath, "[]");

    const accepted = runValidator(["--findings", findingsPath, ledgerPath]);
    assert.equal(accepted.status, 0, cliOutput(accepted));

    const directoryInput = runValidator(["--findings", directory, ledgerPath]);
    assert.equal(directoryInput.status, 1, cliOutput(directoryInput));
    assert.match(directoryInput.stderr, /ERROR: --findings must be a regular file/);

    // The size limit holds with the opt-in.
    const oversizedPath = path.join(directory, "oversized.json");
    fs.writeFileSync(oversizedPath, Buffer.alloc(LIMITS.inputBytes + 1, 0x20));
    const oversized = runValidator(["--unsafe-open", "--findings", oversizedPath, ledgerPath]);
    assert.equal(oversized.status, 1, cliOutput(oversized));
    assert.match(oversized.stderr, new RegExp(`ERROR: --findings exceeds ${LIMITS.inputBytes} byte limit`));

    // A flagless platform other than Windows reads --findings only with the opt-in.
    const nodeArgs = writeHideOpenFlagsPreload(directory);
    const flagless = runValidator(["--unsafe-open", "--findings", findingsPath, ledgerPath], { nodeArgs });
    assert.equal(flagless.status, 0, cliOutput(flagless));
    assert.equal(flagless.stderr.match(/^warning:/gm).length, 1, cliOutput(flagless));

    if (!symlinkOrSkip(t, findingsPath, linkPath)) return;
    const refused = runValidator(["--findings", linkPath, ledgerPath]);
    assert.equal(refused.status, 1, cliOutput(refused));
    assert.match(refused.stderr, /ERROR: --findings must not be a symlink; use --unsafe-open/);
    for (const options of [{ args: ["--unsafe-open", "--findings", linkPath, ledgerPath] }, { args: ["--findings", linkPath, ledgerPath], env: { [UNSAFE_OPEN_ENV]: "1" } }]) {
      const followed = runValidator(options.args, options);
      assert.equal(followed.status, 0, cliOutput(followed));
      assert.ok(followed.stderr.includes(`warning: --findings is a symlink; --unsafe-open (SECURITY_AUDIT_UNSAFE_OPEN=1) is set, so the validator reads its target ${JSON.stringify(fs.realpathSync(findingsPath))}`), cliOutput(followed));
    }
  });
});

test("rejects deeply nested input without recursion failure", () => {
  let nested = 0;
  for (let depth = 0; depth < 20000; depth++) nested = [nested];
  assert(errorsFor(nested).some((error) => error.includes("exceeds nesting depth limit 64")));

  const result = runCli(`${"[".repeat(20000)}0${"]".repeat(20000)}`);
  const output = cliOutput(result);
  assert.notEqual(result.error && result.error.code, "ETIMEDOUT", output);
  assert.equal(result.status, 1, output);
  assert.match(output, /exceeds nesting depth limit 64/);
  assert.doesNotMatch(output, /RangeError|Maximum call stack|stack|at validate-coverage-ledger/i);
});

test("rejects multi-megabyte nesting under a constrained Node heap", () => {
  const openContainers = "[".repeat(2000000);
  const cases = [
    openContainers,
    `${openContainers}0${"]".repeat(2000000)}`,
  ];
  for (const contents of cases) {
    const result = runCli(contents, {
      nodeArgs: ["--max-old-space-size=64"],
      timeout: HOSTILE_CLI_TIMEOUT_MS,
    });
    const output = cliOutput(result);
    assert.notEqual(result.error && result.error.code, "ETIMEDOUT", output);
    assert.equal(result.status, 1, output);
    assert.match(output, /exceeds nesting depth limit 64/);
    assert.doesNotMatch(output, /heap out of memory|allocation failed|RangeError|Maximum call stack|stack|at validate-coverage-ledger/i);
  }
});

test("caps malformed 10000-unit validation output", () => {
  assert.equal(errorsFor(Array.from({ length: LIMITS.units }, () => null)).length, LIMITS.validationErrors);

  const result = runCli(JSON.stringify(Array.from({ length: LIMITS.units }, () => null)));
  const output = cliOutput(result);
  assert.notEqual(result.error && result.error.code, "ETIMEDOUT", output);
  assert.equal(result.status, 1, output);
  assert.match(output, /output capped at 100/);
  assert(output.length < 20000, `unexpected output length ${output.length}`);
  assert.doesNotMatch(output, /RangeError|Maximum call stack|stack|at validate-coverage-ledger/i);
});

test("rejects malformed top-level data and excessive unit counts", () => {
  assert.deepEqual(errorsFor({ units: [] }), ["$: expected a top-level array"]);
  const tooMany = Array.from({ length: 10001 }, () => null);
  const errors = errorsFor(tooMany);
  assert.deepEqual(errors, ["$: exceeds 10000 coverage units"]);

  const oversizedCollection = unit({ extra: Array.from({ length: LIMITS.collectionItems + 1 }, () => null) });
  assert(errorsFor([oversizedCollection]).some((error) => error.includes("exceeds 1000 entries")));
});

test("accepts a canonical ID derived from near-maximum multibyte references", () => {
  const canonicalRefs = {
    surface: "\u6f22".repeat(1024),
    boundary: "\u00e9".repeat(1024),
    subsystem: "packages/api",
    attack_class: "\u6f22".repeat(1023) + "\u00e9",
  };
  const value = unit({ canonical_refs: canonicalRefs });
  assert(value.coverage_id.length > 16384, `coverage_id length ${value.coverage_id.length}`);
  assert(value.coverage_id.length <= 65536, `coverage_id length ${value.coverage_id.length}`);
  assert.deepEqual(errorsFor([value]), []);

  const result = runCli(JSON.stringify([value]));
  assert.equal(result.status, 0, cliOutput(result));
});

test("cross checks: block names, paths in the checkout, parent ownership, and findings fingerprints", () => {
  const { crossChecks } = require("./validate-coverage-ledger.cjs");
  const fs = require("node:fs");
  const os = require("node:os");
  const p = require("node:path");
  const repo = fs.mkdtempSync(p.join(os.tmpdir(), "ledger-repo-"));
  fs.mkdirSync(p.join(repo, "src"));
  fs.writeFileSync(p.join(repo, "src", "a.ts"), "x");
  const findings = p.join(repo, "findings.json");
  fs.writeFileSync(findings, JSON.stringify([{ fingerprint: "a/one" }, { fingerprint: "a/old" }]));
  const unit = {
    ordinary_attack_class_block: null, selected_companion_blocks: ["WEB-PROTOCOL-AND-AUTH.md#Step-up binding and bypass", "WEB-PROTOCOL-AND-AUTH.md#No such block"],
    excluded_blocks: [], starting_paths: ["src/a.ts", "src/missing.ts"], reviewed_paths: [], agent_id: "parent", local_checks: [{ agent_id: "h1" }],
    result_fingerprints: ["a/one", "a/two"], attempts: [{ result_fingerprints: ["a/old"] }],
  };
  const errors = crossChecks([unit], { skill: __dirname, repo, findings, parent: "parent" });
  assert.equal(errors.length, 4, errors.join("\n"));
  assert.ok(errors.some((e) => /No such block/.test(e)));
  assert.ok(errors.some((e) => /missing\.ts/.test(e)));
  assert.ok(errors.some((e) => /parent owns this unit/.test(e)));
  assert.ok(errors.some((e) => /a\/two/.test(e)));
});

// The run-state contract of run-metadata.json. SKILL.md fixes the required fields, the two terminal
// states, and the exact incomplete_reason tokens that a later run and an owner key on.
function runMetadata(overrides = {}) {
  return Object.assign({
    run_id: "run-1",
    repo: "example",
    target: "/srv/example",
    source_ref: "0f3b2c1",
    profile: "standard",
    scope_paths: [],
    budget: null,
    execution_policy: "sandboxed-source-and-local-only",
    run_status: "in_progress",
  }, overrides);
}

function runMetadataProblems(metadata, ledger = []) {
  const { runMetadataErrors } = require("./validate-coverage-ledger.cjs");
  const fs = require("node:fs");
  const os = require("node:os");
  const p = require("node:path");
  const directory = fs.mkdtempSync(p.join(os.tmpdir(), "ledger-run-metadata-"));
  const file = p.join(directory, "run-metadata.json");
  fs.writeFileSync(file, typeof metadata === "string" ? metadata : JSON.stringify(metadata));
  try {
    return runMetadataErrors(ledger, { skill: __dirname, runMetadata: file });
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

test("run metadata: a valid in_progress run passes, and every required field is required", () => {
  assert.deepEqual(runMetadataProblems(runMetadata()), []);
  assert.deepEqual(runMetadataProblems(runMetadata({ run_status: "complete" })), []);
  assert.deepEqual(runMetadataProblems(runMetadata({ profile: "quick", scope_paths: ["src/api"], budget: 40, run_status: "complete" })), []);
  for (const field of ["run_id", "repo", "target", "source_ref", "profile", "scope_paths", "budget", "execution_policy", "run_status"]) {
    const value = runMetadata();
    delete value[field];
    const errors = runMetadataProblems(value);
    assert.ok(errors.some((e) => e.includes(`run-metadata.json.${field}: required field is missing`)), `${field}: ${errors.join("; ")}`);
  }
});

test("run metadata: the run_status enum, the execution policy, the profile, and the field types", () => {
  const problem = (overrides, pattern) => {
    const errors = runMetadataProblems(runMetadata(overrides));
    assert.ok(errors.some((e) => pattern.test(e)), `${JSON.stringify(overrides)}: ${errors.join("; ")}`);
  };
  problem({ run_status: "InProgress" }, /run_status: expected one of in_progress, complete, incomplete/);
  problem({ run_status: "done" }, /run_status: expected one of/);
  problem({ profile: "thorough" }, /profile: expected one of quick, standard, deep/);
  problem({ execution_policy: "anything-goes" }, /execution_policy: expected "sandboxed-source-and-local-only"/);
  problem({ scope_paths: "src/api" }, /scope_paths: expected an array/);
  problem({ scope_paths: ["../outside"] }, /scope_paths\[0\]: invalid repository-relative path/);
  problem({ budget: 0 }, /budget: expected null or a positive whole number/);
  problem({ budget: "40" }, /budget: expected null or a positive whole number/);
  problem({ run_id: "" }, /run_id: expected visible text/);
  assert.deepEqual(runMetadataProblems("[]"), ["run-metadata.json: expected a top-level object"]);
  assert.ok(runMetadataProblems('{"run_id": "a", "run_id": "b"}').some((e) => /duplicate object key/.test(e)));
});

test("run metadata: incomplete_reason is one of the documented tokens, and only an incomplete run has one", () => {
  const { INCOMPLETE_REASONS } = require("./validate-coverage-ledger.cjs");
  for (const reason of INCOMPLETE_REASONS) {
    const ledger = reason === "validation_budget_exhausted"
      ? [unit({ status: "candidate", agent_id: "hunter-1", reviewed_paths: ["src/router.ts"], local_checks: [{ agent_id: "hunter-1", reviewed_paths: ["src/router.ts"], invariant: "i", method: "source", result: "r", artifact: null }], result_fingerprints: ["a/one"], unresolved: ["validation_budget_exhausted"] })]
      : [];
    assert.deepEqual(runMetadataProblems(runMetadata({ run_status: "incomplete", incomplete_reason: reason }), ledger), [], reason);
  }
  const errors = runMetadataProblems(runMetadata({ run_status: "incomplete" }));
  assert.ok(errors.some((e) => /incomplete_reason: an incomplete run records its exact reason/.test(e)), errors.join("; "));
  // A free-text reason, or the documented words with a trailing space, is not the token.
  for (const reason of ["validation budget exhausted ", "validation_budget_exhausted ", "we ran out of budget"]) {
    const problems = runMetadataProblems(runMetadata({ run_status: "incomplete", incomplete_reason: reason }));
    assert.ok(problems.some((e) => /incomplete_reason: expected one of/.test(e)), `${JSON.stringify(reason)}: ${problems.join("; ")}`);
  }
  const extra = runMetadataProblems(runMetadata({ run_status: "complete", incomplete_reason: "critic_budget_exhausted" }));
  assert.ok(extra.some((e) => /incomplete_reason: only an incomplete run has a reason/.test(e)), extra.join("; "));
});

test("run metadata: an unvalidated candidate unit and validation_budget_exhausted need each other", () => {
  const unvalidated = unit({
    status: "candidate",
    agent_id: "hunter-1",
    reviewed_paths: ["src/router.ts"],
    local_checks: [{ agent_id: "hunter-1", reviewed_paths: ["src/router.ts"], invariant: "ownership", method: "source", result: "no owner check", artifact: null }],
    result_fingerprints: ["a/one"],
    unresolved: ["validation_budget_exhausted"],
  });
  assert.deepEqual(errorsFor([unvalidated]), [], "the unit itself is a valid candidate");
  for (const status of [{ run_status: "complete" }, { run_status: "in_progress" }, { run_status: "incomplete", incomplete_reason: "critic_budget_exhausted" }]) {
    const errors = runMetadataProblems(runMetadata(status), [unvalidated]);
    assert.ok(errors.some((e) => /is an unvalidated candidate, so the run is incomplete with incomplete_reason "validation_budget_exhausted"/.test(e)), `${JSON.stringify(status)}: ${errors.join("; ")}`);
  }
  const unsupported = runMetadataProblems(runMetadata({ run_status: "incomplete", incomplete_reason: "validation_budget_exhausted" }), [unit()]);
  assert.ok(unsupported.some((e) => /needs a candidate unit whose unresolved facts hold that reason/.test(e)), unsupported.join("; "));
});

test("run metadata: the CLI reads --run-metadata beside the ledger and fails a complete run with an unvalidated candidate", () => {
  const fs = require("node:fs");
  const os = require("node:os");
  const p = require("node:path");
  const directory = fs.mkdtempSync(p.join(os.tmpdir(), "ledger-run-metadata-cli-"));
  try {
    const value = unit({
      status: "candidate",
      agent_id: "hunter-1",
      reviewed_paths: ["src/router.ts"],
      local_checks: [{ agent_id: "hunter-1", reviewed_paths: ["src/router.ts"], invariant: "ownership", method: "source", result: "no owner check", artifact: null }],
      result_fingerprints: ["a/one"],
      unresolved: ["validation_budget_exhausted"],
    });
    const ledger = p.join(directory, "coverage-ledger.json");
    const metadata = p.join(directory, "run-metadata.json");
    fs.writeFileSync(ledger, JSON.stringify([value]));
    fs.writeFileSync(metadata, JSON.stringify(runMetadata({ run_status: "complete" })));
    const bad = runValidator([ledger, "--run-metadata", metadata]);
    assert.equal(bad.status, 1, cliOutput(bad));
    assert.match(cliOutput(bad), /unvalidated candidate/);

    fs.writeFileSync(metadata, JSON.stringify(runMetadata({ run_status: "incomplete", incomplete_reason: "validation_budget_exhausted" })));
    const good = runValidator([ledger, "--run-metadata", metadata]);
    assert.equal(good.status, 0, cliOutput(good));
    assert.match(cliOutput(good), /PASS: 1 coverage units valid/);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
