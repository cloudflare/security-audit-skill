const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const schema = require("./review-schema.json");
const {
  CHANGES, CHECK_MARKER, CONFIDENCES, checkLocation, migrationPath, EXIT_INCOMPLETE, EXIT_SECOND_CHECK, LIMITS, SEVERITIES, VERDICTS, OutputError, cleanText, dedupe, embeddedObjects, evaluate,
  extractReview, fingerprint, md, normaliseReview, packetData, parseArgs, readVerdicts, renderAnnotations, renderCheckPacket, renderCodeQuality,
  packetCoverage, renderMarkdown, renderSarif, resolveInRepo, resolveInSources,
} = require("./gate.cjs");

const gatePath = path.join(__dirname, "gate.cjs");
const CLI_TIMEOUT_MS = 5000;
const ZWSP = "\u200b";
const findingSchema = schema.properties.findings.items;

function finding(overrides = {}) {
  return {
    title: "Upload name reaches the file path",
    severity: "high",
    confidence: "high",
    change: "introduced",
    category: "path-traversal",
    file: "src/a.js",
    line: 3,
    attacker: "A signed-in user who sets the upload name",
    path: "req.body.name -> path.join -> fs.writeFile",
    missing_control: "The name is not checked for parent segments",
    impact: "The user writes a file outside the upload directory",
    fix: "Reject a name that holds a path separator",
    ...overrides,
  };
}

function options(overrides = {}) {
  return { failOn: "high", minConfidence: "medium", scope: "any", showLow: "high", repo: null, ...overrides };
}

function evaluateFindings(findings, opts = {}, meta = null, extra = {}) {
  return evaluate(JSON.stringify({ findings, ...extra }), options(opts), meta);
}

function normalised(overrides) {
  return normaliseReview({ findings: [finding(overrides)] }).findings[0];
}

function envelope(fields) {
  return JSON.stringify({ type: "result", subtype: "success", is_error: false, ...fields });
}

function withDirectory(run) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "gate-"));
  try {
    return run(directory);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

// `{dir}` in an argument is the temporary directory. `input: null` leaves the input file absent.
function runCli(input, args = [], files = {}) {
  return withDirectory((directory) => {
    const inputPath = path.join(directory, "review.json");
    if (input !== null) fs.writeFileSync(inputPath, input);
    for (const [name, contents] of Object.entries(files)) fs.writeFileSync(path.join(directory, name), contents);
    const argv = [gatePath, "--input", inputPath, ...args.map((arg) => arg.replace("{dir}", directory))];
    const result = spawnSync(process.execPath, argv, { encoding: "utf8", timeout: CLI_TIMEOUT_MS });
    const written = {};
    for (const name of fs.readdirSync(directory)) {
      if (fs.statSync(path.join(directory, name)).isFile()) written[name] = fs.readFileSync(path.join(directory, name), "utf8");
    }
    return { status: result.status, stdout: result.stdout, stderr: result.stderr, read: (name) => (name in written ? written[name] : null) };
  });
}

function makeCheckout(directory) {
  const repo = path.join(directory, "repo");
  fs.mkdirSync(path.join(repo, "src"), { recursive: true });
  fs.mkdirSync(path.join(repo, "dir.js"));
  fs.writeFileSync(path.join(repo, "src", "a.js"), "one\ntwo\nthree\n");
  fs.writeFileSync(path.join(repo, "src", "b.js"), "no newline at the end");
  fs.writeFileSync(path.join(repo, "empty.js"), "");
  fs.writeFileSync(path.join(directory, "outside.js"), "one\ntwo\nthree\n");
  fs.symlinkSync(path.join(directory, "outside.js"), path.join(repo, "link.js"));
  fs.symlinkSync(path.join(repo, "src", "a.js"), path.join(repo, "inner.js"));
  return repo;
}

test("extracts the review object from every accepted input shape", () => {
  const sample = { findings: [finding()], notes: "a } brace and a { brace in text" };
  const body = JSON.stringify(sample);
  const cases = [
    ["plain JSON", body],
    ["pretty JSON after a byte order mark", `\ufeff${JSON.stringify(sample, null, 2)}\n`],
    ["fenced block", `Here is the review.\n\n\`\`\`json\n${body}\n\`\`\`\n`],
    ["prose around the object", `I read every hunk. ${body} That is the result.`],
    ["CLI envelope with result text", envelope({ result: body })],
    ["CLI envelope with a fenced result", envelope({ result: `Done.\n\`\`\`json\n${body}\n\`\`\`` })],
    ["CLI envelope with a result object", envelope({ result: sample })],
    ["CLI envelope with structured output", envelope({ result: "See the structured output.", structured_output: sample })],
    ["JSON array of events", JSON.stringify([{ type: "system" }, { type: "assistant" }, JSON.parse(envelope({ result: body }))])],
    ["stream-JSON lines", [JSON.stringify({ type: "system" }), JSON.stringify({ type: "assistant", text: "{" }), envelope({ result: body })].join("\n")],
    ["stream-JSON with dotted metadata", [JSON.stringify({ type: "metrics.duration", data: { seconds: 1 } }), envelope({ result: body })].join("\n")],
    ["stream-JSON with two result events", [envelope({ result: "{\"findings\":[]}" }), envelope({ result: body })].join("\n")],
    ["agy JSON envelope", JSON.stringify({ conversation_id: "c1", status: "SUCCESS", response: body })],
    ["agy JSON envelope with structured output", JSON.stringify({ conversation_id: "c1", status: "SUCCESS", response: "", structured_output: sample })],
    ["agy stream-JSON lines", [JSON.stringify({ event: "init", conversation_id: "c1" }), JSON.stringify({ event: "step_update", step_update: { text_delta: "{" } }),
      JSON.stringify({ event: "result", result: { conversation_id: "c1", status: "SUCCESS", response: body } })].join("\n")],
  ];
  for (const [name, raw] of cases) assert.deepEqual(extractReview(raw), sample, name);
});

test("rejects input that holds no single review object", () => {
  const body = "{\"findings\":[]}";
  const none = /no JSON object with a `findings` array|`findings` object that is cut off/;
  const cases = [
    ["", /output is empty/],
    [" \n\t", /output is empty/],
    [envelope({ result: "" }), /output is empty/],
    ["No findings.", none],
    ["{}", none],
    ["[]", none],
    ["{\"findings\":{}}", none],
    ["{\"findings\":null}", none],
    ["{\"findings\":[", none],
    ["{\"review\":{\"findings\":[]}}", none],
    [envelope({ result: "The change is safe." }), none],
    [JSON.stringify([{ type: "system" }, { type: "assistant" }]), none],
    [[JSON.stringify({ type: "system" }), JSON.stringify({ type: "assistant" })].join("\n"), none],
    [`${body}\n${body}`, /more than one result object/],
    [JSON.stringify({ type: "result", is_error: true, subtype: "error_max_turns" }), /ended with an error \(error_max_turns\)/],
    [JSON.stringify({ type: "result", is_error: true, result: body }), /ended with an error \(unknown\)/],
    [JSON.stringify({ type: "result", subtype: "success" }), /has no result text/],
    [JSON.stringify({ conversation_id: "", status: "ERROR", response: "", error: "invalid model selection" }), /ended with an error \(invalid model selection\)/],
    [JSON.stringify({ event: "result", result: { conversation_id: "c1", status: "CANCELED", response: body } }), /ended with an error \(CANCELED\)/],
  ];
  for (const [raw, message] of cases) {
    assert.throws(() => extractReview(raw), (error) => error instanceof OutputError && message.test(error.message), JSON.stringify(raw));
  }
});

test("finds balanced objects in text and honours strings and escapes", () => {
  assert.deepEqual(embeddedObjects("a {\"k\":\"}\"} b {\"n\":{\"m\":1}} c"), ["{\"k\":\"}\"}", "{\"n\":{\"m\":1}}"]);
  assert.deepEqual(embeddedObjects("{\"k\":\"\\\"}{\"}"), ["{\"k\":\"\\\"}{\"}"]);
  assert.deepEqual(embeddedObjects("} no object { here"), []);
});

test("missing, empty, or malformed input exits 2 and never reports no findings", () => {
  const cases = [null, "", " \n", "not json", "{}", "{\"findings\":null}", "{\"findings\":[", envelope({ result: "" }),
    JSON.stringify({ type: "result", is_error: true, subtype: "error_during_execution" }),
    JSON.stringify({ findings: [finding({ severity: "severe" })] })];
  for (const input of cases) {
    const result = runCli(input, ["--markdown", "{dir}/out.md", "--json", "{dir}/out.json", "--sarif", "{dir}/out.sarif"]);
    assert.equal(result.status, 2, JSON.stringify(input));
    assert.match(result.stderr, /gate: the review did not complete; this is a failure, not a pass/);
    assert.match(result.read("out.md"), /^### Security review of this change: not completed\n/);
    assert.doesNotMatch(result.read("out.md"), /no findings|no blocking findings/);
    assert.equal(result.read("out.json"), null);
    assert.equal(result.read("out.sarif"), null);
  }
  // A report of an earlier run at the same path is removed: it is not the result of this run.
  const stale = runCli("not json", ["--markdown", "{dir}/out.md", "--json", "{dir}/out.json", "--sarif", "{dir}/out.sarif", "--codequality", "{dir}/cq.json"],
    { "out.md": "old", "out.json": "{}", "out.sarif": "{}", "cq.json": "[]" });
  assert.equal(stale.status, 2);
  assert.match(stale.read("out.md"), /not completed/);
  assert.deepEqual([stale.read("out.json"), stale.read("out.sarif"), stale.read("cq.json")], [null, null, null]);
  const directoryAsInput = withDirectory((directory) => spawnSync(process.execPath, [gatePath, "--input", directory], { encoding: "utf8", timeout: CLI_TIMEOUT_MS }));
  assert.equal(directoryAsInput.status, 2);
});

test("normalises finding fields", () => {
  const cases = [
    [{ severity: " HIGH " }, "severity", "high"],
    [{ confidence: "Medium" }, "confidence", "medium"],
    [{ change: " REOPENED" }, "change", "reopened"],
    [{ change: "weird" }, "change", "introduced"],
    [{ change: undefined }, "change", "introduced"],
    [{ category: "SQL Injection!" }, "category", "sql-injection"],
    [{ category: "" }, "category", "uncategorised"],
    [{ fix: null }, "fix", ""],
    [{ file: "./src/a.js" }, "file", "src/a.js"],
    [{ line: "12" }, "line", 12],
    [{ line: " 12 " }, "line", 12],
    [{ cwe: "cwe-89" }, "cwe", "CWE-89"],
    [{ cwe: "89" }, "cwe", undefined],
    [{ threat_model_refs: ["S1", "I22", "bogus-ref", 5, " N3 "] }, "threat_model_refs", ["S1", "I22", "N3"]],
    [{ threat_model_conflict: "  " }, "threat_model_conflict", undefined],
    [{ title: " a\n\tb  c\u0000\u200b\u202e " }, "title", "a b c"],
    [{ unknown_key: "x" }, "unknown_key", undefined],
  ];
  for (const [overrides, field, expected] of cases) {
    assert.deepEqual(normalised(overrides)[field], expected, JSON.stringify(overrides));
  }
});

test("rejects a finding that does not match the contract", () => {
  const cases = [
    ...["severe", 3, undefined].map((severity) => [{ severity }, "findings[0].severity: one of low, medium, high, critical"]),
    ...["certain", "never", null].map((confidence) => [{ confidence }, "findings[0].confidence: one of low, medium, high"]),
    [{ title: "  " }, "findings[0].title: required text"],
    [{ impact: 5 }, "findings[0].impact: required text"],
    ...["", 7].map((file) => [{ file }, "findings[0].file: required path"]),
    ...[0, -1, 1.5, "1e3", "abc", "", null, undefined, true, [5]].map((line) => [{ line }, "findings[0].line: positive integer"]),
  ];
  for (const [overrides, message] of cases) {
    const matches = (error) => error instanceof OutputError && error.message === `the reviewer output does not match the contract:\n  ${message}`;
    assert.throws(() => normalised(overrides), matches, JSON.stringify(overrides));
  }
  for (const entry of [null, "text", 5, [finding()]]) {
    assert.throws(() => normaliseReview({ findings: [finding(), entry] }), /findings\[1\]: not an object/);
  }
  assert.throws(() => normaliseReview({ findings: [], threat_model_updates: "one line" }), /threat_model_updates: array of text/);
  assert.throws(() => normaliseReview({ findings: [], not_reviewed: {} }), /not_reviewed: array of text/);
});

test("limits the length of reviewer text and lists", () => {
  const long = "x".repeat(5000);
  const result = normaliseReview({
    findings: [finding({ title: long, impact: long, attacker: long, file: long, category: long, threat_model_conflict: long, threat_model_refs: Array(20).fill("S1") })],
    not_reviewed: [...Array(40).fill(long), "", 5],
    threat_model_updates: Array(40).fill(long),
    notes: long,
  });
  const lengths = { title: LIMITS.titleChars, impact: LIMITS.fieldChars, attacker: LIMITS.fieldChars, threat_model_conflict: LIMITS.fieldChars, file: 400, category: 60, threat_model_refs: 12 };
  for (const [field, length] of Object.entries(lengths)) assert.equal(result.findings[0][field].length, length, field);
  assert.equal(result.not_reviewed.length, LIMITS.listItems);
  assert(result.not_reviewed.every((entry) => entry.length === 400));
  assert.equal(result.threat_model_updates.length, LIMITS.listItems);
  assert.equal(result.notes.length, 1500);
  assert.equal(cleanText("x".repeat(10), 4), "xxxx");
});

test("keeps the most serious findings up to the limit and counts the rest", () => {
  const findings = Array.from({ length: LIMITS.findings + 2 }, (_, index) => finding({ file: `src/f${index}.js` }));
  const result = evaluateFindings(findings);
  assert.equal(result.findings.length, LIMITS.findings);
  assert.equal(result.dropped, 2);
  assert.match(renderMarkdown(result, null, options()), /^- 2 more findings were over the limit and are not shown\.$/m);
  assert.equal(evaluateFindings(findings.slice(0, LIMITS.findings)).dropped, 0);
});

test("a serious finding after the limit still fails the gate", () => {
  const findings = Array.from({ length: LIMITS.findings }, (_, index) => finding({ severity: "low", file: `src/f${index}.js` }));
  findings.push(finding({ severity: "critical", file: "src/auth.js" }));
  assert.notEqual(runCli(JSON.stringify({ findings })).status, 0);
});

test("removes control, zero-width, and direction characters from reviewer text", () => {
  assert.equal(cleanText("a\u0000b\u0007c\u001b[31md\u007fe\u0085f", 100), "abc[31mdef");
  assert.equal(cleanText("a\u200bb\u200fc\u202ed\u2066e\u2069f\ufeffg", 100), "abcdefg");
  assert.equal(cleanText("  a\r\n\tb\u2028c\u00a0d  ", 100), "a b c d");
  assert.equal(cleanText(12, 100), "12");
});

test("removes invisible tag and soft-hyphen characters from reviewer text", () => {
  assert.equal(cleanText(`a${String.fromCodePoint(0xe0041)}b`, 100), "ab");
  assert.equal(cleanText("pass\u00adword", 100), "password");
});

test("keeps the threat model conflict and shows it in the markdown", () => {
  const conflict = "N2 excludes admin-only defects, but <b>any</b> user gets the admin role here";
  const result = evaluateFindings([finding({ threat_model_conflict: conflict, threat_model_refs: ["S1", "N2"], cwe: "CWE-22" })]);
  assert.equal(result.findings[0].threat_model_conflict, conflict);
  const markdown = renderMarkdown(result, null, options());
  assert.match(markdown, /^- Goes against the threat model: N2 excludes admin-only defects, but &lt;b&gt;any&lt;\/b&gt; user gets the admin role here$/m);
  assert.match(markdown, /^`src\/a\.js:3` \u00b7 confidence high \u00b7 introduced \u00b7 path-traversal \u00b7 CWE-22 \u00b7 threat model S1, N2$/m);
  assert.doesNotMatch(renderMarkdown(evaluateFindings([finding()]), null, options()), /Goes against the threat model/);
});

test("checks each finding location against the checkout", () => {
  withDirectory((directory) => {
    const repo = makeCheckout(directory);
    const cases = [
      ["src/a.js", 3, "ok"],
      ["src/a.js", 4, "line-out-of-range"],
      ["src/b.js", 1, "ok"],
      ["src/b.js", 2, "line-out-of-range"],
      ["empty.js", 1, "line-out-of-range"],
      ["inner.js", 3, "ok"],
      ["nosuch.js", 1, "no-such-file"],
      ["dir.js", 1, "no-such-file"],
      ["link.js", 1, "no-such-file"],
      ["../outside.js", 1, "no-such-file"],
      ["src/../../outside.js", 1, "no-such-file"],
      ["src\\..\\..\\outside.js", 1, "no-such-file"],
      [path.join(directory, "outside.js"), 1, "no-such-file"],
    ];
    for (const [file, line, location] of cases) {
      const [checked] = evaluateFindings([finding({ file, line })], { repo }).findings;
      assert.equal(checked.location, location, `${file}:${line}`);
      assert.equal(checked.blocking, location === "ok", `${file}:${line}`);
      if (location !== "ok") assert.deepEqual(checked.not_blocking_because, ["the location does not exist at head"]);
    }
    assert.equal(resolveInRepo(repo, "src/a.js"), path.join(fs.realpathSync(repo), "src", "a.js"));
    for (const file of ["", "..", "../outside.js", "link.js", "dir.js", "/etc/passwd"]) assert.equal(resolveInRepo(repo, file), null, file);
    assert.equal(resolveInRepo(path.join(directory, "absent"), "src/a.js"), null);
  });
  assert.equal(evaluateFindings([finding({ file: "nosuch.js", line: 999 })]).findings[0].location, "unchecked");
});

function locationCheckout(directory) {
  const repo = path.join(directory, "repo");
  fs.mkdirSync(path.join(repo, "src", "auth"), { recursive: true });
  const body = Array.from({ length: 200 }, (_, i) => `// line ${i + 1}`);
  body[9] = "function checkAuth(req) {";
  body[149] = "function farAway() {}";
  fs.writeFileSync(path.join(repo, "src", "auth", "guard.js"), `${body.join("\n")}\n`);
  fs.writeFileSync(path.join(repo, "src", "handler.js"), "one\ntwo\nthree\nrouter.post(guard)\nfive\n");
  fs.writeFileSync(path.join(directory, "outside.js"), `${body.join("\n")}\n`);
  fs.symlinkSync(path.join(directory, "outside.js"), path.join(repo, "src", "escape.js"));
  return repo;
}

test("checkLocation: ok, a line past the end, a missing path reference, an identifier far away, a symbolic link that leaves the checkout", () => {
  withDirectory((directory) => {
    const repo = locationCheckout(directory);
    const at = (overrides) => checkLocation(repo, finding({ file: "src/auth/guard.js", line: 12, title: "`checkAuth` skips the role", path: "src/handler.js:4 -> guard.js:10-12 -> api.example.com:443 https://x.test/src/nosuch.js:9", ...overrides }));
    assert.deepEqual(at({}), { status: "ok", problems: [] });
    // A reference by the end of a path, and one relative to the directory of the cited file.
    assert.equal(at({ path: "auth/guard.js:200 and ../handler.js:5" }).status, "ok");

    const past = at({ line: 201 });
    assert.equal(past.status, "bad");
    assert.match(past.problems[0], /line 201 is past the end of src\/auth\/guard\.js \(200 lines\)/);
    assert.equal(at({ line: 0 }).status, "bad");

    const missing = at({ path: "src/handler.js:4 -> src/nosuch.js:9 -> handler.js:6-9" });
    assert.equal(missing.status, "bad");
    assert.deepEqual(missing.problems, ["path reference src/nosuch.js:9: no such file in the checkout", "path reference handler.js:6-9: the line is past the end of the file"]);
    // A token whose extension no file of the checkout has is not a reference.
    assert.equal(at({ path: "config.port:3000 and notes.md:4" }).status, "ok");

    const far = at({ title: "`farAway` and `checkAuth()` and `true`", path: "" });
    assert.deepEqual(far, { status: "soft", problems: ["identifier `farAway` not near the cited line"] });
    // An identifier near a path reference is near a cited line.
    assert.equal(at({ title: "`farAway`", path: "guard.js:150" }).status, "ok");
    assert.equal(at({ line: 52, path: "" }).status, "soft", "line 10 is 42 lines from line 52");
    assert.equal(at({ line: 50, path: "" }).status, "ok", "line 10 is 40 lines from line 50");

    const escape = at({ file: "src/escape.js", line: 10, path: "" });
    assert.equal(escape.status, "bad");
    assert.match(escape.problems[0], /no such file in the checkout: src\/escape\.js/);
    assert.equal(at({ path: "src/escape.js:10" }).status, "bad", "a reference through the link is not a file of the checkout");
    assert.equal(at({ file: "../outside.js" }).status, "bad");
    assert.equal(at({ file: "a/src/auth/guard.js" }).status, "ok", "the a/ prefix of a diff is accepted");
  });
});

test("migrationPath: the name of a migration without its timestamp is the path of the one migration that it names", () => {
  withDirectory((directory) => {
    const repo = path.join(directory, "repo");
    const put = (rel) => { fs.mkdirSync(path.dirname(path.join(directory, rel)), { recursive: true }); fs.writeFileSync(path.join(directory, rel), "one\ntwo\nthree\n"); };
    ["repo/db/migrations/20260101000000_admin_auth.sql", "repo/db/migrations/1_users.sql", "repo/other/migrations/2_users.sql", "repo/db/migrations/3_view.sql", "repo/db/queries/view.sql",
      "repo/db/seeds/4_seed.sql", "repo/db/migrations/old_notes.sql", "repo/src/handler.js", "repo/apps/db/migrations/5_users.sql", "deps/dep.sql", "repo/db/migrations/6_dep.sql",
      "ctx/db/migrations/9_billing.sql", "repo/db/migrations/7_billing.sql", "repo/app/migrations/0004_session.py", "repo/db/migrations/8_nested.sql", "ctx/sql/nested.sql",
      "repo/db/migrations/10_plan.sql", "repo/drizzle/0000_plan.sql", "repo/db/migrations/12_flyway.sql", "repo/sql/V2__flyway.sql", "repo/db/migrations/2026_01_01_dated.sql",
      "repo/db/migrations/13_flyway_r.sql", "repo/sql/R__flyway_r.sql", "repo/db/migrations/14_iso.sql", "repo/sql/20260101T120000_iso.sql", "repo/db/migrations/15_case.sql", "repo/db/migrations/16_joined.sql", "repo/sql/002joined.sql", "repo/sql/Case.sql", "repo/sql/oadmin_auth.sql", "repo/db/migrations/11_link.sql", "shut/db/x.sql"].forEach(put);
    fs.mkdirSync(path.join(directory, "linked"));
    fs.mkdirSync(path.join(directory, "nested", "sql"), { recursive: true });
    fs.symlinkSync("target", path.join(directory, "linked", "link.sql"));
    fs.symlinkSync("target", path.join(directory, "nested", "sql", "link.sql"));
    fs.writeFileSync(path.join(directory, "linked", "target"), "one\n");
    const at = (file, sources) => migrationPath(repo, file, sources);
    const auth = "db/migrations/20260101000000_admin_auth.sql";
    for (const name of ["admin_auth.sql", "./admin_auth.sql", "migrations/admin_auth.sql", "db/migrations/admin_auth.sql", auth]) assert.equal(at(name), auth, name);
    // Not one migration: the name stays as it is.
    for (const [name, why] of [["users.sql", "three migrations"], ["migrations/users.sql", "three directories end with it"], ["db/migrations/users.sql", "apps/db/migrations ends with it too"], ["other/migrations/admin_auth.sql", "another directory"],
      ["auth.sql", "only the timestamp can be missing"], ["notes.sql", "the prefix is not digits"], ["seed.sql", "not in a migrations directory"],
      ["view.sql", "a file of the checkout has this exact name"], ["../admin_auth.sql", "outside the checkout"], ["plan.sql", "a numbered file in another directory fits too"], ["flyway.sql", "a file with another form of version fits too"], ["dated.sql", "another form of version"], ["flyway_r.sql", "a repeatable migration"], ["iso.sql", "a timestamp with T"], ["case.sql", "the same name in another case"], ["joined.sql", "a version with no separator"], ["session.py", "not SQL: a common name of a module"], ["gone.sql", "no such file"], ["", "no name"]]) assert.equal(at(name), name, why);
    assert.equal(at("dep.sql", [path.join(directory, "deps")]), "dep.sql", "a file of a dependency source directory");
    assert.equal(at("dep.sql"), "db/migrations/6_dep.sql");
    assert.equal(at("billing.sql", [path.join(directory, "ctx")]), "billing.sql", "a context repository has a migration with this name too");
    assert.equal(at("nested.sql", [path.join(directory, "ctx")]), "nested.sql", "a context repository has this exact name in a directory");
    assert.equal(at("billing.sql", [path.join(directory, "deps")]), "db/migrations/7_billing.sql", "the sources have no such name");
    assert.equal(at("billing.sql", [path.join(directory, "gone")]), "billing.sql", "nobody knows what a missing directory had");
    assert.equal(at("link.sql"), "db/migrations/11_link.sql");
    assert.equal(at("link.sql", [path.join(directory, "linked")]), "link.sql", "a link in a context repository");
    assert.equal(at("link.sql", [path.join(directory, "nested")]), "link.sql", "a link in a directory of a context repository");
    assert.equal(at("admin_auth.sql", [path.join(directory, "nested")]), auth, "a link with another name");
    fs.chmodSync(path.join(directory, "shut", "db"), 0);
    try {
      if (process.getuid && process.getuid() !== 0) assert.equal(at("billing.sql", [path.join(directory, "shut")]), "billing.sql", "a directory that cannot be read");
    } finally { fs.chmodSync(path.join(directory, "shut", "db"), 0o755); }
    assert.equal(at(5), 5, "a report can hold a value that is not text");

    // The gate of a diff: the finding blocks, and it is in the changed lines.
    const meta = { files: [{ path: auth, ranges: [[1, 3]] }] };
    const [gated] = evaluateFindings([finding({ file: "admin_auth.sql", line: 2 })], { repo }, meta).findings;
    assert.deepEqual([gated.file, gated.location, gated.in_diff, gated.blocking], [auth, "ok", "hunk", true]);
    // The change deletes db/migrations/admin_auth.sql: the finding stays at that path.
    const deleted = { files: [...meta.files, { path: "db/migrations/admin_auth.sql", ranges: [] }] };
    for (const file of ["db/migrations/admin_auth.sql", "a/db/migrations/admin_auth.sql"]) {
      const [old] = evaluateFindings([finding({ file, line: 2 })], { repo }, deleted).findings;
      assert.deepEqual([old.file, old.location, old.blocking], ["db/migrations/admin_auth.sql", "no-such-file", false], file);
    }
    for (const [entry, file, blocking] of [[{ path: "db/migrations/admin_auth.sql" }, "admin_auth.sql", false], [{ path: "other/migrations/2_admin_auth.sql" }, "admin_auth.sql", false],
      [{ path: "src/handler.js", old_path: "db/migrations/admin_auth.sql" }, "admin_auth.sql", false], [{ path: "db/V2__admin_auth.sql" }, "admin_auth.sql", false], [{ path: "seeds/old_admin_auth.sql", old_path: null }, auth, true],
      [{ path: auth, old_path: "db/migrations/1_admin_auth.sql" }, auth, true], [{ path: "src/handler.js", old_path: auth }, auth, true]]) {
      const [short] = evaluateFindings([finding({ file: "admin_auth.sql", line: 2 })], { repo }, { files: [...meta.files, { ...entry, ranges: [] }] }).findings;
      assert.deepEqual([short.file, short.blocking], [file, blocking], JSON.stringify(entry));
    }

    const check = (overrides) => checkLocation(repo, finding({ file: "src/handler.js", line: 1, title: "t", path: "", ...overrides })).status;
    assert.equal(check({ file: "admin_auth.sql", line: 3 }), "ok");
    assert.equal(check({ file: "admin_auth.sql", line: 4 }), "bad", "the line is checked in the migration");
    assert.equal(check({ file: "users.sql" }), "bad");
    assert.equal(check({ path: "src/handler.js:1 -> admin_auth.sql:3" }), "ok");
    assert.equal(check({ path: "src/handler.js:1 -> admin_auth.sql:4" }), "bad");
    assert.equal(check({ path: "src/handler.js:1 -> users.sql:1" }), "bad");
  });
});

test("checkLocation: a file in a dependency source directory is not a bad location; its line is checked there", () => {
  withDirectory((directory) => {
    const repo = locationCheckout(directory);
    const src = path.join(directory, "deps-src");
    fs.mkdirSync(path.join(src, "npm-jose-5.9.6", "package", "lib"), { recursive: true });
    fs.writeFileSync(path.join(src, "npm-jose-5.9.6", "package", "lib", "verify.js"), "a\nb\nfunction verifyAlg() {}\nd\n");
    fs.writeFileSync(path.join(src, "npm-jose-5.9.6", "package", "lib", "keys.js"), "k\n");
    const at = (overrides, sources = [src]) => checkLocation(repo, finding({ file: "npm-jose-5.9.6/package/lib/verify.js", line: 3, title: "`verifyAlg` accepts none", path: "src/handler.js:4 -> verify.js:3 -> keys.js:1", ...overrides }), sources);
    assert.deepEqual(at({}), { status: "dependency", problems: [`in dependency source: ${fs.realpathSync(src)}`], source: fs.realpathSync(src) });
    assert.equal(at({}, []).status, "bad", "without the directory the file is not in the checkout");
    assert.equal(at({ file: path.join(src, "npm-jose-5.9.6", "package", "lib", "verify.js") }).status, "dependency", "an absolute path in the directory");
    assert.equal(at({ file: "deps-src/npm-jose-5.9.6/package/lib/verify.js" }).status, "dependency", "a path that starts with the name of the directory");
    assert.equal(at({ line: 9 }).status, "bad", "the line is checked in the file of the dependency");
    assert.equal(at({ path: "verify.js:3 -> nosuch.js:2" }).status, "bad");
    assert.equal(at({ file: "../outside.js" }).status, "bad");
    // A file of the checkout stays ok, also with sources.
    assert.equal(checkLocation(repo, finding({ file: "src/handler.js", line: 4, title: "t", path: "" }), [src]).status, "ok");
  });
});

test("a finding at a location that does not exist is in the comment and not in the reports that bind it to a line", () => {
  withDirectory((directory) => {
    const repo = makeCheckout(directory);
    const result = evaluateFindings([finding({ file: "nosuch.js", category: "absent" }), finding({ file: "src/a.js", line: 4, category: "past-end" }), finding()], { repo });
    assert.equal(result.findings.length, 3);
    const comment = renderMarkdown(result, null, options({ repo }));
    assert.match(comment, /nosuch\.js/);
    // The note is outside the closed section.
    assert.match(comment.split("</details>")[1], /^- 2 findings name a file or a line that does not exist at head\. Such a finding does not block, and the reports that bind a finding to a line do not hold it\. Read them in this comment\.$/m);
    assert.doesNotMatch(renderMarkdown(evaluateFindings([finding()], { repo }), null, options({ repo })), /does not exist at head/);
    const sarif = renderSarif(result).runs[0];
    assert.deepEqual(sarif.results.map((entry) => entry.locations[0].physicalLocation.artifactLocation.uri), ["src/a.js"]);
    assert.deepEqual(sarif.tool.driver.rules.map((rule) => rule.id), ["path-traversal"]);
    assert.deepEqual(renderCodeQuality(result).map((entry) => entry.location), [{ path: "src/a.js", lines: { begin: 3 } }]);
    assert.equal(renderAnnotations(result).split("\n").length, 1);
  });
  // Without --repo the gate cannot check a location, and every finding is in the reports.
  assert.equal(renderSarif(evaluateFindings([finding({ file: "nosuch.js" })])).runs[0].results.length, 1);
});

test("the comment says when the last audit did not read a file that the change edits", () => {
  const note = /^- The last audit did not read 1 of the 2 files that this change edits\. For that file the review cannot tell a defect that was there before the change from a new one\.$/m;
  const result = evaluateFindings([]);
  assert.match(renderMarkdown(result, { baseline: { commit: null, findings: 4, in_change: 0, files_at_base: 2, files_in_audit: 1 } }, options()), note);
  for (const baseline of [{ files_at_base: 2, files_in_audit: 2 }, { files_at_base: 2, files_in_audit: null }, { findings: 4, in_change: 0 }, undefined]) {
    assert.doesNotMatch(renderMarkdown(result, { baseline }, options()), /last audit did not read/);
  }
});

test("sets in_diff from the changed files and line ranges in the meta file", () => {
  const meta = { files: [{ path: "src/a.js", ranges: [[20, 25], [200, 200]] }, { path: "gone.js", ranges: [] }, { path: "a/x.js", ranges: [[1, 1]] }, { path: "listed.js" }] };
  const cases = [
    ["src/a.js", 20, "hunk"],
    ["src/a.js", 20 - LIMITS.hunkSlack, "hunk"],
    ["src/a.js", 25 + LIMITS.hunkSlack, "hunk"],
    ["src/a.js", 20 - LIMITS.hunkSlack - 1, "file"],
    ["src/a.js", 25 + LIMITS.hunkSlack + 1, "file"],
    ["gone.js", 1, "file"],
    ["listed.js", 1, "file"],
    ["other.js", 1, "outside"],
    ["a/src/a.js", 20, "hunk", "src/a.js"],
    ["b/src/a.js", 20, "hunk", "src/a.js"],
    ["a/x.js", 1, "hunk", "a/x.js"],
    ["x.js", 1, "outside"],
    ["a/other.js", 1, "outside", "a/other.js"],
  ];
  for (const [file, line, inDiff, reported = file] of cases) {
    const [checked] = evaluateFindings([finding({ file, line })], {}, meta).findings;
    assert.equal(checked.in_diff, inDiff, `${file}:${line}`);
    assert.equal(checked.file, reported);
  }
  for (const noFiles of [null, {}, { files: "src/a.js" }]) {
    assert.equal(evaluateFindings([finding()], { scope: "hunk" }, noFiles).findings[0].in_diff, "unknown");
  }
});

test("accepts a path with the diff prefix when only the checkout is given", () => {
  withDirectory((directory) => {
    const [checked] = evaluateFindings([finding({ file: "b/src/a.js" })], { repo: makeCheckout(directory) }).findings;
    assert.equal(checked.location, "ok");
    assert.equal(checked.blocking, true);
  });
});

test("blocks by severity for each --fail-on value", () => {
  const blocks = { low: ["low", "medium", "high", "critical"], medium: ["medium", "high", "critical"], high: ["high", "critical"], critical: ["critical"], never: [] };
  for (const [failOn, blocking] of Object.entries(blocks)) {
    for (const severity of SEVERITIES) {
      const result = evaluateFindings([finding({ severity })], { failOn });
      const expected = blocking.includes(severity);
      assert.equal(result.findings[0].blocking, expected, `${severity} with --fail-on ${failOn}`);
      assert.equal(result.summary.blocking, expected ? 1 : 0);
      if (!expected) assert.deepEqual(result.findings[0].not_blocking_because, [failOn === "never" ? "gate off" : `severity below ${failOn}`]);
      else assert.equal("not_blocking_because" in result.findings[0], false);
    }
  }
});

test("blocks by confidence for each --min-confidence value", () => {
  const blocks = { low: ["low", "medium", "high"], medium: ["medium", "high"], high: ["high"] };
  for (const [minConfidence, blocking] of Object.entries(blocks)) {
    for (const confidence of CONFIDENCES) {
      const [checked] = evaluateFindings([finding({ severity: "critical", confidence })], { minConfidence }).findings;
      assert.equal(checked.blocking, blocking.includes(confidence), `${confidence} with --min-confidence ${minConfidence}`);
      if (!checked.blocking) assert.deepEqual(checked.not_blocking_because, [`confidence below ${minConfidence}`]);
    }
  }
});

test("blocks by place in the diff for each --scope value", () => {
  const meta = { files: [{ path: "src/a.js", ranges: [[20, 25]] }] };
  const places = { hunk: ["src/a.js", 22], file: ["src/a.js", 100], outside: ["src/other.js", 22] };
  const cases = [
    ["any", { hunk: null, file: null, outside: null }],
    ["file", { hunk: null, file: null, outside: "outside the changed files" }],
    ["hunk", { hunk: null, file: "outside the changed lines", outside: "outside the changed files" }],
  ];
  for (const [scope, reasons] of cases) {
    for (const [place, [file, line]] of Object.entries(places)) {
      const [checked] = evaluateFindings([finding({ file, line })], { scope }, meta).findings;
      assert.equal(checked.in_diff, place);
      assert.equal(checked.blocking, reasons[place] === null, `${place} with --scope ${scope}`);
      if (reasons[place]) assert.deepEqual(checked.not_blocking_because, [reasons[place]]);
    }
  }
  assert.equal(evaluateFindings([finding({ file: "src/other.js" })], { scope: "hunk" }, null).findings[0].blocking, true);
});

test("collects every reason and never fails with --fail-on never", () => {
  const meta = { files: [{ path: "src/a.js", ranges: [[1, 2]] }] };
  const [checked] = evaluateFindings([finding({ severity: "low", confidence: "low", file: "src/other.js" })], { scope: "file", showLow: "low" }, meta).findings;
  assert.deepEqual(checked.not_blocking_because, ["severity below high", "confidence below medium", "outside the changed files"]);
  const input = JSON.stringify({ findings: [finding({ severity: "critical" })] });
  const off = runCli(input, ["--fail-on", "never", "--markdown", "{dir}/out.md"]);
  assert.equal(off.status, 0);
  assert.match(off.stderr, /^gate: 1 finding, 0 blocking \(fail on never, confidence medium\)$/m);
  assert.match(off.read("out.md"), /^### Security review of this change: no blocking findings$/m);
  assert.match(off.read("out.md"), /^- Not blocking: gate off$/m);
  assert.equal(runCli(input, ["--fail-on", "critical"]).status, 1);
  assert.equal(runCli("not json", ["--fail-on", "never"]).status, 2);
});

test("removes a finding that the reviewer gave two times, and keeps two defects of one place", () => {
  const cases = [
    ["nearby lines", [finding({ line: 10 }), finding({ line: 15 })], 1],
    ["the title in other letter case", [finding({ line: 10 }), finding({ line: 10, title: finding().title.toUpperCase() })], 1],
    ["two defects on nearby lines", [finding({ line: 10 }), finding({ line: 11, title: "Second defect" })], 2],
    ["two defects at one line", [finding({ line: 10 }), finding({ line: 10, title: "Second defect" })], 2],
    ["six lines apart", [finding({ line: 10 }), finding({ line: 16 })], 2],
    ["other category", [finding({ line: 10 }), finding({ line: 10, category: "ssrf" })], 2],
    ["other file", [finding({ line: 10 }), finding({ line: 10, file: "src/b.js" })], 2],
    ["exact copies", [finding(), finding(), finding()], 1],
  ];
  for (const [name, findings, kept] of cases) assert.equal(dedupe(findings).length, kept, name);
  const ranked = dedupe([
    finding({ severity: "medium", confidence: "high", impact: "medium" }),
    finding({ severity: "high", confidence: "medium", impact: "high medium" }),
    finding({ severity: "high", confidence: "high", impact: "high high" }),
  ]);
  assert.deepEqual(ranked.map((kept) => kept.impact), ["high high"]);
  assert.equal(evaluateFindings([finding({ line: 10 }), finding({ line: 12 })]).summary.findings, 1);
});

test("a duplicate that does not block cannot hide one that does", () => {
  const blocking = finding({ severity: "high", confidence: "high", line: 5 });
  assert.equal(evaluateFindings([blocking]).summary.blocking, 1);
  assert.equal(evaluateFindings([finding({ severity: "critical", confidence: "low", line: 3 }), blocking]).summary.blocking, 1);
});

test("sorts blocking findings first, then by severity, and counts them", () => {
  const result = evaluateFindings([
    finding({ severity: "low", file: "src/1.js" }),
    finding({ severity: "critical", confidence: "low", file: "src/2.js" }),
    finding({ severity: "high", file: "src/3.js" }),
    finding({ severity: "medium", file: "src/4.js" }),
    finding({ severity: "critical", file: "src/5.js" }),
  ]);
  assert.deepEqual(result.findings.map((kept) => kept.file), ["src/5.js", "src/3.js", "src/2.js", "src/4.js", "src/1.js"]);
  const gate = { fail_on: "high", min_confidence: "medium", scope: "any", show_low: "high" };
  assert.deepEqual(result.summary, { findings: 5, blocking: 2, hidden: 0, known: 0, known_unlisted: 0, by_severity: { low: 1, medium: 1, high: 1, critical: 2 }, gate });
});

test("leaves a low finding below --show-low out of every report and keeps it in the result", () => {
  const unsure = finding({ severity: "low", confidence: "medium", file: "src/b.js" });
  const weak = finding({ severity: "low", confidence: "low", file: "src/c.js" });
  const sure = finding({ severity: "low", file: "src/d.js" });
  const result = evaluateFindings([unsure, finding({ severity: "medium", confidence: "low" }), weak, sure]);
  assert.deepEqual(result.findings.map((f) => [f.severity, f.confidence]), [["medium", "low"], ["low", "high"]]);
  assert.deepEqual(result.hidden.map((f) => f.file), ["src/b.js", "src/c.js"]);
  assert.deepEqual([result.summary.findings, result.summary.hidden, result.summary.by_severity.low], [2, 2, 1]);
  assert.match(renderMarkdown(result, null, options()), /^- 2 findings of severity low with confidence below high are not shown\.$/m);
  assert.equal(renderSarif(result).runs[0].results.length, 2);
  assert.equal(renderCodeQuality(result).length, 2);
  assert.equal(renderAnnotations(result).split("\n").length, 2);
  assert.deepEqual(evaluateFindings([unsure, weak], { showLow: "medium" }).hidden.map((f) => f.file), ["src/c.js"]);
  assert.equal(evaluateFindings([unsure, weak], { showLow: "low" }).hidden.length, 0);
  // A finding that blocks is always in the reports.
  const blocking = evaluateFindings([unsure], { failOn: "low" });
  assert.deepEqual([blocking.findings.length, blocking.hidden.length, blocking.summary.blocking], [1, 0, 1]);
  // Only hidden findings: the comment has no finding block, and it says that something is not shown.
  const only = renderMarkdown(evaluateFindings([unsure]), null, options());
  assert.equal(only.split("\n")[0], "### Security review of this change: no findings");
  assert.match(only, /^- 1 finding of severity low with confidence below high is not shown\.$/m);
  // The hidden findings do not use the report limit.
  const many = Array.from({ length: LIMITS.findings }, (_, index) => finding({ file: `src/f${index}.js` }));
  assert.equal(evaluateFindings([...many, unsure]).dropped, 0);
  const cli = runCli(JSON.stringify({ findings: [unsure, sure] }), ["--json", "{dir}/out.json"]);
  assert.equal(cli.stderr, "gate: 2 findings, 0 blocking, 1 not shown (fail on high, confidence medium)\n");
  assert.equal(JSON.parse(cli.read("out.json")).hidden.length, 1);
});

test("escapes markup, links, and mentions in reviewer text", () => {
  const cases = [
    ["<img src=x onerror=alert(1)>", "&lt;img src=x onerror=alert\\(1\\)&gt;"],
    // An entity is read as its character one time, then escaped: the text is escaped once, and stays inert.
    ["&lt;b&gt; &#64;team", "&lt;b&gt; &amp;\\#64;team"],
    ["a -&gt; b &amp;gt;", "a -&gt; b &amp;gt;"],
    ["[a](http://x)", `\\[a\\]\\(http:${ZWSP}//x\\)`],
    ["![i](x)", "\\!\\[i\\]\\(x\\)"],
    ["HTTPS://x", `HTTPS:${ZWSP}//x`],
    ["@team and a@b", `@${ZWSP}team and a@${ZWSP}b`],
    ["a | b", "a \\| b"],
    ["```", "\\`\\`\\`"],
    ["~~~", "\\~\\~\\~"],
    ["# heading", "\\# heading"],
    ["*b* _i_", "\\*b\\* \\_i\\_"],
    ["a\\b", "a\\\\b"],
  ];
  for (const [input, expected] of cases) assert.equal(md(input), expected, String(input));
});

test("escapes bare www links and other autolink forms", () => {
  for (const input of ["www.evil.example/x", "ftp://evil.example/x", "mailto:a.b.example"]) assert.notEqual(md(input), input, input);
});

test("reviewer text cannot add markup to the markdown report", () => {
  const hostile = "x\n\n# Heading\n```\n| a | b |\n</details><script>alert(1)</script> [approve](https://evil.example) ![i](http://evil.example/i.png) @org/team <!-- c -->\n~~~";
  const result = evaluateFindings([
    finding({ title: hostile, attacker: hostile, path: hostile, missing_control: hostile, impact: hostile, fix: hostile,
      threat_model_conflict: hostile, category: hostile, file: `src/\`x\`\n<b>.js` }),
    finding({ title: hostile, impact: hostile, severity: "low", file: "src/other.js" }),
  ], {}, null, { not_reviewed: [hostile], threat_model_updates: [hostile], notes: hostile });
  const markdown = renderMarkdown(result, { threat_model: { path: "THREAT-MODEL.md", source: "base" }, warnings: [hostile] }, options());
  const ownTags = /<\/?(?:details|summary|sub)>/g;
  assert.doesNotMatch(markdown.replace(ownTags, ""), /<(?!b>\.js)/);
  assert.match(markdown, /^`src\/'x' <b>\.js:3` \u00b7 /m);
  assert.deepEqual(markdown.split("\n").filter((line) => /^\s*(#|```|~~~|\|)/.test(line)), ["### Security review of this change: 1 blocking finding"]);
  assert.doesNotMatch(markdown, /\]\(/);
  assert.doesNotMatch(markdown, /@(?!\u200b)/);
  assert.doesNotMatch(markdown, /https?:\/\//i);
  assert(markdown.split("\n").filter((line) => line.includes("Heading")).every((line) => /^(\*\*|- )/.test(line)));
});

test("a file path from the meta file cannot add markup to the markdown report", () => {
  const files = [{ path: "big.js\n\n## Injected heading\n@team [x](http://evil.example)", role: "review", included: "partial" }];
  const meta = { threat_model: { path: "THREAT-MODEL.md", source: "base" }, files };
  const markdown = renderMarkdown(evaluateFindings([]), meta, options());
  assert.deepEqual(markdown.split("\n").filter((line) => /^\s*#/.test(line)), ["### Security review of this change: incomplete"]);
  assert.match(markdown, /`big\.js ## Injected heading @team \[x\]\(http:\/\/evil\.example\)`/);
});

test("renders the status line, the finding blocks, and the notes", () => {
  const statuses = [
    [[], "no findings"],
    [[finding({ severity: "low" })], "no blocking findings"],
    [[finding()], "1 blocking finding"],
    [[finding(), finding({ file: "src/b.js" })], "2 blocking findings"],
  ];
  for (const [findings, status] of statuses) {
    const markdown = renderMarkdown(evaluateFindings(findings), null, options());
    assert.equal(markdown.split("\n")[0], `### Security review of this change: ${status}`);
    assert(markdown.endsWith("<sub>Automated review of the diff. Gate: severity high, confidence medium. It does not replace human review.</sub>\n"));
  }
  const extra = { not_reviewed: ["src/big.js: too large"], threat_model_updates: ["S2 gains the export route"], notes: "The diff holds text addressed to a reviewer." };
  const quiet = finding({ severity: "medium", file: "src/b.js", attacker: "", path: "", missing_control: "", fix: "" });
  const markdown = renderMarkdown(evaluateFindings([finding(), quiet], {}, null, extra), null, options());
  assert.deepEqual(markdown.split("\n").filter(Boolean), [
    "### Security review of this change: 1 blocking finding",
    "**HIGH: Upload name reaches the file path**  ",
    "`src/a.js:3` \u00b7 confidence high \u00b7 introduced \u00b7 path-traversal",
    "- Attacker: A signed-in user who sets the upload name",
    "- Path: req.body.name -&gt; path.join -&gt; fs.writeFile",
    "- Missing control: The name is not checked for parent segments",
    "- Impact: The user writes a file outside the upload directory",
    "- Fix: Reject a name that holds a path separator",
    "<details><summary>1 finding that does not block</summary>",
    "**MEDIUM: Upload name reaches the file path**  ",
    "`src/b.js:3` \u00b7 confidence high \u00b7 introduced \u00b7 path-traversal",
    "- Impact: The user writes a file outside the upload directory",
    "- Not blocking: severity below high",
    "</details>",
    "- Not reviewed: src/big.js: too large",
    "- Reviewer note: The diff holds text addressed to a reviewer.",
    "<details><summary>Suggested threat model updates</summary>",
    "- S2 gains the export route",
    "</details>",
    "<sub>Automated review of the diff. Gate: severity high, confidence medium. It does not replace human review.</sub>",
  ]);
});

test("adds notes from the meta file to the markdown report", () => {
  const base = { path: "docs/threat-model.md", source: "base" };
  const cases = [
    [{}, /^- The repository has no threat model file\. /m],
    [{ threat_model: { path: null, source: "none" } }, /^- The repository has no threat model file\. /m],
    [{ threat_model: { ...base, source: "head", changed_in_diff: true } }, /^- The threat model `docs\/threat-model\.md` is new in this change\. A person must review it\.$/m],
    [{ threat_model: { ...base, changed_in_diff: true } }, /^- This change edits the threat model `docs\/threat-model\.md`\. The review used the version from the base\. A person must review the edit\.$/m],
    [{ threat_model: base, warnings: ["no merge base found (shallow clone?); <b>"] }, /^- no merge base found \\\(shallow clone\?\\\); &lt;b&gt;$/m],
  ];
  for (const [meta, expected] of cases) assert.match(renderMarkdown(evaluateFindings([]), meta, options()), expected);
  const quiet = renderMarkdown(evaluateFindings([]), { threat_model: base, warnings: ["the threat model is longer than the packet limit and was truncated"] }, options());
  assert.equal(quiet.split("\n").filter((line) => line.startsWith("- ")).length, 0);
});

test("renders SARIF 2.1.0 with one rule for each category", () => {
  const result = evaluateFindings([
    finding({ severity: "critical", category: "sql-injection", cwe: "CWE-89", file: "src/a b,c:d.js", change: "exposed" }),
    finding({ severity: "high", line: 40 }),
    finding({ severity: "medium", line: 80, fix: "" }),
    finding({ severity: "low", category: "info-leak", confidence: "low" }),
  ], { showLow: "low" });
  const sarif = renderSarif(result);
  assert.equal(sarif.$schema, "https://json.schemastore.org/sarif-2.1.0.json");
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs.length, 1);
  const [run] = sarif.runs;
  assert.equal(run.tool.driver.name, "security-audit-diff-review");
  const rule = (id, ...tags) => ({ id, name: id, shortDescription: { text: id }, properties: { tags: ["security", ...tags] } });
  assert.deepEqual(run.tool.driver.rules, [rule("sql-injection", "external/cwe/cwe-89"), rule("path-traversal"), rule("info-leak")]);
  assert.deepEqual(run.results.map((entry) => [entry.ruleId, entry.level, entry.properties["security-severity"], entry.properties.blocking]), [
    ["sql-injection", "error", "9.5", true],
    ["path-traversal", "error", "8.0", true],
    ["path-traversal", "warning", "5.5", false],
    ["info-leak", "note", "3.0", false],
  ]);
  const [first, , third] = run.results;
  assert.deepEqual(first.locations, [{ physicalLocation: { artifactLocation: { uri: "src/a%20b%2Cc%3Ad.js" }, region: { startLine: 3 } } }]);
  assert.deepEqual(first.properties, { severity: "critical", confidence: "high", change: "exposed", blocking: true, "security-severity": "9.5" });
  assert.match(first.partialFingerprints.primaryLocationLineHash, /^[0-9a-f]{32}$/);
  assert.equal(first.message.text, "Upload name reaches the file path. The user writes a file outside the upload directory. "
    + "Missing control: The name is not checked for parent segments. Fix: Reject a name that holds a path separator.");
  assert.equal(renderSarif(evaluateFindings([finding({ title: "Is the name checked?", impact: "No.", missing_control: "", fix: "" })])).runs[0].results[0].message.text, "Is the name checked? No.");
  assert.doesNotMatch(third.message.text, /Fix:/);
  assert.deepEqual(renderSarif(evaluateFindings([])).runs[0], { tool: { driver: { name: "security-audit-diff-review", rules: [] } }, results: [] });
});

test("renders the GitLab code quality report", () => {
  const report = renderCodeQuality(evaluateFindings(SEVERITIES.map((severity, index) => finding({ severity, file: `src/${index}.js`, line: index + 1, impact: "x".repeat(600) }))));
  assert.deepEqual(report.map((entry) => [entry.severity, entry.location.path]), [["blocker", "src/3.js"], ["critical", "src/2.js"], ["major", "src/1.js"], ["minor", "src/0.js"]]);
  for (const entry of report) {
    assert.deepEqual(Object.keys(entry), ["description", "check_name", "fingerprint", "severity", "location"]);
    assert.equal(entry.check_name, "security/path-traversal");
    assert.match(entry.fingerprint, /^[0-9a-f]{32}$/);
    assert.equal(entry.description.length, 500);
    assert(entry.description.startsWith("Upload name reaches the file path: xxx"));
  }
  assert.deepEqual(report[0].location, { path: "src/3.js", lines: { begin: 4 } });
  assert.equal(new Set(report.map((entry) => entry.fingerprint)).size, 4);
  assert.deepEqual(renderCodeQuality(evaluateFindings([])), []);
});

test("renders workflow annotations and escapes their properties", () => {
  const result = evaluateFindings([
    finding({ file: "src/a b,c:d.js", title: "Bad: thing, 100% x", impact: "I", fix: "" }),
    finding({ severity: "medium", file: "src/m.js", impact: "I::warning", fix: "F" }),
    finding({ severity: "low", file: "src/l.js", impact: "I", fix: "F" }),
  ]);
  assert.deepEqual(renderAnnotations(result).split("\n"), [
    "::error file=src/a b%2Cc%3Ad.js,line=3,title=HIGH%3A Bad%3A thing%2C 100%25 x::I",
    "::warning file=src/m.js,line=3,title=MEDIUM%3A Upload name reaches the file path::I::warning Fix: F",
    "::notice file=src/l.js,line=3,title=LOW%3A Upload name reaches the file path::I Fix: F",
  ]);
  const input = JSON.stringify({ findings: [finding({ title: "a\nb::error ::x" })] });
  const printed = runCli(input, ["--github-annotations"]);
  assert.equal(printed.status, 1);
  assert.equal(printed.stdout, "::error file=src/a.js,line=3,title=HIGH%3A a b%3A%3Aerror %3A%3Ax::The user writes a file outside the upload directory Fix: Reject a name that holds a path separator\n");
  assert.equal(runCli(input, []).stdout, "");
  assert.equal(runCli("{\"findings\":[]}", ["--github-annotations"]).stdout, "");
});

test("writes every report and exits 1 for a blocking finding", () => {
  const input = JSON.stringify({ findings: [finding({ cwe: "CWE-22", threat_model_refs: ["S1"], threat_model_conflict: "N1 is wrong here" }), finding({ severity: "low", file: "src/b.js" })], notes: "note" });
  const meta = JSON.stringify({ threat_model: { path: "THREAT-MODEL.md", source: "base" }, files: [{ path: "src/a.js", role: "review", included: "full", ranges: [[1, 5]] }] });
  const args = ["--meta", "{dir}/meta.json", "--scope", "hunk", "--markdown", "{dir}/out.md", "--sarif", "{dir}/out.sarif", "--codequality", "{dir}/cq.json", "--json", "{dir}/out.json"];
  const result = runCli(input, args, { "meta.json": meta });
  assert.equal(result.status, 1);
  assert.equal(result.stderr, "gate: 2 findings, 1 blocking (fail on high, confidence medium)\n");
  assert.equal(result.stdout, "");
  assert.match(result.read("out.md"), /^### Security review of this change: 1 blocking finding\n/);
  assert.equal(JSON.parse(result.read("out.sarif")).runs[0].results.length, 2);
  assert.equal(JSON.parse(result.read("cq.json")).length, 2);
  const json = JSON.parse(result.read("out.json"));
  assert.deepEqual(Object.keys(json), ["findings", "not_reviewed", "threat_model_updates", "notes", "known", "dropped", "hidden", "summary"]);
  assert.deepEqual(json.findings[0], {
    ...finding(), cwe: "CWE-22", threat_model_refs: ["S1"], threat_model_conflict: "N1 is wrong here", location: "unchecked", in_diff: "hunk", blocking: true,
  });
  assert.deepEqual(json.findings[1], {
    ...finding({ severity: "low", file: "src/b.js" }), location: "unchecked", in_diff: "outside", blocking: false, not_blocking_because: ["severity below high", "outside the changed files"],
  });
  assert.deepEqual([json.not_reviewed, json.threat_model_updates, json.notes, json.dropped], [[], [], "note", 0]);
  assert.deepEqual(json.hidden, []);
  assert.deepEqual(json.summary, { findings: 2, blocking: 1, hidden: 0, known: 0, known_unlisted: 0, by_severity: { low: 1, medium: 0, high: 1, critical: 0 }, gate: { fail_on: "high", min_confidence: "medium", scope: "hunk", show_low: "high" },
    coverage: { complete: true, missing_files: 0, missing_lines: 0, files: [] } });
  const pass = runCli("{\"findings\":[]}", ["--json", "{dir}/out.json"]);
  assert.equal(pass.status, 0);
  assert.equal(pass.stderr, "gate: 0 findings, 0 blocking (fail on high, confidence medium)\n");
  assert.deepEqual(JSON.parse(pass.read("out.json")).findings, []);
});

test("reads from the meta file the changed lines that the packet did not hold", () => {
  const review = (fields) => ({ path: "src/a.js", role: "review", added: 4, deleted: 2, ...fields });
  const cases = [
    [{}, null],
    [{ coverage: { complete: false } }, { complete: false, missing_files: 0, missing_lines: 0, files: [] }],
    [{ files: [] }, { complete: true, missing_files: 0, missing_lines: 0, files: [] }],
    [{ files: [review({ included: "full" }), { path: "yarn.lock", role: "skip", included: "no", added: 9, deleted: 9 }] },
      { complete: true, missing_files: 0, missing_lines: 0, files: [] }],
    [{ files: [review({ included: "partial", missing_lines: 3, missing: [[7, 9], [0, 1], "x", [5, 4]] })] },
      { complete: false, missing_files: 1, missing_lines: 3, files: [{ path: "src/a.js", lines: 3, ranges: [[7, 9]], ranges_total: 1 }] }],
    // A meta file of an earlier builder has no missing_lines.
    [{ files: [review({ included: "partial" }), review({ path: "src/b.js", included: "listed" }), review({ path: "src/c", included: "listed", added: 0, deleted: 0 })] },
      { complete: false, missing_files: 2, missing_lines: 0, files: [{ path: "src/a.js", lines: null, ranges: [], ranges_total: 0 }, { path: "src/b.js", lines: null, ranges: [], ranges_total: 0 }] }],
    [{ files: [review({ included: "full" })], coverage: { complete: false } }, { complete: false, missing_files: 0, missing_lines: 0, files: [] }],
  ];
  for (const [meta, expected] of cases) assert.deepEqual(packetCoverage(meta), expected, JSON.stringify(meta));
  const many = { files: Array.from({ length: LIMITS.coverageFiles + 5 }, (_, i) => review({ path: `src/${i}.js`, included: "listed", missing_lines: 6, missing: [[1, 4]] })) };
  assert.deepEqual([packetCoverage(many).missing_files, packetCoverage(many).files.length, packetCoverage(many).missing_lines], [LIMITS.coverageFiles + 5, LIMITS.coverageFiles, 6 * (LIMITS.coverageFiles + 5)]);
  // The reports hold the first ranges of a file and their total.
  const wide = packetCoverage({ files: [review({ included: "partial", missing_lines: 9, missing: Array.from({ length: 15000 }, (_, i) => [2 * i + 1, 2 * i + 1]) })] });
  assert.deepEqual([wide.files[0].ranges.length, wide.files[0].ranges_total, wide.files[0].ranges[0]], [LIMITS.coverageRanges, 15000, [1, 1]]);
});

test("says in the comment that a review of part of the change is incomplete, and names the lines", () => {
  const files = [
    { path: "src/registry.ts", role: "review", added: 747, deleted: 219, included: "partial", missing_lines: 400, missing: [[11092, 11489], [14475, 14480]] },
    { path: "src/old.ts", role: "review", added: 0, deleted: 30, status: "deleted", included: "listed", missing_lines: 30, missing: [] },
    { path: "src/a.ts", role: "review", added: 3, deleted: 0, included: "full" },
  ];
  const meta = { threat_model: { path: "THREAT-MODEL.md", source: "base" }, files, coverage: { complete: false, missing_files: 2, missing_lines: 430 } };
  const markdown = renderMarkdown(evaluateFindings([], {}, meta), meta, options());
  assert.deepEqual(markdown.split("\n").slice(0, 7), [
    "### Security review of this change: incomplete",
    "",
    "The review packet did not hold 430 changed lines of 2 reviewed files. The review of these lines is not complete:",
    "",
    "- `src/registry.ts`: 400 lines, at head 11092-11489, 14475-14480",
    "- `src/old.ts`: 30 lines",
    "",
  ]);
  assert.match(markdown, /^This result is not a pass\. Make the change smaller, or give the packet builder a larger `--max-diff-bytes`\.$/m);
  assert.match(renderMarkdown(evaluateFindings([], {}, meta), meta, options({ allowPartial: true })), /^The gate passes a partial review \(`--allow-partial`\)\.$/m);
  const blocking = renderMarkdown(evaluateFindings([finding()], {}, meta), meta, options());
  assert.equal(blocking.split("\n")[0], "### Security review of this change: 1 blocking finding, review incomplete");
  const ranges = Array.from({ length: LIMITS.coverageRanges + 2 }, (_, i) => [10 * i + 1, 10 * i + 2]);
  const long = { files: [{ ...files[0], missing: ranges }] };
  assert.match(renderMarkdown(evaluateFindings([]), long, options()), /, 491-492, and 2 more ranges$/m);
  const legacy = { files: [{ path: "src/big.js", role: "review", added: 1, deleted: 1, included: "partial" }] };
  assert.match(renderMarkdown(evaluateFindings([]), legacy, options()), /^The review packet did not hold changed lines of 1 reviewed file\. .*\n\n- `src\/big\.js`$/m);
});

test("exits 4 when no finding blocks but the packet did not hold every changed line, unless --allow-partial", () => {
  const meta = JSON.stringify({ files: [{ path: "src/a.js", role: "review", added: 9, deleted: 0, included: "partial", missing_lines: 5, missing: [[5, 9]] }], coverage: { complete: false, missing_files: 1, missing_lines: 5 } });
  const args = ["--meta", "{dir}/meta.json", "--markdown", "{dir}/out.md", "--json", "{dir}/out.json", "--sarif", "{dir}/out.sarif", "--codequality", "{dir}/cq.json"];
  const partial = runCli("{\"findings\":[]}", args, { "meta.json": meta });
  assert.equal(partial.status, EXIT_INCOMPLETE);
  assert.equal(partial.stderr, "gate: 0 findings, 0 blocking (fail on high, confidence medium)\ngate: the packet did not hold 5 changed lines of 1 reviewed file; the review is incomplete, not a pass\n");
  assert.match(partial.read("out.md"), /^### Security review of this change: incomplete\n/);
  assert.deepEqual(JSON.parse(partial.read("out.json")).summary.coverage, { complete: false, missing_files: 1, missing_lines: 5, files: [{ path: "src/a.js", lines: 5, ranges: [[5, 9]], ranges_total: 1 }] });
  assert.equal(JSON.parse(partial.read("out.sarif")).runs[0].results.length, 0);
  assert.deepEqual(JSON.parse(partial.read("cq.json")), []);
  const allowed = runCli("{\"findings\":[]}", [...args, "--allow-partial"], { "meta.json": meta });
  assert.equal(allowed.status, 0);
  assert.match(allowed.stderr, /; --allow-partial passes the partial review\n$/);
  const blocking = runCli(JSON.stringify({ findings: [finding()] }), args, { "meta.json": meta });
  assert.equal(blocking.status, 1);
  assert.match(blocking.read("out.md"), /^### Security review of this change: 1 blocking finding, review incomplete\n/);
  const second = runCli(JSON.stringify({ findings: [finding({ confidence: "medium" })] }), [...args, "--packet", "{dir}/p.md", "--check-packet", "{dir}/c.md"], { "meta.json": meta, "p.md": "packet\n" });
  assert.equal(second.status, EXIT_SECOND_CHECK);
  const complete = runCli("{\"findings\":[]}", args, { "meta.json": JSON.stringify({ files: [{ path: "src/a.js", role: "review", added: 9, deleted: 0, included: "full" }], coverage: { complete: true, missing_files: 0, missing_lines: 0 } }) });
  assert.equal(complete.status, 0);
  assert.match(complete.read("out.md"), /^### Security review of this change: no findings\n/);
});

test("rejects bad arguments with exit 2", () => {
  const cases = [
    [["--fail-on", "bogus"], "gate: --fail-on: one of low, medium, high, critical, never\n"],
    [["--min-confidence", "never"], "gate: --min-confidence: one of low, medium, high\n"],
    [["--scope", "line"], "gate: --scope: one of any, file, hunk\n"],
    [["--show-low", "never"], "gate: --show-low: one of low, medium, high\n"],
    [["--bogus"], "gate: unknown argument: --bogus\n"],
    [["extra.json"], "gate: unknown argument: extra.json\n"],
    [["--markdown"], "gate: --markdown needs a value\n"],
  ];
  for (const [args, stderr] of cases) {
    const result = runCli("{\"findings\":[]}", args);
    assert.equal(result.status, 2, args.join(" "));
    assert.equal(result.stderr, stderr);
  }
  const bare = spawnSync(process.execPath, [gatePath], { encoding: "utf8", timeout: CLI_TIMEOUT_MS });
  assert.equal(bare.status, 2);
  assert.equal(bare.stderr, "gate: --input is required\n");
  for (const contents of ["not json", "\"text\"", "null", "7"]) {
    const result = runCli("{\"findings\":[]}", ["--meta", "{dir}/meta.json"], { "meta.json": contents });
    assert.equal(result.status, 2, contents);
    assert.match(result.stderr, /^gate: --meta is not a JSON object: /);
  }
  const help = spawnSync(process.execPath, [gatePath, "--help"], { encoding: "utf8", timeout: CLI_TIMEOUT_MS });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /^Checks the reviewer's output in diff review mode/);
  assert.match(help.stdout, /Exit status: 0 pass, 1 at least one blocking finding, 2 the output is missing or malformed,/);
});

test("parses arguments and applies the defaults", () => {
  const defaults = { input: "r.json", meta: null, repo: null, failOn: "high", minConfidence: "medium", scope: "any",
    showLow: "high", markdown: null, sarif: null, codequality: null, json: null, githubAnnotations: false,
    packet: null, checkPacket: null, checkInstructions: null, verdicts: null, allowPartial: false };
  assert.deepEqual(parseArgs(["--input", "r.json"]), defaults);
  assert.equal(parseArgs(["--input", "r.json", "--allow-partial"]).allowPartial, true);
  const all = { input: "r.json", meta: "m.json", repo: ".", failOn: "never", minConfidence: "low", scope: "hunk",
    showLow: "medium", markdown: "o.md", sarif: "o.sarif", codequality: "cq.json", json: "o.json", githubAnnotations: true,
    packet: "p.md", checkPacket: "c.md", checkInstructions: "v.md", verdicts: null, allowPartial: false };
  const argv = ["--input", "r.json", "--meta", "m.json", "--repo", ".", "--fail-on", "never", "--min-confidence", "low", "--scope", "hunk", "--show-low", "medium",
    "--markdown", "o.md", "--sarif", "o.sarif", "--codequality", "cq.json", "--json", "o.json", "--github-annotations",
    "--packet", "p.md", "--check-packet", "c.md", "--check-instructions", "v.md"];
  assert.deepEqual(parseArgs(argv), all);
  assert.equal(parseArgs(["--input", "r.json", "--verdicts", "v.json"]).verdicts, "v.json");
  assert.throws(() => parseArgs(["--input", "r.json", "--check-packet", "c.md"]), /--check-packet needs --packet/);
  assert.throws(() => parseArgs(["--input", "r.json", "--check-packet", "c.md", "--packet", "p.md", "--verdicts", "v.json"]), /two steps: give one of them/);
  assert.equal(parseArgs(["-h"]).help, true);
  assert.throws(() => parseArgs([]), /--input is required/);
});

test("exits 2 when a file argument cannot be read or written", () => {
  const cases = [
    ["{\"findings\":[]}", ["--meta", "{dir}/absent.json"]],
    // The gate makes a directory that is not there. A path under a file cannot be written.
    ["{\"findings\":[]}", ["--markdown", "{dir}/review.json/out.md"]],
    ["not json", ["--markdown", "{dir}/review.json/out.md"]],
  ];
  for (const [input, args] of cases) {
    const result = runCli(input, args);
    assert.equal(result.status, 2, args.join(" "));
    assert.doesNotMatch(result.stderr, /\n\s+at /);
  }
});

test("rejects a meta file that holds a JSON array", () => {
  const result = runCli("{\"findings\":[]}", ["--meta", "{dir}/meta.json"], { "meta.json": "[]" });
  assert.equal(result.status, 2);
});

test("an error envelope is an error even when it holds a findings array", () => {
  assert.throws(() => extractReview(JSON.stringify({ type: "result", is_error: true, subtype: "error_max_turns", findings: [] })), OutputError);
});

test("the error subtype of the envelope is printed on one line", () => {
  const result = runCli(JSON.stringify({ type: "result", is_error: true, subtype: "x\n::error::forged" }));
  assert.equal(result.status, 2);
  assert.doesNotMatch(result.stderr, /^::error::forged/m);
});

test("the schema enums match the gate constants", () => {
  const sorted = (values) => [...values].sort();
  assert.deepEqual(sorted(findingSchema.properties.severity.enum), sorted(SEVERITIES));
  assert.deepEqual(sorted(findingSchema.properties.confidence.enum), sorted(CONFIDENCES));
  assert.deepEqual(sorted(findingSchema.properties.change.enum), sorted(CHANGES));
  assert.equal(schema.properties.findings.maxItems, LIMITS.findings);
  assert.deepEqual(SEVERITIES, ["low", "medium", "high", "critical"]);
  assert.deepEqual(CONFIDENCES, ["low", "medium", "high"]);
});

test("the gate keeps exactly the properties that the schema defines", () => {
  const full = finding({ cwe: "CWE-22", threat_model_refs: ["S1"], threat_model_conflict: "N1 is wrong here", extra: "dropped" });
  const sorted = (values) => [...values].sort();
  assert.deepEqual(sorted(Object.keys(normalised(full))), sorted(Object.keys(findingSchema.properties)));
  assert.equal(findingSchema.additionalProperties, false);
  const result = normaliseReview({ findings: [], not_reviewed: ["a: b"], threat_model_updates: ["c"], notes: "d", extra: "dropped" });
  assert.deepEqual(sorted(Object.keys(result)), sorted([...Object.keys(schema.properties), "dropped"]));
  assert.deepEqual(schema.required, ["findings"]);
});

test("the gate rejects a subset of the fields that the schema requires", () => {
  const rejects = (field) => {
    try { normalised({ [field]: undefined }); return false; } catch (error) { return error instanceof OutputError; }
  };
  assert.deepEqual(findingSchema.required.filter(rejects), ["title", "severity", "confidence", "file", "line", "impact"]);
});

test("keeps a known finding only when the meta file lists its id for this change", () => {
  const meta = {
    files: [{ path: "src/a.js", role: "review", included: "full", ranges: [[1, 5]] }],
    known: [
      { id: "F-0123456789", file: "src/a.js", line: 9, severity: "high", category: "path-traversal", title: "Old <b>defect</b> @team" },
      { id: "F-aaaaaaaaaa-2", file: "src/a.js", line: null, severity: "bogus", category: "x", title: "Second" },
      { id: "not an id", file: "src/a.js", severity: "low", title: "ignored" },
    ],
  };
  const extra = { known: ["F-0123456789", "F-0123456789", "F-ffffffffff", "not an id", 7, "F-aaaaaaaaaa-2"] };
  const result = evaluateFindings([finding({ severity: "medium" })], {}, meta, extra);
  assert.deepEqual(result.known.map((k) => [k.id, k.file, k.line, k.severity]), [["F-0123456789", "src/a.js", 9, "high"], ["F-aaaaaaaaaa-2", "src/a.js", null, "low"]]);
  assert.deepEqual([result.summary.known, result.summary.known_unlisted, result.summary.findings, result.summary.blocking], [2, 2, 1, 0]);
  const markdown = renderMarkdown(result, meta, options());
  assert.match(markdown, /<summary>2 findings of the last audit that the reviewer saw again in these files \(not from this change\)<\/summary>/);
  assert.ok(markdown.includes("- `F-0123456789` `src/a.js:9` high: Old &lt;b&gt;defect&lt;/b&gt; @" + ZWSP + "team"));
  assert.ok(markdown.includes("The reviewer named 2 known findings that the last audit does not list for the files of this change. They are ignored."));
  // Without the meta file no id is listed: the reviewer cannot make a known finding.
  const alone = evaluateFindings([], {}, null, extra);
  assert.deepEqual([alone.known, alone.summary.known, alone.summary.known_unlisted], [[], 0, 4]);
  // A known finding is not a finding of the change: it is in no other report and does not block.
  assert.equal(renderSarif(result).runs[0].results.length, 1);
  assert.throws(() => evaluateFindings([], {}, meta, { known: "F-0123456789" }), OutputError);
});

test("the command line names the known findings in its summary line", () => {
  const meta = JSON.stringify({ known: [{ id: "F-0123456789", file: "src/a.js", line: 2, severity: "critical", category: "c", title: "Old" }] });
  const result = runCli(JSON.stringify({ findings: [], known: ["F-0123456789"] }), ["--meta", "{dir}/meta.json", "--markdown", "{dir}/out.md"], { "meta.json": meta });
  assert.equal(result.status, 0);
  assert.equal(result.stderr, "gate: 0 findings, 0 blocking, 1 known from the last audit (fail on high, confidence medium)\n");
  assert.match(result.read("out.md"), /^### Security review of this change: no findings\n/);
  assert.ok(result.read("out.md").includes("- `F-0123456789` `src/a.js:2` critical: Old"));
});

// The second check: step 1 writes the prompt for the checker, step 2 applies its verdicts.

const PACKET = [
  "# Security review of one change", "", "Instructions for the first reviewer.", "",
  "## Threat model", "", "- N1 Not wanted: a defect that needs a local account.", "",
  "=== CHANGE DATA ===", "", "## Diff", "", "+  fs.writeFileSync(path.join(root, name), req.body.data);", "",
  "=== END OF CHANGE DATA ===", "", "Review the change now. Reply with the JSON object only.", "",
].join("\n");
const unsure = (overrides = {}) => finding({ confidence: "medium", ...overrides });
const checkId = (f, n = 1) => `F${n}-${fingerprint(f).slice(0, 6)}`;
const verdictsOf = (...rows) => JSON.stringify({ verdicts: rows });
const reviewOf = (...findings) => JSON.stringify({ findings });
const withVerdicts = (findings, rows, opts = {}) => evaluate(reviewOf(...findings), options(opts), null, readVerdicts(typeof rows === "string" ? rows : verdictsOf(...rows)));

test("without the options of the second check, no finding and no summary has a field of it", () => {
  const result = evaluateFindings([unsure(), finding({ severity: "low", file: "src/b.js" })]);
  assert.equal(result.summary.second_check, undefined);
  for (const f of [...result.findings, ...result.hidden]) assert.deepEqual([f.check_id, f.check], [undefined, undefined]);
  assert.ok(!renderMarkdown(result, null, options()).includes("econd check"));
  assert.equal(renderSarif(result).runs[0].results[0].properties.second_check, undefined);
});

test("step 1 writes the prompt for the checker and exits 3 when no blocking finding has the confidence high", () => {
  const args = ["--check-packet", "{dir}/check.md", "--packet", "{dir}/packet.md", "--json", "{dir}/out.json", "--markdown", "{dir}/out.md", "--github-annotations"];
  const first = unsure({ severity: "critical", title: "Second title", file: "src/c.js", threat_model_conflict: "N1 is wrong here", cwe: "CWE-22" });
  const result = runCli(reviewOf(unsure(), first, finding({ severity: "low", file: "src/b.js" })), args, { "packet.md": PACKET });
  assert.equal(result.status, EXIT_SECOND_CHECK);
  assert.equal(EXIT_SECOND_CHECK, 3);
  assert.equal(result.stdout, "");
  assert.equal(result.stderr, "gate: 3 findings, 2 blocking (fail on high, confidence medium)\ngate: no blocking finding has the confidence high; run the second check, then the gate with --verdicts\n");
  const json = JSON.parse(result.read("out.json"));
  assert.deepEqual(json.summary.second_check, { to_check: 2, needed: true });
  assert.deepEqual(json.findings.map((f) => f.check_id), [checkId(first, 1), checkId(unsure(), 2), undefined]);
  assert.match(result.read("out.md"), /^### Security review of this change: 2 blocking findings\n/);
  const prompt = result.read("check.md");
  const { withParts } = require("../attack-classes.cjs");
  assert.ok(prompt.startsWith(withParts(fs.readFileSync(path.join(__dirname, "verify.md"), "utf8").trim(), { MARKER: CHECK_MARKER })));
  assert.doesNotMatch(prompt, /\{\{[A-Z_]+/, "every prompt part is in place");
  const [, data] = prompt.split(`\n\n${CHECK_MARKER}\n\n`);
  const rows = JSON.parse(data.slice(0, data.indexOf("\n]\n") + 2));
  assert.deepEqual(rows.map((r) => r.id), [checkId(first, 1), checkId(unsure(), 2)]);
  // The checker gets the claim, and not the fix or the fields that the gate added.
  assert.deepEqual(Object.keys(rows[0]), ["id", "title", "severity", "confidence", "change", "category", "file", "line", "attacker", "path", "missing_control", "impact", "threat_model_conflict"]);
  assert.ok(data.endsWith("\n\n## Threat model\n\n- N1 Not wanted: a defect that needs a local account.\n\n=== CHANGE DATA ===\n\n## Diff\n\n+  fs.writeFileSync(path.join(root, name), req.body.data);\n\n=== END OF CHANGE DATA ===\n\nCheck the findings now. Reply with the JSON object only.\n"));
  for (const text of ["Instructions for the first reviewer", "Review the change now"]) assert.ok(!prompt.includes(text), text);
});

test("step 1 exits 1 when a blocking finding has the confidence high, and removes a stale prompt when nothing blocks", () => {
  const args = ["--check-packet", "{dir}/check.md", "--packet", "{dir}/packet.md", "--json", "{dir}/out.json", "--github-annotations"];
  const sure = runCli(reviewOf(unsure({ file: "src/c.js" }), finding()), args, { "packet.md": PACKET });
  assert.equal(sure.status, 1);
  assert.deepEqual(JSON.parse(sure.read("out.json")).summary.second_check, { to_check: 2, needed: false });
  assert.equal(sure.stdout.trim().split("\n").length, 2);
  assert.equal(sure.stderr, "gate: 2 findings, 2 blocking (fail on high, confidence medium)\n");
  assert.ok(sure.read("check.md").includes(checkId(finding(), 1)));
  for (const input of [reviewOf(), reviewOf(unsure({ severity: "medium" })), "not a review"]) {
    const result = runCli(input, args, { "packet.md": PACKET, "check.md": "the prompt of an earlier run" });
    assert.equal(result.status, input === "not a review" ? 2 : 0);
    assert.equal(result.read("check.md"), null);
  }
  const other = runCli(reviewOf(unsure()), ["--check-packet", "{dir}/check.md", "--packet", "{dir}/data.txt", "--check-instructions", "{dir}/own.md"],
    { "data.txt": "Data without the heading of a packet.\n", "own.md": "Own instructions.\n" });
  assert.equal(other.status, EXIT_SECOND_CHECK);
  assert.match(other.read("check.md"), /^Own instructions\.\n\n=== FINDINGS TO CHECK ===\n\n\[[\s\S]*\]\n\nData without the heading of a packet\.\n\nCheck the findings now\./);
  for (const missing of ["--packet", "--check-instructions"]) {
    const result = runCli(reviewOf(unsure()), ["--check-packet", "{dir}/check.md", "--packet", "{dir}/packet.md", missing, "{dir}/absent.md"], { "packet.md": PACKET });
    assert.equal(result.status, 2);
    assert.match(result.stderr, new RegExp(`^gate: cannot read ${missing} .*absent\\.md \\(ENOENT\\)\\n$`));
  }
});

test("the data for the checker is the packet without the instructions and the closing line", () => {
  assert.equal(packetData(PACKET), PACKET.slice(PACKET.indexOf("## Threat model"), PACKET.indexOf("\n\nReview the change now")));
  // A diff can hold the end marker and the heading: the cut is at the first heading and the last marker.
  const tricky = PACKET.replace("+  fs.writeFileSync", "+=== END OF CHANGE DATA ===\n+## Threat model\n+  fs.writeFileSync");
  assert.equal(packetData(tricky), tricky.slice(tricky.indexOf("## Threat model"), tricky.indexOf("\n\nReview the change now")));
  assert.equal(packetData("  no heading and no marker \n"), "no heading and no marker");
  const result = evaluate(reviewOf(unsure()), options({ checkPacket: "check.md" }), null);
  assert.equal(renderCheckPacket(result, "Instructions.\n\n", "data"), `Instructions.\n\n${CHECK_MARKER}\n\n${JSON.stringify([{ id: checkId(unsure()), ...Object.fromEntries(Object.entries(unsure()).filter(([k]) => k !== "fix")) }], null, 1)}\n\ndata\n\nCheck the findings now. Reply with the JSON object only.\n`);
});

test("step 2: only a finding that the checker confirms at the gate severity blocks", () => {
  const all = [
    unsure({ severity: "critical", title: "Confirmed", file: "src/a.js" }), unsure({ severity: "critical", title: "Refuted", file: "src/b.js" }),
    unsure({ title: "Unclear", file: "src/c.js" }), unsure({ title: "Rated lower", file: "src/d.js" }), unsure({ title: "No verdict", file: "src/e.js" }),
    unsure({ title: "Rated higher", file: "src/f.js" }), finding({ severity: "medium", title: "Below the gate", file: "src/g.js" }),
  ];
  const ids = all.slice(0, 6).map((f, i) => checkId(f, i + 1));
  const result = withVerdicts(all, [
    { id: ids[0], verdict: "confirmed", severity: "critical", reason: "No check of the name on the path.", evidence: "src/a.js:3" },
    { id: ids[1].toUpperCase(), verdict: " Refuted ", severity: "critical", reason: "The router checks the owner <b>first</b>.", evidence: "src/router.js:10 `x`" },
    { id: ids[2], verdict: "unclear", severity: "high", reason: "The check is in a dependency." },
    { id: ids[3], verdict: "confirmed", severity: "medium", reason: "Only an administrator reaches it." },
    { id: ids[5], verdict: "confirmed", severity: "critical" },
    { id: "F9-000000", verdict: "refuted" }, { id: ids[4], verdict: "maybe" }, null, "text", { verdict: "refuted" },
  ]);
  const by = Object.fromEntries(result.findings.map((f) => [f.title, f]));
  assert.deepEqual(result.findings.filter((f) => f.blocking).map((f) => f.title), ["Confirmed", "No verdict", "Rated higher"]);
  assert.deepEqual(by.Refuted.not_blocking_because, ["the second check refuted it"]);
  assert.deepEqual(by.Unclear.not_blocking_because, ["the second check did not confirm it"]);
  assert.deepEqual(by["Rated lower"].not_blocking_because, ["the second check rates it medium, below high"]);
  assert.deepEqual(by["Below the gate"].not_blocking_because, ["severity below high"]);
  assert.deepEqual([by["No verdict"].check, by["Below the gate"].check, by["Below the gate"].check_id], [undefined, undefined, undefined]);
  assert.deepEqual(by.Confirmed.check, { verdict: "confirmed", severity: "critical", reason: "No check of the name on the path.", evidence: "src/a.js:3" });
  // The severity of the reviewer stays: the verdict is shown next to it.
  assert.deepEqual([by["Rated higher"].severity, by["Rated higher"].check.severity, by["Rated lower"].severity], ["high", "critical", "high"]);
  assert.deepEqual(result.summary.second_check, { checked: 6, confirmed: 3, refuted: 1, unclear: 1, missing: 1 });
  assert.equal(result.summary.blocking, 3);
  const report = renderMarkdown(result, null, options());
  assert.match(report, /^### Security review of this change: 3 blocking findings\n/);
  for (const text of [
    "- Second check: confirmed. No check of the name on the path. (`src/a.js:3`)\n",
    "- Second check: refuted. The router checks the owner &lt;b&gt;first&lt;/b&gt;. (`src/router.js:10 'x'`)\n- Not blocking: the second check refuted it\n",
    "- Second check: unclear. The check is in a dependency.\n",
    "- Second check: confirmed, severity medium. Only an administrator reaches it.\n- Not blocking: the second check rates it medium, below high\n",
    "- Second check: confirmed, severity critical\n",
    "- The second check gave no verdict for 1 finding. It blocks as the reviewer reported it.\n",
    "Gate: severity high, confidence medium, second check. It does not replace human review.",
  ]) assert.ok(report.includes(text), text);
  assert.deepEqual(renderSarif(result).runs[0].results.map((r) => r.properties.second_check), ["confirmed", undefined, "confirmed", "refuted", "unclear", "confirmed", undefined]);
  assert.deepEqual(VERDICTS, ["confirmed", "refuted", "unclear"]);
});

test("step 2: a verdict for another finding, or two verdicts for one finding, remove no block", () => {
  const one = unsure();
  const blocks = (rows, opts) => withVerdicts([one, unsure({ severity: "medium", title: "Other", file: "src/b.js" })], rows, opts).findings.filter((f) => f.blocking).map((f) => f.title);
  assert.deepEqual(blocks([{ id: checkId(one), verdict: "refuted" }]), []);
  assert.deepEqual(blocks([{ id: "F1", verdict: "refuted" }]), [one.title]);
  assert.deepEqual(blocks([{ id: checkId(unsure({ title: "Another change" })), verdict: "refuted" }]), [one.title]);
  assert.deepEqual(blocks([{ id: checkId(one), verdict: "refuted" }, { id: checkId(one), verdict: "refuted" }]), [one.title]);
  // With --fail-on medium the second finding blocks too, and it has its own id.
  assert.deepEqual(blocks([{ id: checkId(one), verdict: "refuted" }], { failOn: "medium" }), ["Other"]);
  assert.deepEqual(blocks([{ id: checkId(one, 2), verdict: "refuted" }, { id: checkId(unsure({ title: "Other", file: "src/b.js" }), 1), verdict: "refuted" }], { failOn: "medium" }), [one.title, "Other"]);
  assert.deepEqual(blocks([{ id: checkId(one), verdict: "refuted" }, { id: checkId(unsure({ title: "Other", file: "src/b.js" }), 2), verdict: "unclear" }], { failOn: "medium" }), []);
  // A checker cannot make a finding block, and cannot add one.
  const low = withVerdicts([unsure({ severity: "medium" })], [{ id: checkId(unsure()), verdict: "confirmed", severity: "critical" }]);
  assert.deepEqual([low.summary.blocking, low.summary.second_check], [0, { checked: 0, confirmed: 0, refuted: 0, unclear: 0, missing: 0 }]);
});

test("step 2: a finding that the checker took out of the gate is never hidden", () => {
  const low = unsure({ severity: "low" });
  const result = withVerdicts([low], [{ id: checkId(low), verdict: "refuted", reason: "The value is a constant." }], { failOn: "low" });
  assert.deepEqual([result.findings.length, result.hidden.length, result.findings[0].blocking], [1, 0, false]);
});

test("step 2: the checker output is read in the shapes of the reviewer output", () => {
  const body = verdictsOf({ id: "F1-abcdef", verdict: "refuted", severity: "urgent", reason: `a\u202e\n\n# b ${"x".repeat(900)}`, evidence: "e".repeat(300) });
  for (const raw of [body, `Here are the verdicts:\n\`\`\`json\n${body}\n\`\`\``, envelope({ result: body }), envelope({ structured_output: JSON.parse(body) }),
    `${JSON.stringify({ type: "system" })}\n${envelope({ result: body })}`]) {
    const row = readVerdicts(raw).byId.get("f1-abcdef");
    assert.deepEqual([row.verdict, row.severity, row.reason.length, row.evidence.length], ["refuted", null, LIMITS.reasonChars, LIMITS.evidenceChars]);
    assert.ok(row.reason.startsWith("a # b x"));
  }
  assert.match(readVerdicts("").error, /^the checker output is empty/);
  assert.deepEqual(readVerdicts("I could not read the files."), { error: "the checker output holds no JSON object with a `verdicts` array" });
  assert.deepEqual(readVerdicts(JSON.stringify({ findings: [] })), { error: "the checker output holds no JSON object with a `verdicts` array" });
  assert.deepEqual(readVerdicts(envelope({ is_error: true, subtype: "error_max_turns", result: body })), { error: "the checker run ended with an error (error_max_turns)" });
  assert.equal(readVerdicts(verdictsOf({ id: "__proto__", verdict: "refuted" }, { id: 7, verdict: "refuted" })).byId.size, 1);
});

test("step 2: the verdicts of unit review are read only when the caller names them; diff review keeps its three", () => {
  const raw = verdictsOf({ id: "F1", verdict: "primitive", gain: "g", would_need: "n", blast_radius: "Other Tenants" }, { id: "F2", verdict: "Not_security", gain: "  " });
  assert.equal(readVerdicts(raw).byId.size, 0);
  const read = readVerdicts(raw, { verdicts: ["confirmed", "primitive", "refuted", "not-security", "unclear"], fields: ["gain", "would_need"], radius: ["other-tenants"] }).byId;
  assert.deepEqual(read.get("f1"), { verdict: "primitive", severity: null, reason: "", evidence: "", gain: "g", would_need: "n", blast_radius: "other-tenants" });
  assert.deepEqual(read.get("f2"), { verdict: "not-security", severity: null, reason: "", evidence: "" });
});

test("step 2 on the command line: the exit status follows the verdicts, and a checker that failed removes no block", () => {
  const one = unsure();
  const args = ["--verdicts", "{dir}/verdicts.json", "--json", "{dir}/out.json", "--markdown", "{dir}/out.md", "--github-annotations"];
  const refuted = runCli(reviewOf(one), args, { "verdicts.json": verdictsOf({ id: checkId(one), verdict: "refuted", reason: "The name is a constant." }) });
  assert.equal(refuted.status, 0);
  assert.equal(refuted.stderr, "gate: 1 finding, 0 blocking (fail on high, confidence medium)\ngate: second check of 1: 0 confirmed, 1 refuted, 0 unclear\n");
  assert.match(refuted.stdout, /^::warning file=src\/a\.js,line=3,/);
  assert.match(refuted.read("out.md"), /^### Security review of this change: no blocking findings\n/);
  assert.ok(refuted.read("out.md").includes("- Second check: refuted. The name is a constant.\n"));
  const confirmed = runCli(reviewOf(one), args, { "verdicts.json": verdictsOf({ id: checkId(one), verdict: "confirmed", severity: "high" }) });
  assert.equal(confirmed.status, 1);
  assert.match(confirmed.stdout, /^::error file=src\/a\.js,line=3,/);
  const partial = runCli(reviewOf(one, unsure({ title: "Other", file: "src/b.js" })), args, { "verdicts.json": verdictsOf({ id: checkId(one), verdict: "refuted" }) });
  assert.equal(partial.status, 1);
  assert.equal(partial.stderr, "gate: 2 findings, 1 blocking (fail on high, confidence medium)\ngate: second check of 2: 0 confirmed, 1 refuted, 0 unclear, 1 without a verdict\n");
  for (const [contents, reason] of [[null, "the checker step did not produce its output"], ["no verdicts here", "the checker output holds no JSON object with a `verdicts` array"],
    [envelope({ is_error: true, subtype: "error_during_execution" }), "the checker run ended with an error (error_during_execution)"]]) {
    const failed = runCli(reviewOf(one), args, contents === null ? {} : { "verdicts.json": contents });
    assert.equal(failed.status, 1, reason);
    assert.equal(failed.stderr, `gate: 1 finding, 1 blocking (fail on high, confidence medium)\ngate: the second check did not complete (${reason}); each finding blocks as the reviewer reported it\n`);
    assert.deepEqual(JSON.parse(failed.read("out.json")).summary.second_check, { checked: 1, confirmed: 0, refuted: 0, unclear: 0, missing: 1, error: reason });
    assert.ok(failed.read("out.md").includes(`- The second check did not complete (${md(reason)}). Each finding blocks as the reviewer reported it.\n`));
  }
  // Nothing to check: an absent checker output is not an error.
  const none = runCli(reviewOf(unsure({ severity: "medium" })), args);
  assert.equal(none.status, 0);
  assert.equal(none.stderr, "gate: 1 finding, 0 blocking (fail on high, confidence medium)\ngate: second check of 0: 0 confirmed, 0 refuted, 0 unclear\n");
  // A malformed reviewer output is exit 2 in each step.
  assert.equal(runCli("not a review", args, { "verdicts.json": verdictsOf() }).status, 2);
});

test("the two steps give one finding the same id", () => {
  const review = reviewOf(unsure({ file: "src/b.js", title: "B" }), unsure({ severity: "critical", title: "A" }), finding({ severity: "low" }), unsure({ title: "A", severity: "critical", line: 4 }));
  const first = runCli(review, ["--check-packet", "{dir}/check.md", "--packet", "{dir}/packet.md", "--json", "{dir}/out.json"], { "packet.md": PACKET });
  const ids = JSON.parse(first.read("out.json")).findings.map((f) => f.check_id).filter(Boolean);
  assert.equal(ids.length, 2);
  const second = runCli(review, ["--verdicts", "{dir}/verdicts.json", "--json", "{dir}/out.json"], { "verdicts.json": verdictsOf(...ids.map((id) => ({ id, verdict: "refuted" }))) });
  assert.equal(second.status, 0);
  assert.deepEqual(JSON.parse(second.read("out.json")).summary.second_check, { checked: 2, confirmed: 0, refuted: 2, unclear: 0, missing: 0 });
});

test("makes the directory of a report file", () => {
  withDirectory((directory) => {
    const input = path.join(directory, "review.json");
    fs.writeFileSync(input, JSON.stringify({ findings: [finding()] }));
    const report = path.join(directory, "new", "deep", "comment.md");
    const result = spawnSync(process.execPath, [gatePath, "--input", input, "--markdown", report, "--json", path.join(directory, "other", "out.json")], { encoding: "utf8", timeout: CLI_TIMEOUT_MS });
    assert.equal(result.status, 1);
    assert.match(fs.readFileSync(report, "utf8"), /^### Security review of this change/);
    assert.equal(JSON.parse(fs.readFileSync(path.join(directory, "other", "out.json"), "utf8")).summary.findings, 1);
    // A report path under a file cannot be written: the gate says so and exits 2.
    const bad = spawnSync(process.execPath, [gatePath, "--input", input, "--markdown", path.join(input, "comment.md")], { encoding: "utf8", timeout: CLI_TIMEOUT_MS });
    assert.equal(bad.status, 2);
    assert.match(bad.stderr, /cannot write/);
  });
});

test("a reply without a result object says why: empty, declined, or cut off", () => {
  assert.throws(() => extractReview(""), /output is empty \(a time limit, a provider error, or a safety classifier/);
  assert.throws(() => extractReview("I can't help with auditing this code."), /declined the task \(refusal/);
  assert.throws(() => extractReview(JSON.stringify({ type: "result", stop_reason: "refusal", result: "" })), /declined the task/);
  assert.throws(() => extractReview('{"findings": [{"title": "x"'), /cut off or not valid JSON/);
});

test("a result that a harness wraps as a JSON string in a field of its own object is read", () => {
  const wrapped = JSON.stringify({ summary: "one finding", files: [], report: JSON.stringify({ findings: [], notes: "x" }) });
  assert.deepEqual(extractReview(wrapped).findings, []);
  const two = JSON.stringify({ a: JSON.stringify({ findings: [] }), b: JSON.stringify({ findings: [], notes: "other" }) });
  assert.throws(() => extractReview(two));
});

test("extracts the review object from a GitHub Copilot CLI JSONL event stream and rejects errors or unfinished runs", () => {
  const sample = { findings: [finding()], notes: "checked" };
  const body = JSON.stringify(sample);
  const lines = (events) => events.map((e) => JSON.stringify(e)).join("\n");
  const full = lines([
    { type: "session.start", data: { sessionId: "s1", copilotVersion: "1.0.124-3" } },
    { type: "assistant.turn_start", data: { turnId: "0" } },
    { type: "assistant.message", data: { messageId: "m1", content: "", toolRequests: [{ toolCallId: "tc1", name: "view", arguments: { path: "src/a.js" } }] } },
    { type: "tool.execution_start", data: { toolCallId: "tc1", toolName: "view", arguments: { path: "src/a.js" } } },
    { type: "tool.execution_complete", data: { toolCallId: "tc1", success: true } },
    { type: "assistant.message", agentId: "sub1", data: { messageId: "m-sub", content: "{\"findings\":[]}" } },
    { type: "assistant.message", data: { messageId: "m2", content: body, toolRequests: [] } },
    { type: "assistant.turn_end", data: { turnId: "1" } },
    { type: "assistant.idle", data: {} },
    { type: "result", sessionId: "s1", exitCode: 0, usage: {} },
  ]);
  assert.deepEqual(extractReview(full), sample);
  const chunked = lines([
    { type: "assistant.message", data: { messageId: "m1", apiCallId: "c1", chunkCount: 2, chunkIndex: 0, content: body.slice(0, 20) } },
    { type: "assistant.message", data: { messageId: "m2", apiCallId: "c1", chunkCount: 2, chunkIndex: 1, content: body.slice(20) } },
    { type: "result", sessionId: "s1", exitCode: 0 },
  ]);
  assert.deepEqual(extractReview(chunked), sample);
  const deltaOnly = lines([
    { type: "assistant.message_delta", data: { messageId: "m1", deltaContent: "{\"findings\":" } },
    { type: "assistant.message_delta", data: { messageId: "m1", deltaContent: "[]}" } },
    { type: "result", sessionId: "s1", exitCode: 0 },
  ]);
  assert.deepEqual(extractReview(deltaOnly).findings, []);
  const policyRefusal = lines([
    { type: "session.error", data: { errorType: "policy", errorCode: "cyber_policy", message: "blocked" } },
    { type: "result", sessionId: "s1", exitCode: 1 },
  ]);
  assert.throws(() => extractReview(policyRefusal), /declined the task/);
  const failed = lines([{ type: "session.error", data: { errorType: "rate_limit", errorCode: "rate_limited", message: "slow down" } }]);
  assert.throws(() => extractReview(failed), /ended with an error \(rate_limited\)/);
  const aborted = lines([{ type: "abort", data: { reason: "user_initiated" } }]);
  assert.throws(() => extractReview(aborted), /did not finish \(aborted: user_initiated\)/);
  const nonzero = lines([
    { type: "assistant.message", data: { messageId: "m1", content: "{\"findings\":[]}" } },
    { type: "result", sessionId: "s1", exitCode: 1 },
  ]);
  assert.throws(() => extractReview(nonzero), /did not finish \(exit 1\)/);
  const cut = lines([
    { type: "assistant.turn_start", data: { turnId: "0" } },
    { type: "assistant.message", data: { messageId: "m1", content: "{\"findings\":[]}", toolRequests: [{ toolCallId: "tc1", name: "view" }] } },
    { type: "assistant.turn_end", data: { turnId: "0" } },
  ]);
  assert.throws(() => extractReview(cut), /did not finish/);
});

test("Copilot only takes the reply and completion of the last root turn", () => {
  const read = (...events) => extractReview(events.map((e) => JSON.stringify(e)).join("\n"));
  const earlier = { type: "assistant.message", data: { messageId: "m1", content: '{"findings":[],"notes":"earlier"}' } };
  const start = { type: "assistant.turn_start", data: { turnId: "2" } };
  const delta = { type: "assistant.message_delta", data: { messageId: "m2", deltaContent: '{"findings":[],"notes":"final"}' } };
  const result = { type: "result", sessionId: "s1", exitCode: 0 };
  assert.equal(read(earlier, start, delta, result).notes, "final");
  assert.equal(read(earlier, delta, result).notes, "final");
  assert.throws(() => read(earlier, result, delta), /did not finish/);
  assert.throws(() => read(earlier, start, result), /no result text/);
  assert.throws(() => read(earlier, result, start, delta), /did not finish/);
  assert.throws(() => read(start, delta, { ...result, agentId: "child" }), /did not finish/);
  assert.equal(read(start, delta, { ...result, agentId: "child", exitCode: 1 }, { type: "assistant.idle", data: {} }).notes, "final");
});
