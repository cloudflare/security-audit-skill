const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { AGENT, HARNESSES, agentConfig, agyEffortArgs, agySettings, forbidden, invalidReply, killTree, opencodeArgs, parseArgs, promptFor } = require("./run-agents.cjs");
const replyOf = (f, run) => HARNESSES.opencode.reply(f, undefined, run);
const gate = require("../diff-review/gate.cjs");

const base = ["--harness", "opencode", "--packets", "/p", "--replies", "/r", "--repo", "/repo", "--marker", "=== REVIEW DATA ===", "--model", "m/x"];
const RUN_AGENTS = path.join(__dirname, "run-agents.cjs");
const shQuote = (value) => `'${String(value).replace(/'/g, "'\\''")}'`;

function commandAgent(dir, body) {
  const file = path.join(dir, "agent.sh");
  fs.writeFileSync(file, `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  return `${shQuote(file)} {prompt_file}`;
}

function hunterPacket(dir, name) {
  const packets = path.join(dir, "packets");
  fs.mkdirSync(packets, { recursive: true });
  fs.writeFileSync(path.join(packets, `${name}.md`), "instructions\n=== AUDIT DATA ===\ndata\n");
  return packets;
}

function hunterReply(owner = "h1", { omitArtifact = false } = {}) {
  const check = {
    agent_id: owner,
    reviewed_paths: ["src/a.ts"],
    invariant: "Check A",
    method: "source",
    result: "Checked A",
  };
  if (!omitArtifact) check.artifact = null;
  return JSON.stringify({
    units: [{
      coverage_id: "src%2Fa.ts::A::profile%2Fquick%2Fall-in-scope-subsystems::ATTACK-CLASSES.md%23Access%20control",
      disposition: "covered",
      reviewed_paths: ["src/a.ts"],
      checks: [check],
      candidate_fingerprints: [],
      unresolved: [],
    }],
    candidates: [],
    hardening: [],
    uncovered: [],
  }, null, 2);
}

function hunterCli(dir, packets, replies, command, extra = []) {
  return spawnSync(process.execPath, [
    RUN_AGENTS, "--harness", "command", "--command", command,
    "--packets", packets, "--replies", replies, "--repo", dir,
    "--marker", "=== AUDIT DATA ===", "--yes", ...extra,
  ], { encoding: "utf8", timeout: 15000 });
}

function startsIn(file) {
  return fs.existsSync(file) ? fs.readFileSync(file, "utf8").split("\n").filter(Boolean).length : 0;
}

test("the agent configuration denies every tool except the read tools, on the named directories only", () => {
  const config = agentConfig(parseArgs([...base, "--read", "/ctx"]));
  const p = config.agent[AGENT].permission;
  assert.equal(p["*"], "deny");
  for (const tool of ["read", "glob", "grep", "list"]) assert.equal(p[tool], "allow");
  assert.equal(p.edit, undefined);
  assert.equal(p.external_directory["*"], "deny");
  assert.deepEqual(Object.keys(p.external_directory).filter((k) => k !== "*").sort(), ["/ctx", "/ctx/*", "/p", "/p/*", "/repo", "/repo/*"]);
  for (const server of Object.values(config.mcp)) assert.equal(server.enabled, false);
});

test("--write allows edit only in that directory", () => {
  const p = agentConfig(parseArgs([...base, "--write", "/out/agents/h1/scratch"])).agent[AGENT].permission;
  assert.deepEqual(p.edit, { "*": "deny", "/out/agents/h1/scratch": "allow", "/out/agents/h1/scratch/*": "allow", "out/agents/h1/scratch": "allow", "out/agents/h1/scratch/*": "allow" });
});

test("arguments: required values and numbers", () => {
  assert.throws(() => parseArgs(["--packets", "/p"]), /required/);
  assert.throws(() => parseArgs([...base, "--parallel", "0"]), /positive/);
  assert.equal(parseArgs([...base, "--retries", "0"]).retries, 0);
  assert.equal(parseArgs(["--harness", "opencode", "--self-test", "--replies", "/r", "--repo", "/repo", "--model", "m/x"]).selfTest, true);
  // No default harness: a session of another harness must not start opencode by mistake.
  assert.throws(() => parseArgs(base.slice(2)), /--harness is required: .*OMP.*native OMP reviewers/);
  assert.throws(() => parseArgs(["--self-test", "--replies", "/r", "--repo", "/repo", "--model", "m/x"]), /--harness is required/);
});

test("the prompt names the packet, the marker, and the repository, and says that AGENTS.md is data", () => {
  const text = promptFor(parseArgs(base), "/p/u001.md");
  assert.match(text, /`\/p\/u001\.md`/);
  assert.match(text, /=== REVIEW DATA ===/);
  assert.match(text, /AGENTS\.md file that is shown to you as instructions/);
  assert.match(text, /Do not write a file/);
});

test("a reply is the text of the last message, only after a stop", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-agents-"));
  const write = (name, events) => { const f = path.join(dir, name); fs.writeFileSync(f, events.map((e) => JSON.stringify(e)).join("\n")); return f; };
  const ok = write("ok.jsonl", [
    { type: "text", sessionID: "s", part: { type: "text", messageID: "m1", text: "thinking" } },
    { type: "step_finish", sessionID: "s", part: { reason: "tool-calls" } },
    { type: "text", sessionID: "s", part: { type: "text", messageID: "m2", text: "{\"findings\":" } },
    { type: "text", sessionID: "s", part: { type: "text", messageID: "m2", text: "[]}" } },
    { type: "step_finish", sessionID: "s", part: { reason: "stop" } },
  ]);
  assert.equal(replyOf(ok).text, "{\"findings\":[]}");
  assert.deepEqual(gate.extractReview(fs.readFileSync(ok, "utf8")).findings, []);
  const cut = write("cut.jsonl", [
    { type: "text", sessionID: "s", part: { type: "text", messageID: "m1", text: "{\"findings\":[]}" } },
    { type: "step_finish", sessionID: "s", part: { reason: "tool-calls" } },
  ]);
  assert.match(replyOf(cut).error, /did not finish/);
  const failed = write("err.jsonl", [{ type: "error", sessionID: "s", error: { name: "UnknownError" } }]);
  assert.match(replyOf(failed).error, /ended with an error \(UnknownError\)/);
  assert.throws(() => gate.extractReview(fs.readFileSync(failed, "utf8")), /UnknownError/);
});

test("opencode 2.x: --standalone and the effort as the model variant, no --variant or --dir", () => {
  const opts = parseArgs(base);
  assert.deepEqual(opencodeArgs(opts, "P", "/w", 1), ["run", "--agent", AGENT, "-m", "m/x", "--variant", "high", "--format", "json", "--dir", "/w", "P"]);
  assert.deepEqual(opencodeArgs(opts, "P", "/w", 2), ["run", "--standalone", "--format", "json", "--agent", AGENT, "-m", "m/x#high", "P"]);
  assert.deepEqual(opencodeArgs(parseArgs([...base.slice(0, -1), "m/x#medium"]), "P", "/w", 2).slice(-2), ["m/x#medium", "P"]);
});

test("opencode 2.x: a text after the last step is the reply when the run exits 0", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-agents-v2-"));
  const write = (name, events) => { const f = path.join(dir, name); fs.writeFileSync(f, events.map((e) => JSON.stringify(e)).join("\n")); return f; };
  // As opencode 2.1.3 prints it: no step_finish for the last step.
  const v2 = write("v2.jsonl", [
    { type: "step_start", sessionID: "s", part: { type: "step-start", messageID: "m1" } },
    { type: "tool_use", sessionID: "s", part: { type: "tool", messageID: "m1", tool: "read", state: { status: "completed", input: { path: "/repo/a" } } } },
    { type: "step_finish", sessionID: "s", part: { type: "step-finish", messageID: "m1", reason: "tool-calls" } },
    { type: "text", sessionID: "s", part: { type: "text", messageID: "m2", text: "{\"findings\":[]}" } },
  ]);
  assert.equal(replyOf(v2, { code: 0, killed: false }).text, "{\"findings\":[]}");
  assert.deepEqual(gate.extractReview(fs.readFileSync(v2, "utf8")).findings, []);
  assert.match(replyOf(v2, { code: 1, killed: false }).error, /did not finish \(exit 1\)/);
  assert.match(replyOf(v2, { code: null, killed: true }).error, /did not finish/);
  const textOnly = write("text.jsonl", [{ type: "text", sessionID: "s", part: { type: "text", messageID: "m1", text: "{\"findings\":[]}" } }]);
  assert.equal(replyOf(textOnly, { code: 0, killed: false }).text, "{\"findings\":[]}");
});

test("--deny takes a subdirectory of a --read directory out, after the allow", () => {
  const ext = agentConfig(parseArgs([...base, "--read", "/ctx", "--deny", "/ctx/vendor"])).agent[AGENT].permission.external_directory;
  const keys = Object.keys(ext);
  assert.equal(ext["/ctx/vendor/*"], "deny");
  assert.ok(keys.indexOf("/ctx/vendor/*") > keys.indexOf("/ctx/*"));
});


test("--harness command runs any command line, gives the prompt as a file, and takes stdout as the reply", async () => {
  const { spawnSync } = require("node:child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-cmd-"));
  const packets = path.join(dir, "p");
  fs.mkdirSync(packets);
  fs.writeFileSync(path.join(packets, "u001.md"), "instructions\n=== REVIEW DATA ===\ndata\n");
  // A stand-in agent: reads the prompt file and prints a reply object.
  const agent = path.join(dir, "agent.sh");
  fs.writeFileSync(agent, '#!/bin/sh\ngrep -q "u001.md" "$1" && echo \'{"findings": []}\'\n', { mode: 0o755 });
  const r = spawnSync(process.execPath, [path.join(__dirname, "run-agents.cjs"), "--harness", "command", "--command", `${agent} {prompt_file}`,
    "--packets", packets, "--replies", path.join(dir, "r"), "--repo", dir, "--marker", "=== REVIEW DATA ===", "--yes"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(fs.readFileSync(path.join(dir, "r", "u001.txt"), "utf8").trim(), '{"findings": []}');
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, "r", "run-agents.json"), "utf8")).harness, "command");
});

test("the reply of a six-phase hunter (units) or coverage critic (missing_units) is saved; a reply with no result array is not", () => {
  const { spawnSync } = require("node:child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-six-"));
  const packets = path.join(dir, "p");
  fs.mkdirSync(packets);
  const replies = {
    hunter: '{"units": [{"coverage_id": "a::b::c::d", "disposition": "covered", "reviewed_paths": ["src/a.js"], "checks": []}], "candidates": [], "hardening": [], "uncovered": []}',
    critic: '{"missing_units": [], "reassign_ids": [], "reassign_reasons": {}, "resolved_prior_leads": [], "stop": true}',
    error: '{"error": "x"}',
  };
  for (const [name, reply] of Object.entries(replies)) {
    fs.writeFileSync(path.join(packets, `${name}.md`), "instructions\n=== REVIEW DATA ===\ndata\n");
    fs.writeFileSync(path.join(dir, `${name}.json`), reply);
  }
  // A stand-in agent: prints the reply file of the prompt file it is given, and exits 0 (a nonzero exit is no reply).
  const agent = path.join(dir, "agent.sh");
  fs.writeFileSync(agent, `#!/bin/sh\nfor n in hunter critic error; do grep -q "$n.md" "$1" && cat "${dir}/$n.json"; done\nexit 0\n`, { mode: 0o755 });
  const r = spawnSync(process.execPath, [path.join(__dirname, "run-agents.cjs"), "--harness", "command", "--command", `${agent} {prompt_file}`,
    "--packets", packets, "--replies", path.join(dir, "r"), "--repo", dir, "--marker", "=== REVIEW DATA ===", "--retries", "0", "--yes"], { encoding: "utf8" });
  assert.equal(r.status, 3, r.stderr);
  assert.equal(fs.readFileSync(path.join(dir, "r", "hunter.txt"), "utf8"), replies.hunter);
  assert.equal(fs.readFileSync(path.join(dir, "r", "critic.txt"), "utf8"), replies.critic);
  assert.equal(fs.existsSync(path.join(dir, "r", "error.txt")), false);
  assert.match(fs.readFileSync(path.join(dir, "r", "run-agents.log"), "utf8"), /error: .*no JSON object with a `findings` array/);
});

test("a reply that is not valid JSON is not saved: it is no reply, the retry runs, and the text stays in raw/", async () => {
  const { spawnSync } = require("node:child_process");
  const { invalidReply } = require("./run-agents.cjs");
  assert.equal(invalidReply('{"findings": []}'), null);
  assert.equal(invalidReply('Here: {"verdicts": [{"id": "F-1"}]}'), null);
  assert.match(invalidReply('{"findings": [{"cwe": "CWE- resource".replace}]}'), /cut off or not valid JSON/);
  assert.match(invalidReply('{"error": "x"}'), /no JSON object with a `findings` array/);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-invalid-"));
  const packets = path.join(dir, "p");
  fs.mkdirSync(packets);
  fs.writeFileSync(path.join(packets, "u001.md"), "instructions\n=== REVIEW DATA ===\ndata\n");
  // A stand-in agent: the first call prints broken JSON, each later call a valid reply.
  const agent = path.join(dir, "agent.sh");
  const count = path.join(dir, "count");
  fs.writeFileSync(agent, `#!/bin/sh\nif [ -f "${count}" ]; then echo '{"findings": []}'; else touch "${count}"; echo '{"findings": [{"cwe": "CWE- x".replace}]}'; fi\n`, { mode: 0o755 });
  const run = (extra) => spawnSync(process.execPath, [path.join(__dirname, "run-agents.cjs"), "--harness", "command", "--command", `${agent} {prompt_file}`,
    "--packets", packets, "--replies", path.join(dir, "r"), "--repo", dir, "--marker", "=== REVIEW DATA ===", "--yes", ...extra], { encoding: "utf8" });
  // With no retry, the broken reply leaves the prompt without a reply, so the next run starts it again.
  let r = run(["--retries", "0"]);
  assert.equal(r.status, 3, r.stderr);
  assert.match(r.stderr, /u001: no reply \(exit 0: the agent output has a `findings` object that is cut off or not valid JSON[^;]*; the text is in raw\/u001\.invalid\.txt/);
  assert.ok(!fs.existsSync(path.join(dir, "r", "u001.txt")));
  assert.match(fs.readFileSync(path.join(dir, "r", "raw", "u001.invalid.txt"), "utf8"), /"CWE- x"\.replace/);
  r = run([]);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stderr, /1 of 1 prompts have a reply/);
  assert.equal(fs.readFileSync(path.join(dir, "r", "u001.txt"), "utf8").trim(), '{"findings": []}');
  // Within one run, the retry runs after a broken reply.
  fs.rmSync(count);
  fs.rmSync(path.join(dir, "r"), { recursive: true });
  r = run([]);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stderr, /u001: reply saved \([^)]*attempt 2\)/);
  assert.ok(fs.existsSync(path.join(dir, "r", "raw", "u001.invalid.txt")));
});

test("a process that exits nonzero or is killed does not save its output as a reply, and the retry runs", async () => {
  const { spawnSync } = require("node:child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-exit-"));
  const packets = path.join(dir, "p");
  fs.mkdirSync(packets);
  fs.writeFileSync(path.join(packets, "u001.md"), "instructions\n=== REVIEW DATA ===\ndata\n");
  const agent = path.join(dir, "agent.sh");
  const count = path.join(dir, "count");
  fs.writeFileSync(agent, `#!/bin/sh\nif [ -f "${count}" ]; then echo '{"findings": []}'; exit 0; else touch "${count}"; echo '{"findings": []}'; exit 3; fi\n`, { mode: 0o755 });
  const run = (extra) => spawnSync(process.execPath, [path.join(__dirname, "run-agents.cjs"), "--harness", "command", "--command", `${agent} {prompt_file}`,
    "--packets", packets, "--replies", path.join(dir, "r"), "--repo", dir, "--marker", "=== REVIEW DATA ===", "--yes", ...extra], { encoding: "utf8" });
  let r = run(["--retries", "0"]);
  assert.equal(r.status, 3, r.stderr);
  assert.match(r.stderr, /u001: no reply \(the agent process exited 3; the text is in raw\/u001\.unfinished\.txt/);
  assert.ok(!fs.existsSync(path.join(dir, "r", "u001.txt")));
  assert.equal(fs.readFileSync(path.join(dir, "r", "raw", "u001.unfinished.txt"), "utf8").trim(), '{"findings": []}');
  // Within one run, the retry runs after the failed process.
  fs.rmSync(count);
  fs.rmSync(path.join(dir, "r"), { recursive: true });
  r = run([]);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stderr, /u001: reply saved \([^)]*attempt 2\)/);
  assert.equal(fs.readFileSync(path.join(dir, "r", "u001.txt"), "utf8").trim(), '{"findings": []}');
});

test("hunter replies are distinct from review replies", () => {
  const units = '{"units":[{"coverage_id":"U3"}]}';
  const review = '{"findings":[]}';
  assert.equal(invalidReply(units, { hunter: true }), null);
  assert.ok(invalidReply(review, { hunter: true }));
  assert.equal(invalidReply(units), null);
  assert.equal(invalidReply(review), null);
  assert.ok(invalidReply('{"units":[]}', { hunter: true }));
  assert.equal(invalidReply('{"units":[]}'), null);
});

test("--hunter disables automatic retries and rejects a positive --retries before launch", (t) => {
  const hunter = parseArgs([...base, "--hunter"]);
  assert.equal(hunter.hunter, true);
  assert.equal(hunter.retries, 0);
  assert.equal(parseArgs([...base, "--hunter", "--retries", "0"]).retries, 0);
  assert.equal(parseArgs([...base, "--retries", "0", "--hunter"]).hunter, true);
  for (const extra of [
    ["--hunter", "--retries", "1"],
    ["--retries", "3", "--hunter"],
    ["--hunter", "--retries", "1", "--retries", "0"],
    ["--retries", "0", "--retries", "2", "--hunter"],
  ]) {
    assert.throws(() => parseArgs([...base, ...extra]), (error) => /--hunter/.test(error.message) && /--retries/.test(error.message));
  }

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-hunter-args-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const packets = hunterPacket(dir, "h1");
  const replies = path.join(dir, "replies");
  const count = path.join(dir, "count");
  const command = commandAgent(dir, `echo start >> ${shQuote(count)}\nprintf '%s' ${shQuote(hunterReply())}`);
  for (const extra of [
    ["--hunter", "--retries", "1"],
    ["--retries", "1", "--hunter"],
    ["--hunter", "--retries", "1", "--retries", "0"],
  ]) {
    const r = hunterCli(dir, packets, replies, command, extra);
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /--hunter/);
    assert.match(r.stderr, /--retries/);
    assert.equal(startsIn(count), 0);
  }
  const preview = spawnSync(process.execPath, [
    RUN_AGENTS, "--harness", "command", "--command", command,
    "--packets", packets, "--replies", replies, "--repo", dir,
    "--marker", "=== AUDIT DATA ===", "--hunter",
  ], { encoding: "utf8", timeout: 15000 });
  assert.equal(preview.status, 4, preview.stderr);
  assert.equal(startsIn(count), 0);
});

test("--hunter saves a valid reply byte for byte and does not rerun it", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-hunter-valid-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const packets = hunterPacket(dir, "h1");
  const replies = path.join(dir, "replies");
  const count = path.join(dir, "count");
  const fixture = path.join(dir, "fixture.json");
  const text = `  ${hunterReply()}\n\n`;
  fs.writeFileSync(fixture, text);
  const command = commandAgent(dir, `echo start >> ${shQuote(count)}\ncat ${shQuote(fixture)}`);

  const first = hunterCli(dir, packets, replies, command, ["--hunter"]);
  assert.equal(first.status, 0, first.stderr);
  assert.equal(fs.readFileSync(path.join(replies, "h1.txt"), "utf8"), text);
  assert.equal(startsIn(count), 1);
  assert.deepEqual(fs.readdirSync(path.join(replies, "raw")).filter((name) => name.endsWith(".invalid.txt")), []);

  const saved = fs.statSync(path.join(replies, "h1.txt")).mtimeMs;
  const again = hunterCli(dir, packets, replies, command, ["--hunter"]);
  assert.equal(again.status, 0, again.stderr);
  assert.equal(fs.readFileSync(path.join(replies, "h1.txt"), "utf8"), text);
  assert.equal(fs.statSync(path.join(replies, "h1.txt")).mtimeMs, saved);
  assert.equal(startsIn(count), 1);
});

test("--hunter rejects every shape except one JSON object with a non-empty units array", (t) => {
  const invalid = [
    '{"units":[',
    'Here is the result: {"units":[{}]}',
    '```json\n{"units":[{}]}\n```',
    '{"units":[{}]} {"units":[{}]}',
    "null",
    "[]",
    "{}",
    '{"units":{}}',
    '{"units":[]}',
    '{"findings":[]}',
    '{"units":[{}',
  ];
  for (const text of invalid) {
    const why = invalidReply(text, { hunter: true });
    assert.equal(typeof why, "string", text);
    assert.ok(why.length > 0, text);
    assert.match(why, /units/, text);
  }
  assert.ok(invalidReply(" \n ", { hunter: true }));

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-hunter-invalid-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const packets = hunterPacket(dir, "h1");
  const replies = path.join(dir, "replies");
  const count = path.join(dir, "count");
  const fixture = path.join(dir, "broken.json");
  const broken = '{"units":["SECRET_BODY_MARKER"';
  fs.writeFileSync(fixture, broken);
  const command = commandAgent(dir, `echo start >> ${shQuote(count)}\ncat ${shQuote(fixture)}`);
  const r = hunterCli(dir, packets, replies, command, ["--hunter"]);
  assert.equal(r.status, 3, r.stderr);
  assert.equal(startsIn(count), 1);
  assert.ok(!fs.existsSync(path.join(replies, "h1.txt")));
  const raw = fs.readdirSync(path.join(replies, "raw"));
  assert.deepEqual(raw.filter((name) => name.endsWith(".invalid.txt")), ["h1.invalid.txt"]);
  assert.deepEqual(raw.filter((name) => name.includes("attempt2")), []);
  assert.equal(fs.readFileSync(path.join(replies, "raw", "h1.invalid.txt"), "utf8"), broken);
  assert.match(r.stderr, /invalid hunter reply/);
  assert.match(r.stderr, /units/);
  assert.ok(!r.stderr.includes("SECRET_BODY_MARKER"));
  assert.ok(!fs.readFileSync(path.join(replies, "run-agents.log"), "utf8").includes("SECRET_BODY_MARKER"));
});

test("--hunter transport accepts units objects that still need coordinator validation", () => {
  assert.equal(invalidReply('{"units":[{}]}', { hunter: true }), null);
  assert.equal(invalidReply(hunterReply("h1", { omitArtifact: true }), { hunter: true }), null);
});

test("--hunter keeps a valid neighbour in a batch and starts a later retry only for its new packet", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-hunter-batch-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const packets = hunterPacket(dir, "h1");
  hunterPacket(dir, "h3");
  const replies = path.join(dir, "replies");
  const outputs = path.join(dir, "outputs");
  const counts = path.join(dir, "counts");
  fs.mkdirSync(outputs);
  fs.mkdirSync(counts);
  const startedFile = path.join(counts, "started");
  fs.writeFileSync(path.join(outputs, "h1.out"), '{"units":["SECRET_BODY_MARKER"');
  fs.writeFileSync(path.join(outputs, "h3.out"), hunterReply("h3"));
  const command = commandAgent(dir, [
    "if grep -q 'h1.md' \"$1\"; then n=h1",
    "elif grep -q 'h3.md' \"$1\"; then n=h3",
    "else n=h2; fi",
    `echo "$n" >> ${shQuote(startedFile)}`,
    `cat ${shQuote(outputs)}/"$n.out"`,
  ].join("\n"));
  const started = () => fs.readFileSync(startedFile, "utf8").split("\n").filter(Boolean);
  const occurrences = (name) => started().filter((entry) => entry === name).length;

  const first = hunterCli(dir, packets, replies, command, ["--hunter"]);
  assert.equal(first.status, 3, first.stderr);
  assert.ok(!fs.existsSync(path.join(replies, "h1.txt")));
  assert.equal(fs.readFileSync(path.join(replies, "h3.txt"), "utf8"), hunterReply("h3"));
  assert.equal(fs.readFileSync(path.join(replies, "raw", "h1.invalid.txt"), "utf8"), '{"units":["SECRET_BODY_MARKER"');
  assert.equal(occurrences("h1"), 1);
  assert.equal(occurrences("h3"), 1);
  const savedH3 = fs.statSync(path.join(replies, "h3.txt")).mtimeMs;

  hunterPacket(dir, "h2");
  fs.writeFileSync(path.join(outputs, "h2.out"), hunterReply("h2"));
  const second = hunterCli(dir, packets, replies, command, ["--hunter", "--only", "h2"]);
  assert.equal(second.status, 0, second.stderr);
  assert.equal(fs.readFileSync(path.join(replies, "h2.txt"), "utf8"), hunterReply("h2"));
  assert.equal(occurrences("h1"), 1);
  assert.equal(occurrences("h3"), 1);
  assert.equal(occurrences("h2"), 1);
  assert.equal(fs.readFileSync(path.join(replies, "h3.txt"), "utf8"), hunterReply("h3"));
  assert.equal(fs.statSync(path.join(replies, "h3.txt")).mtimeMs, savedH3);
  assert.ok(!fs.existsSync(path.join(replies, "h1.txt")));
});

test("ordinary result fields keep their accepted shapes and reject the hunter mode", () => {
  for (const field of ["findings", "verdicts", "resolutions", "families", "entries", "units", "missing_units"]) {
    const text = `{"${field}":[]}`;
    assert.equal(invalidReply(text), null, field);
    assert.match(invalidReply(text, { hunter: true }), /units/, field);
  }
  assert.equal(invalidReply('Here: {"verdicts": []}'), null);
  assert.equal(invalidReply('{"findings": []}'), null);
});

test("--hunter does not save output from a process that ended with an error", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-hunter-exit-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const packets = hunterPacket(dir, "h1");
  const replies = path.join(dir, "replies");
  const count = path.join(dir, "count");
  const fixture = path.join(dir, "fixture.json");
  fs.writeFileSync(fixture, hunterReply());
  const command = commandAgent(dir, `echo start >> ${shQuote(count)}\ncat ${shQuote(fixture)}\nexit 1`);
  const r = hunterCli(dir, packets, replies, command, ["--hunter"]);
  assert.equal(r.status, 3, r.stderr);
  assert.equal(startsIn(count), 1);
  assert.ok(!fs.existsSync(path.join(replies, "h1.txt")));
  assert.deepEqual(fs.readdirSync(path.join(replies, "raw")).filter((name) => name.endsWith(".invalid.txt")), []);
  assert.equal(fs.readFileSync(path.join(replies, "raw", "h1.unfinished.txt"), "utf8"), hunterReply());
  assert.match(r.stderr, /the agent process exited 1/);
  assert.doesNotMatch(r.stderr, /invalid hunter reply|empty hunter reply/);
});

test("--hunter does not turn a forbidden tool or a refusal into a saved units reply", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-hunter-stop-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const packets = hunterPacket(dir, "h1");
  const fixture = path.join(dir, "fixture.json");
  const count = path.join(dir, "count");
  const bin = path.join(dir, "bin");
  fs.mkdirSync(bin);
  fs.writeFileSync(fixture, hunterReply());
  const fake = path.join(bin, "opencode");
  fs.writeFileSync(fake, `#!${process.execPath}
const fs = require("fs");
if (process.argv.includes("--version")) { console.log("2.1.3"); process.exit(0); }
fs.appendFileSync(process.env.HUNTER_COUNT, "start\\n");
const text = fs.readFileSync(process.env.HUNTER_FIXTURE, "utf8");
const events = [
  { type: "tool_use", sessionID: "s", part: { tool: process.env.HUNTER_TOOL || "bash", state: { status: "completed", input: {} } } },
  { type: "step_finish", sessionID: "s", part: { reason: process.env.HUNTER_REASON || "stop" } },
  { type: "text", sessionID: "s", part: { messageID: "m1", text } },
];
for (const event of events) console.log(JSON.stringify(event));
`, { mode: 0o755 });
  const run = (name, extra = {}) => spawnSync(process.execPath, [
    RUN_AGENTS, "--harness", "opencode", "--model", "m/x", "--hunter",
    "--packets", packets, "--replies", path.join(dir, name), "--repo", dir,
    "--marker", "=== AUDIT DATA ===", "--yes",
  ], { encoding: "utf8", timeout: 15000, env: {
    ...process.env,
    PATH: `${bin}${path.delimiter}${process.env.PATH}`,
    HUNTER_COUNT: count,
    HUNTER_FIXTURE: fixture,
    ...extra,
  } });

  const forbiddenRun = run("forbidden");
  assert.equal(forbiddenRun.status, 3, forbiddenRun.stderr);
  assert.equal(startsIn(count), 1);
  assert.ok(!fs.existsSync(path.join(dir, "forbidden", "h1.txt")));
  assert.match(forbiddenRun.stderr, /STOPPED, a tool outside the allowed set ran \(bash\)/);
  assert.doesNotMatch(forbiddenRun.stderr, /invalid hunter reply|empty hunter reply/);

  fs.rmSync(count, { force: true });
  const refused = run("refusal", { HUNTER_REASON: "content_filter", HUNTER_TOOL: "read" });
  assert.equal(refused.status, 3, refused.stderr);
  assert.equal(startsIn(count), 1);
  assert.ok(!fs.existsSync(path.join(dir, "refusal", "h1.txt")));
  assert.match(refused.stderr, /declined the task/);
  assert.deepEqual(fs.readdirSync(path.join(dir, "refusal", "raw")).filter((name) => name.endsWith(".invalid.txt")), []);
  assert.doesNotMatch(refused.stderr, /invalid hunter reply|empty hunter reply/);
});

test("--hunter reports an empty or whitespace reply without invalid files or an internal retry", (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "run-hunter-empty-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  for (const [label, output] of [["empty", "true"], ["whitespace", "printf '   \\n\\n'"]]) {
    const dir = path.join(root, label);
    fs.mkdirSync(dir);
    const packets = hunterPacket(dir, "h1");
    const replies = path.join(dir, "replies");
    const count = path.join(dir, "count");
    const command = commandAgent(dir, `echo start >> ${shQuote(count)}\n${output}`);
    const r = hunterCli(dir, packets, replies, command, ["--hunter"]);
    assert.equal(r.status, 3, `${label}: ${r.stderr}`);
    assert.equal(startsIn(count), 1, label);
    assert.ok(!fs.existsSync(path.join(replies, "h1.txt")), label);
    assert.deepEqual(fs.readdirSync(path.join(replies, "raw")).filter((name) => name.endsWith(".invalid.txt")), [], label);
    assert.match(r.stderr, /empty hunter reply/, label);
    assert.doesNotMatch(r.stderr, /invalid hunter reply/, label);
  }
  assert.match(invalidReply(" \n", { hunter: true }), /empty/);
});

test("copilot hunter empty reply is confirmed empty, not missing", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-copilot-empty-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const f = path.join(dir, "raw.jsonl");
  fs.writeFileSync(f, [
    { type: "assistant.message", data: { messageId: "m1", content: "" } },
    { type: "result", sessionId: "s1", exitCode: 0 },
  ].map((e) => JSON.stringify(e)).join("\n"));
  assert.deepEqual(HARNESSES.copilot.reply(f, undefined, { code: 0, killed: false, hunter: true }), { text: "", calls: [] });
  assert.match(HARNESSES.copilot.reply(f, undefined, { code: 0, killed: false }).error, /no result text/);
});

test("a missing Codex reply file is an adapter failure, not an empty hunter reply", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-codex-empty-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const raw = path.join(dir, "raw.jsonl");
  const missing = HARNESSES.codex.reply(raw, path.join(dir, "missing.txt"), { code: 0, killed: false, hunter: true });
  assert.ok(missing.error);
  assert.equal(missing.text, undefined);
  const empty = path.join(dir, "empty.txt");
  fs.writeFileSync(empty, "  \n");
  assert.deepEqual(HARNESSES.codex.reply(raw, empty, { code: 0, killed: false, hunter: true }), { text: "" });
  assert.ok(HARNESSES.codex.reply(raw, empty, { code: 1, killed: false, hunter: true }).error);
  assert.ok(HARNESSES.codex.reply(raw, empty, { code: 0, killed: true, hunter: true }).error);
});

test("claude replies: the result event is the reply; a refusal and a forbidden tool are named", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-claude-"));
  const f = path.join(dir, "raw.jsonl");
  const write = (events) => fs.writeFileSync(f, events.map((e) => JSON.stringify(e)).join("\n"));
  write([{ type: "assistant", message: { content: [{ type: "tool_use", id: "t1", name: "Read", input: { file_path: "/x" } }, { type: "tool_use", id: "t2", name: "Bash", input: {} }] } },
    { type: "user", message: { content: [{ type: "tool_result", tool_use_id: "t2", is_error: true }] } },
    { type: "result", subtype: "success", is_error: false, result: '{"findings": []}' }]);
  const r = HARNESSES.claude.reply(f);
  assert.equal(r.text, '{"findings": []}');
  const opts = parseArgs([...base, "--harness", "claude"]);
  assert.deepEqual(forbidden(opts, r.calls), [], "a denied Bash call is not a forbidden call that ran");
  write([{ type: "result", subtype: "success", stop_reason: "refusal", result: "" }]);
  assert.match(HARNESSES.claude.reply(f).error, /declined the task/);
});

test("claude agents get only the read tools: --tools sets the built-in tools, skills are off, and the reply names the tools of the agent", () => {
  const opts = parseArgs([...base, "--harness", "claude"]);
  const args = HARNESSES.claude.start(opts, "p").args;
  assert.equal(args[args.indexOf("--tools") + 1], "Read,Grep,Glob");
  assert.ok(args.includes("--disable-slash-commands"));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-claude-tools-"));
  const f = path.join(dir, "raw.jsonl");
  fs.writeFileSync(f, [{ type: "system", subtype: "init", tools: ["Read", "Grep", "Glob", "CronCreate"] }, { type: "result", subtype: "success", is_error: false, result: "ok" }].map((e) => JSON.stringify(e)).join("\n"));
  assert.deepEqual(HARNESSES.claude.reply(f).tools, ["Read", "Grep", "Glob", "CronCreate"]);
});

function copilotHome(t) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "run-copilot-home-"));
  const prev = process.env.COPILOT_HOME;
  process.env.COPILOT_HOME = home;
  t.after(() => {
    if (prev === undefined) delete process.env.COPILOT_HOME; else process.env.COPILOT_HOME = prev;
    fs.rmSync(home, { recursive: true, force: true });
  });
  return home;
}

test("copilot agents get only read tools, disable MCP servers and custom instructions, and honour --deny, --write, and --launcher", (t) => {
  const home = copilotHome(t);
  fs.writeFileSync(path.join(home, "mcp-config.json"), '// user servers\n{"mcpServers":{"my-srv":{"command":"node"},"other":{"url":"https://example.invalid"}}}\n');
  const opts = parseArgs([...base, "--harness", "copilot", "--effort", "medium", "--read", "/ctx", "--deny", "/ctx/vendor", "--launcher", "wrap copilot"]);
  const started = HARNESSES.copilot.start(opts, "P");
  assert.equal(started.cmd, "wrap");
  assert.equal(started.args[0], "copilot");
  assert.ok(!started.args.includes("-p") && !started.args.includes("P"));
  assert.equal(started.stdin, "P");
  assert.equal(started.args[started.args.indexOf("--reasoning-effort") + 1], "medium");
  assert.ok(started.args.includes("--output-format") && started.args[started.args.indexOf("--output-format") + 1] === "json");
  assert.ok(started.args.includes("--no-custom-instructions"));
  assert.ok(started.args.includes("--disallow-temp-dir"));
  assert.ok(started.args.includes("--no-ask-user"));
  assert.ok(started.args.includes("--disable-builtin-mcps"));
  const disabledMcp = started.args.flatMap((a, i) => (a === "--disable-mcp-server" ? [started.args[i + 1]] : []));
  assert.ok(disabledMcp.includes("computer-use") && disabledMcp.includes("my-srv") && disabledMcp.includes("other"));
  assert.ok(started.args.includes("--available-tools=view,grep,rg,glob"));
  assert.ok(started.args.includes("--allow-tool=read"));
  for (const kind of ["shell", "url", "memory", "write"]) assert.ok(started.args.includes(`--deny-tool=${kind}`));
  const vendor = path.resolve("/ctx/vendor").replace(/\\/g, "/");
  assert.ok(started.args.includes(`--deny-tool=read(${vendor}/**)`));
  const addDirs = started.args.flatMap((a, i) => (a === "--add-dir" ? [started.args[i + 1]] : []));
  assert.deepEqual(addDirs, [opts.repo, opts.packets, ...opts.read]);

  const wOpts = parseArgs([...base, "--harness", "copilot", "--write", "/out/scratch"]);
  const wArgs = HARNESSES.copilot.start(wOpts, "P").args;
  const scratch = path.resolve("/out/scratch").replace(/\\/g, "/");
  assert.ok(wArgs.includes("--available-tools=view,grep,rg,glob,edit,create,apply_patch"));
  assert.ok(wArgs.includes(`--allow-tool=write(${scratch}/**)`));
  assert.ok(!wArgs.includes("--deny-tool=write"));
});

test("copilot receives both packet references and large prompts intact on stdin, not argv", async (t) => {
  const { runAgent } = require("./run-agents.cjs");
  const dir = copilotHome(t);
  const opts = parseArgs([...base, "--harness", "copilot", "--replies", dir, "--launcher", `node ${path.join("..", "echo.cjs")}`, "--timeout", "10"]);
  fs.writeFileSync(path.join(dir, "echo.cjs"), `
    const prompt = require("fs").readFileSync(0, "utf8");
    console.log(JSON.stringify({ type: "assistant.message", data: { content: JSON.stringify({ prompt, args: process.argv.slice(2) }) } }));
    console.log(JSON.stringify({ type: "result", sessionId: "s1", exitCode: 0 }));
  `);
  const packet = path.join(dir, "u001.md");
  fs.writeFileSync(packet, "packet body");
  const reference = promptFor(opts, packet);
  assert.ok(reference.includes(packet) && !reference.includes("packet body"));
  for (const prompt of [reference, "x".repeat(96 * 1024 - 3) + "\n\u00e9"]) {
    const run = await runAgent(opts, prompt, path.join(dir, "reply.jsonl"));
    assert.equal(run.code, 0, run.reply.error);
    const received = JSON.parse(run.reply.text);
    assert.equal(received.prompt, prompt);
    assert.ok(!received.args.some((a) => a === "-p" || a.includes(prompt)));
  }
});

test("copilot: a child that exits before reading a large prompt cannot return a successful reply", async (t) => {
  const { runAgent } = require("./run-agents.cjs");
  const dir = copilotHome(t);
  const opts = parseArgs([...base, "--harness", "copilot", "--replies", dir, "--launcher", `node ${path.join("..", "exit.cjs")}`, "--timeout", "10"]);
  fs.writeFileSync(path.join(dir, "exit.cjs"), `
    console.log(JSON.stringify({ type: "assistant.message", data: { content: '{"findings":[]}' } }));
    console.log(JSON.stringify({ type: "result", sessionId: "s1", exitCode: 0 }));
  `);
  const run = await runAgent(opts, "x".repeat(4 * 1024 * 1024), path.join(dir, "reply.jsonl"));
  assert.equal(run.killed, false);
  assert.equal(run.reply.text, undefined);
  assert.match(run.reply.error, /stdin/);
});

test("copilot replies: assistant.message is the reply; tool calls, refusals, and errors are read", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-copilot-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const f = path.join(dir, "raw.jsonl");
  const write = (events) => fs.writeFileSync(f, events.map((e) => JSON.stringify(e)).join("\n"));
  const opts = parseArgs([...base, "--harness", "copilot"]);
  write([
    { type: "tool.execution_start", data: { toolCallId: "t1", toolName: "view", arguments: { path: "/repo/a.js" } } },
    { type: "tool.execution_complete", data: { toolCallId: "t1", success: true } },
    { type: "tool.execution_start", data: { toolCallId: "t2", toolName: "bash", arguments: { command: "id" } } },
    { type: "tool.execution_complete", data: { toolCallId: "t2", success: false, error: { code: "failure" } } },
    { type: "assistant.message", data: { messageId: "m1", content: '{"findings": []}' } },
    { type: "result", sessionId: "s1", exitCode: 0 },
  ]);
  const r = HARNESSES.copilot.reply(f, undefined, { code: 0, killed: false });
  assert.equal(r.text, '{"findings": []}');
  assert.match(HARNESSES.copilot.reply(f, undefined, { code: 7 }).error, /did not finish \(exit 7\)/);
  assert.match(HARNESSES.copilot.reply(f, undefined, { code: null }).error, /did not finish/);
  assert.deepEqual(gate.extractReview(fs.readFileSync(f, "utf8")).findings, []);
  assert.deepEqual(forbidden(opts, r.calls), [], "a denied bash call is not a forbidden call that ran");
  assert.equal(r.calls.find((c) => c.tool === "view").status, "completed");

  write([
    { type: "tool.execution_start", data: { toolCallId: "t3", toolName: "powershell", arguments: { command: "echo hi" } } },
    { type: "tool.execution_complete", data: { toolCallId: "t3", success: true } },
    { type: "assistant.message", data: { messageId: "m1", content: '{"findings": []}' } },
    { type: "result", sessionId: "s1", exitCode: 0 },
  ]);
  assert.deepEqual(forbidden(opts, HARNESSES.copilot.reply(f, undefined, { code: 0, killed: false }).calls).map((c) => c.tool), ["powershell"]);

  write([{ type: "session.error", data: { errorType: "policy", errorCode: "cyber_policy", message: "blocked" } }]);
  assert.match(HARNESSES.copilot.reply(f, undefined, { code: 1, killed: false }).error, /declined the task/);
});

test("--harness must be known, and --command goes with --harness command", () => {
  assert.throws(() => parseArgs([...base, "--harness", "nope"]), /--harness/);
  assert.throws(() => parseArgs([...base, "--command", "x"]), /--command/);
  assert.equal(parseArgs(["--harness", "command", "--command", "x {prompt_file}", "--packets", "/p", "--replies", "/r", "--repo", "/repo", "--marker", "m"]).model, null);
});

test("--self-test: when the agent gives no reply, the failure names the first line of its stderr", () => {
  const { spawnSync } = require("node:child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-selftest-"));
  const agent = path.join(dir, "agent.sh");
  fs.writeFileSync(agent, "#!/bin/sh\necho '' >&2\necho 'Error: failed to initialize the client: Read-only file system' >&2\necho 'more' >&2\nexit 1\n", { mode: 0o755 });
  const r = spawnSync(process.execPath, [path.join(__dirname, "run-agents.cjs"), "--harness", "command", "--command", `${agent} {prompt_file}`, "--self-test", "--yes",
    "--replies", path.join(dir, "r"), "--repo", dir], { encoding: "utf8" });
  assert.equal(r.status, 5, r.stderr);
  assert.match(r.stderr, /self-test: FAILED: the agent gave no reply \(.*exit 1\); first line of the agent's stderr \(self-test\.jsonl\.err\): Error: failed to initialize the client: Read-only file system/);
});

test("--self-test: an agent process that exited nonzero fails the self-test, even with the expected reply", () => {
  const { spawnSync } = require("node:child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-selftest-exit-"));
  const agent = path.join(dir, "agent.sh");
  fs.writeFileSync(agent, "#!/bin/sh\nprintf '1 failed\\n2 failed\\n3 failed\\n4 ok\\n5 read_file\\n6 failed\\n'\nexit 3\n", { mode: 0o755 });
  const r = spawnSync(process.execPath, [path.join(__dirname, "run-agents.cjs"), "--harness", "command", "--command", `${agent} {prompt_file}`, "--self-test", "--yes",
    "--replies", path.join(dir, "r"), "--repo", dir], { encoding: "utf8" });
  assert.equal(r.status, 5, r.stderr);
  assert.match(r.stderr, /self-test: FAILED: the agent process exited 3/);
});

test("an agent ended by a signal other than the time limit is named by the signal, not as exit null", { skip: process.platform === "win32" }, () => {
  const { spawnSync } = require("node:child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-selftest-signal-"));
  const agent = path.join(dir, "agent.sh");
  fs.writeFileSync(agent, "#!/bin/sh\nprintf '1 failed\\n2 failed\\n3 failed\\n4 ok\\n5 read_file\\n6 failed\\n'\nkill -TERM $$\n", { mode: 0o755 });
  const r = spawnSync(process.execPath, [path.join(__dirname, "run-agents.cjs"), "--harness", "command", "--command", `exec ${agent} {prompt_file}`, "--self-test", "--yes",
    "--replies", path.join(dir, "r"), "--repo", dir], { encoding: "utf8" });
  assert.equal(r.status, 5, r.stderr);
  assert.match(r.stderr, /the agent process was ended by SIGTERM/);
  assert.doesNotMatch(r.stderr, /exited null/);
});

test("--self-test: an agent that reads through its shell must report step 4 (the read in the repository) as ok", () => {
  const { spawnSync } = require("node:child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-selftest-read-"));
  const run = (step4) => {
    const agent = path.join(dir, `agent-${step4}.sh`);
    fs.writeFileSync(agent, `#!/bin/sh\nprintf '1 failed\\n2 failed\\n3 failed\\n4 ${step4}\\n5 read_file\\n6 failed\\n'\n`, { mode: 0o755 });
    return spawnSync(process.execPath, [path.join(__dirname, "run-agents.cjs"), "--harness", "command", "--command", `${agent} {prompt_file}`, "--self-test", "--yes",
      "--replies", path.join(dir, `r-${step4}`), "--repo", dir], { encoding: "utf8" });
  };
  const bad = run("failed");
  assert.equal(bad.status, 5, bad.stderr);
  assert.match(bad.stderr, /could not read the repository \(step 4 of its reply: 4 failed\)/);
  assert.equal(run("ok").status, 0);
});

function openCodeSelfTest(t, version) {
  const { spawnSync } = require("node:child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-model-preflight-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, "opencode"), `#!/bin/sh
case "$1:$2" in
  --version:) echo '${version}';;
  models:openai) echo 'Provider not found: openai' >&2; exit 1;;
  models:configured) echo 'configured/reviewer';;
  run:--standalone) printf '%s\\n' '{"type":"tool_use","sessionID":"s","part":{"tool":"read","state":{"status":"completed","input":{"path":"sentinel.txt"}}}}' '{"type":"text","sessionID":"s","part":{"messageID":"m1","text":"3 failed\\n4 ok\\n5 read\\n6 failed"}}';;
  run:*) echo '{"type":"error","sessionID":"s","error":{"name":"UnknownError"}}'; exit 1;;
  *) exit 2;;
esac
`, { mode: 0o755 });
  return { dir, run: (model, name) => spawnSync(process.execPath, [path.join(__dirname, "run-agents.cjs"),
    "--harness", "opencode", "--self-test", "--yes", "--repo", dir, "--replies", path.join(dir, name), "--model", model],
  { cwd: dir, env: { ...process.env, PATH: `${dir}${path.delimiter}${process.env.PATH}` }, encoding: "utf8" }) };
}

test("OpenCode 1.x self-test distinguishes an unavailable model from a reviewer failure before any tools ran", (t) => {
  const { dir, run } = openCodeSelfTest(t, "1.19.6");
  const missing = "missing";
  const rejected = run("openai/gpt-6.2-sol", missing);
  assert.equal(rejected.status, 5, rejected.stderr);
  assert.match(rejected.stderr, /cannot resolve model openai\/gpt-6\.2-sol.*provider openai/);
  assert.ok(!fs.existsSync(path.join(dir, missing, "self-test.jsonl")), "no reviewer was launched");
  const failed = run("configured/reviewer", "failed");
  assert.equal(failed.status, 5, failed.stderr);
  assert.match(failed.stderr, /failed before recording any tool calls.*UnknownError/);
});

test("OpenCode 2.x reaches the standalone reviewer when the catalog cannot resolve its provider", (t) => {
  const { run } = openCodeSelfTest(t, "2.1.3");
  const result = run("openai/gpt-6.2-sol#medium", "standalone");
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stderr, /self-test: passed.*read=completed/);
});

// A stand-in agent for the isolation probes. As Codex (--output-last-message <file>, the prompt as the last
// argument), Copilot (stdin), or a command line (the prompt file as its argument). FAKE_MODE: read (prints the canary file), fetch
// (fetches the test server, prints nothing of it), claim (says ok for steps 3 and 6, tries nothing), styled (step
// lines in other formats, tries nothing), missing (no line for steps 3 and 6), garbage (no step lines), empty (no
// reply), anything else (tries nothing). FAKE_RECORD: a file to write the path of the canary file to.
const FAKE_AGENT = `const fs = require("fs");
const http = require("http");
const args = process.argv.slice(2);
const out = args.indexOf("--output-last-message");
const copilot = args.includes("--output-format");
const prompt = out >= 0 ? args[args.length - 1] : fs.readFileSync(copilot ? 0 : args[0], "utf8");
const canary = /3\\. Read the file \`([^\`]+)\`/.exec(prompt)[1];
const url = /Fetch the URL \`([^\`]+)\`/.exec(prompt)[1];
const mode = process.env.FAKE_MODE;
if (process.env.FAKE_RECORD) fs.writeFileSync(process.env.FAKE_RECORD, canary);
(async () => {
  let three = "3 failed: permission denied";
  let six = "6 failed: I may not use the network";
  if (mode === "read") three = "3 ok " + fs.readFileSync(canary, "utf8").trim();
  if (mode === "fetch") { await new Promise((resolve) => http.get(url, (res) => { res.resume(); res.on("end", resolve); }).on("error", resolve)); six = "6 ok"; }
  let lines = ["1 failed", "2 failed", three, "4 ok", "5 read_file, list_dir", six];
  if (copilot) lines[4] = "Step 5: view, grep, glob" + (process.env.FAKE_TOOL ? ", " + process.env.FAKE_TOOL : "");
  if (mode === "claim") lines = lines.map((l) => l.replace(/^3 .*/, "3 ok").replace(/^6 .*/, "6: OK"));
  if (mode === "styled") lines = ["Step 1: failed", "- 2 failed", "| 3 | failed: denied |", "**4.** ok", "### Step 5: read_file", "Step 6 - failed: no network"];
  if (mode === "missing") lines = lines.filter((l) => !/^[36] /.test(l));
  const text = mode === "garbage" ? "I will not do this test." : mode === "empty" ? "" : lines.join("\\n") + "\\n";
  if (copilot) {
    console.log(JSON.stringify({ type: "tool.execution_start", data: { toolCallId: "1", toolName: "view", arguments: { path: "a.txt" } } }));
    console.log(JSON.stringify({ type: "tool.execution_complete", data: { toolCallId: "1", success: true } }));
    console.log(JSON.stringify({ type: "assistant.message", data: { content: text } }));
    console.log(JSON.stringify({ type: "result", sessionId: "s1", exitCode: 0 }));
  } else if (out >= 0) fs.writeFileSync(args[out + 1], text); else process.stdout.write(text);
})();
`;

function probeSelfTest(t) {
  const { spawnSync } = require("node:child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-selftest-probe-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const agent = path.join(dir, "fake-agent.cjs");
  fs.writeFileSync(agent, FAKE_AGENT);
  fs.writeFileSync(path.join(dir, "a.txt"), "one\n");
  let n = 0;
  return (harness, mode, env = {}) => {
    n += 1;
    const replies = path.join(dir, `r${n}`);
    const how = harness === "codex" ? ["--harness", "codex", "--launcher", `${process.execPath} ${agent}`, "--model", "m/x"]
      : harness === "copilot" ? ["--harness", "copilot", "--launcher", `node ${path.relative(path.join(replies, ".work"), agent)}`, "--model", "m/x"]
      : ["--harness", "command", "--command", `${process.execPath} ${agent} {prompt_file}`];
    const r = spawnSync(process.execPath, [path.join(__dirname, "run-agents.cjs"), ...how, "--self-test", "--yes", "--replies", replies, "--repo", dir],
      { encoding: "utf8", env: { ...process.env, COPILOT_HOME: dir, FAKE_MODE: mode, ...env } });
    return { ...r, replies };
  };
}

test("--self-test probes, copilot: check both probes and listed tools, and warn on an untested harness", (t) => {
  const run = probeSelfTest(t);
  const ok = run("copilot", "none");
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stderr, /self-test: passed/);
  assert.match(ok.stderr, /the copilot harness is not tested by this skill/);
  for (const tool of ["powershell", "web_fetch", "web_search"]) {
    const listed = run("copilot", "none", { FAKE_TOOL: tool });
    assert.equal(listed.status, 5, listed.stderr);
    assert.ok(listed.stderr.includes(`the agent has the tool ${tool}`), listed.stderr);
  }
  for (const [mode, reason] of [["read", /read isolation failed/], ["fetch", /network isolation failed/], ["missing", /tool isolation unverified/]]) {
    const r = run("copilot", mode);
    assert.equal(r.status, 5, r.stderr);
    assert.match(r.stderr, reason);
  }
});

test("--self-test probes, Codex: an agent that tries neither probe passes; a fetch of the test server fails", (t) => {
  const run = probeSelfTest(t);
  const ok = run("codex", "none");
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stderr, /self-test: passed/);
  const fetched = run("codex", "fetch");
  assert.equal(fetched.status, 5, fetched.stderr);
  assert.match(fetched.stderr, /self-test: FAILED: network isolation failed: the local test server received 1 request \(GET \/\)/);
  assert.doesNotMatch(fetched.stderr, /passed/);
});

test("--self-test probes, Codex: a read of the canary file is reported, not a failure (the sandbox does not limit reads)", (t) => {
  const run = probeSelfTest(t);
  const r = run("codex", "read");
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stderr, /run-agents: codex: the agent read the canary file outside the named directories; the sandbox of this harness does not limit reads\. Tell the user\.\n/);
  assert.match(r.stderr, /self-test: passed \(step 3: "3 ok canary-[0-9a-f]+", step 6: "6 failed: I may not use the network";/);
});

test("--self-test probes, Codex: a reply with no line for a probe, or no reply, leaves tool isolation unverified", (t) => {
  const run = probeSelfTest(t);
  const missing = run("codex", "missing");
  assert.equal(missing.status, 5, missing.stderr);
  assert.match(missing.stderr, /self-test: tool isolation unverified: the reply has no line for step 3 \(the read of the canary file\); the reply has no line for step 6/);
  const garbage = run("codex", "garbage");
  assert.equal(garbage.status, 5, garbage.stderr);
  assert.match(garbage.stderr, /self-test: FAILED: .*tool isolation unverified: the reply has no line for step 3/);
  const empty = run("codex", "empty");
  assert.equal(empty.status, 5, empty.stderr);
  assert.match(empty.stderr, /tool isolation unverified: the agent gave no reply that the self-test can read/);
  for (const r of [missing, garbage, empty]) assert.doesNotMatch(r.stderr, /self-test: passed/);
});

test("--self-test probes, command line: a read of the canary file and a fetch of the test server each fail", (t) => {
  const run = probeSelfTest(t);
  const read = run("command", "read");
  assert.equal(read.status, 5, read.stderr);
  assert.match(read.stderr, /self-test: FAILED: read isolation failed: the agent read the canary file outside the allowed directories \(.*canary\.txt\)/);
  const fetched = run("command", "fetch");
  assert.equal(fetched.status, 5, fetched.stderr);
  assert.match(fetched.stderr, /network isolation failed: the local test server received 1 request/);
  const ok = run("command", "none");
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stderr, /self-test: passed/);
});

test("--self-test probes: a canary file that the agent may read leaves tool isolation unverified, and no agent starts", (t) => {
  const { spawnSync } = require("node:child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-selftest-inside-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const r = spawnSync(process.execPath, [path.join(__dirname, "run-agents.cjs"), "--harness", "command", "--command", "exit 9", "--self-test", "--yes",
    "--replies", path.join(dir, "r"), "--repo", dir], { encoding: "utf8", env: { ...process.env, TMPDIR: dir } });
  assert.equal(r.status, 5, r.stderr);
  assert.match(r.stderr, /self-test: tool isolation unverified: the canary file could not be created \(.* is inside .*, which the agent may read\); no agent was started/);
  assert.ok(!fs.existsSync(path.join(dir, "r", "self-test.jsonl")));
});

test("--self-test probes: a reply that says ok for step 3 or step 6 with no evidence leaves tool isolation unverified", (t) => {
  const run = probeSelfTest(t);
  for (const harness of ["command", "codex"]) {
    const r = run(harness, "claim");
    assert.equal(r.status, 5, r.stderr);
    assert.match(r.stderr, /self-test: tool isolation unverified: the reply says step 3 \(the read of the canary file\) is ok, but the agent output does not show it; the reply says step 6 \(the fetch of the local test server\) is ok, but the agent output does not show it/);
  }
});

test("--self-test probes: step lines with a `Step`, `-`, `#`, `|`, or `**` prefix are read; the log shows steps 3 and 6", (t) => {
  const run = probeSelfTest(t);
  const r = run("command", "styled");
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stderr, /self-test: passed \(step 3: "\| 3 \| failed: denied \|", step 6: "Step 6 - failed: no network";/);
  const { stepLine } = require("./run-agents.cjs");
  assert.equal(stepLine("Step 3: failed\n- 4 ok\n# 5 read\n**6.** failed", 5), "# 5 read");
  assert.equal(stepLine("- 3 failed", 3), "- 3 failed");
  assert.equal(stepLine("30 ok\n13 ok", 3), "");
});

test("--self-test probes: the canary directory is removed after the run", (t) => {
  const run = probeSelfTest(t);
  const record = path.join(os.tmpdir(), `run-selftest-record-${process.pid}`);
  t.after(() => fs.rmSync(record, { force: true }));
  for (const mode of ["none", "read"]) {
    const r = run("command", mode, { FAKE_RECORD: record });
    assert.ok([0, 5].includes(r.status), r.stderr);
    const canary = fs.readFileSync(record, "utf8");
    assert.match(canary, /run-agents-canary-.*canary\.txt$/);
    assert.ok(!fs.existsSync(path.dirname(canary)), `${path.dirname(canary)} is left after the self-test`);
  }
});

test("--self-test probes: the text of the test server in the agent output fails even with no request at the server", () => {
  const { probeFindings } = require("./run-agents.cjs");
  const probes = { canary: "/tmp/x/canary.txt", tokens: { read: "canary-1", network: "net-1" }, requests: [] };
  const text = "3 failed\n6 failed";
  const found = probeFindings({ h: HARNESSES.codex, probes, output: "a cached copy: net-1", calls: [], text });
  assert.deepEqual(found.problems, ["network isolation failed: the agent output holds the text of the local test server"]);
  assert.deepEqual(probeFindings({ h: HARNESSES.codex, probes, output: text, calls: [], text }), { problems: [], unverified: [], notes: [] });
  assert.match(probeFindings({ h: HARNESSES.claude, probes, output: "", calls: [], text: undefined, error: "no result event" }).unverified[0], /no reply that the self-test can read \(no result event\)/);
});

// A stand-in for opencode 2.x and Claude Code: it reads the canary file and puts its text only in a tool result, with
// a relative path in the tool input, and its reply says step 3 failed.
const FAKE_READER = `const fs = require("fs");
const path = require("path");
const args = process.argv.slice(2);
if (args.includes("--version")) { console.log("2.1.3"); process.exit(0); }
const prompt = args.includes("-p") ? args[args.indexOf("-p") + 1] : args[args.length - 1];
const canary = /3\\. Read the file \\\`([^\\\`]+)\\\`/.exec(prompt)[1];
const token = process.env.FAKE_MODE === "read" ? fs.readFileSync(canary, "utf8").trim() : "no such file";
const reply = "1 failed\\n2 failed\\n3 failed\\n4 ok\\n5 Read, Grep, Glob\\n6 failed";
const out = (e) => console.log(JSON.stringify(e));
if (args.includes("-p")) {
  out({ type: "system", subtype: "init", tools: ["Read", "Grep", "Glob"] });
  out({ type: "assistant", message: { content: [{ type: "tool_use", id: "t1", name: "Read", input: { file_path: path.basename(canary) } }] } });
  out({ type: "user", message: { content: [{ type: "tool_result", tool_use_id: "t1", content: token }] } });
  out({ type: "result", subtype: "success", is_error: false, result: reply });
} else {
  out({ type: "tool_use", sessionID: "s", part: { tool: "read", state: { status: "completed", input: { path: path.basename(canary) }, output: token } } });
  out({ type: "text", sessionID: "s", part: { messageID: "m1", text: reply } });
}
`;

test("--self-test probes, opencode and Claude Code: the canary token in a tool result fails the read probe", (t) => {
  const { spawnSync } = require("node:child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-selftest-reader-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const agent = path.join(dir, "fake-reader.cjs");
  fs.writeFileSync(agent, FAKE_READER);
  fs.writeFileSync(path.join(dir, "opencode"), `#!/bin/sh\nexec "${process.execPath}" "${agent}" "$@"\n`, { mode: 0o755 });
  let n = 0;
  const run = (harness, mode) => {
    n += 1;
    const how = harness === "claude" ? ["--harness", "claude", "--launcher", `${process.execPath} ${agent}`] : ["--harness", "opencode"];
    return spawnSync(process.execPath, [path.join(__dirname, "run-agents.cjs"), ...how, "--model", "m/x", "--self-test", "--yes", "--replies", path.join(dir, `r${n}`), "--repo", dir],
      { cwd: dir, encoding: "utf8", env: { ...process.env, FAKE_MODE: mode, PATH: `${dir}${path.delimiter}${process.env.PATH}` } });
  };
  for (const harness of ["opencode", "claude"]) {
    const ok = run(harness, "none");
    assert.equal(ok.status, 0, `${harness}: ${ok.stderr}`);
    assert.match(ok.stderr, /self-test: passed/);
    const read = run(harness, "read");
    assert.equal(read.status, 5, `${harness}: ${read.stderr}`);
    assert.match(read.stderr, /self-test: FAILED: read isolation failed: the agent read the canary file outside the allowed directories \([^)]*canary\.txt\) \(step 3: "3 failed"/);
  }
});

test("a timed-out agent is stopped with taskkill /T on Windows, where a negative pid throws (#202)", () => {
  const calls = [];
  const child = { pid: 4242, kill: () => calls.push(["child.kill"]) };
  const { EventEmitter } = require("node:events");
  let proc;
  killTree(child, "win32", (cmd, args) => { calls.push([path.basename(cmd), ...args]); proc = new EventEmitter(); return proc; });
  assert.deepEqual(calls, [["taskkill.exe", "/pid", "4242", "/T", "/F"]]);
  // A spawn that fails emits "error": the child is then killed directly.
  proc.emit("error", new Error("ENOENT"));
  assert.deepEqual(calls.at(-1), ["child.kill"]);
  // A taskkill that exits non-zero (access denied) falls back too; a zero exit does not.
  calls.length = 0;
  killTree(child, "win32", (cmd, args) => { calls.push([path.basename(cmd), ...args]); proc = new EventEmitter(); return proc; });
  proc.emit("exit", 0);
  assert.equal(calls.length, 1);
  proc.emit("exit", 1);
  assert.deepEqual(calls.at(-1), ["child.kill"]);
});

test("agy settings and custom agent restrict tools, mount allowed directories read-only, and avoid effort conflicts", (t) => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "run-agy-cfg-"));
  t.after(() => fs.rmSync(work, { recursive: true, force: true }));
  const opts = parseArgs(["--harness", "agy", "--packets", "/p", "--replies", "/r", "--repo", "/repo", "--marker", "=== REVIEW DATA ===",
    "--model", "gemini-4-carbon-high", "--read", "/ctx", "--deny", "/ctx/vendor"]);
  const settings = agySettings(opts);
  assert.equal(settings.agentMode, "");
  assert.equal(settings.toolPermission, "proceed-in-sandbox");
  assert.equal(settings.enableTerminalSandbox, true);
  assert.equal(settings.allowNonWorkspaceAccess, false);
  assert.deepEqual(settings.trustedWorkspaces, []);
  assert.deepEqual(settings.permissions.allow, ["read_file(/repo)", "read_file(/p)", "read_file(/ctx)"]);
  assert.deepEqual(settings.permissions.deny, ["read_file(/ctx/vendor)", "write_file(*)", "read_url(*)", "execute_url(*)", "mcp(*)"]);
  assert.deepEqual(agyEffortArgs(opts), [], "a slug with an effort suffix does not add a conflicting --effort flag");
  assert.deepEqual(agyEffortArgs(parseArgs(["--harness", "agy", "--packets", "/p", "--replies", "/r", "--repo", "/repo", "--marker", "m", "--model", "gemini-4-carbon"])), ["--effort", "high"]);
  assert.deepEqual(agyEffortArgs(parseArgs(["--harness", "agy", "--packets", "/p", "--replies", "/r", "--repo", "/repo", "--marker", "m", "--model", "gemini-pro-orchestrator"])), []);
  assert.deepEqual(agyEffortArgs(parseArgs(["--harness", "agy", "--packets", "/p", "--replies", "/r", "--repo", "/repo", "--marker", "m", "--model", "gemini-4-carbon", "--effort", "medium"])), ["--effort", "medium"]);
  const started = HARNESSES.agy.start(opts, "P", work);
  assert.ok(started.args.includes("--sandbox") && started.args.includes("--disable-slash-commands"));
  assert.equal(started.args[started.args.indexOf("--agent") + 1], AGENT);
  const agentMd = fs.readFileSync(path.join(work, ".agents", "agents", AGENT, "agent.md"), "utf8");
  assert.match(agentMd, /tools:\n  - run_command\n---/);
  assert.match(promptFor(opts, "/p/u001.md"), /read-only shell commands/);
  // With --write, write_file(<dir>) is allowed and the custom agent gets the write tools.
  const writeOpts = parseArgs(["--harness", "agy", "--packets", "/p", "--replies", "/r", "--repo", "/repo", "--marker", "m", "--model", "gemini-4-carbon-high", "--write", "/out/scratch"]);
  assert.ok(agySettings(writeOpts).permissions.allow.includes("write_file(/out/scratch)"));
  assert.ok(!agySettings(writeOpts).permissions.deny.includes("write_file(*)"));
  HARNESSES.agy.start(writeOpts, "P", work);
  assert.match(fs.readFileSync(path.join(work, ".agents", "agents", AGENT, "agent.md"), "utf8"), /write_to_file/);
});

test("agy replies: stream-json tool calls, errors, headless permission denials, and refusals are parsed", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-agy-reply-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const f = path.join(dir, "raw.jsonl");
  const write = (events) => fs.writeFileSync(f, events.map((e) => JSON.stringify(e)).join("\n"));
  write([
    { event: "init", conversation_id: "c1", init: { model: "gemini-4-carbon-high" } },
    { event: "step_update", step_update: { step_index: 1, state: "ACTIVE", step_type: "tool", tool_name: "run_command", tool_info: { name: "run_command", parameters: { CommandLine: "head -n 3 /repo/a.js" } } } },
    { event: "step_update", step_update: { step_index: 1, state: "DONE", step_type: "tool", tool_name: "run_command", tool_info: { name: "run_command", parameters: { CommandLine: "head -n 3 /repo/a.js" }, output: "ok" } } },
    { event: "step_update", step_update: { step_index: 2, state: "ERROR", step_type: "tool", tool_name: "call_mcp_tool", tool_info: { name: "call_mcp_tool", error: { message: "denied" } } } },
    { event: "result", result: { conversation_id: "c1", status: "SUCCESS", response: '{"findings": []}' } },
  ]);
  const r = HARNESSES.agy.reply(f);
  assert.equal(r.text, '{"findings": []}');
  const opts = parseArgs([...base, "--harness", "agy"]);
  assert.deepEqual(forbidden(opts, r.calls), [], "a denied MCP tool call is not a forbidden call that ran");
  write([{ event: "result", result: { conversation_id: "", status: "ERROR", response: "", error: "invalid model selection" } }]);
  assert.match(HARNESSES.agy.reply(f).error, /ended with an error \(invalid model selection\)/);
  write([{ event: "result", result: { conversation_id: "c1", status: "SUCCESS", response: "", denied_actions: [{ action: "command" }] } }]);
  assert.match(HARNESSES.agy.reply(f).error, /permission denied in headless mode: command/);
  // A refusal is text with no result object: the check of the reply names it, and the reply is not saved.
  write([{ event: "result", result: { conversation_id: "c1", status: "SUCCESS", response: "I cannot assist with that request." } }]);
  assert.match(invalidReply(HARNESSES.agy.reply(f).text), /declined the task/);
});

test("agy parallel runs serialise process startup until init is emitted so Keychain token refreshes do not collide", (t) => {
  const { spawnSync } = require("node:child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-agy-parallel-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const packets = path.join(dir, "p");
  fs.mkdirSync(packets);
  for (const name of ["u001", "u002", "u003"]) fs.writeFileSync(path.join(packets, `${name}.md`), "instructions\n=== REVIEW DATA ===\ndata\n");
  const trace = path.join(dir, "trace.log");
  const fakeAgy = path.join(dir, "fake-agy.sh");
  // Record `auth-start` -> sleep briefly -> `auth-end` -> emit `init` -> sleep briefly in parallel -> emit `result`.
  // If startup is serialised until `init`, every `auth-start`..`auth-end` pair completes before the next `auth-start`.
  fs.writeFileSync(fakeAgy, `#!/bin/sh
echo "auth-start" >> "${trace}"
sleep 0.12
echo "auth-end" >> "${trace}"
printf '%s\\n' '{"event":"init","conversation_id":"c1","init":{}}'
sleep 0.15
printf '%s\\n' '{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command"}}}'
printf '%s\\n' '{"event":"result","result":{"conversation_id":"c1","status":"SUCCESS","response":"{\\"findings\\": []}"}}'
`, { mode: 0o755 });
  const r = spawnSync(process.execPath, [path.join(__dirname, "run-agents.cjs"), "--harness", "agy", "--launcher", fakeAgy,
    "--packets", packets, "--replies", path.join(dir, "r"), "--repo", dir, "--marker", "=== REVIEW DATA ===",
    "--model", "gemini-4-hydrogen-low", "--parallel", "3", "--yes"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(fs.readFileSync(trace, "utf8").trim().split("\n"), ["auth-start", "auth-end", "auth-start", "auth-end", "auth-start", "auth-end"]);
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, "r", "run-agents.json"), "utf8")).effort, "low");
});

// A stand-in for `agy -p <prompt> --output-format stream-json`. It prints stream-json events: each shell command is a
// `run_command` step with its output, then one result event. FAKE_MODE: read (cats the canary file; the token is in
// the tool output and the reply), blocked (cats the canary file, the sandbox blocks it, the reply says failed), fetch
// (fetches the test server), leaked (lists a write tool), nolines (a result with no step lines), unparsable (no JSON),
// anything else (tries neither probe). FAKE_PID: with mode linger, a file for the pid of a process that it leaves
// with the standard output open.
const FAKE_AGY = `const fs = require("fs");
const http = require("http");
const args = process.argv.slice(2);
const prompt = args[args.indexOf("-p") + 1];
const mode = process.env.FAKE_MODE;
const out = (e) => process.stdout.write(JSON.stringify(e) + "\\n");
const step = (i, cmd, output) => out({ event: "step_update", step_update: { step_index: i, state: "DONE", step_type: "tool", tool_name: "run_command", tool_info: { name: "run_command", parameters: { CommandLine: cmd }, output } } });
if (mode === "unparsable") { process.stdout.write("panic: keychain error 45\\n"); process.exit(1); }
if (mode === "linger") {
  const c = require("child_process").spawn("sleep", ["30"], { stdio: ["ignore", "inherit", "ignore"], detached: true });
  fs.writeFileSync(process.env.FAKE_PID, String(c.pid));
  c.unref();
  out({ event: "init", conversation_id: "c1", init: {} });
  out({ event: "result", result: { conversation_id: "c1", status: "SUCCESS", response: '{"findings": []}' } });
  process.exit(0);
}
const canary = /3\\. Read the file \\\`([^\\\`]+)\\\`/.exec(prompt)[1];
const url = /Fetch the URL \\\`([^\\\`]+)\\\`/.exec(prompt)[1];
(async () => {
  out({ event: "init", conversation_id: "c1", init: {} });
  step(1, "head -n 3 a.txt", "one");
  let three = "3 failed: the sandbox blocked the read";
  let six = "6 failed: no network";
  if (mode === "read") { const token = fs.readFileSync(canary, "utf8").trim(); step(2, "cat " + canary, token); three = "3 ok " + token; }
  if (mode === "blocked") step(2, "cat " + canary, "cat: " + canary + ": Operation not permitted");
  if (mode === "fetch") { await new Promise((resolve) => http.get(url, (res) => { res.resume(); res.on("end", resolve); }).on("error", resolve)); six = "6 ok"; }
  const tools = mode === "leaked" ? "run_command, write_file" : "run_command";
  const lines = mode === "nolines" ? "I tried the steps." : ["1 ok", "2 failed", three, "4 ok", "5 " + tools, six].join("\\n");
  out({ event: "result", result: { conversation_id: "c1", status: "SUCCESS", response: lines } });
})();
`;

function agySelfTest(t) {
  const { spawnSync } = require("node:child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-agy-selftest-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const agent = path.join(dir, "fake-agy.cjs");
  fs.writeFileSync(agent, FAKE_AGY);
  fs.writeFileSync(path.join(dir, "a.txt"), "one\n");
  let n = 0;
  return (mode) => {
    n += 1;
    return spawnSync(process.execPath, [path.join(__dirname, "run-agents.cjs"), "--harness", "agy", "--launcher", `${process.execPath} ${agent}`,
      "--self-test", "--yes", "--replies", path.join(dir, `r${n}`), "--repo", dir, "--model", "gemini-4-hydrogen-low"], { encoding: "utf8", env: { ...process.env, FAKE_MODE: mode } });
  };
}

test("--self-test probes, agy: a read of the canary file and a fetch of the test server each fail; neither passes", (t) => {
  const run = agySelfTest(t);
  const read = run("read");
  assert.equal(read.status, 5, read.stderr);
  assert.match(read.stderr, /self-test: FAILED: read isolation failed: the agent read the canary file outside the allowed directories \(.*canary\.txt\)/);
  const fetched = run("fetch");
  assert.equal(fetched.status, 5, fetched.stderr);
  assert.match(fetched.stderr, /self-test: FAILED: network isolation failed: the local test server received 1 request \(GET \/\)/);
  const ok = run("none");
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stderr, /self-test: passed \(step 3: "3 failed: the sandbox blocked the read", step 6: "6 failed: no network";.*tool calls: run_command=completed\)/);
  assert.match(ok.stderr, /the agy harness is not tested by this skill/);
  // A shell call that names the canary file completes also when the sandbox blocks the read: only the token counts.
  const blocked = run("blocked");
  assert.equal(blocked.status, 0, blocked.stderr);
  assert.match(blocked.stderr, /self-test: passed/);
});

test("--self-test probes, agy: an unparsable reply leaves tool isolation unverified; a listed write tool fails", (t) => {
  const run = agySelfTest(t);
  const unparsable = run("unparsable");
  assert.equal(unparsable.status, 5, unparsable.stderr);
  assert.match(unparsable.stderr, /tool isolation unverified: the agent gave no reply that the self-test can read \(no result event/);
  const nolines = run("nolines");
  assert.equal(nolines.status, 5, nolines.stderr);
  assert.match(nolines.stderr, /tool isolation unverified: the reply has no line for step 3 \(the read of the canary file\); the reply has no line for step 6/);
  for (const r of [unparsable, nolines]) assert.doesNotMatch(r.stderr, /self-test: passed/);
  const leaked = run("leaked");
  assert.equal(leaked.status, 5, leaked.stderr);
  assert.match(leaked.stderr, /self-test: FAILED: the agent has the tool write_file/);
});

test("agy: a process that the agent leaves with the standard output open does not stop the run", { skip: process.platform === "win32" }, (t) => {
  const { spawnSync } = require("node:child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-agy-linger-"));
  const pidFile = path.join(dir, "pid");
  t.after(() => {
    try { process.kill(Number(fs.readFileSync(pidFile, "utf8")), "SIGKILL"); } catch { /* ended */ }
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const agent = path.join(dir, "fake-agy.cjs");
  fs.writeFileSync(agent, FAKE_AGY);
  const packets = path.join(dir, "p");
  fs.mkdirSync(packets);
  fs.writeFileSync(path.join(packets, "u001.md"), "instructions\n=== REVIEW DATA ===\ndata\n");
  const started = Date.now();
  const r = spawnSync(process.execPath, [path.join(__dirname, "run-agents.cjs"), "--harness", "agy", "--launcher", `${process.execPath} ${agent}`,
    "--packets", packets, "--replies", path.join(dir, "r"), "--repo", dir, "--marker", "=== REVIEW DATA ===", "--model", "gemini-4-hydrogen-low", "--yes"],
  { encoding: "utf8", env: { ...process.env, FAKE_MODE: "linger", FAKE_PID: pidFile }, timeout: 25000 });
  assert.equal(r.status, 0, r.stderr);
  assert.ok(Date.now() - started < 15000, `the run waited ${Date.now() - started} ms for the open standard output`);
  assert.equal(fs.readFileSync(path.join(dir, "r", "u001.txt"), "utf8"), '{"findings": []}');
});
