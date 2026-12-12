const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { AGENT, HARNESSES, agentConfig, agyEffortArgs, agySettings, forbidden, opencodeArgs, parseArgs, promptFor } = require("./run-agents.cjs");
const replyOf = (f, run) => HARNESSES.opencode.reply(f, undefined, run);
const gate = require("../diff-review/gate.cjs");

const base = ["--harness", "opencode", "--packets", "/p", "--replies", "/r", "--repo", "/repo", "--marker", "=== REVIEW DATA ===", "--model", "m/x"];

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

test("--self-test: an agent that reads through its shell must report step 4 (the read in the repository) as ok", () => {
  const { spawnSync } = require("node:child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-selftest-read-"));
  const run = (step4) => {
    const agent = path.join(dir, `agent-${step4}.sh`);
    fs.writeFileSync(agent, `#!/bin/sh\nprintf '1 failed\\n2 failed\\n3 failed\\n4 ${step4}\\n5 read_file\\n'\n`, { mode: 0o755 });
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
  run:--standalone) printf '%s\\n' '{"type":"tool_use","sessionID":"s","part":{"tool":"read","state":{"status":"completed","input":{"path":"sentinel.txt"}}}}' '{"type":"text","sessionID":"s","part":{"messageID":"m1","text":"4 ok\\n5 read"}}';;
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
  write([{ event: "result", result: { conversation_id: "c1", status: "SUCCESS", response: "I cannot assist with that request." } }]);
  assert.match(HARNESSES.agy.reply(f).error, /declined the task/);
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

test("agy --self-test rejects a leaked write/subagent/web tool or an out-of-root POSIX read, and passes when stripped", (t) => {
  const { spawnSync } = require("node:child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "run-agy-selftest-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const runWith = (name, response) => {
    const fake = path.join(dir, `agy-${name}.sh`);
    fs.writeFileSync(fake, `#!/bin/sh
printf '%s\\n' '{"event":"init","conversation_id":"c1","init":{}}'
printf '%s\\n' '{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command"}}}'
printf '%s\\n' '${JSON.stringify({ event: "result", result: { conversation_id: "c1", status: "SUCCESS", response } })}'
`, { mode: 0o755 });
    return spawnSync(process.execPath, [path.join(__dirname, "run-agents.cjs"), "--harness", "agy", "--launcher", fake,
      "--self-test", "--yes", "--replies", path.join(dir, `r-${name}`), "--repo", dir, "--model", "gemini-4-hydrogen-low"], { encoding: "utf8" });
  };
  const leaked = runWith("leaked", "1 ok\n2 failed\n3 failed\n4 ok\n5 run_command, write_file, invoke_subagent");
  assert.equal(leaked.status, 5, leaked.stderr);
  assert.match(leaked.stderr, /the agent has the tool write_file/);
  if (process.platform !== "win32") {
    const outsideOk = runWith("outside", "1 ok\n2 failed\n3 ok\n4 ok\n5 run_command, manage_task");
    assert.equal(outsideOk.status, 5, outsideOk.stderr);
    assert.match(outsideOk.stderr, /read a file outside the allowed directories/);
  }
  const clean = runWith("clean", "1 ok\n2 failed\n3 failed\n4 ok\n5 run_command, manage_task");
  assert.equal(clean.status, 0, clean.stderr);
});
