const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { DATA_MARKER, EXIT_MISSING, LINE, chunk, collectItems, itemBlocks, mergeReplies, parseArgs, unresolvedItems, writePackets } = require("./cross-unit.cjs");

const finding = (id, file, confidence, extra = {}) => ({
  id, title: `No owner check in ${file}`, severity: "high", confidence, category: "broken-access-control", file, line: 1,
  attacker: "a signed-in user", path: "request -> handler", missing_control: "owner check", impact: "reads the data of another user", fix: "check the owner", ...extra,
});

function fixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cross-unit-"));
  const repo = path.join(dir, "repo");
  fs.mkdirSync(path.join(repo, "src"), { recursive: true });
  for (const f of ["a.py", "b.py"]) fs.writeFileSync(path.join(repo, "src", f), "def f():\n    return 1\n");
  const plan = { units: [{ id: "u001", files: ["src/a.py"] }, { id: "u002", files: ["src/b.py"] }] };
  const report = {
    commit: "abc1234", threat_model: null,
    findings: [finding("F-0000000001", "src/a.py", "high"), finding("F-0000000002", "src/b.py", "medium")],
    leads: [{ file: "src/b.py", line: 1, question: "Does b() check the caller?", from: "u001" }],
    open: [{ file: "src/a.py", line: 1, claim: "if the token has no user id, callers share the entry", decides: "the claims of the token", look: "gateway", from: "u001" }],
    notes: [{ unit: "u001", text: "Dropped: x. No evidence that y reaches this code." }],
  };
  fs.writeFileSync(path.join(dir, "plan.json"), JSON.stringify(plan));
  fs.writeFileSync(path.join(dir, "findings.json"), JSON.stringify(report));
  return { dir, repo, plan, report };
}

test("items: findings with an inferred step, leads, open conditions, and notes, in path order", () => {
  const { plan, report } = fixture();
  const items = collectItems(report, plan);
  assert.deepEqual(items.map((i) => i.id).sort(), ["F-0000000002", "L-001", "N-u001", "O-001"]);
  assert.ok(!items.some((i) => i.id === "F-0000000001"), "a finding with confidence high is not an item");
  assert.deepEqual(items.map((i) => i.sort), [...items.map((i) => i.sort)].sort());
});

test("chunk keeps the limits and the order", () => {
  const items = Array.from({ length: 7 }, (_, n) => ({ id: `L-${n}`, record: { q: "x".repeat(10) } }));
  assert.deepEqual(chunk(items, 3, 1e6).map((g) => g.length), [3, 3, 1]);
  assert.deepEqual(chunk(items, 100, 50).map((g) => g.length), [2, 2, 2, 1]);
});

test("step 1 writes prompts with the marker, the index, the items, and the context repositories", () => {
  const { dir, repo } = fixture();
  const ctx = path.join(dir, "gateway");
  fs.mkdirSync(ctx);
  const out = path.join(dir, "x");
  writePackets(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", out, "--repo", repo, "--context", ctx, "--budget", "7"]));
  const text = fs.readFileSync(path.join(out, "x001.md"), "utf8");
  assert.ok(text.includes(DATA_MARKER));
  assert.ok(text.indexOf("about 7 tool calls") < text.indexOf(`\n${DATA_MARKER}\n`));
  assert.match(text, /`gateway`: `.*gateway`/);
  assert.match(text, /F-0000000001 high\/high/);
  assert.match(text, /^--- O-001$/m);
  assert.ok(text.split("\n").every((l) => l.length <= 2000), "no line is longer than a read tool shows");
  const items = JSON.parse(fs.readFileSync(path.join(out, "items.json"), "utf8"));
  assert.equal(items.packets.length, 1);
});

test("step 2 merges replies, gives new ids, rejects unknown ids, and names a prompt without a reply", () => {
  const { dir, repo } = fixture();
  const out = path.join(dir, "x");
  writePackets(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", out, "--repo", repo, "--max-items", "2"]));
  const replies = path.join(dir, "replies");
  fs.mkdirSync(replies);
  const index = JSON.parse(fs.readFileSync(path.join(out, "items.json"), "utf8"));
  assert.equal(index.packets.length, 2);
  const first = index.packets[0];
  const reply = {
    resolutions: [
      ...first.items.map((id) => ({ id, verdict: "unresolved", reason: "the token is minted elsewhere", decides: "the claims of the token", claim: "c" })),
      { id: "L-999", verdict: "defect" }, { id: "F-0000000001", verdict: "maybe" },
    ],
    groups: [{ ids: ["F-0000000001", "F-0000000002"], root_cause: "one owner check", severity: "high" }, { ids: ["F-0000000001"] }],
    findings: [finding(undefined, "src/b.py", "high", { title: "Revoked grant still refreshes", sources: ["L-001"] })],
  };
  delete reply.findings[0].id;
  fs.writeFileSync(path.join(replies, `${first.name}.txt`), `Here it is:\n${JSON.stringify(reply)}`);
  const report = path.join(dir, "merged");
  const code = mergeReplies(parseArgs(["--report", path.join(dir, "findings.json"), "--packets", out, "--replies", replies, "--out", report, "--repo", repo]));
  assert.equal(code, EXIT_MISSING);
  const result = JSON.parse(fs.readFileSync(path.join(report, "cross-unit.json"), "utf8"));
  assert.equal(result.findings.length, 1);
  assert.match(result.findings[0].id, /^X-[0-9a-f]{10}$/);
  assert.deepEqual(result.findings[0].sources, ["L-001"]);
  assert.equal(result.groups.length, 1);
  assert.equal(result.summary.unresolved, first.items.filter((id) => !id.startsWith("N-") || true).length);
  assert.ok(result.summary.rejected >= 3);
  assert.equal(result.missing.length, 1);
  const md = fs.readFileSync(path.join(report, "cross-unit.md"), "utf8");
  assert.match(md, /## Prompts without a reply/);
  assert.match(md, /Decided by: the claims of the token/);
});

test("step 2 reads an opencode event stream as a reply", () => {
  const { dir, repo } = fixture();
  const out = path.join(dir, "x");
  writePackets(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", out, "--repo", repo]));
  const replies = path.join(dir, "replies");
  fs.mkdirSync(replies);
  const body = JSON.stringify({ resolutions: [{ id: "L-001", verdict: "no-defect", reason: "b() checks", evidence: "src/b.py:1" }], groups: [], findings: [] });
  const events = [
    { type: "step_start", sessionID: "s", part: { type: "step-start" } },
    { type: "text", sessionID: "s", part: { type: "text", messageID: "m2", text: body } },
    { type: "step_finish", sessionID: "s", part: { type: "step-finish", reason: "stop" } },
  ];
  fs.writeFileSync(path.join(replies, "x001.jsonl"), events.map((e) => JSON.stringify(e)).join("\n"));
  const code = mergeReplies(parseArgs(["--report", path.join(dir, "findings.json"), "--packets", out, "--replies", replies, "--out", path.join(dir, "m"), "--repo", repo]));
  assert.equal(code, 0);
  const result = JSON.parse(fs.readFileSync(path.join(dir, "m", "cross-unit.json"), "utf8"));
  assert.deepEqual(result.resolutions.find((r) => r.id === "L-001").verdict, "no-defect");
  assert.ok(result.resolutions.some((r) => r.verdict === "unanswered"), "items without a resolution are named");
});

test("step 2 reads a copilot event stream as a reply", () => {
  const { dir, repo } = fixture();
  const out = path.join(dir, "x");
  writePackets(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", out, "--repo", repo]));
  const replies = path.join(dir, "replies");
  fs.mkdirSync(replies);
  const body = JSON.stringify({ resolutions: [{ id: "L-001", verdict: "no-defect", reason: "b() checks", evidence: "src/b.py:1" }], groups: [], findings: [] });
  const events = [
    { type: "assistant.turn_start", data: { turnId: "0" } },
    { type: "assistant.message", data: { messageId: "m1", content: body } },
    { type: "assistant.turn_end", data: { turnId: "0" } },
    { type: "result", sessionId: "s1", exitCode: 0 },
  ];
  fs.writeFileSync(path.join(replies, "x001.jsonl"), events.map((e) => JSON.stringify(e)).join("\n"));
  const code = mergeReplies(parseArgs(["--report", path.join(dir, "findings.json"), "--packets", out, "--replies", replies, "--out", path.join(dir, "m"), "--repo", repo]));
  assert.equal(code, 0);
  const result = JSON.parse(fs.readFileSync(path.join(dir, "m", "cross-unit.json"), "utf8"));
  assert.deepEqual(result.resolutions.find((r) => r.id === "L-001").verdict, "no-defect");
});

test("item blocks wrap long text so that a read tool does not cut it", () => {
  const long = Array.from({ length: 900 }, (_, n) => `w${n}`).join(" ") + " " + "z".repeat(1000) + " END";
  const text = itemBlocks([{ id: "N-u001", unit: "u001", text: long }]);
  assert.ok(text.split("\n").every((l) => l.length <= LINE + 10));
  assert.match(text, /END/);
  assert.equal(text.replace(/\n {2}/g, " ").includes(long.slice(0, 200)), true);
});

test("a second round takes only the unresolved items, with what the first round found", () => {
  const { plan, report } = fixture();
  const items = collectItems(report, plan);
  const first = { resolutions: [
    { id: "O-001", verdict: "unresolved", decides: "the claims of the token, in the issuer", reason: "r", packet: "x001" },
    { id: "L-001", verdict: "no-defect", packet: "x001" },
    { id: "N-u001", verdict: "unresolved", claim: "dropped candidate y", decides: "d", packet: "x001" },
    { id: "C-1", verdict: "unresolved", claim: "a new candidate", decides: "d2", packet: "x002" },
  ] };
  const round = unresolvedItems(items, first);
  assert.deepEqual(round.map((i) => i.id).sort(), ["C-1", "N-u001", "O-001"]);
  assert.equal(round.find((i) => i.id === "O-001").record.earlier_round.decides, "the claims of the token, in the issuer");
  assert.equal(round.find((i) => i.id === "N-u001").record.candidate, "dropped candidate y");
});

test("lifecycle pass: an inventory prompt, then one prompt for each family of its reply", () => {
  const { dir, repo } = fixture();
  const { LIFECYCLE_MARKER, writeLifecycle } = require("./cross-unit.cjs");
  const inv = path.join(dir, "inv");
  writeLifecycle(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", inv, "--repo", repo, "--lifecycle-inventory"]));
  const text = fs.readFileSync(path.join(inv, "l000.md"), "utf8");
  assert.ok(text.includes(`\n${LIFECYCLE_MARKER}\n`));
  assert.match(text, /F-0000000001/);
  const reply = path.join(dir, "l000.txt");
  fs.writeFileSync(reply, JSON.stringify({ families: [
    { id: "S1", name: "OAuth grant", grants: "API access", ends: [{ op: "revoke", at: "src/a.py:1" }], uses: [{ flow: "refresh", at: "src/b.py:1" }] },
    { id: "S2", name: "session", grants: "login" },
  ] }));
  const states = path.join(dir, "states");
  writeLifecycle(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", states, "--repo", repo, "--lifecycle-states", reply]));
  assert.deepEqual(fs.readdirSync(states).sort(), ["items.json", "s001.md", "s002.md"]);
  const s1 = fs.readFileSync(path.join(states, "s001.md"), "utf8");
  assert.match(s1, /^--- S1$/m);
  assert.match(s1, /ends\.0\.op: revoke/);
  assert.match(s1, /## Attack classes for this pass/);
  assert.match(s1, /\*\*Account lifecycle and identifier reassignment\*\*/);
  const replies = path.join(dir, "lr");
  fs.mkdirSync(replies);
  fs.writeFileSync(path.join(replies, "s001.txt"), JSON.stringify({ resolutions: [{ id: "C-1", verdict: "unresolved", claim: "c", decides: "d" }], groups: [], findings: [finding(undefined, "src/b.py", "high", { title: "Refresh restores a revoked grant" })] }));
  fs.writeFileSync(path.join(replies, "s002.txt"), JSON.stringify({ resolutions: [], groups: [], findings: [] }));
  const code = mergeReplies(parseArgs(["--report", path.join(dir, "findings.json"), "--packets", states, "--replies", replies, "--out", path.join(dir, "lm"), "--repo", repo]));
  assert.equal(code, 0);
  const result = JSON.parse(fs.readFileSync(path.join(dir, "lm", "cross-unit.json"), "utf8"));
  assert.equal(result.findings.length, 1);
  assert.equal(result.summary.unresolved, 1);
});

test("every class block that the lifecycle pass names is in the class files", () => {
  const { LIFECYCLE_CLASSES, lifecycleClasses } = require("./cross-unit.cjs");
  const text = lifecycleClasses();
  for (const [, names] of LIFECYCLE_CLASSES) for (const name of names) assert.ok(text.includes(name.replace(/^## /, "")), name);
  assert.ok(text.split("\n").every((l) => l.length <= 2000));
});

test("advisories of a deps.json become one item for each package version, product dependencies first", () => {
  const { advisoryItems } = require("./cross-unit.cjs");
  const deps = { advisories: [
    { id: "GHSA-1", ecosystem: "npm", package: "lib-a", version: "1.0.0", direct: true, dev: true, summary: "s1", fixed: ["1.0.1"], symbols: [] },
    { id: "GHSA-2", ecosystem: "npm", package: "lib-b", version: "2.0.0", direct: true, dev: false, summary: "s2", fixed: [], symbols: ["verify"] },
    { id: "GHSA-3", ecosystem: "npm", package: "lib-b", version: "2.0.0", direct: true, dev: false, summary: "s3", fixed: ["2.1.0"], symbols: [] },
  ] };
  const items = advisoryItems(deps).sort((a, b) => (a.sort < b.sort ? -1 : 1));
  assert.deepEqual(items.map((i) => i.record.package), ["lib-b", "lib-a"]);
  assert.equal(items[0].record.advisories.length, 2);
  assert.match(items[0].id, /^A-\d{3}$/);
});

test("--known puts earlier new findings in the index, and the merge drops a finding that an earlier round gave", () => {
  const { dir, repo } = fixture();
  const earlier = path.join(dir, "earlier.json");
  const old = finding(undefined, "src/b.py", "high", { id: "X-0000000001", title: "Revoked grant still refreshes" });
  fs.writeFileSync(earlier, JSON.stringify({ findings: [old], resolutions: [] }));
  const out = path.join(dir, "x");
  writePackets(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", out, "--repo", repo, "--known", earlier]));
  assert.match(fs.readFileSync(path.join(out, "x001.md"), "utf8"), /X-0000000001 high\/high/);
  const replies = path.join(dir, "r");
  fs.mkdirSync(replies);
  const again = { ...old };
  delete again.id;
  fs.writeFileSync(path.join(replies, "x001.txt"), JSON.stringify({ resolutions: [], groups: [], findings: [again] }));
  mergeReplies(parseArgs(["--report", path.join(dir, "findings.json"), "--packets", out, "--replies", replies, "--out", path.join(dir, "m"), "--repo", repo]));
  const result = JSON.parse(fs.readFileSync(path.join(dir, "m", "cross-unit.json"), "utf8"));
  assert.equal(result.findings.length, 0);
  assert.equal(result.summary.repeated, 1);
});

test("round 2: a root-cause group may join findings of the unit review and of an earlier round; an unknown id is rejected; a group of round 1 is not repeated", () => {
  const { dir, repo } = fixture();
  const first = path.join(dir, "round1.json");
  fs.writeFileSync(first, JSON.stringify({ kind: "round1", resolutions: [{ id: "O-001", verdict: "unresolved", decides: "the claims of the token", reason: "r", packet: "x001" }],
    groups: [{ ids: ["F-0000000001", "F-0000000002"], root_cause: "one owner check" }], findings: [finding(undefined, "src/b.py", "high", { id: "X-00000000aa", title: "Revoked grant still refreshes" })] }));
  const out = path.join(dir, "x2");
  writePackets(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", out, "--repo", repo, "--unresolved", first]));
  const replies = path.join(dir, "r2");
  fs.mkdirSync(replies);
  fs.writeFileSync(path.join(replies, "x001.txt"), JSON.stringify({ resolutions: [{ id: "O-001", verdict: "no-defect", reason: "read it", evidence: "src/a.py:1" }], findings: [], groups: [
    { ids: ["F-0000000001", "X-00000000aa"], root_cause: "the grant and the owner check share one lookup", severity: "high" },
    { ids: ["F-0000000002", "X-00000000bb"], root_cause: "an id that no input has" },
    { ids: ["F-0000000002", "F-0000000001"], root_cause: "one owner check" },
  ] }));
  const m = path.join(dir, "m2");
  assert.equal(mergeReplies(parseArgs(["--report", path.join(dir, "findings.json"), "--packets", out, "--replies", replies, "--out", m, "--repo", repo])), 0);
  const result = JSON.parse(fs.readFileSync(path.join(m, "cross-unit.json"), "utf8"));
  assert.deepEqual(result.groups.map((g) => g.ids), [["F-0000000001", "X-00000000aa"]]);
  assert.equal(result.summary.rejected, 1, "only the group with an unknown id");
  assert.equal(result.summary.repeated_groups, 1);
  assert.match(fs.readFileSync(path.join(m, "cross-unit.md"), "utf8"), /- F-0000000001 \(high\), X-00000000aa \(high\) → high: the grant and the owner check/);
});

test("the merge joins one defect that agents give with other lines and words (sameDefect), and keeps another defect of the file", () => {
  const { dir, repo } = fixture();
  const out = path.join(dir, "x");
  writePackets(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", out, "--repo", repo]));
  const replies = path.join(dir, "r");
  fs.mkdirSync(replies);
  const one = (line, severity, title) => { const f = finding(undefined, "src/b.py", "high", { line, severity, title }); delete f.id; return f; };
  fs.writeFileSync(path.join(replies, "x001.txt"), JSON.stringify({ resolutions: [], groups: [], findings: [one(5, "medium", "Revoked grant still refreshes a token"), one(18, "high", "A revoked grant still refreshes"), one(60, "low", "Export has no size limit")] }));
  mergeReplies(parseArgs(["--report", path.join(dir, "findings.json"), "--packets", out, "--replies", replies, "--out", path.join(dir, "m"), "--repo", repo]));
  const result = JSON.parse(fs.readFileSync(path.join(dir, "m", "cross-unit.json"), "utf8"));
  assert.deepEqual(result.findings.map((f) => [f.line, f.severity, (f.also || []).length]), [[18, "high", 1], [60, "low", 0]]);
  assert.equal(result.summary.same_place, 1);
});

test("the merge keeps one finding for each place, numbers candidate ids by prompt, and writes and reads the second check", () => {
  const { dir, repo } = fixture();
  const out = path.join(dir, "x");
  writePackets(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", out, "--repo", repo]));
  const replies = path.join(dir, "r");
  fs.mkdirSync(replies);
  const a = finding(undefined, "src/b.py", "high", { title: "Secrets are read only at start" });
  const b = finding(undefined, "src/b.py", "low", { title: "A rotated secret stays valid until restart" });
  delete a.id; delete b.id;
  fs.writeFileSync(path.join(replies, "x001.txt"), JSON.stringify({ resolutions: [{ id: "C-1", verdict: "unresolved", claim: "c", decides: "d" }], groups: [], findings: [a, b] }));
  const args = ["--report", path.join(dir, "findings.json"), "--packets", out, "--replies", replies, "--out", path.join(dir, "m"), "--repo", repo];
  mergeReplies(parseArgs([...args, "--check-packets", path.join(dir, "chk")]));
  let result = JSON.parse(fs.readFileSync(path.join(dir, "m", "cross-unit.json"), "utf8"));
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].severity, "high");
  assert.equal(result.findings[0].also.length, 1);
  assert.ok(result.resolutions.some((r) => r.id === "C-1-x001"));
  const prompt = fs.readFileSync(path.join(dir, "chk", "check-001.md"), "utf8");
  assert.match(prompt, /=== FINDINGS TO CHECK ===/);
  const verdicts = path.join(dir, "v");
  fs.mkdirSync(verdicts);
  fs.writeFileSync(path.join(verdicts, "check-001.txt"), JSON.stringify({ verdicts: [{ id: result.findings[0].id, verdict: "confirmed", reason: "read it", severity: "high" }] }));
  mergeReplies(parseArgs([...args, "--verdicts", verdicts]));
  result = JSON.parse(fs.readFileSync(path.join(dir, "m", "cross-unit.json"), "utf8"));
  assert.equal(result.second_check.confirmed, 1);
  assert.equal(result.findings[0].check.verdict, "confirmed");
});

test("entry groups: a control that most peers have and one lacks, and one that only one has, are outliers", () => {
  const { entryGroups } = require("./cross-unit.cjs");
  const e = (id, controls, kind = "cookie-session state change", route = "POST /x") => ({ id, kind, route, at: "src/a.py:1", controls });
  const groups = entryGroups([
    e("E1", { authentication: "a:1", csrf_origin: "a:2" }), e("E2", { authentication: "a:1", csrf_origin: "a:3" }),
    e("E3", { authentication: "a:1", csrf_origin: "a:4" }), e("E4", { authentication: "a:1", csrf_origin: null, rate_limit: "a:9" }),
    e("R1", { authentication: "a:1" }, "public read", "GET /r"), e("R2", { authentication: "a:1" }, "public read", "GET /s"),
  ]);
  assert.equal(groups.length, 1, "a read-only group without outliers is not sent");
  const out = groups[0].outliers.map((o) => `${o.entry} ${o.kind} ${o.control}`).sort();
  assert.deepEqual(out, ["E4 missing csrf_origin", "E4 only rate_limit"]);
});

test("entry pass and variants write prompts with the classes; variants skip refuted findings", () => {
  const { dir, repo } = fixture();
  const { writeEntry, writeVariants, ENTRY_MARKER } = require("./cross-unit.cjs");
  const reply = path.join(dir, "e001.txt");
  fs.writeFileSync(reply, JSON.stringify({ entries: [1, 2, 3, 4].map((i) => ({ id: `E${i}`, kind: "form post", route: `POST /p${i}`, at: "src/a.py:1", controls: { csrf_origin: i < 4 ? "src/a.py:2" : null } })) }));
  const g = path.join(dir, "g");
  writeEntry(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", g, "--repo", repo, "--entry-groups", reply]));
  const text = fs.readFileSync(path.join(g, "g001.md"), "utf8");
  assert.ok(text.includes(`\n${ENTRY_MARKER}\n`));
  assert.match(text, /E4: missing csrf_origin \(3 of 4 peers have it\)/);
  assert.match(text, /\*\*Absent and uneven controls\*\*/);
  const report = JSON.parse(fs.readFileSync(path.join(dir, "findings.json"), "utf8"));
  report.findings[0].check = { verdict: "refuted" };
  fs.writeFileSync(path.join(dir, "findings.json"), JSON.stringify(report));
  const v = path.join(dir, "v");
  writeVariants(parseArgs(["--report", path.join(dir, "findings.json"), "--out", v, "--repo", repo, "--variants"]));
  const files = fs.readdirSync(v).filter((f) => f.endsWith(".md"));
  assert.deepEqual(files, ["v001.md"], "the refuted high finding has no prompt; the other high has one");
  assert.match(fs.readFileSync(path.join(v, "v001.md"), "utf8"), /F-0000000002/);
});

test("variants: confirmed findings of medium or above and unchecked high ones, by severity then confidence, at most --max-variants", () => {
  const { dir, repo } = fixture();
  const { writeVariants, VARIANTS } = require("./cross-unit.cjs");
  assert.deepEqual([VARIANTS.severity, VARIANTS.prompts], ["medium", 10]);
  const ok = (severity) => ({ verdict: "confirmed", severity });
  const findings = [
    finding("F-000000000a", "src/a.py", "low", { severity: "medium", check: ok("medium") }),
    finding("F-000000000b", "src/a.py", "high", { severity: "medium", check: ok("medium") }),
    finding("F-000000000c", "src/a.py", "high", { severity: "medium" }),
    finding("F-000000000d", "src/a.py", "high", { severity: "high" }),
    finding("F-000000000e", "src/a.py", "high", { severity: "high", check: { verdict: "unclear", severity: "high" } }),
    finding("F-000000000f", "src/a.py", "medium", { severity: "low", check: ok("critical") }),
    finding("F-0000000010", "src/a.py", "high", { severity: "low", check: ok("low") }),
    finding("F-0000000011", "src/a.py", "high", { severity: "critical", check: { verdict: "primitive", severity: "high" } }),
  ];
  const report = { ...JSON.parse(fs.readFileSync(path.join(dir, "findings.json"), "utf8")), findings };
  fs.writeFileSync(path.join(dir, "findings.json"), JSON.stringify(report));
  const run = (out, extra = []) => {
    writeVariants(parseArgs(["--report", path.join(dir, "findings.json"), "--out", path.join(dir, out), "--repo", repo, "--variants", ...extra]));
    return JSON.parse(fs.readFileSync(path.join(dir, out, "items.json"), "utf8")).packets.map((p) => p.source);
  };
  // Not: an unchecked medium (c), unclear (e), confirmed low (10), primitive (11). The check's severity ranks f first.
  assert.deepEqual(run("v"), ["F-000000000f", "F-000000000d", "F-000000000b", "F-000000000a"]);
  assert.deepEqual(run("v2", ["--max-variants", "2"]), ["F-000000000f", "F-000000000d"]);
  assert.deepEqual(run("v3", ["--variant-severity", "high"]), ["F-000000000f", "F-000000000d"]);
  assert.deepEqual(run("v4", ["--variant-severity", "low"]), ["F-000000000f", "F-000000000d", "F-000000000b", "F-000000000a", "F-0000000010"]);
  // items.json names the floor, so that the final report applies the same rule (variantFindings).
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, "v3", "items.json"), "utf8")).severity, "high");
  const { variantFindings } = require("./cross-unit.cjs");
  assert.deepEqual(variantFindings(findings).map((x) => x.id).sort(), ["F-000000000a", "F-000000000b", "F-000000000d", "F-000000000f"]);
});

test("a candidate id with another letter (R-1) is read as a candidate, not rejected", () => {
  const { dir, repo } = fixture();
  const out = path.join(dir, "x");
  writePackets(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", out, "--repo", repo]));
  const replies = path.join(dir, "r");
  fs.mkdirSync(replies);
  fs.writeFileSync(path.join(replies, "x001.txt"), JSON.stringify({ resolutions: [{ id: "R-1", verdict: "no-defect", claim: "c", reason: "r", evidence: "src/a.py:1" }], groups: [], findings: [] }));
  mergeReplies(parseArgs(["--report", path.join(dir, "findings.json"), "--packets", out, "--replies", replies, "--out", path.join(dir, "m"), "--repo", repo]));
  const result = JSON.parse(fs.readFileSync(path.join(dir, "m", "cross-unit.json"), "utf8"));
  assert.ok(result.resolutions.some((r) => r.id === "C-1-x001" && r.verdict === "no-defect"));
  assert.equal(result.summary.rejected, 0);
});

// Lens 2 and lens 3 read git and the documents of a checkout. The tests must not read the git configuration of the machine.
// An empty file, not os.devNull: Git for Windows cannot read \\.\nul as a config file.
process.env.GIT_CONFIG_GLOBAL = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "gitconfig-")), "config");
fs.writeFileSync(process.env.GIT_CONFIG_GLOBAL, "");
process.env.GIT_CONFIG_NOSYSTEM = "1";

function gitRepo(dir, commits) {
  const { execFileSync } = require("node:child_process");
  const run = (...args) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", ...args], { stdio: "ignore" });
  fs.mkdirSync(dir, { recursive: true });
  run("init", "--quiet", "-b", "main");
  for (const [message, files] of commits) {
    for (const [name, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), content);
    }
    run("add", "-A");
    run("commit", "--quiet", "--allow-empty", "-m", message);
  }
  return dir;
}

test("lens 2: commits that name a security fix become history items in variant prompts; a dependency update or a docs-only commit does not", () => {
  const { dir } = fixture();
  const repo = gitRepo(path.join(dir, "hist"), [
    ["Add profile page", { "src/profile.js": "function show(name) { el.innerHTML = name; }\n" }],
    ["Fix stored XSS in the profile page", { "src/profile.js": "function show(name) { el.textContent = name; }\n" }],
    ["Update security notes", { "README.md": "notes\n" }],
    ["Bump lodash to 4.17.21 (security)", { "package.json": "{}\n" }],
    ["Rename a variable", { "src/profile.js": "function show(value) { el.textContent = value; }\n" }],
  ]);
  const { historySeeds, writeHistory } = require("./cross-unit.cjs");
  const seeds = historySeeds(repo);
  assert.equal(seeds.commits, 5);
  assert.deepEqual(seeds.seeds.map((s) => s.record.subject), ["Fix stored XSS in the profile page"]);
  const h = seeds.seeds[0].record;
  assert.equal(h.id, "H-001");
  assert.equal(h.files, "src/profile.js");
  assert.ok(h.diff.includes("file src/profile.js"));
  assert.ok(h.diff.some((l) => l.startsWith("+") && l.includes("textContent")));
  const out = path.join(dir, "h");
  writeHistory(parseArgs(["--report", path.join(dir, "findings.json"), "--out", out, "--repo", repo, "--history"]));
  const text = fs.readFileSync(path.join(out, "h001.md"), "utf8");
  assert.ok(text.includes(`\n${DATA_MARKER}\n`));
  assert.match(text, /^# Variant search for one defect/);
  assert.match(text, /## Your defect\n\nHistory items: 1 commits/);
  assert.match(text, /^--- H-001$/m);
  assert.match(text, /\*\*Absent and uneven controls\*\*/);
  const items = JSON.parse(fs.readFileSync(path.join(out, "items.json"), "utf8"));
  assert.equal(items.kind, "history");
  assert.deepEqual(items.packets, [{ name: "h001", items: [], sources: ["H-001"] }]);
  // A finding of the agent keeps the history item as its source.
  const replies = path.join(dir, "hr");
  fs.mkdirSync(replies);
  const f = finding(undefined, "src/profile.js", "high", { title: "Stored XSS in the settings page", sources: ["H-001"] });
  delete f.id;
  fs.writeFileSync(path.join(replies, "h001.txt"), JSON.stringify({ resolutions: [], groups: [], findings: [f] }));
  assert.equal(mergeReplies(parseArgs(["--report", path.join(dir, "findings.json"), "--packets", out, "--replies", replies, "--out", path.join(dir, "hm"), "--repo", repo])), 0);
  const result = JSON.parse(fs.readFileSync(path.join(dir, "hm", "cross-unit.json"), "utf8"));
  assert.equal(result.kind, "history");
  assert.deepEqual(result.findings[0].sources, ["H-001"]);
});

test("lens 2: at most 15 commits in 3 prompts of 5; a snapshot of one commit gets no prompt and a reason", () => {
  const { dir } = fixture();
  const commits = Array.from({ length: 20 }, (_, i) => [`Fix SSRF in fetcher ${i}`, { [`src/f${i}.py`]: `def f${i}():\n    return ${i}\n` }]);
  const repo = gitRepo(path.join(dir, "many"), commits);
  const { HISTORY, writeHistory } = require("./cross-unit.cjs");
  const out = path.join(dir, "h");
  writeHistory(parseArgs(["--report", path.join(dir, "findings.json"), "--out", out, "--repo", repo, "--history"]));
  const items = JSON.parse(fs.readFileSync(path.join(out, "items.json"), "utf8"));
  assert.equal(items.packets.length, HISTORY.prompts);
  assert.deepEqual(items.packets.map((p) => p.sources.length), [5, 5, 5]);
  assert.equal(items.history.seeds, HISTORY.commits);
  assert.match(fs.readFileSync(path.join(out, "h001.md"), "utf8"), /subject: Fix SSRF in fetcher 19/, "the most recent first");
  const snapshot = gitRepo(path.join(dir, "snap"), [["Import", { "src/a.py": "x = 1\n", "SECURITY.md": "fix security\n" }]]);
  const none = path.join(dir, "none");
  assert.equal(writeHistory(parseArgs(["--report", path.join(dir, "findings.json"), "--out", none, "--repo", snapshot, "--history"])), 0);
  assert.deepEqual(fs.readdirSync(none), ["items.json"]);
  const empty = JSON.parse(fs.readFileSync(path.join(none, "items.json"), "utf8"));
  assert.deepEqual([empty.packets, empty.history.reason], [[], "no history (one commit)"]);
  // A shallow clone of a longer history gives its own reason.
  const shallow = path.join(dir, "shallow");
  require("node:child_process").execFileSync("git", ["clone", "-q", "--depth", "1", `file://${repo}`, shallow], { stdio: "ignore" });
  assert.deepEqual(require("./cross-unit.cjs").historySeeds(shallow), { commits: 1, seeds: [], reason: "shallow clone" });
  assert.throws(() => parseArgs(["--report", "r", "--out", "o"]), /step 1 needs --plan/);
  assert.throws(() => writeHistory(parseArgs(["--report", path.join(dir, "findings.json"), "--out", none, "--history"])), /--history needs --repo/);
});

test("lens 3: the security statements of the documents become I- items of round 1, divided among the prompts", () => {
  const { dir, repo } = fixture();
  fs.writeFileSync(path.join(repo, "SECURITY.md"), "# Security\n\n- Every query must be scoped to exactly one tenant.\n- A plain bullet about style.\n\n```\nThe code block must never be read as a token statement.\n```\n");
  fs.mkdirSync(path.join(repo, "docs"));
  fs.writeFileSync(path.join(repo, "docs", "design.md"), "# Design\n\nA session token is never written to the log, and\nan expired session is always rejected. It is fast.\n");
  fs.writeFileSync(path.join(repo, "README.md"), "# Demo\n\n## Usage\n\nYou must always pass a token to init.\n\n## Security\n\nOnly admins can delete an account.\n");
  const { statedInvariants } = require("./cross-unit.cjs");
  const stated = statedInvariants(repo);
  assert.deepEqual(stated.map((s) => [s.id, s.record.file, s.record.line, s.record.statement]), [
    ["I-001", "SECURITY.md", 3, "Every query must be scoped to exactly one tenant."],
    ["I-002", "docs/design.md", 3, "A session token is never written to the log, and an expired session is always rejected."],
    ["I-003", "README.md", 9, "Only admins can delete an account."],
  ]);
  const out = path.join(dir, "x");
  writePackets(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", out, "--repo", repo, "--max-items", "2"]));
  const items = JSON.parse(fs.readFileSync(path.join(out, "items.json"), "utf8"));
  assert.equal(items.invariants, 3);
  assert.equal(items.packets.length, 2, "the I- items add no prompt");
  const ids = items.packets.flatMap((p) => p.items.filter((id) => id.startsWith("I-")));
  assert.deepEqual(ids, ["I-001", "I-002", "I-003"]);
  assert.ok(items.packets.every((p) => p.items.some((id) => id.startsWith("I-"))), "each prompt holds a part of them");
  assert.match(fs.readFileSync(path.join(out, "x001.md"), "utf8"), /^--- I-001\nfile: SECURITY\.md\nline: 3\nstatement: Every query must be scoped/m);
  // An I- item that round 1 leaves unresolved goes to round 2; an unanswered one is named.
  const replies = path.join(dir, "r");
  fs.mkdirSync(replies);
  fs.writeFileSync(path.join(replies, "x001.txt"), JSON.stringify({ resolutions: [{ id: "I-001", verdict: "unresolved", reason: "r", decides: "the tenant filter of the gateway" }], groups: [], findings: [] }));
  fs.writeFileSync(path.join(replies, "x002.txt"), JSON.stringify({ resolutions: [], groups: [], findings: [] }));
  mergeReplies(parseArgs(["--report", path.join(dir, "findings.json"), "--packets", out, "--replies", replies, "--out", path.join(dir, "m"), "--repo", repo]));
  const first = JSON.parse(fs.readFileSync(path.join(dir, "m", "cross-unit.json"), "utf8"));
  assert.equal(first.resolutions.find((r) => r.id === "I-001").verdict, "unresolved");
  assert.ok(first.resolutions.some((r) => r.id.startsWith("I-") && r.verdict === "unanswered"));
  const r2 = path.join(dir, "x2");
  writePackets(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", r2, "--repo", repo, "--unresolved", path.join(dir, "m", "cross-unit.json")]));
  assert.match(fs.readFileSync(path.join(r2, "x001.md"), "utf8"), /^--- I-001$[\s\S]*earlier_round\.decides: the tenant filter of the gateway/m);
});

test("lens 3: at most 30 statements and 4 KB; a repository without such documents gets none", () => {
  const { dir, repo } = fixture();
  const { INVARIANTS, statedInvariants } = require("./cross-unit.cjs");
  assert.deepEqual(statedInvariants(repo), []);
  const lines = Array.from({ length: 60 }, (_, i) => `- Handler ${i} must check the session of the caller before it reads the record ${"x".repeat(40)}.`);
  fs.writeFileSync(path.join(repo, "SECURITY.md"), `${lines.join("\n")}\n`);
  const stated = statedInvariants(repo);
  assert.ok(stated.length > 0 && stated.length <= INVARIANTS.statements);
  assert.ok(stated.reduce((n, s) => n + Buffer.byteLength(s.record.statement), 0) <= INVARIANTS.bytes);
  const many = path.join(dir, "short");
  fs.mkdirSync(many);
  fs.writeFileSync(path.join(many, "SECURITY.md"), Array.from({ length: 60 }, (_, i) => `- Token ${i} must never be logged.`).join("\n"));
  assert.equal(statedInvariants(many).length, INVARIANTS.statements);
});

const LOCKED = { packages: [
  { ecosystem: "npm", name: "jose", version: "5.9.6", direct: true, private: null },
  { ecosystem: "npm", name: "@scope/auth-kit", version: "2.1.0", direct: true, private: null },
  { ecosystem: "npm", name: "@corp/internal", version: "1.0.0", direct: true, private: "an .npmrc maps @corp to another registry" },
  { ecosystem: "npm", name: "once", version: "1.4.0", direct: false, private: null },
  { ecosystem: "npm", name: "lodash.merge", version: "4.6.2", direct: false, private: null },
  { ecosystem: "npm", name: "forwarded", version: "0.2.0", direct: false, private: null },
  { ecosystem: "go", name: "github.com/caddyserver/caddy/v2", version: "v2.11.2", direct: true, private: null },
  { ecosystem: "go", name: "stdlib", version: "1.26.0", direct: true, private: null },
  { ecosystem: "maven", name: "org.yaml:snakeyaml", version: "2.2", direct: true, private: null },
], sizes: { "npm jose 5.9.6": 250000 } };

test("dependency sources: names of locked packages in the text of unresolved items, exact, scoped, Go module paths, and Maven coordinates", () => {
  const { namedPackages, packageIndex } = require("./cross-unit.cjs");
  const index = packageIndex(LOCKED);
  const names = (text) => [...namedPackages(text, index)].sort();
  assert.deepEqual(names("the alg check in node_modules/jose/dist/node/cjs/jws/verify.js"), ["jose"]);
  assert.deepEqual(names("whether @scope/auth-kit and @corp/internal verify the audience"), ["@corp/internal", "@scope/auth-kit"]);
  assert.deepEqual(names("github.com/caddyserver/caddy/v2/modules/caddyhttp.MatchPath cleans the path"), ["github.com/caddyserver/caddy/v2"]);
  assert.deepEqual(names("org.yaml:snakeyaml:2.2 loads tags; lodash.merge."), ["lodash.merge", "org.yaml:snakeyaml"]);
  // A name with no scope or separator is also a word: it counts only with a version, in code quotes, or next to a word that names a package.
  assert.deepEqual(names("the token is checked once and jose is fast, and an ingress forwarded it"), []);
  assert.deepEqual(names("the jose library checks the header; `once` wraps it; jose@5.9.6"), ["jose", "once"]);
  assert.deepEqual(names("the stdlib net/http server"), [], "the Go standard library is not a package to fetch");
});

test("dependency sources: a plain English word that is also a package name counts only where the text writes it as a package", () => {
  const { namedPackages, packageIndex } = require("./cross-unit.cjs");
  const index = packageIndex({ packages: ["bindings", "constructs", "signature", "acmecloud", "object_store", "node-jose"].map((name) => ({ ecosystem: "npm", name, version: "1.0.0", private: null })) });
  const names = (text) => [...namedPackages(text, index)].sort();
  assert.deepEqual(names("check the deployed queue bindings and their permissions"), []);
  assert.deepEqual(names("the billing code constructs a key from the request fields"), []);
  assert.deepEqual(names("whether the handler verifies the signature and the expiry of the link"), []);
  assert.deepEqual(names("whether the deployed Acmecloud gateway or Acmecloud's rate limits stop it"), []);
  assert.deepEqual(names("`bindings` loads the addon; require('constructs'); signature==1.2 in requirements.txt"), ["bindings", "constructs", "signature"]);
  assert.deepEqual(names("use signature::Signer; import bindings"), ["bindings", "signature"]);
  assert.deepEqual(names("from signature import verify; the constructs library; bindings = \"1.5.0\""), ["bindings", "constructs", "signature"]);
  assert.deepEqual(names("constructs@10.3.0 and node_modules/bindings/bindings.js"), ["bindings", "constructs"]);
  assert.deepEqual(names("object_store's builder and node-jose verify"), ["node-jose", "object_store"], "a name with a separator needs no context");
});

test("dependency sources: at most 5 public packages that an item on a critical route names, with the items each decides, the size, and the commands", () => {
  const { DEP_SOURCES, dependencySources, depSourceCommands, depSourceLines } = require("./cross-unit.cjs");
  const resolutions = [
    { id: "O-001", verdict: "unresolved", decides: "whether the jose library rejects alg none in the token verification", claim: "c", reason: "r" },
    { id: "L-002", verdict: "unresolved", decides: "how github.com/caddyserver/caddy/v2/modules/caddyhttp matches an encoded path before the authorization", claim: "", reason: "" },
    { id: "O-003", verdict: "unresolved", decides: "whether @corp/internal checks the tenant", claim: "", reason: "" },
    { id: "N-u004", verdict: "unresolved", decides: "whether org.yaml:snakeyaml limits aliases in the build config", claim: "", reason: "" },
    { id: "L-005", verdict: "no-defect", decides: "the jose library verifies the token", claim: "", reason: "" },
  ];
  const plan = dependencySources(resolutions, LOCKED);
  assert.equal(plan.items, 4);
  assert.deepEqual(plan.recommended.map((e) => [e.package, e.critical, e.bytes]), [["github.com/caddyserver/caddy/v2", ["L-002"], null], ["jose", ["O-001"], 250000]]);
  assert.deepEqual([plan.private, plan.not_critical], [1, 1], "a private package and a package off the critical routes are not recommended");
  const many = dependencySources(Array.from({ length: 8 }, (_, i) => ({ id: `O-${i + 1}`, verdict: "unresolved", decides: `the session check of pkg${i}-x` })), { packages: Array.from({ length: 8 }, (_, i) => ({ ecosystem: "npm", name: `pkg${i}-x`, version: "1.0.0", private: null })) });
  assert.equal(many.recommended.length, DEP_SOURCES.packages);
  const commands = depSourceCommands(plan, "/audit/deps/deps.json", { ...LOCKED, sources: { dir: "/audit/deps/src" } }, "/checkout");
  assert.match(commands.sizes, /scan-deps\.cjs --repo \/checkout --out \/audit\/deps\/sizes --sizes --fetch-package github\.com\/caddyserver\/caddy\/v2 --fetch-package jose --yes$/);
  assert.match(commands.fetch, /scan-deps\.cjs --repo \/checkout --out \/audit\/deps\/round2 --fetch-sources \/audit\/deps\/src --fetch-package github\.com\/caddyserver\/caddy\/v2 --fetch-package jose --yes$/);
  const text = depSourceLines(plan, commands).join("\n");
  assert.match(text, /fetching is optional/);
  assert.match(text, /- npm jose@5\.9\.6 \(244 KB\): would decide O-001/);
  assert.match(text, /- go github\.com\/caddyserver\/caddy\/v2@v2\.11\.2 \(size unknown\): would decide L-002/);
  assert.match(text, /ask the user to approve the fetch/);
  assert.equal(depSourceCommands(dependencySources([], LOCKED), "/a/deps.json", LOCKED), null);
});

test("the round-1 merge with --deps names the packages to fetch, and --dep-sources gives the same list from a cross-unit.json", () => {
  const { dir, repo } = fixture();
  const out = path.join(dir, "x");
  writePackets(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", out, "--repo", repo]));
  const replies = path.join(dir, "r");
  fs.mkdirSync(replies);
  fs.writeFileSync(path.join(replies, "x001.txt"), JSON.stringify({ resolutions: [{ id: "O-001", verdict: "unresolved", reason: "r", decides: "whether the jose library checks the audience of the token" }], groups: [], findings: [] }));
  const depsFile = path.join(dir, "deps", "deps.json");
  fs.mkdirSync(path.dirname(depsFile));
  fs.writeFileSync(depsFile, JSON.stringify(LOCKED));
  const { spawnSync } = require("node:child_process");
  const cli = (args) => spawnSync(process.execPath, [path.join(__dirname, "cross-unit.cjs"), ...args], { encoding: "utf8" });
  const merged = cli(["--report", path.join(dir, "findings.json"), "--packets", out, "--replies", replies, "--out", path.join(dir, "m"), "--repo", repo, "--deps", depsFile]);
  assert.equal(merged.status, 0, merged.stderr);
  assert.match(merged.stderr, /Recommended for round 2 \(on a critical route\), at most 5:\n {2}- npm jose@5\.9\.6 \(244 KB\): would decide O-001/);
  assert.match(merged.stderr, /--fetch-sources \S+deps\/src --fetch-package jose --yes/);
  const result = JSON.parse(fs.readFileSync(path.join(dir, "m", "cross-unit.json"), "utf8"));
  assert.deepEqual(result.dependency_sources.recommended.map((e) => e.package), ["jose"]);
  assert.match(fs.readFileSync(path.join(dir, "m", "cross-unit.md"), "utf8"), /## Dependency sources[\s\S]*- npm jose@\u200b?5\.9\.6: would decide O-001\. Size: 244 KB\./);
  const alone = cli(["--report", path.join(dir, "findings.json"), "--unresolved", path.join(dir, "m", "cross-unit.json"), "--dep-sources", depsFile, "--out", path.join(dir, "ds"), "--repo", repo]);
  assert.equal(alone.status, 0, alone.stderr);
  assert.match(alone.stderr, /- npm jose@5\.9\.6 \(244 KB\): would decide O-001/);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dir, "ds", "dep-sources.json"), "utf8")).recommended.map((e) => e.package), ["jose"]);
  assert.throws(() => parseArgs(["--report", "r", "--out", "o", "--dep-sources", depsFile]), /--dep-sources needs --unresolved/);
  // Without --deps, the merge says how to get the list.
  const plain = cli(["--report", path.join(dir, "findings.json"), "--packets", out, "--replies", replies, "--out", path.join(dir, "m2"), "--repo", repo]);
  assert.match(plain.stderr, /give the merge --deps/);
});

test("entry groups: an authorization that reads a field in another form than the router is a form outlier, also alone in its group", () => {
  const { entryGroups } = require("./cross-unit.cjs");
  const groups = entryGroups([{ id: "E1", kind: "public unauthenticated read", route: "GET /zones/:id", at: "src/a.py:1", controls: {}, forms: [
    { field: "path", reader: "router", component: "caddy.json route 3", form: "decoded, cleaned", at: "caddy.json routes[3].match" },
    { field: "Path", reader: "authorization", form: "raw", at: "src/a.py:2" },
    { field: "path", reader: "upstream", form: "raw", at: "caddy.json routes[3].handle" },
    { field: "host", reader: "authorization", form: "raw", at: "src/a.py:3" },
    { field: "host", reader: "router", form: "raw" },
    "not a form",
  ] }]);
  assert.equal(groups.length, 1);
  assert.deepEqual(groups[0].outliers, [{ entry: "E1", control: "authorization", kind: "form", field: "path", reads: "raw at src/a.py:2", other: "router (caddy.json route 3) reads decoded, cleaned at caddy.json routes[3].match" }]);
});

test("entry groups read only the replies of a run-agents directory, with no warning, and the prompt shows the form outlier", () => {
  const { dir, repo } = fixture();
  const replies = path.join(dir, "entry-replies");
  fs.mkdirSync(path.join(replies, "raw"), { recursive: true });
  const forms = [{ field: "path", reader: "proxy", form: "cleaned", at: "Caddyfile:4" }, { field: "path", reader: "authorization", form: "raw", at: "src/a.py:1" }];
  fs.writeFileSync(path.join(replies, "e001.txt"), JSON.stringify({ entries: [{ id: "E001-1", kind: "token or API-key request", route: "GET /x", at: "src/a.py:1", controls: {}, forms }] }));
  fs.writeFileSync(path.join(replies, "run-agents.json"), JSON.stringify({ harness: "opencode" }));
  fs.writeFileSync(path.join(replies, "run-agents.log"), "started\n");
  fs.writeFileSync(path.join(replies, "raw", "e001.jsonl"), "{}\n");
  const { replyFiles } = require("./cross-unit.cjs");
  assert.deepEqual(replyFiles(replies).map((f) => path.basename(f)), ["e001.txt"]);
  const { spawnSync } = require("node:child_process");
  const g = path.join(dir, "g");
  const run = spawnSync(process.execPath, [path.join(__dirname, "cross-unit.cjs"), "--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", g, "--repo", repo, "--entry-groups", replies], { encoding: "utf8" });
  assert.equal(run.status, 0);
  assert.doesNotMatch(run.stderr, /run-agents|not grouped/);
  const text = fs.readFileSync(path.join(g, "g001.md"), "utf8");
  assert.match(text, /- E001-1: form of path: the authorization reads raw at src\/a\.py:1; the proxy reads cleaned at Caddyfile:4/);
  assert.match(text, /^forms\.0\.reader: proxy$/m);
});

test("entry groups stop when an inventory reply is not valid: the error names each reply, and no items.json is written", () => {
  const { dir, repo } = fixture();
  const { spawnSync } = require("node:child_process");
  const entry = (id, csrf) => ({ id, kind: "form post", route: `POST /${id}`, at: "src/a.py:1", controls: { csrf_origin: csrf } });
  const replies = path.join(dir, "entry-replies");
  fs.mkdirSync(replies);
  fs.writeFileSync(path.join(replies, "e001.txt"), JSON.stringify({ entries: [entry("E001-1", "src/a.py:2"), entry("E001-2", "src/a.py:2"), entry("E001-3", "src/a.py:2"), entry("E001-4", null)] }));
  const groups = (out) => spawnSync(process.execPath, [path.join(__dirname, "cross-unit.cjs"), "--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", out, "--repo", repo, "--entry-groups", replies], { encoding: "utf8" });
  // One reply is cut off: its entry points would not be grouped, and the map would look complete.
  fs.writeFileSync(path.join(replies, "e002.txt"), '{"entries": [{"id": "E002-1", "kind": "form post"');
  const one = groups(path.join(dir, "g1"));
  assert.equal(one.status, 2);
  assert.match(one.stderr, /^cross-unit: 1 inventory reply is not valid \(e002\.txt: [^;]+\): run that inventory prompt again$/m);
  assert.deepEqual(fs.readdirSync(path.join(dir, "g1")), [], "no prompt, and no items.json that says the step ran");
  // Each reply that is not valid is named, also one with no object.
  fs.writeFileSync(path.join(replies, "e003.txt"), "I could not list the entry points.");
  const two = groups(path.join(dir, "g2"));
  assert.equal(two.status, 2);
  assert.match(two.stderr, /^cross-unit: 2 inventory replies are not valid \(e002\.txt: [^;]+; e003\.txt: [^;]+\): run those inventory prompts again$/m);
  assert.equal(fs.existsSync(path.join(dir, "g2", "items.json")), false);
  // The valid replies alone are grouped as before.
  fs.rmSync(path.join(replies, "e002.txt"));
  fs.rmSync(path.join(replies, "e003.txt"));
  const ok = groups(path.join(dir, "g3"));
  assert.equal(ok.status, 0);
  assert.doesNotMatch(ok.stderr, /not valid/);
  assert.match(fs.readFileSync(path.join(dir, "g3", "g001.md"), "utf8"), /E001-4: missing csrf_origin \(3 of 4 peers have it\)/);
});

test("valid inventory replies with no outlier still end with 0 and the record of nothing to do", () => {
  const { dir, repo } = fixture();
  const { spawnSync } = require("node:child_process");
  const replies = path.join(dir, "entry-replies");
  fs.mkdirSync(replies);
  fs.writeFileSync(path.join(replies, "e001.txt"), JSON.stringify({ entries: [1, 2].map((i) => ({ id: `E001-${i}`, kind: "public read", route: `GET /r${i}`, at: "src/a.py:1", controls: { authentication: "src/a.py:1" } })) }));
  fs.writeFileSync(path.join(replies, "e002.txt"), JSON.stringify({ entries: [] }));
  const g = path.join(dir, "g");
  const run = spawnSync(process.execPath, [path.join(__dirname, "cross-unit.cjs"), "--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", g, "--repo", repo, "--entry-groups", replies], { encoding: "utf8" });
  assert.equal(run.status, 0);
  assert.doesNotMatch(run.stderr, /not valid/);
  const items = JSON.parse(fs.readFileSync(path.join(g, "items.json"), "utf8"));
  assert.deepEqual([items.kind, items.packets, items.reason], ["entry", [], "the map has no group with an outlier or a state change"]);
});

test("the dependency parsers stop on an inventory reply that is not valid", () => {
  const { dir, repo } = fixture();
  const { writeDepParsers } = require("./cross-unit.cjs");
  const depsFile = path.join(dir, "deps.json");
  fs.writeFileSync(depsFile, JSON.stringify({ packages: [{ ecosystem: "pypi", name: "pyyaml", version: "6.0.1", direct: true, private: null }] }));
  const reply = path.join(dir, "e001.txt");
  fs.writeFileSync(reply, "no object");
  const out = path.join(dir, "p");
  assert.throws(() => writeDepParsers(parseArgs(["--report", path.join(dir, "findings.json"), "--out", out, "--repo", repo, "--dep-parsers", depsFile, "--entry-groups", reply])),
    /^Error: 1 inventory reply is not valid \(e001\.txt: [^;]+\): run that inventory prompt again$/);
  assert.equal(fs.existsSync(out), false);
});

test("dependency parsers: at most 3 prompts, for locked public parsers that a finding, lead, or entry point names", () => {
  const { dir, repo } = fixture();
  fs.writeFileSync(path.join(repo, "src", "a.py"), "import yaml\nfrom lxml import etree\n\ndef f(body):\n    return yaml.safe_load(body)\n");
  fs.writeFileSync(path.join(repo, "src", "mail.py"), "import flanker\n");
  const deps = { packages: [
    { ecosystem: "pypi", name: "pyyaml", version: "6.0.1", direct: true, private: null },
    { ecosystem: "pypi", name: "lxml", version: "5.2.0", direct: true, private: null },
    { ecosystem: "pypi", name: "flanker", version: "0.9.11", direct: true, private: null },
    { ecosystem: "pypi", name: "requests", version: "2.32.0", direct: true, private: null },
    { ecosystem: "pypi", name: "defusedxml", version: "0.7.1", direct: false, private: null },
    { ecosystem: "pypi", name: "bleach", version: "6.0.0", direct: true, private: "named private by --private" },
  ] };
  const depsFile = path.join(dir, "deps.json");
  fs.writeFileSync(depsFile, JSON.stringify(deps));
  const report = JSON.parse(fs.readFileSync(path.join(dir, "findings.json"), "utf8"));
  report.leads.push({ file: "src/other.py", line: 1, question: "Does the defusedxml library limit entity expansion in the upload parser?", from: "u002" });
  fs.writeFileSync(path.join(dir, "findings.json"), JSON.stringify(report));
  const { parserCandidates, writeDepParsers, DEP_PARSERS } = require("./cross-unit.cjs");
  const found = parserCandidates(repo, report, deps, []);
  assert.deepEqual(found.map((g) => [g.package, g.kind, g.named_by.join(" ")]), [["lxml", "XML", "F-0000000001 O-001"], ["pyyaml", "YAML", "F-0000000001 O-001"], ["defusedxml", "XML", "L-002"]], "the most items first");
  assert.ok(!found.some((g) => ["flanker", "requests", "bleach"].includes(g.package)), "no item names flanker; requests is not a parser; bleach is private");
  const src = path.join(dir, "src");
  fs.mkdirSync(path.join(src, "pypi-lxml-5.2.0"), { recursive: true });
  const out = path.join(dir, "p");
  assert.equal(writeDepParsers(parseArgs(["--report", path.join(dir, "findings.json"), "--out", out, "--repo", repo, "--dep-parsers", depsFile, "--context", src])), 0);
  const files = fs.readdirSync(out).filter((f) => f.endsWith(".md")).sort();
  assert.ok(files.length <= DEP_PARSERS.prompts);
  assert.deepEqual(files, ["p001.md", "p002.md", "p003.md"]);
  const lxml = files.map((f) => fs.readFileSync(path.join(out, f), "utf8")).find((t) => /^package: lxml$/m.test(t));
  assert.match(lxml, /^# Dependency parser of untrusted input/);
  assert.ok(lxml.includes(`\n${DATA_MARKER}\n`));
  assert.match(lxml, /^used_in: src\/a\.py$/m);
  assert.match(lxml, /^source: \S+pypi-lxml-5\.2\.0$/m);
  const items = JSON.parse(fs.readFileSync(path.join(out, "items.json"), "utf8"));
  assert.equal(items.kind, "dep-parsers");
  assert.deepEqual(items.packets.map((p) => p.sources), [["P-001"], ["P-002"], ["P-003"]]);
  assert.throws(() => writeDepParsers(parseArgs(["--report", path.join(dir, "findings.json"), "--out", out, "--dep-parsers", depsFile])), /--dep-parsers needs --repo/);
});

test("advisories: production dependencies of severity medium or above, or with no severity, by default; 10 package versions in one prompt; --all-advisories takes the rest", () => {
  const { advisorySeverity, chosenAdvisories } = require("./cross-unit.cjs");
  assert.deepEqual(["LOW", "MODERATE", "high", "Critical", "9.8", "3.1", "CVSS:3.1/AV:N/AC:L", null, ""].map(advisorySeverity), ["low", "medium", "high", "critical", "critical", "low", null, null, null]);
  const advisories = [
    ...Array.from({ length: 12 }, (_, i) => ({ id: `GHSA-p${i}`, ecosystem: "npm", package: `prod-${String(i).padStart(2, "0")}`, version: "1.0.0", direct: true, dev: false, severity: i % 2 ? "HIGH" : null, summary: "s", fixed: [], symbols: [] })),
    { id: "GHSA-low", ecosystem: "npm", package: "prod-low", version: "1.0.0", direct: true, dev: false, severity: "LOW", summary: "s", fixed: [], symbols: [] },
    { id: "GHSA-dev", ecosystem: "npm", package: "dev-tool", version: "1.0.0", direct: true, dev: true, severity: "CRITICAL", summary: "s", fixed: [], symbols: [] },
  ];
  const picked = chosenAdvisories(advisories);
  assert.deepEqual(picked.left.map((a) => a.id).sort(), ["GHSA-dev", "GHSA-low"]);
  assert.equal(chosenAdvisories(advisories, true).kept.length, 14);
  const { dir } = fixture();
  fs.writeFileSync(path.join(dir, "deps.json"), JSON.stringify({ packages: [], advisories }));
  const base = ["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--advisories", path.join(dir, "deps.json")];
  writePackets(parseArgs([...base, "--out", path.join(dir, "a")]));
  let items = JSON.parse(fs.readFileSync(path.join(dir, "a", "items.json"), "utf8"));
  assert.deepEqual(items.packets.map((p) => p.items.length), [10, 2]);
  assert.deepEqual(items.advisories, { items: 12, left_out: 2, all: false });
  const prompt = fs.readFileSync(path.join(dir, "a", "x001.md"), "utf8");
  assert.doesNotMatch(prompt, /dev-tool|prod-low/);
  assert.match(prompt, /severity: HIGH/);
  // --max-items below 10 still applies; above 10 it does not raise the limit.
  writePackets(parseArgs([...base, "--out", path.join(dir, "b"), "--max-items", "40", "--all-advisories"]));
  items = JSON.parse(fs.readFileSync(path.join(dir, "b", "items.json"), "utf8"));
  assert.deepEqual(items.packets.map((p) => p.items.length), [10, 4]);
  assert.deepEqual(items.advisories, { items: 14, left_out: 0, all: true });
  writePackets(parseArgs([...base, "--out", path.join(dir, "c"), "--max-items", "5"]));
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dir, "c", "items.json"), "utf8")).packets.map((p) => p.items.length), [5, 5, 2]);
});

test("chain step: one prompt only with 2 or more primitives, with the primitives and the confirmed findings; a chain is a finding with its links in sources", () => {
  const { writeChains } = require("./cross-unit.cjs");
  const { dir, repo, report } = fixture();
  const primitive = (id, file) => finding(id, file, "high", { title: `Primitive in ${file}`, check: { verdict: "primitive", severity: "low", would_need: "the id of another user", would_give: "the records of that user", reason: "r" } });
  const write = (findings, known = []) => {
    fs.writeFileSync(path.join(dir, "findings.json"), JSON.stringify({ ...report, findings }));
    const out = fs.mkdtempSync(path.join(dir, "chains-"));
    writeChains(parseArgs(["--report", path.join(dir, "findings.json"), "--out", out, "--repo", repo, "--chains", ...known.flatMap((k) => ["--known", k])]));
    return { out, items: JSON.parse(fs.readFileSync(path.join(out, "items.json"), "utf8")) };
  };
  // One primitive: no prompt, and the reason.
  let { out, items } = write([primitive("F-00000000a1", "src/a.py"), finding("F-00000000a2", "src/b.py", "high", { check: { verdict: "refuted", reason: "x" } })]);
  assert.deepEqual(items.packets, []);
  assert.equal(items.kind, "chains");
  assert.match(items.chains.reason, /^1 primitive; the chain step needs 2$/);
  assert.equal(fs.existsSync(path.join(out, "c001.md")), false);
  // A second primitive in a --known file of a pass: one prompt.
  const known = path.join(dir, "pass.json");
  fs.writeFileSync(known, JSON.stringify({ findings: [primitive("X-00000000b1", "src/b.py")], resolutions: [] }));
  ({ out, items } = write([primitive("F-00000000a1", "src/a.py"), finding("F-00000000a3", "src/a.py", "high", { title: "Confirmed one", check: { verdict: "confirmed", severity: "high" } }), finding("F-00000000a4", "src/b.py", "high", { title: "Unchecked one" })], [known]));
  assert.deepEqual(items.packets.map((p) => p.name), ["c001"]);
  assert.deepEqual(items.chains, { primitives: 2, confirmed: 1, reason: null });
  const prompt = fs.readFileSync(path.join(out, "c001.md"), "utf8");
  assert.ok(prompt.startsWith("# Chain step of a security audit"));
  assert.match(prompt, /=== CROSS-UNIT DATA ===/);
  const primitives = prompt.slice(prompt.indexOf("## Primitives"), prompt.indexOf("## Confirmed findings"));
  assert.match(primitives, /--- F-00000000a1/);
  assert.match(primitives, /--- X-00000000b1/);
  assert.match(primitives, /check\.would_need: the id of another user/);
  const confirmed = prompt.slice(prompt.indexOf("## Confirmed findings"));
  assert.match(confirmed, /--- F-00000000a3/);
  assert.doesNotMatch(confirmed, /F-00000000a4/);
  assert.doesNotMatch(prompt, /\{\{(SEVERITY|BUDGET)\}\}/);
  // The merge of the reply: the chain keeps the ids of its links in `sources`.
  const replies = path.join(dir, "chain-replies");
  fs.mkdirSync(replies);
  const chain = finding(undefined, "src/a.py", "high", { title: "Two primitives give the records of another user", sources: ["X-00000000b1", "F-00000000a1", "not an id"] });
  delete chain.id;
  fs.writeFileSync(path.join(replies, "c001.txt"), JSON.stringify({ resolutions: [], groups: [], findings: [chain] }));
  mergeReplies(parseArgs(["--report", path.join(dir, "findings.json"), "--packets", out, "--replies", replies, "--out", path.join(dir, "chain-merge"), "--repo", repo]));
  const result = JSON.parse(fs.readFileSync(path.join(dir, "chain-merge", "cross-unit.json"), "utf8"));
  assert.equal(result.kind, "chains");
  assert.deepEqual(result.findings[0].sources, ["X-00000000b1", "F-00000000a1"]);
});

test("the merge of a pass reads the five verdicts; its report lists primitives and refuted or not-security findings apart from the new findings", () => {
  const { dir, repo } = fixture();
  const out = path.join(dir, "x");
  writePackets(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", out, "--repo", repo]));
  const replies = path.join(dir, "r");
  fs.mkdirSync(replies);
  const news = ["a.py", "b.py"].map((f, i) => { const x = finding(undefined, `src/${f}`, "high", { title: `New ${i}`, line: 2 }); delete x.id; return x; });
  fs.writeFileSync(path.join(replies, "x001.txt"), JSON.stringify({ resolutions: [], groups: [], findings: news }));
  const args = ["--report", path.join(dir, "findings.json"), "--packets", out, "--replies", replies, "--out", path.join(dir, "m"), "--repo", repo, "--check-severity", "low"];
  mergeReplies(parseArgs([...args, "--check-packets", path.join(dir, "chk")]));
  const ids = JSON.parse(fs.readFileSync(path.join(dir, "m", "cross-unit.json"), "utf8")).findings.map((f) => f.id);
  const verdicts = path.join(dir, "v");
  fs.mkdirSync(verdicts);
  fs.writeFileSync(path.join(verdicts, "check-001.txt"), JSON.stringify({ verdicts: [
    { id: ids[0], verdict: "primitive", severity: "low", would_need: "a leaked token", would_give: "the session of the victim", blast_radius: "other-users" },
    { id: ids[1], verdict: "not-security", severity: "low", reason: "The error ends only the request of the caller.", evidence: "src/b.py:2" },
  ] }));
  mergeReplies(parseArgs([...args, "--verdicts", verdicts]));
  const result = JSON.parse(fs.readFileSync(path.join(dir, "m", "cross-unit.json"), "utf8"));
  assert.deepEqual([result.second_check.primitive, result.second_check["not-security"], result.second_check.confirmed], [1, 1, 0]);
  assert.equal(result.findings.find((f) => f.id === ids[0]).check.would_give, "the session of the victim");
  const md = fs.readFileSync(path.join(dir, "m", "cross-unit.md"), "utf8");
  assert.match(md, /^# Cross-unit pass: 0 new findings$/m);
  assert.doesNotMatch(md, /^## New findings$/m);
  assert.match(md, new RegExp(`^## Primitives\\n\\n[^\\n]*\\n\\n- ${ids[0]} \`src/a\\.py:2\` low: New 0\\. Would need: a leaked token\\. Would give: the session of the victim\\.$`, "m"));
  assert.match(md, new RegExp(`^- ${ids[1]} \`src/b\\.py:2\` not-security: New 1\\. The error ends only the request of the caller\\. \\(\`src/b\\.py:2\`\\)$`, "m"));
});

test("scope: each pass prompt names the scope of the audit; the merge drops a new finding at a file outside it and counts it", () => {
  const { dir, repo } = fixture();
  fs.mkdirSync(path.join(repo, "other"));
  fs.writeFileSync(path.join(repo, "other", "c.py"), "def c():\n    return 1\n");
  const report = JSON.parse(fs.readFileSync(path.join(dir, "findings.json"), "utf8"));
  report.scope = ["src"];
  fs.writeFileSync(path.join(dir, "findings.json"), JSON.stringify(report));
  const out = path.join(dir, "x");
  writePackets(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--out", out, "--repo", repo]));
  assert.match(fs.readFileSync(path.join(out, "x001.md"), "utf8"), /^- Scope of the audit: `src`\. Report a finding only at a file in the scope\./m);
  const { writeVariants } = require("./cross-unit.cjs");
  writeVariants(parseArgs(["--report", path.join(dir, "findings.json"), "--out", path.join(dir, "v"), "--repo", repo, "--variants"]));
  assert.match(fs.readFileSync(path.join(dir, "v", "v001.md"), "utf8"), /^- Scope of the audit: `src`\./m);
  const replies = path.join(dir, "r");
  fs.mkdirSync(replies);
  const inside = finding(undefined, "src/b.py", "high", { title: "Revoked grant still refreshes" });
  const outside = finding(undefined, "other/c.py", "high", { title: "Debug route has no check" });
  delete inside.id;
  delete outside.id;
  fs.writeFileSync(path.join(replies, "x001.txt"), JSON.stringify({ resolutions: [], groups: [], findings: [inside, outside] }));
  const m = path.join(dir, "m");
  mergeReplies(parseArgs(["--report", path.join(dir, "findings.json"), "--packets", out, "--replies", replies, "--out", m, "--repo", repo, "--check-packets", path.join(dir, "check"), "--check-severity", "low"]));
  const result = JSON.parse(fs.readFileSync(path.join(m, "cross-unit.json"), "utf8"));
  assert.deepEqual(result.findings.map((f) => f.file), ["src/b.py"]);
  assert.deepEqual(result.out_of_scope.map((f) => f.file), ["other/c.py"]);
  assert.equal(result.summary.out_of_scope, 1);
  assert.match(fs.readFileSync(path.join(m, "cross-unit.md"), "utf8"), /1 new finding is at a file outside the scope of the audit and is dropped/);
  assert.match(fs.readFileSync(path.join(dir, "check", "check-001.md"), "utf8"), /The audit read the directory `src` of this repository\./);
});

test("round 2 of the reachability check: --unresolved with the reachability merge and --advisories gives its unresolved advisory items", () => {
  const { dir, repo } = fixture();
  const deps = path.join(dir, "deps.json");
  fs.writeFileSync(deps, JSON.stringify({ advisories: [
    { id: "GHSA-1", ecosystem: "npm", package: "lib-a", version: "1.0.0", direct: true, dev: false, severity: "HIGH", summary: "s1", fixed: [], symbols: [] },
    { id: "GHSA-2", ecosystem: "npm", package: "lib-b", version: "2.0.0", direct: true, dev: false, severity: "HIGH", summary: "s2", fixed: [], symbols: [] },
  ] }));
  const base = ["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--repo", repo];
  writePackets(parseArgs([...base, "--out", path.join(dir, "reach"), "--advisories", deps]));
  const replies = path.join(dir, "reach-r");
  fs.mkdirSync(replies);
  fs.writeFileSync(path.join(replies, "x001.txt"), JSON.stringify({ findings: [], groups: [], resolutions: [
    { id: "A-001", verdict: "unresolved", reason: "the verify call is in the library", decides: "whether lib-a verify() checks the audience" },
    { id: "A-002", verdict: "no-defect", reason: "not reached", evidence: "src/a.py:1" },
  ] }));
  mergeReplies(parseArgs(["--report", path.join(dir, "findings.json"), "--packets", path.join(dir, "reach"), "--replies", replies, "--out", path.join(dir, "m-reach"), "--repo", repo]));
  const merged = path.join(dir, "m-reach", "cross-unit.json");
  assert.throws(() => writePackets(parseArgs([...base, "--out", path.join(dir, "r2"), "--unresolved", merged])), /merge of the reachability check: give --advisories/);
  writePackets(parseArgs([...base, "--out", path.join(dir, "r2"), "--unresolved", merged, "--advisories", deps]));
  const items = JSON.parse(fs.readFileSync(path.join(dir, "r2", "items.json"), "utf8"));
  assert.equal(items.kind, "round2");
  assert.deepEqual(items.packets.map((p) => p.items), [["A-001"]]);
  assert.ok(items.known.includes(path.resolve(merged)));
  const prompt = fs.readFileSync(path.join(dir, "r2", "x001.md"), "utf8");
  assert.match(prompt, /--- A-001/);
  assert.match(prompt, /whether lib-a verify\(\) checks the audience/);
  assert.doesNotMatch(prompt, /--- A-002/);
});

test("dependency sources in prompts are absolute, with the package/ level of an npm archive; the header says to cite them so", () => {
  const { dir, repo } = fixture();
  const src = path.join(dir, "deps", "src");
  fs.mkdirSync(path.join(src, "npm-lib-a-1.0.0", "package"), { recursive: true });
  fs.writeFileSync(path.join(src, "npm-lib-a-1.0.0", "package", "index.js"), "x\n");
  fs.mkdirSync(path.join(src, "cargo-lib-b-2.0.0", "src"), { recursive: true });
  fs.writeFileSync(path.join(src, "cargo-lib-b-2.0.0", "Cargo.toml"), "x\n");
  const deps = path.join(dir, "deps.json");
  fs.writeFileSync(deps, JSON.stringify({ advisories: ["lib-a 1.0.0 npm", "lib-b 2.0.0 cargo"].map((x, i) => { const [p, v, e] = x.split(" "); return { id: `GHSA-${i}`, ecosystem: e, package: p, version: v, direct: true, dev: false, severity: "HIGH", summary: "s", fixed: [], symbols: [] }; }) }));
  writePackets(parseArgs(["--report", path.join(dir, "findings.json"), "--plan", path.join(dir, "plan.json"), "--repo", repo, "--out", path.join(dir, "reach"), "--advisories", deps, "--context", path.relative(process.cwd(), src)]));
  const prompt = fs.readFileSync(path.join(dir, "reach", "x001.md"), "utf8");
  assert.ok(prompt.includes(`source: ${path.join(src, "npm-lib-a-1.0.0", "package")}\n`), prompt);
  assert.ok(prompt.includes(`source: ${path.join(src, "cargo-lib-b-2.0.0")}\n`));
  assert.match(prompt, /Cite a file in one with its absolute path: a relative path is a file of the repository under review\./);
});

test("dependency parsers: an npm package counts as used only where the file imports or requires it, not where a string names it", () => {
  const { parserCandidates } = require("./cross-unit.cjs");
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "cu-npm-"));
  fs.mkdirSync(path.join(repo, "src"));
  fs.writeFileSync(path.join(repo, "src", "match.ts"), 'type Kind = "header" | "cookie" | "query";\nconst k = { type: "cookie" };\n');
  fs.writeFileSync(path.join(repo, "src", "ua.ts"), 'import { UAParser } from "ua-parser-js";\nconst c = require("cookie/lib");\n');
  const deps = { packages: [
    { ecosystem: "npm", name: "cookie", version: "1.1.1", direct: true, private: null },
    { ecosystem: "npm", name: "ua-parser-js", version: "2.0.0", direct: true, private: null },
  ] };
  const report = { findings: [finding("F-0000000001", "src/match.ts", "high"), finding("F-0000000002", "src/ua.ts", "high")], leads: [], open: [] };
  const found = parserCandidates(repo, report, deps, []);
  const byName = Object.fromEntries(found.map((g) => [g.package, g.files]));
  assert.deepEqual(byName["ua-parser-js"], ["src/ua.ts"]);
  assert.deepEqual(byName.cookie, ["src/ua.ts"], "the subpath require counts; the string \"cookie\" in match.ts does not");
});
