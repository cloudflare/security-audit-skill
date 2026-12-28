const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const { EXIT_UNITS_MISSING, merge, parseArgs, renderReport } = require("./merge-units.cjs");
const planner = require("./plan-units.cjs");

const scriptPath = path.join(__dirname, "merge-units.cjs");

function repoWith(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "merge-units-"));
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), content);
  }
  return dir;
}

function planOf(repo, extra = []) {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "merge-plan-"));
  const plan = planner.build(planner.parseArgs(["--repo", repo, "--out", out, "--max-files", "1", ...extra]));
  return { plan, file: path.join(out, "plan.json") };
}

function resultsOf(reviews) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "merge-results-"));
  for (const [unit, review] of Object.entries(reviews)) {
    fs.writeFileSync(path.join(dir, `${unit}.json`), typeof review === "string" ? review : JSON.stringify(review));
  }
  return dir;
}

const finding = (file, line, extra = {}) => ({
  title: `No owner check in ${file}`, severity: "high", confidence: "high", category: "Broken Access Control", file, line,
  attacker: "a signed-in user", path: "request -> handler", missing_control: "owner check", impact: "reads the data of another user", fix: "check the owner",
  ...extra,
});

const FILES = { "src/a.py": "def a():\n    return 1\n", "src/b.py": "def b():\n    return 2\n", "src/c.py": "def c():\n    return 3\n" };

function run(repo, reviews, extra = {}) {
  const { plan, file } = planOf(repo, extra.planArgs || []);
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "merge-out-"));
  const opts = { ...parseArgs(["--plan", file, "--results", resultsOf(reviews), "--out", out]), repo, ...(extra.opts || {}) };
  return { plan, planFile: file, out, ...merge(opts) };
}

test("a lead with a finding of the audit at its place is not listed", () => {
  const repo = repoWith(FILES);
  const { result } = run(repo, {
    u001: { findings: [finding("src/a.py", 2)], leads: [{ file: "src/b.py", line: 2, question: "Does b() check the caller?" }, { file: "src/c.py", line: 1, question: "Is c() public?" }] },
    u002: { findings: [finding("src/b.py", 1)], leads: [{ file: "src/a.py", question: "Is the module loaded at start?" }] },
    u003: { findings: [] },
  });
  assert.deepEqual(result.leads.map((l) => [l.file, l.line]), [["src/c.py", 1], ["src/a.py", null]]);
  assert.deepEqual([result.summary.leads, result.summary.leads_answered], [2, 1]);
});

test("the findings of all units are merged, sorted, and given an id", () => {
  const repo = repoWith(FILES);
  const { result, baseline, plan } = run(repo, {
    u001: { findings: [finding("src/a.py", 2, { severity: "medium" })], notes: "a note" },
    u002: { findings: [finding("src/b.py", 1, { severity: "critical" })], leads: [{ file: "src/c.py", line: 2, question: "Is c() reached without a session?" }] },
    u003: { findings: [] },
  });
  assert.equal(plan.units.length, 3);
  assert.deepEqual(result.findings.map((f) => f.file), ["src/b.py", "src/a.py"]);
  assert.match(result.findings[0].id, /^F-[0-9a-f]{10}$/);
  assert.notEqual(result.findings[0].id, result.findings[1].id);
  assert.equal(result.findings[0].unit, "u002");
  assert.equal(result.findings[0].location, "ok");
  assert.equal(result.findings[0].category, "broken-access-control");
  assert.equal(result.findings[0].change, undefined);
  assert.deepEqual(result.summary.units, { total: 3, reviewed: 3, carried: 0, failed: 0 });
  assert.deepEqual(result.leads, [{ file: "src/c.py", line: 2, question: "Is c() reached without a session?", from: "u002", unit: "u003" }]);
  assert.deepEqual(result.notes, [{ unit: "u001", text: "a note" }]);
  assert.deepEqual(Object.keys(baseline.files).sort(), ["src/a.py", "src/b.py", "src/c.py"]);
  assert.equal(baseline.files["src/a.py"].blob, plan.files["src/a.py"].blob);
  assert.deepEqual(Object.keys(baseline.findings[0]).sort(), ["attacker", "category", "confidence", "file", "first_seen", "fix", "id", "impact", "line", "missing_control", "path", "severity", "title"]);
});

test("a unit without a usable output is not reviewed, and its files are not in the baseline", () => {
  const repo = repoWith(FILES);
  const { result, baseline } = run(repo, { u001: { findings: [finding("src/a.py", 1)] }, u002: "I could not complete the review." });
  assert.deepEqual(result.units.failed.map((u) => u.id), ["u002", "u003"]);
  assert.equal(result.units.failed[1].reason, "no output");
  assert.deepEqual(Object.keys(baseline.files), ["src/a.py"]);
  assert.match(renderReport(result), /## Not reviewed[\s\S]*This is not a pass/);
});

test("one finding that does not match the contract does not remove the others", () => {
  const repo = repoWith(FILES);
  const { result } = run(repo, {
    u001: { findings: [finding("src/a.py", 1), { title: "no severity", file: "src/a.py", line: 1, impact: "x" }, "text"] },
    u002: { findings: [] }, u003: { findings: [] },
  });
  assert.equal(result.findings.length, 1);
  assert.equal(result.summary.rejected, 2);
});

test("a reply whose every finding fails the contract is not a review: the unit is not reviewed and the merge exits 3", () => {
  const repo = repoWith(FILES);
  // The schema of another agent: findings without file and line, and other fields.
  const other = { coverage_summary: "read 2 files", findings: [{ title: "Token kept", severity: "medium", description: "d" }, { title: "No limit", severity: "low", description: "d" }], reviewed_paths: ["src/a.py"] };
  const { plan, file } = planOf(repo);
  const results = resultsOf({ u001: other, u002: { findings: [] }, u003: { findings: [finding("src/c.py", 1), { title: "bad" }] } });
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "merge-out-"));
  const r = spawnSync(process.execPath, [scriptPath, "--plan", file, "--results", results, "--out", out, "--repo", repo], { encoding: "utf8" });
  assert.equal(plan.units.length, 3);
  assert.equal(r.status, EXIT_UNITS_MISSING, r.stderr);
  assert.match(r.stderr, /1 finding from 2 units, 1 unit NOT reviewed, 1 finding rejected by the output contract/);
  const result = JSON.parse(fs.readFileSync(path.join(out, "findings.json"), "utf8"));
  assert.deepEqual(result.units.failed.map((u) => [u.id, u.reason]), [["u001", "every finding of the output (2) fails the output contract (another output schema: use the generic agent type and the prompt of the packet)"]]);
});

test("a finding in a file of another unit is kept and marked, and two reports of one place are one finding", () => {
  const repo = repoWith(FILES);
  const { result } = run(repo, {
    u001: { findings: [finding("src/b.py", 2, { confidence: "medium" })] },
    u002: { findings: [finding("src/b.py", 1)] },
    u003: { findings: [finding("src/nothing.py", 1), finding("src/c.py", 400)] },
  });
  assert.equal(result.findings.filter((f) => f.file === "src/b.py").length, 1);
  assert.equal(result.findings.find((f) => f.file === "src/b.py").unit, "u002");
  assert.equal(result.findings.find((f) => f.file === "src/nothing.py").location, "no-such-file");
  assert.equal(result.findings.find((f) => f.file === "src/c.py").location, "line-out-of-range");
  const { baseline } = run(repo, { u001: { findings: [] }, u002: { findings: [] }, u003: { findings: [finding("src/nothing.py", 1)] } });
  assert.deepEqual(baseline.findings, []);
});

test("two defects that a reviewer reports for one place are two findings", () => {
  const repo = repoWith(FILES);
  const { result } = run(repo, {
    u001: { findings: [finding("src/a.py", 1, { title: "The cookie goes to the redirect target" }), finding("src/a.py", 2, { title: "The header check is case-sensitive" })] },
    u002: { findings: [] }, u003: { findings: [] },
  });
  assert.deepEqual(result.findings.map((f) => f.title), ["The cookie goes to the redirect target", "The header check is case-sensitive"]);
  assert.notEqual(result.findings[0].id, result.findings[1].id);
});

test("an incremental audit carries over the findings of the units that are current", () => {
  const repo = repoWith(FILES);
  const first = run(repo, { u001: { findings: [finding("src/a.py", 1)] }, u002: { findings: [finding("src/b.py", 1)] }, u003: { findings: [] } });
  const baselineFile = path.join(first.out, "baseline.json");
  first.baseline.commit = "1111111";
  fs.writeFileSync(baselineFile, JSON.stringify(first.baseline));
  fs.writeFileSync(path.join(repo, "src/b.py"), "def b():\n    return 20\n");
  const second = run(repo, { u002: { findings: [finding("src/b.py", 2, { title: "Another defect in b" })] } },
    { planArgs: ["--baseline", baselineFile, "--stale-only"], opts: { baseline: baselineFile } });
  assert.equal(second.plan.packets, 1);
  assert.deepEqual(second.result.summary.units, { total: 3, reviewed: 1, carried: 2, failed: 0 });
  const a = second.result.findings.find((f) => f.file === "src/a.py");
  assert.equal(a.carried, true);
  assert.equal(a.id, first.result.findings.find((f) => f.file === "src/a.py").id);
  assert.equal(a.first_seen, "1111111");
  // The report of the second audit holds the whole description of the carried finding.
  assert.deepEqual([a.attacker, a.path, a.fix], ["a signed-in user", "request -> handler", "check the owner"]);
  const report = renderReport(second.result);
  for (const text of ["- Attacker: a signed-in user", "- Fix: check the owner", "carried over"]) assert.ok(report.includes(text), text);
  // The old finding of the file that changed is gone: its unit was reviewed again.
  assert.deepEqual(second.result.findings.filter((f) => f.file === "src/b.py").map((f) => f.title), ["Another defect in b"]);
  assert.equal(second.baseline.files["src/b.py"].blob, second.plan.files["src/b.py"].blob);
  // The baseline of the second audit makes every unit current.
  const third = path.join(second.out, "baseline.json");
  fs.writeFileSync(third, JSON.stringify(second.baseline));
  assert.equal(planOf(repo, ["--baseline", third, "--stale-only"]).plan.packets, 0);
});

test("a finding that a reviewer saw again keeps its id, and the others of the last audit are listed", () => {
  const repo = repoWith(FILES);
  const first = run(repo, {
    u001: { findings: [finding("src/a.py", 1)] },
    u002: { findings: [finding("src/b.py", 1), finding("src/b.py", 2, { title: "Second defect in b", category: "ssrf" })] },
    u003: { findings: [] },
  });
  const ids = Object.fromEntries(first.result.findings.map((f) => [f.title, f.id]));
  const baselineFile = path.join(first.out, "baseline.json");
  first.baseline.commit = "1111111";
  fs.writeFileSync(baselineFile, JSON.stringify(first.baseline));
  fs.writeFileSync(path.join(repo, "src/b.py"), "def b():\n    x = 1\n    return 20\n");
  const again = finding("src/b.py", 3, { title: "The owner check of b is absent", previous: ids["No owner check in src/b.py"] });
  const second = run(repo, { u002: { findings: [
    again,
    // The same id two times: only one finding keeps it. An id of another unit and text that is not an id are ignored.
    finding("src/b.py", 2, { title: "A copy", category: "xss", previous: ids["No owner check in src/b.py"] }),
    finding("src/b.py", 1, { title: "From another unit", category: "csrf", previous: ids["No owner check in src/a.py"] }),
    finding("src/b.py", 1, { title: "Not an id", category: "sqli", previous: "u002" }),
  ] } }, { planArgs: ["--baseline", baselineFile, "--stale-only"], opts: { baseline: baselineFile } });
  const b = Object.fromEntries(second.result.findings.filter((f) => f.file === "src/b.py").map((f) => [f.title, f]));
  assert.equal(b["The owner check of b is absent"].id, ids["No owner check in src/b.py"]);
  assert.equal(b["The owner check of b is absent"].seen_again, true);
  assert.equal(b["The owner check of b is absent"].first_seen, "1111111");
  assert.equal(b["The owner check of b is absent"].previous, undefined);
  const others = ["A copy", "From another unit", "Not an id"].map((t) => b[t].id);
  assert.equal(new Set([...others, ...Object.values(ids)]).size, 6);
  assert.ok(others.every((id) => /^F-[0-9a-f]{10}$/.test(id)));
  assert.equal(b["A copy"].seen_again, undefined);
  assert.deepEqual(second.result.not_seen_again.map((k) => k.id), [ids["Second defect in b"]]);
  assert.equal(second.result.summary.seen_again, 1);
  assert.equal(second.result.summary.not_seen_again, 1);
  // The carried finding of the unit that is current is not in that list.
  assert.equal(second.result.findings.find((f) => f.file === "src/a.py").id, ids["No owner check in src/a.py"]);
  assert.equal(second.baseline.findings.find((f) => f.title === "The owner check of b is absent").id, ids["No owner check in src/b.py"]);
  assert.match(renderReport(second.result), /## Not reported again[\s\S]*Second defect in b/);
  assert.match(renderReport(second.result), /also in the last audit/);
});

test("a baseline entry gets the checks of a reviewer output before it is carried over", () => {
  const repo = repoWith(FILES);
  const first = run(repo, { u001: { findings: [finding("src/a.py", 1)] }, u002: { findings: [] }, u003: { findings: [] } });
  const baselineFile = path.join(first.out, "baseline.json");
  const [good] = first.baseline.findings;
  first.baseline.findings = [
    { ...good, title: `${good.title}\u202E\n\n# Heading`, first_seen: "<b>not a commit</b>", extra: "not a field of a finding" },
    { ...good, id: "F-0000000000", title: { not: "text" } }, { ...good, id: "F-0000000001", severity: "urgent" }, { ...good, id: "F-0000000002", line: "one" },
    null, "text", { file: "constructor" },
  ];
  first.baseline.commit = "not a commit";
  fs.writeFileSync(baselineFile, JSON.stringify(first.baseline));
  const second = run(repo, {}, { planArgs: ["--baseline", baselineFile, "--stale-only"], opts: { baseline: baselineFile } });
  assert.equal(second.plan.packets, 0);
  assert.deepEqual([second.result.findings.length, second.result.summary.rejected], [1, 3]);
  const [kept] = second.result.findings;
  assert.deepEqual([kept.id, kept.title, kept.first_seen, kept.extra], [good.id, `${good.title} # Heading`, null, undefined]);
  assert.ok(renderReport(second.result).includes("3 findings did not match the output contract"));
});

test("a plan with carried units needs the baseline", () => {
  const repo = repoWith(FILES);
  const first = run(repo, { u001: { findings: [] }, u002: { findings: [] }, u003: { findings: [] } });
  const baselineFile = path.join(first.out, "baseline.json");
  fs.writeFileSync(baselineFile, JSON.stringify(first.baseline));
  fs.writeFileSync(path.join(repo, "src/b.py"), "def b():\n    return 20\n");
  const { file } = planOf(repo, ["--baseline", baselineFile, "--stale-only"]);
  assert.throws(() => merge(parseArgs(["--plan", file, "--results", resultsOf({}), "--out", first.out])), /give the baseline/);
});

test("a low finding below --show-low has one line in the report and stays whole in the other files", () => {
  const repo = repoWith(FILES);
  const { result, baseline } = run(repo, {
    u001: { findings: [finding("src/a.py", 1, { severity: "low", confidence: "medium", title: "Inferred low defect", impact: "the impact of the inferred defect" })] },
    u002: { findings: [finding("src/b.py", 1, { severity: "low", confidence: "high", title: "Read low defect", impact: "the impact of the read defect" })] },
    u003: { findings: [finding("src/c.py", 1, { severity: "medium", confidence: "medium", title: "Inferred medium defect", impact: "the impact of the medium defect" })] },
  });
  const report = renderReport(result);
  assert.match(report, /### Low, confidence below high\n\nThe reviewer of this finding inferred/);
  assert.match(report, /\n- `F-[0-9a-f]{10}` `src\/a\.py:1` broken-access-control: Inferred low defect\n/);
  assert.ok(!report.includes("the impact of the inferred defect"));
  assert.ok(report.includes("the impact of the read defect"));
  assert.ok(report.includes("the impact of the medium defect"));
  assert.ok(report.indexOf("Read low defect") < report.indexOf("Inferred low defect"));
  assert.equal(result.findings.length, 3);
  assert.equal(baseline.findings.find((f) => f.title === "Inferred low defect").impact, "the impact of the inferred defect");
  const all = renderReport(result, "low");
  assert.ok(all.includes("the impact of the inferred defect"));
  assert.ok(!all.includes("confidence below"));
  assert.equal(parseArgs(["--plan", "p", "--results", "r", "--out", "o"]).showLow, "high");
  assert.equal(parseArgs(["--plan", "p", "--results", "r", "--out", "o", "--show-low", "medium"]).showLow, "medium");
  assert.throws(() => parseArgs(["--plan", "p", "--results", "r", "--out", "o", "--show-low", "none"]), /--show-low: one of/);
});

test("reviewer text cannot add markup to the report", () => {
  const repo = repoWith(FILES);
  const { result } = run(repo, {
    u001: { findings: [finding("src/a.py", 1, { title: "<img src=x> [link](http://example.com) @team", impact: "line one\n## Heading\u202e" })], notes: "<script>" },
    u002: { findings: [] }, u003: { findings: [] },
  });
  const report = renderReport(result);
  assert.ok(!report.includes("<img"));
  assert.ok(!report.includes("<script>"));
  assert.ok(!report.includes("\u202e"));
  assert.ok(!/\n## Heading/.test(report));
  assert.ok(!report.includes("[link](http://example.com)"));
});

test("the command writes the three files and the SARIF report, and its exit status shows a unit that is not reviewed", () => {
  const repo = repoWith(FILES);
  const { file } = planOf(repo);
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "merge-cli-"));
  const good = resultsOf({ u001: { findings: [finding("src/a.py", 1)] }, u002: { findings: [] }, u003: { findings: [] } });
  let got = spawnSync(process.execPath, [scriptPath, "--plan", file, "--results", good, "--out", out, "--repo", repo, "--sarif", path.join(out, "audit.sarif")], { encoding: "utf8" });
  assert.equal(got.status, 0, got.stderr);
  for (const name of ["findings.json", "baseline.json", "report.md", "audit.sarif"]) assert.ok(fs.existsSync(path.join(out, name)), name);
  const sarif = JSON.parse(fs.readFileSync(path.join(out, "audit.sarif"), "utf8"));
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].tool.driver.name, "security-audit-unit-review");
  got = spawnSync(process.execPath, [scriptPath, "--plan", file, "--results", resultsOf({ u001: { findings: [] } }), "--out", out], { encoding: "utf8" });
  assert.equal(got.status, EXIT_UNITS_MISSING);
  assert.match(got.stderr, /2 units NOT reviewed/);
  got = spawnSync(process.execPath, [scriptPath, "--plan", file, "--out", out], { encoding: "utf8" });
  assert.equal(got.status, 2);
  got = spawnSync(process.execPath, [scriptPath, "--plan", path.join(out, "report.md"), "--results", good, "--out", out], { encoding: "utf8" });
  assert.equal(got.status, 2);
  for (const flag of ["--help", "-h"]) {
    got = spawnSync(process.execPath, [scriptPath, flag], { encoding: "utf8" });
    assert.equal(got.status, 0);
    assert.match(got.stdout, /^Merges the reviews of the units of an audit/);
    for (const option of ["--plan", "--results", "--baseline", "--sarif", "Exit status"]) assert.ok(got.stdout.includes(option), option);
  }
});

test("a finding that a reviewer reports again without the id of the last audit is marked as seen again", () => {
  const repo = repoWith(FILES);
  const first = run(repo, {
    u001: { findings: [] },
    u002: { findings: [finding("src/b.py", 1), finding("src/b.py", 2, { title: "Second defect in b", category: "ssrf" })] },
    u003: { findings: [] },
  });
  const ids = Object.fromEntries(first.result.findings.map((f) => [f.title, f.id]));
  const baselineFile = path.join(first.out, "baseline.json");
  first.baseline.commit = "1111111";
  fs.writeFileSync(baselineFile, JSON.stringify(first.baseline));
  fs.writeFileSync(path.join(repo, "src/b.py"), "def b():\n    x = 1\n    return 20\n");
  // The same file, category, and title on another line, and no `previous` field.
  const second = run(repo, { u002: { findings: [finding("src/b.py", 3)] } },
    { planArgs: ["--baseline", baselineFile, "--stale-only"], opts: { baseline: baselineFile } });
  const found = second.result.findings.find((f) => f.file === "src/b.py");
  assert.equal(found.id, ids["No owner check in src/b.py"]);
  assert.equal(found.seen_again, true);
  assert.equal(found.first_seen, "1111111");
  assert.equal(second.result.summary.seen_again, 1);
  assert.deepEqual(second.result.not_seen_again.map((k) => k.id), [ids["Second defect in b"]]);
  assert.match(renderReport(second.result), /also in the last audit/);
});

test("the report names the paths of the threat model that match no file", () => {
  const model = "# Threat model\n\n## Surfaces\n### S1 API\n- paths: `src/**`, `lib/`\n\n### S2 Jobs\n- paths: `jobs/*.py`\n";
  const reviews = { u001: { findings: [] }, u002: { findings: [] }, u003: { findings: [] } };
  const { result } = run(repoWith({ ...FILES, "THREAT-MODEL.md": model }), reviews);
  assert.match(renderReport(result), /^- The threat model file has 2 paths of a surface that match no file of the checkout: S1 `lib\/`, S2 `jobs\/\*\.py`\. Correct the paths in the file\.$/m);
  const good = run(repoWith({ ...FILES, "THREAT-MODEL.md": model.replace(", `lib/`", "").replace("jobs/*.py", "src/c.py") }), reviews);
  assert.doesNotMatch(renderReport(good.result), /match(es)? no file/);
});

const checkFile = (dir, name, verdicts) => fs.writeFileSync(path.join(dir, name), typeof verdicts === "string" ? verdicts : JSON.stringify({ verdicts }));

test("the second check is two steps: the prompts, then the verdicts on the findings", () => {
  const model = "# Threat model\n\n## Not wanted\n\n- A denial of service by the operator.\n";
  const repo = repoWith({ ...FILES, "THREAT-MODEL.md": model });
  const reviews = {
    u001: { findings: [finding("src/a.py", 1), finding("src/a.py", 2, { title: "A medium defect", severity: "medium", category: "xss" })] },
    u002: { findings: [finding("src/b.py", 1, { severity: "critical" })] },
    u003: { findings: [finding("src/c.py", 1)] },
  };
  const first = run(repo, reviews, { opts: { checkPackets: "unused" } });
  // One prompt: the three findings of severity high or above, in the order of the report, with the ids of the report.
  assert.equal(first.checkPackets.length, 1);
  const [packet] = first.checkPackets;
  assert.equal(packet.name, "check-001.md");
  const ids = first.result.findings.filter((f) => f.severity !== "medium").map((f) => f.id);
  assert.equal(ids.length, 3);
  assert.ok(packet.text.startsWith("# Second check of security findings from an audit"));
  const data = packet.text.split("\n=== FINDINGS TO CHECK ===\n").pop();
  assert.deepEqual(JSON.parse(data.slice(data.indexOf("["), data.indexOf("\n]") + 2)).map((row) => row.id), ids);
  assert.doesNotMatch(data, /A medium defect/);
  assert.match(data, /The audit read this repository\./);
  assert.match(data, /The threat model of the repository is the file `THREAT-MODEL\.md`:\n\n````?markdown\n# Threat model/);
  assert.deepEqual(first.result.summary.second_check, { severity: "high", to_check: 3, packets: 1 });
  assert.match(renderReport(first.result), /^- The second check is not done: 3 findings of severity high or above wait for it\.$/m);
  assert.equal(first.result.findings.some((f) => f.check), false);

  // Step 2: the same merge with the checker output. A verdict for an id that is not in the prompt matches nothing.
  const verdicts = fs.mkdtempSync(path.join(os.tmpdir(), "merge-verdicts-"));
  checkFile(verdicts, "check-001.json", [
    { id: ids[0], verdict: "confirmed", severity: "critical", reason: "No check on the path.", evidence: "src/b.py:1" },
    { id: ids[1].toUpperCase(), verdict: "refuted", severity: "high", reason: "The caller checks the owner <b>.", evidence: "src/app.py:9" },
    { id: "F-0000000000", verdict: "refuted" },
  ]);
  const second = run(repo, reviews, { opts: { verdicts } });
  assert.deepEqual(second.result.findings.map((f) => f.id), first.result.findings.map((f) => f.id));
  const by = Object.fromEntries(second.result.findings.map((f) => [f.id, f]));
  assert.equal(by[ids[0]].check.verdict, "confirmed");
  assert.deepEqual(by[ids[1]].check, { verdict: "refuted", severity: "high", reason: "The caller checks the owner <b>.", evidence: "src/app.py:9" });
  assert.equal(by[ids[2]].check, undefined);
  assert.deepEqual(second.result.summary.second_check, { severity: "high", checked: 3, confirmed: 1, primitive: 0, refuted: 1, "not-security": 0, unclear: 0, missing: 1, outputs_missing: [] });
  // A refuted finding leaves the main list. The report gives it one line with the reason. Checker text cannot add markup.
  const report = renderReport(second.result);
  assert.match(report, /^- Second check of 3 findings of severity high or above: 1 confirmed, 0 primitive, 1 refuted, 0 not security, 0 unclear, 1 without a verdict\./m);
  assert.doesNotMatch(report, /· second check: refuted$/m);
  assert.match(report, new RegExp(`^## Refuted and not security\n\n[^\n]*\n\n- \`${ids[1]}\` \`src/[a-c]\\.py:1\` refuted: No owner check in src/[a-c]\\.py\\. The caller checks the owner &lt;b&gt;\\. \\(\`src/app\\.py:9\`\\)$`, "m"));
  assert.equal(second.result.summary.findings, 3);
  assert.equal(second.result.summary.dismissed, 1);
  assert.equal(second.result.findings.length, 4, "findings.json keeps every finding");
  // The baseline keeps the verdict.
  assert.equal(second.baseline.findings.find((f) => f.id === ids[1]).check.verdict, "refuted");
});

test("the second check reads the five verdicts and the facts; a primitive and a not-security finding leave the main list", () => {
  const repo = repoWith(FILES);
  const reviews = { u001: { findings: [finding("src/a.py", 1)] }, u002: { findings: [finding("src/b.py", 1)] }, u003: { findings: [finding("src/c.py", 1, { severity: "medium" })] } };
  const first = run(repo, reviews, { opts: { checkPackets: "unused", checkSeverity: "low" } });
  const [a, b, c] = ["src/a.py", "src/b.py", "src/c.py"].map((file) => first.result.findings.find((f) => f.file === file).id);
  const verdicts = fs.mkdtempSync(path.join(os.tmpdir(), "merge-verdicts-"));
  checkFile(verdicts, "check-001.json", [
    { id: a, input_controller: "a signed-in user of one tenant", before: "reads their own records", gain: "reads the records of other tenants", blast_radius: "Other tenants",
      preconditions: "none", verdict: "Confirmed", severity: "medium", reason: "No owner check.", evidence: "src/a.py:1" },
    { id: b, input_controller: "a signed-in user", before: "nothing", gain: "a forged id reaches the lookup", blast_radius: "other_users", preconditions: "a leaked id",
      verdict: "primitive", severity: "low", would_need: "a way to learn the id of another user", would_give: "the records of that user", reason: "The id is random." },
    { id: c, verdict: "not-security", severity: "low", blast_radius: "everyone", reason: "A panic ends only the request of the caller.", evidence: "src/app.py:3" },
  ]);
  const { result, baseline } = run(repo, reviews, { opts: { verdicts, checkSeverity: "low" } });
  const by = Object.fromEntries(result.findings.map((f) => [f.id, f]));
  assert.deepEqual(by[a].check, { verdict: "confirmed", severity: "medium", reason: "No owner check.", evidence: "src/a.py:1", input_controller: "a signed-in user of one tenant",
    before: "reads their own records", gain: "reads the records of other tenants", preconditions: "none", blast_radius: "other-tenants" });
  assert.equal(by[b].check.would_need, "a way to learn the id of another user");
  assert.equal(by[b].check.blast_radius, "other-users");
  assert.equal(by[c].check.blast_radius, undefined, "an unknown blast radius is left out");
  assert.deepEqual([result.summary.second_check.confirmed, result.summary.second_check.primitive, result.summary.second_check["not-security"]], [1, 1, 1]);
  assert.deepEqual([result.summary.findings, result.summary.primitives, result.summary.dismissed], [1, 1, 1]);
  const report = renderReport(result);
  assert.match(report, /^# Security audit: 1 finding$/m);
  assert.match(report, /^- Second check: confirmed, severity medium\. No owner check\. \(`src\/a\.py:1`\) Gain: reads the records of other tenants\. Blast radius: other-tenants\.$/m);
  assert.match(report, new RegExp(`^## Primitives\n\n[^\n]*\n\n- \`${b}\` \`src/b\\.py:1\` low: [^\n]*Would need: a way to learn the id of another user\\. Would give: the records of that user\\.$`, "m"));
  assert.match(report, new RegExp(`^- \`${c}\` \`src/c\\.py:1\` not-security: [^\n]*A panic ends only the request of the caller\\.`, "m"));
  // The baseline keeps the verdict and the facts, and the next audit reads them back.
  assert.equal(baseline.findings.find((f) => f.id === b).check.verdict, "primitive");
  assert.equal(baseline.findings.find((f) => f.id === b).check.would_give, "the records of that user");
});

test("a checker output that is missing or malformed changes no finding", () => {
  const repo = repoWith(FILES);
  const reviews = { u001: { findings: [finding("src/a.py", 1)] }, u002: { findings: [] }, u003: { findings: [] } };
  for (const write of [() => {}, (dir) => checkFile(dir, "check-001.txt", "I could not finish."), (dir) => checkFile(dir, "check-001.json", [{ id: "F1", verdict: "refuted" }])]) {
    const verdicts = fs.mkdtempSync(path.join(os.tmpdir(), "merge-verdicts-"));
    write(verdicts);
    const { result } = run(repo, reviews, { opts: { verdicts } });
    assert.equal(result.findings[0].check, undefined);
    assert.deepEqual([result.summary.second_check.checked, result.summary.second_check.missing], [1, 1]);
    assert.match(renderReport(result), /1 without a verdict/);
  }
  const none = fs.mkdtempSync(path.join(os.tmpdir(), "merge-verdicts-"));
  const { result } = run(repo, reviews, { opts: { verdicts: none } });
  assert.deepEqual(result.summary.second_check.outputs_missing, [{ name: "check-001", reason: "no output" }]);
  assert.match(renderReport(result), /^- The second check has no usable output for `check-001`\./m);
});

test("the second check makes groups of ten findings and takes the severity from --check-severity", () => {
  const files = Object.fromEntries(Array.from({ length: 12 }, (_, i) => [`src/f${String(i).padStart(2, "0")}.py`, "def f():\n    return 1\n"]));
  const repo = repoWith(files);
  const reviews = Object.fromEntries(Object.keys(files).map((name, i) => [`u${String(i + 1).padStart(3, "0")}`,
    { findings: [finding(name, 1), finding(name, 2, { title: `Low defect in ${name}`, severity: "low", category: "info" })] }]));
  const high = run(repo, reviews, { opts: { checkPackets: "unused" } });
  assert.deepEqual(high.checkPackets.map((p) => p.name), ["check-001.md", "check-002.md"]);
  assert.deepEqual(high.result.summary.second_check, { severity: "high", to_check: 12, packets: 2 });
  const all = run(repo, reviews, { opts: { checkPackets: "unused", checkSeverity: "low" } });
  assert.equal(all.result.summary.second_check.to_check, 24);
  assert.equal(all.checkPackets.length, 3);
  assert.throws(() => parseArgs(["--plan", "p", "--results", "r", "--out", "o", "--check-severity", "none"]), /--check-severity/);
  assert.throws(() => parseArgs(["--plan", "p", "--results", "r", "--out", "o", "--check-packets", "a", "--verdicts", "b"]), /two steps/);
});

test("a finding that is carried over keeps the verdict of the last audit and is not checked again", () => {
  const repo = repoWith(FILES);
  const reviews = { u001: { findings: [finding("src/a.py", 1)] }, u002: { findings: [finding("src/b.py", 1)] }, u003: { findings: [] } };
  const start = run(repo, reviews, { opts: { checkPackets: "unused" } });
  const ids = start.result.findings.map((f) => f.id);
  const verdicts = fs.mkdtempSync(path.join(os.tmpdir(), "merge-verdicts-"));
  checkFile(verdicts, "check-001.json", ids.map((id) => ({ id, verdict: "refuted", reason: "<img src=x> The route is not registered." })));
  const first = run(repo, reviews, { opts: { verdicts } });
  const baselineFile = path.join(first.out, "baseline.json");
  // The baseline is input data: a verdict that is not one of the three is dropped.
  first.baseline.findings.find((f) => f.file === "src/a.py").check.extra = "x";
  fs.writeFileSync(baselineFile, JSON.stringify(first.baseline));
  fs.writeFileSync(path.join(repo, "src/b.py"), "def b():\n    x = 1\n    return 20\n");
  const second = run(repo, { u002: { findings: [finding("src/b.py", 3)] } },
    { planArgs: ["--baseline", baselineFile, "--stale-only"], opts: { baseline: baselineFile, checkPackets: "unused" } });
  const a = second.result.findings.find((f) => f.file === "src/a.py");
  assert.deepEqual(a.check, { verdict: "refuted", severity: null, reason: "<img src=x> The route is not registered.", evidence: "" });
  assert.equal(a.carried, true);
  // The finding of the unit that was reviewed again is checked again. The carried finding is not in the prompt.
  assert.deepEqual(second.result.summary.second_check, { severity: "high", to_check: 1, packets: 1 });
  assert.doesNotMatch(second.checkPackets[0].text.split("\n=== FINDINGS TO CHECK ===\n").pop(), /src\/a\.py/);
  assert.match(renderReport(second.result), /&lt;img src=x&gt; The route is not registered/);
  // The report says that a verdict is from the last audit, with and without a check in this audit.
  assert.equal(second.result.summary.verdicts_kept, 1);
  assert.match(renderReport(second.result), /^- 1 finding keeps the verdict of the second check of the last audit\.$/m);
  const plain = run(repo, { u002: { findings: [finding("src/b.py", 3)] } }, { planArgs: ["--baseline", baselineFile, "--stale-only"], opts: { baseline: baselineFile } });
  assert.equal(plain.result.summary.second_check, undefined);
  assert.match(renderReport(plain.result), /^- 1 finding keeps the verdict of the second check of the last audit\. This audit has no second check of its own\.$/m);
  first.baseline.findings.find((f) => f.file === "src/a.py").check = { verdict: "approved" };
  fs.writeFileSync(baselineFile, JSON.stringify(first.baseline));
  const third = run(repo, { u002: { findings: [] } }, { planArgs: ["--baseline", baselineFile, "--stale-only"], opts: { baseline: baselineFile } });
  assert.equal(third.result.findings.find((f) => f.file === "src/a.py").check, undefined);
});

test("a checker output without a prompt in this run is an error, and nothing to check makes no directory", () => {
  const repo = repoWith(FILES);
  const reviews = { u001: { findings: [finding("src/a.py", 1, { severity: "medium" })] }, u002: { findings: [] }, u003: { findings: [] } };
  const first = run(repo, reviews, { opts: { checkPackets: "unused", checkSeverity: "medium" } });
  assert.equal(first.checkPackets.length, 1);
  const verdicts = fs.mkdtempSync(path.join(os.tmpdir(), "merge-verdicts-"));
  checkFile(verdicts, "check-001.json", [{ id: first.result.findings[0].id, verdict: "unclear", severity: "medium", reason: "One step is not read." }]);
  // Step 2 without the severity of step 1: no finding is to check at `high`, so the output has no prompt.
  assert.throws(() => run(repo, reviews, { opts: { verdicts } }), /--verdicts holds an output for check-001, and this run has no prompt: give the --check-severity/);
  const second = run(repo, reviews, { opts: { verdicts, checkSeverity: "medium" } });
  assert.equal(second.result.findings[0].check.verdict, "unclear");
  checkFile(verdicts, "check-002.txt", "old");
  assert.throws(() => run(repo, reviews, { opts: { verdicts, checkSeverity: "medium" } }), /an output for check-002, and this run has only 1 prompt:/);

  // Nothing to check: the report says so, and the command makes no directory for prompts.
  const none = run(repo, reviews, { opts: { checkPackets: "unused" } });
  assert.deepEqual(none.result.summary.second_check, { severity: "high", to_check: 0, packets: 0 });
  assert.match(renderReport(none.result), /^- Second check: no finding of severity high or above is without a verdict\. No prompt is written\.$/m);
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "merge-out-"));
  const check = path.join(out, "check");
  const { file } = planOf(repo);
  const cli = spawnSync(process.execPath, [scriptPath, "--plan", file, "--results", resultsOf(reviews), "--out", path.join(out, "report"), "--repo", repo, "--check-packets", check], { encoding: "utf8" });
  assert.equal(cli.status, 0);
  assert.equal(fs.existsSync(check), false);
  const wrong = spawnSync(process.execPath, [scriptPath, "--plan", file, "--results", resultsOf(reviews), "--out", path.join(out, "report"), "--repo", repo, "--verdicts", verdicts], { encoding: "utf8" });
  assert.equal(wrong.status, 2);
  assert.match(wrong.stderr, /^merge-units: --verdicts holds an output for check-001/);
});

test("the command line writes the check prompts and removes those of an earlier run", () => {
  const repo = repoWith(FILES);
  const { file } = planOf(repo);
  const results = resultsOf({ u001: { findings: [finding("src/a.py", 1)] }, u002: { findings: [] }, u003: { findings: [] } });
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "merge-out-"));
  const check = path.join(out, "new", "check");
  fs.mkdirSync(check, { recursive: true });
  fs.writeFileSync(path.join(check, "check-007.md"), "old");
  const base = [scriptPath, "--plan", file, "--results", results, "--out", path.join(out, "report"), "--repo", repo];
  const one = spawnSync(process.execPath, [...base, "--check-packets", check], { encoding: "utf8" });
  assert.equal(one.status, 0);
  assert.match(one.stderr, /1 finding for the second check in 1 prompt/);
  assert.deepEqual(fs.readdirSync(check), ["check-001.md"]);
  assert.match(fs.readFileSync(path.join(check, "check-001.md"), "utf8"), /The repository has no threat model file\./);
  const id = JSON.parse(fs.readFileSync(path.join(out, "report", "findings.json"), "utf8")).findings[0].id;
  const verdicts = path.join(out, "verdicts");
  fs.mkdirSync(verdicts);
  checkFile(verdicts, "check-001.txt", `Here is the result.\n\`\`\`json\n${JSON.stringify({ verdicts: [{ id, verdict: "confirmed", severity: "high", reason: "The path is complete.", evidence: "src/a.py:1" }] })}\n\`\`\`\n`);
  const two = spawnSync(process.execPath, [...base, "--verdicts", verdicts], { encoding: "utf8" });
  assert.equal(two.status, 0);
  assert.match(two.stderr, /second check of 1: 1 confirmed, 0 primitive, 0 refuted, 0 not security, 0 unclear$/m);
  assert.match(fs.readFileSync(path.join(out, "report", "report.md"), "utf8"), /^- Second check: confirmed\. The path is complete\. \(`src\/a\.py:1`\)$/m);
  assert.equal(spawnSync(process.execPath, [...base, "--check-packets", check, "--check-instructions", path.join(out, "absent.md")], { encoding: "utf8" }).status, 2);
});

test("open conditions are kept, escaped, and listed; long notes are whole in findings.json and cut in the report", () => {
  const repo = repoWith(FILES);
  const long = `${"x".repeat(1700)} END`;
  const { result } = run(repo, {
    u001: { findings: [], open: [
      { file: "src/a.py", line: 2, claim: "if the caller passes request text, the cache is shared", decides: "what the gateway puts in the token", look: "the gateway repository" },
      { claim: "no decides field" },
    ], notes: long },
    u002: { findings: [] },
    u003: { findings: [] },
  });
  assert.equal(result.open.length, 1);
  assert.deepEqual([result.open[0].from, result.open[0].file, result.open[0].line], ["u001", "src/a.py", 2]);
  assert.equal(result.summary.open, 1);
  assert.ok(result.notes[0].text.endsWith("END"));
  const report = renderReport(result);
  assert.match(report, /## Open conditions/);
  assert.match(report, /Decided by: what the gateway puts in the token/);
  assert.match(report, /cut here: the whole note is in findings.json/);
});

test("a second --results merges a second pass: new findings are added, one defect at one place is kept once", () => {
  const repo = repoWith(FILES);
  const { plan, file } = planOf(repo);
  const first = resultsOf({ u001: { findings: [finding("src/a.py", 2)] }, u002: { findings: [] }, u003: { findings: [] } });
  const second = resultsOf({ u001: { findings: [finding("src/a.py", 3, { title: "Owner not checked before update", severity: "medium" })] }, u002: { findings: [finding("src/b.py", 1)] } });
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "merge-out-"));
  const { result } = merge({ ...parseArgs(["--plan", file, "--results", first, "--results", second, "--out", out]), repo });
  assert.equal(plan.units.length, 3);
  assert.deepEqual(result.findings.map((f) => [f.file, f.severity]).sort(), [["src/a.py", "high"], ["src/b.py", "high"]]);
  assert.equal(result.findings.find((f) => f.file === "src/a.py").also.length, 1);
  assert.equal(result.summary.units.second_pass, 2);
  assert.equal(result.summary.units.failed, 0);
});

test("a reply of a second pass that is not usable is named, and the first pass is kept", () => {
  const repo = repoWith(FILES);
  const { file } = planOf(repo);
  const first = resultsOf({ u001: { findings: [finding("src/a.py", 2)] }, u002: { findings: [] }, u003: { findings: [] } });
  const cli = (results) => {
    const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "merge-out-")), "report");
    const r = spawnSync(process.execPath, [scriptPath, "--plan", file, ...results.flatMap((d) => ["--results", d]), "--out", out, "--repo", repo], { encoding: "utf8" });
    const read = (name) => (fs.existsSync(path.join(out, name)) ? fs.readFileSync(path.join(out, name), "utf8") : null);
    return { status: r.status, stderr: r.stderr, report: read("report.md"), result: JSON.parse(read("findings.json")), baseline: JSON.parse(read("baseline.json")) };
  };
  // u001 is cut off, u002 has another output schema, and u003 has no file: a pass can be of some units.
  const cut = cli([first, resultsOf({ u001: '{"findings":[{"title":"SQL inj', u002: { findings: [{ nope: 1 }] } })]);
  assert.equal(cut.status, EXIT_UNITS_MISSING);
  assert.deepEqual(cut.result.units.second_pass_failed.map((u) => [u.id, u.pass]), [["u001", 2], ["u002", 2]]);
  assert.equal(cut.result.units.second_pass_empty, undefined);
  assert.deepEqual([cut.result.units.failed, cut.result.units.reviewed, cut.result.findings.length], [[], ["u001", "u002", "u003"], 1]);
  assert.equal(Object.keys(cut.baseline.files).length, 3);
  assert.match(cut.report, /^# Security audit \(INCOMPLETE\): 1 finding\n/);
  assert.match(cut.report, /^> - Pass 2 has no usable reply for 2 units: u001 \(.+\), u002 \(every finding .+\)\. Run the reviewer of that pass again for them\.$/m);
  assert.doesNotMatch(cut.report, /not reviewed\.\*\*|## Not reviewed/);
  assert.match(cut.stderr, /^merge-units: Pass 2 has no usable reply for 2 units: u001 \(the reviewer output has a `findings` object /m);
  assert.match(cut.stderr, /^merge-units: next: complete the second pass, then merge again\.$/m);
  // A third pass is named with its number, also beside a good second pass. An empty file is a reply that is not usable.
  const third = cli([first, resultsOf({ u001: { findings: [] } }), resultsOf({ u003: "" })]);
  assert.deepEqual([third.status, third.result.units.second_pass_failed.map((u) => [u.id, u.pass])], [EXIT_UNITS_MISSING, [["u003", 3]]]);
  // No reply for any unit: the reviewers failed, or it is another directory.
  const none = resultsOf({ u009: { findings: [] } });
  const empty = cli([first, none]);
  assert.equal(empty.status, EXIT_UNITS_MISSING);
  assert.deepEqual(empty.result.units.second_pass_empty, [{ pass: 2, dir: none }]);
  assert.ok(empty.report.includes(`> - Pass 2 has no reply for any unit (\`${none}\`): check the directory`));
  assert.equal(empty.result.findings.length, 1);
  // A pass of some units is complete, and so is one run without a second pass.
  for (const results of [[first, resultsOf({ u002: { findings: [] } })], [first]]) {
    const good = cli(results);
    assert.deepEqual([good.status, good.result.units.second_pass_failed, good.result.units.second_pass_empty], [0, undefined, undefined]);
    assert.match(good.report, /^# Security audit: 1 finding\n/);
  }
  // A unit that failed in the first pass stays not reviewed.
  const other = cli([resultsOf({ u001: "x", u002: { findings: [] }, u003: { findings: [] } }), first]);
  assert.deepEqual([other.status, other.result.units.failed.map((u) => u.id), other.result.units.second_pass_failed], [EXIT_UNITS_MISSING, ["u001"], undefined]);
});

test("a second --results that is not a directory is an error, and it is not read when no unit has a packet", () => {
  const repo = repoWith(FILES);
  const { file } = planOf(repo);
  const first = resultsOf({ u001: { findings: [] }, u002: { findings: [] }, u003: { findings: [] } });
  const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "merge-out-")), "report");
  const absent = path.join(first, "absent");
  for (const wrong of [absent, path.join(first, "u001.json")]) {
    const r = spawnSync(process.execPath, [scriptPath, "--plan", file, "--results", first, "--results", wrong, "--out", out, "--repo", repo], { encoding: "utf8" });
    assert.deepEqual([r.status, r.stderr], [2, `merge-units: --results ${wrong} is not a directory\n`]);
    assert.equal(fs.existsSync(out), false);
  }
  // The first directory is as before: each unit without an output is not reviewed.
  assert.equal(merge({ ...parseArgs(["--plan", file, "--results", absent, "--out", out]), repo }).result.units.failed.length, 3);
  const baseline = path.join(first, "baseline.json");
  fs.writeFileSync(baseline, JSON.stringify(merge({ ...parseArgs(["--plan", file, "--results", first, "--out", out]), repo }).baseline));
  const current = planOf(repo, ["--baseline", baseline, "--stale-only"]);
  assert.equal(current.plan.packets, 0);
  const carried = merge({ ...parseArgs(["--plan", current.file, "--results", absent, "--results", absent, "--out", out, "--baseline", baseline]), repo }).result;
  assert.deepEqual([carried.units.carried.length, carried.units.second_pass_empty], [3, undefined]);
});

test("a finding that the repository already tracks keeps its place and is labelled, not dropped", () => {
  const repo = repoWith(FILES);
  const { result } = run(repo, { u001: { findings: [finding("src/a.py", 2, { tracked: "TODO at src/a.py:1, AUTH-1" })] }, u002: { findings: [] }, u003: { findings: [] } });
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].tracked, "TODO at src/a.py:1, AUTH-1");
  assert.equal(result.summary.tracked, 1);
  assert.match(renderReport(result), /Already tracked in the repository: TODO at src\/a\.py:1, AUTH-1/);
});

test("the report says INCOMPLETE, names a refusal, a version mismatch, and thin output", () => {
  const repo = repoWith(FILES);
  const { plan, file } = planOf(repo);
  plan.skill_version = "000000000000";
  fs.writeFileSync(file, JSON.stringify(plan));
  const results = resultsOf({ u001: { findings: [], notes: "No defects." }, u002: { findings: [], notes: "Fine." } });
  fs.writeFileSync(path.join(results, "u003.txt"), "I can't help with that request.");
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "merge-out-"));
  const { result } = merge({ ...parseArgs(["--plan", file, "--results", results, "--out", out]), repo });
  assert.equal(result.health.refusals, 1);
  assert.equal(result.health.version_mismatch, true);
  const report = renderReport(result);
  assert.match(report, /^# Security audit \(INCOMPLETE\)/);
  assert.match(report, /safety classifier of the provider declined/);
  assert.match(report, /planned with another version of the skill/);
  assert.match(report, /Model: not recorded/);
  assert.match(report, /Not in this report: the second check, the cross-unit pass/);
});

test("a conditional finding keeps holds_if through the merge, the baseline, and the check prompt", () => {
  const repo = repoWith(FILES);
  const { result, baseline, out } = run(repo, { u001: { findings: [finding("src/a.py", 1, { holds_if: "the gateway forwards the client header unchanged" })] }, u002: { findings: [] }, u003: { findings: [] } },
    { opts: { checkPackets: null } });
  assert.equal(result.findings[0].holds_if, "the gateway forwards the client header unchanged");
  assert.equal(baseline.findings[0].holds_if, "the gateway forwards the client header unchanged");
  assert.match(renderReport(result), /^- Conditional\. Holds if: the gateway forwards the client header unchanged$/m);
  const { renderCheckPacket } = require("./merge-units.cjs");
  const prompt = renderCheckPacket(fs.readFileSync(path.join(__dirname, "verify.md"), "utf8"), { scope: [] }, { findings: result.findings }, null);
  assert.match(renderCheckPacket("x", { scope: ["!src/apps/dash"] }, { findings: [] }, null), /The audit read this repository except `src\/apps\/dash`\./);
  assert.match(renderCheckPacket("x", { scope: ["src", "!src/apps/dash"] }, { findings: [] }, null), /The audit read the directory `src` of this repository except `src\/apps\/dash`\./);
  assert.match(prompt, /"holds_if": "the gateway forwards the client header unchanged"/);
  assert.ok(out);
});

test("plan.json `checkout` goes into findings.json and the report; a plan without it adds nothing", () => {
  const reviews = { u001: { findings: [] }, u002: { findings: [] }, u003: { findings: [] } };
  const repo = repoWith(FILES);
  const { plan, file } = planOf(repo);
  assert.equal("checkout" in plan, false);
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "merge-out-"));
  const plain = merge({ ...parseArgs(["--plan", file, "--results", resultsOf(reviews), "--out", out]), repo }).result;
  assert.equal("checkout" in plain, false);
  assert.doesNotMatch(renderReport(plain), /sparse checkout|Git LFS|shallow clone/);
  fs.writeFileSync(file, JSON.stringify({ ...plan, checkout: { shallow: true, sparse: 2, lfs_pointers: 1 } }));
  const { result } = merge({ ...parseArgs(["--plan", file, "--results", resultsOf(reviews), "--out", out]), repo });
  assert.deepEqual(result.checkout, { shallow: true, sparse: 2, lfs_pointers: 1 });
  const text = renderReport(result);
  assert.match(text, /^- 2 tracked files are not in the worktree \(sparse checkout\): no unit reads them\.$/m);
  assert.match(text, /^- 1 file is a Git LFS pointer, not the content: no unit reads it\.$/m);
  assert.match(text, /^- The checkout is shallow: the history lens saw only the fetched commits\. /m);
  // A shallow clone alone is a note: findings.json keeps it, the merge does not exit 3.
  fs.writeFileSync(file, JSON.stringify({ ...plan, checkout: { shallow: true } }));
  const cli = spawnSync(process.execPath, [scriptPath, "--plan", file, "--results", resultsOf(reviews), "--out", fs.mkdtempSync(path.join(os.tmpdir(), "merge-out-"))], { encoding: "utf8" });
  assert.equal(cli.status, 0, cli.stderr);
});
