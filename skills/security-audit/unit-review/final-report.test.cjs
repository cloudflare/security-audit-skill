const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { build, mergeRuns, render } = require("./final-report.cjs");

const checked = { check: { verdict: "confirmed" } };
const f = (id, file, line, severity, extra = {}) => ({ id, file, line, severity, confidence: "high", title: `T ${id}`, category: "c", attacker: "a", path: "p", missing_control: "m", impact: "i", fix: "x", ...extra });

// F-1 is a confirmed high finding: it needs a variant search (UNIT-REVIEW.md), so the default audit has a merged one.
const variantsPass = ["variants", { kind: "variants", findings: [], resolutions: [], missing: [] }];

function audit({ passes = [], failed = 0, checkout, variants = true } = {}) {
  if (variants && !passes.some(([, d]) => d.kind === "variants")) passes = [...passes, variantsPass];
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "final-"));
  fs.mkdirSync(path.join(dir, "report"));
  fs.writeFileSync(path.join(dir, "report", "findings.json"), JSON.stringify({
    commit: "abc", health: { model: "m/x", skill_version: "123", second_check: true },
    summary: { units: { total: 3, reviewed: 3 - failed, failed } }, units: { failed: failed ? [{ id: "u003" }] : [] }, ...(checkout ? { checkout } : {}),
    findings: [f("F-1", "src/a.py", 10, "medium", { check: { verdict: "confirmed", severity: "high" } }), f("F-2", "src/b.py", 5, "low", { check: { verdict: "refuted", reason: "guarded" } })],
  }));
  for (const [sub, data] of passes) {
    fs.mkdirSync(path.join(dir, "report", sub), { recursive: true });
    fs.writeFileSync(path.join(dir, "report", sub, "cross-unit.json"), JSON.stringify(data));
  }
  return dir;
}

test("one ranked list: the second check sets the severity, a refuted finding leaves the list, a finding at the same place is joined", () => {
  const dir = audit({ passes: [["", { kind: "round1", findings: [f("X-1", "src/a.py", 12, "low"), f("X-2", "src/c.py", 1, "medium", checked)], resolutions: [{ id: "O-1", verdict: "unresolved", claim: "c", decides: "a gateway fact" }], missing: [] }],
    ["r2", { kind: "round2", findings: [], resolutions: [{ id: "O-1", verdict: "no-defect", claim: "c", reason: "read it" }], missing: [] }]] });
  const r = build({ out: dir });
  assert.deepEqual(r.findings.map((x) => [x.id, x.severity]), [["F-1", "high"], ["X-2", "medium"]]);
  assert.deepEqual(r.findings[0].also, ["X-1 (cross-unit pass)"]);
  assert.equal(r.refuted.length, 1);
  assert.equal(r.open.length, 0, "round 2 resolved the item of round 1");
  assert.equal(r.gaps.length, 0);
  assert.equal(r.status, "complete");
  assert.deepEqual(r.coverage, { units_reviewed: 3, units_total: 3 });
  assert.match(render(r), /^# Security audit: 2 findings/);
});

test("sameDefect: same file and near lines, the same title words, or the same category with near lines and most title words", () => {
  const { sameDefect } = require("./merge-units.cjs");
  const g = (file, line, title, category = "c") => ({ file, line, title, category });
  assert.ok(sameDefect(g("a.py", 10, "One"), g("a.py", 13, "Two")), "lines within 3");
  assert.ok(!sameDefect(g("a.py", 10, "One"), g("a.py", 13, "Two", "d")), "lines within 3, but another category");
  const ok = { check: { verdict: "confirmed" } };
  assert.ok(!sameDefect({ ...g("a.py", 10, "One"), ...ok }, { ...g("a.py", 10, "Two"), ...ok }), "one line, each confirmed by its own check");
  assert.ok(sameDefect({ ...g("a.py", 10, "One"), ...ok }, g("a.py", 10, "Two")), "one line, one confirmed");
  assert.ok(sameDefect({ ...g("a.py", 10, "One"), ...ok }, { ...g("a.py", 90, "One", "d"), ...ok }), "the same title still joins");
  assert.ok(!sameDefect(g("a.py", 10, "One"), g("b.py", 10, "One")), "another file");
  assert.ok(sameDefect(g("a.py", 10, "SQL injection in `search()`"), g("a.py", 200, "SQL Injection in search", "d")), "the same words without case, punctuation, and stop words");
  assert.ok(!sameDefect(g("a.py", 10, "SQL injection in search"), g("a.py", 200, "search in SQL injection", "d")), "other order: not the same title");
  const csrf = g("a.py", 10, "Missing CSRF check on profile update", "missing-csrf");
  assert.ok(sameDefect(csrf, g("a.py", 24, "Profile update handler lacks a CSRF check", "missing-csrf")), "category, 14 lines, 4 of 5 words");
  assert.ok(!sameDefect(csrf, g("a.py", 26, "Profile update handler lacks a CSRF check", "missing-csrf")), "16 lines apart");
  assert.ok(!sameDefect(csrf, g("a.py", 24, "Profile update handler lacks a CSRF check", "idor")), "another category");
  const adm = g("w.ts", 867, "Client conditional headers bypass Pages fallback:false admission", "route-admission-bypass");
  assert.ok(sameDefect(adm, g("w.ts", 867, "Client conditional headers bypass Pages static-path admission", "access-control-bypass")), "one line, another category name, most title words");
  assert.ok(!sameDefect(adm, g("w.ts", 868, "Unbounded tag cache growth", "dos")), "one line, another category and other words");
  assert.ok(!sameDefect(csrf, g("a.py", 24, "Profile export has no rate limit", "missing-csrf")), "few words in common");
  assert.ok(!sameDefect(g("a.py", 10, "The"), g("a.py", 90, "A")), "titles of stop words only");
});

test("the final report joins one defect that two steps report with other words and lines; the higher-ranked one stays", () => {
  const dir = audit({ passes: [["", { kind: "round1", resolutions: [], missing: [], findings: [
    f("X-1", "src/a.py", 22, "high", { title: "T F-1", category: "sqli" }),
    f("X-2", "src/a.py", 90, "low", { title: "t f-1!" }),
    f("X-3", "src/a.py", 50, "low", { title: "Other defect" }),
  ] }]] });
  const r = build({ out: dir });
  // F-1 is confirmed: it wins over X-1 (category c and sqli differ, but line 10 and 22 are 12 apart and the titles are the same words).
  assert.deepEqual(r.findings.map((x) => [x.id, x.also]), [["F-1", ["X-1 (cross-unit pass)", "X-2 (cross-unit pass)"]], ["X-3", []]]);
});

test("--repo: each finding gets a location check; a bad one stays in the list, has a marker, and is a gap", () => {
  const dir = audit({ passes: [["", { kind: "round1", findings: [f("X-2", "src/c.py", 1, "medium", { ...checked, path: "c.py:1 -> src/gone.py:4" }), f("X-3", "src/d.py", 3, "low", { ...checked, title: "`farAway` is unchecked" })], resolutions: [], missing: [] }]] });
  const repo = path.join(dir, "checkout");
  fs.mkdirSync(path.join(repo, "src"), { recursive: true });
  fs.writeFileSync(path.join(repo, "src", "a.py"), "x\n".repeat(20));
  fs.writeFileSync(path.join(repo, "src", "c.py"), "x\n");
  fs.writeFileSync(path.join(repo, "src", "d.py"), `${"x\n".repeat(99)}def farAway():\n`);
  const r = build({ out: dir, repo });
  assert.deepEqual(r.findings.map((x) => [x.id, x.location_check.status]), [["F-1", "ok"], ["X-2", "bad"], ["X-3", "soft"]]);
  assert.deepEqual(r.location_check, { ok: 1, soft: 1, dependency: 0, bad: 1 });
  assert.deepEqual(r.gaps, ["1 finding cites a file or line that does not exist."]);
  const text = render(r);
  assert.match(text, /^# Security audit \(INCOMPLETE\) — 3 of 3 source units reviewed; 3 findings/);
  assert.match(text, /- Location check against the checkout: 1 ok, 1 soft, 1 bad\./);
  assert.match(text, /## Gaps\n\n- 1 finding cites a file or line that does not exist\./);
  assert.match(text, /- \*\*Location check: bad\.\*\* path reference src\/gone\.py:4: no such file in the checkout\./);
  assert.match(text, /- \*\*Location check: soft\.\*\* identifier \\`farAway\\` not near the cited line\./);
  assert.equal(text.match(/Location check: /g).length, 2, "no marker on an ok finding");
  // Without --repo there is no check.
  const plain = build({ out: dir });
  assert.equal(plain.location_check, null);
  assert.doesNotMatch(render(plain), /Location check/);
});

test("gaps: a unit without review and a missing cross-unit pass make the report INCOMPLETE", () => {
  const r = build({ out: audit({ failed: 1 }) });
  assert.ok(r.gaps.some((g) => /1 units were not reviewed: u003/.test(g)));
  assert.ok(r.gaps.some((g) => /cross-unit pass did not run/.test(g)));
  assert.match(render(r), /^# Security audit \(INCOMPLETE\)/);
});

test("gaps: the code that the checkout does not hold (findings.json `checkout`, from plan.json) makes the report INCOMPLETE; a shallow clone is a note, not a gap", () => {
  const round1 = ["", { kind: "round1", findings: [], resolutions: [], missing: [] }];
  const r = build({ out: audit({ passes: [round1], checkout: { sparse: 1, lfs_pointers: 2, shallow: true } }) });
  assert.deepEqual(r.gaps, [
    "1 tracked file is not in the worktree (sparse checkout): no unit reads it.",
    "2 files are Git LFS pointers, not the content: no unit reads them.",
  ]);
  assert.equal(r.status, "incomplete");
  assert.match(render(r), /## Gaps\n\n- 1 tracked file is not in the worktree \(sparse checkout\)/);
  assert.deepEqual(build({ out: audit({ passes: [round1] }) }).gaps, []);
  // A shallow clone alone: complete, exit 0, and one header note.
  const out = audit({ passes: [round1], checkout: { shallow: true } });
  const shallow = build({ out });
  assert.deepEqual([shallow.gaps, shallow.status, shallow.shallow], [[], "complete", true]);
  assert.equal(render(shallow).match(/^- The checkout is shallow: the history lens saw only the fetched commits\. git fetch --unshallow gives it the full history\.$/gm).length, 1);
  const cli = require("node:child_process").spawnSync(process.execPath, [path.join(__dirname, "final-report.cjs"), "--out", out], { encoding: "utf8" });
  assert.equal(cli.status, 0, cli.stderr);
});

test("the report names the lenses: companion sections from plan.json, the history lens or why it did not run, the stated invariants", () => {
  const dir = audit({ passes: [["", { kind: "round1", findings: [], resolutions: [], missing: [] }]] });
  fs.mkdirSync(path.join(dir, "plan"));
  fs.writeFileSync(path.join(dir, "plan", "plan.json"), JSON.stringify({ units: [{ id: "u001", packet: "p", companions: [{ file: "WEB-PROTOCOL-AND-AUTH.md" }] }, { id: "u002", packet: "p", companions: [] }] }));
  fs.mkdirSync(path.join(dir, "cross-unit"));
  fs.writeFileSync(path.join(dir, "cross-unit", "items.json"), JSON.stringify({ kind: "round1", invariants: 4, packets: [{ name: "x001", items: [] }] }));
  fs.mkdirSync(path.join(dir, "history"));
  fs.writeFileSync(path.join(dir, "history", "items.json"), JSON.stringify({ kind: "history", history: { commits: 1, seeds: 0, reason: "no history (one commit)" }, packets: [] }));
  let r = build({ out: dir });
  assert.deepEqual(r.lenses, { companions: { units: 1, of: 2 }, history: { seeds: 0, prompts: 0, ran: false, reason: "no history (one commit)" }, invariants: 4 });
  assert.ok(r.steps.nothing_to_do.includes("history lens (no history (one commit))"));
  assert.ok(!r.steps.not_run.some((s) => /history/.test(s)));
  assert.equal(r.gaps.length, 0, "a lens that has nothing to do is not a gap");
  let text = render(r);
  assert.match(text, /- Lenses: companion sections in 1 of 2 unit packets; stated invariants: 4 in round 1\./);
  assert.match(text, /- Ran, nothing to do \(the script wrote no prompt\): [^\n]*history lens \(no history \(one commit\)\)/);
  // The history lens ran: its prompts and its merged pass.
  fs.writeFileSync(path.join(dir, "history", "items.json"), JSON.stringify({ kind: "history", history: { commits: 90, seeds: 7, reason: null }, packets: [{ name: "h001" }, { name: "h002" }] }));
  fs.mkdirSync(path.join(dir, "report", "history"));
  fs.writeFileSync(path.join(dir, "report", "history", "cross-unit.json"), JSON.stringify({ kind: "history", findings: [f("X-9", "src/z.py", 3, "high")], resolutions: [], missing: [] }));
  r = build({ out: dir });
  text = render(r);
  assert.match(text, /- Lenses: companion sections in 1 of 2 unit packets; history lens: 7 commits in 2 prompts; stated invariants: 4 in round 1\./);
  assert.match(text, /- Steps: [^\n]*history lens/);
  assert.ok(r.findings.some((x) => x.id === "X-9" && x.step === "history lens"));
});

test("a finding in a dependency source is marked, not bad; a lockfile that gave no package is a gap", () => {
  const dir = audit({ passes: [["deps-check", { kind: "advisories", findings: [f("X-5", "npm-jose-5.9.6/package/lib/verify.js", 2, "medium", checked)], resolutions: [], missing: [] }], ["", { kind: "round1", findings: [], resolutions: [], missing: [] }]] });
  const repo = path.join(dir, "checkout");
  fs.mkdirSync(path.join(repo, "src"), { recursive: true });
  fs.writeFileSync(path.join(repo, "src", "a.py"), "x\n".repeat(20));
  const src = path.join(dir, "deps", "src");
  fs.mkdirSync(path.join(src, "npm-jose-5.9.6", "package", "lib"), { recursive: true });
  fs.writeFileSync(path.join(src, "npm-jose-5.9.6", "package", "lib", "verify.js"), "a\nb\n");
  const deps = { packages: [], lockfiles: [{ file: "bun.lock", packages: 4 }], sources: { dir: src, done: [], failed: [] } };
  fs.writeFileSync(path.join(dir, "deps", "deps.json"), JSON.stringify(deps));
  let r = build({ out: dir, repo });
  assert.deepEqual(r.findings.map((x) => [x.id, x.location_check.status]), [["F-1", "ok"], ["X-5", "dependency"]]);
  assert.deepEqual(r.location_check, { ok: 1, soft: 0, dependency: 1, bad: 0 });
  assert.deepEqual(r.gaps, []);
  let text = render(r);
  assert.match(text, /- Location check against the checkout: 1 ok, 0 soft, 0 bad, 1 in dependency source\./);
  assert.match(text, /- Location: in dependency source \(`[^`]*deps\/src`\), not in the checkout\./);
  // A checkout whose lockfiles gave no package: the report names each, and it is not complete.
  fs.writeFileSync(path.join(dir, "deps", "deps.json"), JSON.stringify({ ...deps, lockfiles: [{ file: "bun.lockb", error: "binary bun.lockb is not readable" }, { file: "requirements.txt", packages: 0 }] }));
  r = build({ out: dir, repo });
  assert.deepEqual(r.gaps, ["The dependency check read no package from bun.lockb (binary bun.lockb is not readable).", "The dependency check read no package from requirements.txt."]);
  text = render(r);
  assert.match(text, /^# Security audit \(INCOMPLETE\)/);
  assert.match(text, /## Gaps\n\n- The dependency check read no package from bun\.lockb/);
});

test("four sections in order: findings ranked by the checker's severity, primitives, facts for the owners, refuted and not security; the header counts each", () => {
  const dir = audit({ passes: [["", { kind: "round1", resolutions: [{ id: "O-1", verdict: "unresolved", claim: "c", decides: "a gateway setting" }], missing: [], findings: [
    f("X-1", "src/c.py", 1, "critical", { check: { verdict: "confirmed", severity: "low", reason: "own account only" } }),
    f("X-2", "src/d.py", 1, "low", { check: { verdict: "primitive", severity: "low", would_need: "a leaked id", would_give: "another user's file" } }),
    f("X-3", "src/e.py", 1, "high", { check: { verdict: "not-security", reason: "the panic is caught per request", evidence: "src/srv.go:40" } }),
    f("X-4", "src/f.py", 1, "medium", { check: { verdict: "unclear", severity: "high", reason: "the gateway is not readable" } }),
    f("X-5", "src/g.py", 1, "medium"),
  ] }]] });
  const r = build({ out: dir });
  // F-1 (medium, confirmed high) and X-4 (medium, unclear high) rank by the checker's severity; X-1 drops to low.
  assert.deepEqual(r.findings.map((x) => [x.id, x.severity]), [["F-1", "high"], ["X-4", "high"], ["X-5", "medium"], ["X-1", "low"]]);
  assert.equal(r.findings.find((x) => x.id === "X-1").reported_severity, "critical");
  assert.deepEqual(r.primitives.map((p) => [p.id, p.would_need, p.would_give]), [["X-2", "a leaked id", "another user's file"]]);
  assert.deepEqual(r.refuted.map((x) => [x.id, x.verdict]).sort(), [["F-2", "refuted"], ["X-3", "not-security"]]);
  assert.ok(r.steps.not_run.every((s) => !/chain/.test(s)), "one primitive: the chain step has nothing to do");
  const text = render(r);
  // X-5 has no second check: a gap, by step.
  assert.deepEqual(r.gaps, ["1 finding has no second check (cross-unit pass 1): run the second check of each step, then this report again."]);
  assert.match(text, /^# Security audit \(INCOMPLETE\) — 3 of 3 source units reviewed; 4 findings$/m);
  assert.match(text, /^- Findings 4 \(critical 0, high 2, medium 1, low 1; 1 with the second check unclear; 1 not checked\)\. Primitives 1\. Facts for the owners 1\. Refuted and not security 2\.$/m);
  const at = ["## Findings", "## Primitives", "## Facts for the owners", "## Refuted and not security", "## Sources"].map((h) => text.indexOf(`\n${h}\n`));
  assert.ok(at.every((n, i) => n > 0 && (i === 0 || n > at[i - 1])), `section order ${at}`);
  assert.match(text, /^low \(reported critical\) · confidence high · second check: confirmed · /m);
  // An unclear finding stays in the list, ranked by the checker's severity, and is marked.
  assert.match(text, /^high \(reported medium\) · confidence high · second check: unclear · `src\/f\.py:1`/m);
  assert.match(text, /^- X-2: T X-2 \(low, `src\/d\.py:1`, cross-unit pass\)\. Would need: a leaked id\. Would give: another user's file\.$/m);
  assert.match(text, /^- X-3: T X-3\. not-security: the panic is caught per request \(`src\/srv\.go:40`\)$/m);
  assert.match(text, /^- F-2: T F-2\. refuted: guarded$/m);
});

test("the chain step: not run with 2 primitives is listed; its merged pass is a step, and its findings join the list", () => {
  const prim = (id, file) => f(id, file, 1, "low", { check: { verdict: "primitive", severity: "low", would_need: "n", would_give: "g" } });
  const dir = audit({ passes: [["", { kind: "round1", resolutions: [], missing: [], findings: [prim("X-1", "src/c.py"), prim("X-2", "src/d.py")] }]] });
  let r = build({ out: dir });
  assert.ok(r.steps.not_run.includes("chain step"));
  fs.mkdirSync(path.join(dir, "report", "chains"));
  fs.writeFileSync(path.join(dir, "report", "chains", "cross-unit.json"), JSON.stringify({ findings: [f("X-9", "src/z.py", 5, "high", { sources: ["X-1", "X-2"] })], resolutions: [], missing: [] }));
  r = build({ out: dir });
  assert.ok(!r.steps.not_run.includes("chain step"));
  assert.ok(r.steps.passes.includes("chains"));
  assert.ok(r.findings.some((x) => x.id === "X-9" && x.step === "chain step"));
});

test("a directory whose name starts with _ or . is not read: a discarded run in the output does not join the report", () => {
  const dir = audit();
  for (const sub of ["_discarded/report", ".old/report"]) {
    fs.mkdirSync(path.join(dir, sub), { recursive: true });
    fs.writeFileSync(path.join(dir, sub, "findings.json"), JSON.stringify({ commit: "old", health: { model: "m/other" }, summary: { units: { total: 1, reviewed: 1, failed: 0 } }, units: { failed: [] }, findings: [f("F-9", "src/z.py", 1, "high")] }));
    fs.writeFileSync(path.join(dir, sub, "cross-unit.json"), JSON.stringify({ kind: "round1", findings: [f("X-9", "src/y.py", 1, "high")], resolutions: [], missing: [] }));
  }
  const r = build({ out: dir });
  assert.deepEqual(r.findings.map((x) => x.id), ["F-1"]);
});

test("gaps: errors of the dependency check (a failed advisory query) are gaps, not a run with nothing to do", () => {
  const dir = audit({ passes: [["", { kind: "round1", findings: [], resolutions: [], missing: [] }]] });
  fs.mkdirSync(path.join(dir, "deps"));
  const errors = ["advisories: https://api.osv.dev/v1/querybatch: HTTP 503", "outdated: 2 lookups failed."];
  fs.writeFileSync(path.join(dir, "deps", "deps.json"), JSON.stringify({ packages: [], lockfiles: [{ file: "package-lock.json", packages: 1 }], advisories: null, errors }));
  const r = build({ out: dir });
  // An error that ends in a full stop gets one, not two.
  assert.deepEqual(r.gaps, errors.map((e) => `The dependency check is incomplete: ${e.replace(/\.$/, "")}.`));
  assert.match(render(r), /^# Security audit \(INCOMPLETE\)/);
});

test("a step whose script ran and wrote no prompt is 'ran, nothing to do', not 'not run'; the reachability check with 0 advisories writes no prompt", () => {
  const { spawnSync } = require("node:child_process");
  const dir = audit({ passes: [["", { kind: "round1", findings: [], resolutions: [], missing: [] }]], variants: false });
  fs.writeFileSync(path.join(dir, "plan.json"), JSON.stringify({ units: [{ id: "u001", files: ["src/a.py"] }] }));
  fs.mkdirSync(path.join(dir, "deps"));
  const advisories = [{ id: "GHSA-low", ecosystem: "npm", package: "left-pad", version: "1.0.0", direct: true, dev: false, severity: "LOW", summary: "s", fixed: [], symbols: [] }];
  fs.writeFileSync(path.join(dir, "deps", "deps.json"), JSON.stringify({ packages: [], lockfiles: [{ file: "package-lock.json", packages: 1 }], advisories }));
  const cross = (args) => spawnSync(process.execPath, [path.join(__dirname, "cross-unit.cjs"), "--report", path.join(dir, "report", "findings.json"), "--plan", path.join(dir, "plan.json"), ...args], { encoding: "utf8" });
  const reach = cross(["--out", path.join(dir, "deps-check"), "--advisories", path.join(dir, "deps", "deps.json")]);
  assert.equal(reach.status, 0, reach.stderr);
  assert.match(reach.stderr, /no reachability prompt: 0 advisories are items \(1 of dev dependencies or of low severity left out/);
  assert.deepEqual(fs.readdirSync(path.join(dir, "deps-check")), ["items.json"]);
  const variants = cross(["--out", path.join(dir, "variants"), "--variants", "--variant-severity", "critical"]);
  assert.equal(variants.status, 0, variants.stderr);
  const r = build({ out: dir });
  assert.deepEqual(r.steps.nothing_to_do, ["variant search (no confirmed finding of severity critical or above and no unchecked high or critical finding)", "dependency reachability (0 advisories are items (1 of dev dependencies or of low severity left out; --all-advisories takes them))"]);
  assert.ok(!r.steps.not_run.some((s) => /variant|reachability/.test(s)), r.steps.not_run.join("; "));
  assert.ok(r.steps.not_run.includes("lifecycle pass"), "a step with no record did not run");
  assert.match(render(r), /^- Ran, nothing to do \(the script wrote no prompt\): variant search \(/m);
  // A later run of the step wrote prompts that are not merged: the step did not run.
  fs.mkdirSync(path.join(dir, "variants-2"));
  fs.writeFileSync(path.join(dir, "variants-2", "items.json"), JSON.stringify({ kind: "variants", packets: [{ name: "v001", items: [] }] }));
  assert.ok(build({ out: dir }).steps.not_run.includes("variant search"));
});

test("the variant search is a gap when a finding needs it and it did not run (UNIT-REVIEW.md, Variant search); else it is a plain 'not run' line", () => {
  const { spawnSync } = require("node:child_process");
  const round1 = (findings = []) => ["", { kind: "round1", findings, resolutions: [], missing: [] }];
  const need = /^The variant search did not run: 1 finding needs it \(UNIT-REVIEW\.md, Variant search\): F-1\.$/;
  // F-1 is confirmed, and the second check gives high: it needs a variant search.
  const dir = audit({ passes: [round1()], variants: false });
  let r = build({ out: dir });
  assert.deepEqual([r.status, r.gaps.filter((g) => need.test(g)).length], ["incomplete", 1]);
  assert.ok(!r.steps.not_run.includes("variant search"), "a gap, not a 'not run' line");
  assert.match(render(r), /^# Security audit \(INCOMPLETE\)/);
  assert.equal(spawnSync(process.execPath, [path.join(__dirname, "final-report.cjs"), "--out", dir], { encoding: "utf8" }).status, 3);
  // Its script ran before the finding was confirmed and wrote no prompt: F-1 still has no variant search.
  fs.mkdirSync(path.join(dir, "variants"));
  fs.writeFileSync(path.join(dir, "variants", "items.json"), JSON.stringify({ kind: "variants", severity: "medium", reason: "none", packets: [] }));
  r = build({ out: dir });
  assert.ok(r.gaps.some((g) => need.test(g)));
  assert.deepEqual(r.steps.nothing_to_do, []);
  // The merged pass closes the gap.
  fs.writeFileSync(path.join(dir, "variants", "cross-unit.json"), JSON.stringify(variantsPass[1]));
  r = build({ out: dir });
  assert.deepEqual([r.gaps, r.status], [[], "complete"]);
  // No finding needs it: a confirmed low, a refuted, unclear, or primitive high, an unchecked medium, a finding of the chain step.
  const setFindings = (out, findings) => {
    const file = path.join(out, "report", "findings.json");
    fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, "utf8")), findings }));
  };
  const none = audit({ passes: [round1([f("X-1", "src/c.py", 1, "high", { check: { verdict: "unclear" } }), f("X-2", "src/d.py", 1, "medium")]),
    ["chains", { kind: "chains", findings: [f("X-9", "src/z.py", 5, "critical", checked)], resolutions: [], missing: [] }]], variants: false });
  setFindings(none, [f("F-1", "src/a.py", 10, "low", checked), f("F-2", "src/b.py", 5, "high", { check: { verdict: "refuted", reason: "r" } }),
    f("F-3", "src/e.py", 1, "high", { check: { verdict: "primitive", severity: "high", would_need: "n", would_give: "g" } })]);
  r = build({ out: none });
  assert.ok(!r.gaps.some((g) => /variant/.test(g)), r.gaps.join("; "));
  assert.ok(r.steps.not_run.includes("variant search"));
  // An unchecked high finding needs it; a script run with --variant-severity high (items.json `severity`) raises the floor for confirmed findings.
  setFindings(none, [f("F-1", "src/a.py", 10, "high"), f("F-4", "src/f.py", 1, "medium", checked)]);
  assert.ok(build({ out: none }).gaps.some((g) => /^The variant search did not run: 2 findings need it .*: F-1, F-4\.$/.test(g)));
  fs.mkdirSync(path.join(none, "variants"));
  fs.writeFileSync(path.join(none, "variants", "items.json"), JSON.stringify({ kind: "variants", severity: "high", packets: [{ name: "v001", items: [], source: "F-1" }] }));
  assert.ok(build({ out: none }).gaps.some((g) => /^The variant search did not run: 1 finding needs it .*: F-1\.$/.test(g)));
});

test("scope: a finding of a pass at a file outside the scope of the audit is not in the report, and the header counts it with the merges' count", () => {
  const dir = audit({ passes: [["", { kind: "round1", resolutions: [], missing: [], summary: { out_of_scope: 2 }, findings: [f("X-1", "src/c.py", 1, "high", checked), f("X-2", "apps/other/d.py", 1, "high")] }]] });
  const file = path.join(dir, "report", "findings.json");
  fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, "utf8")), scope: ["src"] }));
  const r = build({ out: dir });
  assert.deepEqual(r.findings.map((x) => x.id), ["F-1", "X-1"]);
  assert.deepEqual(r.scope, { paths: ["src"], out_of_scope: 3 });
  assert.match(render(r), /^- Scope: `src`\. 3 findings of the passes at a file outside the scope are not in this report\.$/m);
  assert.equal(r.gaps.length, 0, "out of scope is not a gap");
});

test("findings without a second check are a gap, counted by step", () => {
  const dir = audit({ passes: [["", { kind: "round1", resolutions: [], missing: [], findings: [f("X-1", "src/c.py", 1, "high", checked)] }],
    ["variants", { kind: "variants", resolutions: [], missing: [], findings: [f("X-2", "src/d.py", 1, "high"), f("X-3", "src/e.py", 1, "medium")] }],
    ["lifecycle", { kind: "lifecycle", resolutions: [], missing: [], findings: [f("X-4", "src/g.py", 1, "low")] }]] });
  const r = build({ out: dir });
  assert.deepEqual(r.gaps, ["3 findings have no second check (variant search 2, lifecycle pass 1): run the second check of each step, then this report again."]);
  assert.match(render(r), /## Gaps\n\n- 3 findings have no second check \(variant search 2, lifecycle pass 1\)/);
});

test("results apply in round order: a round 2 that read the reachability merge closes its unresolved advisory; text is escaped once", () => {
  const dir = audit({ passes: [["", { kind: "round1", findings: [], resolutions: [], missing: [] }]] });
  const reach = path.join(dir, "report", "deps-check", "cross-unit.json");
  fs.mkdirSync(path.dirname(reach), { recursive: true });
  fs.writeFileSync(reach, JSON.stringify({ kind: "advisories", after: [], findings: [], missing: [], resolutions: [{ id: "A-001", verdict: "unresolved", claim: "lib-a verify() may skip the audience", decides: "the verify code of lib-a" }] }));
  // Round 2 sorts before the reachability check by kind and by name; its `after` puts it after the merge that it read.
  fs.mkdirSync(path.join(dir, "report", "a-r2"));
  fs.writeFileSync(path.join(dir, "report", "a-r2", "cross-unit.json"), JSON.stringify({ kind: "round2", after: [reach], findings: [], missing: [], resolutions: [{ id: "A-001", verdict: "no-defect", claim: "verify() checks aud", reason: "read the source" }] }));
  let r = build({ out: dir });
  assert.deepEqual(r.open, [], "the later no-defect closes the item, also with other claim words");
  // Without the link, the reachability merge (run later) leaves the item open.
  fs.writeFileSync(path.join(dir, "report", "a-r2", "cross-unit.json"), JSON.stringify({ kind: "round2", after: [], findings: [], missing: [], resolutions: [{ id: "A-001", verdict: "no-defect", reason: "x" }] }));
  fs.writeFileSync(reach, JSON.stringify({ kind: "advisories", after: [path.join(dir, "report", "a-r2", "cross-unit.json")], findings: [], missing: [], resolutions: [{ id: "A-001", verdict: "unresolved", claim: "c", decides: "the verify code of lib-a" }] }));
  r = build({ out: dir });
  assert.deepEqual(r.open.map((o) => o.id), ["A-001"]);
  // An entity in the text of a reply is escaped one time.
  const file = path.join(dir, "report", "findings.json");
  const data = JSON.parse(fs.readFileSync(file, "utf8"));
  data.findings[0].path = "POST /x -&gt; handler -> store";
  fs.writeFileSync(file, JSON.stringify(data));
  const text = render(build({ out: dir }));
  assert.match(text, /^- Path: POST \/x -&gt; handler -&gt; store$/m);
  assert.doesNotMatch(text, /&amp;gt;/);
});

test("gaps: items that no agent answered are counted by step and listed for the owners", () => {
  const dir = audit({ passes: [["", { kind: "round1", findings: [], missing: [], resolutions: [{ id: "O-001", verdict: "unanswered", packet: "x001" }, { id: "L-002", verdict: "unanswered", packet: "x002" }, { id: "L-003", verdict: "no-defect", reason: "guarded", packet: "x002" }] }],
    ["deps-check", { kind: "advisories", findings: [], missing: [], resolutions: [{ id: "A-001", verdict: "unanswered", packet: "x001" }] }]] });
  const r = build({ out: dir });
  assert.equal(r.status, "incomplete");
  assert.deepEqual(r.gaps, ["3 items have no answer (cross-unit pass 2, dependency reachability 1): run the agents of those prompts again and merge again, then this report again."]);
  assert.deepEqual(r.open, [
    { id: "O-001", step: "round1", claim: "", decides: "", evidence: "", unanswered: true, packet: "x001" },
    { id: "L-002", step: "round1", claim: "", decides: "", evidence: "", unanswered: true, packet: "x002" },
    { id: "A-001", step: "advisories", claim: "", decides: "", evidence: "", unanswered: true, packet: "x001" },
  ]);
  const text = render(r);
  assert.match(text, /Facts for the owners 3\./);
  assert.match(text, /^- O-001 \(cross-unit pass, prompt x001\): not answered\. No agent gave a resolution for this item, so it is still open\.$/m);
  assert.match(text, /^- A-001 \(dependency reachability, prompt x001\): not answered\./m);
  // One item: the singular form.
  const one = build({ out: audit({ passes: [["", { kind: "round1", findings: [], missing: [], resolutions: [{ id: "O-001", verdict: "unanswered", packet: "x001" }] }]] }) });
  assert.deepEqual(one.gaps, ["1 item has no answer (cross-unit pass 1): run the agents of those prompts again and merge again, then this report again."]);
  // --also: each run keeps its own items and its own gap, and the line names the run.
  const joined = mergeRuns([one, one].map((report, i) => ({ dir: `run${i + 1}`, report })));
  assert.deepEqual(joined.open.map((o) => [o.id, o.runs]), [["O-001", [1]], ["O-001", [2]]]);
  assert.deepEqual(joined.gaps, [1, 2].map((n) => `Run ${n}: ${one.gaps[0]}`));
  assert.match(render(joined), /^- O-001 \(cross-unit pass, prompt x001\): not answered\. No agent gave a resolution for this item, so it is still open\. Run 2\.$/m);
});

test("an item that round 1 left unresolved and round 2 did not answer keeps the facts of round 1", () => {
  const dir = audit({ passes: [["", { kind: "round1", findings: [], missing: [], resolutions: [{ id: "O-001", verdict: "unresolved", claim: "callers share the entry", decides: "the claims of the token", evidence: "src/a.py:3", packet: "x001" }] }]] });
  const first = path.join(dir, "report", "cross-unit.json");
  fs.mkdirSync(path.join(dir, "report", "r2"));
  fs.writeFileSync(path.join(dir, "report", "r2", "cross-unit.json"), JSON.stringify({ kind: "round2", after: [first], findings: [], missing: [], resolutions: [{ id: "O-001", verdict: "unanswered", packet: "x001" }] }));
  const r = build({ out: dir });
  assert.deepEqual(r.open, [{ id: "O-001", step: "round1", claim: "callers share the entry", decides: "the claims of the token", evidence: "src/a.py:3", not_answered: "round2" }]);
  assert.equal(r.status, "incomplete");
  assert.deepEqual(r.gaps, ["1 item has no answer (cross-unit pass, round 2 1): run the agents of those prompts again and merge again, then this report again."]);
  assert.match(render(r), /^- the claims of the token \(`src\/a\.py:3`\) Candidate: callers share the entry Not answered in the cross-unit pass, round 2\.$/m);
});

test("an item that a later round answers is not counted as unanswered; a closed item stays closed", () => {
  const two = (first, second) => {
    const dir = audit({ passes: [["", { kind: "round1", findings: [], missing: [], resolutions: [first] }]] });
    fs.mkdirSync(path.join(dir, "report", "r2"));
    fs.writeFileSync(path.join(dir, "report", "r2", "cross-unit.json"), JSON.stringify({ kind: "round2", after: [path.join(dir, "report", "cross-unit.json")], findings: [], missing: [], resolutions: [second] }));
    return build({ out: dir });
  };
  const answered = two({ id: "O-001", verdict: "unanswered", packet: "x001" }, { id: "O-001", verdict: "no-defect", reason: "read it", packet: "x001" });
  assert.deepEqual([answered.open, answered.gaps, answered.status], [[], [], "complete"]);
  const stillOpen = two({ id: "O-001", verdict: "unanswered", packet: "x001" }, { id: "O-001", verdict: "unresolved", claim: "c", decides: "a gateway fact", packet: "x001" });
  assert.deepEqual([stillOpen.open, stillOpen.gaps], [[{ id: "O-001", step: "round2", claim: "c", decides: "a gateway fact", evidence: "" }], []]);
  const closed = two({ id: "O-001", verdict: "no-defect", reason: "read it", packet: "x001" }, { id: "O-001", verdict: "unanswered", packet: "x001" });
  assert.deepEqual([closed.open, closed.gaps, closed.status], [[], [], "complete"]);
  const twice = two({ id: "O-001", verdict: "unanswered", packet: "x001" }, { id: "O-001", verdict: "unanswered", packet: "x003" });
  assert.deepEqual(twice.open, [{ id: "O-001", step: "round2", claim: "", decides: "", evidence: "", unanswered: true, packet: "x003" }]);
  assert.deepEqual(twice.gaps, ["1 item has no answer (cross-unit pass, round 2 1): run the agents of those prompts again and merge again, then this report again."]);
});

test("a conditional finding is ranked with the others and marked holds if; its fact is a fact for the owners with the finding id; a refuted one leaves", () => {
  const cond = (id, file, severity, verdict) => f(id, file, 1, severity, { holds_if: `the gateway does not strip the header for ${id}`, check: { verdict, severity, reason: "r" } });
  const dir = audit({ passes: [["", { kind: "round1", missing: [], resolutions: [], findings: [cond("X-1", "src/c.py", "high", "confirmed"), cond("X-2", "src/d.py", "medium", "refuted"), f("X-3", "src/e.py", 1, "medium", { check: { verdict: "confirmed" } })] }]] });
  const r = build({ out: dir });
  assert.deepEqual(r.findings.map((x) => [x.id, x.severity, x.holds_if]), [["F-1", "high", null], ["X-1", "high", "the gateway does not strip the header for X-1"], ["X-3", "medium", null]]);
  assert.deepEqual(r.refuted.map((x) => x.id).sort(), ["F-2", "X-2"]);
  assert.deepEqual(r.open.map((o) => [o.id, o.finding]), [["X-1", "X-1"]], "the refuted conditional is not a fact");
  const text = render(r);
  assert.match(text, /^high · conditional · confidence high · second check: confirmed · `src\/c\.py:1` · cross-unit pass · X-1$/m);
  assert.match(text, /^- \*\*Holds if:\*\* the gateway does not strip the header for X-1$/m);
  assert.match(text, /## Facts for the owners\n\n[^\n]*\n\n- the gateway does not strip the header for X-1 Decides the conditional finding X-1\.$/m);
});

/** Sets fields of report/findings.json of an audit directory. */
const setUnit = (dir, fields) => {
  const file = path.join(dir, "report", "findings.json");
  fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, "utf8")), ...fields }));
};
const run = (args) => require("node:child_process").spawnSync(process.execPath, [path.join(__dirname, "final-report.cjs"), ...args], { encoding: "utf8" });

test("--also: two runs of one repository give one report; a defect of both runs is one finding with both runs and the other id under also", () => {
  // Run 1: F-1 (shared), X-1 (only run 1). Run 2: R-1 is F-1 at a near line with another id, R-2 only run 2.
  const one = audit({ passes: [["", { kind: "round1", resolutions: [{ id: "O-1", verdict: "unresolved", claim: "c", decides: "a gateway fact" }], missing: [], findings: [f("X-1", "src/c.py", 1, "medium", checked)] }]] });
  const two = audit({ passes: [["", { kind: "round1", resolutions: [{ id: "O-7", verdict: "unresolved", claim: "c", decides: "A gateway  fact" }], missing: [], findings: [] }]] });
  setUnit(two, { findings: [f("R-1", "src/a.py", 12, "low", { title: "T F-1", check: { verdict: "confirmed", severity: "medium" } }), f("R-2", "src/d.py", 3, "high", checked), f("R-3", "src/b.py", 5, "low", { title: "T F-2", check: { verdict: "refuted", reason: "guarded too" } })] });
  const res = run(["--out", one, "--also", two]);
  assert.equal(res.status, 0, res.stderr);
  const r = JSON.parse(fs.readFileSync(path.join(one, "final.json"), "utf8"));
  assert.deepEqual(r.findings.map((x) => [x.id, x.severity, x.runs]), [["F-1", "high", [1, 2]], ["R-2", "high", [2]], ["X-1", "medium", [1]]]);
  assert.deepEqual(r.findings[0].also, ["R-1 (run 2, unit review)"]);
  assert.deepEqual(r.refuted.map((x) => [x.id, x.runs]), [["F-2", [1, 2]]], "refuted in both runs: one line");
  assert.equal(r.open.length, 1, "the same fact of two runs is one fact");
  assert.deepEqual(r.runs.map((x) => [x.run, x.dir, x.commit, x.model]), [[1, one, "abc", "m/x"], [2, two, "abc", "m/x"]]);
  assert.deepEqual(r.overlap, { all: 1, one: 2, some: 0 });
  assert.deepEqual(r.gaps, []);
  const text = fs.readFileSync(path.join(one, "FINAL-REPORT.md"), "utf8");
  assert.match(text, /^# Security audit: 3 findings in 2 runs$/m);
  assert.match(text, /^- Found by: all runs 1, only one run 2\.$/m);
  assert.match(text, /^- Run 2 \(`[^`]+`\): commit `abc`, model `m\/x`/m);
  assert.match(text, /^- Runs: run 1 F-1 confirmed; run 2 R-1 confirmed\.$/m);
  assert.doesNotMatch(text, /run the audit again into another directory/, "no advice to merge in a merged report");
});

test("--also: a finding confirmed in run 2 and refuted in run 1 stays in the findings with both verdicts; other commits are a gap; the gaps of each run have its number", () => {
  const one = audit({ failed: 1 });
  const two = audit({ passes: [["", { kind: "round1", findings: [], resolutions: [], missing: [] }]] });
  setUnit(two, { commit: "def", findings: [f("R-9", "src/b.py", 6, "medium", { title: "T F-2", check: { verdict: "confirmed" } })] });
  const res = run(["--out", one, "--also", two]);
  assert.equal(res.status, 3, res.stderr);
  const r = JSON.parse(fs.readFileSync(path.join(one, "final.json"), "utf8"));
  const kept = r.findings.find((x) => x.id === "R-9");
  assert.ok(kept, "the confirmed record is kept");
  assert.deepEqual(kept.runs, [1, 2]);
  assert.deepEqual(kept.verdicts, [{ run: 2, id: "R-9", verdict: "confirmed" }, { run: 1, id: "F-2", verdict: "refuted" }]);
  assert.deepEqual(r.refuted, []);
  assert.ok(r.gaps.includes("The runs audited different commits (run 1 abc, run 2 def): a finding of one run can be absent at the commit of another."));
  assert.ok(r.gaps.some((g) => /^Run 1: 1 units were not reviewed: u003/.test(g)));
  assert.ok(r.gaps.some((g) => /^Run 1: The cross-unit pass did not run\./.test(g)));
  const text = fs.readFileSync(path.join(one, "FINAL-REPORT.md"), "utf8");
  assert.match(text, /^- \*\*Warning:\*\* the runs audited different commits/m);
  assert.match(text, /^- Runs: run 2 R-9 confirmed; run 1 F-2 refuted\.$/m);
  // Bad arguments: the same directory twice, or a directory with no unit review.
  assert.equal(run(["--out", one, "--also", one]).status, 2);
  assert.equal(run(["--out", one, "--also", fs.mkdtempSync(path.join(os.tmpdir(), "final-"))]).status, 2);
});

test("without --also the output is the single-run report, with one line on how to merge a second run", () => {
  const dir = audit({ passes: [["", { kind: "round1", findings: [f("X-2", "src/c.py", 1, "medium", checked)], resolutions: [], missing: [] }]] });
  const res = run(["--out", dir]);
  assert.equal(res.status, 0, res.stderr);
  const r = build({ out: dir });
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dir, "final.json"), "utf8")), JSON.parse(JSON.stringify(r)));
  assert.equal(r.runs, undefined);
  assert.ok(r.findings.every((x) => x.runs === undefined && x.verdicts === undefined));
  const text = fs.readFileSync(path.join(dir, "FINAL-REPORT.md"), "utf8");
  assert.equal(text, render(r));
  assert.match(text, /^- For important code, run the audit again into another directory and merge: `final-report\.cjs --out <this dir> --also <other dir>`\.$/m);
  assert.doesNotMatch(text, /Found by|Runs:/);
});

test("the step line lists the steps in their order, separated by ;, with the dependency check before its reachability agents", () => {
  const dir = audit({ passes: [["variants", { kind: "variants", findings: [], resolutions: [], missing: [] }], ["deps", { kind: "advisories", findings: [], resolutions: [], missing: [] }], ["r2", { kind: "round2", findings: [], resolutions: [], missing: [] }], ["", { kind: "round1", findings: [], resolutions: [], missing: [] }]] });
  fs.mkdirSync(path.join(dir, "deps"));
  fs.writeFileSync(path.join(dir, "deps", "deps.json"), JSON.stringify({ packages: [], lockfiles: [] }));
  const line = render(build({ out: dir })).split("\n").find((l) => l.startsWith("- Steps:"));
  assert.match(line, /second check; cross-unit pass; cross-unit pass, round 2; variant search; dependency check; dependency reachability\./);
});

test("incomplete report with zero reviewed source units leads with coverage, notes completed dependency lookup, and avoids 'No finding.'", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "final-zero-"));
  fs.mkdirSync(path.join(dir, "report"));
  fs.writeFileSync(path.join(dir, "report", "findings.json"), JSON.stringify({
    commit: "abc",
    health: { model: "m/x", skill_version: "123", second_check: true },
    summary: { units: { total: 5, reviewed: 0, failed: 5 } },
    units: { failed: [{ id: "u001" }, { id: "u002" }, { id: "u003" }, { id: "u004" }, { id: "u005" }] },
    findings: [],
  }));
  fs.mkdirSync(path.join(dir, "deps"));
  fs.writeFileSync(path.join(dir, "deps", "deps.json"), JSON.stringify({ packages: [{ name: "lodash" }], lockfiles: [{ file: "package-lock.json", packages: 1 }] }));
  fs.mkdirSync(path.join(dir, "report", "round1"), { recursive: true });
  fs.writeFileSync(path.join(dir, "report", "round1", "cross-unit.json"), JSON.stringify({ kind: "round1", findings: [], resolutions: [], missing: [] }));

  const r = build({ out: dir });
  assert.equal(r.status, "incomplete");
  assert.deepEqual(r.coverage, { units_reviewed: 0, units_total: 5 });

  const text = render(r);
  const firstLine = text.split("\n")[0];
  assert.equal(firstLine, "# Security audit (INCOMPLETE) — 0 of 5 source units reviewed");
  assert.doesNotMatch(firstLine, /0 findings/);

  const statusIdx = text.indexOf("- Status: INCOMPLETE — 0 of 5 source units reviewed.");
  const depIdx = text.indexOf("- Dependency advisory lookup completed.");
  const findingsSummaryIdx = text.indexOf("- Findings 0 ");
  assert.ok(statusIdx > 0 && depIdx > statusIdx && findingsSummaryIdx > depIdx, "status and dependency completion appear before findings totals");

  const findingsSection = text.slice(text.indexOf("## Findings\n"));
  assert.doesNotMatch(findingsSection, /\bNo finding\./);
  assert.match(findingsSection, /No source unit was reviewed; source findings are unavailable\./);
});

test("--also: merged report with zero reviewed source units keeps status incomplete and omits '0 findings' headline", () => {
  const makeZero = () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "final-also-zero-"));
    fs.mkdirSync(path.join(dir, "report"));
    fs.writeFileSync(path.join(dir, "report", "findings.json"), JSON.stringify({
      commit: "abc",
      health: { model: "m/x", skill_version: "123", second_check: true },
      summary: { units: { total: 5, reviewed: 0, failed: 5 } },
      units: { failed: [{ id: "u001" }, { id: "u002" }, { id: "u003" }, { id: "u004" }, { id: "u005" }] },
      findings: [],
    }));
    fs.mkdirSync(path.join(dir, "report", "round1"), { recursive: true });
    fs.writeFileSync(path.join(dir, "report", "round1", "cross-unit.json"), JSON.stringify({ kind: "round1", findings: [], resolutions: [], missing: [] }));
    return dir;
  };
  const one = makeZero();
  const two = makeZero();
  const res = run(["--out", one, "--also", two]);
  assert.equal(res.status, 3, res.stderr);
  const r = JSON.parse(fs.readFileSync(path.join(one, "final.json"), "utf8"));
  assert.equal(r.status, "incomplete");
  assert.deepEqual(r.coverage, {
    runs: [
      { run: 1, units_reviewed: 0, units_total: 5 },
      { run: 2, units_reviewed: 0, units_total: 5 },
    ],
  });
  const text = fs.readFileSync(path.join(one, "FINAL-REPORT.md"), "utf8");
  assert.equal(text.split("\n")[0], "# Security audit (INCOMPLETE) — 0 of 5 source units reviewed in 2 runs");
  assert.match(text, /No source unit was reviewed; source findings are unavailable\./);
});
