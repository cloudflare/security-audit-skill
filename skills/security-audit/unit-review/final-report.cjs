#!/usr/bin/env node
"use strict";

/**
 * The final report of an audit: one ranked list of the findings of every step, with duplicates joined, the verdict of
 * the second check on each, the facts that the owners must check, and the gaps of the audit. It reads the outputs of
 * the other scripts and runs no agent. The report has four sections, in this order: Findings (confirmed, unclear, or
 * not checked; ranked by the severity of the second check when it has one), Primitives (with what each would need and
 * would give), Facts for the owners, and Refuted and not security (one line each, with the reason).
 *
 * Usage:
 *   node final-report.cjs --out <audit dir> [--repo <checkout>] [--also <audit dir>]...
 *
 *   --out <dir>    the audit directory: it holds report/findings.json of the merge, and each cross-unit.json and
 *                  deps/deps.json below it, at any depth. Writes <dir>/FINAL-REPORT.md and <dir>/final.json.
 *   --repo <dir>   the checkout: the locations that each finding cites are checked against it (gate.cjs
 *                  checkLocation). A finding with a bad location stays in the list, with a marker, and is a gap.
 *                  A file that is not in the checkout but is in a dependency source directory (deps.json
 *                  `sources.dir`) or a context repository of a pass (items.json `context`) is marked "in dependency
 *                  source", not bad.
 *   --also <dir>   (more than one time) another full audit of the same repository (UNIT-REVIEW.md, `Repeated
 *                  runs`). Run 1 is --out, run 2 and later are the --also directories in order. The report of each
 *                  run is built as above, and the runs are joined into one report in --out: one finding for each
 *                  defect (sameDefect), the higher-ranked record kept, with the run of each record (`runs`,
 *                  `verdicts`) and the other ids under `also`. A finding stays in the findings when one run confirmed
 *                  it and another refuted it. The gaps of each run have its number; runs of different commits are a
 *                  gap. The --also directories are only read. Run the report without --also to get run 1 alone again.
 *   --help         print this text
 *
 * Exit status: 0 the audit is complete. 3 the report is written, and it names gaps (units not reviewed, steps not
 * run, prompts without a reply, items without an answer, findings without a second check, by step, a lockfile that the dependency check could
 * not read, code that the checkout does not hold: plan.json `checkout`, except a shallow clone, which is a note). 2 bad arguments, or no merged unit review in --out.
 * The variant search is a gap when it did not run and a finding needs it (UNIT-REVIEW.md, `Variant search`: a confirmed
 * finding of medium or above, or an unchecked high or critical one). Else a step that did not run is listed as "not run".
 * A step whose script ran and wrote no prompt (its items.json has no packets) is listed as "ran, nothing to do", with
 * the reason that items.json gives, not as "not run".
 * With a scope (findings.json `scope`), a finding of a pass at a file outside it is not in the report; the header counts them.
 * The report also names the lenses (UNIT-REVIEW.md): the companion sections of the unit packets, from plan.json; the
 * history lens, or the reason that it did not run, from its items.json; the stated invariants of round 1.
 */

const fs = require("fs");
const path = require("path");
const gate = require("../diff-review/gate.cjs");
const units = require("./merge-units.cjs");
const planner = require("./plan-units.cjs");
const targetFiles = require("../target-files.cjs");
const crossUnit = require("./cross-unit.cjs");

const EXIT_GAPS = 3;
// The steps of a full audit, as `kind` of cross-unit.json (the dependency check also has deps.json).
const STEPS = [
  ["round1", "cross-unit pass", true],
  ["round2", "cross-unit pass, round 2", false],
  ["lifecycle", "lifecycle pass", false],
  ["entry", "entry-point pass", false],
  ["variants", "variant search", false],
  ["history", "history lens", false],
  ["advisories", "dependency reachability", false],
  ["dep-parsers", "dependency parsers", false],
  ["chains", "chain step", false],
];
const stepLabel = (kind) => (STEPS.find(([k]) => k === kind) || [null, kind || "pass"])[1];

/** The steps that ran, in the order of STEPS, separated by `;`; the dependency check before its reachability agents. */
function stepList(steps) {
  const ran = STEPS.filter(([k]) => steps.passes.includes(k)).map(([k, label]) => (k === "advisories" && steps.dependency_check ? `dependency check; ${label}` : label));
  const other = steps.passes.filter((k) => !STEPS.some(([x]) => x === k));
  if (steps.dependency_check && !steps.passes.includes("advisories")) ran.push("dependency check");
  return [...ran, ...other].join("; ") || "no pass";
}

function parseArgs(argv) {
  const opts = { out: null, repo: null, also: [], help: false };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--help" || argv[i] === "-h") return { ...opts, help: true };
    const key = { "--out": "out", "--repo": "repo", "--also": "also" }[argv[i]];
    if (!key || i + 1 >= argv.length) throw new Error(`unknown argument ${argv[i]}`);
    if (key === "also") opts.also.push(argv[i + 1]); else opts[key] = argv[i + 1];
    i += 1;
  }
  if (!opts.out) throw new Error("--out is required");
  const dirs = [opts.out, ...opts.also].map((d) => path.resolve(d));
  if (new Set(dirs).size !== dirs.length) throw new Error("--out and each --also must be different directories");
  return opts;
}

// A directory whose name starts with `_` or `.` is not read: it holds kept or discarded runs, not this audit.
const SKIP_DIRS = ["raw", "src", "node_modules", ".git", "plan", "agents"];

function walk(dir, name, depth = 0, out = [], skip = SKIP_DIRS) {
  if (depth > 5) return out;
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of entries) {
    const p = path.join(dir, e.name);
    if (e.isDirectory() && !skip.includes(e.name) && !/^[_.]/.test(e.name)) walk(p, name, depth + 1, out, skip);
    else if (e.isFile() && e.name === name) out.push(p);
  }
  return out;
}

const readJson = (file) => { try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch { return null; } };
const rank = (f) => gate.SEVERITIES.indexOf(f.severity) * 10 + gate.CONFIDENCES.indexOf(f.confidence);
// Of two findings that are one defect, a confirmed one wins, and a refuted or not-security one loses; else the higher severity wins.
const score = (x) => (units.isDismissed(x) ? 0 : x.check && x.check.verdict === "confirmed" ? 2 : 1);
const outranks = (a, b) => score(a) > score(b) || (score(a) === score(b) && rank(a) > rank(b));

/**
 * The lenses of the audit (UNIT-REVIEW.md): the companion sections of the unit packets (plan.json), the history lens
 * (items.json of kind history, and its pass), and the stated invariants of round 1 (items.json of kind round1).
 * Each is null when the audit has no record of it.
 */
function lenses(dir, passes) {
  const plans = walk(dir, "plan.json", 0, [], SKIP_DIRS.filter((d) => d !== "plan")).map(readJson).filter((p) => p && Array.isArray(p.units));
  const plan = plans.sort((a, b) => b.units.length - a.units.length)[0];
  const companions = plan && plan.units.some((u) => Array.isArray(u.companions))
    ? { units: plan.units.filter((u) => (u.companions || []).length).length, of: plan.units.filter((u) => u.packet).length } : null;
  const items = walk(dir, "items.json").map(readJson).filter((i) => i && Array.isArray(i.packets));
  const prompts = items.find((i) => i.kind === "history");
  const ran = passes.some((p) => p.data.kind === "history");
  const history = prompts ? { seeds: (prompts.history || {}).seeds || 0, prompts: prompts.packets.length, ran, reason: (prompts.history || {}).reason || null } : null;
  const round1 = items.find((i) => i.kind === "round1" && typeof i.invariants === "number");
  return { companions, history, invariants: round1 ? round1.invariants : null };
}

/** The lenses as one line of the report. A history lens that did not run is in the `Not run` or the `Ran, nothing to do` line. */
function lensText(l) {
  const parts = [l.companions ? `companion sections in ${l.companions.units} of ${l.companions.of} unit packets` : "companion sections: no record"];
  if (l.history && l.history.ran) parts.push(`history lens: ${l.history.seeds} commits in ${l.history.prompts} prompts`);
  else if (l.history && l.history.prompts) parts.push(`history lens: ${l.history.prompts} prompts written, no merged reply`);
  parts.push(l.invariants === null ? "stated invariants: no record" : `stated invariants: ${l.invariants} in round 1`);
  return parts.join("; ");
}

/** The findings of a unit review that are the main report: the merge with the most units, when there are more. */
function unitReport(dir) {
  const files = walk(dir, "findings.json").map((f) => [f, readJson(f)]).filter(([, d]) => d && d.summary && d.summary.units && Array.isArray(d.findings));
  if (!files.length) return null;
  files.sort((a, b) => b[1].summary.units.total - a[1].summary.units.total || b[1].findings.length - a[1].findings.length);
  return { file: files[0][0], data: files[0][1] };
}

function build(opts) {
  const unit = unitReport(opts.out);
  if (!unit) throw new Error(`no merged unit review (report/findings.json) in ${opts.out}`);
  // Older merges have no `kind`: take it from the name of the directory.
  const kindOf = (file) => { const d = path.basename(path.dirname(file)); return /r2|round2/.test(d) ? "round2" : /lifecycle/.test(d) ? "lifecycle" : /entry/.test(d) ? "entry" : /variant/.test(d) ? "variants" : /histor/.test(d) ? "history" : /parser/.test(d) ? "dep-parsers" : /dep/.test(d) ? "advisories" : /chain/.test(d) ? "chains" : "round1"; };
  const passes = walk(opts.out, "cross-unit.json").map((file) => ({ file, data: readJson(file) })).filter((p) => p.data && Array.isArray(p.data.findings))
    .map((p) => ({ ...p, data: { ...p.data, kind: p.data.kind || kindOf(p.file) } }));
  const depsFiles = walk(opts.out, "deps.json").map(readJson).filter((d) => d && Array.isArray(d.packages));
  const deps = depsFiles[0] || null;
  // The prompt indexes of the passes: a step whose script wrote no prompt ran with nothing to do.
  const itemsFiles = walk(opts.out, "items.json").map(readJson).filter((i) => i && Array.isArray(i.packets));
  // The directories that hold dependency sources or context repositories: a finding there is not in the checkout.
  const sources = [...new Set([...depsFiles.map((d) => d.sources && d.sources.dir),
    ...itemsFiles.flatMap((i) => (Array.isArray(i.context) ? i.context.map((c) => c && c.dir) : []))].filter((d) => typeof d === "string" && d))];

  // One list; a finding that is one defect with a finding that is already in it (merge-units.cjs sameDefect) is joined to it.
  const all = [];
  const add = (f, step) => {
    const twin = all.find((g) => units.sameDefect(g, f));
    const entry = { id: f.id, step, severity: f.severity, confidence: f.confidence, title: f.title, file: f.file, line: f.line, category: f.category,
      attacker: f.attacker, path: f.path, missing_control: f.missing_control, impact: f.impact, fix: f.fix, check: f.check || null, tracked: f.tracked || null, holds_if: f.holds_if || null };
    if (!twin) { all.push({ ...entry, also: [] }); return; }
    twin.also.push(`${entry.id} (${step})`);
    if (outranks(entry, twin)) Object.assign(twin, { ...entry, also: twin.also });
  };
  for (const f of unit.data.findings) add(f, "unit review");
  // A finding of a pass at a file outside the scope of the audit (plan-units.cjs --scope) is left out and counted: the
  // merge of the pass drops it (summary.out_of_scope), and this report drops it from a merge that did not. A finding in
  // a dependency source or a context repository stays.
  const scope = (Array.isArray(unit.data.scope) ? unit.data.scope : []).filter((x) => typeof x === "string").map((x) => x.replace(/^\.\//, "").replace(/\/+$/, "")).filter((x) => x && x !== ".");
  let outside = passes.reduce((n, p) => n + ((p.data.summary && Number(p.data.summary.out_of_scope)) || 0), 0);
  const outOfScope = (f) => scope.length > 0 && f.location !== "in-context" && !planner.inScope(String(f.file || "").replace(/^\.\//, ""), scope) && !gate.resolveInSources(sources, f.file);
  for (const p of passes) for (const f of p.data.findings) {
    if (outOfScope(f)) { outside += 1; continue; }
    add(f, (STEPS.find(([k]) => k === p.data.kind) || [null, p.data.kind || "pass"])[1]);
  }

  // The second check sets the severity of a finding when it gives one. A primitive and a refuted or not-security
  // finding leave the list of findings: each has a section of its own.
  const refuted = all.filter(units.isDismissed);
  const primitives = all.filter(units.isPrimitive);
  const findings = all.filter((f) => !units.isDismissed(f) && !units.isPrimitive(f))
    .map((f) => (f.check && gate.SEVERITIES.includes(f.check.severity) && f.check.severity !== f.severity ? { ...f, severity: f.check.severity, reported_severity: f.severity } : f));
  findings.sort((a, b) => rank(b) - rank(a) || (a.file < b.file ? -1 : 1));
  primitives.sort((a, b) => gate.SEVERITIES.indexOf(b.check.severity || b.severity) - gate.SEVERITIES.indexOf(a.check.severity || a.severity) || (a.file < b.file ? -1 : 1));

  // The cited file, line, and path references of each finding, against the checkout. No finding leaves the list.
  let location = null;
  if (opts.repo) {
    location = { ok: 0, soft: 0, dependency: 0, bad: 0 };
    for (const f of findings) {
      f.location_check = gate.checkLocation(opts.repo, f, sources);
      location[f.location_check.status] += 1;
    }
  }

  // Facts for the owners: the items that are still unresolved at the end. Round 2 asks round 1's unresolved items
  // again, so its answer replaces round 1's; one item for each id and claim.
  // The results are applied in round order: a pass comes after each earlier merge that it read (cross-unit.json
  // `after`: its --known and --unresolved files), so that a later no-defect closes an item that an earlier pass left
  // unresolved. Passes with no such link keep the order of the steps. One item for each id; a note (N-) has one for
  // each claim, and a candidate (C-) one for each pass and prompt.
  // An item that a pass asked and no agent answered (`unanswered`) closes nothing and replaces no answer: an earlier
  // unresolved record keeps its facts and gets the pass that did not answer; an earlier defect or no-defect stays.
  // Without an earlier answer the item is listed as not answered. Each such item is counted in a gap.
  const open = [];
  const final = new Map();
  const order = ["round1", "advisories", "round2", "dep-parsers", "lifecycle", "entry", "variants", "history", "chains"];
  const byFile = new Map(passes.map((p) => [path.resolve(p.file), p]));
  const depth = new Map();
  const depthOf = (p, seen = new Set()) => {
    if (depth.has(p)) return depth.get(p);
    if (seen.has(p)) return 0;
    seen.add(p);
    const before = (Array.isArray(p.data.after) ? p.data.after : []).map((f) => byFile.get(path.resolve(String(f)))).filter((q) => q && q !== p);
    const d = before.length ? 1 + Math.max(...before.map((q) => depthOf(q, seen))) : 0;
    depth.set(p, d);
    return d;
  };
  for (const p of [...passes].sort((a, b) => depthOf(a) - depthOf(b) || order.indexOf(a.data.kind) - order.indexOf(b.data.kind))) {
    for (const r of p.data.resolutions || []) {
      const key = /^C-/.test(r.id) ? `${p.data.kind} ${r.id} ${r.packet || ""}` : /^N-/.test(r.id) ? `${r.id} ${gate.cleanText(r.claim || "", 80)}` : r.id;
      const before = final.get(key);
      if (r.verdict === "unanswered" && before && before.verdict !== "unanswered") {
        if (before.verdict === "unresolved") final.set(key, { ...before, not_answered: p.data.kind });
        continue;
      }
      final.set(key, { ...r, step: p.data.kind });
    }
  }
  const silent = new Map();
  for (const r of final.values()) {
    if (r.verdict === "unresolved") open.push({ id: r.id, step: r.step, claim: r.claim || "", decides: r.decides || "", evidence: r.evidence || "", ...(r.not_answered ? { not_answered: r.not_answered } : {}) });
    else if (r.verdict === "unanswered") open.push({ id: r.id, step: r.step, claim: "", decides: "", evidence: "", unanswered: true, packet: r.packet || "" });
    const asked = r.verdict === "unanswered" ? r.step : r.verdict === "unresolved" ? r.not_answered : null;
    if (asked) silent.set(stepLabel(asked), (silent.get(stepLabel(asked)) || 0) + 1);
  }
  // A conditional finding stays in the findings; its outside fact is also a fact for the owners, with the finding id.
  for (const f of findings) if (f.holds_if) open.push({ id: f.id, step: f.step, claim: "", decides: f.holds_if, evidence: "", finding: f.id });
  const health = unit.data.health || {};
  const kinds = new Set(passes.map((p) => p.data.kind));
  const checked = Boolean(health.second_check) || all.some((f) => f.check);
  const gaps = [];
  if (unit.data.summary.units.failed) gaps.push(`${unit.data.summary.units.failed} units were not reviewed: ${(unit.data.units.failed || []).map((u) => u.id).join(", ")}.`);
  if (health.version_mismatch) gaps.push("The packets were planned with another version of the skill than the merge.");
  if (health.thin) gaps.push(`${health.thin_units} reviewers wrote almost nothing: check the model and the prompt.`);
  // Each finding of each step gets the second check (UNIT-REVIEW.md, `Second check of new findings`).
  const unchecked = all.filter((f) => !f.check);
  if (!checked) gaps.push("The second check did not run.");
  else if (unchecked.length) {
    const by = new Map();
    for (const f of unchecked) by.set(f.step, (by.get(f.step) || 0) + 1);
    gaps.push(`${unchecked.length} finding${unchecked.length === 1 ? " has" : "s have"} no second check (${[...by].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([step, n]) => `${step} ${n}`).join(", ")}): run the second check of each step, then this report again.`);
  }
  if (location && location.bad) gaps.push(`${location.bad} finding${location.bad === 1 ? " cites" : "s cite"} a file or line that does not exist.`);
  // A lockfile that gave no package: its dependencies are not checked.
  const unread = new Map();
  for (const d of depsFiles) for (const l of d.lockfiles || []) if (l && l.file && (l.error || l.packages === 0) && !unread.has(l.file)) unread.set(l.file, l.error || "");
  for (const [file, error] of unread) gaps.push(`The dependency check read no package from ${file}${error ? ` (${gate.cleanText(error, 200)})` : ""}.`);
  for (const d of depsFiles) for (const e of d.errors || []) gaps.push(`The dependency check is incomplete: ${gate.cleanText(String(e), 200).replace(/\.+$/, "")}.`);
  for (const [kind, label, required] of STEPS) if (required && !kinds.has(kind)) gaps.push(`The ${label} did not run.`);
  // The variant search is required when a finding of the steps before it needs one (UNIT-REVIEW.md, `Variant search`):
  // a confirmed finding of medium or above (or the --variant-severity of its script, items.json `severity`), or an
  // unchecked high or critical one. Without its merged pass it is a gap, also when its script ran before the finding.
  const floors = itemsFiles.filter((i) => i.kind === "variants").map((i) => i.severity).filter((x) => gate.SEVERITIES.includes(x));
  const floor = floors.length ? floors.reduce((a, b) => (gate.SEVERITIES.indexOf(b) < gate.SEVERITIES.indexOf(a) ? b : a)) : crossUnit.VARIANTS.severity;
  const needVariants = kinds.has("variants") ? [] : crossUnit.variantFindings(all.filter((x) => !["variant search", "chain step"].includes(x.step)), floor);
  if (needVariants.length) {
    const ids = needVariants.map((x) => x.id);
    gaps.push(`The variant search did not run: ${ids.length} finding${ids.length === 1 ? " needs" : "s need"} it (UNIT-REVIEW.md, Variant search): ${ids.slice(0, 10).join(", ")}${ids.length > 10 ? `, and ${ids.length - 10} more` : ""}.`);
  }
  // The code that the checkout does not hold (plan.json `checkout`, in findings.json of the merge).
  gaps.push(...planner.checkoutGaps(unit.data.checkout));
  for (const p of passes) if ((p.data.missing || []).length) gaps.push(`${p.data.missing.length} prompts of the ${p.data.kind} have no reply.`);
  if (silent.size) {
    const n = [...silent.values()].reduce((a, b) => a + b, 0);
    gaps.push(`${n} item${n === 1 ? " has" : "s have"} no answer (${[...silent].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([step, count]) => `${step} ${count}`).join(", ")}): run the agents of those prompts again and merge again, then this report again.`);
  }
  const lens = lenses(opts.out, passes);
  // A step with no merged pass either did not run, or its script ran and wrote no prompt (items.json with no packets):
  // it had nothing to do. The chain step has work only with two or more primitives.
  const notRun = [];
  const nothingToDo = [];
  for (const [k, label, required] of STEPS) {
    if (required || kinds.has(k) || (k === "variants" && needVariants.length)) continue;
    // Nothing to do only when no run of the script for this step wrote a prompt.
    const records = itemsFiles.filter((i) => i.kind === k);
    const empty = records.length && records.every((i) => !i.packets.length) ? records[0] : null;
    if (empty) {
      const reason = empty.reason || (empty.history && empty.history.reason) || (empty.chains && empty.chains.reason) || "no prompt";
      nothingToDo.push(`${label} (${gate.cleanText(reason, 200)})`);
    } else if (k !== "chains" || primitives.length >= 2) notRun.push(label);
  }
  if (!deps) notRun.push("dependency check");

  return {
    version: 1,
    status: gaps.length ? "incomplete" : "complete",
    coverage: { units_reviewed: Number(unit.data.summary.units.reviewed) || 0, units_total: Number(unit.data.summary.units.total) || 0 },
    commit: unit.data.commit || null, model: health.model || null, skill_version: health.skill_version || null,
    steps: { unit: unit.data.summary.units, second_check: checked, passes: [...kinds], dependency_check: Boolean(deps), not_run: notRun, nothing_to_do: nothingToDo },
    lenses: lens,
    ...(targetFiles.linkSummary(unit.data.symlinks) ? { symlinks: targetFiles.linkSummary(unit.data.symlinks) } : {}),
    // A shallow clone is a note, not a gap: the units read the worktree; only the optional history lens reads the history.
    ...(unit.data.checkout && unit.data.checkout.shallow === true ? { shallow: true } : {}),
    scope: { paths: scope, out_of_scope: outside },
    location_check: location,
    findings,
    primitives: primitives.map((f) => ({ id: f.id, step: f.step, title: f.title, file: f.file, line: f.line, severity: f.check.severity || f.severity, would_need: f.check.would_need || "", would_give: f.check.would_give || "", reason: f.check.reason || "" })),
    open,
    refuted: refuted.map((f) => ({ id: f.id, step: f.step, title: f.title, file: f.file, line: f.line, verdict: f.check.verdict, reason: f.check.reason || "", evidence: f.check.evidence || "" })),
    gaps,
    sources: { unit: path.relative(opts.out, unit.file), passes: passes.map((p) => path.relative(opts.out, p.file)) },
  };
}

/**
 * One report from the reports of repeated full audits of one repository (--also). `runs` is a list of { dir, report }
 * from build(); run 1 is the first. Each finding, primitive, and refuted record of each run joins a record of an earlier
 * run that is one defect (sameDefect), at most one record of each run; the higher-ranked record is kept. A group is in
 * the findings when one of its records is, in the primitives when its kept record is one, and refuted only when each
 * record is refuted or not security.
 */
function mergeRuns(runs) {
  const groups = [];
  runs.forEach(({ report }, i) => {
    const n = i + 1;
    const records = [
      ...report.findings.map((item) => ({ kind: "finding", item, key: item, verdict: item.check ? item.check.verdict : "not checked" })),
      ...report.primitives.map((item) => ({ kind: "primitive", item, key: { ...item, check: { verdict: "primitive" } }, verdict: "primitive" })),
      ...report.refuted.map((item) => ({ kind: "refuted", item, key: { ...item, check: { verdict: item.verdict } }, verdict: item.verdict })),
    ];
    for (const r of records) {
      const rec = { ...r, run: n };
      const twin = groups.find((g) => !g.members.some((m) => m.run === n) && units.sameDefect(g.kept.key, rec.key));
      if (!twin) { groups.push({ kept: rec, members: [rec] }); continue; }
      twin.members.push(rec);
      if (outranks(rec.key, twin.kept.key)) twin.kept = rec;
    }
  });
  // The id of the kept record for each record of a run: a fact for the owners names the finding that is kept.
  const keptId = new Map();
  for (const g of groups) for (const m of g.members) keptId.set(`${m.run} ${m.item.id}`, g.kept.item.id);
  const tagged = (s, n) => String(s).replace(/ \(/, ` (run ${n}, `);
  const entry = (g) => {
    const others = g.members.filter((m) => m !== g.kept).sort((a, b) => a.run - b.run);
    const also = [...(g.kept.item.also || []).map((a) => tagged(a, g.kept.run)),
      ...others.flatMap((m) => [`${m.item.id} (run ${m.run}, ${m.item.step})`, ...(m.item.also || []).map((a) => tagged(a, m.run))])];
    return { ...g.kept.item, run: g.kept.run, runs: [...new Set(g.members.map((m) => m.run))].sort((a, b) => a - b), also,
      verdicts: [g.kept, ...others].map((m) => ({ run: m.run, id: m.item.id, verdict: m.verdict })) };
  };
  const findings = [];
  const primitives = [];
  const refuted = [];
  for (const g of groups) {
    if (g.members.some((m) => m.kind === "finding")) {
      // A finding record is kept over a primitive or a refuted one of the same rank.
      if (g.kept.kind !== "finding") g.kept = g.members.filter((m) => m.kind === "finding").reduce((a, b) => (outranks(b.key, a.key) ? b : a));
      findings.push(entry(g));
    } else if (g.kept.kind === "primitive") primitives.push(entry(g));
    else refuted.push(entry(g));
  }
  findings.sort((a, b) => rank(b) - rank(a) || (a.file < b.file ? -1 : 1));
  primitives.sort((a, b) => gate.SEVERITIES.indexOf(b.severity) - gate.SEVERITIES.indexOf(a.severity) || (a.file < b.file ? -1 : 1));

  // Facts for the owners: one for each finding, text, or evidence file and claim.
  const norm = (t) => gate.cleanText(String(t || ""), 300).toLowerCase();
  const open = [];
  const seen = new Set();
  runs.forEach(({ report }, i) => {
    for (const o of report.open) {
      const item = o.finding ? { ...o, finding: keptId.get(`${i + 1} ${o.finding}`) || o.finding } : { ...o };
      const keys = [item.finding ? `finding ${item.finding}` : null, norm(item.decides || item.claim) ? `text ${norm(item.decides || item.claim)}` : null,
        item.claim && item.evidence ? `claim ${String(item.evidence).split(":")[0]} ${norm(item.claim)}` : null].filter(Boolean);
      const twin = open.find((x) => x.keys.some((k) => keys.includes(k)));
      if (twin) { if (!twin.item.runs.includes(i + 1)) twin.item.runs.push(i + 1); twin.keys.push(...keys); continue; }
      open.push({ keys, item: { ...item, runs: [i + 1] } });
    }
  });

  const info = runs.map(({ dir, report: r }, i) => ({ run: i + 1, dir, commit: r.commit, model: r.model, skill_version: r.skill_version, steps: r.steps, lenses: r.lenses, scope: r.scope, gaps: r.gaps, ...(r.symlinks ? { symlinks: r.symlinks } : {}), ...(r.shallow ? { shallow: true } : {}) }));
  const commits = [...new Set(info.map((x) => x.commit))];
  const gaps = [];
  if (commits.length > 1) gaps.push(`The runs audited different commits (${info.map((x) => `run ${x.run} ${x.commit || "not known"}`).join(", ")}): a finding of one run can be absent at the commit of another.`);
  for (const x of info) for (const g of x.gaps) gaps.push(`Run ${x.run}: ${g}`);
  let location = null;
  if (runs.some(({ report }) => report.location_check)) {
    location = { ok: 0, soft: 0, dependency: 0, bad: 0 };
    for (const f of findings) if (f.location_check) location[f.location_check.status] += 1;
  }
  const overlap = { all: 0, one: 0, some: 0 };
  for (const f of findings) overlap[f.runs.length === runs.length ? "all" : f.runs.length === 1 ? "one" : "some"] += 1;
  const same = (k) => { const v = [...new Set(info.map((x) => x[k]))]; return v.length === 1 ? v[0] : null; };
  return {
    version: 1,
    status: gaps.length ? "incomplete" : "complete",
    coverage: {
      runs: info.map((x) => ({
        run: x.run,
        units_reviewed: Number(x.steps.unit.reviewed) || 0,
        units_total: Number(x.steps.unit.total) || 0,
      })),
    },
    commit: commits.length === 1 ? commits[0] : null, model: same("model"), skill_version: same("skill_version"),
    runs: info, overlap, location_check: location,
    findings, primitives, open: open.map((o) => o.item), refuted, gaps,
    sources: { runs: runs.map(({ dir, report: r }, i) => ({ run: i + 1, dir, unit: r.sources.unit, passes: r.sources.passes })) },
  };
}

/** The header lines of the report of one run: commit, model, steps, lenses, scope. */
function runHeader(r, code) {
  const lines = [];
  lines.push(`- Commit ${r.commit ? code(r.commit) : "not known"}. Model ${r.model ? code(r.model) : "not recorded"}. Skill ${r.skill_version ? code(r.skill_version) : "not known"}.`);
  lines.push(`- Steps: unit review (${r.steps.unit.reviewed} of ${r.steps.unit.total} units); ${r.steps.second_check ? "second check" : "no second check"}; ${stepList(r.steps)}.`);
  if (r.steps.not_run.length) lines.push(`- Not run: ${r.steps.not_run.join("; ")}.`);
  if ((r.steps.nothing_to_do || []).length) lines.push(`- Ran, nothing to do (the script wrote no prompt): ${r.steps.nothing_to_do.join("; ")}.`);
  if (r.lenses) lines.push(`- Lenses: ${lensText(r.lenses)}.`);
  if (targetFiles.linkReport(r.symlinks)) lines.push(`- ${targetFiles.linkReport(r.symlinks)}.`);
  if (r.shallow) lines.push(`- ${planner.SHALLOW_NOTE}`);
  if (r.scope && r.scope.paths.length) lines.push(`- Scope: ${planner.scopeText(r.scope.paths, code)}. ${r.scope.out_of_scope ? `${r.scope.out_of_scope} finding${r.scope.out_of_scope === 1 ? "" : "s"} of the passes at a file outside the scope ${r.scope.out_of_scope === 1 ? "is" : "are"} not in this report.` : "No finding of a pass is outside it."}`);
  return lines;
}

/** The header of a merged report: one line for each run, the overlap, and a warning when the commits differ. */
function runsHeader(r, code) {
  const lines = [`- Found by: all runs ${r.overlap.all}, only one run ${r.overlap.one}${r.overlap.some ? `, some runs ${r.overlap.some}` : ""}.`];
  for (const x of r.runs) {
    const s = x.steps;
    lines.push(`- Run ${x.run} (${code(x.dir)}): commit ${x.commit ? code(x.commit) : "not known"}, model ${x.model ? code(x.model) : "not recorded"}, skill ${x.skill_version ? code(x.skill_version) : "not known"}. Steps: unit review (${s.unit.reviewed} of ${s.unit.total} units); ${s.second_check ? "second check" : "no second check"}; ${stepList(s)}.${s.not_run.length ? ` Not run: ${s.not_run.join("; ")}.` : ""}${x.scope && x.scope.paths.length ? ` Scope: ${x.scope.paths.map(code).join(", ")}.` : ""}`);
  }
  for (const x of r.runs) if (targetFiles.linkReport(x.symlinks)) lines.push(`- Run ${x.run}: ${targetFiles.linkReport(x.symlinks)}.`);
  for (const x of r.runs) if (x.shallow) lines.push(`- Run ${x.run}: ${planner.SHALLOW_NOTE}`);
  if (new Set(r.runs.map((x) => x.commit)).size > 1) lines.push("- **Warning:** the runs audited different commits. Read each finding at the commit of its run.");
  return lines;
}

/** The runs of a primitive or a refuted record of a merged report, with the other ids. */
const runsText = (x) => `Runs ${x.runs.join(", ")}${x.also.length ? `; also ${x.also.join(", ")}` : ""}.`;

/** The source-unit review coverage text for the headline and summary of a single or merged report. */
function coverageText(r, merged) {
  const fmt = (reviewed, total) => `${reviewed} of ${total} source unit${total === 1 ? "" : "s"} reviewed`;
  if (!merged) return fmt(Number(r.steps.unit.reviewed) || 0, Number(r.steps.unit.total) || 0);
  const first = r.runs[0].steps.unit;
  if (r.runs.every((x) => x.steps.unit.reviewed === first.reviewed && x.steps.unit.total === first.total)) {
    return fmt(Number(first.reviewed) || 0, Number(first.total) || 0);
  }
  return `source units reviewed per run: ${r.runs.map((x) => `run ${x.run} ${x.steps.unit.reviewed} of ${x.steps.unit.total}`).join(", ")}`;
}

function render(r) {
  const code = (t) => `\`${gate.cleanText(String(t), 300).replace(/`/g, "'")}\``;
  const count = Object.fromEntries(gate.SEVERITIES.map((s) => [s, r.findings.filter((f) => f.severity === s).length]));
  const primitives = r.primitives || [];
  const merged = Array.isArray(r.runs);
  const noSourceReviewed = merged ? r.runs.every((x) => (x.steps.unit.reviewed || 0) === 0) : (r.steps.unit.reviewed || 0) === 0;
  const coverage = coverageText(r, merged);
  const findingsPart = noSourceReviewed && !r.findings.length ? "" : `; ${r.findings.length} finding${r.findings.length === 1 ? "" : "s"}`;
  const headline = r.gaps.length
    ? `# Security audit (INCOMPLETE) — ${coverage}${findingsPart}${merged ? ` in ${r.runs.length} runs` : ""}`
    : `# Security audit: ${r.findings.length} finding${r.findings.length === 1 ? "" : "s"}${merged ? ` in ${r.runs.length} runs` : ""}`;
  const lines = [headline, ""];
  if (r.gaps.length) {
    lines.push(`- Status: INCOMPLETE — ${coverage}.`);
    const depDone = merged ? r.runs.every((x) => x.steps.dependency_check) : Boolean(r.steps.dependency_check);
    if (depDone) lines.push("- Dependency advisory lookup completed.");
  }
  const unclear = r.findings.filter((f) => f.check && f.check.verdict === "unclear").length;
  const unchecked = r.findings.filter((f) => !f.check).length;
  lines.push(`- Findings ${r.findings.length} (critical ${count.critical}, high ${count.high}, medium ${count.medium}, low ${count.low}${unclear ? `; ${unclear} with the second check unclear` : ""}${unchecked ? `; ${unchecked} not checked` : ""}). Primitives ${primitives.length}. Facts for the owners ${r.open.length}. Refuted and not security ${r.refuted.length}.`);
  lines.push(...(merged ? runsHeader(r, code) : runHeader(r, code)));
  if (r.location_check) {
    const l = r.location_check;
    lines.push(`- Location check against the checkout: ${l.ok} ok, ${l.soft} soft, ${l.bad} bad${l.dependency ? `, ${l.dependency} in dependency source` : ""}.`);
  }
  lines.push("- Each finding is a source claim of a model; the second check is a model too. Read the code at the cited line before you act.");
  // Two runs find different defects (UNIT-REVIEW.md, `Repeated runs`).
  if (!merged) lines.push("- For important code, run the audit again into another directory and merge: `final-report.cjs --out <this dir> --also <other dir>`.");
  lines.push("");
  if (r.gaps.length) { lines.push("## Gaps", "", ...r.gaps.map((g) => `- ${g}`), ""); }
  lines.push("## Findings", "");
  if (!r.findings.length) {
    if (noSourceReviewed) lines.push("No source unit was reviewed; source findings are unavailable.", "");
    else if (r.gaps.length) lines.push("No finding in the reviewed scope (audit incomplete — see Gaps).", "");
    else lines.push("No finding.", "");
  }
  r.findings.forEach((f, i) => {
    const verdict = f.check ? `second check: ${f.check.verdict}` : "not checked";
    lines.push(`### ${i + 1}. ${gate.md(f.title)}`, "", `${f.severity}${f.reported_severity ? ` (reported ${f.reported_severity})` : ""}${f.holds_if ? " · conditional" : ""} · confidence ${f.confidence} · ${verdict} · ${code(`${f.file}:${f.line}`)} · ${f.step} · ${f.id}`, "");
    if (f.holds_if) lines.push(`- **Holds if:** ${gate.md(f.holds_if)}`);
    const loc = f.location_check;
    if (loc && loc.status === "dependency") lines.push(`- Location: in dependency source (${code(loc.source)}), not in the checkout. Find the call in this repository before you act.`);
    else if (loc && loc.status !== "ok") lines.push(`- **Location check: ${loc.status}.** ${loc.problems.slice(0, 4).map((p) => gate.md(p)).join("; ")}${loc.problems.length > 4 ? `; and ${loc.problems.length - 4} more` : ""}.`);
    for (const [k, label] of [["attacker", "Attacker"], ["path", "Path"], ["missing_control", "Missing control"], ["impact", "Impact"], ["fix", "Fix"]]) if (f[k]) lines.push(`- ${label}: ${gate.md(f[k])}`);
    if (f.tracked) lines.push(`- Already tracked in the repository: ${gate.md(f.tracked)}.`);
    if (f.check) lines.push(`- Second check: ${units.checkText(f, code)}`);
    if (f.verdicts) lines.push(`- Runs: ${f.verdicts.map((v) => `run ${v.run} ${v.id} ${v.verdict}`).join("; ")}.`);
    if (f.also.length) lines.push(`- Also reported as: ${f.also.join(", ")}.`);
    lines.push("");
  });
  if (primitives.length) {
    lines.push("## Primitives", "", "The second check found each of these to be a real weakness that an attacker cannot exploit alone: it needs another defect or a condition. Fix it when the condition can come true.", "");
    for (const p of primitives) lines.push(`- ${p.id}: ${gate.md(p.title)} (${p.severity}, ${code(`${p.file}:${p.line}`)}, ${p.step}). Would need: ${gate.md(gate.cleanText(p.would_need || "not given", 300))}. Would give: ${gate.md(gate.cleanText(p.would_give || "not given", 300))}.${p.runs ? ` ${runsText(p)}` : ""}`);
    lines.push("");
  }
  if (r.open.length) {
    lines.push("## Facts for the owners", "", "Each item is a candidate that one fact outside what the agents could read decides: in a deployed setting, another service, or another repository. Check the fact; when it holds, the candidate is a defect.", "");
    for (const o of r.open) {
      if (o.unanswered) lines.push(`- ${gate.md(o.id)} (${gate.md(stepLabel(o.step))}${o.packet ? `, prompt ${gate.md(o.packet)}` : ""}): not answered. No agent gave a resolution for this item, so it is still open.${o.runs ? ` Run ${o.runs.join(", ")}.` : ""}`);
      else lines.push(o.finding ? `- ${gate.md(o.decides)} Decides the conditional finding ${o.finding}.` : `- ${gate.md(o.decides || o.claim)}${o.evidence ? ` (${code(o.evidence)})` : ""}${o.claim && o.decides ? ` Candidate: ${gate.md(gate.cleanText(o.claim, 300))}` : ""}${o.not_answered ? ` Not answered in the ${gate.md(stepLabel(o.not_answered))}.` : ""}`);
    }
    lines.push("");
  }
  if (r.refuted.length) {
    lines.push("## Refuted and not security", "", "The second check refuted each of these, or found no security effect. The checker is a model too: read the reason before you close one.", "");
    for (const f of r.refuted) lines.push(`- ${f.id}: ${gate.md(f.title)}. ${f.verdict}: ${gate.md(gate.cleanText(f.reason || "no reason given", 300))}${f.evidence ? ` (${code(f.evidence)})` : ""}${f.runs ? ` ${runsText(f)}` : ""}`);
    lines.push("");
  }
  const sources = merged ? r.sources.runs.flatMap((x) => [x.unit, ...x.passes].map((p) => `- run ${x.run}: ${path.join(x.dir, p)}`)) : [`- ${r.sources.unit}`, ...r.sources.passes.map((p) => `- ${p}`)];
  lines.push("## Sources", "", ...sources, "", "<sub>Automated review. It does not replace human review.</sub>");
  return `${lines.join("\n")}\n`;
}

function main(argv) {
  let opts;
  try { opts = parseArgs(argv); } catch (error) { process.stderr.write(`final-report: ${error.message}\n`); return 2; }
  if (opts.help) { process.stdout.write(fs.readFileSync(__filename, "utf8").split("*/")[0].replace(/^[\s\S]*?\/\*\*/, "").replace(/^ \* ?/gm, "")); return 0; }
  let r;
  try {
    // Repeated runs: the report of each run, then one report of all (mergeRuns). The --also directories are only read.
    r = opts.also.length ? mergeRuns([opts.out, ...opts.also].map((dir) => ({ dir, report: build({ ...opts, out: dir }) }))) : build(opts);
  } catch (error) { process.stderr.write(`final-report: ${error.message}\n`); return 2; }
  fs.writeFileSync(path.join(opts.out, "final.json"), `${JSON.stringify(r, null, 2)}\n`);
  fs.writeFileSync(path.join(opts.out, "FINAL-REPORT.md"), render(r));
  process.stderr.write(`final-report: ${r.runs ? `${r.runs.length} runs (found by all ${r.overlap.all}, by one ${r.overlap.one}${r.overlap.some ? `, by some ${r.overlap.some}` : ""}), ` : ""}${r.findings.length} findings, ${r.primitives.length} primitives, ${r.open.length} facts for the owners, ${r.refuted.length} refuted or not security, ${r.location_check ? `location ${r.location_check.ok} ok, ${r.location_check.soft} soft, ${r.location_check.bad} bad${r.location_check.dependency ? `, ${r.location_check.dependency} in dependency source` : ""}, ` : ""}${r.gaps.length ? `${r.gaps.length} GAPS` : "no gap"} (${path.join(opts.out, "FINAL-REPORT.md")})\n`);
  return r.gaps.length ? EXIT_GAPS : 0;
}

if (require.main === module) process.exitCode = main(process.argv.slice(2));

module.exports = { EXIT_GAPS, build, mergeRuns, parseArgs, render };
