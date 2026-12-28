#!/usr/bin/env node
"use strict";

/**
 * Merges the reviews of the units of an audit. Checks each reviewer output, then writes the findings, the report,
 * and the baseline. The next audit and diff review mode read the baseline.
 *
 * Usage:
 *   node merge-units.cjs --plan <plan.json> --results <dir> --out <dir> [options]
 *
 *   --model <id>        the model of the reviewers, when they were not started by delegate/run-agents.cjs (it records it)
 *   --effort <level>    their reasoning effort, in the same case
 *   --results <dir>     one reviewer output for each unit that has a packet: <unit>.json, <unit>.txt, or <unit>.md.
 *                       A second --results is a second pass of all or some units (UNIT-REVIEW.md); its findings
 *                       merge with the first, one finding for each place.
 *                       (the JSON object, text that contains it, or the agent CLI's JSON or stream-JSON envelope)
 *   --repo <dir>        checkout; the location of each finding is checked against it
 *   --baseline <file>   the baseline that plan-units.cjs got: the findings of the units that are still current
 *                       are carried over, and a finding that a reviewer saw again keeps its id
 *   --sarif <file>      SARIF 2.1.0
 *   --show-low <c>      high | medium | low: the confidence that a `low` finding needs for its whole description
 *                       in the report (default high). A `low` finding below it has one line in the report.
 *                       findings.json, the baseline, and the SARIF file hold every finding whole.
 *   --check-packets <dir>  second check, step 1: also write one prompt for each group of findings to check
 *                       (check-001.md, check-002.md, ...). Give each prompt to one read-only agent.
 *   --verdicts <dir>    second check, step 2: the checker outputs, one for each prompt: check-001.json (or .txt, .md)
 *   --check-severity <s>  critical | high | medium | low: the lowest severity that is checked (default high; a full
 *                       audit gives low, so that every finding is checked). Give the same value in the two steps: an
 *                       output without a prompt in step 2 is an error.
 *   --check-instructions <file>  the checker's instructions (default: verify.md beside this script)
 *   --help              print this text
 *
 * Output: <out>/findings.json, <out>/report.md, <out>/baseline.json.
 * Second check: run the merge with --check-packets, run the checkers, then run the same merge with --verdicts in
 * the place of --check-packets. The ids of the findings are the same in the two runs. Each checked finding gets
 * the verdict (confirmed, primitive, refuted, not-security, or unclear), the reason, the facts that the checker
 * wrote, and the checker's severity in the report, in findings.json, and in the baseline. A primitive or a refuted
 * or not-security finding leaves the main list of the report, and the report lists it in a section of its own;
 * findings.json and the baseline keep every finding. A finding that is carried over keeps the verdict of the
 * last audit and is not checked again. A checker output that is missing or malformed changes no finding: the
 * report gives the number of findings without a verdict.
 * When the plan has no packet (every unit is current), --results is not read: the merge carries the findings over
 * and writes a baseline for the commit of the plan.
 * Exit status: 0 all units merged. 3 at least one unit has no usable output: the other units are merged, and the
 * files of that unit are not in the baseline, so the next audit reviews them again. Also 3 when a second pass has a
 * reply that is not usable, or no reply for any unit: the first pass is merged, and the report names the pass and the
 * units (findings.json `units.second_pass_failed` and `units.second_pass_empty`). A unit without a file in a second pass
 * that has replies is not an error: the pass can be of some units. 2 bad arguments, plan, or baseline, or a second
 * --results that is not a directory.
 * A missing or malformed output is never read as "no findings".
 *
 * Text from a reviewer is data. It is length-limited and escaped before it is written to the report.
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const classes = require("../attack-classes.cjs");
const gate = require("../diff-review/gate.cjs");
const { SHALLOW_NOTE, checkoutGaps, scopeParts, scopeText } = require("./plan-units.cjs");
const targetFiles = require("../target-files.cjs");

const BASELINE_VERSION = 1;
const EXIT_UNITS_MISSING = 3;
const LIMITS = Object.freeze({
  resultBytes: 8 * 1024 * 1024, leadsPerUnit: 30, openPerUnit: 15, leadLines: 3, noteChars: 6000, reportNoteChars: 1500, reportNotes: 80, reportFindings: 200, reportLeads: 60,
  checkFindings: 10,        // findings in one prompt of the second check
  threatModelBytes: 60000,  // a longer threat model file is not put into a check prompt: the prompt names the file
});
// The fields of a finding that the checker gets. The id is added.
const CHECK_FIELDS = ["title", "severity", "confidence", "category", "file", "line", "attacker", "path", "missing_control", "impact", "threat_model_conflict", "holds_if"];
const FINDING_ID = gate.KNOWN_ID;
// The baseline keeps the whole description of a finding, so that the report of a later audit that carries it over is complete.
const BASELINE_FIELDS = ["id", "file", "line", "category", "cwe", "title", "severity", "confidence", "attacker", "path", "missing_control", "impact", "fix",
  "threat_model_refs", "threat_model_conflict", "holds_if", "first_seen", "check"];
const COMMIT = /^[0-9a-f]{7,64}$/;
// The verdicts of the second check (verify.md), and the facts that the checker writes before each verdict.
const CHECK_VERDICTS = ["confirmed", "primitive", "refuted", "not-security", "unclear"];
const CHECK_FACTS = ["input_controller", "before", "gain", "preconditions", "would_need", "would_give"];
const BLAST_RADIUS = ["other-tenants", "other-users", "own", "none"];
const READ_CHECK = Object.freeze({ verdicts: CHECK_VERDICTS, fields: CHECK_FACTS, radius: BLAST_RADIUS });
// A finding with one of these verdicts is not in the main list of a report: the report gives it one line with the reason.
const DISMISSED = ["refuted", "not-security"];
const isDismissed = (f) => Boolean(f.check) && DISMISSED.includes(f.check.verdict);
const isPrimitive = (f) => Boolean(f.check) && f.check.verdict === "primitive";

// When two findings are one defect (sameDefect). Every join of findings from two agents or two steps uses it.
const JOIN = Object.freeze({ lines: 3, categoryLines: 15, overlap: 0.7 });
const STOP_WORDS = new Set(("a an and are as at be by can for from in into is it its no not of on or that the this to via when with without").split(" "));
/** The content words of a title: lower case, without punctuation and stop words. */
const titleWords = (title) => String(title || "").toLowerCase().split(/[^a-z0-9]+/).filter((w) => w && !STOP_WORDS.has(w));
/**
 * Two findings are one defect when they are in the same file and (a) their lines are within JOIN.lines, their
 * categories do not differ, and not both have a confirmed second check of their own (two checkers confirmed two
 * defects), or (b) their titles have the same content words in the same order, or (c) their lines are within
 * JOIN.lines (any category), or they have the same category and their lines are within JOIN.categoryLines, and the
 * content words of one title hold at least JOIN.overlap of the content words of the other.
 */
function sameDefect(a, b) {
  if (!a || !b || a.file !== b.file) return false;
  const apart = Math.abs((a.line || 0) - (b.line || 0));
  const confirmed = (f) => Boolean(f.check) && f.check.verdict === "confirmed";
  const otherCategory = Boolean(a.category && b.category && a.category !== b.category);
  if (apart <= JOIN.lines && !otherCategory && !(confirmed(a) && confirmed(b))) return true;
  const wa = titleWords(a.title);
  const wb = titleWords(b.title);
  if (wa.length && wa.join(" ") === wb.join(" ")) return true;
  // Categories are free text: two names of one defect at the same place differ ("access-control-bypass" and
  // "route-admission-bypass"). Within JOIN.lines the titles decide; further apart the category must also match.
  const near = apart <= JOIN.lines || (Boolean(a.category) && a.category === b.category && apart <= JOIN.categoryLines);
  if (!near || !wa.length || !wb.length) return false;
  const sb = new Set(wb);
  const shared = new Set(wa.filter((w) => sb.has(w))).size;
  return shared / Math.min(new Set(wa).size, sb.size) >= JOIN.overlap;
}

function parseArgs(argv) {
  const opts = { plan: null, results: [], out: null, repo: null, baseline: null, sarif: null, showLow: "high", help: false,
    checkPackets: null, verdicts: null, checkSeverity: "high", checkInstructions: null };
  const values = { "--model": "model", "--effort": "effort", "--plan": "plan", "--results": "results", "--out": "out", "--repo": "repo", "--baseline": "baseline", "--sarif": "sarif", "--show-low": "showLow",
    "--check-packets": "checkPackets", "--verdicts": "verdicts", "--check-severity": "checkSeverity", "--check-instructions": "checkInstructions" };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--help" || argv[i] === "-h") return { ...opts, help: true };
    if (!values[argv[i]]) throw new Error(`unknown argument ${argv[i]}`);
    if (i + 1 >= argv.length) throw new Error(`${argv[i]} needs a value`);
    if (argv[i] === "--results") opts.results.push(argv[i + 1]); else opts[values[argv[i]]] = argv[i + 1];
    i += 1;
  }
  if (!opts.results.length) opts.results = null;
  for (const key of ["plan", "results", "out"]) if (!opts[key]) throw new Error(`--${key} is required`);
  if (!gate.CONFIDENCES.includes(opts.showLow)) throw new Error(`--show-low: one of ${gate.CONFIDENCES.join(", ")}`);
  if (!gate.SEVERITIES.includes(opts.checkSeverity)) throw new Error(`--check-severity: one of ${gate.SEVERITIES.join(", ")}`);
  if (opts.checkPackets && opts.verdicts) throw new Error("--check-packets and --verdicts are two steps: give one of them");
  return opts;
}

function readJson(file, what) {
  let data;
  try { data = JSON.parse(fs.readFileSync(file, "utf8")); } catch (error) { throw new Error(`cannot read ${what} ${file} (${error.code || "not JSON"})`); }
  if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error(`${what} ${file} is not a JSON object`);
  return data;
}

function readText(file, what) {
  try { return fs.readFileSync(file, "utf8"); } catch (error) { throw new Error(`cannot read ${what} ${file} (${error.code || "error"})`); }
}

/** The review of one unit: { findings, leads, notes, rejected } or { error }. */
function readUnit(dir, unit) {
  const file = [".json", ".txt", ".md"].map((ext) => path.join(dir, `${unit.id}${ext}`)).find((f) => fs.existsSync(f));
  if (!file) return { error: "no output", absent: true };
  if (fs.statSync(file).size > LIMITS.resultBytes) return { error: "output above the size limit" };
  let review;
  try { review = gate.extractReview(fs.readFileSync(file, "utf8")); } catch (error) {
    if (error instanceof gate.OutputError) return { error: error.message };
    throw error;
  }
  const out = { findings: [], leads: [], open: [], notes: typeof review.notes === "string" ? gate.cleanText(review.notes, LIMITS.noteChars) : "", rejected: 0 };
  // One finding that does not match the contract must not remove the other findings of the unit.
  for (const finding of review.findings) {
    try {
      const [clean] = gate.normaliseReview({ findings: [finding] }).findings;
      if (typeof finding.previous === "string" && FINDING_ID.test(finding.previous)) clean.previous = finding.previous;
      out.findings.push(clean);
    } catch (error) {
      if (!(error instanceof gate.OutputError)) throw error;
      out.rejected += 1;
    }
  }
  // A reply whose every finding fails the contract is not a review: an agent with another output schema (a
  // specialist agent of the harness, for example) gives such a reply. The unit is not reviewed, and is run again.
  if (review.findings.length && !out.findings.length) {
    return { error: `every finding of the output (${review.findings.length}) fails the output contract (another output schema: use the generic agent type and the prompt of the packet)` };
  }
  for (const lead of (Array.isArray(review.leads) ? review.leads : []).slice(0, LIMITS.leadsPerUnit)) {
    if (!lead || typeof lead !== "object" || typeof lead.file !== "string" || typeof lead.question !== "string") continue;
    const line = Number.isInteger(lead.line) && lead.line > 0 ? lead.line : null;
    out.leads.push({ file: gate.cleanText(lead.file, 400).replace(/^\.\//, ""), line, question: gate.cleanText(lead.question, 600), from: unit.id });
  }
  // A candidate that the reviewer held back because a fact that it could not read decides it. The cross-unit pass
  // (cross-unit.cjs) resolves these.
  for (const item of (Array.isArray(review.open) ? review.open : []).slice(0, LIMITS.openPerUnit)) {
    if (!item || typeof item !== "object" || typeof item.claim !== "string" || typeof item.decides !== "string") continue;
    const line = Number.isInteger(item.line) && item.line > 0 ? item.line : null;
    out.open.push({ file: typeof item.file === "string" ? gate.cleanText(item.file, 400).replace(/^\.\//, "") : "", line,
      claim: gate.cleanText(item.claim, 600), decides: gate.cleanText(item.decides, 600), look: typeof item.look === "string" ? gate.cleanText(item.look, 400) : "", from: unit.id });
  }
  return out;
}

/**
 * A finding of the baseline as a finding of this audit, or null when the entry is not a finding. The baseline is
 * input data: an entry gets the same checks and limits as a reviewer output.
 */
function carriedFinding(entry, unit) {
  let clean;
  try { [clean] = gate.normaliseReview({ findings: [entry] }).findings; } catch (error) {
    if (error instanceof gate.OutputError) return null;
    throw error;
  }
  delete clean.change; // a field of diff review
  if (typeof entry.id === "string" && FINDING_ID.test(entry.id)) clean.id = entry.id;
  // The verdict of the second check of the last audit. It gets the checks and limits of a checker output.
  if (entry.check !== null && typeof entry.check === "object" && !Array.isArray(entry.check)) {
    const read = gate.readVerdicts(JSON.stringify({ verdicts: [{ ...entry.check, id: "x" }] }), READ_CHECK);
    if (read.byId && read.byId.get("x")) clean.check = read.byId.get("x");
  }
  return { ...clean, unit, carried: true };
}

/** What is missing from the second passes of findings.json `units`, one sentence for each pass. Empty when nothing is. `text` escapes a reason. */
function secondPassGaps(units, text = gate.md) {
  const failed = Array.isArray(units.second_pass_failed) ? units.second_pass_failed : [];
  const empty = Array.isArray(units.second_pass_empty) ? units.second_pass_empty : [];
  const gaps = empty.map((p) => `Pass ${p.pass} has no reply for any unit (\`${gate.cleanText(p.dir, 400).replace(/`/g, "'")}\`): check the directory, or run the reviewers of that pass again.`);
  for (const pass of [...new Set(failed.map((u) => u.pass))].sort((a, b) => a - b)) {
    const list = failed.filter((u) => u.pass === pass);
    gaps.push(`Pass ${pass} has no usable reply for ${list.length} unit${list.length === 1 ? "" : "s"}: ${list.map((u) => `${u.id} (${text(u.reason)})`).join(", ")}. Run the reviewer of that pass again for ${list.length === 1 ? "it" : "them"}.`);
  }
  return gaps;
}

/** The groups of the second check: the findings at or above the severity that have no verdict yet, in the order of the report. */
function checkGroups(findings, severity) {
  const list = findings.filter((f) => !f.check && gate.SEVERITIES.indexOf(f.severity) >= gate.SEVERITIES.indexOf(severity));
  const groups = [];
  for (let i = 0; i < list.length; i += LIMITS.checkFindings) {
    groups.push({ name: `check-${String(groups.length + 1).padStart(3, "0")}`, findings: list.slice(i, i + LIMITS.checkFindings) });
  }
  return groups;
}

/**
 * The threat model part of a check prompt. The file is read from the checkout when it is the file of the plan. A
 * symbolic link is followed only when the plan accepted links (plan-units.cjs --accept-symlinks).
 */
function checkThreatModel(plan, repo) {
  const tm = plan.threat_model;
  if (!tm || typeof tm.path !== "string") return "The repository has no threat model file.";
  const name = `\`${gate.cleanText(tm.path, 400).replace(/`/g, "'")}\``;
  const read = repo ? targetFiles.readTarget(repo, tm.path, { maxBytes: LIMITS.threatModelBytes, acceptLinks: targetFiles.linksAccepted(plan) }) : {};
  if (read.text !== undefined) {
    const text = read.text;
    if (crypto.createHash("sha256").update(text).digest("hex") === tm.sha256) {
      const longest = (text.match(/^`{3,}/gm) || []).reduce((n, run) => Math.max(n, run.length), 2);
      const fence = "`".repeat(longest + 1);
      return `The threat model of the repository is the file ${name}:\n\n${fence}markdown\n${text.trim()}\n${fence}`;
    }
  }
  return `The threat model of the repository is the file ${name}. Read it before you decide.`;
}

/** The prompt for one checker: its instructions, then the findings of one group and the threat model. */
function renderCheckPacket(instructions, plan, group, repo) {
  const rows = group.findings.map((f) => ({ id: f.id, ...Object.fromEntries(CHECK_FIELDS.filter((k) => f[k] !== undefined && f[k] !== "").map((k) => [k, f[k]])) }));
  const quote = (x) => `\`${gate.cleanText(String(x), 400).replace(/`/g, "'")}\``;
  const { include, exclude } = scopeParts(Array.isArray(plan.scope) ? plan.scope : []);
  const scope = `${include.length
    ? `the director${include.length === 1 ? "y" : "ies"} ${include.map(quote).join(", ")} of this repository`
    : "this repository"}${exclude.length ? ` except ${exclude.map(quote).join(", ")}` : ""}`;
  return `${classes.withParts(instructions.trim(), { MARKER: gate.CHECK_MARKER }, path.join(__dirname, ".."))}\n\n${gate.CHECK_MARKER}\n\nThe audit read ${scope}.\n\n${JSON.stringify(rows, null, 1)}\n\n${checkThreatModel(plan, repo)}\n\nCheck the findings now. Reply with the JSON object only.\n`;
}

/** Puts the verdicts of the checker outputs on the findings of the groups. Returns the counts for the summary. */
function applyVerdicts(dir, groups) {
  const counts = { checked: 0, ...Object.fromEntries(CHECK_VERDICTS.map((v) => [v, 0])), missing: 0, outputs_missing: [] };
  for (const group of groups) {
    const file = [".json", ".txt", ".md"].map((ext) => path.join(dir, `${group.name}${ext}`)).find((f) => fs.existsSync(f));
    let read = { error: "no output" };
    if (file && fs.statSync(file).size > LIMITS.resultBytes) read = { error: "output above the size limit" };
    else if (file) read = gate.readVerdicts(fs.readFileSync(file, "utf8"), READ_CHECK);
    if (read.error) counts.outputs_missing.push({ name: group.name, reason: gate.cleanText(read.error, 200) });
    for (const f of group.findings) {
      counts.checked += 1;
      // Only a verdict for a finding of the group counts: a verdict for another id matches nothing.
      const row = read.byId ? read.byId.get(f.id.toLowerCase()) : null;
      if (!row) { counts.missing += 1; continue; }
      counts[row.verdict] += 1;
      f.check = row;
    }
  }
  // An output without a prompt in this run: the options differ from those of the run that wrote the prompts, or the
  // output is from an earlier audit. Its verdicts would be lost without a word, so this is an error.
  const names = new Set(groups.map((group) => group.name));
  const extra = (fs.existsSync(dir) ? fs.readdirSync(dir) : []).map((name) => /^(check-\d{3,})\.(json|txt|md)$/.exec(name))
    .filter((match) => match && !names.has(match[1])).map((match) => match[1]).sort();
  if (extra.length) {
    throw new Error(`--verdicts holds an output for ${extra[0]}${extra.length > 1 ? ` and ${extra.length - 1} more` : ""}, and this run has ${groups.length > 1 ? `only ${groups.length} prompts` : groups.length ? "only 1 prompt" : "no prompt"}: `
      + "give the --check-severity and the other options of the run that wrote the prompts, and remove the outputs of an earlier audit");
  }
  return counts;
}

function countLines(file) {
  const data = fs.readFileSync(file);
  let lines = 0;
  for (let i = 0; i < data.length; i += 1) if (data[i] === 10) lines += 1;
  return data.length > 0 && data[data.length - 1] !== 10 ? lines + 1 : lines;
}

function merge(opts) {
  const plan = readJson(opts.plan, "plan");
  if (!Array.isArray(plan.units) || !plan.files || typeof plan.files !== "object") throw new Error(`${opts.plan} is not a plan: no \`units\` or no \`files\``);
  const old = opts.baseline ? readJson(opts.baseline, "baseline") : null;
  if (old && (typeof old.files !== "object" || !Array.isArray(old.findings))) throw new Error(`${opts.baseline} is not a baseline`);
  const carriedUnits = plan.units.filter((u) => !u.packet);
  if (carriedUnits.length && !old) throw new Error(`${carriedUnits.length} units of the plan have no packet: give the baseline of the plan with --baseline`);

  const units = { total: plan.units.length, reviewed: [], carried: carriedUnits.map((u) => u.id), failed: [] };
  const notes = [];
  const leads = [];
  const open = [];
  let findings = [];
  let rejected = 0;
  const passes = { second: 0, failed: [], empty: new Set() };
  const toReview = plan.units.filter((u) => u.packet);
  // A later --results directory with no reply for any unit is not a pass of some units: the reviewers failed, or it is another directory.
  if (toReview.length) opts.results.slice(1).forEach((dir, i) => {
    if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) throw new Error(`--results ${dir} is not a directory`);
    passes.empty.add(i + 2);
  });
  for (const unit of toReview) {
    // The first --results directory is the review of every unit. A later one is a second pass, of all or some units.
    const [first, ...later] = opts.results.map((dir) => readUnit(dir, unit));
    later.forEach((r, i) => {
      if (!r.absent) passes.empty.delete(i + 2);
      if (r.error && !r.absent) passes.failed.push({ id: unit.id, pass: i + 2, reason: gate.cleanText(r.error, 200) });
    });
    if (first.error) { units.failed.push({ id: unit.id, files: unit.files.length, reason: gate.cleanText(first.error, 200) }); continue; }
    units.reviewed.push(unit.id);
    const reviews = [first, ...later.filter((r) => !r.error)];
    if (reviews.length > 1) passes.second += 1;
    reviews.forEach((review, n) => {
      rejected += review.rejected;
      if (review.notes) notes.push({ unit: n ? `${unit.id}` : unit.id, text: n ? `(pass ${n + 1}) ${review.notes}` : review.notes });
      for (const lead of review.leads) leads.push({ ...lead, unit: (plan.files[lead.file] || {}).unit || null });
      open.push(...review.open);
      for (const f of review.findings) {
        delete f.change; // a field of diff review
        f.unit = unit.id;
        if (!unit.files.includes(f.file)) f.outside_unit = true;
        findings.push(f);
      }
    });
  }
  if (passes.failed.length) units.second_pass_failed = passes.failed;
  if (passes.empty.size) units.second_pass_empty = [...passes.empty].map((pass) => ({ pass, dir: opts.results[pass - 1] }));
  const failed = new Set(units.failed.map((u) => u.id));
  const carried = new Set(units.carried);
  if (old) {
    for (const entry of old.findings) {
      const now = entry !== null && typeof entry === "object" && typeof entry.file === "string"
        && Object.prototype.hasOwnProperty.call(plan.files, entry.file) ? plan.files[entry.file] : null;
      if (!now || !carried.has(now.unit)) continue;
      const f = carriedFinding(entry, now.unit);
      if (f) findings.push(f);
      else rejected += 1;
    }
  }
  for (const f of findings) {
    if (!opts.repo) { f.location = "unchecked"; continue; }
    const real = gate.resolveInRepo(opts.repo, f.file);
    f.location = !real ? "no-such-file" : f.line <= countLines(real) ? "ok" : "line-out-of-range";
  }
  findings = gate.dedupe(findings);
  // Two passes word and classify one defect differently: one finding for each defect (sameDefect), with the higher severity.
  if (opts.results.length > 1) {
    const kept = [];
    for (const f of [...findings].sort((a, b) => gate.SEVERITIES.indexOf(b.severity) - gate.SEVERITIES.indexOf(a.severity))) {
      const twin = kept.find((k) => sameDefect(k, f));
      if (twin) twin.also = [...(twin.also || []), gate.cleanText(f.title, 200)]; else kept.push(f);
    }
    findings = kept;
  }
  const order = (f) => gate.SEVERITIES.indexOf(f.severity) * 10 + gate.CONFIDENCES.indexOf(f.confidence);
  findings.sort((a, b) => order(b) - order(a) || (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
  // The id of a finding stays the same from audit to audit while its file, category, and title stay the same.
  const commitOf = (value) => (typeof value === "string" && COMMIT.test(value) ? value : null);
  const firstSeen = new Map((old ? old.findings : []).filter((f) => f !== null && typeof f === "object" && typeof f.id === "string")
    .map((f) => [f.id, commitOf(f.first_seen) || commitOf(old.commit)]));
  // A reviewer can give the id of a finding of the last audit that it saw again (`previous`). The id is kept when the
  // last audit had that finding in a file of the same unit, and only for one finding.
  const reviewed = new Set(units.reviewed);
  const again = new Map();
  for (const k of old ? old.findings : []) {
    const now = k && typeof k.file === "string" ? plan.files[k.file] : null;
    if (now && reviewed.has(now.unit) && typeof k.id === "string" && FINDING_ID.test(k.id)) again.set(k.id, { ...k, unit: now.unit });
  }
  const used = new Set(findings.filter((f) => f.carried && f.id).map((f) => f.id));
  // When two findings give the same id, the one with the category of the old finding keeps it, then the first in the order of the report.
  const claims = findings.filter((f) => !(f.carried && f.id) && f.previous && again.has(f.previous) && again.get(f.previous).unit === f.unit);
  for (const sameCategory of [true, false]) {
    for (const f of claims) {
      if (used.has(f.previous) || (sameCategory && again.get(f.previous).category !== f.category)) continue;
      f.id = f.previous;
      f.seen_again = true;
      used.add(f.id);
    }
  }
  for (const f of findings) delete f.previous;
  for (const f of findings) {
    if (!f.id || !(f.carried || f.seen_again)) {
      const stem = `F-${gate.fingerprint(f).slice(0, 10)}`;
      let id = stem;
      for (let n = 2; used.has(id); n += 1) id = `${stem}-${n}`;
      f.id = id;
      used.add(id);
      // The file, category, and title of a finding of the last audit in a reviewed unit: the reviewer found it again
      // and did not give its id.
      if (id === stem && again.has(id)) f.seen_again = true;
    }
    f.first_seen = firstSeen.has(f.id) ? firstSeen.get(f.id) : plan.commit || null;
  }
  // Findings of the last audit in the units of this audit that no reviewer reported again.
  const notSeenAgain = [...again.values()].filter((k) => !used.has(k.id))
    .map((k) => ({ id: k.id, file: gate.cleanText(k.file, 400), line: Number.isInteger(k.line) && k.line > 0 ? k.line : null,
      severity: gate.SEVERITIES.includes(k.severity) ? k.severity : "low", title: gate.cleanText(typeof k.title === "string" ? k.title : "", 200) }));

  // Second check. The groups are the same in step 1 and in step 2, because the ids and the order are.
  let secondCheck = null;
  let checkPackets = [];
  const verdictsKept = findings.filter((f) => f.check).length; // carried over with the verdict of the last audit
  if (opts.checkPackets || opts.verdicts) {
    const groups = checkGroups(findings, opts.checkSeverity);
    if (opts.verdicts) {
      secondCheck = { severity: opts.checkSeverity, ...applyVerdicts(opts.verdicts, groups) };
    } else {
      const instructions = readText(opts.checkInstructions || path.join(__dirname, "verify.md"), "check instructions");
      checkPackets = groups.map((group) => ({ name: `${group.name}.md`, text: renderCheckPacket(instructions, plan, group, opts.repo) }));
      secondCheck = { severity: opts.checkSeverity, to_check: groups.reduce((n, g) => n + g.findings.length, 0), packets: groups.length };
    }
  }

  // A finding at the place of a lead is the answer to the lead: the lead is not listed.
  const answered = (lead) => lead.line !== null
    && findings.some((f) => f.file === lead.file && Number.isInteger(f.line) && Math.abs(f.line - lead.line) <= LIMITS.leadLines);
  const openLeads = leads.filter((lead) => !answered(lead));
  // The main list of the report: the findings that the second check did not refute, dismiss, or call a primitive.
  const main = findings.filter((f) => !isDismissed(f) && !isPrimitive(f));
  const summary = {
    findings: main.length,
    by_severity: Object.fromEntries(gate.SEVERITIES.map((s) => [s, main.filter((f) => f.severity === s).length])),
    tracked: findings.filter((f) => f.tracked).length,
    carried: findings.filter((f) => f.carried).length, seen_again: findings.filter((f) => f.seen_again).length,
    not_seen_again: notSeenAgain.length, rejected, leads: openLeads.length, leads_answered: leads.length - openLeads.length, open: open.length,
    units: { total: units.total, reviewed: units.reviewed.length, carried: units.carried.length, failed: units.failed.length, ...(opts.results.length > 1 ? { second_pass: passes.second } : {}) },
  };
  if (secondCheck) summary.second_check = secondCheck;
  if (findings.length > main.length) Object.assign(summary, { primitives: findings.filter(isPrimitive).length, dismissed: findings.filter(isDismissed).length });
  if (verdictsKept) summary.verdicts_kept = verdictsKept;
  // Facts that tell a reader whether the audit ran as the skill says: the model, the version of the skill, and how
  // much the reviewers wrote.
  const runs = opts.results.map((dir) => { try { return JSON.parse(fs.readFileSync(path.join(dir, "run-agents.json"), "utf8")); } catch { return {}; } });
  const models = [...new Set(runs.map((r) => r.model).concat(opts.model ? [opts.model] : []).filter(Boolean))];
  const efforts = [...new Set(runs.map((r) => r.effort).concat(opts.effort ? [opts.effort] : []).filter(Boolean))];
  const ownVersion = classes.skillVersion(path.join(__dirname, ".."));
  const refusals = units.failed.filter((u) => /declined the task|safety classifier/.test(u.reason)).length;
  const reviewedSet = new Set(units.reviewed);
  const thin = plan.units.filter((u) => reviewedSet.has(u.id)
    && !findings.some((f) => f.unit === u.id) && !leads.some((l) => l.from === u.id) && !open.some((o) => o.from === u.id)
    && (notes.find((n) => n.unit === u.id) || { text: "" }).text.length < 200).length;
  const health = {
    model: models.length ? models.join(", ") : null, effort: efforts.length ? efforts.join(", ") : null,
    skill_version: ownVersion, plan_skill_version: plan.skill_version || null,
    version_mismatch: Boolean(plan.skill_version) && plan.skill_version !== ownVersion,
    refusals, thin_units: thin, thin: units.reviewed.length >= 6 && thin * 2 >= units.reviewed.length,
    second_check: Boolean(opts.verdicts),
  };
  const result = { version: BASELINE_VERSION, health, commit: plan.commit || null, scope: plan.scope || [], threat_model: plan.threat_model || null,
    ...(targetFiles.linkSummary(plan.symlinks) ? { symlinks: targetFiles.linkSummary(plan.symlinks) } : {}),
    ...(plan.checkout && typeof plan.checkout === "object" ? { checkout: plan.checkout } : {}), summary, units, findings, not_seen_again: notSeenAgain, leads: openLeads, open, notes };
  const files = {};
  for (const [file, record] of Object.entries(plan.files)) if (!failed.has(record.unit)) files[file] = { blob: record.blob, unit: record.unit };
  const baseline = {
    version: BASELINE_VERSION, commit: plan.commit || null, scope: plan.scope || [], threat_model: plan.threat_model || null,
    ...(plan.org_context ? { org_context: { source: plan.org_context.source, sha256: plan.org_context.sha256 } } : {}), files,
    findings: findings.filter((f) => f.location !== "no-such-file")
      .map((f) => Object.fromEntries(BASELINE_FIELDS.filter((k) => f[k] !== undefined && f[k] !== "" && !(Array.isArray(f[k]) && f[k].length === 0)).map((k) => [k, f[k]]))),
  };
  return { result, baseline, checkPackets };
}

/** The counts of a second check, for example "3 confirmed, 1 primitive, 2 refuted, 0 not security, 0 unclear". */
function verdictCounts(c) {
  return `${CHECK_VERDICTS.map((v) => `${c[v] || 0} ${v.replace("-", " ")}`).join(", ")}${c.missing ? `, ${c.missing} without a verdict` : ""}`;
}

/** The verdict of the second check of one finding as one line of a report. */
function checkText(f, code) {
  const c = f.check;
  return `${c.verdict}${c.severity && c.severity !== f.severity ? `, severity ${c.severity}` : ""}${c.reason ? `. ${gate.md(c.reason)}` : ""}${c.evidence ? ` (${code(c.evidence)})` : ""}`
    + `${c.gain ? ` Gain: ${gate.md(c.gain)}.` : ""}${c.blast_radius ? ` Blast radius: ${c.blast_radius}.` : ""}`;
}

function renderReport(result, showLow = "high") {
  const { summary, units } = result;
  const code = (text) => `\`${gate.cleanText(text, 400).replace(/`/g, "'")}\``;
  // A `low` finding whose reviewer did not read every step is the largest group of an audit and the group that a second
  // check refutes most. It gets one line, so that the findings to read first are not between them.
  const short = (f) => f.severity === "low" && gate.CONFIDENCES.indexOf(f.confidence) < gate.CONFIDENCES.indexOf(showLow);
  const h = result.health || {};
  const passGaps = secondPassGaps(units);
  const incomplete = summary.units.failed > 0 || passGaps.length > 0;
  const lines = [`# Security audit${incomplete ? " (INCOMPLETE)" : ""}: ${summary.findings} finding${summary.findings === 1 ? "" : "s"}`, ""];
  if (summary.units.failed) lines.push(`> **${summary.units.failed} unit${summary.units.failed === 1 ? " was" : "s were"} not reviewed.** This report is not a result for ${summary.units.failed === 1 ? "its" : "their"} files. Run the reviewer again for each unit under \`Not reviewed\`, then merge again (UNIT-REVIEW.md, \`Quick start\`).${h.refusals ? ` ${h.refusals} of them: the model or a safety classifier of the provider declined; see \`Failures\` in UNIT-REVIEW.md.` : ""}`, "");
  if (passGaps.length) lines.push("> **The second pass is not complete.** The findings of the first pass are in this report.", ">", ...passGaps.map((g) => `> - ${g}`), "");
  if (h.version_mismatch) lines.push(`> **The packets were planned with another version of the skill** (${h.plan_skill_version}; this merge is ${h.skill_version}). Plan and merge with one copy of the skill.`, "");
  if (h.thin) lines.push(`> **${h.thin_units} of ${summary.units.reviewed} reviewers reported no finding, no lead, no open condition, and a note of less than 200 characters.** A reviewer that reads a unit fully writes more. A small model, a low reasoning effort, or a prompt that did not reach the reviewer can cause this. See \`Reviewer settings\` in UNIT-REVIEW.md.`, "");
  lines.push(`- Model: ${h.model ? code(h.model) : "not recorded (the reviewers were not started by delegate/run-agents.cjs)"}. Reasoning effort: ${h.effort ? code(h.effort) : "not recorded"}. Skill: ${h.skill_version ? code(h.skill_version) : "not known"}.`);
  if (h.effort && /^(none|minimal|low)$/.test(h.effort)) lines.push(`- **The reviewers ran at reasoning effort \`${h.effort}\`.** Reviews at a low effort find much less. Run the audit again at \`high\`.`);
  const steps = [h.second_check ? null : "the second check", "the cross-unit pass"].filter(Boolean);
  lines.push(`- Not in this report: ${steps.join(", ")}, and the other steps of \`Choose a workflow\` in SKILL.md. Each has its own report.`);
  lines.push(`- Commit: ${result.commit ? code(result.commit) : "not known"}. Scope: ${scopeText(result.scope, code)}.`);
  if (targetFiles.linkReport(result.symlinks)) lines.push(`- ${targetFiles.linkReport(result.symlinks)}.`);
  // The code that the checkout does not hold (plan.json `checkout`): the final report names each one as a gap. A
  // shallow clone is a note only.
  for (const gap of checkoutGaps(result.checkout)) lines.push(`- ${gap}`);
  if (result.checkout && result.checkout.shallow === true) lines.push(`- ${SHALLOW_NOTE}`);
  lines.push(`- Units: ${summary.units.total}. Reviewed in this audit: ${summary.units.reviewed}. Carried over from the baseline: ${summary.units.carried}. Not reviewed: ${summary.units.failed}.`);
  lines.push(`- Severity: ${gate.SEVERITIES.slice().reverse().map((s) => `${s} ${summary.by_severity[s]}`).join(", ")}.`);
  if (!result.threat_model) lines.push("- The repository has no threat model file. Each reviewer inferred the attackers from the code.");
  const unmatched = result.threat_model && Array.isArray(result.threat_model.unmatched_paths) ? result.threat_model.unmatched_paths : [];
  if (unmatched.length) {
    lines.push(`- The threat model file has ${unmatched.length} path${unmatched.length === 1 ? "" : "s"} of a surface that match${unmatched.length === 1 ? "es" : ""} no file of the checkout: `
      + `${unmatched.slice(0, 5).map((u) => `${gate.md(String(u.surface))} ${code(String(u.glob))}`).join(", ")}${unmatched.length > 5 ? ", and more in `plan.json`" : ""}. Correct the paths in the file.`);
  }
  if (summary.rejected) lines.push(`- ${summary.rejected} finding${summary.rejected === 1 ? "" : "s"} did not match the output contract and ${summary.rejected === 1 ? "is" : "are"} not in this report.`);
  const second = summary.second_check;
  if (second && second.checked !== undefined) {
    lines.push(`- Second check of ${second.checked} finding${second.checked === 1 ? "" : "s"} of severity ${second.severity} or above: ${verdictCounts(second)}. The checker is a model too: read the reason before you close a finding that it refuted.`);
    if (second.outputs_missing.length) lines.push(`- The second check has no usable output for ${second.outputs_missing.map((o) => code(o.name)).join(", ")}. The findings of ${second.outputs_missing.length === 1 ? "that prompt" : "those prompts"} are as the reviewers reported them.`);
  } else if (second && second.to_check === 0) {
    lines.push(`- Second check: no finding of severity ${second.severity} or above is without a verdict. No prompt is written.`);
  } else if (second) {
    lines.push(`- The second check is not done: ${second.to_check} finding${second.to_check === 1 ? "" : "s"} of severity ${second.severity} or above ${second.to_check === 1 ? "waits" : "wait"} for it.`);
  }
  const kept = summary.verdicts_kept || 0;
  if (kept) lines.push(`- ${kept} finding${kept === 1 ? " keeps" : "s keep"} the verdict of the second check of the last audit.${second ? "" : " This audit has no second check of its own."}`);
  lines.push("");
  if (units.failed.length) {
    lines.push("## Not reviewed", "", "These units have no usable reviewer output. This is not a pass for their files. Run the audit again for them.", "");
    for (const u of units.failed) lines.push(`- ${u.id} (${u.files} file${u.files === 1 ? "" : "s"}): ${gate.md(u.reason)}`);
    lines.push("");
  }
  for (const severity of gate.SEVERITIES.slice().reverse()) {
    const list = result.findings.filter((f) => f.severity === severity && !isDismissed(f) && !isPrimitive(f)).slice(0, LIMITS.reportFindings);
    if (!list.length) continue;
    lines.push(`## ${severity[0].toUpperCase()}${severity.slice(1)}`, "");
    for (const f of list.filter((x) => !short(x))) {
      lines.push(`### ${f.id}: ${gate.md(f.title)}`, "");
      lines.push(`${code(`${f.file}:${f.line}`)} · confidence ${f.confidence} · ${gate.md(f.category)}${f.cwe ? ` · ${f.cwe}` : ""}${f.threat_model_refs && f.threat_model_refs.length ? ` · threat model ${f.threat_model_refs.join(", ")}` : ""}${f.carried ? " · carried over" : ""}${f.seen_again ? " · also in the last audit" : ""}${f.check ? ` · second check: ${f.check.verdict}` : ""}`, "");
      if (f.attacker) lines.push(`- Attacker: ${gate.md(f.attacker)}`);
      if (f.path) lines.push(`- Path: ${gate.md(f.path)}`);
      if (f.missing_control) lines.push(`- Missing control: ${gate.md(f.missing_control)}`);
      if (f.impact) lines.push(`- Impact: ${gate.md(f.impact)}`);
      if (f.fix) lines.push(`- Fix: ${gate.md(f.fix)}`);
      if (f.threat_model_conflict) lines.push(`- Goes against the threat model: ${gate.md(f.threat_model_conflict)}`);
      if (f.tracked) lines.push(`- Already tracked in the repository: ${gate.md(f.tracked)}. Add this report to that record; it is not a new defect.`);
      if (f.holds_if) lines.push(`- Conditional. Holds if: ${gate.md(f.holds_if)}`);
      if (f.check) lines.push(`- Second check: ${checkText(f, code)}`);
      if (f.location === "no-such-file" || f.location === "line-out-of-range") lines.push("- The reported location does not exist in the checkout.");
      lines.push("");
    }
    const brief = list.filter(short);
    if (brief.length) {
      lines.push(`### Low, confidence below ${showLow}`, "", `${brief.length === 1 ? "The reviewer of this finding" : `The reviewers of these ${brief.length} findings`} inferred a step or did not confirm the path. The whole description is in findings.json.`, "");
      for (const f of brief) lines.push(`- ${code(f.id)} ${code(`${f.file}:${f.line}`)} ${gate.md(f.category)}: ${gate.md(f.title)}`);
      lines.push("");
    }
  }
  const primitives = result.findings.filter(isPrimitive);
  if (primitives.length) {
    lines.push("## Primitives", "", "The second check found each of these to be a real weakness that an attacker cannot exploit alone. The chain step (UNIT-REVIEW.md) looks for a way to join them.", "");
    for (const f of primitives.slice(0, LIMITS.reportFindings)) lines.push(`- ${code(f.id)} ${code(`${f.file}:${f.line}`)} ${f.check.severity || f.severity}: ${gate.md(f.title)}. Would need: ${gate.md(f.check.would_need || "not given")}. Would give: ${gate.md(f.check.would_give || "not given")}.`);
    lines.push("");
  }
  const dismissed = result.findings.filter(isDismissed);
  if (dismissed.length) {
    lines.push("## Refuted and not security", "", "The second check refuted each of these, or found no security effect. The checker is a model too: read the reason before you close one.", "");
    for (const f of dismissed.slice(0, LIMITS.reportFindings)) lines.push(`- ${code(f.id)} ${code(`${f.file}:${f.line}`)} ${f.check.verdict}: ${gate.md(f.title)}. ${gate.md(f.check.reason || "No reason given.")}${f.check.evidence ? ` (${code(f.check.evidence)})` : ""}`);
    lines.push("");
  }
  if (result.not_seen_again && result.not_seen_again.length) {
    lines.push("## Not reported again", "", "The last audit had these findings in files that changed. No reviewer of this audit reported them. Read the change before you close one: a finding that is absent is not proof of a fix.", "");
    for (const k of result.not_seen_again.slice(0, LIMITS.reportLeads)) lines.push(`- ${code(k.id)} ${code(k.line ? `${k.file}:${k.line}` : k.file)} ${k.severity}: ${gate.md(k.title)}`);
    lines.push("");
  }
  if (result.leads.length) {
    lines.push("## Leads", "", "A reviewer saw these in a file outside its unit and did not confirm them. A file that is not in the scope of the audit has no unit.", "");
    for (const lead of result.leads.slice(0, LIMITS.reportLeads)) lines.push(`- ${code(lead.line ? `${lead.file}:${lead.line}` : lead.file)}: ${gate.md(lead.question)}`);
    if (result.leads.length > LIMITS.reportLeads) lines.push(`- ${result.leads.length - LIMITS.reportLeads} more leads are in findings.json.`);
    lines.push("");
  }
  if (result.open && result.open.length) {
    lines.push("## Open conditions", "", "A reviewer held back each of these candidates because a fact that it could not read decides it. The cross-unit pass resolves them (UNIT-REVIEW.md).", "");
    for (const item of result.open.slice(0, LIMITS.reportLeads)) lines.push(`- ${item.from}${item.file ? ` ${code(item.line ? `${item.file}:${item.line}` : item.file)}` : ""}: ${gate.md(item.claim)} Decided by: ${gate.md(item.decides)}`);
    if (result.open.length > LIMITS.reportLeads) lines.push(`- ${result.open.length - LIMITS.reportLeads} more open conditions are in findings.json.`);
    lines.push("");
  }
  if (result.notes.length) {
    lines.push("## Reviewer notes", "");
    for (const note of result.notes.slice(0, LIMITS.reportNotes)) {
      const cut = note.text.length > LIMITS.reportNoteChars;
      lines.push(`- ${note.unit}: ${gate.md(cut ? note.text.slice(0, LIMITS.reportNoteChars) : note.text)}${cut ? " (cut here: the whole note is in findings.json)" : ""}`);
    }
    if (result.notes.length > LIMITS.reportNotes) lines.push(`- ${result.notes.length - LIMITS.reportNotes} more notes are in findings.json.`);
    lines.push("");
  }
  lines.push("<sub>Automated review, one reviewer for each unit of files. It does not replace human review.</sub>");
  return `${lines.join("\n")}\n`;
}

function main(argv) {
  let opts;
  let merged;
  try {
    opts = parseArgs(argv);
    if (opts.help) {
      process.stdout.write(`${fs.readFileSync(__filename, "utf8").split("*/")[0].split("/**")[1].replace(/^ \* ?/gm, "").trim()}\n`);
      return 0;
    }
    merged = merge(opts);
  } catch (error) { process.stderr.write(`merge-units: ${error.message}\n`); return 2; }
  const { result, baseline, checkPackets } = merged;
  // Without a finding to check, the directory is not made: an empty directory looks like work that waits.
  if (opts.checkPackets && (checkPackets.length || fs.existsSync(opts.checkPackets))) {
    try {
      fs.mkdirSync(opts.checkPackets, { recursive: true });
      // A prompt of an earlier run must not stay beside the prompts of this run.
      for (const name of fs.readdirSync(opts.checkPackets)) if (/^check-\d{3,}\.md$/.test(name)) fs.rmSync(path.join(opts.checkPackets, name), { force: true });
      for (const packet of checkPackets) fs.writeFileSync(path.join(opts.checkPackets, packet.name), packet.text);
    } catch (error) { process.stderr.write(`merge-units: cannot write the check prompts (${error.code || error.message})\n`); return 2; }
  }
  fs.mkdirSync(opts.out, { recursive: true });
  fs.writeFileSync(path.join(opts.out, "findings.json"), `${JSON.stringify(result, null, 1)}\n`);
  fs.writeFileSync(path.join(opts.out, "baseline.json"), `${JSON.stringify(baseline, null, 1)}\n`);
  fs.writeFileSync(path.join(opts.out, "report.md"), renderReport(result, opts.showLow));
  if (opts.sarif) {
    const sarif = gate.renderSarif({ findings: result.findings });
    sarif.runs[0].tool.driver.name = "security-audit-unit-review";
    fs.writeFileSync(opts.sarif, `${JSON.stringify(sarif, null, 2)}\n`);
  }
  const u = result.summary.units;
  const count = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
  process.stderr.write(`merge-units: ${count(result.summary.findings, "finding")} from ${count(u.reviewed, "unit")}${u.carried ? `, ${count(u.carried, "unit")} carried over` : ""}${u.failed ? `, ${count(u.failed, "unit")} NOT reviewed` : ""}${result.summary.rejected ? `, ${count(result.summary.rejected, "finding")} rejected by the output contract` : ""}\n`);
  const second = result.summary.second_check;
  if (second && second.refuted) process.stderr.write(`merge-units: ${count(second.refuted, "finding")} refuted by the second check, not in the count\n`);
  if (second && second.checked !== undefined) process.stderr.write(`merge-units: second check of ${second.checked}: ${verdictCounts(second)}\n`);
  else if (second) process.stderr.write(`merge-units: ${count(second.to_check, "finding")} for the second check in ${count(second.packets, "prompt")}${second.packets ? ` (${opts.checkPackets})` : ""}\n`);
  // The next steps, so that the driver does not have to decide them from the report.
  const inferred = result.findings.filter((f) => f.confidence !== "high").length;
  const passGaps = secondPassGaps(result.units, String);
  for (const gap of passGaps) process.stderr.write(`merge-units: ${gap}\n`);
  if (u.failed) process.stderr.write("merge-units: next: run the reviewer again for each unit under `Not reviewed`, then merge again.\n");
  else if (passGaps.length) process.stderr.write("merge-units: next: complete the second pass, then merge again.\n");
  else if (!second && result.findings.length) process.stderr.write("merge-units: next: the second check of every finding (--check-packets with --check-severity low).\n");
  if (second && second.checked !== undefined && second.primitive >= 2) process.stderr.write(`merge-units: next: the chain step (cross-unit.cjs --chains) for ${second.primitive} primitives.\n`);
  if (!u.failed && !passGaps.length && (result.summary.leads || result.summary.open || inferred)) {
    process.stderr.write(`merge-units: next: the cross-unit pass (UNIT-REVIEW.md) for ${result.summary.leads} leads, ${result.summary.open || 0} open conditions, ${inferred} findings with an inferred step, and ${result.notes.length} notes.\n`);
  }
  return u.failed || passGaps.length ? EXIT_UNITS_MISSING : 0;
}

if (require.main === module) process.exitCode = main(process.argv.slice(2));

module.exports = { BASELINE_VERSION, BLAST_RADIUS, CHECK_FACTS, CHECK_VERDICTS, DISMISSED, EXIT_UNITS_MISSING, JOIN, LIMITS, READ_CHECK, applyVerdicts, checkGroups, checkText, isDismissed, isPrimitive,
  merge, parseArgs, readUnit, renderCheckPacket, renderReport, sameDefect, secondPassGaps, verdictCounts };
