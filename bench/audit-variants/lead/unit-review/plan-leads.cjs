#!/usr/bin/env node
"use strict";

/**
 * Plans the second round of a unit review: the files that the leads of the first round name, in units, with the
 * questions of the leads in the packet of each unit.
 *
 * A reviewer of the first round writes a lead when it sees a possible defect in a file outside its unit. It has the
 * code that calls or uses that file, and the reviewer of the file does not. The second round gives each question to
 * a reviewer that has the file.
 *
 * Usage:
 *   node plan-leads.cjs --repo <dir> --plan <plan.json> --results <dir> --out <dir> [options]
 *
 *   --plan <file>           the plan of the first round (from plan-units.cjs)
 *   --results <dir>         the reviewer outputs of the first round, as merge-units.cjs reads them
 *   --threat-model <file>   threat model file (default: the first of the standard paths that exists)
 *   --no-threat-model       do not use a threat model
 *   --instructions <file>   reviewer instructions (default: instructions.md beside this script)
 *   --round <file>          rules of the second round (default: leads.md beside this script)
 *   --max-files <n>         files in one unit (default 12)
 *   --max-bytes <n>         bytes of file content in one unit (default 96000)
 *   --max-questions <n>     questions for one file (default 10)
 *   --near <n>              a lead is not followed when a finding of the first round is in the same file within <n> lines (default 3)
 *   --budget <n>            tool-call budget stated in the instructions (default 12)
 *   --help                  print this text
 *
 * Output: <out>/leads.json and <out>/packets/<unit>.md. The ids of the units start with `l`, so the outputs of the
 * two rounds can be in one directory.
 * Exit status: 0 packets written. 10 no packet written: no lead names a file of the plan. 2 usage or file error.
 * The script reads files. It runs no code of the repository. A question is text from a reviewer: it is data in the
 * packet, below the data marker.
 */

const fs = require("fs");
const path = require("path");
const { visible, parseThreatModel } = require("../diff-review/build-packet.cjs");
const planner = require("./plan-units.cjs");
const { readUnit } = require("./merge-units.cjs");

const LEADS_VERSION = 1;
const LISTED_FINDINGS = 40; // findings of the first round that the packet of one unit lists

function parseArgs(argv) {
  const opts = {
    repo: process.cwd(), plan: null, results: null, out: null, threatModel: null, useThreatModel: true, instructions: null,
    round: null, maxFiles: 12, maxBytes: 96000, maxQuestions: 10, budget: 12, near: 3, help: false,
  };
  const values = {
    "--repo": "repo", "--plan": "plan", "--results": "results", "--out": "out", "--threat-model": "threatModel",
    "--instructions": "instructions", "--round": "round", "--max-files": "maxFiles", "--max-bytes": "maxBytes",
    "--max-questions": "maxQuestions", "--budget": "budget", "--near": "near",
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") return { ...opts, help: true };
    if (arg === "--no-threat-model") opts.useThreatModel = false;
    else if (values[arg]) {
      if (i + 1 >= argv.length) throw new Error(`${arg} needs a value`);
      i += 1;
      opts[values[arg]] = argv[i];
    } else throw new Error(`unknown argument ${arg}`);
  }
  for (const key of ["maxFiles", "maxBytes", "maxQuestions", "budget"]) {
    const n = Number(opts[key]);
    if (!Number.isInteger(n) || n < 1) throw new Error(`--${key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)} must be a positive integer`);
    opts[key] = n;
  }
  opts.near = Number(opts.near);
  if (!Number.isInteger(opts.near) || opts.near < 0) throw new Error("--near must be an integer of 0 or more");
  for (const key of ["plan", "results", "out"]) if (!opts[key]) throw new Error(`--${key} is required`);
  return opts;
}

/** The questions for one file: one for each line first, then the others, up to the limit. In the order of the lines. */
function pick(list, max) {
  const sorted = [...list].sort((a, b) => (a.line || 0) - (b.line || 0) || (a.from < b.from ? -1 : a.from > b.from ? 1 : 0));
  const seen = new Set();
  const first = sorted.filter((l) => !seen.has(l.line) && seen.add(l.line));
  const rest = sorted.filter((l) => !first.includes(l));
  const kept = new Set([...first, ...rest].slice(0, max));
  return sorted.filter((l) => kept.has(l));
}

function build(opts) {
  const repo = path.resolve(opts.repo);
  const plan = JSON.parse(fs.readFileSync(opts.plan, "utf8"));
  if (!plan || !Array.isArray(plan.units) || !plan.files || typeof plan.files !== "object") throw new Error(`${opts.plan} is not a plan: no \`units\` or no \`files\``);
  const planned = (file) => (Object.prototype.hasOwnProperty.call(plan.files, file) ? plan.files[file] : null);
  const byFile = new Map();
  const found = [];
  const dropped = { not_in_plan: 0, own_unit: 0, covered: 0, not_readable: 0, over_limit: 0 };
  let total = 0;
  for (const unit of plan.units.filter((u) => u.packet)) {
    const review = readUnit(opts.results, unit);
    if (review.error) continue;
    for (const f of review.findings) found.push(f);
    for (const lead of review.leads) {
      total += 1;
      const record = planned(lead.file);
      if (!record) dropped.not_in_plan += 1;
      else if (record.unit === unit.id) dropped.own_unit += 1;
      else byFile.set(lead.file, [...(byFile.get(lead.file) || []), lead]);
    }
  }
  // A finding of the first round at the place of a lead is the answer to the lead.
  const covered = (lead) => Number.isInteger(lead.line)
    && found.some((f) => f.file === lead.file && Number.isInteger(f.line) && Math.abs(f.line - lead.line) <= opts.near);
  const files = [];
  const questions = new Map();
  for (const [file, all] of byFile) {
    const list = all.filter((lead) => !covered(lead));
    dropped.covered += all.length - list.length;
    if (!list.length) continue;
    const record = planner.inspect(repo, file);
    if (!record.review) { dropped.not_readable += list.length; continue; }
    const kept = pick(list, opts.maxQuestions);
    dropped.over_limit += list.length - kept.length;
    questions.set(file, kept);
    files.push(record);
  }
  const units = planner.makeUnits(files, opts.maxFiles, opts.maxBytes);
  units.forEach((u) => { u.id = `l${u.id.slice(1)}`; });
  // The units of the first round with the line counts of the plan, for the list of files in the packet.
  const firstRound = plan.units.map((u) => ({ id: u.id, files: u.files.map((f) => ({ path: f, lines: (planned(f) || {}).lines || 0 })) }));
  const tm = planner.findThreatModel(repo, opts);
  const surfaces = tm.text === null ? [] : parseThreatModel(tm.text);
  const instructions = `${fs.readFileSync(opts.instructions || path.join(__dirname, "instructions.md"), "utf8").trim()}\n\n${fs.readFileSync(opts.round || path.join(__dirname, "leads.md"), "utf8").trim()}`;
  const out = { version: LEADS_VERSION, commit: plan.commit || null, leads: total, dropped, units: [], questions: [] };
  fs.mkdirSync(path.join(opts.out, "packets"), { recursive: true });
  for (const unit of units) {
    const sections = ["## Questions from the first round", ""];
    let count = 0;
    for (const f of unit.files) {
      for (const lead of questions.get(f.path)) {
        sections.push(`- \`${visible(f.path)}${lead.line ? `:${lead.line}` : ""}\` (from ${lead.from}): ${visible(lead.question)}`);
        out.questions.push({ file: f.path, line: lead.line, question: lead.question, from: lead.from, unit: unit.id });
        count += 1;
      }
    }
    sections.push("");
    const names = new Set(unit.files.map((f) => f.path));
    const known = found.filter((f) => names.has(f.file)).slice(0, LISTED_FINDINGS);
    if (known.length) {
      sections.push("## Findings of the first round", "", "The first round reported these defects in files of this unit.", "");
      for (const f of known) sections.push(`- \`${visible(f.file)}:${f.line}\` [${f.severity}] ${visible(f.category)}: ${visible(f.title)}`);
      sections.push("");
    }
    const round = { audit: `one of ${units.length} of the second round`, sections };
    const record = { id: unit.id, files: unit.files.map((f) => f.path), bytes: unit.bytes, lines: unit.files.reduce((n, f) => n + f.lines, 0), questions: count, packet: `packets/${unit.id}.md` };
    fs.writeFileSync(path.join(opts.out, record.packet), planner.renderPacket(instructions, plan, firstRound, unit, tm, surfaces, opts, [], round));
    out.units.push(record);
  }
  fs.writeFileSync(path.join(opts.out, "leads.json"), `${JSON.stringify(out, null, 1)}\n`);
  return out;
}

function main(argv) {
  let opts;
  try { opts = parseArgs(argv); } catch (error) { process.stderr.write(`plan-leads: ${error.message}\n`); return 2; }
  if (opts.help) {
    process.stdout.write(`${fs.readFileSync(__filename, "utf8").split("*/")[0].split("/**")[1].replace(/^ \* ?/gm, "").trim()}\n`);
    return 0;
  }
  let out;
  try { out = build(opts); } catch (error) { process.stderr.write(`plan-leads: ${error.message}\n`); return 2; }
  const count = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
  process.stdout.write(`${count(out.leads, "lead")}, ${count(out.questions.length, "question")} in ${count(out.units.length, "unit")}, packets in ${path.join(opts.out, "packets")}\n`);
  return out.units.length ? 0 : planner.EXIT_NOTHING_TO_REVIEW;
}

if (require.main === module) process.exitCode = main(process.argv.slice(2));

module.exports = { build, parseArgs, pick };
