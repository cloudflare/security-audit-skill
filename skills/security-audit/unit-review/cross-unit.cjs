#!/usr/bin/env node
"use strict";

/**
 * The cross-unit pass of unit review mode. After the merge, it writes prompts that give one agent the results of
 * all units and one part of the open items: leads, open conditions, findings with an inferred step, and reviewer
 * notes. The agent resolves the items, groups root causes, and follows state across units. A second run merges
 * the replies.
 *
 * Usage:
 *   node cross-unit.cjs --report <findings.json> --plan <plan.json> --out <dir> [options]          (step 1: prompts)
 *   node cross-unit.cjs --report <findings.json> --packets <dir> --replies <dir> --out <dir> [--repo <dir>]   (step 2: merge)
 *
 *   --report <file>     the findings.json that merge-units.cjs wrote
 *   --plan <file>       the plan.json of the audit (step 1)
 *   --out <dir>         step 1: the prompts (x001.md, ...) and items.json. Step 2: cross-unit.json and cross-unit.md
 *   --repo <dir>        the checkout: step 1 names it in each prompt, and round 1 adds the security properties that its
 *                       documents state (I- items, at most 30), divided among the prompts; step 2 checks the location
 *                       of each new finding
 *   --context <dir>     another repository that the agent may read (more than one time). Step 1 names it in each prompt.
 *   --budget <n>        tool calls for each agent (default 60)
 *   --max-items <n>     items in one prompt (default 40)
 *   --max-bytes <n>     bytes of items in one prompt (default 60000)
 *   --unresolved <f>    step 1 of a second round: take only the items that the cross-unit.json of the first round left
 *                       unresolved, each with the fact that the first round named. Use it with --context and a small
 *                       --max-items (for example 10), so that each agent reads the context for a few questions.
 *   --advisories <f>    the reachability check of the dependency check: take as items the advisories of the deps.json
 *                       that deps/scan-deps.cjs wrote (one item for each package version), not the items of the
 *                       audit, at most 10 in one prompt. Only the advisories of production (not dev) dependencies with
 *                       a severity of medium or above, or with no severity, are items. Use --context with the sources
 *                       that scan-deps unpacked.
 *                       With no advisory item, it writes no prompt: items.json (no packets) gives the reason.
 *                       With --unresolved <cross-unit.json of the reachability merge>: round 2 of the reachability
 *                       check, the advisory items that the merge left unresolved.
 *   --all-advisories    with --advisories: also the advisories of dev dependencies and of low severity
 *   --entry-inventory   step 1 of the entry-point pass: prompts (e001.md, ...) for the agents that list the entry points
 *                       and the controls on each path (entry-inventory.md), one for each --entry-units units of the
 *                       plan, so that no reply is too long. Needs --plan.
 *   --entry-units <n>   units for each inventory prompt (default 15)
 *   --entry-groups <f>  step 2 of the entry-point pass: the replies of those agents (a directory, or one file). Group the entry points by kind, find
 *                       the outliers (a control that most peers have and one lacks, or one has and most lack; and an
 *                       entry whose authorization reads a request field in another form than the router, the proxy, or
 *                       the upstream reads it), and write one prompt for each group with an outlier or a state change
 *                       (g001.md, ...; entry-group.md). In a directory, only the replies are read: the log, the
 *                       settings, and the raw streams of delegate/run-agents.cjs are not.
 *                       A reply that is not valid (cut off, or with no `entries` array) stops the step (exit 2):
 *                       run its inventory prompt again.
 *   --variants          one prompt (v001.md, ...) for each finding of the report and of each --known file that is of
 *                       --variant-severity or above and that the second check confirmed, or that is high or critical
 *                       and not checked: one agent searches the repository for other places with the same root cause
 *                       (variant.md). The severity of the second check counts when it gives one. The prompts go to the
 *                       findings of the highest severity, then the highest confidence, up to --max-variants.
 *   --variant-severity <s>  the lowest severity for --variants (default medium)
 *   --max-variants <n>  the most prompts of --variants for one repository (default 10)
 *   --history           the history lens: up to 3 prompts (h001.md, ...), each with up to 5 commits of the history of
 *                       --repo that fixed a security defect (H- items). One agent searches for the same root cause
 *                       elsewhere, or for a place where the fix is incomplete (variant.md). No prompt when the checkout
 *                       has no history or no such commit: items.json gives the reason. Needs --repo.
 *   --dep-sources <f>   with --unresolved <cross-unit.json>: the locked packages (of this deps.json of deps/scan-deps.cjs)
 *                       that the unresolved items name, and at most 5 of them to fetch for round 2: the public ones that
 *                       an item on a critical route names (authentication, authorization, or the data of another
 *                       principal). Prints the items that each would decide, its archive size (deps.json `sizes`,
 *                       else "size unknown"), and the scan-deps commands. It fetches nothing: ask the user first.
 *                       Writes dep-sources.json in --out.
 *   --dep-parsers <f>   up to 3 prompts (p001.md, ...; dep-parser.md), one for each locked public dependency of this
 *                       deps.json that parses untrusted data (deps/parsers.cjs) and that a file or the text of a
 *                       finding, lead, open condition, or entry point (--entry-groups) names. One agent reads the
 *                       source of the package (--context with the directory of --fetch-sources) for the functions that
 *                       this repository calls. Needs --repo.
 *   --deps <f>          step 2 of round 1: the deps.json of the dependency check. The merge names the packages that
 *                       the unresolved items name, as --dep-sources does.
 *   --chains            the chain step, after the second check: one prompt (c001.md; chain.md) when the report and the
 *                       --known files hold 2 or more findings with the verdict `primitive`. It lists the primitives
 *                       and the confirmed findings; one agent looks for chains of them. With fewer, no prompt, and
 *                       items.json gives the reason.
 *   --lifecycle-inventory  step 1 of the lifecycle pass: write one prompt (l000.md) for the agent that maps the states
 *                       and flows (lifecycle-inventory.md). Needs --plan.
 *   --lifecycle-states <f>  step 2 of the lifecycle pass: the reply of that agent. Write one prompt for each state
 *                       family (s001.md, ...) for the agents of lifecycle-flow.md. Merge their replies with step 2 above.
 *   --check-packets <dir>  step 2: also write the second-check prompts for the new findings of --check-severity or
 *                       above (unit-review/verify.md, line === FINDINGS TO CHECK ===)
 *   --check-severity <s>  the lowest severity to check (default high; a full audit uses low, so that every new finding is checked)
 *   --verdicts <dir>    step 2, after the checkers ran: the same merge with the checker outputs (check-001.txt, ...)
 *                       in place of --check-packets. Each checked new finding gets its verdict in cross-unit.json/md.
 *   --known <f>         a cross-unit.json of an earlier round or pass (more than one time): its new findings go into
 *                       the index of each prompt, so that the agents do not report them again, and step 2 drops a
 *                       new finding at the same file, category, and title. --unresolved adds its file by itself.
 *   --org-context <f>   organisation context file (default: .security-audit/context.md of --repo when it exists;
 *                       org-context.cjs): each prompt of step 1 gets the topics that the words of its items select
 *   --instructions <f>  the agent's instructions (default cross-unit.md beside this script)
 *   --packets <dir>     step 2: the directory of step 1
 *   --replies <dir>     step 2: one reply for each prompt: x001.json (or .txt, .md), or the agent's event stream
 *   --help              print this text
 *
 * Exit status: 0 done. 3 (step 2) at least one prompt has no usable reply: the other replies are merged, and the
 * report names the prompt. 2 bad arguments or input.
 */

const fs = require("fs");
const path = require("path");
const { gitTarget, rethrowRefused } = require("../safe-git.cjs");
const gate = require("../diff-review/gate.cjs");
const units = require("./merge-units.cjs");
const classes = require("../attack-classes.cjs");
const planner = require("./plan-units.cjs");
const orgContext = require("../org-context.cjs");
const parsers = require("../deps/parsers.cjs");
const targetFiles = require("../target-files.cjs");

const DATA_MARKER = "=== CROSS-UNIT DATA ===";
const LIFECYCLE_MARKER = "=== LIFECYCLE DATA ===";
const LIFECYCLE_FAMILIES = 25;
const LIFECYCLE_CLASSES = classes.LIFECYCLE;
const classBlock = classes.classBlock;
const lifecycleClasses = () => classes.render(classes.LIFECYCLE, path.join(__dirname, ".."));
const EXIT_MISSING = 3;
const VERDICTS = ["defect", "no-defect", "unresolved"];
const ITEM_ID = /^([FX]-[0-9a-f]{10}(-\d{1,3})?|[LONAHIP]-[a-z0-9]{1,8}|N-u\d{3,4}|C-\d{1,3})$/;
// The reachability prompts of the dependency check: package versions in one prompt, and the advisories that are items
// by default (production dependencies, severity medium or above or not known).
const ADVISORIES = Object.freeze({ perPrompt: 10, minSeverity: "medium" });
// The chain step: the primitives that it needs, and the confirmed findings that one prompt lists.
const CHAINS = Object.freeze({ primitives: 2, confirmed: 40 });
// The variant search: the lowest severity of a finding that gets a prompt, and the most prompts for one repository.
const VARIANTS = Object.freeze({ severity: "medium", prompts: 10 });
// The entry-point pass: the units of one inventory prompt (--entry-units), and the most group prompts.
const ENTRY_UNITS = 15;
const ENTRY_GROUPS = 25;
const LIMITS = Object.freeze({ resolutions: 200, groups: 60, findings: 40, text: 1200, reportRows: 300 });
const FINDING_FIELDS = ["title", "severity", "confidence", "category", "cwe", "file", "line", "attacker", "path", "missing_control", "impact", "fix", "check", "tracked", "holds_if"];

function parseArgs(argv) {
  const opts = { report: null, plan: null, out: null, repo: null, context: [], budget: 60, maxItems: 40, maxBytes: 60000, instructions: null, packets: null, replies: null, unresolved: null, advisories: null, known: [], checkPackets: null, verdicts: null, checkSeverity: "high", lifecycleInventory: false, lifecycleStates: null, entryInventory: false, entryGroups: null, entryUnits: ENTRY_UNITS, variants: false, variantSeverity: VARIANTS.severity, maxVariants: VARIANTS.prompts, history: false, deps: null, depSources: null, depParsers: null, allAdvisories: false, chains: false, help: false };
  const values = { "--org-context": "orgContext", "--report": "report", "--plan": "plan", "--out": "out", "--repo": "repo", "--instructions": "instructions", "--packets": "packets", "--replies": "replies", "--unresolved": "unresolved", "--advisories": "advisories", "--check-packets": "checkPackets", "--verdicts": "verdicts", "--check-severity": "checkSeverity", "--lifecycle-states": "lifecycleStates", "--entry-groups": "entryGroups", "--variant-severity": "variantSeverity", "--deps": "deps", "--dep-sources": "depSources", "--dep-parsers": "depParsers" };
  const numbers = { "--budget": "budget", "--max-items": "maxItems", "--max-bytes": "maxBytes", "--entry-units": "entryUnits", "--max-variants": "maxVariants" };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") return { ...opts, help: true };
    if (arg === "--lifecycle-inventory") { opts.lifecycleInventory = true; continue; }
    if (arg === "--entry-inventory") { opts.entryInventory = true; continue; }
    if (arg === "--variants") { opts.variants = true; continue; }
    if (arg === "--history") { opts.history = true; continue; }
    if (arg === "--all-advisories") { opts.allAdvisories = true; continue; }
    if (arg === "--chains") { opts.chains = true; continue; }
    if (!values[arg] && !numbers[arg] && arg !== "--context" && arg !== "--known") throw new Error(`unknown argument ${arg}`);
    if (i + 1 >= argv.length) throw new Error(`${arg} needs a value`);
    const value = argv[i + 1];
    i += 1;
    if (arg === "--context") opts.context.push(value);
    else if (arg === "--known") opts.known.push(value);
    else if (numbers[arg]) {
      const n = Number(value);
      if (!Number.isInteger(n) || n < 1) throw new Error(`${arg} needs a positive integer`);
      opts[numbers[arg]] = n;
    } else opts[values[arg]] = value;
  }
  if (!opts.report || !opts.out) throw new Error("--report and --out are required");
  if (opts.packets || opts.replies) {
    if (!opts.packets || !opts.replies) throw new Error("step 2 needs --packets and --replies");
  } else if (!opts.plan && !opts.lifecycleStates && !opts.entryGroups && !opts.variants && !opts.history && !opts.depSources && !opts.depParsers && !opts.chains) throw new Error("step 1 needs --plan");
  if (opts.depSources && !opts.unresolved) throw new Error("--dep-sources needs --unresolved <cross-unit.json>");
  return opts;
}

function readJson(file, what) {
  let data;
  try { data = JSON.parse(fs.readFileSync(file, "utf8")); } catch (error) { throw new Error(`cannot read ${what} ${file} (${error.code || "not JSON"})`); }
  if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error(`${what} ${file} is not a JSON object`);
  return data;
}

/** The items to resolve, each with an id, the path that sorts it, and the full record that the agent gets. */
function collectItems(report, plan) {
  const firstFile = Object.fromEntries((plan.units || []).map((u) => [u.id, (u.files && u.files[0]) || ""]));
  const items = [];
  for (const f of report.findings || []) {
    if (f.confidence === "high") continue;
    items.push({ id: f.id, kind: "finding", sort: f.file, record: { id: f.id, ...pick(f, FINDING_FIELDS) } });
  }
  (report.leads || []).forEach((lead, i) => items.push({ id: `L-${String(i + 1).padStart(3, "0")}`, kind: "lead", sort: lead.file,
    record: { file: lead.file, line: lead.line, question: lead.question, from: lead.from } }));
  (report.open || []).forEach((item, i) => items.push({ id: `O-${String(i + 1).padStart(3, "0")}`, kind: "open", sort: item.file || firstFile[item.from] || "",
    record: { file: item.file, line: item.line, claim: item.claim, decides: item.decides, look: item.look, from: item.from } }));
  for (const note of report.notes || []) {
    if (typeof note.unit !== "string" || !/^u\d{3,4}$/.test(note.unit)) continue;
    items.push({ id: `N-${note.unit}`, kind: "note", sort: firstFile[note.unit] || "", record: { unit: note.unit, text: note.text } });
  }
  for (const item of items) item.record = { id: item.id, ...item.record };
  items.sort((a, b) => (a.sort < b.sort ? -1 : a.sort > b.sort ? 1 : a.id < b.id ? -1 : 1));
  return items;
}

function pick(object, fields) {
  return Object.fromEntries(fields.filter((k) => object[k] !== undefined && object[k] !== "" && object[k] !== null).map((k) => [k, object[k]]));
}

/** The items that a first round left unresolved, with what that round found. New candidates (C-) become items too. */
function unresolvedItems(items, previous) {
  const byId = new Map(items.map((item) => [item.id, item]));
  const out = [];
  for (const r of previous.resolutions || []) {
    if (r.verdict !== "unresolved") continue;
    const earlier = { reason: r.reason, decides: r.decides, evidence: r.evidence };
    const base = byId.get(r.id);
    if (base) out.push({ ...base, record: { ...base.record, ...(r.claim ? { candidate: r.claim } : {}), earlier_round: earlier } });
    else if (/^C-/.test(r.id)) {
      // C- ids of different prompts of the first round can be the same: number them again.
      const id = `C-${out.filter((item) => item.kind === "candidate").length + 1}`;
      out.push({ id, kind: "candidate", sort: "", record: { id, claim: r.claim, earlier_round: earlier } });
    }
  }
  // A note can be unresolved more than one time (one for each dropped candidate): keep one item for each id and claim.
  const seen = new Set();
  return out.filter((item) => { const k = `${item.id} ${item.record.candidate || ""}`; if (seen.has(k)) return false; seen.add(k); return true; });
}

/**
 * The level of the severity of an advisory (deps.json `severity`): a word of the database (LOW, MODERATE, HIGH,
 * CRITICAL) or a CVSS score. null when it is not known, for example a CVSS vector.
 */
function advisorySeverity(value) {
  const text = String(value === null || value === undefined ? "" : value).trim().toLowerCase();
  if (/^(low|medium|high|critical)$/.test(text)) return text;
  if (text === "moderate") return "medium";
  if (/^\d+(\.\d+)?$/.test(text)) {
    const score = Number(text);
    return score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : score > 0 ? "low" : null;
  }
  return null;
}

/**
 * The advisories that become items: by default those of production (not dev) dependencies with a severity of medium
 * or above, or with no known severity. `all` keeps every advisory.
 */
function chosenAdvisories(advisories, all = false) {
  const floor = gate.SEVERITIES.indexOf(ADVISORIES.minSeverity);
  const keep = (a) => all || (!a.dev && (advisorySeverity(a.severity) === null || gate.SEVERITIES.indexOf(advisorySeverity(a.severity)) >= floor));
  const list = (advisories || []).filter((a) => a && typeof a === "object");
  return { kept: list.filter(keep), left: list.filter((a) => !keep(a)) };
}

/** One item for each package version that has an advisory. */
function advisoryItems(deps) {
  const byPackage = new Map();
  for (const a of deps.advisories || []) {
    const key = `${a.ecosystem} ${a.package} ${a.version}`;
    if (!byPackage.has(key)) byPackage.set(key, { ecosystem: a.ecosystem, package: a.package, version: a.version, direct: a.direct, dev: a.dev, lockfiles: a.lockfiles, advisories: [] });
    byPackage.get(key).advisories.push({ id: a.id, aliases: (a.aliases || []).join(", "), severity: a.severity || "", summary: a.summary, fixed: (a.fixed || []).join(", "), affected_symbols: (a.symbols || []).join("; "), details: String(a.details || "").slice(0, 1500) });
  }
  return [...byPackage.values()].map((record, i) => {
    const id = `A-${String(i + 1).padStart(3, "0")}`;
    return { id, kind: "advisory", sort: `${record.dev ? 1 : 0} ${record.direct ? 0 : 1} ${record.package}`, record: { id, ...record } };
  });
}

// Lens 2: the security fixes in the history of the repository. A commit qualifies when its subject names a security
// term (FIX_STRONG), or a weaker term (FIX_WEAK) together with a fix word, or when its message names an advisory or a
// security ticket (FIX_TICKET). It must change at least one file that a unit reviewer reads, other than a manifest,
// and not be a version update of a dependency (DEP_BUMP).
const HISTORY = Object.freeze({ commits: 15, perPrompt: 5, prompts: 3, diffLines: 20, files: 10, scan: 5000, tries: 200, line: 200, body: 300 });
const FIX_GREP = "security|vuln|CVE-|GHSA-|xss|csrf|ssrf|inject|bypass|auth|escape|sanitiz|overflow|traversal|leak";
const FIX_STRONG = /(security|vuln|xss|csrf|ssrf|traversal|bypass|sanitiz)/i;
const FIX_WEAK = /(inject|auth(?!or)|escap|overflow|leak)/i;
const FIX_WORD = /\b(fix|prevent|harden|patch|restrict|reject|deny|denies|validat|check|block|close|guard|enforc|protect|limit|require)/i;
const FIX_TICKET = /\b(CVE-\d{4}-\d+|GHSA-[\w-]+)/i;
// A version update of a dependency is a fix with no root cause in this code: the dependency check covers it.
const DEP_BUMP = /\b(bump|update|upgrade)s?\b[^:]*\b(packages?|dependenc|versions?|to v?\d)/i;
const MANIFEST = /(^|\/)(package\.json|go\.(mod|sum)|Cargo\.toml|requirements[^/]*\.txt|pyproject\.toml|Gemfile|pom\.xml|build\.gradle(\.kts)?|[^/]*\.lock|\.nvmrc|\.node-version|\.tool-versions)$/;

function gitText(repo, args) {
  try { return gitTarget(repo, args, { maxBuffer: 64 * 1024 * 1024 }).toString("utf8"); } catch (error) {
    planner.gitStartWarning(error, "cross-unit");
    throw error;
  }
}

/**
 * The history items (H-) of a checkout: up to HISTORY.commits commits that name a security fix, each with the files
 * that it changed and the first HISTORY.diffLines lines of its change. Returns { commits, seeds, reason }: `commits`
 * is the length of the history; `reason` says why there is no seed.
 */
function historySeeds(repo) {
  let commits = 0;
  try { commits = Number(gitText(repo, ["rev-list", "--count", "HEAD"]).trim()) || 0; } catch (error) { rethrowRefused(error); return { commits: 0, seeds: [], reason: "not a git checkout" }; }
  if (commits < 2) {
    let shallow = false;
    try { shallow = gitText(repo, ["rev-parse", "--is-shallow-repository"]).trim() === "true"; } catch (error) { rethrowRefused(error); }
    return { commits, seeds: [], reason: shallow ? "shallow clone" : "no history (one commit)" };
  }
  let log;
  try { log = gitText(repo, ["log", "--no-merges", "-i", "-E", `--grep=${FIX_GREP}`, "-n", String(HISTORY.scan), "--date=short", "--format=%H%x1f%ad%x1f%s%x1f%b%x1e"]); } catch (error) { rethrowRefused(error); return { commits, seeds: [], reason: "git log failed" }; }
  const candidates = [];
  log.split("\x1e").forEach((record, order) => {
    const [sha, date, subject = "", body = ""] = record.replace(/^\n+/, "").split("\x1f");
    if (!/^[0-9a-f]{40,64}$/.test(sha || "")) return;
    const score = (FIX_TICKET.test(`${subject}\n${body}`) ? 3 : 0) + (FIX_STRONG.test(subject) ? 2 : 0) + (FIX_WEAK.test(subject) && FIX_WORD.test(subject) ? 1 : 0);
    if (score && !DEP_BUMP.test(subject)) candidates.push({ sha, date, subject, body, score, order });
  });
  // The strongest first; among equals, the most recent.
  candidates.sort((a, b) => b.score - a.score || a.order - b.order);
  const seeds = [];
  let missing = 0;
  for (const c of candidates.slice(0, HISTORY.tries)) {
    if (seeds.length >= HISTORY.commits) break;
    // A show fails on a missing object (a partial clone): the commit is not a seed.
    let files;
    try { files = gitText(repo, ["show", "--format=", "--name-only", "-z", c.sha]).split("\0").filter(Boolean); } catch (error) { rethrowRefused(error); missing += 1; continue; }
    const code = files.filter((f) => planner.roleOfPath(f).review && !MANIFEST.test(f));
    if (!code.length) continue;
    const diff = [];
    let shown;
    try { shown = gitText(repo, ["show", "--format=", "--no-color", "--unified=1", c.sha, "--", ...code.slice(0, HISTORY.files)]); } catch (error) { rethrowRefused(error); missing += 1; continue; }
    for (const line of shown.split("\n")) {
      if (diff.length >= HISTORY.diffLines) break;
      if (line.startsWith("+++ ")) diff.push(`file ${line.replace(/^\+\+\+ (b\/)?/, "")}`);
      else if (/^(@@|[+-])/.test(line) && !line.startsWith("--- ")) diff.push(line.slice(0, HISTORY.line));
    }
    const id = `H-${String(seeds.length + 1).padStart(3, "0")}`;
    seeds.push({ id, kind: "history", sort: "", record: { id, commit: c.sha.slice(0, 12), date: c.date, subject: c.subject.slice(0, HISTORY.line),
      ...(c.body.trim() ? { message: c.body.replace(/\s+/g, " ").trim().slice(0, HISTORY.body) } : {}),
      files: code.slice(0, HISTORY.files).join(", ") + (code.length > HISTORY.files ? `, and ${code.length - HISTORY.files} more` : ""), diff } });
  }
  return { commits, seeds, reason: seeds.length ? null : missing ? `git show failed for ${missing} commits that name a security fix (a partial clone with missing objects?)` : "no commit names a security fix" };
}

// Lens 3: the security properties that the documents of the repository state.
const INVARIANTS = Object.freeze({ statements: 30, bytes: 4096, length: 300, files: 400, fileBytes: 200000 });
const INVARIANT_WORD = /\b(must|never|always|only|invariants?|guarantee[sd]?)\b/i;
const SECURITY_TERM = /\b(auth\w*|permissions?|privilege\w*|tenants?|accounts?|owner\w*|secrets?|tokens?|keys?|credentials?|passwords?|sessions?|cookies?|csrf|xss|inject\w*|sanitiz\w*|escap\w*|encrypt\w*|decrypt\w*|signatures?|signed|verif\w*|validat\w*|trust\w*|untrusted|access|admins?|roles?|scopes?|isolat\w*|leak\w*|expos\w*|sensitive|pii|tls|https|certificates?|hash\w*|nonces?|replay\w*|origins?|cors|rate.?limit\w*|attackers?|security)\b/i;
const DOC_EXT = /\.(md|markdown|mdx|rst|txt|adoc)$/i;
// The kinds of documents. The statements are taken in turn from each kind, so that a large docs directory does not
// take every place.
const DOC_KINDS = [
  (f) => /^security$/i.test(path.posix.basename(f)) || /(^|[-_])security\.(md|markdown|mdx|rst|txt|adoc)$/i.test(path.posix.basename(f)),
  (f) => /threat[-_ ]?model/i.test(path.posix.basename(f)) && DOC_EXT.test(f),
  (f) => /(^|\/)(docs?|design|adrs?|rfcs?|architecture|decisions)\//i.test(f) && DOC_EXT.test(f),
  (f) => /^(AGENTS|CLAUDE)\.md$/i.test(path.posix.basename(f)),
  (f) => /^readme(\.(md|markdown|rst|txt|adoc))?$/i.test(path.posix.basename(f)),
];
const README_KIND = 4;

/**
 * The statements of security properties in the documents of a checkout: SECURITY files, threat models, AGENTS.md and
 * CLAUDE.md, docs and design records, and the security sections of README files. A statement is a sentence of a line,
 * a paragraph, or a bullet that has an invariant word and names a security term. At most INVARIANTS.statements, and
 * INVARIANTS.bytes of text. The line of a statement is the first line of its paragraph or bullet.
 * A document that is a symbolic link is read only with `acceptLinks` (plan.json `symlinks.accepted`); else its path
 * goes into `skipped`.
 */
function statedInvariants(repo, { acceptLinks = false, skipped = [] } = {}) {
  const docs = [];
  for (const f of planner.listFiles(repo).files) {
    if (/(^|\/)(node_modules|vendor|third_party|\.git)\//.test(f) || /changelog/i.test(f)) continue;
    const kind = DOC_KINDS.findIndex((test) => test(f));
    if (kind >= 0) docs.push({ file: f, kind, depth: f.split("/").length });
  }
  docs.sort((a, b) => a.kind - b.kind || a.depth - b.depth || (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));
  const byKind = DOC_KINDS.map(() => []);
  const seen = new Set();
  for (const doc of docs.slice(0, INVARIANTS.files)) {
    if (byKind[doc.kind].length >= INVARIANTS.statements) continue;
    const read = targetFiles.readTarget(repo, doc.file, { maxBytes: INVARIANTS.fileBytes, acceptLinks });
    if (read.text === undefined) { if (read.skip === targetFiles.SKIP_LINK) skipped.push(doc.file); continue; }
    const text = read.text;
    // A block is a paragraph, a bullet with its continuation lines, or a table row; a statement is one sentence of it.
    const blocks = [];
    let fence = false;
    let section = "";
    let block = null;
    const flush = () => { if (block) blocks.push(block); block = null; };
    for (const [i, raw] of text.split("\n").entries()) {
      if (/^\s*(```|~~~)/.test(raw)) { flush(); fence = !fence; continue; }
      if (fence) continue;
      const heading = raw.match(/^\s{0,3}#{1,6}\s+(.*)$/);
      if (heading) { flush(); section = heading[1]; continue; }
      if (!raw.trim()) { flush(); continue; }
      if (doc.kind === README_KIND && !/secur|threat/i.test(section)) continue;
      const bullet = /^\s*(>\s*)*([-*+]|\d+[.)])\s+/.test(raw) || /^\s*\|/.test(raw);
      const line = raw.replace(/^\s*(>\s*)*(([-*+]|\d+[.)])\s+)?/, "").replace(/\|/g, " ");
      if (bullet || !block) { flush(); block = { line: i + 1, text: line }; } else block.text += ` ${line}`;
    }
    flush();
    for (const b of blocks) {
      for (const sentence of b.text.replace(/\s+/g, " ").trim().split(/(?<=[.!?])\s+(?=[A-Z`*(\[])/)) {
        if (sentence.length < 20 || !INVARIANT_WORD.test(sentence) || !SECURITY_TERM.test(sentence)) continue;
        const statement = sentence.slice(0, INVARIANTS.length);
        const key = statement.toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        byKind[doc.kind].push({ doc, line: b.line, statement });
      }
    }
  }
  // One statement of each kind in turn, while the limits allow; then in the order of the documents.
  const chosen = [];
  let bytes = 0;
  for (let round = 0; chosen.length < INVARIANTS.statements && byKind.some((list) => list.length > round); round += 1) {
    for (const list of byKind) {
      const s = list[round];
      if (!s || chosen.length >= INVARIANTS.statements || bytes + Buffer.byteLength(s.statement) > INVARIANTS.bytes) continue;
      chosen.push(s);
      bytes += Buffer.byteLength(s.statement);
    }
  }
  const order = (s) => docs.indexOf(s.doc);
  chosen.sort((a, b) => order(a) - order(b) || a.line - b.line);
  const out = chosen.map((s, i) => {
    const id = `I-${String(i + 1).padStart(3, "0")}`;
    return { id, kind: "invariant", sort: s.doc.file, record: { id, file: s.doc.file, line: s.line, statement: s.statement } };
  });
  return out;
}

/** The I- items divided among the prompts of round 1, in order, so that they add no prompt. */
function spreadItems(groups, extra) {
  if (!extra.length) return groups;
  if (!groups.length) return [extra];
  return groups.map((group, i) => [...group, ...extra.slice(Math.floor((i * extra.length) / groups.length), Math.floor(((i + 1) * extra.length) / groups.length))]);
}

/** Consecutive items in the order of their paths, so that the items of one part of the code are in one prompt. */
function chunk(items, maxItems, maxBytes) {
  const groups = [];
  let current = [];
  let bytes = 0;
  for (const item of items) {
    const size = JSON.stringify(item.record).length;
    if (current.length && (current.length >= maxItems || bytes + size > maxBytes)) { groups.push(current); current = []; bytes = 0; }
    current.push(item);
    bytes += size;
  }
  if (current.length) groups.push(current);
  return groups;
}

// A read tool can cut a long line (opencode cuts at 2000 characters), so no line of a prompt is longer than this.
const LINE = 400;

function wrap(text) {
  const words = String(text).split(" ");
  const lines = [];
  let line = "";
  for (const word of words) {
    for (let w = word; w.length; w = w.slice(LINE)) {
      const part = w.slice(0, LINE);
      if (line && line.length + 1 + part.length > LINE) { lines.push(line); line = part; } else line = line ? `${line} ${part}` : part;
    }
  }
  if (line) lines.push(line);
  return lines;
}

/** The items as text blocks: one block for each item, each field on its own lines, no line longer than LINE. */
function itemBlocks(records) {
  const longest = Math.max(2, ...records.flatMap((r) => JSON.stringify(r).match(/`+/g) || []).map((m) => m.length));
  const fence = "`".repeat(longest + 1);
  const out = [fence];
  const field = (key, value) => {
    if (value === undefined || value === null || value === "") return;
    if (typeof value === "object") { for (const [k, v] of Object.entries(value)) field(`${key}.${k}`, v); return; }
    const [first, ...rest] = wrap(gate.cleanText(value, 8000));
    out.push(`${key}: ${first}`, ...rest.map((l) => `  ${l}`));
  };
  for (const record of records) {
    out.push(`--- ${record.id}`);
    for (const [k, v] of Object.entries(record)) if (k !== "id") field(k, v);
  }
  out.push(fence);
  return out.join("\n");
}

function contextName(dir) {
  return path.basename(path.resolve(dir));
}

/**
 * The absolute source directories of a package version in the context directories: the directory that scan-deps
 * --fetch-sources unpacked (<ecosystem>-<name>-<version>), and in it the one top directory of the archive when it has
 * only that (`package/` of an npm archive). Agents cite these paths: a relative path is a file of the repository.
 */
function sourceDirs(contexts, ecosystem, name, versions) {
  const out = [];
  for (const dir of contexts) {
    for (const v of versions) {
      // The same name as scan-deps.cjs sourceDirName.
      const d = path.resolve(dir, [ecosystem, name, v].map((s) => String(s).replace(/[^A-Za-z0-9._-]+/g, "_")).join("-"));
      if (!fs.existsSync(d)) continue;
      let entries = [];
      try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch { /* unreadable */ }
      out.push(entries.length === 1 && entries[0].isDirectory() ? path.join(d, entries[0].name) : d);
    }
  }
  return out;
}

/** The new findings of earlier rounds and passes (--known, and the --unresolved file). */
function knownFindings(opts) {
  const files = [...new Set([...opts.known, ...(opts.unresolved ? [opts.unresolved] : [])])];
  return files.flatMap((f) => readJson(f, "earlier round").findings || []).filter((f) => f && typeof f.id === "string");
}

/** The scope of the audit (plan-units.cjs --scope), from findings.json or plan.json: paths of the checkout; empty for the whole repository. */
function auditScope(report, plan) {
  const list = Array.isArray(report && report.scope) && report.scope.length ? report.scope : Array.isArray(plan && plan.scope) ? plan.scope : [];
  return list.filter((x) => typeof x === "string").map((x) => x.replace(/^\.\//, "").replace(/\/+$/, "")).filter((x) => x && x !== ".");
}

/** Is a new finding outside the scope? A finding in a context repository or a dependency source is not a file of the checkout: it stays. */
function outOfScope(f, scope, contexts = []) {
  return scope.length > 0 && f.location !== "in-context" && !planner.inScope(String(f.file || "").replace(/^\.\//, ""), scope) && !gate.resolveInSources(contexts, f.file);
}

function renderHeader(instructions, opts, report, plan, marker, index, total, guidance = "") {
  const out = [classes.withParts(instructions.trim(), { MARKER: marker, BUDGET: opts.budget }, path.join(__dirname, "..")), "", classes.candidateRules(path.join(__dirname, "..")), ""];
  if (guidance) out.push(guidance, "");
  out.push(marker, "");
  out.push("## Audit", "");
  out.push(`- Prompt ${index + 1} of ${total}. The repository is \`${path.resolve(opts.repo || ".")}\`. Commit: ${report.commit ? `\`${report.commit}\`` : "not known"}.`);
  out.push(`- Units: ${(plan.units || []).length}. Findings: ${(report.findings || []).length}. Leads: ${(report.leads || []).length}. Open conditions: ${(report.open || []).length}.`);
  const scope = auditScope(report, plan);
  if (scope.length) out.push(`- Scope of the audit: ${scope.map((x) => `\`${gate.cleanText(x, 300)}\``).join(", ")}. Report a finding only at a file in the scope. Read a file outside it only to follow a path. The merge drops a finding at a file outside the scope.`);
  if (opts.context.length) {
    out.push("- Context repositories that you may read. Cite a file in one with its absolute path: a relative path is a file of the repository under review.");
    for (const dir of opts.context) out.push(`  - \`${contextName(dir)}\`: \`${path.resolve(dir)}\``);
  } else out.push("- No context repository. A fact in another repository is `unresolved`.");
  if (!report.threat_model) out.push("- The repository has no threat model file.");
  else out.push(`- The threat model file is \`${gate.cleanText(report.threat_model.path || report.threat_model.file || "", 300)}\`. Read it.`);
  out.push("", "## Units", "", "Each unit and its first files.", "");
  for (const unit of plan.units || []) {
    const files = unit.files || [];
    out.push(`- ${unit.id}: ${files.slice(0, 4).map((f) => `\`${gate.cleanText(f, 200)}\``).join(", ")}${files.length > 4 ? `, and ${files.length - 4} more` : ""}`);
  }
  out.push("", "## Index of all findings", "");
  for (const f of [...(report.findings || []), ...knownFindings(opts)]) out.push(`- ${f.id} ${f.severity}/${f.confidence} \`${gate.cleanText(`${f.file}:${f.line}`, 300)}\`: ${gate.cleanText(f.title, 200)}`);
  return out;
}

function renderPacket(instructions, opts, report, plan, group, index, total, context = null) {
  const items = itemBlocks(group.map((item) => item.record));
  // The topics of the organisation context file that the words of the items select.
  const guidance = orgContext.contextSection([{ path: "", text: items }], context, "prompt").text;
  const out = renderHeader(instructions, opts, report, plan, DATA_MARKER, index, total, guidance);
  out.push("", "## Items of this packet", "", "Resolve each of these items (step 1 of the instructions).", "");
  out.push("Each item starts with a line `--- <id>`. A long value continues on the lines that start with two spaces.", "");
  out.push(items);
  out.push("", gate.endMarker(DATA_MARKER), "");
  return out.join("\n");
}

function writeLifecycle(opts) {
  const report = readJson(opts.report, "report");
  if (!Array.isArray(report.findings)) throw new Error(`${opts.report} is not a findings.json of merge-units.cjs`);
  for (const dir of opts.context) if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) throw new Error(`--context ${dir} is not a directory`);
  const plan = opts.plan ? readJson(opts.plan, "plan") : { units: [] };
  fs.mkdirSync(opts.out, { recursive: true });
  const index = [];
  if (opts.lifecycleInventory) {
    if (!opts.plan) throw new Error("--lifecycle-inventory needs --plan");
    const instructions = fs.readFileSync(opts.instructions || path.join(__dirname, "lifecycle-inventory.md"), "utf8");
    const out = renderHeader(instructions, opts, report, plan, LIFECYCLE_MARKER, 0, 1);
    out.push("", gate.endMarker(LIFECYCLE_MARKER), "");
    fs.writeFileSync(path.join(opts.out, "l000.md"), out.join("\n"));
    index.push({ name: "l000", items: [] });
  } else {
    let reply;
    try { reply = gate.extractObject(fs.readFileSync(opts.lifecycleStates, "utf8"), "families", "inventory"); } catch (error) {
      if (error instanceof gate.OutputError) throw new Error(`--lifecycle-states: ${error.message}`);
      throw error;
    }
    const families = reply.families.filter((f) => f && typeof f === "object").slice(0, LIFECYCLE_FAMILIES);
    if (!families.length) throw new Error("--lifecycle-states: the reply has no family");
    const instructions = fs.readFileSync(opts.instructions || path.join(__dirname, "lifecycle-flow.md"), "utf8");
    const classes = lifecycleClasses();
    families.forEach((family, i) => {
      const name = `s${String(i + 1).padStart(3, "0")}`;
      const out = renderHeader(instructions, opts, report, plan, LIFECYCLE_MARKER, i, families.length);
      out.push("", "## Your state family", "", "The map of the earlier agent. Each entry starts with a line `--- <id>`; a long value continues on the lines that start with two spaces.", "");
      const record = { id: typeof family.id === "string" ? gate.cleanText(family.id, 20) : `S${i + 1}` };
      for (const key of ["name", "grants", "stores", "creates", "uses", "ends", "derived", "paths"]) if (family[key] !== undefined) record[key] = family[key];
      out.push(itemBlocks([record]), "");
      out.push("## Attack classes for this pass", "", "These blocks are from the class files of the skill. Apply each block that fits your family to every flow of it (step 2 of the instructions).", "", classes);
      out.push(gate.endMarker(LIFECYCLE_MARKER), "");
      fs.writeFileSync(path.join(opts.out, `${name}.md`), out.join("\n"));
      index.push({ name, items: [] });
    });
  }
  fs.writeFileSync(path.join(opts.out, "items.json"), `${JSON.stringify({ version: 1, kind: opts.lifecycleInventory ? "lifecycle-inventory" : "lifecycle", known: opts.known.map((f) => path.resolve(f)), report: path.resolve(opts.report), context: opts.context.map((d) => ({ name: contextName(d), dir: path.resolve(d) })), packets: index }, null, 2)}\n`);
  process.stderr.write(`cross-unit: ${index.length} lifecycle prompt${index.length === 1 ? "" : "s"} (${opts.out})\n`);
  return 0;
}

const ENTRY_MARKER = "=== ENTRY DATA ===";
const ENTRY_CONTROLS = ["authentication", "authorization", "tenant_scope", "csrf_origin", "rate_limit", "input_bounds", "replay", "state_guard"];
const ENTRIES_PER_PROMPT = 40;
// An entry point that writes state, judged from its route or kind; such groups go to an agent also without an outlier.
const STATE_CHANGE = /\b(POST|PUT|PATCH|DELETE)\b|\b(state change|mutat|write|create|update|delete|revoke|enroll|approve|deny|register|remove|consumer|webhook|job)/i;

const FORMS_PER_ENTRY = 12;

/**
 * Two readers of one input: the forms of an entry point (entry-inventory.md) where the authorization decision reads a
 * request field in one form and the router, a proxy, or the upstream reads the same field in another form. The decision
 * is then about one object, and the request reaches another.
 */
function formOutliers(e) {
  if (!Array.isArray(e.forms)) return [];
  const norm = (v) => gate.cleanText(String(v), 80).toLowerCase().replace(/\s+/g, " ").trim();
  const forms = e.forms.filter((f) => f && typeof f === "object" && ["field", "reader", "form"].every((k) => typeof f[k] === "string" && f[k].trim())).slice(0, FORMS_PER_ENTRY);
  const out = [];
  const seen = new Set();
  for (const auth of forms.filter((f) => norm(f.reader) === "authorization")) {
    for (const other of forms.filter((f) => norm(f.reader) !== "authorization" && norm(f.field) === norm(auth.field) && norm(f.form) !== norm(auth.form))) {
      const key = `${norm(auth.field)} ${norm(auth.form)} ${norm(other.reader)} ${norm(other.form)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ entry: e.id, control: "authorization", kind: "form", field: norm(auth.field), reads: `${norm(auth.form)} at ${gate.cleanText(String(auth.at || "?"), 200)}`,
        other: `${norm(other.reader)}${other.component ? ` (${gate.cleanText(String(other.component), 80)})` : ""} reads ${norm(other.form)} at ${gate.cleanText(String(other.at || "?"), 200)}` });
    }
  }
  return out;
}

/**
 * Peer groups of an entry-point map, and the outliers of each: a control that most peers have and one lacks, or the
 * reverse; and an entry whose authorization reads a field in another form than another reader on its path (`form`).
 */
function entryGroups(entries) {
  const byKind = new Map();
  for (const e of entries) {
    if (!e || typeof e !== "object" || typeof e.kind !== "string") continue;
    const kind = gate.cleanText(e.kind, 80).toLowerCase();
    if (!byKind.has(kind)) byKind.set(kind, []);
    byKind.get(kind).push(e);
  }
  const groups = [];
  for (const [kind, list] of byKind) {
    const has = (e, c) => Boolean(e.controls && typeof e.controls[c] === "string" && e.controls[c].trim());
    const outliers = [];
    if (list.length >= 3) {
      for (const c of ENTRY_CONTROLS) {
        const n = list.filter((e) => has(e, c)).length;
        // Strict majorities only: an even split says nothing about the intent.
        if (n * 2 > list.length && n < list.length) for (const e of list.filter((x) => !has(x, c))) outliers.push({ entry: e.id, control: c, kind: "missing", peers_with: n, peers: list.length });
        if (n > 0 && n * 3 <= list.length) for (const e of list.filter((x) => has(x, c))) outliers.push({ entry: e.id, control: c, kind: "only", peers_with: n, peers: list.length });
      }
    }
    for (const e of list) outliers.push(...formOutliers(e));
    const changes = list.some((e) => STATE_CHANGE.test(`${e.route || ""} ${kind}`));
    if (outliers.length || changes) groups.push({ kind, entries: list, outliers, changes });
  }
  groups.sort((a, b) => b.outliers.length - a.outliers.length || b.entries.length - a.entries.length);
  return groups;
}

// The files of a reply directory that are not replies: the log, the settings, and the self-test of delegate/run-agents.cjs.
// Its raw/ directory holds the event streams; a directory is never read.
const NOT_REPLY = /^(run-agents\.(json|log)|items\.json|self-test\.jsonl)$/;

function replyFiles(target) {
  if (!fs.statSync(target).isDirectory()) return [target];
  return fs.readdirSync(target, { withFileTypes: true }).filter((e) => e.isFile() && /\.(txt|json|md|jsonl)$/.test(e.name) && !NOT_REPLY.test(e.name))
    .map((e) => path.join(target, e.name)).sort();
}

/**
 * The entry points of the replies of the inventory agents (a directory, or one file). A reply that is not valid stops
 * the step: without its entry points the map would look complete, and the step would look as if it had nothing to do.
 */
function entryReplies(target) {
  const entries = [];
  const invalid = [];
  for (const file of replyFiles(target)) {
    try { entries.push(...gate.extractObject(fs.readFileSync(file, "utf8"), "entries", "inventory").entries); } catch (error) {
      if (error instanceof gate.OutputError) { invalid.push(`${path.basename(file)}: ${error.message}`); continue; }
      throw error;
    }
  }
  if (invalid.length) throw new Error(`${invalid.length} inventory repl${invalid.length === 1 ? "y is" : "ies are"} not valid (${invalid.join("; ")}): run ${invalid.length === 1 ? "that inventory prompt" : "those inventory prompts"} again`);
  return entries;
}

function writeEntry(opts) {
  const report = readJson(opts.report, "report");
  const plan = opts.plan ? readJson(opts.plan, "plan") : { units: [] };
  fs.mkdirSync(opts.out, { recursive: true });
  const index = [];
  const sections = classes.reviewerSection(path.join(__dirname, ".."));
  if (opts.entryInventory) {
    if (!opts.plan) throw new Error("--entry-inventory needs --plan");
    const instructions = fs.readFileSync(opts.instructions || path.join(__dirname, "entry-inventory.md"), "utf8");
    const units = (plan.units || []).filter((u) => u.packet);
    const parts = [];
    for (let i = 0; i < units.length; i += opts.entryUnits) parts.push(units.slice(i, i + opts.entryUnits));
    parts.forEach((part, i) => {
      const name = `e${String(i + 1).padStart(3, "0")}`;
      const out = renderHeader(instructions, opts, report, plan, ENTRY_MARKER, i, parts.length);
      out.push("", "## Your part of the repository", "", `List the entry points whose handler is in one of these files. Read the router and the framework setup wherever they are, as far as they apply to these handlers. Other agents list the entry points of the other files. Give each entry point an id that starts with \`${name.toUpperCase()}-\`.`, "");
      for (const u of part) for (const f of u.files) out.push(`- \`${gate.cleanText(f, 300)}\``);
      out.push("", gate.endMarker(ENTRY_MARKER), "");
      fs.writeFileSync(path.join(opts.out, `${name}.md`), out.join("\n"));
      index.push({ name, items: [] });
    });
  } else {
    const groups = entryGroups(entryReplies(opts.entryGroups)).slice(0, ENTRY_GROUPS);
    const instructions = fs.readFileSync(opts.instructions || path.join(__dirname, "entry-group.md"), "utf8");
    let n = 0;
    for (const g of groups) {
      for (let i = 0; i < g.entries.length; i += ENTRIES_PER_PROMPT) {
        const part = g.entries.slice(i, i + ENTRIES_PER_PROMPT);
        const ids = new Set(part.map((e) => e.id));
        n += 1;
        const name = `g${String(n).padStart(3, "0")}`;
        const out = renderHeader(instructions, opts, report, plan, ENTRY_MARKER, n - 1, groups.length);
        out.push("", `## Your group: ${gate.cleanText(g.kind, 80)}`, "", `${g.entries.length} entry points${g.entries.length > part.length ? `; this prompt holds ${part.length} of them` : ""}. Each starts with a line \`--- <id>\`.`, "");
        out.push(itemBlocks(part.map((e) => ({ id: gate.cleanText(String(e.id || "?"), 20), route: e.route, at: e.at, controls: e.controls,
          ...(Array.isArray(e.forms) && e.forms.length ? { forms: e.forms.slice(0, FORMS_PER_ENTRY) } : {}) }))), "");
        const mine = g.outliers.filter((o) => ids.has(o.entry));
        const line = (o) => (o.kind === "form" ? `- ${o.entry}: form of ${o.field}: the authorization reads ${o.reads}; the ${o.other}` : `- ${o.entry}: ${o.kind} ${o.control} (${o.peers_with} of ${o.peers} peers have it)`);
        out.push("## Outliers", "", mine.length ? mine.map(line).join("\n") : "- None: the controls of the peers agree. Check what the group needs (step 2).", "");
        out.push(sections, "", gate.endMarker(ENTRY_MARKER), "");
        fs.writeFileSync(path.join(opts.out, `${name}.md`), out.join("\n"));
        index.push({ name, items: [] });
      }
    }
    if (!index.length) process.stderr.write("cross-unit: the map has no group with an outlier or a state change\n");
  }
  const reason = index.length ? null : opts.entryInventory ? "no unit to map" : "the map has no group with an outlier or a state change";
  fs.writeFileSync(path.join(opts.out, "items.json"), `${JSON.stringify({ version: 1, kind: opts.entryInventory ? "entry-inventory" : "entry", ...(reason ? { reason } : {}), known: opts.known.map((f) => path.resolve(f)), report: path.resolve(opts.report), context: opts.context.map((d) => ({ name: contextName(d), dir: path.resolve(d) })), packets: index }, null, 2)}\n`);
  process.stderr.write(`cross-unit: ${index.length} entry-point prompt${index.length === 1 ? "" : "s"} (${opts.out})\n`);
  return 0;
}

// The severity of a finding for the variant search: the severity of the second check when it gives one.
const variantSeverityOf = (f) => gate.SEVERITIES.indexOf(f.check && gate.SEVERITIES.includes(f.check.severity) ? f.check.severity : f.severity);

/**
 * The findings that need a variant search (UNIT-REVIEW.md, `Variant search`): a confirmed finding of severity `floor` or
 * above, or a high or critical one that the second check did not read; the severity of the check counts. The final
 * report uses the same rule to name a variant search that did not run as a gap.
 */
function variantFindings(findings, floor = VARIANTS.severity) {
  const min = gate.SEVERITIES.indexOf(floor);
  if (min < 0) throw new Error("--variant-severity: critical, high, medium, or low");
  return findings.filter((f) => variantSeverityOf(f) >= min
    && (f.check ? f.check.verdict === "confirmed" : variantSeverityOf(f) >= gate.SEVERITIES.indexOf("high")));
}

function writeVariants(opts) {
  const report = readJson(opts.report, "report");
  const plan = opts.plan ? readJson(opts.plan, "plan") : { units: [] };
  const all = [...(report.findings || []), ...knownFindings(opts)];
  const severity = variantSeverityOf;
  const eligible = variantFindings(all, opts.variantSeverity);
  const chosen = eligible.map((f, order) => ({ f, order }))
    .sort((a, b) => severity(b.f) - severity(a.f) || gate.CONFIDENCES.indexOf(b.f.confidence) - gate.CONFIDENCES.indexOf(a.f.confidence) || a.order - b.order)
    .slice(0, opts.maxVariants).map((x) => x.f);
  fs.mkdirSync(opts.out, { recursive: true });
  const instructions = fs.readFileSync(opts.instructions || path.join(__dirname, "variant.md"), "utf8");
  const sections = classes.reviewerSection(path.join(__dirname, ".."));
  const index = [];
  chosen.forEach((f, i) => {
    const name = `v${String(i + 1).padStart(3, "0")}`;
    const out = renderHeader(instructions, opts, report, plan, DATA_MARKER, i, chosen.length);
    out.push("", "## Your defect", "", itemBlocks([{ id: f.id, ...pick(f, FINDING_FIELDS) }]), "", sections, "", gate.endMarker(DATA_MARKER), "");
    fs.writeFileSync(path.join(opts.out, `${name}.md`), out.join("\n"));
    index.push({ name, items: [], source: f.id });
  });
  const reason = chosen.length ? null : `no confirmed finding of severity ${opts.variantSeverity} or above and no unchecked high or critical finding`;
  fs.writeFileSync(path.join(opts.out, "items.json"), `${JSON.stringify({ version: 1, kind: "variants", severity: opts.variantSeverity, ...(reason ? { reason } : {}), known: opts.known.map((x) => path.resolve(x)), report: path.resolve(opts.report), context: opts.context.map((d) => ({ name: contextName(d), dir: path.resolve(d) })), packets: index }, null, 2)}\n`);
  process.stderr.write(`cross-unit: ${index.length} variant prompt${index.length === 1 ? "" : "s"}, one for each confirmed finding of severity ${opts.variantSeverity} or above and each unchecked high or critical finding${eligible.length > chosen.length ? `; ${eligible.length - chosen.length} more over the limit of ${opts.maxVariants} (--max-variants)` : ""} (${opts.out})\n`);
  return 0;
}

function writeHistory(opts) {
  if (!opts.repo) throw new Error("--history needs --repo");
  const report = readJson(opts.report, "report");
  const plan = opts.plan ? readJson(opts.plan, "plan") : { units: [] };
  const history = historySeeds(opts.repo);
  const parts = [];
  for (let i = 0; i < history.seeds.length && parts.length < HISTORY.prompts; i += HISTORY.perPrompt) parts.push(history.seeds.slice(i, i + HISTORY.perPrompt));
  fs.mkdirSync(opts.out, { recursive: true });
  const instructions = fs.readFileSync(opts.instructions || path.join(__dirname, "variant.md"), "utf8");
  const sections = classes.reviewerSection(path.join(__dirname, ".."));
  const index = [];
  parts.forEach((part, i) => {
    const name = `h${String(i + 1).padStart(3, "0")}`;
    const out = renderHeader(instructions, opts, report, plan, DATA_MARKER, i, parts.length);
    out.push("", "## Your defect", "", `History items: ${part.length} commits of this repository that fixed a defect. For each item, this repository fixed this defect here: find the same root cause elsewhere, or a place where the fix is incomplete. Each item starts with a line \`--- <id>\`. A long value continues on the lines that start with two spaces. \`diff.<n>\` are the first lines of the change.`, "");
    out.push(itemBlocks(part.map((item) => item.record)), "", sections, "", gate.endMarker(DATA_MARKER), "");
    fs.writeFileSync(path.join(opts.out, `${name}.md`), out.join("\n"));
    index.push({ name, items: [], sources: part.map((item) => item.id) });
  });
  fs.writeFileSync(path.join(opts.out, "items.json"), `${JSON.stringify({ version: 1, kind: "history", history: { commits: history.commits, seeds: history.seeds.length, reason: history.reason }, known: opts.known.map((x) => path.resolve(x)), report: path.resolve(opts.report), context: opts.context.map((d) => ({ name: contextName(d), dir: path.resolve(d) })), packets: index }, null, 2)}\n`);
  if (index.length) process.stderr.write(`cross-unit: ${index.length} history prompt${index.length === 1 ? "" : "s"} with ${history.seeds.length} commits that fixed a security defect (${opts.out})\n`);
  else process.stderr.write(`cross-unit: no history prompt: ${history.reason}. The history lens does not run; the final report says so.\n`);
  return 0;
}

// Round 2 can read the source of a dependency that an unresolved item names. Fetching is optional, because a package
// can be large: the user approves it, and the recommendation names at most DEP_SOURCES.packages packages on a critical
// route. The names come from the text of the items, matched against the locked packages of deps.json.
const DEP_SOURCES = Object.freeze({ packages: 5, listed: 30 });
// An item on a critical route: an entry point that authenticates or authorizes a caller, or that reads or writes the
// data of another principal.
const CRITICAL_ROUTE = /\b(authn|authz|authenticat\w*|authori[sz]\w*|auth|login|sign[- ]?in|sessions?|tokens?|jwt|jws|jwks?|oauth\w*|oidc|saml|signatures?|signed|verif\w*|credentials?|passwords?|cookies?|csrf|permissions?|roles?|privileges?|access control|acl|polic(y|ies)|tenants?|cross-tenant|owner\w*|idor|impersonat\w*|(other|another) (users?|accounts?|tenants?|principals?|customers?))\b/i;
// A package name with no scope and no separator (`@`, `/`, `-`, `_`, `.`, `:`) can be a plain English word (`jose`,
// `bindings`, `signature`): it names a package only where the text writes it as a package (writtenAsPackage).
const PLAIN = /^[a-z0-9]+$/;
const PACKAGE_NOUN = "packages?|librar(?:y|ies)|modules?|crates?|gems?|sdk|dependenc(?:y|ies)";
// Before the name: an import or require, or a noun that names a package (`the package jose`).
const PACKAGE_BEFORE = new RegExp(`(\\b(import|require|extern crate)\\s*\\(?\\s*|\\b(${PACKAGE_NOUN}|npm|pypi)\\s+)$`, "i");
// After the name: a version (`name@1.2`), a Rust path (`name::`), a manifest version (`name==1.2`, `name = "1.2"`),
// or a noun (`jose library`).
const PACKAGE_AFTER = new RegExp(`^(@v?\\d|::|\\s*(==|>=|<=|~=|!=|~>)|\\s*=\\s*["'{]|\\s+(${PACKAGE_NOUN})\\b)`, "i");
const NAME_TOKEN = /@?[A-Za-z0-9_][\w.~+-]*(?:\/[\w.~+-]+)*(?::[\w.~+-]+){0,2}/g;

/** Code quotes on both sides of the text from start to end (a quote and a letter after it is an English possessive). */
function inCodeQuotes(source, start, end) {
  return /[`'"]/.test(source[start - 1] || "") && /[`'"]/.test(source[end] || "") && !/[A-Za-z]/.test(source[end + 1] || "");
}

/** Is the name at source[start, end) written as a package: in code quotes, an import or use path, a manifest line, or next to a package noun? */
function writtenAsPackage(source, start, end) {
  if (inCodeQuotes(source, start, end)) return true;
  const before = source.slice(Math.max(0, start - 30), start);
  const after = source.slice(end, end + 30);
  return PACKAGE_BEFORE.test(before) || PACKAGE_AFTER.test(after) || (/\bfrom\s+$/.test(before) && /^\s+import\b/.test(after));
}

/**
 * The locked packages whose source round 2 can fetch: public, and not the Go standard library (deps/scan-deps.cjs lists
 * no package of the repository itself). One rule for advise.cjs (does round 2 have a package to fetch?) and for the
 * selection of round 2 (dependencySources recommends only these).
 */
function fetchablePackages(packages) {
  return (packages || []).filter((p) => p && typeof p.name === "string" && p.name.length >= 2 && p.name !== "stdlib" && !p.private);
}

/** The locked packages of a deps.json by lower-case name. The Go standard library is not a package to fetch. */
function packageIndex(deps) {
  const index = new Map();
  for (const p of (deps && deps.packages) || []) {
    if (!p || typeof p.name !== "string" || p.name === "stdlib" || p.name.length < 2) continue;
    const key = p.name.toLowerCase();
    if (!index.has(key)) index.set(key, []);
    index.get(key).push(p);
  }
  return index;
}

/**
 * The locked packages that a text names (lower-case names of the index): an exact name, a scoped name (@scope/pkg),
 * a Go module path (also as the start of a package path below it), a Maven group:artifact, a name@version, and a
 * name after node_modules/. A name with no scope and no separator (PLAIN) counts only with a version, after
 * node_modules/, or where the text writes it as a package (writtenAsPackage).
 */
function namedPackages(text, index) {
  const found = new Set();
  const source = String(text || "");
  for (const m of source.matchAll(NAME_TOKEN)) {
    const token = m[0].replace(/[.,;:]+$/, "");
    const start = m.index;
    const end = start + token.length;
    const quoted = inCodeQuotes(source, start, end);
    const tries = new Set();
    const add = (t, versioned = false, deep = false) => { if (t) tries.add(JSON.stringify([t.toLowerCase(), versioned, deep])); };
    const pieces = token.split(":");
    for (const part of pieces.map((_, i) => pieces.slice(0, pieces.length - i).join(":"))) {
      const at = /^(@?[^@]+)@v?\d/.exec(part);
      add(at ? at[1] : part, Boolean(at));
      const segments = (at ? at[1] : part).split("/");
      const nm = segments.indexOf("node_modules");
      if (nm >= 0) { add(segments[nm + 1], false, true); add(segments.slice(nm + 1, nm + 3).join("/"), false, true); }
      if (segments[0].includes(".")) for (let n = 2; n < segments.length; n += 1) add(segments.slice(0, n).join("/"));
      if (segments[0].startsWith("@")) add(segments.slice(0, 2).join("/"));
      if (quoted && segments.length > 1) add(segments[0]);
    }
    for (const t of tries) {
      const [name, versioned, deep] = JSON.parse(t);
      if (!index.has(name)) continue;
      if (PLAIN.test(name) && !versioned && !deep && !writtenAsPackage(source, start, end)) continue;
      found.add(name);
    }
  }
  return found;
}

/**
 * The packages that the unresolved items of a cross-unit.json name, with the items that each would decide, and the
 * ones to recommend for round 2: public, named by an item on a critical route (CRITICAL_ROUTE), at most
 * DEP_SOURCES.packages. The size is the sum of deps.json `sizes` of its locked
 * versions, or null when one is not known.
 */
function dependencySources(resolutions, deps) {
  const index = packageIndex(deps);
  const fetchable = new Set(fetchablePackages(deps && deps.packages));
  const byPackage = new Map();
  let items = 0;
  for (const r of resolutions || []) {
    if (!r || r.verdict !== "unresolved") continue;
    const text = [r.decides, r.claim, r.reason].filter((v) => typeof v === "string").join(" ");
    const names = namedPackages(text, index);
    if (!names.size) continue;
    items += 1;
    const critical = CRITICAL_ROUTE.test(text);
    for (const name of names) {
      for (const p of index.get(name)) {
        const key = `${p.ecosystem} ${p.name}`;
        if (!byPackage.has(key)) byPackage.set(key, { ecosystem: p.ecosystem, package: p.name, versions: [], public: false, direct: false, items: [], critical: [] });
        const e = byPackage.get(key);
        if (!e.versions.includes(p.version)) e.versions.push(p.version);
        e.public = e.public || fetchable.has(p);
        e.direct = e.direct || Boolean(p.direct);
        if (!e.items.includes(r.id)) e.items.push(r.id);
        if (critical && !e.critical.includes(r.id)) e.critical.push(r.id);
      }
    }
  }
  const sizes = (deps && deps.sizes) || {};
  const named = [...byPackage.values()].map((e) => {
    const known = e.versions.map((v) => sizes[`${e.ecosystem} ${e.package} ${v}`]);
    return { ...e, bytes: known.length && known.every((n) => typeof n === "number") ? known.reduce((a, b) => a + b, 0) : null };
  });
  named.sort((a, b) => b.critical.length - a.critical.length || b.items.length - a.items.length || Number(b.direct) - Number(a.direct) || (a.package < b.package ? -1 : 1));
  const recommended = named.filter((e) => e.public && e.critical.length).slice(0, DEP_SOURCES.packages);
  return { items, named, recommended, private: named.filter((e) => !e.public).length, not_critical: named.filter((e) => e.public && !e.critical.length).length };
}

const shellWord = (s) => (/^[\w@%+=:,./-]+$/.test(s) ? s : `'${String(s).replace(/'/g, "'\\''")}'`);

/** The scan-deps commands for the recommended packages: one that asks only for the sizes, and one that fetches. */
function depSourceCommands(plan, depsFile, deps, repo) {
  if (!plan.recommended.length) return null;
  const dir = path.dirname(path.resolve(depsFile));
  const src = (deps.sources && deps.sources.dir) || path.join(dir, "src");
  // scan-deps.cjs records the decision of the user on symbolic links in deps.json: the commands carry it.
  const base = ["node", path.join(__dirname, "..", "deps", "scan-deps.cjs"), "--repo", path.resolve(repo || deps.repo || "."), ...targetFiles.linkFlag(deps.accept_symlinks === true, deps.skip_symlinks === true)];
  const named = [...new Set(plan.recommended.map((e) => e.package))].flatMap((n) => ["--fetch-package", n]);
  return { sources: src, sizes: [...base, "--out", path.join(dir, "sizes"), "--sizes", ...named, "--yes"].map(shellWord).join(" "),
    fetch: [...base, "--out", path.join(dir, "round2"), "--fetch-sources", src, ...named, "--yes"].map(shellWord).join(" ") };
}

/** The recommendation as lines for the terminal. */
function depSourceLines(plan, commands) {
  if (!plan.named.length) return [];
  const sizeOf = (e) => (typeof e.bytes === "number" ? (e.bytes >= 1048576 ? `${(e.bytes / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(e.bytes / 1024))} KB`) : "size unknown");
  const lines = [`cross-unit: dependency sources: ${plan.items} unresolved item${plan.items === 1 ? "" : "s"} name${plan.items === 1 ? "s" : ""} ${plan.named.length} locked package${plan.named.length === 1 ? "" : "s"} (${plan.private} private, ${plan.not_critical} not on a critical route).`];
  if (!plan.recommended.length) return [...lines, "cross-unit: dependency sources: no package is recommended: none is public and on a critical route (authentication, authorization, or the data of another principal)."];
  lines.push(`cross-unit: dependency sources: fetching is optional. Recommended for round 2 (on a critical route), at most ${DEP_SOURCES.packages}:`);
  for (const e of plan.recommended) lines.push(`  - ${e.ecosystem} ${e.package}@${e.versions.join(", ")} (${sizeOf(e)}): would decide ${e.critical.join(", ")}${e.items.length > e.critical.length ? `; also named by ${e.items.filter((id) => !e.critical.includes(id)).join(", ")}` : ""}`);
  lines.push("cross-unit: dependency sources: ask the user to approve the fetch, with the sizes. The sizes (asks the registry, downloads nothing):", `  ${commands.sizes}`,
    "cross-unit: dependency sources: the fetch (registry archives, no install script), after approval; then round 2 with --context:", `  ${commands.fetch}`, `  --context ${shellWord(commands.sources)}`);
  return lines;
}

function writeDepSources(opts) {
  const report = readJson(opts.report, "report");
  const deps = readJson(opts.depSources, "deps");
  if (!Array.isArray(deps.packages)) throw new Error(`${opts.depSources} is not a deps.json of deps/scan-deps.cjs`);
  const previous = readJson(opts.unresolved, "first round");
  const plan = dependencySources(previous.resolutions, deps);
  const commands = depSourceCommands(plan, opts.depSources, deps, opts.repo);
  fs.mkdirSync(opts.out, { recursive: true });
  fs.writeFileSync(path.join(opts.out, "dep-sources.json"), `${JSON.stringify({ version: 1, deps: path.resolve(opts.depSources), unresolved: path.resolve(opts.unresolved), ...plan, named: plan.named.slice(0, DEP_SOURCES.listed), commands }, null, 2)}\n`);
  const lines = depSourceLines(plan, commands);
  process.stderr.write(`${(lines.length ? lines : ["cross-unit: dependency sources: no unresolved item names a locked package."]).join("\n")}\n`);
  return 0;
}

// The dependency-parser step: a locked public dependency that parses untrusted data, on a path that the audit names.
const DEP_PARSERS = Object.freeze({ prompts: 3, files: 10, fileBytes: 400000 });

/** Does the text of a source file import or name the package? */
function usesPackage(text, ecosystem, name) {
  const esc = (v) => v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // npm: only an import, a require, or an export from the package; a quoted word alone (a string "cookie") is no import.
  if (ecosystem === "npm") return new RegExp(`(?:\\bfrom\\s*|\\brequire\\s*\\(\\s*|\\bimport\\s*\\(\\s*|\\bimport\\s+)["'\`]${esc(name)}(?:/[^"'\`]*)?["'\`]`).test(text);
  if ([`"${name}"`, `'${name}'`, `\`${name}\``, `"${name}/`, `'${name}/`].some((q) => text.includes(q))) return true;
  if (ecosystem === "pypi" || ecosystem === "cargo") return new RegExp(`\\b(import|from|use|extern crate)\\s+${esc(parsers.importName(ecosystem, name))}\\b`, "i").test(text);
  if (ecosystem === "maven") return text.includes(`import ${name.split(":")[0]}`);
  if (ecosystem === "nuget") return text.includes(`using ${name}`);
  if (ecosystem === "hex") return new RegExp(`\\b${esc(name.split("_").map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join(""))}\\.`).test(text);
  return false;
}

/**
 * The parser dependencies on a path that the audit names: each locked public package that deps/parsers.cjs lists,
 * with the files that import it among the files of the findings, leads, open conditions, and entry points, and the
 * ids of those items (also an item whose text names the package). Sorted by the number of items, direct first.
 */
function parserCandidates(repo, report, deps, entries, acceptLinks = false) {
  const groups = new Map();
  for (const p of deps.packages || []) {
    if (!p || p.private || p.name === "stdlib") continue;
    const kind = parsers.parserKind(p.ecosystem, p.name);
    if (!kind) continue;
    const key = `${p.ecosystem} ${p.name}`;
    if (!groups.has(key)) groups.set(key, { ecosystem: p.ecosystem, package: p.name, kind, versions: [], direct: false, files: [], named_by: [] });
    const g = groups.get(key);
    if (!g.versions.includes(p.version)) g.versions.push(p.version);
    g.direct = g.direct || Boolean(p.direct);
  }
  if (!groups.size) return [];
  const pad = (i) => String(i + 1).padStart(3, "0");
  const sources = [
    ...(report.findings || []).map((f) => ({ id: f.id, file: f.file, text: [f.title, f.path, f.missing_control].join(" ") })),
    ...(report.leads || []).map((l, i) => ({ id: `L-${pad(i)}`, file: l.file, text: l.question })),
    ...(report.open || []).map((o, i) => ({ id: `O-${pad(i)}`, file: o.file, text: [o.claim, o.decides].join(" ") })),
    ...(entries || []).filter((e) => e && typeof e === "object").map((e) => ({ id: gate.cleanText(String(e.id || "?"), 20), file: String(e.at || "").replace(/:\d.*$/, ""), text: String(e.route || "") })),
  ];
  const index = packageIndex({ packages: [...groups.values()].map((g) => ({ name: g.package })) });
  const texts = new Map();
  const textOf = (file) => {
    if (!texts.has(file)) {
      const read = file ? targetFiles.readTarget(repo, file, { maxBytes: DEP_PARSERS.fileBytes, acceptLinks }) : {};
      texts.set(file, read.text === undefined ? null : read.text);
    }
    return texts.get(file);
  };
  for (const s of sources) {
    const named = namedPackages(s.text, index);
    const text = textOf(s.file);
    for (const g of groups.values()) {
      const imports = Boolean(text) && usesPackage(text, g.ecosystem, g.package);
      if (!imports && !named.has(g.package.toLowerCase())) continue;
      if (!g.named_by.includes(s.id)) g.named_by.push(s.id);
      if (imports && !g.files.includes(s.file) && g.files.length < DEP_PARSERS.files) g.files.push(s.file);
    }
  }
  return [...groups.values()].filter((g) => g.named_by.length)
    .sort((a, b) => b.named_by.length - a.named_by.length || Number(b.direct) - Number(a.direct) || (a.package < b.package ? -1 : 1));
}

function writeDepParsers(opts) {
  if (!opts.repo) throw new Error("--dep-parsers needs --repo");
  const report = readJson(opts.report, "report");
  const plan = opts.plan ? readJson(opts.plan, "plan") : { units: [] };
  const deps = readJson(opts.depParsers, "deps");
  if (!Array.isArray(deps.packages)) throw new Error(`${opts.depParsers} is not a deps.json of deps/scan-deps.cjs`);
  for (const dir of opts.context) if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) throw new Error(`--context ${dir} is not a directory`);
  const entries = opts.entryGroups ? entryReplies(opts.entryGroups) : [];
  const chosen = parserCandidates(opts.repo, report, deps, entries, targetFiles.linksAccepted(plan)).slice(0, DEP_PARSERS.prompts);
  fs.mkdirSync(opts.out, { recursive: true });
  const instructions = fs.readFileSync(opts.instructions || path.join(__dirname, "dep-parser.md"), "utf8");
  const sections = classes.reviewerSection(path.join(__dirname, ".."));
  const unpacked = (g) => sourceDirs(opts.context, g.ecosystem, g.package, g.versions);
  const index = [];
  const missing = [];
  chosen.forEach((g, i) => {
    const id = `P-${String(i + 1).padStart(3, "0")}`;
    const name = `p${String(i + 1).padStart(3, "0")}`;
    const dirs = unpacked(g);
    if (!dirs.length) missing.push(g.package);
    const out = renderHeader(instructions, opts, report, plan, DATA_MARKER, i, chosen.length);
    out.push("", "## Your dependency", "", "Each item starts with a line `--- <id>`. A long value continues on the lines that start with two spaces.", "");
    out.push(itemBlocks([{ id, ecosystem: g.ecosystem, package: g.package, versions: g.versions.join(", "), kind: g.kind, direct: g.direct ? "yes" : "no",
      used_in: g.files.join(", ") || "no file of the items imports it: search the repository", named_by: g.named_by.slice(0, 20).join(", "),
      source: dirs.length ? dirs.join(", ") : "not fetched: the source is not in a context repository. Read the use in this repository; a fact in the source is `unresolved`." }]), "", sections, "", gate.endMarker(DATA_MARKER), "");
    fs.writeFileSync(path.join(opts.out, `${name}.md`), out.join("\n"));
    index.push({ name, items: [], sources: [id], package: `${g.ecosystem} ${g.package}` });
  });
  const reason = chosen.length ? null : "no locked public parser dependency is on a path that a finding, lead, open condition, or entry point names";
  fs.writeFileSync(path.join(opts.out, "items.json"), `${JSON.stringify({ version: 1, kind: "dep-parsers", ...(reason ? { reason } : {}), parsers: chosen.map((g) => ({ ecosystem: g.ecosystem, package: g.package, kind: g.kind, versions: g.versions, files: g.files, named_by: g.named_by })), known: opts.known.map((x) => path.resolve(x)), report: path.resolve(opts.report), context: opts.context.map((d) => ({ name: contextName(d), dir: path.resolve(d) })), packets: index }, null, 2)}\n`);
  if (!index.length) process.stderr.write(`cross-unit: no dependency-parser prompt: ${reason}\n`);
  else process.stderr.write(`cross-unit: ${index.length} dependency-parser prompt${index.length === 1 ? "" : "s"}: ${chosen.map((g) => `${g.package} (${g.kind})`).join(", ")} (${opts.out})\n`);
  if (missing.length) {
    const dir = path.dirname(path.resolve(opts.depParsers));
    const named = missing.flatMap((n) => ["--fetch-package", n]);
    const base = ["node", path.join(__dirname, "..", "deps", "scan-deps.cjs"), "--repo", path.resolve(opts.repo), ...linkChoice(plan, deps)];
    process.stderr.write(`cross-unit: next: the source of ${missing.join(", ")} is not in a --context directory. The agent then reads only the use. Fetching is optional: ask the user, with the sizes:\n  ${[...base, "--out", path.join(dir, "sizes"), "--sizes", ...named, "--yes"].map(shellWord).join(" ")}\n  ${[...base, "--out", path.join(dir, "parsers"), "--fetch-sources", (deps.sources && deps.sources.dir) || path.join(dir, "src"), ...named, "--yes"].map(shellWord).join(" ")}\nThen write the prompts again with --context <that --fetch-sources directory>.\n`);
  }
  return 0;
}

/** The link flag for printed scan-deps commands: the decision of plan.json first, else that of deps.json. */
function linkChoice(plan, deps) {
  const fromPlan = targetFiles.linksAccepted(plan) || targetFiles.linksSkipped(plan);
  return fromPlan ? targetFiles.linkFlag(targetFiles.linksAccepted(plan), targetFiles.linksSkipped(plan))
    : targetFiles.linkFlag(deps.accept_symlinks === true, deps.skip_symlinks === true);
}

function writePackets(opts) {
  const report = readJson(opts.report, "report");
  const plan = readJson(opts.plan, "plan");
  if (!Array.isArray(report.findings)) throw new Error(`${opts.report} is not a findings.json of merge-units.cjs`);
  for (const dir of opts.context) if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) throw new Error(`--context ${dir} is not a directory`);
  const instructions = fs.readFileSync(opts.instructions || path.join(__dirname, "cross-unit.md"), "utf8");
  const context = orgContext.readContext(opts.repo, opts.orgContext, { acceptLinks: targetFiles.linksAccepted(plan) });
  if (context && context.skipped.length) process.stderr.write(`cross-unit: ${context.source}: ${context.skipped.length} topics without a Signals: line with words or without text are not used: ${context.skipped.slice(0, 5).join(", ")}\n`);
  // The stated invariants (lens 3) ride in the prompts of round 1; round 2 takes those that round 1 left unresolved.
  const linkDocs = [];
  const stated = opts.advisories || !opts.repo ? [] : statedInvariants(opts.repo, { acceptLinks: targetFiles.linksAccepted(plan), skipped: linkDocs });
  if (linkDocs.length) process.stderr.write(`cross-unit: ${linkDocs.length} documents are symbolic links and were not read for stated invariants (plan.json: links not accepted): ${linkDocs.slice(0, 5).map((f) => gate.cleanText(f, 200)).join(", ")}\n`);
  const all = collectItems(report, plan);
  const advisories = opts.advisories ? chosenAdvisories(readJson(opts.advisories, "deps").advisories, opts.allAdvisories) : null;
  const previous = opts.unresolved ? readJson(opts.unresolved, "first round") : null;
  // Round 2 of the reachability check: the advisory items (the same deps.json gives the same A- ids) that the
  // reachability merge left unresolved.
  if (previous && previous.kind === "advisories" && !opts.advisories) throw new Error(`--unresolved ${opts.unresolved} is the merge of the reachability check: give --advisories with its deps.json (and --all-advisories when that check had it)`);
  const advisoryList = advisories ? advisoryItems({ advisories: advisories.kept }).sort((a, b) => (a.sort < b.sort ? -1 : 1)) : [];
  // The absolute source directory of each advisory package that the context holds.
  for (const item of advisoryList) {
    const dirs = sourceDirs(opts.context, item.record.ecosystem, item.record.package, [item.record.version]);
    if (dirs.length) item.record.source = dirs.join(", ");
  }
  const chosen = previous ? unresolvedItems(opts.advisories ? advisoryList : [...all, ...stated], previous) : opts.advisories ? advisoryList : all;
  const groups = opts.advisories && !previous ? chunk(chosen, Math.min(opts.maxItems, ADVISORIES.perPrompt), opts.maxBytes)
    : previous ? chunk(chosen, opts.maxItems, opts.maxBytes) : spreadItems(chunk(chosen, opts.maxItems, opts.maxBytes), stated);
  fs.mkdirSync(opts.out, { recursive: true });
  const index = [];
  groups.forEach((group, i) => {
    const name = `x${String(i + 1).padStart(3, "0")}`;
    fs.writeFileSync(path.join(opts.out, `${name}.md`), renderPacket(instructions, opts, report, plan, group, i, groups.length, context));
    index.push({ name, items: group.map((item) => item.id) });
  });
  // With no item, one prompt still does steps 2 and 3 of a round; the reachability check has nothing to do.
  const reason = opts.advisories && !previous && !groups.length ? `0 advisories are items${advisories.left.length ? ` (${advisories.left.length} of dev dependencies or of low severity left out; --all-advisories takes them)` : ""}` : null;
  if (!groups.length && !(opts.advisories && !previous)) {
    fs.writeFileSync(path.join(opts.out, "x001.md"), renderPacket(instructions, opts, report, plan, [], 0, 1, context));
    index.push({ name: "x001", items: [] });
  }
  fs.writeFileSync(path.join(opts.out, "items.json"), `${JSON.stringify({ version: 1, kind: opts.unresolved ? "round2" : opts.advisories ? "advisories" : "round1", ...(opts.advisories || opts.unresolved ? {} : { invariants: stated.length }),
    ...(advisories ? { advisories: { items: advisories.kept.length, left_out: advisories.left.length, all: opts.allAdvisories } } : {}), ...(reason ? { reason } : {}), known: [...new Set([...opts.known, ...(opts.unresolved ? [opts.unresolved] : [])])].map((f) => path.resolve(f)), report: path.resolve(opts.report), context: opts.context.map((d) => ({ name: contextName(d), dir: path.resolve(d) })), packets: index }, null, 2)}\n`);
  if (reason) { process.stderr.write(`cross-unit: no reachability prompt: ${reason}. No agent runs; items.json records it, and the final report shows the step as run with nothing to do.\n`); return 0; }
  process.stderr.write(`cross-unit: ${index.reduce((n, p) => n + p.items.length, 0)} items in ${index.length} prompt${index.length === 1 ? "" : "s"}${stated.length && !opts.unresolved ? `, with ${stated.length} stated invariants` : ""} (${opts.out})\n`);
  if (advisories && advisories.left.length) process.stderr.write(`cross-unit: ${advisories.left.length} advisor${advisories.left.length === 1 ? "y" : "ies"} of dev dependencies or of low severity left out; --all-advisories includes them\n`);
  return 0;
}

/**
 * The chain step: one prompt (chain.md) with the primitives and the confirmed findings of the report and of each
 * --known file, when they hold CHAINS.primitives or more primitives. Otherwise no prompt, and items.json gives the reason.
 */
function writeChains(opts) {
  const report = readJson(opts.report, "report");
  if (!Array.isArray(report.findings)) throw new Error(`${opts.report} is not a findings.json of merge-units.cjs`);
  const plan = opts.plan ? readJson(opts.plan, "plan") : { units: [] };
  const all = [...report.findings, ...knownFindings(opts)];
  const primitives = all.filter(units.isPrimitive);
  const confirmed = all.filter((f) => f.check && f.check.verdict === "confirmed")
    .sort((a, b) => gate.SEVERITIES.indexOf(b.check.severity || b.severity) - gate.SEVERITIES.indexOf(a.check.severity || a.severity)).slice(0, CHAINS.confirmed);
  fs.mkdirSync(opts.out, { recursive: true });
  const index = [];
  let reason = null;
  if (primitives.length >= CHAINS.primitives) {
    const instructions = fs.readFileSync(opts.instructions || path.join(__dirname, "chain.md"), "utf8");
    const out = renderHeader(instructions, opts, report, plan, DATA_MARKER, 0, 1);
    const record = (f) => ({ id: f.id, ...pick(f, FINDING_FIELDS) });
    out.push("", "## Primitives", "", "Each item starts with a line `--- <id>`. A long value continues on the lines that start with two spaces.", "", itemBlocks(primitives.map(record)));
    out.push("", "## Confirmed findings", "", confirmed.length ? itemBlocks(confirmed.map(record)) : "None.", "", gate.endMarker(DATA_MARKER), "");
    fs.writeFileSync(path.join(opts.out, "c001.md"), out.join("\n"));
    index.push({ name: "c001", items: [], sources: [...primitives, ...confirmed].map((f) => f.id) });
  } else reason = `${primitives.length} primitive${primitives.length === 1 ? "" : "s"}; the chain step needs ${CHAINS.primitives}`;
  fs.writeFileSync(path.join(opts.out, "items.json"), `${JSON.stringify({ version: 1, kind: "chains", chains: { primitives: primitives.length, confirmed: confirmed.length, reason }, known: opts.known.map((x) => path.resolve(x)), report: path.resolve(opts.report), context: opts.context.map((d) => ({ name: contextName(d), dir: path.resolve(d) })), packets: index }, null, 2)}\n`);
  if (index.length) process.stderr.write(`cross-unit: 1 chain prompt with ${primitives.length} primitives and ${confirmed.length} confirmed findings (${opts.out})\n`);
  else process.stderr.write(`cross-unit: no chain prompt: ${reason}\n`);
  return 0;
}

function readReply(dir, name) {
  const file = [".json", ".txt", ".md", ".jsonl"].map((ext) => path.join(dir, `${name}${ext}`)).find((f) => fs.existsSync(f));
  if (!file) return { error: "no reply" };
  let reply;
  try { reply = gate.extractReview(fs.readFileSync(file, "utf8")); } catch (error) {
    if (error instanceof gate.OutputError) return { error: error.message };
    throw error;
  }
  return { reply };
}

function cleanResolution(r, allowed) {
  if (!r || typeof r !== "object" || typeof r.id !== "string" || !VERDICTS.includes(r.verdict)) return null;
  let id = gate.cleanText(r.id, 40);
  // An agent can number its own candidates with another letter (R-1, H-2): they are candidates, as C- ids are.
  if (/^[A-Z]-\d{1,3}$/.test(id) && !allowed.has(id) && !/^[LONAF]-/.test(id)) id = `C-${id.slice(2)}`;
  if (!ITEM_ID.test(id) || (!allowed.has(id) && !/^(C-|N-)/.test(id))) return null;
  const text = (v) => (typeof v === "string" ? gate.cleanText(v, LIMITS.text) : "");
  return { id, verdict: r.verdict, claim: text(r.claim), reason: text(r.reason), evidence: text(r.evidence), decides: text(r.decides), finding: text(r.finding) };
}

function mergeReplies(opts) {
  const report = readJson(opts.report, "report");
  const items = readJson(path.join(opts.packets, "items.json"), "items");
  // The findings and the root-cause groups of the earlier rounds and passes (--known; --unresolved adds its file).
  const earlierPasses = (items.known || []).filter((f) => fs.existsSync(f)).map((f) => readJson(f, "earlier round"));
  const earlier = earlierPasses.flatMap((d) => d.findings || []);
  // A root-cause group can join the findings of the unit review and of any earlier pass (F-, X-, and later ids): each
  // id must be one of these. A group that an earlier pass already gave is not new.
  const knownFindings = new Set([...(report.findings || []), ...earlier].map((f) => f && f.id).filter((id) => typeof id === "string"));
  const earlierGroups = new Set(earlierPasses.flatMap((d) => d.groups || []).filter((g) => g && Array.isArray(g.ids)).map((g) => [...g.ids].sort().join()));
  // `after`: the earlier merges that this pass read (--known, --unresolved); the final report applies this pass after them.
  const result = { version: 1, kind: items.kind || "round1", commit: report.commit || null, after: (items.known || []).map((f) => path.resolve(f)), packets: [], resolutions: [], groups: [], findings: [], notes: [], missing: [] };
  let rejected = 0;
  let repeatedGroups = 0;
  for (const packet of items.packets || []) {
    const { reply, error } = readReply(opts.replies, packet.name);
    if (error) { result.missing.push({ name: packet.name, reason: gate.cleanText(error, 200) }); continue; }
    result.packets.push(packet.name);
    const allowed = new Set(packet.items);
    const asked = new Set(packet.items);
    for (const r of (Array.isArray(reply.resolutions) ? reply.resolutions : []).slice(0, LIMITS.resolutions)) {
      const clean = cleanResolution(r, allowed);
      if (!clean) { rejected += 1; continue; }
      asked.delete(clean.id);
      // Each agent numbers its own candidates from 1: add the prompt, so that the ids of the pass are unique.
      if (/^C-/.test(clean.id)) clean.id = `${clean.id}-${packet.name}`;
      result.resolutions.push({ ...clean, packet: packet.name });
    }
    for (const id of asked) if (!id.startsWith("N-")) result.resolutions.push({ id, verdict: "unanswered", packet: packet.name });
    for (const g of (Array.isArray(reply.groups) ? reply.groups : []).slice(0, LIMITS.groups)) {
      if (!g || !Array.isArray(g.ids)) { rejected += 1; continue; }
      const ids = g.ids.filter((id) => typeof id === "string" && knownFindings.has(id));
      if (ids.length < 2) { rejected += 1; continue; }
      const set = [...new Set(ids)].sort();
      if (earlierGroups.has(set.join())) { repeatedGroups += 1; continue; }
      const same = result.groups.find((x) => x.ids.join() === set.join());
      // Each prompt holds the index of all findings, so two prompts can give the same group: keep one, with each prompt.
      if (same) { same.packets.push(packet.name); continue; }
      result.groups.push({ ids: set, root_cause: gate.cleanText(String(g.root_cause || ""), LIMITS.text), severity: gate.SEVERITIES.includes(g.severity) ? g.severity : null, packets: [packet.name] });
    }
    for (const f of reply.findings.slice(0, LIMITS.findings)) {
      try {
        const [clean] = gate.normaliseReview({ findings: [f] }).findings;
        delete clean.change;
        clean.sources = Array.isArray(f.sources) ? f.sources.filter((s) => typeof s === "string" && ITEM_ID.test(s)).slice(0, 20) : [];
        clean.packet = packet.name;
        result.findings.push(clean);
      } catch (e) {
        if (!(e instanceof gate.OutputError)) throw e;
        rejected += 1;
      }
    }
    if (typeof reply.notes === "string" && reply.notes.trim()) result.notes.push({ packet: packet.name, text: gate.cleanText(reply.notes, 3000) });
  }
  const contexts = (items.context || []).map((c) => c && c.dir).filter((d) => typeof d === "string");
  for (const f of result.findings) {
    if (!opts.repo) { f.location = "unchecked"; continue; }
    const real = gate.resolveInRepo(opts.repo, f.file);
    f.location = real ? "ok" : gate.resolveInSources(contexts, f.file) ? "in-context" : "no-such-file";
  }
  result.findings = gate.dedupe(result.findings);
  // A finding at a file outside the scope of the audit is not in the report of this audit.
  const scope = auditScope(report, null);
  result.out_of_scope = result.findings.filter((f) => outOfScope(f, scope, contexts)).map((f) => ({ file: f.file, line: f.line, severity: f.severity, title: f.title, packet: f.packet }));
  result.findings = result.findings.filter((f) => !outOfScope(f, scope, contexts));
  // A finding that an earlier round or pass already gave is not new.
  const seenKey = new Set(earlier.map((f) => gate.fingerprint(f)));
  const repeated = result.findings.filter((f) => seenKey.has(gate.fingerprint(f)));
  result.findings = result.findings.filter((f) => !seenKey.has(gate.fingerprint(f)));
  // Two agents can report one defect with other words: one finding for each defect (merge-units.cjs sameDefect), with the higher severity.
  const joined = [];
  for (const f of result.findings) {
    const at = joined.findIndex((kept) => units.sameDefect(kept, f));
    if (at < 0) { joined.push(f); continue; }
    const kept = joined[at];
    const [hi, lo] = gate.SEVERITIES.indexOf(f.severity) > gate.SEVERITIES.indexOf(kept.severity) ? [f, kept] : [kept, f];
    hi.also = [...(hi.also || []), ...(lo.also || []), `${lo.title} (${lo.severity}, ${lo.packet})`];
    hi.sources = [...new Set([...(hi.sources || []), ...(lo.sources || [])])];
    joined[at] = hi;
  }
  const samePlace = result.findings.length - joined.length;
  result.findings = joined;
  const used = new Set(knownFindings);
  for (const f of result.findings) {
    const stem = `X-${gate.fingerprint(f).slice(0, 10)}`;
    let id = stem;
    for (let n = 2; used.has(id); n += 1) id = `${stem}-${n}`;
    f.id = id;
    used.add(id);
  }
  const order = (f) => gate.SEVERITIES.indexOf(f.severity) * 10 + gate.CONFIDENCES.indexOf(f.confidence);
  result.findings.sort((a, b) => order(b) - order(a));
  if (opts.checkPackets || opts.verdicts) {
    const groups = units.checkGroups(result.findings, opts.checkSeverity);
    if (opts.verdicts) result.second_check = units.applyVerdicts(opts.verdicts, groups);
    else {
      fs.mkdirSync(opts.checkPackets, { recursive: true });
      const instructions = fs.readFileSync(path.join(__dirname, "verify.md"), "utf8");
      for (const group of groups) fs.writeFileSync(path.join(opts.checkPackets, `${group.name}.md`), units.renderCheckPacket(instructions, { threat_model: report.threat_model, scope: auditScope(report, null) }, group, opts.repo));
      result.second_check = { prompts: groups.length, findings: groups.reduce((n, g) => n + g.findings.length, 0) };
    }
  }
  let depPlan = null;
  if (opts.deps) {
    const deps = readJson(opts.deps, "deps");
    depPlan = dependencySources(result.resolutions, deps);
    const commands = depSourceCommands(depPlan, opts.deps, deps, opts.repo);
    result.dependency_sources = { deps: path.resolve(opts.deps), items: depPlan.items, recommended: depPlan.recommended, named: depPlan.named.slice(0, DEP_SOURCES.listed), private: depPlan.private, not_critical: depPlan.not_critical, commands };
  }
  const count = (v) => result.resolutions.filter((r) => r.verdict === v).length;
  result.summary = { prompts: (items.packets || []).length, replies: result.packets.length, missing: result.missing.length, new_findings: result.findings.length,
    defect: count("defect"), no_defect: count("no-defect"), unresolved: count("unresolved"), unanswered: count("unanswered"), groups: result.groups.length, repeated_groups: repeatedGroups, out_of_scope: result.out_of_scope.length, rejected,
    repeated: repeated.length, same_place: samePlace, notes_without_candidate: (items.packets || []).flatMap((p) => p.items).filter((id) => id.startsWith("N-") && !result.resolutions.some((r) => r.id === id)).length };
  fs.mkdirSync(opts.out, { recursive: true });
  fs.writeFileSync(path.join(opts.out, "cross-unit.json"), `${JSON.stringify(result, null, 2)}\n`);
  fs.writeFileSync(path.join(opts.out, "cross-unit.md"), renderReport(result, report, earlier));
  const s = result.summary;
  if (result.second_check) {
    const c = result.second_check;
    process.stderr.write(c.checked !== undefined ? `cross-unit: second check of ${c.checked}: ${units.verdictCounts(c)}\n`
      : c.prompts ? `cross-unit: ${c.findings} new findings for the second check in ${c.prompts} prompt${c.prompts === 1 ? "" : "s"} (${opts.checkPackets}); run the checkers, then merge again with --verdicts\n`
        : "cross-unit: no new finding to check: no checker to run\n");
  }
  if (result.second_check && result.second_check.primitive) process.stderr.write(`cross-unit: next: the chain step (--chains with --known <each cross-unit.json>) when the unit review and the passes hold 2 or more primitives; this merge has ${result.second_check.primitive}.\n`);
  if (!result.second_check && result.findings.length) process.stderr.write(`cross-unit: next: the second check of the ${s.new_findings} new finding${s.new_findings === 1 ? "" : "s"}: merge again with --check-packets <dir> --check-severity low, run the checkers, then merge with --verdicts.\n`);
  if (["lifecycle", "entry", "variants", "history", "dep-parsers", "chains"].includes(items.kind)) process.stderr.write(`cross-unit: ${items.kind}: ${s.new_findings} new finding${s.new_findings === 1 ? "" : "s"} from ${s.replies} of ${s.prompts} prompts, ${s.unresolved} candidates unresolved${s.same_place ? `, ${s.same_place} merged at the same place` : ""}${s.repeated ? `, ${s.repeated} findings of an earlier round dropped` : ""}${s.out_of_scope ? `, ${s.out_of_scope} outside the scope dropped` : ""}${s.missing ? `, ${s.missing} families WITHOUT a reply` : ""}\n`);
  else   process.stderr.write(`cross-unit: ${s.new_findings} new finding${s.new_findings === 1 ? "" : "s"}, ${s.defect} defect, ${s.no_defect} no-defect, ${s.unresolved} unresolved, ${s.unanswered} unanswered, ${s.groups} root-cause group${s.groups === 1 ? "" : "s"}${s.repeated_groups ? ` (${s.repeated_groups} of an earlier round left out)` : ""}${s.rejected ? `, ${s.rejected} reply entries rejected (malformed)` : ""}${s.repeated ? `, ${s.repeated} findings of an earlier round dropped` : ""}${s.out_of_scope ? `, ${s.out_of_scope} outside the scope dropped` : ""}${s.same_place ? `, ${s.same_place} merged at the same place` : ""}${s.notes_without_candidate ? `, ${s.notes_without_candidate} notes without a dropped candidate` : ""}${s.missing ? `, ${s.missing} prompt${s.missing === 1 ? "" : "s"} WITHOUT a reply` : ""}\n`);
  if (s.missing) process.stderr.write("cross-unit: next: run the agent again for each prompt without a reply, then merge again.\n");
  else if (s.unresolved && items.kind === "round1") {
    const where = result.resolutions.filter((r) => r.verdict === "unresolved").map((r) => r.decides).join(" ");
    const kinds = [/node_modules|dependency|package|library|npm|crate|module/i.test(where) && "dependency sources", /repositor|service|gateway|issuer|worker|edge|upstream/i.test(where) && "other repositories", /deploy|config|setting|production|KV|value/i.test(where) && "deployed settings (an owner must check these)"].filter(Boolean);
    process.stderr.write(`cross-unit: next: ${s.unresolved} items are unresolved${kinds.length ? `; they name ${kinds.join(", ")}` : ""}. Ask the user which repositories or dependency sources the agents may read, then run round 2 (--unresolved).\n`);
    const lines = depPlan ? depSourceLines(depPlan, result.dependency_sources.commands) : [];
    if (lines.length) process.stderr.write(`${lines.join("\n")}\n`);
    else if (!depPlan && kinds.includes("dependency sources")) process.stderr.write("cross-unit: next: give the merge --deps <deps.json of the dependency check> (or run --dep-sources with --unresolved) to see which locked packages the items name and which to fetch.\n");
  }
  if (!s.missing && s.unresolved && items.kind === "round2") process.stderr.write(`cross-unit: next: the ${s.unresolved} items still unresolved go to the owners as they are (cross-unit.md, \`Unresolved\`), unless the user names another repository: a third round reads only that.\n`);
  if (!s.missing && (items.kind === "round1" || items.kind === "round2")) process.stderr.write("cross-unit: next: the lifecycle pass (--lifecycle-inventory) when the code stores sessions, tokens, grants, or factors (advise.cjs reports this); give it --known with each cross-unit.json.\n");
  return s.missing ? EXIT_MISSING : 0;
}

function renderReport(result, report, earlier = []) {
  const s = result.summary;
  const code = (text) => `\`${gate.cleanText(text, 400).replace(/`/g, "'")}\``;
  const titles = Object.fromEntries([...earlier, ...(report.findings || [])].filter((f) => f && typeof f.id === "string").map((f) => [f.id, f]));
  // A primitive, and a finding that the second check refuted or found not to be a security defect, leave the main list.
  const main = result.findings.filter((f) => !units.isDismissed(f) && !units.isPrimitive(f));
  const primitives = result.findings.filter(units.isPrimitive);
  const dismissed = result.findings.filter(units.isDismissed);
  const lines = [`# Cross-unit pass: ${main.length} new finding${main.length === 1 ? "" : "s"}`, ""];
  if (result.second_check && result.second_check.checked !== undefined) lines.push(`- Second check of ${result.second_check.checked} new findings: ${units.verdictCounts(result.second_check)}.`);
  lines.push(`- Prompts: ${s.prompts}. With a usable reply: ${s.replies}.`);
  if (s.out_of_scope) lines.push(`- ${s.out_of_scope} new finding${s.out_of_scope === 1 ? " is" : "s are"} at a file outside the scope of the audit and ${s.out_of_scope === 1 ? "is" : "are"} dropped (cross-unit.json, \`out_of_scope\`).`);
  if (s.rejected || s.repeated) lines.push(`- ${s.rejected} reply entries did not match the contract and are not in this report; ${s.repeated} findings that an earlier round already gave are dropped.`);
  lines.push(`- Resolutions: ${s.defect} defect, ${s.no_defect} no defect, ${s.unresolved} unresolved, ${s.unanswered} not answered. Root-cause groups: ${s.groups}.`);
  lines.push("- The agent is a model. It does not execute code. A new finding is a source claim; a `no-defect` resolution names the line that decides: read it before you close an item.", "");
  if (result.missing.length) {
    lines.push("## Prompts without a reply", "", "Run the agent again for each, then merge again.", "");
    for (const m of result.missing) lines.push(`- ${m.name}: ${gate.md(m.reason)}`);
    lines.push("");
  }
  if (main.length) {
    lines.push("## New findings", "");
    for (const f of main) {
      lines.push(`### ${f.id}: ${gate.md(f.title)}`, "", `${code(`${f.file}:${f.line}`)} · ${f.severity} · confidence ${f.confidence} · ${gate.md(f.category)}${f.sources.length ? ` · from ${f.sources.join(", ")}` : ""}`, "");
      for (const [k, label] of [["attacker", "Attacker"], ["path", "Path"], ["missing_control", "Missing control"], ["impact", "Impact"], ["fix", "Fix"]]) if (f[k]) lines.push(`- ${label}: ${gate.md(f[k])}`);
      if (f.location === "no-such-file") lines.push("- The reported file does not exist in the checkout.");
      if (f.location === "in-context") lines.push("- The reported file is in a context repository or a dependency source, not in the checkout.");
      if (f.tracked) lines.push(`- Already tracked in the repository: ${gate.md(f.tracked)}. Not a new defect.`);
      if (f.holds_if) lines.push(`- Conditional. Holds if: ${gate.md(f.holds_if)}`);
      if (f.check) lines.push(`- Second check: ${units.checkText(f, code)}`);
      if (f.also) lines.push(`- Also reported at this place as: ${f.also.map((t) => gate.md(t)).join("; ")}.`);
      lines.push("");
    }
  }
  if (primitives.length) {
    lines.push("## Primitives", "", "Each is a real weakness that an attacker cannot exploit alone. The chain step (UNIT-REVIEW.md) looks for a way to join them.", "");
    for (const f of primitives) lines.push(`- ${f.id} ${code(`${f.file}:${f.line}`)} ${f.check.severity || f.severity}: ${gate.md(f.title)}. Would need: ${gate.md(f.check.would_need || "not given")}. Would give: ${gate.md(f.check.would_give || "not given")}.`);
    lines.push("");
  }
  if (dismissed.length) {
    lines.push("## Refuted and not security", "", "The checker is a model too: read the reason before you close one.", "");
    for (const f of dismissed) lines.push(`- ${f.id} ${code(`${f.file}:${f.line}`)} ${f.check.verdict}: ${gate.md(f.title)}. ${gate.md(f.check.reason || "No reason given.")}${f.check.evidence ? ` (${code(f.check.evidence)})` : ""}`);
    lines.push("");
  }
  if (result.groups.length) {
    lines.push("## Root-cause groups", "");
    for (const g of result.groups) lines.push(`- ${g.ids.map((id) => `${id}${titles[id] ? ` (${titles[id].severity})` : ""}`).join(", ")}${g.severity ? ` → ${g.severity}` : ""}: ${gate.md(g.root_cause)}`);
    lines.push("");
  }
  for (const [verdict, heading, text] of [
    ["defect", "Items confirmed as defects", "The finding of each is in `New findings`, or it is the finding of the item."],
    ["unresolved", "Unresolved", "The fact that decides each item is outside what the agent could read."],
    ["no-defect", "No defect", "A fact in the code makes the claim false."],
    ["unanswered", "Not answered", "The reply gave no resolution for these items."],
  ]) {
    const rows = result.resolutions.filter((r) => r.verdict === verdict);
    if (!rows.length) continue;
    lines.push(`## ${heading}`, "", text, "");
    for (const r of rows.slice(0, LIMITS.reportRows)) {
      const parts = [r.claim && gate.md(r.claim), r.reason && gate.md(r.reason), r.decides && `Decided by: ${gate.md(r.decides)}`, r.evidence && code(r.evidence), r.finding && `Finding: ${gate.md(r.finding)}`].filter(Boolean);
      lines.push(`- ${r.id}${titles[r.id] ? ` (${gate.md(titles[r.id].title)})` : ""}: ${parts.join(" ")}`);
    }
    if (rows.length > LIMITS.reportRows) lines.push(`- ${rows.length - LIMITS.reportRows} more are in cross-unit.json.`);
    lines.push("");
  }
  const ds = result.dependency_sources;
  if (ds && ds.named.length) {
    lines.push("## Dependency sources", "", `${ds.items} unresolved items name ${ds.named.length} locked packages. Fetching a source for round 2 is optional: ask the user first. Recommended (public, on a critical route), at most ${DEP_SOURCES.packages}:`, "");
    if (!ds.recommended.length) lines.push("- None: no named package is public and on a critical route.");
    for (const e of ds.recommended) lines.push(`- ${gate.md(`${e.ecosystem} ${e.package}@${e.versions.join(", ")}`)}: would decide ${e.critical.join(", ")}. Size: ${typeof e.bytes === "number" ? `${Math.max(1, Math.round(e.bytes / 1024))} KB` : "size unknown"}.`);
    if (ds.commands) lines.push("", `Sizes: ${code(ds.commands.sizes)}`, "", `Fetch, after approval: ${code(ds.commands.fetch)}`);
    lines.push("");
  }
  if (result.notes.length) {
    lines.push("## Agent notes", "");
    for (const n of result.notes) lines.push(`- ${n.packet}: ${gate.md(n.text)}`);
    lines.push("");
  }
  lines.push("<sub>Automated review. It does not replace human review.</sub>");
  return `${lines.join("\n")}\n`;
}

function main(argv) {
  let opts;
  try { opts = parseArgs(argv); } catch (error) { process.stderr.write(`cross-unit: ${error.message}\n`); return 2; }
  if (opts.help) { process.stdout.write(fs.readFileSync(__filename, "utf8").split("*/")[0].replace(/^[\s\S]*?\/\*\*/, "").replace(/^ \* ?/gm, "")); return 0; }
  try {
    if (opts.packets) return mergeReplies(opts);
    if (opts.depSources) return writeDepSources(opts);
    if (opts.depParsers) return writeDepParsers(opts);
    if (opts.lifecycleInventory || opts.lifecycleStates) return writeLifecycle(opts);
    if (opts.entryInventory || opts.entryGroups) return writeEntry(opts);
    if (opts.variants) return writeVariants(opts);
    if (opts.history) return writeHistory(opts);
    if (opts.chains) return writeChains(opts);
    return writePackets(opts);
  } catch (error) { process.stderr.write(`cross-unit: ${error.message}\n`); return 2; }
}

if (require.main === module) process.exitCode = main(process.argv.slice(2));

module.exports = { ADVISORIES, CHAINS, advisorySeverity, chosenAdvisories, writeChains, DEP_PARSERS, DEP_SOURCES, dependencySources, fetchablePackages, depSourceCommands, depSourceLines, formOutliers, sourceDirs, namedPackages, packageIndex, parserCandidates, replyFiles, writeDepParsers, writeDepSources,
  ENTRY_GROUPS, ENTRY_UNITS, HISTORY, INVARIANTS, VARIANTS, variantFindings, advisoryItems, historySeeds, statedInvariants, spreadItems, writeHistory, ENTRY_MARKER, entryGroups, writeEntry, writeVariants, DATA_MARKER, LIFECYCLE_CLASSES, LIFECYCLE_MARKER, classBlock, lifecycleClasses, writeLifecycle, EXIT_MISSING, LINE, chunk, collectItems, itemBlocks, mergeReplies, parseArgs, renderPacket, unresolvedItems, writePackets };
