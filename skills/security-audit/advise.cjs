#!/usr/bin/env node
"use strict";

/**
 * Advises which workflow of this skill to run on a repository, and what it costs. It reads the repository only: it
 * runs the planner of unit review mode into a temporary directory, counts files, and searches for a few signals. It
 * runs no code of the repository and fetches nothing.
 *
 * Usage:
 *   node advise.cjs --repo <dir> [--request audit|change|deep] [--scope <path> ...] [--exclude <path> ...]
 *                   [--with entry-point] [--json] [--accept-symlinks | --skip-symlinks]
 *
 *   --request audit    a full audit (the default)
 *   --request change   the review of one change (diff review mode)
 *   --request deep     the owners need reproduced findings, a coverage ledger, or the six-phase files
 *   --scope <path>     audit a part of the repository (more than one time)
 *   --exclude <path>   leave a directory or file out of the audit, for example a large UI tree (more than one time)
 *   --with <step>      include an optional pass even when its threshold is not met (entry-point)
 *   --json             print the advice as JSON
 *   --accept-symlinks  follow the symbolic links of the repository, also links that leave it. Only when the user
 *                      agreed: without it, advise lists the tracked links and stops (exit 11). The steps it prints
 *                      then carry the flag
 *   --skip-symlinks    the other answer: continue and read no link. The steps it prints then carry this flag
 *   --second-pass <findings.json> --plan <plan.json>
 *                      after a unit review: rank the units for a second pass, and print the third of them that the
 *                      first pass left the most open (leads, open conditions, findings with an inferred step) or that
 *                      hold session, token, grant, or factor code
 *
 * It warns when it finds no sign of a container or VM (containerSigns): a reminder, never a block.
 *
 * Exit status: 0 done. 11 the repository has tracked symbolic links and the user has not chosen --accept-symlinks or
 * --skip-symlinks. 2 usage or file error.
 *
 * The estimates come from measured runs (effort medium, 4 agents at a time; see COST). Treat them as an order of
 * magnitude. Show them to the user before you start agents (DELEGATION.md).
 */

const fs = require("fs");
const os = require("os");
const path = require("path");
const planner = require("./unit-review/plan-units.cjs");
const crossUnit = require("./unit-review/cross-unit.cjs");
const scanDeps = require("./deps/scan-deps.cjs");
const parsers = require("./deps/parsers.cjs");
const targetFiles = require("./target-files.cjs");
const { gitTarget, rethrowRefused } = require("./safe-git.cjs");

// The estimates, calibrated on 11 full audits of 4 to 183 units (2026-11, effort medium, delegate/run-agents.cjs, 4
// agents at a time and one at 6, on a shared host). The earlier estimate was low by a factor of 1.1 to 2.0 in agents
// and 1.6 to 3.0 in hours on the four largest: it left out the reachability agents, the second checks of the passes,
// and the inventory and group agents of the entry-point pass.
//   agents = the sum of the steps: units + ceil(units * findingsPerUnit / 10) for the unit review and its check, the
//            items of round 1 and round 2, reachAgents (the median of the measured runs), 1 + lifecycleFamilies,
//            ceil(units / 15) + min(25, 5 + ceil(routes / 10)) for the entry-point pass, the parser and history
//            limits, min(10, ceil(units / unitsPerVariant)) variant agents (measured: 0 to 26, more in larger
//            repositories), and 1 check agent after each pass that makes findings.
//   wall minutes = fixedMinutes + agentMinutes * agents / parallel. With the measured agent counts, this is within
//            a third of the measured wall time on the 11 runs. With the estimated agents it gives 165, 122, 96, and 99
//            agents and 3.1, 2.3, 1.8, and 1.9 h for the four largest runs of one set (measured: 142, 131, 116, and
//            101 agents; 2.6, 2.5, 2.1, and 1.5 h), and 687 agents and 13.7 h for all 10 runs of that set (measured:
//            659 agents, 12.5 h).
// Effort high takes longer: one run at effort high (another model) took about 1.6 times the minutes for each agent.
// unitDollars and the six-phase numbers are the older measurement (Opus-class model, default effort).
const COST = Object.freeze({
  agentMinutes: 4.2, fixedMinutes: 10, parallel: 4, unitDollars: 0.45, itemsPerUnit: 2.4, findingsPerUnit: 0.8, crossItemsPerPrompt: 40,
  unresolvedShare: 0.25, round2ItemsPerPrompt: 10, lifecycleFamilies: 17, reachAgents: 10, unitsPerVariant: 5, checkAgents: 1,
  sixPhaseAgentsPerUnit: 2.3, sixPhaseMinutes: 6,
});
const hoursOf = (agents) => Math.round(((agents * COST.agentMinutes) / COST.parallel / 60) * 10) / 10;

// Words that mark code that stores and checks states that grant access: the lifecycle pass is for such code.
const STATE_WORDS = /\b(session|refresh_?token|access_?token|revoke|revocation|oauth|saml|webauthn|passkey|totp|otp|nonce|grant|authenticator|enroll|mfa|2fa|cookie|csrf|scim|impersonat)/gi;
// Words that mark trust in a claim or a header that another service sets: ask for the context repository.
const TRUST_WORDS = /\b(x-forwarded|cf-access|gateway|jwt|claims?|internal_id|service[-_ ]?binding|upstream|assertion|bearer)\b/gi;
// Route and RPC registrations of common frameworks.
const ROUTE_WORDS = /\b(?:router|app|r|mux|e|api|group|srv|server)\.(?:get|post|put|patch|delete|all|add|on|route|handle|handlefunc|method)\s*\(|@(?:Get|Post|Put|Patch|Delete)Mapping|@(?:app|router|bp|blueprint)\.(?:route|get|post|put|delete)\b/gi;
const REQUEST_MAPPING = /@RequestMapping\b/g;
const TYPE_DECL_MODIFIER = /^(?:public|protected|private|abstract|final|static|sealed|non-sealed|strictfp|open|internal|data|inner|value|annotation)\b/;
const TYPE_DECL_KEYWORD = /^(?:@interface|class|interface|record|enum)\b/;
const WITH_STEPS = ["entry-point"];
// Router and proxy configuration files: a service whose routes are in such a file has few route registrations in code.
const ROUTER_CONFIG = /(^|\/)(Caddyfile[^/]*|[^/]*\.caddyfile|[^/]*caddy[^/]*\.(json|ya?ml)|nginx[^/]*\.conf|[^/]*\.nginx|conf\.d\/[^/]+\.conf|sites-(available|enabled)\/[^/]+|envoy[^/]*\.ya?ml|[^/]*ingress[^/]*\.ya?ml|[^/]*(gateway|routes?|proxy|traefik|kong|haproxy)[^/]*\.(json|ya?ml|toml|cfg))$/i;
// A JSON or YAML file with a routes or match key is a router configuration too.
const ROUTES_KEY = /^\s*-?\s*"?(routes|match|http_routes|virtual_hosts)"?\s*:/m;
// One route of a router configuration: a path matcher key (JSON or YAML), an nginx location block, a Caddyfile route or handle block.
const CONFIG_ROUTE_WORDS = /"(?:path|path_regexp|prefix|path_prefix|safe_regex)"\s*:|^\s*-?\s*(?:path|path_regexp|prefix|path_prefix|pathPrefix|safe_regex)\s*:|^\s*location\s+[^{\n]*\{|^\s*(?:route|handle|handle_path)\b[^\n]*\{/gim;
// The entry-point pass runs from this many routes, or from this many routes in router configuration.
const ENTRY_ROUTES = 20;
const ENTRY_CONFIG_ROUTES = 5;
// The largest file that advise reads for its signals.
const READ_BYTES = 400000;
// Dependencies whose behaviour decides a security check, by ecosystem file.
const SECURITY_DEPS = /(simplewebauthn|webauthn|xmlbuilder|xml-crypto|xmldom|saml|passport|jsonwebtoken|jose|golang-jwt|go-jose|oauth2|openid|linkedom|dompurify|sanitize-html|bcrypt|argon2|cryptography|pyjwt)/i;

function parseArgs(argv) {
  const opts = { repo: process.cwd(), request: "audit", scope: [], exclude: [], with: [], json: false, help: false, secondPass: null, plan: null, acceptSymlinks: false, skipSymlinks: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") return { ...opts, help: true };
    if (arg === "--json") { opts.json = true; continue; }
    if (arg === "--accept-symlinks") { opts.acceptSymlinks = true; continue; }
    if (arg === "--skip-symlinks") { opts.skipSymlinks = true; continue; }
    if (!["--repo", "--request", "--scope", "--exclude", "--with", "--second-pass", "--plan"].includes(arg)) throw new Error(`unknown argument ${arg}`);
    if (i + 1 >= argv.length) throw new Error(`${arg} needs a value`);
    const value = argv[i + 1];
    i += 1;
    if (arg === "--scope") opts.scope.push(value);
    else if (arg === "--exclude") opts.exclude.push(value);
    else if (arg === "--with") opts.with.push(value);
    else if (arg === "--second-pass") opts.secondPass = value;
    else opts[arg.slice(2)] = value;
  }
  if (!["audit", "change", "deep"].includes(opts.request)) throw new Error("--request: audit, change, or deep");
  for (const step of opts.with) {
    if (!WITH_STEPS.includes(step)) throw new Error(`--with: ${WITH_STEPS.join(", ")}`);
  }
  targetFiles.checkLinkChoice(opts);
  if (Boolean(opts.secondPass) !== Boolean(opts.plan)) throw new Error("--second-pass and --plan go together");
  opts.repo = path.resolve(opts.repo);
  return opts;
}

function git(repo, args) {
  try { return gitTarget(repo, args, { encoding: "utf8" }); } catch (error) { rethrowRefused(error); planner.gitStartWarning(error, "advise"); return ""; }
}

/**
 * The signs that this process runs in a container, a VM sandbox, or CI. A heuristic for a reminder only: no sign is
 * not proof of a host, and a sign is not proof of isolation. An image that this check does not detect sets
 * SECURITY_AUDIT_CONTAINER=1.
 */
// The reminder when no container sign is found. render prints it first, before the steps.
const CONTAINER_WARNING = "No sign of a container or VM was found (/.dockerenv, /run/.containerenv, a container cgroup, or the variables container, CI, SECURITY_AUDIT_CONTAINER). The audit reads code that may be hostile, with an agent that can run commands as the user. Tell the user that we recommend a disposable container or VM (containers/README.md in the security-audit-skill repository), and continue if they choose to. In an image that this check does not detect, set SECURITY_AUDIT_CONTAINER=1.";

function containerSigns(env = process.env, exists = fs.existsSync, read = (file) => fs.readFileSync(file, "utf8")) {
  const signs = [];
  if (env.SECURITY_AUDIT_CONTAINER === "1") signs.push("SECURITY_AUDIT_CONTAINER=1");
  if (env.CI === "true" || env.CI === "1") signs.push("CI");
  if (env.container) signs.push(`container=${env.container}`); // podman, systemd-nspawn
  if (env.KUBERNETES_SERVICE_HOST) signs.push("Kubernetes");
  for (const file of ["/.dockerenv", "/run/.containerenv"]) { try { if (exists(file)) signs.push(file); } catch { /* not readable */ } }
  try { if (/docker|containerd|kubepods|libpod|lxc/.test(read("/proc/1/cgroup"))) signs.push("container cgroup"); } catch { /* not Linux */ }
  return signs;
}

/** Can the code of the repository run offline? A guess from the files that a build needs. */
function execution(repo) {
  const has = (p) => fs.existsSync(path.join(repo, p));
  const notes = [];
  let possible = null;
  if (has("package.json")) { const ok = has("node_modules"); notes.push(`package.json: node_modules ${ok ? "present" : "absent"}`); possible = possible === false ? false : ok; }
  if (has("go.mod")) { const ok = has("vendor"); notes.push(`go.mod: vendor/ ${ok ? "present" : "absent (needs the module cache)"}`); possible = possible === false ? false : ok || null; }
  if (has("Cargo.toml")) { const ok = has("vendor") || has("target"); notes.push(`Cargo.toml: ${ok ? "vendor/ or target/ present" : "no vendor/ (needs the cargo cache)"}`); possible = possible === false ? false : ok || null; }
  if (has("pyproject.toml") || has("requirements.txt")) { const ok = has(".venv") || has("venv"); notes.push(`Python: ${ok ? "a virtualenv is present" : "no virtualenv"}`); possible = possible === false ? false : ok || null; }
  const modules = git(repo, ["config", "--file", ".gitmodules", "--get-regexp", "path"]).split("\n").filter(Boolean).map((l) => l.split(" ")[1]);
  const empty = modules.filter((m) => !fs.existsSync(path.join(repo, m)) || fs.readdirSync(path.join(repo, m)).length === 0);
  if (empty.length) { notes.push(`submodules not checked out: ${empty.join(", ")}`); possible = false; }
  return { possible, notes, emptySubmodules: empty };
}

/**
 * The routes that the router and proxy configuration files of the checkout define, and those files. Only the files in
 * the effective scope are read: a configuration that the audit leaves out must not add an entry-point pass. The files
 * are the planner's own list (plan-units.cjs listFiles), so a configuration that the planner skips for unit review, and
 * a directory that is not a git checkout, still count. Each file is read through target-files.cjs: a link only with
 * --accept-symlinks, regular files only.
 */
function configRoutes(repo, listed, scopes, acceptLinks = false) {
  // A path that the user names, to read a configuration in a directory that the filter below skips. `.` names the
  // whole repository, not a file: it does not turn the filter off.
  const include = planner.scopeParts(scopes).include.filter((s) => s && s !== ".");
  const named = (file) => include.some((s) => file === s || file.startsWith(`${s}/`));
  let routes = 0;
  let oversized = 0;
  let unreadable = 0;
  const files = [];
  for (const file of listed) {
    if (!planner.inScope(file, scopes)) continue;
    // Dependencies, vendored code, and fixtures are not the repository's own configuration, unless the user names one.
    if (/(^|\/)(node_modules|vendor|third_party|testdata|fixtures?)\//.test(file) && !named(file)) continue;
    const routerConfig = ROUTER_CONFIG.test(file);
    // A lockfile is read by deps/scan-deps.cjs; a dependency named routes or match must not make it a route configuration.
    if (!routerConfig && (!/\.(json|ya?ml)$/i.test(file) || /(^|\/)((package-lock|npm-shrinkwrap)\.json|pnpm-lock\.ya?ml)$/i.test(file))) continue;
    const opened = targetFiles.openTarget(repo, file, { acceptLinks });
    if (opened.skip !== undefined) {
      // A link that is not followed is the user's choice (--skip-symlinks), not a gap. A router configuration that
      // cannot be read otherwise (a special file, a read error) leaves the count low.
      if (routerConfig && !opened.skip.includes(targetFiles.SKIP_LINK) && opened.skip !== "not found") unreadable += 1;
      continue;
    }
    let text;
    try {
      if (opened.size > READ_BYTES) {
        // A large file counts as an unread configuration only when its name or its head says that it holds routes: a
        // large lockfile or data file is not one, and must not report an incomplete route count.
        const buffer = Buffer.alloc(65536);
        const head = buffer.subarray(0, fs.readSync(opened.fd, buffer, 0, 65536, 0)).toString("utf8");
        if (routerConfig || ROUTES_KEY.test(head)) oversized += 1;
        continue;
      }
      const read = targetFiles.readOpen(opened.fd, opened.size, READ_BYTES);
      if (read.text === undefined) { if (routerConfig) unreadable += 1; continue; }
      text = read.text;
    } catch { if (routerConfig) unreadable += 1; continue; } finally { fs.closeSync(opened.fd); }
    if (!routerConfig && !ROUTES_KEY.test(text)) continue;
    const n = (text.match(CONFIG_ROUTE_WORDS) || []).length;
    if (!n) continue;
    routes += n;
    files.push(file);
  }
  return { routes, files, oversized, unreadable };
}

/** The lockfiles and the locked packages of the checkout (deps/scan-deps.cjs collect). Reads no network. */
function lockedPackages(repo, flag = []) {
  try { return scanDeps.collect(scanDeps.parseArgs(["--repo", repo, "--out", os.tmpdir(), ...flag])); } catch { return { lockfiles: [], packages: [] }; }
}

/** The direct public dependencies that parse untrusted data (deps/parsers.cjs), of the locked packages. */
function parserDeps(packages) {
  const out = new Map();
  for (const p of packages) {
    if (p.private || !p.direct || p.name === "stdlib") continue;
    const kind = parsers.parserKind(p.ecosystem, p.name);
    if (kind && !out.has(p.name)) out.set(p.name, `${p.name} (${kind})`);
  }
  return [...out.values()];
}

/** The locked packages that round 2 can fetch (cross-unit.cjs fetchablePackages) and whose behaviour decides a security check, direct first. */
function securityDeps(fetchable) {
  const out = new Map();
  for (const p of [...fetchable].sort((a, b) => Number(Boolean(b.direct)) - Number(Boolean(a.direct)))) {
    if (!/@types\//.test(p.name) && SECURITY_DEPS.test(p.name) && !out.has(p.name)) out.set(p.name, `${p.name}@${p.version}`);
  }
  return [...out.values()];
}

function skipWsAndComments(text, pos) {
  while (pos < text.length) {
    if (/\s/.test(text[pos])) { pos += 1; continue; }
    if (text[pos] === "/" && text[pos + 1] === "/") {
      const nl = text.indexOf("\n", pos + 2);
      pos = nl === -1 ? text.length : nl + 1;
      continue;
    }
    if (text[pos] === "/" && text[pos + 1] === "*") {
      const end = text.indexOf("*/", pos + 2);
      pos = end === -1 ? text.length : end + 2;
      continue;
    }
    break;
  }
  return pos;
}

function skipBalancedParens(text, start) {
  let depth = 0;
  for (let i = start; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '"' || ch === "'") {
      if (ch === '"' && text.startsWith('"""', i)) {
        i += 3;
        while (i < text.length && !text.startsWith('"""', i)) {
          if (text[i] === "\\") i += 1;
          i += 1;
        }
        i += 2;
        continue;
      }
      i += 1;
      while (i < text.length && text[i] !== ch) {
        if (text[i] === "\\") i += 1;
        i += 1;
      }
      continue;
    }
    if (ch === "/" && text[i + 1] === "/") {
      const nl = text.indexOf("\n", i + 2);
      i = nl === -1 ? text.length : nl;
      continue;
    }
    if (ch === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      i = end === -1 ? text.length : end + 1;
      continue;
    }
    if (ch === "(") depth += 1;
    else if (ch === ")") {
      depth -= 1;
      if (depth === 0) return i + 1;
    }
  }
  return text.length;
}

/** Whether a `@RequestMapping` at `afterAnnotation` sits on a type declaration (prefix only), not a handler method. */
function isTypeRequestMapping(text, afterAnnotation) {
  let pos = skipWsAndComments(text, afterAnnotation);
  if (text[pos] === "(") pos = skipBalancedParens(text, pos);
  while (pos < text.length) {
    pos = skipWsAndComments(text, pos);
    const tail = text.slice(pos);
    if (TYPE_DECL_KEYWORD.test(tail)) return true;
    if (text[pos] === "@") {
      const ann = tail.match(/^@[A-Za-z_][\w$.]*/);
      if (!ann) return false;
      pos = skipWsAndComments(text, pos + ann[0].length);
      if (text[pos] === "(") pos = skipBalancedParens(text, pos);
      continue;
    }
    const mod = tail.match(TYPE_DECL_MODIFIER);
    if (mod) { pos += mod[0].length; continue; }
    break;
  }
  return false;
}

function countRoutes(text) {
  let count = (text.match(ROUTE_WORDS) || []).length;
  REQUEST_MAPPING.lastIndex = 0;
  let match;
  while ((match = REQUEST_MAPPING.exec(text)) !== null) {
    if (!isTypeRequestMapping(text, match.index + match[0].length)) count += 1;
  }
  return count;
}

function signals(repo, files, acceptLinks = false) {
  let state = 0;
  let trust = 0;
  let routes = 0;
  const stateFiles = new Set();
  for (const file of files) {
    const read = targetFiles.readTarget(repo, file, { maxBytes: READ_BYTES, acceptLinks });
    if (read.text === undefined) continue;
    const text = read.text;
    const s = (text.match(STATE_WORDS) || []).length;
    const t = (text.match(TRUST_WORDS) || []).length;
    routes += countRoutes(text);
    state += s;
    trust += t;
    if (s >= 5) stateFiles.add(file);
  }
  return { state, trust, routes, stateFiles: stateFiles.size };
}

function estimate(units, plan) {
  const items = Math.round(units * COST.itemsPerUnit);
  const cross = Math.max(1, Math.ceil(items / COST.crossItemsPerPrompt));
  const round2 = Math.max(1, Math.ceil((items * COST.unresolvedShare) / COST.round2ItemsPerPrompt));
  const lifecycle = 1 + COST.lifecycleFamilies;
  const unit = units + Math.max(1, Math.ceil((units * COST.findingsPerUnit) / 10));
  return {
    unit: { agents: unit, hours: hoursOf(unit), dollars: Math.round(units * COST.unitDollars) },
    cross: { agents: cross, hours: hoursOf(cross) },
    round2: { agents: round2, hours: hoursOf(round2) },
    lifecycle: { agents: lifecycle, hours: hoursOf(lifecycle) },
    sixPhase: { agents: Math.round(units * COST.sixPhaseAgentsPerUnit), hours: Math.round(((units * COST.sixPhaseAgentsPerUnit * COST.sixPhaseMinutes) / COST.parallel / 60) * 10) / 10 },
    files: plan.units.reduce((n, u) => n + u.files.length, 0),
  };
}

function advise(opts) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "advise-"));
  let plan;
  try {
    const args = ["--repo", opts.repo, "--out", tmp, ...opts.scope.flatMap((s) => ["--scope", s]), ...opts.exclude.flatMap((s) => ["--exclude", s]), ...targetFiles.linkFlag(opts.acceptSymlinks, opts.skipSymlinks)];
    // Diff review never stops for links (target-files.cjs): the planner then skips each link and does not stop.
    plan = planner.build({ ...planner.parseArgs(args), ...(opts.request === "change" ? { linkStop: false } : {}) });
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  const units = plan.units.length;
  const files = plan.units.flatMap((u) => u.files);
  const exec = execution(opts.repo);
  const sig = signals(opts.repo, files, opts.acceptSymlinks);
  const est = estimate(units, plan);
  // The history lens and the stated invariants (UNIT-REVIEW.md): read from git and the documents, no agent.
  const history = opts.request === "change" ? { commits: 0, seeds: [], reason: "not asked" } : crossUnit.historySeeds(opts.repo);
  const invariants = opts.request === "change" ? 0 : crossUnit.statedInvariants(opts.repo, { acceptLinks: opts.acceptSymlinks }).length;
  const stateHeavy = sig.stateFiles >= 10 || sig.state >= 400;
  const trustHeavy = sig.trust >= 150;
  const skipped = plan.skipped || {};
  const skip = (reason) => (Array.isArray(skipped[reason]) ? skipped[reason].length : typeof skipped[reason] === "number" ? skipped[reason] : (skipped[reason] && skipped[reason].count) || 0);
  // The route configuration of the checkout: the file list of the planner (git, or a walk when the directory is not a
  // checkout), read in the effective scope of the plan, so that a configuration the audit leaves out counts nothing.
  const listed = opts.request === "change" ? { files: [], source: "none" } : planner.listFiles(opts.repo);
  const config = opts.request === "change" ? { routes: 0, files: [], oversized: 0, unreadable: 0 } : configRoutes(opts.repo, listed.files, plan.scope, opts.acceptSymlinks);
  sig.configRoutes = config.routes;
  sig.configFiles = config.files.slice(0, 6);
  // One reading of the lockfiles (deps/scan-deps.cjs) for the dependency check, the dependency parsers, and round 2.
  const locked = opts.request === "change" ? { lockfiles: [], packages: [] } : lockedPackages(opts.repo, targetFiles.linkFlag(opts.acceptSymlinks, opts.skipSymlinks));
  const fetchable = crossUnit.fetchablePackages(locked.packages);
  const parserList = parserDeps(locked.packages);
  sig.parserDeps = parserList.slice(0, 12);
  sig.securityDeps = securityDeps(fetchable).slice(0, 12);
  const steps = [];
  const questions = [];
  const warnings = [];
  if (opts.request === "change") {
    steps.push({ step: "diff review", doc: "DIFF-REVIEW.md", agents: 1, why: "the request is one change" });
  } else {
    // The order of the steps (UNIT-REVIEW.md, Quick start): each pass that makes findings is followed by the second
    // check of its new findings (`check`). The variant search comes after round 2, the lifecycle pass, and the
    // entry-point pass, so that it takes their confirmed findings; the chain step comes last.
    const check = `then the second check of its new findings: 1 agent for each 10, none without a new finding (${COST.checkAgents} counted)`;
    steps.push({ step: "unit review + second check", doc: "UNIT-REVIEW.md", agents: est.unit.agents, hours: est.unit.hours, why: "the default full audit: one reviewer for each unit" });
    steps.push({ step: "cross-unit pass, round 1", doc: "UNIT-REVIEW.md#cross-unit-pass", agents: est.cross.agents, hours: est.cross.hours, check, why: "resolves the leads, open conditions, and inferred steps of the units" });
    // The dependency parsers and the dependency sources of round 2 need the deps.json of the dependency check.
    const depCheck = locked.lockfiles.length > 0;
    if (depCheck) {
      steps.push({ step: "dependency check", doc: "UNIT-REVIEW.md#dependency-check", agents: COST.reachAgents, hours: hoursOf(COST.reachAgents), basis: "1 agent for each 10 affected packages (production dependencies, severity medium or above), none without an advisory, after 1 approved network step; the count is the median of measured runs", check, why: `${locked.lockfiles.length} lockfiles: no unit reads the versions. It also unpacks the dependency sources that round 2 reads` });
      questions.push("May the dependency check send the names and versions of the public dependencies to OSV and the public registries? Private packages are never sent.");
    }
    // Round 2 reads context repositories, or the dependency sources that the selection of round 1 recommends: only
    // packages of fetchablePackages, the same rule that the selection uses.
    const sources = depCheck && fetchable.length > 0;
    if (trustHeavy || sources) {
      steps.push({ step: "cross-unit pass, round 2 with context", doc: "UNIT-REVIEW.md#cross-unit-pass", agents: est.round2.agents, hours: est.round2.hours, check,
        why: [trustHeavy && "the code trusts claims or headers that another service sets", sources && `round 1 can leave items that a dependency decides: the merge of round 1 recommends at most ${crossUnit.DEP_SOURCES.packages} of the ${new Set(fetchable.map((p) => p.name)).size} public locked packages to fetch, those that an item on a critical route names. Run it when round 1 leaves such items or names a repository`].filter(Boolean).join("; ") });
      if (trustHeavy) questions.push("Which repositories issue the tokens, claims, or headers that this code trusts (for example the gateway or the auth service)? May the agents read them?");
      if (sources) questions.push(`May round 2 read the source of the dependencies that the merge of round 1 recommends, at most ${crossUnit.DEP_SOURCES.packages} (deps/scan-deps.cjs --sizes first, then --fetch-package; registry archives, no install scripts)?${sig.securityDeps.length ? ` Dependencies that decide security checks: ${sig.securityDeps.slice(0, 6).join("; ")}.` : ""}`);
    }
    if (stateHeavy) steps.push({ step: "lifecycle pass", doc: "UNIT-REVIEW.md#cross-unit-pass", agents: est.lifecycle.agents, hours: est.lifecycle.hours, check, why: `${sig.stateFiles} files store or check sessions, tokens, grants, or factors` });
    const routes = (sig.routes || 0) + config.routes;
    const entry = Math.ceil(units / crossUnit.ENTRY_UNITS) + Math.min(crossUnit.ENTRY_GROUPS, 5 + Math.ceil(routes / 10));
    const withEntry = (opts.with || []).includes("entry-point");
    if (routes >= ENTRY_ROUTES || config.routes >= ENTRY_CONFIG_ROUTES || withEntry) {
      const why = routes >= ENTRY_ROUTES || config.routes >= ENTRY_CONFIG_ROUTES
        ? `about ${routes} route or RPC registrations${config.routes ? `, ${config.routes} of them in router or proxy configuration (${config.files.slice(0, 3).join(", ")}): compare the form of the request fields that the router and the authorization read` : ""}`
        : `requested with --with entry-point (${routes} route or RPC registrations found)`;
      steps.push({ step: "entry-point pass", doc: "UNIT-REVIEW.md#entry-point-pass", agents: entry, hours: hoursOf(entry), basis: `1 inventory agent for each ${crossUnit.ENTRY_UNITS} units, and 1 for each group with an outlier or a state change, up to ${crossUnit.ENTRY_GROUPS}`, check, why });
    }
    // After the entry-point pass: its replies (--entry-groups) name entry points that reach a parser.
    if (depCheck && parserList.length) {
      steps.push({ step: "dependency parsers", doc: "UNIT-REVIEW.md#dependency-parsers", agents: Math.min(crossUnit.DEP_PARSERS.prompts, parserList.length), check,
        why: `${parserList.length} direct dependencies parse data that can be untrusted (${parserList.slice(0, 4).join(", ")}${parserList.length > 4 ? ", ..." : ""}); one agent reads the source of each that a finding, lead, or entry point names` });
      questions.push("May the dependency-parser step fetch the source of up to 3 parser dependencies (deps/scan-deps.cjs --sizes first, then --fetch-package; registry archives, no install scripts)?");
    }
    if (history.seeds.length) steps.push({ step: "history lens", doc: "UNIT-REVIEW.md#history-lens", agents: Math.min(crossUnit.HISTORY.prompts, Math.ceil(history.seeds.length / crossUnit.HISTORY.perPrompt)), check, why: `${history.seeds.length} commits of the history name a security fix: the same root cause can be in other places` });
    const variants = Math.min(crossUnit.VARIANTS.prompts, Math.ceil(units / COST.unitsPerVariant));
    steps.push({ step: "variant search", doc: "UNIT-REVIEW.md#variant-search", agents: variants, hours: hoursOf(variants), check,
      why: `other places with the same root cause: at most ${crossUnit.VARIANTS.prompts} agents, 1 for each confirmed finding of severity ${crossUnit.VARIANTS.severity} or above and each unchecked high finding of the steps before, the most severe first` });
    steps.push({ step: "chain step", doc: "UNIT-REVIEW.md#chain-step", agents: "1 agent when the second checks found 2 or more primitives, else none", check, why: "two weaknesses that are not exploitable alone can be one attack. Then the final report (unit-review/final-report.cjs)" });
    if (opts.request === "deep") {
      steps.push({ step: "six-phase audit, scoped to the parts with high findings or open items", doc: "SKILL.md#six-phase-audit-setup", agents: `about ${est.sixPhase.agents} for the whole repository; less with a scope`, hours: est.sixPhase.hours, why: "the owners need reproduced findings or a coverage ledger" });
      if (exec.possible !== true) warnings.push("The code probably cannot run offline here, so the six-phase audit can confirm no finding by reproduction: its results will be needs_validation. Tell the user before you start it.");
    }
  }
  const container = containerSigns();
  if (!container.length) warnings.unshift(CONTAINER_WARNING);
  if (exec.emptySubmodules.length) warnings.push(`Submodules are not checked out (${exec.emptySubmodules.join(", ")}): no unit reads them. Ask the user to check them out when they hold security code.`);
  // The code that the checkout does not hold (plan.json `checkout`): the final report names each one as a gap.
  const checkout = plan.checkout || {};
  if (checkout.sparse) warnings.push(`${planner.checkoutGaps({ sparse: checkout.sparse })[0]} Check out the files (git sparse-checkout disable), or name the gap in the report.`);
  if (checkout.lfs_pointers) warnings.push(`${planner.checkoutGaps({ lfs_pointers: checkout.lfs_pointers })[0]} Get the content (git lfs pull), or name the gap in the report.`);
  // Not a gap: the units read the worktree, and a baseline compares blobs. Diff review reads one change, not the history.
  if (checkout.shallow && opts.request !== "change") warnings.push(`The checkout is shallow: the history lens sees only ${history.commits} commit${history.commits === 1 ? "" : "s"}. git fetch --unshallow gives it the full history.`);
  if (config.oversized) warnings.push(`Route advice may be incomplete: ${config.oversized} router or proxy configuration ${config.oversized === 1 ? "file is" : "files are"} larger than 400000 bytes and ${config.oversized === 1 ? "was" : "were"} not read, so the route count can be low. Give ${config.oversized === 1 ? "it" : "them"} to a reviewer with --scope when ${config.oversized === 1 ? "it" : "they"} decides a security check.`);
  if (config.unreadable) warnings.push(`Route advice may be incomplete: ${config.unreadable} in-scope router or proxy configuration ${config.unreadable === 1 ? "file" : "files"} could not be read (a special file or a read error), so the route count can be low.`);
  // A walk of a directory that is not a checkout is how the planner reads it too, and is complete. A walk of a directory
  // that has a .git means git could not list the files: then ignored files and the contents of submodules are missing.
  if (listed.files.length && listed.source === "walk" && fs.existsSync(path.join(opts.repo, ".git"))) warnings.push("Route advice may be incomplete: git could not list the files of this checkout, so the route configuration comes from a walk of the worktree, which misses ignored files and the contents of submodules.");
  if (skip("generated")) warnings.push(`The planner skips ${skip("generated")} files as generated. When a generated file is the code that runs, its template or source is the place of a defect: check that a unit reads it.`);
  if (skip("large data file")) warnings.push(`The planner skips ${skip("large data file")} large data files. A code template or a schema that drives authorization in that list is not reviewed: list them in plan.json and give them to a reviewer with --scope.`);

  // The second unit pass and repeated runs (UNIT-REVIEW.md): one run of a reviewer misses part of what a second run finds.
  if (opts.request !== "change") questions.push(`Is this code high-stakes? A second unit pass (UNIT-REVIEW.md#second-unit-pass) reviews the third of the units that the first pass leaves most open again, about ${Math.ceil(units / 3)} more agents, and finds part of what one pass misses. A second full audit into another directory, merged with \`final-report.cjs --also\` (UNIT-REVIEW.md#repeated-runs), repeats every step at the cost of a full audit.`);
  if (!plan.threat_model) questions.push("The repository has no threat model file. Do you want a first draft (THREAT-MODEL.md) before the audit? Without it, each reviewer assumes the attacker.");
  // The total (COST): the agents of each step and 1 check agent after each pass that makes findings; the wall time from the total.
  const total = steps.reduce((n, s) => n + (typeof s.agents === "number" ? s.agents : 0) + (s.check ? COST.checkAgents : 0), 0);
  const hours = Math.round(((COST.fixedMinutes + (COST.agentMinutes * total) / COST.parallel) / 60) * 10) / 10;
  questions.unshift(`May I start about ${total} agent processes, ${COST.parallel} at a time, for about ${hours} hours at effort medium (high takes longer)? (DELEGATION.md)`);
  return { repo: opts.repo, request: opts.request, accept_symlinks: Boolean(opts.acceptSymlinks), skip_symlinks: Boolean(opts.skipSymlinks), symlinks: (plan.symlinks || {}).links || [], units, files: est.files, threat_model: plan.threat_model ? plan.threat_model.path : null, container, execution: exec, signals: sig,
    lenses: { history: { commits: history.commits, seeds: history.seeds.length, reason: history.reason }, invariants }, steps, questions, warnings };
}

/** The units for a second pass: the ones that the first pass left the most open, and the ones with state code. */
function secondPass(opts) {
  const report = JSON.parse(fs.readFileSync(opts.secondPass, "utf8"));
  const plan = JSON.parse(fs.readFileSync(opts.plan, "utf8"));
  const unitOf = (file) => ((plan.files || {})[file] || {}).unit || null;
  // The decision of the planner (plan.json), or the flag of this command.
  const acceptLinks = opts.acceptSymlinks || targetFiles.linksAccepted(plan);
  const score = new Map(plan.units.filter((u) => u.packet).map((u) => [u.id, { id: u.id, files: u.files.length, open: 0, state: 0 }]));
  const add = (id, n) => { if (score.has(id)) score.get(id).open += n; };
  for (const lead of report.leads || []) add(lead.from, 1);
  for (const item of report.open || []) add(item.from, 2);
  for (const f of report.findings || []) if (f.confidence !== "high") add(f.unit, 1);
  for (const u of plan.units) {
    if (!score.has(u.id)) continue;
    let words = 0;
    for (const file of u.files) { const read = targetFiles.readTarget(opts.repo, file, { maxBytes: READ_BYTES, acceptLinks }); if (read.text !== undefined) words += (read.text.match(STATE_WORDS) || []).length; }
    score.get(u.id).state = words;
  }
  const rows = [...score.values()];
  const maxOpen = Math.max(1, ...rows.map((r) => r.open));
  const maxState = Math.max(1, ...rows.map((r) => r.state));
  for (const r of rows) r.rank = r.open / maxOpen + r.state / maxState;
  rows.sort((a, b) => b.rank - a.rank || (a.id < b.id ? -1 : 1));
  const chosen = rows.slice(0, Math.max(1, Math.ceil(rows.length / 3)));
  return { units: rows.length, chosen: chosen.map((r) => r.id), rows };
}

function render(a) {
  const lines = [`advise: ${a.units} units, ${a.files} files. Threat model: ${a.threat_model || "no"}. Code can run offline: ${a.execution.possible === true ? "probably" : a.execution.possible === false ? "no" : "unknown"}.`];
  if (a.execution.notes.length) lines.push(`  ${a.execution.notes.join("; ")}`);
  lines.push(`  Signals: ${a.signals.stateFiles} files with session/token/grant code; trust words ${a.signals.trust}; security dependencies: ${a.signals.securityDeps.length ? a.signals.securityDeps.slice(0, 6).join("; ") : "none found"}.`);
  if (a.request !== "change") lines.push(`  Routes: ${a.signals.routes} in code, ${a.signals.configRoutes || 0} in router or proxy configuration. Parser dependencies: ${(a.signals.parserDeps || []).length ? a.signals.parserDeps.slice(0, 6).join("; ") : "none found"}.`);
  if (a.request !== "change") lines.push(`  Lenses: history ${a.lenses.history.seeds ? `${a.lenses.history.seeds} security-fix commits` : `none (${a.lenses.history.reason})`}; stated invariants ${a.lenses.invariants} (round 1 of the cross-unit pass checks them, with no extra agent).`);
  // The container reminder is the first thing the user sees, before the steps.
  if (a.warnings.includes(CONTAINER_WARNING)) lines.push("", `Warning: ${CONTAINER_WARNING}`);
  lines.push("", "Run, in this order:");
  // The user answered the link stop once: the commands of the steps carry the decision, so that no step asks again.
  if (a.accept_symlinks && a.symlinks.length) lines.push(`  The user accepted the ${a.symlinks.length} symbolic links: give --accept-symlinks to unit-review/plan-units.cjs, deps/scan-deps.cjs, and diff-review/build-packet.cjs in these steps. The later scripts read the decision from plan.json.`);
  if (a.skip_symlinks && a.symlinks.length) lines.push(`  The user chose not to follow the ${a.symlinks.length} symbolic links: give --skip-symlinks to unit-review/plan-units.cjs, deps/scan-deps.cjs, and diff-review/build-packet.cjs in these steps. The later scripts read the decision from plan.json.`);
  a.steps.forEach((s, i) => lines.push(`  ${i + 1}. ${s.step} (${s.doc}): ${typeof s.agents === "number" ? `${s.agents} agent${s.agents === 1 ? "" : "s"}${s.basis ? ` (${s.basis})` : ""}` : s.agents}${s.hours ? `, about ${s.hours} h` : ""}${s.check ? `; ${s.check}` : ""}. Why: ${s.why}.`));
  const others = a.warnings.filter((w) => w !== CONTAINER_WARNING);
  if (others.length) { lines.push("", "Warnings:"); for (const w of others) lines.push(`  - ${w}`); }
  lines.push("", "Ask the user:");
  for (const q of a.questions) lines.push(`  - ${q}`);
  return `${lines.join("\n")}\n`;
}

function main(argv) {
  let opts;
  try { opts = parseArgs(argv); } catch (error) { process.stderr.write(`advise: ${error.message}\n`); return 2; }
  if (opts.help) { process.stdout.write(fs.readFileSync(__filename, "utf8").split("*/")[0].replace(/^[\s\S]*?\/\*\*/, "").replace(/^ \* ?/gm, "")); return 0; }
  if (opts.secondPass) {
    let r;
    try { r = secondPass(opts); } catch (error) { process.stderr.write(`advise: ${error.message}\n`); return 2; }
    if (opts.json) process.stdout.write(`${JSON.stringify(r, null, 2)}\n`);
    else process.stdout.write(`advise: second pass of ${r.chosen.length} of ${r.units} units (the most open after the first pass, and the most session, token, grant, or factor code). With delegate/run-agents.cjs: ${r.chosen.map((id) => `--only ${id}`).join(" ")}\n`);
    return 0;
  }
  let result;
  try { result = advise(opts); } catch (error) {
    if (error instanceof targetFiles.LinksFound) { process.stderr.write(targetFiles.linkStop("advise", error.links)); return targetFiles.EXIT_SYMLINKS; }
    process.stderr.write(`advise: ${error.message}\n`);
    return 2;
  }
  process.stdout.write(opts.json ? `${JSON.stringify(result, null, 2)}\n` : render(result));
  return 0;
}

if (require.main === module) process.exitCode = main(process.argv.slice(2));

module.exports = { COST, CONTAINER_WARNING, advise, containerSigns, parseArgs, render, secondPass };
