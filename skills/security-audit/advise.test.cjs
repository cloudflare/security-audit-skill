const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const { advise, parseArgs, render } = require("./advise.cjs");

// The tests must not read the git configuration of the machine that runs them (an empty file, as in plan-units.test.cjs).
process.env.GIT_CONFIG_GLOBAL = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "gitconfig-")), "config");
fs.writeFileSync(process.env.GIT_CONFIG_GLOBAL, "");
process.env.GIT_CONFIG_NOSYSTEM = "1";

function repoWith(files, { git = true } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "advise-"));
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), content);
  }
  if (!git) return dir;
  spawnSync("git", ["init", "-q"], { cwd: dir });
  spawnSync("git", ["add", "."], { cwd: dir });
  spawnSync("git", ["-c", "user.email=a@b", "-c", "user.name=a", "commit", "-qm", "x"], { cwd: dir });
  return dir;
}

const lock = (packages) => JSON.stringify({ packages: Object.fromEntries([["", { name: "root", version: "1.0.0" }], ...Object.entries(packages).map(([name, version]) => [`node_modules/${name}`, { version, resolved: `https://registry.npmjs.org/${name}/-/${name.split("/").pop()}-${version}.tgz` }])]) });
const LOCK = lock({ "@simplewebauthn/server": "13.2.2", "@types/node": "1.0.0" });

test("an auth service with a security dependency gets cross-unit round 2 and the lifecycle pass", () => {
  const code = "export function refresh(session, refresh_token) { revoke(session); return grant(oauth, nonce, cookie); }\n".repeat(80);
  const files = { "package.json": JSON.stringify({ name: "auth-svc", dependencies: { "@simplewebauthn/server": "13.2.2", "@types/node": "1" } }, null, 2), "package-lock.json": LOCK };
  for (let i = 0; i < 12; i += 1) files[`src/h${i}.ts`] = code;
  const a = advise(parseArgs(["--repo", repoWith(files)]));
  const steps = a.steps.map((s) => s.step);
  assert.ok(steps.includes("lifecycle pass"));
  assert.ok(steps.some((s) => s.startsWith("cross-unit pass, round 2")));
  assert.deepEqual(a.signals.securityDeps, ["@simplewebauthn/server@13.2.2"]);
  assert.equal(a.execution.possible, false);
  assert.match(a.questions[0], /May I start about \d+ agent processes/);
  assert.match(render(a), /Run, in this order:/);
});

test("a change request gets diff review only; a plain library gets no lifecycle pass", () => {
  const repo = repoWith({ "src/a.py": "def add(a, b):\n    return a + b\n" });
  assert.deepEqual(advise(parseArgs(["--repo", repo, "--request", "change"])).steps.map((s) => s.step), ["diff review"]);
  const steps = advise(parseArgs(["--repo", repo])).steps.map((s) => s.step);
  assert.ok(!steps.includes("lifecycle pass"));
  assert.ok(steps.includes("unit review + second check"));
  // The chain step comes after the passes that can find primitives, and costs an agent only with 2 or more of them.
  const all = advise(parseArgs(["--repo", repo])).steps;
  assert.equal(all.findIndex((s) => s.step === "chain step"), all.findIndex((s) => s.step === "variant search") + 1);
  assert.match(all.find((s) => s.step === "chain step").agents, /2 or more primitives/);
  // The variant search counts 1 agent for each 5 units, up to its limit (cross-unit.cjs VARIANTS), in the total.
  const variants = all.find((s) => s.step === "variant search");
  assert.equal(variants.agents, 1);
  assert.match(variants.why, /at most 10 agents, 1 for each confirmed finding of severity medium or above and each unchecked high finding/);
});

test("--exclude leaves a directory out of the plan that the advice counts", () => {
  const repo = repoWith({ "src/apps/dash/a.tsx": "export const a = 1;\n", "src/apps/dash/b/c.tsx": "export const c = 1;\n", "src/api/auth.ts": "export const b = 1;\n" });
  const all = advise(parseArgs(["--repo", repo]));
  const less = advise(parseArgs(["--repo", repo, "--exclude", "src/apps/dash"]));
  assert.ok(less.files < all.files, `${less.files} < ${all.files}`);
  assert.equal(less.files, 1);
});

test("deep request warns when the code cannot run", () => {
  const repo = repoWith({ "package.json": "{}", "src/a.ts": "export const a = 1;\n" });
  const a = advise(parseArgs(["--repo", repo, "--request", "deep"]));
  assert.ok(a.steps.some((s) => s.step.startsWith("six-phase")));
  assert.ok(a.warnings.some((w) => /cannot run offline/.test(w)));
});

test("--second-pass ranks the units that the first pass left open, and picks a third of them", () => {
  const { secondPass } = require("./advise.cjs");
  const repo = repoWith({ "a.ts": "x", "b.ts": "session refresh_token revoke oauth nonce grant\n".repeat(20), "c.ts": "y" });
  const plan = { units: ["a.ts", "b.ts", "c.ts"].map((f, i) => ({ id: `u00${i + 1}`, files: [f], packet: `u00${i + 1}.md` })), files: { "a.ts": { unit: "u001" }, "b.ts": { unit: "u002" }, "c.ts": { unit: "u003" } } };
  const report = { leads: [{ from: "u003" }, { from: "u003" }], open: [{ from: "u003" }], findings: [] };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "second-"));
  fs.writeFileSync(path.join(dir, "plan.json"), JSON.stringify(plan));
  fs.writeFileSync(path.join(dir, "findings.json"), JSON.stringify(report));
  const r = secondPass({ repo, secondPass: path.join(dir, "findings.json"), plan: path.join(dir, "plan.json") });
  assert.equal(r.chosen.length, 1);
  assert.ok(["u002", "u003"].includes(r.chosen[0]));
  assert.equal(r.rows.at(-1).id, "u001");
});

test("the history lens is a step when the history has a security fix; the stated invariants are counted", () => {
  const repo = repoWith({ "src/a.py": "def a(name):\n    return name\n", "SECURITY.md": "- Every request must carry a valid session token.\n" });
  let a = advise(parseArgs(["--repo", repo]));
  assert.ok(!a.steps.some((s) => s.step === "history lens"), "one commit: no history");
  assert.equal(a.lenses.history.reason, "no history (one commit)");
  assert.equal(a.lenses.invariants, 1);
  fs.writeFileSync(path.join(repo, "src", "a.py"), "def a(name):\n    return escape(name)\n");
  spawnSync("git", ["-c", "user.email=a@b", "-c", "user.name=a", "commit", "-qam", "Fix XSS in a()"], { cwd: repo });
  a = advise(parseArgs(["--repo", repo]));
  const step = a.steps.find((s) => s.step === "history lens");
  assert.equal(step.agents, 1);
  assert.match(render(a), /Lenses: history 1 security-fix commits; stated invariants 1/);
});

test("routes in router or proxy configuration give the entry-point pass; a direct parser dependency gives the dependency-parser step", () => {
  const routes = Array.from({ length: 6 }, (_, i) => ({ match: [{ path_regexp: { pattern: `^/v1/r${i}/(.*)$` } }], handle: [{ handler: "reverse_proxy" }] }));
  const repo = repoWith({
    "caddy.json": JSON.stringify({ apps: { http: { servers: { srv0: { routes } } } } }, null, 2),
    "deploy/values.yaml": "probe:\n  path: /healthz\n",
    "main.go": "package main\n\nimport \"github.com/caddyserver/caddy/v2\"\n\nfunc main() { caddy.Run(nil) }\n",
    "go.mod": "module m\n\ngo 1.22\n\nrequire (\n\tgithub.com/caddyserver/caddy/v2 v2.11.2\n\tgopkg.in/yaml.v3 v3.0.1 // indirect\n)\n",
  });
  const a = advise(parseArgs(["--repo", repo]));
  assert.equal(a.signals.configRoutes, 6, "the path key of a values file without routes is not a route");
  assert.deepEqual(a.signals.configFiles, ["caddy.json"]);
  const entry = a.steps.find((s) => s.step === "entry-point pass");
  assert.ok(entry, "6 routes in configuration");
  assert.match(entry.why, /6 of them in router or proxy configuration \(caddy\.json\)/);
  assert.deepEqual(a.signals.parserDeps, ["github.com/caddyserver/caddy/v2 (URL, path, and request parsers)"], "an indirect module is not counted");
  const parsersStep = a.steps.find((s) => s.step === "dependency parsers");
  assert.equal(parsersStep.agents, 1);
  assert.match(render(a), /Routes: \d+ in code, 6 in router or proxy configuration\. Parser dependencies: github\.com\/caddyserver\/caddy\/v2/);
  const plain = advise(parseArgs(["--repo", repoWith({ "src/a.py": "def add(a, b):\n    return a + b\n" })]));
  assert.ok(!plain.steps.some((s) => ["entry-point pass", "dependency parsers"].includes(s.step)));
});

test("the advice names the threat model file, also at a path that is not a known one", () => {
  const found = advise(parseArgs(["--repo", repoWith({ "src/a.py": "X = 1\n", ".scanner/threat_model.md": "# Threat model\n" })]));
  assert.equal(found.threat_model, ".scanner/threat_model.md");
  assert.match(render(found), /^advise: .* Threat model: \.scanner\/threat_model\.md\. /);
  const none = advise(parseArgs(["--repo", repoWith({ "src/a.py": "X = 1\n" })]));
  assert.equal(none.threat_model, null);
  assert.match(render(none), / Threat model: no\. /);
  assert.ok(none.questions.some((q) => /no threat model file/.test(q)));
});

test("round 2 is listed when the selection of round 2 can choose a package, and not without a lockfile; the target is not its own dependency", () => {
  const { fetchablePackages } = require("./unit-review/cross-unit.cjs");
  const code = "pub fn decode(token: &str) -> bool { !token.is_empty() }\n";
  // A library crate with no Cargo.lock: the [package] lines name the target, not a dependency, and nothing can be fetched.
  const cargo = '[package]\nname = "acme-jose"\nhomepage = "https://example.com/acme-jose"\nrepository = "https://example.com/acme-jose.git"\n\n[dependencies]\nbase64 = "0.22"\n';
  let a = advise(parseArgs(["--repo", repoWith({ "Cargo.toml": cargo, "src/lib.rs": code })]));
  assert.deepEqual(a.signals.securityDeps, []);
  assert.ok(!a.steps.some((s) => /round 2|dependency/.test(s.step)), a.steps.map((s) => s.step).join(", "));
  assert.doesNotMatch(render(a), /acme-jose/);
  // With a lockfile, the selection of round 2 can choose a public locked package: advise lists round 2 after the dependency check.
  const lockfile = '[[package]]\nname = "acme-jose"\nversion = "1.0.0"\n\n[[package]]\nname = "base64"\nversion = "0.22.1"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n';
  const repo = repoWith({ "Cargo.toml": cargo, "Cargo.lock": lockfile, "src/lib.rs": code });
  a = advise(parseArgs(["--repo", repo]));
  const steps = a.steps.map((s) => s.step);
  assert.ok(steps.indexOf("cross-unit pass, round 2 with context") > steps.indexOf("dependency check"), steps.join(", "));
  assert.match(a.steps.find((s) => s.step.startsWith("cross-unit pass, round 2")).why, /at most 5 of the 1 public locked packages/);
  assert.doesNotMatch(render(a), /acme-jose/);
  const scan = require("./deps/scan-deps.cjs");
  assert.deepEqual(fetchablePackages(scan.collect(scan.parseArgs(["--repo", repo, "--out", os.tmpdir()])).packages).map((p) => p.name), ["base64"]);
});

test("the dependency-parser step comes only with the dependency check that it needs, also for a pom.xml", () => {
  const pom = "<project><dependencies><dependency><groupId>com.google.code.gson</groupId><artifactId>gson</artifactId><version>2.10.1</version></dependency></dependencies></project>\n";
  const a = advise(parseArgs(["--repo", repoWith({ "pom.xml": pom, "src/main/java/A.java": "class A { com.google.gson.Gson g; }\n" })]));
  const steps = a.steps.map((s) => s.step);
  assert.ok(steps.includes("dependency parsers"), steps.join(", "));
  assert.ok(steps.indexOf("dependency check") >= 0 && steps.indexOf("dependency check") < steps.indexOf("dependency parsers"), steps.join(", "));
});

test("order: the variant search after round 2, the lifecycle pass, and the entry-point pass; the chain step last; each pass that makes findings is followed by the second check of its new findings", () => {
  const code = "export function refresh(session, refresh_token) { revoke(session); return grant(oauth, nonce, cookie); }\n".repeat(80);
  const routes = Array.from({ length: 25 }, (_, i) => `router.get("/r${i}", h);\n`).join("");
  const files = { "package.json": JSON.stringify({ name: "auth-svc", dependencies: { "@simplewebauthn/server": "13.2.2" } }), "package-lock.json": LOCK, "src/routes.ts": routes };
  for (let i = 0; i < 12; i += 1) files[`src/h${i}.ts`] = code;
  const a = advise(parseArgs(["--repo", repoWith(files)]));
  const steps = a.steps.map((s) => s.step);
  const at = (name) => steps.findIndex((s) => s.startsWith(name));
  for (const before of ["cross-unit pass, round 1", "dependency check", "cross-unit pass, round 2", "lifecycle pass", "entry-point pass"]) {
    assert.ok(at(before) >= 0 && at(before) < at("variant search"), `${before} before the variant search: ${steps.join(", ")}`);
  }
  assert.equal(steps.at(-1), "chain step");
  for (const s of a.steps.filter((x) => x.step !== "unit review + second check")) assert.match(s.check || "", /second check of its new findings/, s.step);
  assert.match(render(a), /\d+\. variant search \([^)]*\): \d+ agents?[^.]*; then the second check of its new findings/);
});

test("the estimate: the agents of each step, the dependency check at the measured median, and 1 check agent after each pass; the hours from the total (COST)", () => {
  const { COST } = require("./advise.cjs");
  const files = { "package.json": JSON.stringify({ name: "svc", dependencies: { "@simplewebauthn/server": "13.2.2" } }), "package-lock.json": LOCK };
  for (let i = 0; i < 30; i += 1) files[`src/d${i}/a.py`] = `def f${i}(x):\n    return x\n`;
  const a = advise(parseArgs(["--repo", repoWith(files)]));
  const dep = a.steps.find((s) => s.step === "dependency check");
  assert.equal(dep.agents, COST.reachAgents);
  assert.match(dep.basis, /1 agent for each 10 affected packages/);
  const total = a.steps.reduce((n, s) => n + (typeof s.agents === "number" ? s.agents : 0) + (s.check ? COST.checkAgents : 0), 0);
  assert.ok(total > a.steps.reduce((n, s) => n + (typeof s.agents === "number" ? s.agents : 0), 0), "the check agents are counted");
  const hours = Math.round(((COST.fixedMinutes + (COST.agentMinutes * total) / COST.parallel) / 60) * 10) / 10;
  assert.equal(a.questions[0], `May I start about ${total} agent processes, ${COST.parallel} at a time, for about ${hours} hours at effort medium (high takes longer)? (DELEGATION.md)`);
  assert.equal(a.steps[0].agents, a.units + Math.ceil((a.units * COST.findingsPerUnit) / 10), "the unit review and its checkers");
});

test("a full audit asks whether the code is high-stakes and offers the second unit pass; a change request does not", () => {
  const repo = repoWith({ "src/a.py": "X = 1\n", "src/b.py": "Y = 2\n" });
  assert.ok(advise(parseArgs(["--repo", repo])).questions.some((q) => /second unit pass/.test(q)));
  assert.ok(!advise(parseArgs(["--repo", repo, "--request", "change"])).questions.some((q) => /second unit pass/.test(q)));
  // One question names both ways: the second unit pass, and a second full audit merged with final-report.cjs --also.
  const asked = advise(parseArgs(["--repo", repo])).questions.filter((q) => /second unit pass|--also/.test(q));
  assert.equal(asked.length, 1);
  assert.match(asked[0], /second full audit into another directory[^?]*final-report\.cjs --also/);
});

// A proxy configuration with five routes: enough for the entry-point pass (ENTRY_CONFIG_ROUTES).
const NGINX = Array.from({ length: 5 }, (_, i) => `server {\n  location /r${i}/ {\n    proxy_pass http://upstream;\n  }\n}`).join("\n");

test("route configuration outside the effective scope adds no route and no entry-point pass", () => {
  const files = { "src/lib.js": "export const a = 1;\n", "deploy/nginx.conf": NGINX };
  const all = advise(parseArgs(["--repo", repoWith(files)]));
  assert.equal(all.signals.configRoutes, 5);
  assert.deepEqual(all.signals.configFiles, ["deploy/nginx.conf"]);
  assert.ok(all.steps.some((s) => s.step === "entry-point pass"));
  for (const args of [["--scope", "src"], ["--exclude", "deploy"]]) {
    const a = advise(parseArgs(["--repo", repoWith(files), ...args]));
    assert.equal(a.signals.configRoutes, 0, args.join(" "));
    assert.deepEqual(a.signals.configFiles, [], args.join(" "));
    assert.ok(!a.steps.some((s) => s.step === "entry-point pass"), args.join(" "));
  }
});

test("--scope . keeps the filter that skips dependencies and fixtures", () => {
  const repo = repoWith({ "src/a.py": "X = 1\n", "node_modules/dep/nginx.conf": NGINX, "fixtures/nginx.conf": NGINX });
  assert.equal(advise(parseArgs(["--repo", repo, "--scope", "."])).signals.configRoutes, 0, "`.` is the whole repository, not a named path");
  assert.equal(advise(parseArgs(["--repo", repo, "--scope", "node_modules"])).signals.configRoutes, 5, "a named dependency directory is read");
});

test("a route configuration that the user names counts in a directory that the default filter skips", () => {
  const repo = repoWith({ "src/a.py": "X = 1\n", "fixtures/nginx.conf": NGINX });
  assert.equal(advise(parseArgs(["--repo", repo])).signals.configRoutes, 0, "fixtures are not the repository's own configuration");
  for (const scope of ["fixtures", "fixtures/nginx.conf"]) {
    const named = advise(parseArgs(["--repo", repo, "--scope", scope]));
    assert.equal(named.signals.configRoutes, 5, scope);
    assert.deepEqual(named.signals.configFiles, ["fixtures/nginx.conf"], scope);
    assert.ok(named.steps.some((s) => s.step === "entry-point pass"), scope);
  }
});

test("route configuration counts in a directory that is not a git checkout, and one too large to read is reported", () => {
  const noGit = advise(parseArgs(["--repo", repoWith({ "a.py": "X = 1\n", "deploy/nginx.conf": NGINX }, { git: false })]));
  assert.equal(noGit.signals.configRoutes, 5);
  assert.deepEqual(noGit.signals.configFiles, ["deploy/nginx.conf"]);
  assert.ok(!noGit.warnings.some((w) => /Route advice may be incomplete/.test(w)), "a walk of a plain directory is not a gap");
  const big = advise(parseArgs(["--repo", repoWith({ "src/a.py": "X = 1\n", "deploy/ingress.yaml": `routes:\n${"  - path: /x\n".repeat(40000)}` })]));
  assert.equal(big.signals.configRoutes, 0);
  assert.ok(big.warnings.some((w) => /Route advice may be incomplete: 1 router or proxy configuration file is larger than 400000 bytes/.test(w)), big.warnings.join(" | "));
  // A .git that git cannot read is a checkout whose files git could not list: the walk misses ignored files.
  const broken = fs.mkdtempSync(path.join(os.tmpdir(), "advise-"));
  fs.mkdirSync(path.join(broken, ".git"));
  fs.writeFileSync(path.join(broken, ".git", "junk"), "not a repository\n");
  fs.mkdirSync(path.join(broken, "deploy"));
  fs.writeFileSync(path.join(broken, "deploy", "nginx.conf"), NGINX);
  const brokenGit = advise(parseArgs(["--repo", broken]));
  assert.equal(brokenGit.signals.configRoutes, 5);
  assert.ok(brokenGit.warnings.some((w) => /git could not list the files of this checkout/.test(w)), brokenGit.warnings.join(" | "));
  // An empty checkout has nothing to list, and is not a gap.
  const empty = fs.mkdtempSync(path.join(os.tmpdir(), "advise-"));
  spawnSync("git", ["init", "-q"], { cwd: empty });
  assert.ok(!advise(parseArgs(["--repo", empty])).warnings.some((w) => /Route advice may be incomplete/.test(w)));
  // A large file with no configuration name counts when its head holds a routes key.
  const unnamed = advise(parseArgs(["--repo", repoWith({ "src/a.py": "X = 1\n", "deploy/values.yaml": `routes:\n${"  - path: /x\n".repeat(40000)}` })]));
  assert.equal(unnamed.signals.configRoutes, 0);
  assert.ok(unnamed.warnings.some((w) => /Route advice may be incomplete: 1 router or proxy configuration file is larger than 400000 bytes/.test(w)), unnamed.warnings.join(" | "));
  // A large file that is not a configuration, such as a lockfile, is not an unread route configuration.
  const lockfile = advise(parseArgs(["--repo", repoWith({ "src/a.py": "X = 1\n", "package-lock.json": JSON.stringify({ packages: Object.fromEntries(Array.from({ length: 12000 }, (_, i) => [`node_modules/p${i}`, { version: "1.0.0", resolved: `https://registry.npmjs.org/p${i}/-/p${i}-1.0.0.tgz` }])) }) })]));
  assert.ok(!lockfile.warnings.some((w) => /Route advice may be incomplete/.test(w)), lockfile.warnings.join(" | "));
  // A pretty-printed lockfile whose head names a dependency called routes is still not a route configuration.
  const pretty = advise(parseArgs(["--repo", repoWith({ "src/a.py": "X = 1\n", "package-lock.json": JSON.stringify({ packages: { "": { dependencies: { routes: "^2.1.0" } }, ...Object.fromEntries(Array.from({ length: 6000 }, (_, i) => [`node_modules/p${i}`, { version: "1.0.0" }])) } }, null, 2) })]));
  assert.ok(!pretty.warnings.some((w) => /Route advice may be incomplete/.test(w)), pretty.warnings.join(" | "));
  // A tracked configuration deleted from the worktree is gone, not unreadable.
  const gone = repoWith({ "src/a.py": "X = 1\n", "deploy/nginx.conf": NGINX });
  fs.rmSync(path.join(gone, "deploy", "nginx.conf"));
  assert.ok(!advise(parseArgs(["--repo", gone])).warnings.some((w) => /Route advice may be incomplete/.test(w)));
});

test("a link to a route configuration follows the user's choice: not read with --skip-symlinks, read with --accept-symlinks", (t) => {
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "advise-outside-"));
  fs.writeFileSync(path.join(outside, "nginx.conf"), NGINX);
  const repo = repoWith({ "src/a.py": "X = 1\n" });
  let linked = true;
  try { fs.symlinkSync(path.join(outside, "nginx.conf"), path.join(repo, "nginx-link.conf")); } catch { linked = false; }
  if (!linked) return t.skip("this platform does not create a symbolic link");
  spawnSync("git", ["add", "."], { cwd: repo });
  spawnSync("git", ["-c", "user.email=a@b", "-c", "user.name=a", "commit", "-qm", "link"], { cwd: repo });
  const skipped = advise(parseArgs(["--repo", repo, "--skip-symlinks"]));
  assert.equal(skipped.signals.configRoutes, 0, "a link that the user skips adds no route");
  assert.ok(!skipped.warnings.some((w) => /Route advice may be incomplete/.test(w)), "a skipped link is the user's choice, not a gap");
  const accepted = advise(parseArgs(["--repo", repo, "--accept-symlinks"]));
  assert.equal(accepted.signals.configRoutes, 5, "a link that the user accepts is read");
});

test("the container reminder: each sign is found, none on a plain host, and a broken probe is no sign", () => {
  const { containerSigns } = require("./advise.cjs");
  const none = () => false;
  const noFile = () => { throw new Error("ENOENT"); };
  assert.deepEqual(containerSigns({}, none, noFile), []);
  assert.deepEqual(containerSigns({}, none, () => "0::/\n"), []);
  assert.deepEqual(containerSigns({ SECURITY_AUDIT_CONTAINER: "1" }, none, noFile), ["SECURITY_AUDIT_CONTAINER=1"]);
  assert.deepEqual(containerSigns({ SECURITY_AUDIT_CONTAINER: "0" }, none, noFile), []);
  assert.deepEqual(containerSigns({ CI: "true" }, none, noFile), ["CI"]);
  assert.deepEqual(containerSigns({ container: "podman" }, none, noFile), ["container=podman"]);
  assert.deepEqual(containerSigns({ KUBERNETES_SERVICE_HOST: "10.0.0.1" }, none, noFile), ["Kubernetes"]);
  assert.deepEqual(containerSigns({}, (f) => f === "/.dockerenv", noFile), ["/.dockerenv"]);
  assert.deepEqual(containerSigns({}, (f) => f === "/run/.containerenv", noFile), ["/run/.containerenv"]);
  assert.deepEqual(containerSigns({}, none, () => "12:pids:/docker/abc\n"), ["container cgroup"]);
  assert.deepEqual(containerSigns({}, () => { throw new Error("EACCES"); }, noFile), []);
});

test("the advice warns first when no container sign is found, and not when one is", () => {
  const repo = repoWith({ "src/a.py": "def add(a, b):\n    return a + b\n" });
  const saved = { ...process.env };
  try {
    for (const k of ["SECURITY_AUDIT_CONTAINER", "CI", "container", "KUBERNETES_SERVICE_HOST"]) delete process.env[k];
    const a = advise(parseArgs(["--repo", repo]));
    if (a.container.length === 0) assert.match(a.warnings[0], /No sign of a container or VM/);
    // The reminder is the first thing the user sees: after the header lines, before the steps, and not again under Warnings.
    const { CONTAINER_WARNING } = require("./advise.cjs");
    const text = render({ ...a, container: [], warnings: [CONTAINER_WARNING, "Another warning."] });
    assert.ok(text.indexOf(`Warning: ${CONTAINER_WARNING}`) > 0 && text.indexOf(`Warning: ${CONTAINER_WARNING}`) < text.indexOf("Run, in this order:"), text);
    assert.equal(text.split(CONTAINER_WARNING).length, 2, "printed once");
    assert.match(text, /Warnings:\n {2}- Another warning\./);
    process.env.SECURITY_AUDIT_CONTAINER = "1";
    const b = advise(parseArgs(["--repo", repo]));
    assert.ok(b.container.includes("SECURITY_AUDIT_CONTAINER=1"));
    assert.ok(!b.warnings.some((w) => /No sign of a container/.test(w)));
  } finally {
    for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k];
    Object.assign(process.env, saved);
  }
});

test("the advice warns once for each part of the code that the checkout does not hold: an LFS pointer, a sparse checkout; a shallow clone gets a short note; a full clone has none", () => {
  const checkoutWarnings = (repo, request = "audit") => advise(parseArgs(["--repo", repo, "--request", request])).warnings.filter((w) => /sparse checkout|Git LFS|is shallow/.test(w));
  const full = repoWith({ "src/a.py": "a = 1\n" });
  assert.deepEqual(checkoutWarnings(full), []);
  const lfs = repoWith({ "src/a.py": "a = 1\n", "src/rules.py": "version https://git-lfs.github.com/spec/v1\noid sha256:00\nsize 5\n" });
  assert.deepEqual(checkoutWarnings(lfs), ["1 file is a Git LFS pointer, not the content: no unit reads it. Get the content (git lfs pull), or name the gap in the report."]);
  const sparse = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "advise-sparse-")), "target");
  const made = spawnSync("sh", [path.join(__dirname, "examples", "sparse-checkout", "create-fixture.sh"), sparse], { encoding: "utf8" });
  assert.equal(made.status, 0, `examples/sparse-checkout/create-fixture.sh failed: ${made.stderr || made.error}`);
  assert.deepEqual(checkoutWarnings(sparse), ["1 tracked file is not in the worktree (sparse checkout): no unit reads it. Check out the files (git sparse-checkout disable), or name the gap in the report."]);
  const shallow = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "advise-shallow-")), "clone");
  const cloned = spawnSync("git", ["clone", "-q", "--depth", "1", `file://${full}`, shallow], { encoding: "utf8" });
  assert.equal(cloned.status, 0, `git clone --depth 1 failed: ${cloned.stderr || cloned.error}`);
  assert.deepEqual(checkoutWarnings(shallow), ["The checkout is shallow: the history lens sees only 1 commit. git fetch --unshallow gives it the full history."]);
  const a = advise(parseArgs(["--repo", shallow]));
  assert.equal(a.lenses.history.reason, "shallow clone");
  assert.match(render(a), /Warnings:\n(  - .*\n)*  - The checkout is shallow/);
  // Diff review reads one change, not the history.
  assert.deepEqual(checkoutWarnings(shallow, "change"), []);
});

test("Spring @RequestMapping on methods counts toward entry-point routes while class-level prefixes do not", () => {
  const controller = (name, methods) => [
    "package com.example.shop;",
    "import org.springframework.web.bind.annotation.*;",
    "@RestController",
    `@RequestMapping(value = "/${name}", produces = "application/json(v1)")`,
    "@Validated",
    `public class ${name}Controller {`,
    ...Array.from({ length: methods }, (_, i) => [
      `    @RequestMapping(value = "/m${i}", method = RequestMethod.GET)`,
      `    public String m${i}() { return "ok"; }`,
    ].join("\n")),
    "}",
  ].join("\n");
  const twentyControllers = Object.fromEntries(
    Array.from({ length: 20 }, (_, i) => [`src/P${i}Controller.java`, controller(`P${i}`, 0)]),
  );
  const classOnly = advise(parseArgs(["--repo", repoWith(twentyControllers)]));
  assert.equal(classOnly.signals.routes, 0, "class-level @RequestMapping prefixes alone must not trigger route count");
  assert.ok(!classOnly.steps.some((s) => s.step === "entry-point pass"));

  const methodControllers = Object.fromEntries(
    ["Apple", "Banana", "Cherry", "Grape", "Lemon", "Mango"].map((n) => [`src/${n}Controller.java`, controller(n, 4)]),
  );
  const withMethods = advise(parseArgs(["--repo", repoWith(methodControllers)]));
  assert.equal(withMethods.signals.routes, 24);
  assert.ok(withMethods.steps.some((s) => s.step === "entry-point pass"));

  const classReturnType = advise(parseArgs(["--repo", repoWith({
    "src/MetaController.java": [
      "@RequestMapping(\"/meta\")",
      "public final class MetaController {",
      "    @RequestMapping(\"/type\")",
      "    public Class<?> typeInfo() { return String.class; }",
      "}",
    ].join("\n"),
  })]));
  assert.equal(classReturnType.signals.routes, 1, "method returning Class<?> counts as one route");
});

test("--with entry-point forces the entry-point pass even below the route threshold and rejects unknown steps", () => {
  const repo = repoWith({ "src/a.py": "def add(a, b):\n    return a + b\n" });
  const a = advise(parseArgs(["--repo", repo, "--with", "entry-point"]));
  const entry = a.steps.find((s) => s.step === "entry-point pass");
  assert.ok(entry);
  assert.match(entry.why, /requested with --with entry-point \(0 route or RPC registrations found\)/);
  assert.deepEqual(advise(parseArgs(["--repo", repo, "--request", "change", "--with", "entry-point"])).steps.map((s) => s.step), ["diff review"]);
  assert.throws(() => parseArgs(["--repo", repo, "--with", "unknown-step"]), /--with: entry-point/);
});
