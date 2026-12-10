#!/usr/bin/env node
"use strict";

/**
 * Dependency check of an audit. Reads the lockfiles and manifests of a checkout (npm, pnpm, yarn, Go, Cargo,
 * Python, Maven, Gradle, Ruby, PHP, .NET, Dart, Swift, Elixir), and lists each locked package. With approval it asks
 * public services which locked versions have a known advisory (OSV), which direct dependencies have a newer release,
 * and it downloads the source of the affected packages for reading. It runs no code of the repository and no install
 * script.
 *
 * Read: package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock, bun.lock, go.mod, Cargo.lock, poetry.lock, uv.lock,
 * pdm.lock, requirements*.txt, Pipfile.lock, pom.xml (only a dependency with a literal version: a property, a range,
 * or a version from a parent or a BOM is not known), gradle.lockfile, buildscript-gradle.lockfile,
 * gradle/dependency-locks/*.lockfile, Gemfile.lock, gems.locked, composer.lock, packages.lock.json, pubspec.lock,
 * Package.resolved, mix.lock. Maven has no common lockfile format: only pom.xml is read. The binary bun.lockb of older Bun
 * versions is not readable: deps.md names it, and the final report lists it as a gap (`bun install --save-text-lockfile`
 * writes a bun.lock).
 *
 * Usage:
 *   node scan-deps.cjs --repo <dir> --out <dir> [--advisories] [--outdated] [--fetch-sources <dir>] [--yes]
 *
 *   --repo <dir>          the checkout
 *   --out <dir>           deps.json and deps.md
 *   --advisories          ask OSV (api.osv.dev) for advisories of the locked versions
 *   --outdated            ask the public registry of each ecosystem for the latest release of each direct dependency.
 *                         Swift has no public registry: Swift packages are not checked.
 *   --fetch-sources <dir> download and unpack the source of each package that has an advisory (registry archives;
 *                         no install script runs), for the agents of the reachability check. Maven: the -sources.jar
 *                         of Maven Central (some artifacts have none). PHP: the dist archive that Packagist names
 *                         (often a GitHub zipball). Swift has no registry archive: Swift packages are not fetched.
 *   --fetch-package <n>   also unpack the locked version of this package into --fetch-sources (more than one time), for
 *                         a dependency that decides a security check without an advisory (round 2 of the cross-unit pass)
 *   --sizes               with --fetch-package: ask the registry for the size of each named package, print it, and write
 *                         it to deps.json (`sizes`): for npm the unpacked size of the version metadata, else the length
 *                         of the archive. Downloads no archive. Needs --yes, as the other requests.
 *   --private <pattern>   a package name or prefix that is private and is never sent (more than one time)
 *   --public-host <host>  a Go module or Swift package host that is public (more than one time; github.com and the
 *                         common hosts are)
 *   --yes                 the user approved the network requests. Without it, the script lists the packages, prints
 *                         what it would send and to which hosts, and exits 4.
 *   --help                print this text
 *
 * Only public packages are sent: npm packages outside a scope or a registry that an .npmrc maps elsewhere, Go
 * modules on a public host and not in GOPRIVATE, crates from crates.io, Python packages when no other index is
 * configured, Maven and Gradle packages when each repository and mirror that the checkout names is Maven Central
 * (google(), gradlePluginPortal(), mavenLocal() are not; a Gradle lockfile needs a visible repositories block), gems
 * of a GEM section whose only remote is rubygems.org, Composer packages that Packagist served (notification-url;
 * a path, VCS, or private repository package is not), NuGet packages when no NuGet.config names another package
 * source, Dart packages hosted on pub.dev, Swift packages at a release version on a public git host, and Hex packages
 * of the hexpm repository. Git and path sources are never sent. Every other package is listed under `not_checked`.
 * The configuration of the checkout is read, plus the user's ~/.npmrc, ~/.yarnrc.yml and pip/uv configuration and the
 * NPM_CONFIG_REGISTRY, YARN_NPM_REGISTRY_SERVER, PIP_*INDEX_URL, UV_*INDEX*, GOPRIVATE, GONOPROXY and GONOSUMDB
 * variables. A Go module with the same host/owner/ as a module of the checkout is treated as private unless
 * --public-host names that owner. Other user-level settings (~/.m2/settings.xml, a user NuGet.config) are not seen:
 * name such packages with --private.
 *
 * A package of the repository itself (the name of a package.json, the [package] of a Cargo.toml, the project of a
 * pyproject.toml, the module of a go.mod) is not a dependency: it is not in `packages`, deps.json names it in `own`,
 * and it is never sent.
 *
 * Exit status: 0 done. 4 not approved. 2 bad arguments or input. 3 a service did not answer: the report says which.
 */

const childProcess = require("child_process");
const fs = require("fs");
const path = require("path");
const planner = require("../unit-review/plan-units.cjs");
const safeGit = require("../safe-git.cjs");
const { readInRepo } = require("../safe-fs.cjs");
const { parseJsonc } = require("../jsonc.cjs");

const OSV = "https://api.osv.dev/v1";
const PUBLIC_GO_HOSTS = ["github.com", "gitlab.com", "bitbucket.org", "golang.org", "google.golang.org", "gopkg.in", "go.uber.org", "go.opentelemetry.io",
  "k8s.io", "sigs.k8s.io", "cloud.google.com", "go.etcd.io", "honnef.co", "gotest.tools", "filippo.io", "go.mongodb.org", "go.yaml.in", "dario.cat", "mvdan.cc", "modernc.org", "lukechampine.com", "rsc.io"];
const PUBLIC_GIT_HOSTS = ["github.com", "gitlab.com", "bitbucket.org"];
const MAVEN_CENTRAL = /^https?:\/\/(repo1?\.maven\.org|repo\.maven\.apache\.org)\/maven2\/?$/;
const ECOSYSTEM = Object.freeze({ npm: "npm", go: "Go", cargo: "crates.io", pypi: "PyPI", maven: "Maven", rubygems: "RubyGems", packagist: "Packagist",
  nuget: "NuGet", pub: "Pub", swift: "SwiftURL", hex: "Hex" });
const EXIT = Object.freeze({ notApproved: 4, unavailable: 3 });

function parseArgs(argv) {
  const opts = { repo: null, out: null, advisories: false, outdated: false, sizes: false, fetchSources: null, fetchPackage: [], private: [], publicHost: [], yes: false, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") return { ...opts, help: true };
    if (["--advisories", "--outdated", "--sizes", "--yes"].includes(arg)) { opts[arg.slice(2)] = true; continue; }
    const key = { "--repo": "repo", "--out": "out", "--fetch-sources": "fetchSources", "--fetch-package": "fetchPackage", "--private": "private", "--public-host": "publicHost" }[arg];
    if (!key) throw new Error(`unknown argument ${arg}`);
    if (i + 1 >= argv.length) throw new Error(`${arg} needs a value`);
    if (Array.isArray(opts[key])) opts[key].push(argv[i + 1]); else opts[key] = argv[i + 1];
    i += 1;
  }
  if (!opts.repo || !opts.out) throw new Error("--repo and --out are required");
  if (opts.fetchPackage.length && !opts.fetchSources && !opts.sizes) throw new Error("--fetch-package needs --fetch-sources or --sizes");
  if (opts.sizes && !opts.fetchPackage.length) throw new Error("--sizes needs --fetch-package");
  opts.repo = path.resolve(opts.repo);
  return opts;
}

function trackedFiles(repo) {
  try {
    return childProcess.execFileSync("git", ["-C", repo, ...safeGit.configArgs(repo), "ls-files"], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).split("\n").filter(Boolean)
      .filter((f) => !/(^|\/)(node_modules|vendor|third_party)\//.test(f));
  } catch (error) {
    if (planner.gitStartWarning(error, "scan-deps")) throw new Error(`git could not start (${error.code}): the lockfiles of ${repo} are not read`);
    throw new Error(`${repo} is not a git checkout`);
  }
}

// A tracked file can be a link out of the checkout, a device or a FIFO: read only a regular file inside it, with a
// bound. `readStrict` throws (a lockfile that is not read is reported); `read` gives "" for a file that is refused.
const READ_LIMIT = 64 * 1024 * 1024;
const readStrict = (repo, file) => readInRepo(repo, file, READ_LIMIT);
const read = (repo, file) => { try { return readStrict(repo, file); } catch { return ""; } };

// --- parsers: each returns [{ ecosystem, name, version, source? }] ---

function pnpmLock(text) {
  const out = [];
  let section = null;
  for (const line of text.split("\n")) {
    if (/^\S/.test(line)) { section = line.replace(/:.*$/, ""); continue; }
    if (section !== "packages") continue;
    const m = /^ {2}'?\/?((?:@[^@/\s']+\/)?[^@\s'(]+)[@/]([0-9][^\s'(:]*)/.exec(line);
    if (m) { out.push({ ecosystem: "npm", name: m[1], version: m[2] }); continue; }
    const r = /^ {4}resolution:\s*\{.*\b(tarball|repo):\s*['"]?([^'",}\s]+)/.exec(line);
    if (r && out.length) out[out.length - 1].source = r[2];
  }
  return out;
}

function npmLock(text) {
  const data = JSON.parse(text);
  const out = [];
  for (const [key, value] of Object.entries(data.packages || {})) {
    if (!key || !value || !value.version) continue;
    const name = value.name || key.replace(/^.*node_modules\//, "");
    // `dev: true` marks a package that only development dependencies need (lockfile versions 1-3).
    out.push({ ecosystem: "npm", name, version: value.version, source: value.resolved || "", dev: value.dev === true });
  }
  for (const [name, value] of Object.entries(data.dependencies || {})) if (!data.packages && value && value.version) out.push({ ecosystem: "npm", name, version: value.version, source: value.resolved || "", dev: value.dev === true });
  return out;
}

function yarnLock(text) {
  const out = [];
  let names = null;
  let first = 0;
  let last = 0;
  for (const line of text.split("\n")) {
    if (/^\S.*:$/.test(line) && !line.startsWith("#")) {
      first = out.length; last = 0;
      names = line.slice(0, -1).split(",").map((s) => s.trim().replace(/^"|"$/g, "")).map((s) => s.replace(/@(npm:)?[^@]*$/, "")).filter(Boolean);
      continue;
    }
    const m = /^ {2}version:? "?([^"\s]+)"?/.exec(line);
    if (m && names) { for (const name of new Set(names)) out.push({ ecosystem: "npm", name, version: m[1] }); last = out.length; names = null; continue; }
    // v1: `resolved "https://registry.yarnpkg.com/..."`; v2+: `resolution: "name@npm:1.0.0"` (a non-npm protocol is not the registry).
    const r = /^ {2}(resolved|resolution):? "?([^"\s]+)"?/.exec(line);
    if (r && last) {
      const src = r[1] === "resolved" ? r[2] : (/@npm:[^@]*$/.test(r[2]) ? "npm:" : r[2]);
      for (let i = first; i < last; i += 1) out[i].source = src;
    }
  }
  return out;
}

/** JSON with comments and trailing commas (the text lockfile of Bun) as JSON. Strings are kept as they are. */
const jsonc = parseJsonc;

// bun.lock: `packages` maps a key (a name, or `parent/name` for a nested copy) to ["name@version", registry, {...}, integrity].
// The version of a workspace, git, or file package is its specifier (`workspace:...`, `github:...`, `file:...`).
function bunLock(text) {
  const data = jsonc(text);
  const out = [];
  for (const value of Object.values(data.packages || {})) {
    if (!Array.isArray(value) || typeof value[0] !== "string") continue;
    const at = value[0].indexOf("@", 1);
    if (at < 1) continue;
    const source = typeof value[1] === "string" && /^https?:/.test(value[1]) ? value[1] : "";
    out.push({ ecosystem: "npm", name: value[0].slice(0, at), version: value[0].slice(at + 1), source });
  }
  return out;
}

function bunLockb() {
  throw new Error("binary bun.lockb is not readable: `bun install --save-text-lockfile` writes a text bun.lock");
}

function goMod(text) {
  const out = [];
  let block = false;
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    const go = /^(go|toolchain)\s+(go)?([0-9][0-9.]*)/.exec(line);
    if (go) { out.push({ ecosystem: "go", name: "stdlib", version: go[3], direct: true, kind: go[1] }); continue; }
    if (/^require\s*\($/.test(line)) { block = true; continue; }
    if (block && line === ")") { block = false; continue; }
    const m = (block ? /^(\S+)\s+(v\S+)(.*)$/ : /^require\s+(\S+)\s+(v\S+)(.*)$/).exec(line);
    if (m) out.push({ ecosystem: "go", name: m[1], version: m[2].replace(/\+incompatible$/, ""), direct: !/\/\/\s*indirect/.test(m[3]) });
  }
  // `go` and `toolchain` both name a Go version: the toolchain is the one that builds, when present.
  const toolchain = out.find((p) => p.name === "stdlib" && p.kind === "toolchain");
  // Without a toolchain line, `go` is the lowest version that may build the module, not the version that does.
  return out.filter((p) => p.name !== "stdlib" || !toolchain || p === toolchain).map(({ kind, ...p }) => (p.name === "stdlib" && kind === "go" ? { ...p, minimum: true } : p));
}

function tomlPackages(text, ecosystem) {
  const out = [];
  for (const chunk of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const field = (k) => { const m = new RegExp(`^${k}\\s*=\\s*"([^"]*)"`, "m").exec(chunk); return m ? m[1] : ""; };
    if (field("name") && field("version")) out.push({ ecosystem, name: field("name"), version: field("version"), source: field("source") || (/^source\s*=\s*\{[^}]*\}/m.exec(chunk) || [""])[0] });
  }
  return out;
}

function requirements(text) {
  const out = [];
  for (const raw of text.split("\n")) {
    const line = raw.replace(/#.*$/, "").trim();
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([0-9][^\s;]*)/.exec(line);
    if (m) out.push({ ecosystem: "pypi", name: m[1].toLowerCase(), version: m[3], direct: true });
  }
  return out;
}

function pipfileLock(text) {
  const data = JSON.parse(text);
  const out = [];
  for (const group of ["default", "develop"]) for (const [name, v] of Object.entries(data[group] || {})) {
    if (v && typeof v.version === "string") out.push({ ecosystem: "pypi", name: name.toLowerCase(), version: v.version.replace(/^==/, ""), dev: group === "develop" });
  }
  return out;
}

// Maven and Gradle name a package `group:artifact`, as OSV does.
function pomXml(text) {
  const out = [];
  for (const [, dep] of text.replace(/<!--[\s\S]*?-->/g, "").matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const field = (k) => { const m = new RegExp(`<${k}>\\s*([^<]*?)\\s*</${k}>`).exec(dep); return m ? m[1] : ""; };
    const [group, artifact, version, scope] = ["groupId", "artifactId", "version", "scope"].map(field);
    // Only a literal version: a property, a range, or a version from a parent or a BOM is not known here.
    if (!group || !artifact || /\$\{/.test(group + artifact) || !/^[0-9][^\s${}[\](),]*$/.test(version)) continue;
    out.push({ ecosystem: "maven", name: `${group}:${artifact}`, version, direct: true, dev: scope === "test", source: scope === "system" ? "system" : "" });
  }
  return out;
}

function gradleLock(text) {
  const out = [];
  for (const raw of text.split("\n")) {
    const m = /^([^#\s:=]+):([^\s:=]+):([^\s:=]+)(?:=(\S*))?$/.exec(raw.trim());
    if (m) out.push({ ecosystem: "maven", name: `${m[1]}:${m[2]}`, version: m[3], dev: Boolean(m[4]) && m[4].split(",").every((c) => /test/i.test(c)) });
  }
  return out;
}

function gemfileLock(text) {
  const out = [];
  const direct = new Set();
  let section = null;
  let remotes = [];
  for (const line of text.split("\n")) {
    if (/^\S/.test(line)) { section = line.trim(); remotes = []; continue; }
    const remote = /^ {2}remote: (\S+)/.exec(line);
    if (remote) { remotes.push(remote[1]); continue; }
    if (section === "DEPENDENCIES") { const d = /^ {2}([^\s!(]+)/.exec(line); if (d) direct.add(d[1]); continue; }
    // A platform gem locks as `name (1.2.3-x86_64-linux)`: the version is the part before the platform.
    const m = /^ {4}([^\s(]+) \(([^)]+)\)$/.exec(line);
    if (m && remotes.length) out.push({ ecosystem: "rubygems", name: m[1], version: m[2].replace(/-.*$/, ""), source: `${section.toLowerCase()} ${remotes.join(" ")}` });
  }
  return out.map((p) => ({ ...p, direct: direct.has(p.name) }));
}

function composerLock(text) {
  const data = JSON.parse(text);
  const out = [];
  for (const group of ["packages", "packages-dev"]) for (const p of data[group] || []) {
    if (!p || !p.name || typeof p.version !== "string") continue;
    // Packagist sets notification-url on each package that it serves. A path, VCS, or private repository does not.
    const packagist = p["notification-url"] === "https://packagist.org/downloads/" && !(p.dist && p.dist.type === "path");
    const source = packagist ? "packagist" : [(p.dist || {}).type, (p.dist || {}).url, (p.source || {}).url].filter(Boolean).join(" ") || "no source";
    out.push({ ecosystem: "packagist", name: p.name, version: p.version.replace(/^v(?=\d)/, ""), dev: group === "packages-dev", source });
  }
  return out;
}

function nugetLock(text) {
  const data = JSON.parse(text);
  const out = [];
  // A `Project` entry is a project of the same solution: it has no resolved version.
  for (const deps of Object.values(data.dependencies || {})) for (const [name, v] of Object.entries(deps || {})) {
    if (v && typeof v.resolved === "string") out.push({ ecosystem: "nuget", name, version: v.resolved, direct: v.type === "Direct" });
  }
  return out;
}

function pubspecLock(text) {
  const out = [];
  let section = null;
  let cur = null;
  for (const line of text.split("\n")) {
    if (/^\S/.test(line)) { section = line.replace(/:.*$/, ""); cur = null; continue; }
    if (section !== "packages") continue;
    const name = /^ {2}"?([^\s:"]+)"?:\s*$/.exec(line);
    if (name) { cur = { name: name[1] }; out.push(cur); continue; }
    const kv = /^ {4}(dependency|source|version):\s*"?([^"]*?)"?\s*$/.exec(line);
    if (kv && cur) { cur[kv[1]] = kv[2]; continue; }
    const url = /^ {6}url:\s*"?([^"\s]+)"?/.exec(line);
    if (url && cur) cur.url = url[1];
  }
  return out.filter((p) => p.version).map((p) => ({ ecosystem: "pub", name: p.name, version: p.version, source: `${p.source || ""} ${p.url || ""}`.trim(),
    direct: /^direct/.test(p.dependency || ""), dev: p.dependency === "direct dev" }));
}

// OSV names a Swift package by its URL without the scheme and `.git`: github.com/owner/repo.
function packageResolved(text) {
  const data = JSON.parse(text);
  const out = [];
  for (const pin of (data.object && data.object.pins) || data.pins || []) {
    const location = pin.location || pin.repositoryURL || "";
    const state = pin.state || {};
    const name = location.replace(/^[a-z+]+:\/\/([^@/]+@)?/i, "").replace(/^[^@/:]+@([^:/]+):/, "$1/").replace(/\/$/, "").replace(/\.git$/, "");
    if (name && (state.version || state.revision)) out.push({ ecosystem: "swift", name, version: state.version || state.revision, source: `${pin.kind || "remoteSourceControl"} ${location}`, unreleased: !state.version });
  }
  return out;
}

function mixLock(text) {
  const out = [];
  for (const line of text.split("\n")) {
    const m = /^\s*"([^"]+)":\s*\{:(\w+),\s*(?::"?([\w.-]+)"?|"([^"]*)"),\s*"([^"]*)"/.exec(line);
    if (!m) continue;
    if (m[2] !== "hex") { out.push({ ecosystem: "hex", name: m[1], version: m[5], source: `${m[2]} ${m[4] || ""}`.trim() }); continue; }
    // The repository is the first string after the list of dependencies. A lock without one predates private repositories.
    const end = line.lastIndexOf("]");
    const repo = end < 0 ? "hexpm" : (/"([^"]+)"/.exec(line.slice(end)) || [null, "hexpm"])[1];
    out.push({ ecosystem: "hex", name: m[3], version: m[5], source: `hex ${repo}` });
  }
  return out;
}

const LOCKFILES = [
  [/(^|\/)pnpm-lock\.yaml$/, pnpmLock], [/(^|\/)package-lock\.json$/, npmLock], [/(^|\/)npm-shrinkwrap\.json$/, npmLock], [/(^|\/)yarn\.lock$/, yarnLock],
  [/(^|\/)bun\.lock$/, bunLock], [/(^|\/)bun\.lockb$/, bunLockb],
  [/(^|\/)go\.mod$/, goMod], [/(^|\/)Cargo\.lock$/, (t) => tomlPackages(t, "cargo")], [/(^|\/)(poetry|uv|pdm)\.lock$/, (t) => tomlPackages(t, "pypi")],
  [/(^|\/)requirements[^/]*\.txt$/, requirements], [/(^|\/)Pipfile\.lock$/, pipfileLock],
  [/(^|\/)pom\.xml$/, pomXml], [/(^|\/)((buildscript-)?gradle\.lockfile|gradle\/dependency-locks\/[^/]+\.lockfile)$/, gradleLock],
  [/(^|\/)(Gemfile\.lock|gems\.locked)$/, gemfileLock], [/(^|\/)composer\.lock$/, composerLock], [/(^|\/)packages\.lock\.json$/, nugetLock],
  [/(^|\/)pubspec\.lock$/, pubspecLock], [/(^|\/)Package\.resolved$/, packageResolved], [/(^|\/)mix\.lock$/, mixLock],
];

/** The direct dependencies that the manifests name, as "ecosystem name" keys. */
function directNames(repo, files) {
  const direct = new Set();
  const dev = new Set();
  const prod = new Set();
  for (const file of files.filter((f) => /(^|\/)package\.json$/.test(f))) {
    let pkg;
    try { pkg = JSON.parse(read(repo, file)); } catch { continue; }
    for (const n of [...Object.keys(pkg.dependencies || {}), ...Object.keys(pkg.optionalDependencies || {})]) { direct.add(`npm ${n}`); prod.add(`npm ${n}`); }
    for (const n of Object.keys(pkg.devDependencies || {})) { direct.add(`npm ${n}`); dev.add(`npm ${n}`); }
  }
  for (const file of files.filter((f) => /(^|\/)Cargo\.toml$/.test(f))) {
    let section = "";
    for (const line of read(repo, file).split("\n")) {
      const s = /^\[([^\]]+)\]/.exec(line);
      if (s) { section = s[1]; continue; }
      const m = /^([A-Za-z0-9_-]+)\s*=/.exec(line);
      if (m && /(^|\.)(dev-|build-)?dependencies$/.test(section)) { direct.add(`cargo ${m[1]}`); (/dev-/.test(section) ? dev : prod).add(`cargo ${m[1]}`); }
    }
  }
  for (const file of files.filter((f) => /(^|\/)pyproject\.toml$/.test(f))) {
    for (const m of read(repo, file).matchAll(/^\s*"?([A-Za-z0-9][A-Za-z0-9._-]*)\s*[<>=~!^"]/gm)) direct.add(`pypi ${m[1].toLowerCase()}`);
  }
  for (const file of files.filter((f) => /(^|\/)composer\.json$/.test(f))) {
    let pkg;
    try { pkg = JSON.parse(read(repo, file)); } catch { continue; }
    for (const n of Object.keys(pkg.require || {})) { direct.add(`packagist ${n}`); prod.add(`packagist ${n}`); }
    for (const n of Object.keys(pkg["require-dev"] || {})) { direct.add(`packagist ${n}`); dev.add(`packagist ${n}`); }
  }
  // A Gradle build names a dependency as "group:artifact:version" (or "group:artifact" in a version catalog).
  for (const file of files.filter((f) => /\.gradle(\.kts)?$|(^|\/)libs\.versions\.toml$/.test(f))) {
    for (const line of read(repo, file).split("\n")) for (const m of line.matchAll(/["']([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+)(:[^"'\s]*)?["']/g)) {
      direct.add(`maven ${m[1]}:${m[2]}`); (/^\s*(test|androidTest)\w*\b/.test(line) ? dev : prod).add(`maven ${m[1]}:${m[2]}`);
    }
  }
  for (const file of files.filter((f) => /(^|\/)mix\.exs$/.test(f))) {
    for (const m of read(repo, file).matchAll(/\{:(\w+),([^}]*)\}/g)) { direct.add(`hex ${m[1]}`); (/\bonly:/.test(m[2]) ? dev : prod).add(`hex ${m[1]}`); }
  }
  for (const key of prod) dev.delete(key); // a package that the product also uses is not dev-only
  return { direct, dev };
}

// A manifest in a test, fixture, or example directory does not name a package of this repository.
const NOT_OWN = /(^|\/)(tests?|testdata|fixtures?|__fixtures__|examples?)\//;
// PyPI names are the same without case and with -, _, and . as one separator.
const ownKey = (ecosystem, name) => `${ecosystem} ${ecosystem === "pypi" ? name.toLowerCase().replace(/[-_.]+/g, "-") : name}`;

/**
 * The packages of this repository itself, as ownKey keys: the name of each package.json, the [package] name of each
 * Cargo.toml, the [project] or [tool.poetry] name of each pyproject.toml, and the module of each go.mod. A lockfile
 * lists them, but they are not dependencies: they are never sent, fetched, or named as a dependency.
 */
function ownNames(repo, files) {
  const own = new Set();
  const tomlName = (text, sections) => {
    let section = "";
    for (const line of text.split("\n")) {
      const s = /^\s*\[([^\]]+)\]\s*$/.exec(line);
      if (s) { section = s[1].trim(); continue; }
      const m = /^\s*name\s*=\s*["']([^"']+)["']/.exec(line);
      if (m && sections.includes(section)) return m[1];
    }
    return null;
  };
  for (const file of files.filter((f) => !NOT_OWN.test(f))) {
    let text;
    try {
      if (/(^|\/)(package\.json|Cargo\.toml|pyproject\.toml|go\.mod)$/.test(file)) text = read(repo, file); else continue;
    } catch { continue; }
    if (/package\.json$/.test(file)) { try { const name = JSON.parse(text).name; if (typeof name === "string" && name) own.add(ownKey("npm", name)); } catch { /* not JSON */ } }
    else if (/Cargo\.toml$/.test(file)) { const name = tomlName(text, ["package"]); if (name) own.add(ownKey("cargo", name)); }
    else if (/pyproject\.toml$/.test(file)) { const name = tomlName(text, ["project", "tool.poetry"]); if (name) own.add(ownKey("pypi", name)); }
    else { const m = /^\s*module\s+(\S+)/m.exec(text); if (m) own.add(ownKey("go", m[1].replace(/^"|"$/g, ""))); }
  }
  return own;
}

const PUBLIC_NPM_REGISTRY = /^https?:\/\/registry\.(npmjs\.org|yarnpkg\.com)\/?$/;

/** The text of a user-level configuration file, or "" when there is none. Never sent anywhere. */
function readUserFile(name) {
  const home = process.env.HOME || process.env.USERPROFILE;
  if (!home) return "";
  try { return fs.readFileSync(path.join(home, name), "utf8"); } catch { return ""; }
}

/**
 * npm scopes and registries that map away from the public registry: an .npmrc or .yarnrc.yml of the checkout, the
 * user's ~/.npmrc and ~/.yarnrc.yml, and NPM_CONFIG_REGISTRY. pnpm and npm read .npmrc; Yarn 2+ reads .yarnrc.yml.
 */
function npmPrivate(repo, files) {
  const scopes = new Set();
  let allPrivate = false;
  const npmrc = (text) => {
    for (const line of text.split("\n")) {
      const scope = /^\s*(@[^:\s]+):registry\s*=\s*(\S+)/.exec(line);
      if (scope && !PUBLIC_NPM_REGISTRY.test(scope[2])) scopes.add(scope[1]);
      const reg = /^\s*registry\s*=\s*(\S+)/.exec(line);
      if (reg && !PUBLIC_NPM_REGISTRY.test(reg[1])) allPrivate = true;
    }
  };
  const yarnrc = (text) => {
    let scope = null;
    for (const line of text.split("\n")) {
      const top = /^npmRegistryServer:\s*["']?([^"'\s#]+)/.exec(line);
      if (top && !PUBLIC_NPM_REGISTRY.test(top[1])) allPrivate = true;
      const s = /^ {2}["']?@?([A-Za-z0-9._-]+)["']?:\s*$/.exec(line);
      if (s) { scope = `@${s[1]}`; continue; }
      if (/^\S/.test(line)) scope = null;
      const reg = /^ {4}npmRegistryServer:\s*["']?([^"'\s#]+)/.exec(line);
      if (scope && reg && !PUBLIC_NPM_REGISTRY.test(reg[1])) scopes.add(scope);
    }
  };
  for (const file of files.filter((f) => /(^|\/)\.npmrc$/.test(f))) npmrc(read(repo, file));
  for (const file of files.filter((f) => /(^|\/)\.yarnrc\.yml$/.test(f))) yarnrc(read(repo, file));
  npmrc(readUserFile(".npmrc"));
  yarnrc(readUserFile(".yarnrc.yml"));
  if (process.env.NPM_CONFIG_REGISTRY && !PUBLIC_NPM_REGISTRY.test(process.env.NPM_CONFIG_REGISTRY)) allPrivate = true;
  if (process.env.YARN_NPM_REGISTRY_SERVER && !PUBLIC_NPM_REGISTRY.test(process.env.YARN_NPM_REGISTRY_SERVER)) allPrivate = true;
  return { scopes, allPrivate };
}

/** Why no PyPI package is sent: the checkout, pip's environment or the user's pip/uv configuration names another index. */
function pypiPrivate(repo, files) {
  const other = /--(extra-)?index-url|\[\[tool\.(poetry\.source|uv\.index|pdm\.source)\]\]|\[\[(index|source)\]\]|^\s*(extra-)?index-url\s*=|^\s*url\s*=\s*"https?:\/\//m;
  for (const file of files.filter((f) => /(^|\/)(requirements[^/]*\.txt|pip\.conf|pip\.ini|pyproject\.toml|uv\.toml|pdm\.toml|Pipfile)$/.test(f))) {
    const text = read(repo, file);
    // A Pipfile always names its [[source]]: only one that is not pypi.org counts.
    if (/Pipfile$/.test(file)) { if ([...text.matchAll(/^\s*url\s*=\s*"([^"]+)"/gm)].some(([, u]) => !/^https:\/\/pypi\.org\/simple\/?$/.test(u))) return `${file} names an index that is not PyPI`; continue; }
    if (other.test(text)) return `${file} configures another package index`;
  }
  if (process.env.PIP_INDEX_URL || process.env.PIP_EXTRA_INDEX_URL || process.env.UV_INDEX_URL || process.env.UV_EXTRA_INDEX_URL || process.env.UV_INDEX) return "the environment configures another package index";
  for (const f of [".pip/pip.conf", ".config/pip/pip.conf", ".config/uv/uv.toml"]) if (other.test(readUserFile(f))) return `~/${f} configures another package index`;
  return null;
}

/** The owners (host/owner/) of the Go modules of the checkout itself: their sibling modules are likely private. */
function goOwners(repo, files) {
  const owners = new Set();
  for (const file of files.filter((f) => /(^|\/)go\.mod$/.test(f))) {
    const m = /^\s*module\s+"?([^"\s]+)/m.exec(read(repo, file));
    const parts = m ? m[1].split("/") : [];
    if (parts.length >= 3 && PUBLIC_GIT_HOSTS.includes(parts[0])) owners.add(`${parts[0]}/${parts[1]}/`);
  }
  return owners;
}

/** Why no Maven package is sent: the checkout names a repository or mirror that is not Maven Central. Null when none. */
function mavenPrivate(repo, files) {
  const other = (file) => `${file} names a repository that is not Maven Central`;
  for (const file of files.filter((f) => /(^|\/)(pom|settings)\.xml$/.test(f))) {
    // distributionManagement names where to publish, not where to resolve from: it is not read.
    for (const [, , block] of read(repo, file).replace(/<!--[\s\S]*?-->/g, "").matchAll(/<(repositories|pluginRepositories|mirrors)>([\s\S]*?)<\/\1>/g)) {
      for (const [, url] of block.matchAll(/<url>\s*([^<]*?)\s*<\/url>/g)) if (!MAVEN_CENTRAL.test(url)) return other(file);
    }
  }
  let declared = false;
  for (const file of files.filter((f) => /\.gradle(\.kts)?$/.test(f))) {
    const text = read(repo, file);
    if (/\brepositories\s*\{/.test(text)) declared = true;
    if (/\b(google|gradlePluginPortal|mavenLocal|jcenter)\s*\(\s*\)|\b(ivy|flatDir)\s*[({]/.test(text)) return other(file);
    for (const [, block] of text.matchAll(/\bmaven\s*(\{[^}]*\}|\([^)]*\))/g)) {
      const url = /["'](https?:\/\/[^"']+)["']/.exec(block);
      if (!url || !MAVEN_CENTRAL.test(url[1])) return other(file);
    }
  }
  // Gradle has no default repository: a lockfile without a visible repositories block resolves from an unknown one.
  if (!declared && files.some((f) => /(^|\/)((buildscript-)?gradle\.lockfile|gradle\/dependency-locks\/[^/]+\.lockfile)$/.test(f))) return "the Gradle repositories are not in the checkout";
  return null;
}

/** Why no NuGet package is sent: a NuGet.config of the checkout names a package source that is not nuget.org. */
function nugetPrivate(repo, files) {
  for (const file of files.filter((f) => /(^|\/)nuget\.config$/i.test(f))) {
    for (const [, block] of read(repo, file).replace(/<!--[\s\S]*?-->/g, "").matchAll(/<packageSources>([\s\S]*?)<\/packageSources>/gi)) {
      for (const [, value] of block.matchAll(/\bvalue\s*=\s*"([^"]*)"/gi)) if (!/^https:\/\/(api|www)\.nuget\.org\//i.test(value)) return `${file} names a package source that is not nuget.org`;
    }
  }
  return null;
}

function isPrivate(p, ctx) {
  if (ctx.userPrivate.some((x) => p.name === x || p.name.startsWith(x))) return "named private by --private";
  if (p.ecosystem === "npm") {
    if (ctx.npm.allPrivate) return "an .npmrc sets a registry that is not the public one";
    const scope = p.name.startsWith("@") ? p.name.split("/")[0] : null;
    if (scope && ctx.npm.scopes.has(scope)) return `an .npmrc maps ${scope} to another registry`;
    if (p.source && !/^https:\/\/registry\.(npmjs\.org|yarnpkg\.com)\//.test(p.source) && !/^npm:/.test(p.source)) return "resolved from another source";
    if (/^(git|github|gitlab|bitbucket|file|link|workspace|https?)[:+]/.test(p.version)) return "not a registry version";
    return null;
  }
  if (p.ecosystem === "go") {
    if (p.name === "stdlib") return p.minimum ? "the go line is a minimum version, not the toolchain of the build: check the toolchain in CI" : null;
    for (const v of ["GOPRIVATE", "GONOPROXY", "GONOSUMDB"]) if ((process.env[v] || "").split(",").filter(Boolean).some((g) => p.name.startsWith(g.replace(/\*.*$/, "")))) return `in ${v}`;
    const owner = [...ctx.goOwners].find((o) => p.name.startsWith(o));
    if (owner && !ctx.publicHost.includes(owner.slice(0, -1))) return `same owner as a module of the checkout (${owner}); name it with --public-host ${owner.slice(0, -1)} if it is public`;
    const host = p.name.split("/")[0];
    return [...PUBLIC_GO_HOSTS, ...ctx.publicHost].includes(host) ? null : `module host ${host} is not known to be public (--public-host)`;
  }
  if (p.ecosystem === "cargo") return !p.source || /crates\.io-index|index\.crates\.io/.test(p.source) ? (p.source ? null : "a path or workspace crate") : "not from crates.io";
  if (p.ecosystem === "pypi") {
    if (ctx.pypiIndex) return ctx.pypiIndex;
    if (p.source && /git|path|directory|file|editable|virtual|url\s*=/.test(p.source)) return "not from PyPI";
    const reg = /registry\s*=\s*"([^"]+)"/.exec(p.source || "");
    if (reg && !/^https:\/\/(pypi\.org|files\.pythonhosted\.org)\//.test(reg[1])) return "from another index";
    return null;
  }
  if (p.ecosystem === "maven") return p.source === "system" ? "a system-scope file" : ctx.maven || null;
  if (p.ecosystem === "rubygems") return /^gem( https?:\/\/rubygems\.org\/?)+$/.test(p.source) ? null : "not from rubygems.org";
  if (p.ecosystem === "packagist") return p.source !== "packagist" ? "not from Packagist" : (/^dev-|-dev$/.test(p.version) ? "a branch, not a release" : null);
  if (p.ecosystem === "nuget") return ctx.nuget || null;
  if (p.ecosystem === "pub") return /^hosted https:\/\/pub\.(dev|dartlang\.org)\/?$/.test(p.source) ? null : (/^sdk\b/.test(p.source) ? "an SDK package" : "not from pub.dev");
  if (p.ecosystem === "swift") {
    if (!/^remoteSourceControl /.test(p.source)) return "not a remote git source";
    if (p.unreleased) return "pinned to a revision, not a release";
    const host = p.name.split("/")[0];
    return [...PUBLIC_GIT_HOSTS, ...ctx.publicHost].includes(host) ? null : `host ${host} is not known to be public (--public-host)`;
  }
  if (p.ecosystem === "hex") return p.source === "hex hexpm" ? null : (/^hex /.test(p.source) ? "from a private Hex repository" : "not from Hex");
  return "unknown ecosystem";
}

function collect(opts) {
  const files = trackedFiles(opts.repo);
  const { direct, dev } = directNames(opts.repo, files);
  const ctx = { userPrivate: opts.private, publicHost: opts.publicHost, npm: npmPrivate(opts.repo, files), maven: mavenPrivate(opts.repo, files), nuget: nugetPrivate(opts.repo, files),
    pypiIndex: pypiPrivate(opts.repo, files), goOwners: goOwners(opts.repo, files) };
  const own = ownNames(opts.repo, files);
  const ownFound = new Set();
  const seen = new Map();
  const lockfiles = [];
  for (const file of files) {
    const parser = LOCKFILES.find(([re]) => re.test(file));
    if (!parser) continue;
    let list;
    try { list = parser[1](readStrict(opts.repo, file)); } catch (error) { lockfiles.push({ file, error: error.message.slice(0, 200) }); continue; }
    lockfiles.push({ file, packages: list.length });
    list = list.filter((p) => {
      if (!own.has(ownKey(p.ecosystem, p.name))) return true;
      ownFound.add(`${p.ecosystem} ${p.name}`);
      return false;
    });
    for (const p of list) {
      const key = `${p.ecosystem} ${p.name} ${p.version}`;
      const first = !seen.has(key);
      const entry = seen.get(key) || { ...p, lockfiles: [], direct: false, dev: true };
      entry.lockfiles.push(file);
      entry.direct = entry.direct || p.direct === true || direct.has(`${p.ecosystem} ${p.name}`);
      // A dev package in every lockfile that holds it; one production use makes it production.
      const isDev = p.dev === true || dev.has(`${p.ecosystem} ${p.name}`);
      entry.dev = first ? isDev : entry.dev && isDev;
      seen.set(key, entry);
    }
  }
  // The Go of the build is the image of the Dockerfile when one names it: go.mod names only the lowest version.
  const images = files.filter((f) => /(^|\/)Dockerfile[^/]*$/.test(f)).flatMap((f) => [...read(opts.repo, f).matchAll(/^\s*FROM\s+\S*golang:(\d+\.\d+(?:\.\d+)?)/gim)].map((m) => m[1]));
  if (images.length) {
    const newest = images.sort((x, y) => y.localeCompare(x, undefined, { numeric: true }))[0];
    for (const p of seen.values()) if (p.ecosystem === "go" && p.name === "stdlib") { p.go_mod = p.version; p.version = newest; p.from = "Dockerfile"; delete p.minimum; }
  }
  const packages = [...seen.values()].map((p) => ({ ...p, private: isPrivate(p, ctx) }));
  return { lockfiles, packages, own: [...ownFound].sort() };
}

// --- network ---

async function postJson(fetch, url, body) {
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return res.json();
}

async function getJson(fetch, url, headers = {}) {
  const res = await fetch(url, { headers: { "user-agent": "security-audit-skill scan-deps", ...headers } });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return res.json();
}

async function getText(fetch, url) {
  const res = await fetch(url, { headers: { "user-agent": "security-audit-skill scan-deps" } });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return res.text();
}

function fixedVersions(vuln, p) {
  const fixed = new Set();
  for (const a of vuln.affected || []) {
    if (!a.package || a.package.name !== p.name) continue;
    for (const r of a.ranges || []) for (const e of r.events || []) if (e.fixed) fixed.add(e.fixed);
  }
  return [...fixed];
}

function symbols(vuln, p) {
  const out = [];
  for (const a of vuln.affected || []) {
    if (!a.package || a.package.name !== p.name) continue;
    const es = a.ecosystem_specific || {};
    for (const imp of es.imports || []) out.push(`${imp.path}: ${(imp.symbols || []).join(", ")}`);
    if (Array.isArray(es.affected_functions)) out.push(...es.affected_functions);
  }
  return out.slice(0, 20);
}

async function advisories(fetch, packages) {
  const queries = packages.map((p) => ({ package: { name: p.name, ecosystem: ECOSYSTEM[p.ecosystem] }, version: p.version }));
  const ids = new Map();
  for (let i = 0; i < queries.length; i += 500) {
    const batch = await postJson(fetch, `${OSV}/querybatch`, { queries: queries.slice(i, i + 500) });
    (batch.results || []).forEach((r, j) => { for (const v of r.vulns || []) (ids.get(v.id) || ids.set(v.id, []).get(v.id)).push(packages[i + j]); });
  }
  const out = [];
  for (const [id, affected] of ids) {
    const vuln = await getJson(fetch, `${OSV}/vulns/${encodeURIComponent(id)}`) || { id };
    for (const p of affected) {
      out.push({
        id, aliases: vuln.aliases || [], ecosystem: p.ecosystem, package: p.name, version: p.version, direct: p.direct, dev: p.dev, lockfiles: p.lockfiles,
        summary: (vuln.summary || "").slice(0, 300), details: (vuln.details || "").slice(0, 3000), fixed: fixedVersions(vuln, p), symbols: symbols(vuln, p),
        severity: (vuln.database_specific && vuln.database_specific.severity) || ((vuln.severity || [])[0] || {}).score || null,
        url: `https://osv.dev/vulnerability/${id}`,
      });
    }
  }
  return out;
}

/**
 * A package name and version from a lockfile of the checkout are untrusted: they become part of a registry URL and of
 * a directory name. Throws unless both are plain coordinates: no `..` segment, no leading `/`, no `\\`, `?`, `#`, `%`,
 * whitespace or control character. A name may hold `/` (npm scope, Go module path) and `:` (Maven group:artifact).
 */
function assertSafeCoordinates(p) {
  const name = String(p.name || "");
  const version = String(p.version || "");
  if (!name || name.length > 214 || !/^[A-Za-z0-9@][A-Za-z0-9@._~:/+!-]*$/.test(name) || name.split(/[/:]/).some((s) => s === "" || s === "." || s === "..")) {
    throw new Error(`refused: unsafe package name ${JSON.stringify(name.slice(0, 80))}`);
  }
  if (!version || version.length > 128 || !/^[A-Za-z0-9][A-Za-z0-9._+~!-]*$/.test(version) || version.includes("..")) {
    throw new Error(`refused: unsafe version ${JSON.stringify(version.slice(0, 80))} of ${name}`);
  }
}

/** Throws unless `target` is a direct child of `dir`. */
function assertInside(dir, target) {
  const root = path.resolve(dir);
  const full = path.resolve(target);
  if (path.dirname(full) !== root) throw new Error(`refused: ${full} is outside ${root}`);
}

const goEscape = (m) => m.replace(/[A-Z]/g, (c) => `!${c.toLowerCase()}`);

async function latest(fetch, p) {
  if (!(p.ecosystem === "go" && p.name === "stdlib")) assertSafeCoordinates({ name: p.name, version: p.version || "0" });
  if (p.ecosystem === "npm") { const d = await getJson(fetch, `https://registry.npmjs.org/-/package/${p.name.replace("/", "%2f")}/dist-tags`); return d && d.latest; }
  if (p.ecosystem === "go") {
    if (p.name === "stdlib") { const d = await getJson(fetch, "https://go.dev/dl/?mode=json"); return d && d[0] && d[0].version.replace(/^go/, ""); }
    const d = await getJson(fetch, `https://proxy.golang.org/${goEscape(p.name)}/@latest`); return d && d.Version;
  }
  if (p.ecosystem === "cargo") { const d = await getJson(fetch, `https://crates.io/api/v1/crates/${p.name}`); return d && d.crate && (d.crate.max_stable_version || d.crate.max_version); }
  if (p.ecosystem === "pypi") { const d = await getJson(fetch, `https://pypi.org/pypi/${p.name}/json`); return d && d.info && d.info.version; }
  if (p.ecosystem === "maven") { const x = await getText(fetch, `${mavenPath(p.name)}/maven-metadata.xml`); const m = x && /<release>([^<]+)<\/release>/.exec(x); return m && m[1]; }
  if (p.ecosystem === "rubygems") { const d = await getJson(fetch, `https://rubygems.org/api/v1/versions/${p.name}/latest.json`); return d && d.version !== "unknown" ? d.version : null; }
  if (p.ecosystem === "packagist") { const v = (await packagistVersions(fetch, p.name)).find((x) => !/-|^dev/i.test(x.version)); return v && v.version; }
  if (p.ecosystem === "nuget") { const d = await getJson(fetch, `https://api.nuget.org/v3-flatcontainer/${p.name.toLowerCase()}/index.json`); return d && (d.versions || []).filter((v) => !v.includes("-")).pop(); }
  if (p.ecosystem === "pub") { const d = await getJson(fetch, `https://pub.dev/api/packages/${p.name}`); return d && d.latest && d.latest.version; }
  if (p.ecosystem === "hex") { const d = await getJson(fetch, `https://hex.pm/api/packages/${p.name}`); return d && (d.latest_stable_version || d.latest_version); }
  return null; // swift: no public registry
}

const mavenPath = (name) => { const [group, artifact] = name.split(":"); return `https://repo1.maven.org/maven2/${group.replace(/\./g, "/")}/${artifact}`; };

/** The versions of a Packagist package, newest first, with the leading `v` removed as in the lockfile parser. */
async function packagistVersions(fetch, name) {
  const d = await getJson(fetch, `https://repo.packagist.org/p2/${name}.json`);
  // The p2 metadata is minified: a version lists only the fields that differ from the version before it.
  let prev = {};
  return ((d && d.packages && d.packages[name]) || []).map((x) => {
    prev = Object.fromEntries(Object.entries({ ...prev, ...x }).filter(([, v]) => v !== "__unset"));
    return { ...prev, version: String(prev.version).replace(/^v(?=\d)/, "") };
  });
}

function majorOf(v) { const m = /^v?(\d+)(?:\.(\d+))?/.exec(String(v)); return m ? [Number(m[1]), Number(m[2] || 0)] : null; }

async function outdated(fetch, packages) {
  const out = [];
  const queue = packages.filter((p) => p.direct);
  const failed = [];
  await Promise.all(Array.from({ length: 6 }, async () => {
    for (let p = queue.shift(); p; p = queue.shift()) {
      let v;
      try { v = await latest(fetch, p); } catch (error) { failed.push(`${p.name}: ${error.message.slice(0, 100)}`); continue; }
      if (!v || v === p.version || `v${v}` === p.version) continue;
      const [a, b] = [majorOf(p.version), majorOf(v)];
      out.push({ ecosystem: p.ecosystem, package: p.name, version: p.version, latest: v, behind: a && b ? (b[0] > a[0] ? "major" : b[1] > a[1] ? "minor" : "patch") : "unknown", dev: p.dev });
    }
  }));
  out.sort((x, y) => ["major", "minor", "patch", "unknown"].indexOf(x.behind) - ["major", "minor", "patch", "unknown"].indexOf(y.behind) || (x.package < y.package ? -1 : 1));
  return { list: out, failed };
}

/** The registry archive of one package version, or null for an ecosystem that has none here. */
async function archiveUrl(fetch, p) {
  assertSafeCoordinates(p);
  if (p.ecosystem === "npm") return { url: `https://registry.npmjs.org/${p.name}/-/${p.name.split("/").pop()}-${p.version}.tgz`, kind: "tgz" };
  if (p.ecosystem === "go" && p.name !== "stdlib") return { url: `https://proxy.golang.org/${goEscape(p.name)}/@v/${p.version}.zip`, kind: "zip" };
  if (p.ecosystem === "cargo") return { url: `https://static.crates.io/crates/${p.name}/${p.name}-${p.version}.crate`, kind: "tgz" };
  if (p.ecosystem === "pypi") {
    const d = await getJson(fetch, `https://pypi.org/pypi/${p.name}/${p.version}/json`);
    const sdist = d && (d.urls || []).find((u) => u.packagetype === "sdist");
    return sdist ? { url: sdist.url, kind: /\.zip$/.test(sdist.url) ? "zip" : "tgz" } : null;
  }
  if (p.ecosystem === "maven") { const artifact = p.name.split(":")[1]; return { url: `${mavenPath(p.name)}/${p.version}/${artifact}-${p.version}-sources.jar`, kind: "zip" }; }
  if (p.ecosystem === "rubygems") return { url: `https://rubygems.org/downloads/${p.name}-${p.version}.gem`, kind: "tar", inner: "data.tar.gz" };
  if (p.ecosystem === "hex") return { url: `https://repo.hex.pm/tarballs/${p.name}-${p.version}.tar`, kind: "tar", inner: "contents.tar.gz" };
  if (p.ecosystem === "nuget") { const [id, v] = [p.name.toLowerCase(), p.version.toLowerCase()]; return { url: `https://api.nuget.org/v3-flatcontainer/${id}/${v}/${id}.${v}.nupkg`, kind: "zip" }; }
  if (p.ecosystem === "pub") {
    const d = await getJson(fetch, `https://pub.dev/api/packages/${p.name}/versions/${p.version}`);
    return d && d.archive_url ? { url: d.archive_url, kind: "tgz" } : null;
  }
  if (p.ecosystem === "packagist") {
    const v = (await packagistVersions(fetch, p.name)).find((x) => x.version === p.version);
    return v && v.dist && v.dist.url ? { url: v.dist.url, kind: "zip" } : null;
  }
  return null; // swift: no registry archive
}

// The hosts that may serve the archive of each ecosystem, also after a redirect: a registry can name a dist or
// archive URL that its maintainer chose (Packagist, PyPI, pub), and the auditor's machine fetches nothing else.
const ARCHIVE_HOSTS = Object.freeze({
  npm: ["registry.npmjs.org"],
  go: ["proxy.golang.org", "storage.googleapis.com"],
  cargo: ["static.crates.io"],
  pypi: ["files.pythonhosted.org"],
  maven: ["repo1.maven.org", "repo.maven.apache.org"],
  rubygems: ["rubygems.org", "index.rubygems.org", "rubygems.global.ssl.fastly.net"],
  hex: ["repo.hex.pm"],
  nuget: ["api.nuget.org"],
  pub: ["pub.dev", "pub.dartlang.org", "storage.googleapis.com", "pub-packages.storage.googleapis.com"],
  packagist: ["api.github.com", "codeload.github.com", "gitlab.com", "bitbucket.org"],
});
const ARCHIVE_LIMITS = Object.freeze({ downloadBytes: 200 * 1024 * 1024, unpackedBytes: 1024 * 1024 * 1024, entries: 50000, redirects: 5 });

function assertArchiveHost(ecosystem, url) {
  let u;
  try { u = new URL(url); } catch { throw new Error("the archive URL does not parse"); }
  if (u.protocol !== "https:") throw new Error(`the archive URL is not https (${u.protocol})`);
  if (u.username || u.password || u.port) throw new Error("the archive URL has a user, a password or a port");
  if (!(ARCHIVE_HOSTS[ecosystem] || []).includes(u.hostname.toLowerCase())) throw new Error(`the archive host ${u.hostname} is not an archive host of ${ecosystem}`);
  return u.href;
}

/** Downloads one archive: https on the hosts of the ecosystem at each redirect, at most `limit` bytes. */
async function downloadArchive(fetch, ecosystem, url, limit = ARCHIVE_LIMITS.downloadBytes) {
  let at = assertArchiveHost(ecosystem, url);
  for (let hop = 0; ; hop += 1) {
    const res = await fetch(at, { redirect: "manual", headers: { "user-agent": "security-audit-skill scan-deps" } });
    const location = res.headers && typeof res.headers.get === "function" ? res.headers.get("location") : null;
    if (res.status >= 300 && res.status < 400 && location) {
      if (hop >= ARCHIVE_LIMITS.redirects) throw new Error("too many redirects");
      at = assertArchiveHost(ecosystem, new URL(location, at).href);
      continue;
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const length = res.headers && typeof res.headers.get === "function" ? Number(res.headers.get("content-length")) : NaN;
    if (Number.isFinite(length) && length > limit) throw new Error(`the archive is larger than ${limit} bytes`);
    if (res.body && typeof res.body[Symbol.asyncIterator] === "function") {
      const parts = [];
      let n = 0;
      for await (const chunk of res.body) {
        n += chunk.length;
        if (n > limit) throw new Error(`the archive is larger than ${limit} bytes`);
        parts.push(Buffer.from(chunk));
      }
      return Buffer.concat(parts, n);
    }
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > limit) throw new Error(`the archive is larger than ${limit} bytes`);
    return buf;
  }
}

/** Checks the listing of an archive before it is unpacked: the number of entries and their total size. */
function assertArchiveListing(kind, file, limits = ARCHIVE_LIMITS) {
  const run = (cmd, args) => childProcess.execFileSync(cmd, args, { encoding: "utf8", maxBuffer: 256 * 1024 * 1024 });
  let entries = 0;
  let bytes = 0;
  if (kind === "zip") {
    const lines = run("unzip", ["-Z", "-l", file]).split("\n");
    for (const line of lines) {
      // -rw-r--r--  3.0 unx     1234 tx     567 defN 24-Jan-01 12:00 path
      const m = /^[-dlrwxsStT?]{10}\s+\S+\s+\S+\s+(\d+)\s/.exec(line);
      if (m) { entries += 1; bytes += Number(m[1]); }
    }
  } else {
    const args = kind === "tgz" ? ["-tvzf", file] : ["-tvf", file];
    for (const line of run("tar", args).split("\n")) {
      if (!line.trim()) continue;
      entries += 1;
      const m = /^\S+\s+\S+\s+(\d+)\s/.exec(line);
      if (m) bytes += Number(m[1]);
    }
  }
  if (entries > limits.entries) throw new Error(`the archive has more than ${limits.entries} entries`);
  if (bytes > limits.unpackedBytes) throw new Error(`the archive unpacks to more than ${limits.unpackedBytes} bytes`);
}

/**
 * Removes every entry of an unpacked tree that is not a directory or a regular file (symbolic links, FIFOs, devices):
 * a link in a package could point the agents that read the tree at a file outside it. Returns the removed paths.
 */
function removeLinks(root) {
  const removed = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      const stat = fs.lstatSync(full);
      if (stat.isDirectory()) walk(full);
      else if (!stat.isFile()) { fs.rmSync(full, { force: true }); removed.push(path.relative(root, full)); }
    }
  };
  walk(root);
  return removed;
}

async function fetchSources(fetch, list, dir) {
  fs.mkdirSync(dir, { recursive: true });
  const done = [];
  const failed = [];
  const notes = [];
  const unique = [...new Map(list.map((a) => [`${a.ecosystem} ${a.package} ${a.version}`, a])).values()];
  for (const a of unique) {
    const name = `${a.ecosystem}-${a.package.replace(/[^A-Za-z0-9._-]+/g, "_")}-${String(a.version).replace(/[^A-Za-z0-9._+~!-]+/g, "_")}`;
    const target = path.join(dir, name);
    try {
      assertSafeCoordinates({ name: a.package, version: a.version });
      assertInside(dir, target);
      if (fs.existsSync(target)) { done.push(name); continue; }
      const where = await archiveUrl(fetch, { ecosystem: a.ecosystem, name: a.package, version: a.version });
      if (!where) { failed.push(`${name}: no archive for this ecosystem`); continue; }
      const file = `${target}.${where.kind}`;
      fs.writeFileSync(file, await downloadArchive(fetch, a.ecosystem, where.url));
      try {
        assertArchiveListing(where.kind, file);
        fs.mkdirSync(target);
        // Unpack only: no install script, no build. tar and unzip refuse absolute paths and `..` by default.
        if (where.kind === "zip") childProcess.execFileSync("unzip", ["-q", file, "-d", target]);
        else if (where.kind === "tar") {
          // A .gem or a Hex tarball is a plain tar that holds the source as one inner .tar.gz.
          childProcess.execFileSync("tar", ["-xf", file, "-C", target, "--no-same-owner", "--no-same-permissions", where.inner]);
          const inner = path.join(target, where.inner);
          const stat = fs.lstatSync(inner);
          if (!stat.isFile()) throw new Error(`${where.inner} is not a regular file`);
          if (stat.size > ARCHIVE_LIMITS.downloadBytes) throw new Error(`${where.inner} is larger than ${ARCHIVE_LIMITS.downloadBytes} bytes`);
          assertArchiveListing("tgz", inner);
          childProcess.execFileSync("tar", ["-xzf", inner, "-C", target, "--no-same-owner", "--no-same-permissions"]);
          fs.rmSync(inner);
        } else childProcess.execFileSync("tar", ["-xzf", file, "-C", target, "--no-same-owner", "--no-same-permissions"]);
        const links = removeLinks(target);
        if (links.length) notes.push(`${name}: ${links.length} symbolic link(s) or special file(s) removed after unpacking`);
      } catch (error) {
        fs.rmSync(target, { recursive: true, force: true });
        throw error;
      } finally {
        fs.rmSync(file, { force: true });
      }
      done.push(name);
    } catch (error) { failed.push(`${name}: ${error.message.slice(0, 120)}`); }
  }
  return { dir: path.resolve(dir), done, failed, notes };
}

/**
 * The size of each package version, or null when the registry gives none. npm: `dist.unpackedSize` of the version
 * metadata (the npm registry sends no Content-Length for a HEAD request of a tarball). Else, and when npm gives no
 * unpacked size: the Content-Length of a HEAD request of the registry archive.
 */
async function archiveSizes(fetch, list) {
  const out = {};
  for (const p of list) {
    const key = `${p.ecosystem} ${p.name} ${p.version}`;
    out[key] = null;
    try {
      if (p.ecosystem === "npm") {
        let meta = null;
        try { meta = await getJson(fetch, `https://registry.npmjs.org/${p.name}/${encodeURIComponent(p.version)}`); } catch { /* the archive length below */ }
        const n = meta && meta.dist && Number(meta.dist.unpackedSize);
        if (Number.isFinite(n) && n > 0) { out[key] = n; continue; }
      }
      const where = await archiveUrl(fetch, p);
      if (!where) continue;
      const res = await fetch(assertArchiveHost(p.ecosystem, where.url), { method: "HEAD", redirect: "manual", headers: { "user-agent": "security-audit-skill scan-deps" } });
      const n = res.ok && res.headers ? Number(res.headers.get("content-length")) : NaN;
      if (Number.isFinite(n) && n > 0) out[key] = n;
    } catch { /* size unknown */ }
  }
  return out;
}

const sizeText = (n) => (typeof n !== "number" ? "size unknown" : n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);

// --- report ---

function render(result) {
  const lines = ["# Dependency check", ""];
  const pub = result.packages.filter((p) => !p.private);
  lines.push(`- Lockfiles: ${result.lockfiles.map((l) => `\`${l.file}\`${l.error ? ` (not read: ${l.error})` : l.packages === 0 ? " (no package read)" : ""}`).join(", ") || "none"}.`);
  lines.push(`- Packages: ${result.packages.length} (${result.packages.filter((p) => p.direct).length} direct). Public: ${pub.length}. Not sent: ${result.packages.length - pub.length} (the reasons are in deps.json, field \`private\`).`);
  if ((result.own || []).length) lines.push(`- Packages of this repository, not dependencies (never sent): ${result.own.join(", ")}.`);
  if (result.advisories) lines.push(`- Advisories: ${result.advisories.length} for ${new Set(result.advisories.map((a) => `${a.package}@${a.version}`)).size} package versions.`);
  else lines.push("- Advisories: not checked (give --advisories and --yes).");
  if (result.outdated) lines.push(`- Direct dependencies with a newer release: ${result.outdated.length}.`);
  if (result.errors.length) lines.push(`- Not complete: ${result.errors.join("; ")}.`);
  lines.push("", "An advisory is not a finding. A finding needs a path from input that a less-trusted party controls to the affected code, under the affected configuration: the reachability check of the cross-unit pass decides it (UNIT-REVIEW.md, `Dependency check`).", "");
  if (result.advisories && result.advisories.length) {
    lines.push("## Advisories", "", "| Advisory | Package | Version | Fixed in | Direct | Summary |", "|---|---|---|---|---|---|");
    for (const a of result.advisories) lines.push(`| [${a.id}](${a.url}) | ${a.ecosystem} ${a.package} | ${a.version} | ${a.fixed.join(", ") || "-"} | ${a.direct ? (a.dev ? "dev" : "yes") : "no"} | ${a.summary.replace(/\|/g, "/")} |`);
    lines.push("");
  }
  if (result.outdated && result.outdated.length) {
    lines.push("## Direct dependencies behind the latest release", "", "Not a security finding on its own. A major version behind can mean that security fixes are no longer released for the locked line.", "", "| Package | Locked | Latest | Behind |", "|---|---|---|---|");
    for (const o of result.outdated.slice(0, 200)) lines.push(`| ${o.ecosystem} ${o.package}${o.dev ? " (dev)" : ""} | ${o.version} | ${o.latest} | ${o.behind} |`);
    lines.push("");
  }
  if (result.sizes) {
    lines.push("## Archive sizes", "", "Downloaded: none. Fetch a package only when the user approves.", "");
    for (const [key, n] of Object.entries(result.sizes)) lines.push(`- ${key}: ${sizeText(n)}`);
    lines.push("");
  }
  if (result.sources) lines.push("## Sources for the reachability check", "", `Unpacked in \`${result.sources.dir}\`: ${result.sources.done.length}. Failed: ${result.sources.failed.join("; ") || "none"}.${(result.sources.notes || []).length ? ` Removed: ${result.sources.notes.join("; ")}.` : ""}`, "");
  return `${lines.join("\n")}\n`;
}

// The error codes of a request that did not reach the host: DNS, connect, or a sandbox that denies the socket.
const BLOCKED = /^(ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ECONNRESET|ENETUNREACH|EHOSTUNREACH|ETIMEDOUT|EPERM|EACCES|UND_ERR_CONNECT_TIMEOUT|UND_ERR_SOCKET)$/;

async function run(opts, baseFetch = globalThis.fetch) {
  // A request that does not reach its host is named once as a blocked network, not counted as "no data".
  let blocked = null;
  const fetch = baseFetch && (async (...args) => {
    try { return await baseFetch(...args); } catch (error) {
      const code = (error && error.cause && error.cause.code) || (error && error.code) || null;
      if (!blocked && typeof code === "string" && BLOCKED.test(code)) blocked = { code, host: (() => { try { return new URL(String(args[0])).host; } catch { return "?"; } })() };
      throw error;
    }
  });
  const { lockfiles, packages, own } = collect(opts);
  const pub = packages.filter((p) => !p.private);
  const wants = opts.advisories || opts.outdated || opts.fetchSources || opts.sizes;
  const result = { version: 1, repo: opts.repo, lockfiles, packages, own, advisories: null, outdated: null, sizes: null, sources: null, errors: [] };
  if (wants && !opts.yes) {
    const hosts = [opts.advisories && "api.osv.dev", opts.outdated && "the public registry of each ecosystem", (opts.fetchSources || opts.sizes) && "the archive hosts of the affected packages"].filter(Boolean);
    process.stdout.write(`scan-deps would send ${pub.length} public package names and versions (of ${packages.length}; ${packages.length - pub.length} private are never sent) to ${hosts.join(", ")}.\n`
      + "Ask the user to approve this. Then run the same command with --yes.\n");
    return EXIT.notApproved;
  }
  if (!fetch && wants) throw new Error("this Node has no fetch: use Node 18 or later");
  if (opts.advisories) { try { result.advisories = await advisories(fetch, pub); } catch (error) { result.errors.push(`advisories: ${error.message}`); } }
  if (opts.outdated) { const o = await outdated(fetch, pub); result.outdated = o.list; if (o.failed.length) result.errors.push(`outdated: ${o.failed.length} lookups failed`); }
  const missing = opts.fetchPackage.filter((n) => !pub.some((p) => p.name === n));
  if (missing.length) result.errors.push(`fetch: not a public locked package: ${missing.join(", ")}`);
  if (opts.sizes) {
    result.sizes = await archiveSizes(fetch, pub.filter((p) => opts.fetchPackage.includes(p.name)));
    for (const [key, n] of Object.entries(result.sizes)) process.stderr.write(`scan-deps: ${key}: ${sizeText(n)}\n`);
  } else if (opts.fetchSources) {
    const named = pub.filter((p) => opts.fetchPackage.includes(p.name)).map((p) => ({ ecosystem: p.ecosystem, package: p.name, version: p.version }));
    result.sources = await fetchSources(fetch, [...(result.advisories || []), ...named], opts.fetchSources);
  }
  if (blocked) {
    result.errors.unshift(`network blocked or not reachable (${blocked.code} for ${blocked.host})`);
    process.stderr.write(`scan-deps: WARNING: the network is blocked or not reachable (${blocked.code} for ${blocked.host}): the harness sandbox can block it. The results that need the network are missing: run with network access, or report the dependency steps as blocked.\n`);
  }
  fs.mkdirSync(opts.out, { recursive: true });
  fs.writeFileSync(path.join(opts.out, "deps.json"), `${JSON.stringify(result, null, 2)}\n`);
  fs.writeFileSync(path.join(opts.out, "deps.md"), render(result));
  const adv = result.advisories;
  process.stderr.write(`scan-deps: ${packages.length} packages (${pub.length} public) in ${lockfiles.length} lockfiles${adv ? `, ${adv.length} advisories` : ""}${result.outdated ? `, ${result.outdated.length} direct dependencies behind` : ""}${result.errors.length ? `, NOT complete: ${result.errors.join("; ")}` : ""}\n`);
  if (adv && adv.length) process.stderr.write(`scan-deps: next: the reachability check of the ${adv.length} advisories (cross-unit.cjs --advisories ${path.join(opts.out, "deps.json")}${result.sources ? ` --context ${result.sources.dir}` : ""}).\n`);
  return result.errors.length ? EXIT.unavailable : 0;
}

async function main(argv) {
  let opts;
  try { opts = parseArgs(argv); } catch (error) { process.stderr.write(`scan-deps: ${error.message}\n`); return 2; }
  if (opts.help) { process.stdout.write(fs.readFileSync(__filename, "utf8").split("*/")[0].replace(/^[\s\S]*?\/\*\*/, "").replace(/^ \* ?/gm, "")); return 0; }
  try { return await run(opts); } catch (error) { process.stderr.write(`scan-deps: ${error.message}\n`); return 2; }
}

if (require.main === module) main(process.argv.slice(2)).then((code) => { process.exitCode = code; });

module.exports = { ARCHIVE_HOSTS, EXIT, archiveSizes, archiveUrl, assertArchiveHost, assertArchiveListing, downloadArchive, fetchSources, removeLinks, bunLock, collect, composerLock, gemfileLock, goMod, gradleLock, isPrivate, jsonc, latest, mixLock, npmLock, nugetLock, packageResolved, parseArgs,
  pnpmLock, pomXml, pubspecLock, render, requirements, run, sizeText, tomlPackages, yarnLock };
