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
 *                         Swift has no public registry: Swift packages are not checked. "major" is a breaking update:
 *                         for Cargo, npm, and Composer also a change of the left-most non-zero part (0.12 -> 0.18,
 *                         0.0.3 -> 0.0.4); for Dart pub a 0.x minor change.
 *   --fetch-sources <dir> download and unpack the source of each package that has an advisory (registry archives;
 *                         no install script runs), for the agents of the reachability check. Maven: the -sources.jar
 *                         of Maven Central (some artifacts have none). PHP: the dist archive that Packagist names
 *                         (often a GitHub zipball). Swift has no registry archive: Swift packages are not fetched.
 *                         A name or version of an unknown shape is not fetched (`failed`: unsafe name or version), each
 *                         URL part is encoded, each archive and directory must be a direct child of <dir>, and after
 *                         unpacking each symbolic link, FIFO, socket, and device is removed (`links_removed`).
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
 *   --accept-symlinks     follow the symbolic links of the checkout, also links that leave it. Only when the user
 *                         agreed: without it, the script lists the tracked links and stops (exit 11)
 *   --skip-symlinks       the other answer: continue and read no link (a skipped registry configuration makes its
 *                         ecosystem private)
 *   --help                print this text
 *
 * Only public packages are sent: npm packages outside a scope or a registry that an .npmrc, .yarnrc, or .yarnrc.yml
 * maps elsewhere, Go modules on a public host and not in GOPRIVATE, crates from crates.io, Python packages from PyPI when
 * no other index is configured, Maven and Gradle packages when each repository and mirror that the checkout names is
 * Maven Central (google(), gradlePluginPortal(), mavenLocal() are not; a Gradle lockfile needs a visible repositories block), gems
 * of a GEM section whose only remote is rubygems.org, Composer packages that Packagist served (notification-url;
 * a path, VCS, or private repository package is not), NuGet packages when no NuGet.config names another package
 * source, Dart packages hosted on pub.dev, Swift packages at a release version on a public git host, and Hex packages
 * of the hexpm repository. Git and path sources are never sent. Every other package is listed under `not_checked`.
 * Only the configuration in the checkout is read: a user-level setting (~/.npmrc, ~/.m2/settings.xml, a user
 * NuGet.config) is not seen. Name such packages with --private.
 *
 * A package of the repository itself (the name of a package.json, the [package] of a Cargo.toml, the project of a
 * pyproject.toml, the module of a go.mod) is not a dependency: it is not in `packages`, deps.json names it in `own`,
 * and it is never sent.
 *
 * A registry configuration (.npmrc, pip.conf, pom.xml, NuGet.config, and the others) that cannot be read makes its
 * ecosystem private: nothing of it is sent.
 *
 * Exit status: 0 done. 4 not approved. 2 bad arguments or input. 3 a service did not answer: the report says which.
 * 11 the checkout has tracked symbolic links and the user has not chosen --accept-symlinks or --skip-symlinks: nothing
 * is read or sent.
 */

const childProcess = require("child_process");
const fs = require("fs");
const path = require("path");
const planner = require("../unit-review/plan-units.cjs");
const targetFiles = require("../target-files.cjs");
const { gitTarget, rethrowRefused } = require("../safe-git.cjs");

const OSV = "https://api.osv.dev/v1";
const PUBLIC_GO_HOSTS = ["github.com", "gitlab.com", "bitbucket.org", "golang.org", "google.golang.org", "gopkg.in", "go.uber.org", "go.opentelemetry.io",
  "k8s.io", "sigs.k8s.io", "cloud.google.com", "go.etcd.io", "honnef.co", "gotest.tools", "filippo.io", "go.mongodb.org", "go.yaml.in", "dario.cat", "mvdan.cc", "modernc.org", "lukechampine.com", "rsc.io"];
const PUBLIC_GIT_HOSTS = ["github.com", "gitlab.com", "bitbucket.org"];
const MAVEN_CENTRAL = /^https?:\/\/(repo1?\.maven\.org|repo\.maven\.apache\.org)\/maven2\/?$/;
const ECOSYSTEM = Object.freeze({ npm: "npm", go: "Go", cargo: "crates.io", pypi: "PyPI", maven: "Maven", rubygems: "RubyGems", packagist: "Packagist",
  nuget: "NuGet", pub: "Pub", swift: "SwiftURL", hex: "Hex" });
const EXIT = Object.freeze({ notApproved: 4, unavailable: 3 });

function parseArgs(argv) {
  const opts = { repo: null, out: null, advisories: false, outdated: false, sizes: false, fetchSources: null, fetchPackage: [], private: [], publicHost: [], yes: false, acceptSymlinks: false, skipSymlinks: false, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") return { ...opts, help: true };
    if (["--advisories", "--outdated", "--sizes", "--yes"].includes(arg)) { opts[arg.slice(2)] = true; continue; }
    if (arg === "--accept-symlinks") { opts.acceptSymlinks = true; continue; }
    if (arg === "--skip-symlinks") { opts.skipSymlinks = true; continue; }
    const key = { "--repo": "repo", "--out": "out", "--fetch-sources": "fetchSources", "--fetch-package": "fetchPackage", "--private": "private", "--public-host": "publicHost" }[arg];
    if (!key) throw new Error(`unknown argument ${arg}`);
    if (i + 1 >= argv.length) throw new Error(`${arg} needs a value`);
    if (Array.isArray(opts[key])) opts[key].push(argv[i + 1]); else opts[key] = argv[i + 1];
    i += 1;
  }
  if (!opts.repo || !opts.out) throw new Error("--repo and --out are required");
  if (opts.fetchPackage.length && !opts.fetchSources && !opts.sizes) throw new Error("--fetch-package needs --fetch-sources or --sizes");
  if (opts.sizes && !opts.fetchPackage.length) throw new Error("--sizes needs --fetch-package");
  targetFiles.checkLinkChoice(opts);
  opts.repo = path.resolve(opts.repo);
  return opts;
}

function trackedFiles(repo) {
  try {
    return gitTarget(repo, ["ls-files"], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).split("\n").filter(Boolean)
      .filter((f) => !/(^|\/)(node_modules|vendor|third_party)\//.test(f));
  } catch (error) {
    rethrowRefused(error);
    if (planner.gitStartWarning(error, "scan-deps")) throw new Error(`git could not start (${error.code}): the lockfiles of ${repo} are not read`);
    throw new Error(`${repo} is not a git checkout`);
  }
}

// The largest lockfile or manifest that is read.
const READ_BYTES = 64 * 1024 * 1024;

/**
 * The text of a file of the checkout (target-files.cjs readTarget). `src` is { repo, acceptLinks }. A link without
 * --accept-symlinks, a file that is not a regular file, or a file above READ_BYTES throws with the reason.
 */
function read(src, file) {
  const r = targetFiles.readTarget(src.repo, file, { maxBytes: READ_BYTES, acceptLinks: src.acceptLinks });
  if (r.text === undefined) throw new Error(`${file}: ${r.skip}`);
  return r.text;
}

// --- parsers: each returns [{ ecosystem, name, version, source? }] ---

function pnpmLock(text) {
  const out = [];
  let section = null;
  for (const line of text.split(/\r?\n/)) {
    if (/^\S/.test(line)) { section = line.replace(/:.*$/, ""); continue; }
    if (section !== "packages") continue;
    const m = /^ {2}'?\/?((?:@[^@/\s']+\/)?[^@\s'(]+)[@/]([0-9][^\s'(:]*)/.exec(line);
    if (m) out.push({ ecosystem: "npm", name: m[1], version: m[2] });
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
  for (const line of text.split(/\r?\n/)) {
    if (/^\S.*:$/.test(line) && !line.startsWith("#")) {
      names = line.slice(0, -1).split(",").map((s) => s.trim().replace(/^"|"$/g, "")).map((s) => s.replace(/@(npm:)?[^@]*$/, "")).filter(Boolean);
      continue;
    }
    const m = /^ {2}version:? "?([^"\s]+)"?/.exec(line);
    if (m && names) { for (const name of new Set(names)) out.push({ ecosystem: "npm", name, version: m[1] }); names = null; }
  }
  return out;
}

/** JSON with comments and trailing commas (the text lockfile of Bun) as JSON. Strings are kept as they are. */
function jsonc(text) {
  let noComments = "";
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      noComments += text.slice(i, j + 1);
      i = j;
    } else if (c === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i += 1;
      if (i < text.length) noComments += "\n";
    } else if (c === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      if (end < 0) throw new SyntaxError("unterminated block comment");
      noComments += " ";
      i = end + 1;
    } else noComments += c;
  }
  let out = "";
  for (let i = 0; i < noComments.length; i += 1) {
    const c = noComments[i];
    if (c === '"') {
      let j = i + 1;
      while (j < noComments.length && noComments[j] !== '"') j += noComments[j] === "\\" ? 2 : 1;
      out += noComments.slice(i, j + 1);
      i = j;
    } else if (c === ",") {
      let j = i + 1;
      while (/\s/.test(noComments[j] || "")) j += 1;
      if (noComments[j] !== "}" && noComments[j] !== "]") out += c;
    } else out += c;
  }
  return JSON.parse(out);
}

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
    // Cargo.lock: source = "<kind>+<url>". uv.lock: source = { registry = "<index>" }. poetry.lock: a [package.source] table.
    const table = /^\[package\.source\][ \t]*\r?\n((?:[ \t]*[^\s[].*\r?\n?)*)/m.exec(chunk);
    // pdm.lock: a git, path, url, or editable key of the package's own table.
    const pdm = /^(git|path|url|editable)\s*=.*$/m.exec(chunk.split(/^\[/m)[0]);
    const source = field("source") || (/^source\s*=\s*\{[^}]*\}/m.exec(chunk) || [""])[0] || (table ? `[package.source] ${table[1].trim().replace(/\s*\r?\n\s*/g, " ")}` : "")
      || (pdm ? `pdm ${pdm[0]}` : "");
    if (field("name") && field("version")) out.push({ ecosystem, name: field("name"), version: field("version"), source });
  }
  return out;
}

function requirements(text) {
  const out = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, "").trim();
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([0-9][^\s;]*)/.exec(line);
    if (m) out.push({ ecosystem: "pypi", name: m[1].toLowerCase(), version: m[3], direct: true });
  }
  return out;
}

function pipfileLock(text) {
  const data = JSON.parse(text);
  const out = [];
  // The index of a package is its `index` source, else the first source of _meta.sources. An unknown name has no url: private.
  const sources = Array.isArray(data._meta?.sources) ? data._meta.sources : [];
  const indexUrl = (name) => String((name === undefined ? sources[0] : sources.find((x) => x && x.name === name))?.url ?? "");
  for (const group of ["default", "develop"]) for (const [name, v] of Object.entries(data[group] || {})) {
    if (!v || typeof v.version !== "string") continue;
    const local = ["git", "path", "file", "editable"].find((k) => v[k] !== undefined && v[k] !== false); // not from an index
    const source = local ? `pipenv ${local}` : (sources.length || v.index !== undefined ? `{ registry = ${JSON.stringify(indexUrl(v.index))} }` : "");
    out.push({ ecosystem: "pypi", name: name.toLowerCase(), version: v.version.replace(/^==/, ""), dev: group === "develop", source });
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
  for (const line of text.split(/\r?\n/)) {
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
  for (const line of text.split(/\r?\n/)) {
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
function directNames(src, files) {
  const direct = new Set();
  const dev = new Set();
  const prod = new Set();
  for (const file of files.filter((f) => /(^|\/)package\.json$/.test(f))) {
    let pkg;
    try { pkg = JSON.parse(read(src, file)); } catch { continue; }
    for (const n of [...Object.keys(pkg.dependencies || {}), ...Object.keys(pkg.optionalDependencies || {})]) { direct.add(`npm ${n}`); prod.add(`npm ${n}`); }
    for (const n of Object.keys(pkg.devDependencies || {})) { direct.add(`npm ${n}`); dev.add(`npm ${n}`); }
  }
  for (const file of files.filter((f) => /(^|\/)Cargo\.toml$/.test(f))) {
    let section = "";
    for (const line of read(src, file).split("\n")) {
      const s = /^\[([^\]]+)\]/.exec(line);
      if (s) { section = s[1]; continue; }
      const m = /^([A-Za-z0-9_-]+)\s*=/.exec(line);
      if (m && /(^|\.)(dev-|build-)?dependencies$/.test(section)) { direct.add(`cargo ${m[1]}`); (/dev-/.test(section) ? dev : prod).add(`cargo ${m[1]}`); }
    }
  }
  for (const file of files.filter((f) => /(^|\/)pyproject\.toml$/.test(f))) {
    for (const m of read(src, file).matchAll(/^\s*"?([A-Za-z0-9][A-Za-z0-9._-]*)\s*[<>=~!^"]/gm)) direct.add(`pypi ${m[1].toLowerCase()}`);
  }
  for (const file of files.filter((f) => /(^|\/)composer\.json$/.test(f))) {
    let pkg;
    try { pkg = JSON.parse(read(src, file)); } catch { continue; }
    for (const n of Object.keys(pkg.require || {})) { direct.add(`packagist ${n}`); prod.add(`packagist ${n}`); }
    for (const n of Object.keys(pkg["require-dev"] || {})) { direct.add(`packagist ${n}`); dev.add(`packagist ${n}`); }
  }
  // A Gradle build names a dependency as "group:artifact:version" (or "group:artifact" in a version catalog).
  for (const file of files.filter((f) => /\.gradle(\.kts)?$|(^|\/)libs\.versions\.toml$/.test(f))) {
    for (const line of read(src, file).split("\n")) for (const m of line.matchAll(/["']([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+)(:[^"'\s]*)?["']/g)) {
      direct.add(`maven ${m[1]}:${m[2]}`); (/^\s*(test|androidTest)\w*\b/.test(line) ? dev : prod).add(`maven ${m[1]}:${m[2]}`);
    }
  }
  for (const file of files.filter((f) => /(^|\/)mix\.exs$/.test(f))) {
    for (const m of read(src, file).matchAll(/\{:(\w+),([^}]*)\}/g)) { direct.add(`hex ${m[1]}`); (/\bonly:/.test(m[2]) ? dev : prod).add(`hex ${m[1]}`); }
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
function ownNames(src, files) {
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
      if (/(^|\/)(package\.json|Cargo\.toml|pyproject\.toml|go\.mod)$/.test(file)) text = read(src, file); else continue;
    } catch { continue; }
    if (/package\.json$/.test(file)) { try { const name = JSON.parse(text).name; if (typeof name === "string" && name) own.add(ownKey("npm", name)); } catch { /* not JSON */ } }
    else if (/Cargo\.toml$/.test(file)) { const name = tomlName(text, ["package"]); if (name) own.add(ownKey("cargo", name)); }
    else if (/pyproject\.toml$/.test(file)) { const name = tomlName(text, ["project", "tool.poetry"]); if (name) own.add(ownKey("pypi", name)); }
    else { const m = /^\s*module\s+(\S+)/m.exec(text); if (m) own.add(ownKey("go", m[1].replace(/^"|"$/g, ""))); }
  }
  return own;
}

// The exact origins of the public registries. Any other origin, and a value that does not parse, is private.
const NPM_ORIGINS = ["https://registry.npmjs.org", "https://registry.yarnpkg.com"];
const PYPI_ORIGINS = ["https://pypi.org", "https://pypi.python.org", "https://files.pythonhosted.org"];
const CRATES_IO = { registry: "https://github.com/rust-lang/crates.io-index", sparse: "https://index.crates.io/" };

/** The parsed URL of a registry value (quotes removed) when its origin is one of `origins` and it has no credentials, else null. */
function publicRegistryUrl(raw, origins) {
  const unquoted = String(raw || "").trim().replace(/^(["'])(.*)\1$/, "$2").trim();
  let url;
  try { url = new URL(unquoted); } catch { return null; }
  return !url.username && !url.password && origins.includes(url.origin) ? url : null;
}

/** Is an npm or yarn registry value the root of a public registry, without credentials, query, or fragment? */
function isPublicNpmRegistry(raw) {
  const url = publicRegistryUrl(raw, NPM_ORIGINS);
  return Boolean(url) && (url.pathname === "/" || url.pathname === "") && !url.search && !url.hash;
}

/** Is a Cargo.lock source crates.io: `registry+https://github.com/rust-lang/crates.io-index` or `sparse+https://index.crates.io/`? */
function isCratesIo(source) {
  const m = /^(registry|sparse)\+(.*)$/.exec(source);
  const url = m && publicRegistryUrl(m[2], [new URL(CRATES_IO[m[1]]).origin]);
  return Boolean(url) && url.href.replace(/\/$/, "") === CRATES_IO[m[1]].replace(/\/$/, "");
}

/** Why a Python package is not public, from its lockfile source: uv.lock `source = { registry = "<index>" }`, poetry.lock `[package.source]`. */
function pypiSourcePrivate(source) {
  if (!source) return null; // no source in the lockfile: PyPI
  const value = (k) => { const m = new RegExp(`(?:^|[\\s{,])${k}\\s*=\\s*"([^"]*)"`).exec(source); return m ? m[1] : undefined; };
  // poetry.lock names an index source `type = "legacy"`; git, directory, file, and url are not an index.
  const index = value("registry") ?? (value("type") === "legacy" ? value("url") : undefined);
  if (index === undefined) return "not from PyPI";
  return publicRegistryUrl(index, PYPI_ORIGINS) ? null : "from a package index that is not PyPI";
}

/** The registry settings of a .yarnrc.yml (Yarn 2+): `npmRegistryServer`, and `npmScopes.<scope>.npmRegistryServer`. */
function yarnrcYml(text, out) {
  let inScopes = false;
  let scope = null;
  let scopeIndent = 0;
  for (const raw of text.split(/\r?\n/)) {
    if (/^\s*(#|$)/.test(raw)) continue;
    const m = /^(\s*)(["']?)([^"':\s]+)\2\s*:\s*(.*?)\s*(\s#.*)?$/.exec(raw);
    const [indent, key, value] = m ? [m[1].length, m[3], m[4]] : [-1, "", ""];
    let placed = false; // an npmRegistryServer of this line is read as the default or as one scope
    if (indent === 0) {
      inScopes = key === "npmScopes";
      scope = null;
      placed = key === "npmRegistryServer";
      if (placed && !isPublicNpmRegistry(value)) out.allPrivate = true;
      if (inScopes && value) out.allPrivate = true; // a flow mapping is not read
    } else if (indent > 0 && inScopes && (scope === null || indent <= scopeIndent)) {
      scope = `@${key.replace(/^@/, "")}`;
      scopeIndent = indent;
      if (value) out.scopes.add(scope); // a flow mapping is not read
    } else if (indent > 0 && scope && key === "npmRegistryServer") {
      placed = true;
      if (!isPublicNpmRegistry(value)) out.scopes.add(scope);
    }
    // Any other npmRegistryServer (JSON form, a flow mapping, an odd indent) has no known scope: a value that is not public makes all of npm private.
    if (!placed) for (const [, v] of raw.matchAll(/npmRegistryServer["']?\s*:\s*("[^"]*"|'[^']*'|[^\s,}#]*)/g)) if (!isPublicNpmRegistry(v)) out.allPrivate = true;
  }
}

/** npm scopes and registries that an .npmrc, .yarnrc, or .yarnrc.yml of the checkout maps away from the public registry. */
function npmPrivate(src, files) {
  const out = { scopes: new Set(), allPrivate: false };
  for (const file of files.filter((f) => /(^|\/)(\.npmrc|\.yarnrc|\.yarnrc\.yml)$/.test(f))) {
    let text;
    try { text = read(src, file).replace(/^\uFEFF/, ""); } catch { out.allPrivate = true; continue; } // not read: private, never public
    if (/\.yml$/.test(file)) { yarnrcYml(text, out); continue; }
    // .npmrc: `@scope:registry=<url>`, `registry=<url>`. .yarnrc (Yarn 1): `"@scope:registry" "<url>"`, `registry "<url>"`,
    // either with a colon, and the flag forms `--registry "<url>"`, `--install.registry "<url>"`.
    const sep = /\.yarnrc$/.test(file) ? "(?:\\s*:|\\s)" : "\\s*=";
    for (const line of text.split(/\r?\n/)) {
      const scope = new RegExp(`^\\s*(["']?)(@[^:\\s"']+):registry\\1${sep}\\s*(\\S+)`).exec(line);
      if (scope && !isPublicNpmRegistry(scope[3])) out.scopes.add(scope[2]);
      const reg = new RegExp(`^\\s*(["']?)(?:--(?:[\\w-]+\\.)?)?registry\\1${sep}\\s*(\\S+)`).exec(line);
      if (reg && !isPublicNpmRegistry(reg[2])) out.allPrivate = true;
    }
  }
  return out;
}

// The [[...]] tables that list Python package indexes, for each configuration file. A key of the same name holds an inline list.
const PY_INDEX_LISTS = { "pyproject.toml": /^tool\.(uv\.index|poetry\.source|pdm\.source)$/, "uv.toml": /^index$/, "pdm.toml": /^$/, Pipfile: /^source$/ };
// Where an index key (url, index-url, extra-index-url, find-links) is read, in any key form: dotted, or below a table.
const PY_INDEX_KEYS = { "pyproject.toml": /(^|\.)tool\.(uv|poetry|pdm)(\.|$)/, "uv.toml": /(?:)/, "pdm.toml": /(?:)/, Pipfile: /^source\./ };
// The index tables where `explicit = true` or `priority = "explicit"` limits an index to the packages pinned to it: uv and poetry.
const PY_EXPLICIT = /^(tool\.uv\.index|tool\.poetry\.source|index)$/;
const allPypi = (urls) => urls.length > 0 && urls.every((u) => publicRegistryUrl(u, PYPI_ORIGINS));
const pyName = (name) => String(name).toLowerCase().replace(/[-_.]+/g, "-");
const TOML_KEY = /^\s*((?:[A-Za-z0-9_-]+|"[^"]*"|'[^']*')(?:\s*\.\s*(?:[A-Za-z0-9_-]+|"[^"]*"|'[^']*'))*)\s*=\s*(.*)$/;

/** Does a requirements file, pip.conf, or pip.ini name an index that is not PyPI, or find-links? An option that is not read fails closed. */
function pipOptionsPrivate(file, lines) {
  if (/requirements[^/]*\.txt$/.test(file)) return lines.some((line) => {
    if (/^\s*(-f|--f)/.test(line)) return true; // -f, --find-links, and its prefixes
    // -i URL, -i=URL, -iURL; --index-url, --extra-index-url, and their prefixes (pip takes an unambiguous prefix).
    const index = /^\s*(?:-i\s*=?\s*|--(?:i|ex)[\w-]*(?:\s*=\s*|\s+))(\S+)/.exec(line);
    if (index) return !allPypi([index[1]]);
    return /^\s*-/.test(line) && line.includes("://") && !/^\s*(-e|--ed)/.test(line); // another option with a URL; not an editable install
  });
  // pip.conf and pip.ini: a key in any case, with _ for -. A value goes on in the indented lines below it.
  return lines.some((line, i) => {
    const m = /^\s*([A-Za-z_-]+)\s*[=:]\s*(.*)$/.exec(line);
    const key = m && m[1].toLowerCase().replace(/_/g, "-");
    if (key === "find-links") return true;
    if (key !== "index-url" && key !== "extra-index-url") return false;
    const urls = m[2].replace(/(^|\s)[#;].*$/, "").split(/\s+/).filter(Boolean);
    for (let j = i + 1; j < lines.length && /^\s+[^\s#;]/.test(lines[j]); j++) urls.push(...lines[j].trim().split(/\s+/));
    return !allPypi(urls);
  });
}

/** Does a pyproject.toml, uv.toml, pdm.toml, or Pipfile name an index that is not PyPI? Adds the names that [tool.uv.sources] pins to one. */
function tomlIndexesPrivate(base, lines, pinned) {
  // One for each [[...]] index table. A poetry source named PyPI may have no url. An explicit index serves only the
  // packages pinned to it, and the lockfile names that index for each.
  const entries = [];
  const pins = [];
  let table = "";
  let entry = null;
  for (let i = 0; i < lines.length; i++) {
    const header = /^\s*(\[\[?)\s*([^\]]+?)\s*\]\]?/.exec(lines[i]);
    if (header) {
      table = header[2].replace(/\s+|["']/g, "");
      entry = header[1] === "[[" && PY_INDEX_LISTS[base].test(table) ? { explicitOk: PY_EXPLICIT.test(table) } : null;
      if (entry) entries.push(entry);
      continue;
    }
    const kv = TOML_KEY.exec(lines[i]);
    if (!kv) continue;
    const key = kv[1].replace(/\s+|["']/g, "");
    const full = table ? `${table}.${key}` : key;
    let value = kv[2];
    while (/^\[/.test(value) && !value.includes("]") && i + 1 < lines.length) value += ` ${lines[++i]}`;
    const strings = [...value.matchAll(/"([^"]*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2]);
    const pin = base === "pyproject.toml" && /^tool\.uv\.sources\.([^.]+)(\.index)?$/.exec(full);
    if (pin) {
      for (const ix of pin[2] ? strings.slice(0, 1) : [...value.matchAll(/\bindex\s*=\s*["']([^"']*)["']/g)].map((m) => m[1])) pins.push([pyName(pin[1]), ix]);
      continue;
    }
    if (entry) {
      if (key === "name") entry.name = strings[0];
      if (entry.explicitOk && ((key === "explicit" && /^true\b/.test(value)) || (key === "priority" && strings[0] === "explicit"))) entry.explicit = true;
      if (key === "url") { entry.url = allPypi(strings) ? "public" : "other"; continue; }
    }
    if (!PY_INDEX_KEYS[base].test(full)) continue;
    const last = key.split(".").pop();
    if (last === "find-links" || PY_INDEX_LISTS[base].test(full)) return true; // find-links, or an inline list of indexes: not read
    if (/^(url|index-url|extra-index-url)$/.test(last) && !allPypi(strings)) return true;
  }
  const byName = new Map(entries.map((e) => [e.name, e]));
  for (const [name, ix] of pins) if (byName.get(ix)?.url !== "public") pinned.add(name);
  return entries.some((e) => !e.explicit && (e.url ? e.url === "other" : !/^pypi$/i.test(String(e.name))));
}

/**
 * The Python indexes of the checkout. index: a requirements file, pip.conf, pip.ini, pyproject.toml, uv.toml, pdm.toml, or
 * Pipfile names an index that is not PyPI, or find-links; a file that cannot be read counts. pinned: the names that
 * [tool.uv.sources] pins to an index that is not PyPI.
 */
function pypiPrivate(src, files) {
  const pinned = new Set();
  const index = files.filter((f) => /(^|\/)(requirements[^/]*\.txt|pip\.conf|pip\.ini|pyproject\.toml|uv\.toml|\.?pdm\.toml|Pipfile)$/.test(f)).some((file) => {
    let text;
    try { text = read(src, file).replace(/^\uFEFF/, ""); } catch { return true; }
    const lines = text.split(/\r?\n/);
    const base = path.basename(file).replace(/^\.pdm/, "pdm");
    return PY_INDEX_LISTS[base] ? tomlIndexesPrivate(base, lines, pinned) : pipOptionsPrivate(file, lines);
  });
  return { index, pinned };
}

const SAFE_ARCHIVE_HOSTS = new Set(["registry.npmjs.org", "registry.yarnpkg.com", "proxy.golang.org", "static.crates.io", "files.pythonhosted.org", "pypi.org", "repo1.maven.org", "repo.maven.apache.org", "rubygems.org", "repo.hex.pm", "api.nuget.org", "pub.dev", "pub.dartlang.org", "api.github.com", "codeload.github.com", "github.com", "gitlab.com", "bitbucket.org"]);
const MAX_ARCHIVE_BYTES = 256 * 1024 * 1024;
const ARCHIVE_TIMEOUT_MS = 60 * 1000;

/** Validates a remote archive URL from third-party registry metadata. */
function isSafeArchiveUrl(rawUrl) {
  let url;
  try { url = new URL(rawUrl); } catch { return false; }
  if (url.protocol !== "https:" || url.username || url.password) return false;
  const host = url.hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) return false;
  if (/^\[?(::1|fe80:|fc|fd|0\.|10\.|127\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/i.test(host)) return false;
  return SAFE_ARCHIVE_HOSTS.has(host);
}

/** Reads a fetch Response body into a Buffer up to maxBytes (streams when available). */
async function readBodyLimited(res, maxBytes = MAX_ARCHIVE_BYTES) {
  const cl = res.headers && typeof res.headers.get === "function" ? Number(res.headers.get("content-length")) : NaN;
  if (Number.isFinite(cl) && cl > maxBytes) throw new Error(`archive exceeds ${maxBytes} byte limit`);
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch { /* ignore */ }
        throw new Error(`archive exceeds ${maxBytes} byte limit`);
      }
      chunks.push(Buffer.from(value));
    }
    return Buffer.concat(chunks, total);
  }
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length > maxBytes) throw new Error(`archive exceeds ${maxBytes} byte limit`);
  return buf;
}

/** True when an XML block contains CDATA or character/entity references that could obscure URLs. */
function hasOpaqueXml(block) {
  return /<!\[CDATA\[|&(?:#\d+|#x[0-9a-fA-F]+|[A-Za-z][A-Za-z0-9._-]*);/.test(block);
}

/** Why no Maven package is sent: the checkout names a repository or mirror that is not Maven Central. Null when none. */
function mavenPrivate(src, files) {
  const other = (file) => `${file} names a repository that is not Maven Central`;
  for (const file of files.filter((f) => /(^|\/)(pom|settings)\.xml$/.test(f))) {
    // distributionManagement names where to publish, not where to resolve from: it is not read.
    let text;
    try { text = read(src, file); } catch (error) { return `${error.message}: not read`; }
    for (const [, , block] of text.replace(/<!--[\s\S]*?-->/g, "").matchAll(/<(repositories|pluginRepositories|mirrors)>([\s\S]*?)<\/\1>/g)) {
      if (hasOpaqueXml(block)) return `${file} contains opaque XML (CDATA or entity reference) in repository configuration`;
      for (const [, url] of block.matchAll(/<url>\s*([^<]*?)\s*<\/url>/g)) if (!MAVEN_CENTRAL.test(url)) return other(file);
    }
  }
  let declared = false;
  for (const file of files.filter((f) => /\.gradle(\.kts)?$/.test(f))) {
    let text;
    try { text = read(src, file); } catch (error) { return `${error.message}: not read`; }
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
function nugetPrivate(src, files) {
  for (const file of files.filter((f) => /(^|\/)nuget\.config$/i.test(f))) {
    let text;
    try { text = read(src, file); } catch (error) { return `${error.message}: not read`; }
    for (const [, block] of text.replace(/<!--[\s\S]*?-->/g, "").matchAll(/<packageSources>([\s\S]*?)<\/packageSources>/gi)) {
      if (hasOpaqueXml(block)) return `${file} contains opaque XML (CDATA or entity reference) in packageSources`;
      for (const [, value] of block.matchAll(/\bvalue\s*=\s*"([^"]*)"/gi)) if (!/^https:\/\/(api|www)\.nuget\.org\//i.test(value)) return `${file} names a package source that is not nuget.org`;
    }
  }
  return null;
}

function isPrivate(p, ctx) {
  if (ctx.userPrivate.some((x) => p.name === x || p.name.startsWith(x))) return "named private by --private";
  if (p.ecosystem === "npm") {
    if (ctx.npm.allPrivate) return "an .npmrc or .yarnrc sets a registry that is not the public one";
    const scope = p.name.startsWith("@") ? p.name.split("/")[0] : null;
    if (scope && ctx.npm.scopes.has(scope)) return `an .npmrc or .yarnrc maps ${scope} to another registry`;
    if (p.source && !/^https:\/\/registry\.(npmjs\.org|yarnpkg\.com)\//.test(p.source)) return "resolved from another source";
    if (/^(git|github|gitlab|bitbucket|file|link|workspace|https?)[:+]/.test(p.version)) return "not a registry version";
    return null;
  }
  if (p.ecosystem === "go") {
    if (p.name === "stdlib") return p.minimum ? "the go line is a minimum version, not the toolchain of the build: check the toolchain in CI" : null;
    if ((process.env.GOPRIVATE || "").split(",").filter(Boolean).some((g) => p.name.startsWith(g.replace(/\*.*$/, "")))) return "in GOPRIVATE";
    const host = p.name.split("/")[0];
    return [...PUBLIC_GO_HOSTS, ...ctx.publicHost].includes(host) ? null : `module host ${host} is not known to be public (--public-host)`;
  }
  if (p.ecosystem === "cargo") return !p.source ? "a path or workspace crate" : (isCratesIo(p.source) ? null : "not from crates.io");
  // A lockfile that names the index of a package decides it; the indexes of the checkout decide a package without a source.
  if (p.ecosystem === "pypi") {
    if (p.source) return pypiSourcePrivate(p.source);
    if (ctx.pypi.index) return "the checkout configures another package index";
    return ctx.pypi.pinned.has(pyName(p.name)) ? "[tool.uv.sources] pins it to an index that is not PyPI" : null;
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
  // A tracked symbolic link stops the script until the user decides (--accept-symlinks or --skip-symlinks): nothing is read or sent.
  const links = targetFiles.trackedLinks(opts.repo);
  if (links.length && !opts.acceptSymlinks && !opts.skipSymlinks) throw new targetFiles.LinksFound(links);
  const src = { repo: opts.repo, acceptLinks: Boolean(opts.acceptSymlinks) };
  const { direct, dev } = directNames(src, files);
  const ctx = { userPrivate: opts.private, publicHost: opts.publicHost, npm: npmPrivate(src, files), maven: mavenPrivate(src, files), nuget: nugetPrivate(src, files),
    pypi: pypiPrivate(src, files) };
  const own = ownNames(src, files);
  const ownFound = new Set();
  const seen = new Map();
  const lockfiles = [];
  for (const file of files) {
    const parser = LOCKFILES.find(([re]) => re.test(file));
    if (!parser) continue;
    let list;
    try { list = parser[1](read(src, file)); } catch (error) { lockfiles.push({ file, error: error.message.slice(0, 200) }); continue; }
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
      // Each copy is decided with its own source: a copy without a source must not make a private copy public.
      entry.reason = entry.reason || isPrivate(p, ctx);
      entry.direct = entry.direct || p.direct === true || direct.has(`${p.ecosystem} ${p.name}`);
      // A dev package in every lockfile that holds it; one production use makes it production.
      const isDev = p.dev === true || dev.has(`${p.ecosystem} ${p.name}`);
      entry.dev = first ? isDev : entry.dev && isDev;
      seen.set(key, entry);
    }
  }
  // The Go of the build is the image of the Dockerfile when one names it: go.mod names only the lowest version.
  const images = files.filter((f) => /(^|\/)Dockerfile[^/]*$/.test(f)).flatMap((f) => {
    let text;
    try { text = read(src, f); } catch { return []; }
    return [...text.matchAll(/^\s*FROM\s+\S*golang:(\d+\.\d+(?:\.\d+)?)/gim)].map((m) => m[1]);
  });
  if (images.length) {
    const newest = images.sort((x, y) => y.localeCompare(x, undefined, { numeric: true }))[0];
    for (const p of seen.values()) if (p.ecosystem === "go" && p.name === "stdlib") { p.go_mod = p.version; p.version = newest; p.from = "Dockerfile"; delete p.minimum; }
  }
  // The Go stdlib is decided after the Dockerfile: its reason is the build toolchain, not its name.
  const packages = [...seen.values()].map(({ reason, ...p }) => ({ ...p, private: p.ecosystem === "go" && p.name === "stdlib" ? isPrivate(p, ctx) : reason }));
  // A name that one copy shows to be private is private in every copy and version: the name must not be sent.
  const privateNames = new Map(packages.filter((p) => p.private && !(p.ecosystem === "go" && p.name === "stdlib")).map((p) => [ownKey(p.ecosystem, p.name), p.private]));
  for (const p of packages) if (!p.private && privateNames.has(ownKey(p.ecosystem, p.name))) p.private = `another copy is private: ${privateNames.get(ownKey(p.ecosystem, p.name))}`;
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
        url: `https://osv.dev/vulnerability/${encodeURIComponent(id)}`,
      });
    }
  }
  return out;
}

const goEscape = (m) => m.replace(/[A-Z]/g, (c) => `!${c.toLowerCase()}`);

// A lockfile is input of the checkout: a name or version goes into a URL or a path only when it has a known shape.
const SEG = "[A-Za-z0-9._~+-]+";
const SAFE_NAME = Object.freeze({
  npm: new RegExp(`^(@${SEG}/)?${SEG}$`), go: new RegExp(`^${SEG}(/${SEG})*$`), swift: new RegExp(`^${SEG}(/${SEG})*$`),
  maven: /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*:[A-Za-z0-9._-]+$/, packagist: new RegExp(`^${SEG}/${SEG}$`),
});
const SAFE_VERSION = /^[A-Za-z0-9][A-Za-z0-9._+!~-]{0,127}$/;

/** True when the name of a package is safe in a registry URL and in a directory name. */
function safeName(p) {
  const name = String(p.name);
  if (name.length > 256 || name.includes("..") || !(SAFE_NAME[p.ecosystem] || new RegExp(`^${SEG}$`)).test(name)) return false;
  return name.split(/[/:]/).every((s) => s !== "." && s !== "");
}

/** True when the name and version of a package are safe in a registry URL and in a directory name. */
const safeCoordinate = (p) => safeName(p) && SAFE_VERSION.test(String(p.version)) && !String(p.version).includes("..");

function assertSafe(p) { if (!safeCoordinate(p)) throw new Error("unsafe name or version"); }

/** Each `/`-separated part of a name, URL-encoded, joined by `/`. */
const segs = (s) => String(s).split("/").map(encodeURIComponent).join("/");
/** An npm name in a URL path: `@scope/name` keeps the `@` and the `/`. */
const npmPath = (name) => segs(name).replace(/^%40/, "@");

async function latest(fetch, p) {
  // The version is not part of any URL here: only the name is checked.
  if (!safeName(p)) throw new Error("unsafe name");
  if (p.ecosystem === "npm") { const d = await getJson(fetch, `https://registry.npmjs.org/-/package/${encodeURIComponent(p.name).replace(/^%40/, "@")}/dist-tags`); return d && d.latest; }
  if (p.ecosystem === "go") {
    if (p.name === "stdlib") { const d = await getJson(fetch, "https://go.dev/dl/?mode=json"); return d && d[0] && d[0].version.replace(/^go/, ""); }
    const d = await getJson(fetch, `https://proxy.golang.org/${segs(goEscape(p.name))}/@latest`); return d && d.Version;
  }
  const n = encodeURIComponent(p.name);
  if (p.ecosystem === "cargo") { const d = await getJson(fetch, `https://crates.io/api/v1/crates/${n}`); return d && d.crate && (d.crate.max_stable_version || d.crate.max_version); }
  if (p.ecosystem === "pypi") { const d = await getJson(fetch, `https://pypi.org/pypi/${n}/json`); return d && d.info && d.info.version; }
  if (p.ecosystem === "maven") { const x = await getText(fetch, `${mavenPath(p.name)}/maven-metadata.xml`); const m = x && /<release>([^<]+)<\/release>/.exec(x); return m && m[1]; }
  if (p.ecosystem === "rubygems") { const d = await getJson(fetch, `https://rubygems.org/api/v1/versions/${n}/latest.json`); return d && d.version !== "unknown" ? d.version : null; }
  if (p.ecosystem === "packagist") { const v = (await packagistVersions(fetch, p.name)).find((x) => !/-|^dev/i.test(x.version)); return v && v.version; }
  if (p.ecosystem === "nuget") { const d = await getJson(fetch, `https://api.nuget.org/v3-flatcontainer/${encodeURIComponent(p.name.toLowerCase())}/index.json`); return d && (d.versions || []).filter((v) => !v.includes("-")).pop(); }
  if (p.ecosystem === "pub") { const d = await getJson(fetch, `https://pub.dev/api/packages/${n}`); return d && d.latest && d.latest.version; }
  if (p.ecosystem === "hex") { const d = await getJson(fetch, `https://hex.pm/api/packages/${n}`); return d && (d.latest_stable_version || d.latest_version); }
  return null; // swift: no public registry
}

const mavenPath = (name) => {
  const [group, artifact] = name.split(":");
  return `https://repo1.maven.org/maven2/${group.split(".").map(encodeURIComponent).join("/")}/${encodeURIComponent(artifact)}`;
};

/** The versions of a Packagist package, newest first, with the leading `v` removed as in the lockfile parser. */
async function packagistVersions(fetch, name) {
  const d = await getJson(fetch, `https://repo.packagist.org/p2/${segs(name)}.json`);
  // The p2 metadata is minified: a version lists only the fields that differ from the version before it.
  let prev = {};
  return ((d && d.packages && d.packages[name]) || []).map((x) => {
    prev = Object.fromEntries(Object.entries({ ...prev, ...x }).filter(([, v]) => v !== "__unset"));
    return { ...prev, version: String(prev.version).replace(/^v(?=\d)/, "") };
  });
}

function majorOf(v) { const m = /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?/.exec(String(v)); return m ? [Number(m[1]), Number(m[2] || 0), Number(m[3] || 0)] : null; }

// The ecosystems whose version ranges treat a change of the left-most non-zero part as breaking (the caret rule of
// Cargo, npm, and Composer): 0.12 -> 0.18 and 0.0.3 -> 0.0.4 are major. Dart pub applies it to 0.x minor only
// (^0.1.2 is <0.2.0, ^0.0.1 is <0.1.0). The other ecosystems (PyPI, Maven, RubyGems, NuGet, Go, Hex) keep major.minor.
const CARET = Object.freeze({ cargo: 2, npm: 2, packagist: 2, pub: 1 });

/** How far the locked version is behind the latest: major (a breaking update for the ecosystem), minor, patch, or unknown. */
function behindOf(ecosystem, version, latestVersion) {
  const [a, b] = [majorOf(version), majorOf(latestVersion)];
  if (!a || !b) return "unknown";
  if (b[0] > a[0]) return "major";
  const zeros = Object.prototype.hasOwnProperty.call(CARET, ecosystem) ? CARET[ecosystem] : 0;
  if (b[0] === a[0] && a[0] === 0 && zeros >= 1 && b[1] > a[1]) return "major";
  if (b[0] === a[0] && a[0] === 0 && zeros >= 2 && a[1] === 0 && b[1] === 0 && b[2] > a[2]) return "major";
  return b[0] === a[0] && b[1] > a[1] ? "minor" : "patch";
}

async function outdated(fetch, packages) {
  const out = [];
  const queue = packages.filter((p) => p.direct);
  const failed = [];
  await Promise.all(Array.from({ length: 6 }, async () => {
    for (let p = queue.shift(); p; p = queue.shift()) {
      let v;
      try { v = await latest(fetch, p); } catch (error) { failed.push(`${p.name}: ${error.message.slice(0, 100)}`); continue; }
      if (!v || v === p.version || `v${v}` === p.version) continue;
      out.push({ ecosystem: p.ecosystem, package: p.name, version: p.version, latest: v, behind: behindOf(p.ecosystem, p.version, v), dev: p.dev });
    }
  }));
  out.sort((x, y) => ["major", "minor", "patch", "unknown"].indexOf(x.behind) - ["major", "minor", "patch", "unknown"].indexOf(y.behind) || (x.package < y.package ? -1 : 1));
  return { list: out, failed };
}

/** The registry archive of one package version, or null for an ecosystem that has none here. */
async function archiveUrl(fetch, p) {
  assertSafe(p);
  const [n, v] = [encodeURIComponent(p.name), encodeURIComponent(p.version)];
  if (p.ecosystem === "npm") return { url: `https://registry.npmjs.org/${npmPath(p.name)}/-/${encodeURIComponent(p.name.split("/").pop())}-${v}.tgz`, kind: "tgz" };
  if (p.ecosystem === "go" && p.name !== "stdlib") return { url: `https://proxy.golang.org/${segs(goEscape(p.name))}/@v/${v}.zip`, kind: "zip" };
  if (p.ecosystem === "cargo") return { url: `https://static.crates.io/crates/${n}/${n}-${v}.crate`, kind: "tgz" };
  if (p.ecosystem === "pypi") {
    const d = await getJson(fetch, `https://pypi.org/pypi/${n}/${v}/json`);
    const sdist = d && (d.urls || []).find((u) => u.packagetype === "sdist");
    return sdist ? { url: sdist.url, kind: /\.zip$/.test(sdist.url) ? "zip" : "tgz" } : null;
  }
  if (p.ecosystem === "maven") { const artifact = encodeURIComponent(p.name.split(":")[1]); return { url: `${mavenPath(p.name)}/${v}/${artifact}-${v}-sources.jar`, kind: "zip" }; }
  if (p.ecosystem === "rubygems") return { url: `https://rubygems.org/downloads/${n}-${v}.gem`, kind: "tar", inner: "data.tar.gz" };
  if (p.ecosystem === "hex") return { url: `https://repo.hex.pm/tarballs/${n}-${v}.tar`, kind: "tar", inner: "contents.tar.gz" };
  if (p.ecosystem === "nuget") { const [id, lv] = [n.toLowerCase(), v.toLowerCase()]; return { url: `https://api.nuget.org/v3-flatcontainer/${id}/${lv}/${id}.${lv}.nupkg`, kind: "zip" }; }
  if (p.ecosystem === "pub") {
    const d = await getJson(fetch, `https://pub.dev/api/packages/${n}/versions/${v}`);
    return d && d.archive_url ? { url: d.archive_url, kind: "tgz" } : null;
  }
  if (p.ecosystem === "packagist") {
    const x = (await packagistVersions(fetch, p.name)).find((e) => e.version === p.version);
    return x && x.dist && x.dist.url ? { url: x.dist.url, kind: "zip" } : null;
  }
  return null; // swift: no registry archive
}

/** The directory that --fetch-sources unpacks a package version into (cross-unit.cjs sourceDirs reads the same name). */
const sourceDirName = (ecosystem, name, version) => [ecosystem, name, version].map((s) => String(s).replace(/[^A-Za-z0-9._-]+/g, "_")).join("-");

/** True when `file` is a direct child of `dir`. */
const childOf = (dir, file) => path.dirname(path.resolve(file)) === path.resolve(dir) && !["", ".", ".."].includes(path.basename(file));

const isLink = (file) => { try { return fs.lstatSync(file).isSymbolicLink(); } catch { return false; } };

/** Removes each symbolic link, FIFO, socket, and device below `dir` (an archive can hold them). Follows no link. */
function removeSpecialFiles(dir) {
  // An archive can hold a directory at mode 000: open it before reading it. Only real directories reach this line.
  fs.chmodSync(dir, fs.lstatSync(dir).mode | 0o700);
  let removed = 0;
  for (const entry of fs.readdirSync(dir)) {
    const file = path.join(dir, entry);
    const st = fs.lstatSync(file);
    if (st.isDirectory()) removed += removeSpecialFiles(file);
    else if (!st.isFile()) { fs.unlinkSync(file); removed += 1; }
  }
  return removed;
}

async function fetchSources(fetch, list, dir) {
  fs.mkdirSync(dir, { recursive: true });
  const done = [];
  const failed = [];
  let linksRemoved = 0;
  const unique = [...new Map(list.map((a) => [`${a.ecosystem} ${a.package} ${a.version}`, a])).values()];
  for (const a of unique) {
    const p = { ecosystem: a.ecosystem, name: a.package, version: a.version };
    const name = sourceDirName(a.ecosystem, a.package, a.version);
    const target = path.join(dir, name);
    if (!safeCoordinate(p) || !childOf(dir, target)) { failed.push(`${name}: unsafe name or version`); continue; }
    if (fs.existsSync(target) || isLink(target)) {
      // A directory of an older version or an earlier run gets the same cleaning as a new one.
      try {
        if (!fs.lstatSync(target).isDirectory()) throw new Error("not a directory");
        linksRemoved += removeSpecialFiles(target);
        done.push(name);
      } catch (error) { failed.push(`${name}: ${error.message.slice(0, 120)}`); }
      continue;
    }
    let file = null;
    try {
      const where = await archiveUrl(fetch, p);
      if (!where) { failed.push(`${name}: no archive for this ecosystem`); continue; }
      if (!isSafeArchiveUrl(where.url)) { failed.push(`${name}: untrusted archive URL`); continue; }
      const fetchOpts = { headers: { "user-agent": "security-audit-skill scan-deps" } };
      if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") fetchOpts.signal = AbortSignal.timeout(ARCHIVE_TIMEOUT_MS);
      const res = await fetch(where.url, fetchOpts);
      if (!res.ok) { failed.push(`${name}: HTTP ${res.status}`); continue; }
      if (res.url && res.url !== where.url && !isSafeArchiveUrl(res.url)) { failed.push(`${name}: untrusted archive redirect URL`); continue; }
      file = `${target}.${where.kind}`;
      if (!childOf(dir, file)) throw new Error("unsafe name or version");
      fs.writeFileSync(file, await readBodyLimited(res));
      fs.mkdirSync(target);
      // Unpack only: no install script, no build. tar refuses `..`; unzip strips it; both strip a leading `/`.
      if (where.kind === "zip") {
        // Windows ships bsdtar, which reads ZIPs, but not unzip. Select the system binary rather than a GNU tar on PATH.
        if (process.platform === "win32") childProcess.execFileSync(path.join(process.env.SystemRoot || "C:\\Windows", "System32", "tar.exe"),
          ["-xf", path.basename(file), "-C", name, "--no-same-owner", "--no-same-permissions"], { cwd: dir });
        else childProcess.execFileSync("unzip", ["-q", file, "-d", target]);
      }
      else if (where.kind === "tar") {
        // A .gem or a Hex tarball is a plain tar that holds the source as one inner .tar.gz.
        // Run tar from `dir` with relative names (one path segment each, from sourceDirName): GNU tar on Windows reads
        // the drive letter of an absolute path as a remote host ("Cannot connect to D:"), so it cannot unpack there.
        const tarOpts = { cwd: dir };
        const inner = path.join(target, where.inner);
        childProcess.execFileSync("tar", ["-xf", path.basename(file), "-C", name, "--no-same-owner", "--no-same-permissions", where.inner], tarOpts);
        if (!fs.lstatSync(inner).isFile()) throw new Error(`${where.inner} is not a regular file`);
        childProcess.execFileSync("tar", ["-xzf", `${name}/${where.inner}`, "-C", name, "--no-same-owner", "--no-same-permissions"], tarOpts);
        fs.rmSync(inner);
      } else childProcess.execFileSync("tar", ["-xzf", path.basename(file), "-C", name, "--no-same-owner", "--no-same-permissions"], { cwd: dir });
      fs.rmSync(file);
      linksRemoved += removeSpecialFiles(target);
      done.push(name);
    } catch (error) {
      failed.push(`${name}: ${error.message.slice(0, 120)}`);
      // A partial directory would count as done on the next run.
      for (const f of [file, target]) if (f) try { fs.rmSync(f, { recursive: true, force: true }); } catch { /* left in place */ }
    }
  }
  return { dir: path.resolve(dir), done, failed, links_removed: linksRemoved };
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
    if (!safeCoordinate(p)) continue;
    try {
      if (p.ecosystem === "npm") {
        let meta = null;
        try { meta = await getJson(fetch, `https://registry.npmjs.org/${npmPath(p.name)}/${encodeURIComponent(p.version)}`); } catch { /* the archive length below */ }
        const n = meta && meta.dist && Number(meta.dist.unpackedSize);
        if (Number.isFinite(n) && n > 0) { out[key] = n; continue; }
      }
      const where = await archiveUrl(fetch, p);
      if (!where) continue;
      const res = await fetch(where.url, { method: "HEAD", headers: { "user-agent": "security-audit-skill scan-deps" } });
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
  if (result.sources) lines.push("## Sources for the reachability check", "", `Unpacked in \`${result.sources.dir}\`: ${result.sources.done.length}. Links and special files removed: ${result.sources.links_removed || 0}. Failed: ${result.sources.failed.join("; ") || "none"}.`, "");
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
  // accept_symlinks, skip_symlinks: the decision of the user, for the scan-deps commands that cross-unit.cjs prints.
  const result = { version: 1, repo: opts.repo, ...(opts.acceptSymlinks ? { accept_symlinks: true } : {}), ...(opts.skipSymlinks ? { skip_symlinks: true } : {}), lockfiles, packages, own, advisories: null, outdated: null, sizes: null, sources: null, errors: [] };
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
  try { return await run(opts); } catch (error) {
    if (error instanceof targetFiles.LinksFound) { process.stderr.write(targetFiles.linkStop("scan-deps", error.links)); return targetFiles.EXIT_SYMLINKS; }
    process.stderr.write(`scan-deps: ${error.message}\n`);
    return 2;
  }
}

if (require.main === module) main(process.argv.slice(2)).then((code) => { process.exitCode = code; });

module.exports = { EXIT, archiveSizes, archiveUrl, behindOf, bunLock, collect, composerLock, gemfileLock, goMod, gradleLock, isPrivate, jsonc, latest, mixLock, npmLock, nugetLock, packageResolved, parseArgs,
  pnpmLock, pomXml, pubspecLock, render, requirements, run, sizeText, tomlPackages, yarnLock };
