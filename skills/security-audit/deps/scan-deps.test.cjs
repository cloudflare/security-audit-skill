const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const { EXIT, archiveUrl, bunLock, collect, composerLock, gemfileLock, goMod, gradleLock, latest, mixLock, nugetLock, packageResolved, parseArgs, pnpmLock, pomXml, pubspecLock, render, requirements, run,
  tomlPackages, yarnLock } = require("./scan-deps.cjs");

// git runs without the user and system configuration.
const GIT_EMPTY_CONFIG = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "scan-git-")), "config");
fs.writeFileSync(GIT_EMPTY_CONFIG, "");
const GIT_ENV = { ...process.env, GIT_CONFIG_GLOBAL: GIT_EMPTY_CONFIG, GIT_CONFIG_NOSYSTEM: "1" };

function repoWith(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "scan-deps-"));
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), content);
  }
  spawnSync("git", ["init", "-q"], { cwd: dir, env: GIT_ENV });
  spawnSync("git", ["add", "."], { cwd: dir, env: GIT_ENV });
  return dir;
}

test("parsers read the locked versions of each ecosystem", () => {
  assert.deepEqual(pnpmLock("lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      x:\n        version: 1.0.0\npackages:\n\n  '@scope/a@1.2.3':\n    resolution: {}\n  b@4.5.6(react@1):\n    resolution: {}\nsnapshots:\n  c@9.9.9:\n").map((p) => `${p.name}@${p.version}`), ["@scope/a@1.2.3", "b@4.5.6"]);
  assert.deepEqual(yarnLock('"a@^1.0.0", a@^1.1.0:\n  version "1.2.0"\n\n"@s/b@npm:^2":\n  version: 2.0.1\n').map((p) => `${p.name}@${p.version}`), ["a@1.2.0", "@s/b@2.0.1"]);
  const go = goMod("module x\n\ngo 1.22\ntoolchain go1.22.5\n\nrequire (\n\tgithub.com/a/b v1.2.3\n\tgithub.com/c/d v0.1.0 // indirect\n)\nrequire golang.org/x/net v0.20.0\n");
  assert.deepEqual(go.map((p) => `${p.name}@${p.version}:${p.direct}`), ["stdlib@1.22.5:true", "github.com/a/b@v1.2.3:true", "github.com/c/d@v0.1.0:false", "golang.org/x/net@v0.20.0:true"]);
  assert.deepEqual(tomlPackages('[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n\n[[package]]\nname = "local"\nversion = "0.1.0"\n', "cargo").map((p) => p.name), ["serde", "local"]);
  assert.deepEqual(requirements("Django==4.2.1 # pinned\nrequests>=2\nflask[async]==3.0.0\n").map((p) => `${p.name}@${p.version}`), ["django@4.2.1", "flask@3.0.0"]);
});

const POM = "<project><properties><x.version>1</x.version></properties><dependencies>\n"
  + "<dependency><groupId>org.a</groupId><artifactId>lib</artifactId><version>1.2.3</version></dependency>\n"
  + "<dependency><groupId>org.a</groupId><artifactId>prop</artifactId><version>${x.version}</version></dependency>\n"
  + "<dependency><groupId>org.a</groupId><artifactId>range</artifactId><version>[1.0,2.0)</version></dependency>\n"
  + "<dependency><groupId>org.a</groupId><artifactId>managed</artifactId></dependency>\n"
  + "<!-- <dependency><groupId>org.a</groupId><artifactId>gone</artifactId><version>1</version></dependency> -->\n"
  + "<dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version><scope>test</scope></dependency>\n"
  + "<dependency><groupId>org.a</groupId><artifactId>jar</artifactId><version>1.0</version><scope>system</scope></dependency>\n"
  + "</dependencies></project>\n";
const GEMFILE_LOCK = "GIT\n  remote: https://github.com/corp/gitgem.git\n  revision: abc\n  specs:\n    gitgem (0.1.0)\n\nPATH\n  remote: .\n  specs:\n    local (0.2.0)\n\n"
  + "GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.16.0-x86_64-linux)\n      racc (~> 1.4)\n    racc (1.7.3)\n    rack (3.0.8)\n\n"
  + "GEM\n  remote: https://gems.corp.example/\n  specs:\n    inhouse (2.0.0)\n\nPLATFORMS\n  x86_64-linux\n\nDEPENDENCIES\n  gitgem!\n  nokogiri (~> 1.16)\n  rack\n\nBUNDLED WITH\n   2.5.3\n";
const COMPOSER_LOCK = JSON.stringify({
  packages: [
    { name: "monolog/monolog", version: "v3.5.0", source: { type: "git", url: "https://github.com/Seldaek/monolog.git" }, dist: { type: "zip", url: "https://api.github.com/repos/Seldaek/monolog/zipball/x" }, "notification-url": "https://packagist.org/downloads/" },
    { name: "corp/private", version: "1.0.0", dist: { type: "zip", url: "https://repo.corp.example/dist/x.zip" }, "notification-url": "https://corp.repo.packagist.com/downloads/" },
    { name: "corp/local", version: "dev-main", dist: { type: "path", url: "../local" } },
    { name: "a/branch", version: "dev-main", "notification-url": "https://packagist.org/downloads/" },
  ],
  "packages-dev": [{ name: "phpunit/phpunit", version: "10.5.0", "notification-url": "https://packagist.org/downloads/" }],
});
const NUGET_LOCK = JSON.stringify({ version: 1, dependencies: {
  "net8.0": { "Newtonsoft.Json": { type: "Direct", requested: "[13.0.1, )", resolved: "13.0.1" }, "System.Memory": { type: "Transitive", resolved: "4.5.5" }, "My.Lib": { type: "Project" } },
  "net6.0": { "Newtonsoft.Json": { type: "Direct", requested: "[13.0.1, )", resolved: "13.0.1" } },
} });
const PUBSPEC_LOCK = "packages:\n  async:\n    dependency: transitive\n    description:\n      name: async\n      sha256: abc\n      url: \"https://pub.dev\"\n    source: hosted\n    version: \"2.11.0\"\n"
  + "  http:\n    dependency: \"direct main\"\n    description:\n      name: http\n      url: \"https://pub.dartlang.org\"\n    source: hosted\n    version: \"1.1.0\"\n"
  + "  lints:\n    dependency: \"direct dev\"\n    description:\n      name: lints\n      url: \"https://pub.dev\"\n    source: hosted\n    version: \"3.0.0\"\n"
  + "  mine:\n    dependency: \"direct main\"\n    description:\n      path: \"../mine\"\n      relative: true\n    source: path\n    version: \"0.0.1\"\n"
  + "  flutter:\n    dependency: \"direct main\"\n    description: flutter\n    source: sdk\n    version: \"0.0.0\"\n"
  + "  corp:\n    dependency: transitive\n    description:\n      name: corp\n      url: \"https://pub.corp.example\"\n    source: hosted\n    version: \"1.0.0\"\n"
  + "sdks:\n  dart: \">=3.0.0 <4.0.0\"\n";
const RESOLVED_V2 = JSON.stringify({ version: 2, pins: [
  { identity: "alamofire", kind: "remoteSourceControl", location: "https://github.com/Alamofire/Alamofire.git", state: { revision: "a1", version: "5.8.1" } },
  { identity: "branchy", kind: "remoteSourceControl", location: "git@github.com:corp/branchy.git", state: { branch: "main", revision: "b2" } },
  { identity: "inhouse", kind: "remoteSourceControl", location: "https://git.corp.example/ios/inhouse", state: { revision: "c3", version: "1.0.0" } },
  { identity: "local", kind: "localSourceControl", location: "/Users/x/local", state: { revision: "d4" } },
] });
const RESOLVED_V1 = JSON.stringify({ version: 1, object: { pins: [{ package: "Nio", repositoryURL: "https://github.com/apple/swift-nio.git", state: { branch: null, revision: "e5", version: "2.62.0" } }] } });
const MIX_LOCK = "%{\n"
  + '  "cowboy": {:hex, :cowboy, "2.10.0", "ff9ffeff", [:make, :rebar3], [{:cowlib, "2.12.1", [hex: :cowlib, repo: "hexpm", optional: false]}], "hexpm", "3afdccb7"},\n'
  + '  "corp_lib": {:hex, :corp_lib, "0.3.0", "aa11", [:mix], [], "hexpm:corp", "bb22"},\n'
  + '  "old": {:hex, :old, "1.0.0", "cc33"},\n'
  + '  "phoenix": {:git, "https://github.com/phoenixframework/phoenix.git", "abc123", [branch: "main"]},\n'
  + "}\n";

test("parsers read the locked versions of the JVM, Ruby, PHP, .NET, Dart, Swift, and Elixir ecosystems", () => {
  const at = (list) => list.map((p) => `${p.name}@${p.version}`);
  const pom = pomXml(POM);
  assert.deepEqual(at(pom), ["org.a:lib@1.2.3", "junit:junit@4.13.2", "org.a:jar@1.0"]);
  assert.deepEqual(pom.map((p) => [p.direct, p.dev, p.source]), [[true, false, ""], [true, true, ""], [true, false, "system"]]);
  const gradle = gradleLock("# This is a Gradle generated file for dependency locking.\ncom.google.guava:guava:32.1.3-jre=compileClasspath,runtimeClasspath\njunit:junit:4.13.2=testCompileClasspath,testRuntimeClasspath\nempty=annotationProcessor\n");
  assert.deepEqual(gradle.map((p) => `${p.name}@${p.version}:${p.dev}`), ["com.google.guava:guava@32.1.3-jre:false", "junit:junit@4.13.2:true"]);
  assert.deepEqual(at(gradleLock("org.x:y:1.0\n")), ["org.x:y@1.0"], "the per-configuration lockfile of Gradle 6 has no configuration list");
  const gems = gemfileLock(GEMFILE_LOCK);
  assert.deepEqual(gems.map((p) => `${p.name}@${p.version}:${p.direct}`), ["gitgem@0.1.0:true", "local@0.2.0:false", "nokogiri@1.16.0:true", "racc@1.7.3:false", "rack@3.0.8:true", "inhouse@2.0.0:false"]);
  assert.deepEqual(at(composerLock(COMPOSER_LOCK)), ["monolog/monolog@3.5.0", "corp/private@1.0.0", "corp/local@dev-main", "a/branch@dev-main", "phpunit/phpunit@10.5.0"]);
  assert.equal(composerLock(COMPOSER_LOCK).find((p) => p.name === "phpunit/phpunit").dev, true);
  assert.deepEqual(nugetLock(NUGET_LOCK).map((p) => `${p.name}@${p.version}:${p.direct}`), ["Newtonsoft.Json@13.0.1:true", "System.Memory@4.5.5:false", "Newtonsoft.Json@13.0.1:true"]);
  const pub = pubspecLock(PUBSPEC_LOCK);
  assert.deepEqual(pub.map((p) => `${p.name}@${p.version}:${p.direct}:${p.dev}`), ["async@2.11.0:false:false", "http@1.1.0:true:false", "lints@3.0.0:true:true", "mine@0.0.1:true:false", "flutter@0.0.0:true:false", "corp@1.0.0:false:false"]);
  assert.equal(pub[0].source, "hosted https://pub.dev");
  assert.deepEqual(packageResolved(RESOLVED_V2).map((p) => `${p.name}@${p.version}:${p.unreleased}`), ["github.com/Alamofire/Alamofire@5.8.1:false", "github.com/corp/branchy@b2:true", "git.corp.example/ios/inhouse@1.0.0:false", "/Users/x/local@d4:true"]);
  assert.deepEqual(at(packageResolved(RESOLVED_V1)), ["github.com/apple/swift-nio@2.62.0"]);
  assert.deepEqual(mixLock(MIX_LOCK).map((p) => `${p.name}@${p.version} ${p.source}`), ["cowboy@2.10.0 hex hexpm", "corp_lib@0.3.0 hex hexpm:corp", "old@1.0.0 hex hexpm", "phoenix@abc123 git https://github.com/phoenixframework/phoenix.git"]);
});

test("the private rules of the JVM, Ruby, PHP, .NET, Dart, Swift, and Elixir ecosystems", () => {
  const privateOf = (files, args = []) => {
    const { packages } = collect(parseArgs(["--repo", repoWith(files), "--out", "/tmp/x", ...args]));
    return Object.fromEntries(packages.map((p) => [`${p.ecosystem} ${p.name}`, Boolean(p.private)]));
  };
  assert.deepEqual(privateOf({ "pom.xml": POM }), { "maven org.a:lib": false, "maven junit:junit": false, "maven org.a:jar": true });
  const corpRepo = POM.replace("<dependencies>", "<repositories><repository><id>corp</id><url>https://maven.corp.example/repo</url></repository></repositories><dependencies>");
  assert.equal(Object.values(privateOf({ "pom.xml": corpRepo })).every(Boolean), true, "a pom.xml repository that is not Maven Central");
  const central = POM.replace("<dependencies>", "<repositories><repository><url>https://repo1.maven.org/maven2/</url></repository></repositories>"
    + "<distributionManagement><repository><url>https://maven.corp.example/releases</url></repository></distributionManagement><dependencies>");
  assert.equal(privateOf({ "pom.xml": central })["maven org.a:lib"], false, "Maven Central and a distributionManagement URL");
  assert.equal(privateOf({ "pom.xml": POM, ".mvn/settings.xml": "<settings><mirrors><mirror><url>https://nexus.corp.example/</url></mirror></mirrors></settings>" })["maven org.a:lib"], true);
  const lock = "com.google.guava:guava:32.1.3-jre=compileClasspath\n";
  assert.deepEqual(privateOf({ "gradle.lockfile": lock, "build.gradle": "repositories {\n  mavenCentral()\n}\n" }), { "maven com.google.guava:guava": false });
  assert.deepEqual(privateOf({ "gradle.lockfile": lock, "build.gradle.kts": "repositories {\n  maven(\"https://repo.maven.apache.org/maven2/\")\n}\n" }), { "maven com.google.guava:guava": false });
  assert.deepEqual(privateOf({ "gradle.lockfile": lock, "settings.gradle": "dependencyResolutionManagement { repositories { mavenCentral(); maven { url 'https://artifactory.corp.example/libs' } } }\n" }), { "maven com.google.guava:guava": true });
  assert.deepEqual(privateOf({ "buildscript-gradle.lockfile": lock, "build.gradle": "repositories { google() }\n" }), { "maven com.google.guava:guava": true });
  assert.deepEqual(privateOf({ "gradle.lockfile": lock }), { "maven com.google.guava:guava": true }, "no visible repositories block");
  assert.deepEqual(privateOf({ "Gemfile.lock": GEMFILE_LOCK }), { "rubygems gitgem": true, "rubygems local": true, "rubygems nokogiri": false, "rubygems racc": false, "rubygems rack": false, "rubygems inhouse": true });
  assert.deepEqual(privateOf({ "composer.lock": COMPOSER_LOCK }), { "packagist monolog/monolog": false, "packagist corp/private": true, "packagist corp/local": true, "packagist a/branch": true, "packagist phpunit/phpunit": false });
  assert.deepEqual(privateOf({ "packages.lock.json": NUGET_LOCK }), { "nuget Newtonsoft.Json": false, "nuget System.Memory": false });
  const nugetConfig = (url) => `<configuration><packageSources><clear /><add key="a" value="${url}" /></packageSources><config><add key="globalPackagesFolder" value="pkgs" /></config></configuration>`;
  assert.deepEqual(privateOf({ "packages.lock.json": NUGET_LOCK, "NuGet.Config": nugetConfig("https://api.nuget.org/v3/index.json") }), { "nuget Newtonsoft.Json": false, "nuget System.Memory": false });
  assert.deepEqual(privateOf({ "packages.lock.json": NUGET_LOCK, "src/nuget.config": nugetConfig("https://pkgs.dev.azure.com/corp/_packaging/feed/nuget/v3/index.json") }), { "nuget Newtonsoft.Json": true, "nuget System.Memory": true });
  assert.deepEqual(privateOf({ "pubspec.lock": PUBSPEC_LOCK }), { "pub async": false, "pub http": false, "pub lints": false, "pub mine": true, "pub flutter": true, "pub corp": true });
  assert.deepEqual(privateOf({ "Package.resolved": RESOLVED_V2 }), { "swift github.com/Alamofire/Alamofire": false, "swift github.com/corp/branchy": true, "swift git.corp.example/ios/inhouse": true, "swift /Users/x/local": true });
  assert.equal(privateOf({ "Package.resolved": RESOLVED_V2 }, ["--public-host", "git.corp.example"])["swift git.corp.example/ios/inhouse"], false);
  assert.equal(privateOf({ "Package.resolved": RESOLVED_V2 }, ["--private", "github.com/Alamofire/"])["swift github.com/Alamofire/Alamofire"], true);
  assert.deepEqual(privateOf({ "mix.lock": MIX_LOCK }), { "hex cowboy": false, "hex corp_lib": true, "hex old": false, "hex phoenix": true });
});

test("the manifests name the direct and dev dependencies of Composer, Gradle, and Mix", () => {
  const { packages } = collect(parseArgs(["--repo", repoWith({
    "composer.json": JSON.stringify({ require: { "monolog/monolog": "^3" }, "require-dev": { "phpunit/phpunit": "^10" } }),
    "composer.lock": COMPOSER_LOCK,
    "build.gradle": "repositories { mavenCentral() }\ndependencies {\n  implementation 'com.google.guava:guava:32.1.3-jre'\n  testImplementation(\"junit:junit:4.13.2\")\n}\n",
    "gradle.lockfile": "com.google.guava:guava:32.1.3-jre=compileClasspath\njunit:junit:4.13.2=testCompileClasspath\norg.checkerframework:checker-qual:3.37.0=compileClasspath\n",
    "mix.exs": "defp deps do\n  [\n    {:cowboy, \"~> 2.10\"},\n    {:credo, \"~> 1.7\", only: [:dev, :test]}\n  ]\nend\n",
    "mix.lock": MIX_LOCK.replace('  "old"', '  "credo": {:hex, :credo, "1.7.1", "dd44", [:mix], [], "hexpm", "ee55"},\n  "old"'),
  }), "--out", "/tmp/x"]));
  const flags = Object.fromEntries(packages.map((p) => [p.name, `${p.direct}:${p.dev}`]));
  assert.equal(flags["monolog/monolog"], "true:false");
  assert.equal(flags["phpunit/phpunit"], "true:true");
  assert.equal(flags["com.google.guava:guava"], "true:false");
  assert.equal(flags["junit:junit"], "true:true");
  assert.equal(flags["org.checkerframework:checker-qual"], "false:false");
  assert.equal(flags.cowboy, "true:false");
  assert.equal(flags.credo, "true:true");
});

test("the registry lookups of the new ecosystems", async () => {
  const asked = [];
  const reply = { "maven-metadata.xml": "<metadata><versioning><latest>2.0-SNAPSHOT</latest><release>1.9</release></versioning></metadata>", "latest.json": { version: "3.1.0" },
    "p2/monolog/monolog.json": { packages: { "monolog/monolog": [{ version: "v4.0.0-RC1", dist: { url: "https://x/rc" } }, { version: "v3.6.0", dist: { url: "https://x/360" } }, { version: "v3.5.0" }] } },
    "index.json": { versions: ["13.0.1", "13.0.4-beta1", "13.0.3"] }, "api/packages/http": { latest: { version: "1.2.0" } }, "api/packages/http/versions/1.1.0": { archive_url: "https://pub.dev/api/archives/http-1.1.0.tar.gz" },
    "api/packages/cowboy": { latest_stable_version: "2.12.0" } };
  const fakeFetch = async (url) => {
    asked.push(url);
    const key = Object.keys(reply).find((k) => url.endsWith(k));
    if (!key) return { ok: false, status: 404 };
    return { ok: true, status: 200, json: async () => reply[key], text: async () => reply[key] };
  };
  const ask = (ecosystem, name, version = "1.0.0") => latest(fakeFetch, { ecosystem, name, version });
  assert.equal(await ask("maven", "org.a:lib"), "1.9");
  assert.equal(asked.pop(), "https://repo1.maven.org/maven2/org/a/lib/maven-metadata.xml");
  assert.equal(await ask("rubygems", "rack"), "3.1.0");
  assert.equal(await ask("packagist", "monolog/monolog"), "3.6.0");
  assert.equal(await ask("nuget", "Newtonsoft.Json"), "13.0.3");
  assert.equal(asked.pop(), "https://api.nuget.org/v3-flatcontainer/newtonsoft.json/index.json");
  assert.equal(await ask("pub", "http"), "1.2.0");
  assert.equal(await ask("hex", "cowboy"), "2.12.0");
  assert.equal(await ask("swift", "github.com/a/b"), null);
  asked.length = 0;
  const where = async (ecosystem, name, version) => archiveUrl(fakeFetch, { ecosystem, name, version });
  assert.deepEqual(await where("maven", "org.a:lib", "1.2.3"), { url: "https://repo1.maven.org/maven2/org/a/lib/1.2.3/lib-1.2.3-sources.jar", kind: "zip" });
  assert.deepEqual(await where("rubygems", "rack", "3.0.8"), { url: "https://rubygems.org/downloads/rack-3.0.8.gem", kind: "tar", inner: "data.tar.gz" });
  assert.deepEqual(await where("hex", "cowboy", "2.10.0"), { url: "https://repo.hex.pm/tarballs/cowboy-2.10.0.tar", kind: "tar", inner: "contents.tar.gz" });
  assert.deepEqual(await where("nuget", "Newtonsoft.Json", "13.0.1"), { url: "https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg", kind: "zip" });
  assert.deepEqual(await where("pub", "http", "1.1.0"), { url: "https://pub.dev/api/archives/http-1.1.0.tar.gz", kind: "tgz" });
  assert.deepEqual(await where("packagist", "monolog/monolog", "3.5.0"), { url: "https://x/360", kind: "zip" }, "a minified p2 version keeps the dist of the version before it");
  assert.equal(await where("swift", "github.com/a/b", "1.0.0"), null);
  assert.deepEqual(asked, ["https://pub.dev/api/packages/http/versions/1.1.0", "https://repo.packagist.org/p2/monolog/monolog.json"], "only pub and packagist ask an API before the archive");
});

test("a .gem archive is unpacked from its inner data.tar.gz", async () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "scan-gem-"));
  fs.mkdirSync(path.join(work, "src", "lib"), { recursive: true });
  fs.writeFileSync(path.join(work, "src", "lib", "rack.rb"), "module Rack; end\n");
  spawnSync("tar", ["-czf", "data.tar.gz", "-C", "src", "lib"], { cwd: work });
  spawnSync("tar", ["-cf", "rack.gem", "data.tar.gz"], { cwd: work });
  const gem = fs.readFileSync(path.join(work, "rack.gem"));
  const repo = repoWith({ "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.8)\n\nDEPENDENCIES\n  rack\n" });
  const sources = path.join(work, "sources");
  const fakeFetch = async (url) => (url === "https://rubygems.org/downloads/rack-3.0.8.gem"
    ? { ok: true, status: 200, arrayBuffer: async () => gem.buffer.slice(gem.byteOffset, gem.byteOffset + gem.length) } : { ok: false, status: 404 });
  assert.equal(await run(parseArgs(["--repo", repo, "--out", path.join(work, "out"), "--fetch-sources", sources, "--fetch-package", "rack", "--yes"]), fakeFetch), 0);
  assert.equal(fs.readFileSync(path.join(sources, "rubygems-rack-3.0.8", "lib", "rack.rb"), "utf8"), "module Rack; end\n");
  assert.deepEqual(fs.readdirSync(path.join(sources, "rubygems-rack-3.0.8")), ["lib"]);
});

test("private packages are never in the public set", () => {
  const repo = repoWith({
    ".npmrc": "@corp:registry=https://npm.corp.example/\n",
    "package.json": JSON.stringify({ dependencies: { "@corp/x": "1", left: "1" }, devDependencies: { tooling: "1" } }),
    "pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n\n  '@corp/x@1.0.0':\n    resolution: {}\n  left@1.0.0:\n    resolution: {}\n  tooling@2.0.0:\n    resolution: {}\n",
    "go.mod": "module m\n\ngo 1.22\n\nrequire (\n\tgo.corp.example/lib v1.0.0\n\tgithub.com/a/b v1.0.0\n)\n",
    "Cargo.lock": '[[package]]\nname = "inhouse"\nversion = "0.1.0"\nsource = "registry+https://crates.corp.example/index"\n',
  });
  const { packages } = collect(parseArgs(["--repo", repo, "--out", "/tmp/x", "--private", "left"]));
  const priv = Object.fromEntries(packages.map((p) => [p.name, Boolean(p.private)]));
  assert.deepEqual(priv, { "@corp/x": true, left: true, tooling: false, stdlib: true, "go.corp.example/lib": true, "github.com/a/b": false, inhouse: true });
  assert.equal(packages.find((p) => p.name === "tooling").dev, true);
});

test("without --yes nothing is sent; with it, only public packages are sent and the report lists advisories", async () => {
  const repo = repoWith({
    ".npmrc": "@corp:registry=https://npm.corp.example/\n",
    "package.json": JSON.stringify({ dependencies: { "@corp/x": "1", vuln: "1" } }),
    "pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n\n  '@corp/x@1.0.0':\n    resolution: {}\n  vuln@1.0.0:\n    resolution: {}\n",
  });
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "scan-out-"));
  const sent = [];
  const fakeFetch = async (url, init = {}) => {
    sent.push({ url, body: init.body || "" });
    if (url.endsWith("/querybatch")) {
      const q = JSON.parse(init.body).queries;
      return { ok: true, status: 200, json: async () => ({ results: q.map((x) => (x.package.name === "vuln" ? { vulns: [{ id: "GHSA-x" }] } : {})) }) };
    }
    return { ok: true, status: 200, json: async () => ({ id: "GHSA-x", summary: "bad", affected: [{ package: { name: "vuln" }, ranges: [{ events: [{ introduced: "0" }, { fixed: "1.0.1" }] }] }] }) };
  };
  assert.equal(await run(parseArgs(["--repo", repo, "--out", out, "--advisories"]), fakeFetch), EXIT.notApproved);
  assert.equal(sent.length, 0);
  assert.equal(await run(parseArgs(["--repo", repo, "--out", out, "--advisories", "--yes"]), fakeFetch), 0);
  assert.ok(sent.every((s) => !s.body.includes("@corp")), "a private name was sent");
  const result = JSON.parse(fs.readFileSync(path.join(out, "deps.json"), "utf8"));
  assert.deepEqual(result.advisories.map((a) => [a.id, a.package, a.fixed[0]]), [["GHSA-x", "vuln", "1.0.1"]]);
  assert.match(fs.readFileSync(path.join(out, "deps.md"), "utf8"), /An advisory is not a finding/);
});

test("the Go of a Dockerfile image replaces the go.mod minimum", () => {
  const repo = repoWith({ "go.mod": "module m\n\ngo 1.22\n", "Dockerfile": "FROM docker.io/library/golang:1.27.3 AS build\nFROM debian\n" });
  const std = collect(parseArgs(["--repo", repo, "--out", "/tmp/x"])).packages.find((p) => p.name === "stdlib");
  assert.deepEqual([std.version, std.go_mod, std.from, std.private], ["1.27.3", "1.22", "Dockerfile", null]);
});

const BUN_LOCK = `{
  // a comment
  "lockfileVersion": 1,
  "workspaces": {
    "": { "name": "root", "dependencies": { "jose": "^5.0.0", }, },
    "packages/app": { "name": "@corp/app", "version": "0.1.0", },
  },
  "packages": {
    "@corp/app": ["@corp/app@workspace:packages/app"],

    "jose": ["jose@5.9.6", "", {}, "sha512-x"],

    "@types/node": ["@types/node@22.0.0", "", { "dependencies": { "undici-types": "~6" } }, "sha512-y"],

    "left": ["left@github:corp/left#abc123", { "dependencies": {} }, "corp-left-abc123"],

    "inhouse": ["inhouse@1.0.0", "https://npm.corp.example/", {}, "sha512-z"],

    "@types/node/undici-types": ["undici-types@6.19.8", "", {}, "sha512-w"],
  }
}
`;

test("bun.lock: the text lockfile of Bun, with comments and trailing commas; a binary bun.lockb is named as not read", () => {
  assert.deepEqual(bunLock(BUN_LOCK).map((p) => `${p.name}@${p.version}`), ["@corp/app@workspace:packages/app", "jose@5.9.6", "@types/node@22.0.0", "left@github:corp/left#abc123", "inhouse@1.0.0", "undici-types@6.19.8"]);
  const repo = repoWith({ "package.json": JSON.stringify({ dependencies: { jose: "^5.0.0" } }), "bun.lock": BUN_LOCK, "old/bun.lockb": Buffer.from([0x23, 0x21, 0x2f, 0x00, 0xff, 0x01]) });
  const result = collect(parseArgs(["--repo", repo, "--out", "/tmp/x"]));
  const priv = Object.fromEntries(result.packages.map((p) => [p.name, p.private]));
  assert.deepEqual(priv, { "@corp/app": "not a registry version", jose: null, "@types/node": null, left: "not a registry version", inhouse: "resolved from another source", "undici-types": null });
  assert.equal(result.packages.find((p) => p.name === "jose").direct, true);
  assert.deepEqual(result.lockfiles.map((l) => [l.file, l.packages === undefined ? "error" : l.packages]), [["bun.lock", 6], ["old/bun.lockb", "error"]]);
  const md = render({ ...result, advisories: null, outdated: null, sizes: null, sources: null, errors: [] });
  assert.match(md, /`old\/bun\.lockb` \(not read: binary bun\.lockb is not readable/);
});

test("--sizes asks the registry for the size of each named package and downloads nothing; npm sizes come from the version metadata", async () => {
  const repo = repoWith({ "package.json": JSON.stringify({ dependencies: { jose: "^5.0.0" } }), "bun.lock": BUN_LOCK });
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "scan-sizes-"));
  const asked = [];
  // Registry JSON of the version metadata: jose has dist.unpackedSize; undici-types has none, and its tarball HEAD gives a
  // Content-Length; @types/node has neither (the npm registry sends no Content-Length for a HEAD of a tarball).
  const metadata = {
    "https://registry.npmjs.org/jose/5.9.6": { name: "jose", version: "5.9.6", dist: { tarball: "https://registry.npmjs.org/jose/-/jose-5.9.6.tgz", fileCount: 300, unpackedSize: 250000 } },
    "https://registry.npmjs.org/undici-types/6.19.8": { name: "undici-types", version: "6.19.8", dist: { tarball: "https://registry.npmjs.org/undici-types/-/undici-types-6.19.8.tgz" } },
    "https://registry.npmjs.org/@types/node/22.0.0": { name: "@types/node", version: "22.0.0", dist: {} },
  };
  const fakeFetch = async (url, init = {}) => {
    asked.push(`${init.method || "GET"} ${url}`);
    if (metadata[url]) return { ok: true, status: 200, json: async () => metadata[url] };
    const length = url.includes("/undici-types/") ? "123456" : null;
    return { ok: true, status: 200, headers: { get: (h) => (h === "content-length" ? length : null) } };
  };
  const names = ["jose", "@types/node", "undici-types"].flatMap((n) => ["--fetch-package", n]);
  assert.throws(() => parseArgs(["--repo", repo, "--out", out, "--sizes"]), /--sizes needs --fetch-package/);
  assert.equal(await run(parseArgs(["--repo", repo, "--out", out, "--sizes", ...names]), fakeFetch), EXIT.notApproved);
  assert.equal(asked.length, 0);
  assert.equal(await run(parseArgs(["--repo", repo, "--out", out, "--sizes", ...names, "--yes"]), fakeFetch), 0);
  assert.deepEqual(asked.sort(), ["GET https://registry.npmjs.org/@types/node/22.0.0", "GET https://registry.npmjs.org/jose/5.9.6", "GET https://registry.npmjs.org/undici-types/6.19.8",
    "HEAD https://registry.npmjs.org/@types/node/-/node-22.0.0.tgz", "HEAD https://registry.npmjs.org/undici-types/-/undici-types-6.19.8.tgz"]);
  const result = JSON.parse(fs.readFileSync(path.join(out, "deps.json"), "utf8"));
  assert.deepEqual(result.sizes, { "npm jose 5.9.6": 250000, "npm @types/node 22.0.0": null, "npm undici-types 6.19.8": 123456 });
  assert.equal(result.sources, null);
  assert.match(fs.readFileSync(path.join(out, "deps.md"), "utf8"), /- npm jose 5\.9\.6: 244 KB\n- npm @types\/node 22\.0\.0: size unknown\n- npm undici-types 6\.19\.8: 121 KB/);
});

test("the packages of the repository itself are not dependencies: not listed, not sent, named in own", () => {
  const repo = repoWith({
    "Cargo.toml": '[package]\nname = "my-jwt"\nhomepage = "https://example.com/my-jwt"\n\n[dependencies]\nring = "0.17"\n',
    "Cargo.lock": '[[package]]\nname = "my-jwt"\nversion = "1.0.0"\n\n[[package]]\nname = "ring"\nversion = "0.17.8"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
    "web/package.json": JSON.stringify({ name: "@acme/web", dependencies: { jose: "^5.0.0" } }),
    "web/package-lock.json": JSON.stringify({ packages: { "": { name: "@acme/web", version: "2.0.0" }, "node_modules/@acme/web": { version: "2.0.0", resolved: "https://registry.npmjs.org/@acme/web/-/web-2.0.0.tgz" }, "node_modules/jose": { version: "5.9.6", resolved: "https://registry.npmjs.org/jose/-/jose-5.9.6.tgz" } } }),
    "py/pyproject.toml": '[project]\nname = "My_Tool"\ndependencies = ["requests>=2"]\n',
    "py/uv.lock": '[[package]]\nname = "my-tool"\nversion = "0.1.0"\nsource = { editable = "." }\n\n[[package]]\nname = "requests"\nversion = "2.32.0"\nsource = { registry = "https://pypi.org/simple" }\n',
    "go.mod": "module example.com/acme/svc\n\ngo 1.22\n\nrequire (\n\texample.com/acme/svc/api v0.0.0\n\tgithub.com/coreos/go-oidc v2.2.1+incompatible\n)\n",
    "testdata/fixture/package.json": JSON.stringify({ name: "jose" }),
  });
  const result = collect(parseArgs(["--repo", repo, "--out", os.tmpdir()]));
  assert.deepEqual(result.packages.filter((p) => p.name !== "stdlib").map((p) => `${p.ecosystem} ${p.name}`).sort(), ["cargo ring", "go example.com/acme/svc/api", "go github.com/coreos/go-oidc", "npm jose", "pypi requests"]);
  assert.deepEqual(result.own, ["cargo my-jwt", "npm @acme/web", "pypi my-tool"], "a manifest in testdata names no package of this repository");
  assert.equal(result.lockfiles.find((l) => l.file === "Cargo.lock").packages, 2, "the count of the lockfile is not a gap");
});

test("package-lock dev flags: a package that only development dependencies need is dev; one production use in any lockfile makes it production", () => {
  const lock = (pkgs) => JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "app" }, ...pkgs } });
  const repo = repoWith({
    "package-lock.json": lock({ "node_modules/jose": { version: "5.0.0" }, "node_modules/vitest": { version: "1.0.0", dev: true }, "node_modules/ms": { version: "2.1.3", dev: true } }),
    "tool/package-lock.json": lock({ "node_modules/ms": { version: "2.1.3" } }),
  });
  const { packages } = collect(parseArgs(["--repo", repo, "--out", os.tmpdir()]));
  const dev = Object.fromEntries(packages.map((p) => [p.name, p.dev]));
  assert.deepEqual(dev, { jose: false, vitest: true, ms: false });
});

test("the parser lists name the kind of a locked package; a Go module below an entry matches it", () => {
  const { parserKind, importName } = require("./parsers.cjs");
  assert.equal(parserKind("npm", "fast-xml-parser"), "XML");
  assert.equal(parserKind("go", "github.com/caddyserver/caddy/v2"), "URL, path, and request parsers");
  assert.equal(parserKind("go", "github.com/caddyserver/caddyx"), null, "a prefix of a name is not a module below it");
  assert.equal(parserKind("nuget", "yamldotnet"), "YAML");
  assert.equal(parserKind("npm", "left-pad"), null);
  assert.equal(importName("pypi", "PyYAML"), "yaml");
  assert.equal(importName("cargo", "quick-xml"), "quick_xml");
});

test("a blocked network is named as a warning and an error, not read as no advisories; a git that cannot start is named", async () => {
  const repo = repoWith({ "package.json": JSON.stringify({ dependencies: { vuln: "1" } }), "pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n\n  vuln@1.0.0:\n    resolution: {}\n" });
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "scan-out-"));
  const blocked = async () => { throw Object.assign(new TypeError("fetch failed"), { cause: Object.assign(new Error("getaddrinfo ENOTFOUND api.osv.dev"), { code: "ENOTFOUND" }) }); };
  const written = [];
  const write = process.stderr.write;
  process.stderr.write = (text) => { written.push(String(text)); return true; };
  let code;
  try { code = await run(parseArgs(["--repo", repo, "--out", out, "--advisories", "--yes"]), blocked); } finally { process.stderr.write = write; }
  assert.equal(code, EXIT.unavailable);
  assert.ok(written.some((l) => /WARNING: the network is blocked or not reachable \(ENOTFOUND for api\.osv\.dev\)/.test(l)), written.join(""));
  assert.match(JSON.parse(fs.readFileSync(path.join(out, "deps.json"), "utf8")).errors[0], /^network blocked or not reachable \(ENOTFOUND for api\.osv\.dev\)$/);
  // git: a process that did not start (EPERM) is warned; a git that ran and failed is not.
  const { gitStartWarning } = require("../unit-review/plan-units.cjs");
  written.length = 0;
  process.stderr.write = (text) => { written.push(String(text)); return true; };
  try {
    assert.equal(gitStartWarning(Object.assign(new Error("spawnSync git EPERM"), { code: "EPERM", syscall: "spawnSync git" }), "advise"), true);
    assert.equal(gitStartWarning(Object.assign(new Error("Command failed"), { status: 128 }), "advise"), false);
  } finally { process.stderr.write = write; }
  assert.equal(written.length, 1);
  assert.match(written[0], /^advise: WARNING: git could not start \(EPERM spawnSync git\): the harness sandbox can block it\./);
});

test("jsonc handles comments after trailing commas, preserves token separation, and rejects unterminated comments", () => {
  const { jsonc } = require("./scan-deps.cjs");
  assert.deepEqual(jsonc('{\n  "a": 1, // line comment\n}\n'), { a: 1 });
  assert.deepEqual(jsonc('{\r\n  "a": 1, // crlf line comment\r\n}\r\n'), { a: 1 });
  assert.deepEqual(jsonc('{ "a": 1, /* block */ }'), { a: 1 });
  assert.deepEqual(jsonc('[1, /* block */ ]'), [1]);
  assert.deepEqual(jsonc('[\n  1, // comment\n]\n'), [1]);
  assert.deepEqual(jsonc('{ "u": "https://example.com/*not*/, //still string", /* c */ }'), { u: "https://example.com/*not*/, //still string" });
  assert.throws(() => jsonc("[1/* note */2]"), SyntaxError);
  assert.throws(() => jsonc("[1,,]"), SyntaxError);
  assert.throws(() => jsonc('{"a": 1 /* unterminated'), SyntaxError);
});

test(".npmrc registry checks match only the public registry.npmjs.org origin", () => {
  const yarn = '# yarn lockfile v1\n\n"@corp/pkg@^1.0.0":\n  version "1.0.0"\n\nlodash@^4.17.21:\n  version "4.17.21"\n';
  for (const reg of [
    "https://registry.npmjs.org.corp.internal/",
    "https://artifactory.corp.internal/registry.npmjs.org/",
    "https://npm.corp.internal/?mirror=registry.npmjs.org",
    "https://user:pass@registry.npmjs.org/",
    "http://registry.npmjs.org/",
  ]) {
    const repoGlobal = repoWith({ ".npmrc": `registry=${reg}\n`, "yarn.lock": yarn });
    const resGlobal = collect(parseArgs(["--repo", repoGlobal, "--out", os.tmpdir()]));
    assert.equal(resGlobal.packages.filter((p) => !p.private).length, 0, `global ${reg} must mark all packages private`);

    const repoScope = repoWith({ ".npmrc": `@corp:registry=${reg}\n`, "yarn.lock": yarn });
    const resScope = collect(parseArgs(["--repo", repoScope, "--out", os.tmpdir()]));
    assert.deepEqual(resScope.packages.filter((p) => !p.private).map((p) => p.name), ["lodash"], `scoped ${reg} must keep @corp private`);
  }
  for (const pub of [
    "https://registry.npmjs.org/",
    "https://REGISTRY.NPMJS.ORG:443/",
    '"https://registry.npmjs.org"',
  ]) {
    const repoPub = repoWith({ ".npmrc": `registry=${pub}\r\n@corp:registry=${pub}\r\n`, "yarn.lock": yarn });
    const resPub = collect(parseArgs(["--repo", repoPub, "--out", os.tmpdir()]));
    assert.deepEqual(resPub.packages.filter((p) => !p.private).map((p) => p.name).sort(), ["@corp/pkg", "lodash"], `public ${pub} must remain public`);
  }
});

test("CRLF lockfiles parse identically to LF lockfiles (pnpm, yarn, Bundler, pubspec, requirements)", () => {
  const toCrlf = (s) => s.replace(/\r?\n/g, "\r\n");
  const pnpm = "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {}\n";
  const yarn = '# yarn lockfile v1\n\nlodash@^4.17.21:\n  version "4.17.21"\n';
  const gem = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.8)\n\nDEPENDENCIES\n  rack\n";
  const pubspec = 'packages:\n  http:\n    dependency: "direct main"\n    source: hosted\n    description:\n      url: "https://pub.dev"\n    version: "1.2.1"\n';
  const req = "requests==2.32.3#inline-comment\n";

  assert.deepEqual(pnpmLock(toCrlf(pnpm)), pnpmLock(pnpm));
  assert.equal(pnpmLock(toCrlf(pnpm)).length, 1);
  assert.deepEqual(yarnLock(toCrlf(yarn)), yarnLock(yarn));
  assert.equal(yarnLock(toCrlf(yarn)).length, 1);
  assert.deepEqual(gemfileLock(toCrlf(gem)), gemfileLock(gem));
  assert.equal(gemfileLock(toCrlf(gem)).length, 1);
  assert.deepEqual(pubspecLock(toCrlf(pubspec)), pubspecLock(pubspec));
  assert.equal(pubspecLock(toCrlf(pubspec)).length, 1);
  assert.deepEqual(requirements(toCrlf(req)), requirements(req));
  assert.equal(requirements(toCrlf(req))[0].version, "2.32.3");

  const repo = repoWith({
    "pnpm-lock.yaml": toCrlf(pnpm),
    "yarn.lock": toCrlf(yarn),
    "Gemfile.lock": toCrlf(gem),
    "gems.locked": toCrlf(gem),
    "pubspec.lock": toCrlf(pubspec),
    "requirements.txt": toCrlf(req),
  });
  const result = collect(parseArgs(["--repo", repo, "--out", os.tmpdir()]));
  assert.deepEqual(
    result.lockfiles.map((l) => [l.file, l.packages]).sort((a, b) => a[0].localeCompare(b[0])),
    [
      ["Gemfile.lock", 1],
      ["gems.locked", 1],
      ["pnpm-lock.yaml", 1],
      ["pubspec.lock", 1],
      ["requirements.txt", 1],
      ["yarn.lock", 1],
    ],
  );
});

// --- fetch hardening: a lockfile is input of the checkout ---

/** Every path below `dir`, relative, found with lstat (no link is followed). */
function tree(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir)) {
    const st = fs.lstatSync(path.join(dir, entry));
    out.push(entry);
    if (st.isDirectory()) out.push(...tree(path.join(dir, entry)).map((e) => path.join(entry, e)));
  }
  return out.sort();
}

const tgzReply = (buf) => ({ ok: true, status: 200, arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length) });

test("a hostile lockfile name or version is not fetched and writes nothing outside --fetch-sources", async () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "scan-escape-"));
  fs.mkdirSync(path.join(work, "pkg", "package"), { recursive: true });
  fs.writeFileSync(path.join(work, "pkg", "package", "index.js"), "x\n");
  spawnSync("tar", ["-czf", path.join(work, "pkg.tgz"), "-C", path.join(work, "pkg"), "package"]);
  const tgz = fs.readFileSync(path.join(work, "pkg.tgz"));
  fs.rmSync(path.join(work, "pkg"), { recursive: true });
  fs.rmSync(path.join(work, "pkg.tgz"));
  const hostile = { a: ["a", "1.0.0/../../../escape"], b: ["..", "1.0.0"], c: ["%2e%2e", "1.0.0"], d: ["x\\..\\..\\y", "1.0.0"], e: ["@s/../../z", "1.0.0"] };
  const lock = { lockfileVersion: 3, packages: Object.fromEntries(Object.entries(hostile).map(([k, [name, version]]) => [`node_modules/${k}`, { name, version }])) };
  const repo = repoWith({ "package-lock.json": JSON.stringify(lock) });
  const sources = path.join(work, "a", "b", "sources");
  const asked = [];
  const fakeFetch = async (url, init = {}) => {
    asked.push(url);
    if (url.endsWith("/querybatch")) return { ok: true, status: 200, json: async () => ({ results: JSON.parse(init.body).queries.map(() => ({ vulns: [{ id: "GHSA-x" }] })) }) };
    if (url.includes("api.osv.dev")) return { ok: true, status: 200, json: async () => ({ id: "GHSA-x", affected: [] }) };
    return tgzReply(tgz);
  };
  const names = Object.values(hostile).map(([n]) => n);
  // --fetch-package
  const out1 = fs.mkdtempSync(path.join(os.tmpdir(), "scan-out-"));
  assert.equal(await run(parseArgs(["--repo", repo, "--out", out1, "--fetch-sources", sources, ...names.flatMap((n) => ["--fetch-package", n]), "--yes"]), fakeFetch), 0);
  const r1 = JSON.parse(fs.readFileSync(path.join(out1, "deps.json"), "utf8")).sources;
  assert.equal(r1.failed.length, names.length);
  assert.ok(r1.failed.every((f) => /: unsafe name or version$/.test(f)), r1.failed.join("\n"));
  assert.deepEqual(asked, [], "no request for an unsafe package");
  // --advisories with --fetch-sources
  const out2 = fs.mkdtempSync(path.join(os.tmpdir(), "scan-out-"));
  assert.equal(await run(parseArgs(["--repo", repo, "--out", out2, "--advisories", "--fetch-sources", sources, "--yes"]), fakeFetch), 0);
  const r2 = JSON.parse(fs.readFileSync(path.join(out2, "deps.json"), "utf8")).sources;
  assert.ok(r2.failed.length === names.length && r2.failed.every((f) => /: unsafe name or version$/.test(f)), r2.failed.join("\n"));
  assert.ok(asked.every((u) => u.includes("api.osv.dev")), asked.join("\n"));
  assert.deepEqual(tree(work), ["a", path.join("a", "b"), path.join("a", "b", "sources")], "a file outside --fetch-sources");
});

test("registry URLs encode each part and keep the real shapes", async () => {
  const asked = [];
  const fakeFetch = async (url) => { asked.push(url); return { ok: true, status: 200, json: async () => ({ latest: "1", Version: "v1", urls: [{ packagetype: "sdist", url: "https://files/x.tar.gz" }] }) }; };
  const where = (ecosystem, name, version) => archiveUrl(fakeFetch, { ecosystem, name, version });
  assert.equal((await where("npm", "@types/node", "20.0.0")).url, "https://registry.npmjs.org/@types/node/-/node-20.0.0.tgz");
  assert.equal((await where("npm", "left-pad", "1.3.0")).url, "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz");
  assert.equal((await where("go", "github.com/Azure/go-sdk", "v1.2.3")).url, "https://proxy.golang.org/github.com/!azure/go-sdk/@v/v1.2.3.zip");
  assert.equal((await where("maven", "org.a:lib", "1.2.3")).url, "https://repo1.maven.org/maven2/org/a/lib/1.2.3/lib-1.2.3-sources.jar");
  assert.equal((await where("cargo", "serde", "1.0.0+build.1")).url, "https://static.crates.io/crates/serde/serde-1.0.0%2Bbuild.1.crate");
  await where("pypi", "foo", "1!2.0");
  assert.equal(asked.pop(), "https://pypi.org/pypi/foo/1!2.0/json", "a PEP 440 epoch");
  await latest(fakeFetch, { ecosystem: "npm", name: "@types/node", version: "20.0.0" });
  assert.equal(asked.pop(), "https://registry.npmjs.org/-/package/@types%2Fnode/dist-tags");
  await latest(fakeFetch, { ecosystem: "go", name: "golang.org/x/net", version: "v0.1.0" });
  assert.equal(asked.pop(), "https://proxy.golang.org/golang.org/x/net/@latest");
  asked.length = 0;
  const bad = [["npm", "@a/b/c", "1.0.0"], ["npm", "a/b", "1.0.0"], ["npm", "..", "1.0.0"], ["npm", "%2e%2e", "1.0.0"], ["npm", "a\\b", "1.0.0"], ["npm", "a b", "1.0.0"],
    ["npm", "a?b", "1.0.0"], ["npm", "a#b", "1.0.0"], ["npm", "a\u0000", "1.0.0"], ["go", "/github.com/a", "v1.0.0"], ["go", "github.com//a", "v1.0.0"], ["go", "github.com/a/../b", "v1.0.0"],
    ["packagist", "a/b/c", "1.0.0"], ["maven", "org..a:lib", "1.0"], ["maven", "lib", "1.0"], ["cargo", "a/b", "1.0.0"], ["pypi", "foo", "1.0.0/../../x"], ["pypi", "foo", ".1"],
    ["pypi", "foo", "1.0/x"], ["pypi", "foo", "x".repeat(129)], ["pypi", "foo", "1.0..1"]];
  for (const [ecosystem, name, version] of bad) {
    await assert.rejects(where(ecosystem, name, version), /unsafe name or version/, `${ecosystem} ${name} ${version}`);
    if (ecosystem !== "pypi") await assert.rejects(latest(fakeFetch, { ecosystem, name, version }), /unsafe name/, `${ecosystem} ${name} ${version}`);
  }
  assert.deepEqual(asked, []);
  // latest() does not use the version: a strange version still asks for the latest release, with the name only.
  assert.equal(await latest(fakeFetch, { ecosystem: "pypi", name: "foo", version: "1.0.0/../../x" }), undefined);
  assert.deepEqual(asked, ["https://pypi.org/pypi/foo/json"]);
});

test("an unpacked archive keeps no symbolic link, FIFO, or other special file", async () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "scan-links-"));
  const pkg = path.join(work, "pkg", "package");
  fs.mkdirSync(path.join(pkg, "lib"), { recursive: true });
  fs.writeFileSync(path.join(pkg, "index.js"), "x\n");
  fs.symlinkSync("/etc/passwd", path.join(pkg, "passwd"));
  fs.symlinkSync("../../../outside", path.join(pkg, "lib", "up"));
  fs.symlinkSync("lib", path.join(pkg, "dirlink"));
  assert.equal(spawnSync("mkfifo", [path.join(pkg, "pipe")]).status, 0);
  assert.equal(spawnSync("tar", ["-czf", path.join(work, "x.tgz"), "-C", path.join(work, "pkg"), "package"]).status, 0);
  const tgz = fs.readFileSync(path.join(work, "x.tgz"));
  const repo = repoWith({ "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/@s/x": { version: "1.0.0" } } }) });
  const sources = path.join(work, "sources");
  const asked = [];
  const fakeFetch = async (url) => { asked.push(url); return url === "https://registry.npmjs.org/@s/x/-/x-1.0.0.tgz" ? tgzReply(tgz) : { ok: false, status: 404 }; };
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "scan-out-"));
  assert.equal(await run(parseArgs(["--repo", repo, "--out", out, "--fetch-sources", sources, "--fetch-package", "@s/x", "--yes"]), fakeFetch), 0);
  const result = JSON.parse(fs.readFileSync(path.join(out, "deps.json"), "utf8")).sources;
  assert.deepEqual([result.done, result.failed, result.links_removed], [["npm-_s_x-1.0.0"], [], 4]);
  const unpacked = path.join(sources, "npm-_s_x-1.0.0");
  assert.deepEqual(tree(unpacked), ["package", path.join("package", "index.js"), path.join("package", "lib")]);
  assert.match(fs.readFileSync(path.join(out, "deps.md"), "utf8"), /Links and special files removed: 4\./);
  assert.equal(fs.existsSync(path.join(work, "outside")), false);
});

test("--outdated: a change of the left-most non-zero part is major for Cargo, npm, and Composer; PyPI and the others keep major.minor", async () => {
  const { behindOf } = require("./scan-deps.cjs");
  const cases = [
    ["cargo", "0.12.0", "0.18.1", "major"], ["cargo", "0.0.3", "0.0.4", "major"], ["cargo", "0.12.0", "0.12.5", "patch"], ["cargo", "1.2.0", "1.5.0", "minor"], ["cargo", "1.2.0", "2.0.0", "major"],
    ["npm", "0.4.1", "0.5.0", "major"], ["npm", "0.0.1", "0.0.2", "major"], ["npm", "0.0.1", "0.1.0", "major"], ["npm", "1.0.0", "1.0.1", "patch"],
    ["packagist", "0.3.0", "0.4.0", "major"], ["packagist", "0.0.3", "0.0.4", "major"],
    ["pub", "0.1.2", "0.2.0", "major"], ["pub", "0.0.1", "0.0.2", "patch"],
    ["pypi", "0.12.0", "0.18.0", "minor"], ["pypi", "0.0.3", "0.0.4", "patch"], ["go", "v0.12.0", "v0.18.0", "minor"], ["rubygems", "0.9.0", "1.0.0", "major"],
    ["npm", "1.0.0/../x", "2.0.0", "major"], ["npm", "latest", "2.0.0", "unknown"],
  ];
  for (const [eco, from, to, want] of cases) assert.equal(behindOf(eco, from, to), want, `${eco} ${from} -> ${to}`);
  // In the report: libgit2-sys 0.12 -> 0.18 is major.
  const repo = repoWith({ "Cargo.toml": "[dependencies]\nlibgit2-sys = \"0.12\"\n", "Cargo.lock": "[[package]]\nname = \"libgit2-sys\"\nversion = \"0.12.26+1.3.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n" });
  const fakeFetch = async () => ({ ok: true, status: 200, json: async () => ({ crate: { max_stable_version: "0.18.1+1.9.0" } }) });
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "scan-out-"));
  assert.equal(await run(parseArgs(["--repo", repo, "--out", out, "--outdated", "--yes"]), fakeFetch), 0);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(out, "deps.json"), "utf8")).outdated.map((o) => [o.package, o.behind]), [["libgit2-sys", "major"]]);
});

test("--outdated with a strange locked version asks by name and completes (exit 0)", async () => {
  const repo = repoWith({ "package.json": JSON.stringify({ dependencies: { a: "1" } }), "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/a": { version: "1.0.0/../x" } } }) });
  const asked = [];
  const fakeFetch = async (url) => { asked.push(url); return { ok: true, status: 200, json: async () => ({ latest: "2.0.0" }) }; };
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "scan-out-"));
  assert.equal(await run(parseArgs(["--repo", repo, "--out", out, "--outdated", "--yes"]), fakeFetch), 0);
  assert.deepEqual(asked, ["https://registry.npmjs.org/-/package/a/dist-tags"]);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(out, "deps.json"), "utf8")).outdated.map((o) => o.latest), ["2.0.0"]);
});

const GNU_TAR = /GNU tar/.test(String(spawnSync("tar", ["--version"]).stdout || ""));

// tar --mode is a GNU tar option; bsdtar (macOS) has none.
test("a directory at mode 000 in an archive does not keep its links, also in an existing directory", { skip: !GNU_TAR && "needs GNU tar" }, async () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "scan-mode-"));
  const pkg = path.join(work, "pkg", "package");
  fs.mkdirSync(path.join(pkg, "aa"), { recursive: true });
  fs.writeFileSync(path.join(pkg, "aa", "f.js"), "x\n");
  fs.symlinkSync("/etc/passwd", path.join(pkg, "passwd"));
  fs.symlinkSync("/etc/passwd", path.join(pkg, "aa", "inner"));
  // The archive lists package/aa a second time, at mode 000: tar sets that mode after it unpacks the files.
  const tar = path.join(work, "x.tar");
  assert.equal(spawnSync("tar", ["-cf", tar, "-C", path.join(work, "pkg"), "package"]).status, 0);
  assert.equal(spawnSync("tar", ["-rf", tar, "-C", path.join(work, "pkg"), "--no-recursion", "--mode=000", "package/aa"]).status, 0);
  assert.equal(spawnSync("gzip", [tar]).status, 0);
  const tgz = fs.readFileSync(`${tar}.gz`);
  const repo = repoWith({ "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/m": { version: "1.0.0" }, "node_modules/old": { version: "2.0.0" } } }) });
  const sources = path.join(work, "sources");
  // A directory from an earlier run, with a link and a directory at mode 000.
  const old = path.join(sources, "npm-old-2.0.0");
  fs.mkdirSync(path.join(old, "d"), { recursive: true });
  fs.symlinkSync("/etc/passwd", path.join(old, "d", "passwd"));
  fs.chmodSync(path.join(old, "d"), 0o000);
  const fakeFetch = async (url) => (url === "https://registry.npmjs.org/m/-/m-1.0.0.tgz" ? tgzReply(tgz) : { ok: false, status: 404 });
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "scan-out-"));
  assert.equal(await run(parseArgs(["--repo", repo, "--out", out, "--fetch-sources", sources, "--fetch-package", "m", "--fetch-package", "old", "--yes"]), fakeFetch), 0);
  const result = JSON.parse(fs.readFileSync(path.join(out, "deps.json"), "utf8")).sources;
  assert.deepEqual([result.done.sort(), result.failed, result.links_removed], [["npm-m-1.0.0", "npm-old-2.0.0"], [], 3]);
  assert.deepEqual(tree(path.join(sources, "npm-m-1.0.0")), ["package", path.join("package", "aa"), path.join("package", "aa", "f.js")]);
  assert.deepEqual(tree(old), ["d"]);
});

// --- private registries: an exact public origin, else private ---

const publicNames = (files, args = []) => collect(parseArgs(["--repo", repoWith(files), "--out", os.tmpdir(), ...args])).packages.filter((p) => !p.private).map((p) => p.name).sort();

test("Cargo.lock: only the crates.io sources are public", () => {
  const lock = (source) => `[[package]]\nname = "x"\nversion = "1.0.0"\nsource = "${source}"\n`;
  for (const source of ["registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"]) {
    assert.deepEqual(publicNames({ "Cargo.lock": lock(source) }), ["x"], source);
  }
  for (const source of ["registry+https://cargo.corp.internal/crates.io-index", "sparse+https://index.crates.io.evil.com/", "sparse+https://cargo.corp.internal/index.crates.io/",
    "registry+https://github.com/corp/crates.io-index", "registry+http://github.com/rust-lang/crates.io-index", "sparse+https://user:pw@index.crates.io/",
    "registry+https://github.com/rust-lang/crates.io-index?x=1", "registry+crates.io-index", "git+https://github.com/rust-lang/crates.io-index#abc"]) {
    assert.deepEqual(publicNames({ "Cargo.lock": lock(source) }), [], source);
  }
});

test("uv.lock and poetry.lock: a package from an index that is not PyPI is private", () => {
  const uv = (source) => `[[package]]\nname = "x"\nversion = "1.0.0"\nsource = ${source}\n`;
  for (const index of ["https://pypi.org/simple", "https://pypi.python.org/simple/", "https://files.pythonhosted.org"]) {
    assert.deepEqual(publicNames({ "uv.lock": uv(`{ registry = "${index}" }`) }), ["x"], index);
  }
  for (const source of ['{ registry = "https://pypi.corp.internal/simple" }', '{ registry = "https://pypi.org.evil.com/simple" }', '{ registry = "http://pypi.org/simple" }',
    '{ registry = "https://u:p@pypi.org/simple" }', '{ registry = "pypi.org/simple" }', '{ editable = "libs/x" }', '{ git = "https://github.com/a/x?rev=1#abc" }']) {
    assert.deepEqual(publicNames({ "uv.lock": uv(source) }), [], source);
  }
  const poetry = (table) => `[[package]]\nname = "x"\nversion = "1.0.0"\n\n[package.dependencies]\nidna = ">=2"\n${table}\n[metadata]\nlock-version = "2.0"\n`;
  assert.deepEqual(publicNames({ "poetry.lock": poetry("") }), ["x"], "no source table: PyPI");
  assert.deepEqual(publicNames({ "poetry.lock": poetry('\n[package.source]\ntype = "legacy"\nurl = "https://pypi.org/simple"\nreference = "pypi-explicit"\n') }), ["x"]);
  for (const table of ['\n[package.source]\ntype = "legacy"\nurl = "https://pypi.corp.internal/simple"\nreference = "corp"\n',
    '\n[package.source]\ntype = "legacy"\nurl = "https://pypi.org.evil.com/simple"\nreference = "corp"\n',
    '\n[package.source]\ntype = "directory"\nurl = "../x"\n', '\n[package.source]\ntype = "git"\nurl = "https://github.com/a/x.git"\nreference = "main"\nresolved_reference = "abc"\n']) {
    assert.deepEqual(publicNames({ "poetry.lock": poetry(table) }), [], table);
  }
});

test("pyproject.toml: a [[tool.uv.index]] or [[tool.poetry.source]] that is not PyPI makes a package without a lockfile source private", () => {
  const with_ = (extra) => ({ "pyproject.toml": `[project]\nname = "me"\ndependencies = ["x"]\n\n${extra}`, "requirements.txt": "x==1.0.0\n" });
  assert.deepEqual(publicNames(with_("")), ["x"]);
  assert.deepEqual(publicNames(with_('[[tool.uv.index]]\nname = "pypi"\nurl = "https://pypi.org/simple"\n\n[tool.uv]\ndev-dependencies = []\n')), ["x"]);
  assert.deepEqual(publicNames(with_('[[tool.poetry.source]]\nname = "PyPI"\npriority = "primary"\n')), ["x"], "a poetry source named PyPI without a url");
  for (const extra of ['[[tool.uv.index]]\nname = "corp"\nurl = "https://pypi.corp.internal/simple"\ndefault = true\n',
    '[[tool.uv.index]]\nname = "pypi"\nurl = "https://pypi.org/simple"\n\n[[tool.uv.index]]\nname = "corp"\nurl = "https://pypi.corp.internal/simple"\n',
    '[[tool.uv.index]]\nname = "evil"\nurl = "https://pypi.org.evil.com/simple"\n', '[[tool.poetry.source]]\nname = "corp"\nurl = "https://pypi.corp.internal/simple"\npriority = "supplemental"\n',
    '[[tool.poetry.source]]\nname = "corp"\npriority = "primary"\n', '[tool.uv]\nindex = [{ name = "corp", url = "https://pypi.corp.internal/simple" }]\n',
    '[tool.uv]\nextra-index-url = [\n  "https://pypi.org/simple",\n  "https://pypi.corp.internal/simple",\n]\n', '[tool.uv.pip]\nfind-links = ["./wheels"]\n',
    '[[tool.pdm.source]]\nname = "corp"\nurl = "https://pypi.corp.internal/simple"\n']) {
    assert.deepEqual(publicNames(with_(extra)), [], extra);
  }
});

test(".yarnrc.yml and .yarnrc registries are read as .npmrc is", () => {
  const yarn = '# yarn lockfile v1\n\n"@corp/pkg@^1.0.0":\n  version "1.0.0"\n\nlodash@^4.17.21:\n  version "4.17.21"\n';
  for (const reg of ["https://registry.yarnpkg.com", "https://registry.npmjs.org/"]) {
    assert.deepEqual(publicNames({ ".yarnrc.yml": `npmRegistryServer: "${reg}"\nnpmScopes:\n  corp:\n    npmRegistryServer: ${reg} # public\n`, "yarn.lock": yarn }), ["@corp/pkg", "lodash"], reg);
    assert.deepEqual(publicNames({ ".yarnrc": `registry "${reg}"\n"@corp:registry" "${reg}"\n`, "yarn.lock": yarn }), ["@corp/pkg", "lodash"], reg);
    assert.deepEqual(publicNames({ ".yarnrc": `registry: "${reg}"\n"@corp:registry": "${reg}"\n`, "yarn.lock": yarn }), ["@corp/pkg", "lodash"], `colon ${reg}`);
    assert.deepEqual(publicNames({ ".yarnrc.yml": `\ufeff{"npmRegistryServer": "${reg}"}\n`, "yarn.lock": yarn }), ["@corp/pkg", "lodash"], `JSON ${reg}`);
  }
  for (const reg of ["https://npm.corp.internal", "https://registry.yarnpkg.com.evil.com", "http://registry.yarnpkg.com", "${NPM_REGISTRY}"]) {
    assert.deepEqual(publicNames({ ".yarnrc.yml": `nodeLinker: node-modules\nnpmRegistryServer: "${reg}"\n`, "yarn.lock": yarn }), [], `yml default ${reg}`);
    assert.deepEqual(publicNames({ ".yarnrc.yml": `npmScopes:\n  "corp":\n    npmAlwaysAuth: true\n    npmRegistryServer: "${reg}"\n  other:\n    npmRegistryServer: "https://registry.npmjs.org"\nyarnPath: .yarn/releases/yarn.cjs\n`, "yarn.lock": yarn }), ["lodash"], `yml scope ${reg}`);
    assert.deepEqual(publicNames({ ".yarnrc": `registry "${reg}"\n`, "yarn.lock": yarn }), [], `yarnrc default ${reg}`);
    assert.deepEqual(publicNames({ ".yarnrc": `--install.registry "${reg}"\n`, "yarn.lock": yarn }), [], `yarnrc flag ${reg}`);
    assert.deepEqual(publicNames({ ".yarnrc": `registry: "${reg}"\n`, "yarn.lock": yarn }), [], `yarnrc colon default ${reg}`);
    assert.deepEqual(publicNames({ ".yarnrc": `"@corp:registry": "${reg}"\n`, "yarn.lock": yarn }), ["lodash"], `yarnrc colon scope ${reg}`);
    assert.deepEqual(publicNames({ ".yarnrc.yml": `\ufeffnpmRegistryServer: "${reg}"\n`, "yarn.lock": yarn }), [], `yml with a BOM ${reg}`);
    assert.deepEqual(publicNames({ ".yarnrc.yml": `{"npmRegistryServer": "${reg}"}\n`, "yarn.lock": yarn }), [], `yml in JSON form ${reg}`);
    assert.deepEqual(publicNames({ ".yarnrc.yml": `{\n  "npmScopes": { "corp": { "npmRegistryServer": "${reg}" } }\n}\n`, "yarn.lock": yarn }), [], `yml JSON scope ${reg}`);
    assert.deepEqual(publicNames({ "web/.yarnrc": `"@corp:registry" ${reg}\n`, "yarn.lock": yarn }), ["lodash"], `yarnrc scope ${reg}`);
  }
  assert.deepEqual(publicNames({ ".yarnrc.yml": 'npmScopes: { corp: { npmRegistryServer: "https://npm.corp.internal" } }\n', "yarn.lock": yarn }), [], "a flow mapping is not read");
});

test("yarn.lock: a package from git, a URL, a workspace, or another registry is private, and no password is kept", () => {
  // Yarn 1. The git entry is as Yarn 1.22.22 writes it.
  const classic = '# yarn lockfile v1\n\n\n"@corp/auth@^1.0.0":\n  version "1.2.3"\n  resolved "https://npm.corp.example/@corp/auth/-/auth-1.2.3.tgz#abc"\n\n'
    + '"billing@git+https://TOKEN:x-oauth-basic@git.corp.example/billing.git#v2.0.0":\n  version "2.0.0"\n  resolved "git+https://TOKEN:x-oauth-basic@git.corp.example/billing.git#3665eb9"\n\n'
    + 'left@^1.0.0:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/left/-/left-1.0.0.tgz#abc"\n';
  // Yarn 4.9.1.
  const berry = '__metadata:\n  version: 8\n  cacheKey: 10c0\n\n"@corp/auth@npm:^1.0.0":\n  version: 1.2.3\n  resolution: "@corp/auth@npm:1.2.3::__archiveUrl=https%3A%2F%2Fnpm.corp.example%2Fauth.tgz"\n\n'
    + '"billing@git+https://TOKEN:x-oauth-basic@git.corp.example/billing.git#v2.0.0":\n  version: 2.0.0\n  resolution: "billing@git+https://TOKEN:x-oauth-basic@git.corp.example/billing.git#commit=3665eb9"\n\n'
    + '"left@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "left@npm:1.0.0"\n\n"ui@workspace:packages/ui":\n  version: 0.0.0-use.local\n  resolution: "ui@workspace:packages/ui"\n';
  for (const text of [classic, berry]) {
    const { packages } = collect(parseArgs(["--repo", repoWith({ "yarn.lock": text }), "--out", os.tmpdir()]));
    assert.deepEqual(packages.filter((p) => !p.private).map((p) => `${p.name}@${p.version}`), ["left@1.0.0"]);
    assert.deepEqual(packages.filter((p) => p.private && p.name !== "ui").map((p) => `${p.name}@${p.version}`), ["@corp/auth@1.2.3", "billing@2.0.0"]);
    assert.doesNotMatch(JSON.stringify(packages), /TOKEN|oauth/);
  }
});

test("yarn.lock: an __archiveUrl that cannot be decoded makes the package private, and its text is not kept", () => {
  const text = '"left@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "left@npm:1.0.0::__archiveUrl=https%3A%2F%2Fuser%3ATOKEN%40npm.corp.example%2Fleft%ZZ.tgz"\n\n'
    + '"right@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "right@npm:1.0.0"\n';
  assert.deepEqual(publicNames({ "yarn.lock": text }), ["right"]);
  assert.doesNotMatch(JSON.stringify(yarnLock(text)), /TOKEN/);
});

test("yarn.lock: a patched package does not hide the registry entry that the patch changes", () => {
  const text = '"left@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "left@npm:1.0.0"\n\n"left@patch:left@npm%3A^1.0.0#~/.yarn/patches/left.patch":\n  version: 1.0.0\n'
    + '  resolution: "left@patch:left@npm%3A1.0.0#~/.yarn/patches/left.patch::version=1.0.0&hash=abc"\n';
  assert.deepEqual(yarnLock(text).map((p) => `${p.name}@${p.version}`), ["left@1.0.0"]);
  assert.deepEqual(publicNames({ "yarn.lock": text }), ["left"]);
});

test("a .yarnrc.yml or .yarnrc that is skipped as a symbolic link makes npm private", () => {
  const yarn = 'lodash@^4.17.21:\n  version "4.17.21"\n';
  for (const name of [".yarnrc.yml", ".yarnrc"]) {
    const repo = repoWith({ "yarn.lock": yarn, "real.txt": "" });
    fs.symlinkSync("real.txt", path.join(repo, name));
    spawnSync("git", ["add", "."], { cwd: repo, env: GIT_ENV });
    const { packages } = collect(parseArgs(["--repo", repo, "--out", os.tmpdir(), "--skip-symlinks"]));
    assert.deepEqual(packages.map((p) => [p.name, Boolean(p.private)]), [["lodash", true]], name);
  }
});

test("uv.lock: an explicit extra index keeps the PyPI packages public and makes its own packages private", () => {
  const files = {
    "pyproject.toml": '[project]\nname = "me"\ndependencies = ["requests", "torch"]\n\n[[tool.uv.index]]\nname = "pytorch-cpu"\nurl = "https://download.pytorch.org/whl/cpu"\nexplicit = true\n\n[tool.uv.sources]\ntorch = [{ index = "pytorch-cpu" }]\n',
    "uv.lock": '[[package]]\nname = "requests"\nversion = "2.32.0"\nsource = { registry = "https://pypi.org/simple" }\n\n[[package]]\nname = "torch"\nversion = "2.5.0+cpu"\nsource = { registry = "https://download.pytorch.org/whl/cpu" }\n',
  };
  assert.deepEqual(publicNames(files), ["requests"]);
  assert.deepEqual(publicNames({ ...files, "requirements.txt": "numpy==2.2.6\n" }), ["numpy", "requests"], "an explicit index does not serve a package without a source");
  assert.deepEqual(publicNames({ ...files, "requirements.txt": "numpy==2.2.6\n", "pyproject.toml": files["pyproject.toml"].replace("explicit = true", "explicit = false") }), ["requests"]);
  assert.deepEqual(publicNames({ "requirements.txt": "numpy==2.2.6\n", "pyproject.toml": '[[tool.poetry.source]]\nname = "corp"\nurl = "https://pypi.corp.internal/simple"\npriority = "explicit"\n' }), ["numpy"]);
});

test("requirements, pip.conf, uv.toml, pdm.toml, Pipfile, and Pipfile.lock indexes; pdm.lock non-registry sources", () => {
  const req = "x==1.0.0\n";
  assert.deepEqual(publicNames({ "requirements.txt": `--index-url https://pypi.org/simple\n-i=https://pypi.python.org/simple\n${req}` }), ["x"]);
  for (const line of ["-i https://pypi.corp.internal/simple", "--index-url=https://pypi.org.evil.com/simple", "--extra-index-url https://pypi.corp.internal/simple", "-f ./wheels", "--find-links=https://pypi.org/simple"]) {
    assert.deepEqual(publicNames({ "requirements.txt": `${line}\n${req}` }), [], line);
  }
  assert.deepEqual(publicNames({ "requirements.txt": req, "pip.conf": "[global]\nindex-url = https://pypi.org/simple\n" }), ["x"]);
  assert.deepEqual(publicNames({ "requirements.txt": req, "pip.conf": "[global]\nextra-index-url =\n    https://pypi.org/simple\n    https://pypi.corp.internal/simple\n" }), []);
  assert.deepEqual(publicNames({ "requirements.txt": req, "uv.toml": 'index-url = "https://pypi.org/simple"\n' }), ["x"]);
  for (const toml of ['extra-index-url = ["https://pypi.corp.internal/simple"]\n', '[[index]]\nname = "corp"\nurl = "https://pypi.corp.internal/simple"\n', '[pip]\nindex-url = "https://pypi.corp.internal/simple"\n']) {
    assert.deepEqual(publicNames({ "requirements.txt": req, "uv.toml": toml }), [], toml);
  }
  assert.deepEqual(publicNames({ "requirements.txt": req, "pdm.toml": '[pypi]\nurl = "https://pypi.org/simple"\n' }), ["x"]);
  assert.deepEqual(publicNames({ "requirements.txt": req, ".pdm.toml": '[pypi.corp]\nurl = "https://pypi.corp.internal/simple"\n' }), []);
  const pipfile = (url) => `[[source]]\nname = "pypi"\nurl = "${url}"\nverify_ssl = true\n\n[packages]\nx = "*"\n`;
  assert.deepEqual(publicNames({ "requirements.txt": req, Pipfile: pipfile("https://pypi.org/simple") }), ["x"]);
  assert.deepEqual(publicNames({ "requirements.txt": req, Pipfile: pipfile("https://pypi.corp.internal/simple") }), []);
  const lock = (sources, pkgs) => JSON.stringify({ _meta: { sources }, default: pkgs, develop: {} });
  const pypi = { name: "pypi", url: "https://pypi.org/simple", verify_ssl: true };
  const corp = { name: "corp", url: "https://pypi.corp.internal/simple", verify_ssl: true };
  assert.deepEqual(publicNames({ "Pipfile.lock": lock([pypi, corp], { a: { version: "==1.0.0" }, b: { version: "==1.0.0", index: "corp" }, c: { version: "==1.0.0", index: "gone" }, d: { version: "==1.0.0", index: "pypi" } }) }), ["a", "d"]);
  assert.deepEqual(publicNames({ "Pipfile.lock": lock([corp, pypi], { a: { version: "==1.0.0" } }) }), [], "the first source is the default");
  assert.deepEqual(publicNames({ "Pipfile.lock": JSON.stringify({ default: { a: { version: "==1.0.0" } } }) }), ["a"], "no sources: PyPI");
  const pdm = '[metadata]\ngroups = ["default"]\n\n[[package]]\nname = "a"\nversion = "1.0.0"\nfiles = [\n    {file = "a-1.0.0.tar.gz", hash = "sha256:x"},\n]\n\n'
    + '[[package]]\nname = "b"\nversion = "0.1.0"\ngit = "https://git.corp.internal/b.git"\nrevision = "abc"\n\n[[package]]\nname = "c"\nversion = "0.2.0"\npath = "./c"\n';
  assert.deepEqual(publicNames({ "pdm.lock": pdm }), ["a"]);
});

test("a name that one copy shows to be private is private in every copy and version", () => {
  const uv = {
    "pyproject.toml": '[project]\nname = "me"\n\n[[tool.uv.index]]\nname = "corp"\nurl = "https://pypi.corp.internal/simple"\nexplicit = true\n\n[tool.uv.sources]\ncorp-lib = { index = "corp" }\n',
    "uv.lock": '[[package]]\nname = "corp-lib"\nversion = "1.0"\nsource = { registry = "https://pypi.corp.internal/simple" }\n\n[[package]]\nname = "requests"\nversion = "2.32.0"\nsource = { registry = "https://pypi.org/simple" }\n',
  };
  const all = (files) => collect(parseArgs(["--repo", repoWith(files), "--out", os.tmpdir()])).packages.map((p) => `${p.name}@${p.version}:${Boolean(p.private)}`).sort();
  assert.deepEqual(all({ ...uv, "docker/requirements.txt": "corp-lib==1.0\nrequests==2.32.0\n" }), ["corp-lib@1.0:true", "requests@2.32.0:false"], "the same version, first seen without a source");
  assert.deepEqual(all({ ...uv, "docker/requirements.txt": "corp-lib==0.9\nrequests==2.31.0\n" }), ["corp-lib@0.9:true", "corp-lib@1.0:true", "requests@2.31.0:false", "requests@2.32.0:false"], "another version");
  // PyPI names compare normalized: corp_lib and Corp.Lib are the same package as corp-lib.
  const spelled = all({ "uv.lock": uv["uv.lock"], "docker/requirements.txt": "corp_lib==0.9\nCorp.Lib==0.8\n" });
  assert.ok(spelled.filter((x) => /corp/i.test(x)).every((x) => x.endsWith(":true")), spelled.join(" "));
  assert.deepEqual(all({ "pyproject.toml": uv["pyproject.toml"], "requirements.txt": "corp_lib==0.9\nrequests==2.31.0\n" }), ["corp_lib@0.9:true", "requests@2.31.0:false"], "pinned in [tool.uv.sources], only in requirements");
  const multi = uv["pyproject.toml"].replace('corp-lib = { index = "corp" }', 'corp-lib = [\n  { index = "corp", marker = "sys_platform == \'linux\'" },\n]');
  assert.deepEqual(all({ "pyproject.toml": multi, "requirements.txt": "corp-lib==0.9\n" }), ["corp-lib@0.9:true"], "a multi-line source list");
});

test("pip options in any form, dotted TOML index keys, explicit only for uv and poetry, and local Pipfile.lock entries", () => {
  const req = "x==1.0.0\n";
  for (const line of ["-ihttps://pypi.corp.internal/simple", "-f/wheels", "--find=./wheels", "--index https://pypi.corp.internal/simple", "--extra-index=https://pypi.corp.internal/simple",
    "--extra https://pypi.corp.internal/simple", "-r https://corp.internal/reqs.txt", "--trusted-host=x --index-url=https://pypi.corp.internal/simple"]) {
    assert.deepEqual(publicNames({ "requirements.txt": `${line}\n${req}` }), [], line);
  }
  assert.deepEqual(publicNames({ "requirements.txt": `-ihttps://pypi.org/simple\n--index=https://pypi.org/simple\n-e git+https://github.com/a/b.git#egg=b\n${req}` }), ["x"]);
  for (const [name, conf] of [["pip.conf", "[global]\nindex_url = https://pypi.corp.internal/simple\n"], ["pip.conf", "[global]\nINDEX-URL = https://pypi.corp.internal/simple\n"],
    ["pip.ini", "[global]\nfind_links = ./wheels\n"], ["pip.ini", "[global]\nextra-index-url = https://pypi.corp.internal/simple\n"]]) {
    assert.deepEqual(publicNames({ "requirements.txt": req, [name]: conf }), [], `${name} ${conf}`);
  }
  assert.deepEqual(publicNames({ "requirements.txt": req, "pip.ini": "[global]\nIndex_Url = https://pypi.org/simple\n" }), ["x"]);
  for (const toml of ['tool.uv.index-url = "https://pypi.corp.internal/simple"\n', '[tool]\nuv.index-url = "https://pypi.corp.internal/simple"\n', '[tool.uv]\n"extra-index-url" = ["https://pypi.corp.internal/simple"]\n',
    '[tool.uv.pip]\nfind-links = ["https://pypi.org/simple"]\n', 'tool.uv.index = [{ name = "corp", url = "https://pypi.corp.internal/simple" }]\n',
    '[[tool.pdm.source]]\nname = "corp"\nurl = "https://pypi.corp.internal/simple"\nexplicit = true\n']) {
    assert.deepEqual(publicNames({ "requirements.txt": req, "pyproject.toml": toml }), [], toml);
  }
  assert.deepEqual(publicNames({ "requirements.txt": req, "pyproject.toml": 'tool.uv.index-url = "https://pypi.org/simple"\n[tool.poetry.urls]\n"Bug Tracker" = "https://github.com/a/b/issues"\n' }), ["x"]);
  assert.deepEqual(publicNames({ "requirements.txt": req, "uv.toml": 'pip.index-url = "https://pypi.corp.internal/simple"\n' }), []);
  assert.deepEqual(publicNames({ "requirements.txt": req, Pipfile: '[[source]]\nname = "corp"\nurl = "https://pypi.corp.internal/simple"\nexplicit = true\n' }), []);
  const lock = JSON.stringify({ _meta: { sources: [{ name: "pypi", url: "https://pypi.org/simple" }] }, default: {
    a: { version: "==1.0.0" }, b: { version: "==1.0.0", git: "https://git.corp.internal/b.git", ref: "abc" }, c: { version: "==1.0.0", path: "./c" },
    d: { version: "==1.0.0", file: "https://corp.internal/d.whl" }, e: { version: "==1.0.0", editable: true, path: "." } } });
  assert.deepEqual(publicNames({ "Pipfile.lock": lock }), ["a"]);
});
