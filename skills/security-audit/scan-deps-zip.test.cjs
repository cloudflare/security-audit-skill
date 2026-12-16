const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const { parseArgs, run } = require("./deps/scan-deps.cjs");

// Deflated ZIPs made with Python's zipfile, so the fixtures need no zip utility.
// The second contains the same source plus ../../escaped.txt.
const SOURCE_ZIP = "UEsDBBQAAAAIAEJYkF0OGOIOFwAAABUAAAAOAAAAc3JjL2V4YW1wbGUuY3PLS8xNLS5ITE5VcK1IzC3ISVWoruUCAFBLAQIUABQAAAAIAEJYkF0OGOIOFwAAABUAAAAOAAAAAAAAAAAAAACAAQAAAABzcmMvZXhhbXBsZS5jc1BLBQYAAAAAAQABADwAAABDAAAAAAA=";
const TRAVERSAL_ZIP = "UEsDBBQAAAAIAEJYkF0OGOIOFwAAABUAAAAOAAAAc3JjL2V4YW1wbGUuY3PLS8xNLS5ITE5VcK1IzC3ISVWoruUCAFBLAwQUAAAACABCWJBds+rXDQoAAAAIAAAAEQAAAC4uLy4uL2VzY2FwZWQudHh0yy8tKc5MSeUCAFBLAQIUABQAAAAIAEJYkF0OGOIOFwAAABUAAAAOAAAAAAAAAAAAAACAAQAAAABzcmMvZXhhbXBsZS5jc1BLAQIUABQAAAAIAEJYkF2z6tcNCgAAAAgAAAARAAAAAAAAAAAAAACAAUMAAAAuLi8uLi9lc2NhcGVkLnR4dFBLBQYAAAAAAgACAHsAAAB8AAAAAAA=";

async function fetchZip(t, bytes) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "scan zip [sources]-"));
  t.after(() => fs.rmSync(work, { recursive: true, force: true }));
  const repo = path.join(work, "repo");
  const out = path.join(work, "out");
  const sources = path.join(work, "sources");
  fs.mkdirSync(repo);
  const config = path.join(work, "gitconfig");
  fs.writeFileSync(config, "");
  const env = { ...process.env, GIT_CONFIG_GLOBAL: config, GIT_CONFIG_NOSYSTEM: "1" };
  fs.writeFileSync(path.join(repo, "packages.lock.json"), JSON.stringify({
    version: 1, dependencies: { net8: { example: { type: "Direct", resolved: "1.0.0" } } },
  }));
  for (const args of [["init", "-q"], ["add", "."]]) {
    const result = spawnSync("git", args, { cwd: repo, env, encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
  }
  const fetch = async (url) => {
    assert.equal(url, "https://api.nuget.org/v3-flatcontainer/example/1.0.0/example.1.0.0.nupkg");
    return { ok: true, status: 200, arrayBuffer: async () => bytes };
  };
  const code = await run(parseArgs(["--repo", repo, "--out", out, "--fetch-sources", sources,
    "--fetch-package", "example", "--yes"]), fetch);
  const result = JSON.parse(fs.readFileSync(path.join(out, "deps.json"), "utf8"));
  return { work, sources, result, code };
}

test("ZIP dependency sources unpack with spaces and brackets in the output path", async (t) => {
  const { sources, result, code } = await fetchZip(t, Buffer.from(SOURCE_ZIP, "base64"));
  assert.deepEqual(result.sources.failed, []);
  assert.deepEqual(result.sources.done, ["nuget-example-1.0.0"]);
  assert.equal(code, 0);
  assert.equal(fs.readFileSync(path.join(sources, "nuget-example-1.0.0", "src", "example.cs"), "utf8"), "namespace Example {}\n");
  assert.deepEqual(fs.readdirSync(sources), ["nuget-example-1.0.0"]);
});

test("a malformed ZIP leaves no partial source directory or downloaded archive", async (t) => {
  const { sources, result } = await fetchZip(t, Buffer.from("not a ZIP"));
  assert.deepEqual(result.sources.done, []);
  assert.equal(result.sources.failed.length, 1);
  assert.deepEqual(fs.readdirSync(sources), []);
});

test("a ZIP entry with .. writes nothing outside the sources directory", async (t) => {
  const { work, sources, result } = await fetchZip(t, Buffer.from(TRAVERSAL_ZIP, "base64"));
  assert.equal(fs.existsSync(path.join(work, "escaped.txt")), false);
  // Windows tar refuses a .. entry, so the fetch fails and is cleaned up. unzip on Linux and macOS strips the ..
  // and writes the file inside the target instead.
  if (process.platform === "win32") {
    assert.deepEqual(result.sources.done, []);
    assert.equal(result.sources.failed.length, 1);
    assert.deepEqual(fs.readdirSync(sources), []);
  }
});
