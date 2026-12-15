// A host reviewer vendors the method of instructions.md: the text before "## Output", with the prompt parts in place
// (build-packet.cjs hostMethod; DIFF-REVIEW.md, "Inside an existing reviewer"). These tests keep that split valid.
// A host that reads one file directly reads instructions.host.md, which build-packet.cjs generates from the sources.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const text = fs.readFileSync(path.join(__dirname, "instructions.md"), "utf8");
const headings = text.split("\n").filter((line) => /^## /.test(line));
const { BUDGET_MAX, HOST_INSTRUCTIONS, hostInstructions, hostMethod } = require("./build-packet.cjs");
const method = hostMethod();

test("## Output is the one last section", () => {
  assert.deepEqual(headings.filter((h) => h === "## Output"), ["## Output"]);
  assert.equal(headings.at(-1), "## Output");
});

test("the method before ## Output names no output format", () => {
  assert.ok(method.length > 1000);
  for (const pattern of [/```/, /\bJSON\b/i, /\bReply with\b/i, /"findings"/]) {
    assert.doesNotMatch(method, pattern);
  }
});

test("the method keeps the parts that a host replaces", () => {
  assert.match(method, /\{\{BUDGET\}\}/);
  assert.match(method, /=== CHANGE DATA ===/);
  assert.match(method, /Known findings/);
  assert.deepEqual(method.match(/\{\{[A-Z_]+/g), ["{{BUDGET"], "every other part is in place");
});

test("the method names the fields that a host maps", () => {
  for (const field of ["notes", "known", "threat_model_updates", "threat_model_conflict"]) {
    assert.match(method, new RegExp("`" + field + "`"));
  }
});

test("instructions.host.md is what the sources give, with no placeholder", () => {
  const host = fs.readFileSync(HOST_INSTRUCTIONS, "utf8");
  assert.equal(host, hostInstructions(), "instructions.host.md differs from instructions.md and prompt-parts.md: run node diff-review/build-packet.cjs --write-host-instructions");
  assert.doesNotMatch(host, /\{\{/);
  assert.match(host, /^## Output$/m);
  assert.match(host, /=== CHANGE DATA ===/);
  assert.ok(host.includes(method.replace("{{BUDGET}}", String(BUDGET_MAX)).trim()), "the host file holds the method");
});
