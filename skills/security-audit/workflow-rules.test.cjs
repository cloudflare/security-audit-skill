// The six-phase workflow is prose that several files share. These tests hold the rules that one file
// cannot state alone: a gate in one phase must be reachable by the phase that is supposed to satisfy it.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const read = (name) => fs.readFileSync(path.join(__dirname, name), "utf8");

test("Phase 5 gates name the records that Phase 5 verifies: a rejected record cannot hold a run open", () => {
  const validation = read("VALIDATION-AND-REPORTING.md");
  // Phase 5 dispatches a verifier only for each final confirmed and needs_validation record, and Phase 4
  // keeps rejected records in findings.json. A gate over every retained record therefore waits forever.
  assert.match(validation, /Launch one fresh `research` verifier per final `confirmed` and `needs_validation` record/);
  assert.match(validation, /every retained `confirmed` and `needs_validation` record passes Phase 5/);
  assert.match(validation, /Only after Phase 5 passes for every `confirmed` and `needs_validation` record retained in `findings\.json`/);
  assert.doesNotMatch(validation, /every retained record passes Phase 5/, "the completion rule still gates on rejected records");
  assert.doesNotMatch(validation, /Phase 5 passes for every record retained in `findings\.json`/, "the Phase 6 gate still waits on rejected records");
  // A replacement that produces rejected is still a material change and needs the fresh verifier.
  assert.match(validation, /turns a `confirmed` or `needs_validation` record into `rejected` is a material replacement/);
});

test("a carried record's unit is an ordinary hunted planned unit, so the final-clean gate on planned units is reachable", () => {
  const hunting = read("HUNTING.md");
  const files = { "SKILL.md": read("SKILL.md"), "RECONNAISSANCE.md": read("RECONNAISSANCE.md"), "VALIDATION-AND-REPORTING.md": read("VALIDATION-AND-REPORTING.md") };
  // The gate and the assignment rule that a carried unit has to satisfy.
  assert.match(hunting, /The parent assigns `planned` ledger units to `general` agents/);
  assert.match(hunting, /no `planned` units remain/);
  // Phase 3 starts after that gate, so a carried unit whose owner only Phase 3 supplies would deadlock it.
  for (const [name, text] of Object.entries(files)) {
    assert.doesNotMatch(text, /becomes (that|the) unit's assignment owner/, `${name} still makes the Phase 3 verifier the owner of a carried record's unit`);
    assert.match(text, /keeps its hunter owner/, `${name} does not say the carried record's unit keeps its hunter owner`);
  }
  // Only the carried root cause leaves the hunter prompt: the unit's other root causes are still hunted.
  assert.match(files["RECONNAISSANCE.md"], /the unit's other root causes are still hunted/);
  // Phase 3 consolidation names carried needs_validation records, which final verification includes.
  assert.match(files["VALIDATION-AND-REPORTING.md"], /still-blocked prior `needs_validation` records/);
});
