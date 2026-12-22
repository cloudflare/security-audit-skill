const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

test("SKILL.md links every reference file in the skill directory directly", () => {
  const skill = fs.readFileSync(path.join(__dirname, "SKILL.md"), "utf8");
  const references = fs.readdirSync(__dirname).filter((name) => name.endsWith(".md") && name !== "SKILL.md");
  assert.ok(references.length > 0);
  for (const name of references) {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    assert.match(skill, new RegExp(`\\]\\(${escaped}(#[^)]*)?\\)`), `${name} is not linked from SKILL.md`);
  }
});
