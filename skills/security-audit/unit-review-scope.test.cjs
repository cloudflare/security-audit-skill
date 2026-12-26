"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");

const read = (name) => fs.readFileSync(path.join(__dirname, "unit-review", name), "utf8");

test("amplified work, development tooling, and state before an error stay in scope", () => {
  assert.match(read("dep-parser.md"), /cost far above the input size is amplification/);
  assert.match(read("dep-parser.md"), /build or test tool in continuous integration/);
  assert.match(read("candidate-rules.md"), /Work far above the size of one request/);
  assert.match(read("verify.md"), /State changed before the error still counts/);
});
