#!/usr/bin/env node
"use strict";

// Fails when a tracked file holds a bidirectional control or an invisible character. Such a character can make code
// read differently from how it runs (Trojan Source), and some skill installers refuse a skill that holds one. Write
// such a character as an escape (`\u202e`) in a test instead.

const { execFileSync } = require("child_process");
const fs = require("fs");

const BAD = /[\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb]|\udb40[\udc00-\udc7f]/;
const files = execFileSync("git", ["ls-files", "-z"], { encoding: "utf8" }).split("\0").filter(Boolean);
const found = [];
for (const file of files) {
  let text;
  try { text = fs.readFileSync(file, "utf8"); } catch { continue; }
  if (text.includes("\0")) continue; // binary
  text.split("\n").forEach((line, i) => {
    const m = BAD.exec(line);
    if (m) found.push(`${file}:${i + 1}: U+${m[0].codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}`);
  });
}
if (found.length) {
  process.stderr.write(`Bidirectional or invisible characters (write them as escapes):\n${found.join("\n")}\n`);
  process.exitCode = 1;
}
