"use strict";

/**
 * The framework section of a unit packet: the security defaults of each framework or server whose configuration is a
 * file of the unit (FRAMEWORK-DEFAULTS.md). The markdown file holds the frameworks, the files and imports that detect
 * each, and the defaults to check; this module holds no list of them. Deterministic: the same files give the same text.
 */

const fs = require("fs");
const path = require("path");

const FILE = "FRAMEWORK-DEFAULTS.md";
// A packet gets the sections of at most `frameworks` frameworks, at most `supplements` sections marked
// `Kind: supplement` (they do not take the place of a framework), and at most `bytes` of framework text.
const FRAMEWORK_LIMITS = Object.freeze({ frameworks: 2, supplements: 1, bytes: 3072 });

const cache = new Map();

/** A pattern of a `Files:` line as a regular expression for a path with `/`: the end of the path, at a `/`. */
function filePattern(glob) {
  return new RegExp(`(^|/)${glob.split("*").map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join("[^/]*")}$`);
}

const list = (line) => line.split(",").map((t) => t.trim()).filter(Boolean);

/**
 * The parts of FRAMEWORK-DEFAULTS.md: the text before the first section (without the title), and each section with
 * its name, its patterns, its imports, its defaults, and whether it is a supplement (`Kind: supplement`). Throws when a
 * section has no `Files:` line, no default, or a `Kind:` other than `supplement`.
 */
function frameworkParts(dir = __dirname) {
  if (cache.has(dir)) return cache.get(dir);
  const text = fs.readFileSync(path.join(dir, FILE), "utf8");
  const [head, ...rest] = text.split(/\n(?=## )/);
  const intro = head.replace(/^# .*\n/, "").trim();
  // A section keeps only its name, `Files:`, `Imports:`, `Kind:`, and `- ` lines; other lines (the source comments) stay in the file.
  const sections = rest.map((block) => {
    const lines = block.trim().split("\n");
    const name = lines[0].replace(/^## /, "").trim();
    const files = lines.find((l) => l.startsWith("Files:"));
    const imports = lines.find((l) => l.startsWith("Imports:"));
    const kind = lines.find((l) => l.startsWith("Kind:"));
    const defaults = lines.filter((l) => l.startsWith("- "));
    if (!files || !list(files.slice(6)).length) throw new Error(`${FILE}: ${name} has no Files: line`);
    if (!defaults.length) throw new Error(`${FILE}: ${name} has no default to check`);
    if (kind && kind.slice(5).trim() !== "supplement") throw new Error(`${FILE}: ${name} has an unknown Kind: ${kind.slice(5).trim()}`);
    return { name, files: list(files.slice(6)).map(filePattern), imports: imports ? list(imports.slice(8)) : [], defaults, supplement: Boolean(kind) };
  });
  const parts = { intro, sections };
  cache.set(dir, parts);
  return parts;
}

/** The files of a unit ([{ path, text }]) that are a configuration of the framework of a section. */
function configFiles(section, files) {
  return files.filter((f) => section.files.some((p) => p.test(f.path)) && (!section.imports.length || section.imports.some((t) => f.text.includes(t))));
}

// Characters that can break a line or hide text in a path shown in a code span.
const UNSAFE_CHARS = /[\u0000-\u001F\u007F-\u009F\u00AD\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF\uFFF9-\uFFFB\u{E0000}-\u{E007F}]/gu;
const escapeCode = (text) => String(text).replace(UNSAFE_CHARS, (c) => {
  const cp = c.codePointAt(0);
  return cp > 0xffff ? `\\u{${cp.toString(16)}}` : `\\u${cp.toString(16).padStart(4, "0")}`;
}).replace(/`/g, "\\u0060").replace(/#/g, "\\u0023");

function render(intro, picks, target) {
  const out = ["## Framework security defaults", "", intro, ""];
  for (const p of picks) out.push(`### ${p.name}`, "", `Configuration in this ${target}: ${p.files.map((f) => `\`${escapeCode(f)}\``).join(", ")}.`, "", ...p.defaults, "");
  return out.join("\n").trim();
}

/**
 * The framework section for the files of one unit ([{ path, text }]): the frameworks with the most configuration files
 * in the unit, then the first in FRAMEWORK-DEFAULTS.md, at most FRAMEWORK_LIMITS.frameworks; then, by the same order, at
 * most FRAMEWORK_LIMITS.supplements supplements, which come after the frameworks and do not take their places. When the
 * text is longer than FRAMEWORK_LIMITS.bytes, the supplements shrink and leave first; then the last framework leaves,
 * and the last defaults of a framework that is alone leave.
 * `target` is "unit" or "change": the packet that holds the text.
 * Returns { text, chosen }: text is "" when no file of the unit is a configuration of a framework.
 */
function frameworkSection(files, dir = __dirname, target = "unit") {
  const { intro, sections } = frameworkParts(dir);
  const found = sections.map((s, order) => ({ name: s.name, order, supplement: s.supplement, defaults: s.defaults, files: configFiles(s, files).map((f) => f.path) }))
    .filter((p) => p.files.length).sort((a, b) => b.files.length - a.files.length || a.order - b.order);
  let picks = found.filter((p) => !p.supplement).slice(0, FRAMEWORK_LIMITS.frameworks);
  let extras = found.filter((p) => p.supplement).slice(0, FRAMEWORK_LIMITS.supplements);
  const shrink = (list) => (list[list.length - 1].defaults.length > 1 && list.length === 1
    ? [{ ...list[0], defaults: list[0].defaults.slice(0, -1) }] : list.slice(0, -1));
  const build = () => (picks.length || extras.length ? render(intro, [...picks, ...extras], target) : "");
  let text = build();
  while ((picks.length || extras.length) && Buffer.byteLength(text) > FRAMEWORK_LIMITS.bytes) {
    if (extras.length) extras = shrink(extras);
    else picks = shrink(picks);
    text = build();
  }
  const chosen = [...picks, ...extras].map((p) => ({ framework: p.name, files: p.files, defaults: p.defaults.length, ...(p.supplement ? { supplement: true } : {}) }));
  return { text, chosen };
}

module.exports = { FILE, FRAMEWORK_LIMITS, frameworkParts, frameworkSection };
